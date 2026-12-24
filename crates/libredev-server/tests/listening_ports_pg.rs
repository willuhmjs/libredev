//! Real-PostgreSQL coverage for the shared listening-port registry.
//!
//! These tests exercise the store directly so timestamp ordering and GC can
//! be deterministic. The route-level authorization and exact TCP grant are
//! covered by `portforward_routes.rs`; this file covers the shared-state
//! behavior that process-local registries cannot provide.

use chrono::{Duration, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::listening_ports::{
    LISTENING_PORTS_STALE_AFTER, ListeningPortStore, RecordOutcome, is_stale,
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

struct Chain {
    workspace: Uuid,
    agent: Uuid,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    org_a: Uuid,
    org_b: Uuid,
    a: Chain,
    b: Chain,
    c: Chain,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        // The store tests need only the baseline agent chain and this
        // lane's table. Keep them independent of unrelated concurrently
        // developed HA schema migrations; the isolated migration test covers
        // the registry DDL itself.
        let migrations: Vec<_> = bundled_migrations()
            .expect("bundled migrations")
            .into_iter()
            .filter(|migration| {
                matches!(
                    migration.version.as_str(),
                    "0001_baseline_core"
                        | "0002_baseline_domains"
                        | "0003_provisionerd"
                        | "0040_agent_listening_ports"
                )
            })
            .collect();
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        let owner = Uuid::now_v7();
        let outsider = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name, display_name, is_default) \
             VALUES ($1, 'alpha', 'Alpha', TRUE), ($2, 'beta', 'Beta', FALSE)",
        )
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed organizations");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES \
             ($1, 'ada', 'ada@example.com', 'active'), \
             ($2, 'bob', 'bob@example.com', 'active')",
        )
        .bind(owner)
        .bind(outsider)
        .execute(&pool)
        .await
        .expect("seed users");

        let a = seed_chain(&pool, org_a, owner, "a").await;
        let b = seed_chain(&pool, org_b, outsider, "b").await;
        let c = seed_chain(&pool, org_a, owner, "c").await;
        Some(Self {
            pg,
            fresh,
            pool,
            org_a,
            org_b,
            a,
            b,
            c,
        })
    }

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }

    async fn replica_pool(&self) -> PgPool {
        PgPoolOptions::new()
            .max_connections(4)
            .connect(&self.fresh.url)
            .await
            .expect("replica pool")
    }
}

/// Seed the same organization -> template -> workspace -> build -> resource
/// -> agent chain used by agent authentication and report ingestion.
async fn seed_chain(pool: &PgPool, organization: Uuid, owner: Uuid, name: &str) -> Chain {
    let template: Uuid = sqlx::query_scalar(
        "INSERT INTO templates (organization_id, name, display_name, description, icon, \
         provisioner, created_by) VALUES ($1, $2, $2, '', '', 'terraform'::provisioner_type, $3) \
         RETURNING id",
    )
    .bind(organization)
    .bind(format!("tpl-{name}"))
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed template");
    let import_job: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, input) \
         VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, '{}'::jsonb) \
         RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed import job");
    let version: Uuid = sqlx::query_scalar(
        "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
         created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
    )
    .bind(template)
    .bind(organization)
    .bind(owner)
    .bind(import_job)
    .fetch_one(pool)
    .await
    .expect("seed version");
    let workspace: Uuid = sqlx::query_scalar(
        "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .bind(template)
    .bind(format!("ws-{name}"))
    .fetch_one(pool)
    .await
    .expect("seed workspace");
    let build_job: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, input) \
         VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
         RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed build job");
    sqlx::query(
        "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, transition, \
         initiator_id, job_id) VALUES ($1, $2, 1, 'start', $3, $4)",
    )
    .bind(workspace)
    .bind(version)
    .bind(owner)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed build");
    let resource: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_resources (job_id, transition, type, name) \
         VALUES ($1, 'start', 'docker_container', $2) RETURNING id",
    )
    .bind(build_job)
    .bind(format!("resource-{name}"))
    .fetch_one(pool)
    .await
    .expect("seed resource");
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, operating_system) \
         VALUES ($1, $2, $3, 'amd64', 'linux') RETURNING id",
    )
    .bind(resource)
    .bind(format!("agent-{name}"))
    .bind(vec![7_u8; 32])
    .fetch_one(pool)
    .await
    .expect("seed agent");
    Chain { workspace, agent }
}

#[tokio::test]
async fn replicas_failover_and_restart_read_the_same_durable_row() {
    let Some(fixture) = Fixture::start("listening_ports_failover").await else {
        return;
    };
    let replica_a = fixture.replica_pool().await;
    let replica_b = fixture.replica_pool().await;
    let store_a = ListeningPortStore::new(replica_a.clone());
    let store_b = ListeningPortStore::new(replica_b.clone());
    let at = Utc::now();
    assert_eq!(
        store_a
            .record_at(fixture.a.agent, vec![8080, 9000], at, at)
            .await
            .expect("record on replica A"),
        RecordOutcome::Recorded
    );

    let visible = store_b
        .snapshot_for_workspace(fixture.a.agent, fixture.a.workspace)
        .await
        .expect("read on replica B")
        .expect("shared row");
    assert_eq!(visible.ports, vec![8080, 9000]);
    assert_eq!(visible.organization_id, fixture.org_a);
    assert_eq!(visible.workspace_id, fixture.a.workspace);

    // Simulate the replica that accepted the report going away. The peer and
    // a newly constructed store (the restart shape) both retain the row.
    drop(store_a);
    replica_a.close().await;
    assert!(
        store_b
            .snapshot(fixture.a.agent)
            .await
            .expect("failover read")
            .is_some()
    );
    let restarted_pool = fixture.replica_pool().await;
    let restarted = ListeningPortStore::new(restarted_pool.clone());
    assert_eq!(
        restarted
            .snapshot(fixture.a.agent)
            .await
            .expect("restart read")
            .expect("durable row")
            .ports,
        vec![8080, 9000]
    );

    restarted_pool.close().await;
    replica_b.close().await;
    fixture.finish().await;
}

#[tokio::test]
async fn replay_and_delayed_reports_cannot_regress_the_latest_snapshot() {
    let Some(fixture) = Fixture::start("listening_ports_replay").await else {
        return;
    };
    let store = ListeningPortStore::new(fixture.pool.clone());
    let replica_pool = fixture.replica_pool().await;
    let peer = ListeningPortStore::new(replica_pool.clone());
    let at = Utc::now();
    store
        .record_at(fixture.a.agent, vec![8080], at, at)
        .await
        .expect("initial report");
    assert_eq!(
        peer.record_at(fixture.a.agent, vec![9999], at, at)
            .await
            .expect("equal timestamp retry"),
        RecordOutcome::Replayed
    );
    assert_eq!(
        peer.record_at(fixture.a.agent, vec![7000], at - Duration::seconds(1), at,)
            .await
            .expect("delayed report"),
        RecordOutcome::Stale
    );
    let current = store
        .snapshot(fixture.a.agent)
        .await
        .expect("read")
        .unwrap();
    assert_eq!(current.ports, vec![8080]);
    assert_eq!(
        current.collected_at.timestamp_micros(),
        at.timestamp_micros()
    );

    let newer = at + Duration::seconds(1);
    assert_eq!(
        peer.record_at(fixture.a.agent, vec![9000, 9000], newer, newer)
            .await
            .expect("new report"),
        RecordOutcome::Recorded
    );
    assert_eq!(
        store
            .snapshot(fixture.a.agent)
            .await
            .expect("read")
            .unwrap()
            .ports,
        vec![9000]
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM agent_listening_ports WHERE agent_id = $1")
            .bind(fixture.a.agent)
            .fetch_one(&fixture.pool)
            .await
            .expect("row count");
    assert_eq!(
        rows, 1,
        "latest-state registry never accumulates replay rows"
    );
    replica_pool.close().await;
    fixture.finish().await;
}

#[tokio::test]
async fn workspace_and_organization_isolation_and_staleness_are_enforced() {
    let Some(fixture) = Fixture::start("listening_ports_isolation").await else {
        return;
    };
    let store = ListeningPortStore::new(fixture.pool.clone());
    let now = Utc::now();
    store
        .record_at(
            fixture.a.agent,
            vec![8080],
            now - LISTENING_PORTS_STALE_AFTER - Duration::seconds(1),
            now,
        )
        .await
        .expect("old report");
    store
        .record_at(fixture.b.agent, vec![9999], now, now)
        .await
        .expect("foreign org report");

    let stale = store
        .snapshot_for_workspace(fixture.a.agent, fixture.a.workspace)
        .await
        .expect("authorized workspace read")
        .expect("snapshot");
    assert!(is_stale(&stale, now));
    assert_eq!(stale.organization_id, fixture.org_a);
    assert!(
        store
            .snapshot_for_workspace(fixture.a.agent, fixture.b.workspace)
            .await
            .expect("wrong workspace read")
            .is_none(),
        "a workspace grant must not expose another workspace's row"
    );
    let foreign = store
        .snapshot(fixture.b.agent)
        .await
        .expect("foreign read")
        .unwrap();
    assert_eq!(foreign.organization_id, fixture.org_b);
    assert_eq!(foreign.ports, vec![9999]);
    assert_ne!(foreign.agent_id, fixture.a.agent);
    fixture.finish().await;
}

#[tokio::test]
async fn garbage_collection_is_bounded_concurrent_and_removes_orphans() {
    let Some(fixture) = Fixture::start("listening_ports_gc").await else {
        return;
    };
    let store_a = ListeningPortStore::new(fixture.pool.clone());
    let store_b = ListeningPortStore::new(fixture.replica_pool().await);
    let now = Utc::now();
    for (chain, age) in [(&fixture.a, 3), (&fixture.b, 2)] {
        store_a
            .record_at(chain.agent, vec![8080], now - Duration::hours(age), now)
            .await
            .expect("old report");
    }
    store_a
        .record_at(fixture.c.agent, vec![9000], now, now)
        .await
        .expect("fresh report");

    // Two replicas may run the same bounded pass. Each deletes at most one
    // expired row, and the combined result is exactly the two expired rows.
    let (left, right) = tokio::join!(
        store_a.collect_garbage_before(now - Duration::hours(1), 1),
        store_b.collect_garbage_before(now - Duration::hours(1), 1),
    );
    let removed = left.expect("replica A GC") + right.expect("replica B GC");
    assert_eq!(removed, 2, "concurrent idempotent GC must not double count");
    assert!(
        store_a
            .snapshot(fixture.a.agent)
            .await
            .expect("A gone")
            .is_none()
    );
    assert!(
        store_a
            .snapshot(fixture.b.agent)
            .await
            .expect("B gone")
            .is_none()
    );
    assert!(
        store_a
            .snapshot(fixture.c.agent)
            .await
            .expect("C fresh")
            .is_some()
    );

    // A soft-deleted agent's row is orphaned even though it is not old.
    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(fixture.c.agent)
        .execute(&fixture.pool)
        .await
        .expect("soft delete agent");
    assert_eq!(
        store_b
            .collect_garbage_before(now - Duration::hours(1), 10)
            .await
            .expect("orphan GC"),
        1
    );
    assert!(
        store_b
            .snapshot(fixture.c.agent)
            .await
            .expect("orphan gone")
            .is_none()
    );
    store_b.pool().clone().close().await;
    fixture.finish().await;
}
