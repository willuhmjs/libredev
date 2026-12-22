//! Real-Postgres tests for the HA coordination plane (spec 21 sections
//! 2.5/2.6): the usage-rollup singleton election, the membership reap with
//! ghost-agent cleanup and deterministic shard rehome, and the atomic job
//! acquisition guarantee that keeps two daemons from claiming one job.
//!
//! Deterministic timing: the election race is driven by holding the
//! advisory lock explicitly rather than by racing ticks, and staleness is
//! forced by moving `heartbeat_at` into the past, so nothing here sleeps
//! for spec windows (the 5 s/15 s constants are pinned by assertion).

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::{
    FreshDb, MigrateDirection, TestPg, bundled_migrations,
    coord::{self, LockSection},
    migrate,
};
use libredev_proto::provisioner::v1 as pb;
use libredev_provisionerd::store::{
    Claim, DaemonRegistration, DbStore, Initiator, JobKind, NewJob, PgStore,
};
use libredev_provisionerd::tags::Tags;
use libredev_server::scheduler::{
    CoordinationMetrics, CoordinationTelemetry, NodeMembership, Rollup, RollupOutcome,
    SingletonOutcome,
};
use prost::Message as _;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// Spec timings must land inside the spec-21 `replica_failure` scenario
/// bound: dead-after plus one reap tick is visible within 20 s.
#[test]
fn spec_21_membership_timings_fit_the_20_second_bound() {
    use libredev_server::scheduler::{DEFAULT_DEAD_AFTER, DEFAULT_HEARTBEAT};
    assert_eq!(DEFAULT_HEARTBEAT, StdDuration::from_secs(5));
    assert_eq!(DEFAULT_DEAD_AFTER, StdDuration::from_secs(15));
    assert!(
        DEFAULT_DEAD_AFTER + DEFAULT_HEARTBEAT <= StdDuration::from_secs(20),
        "crash at T must be reflected by the membership view by T + 20 s"
    );
}

struct Fix {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    user_id: Uuid,
    organization_id: Uuid,
}

impl Fix {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let user_id = Uuid::now_v7();
        let organization_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed user");
        Some(Self {
            pg,
            fresh,
            pool,
            user_id,
            organization_id,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    /// A workspace usable by the rollup join (`workspaces.organization_id`).
    async fn add_workspace(&self, name: &str) -> Uuid {
        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
             VALUES ($1, $2, $3, 'terraform', $4)",
        )
        .bind(template_id)
        .bind(self.organization_id)
        .bind(format!("{name}-tpl"))
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("seed template");
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, last_used_at)
             VALUES ($1, $2, $3, $4, $5, now())",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(template_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        workspace_id
    }

    async fn add_ping(&self, workspace_id: Uuid, at: DateTime<Utc>) {
        sqlx::query("INSERT INTO workspace_usage_pings (workspace_id, pinged_at) VALUES ($1, $2)")
            .bind(workspace_id)
            .bind(at)
            .execute(&self.pool)
            .await
            .expect("seed ping");
    }

    /// An agent marked connected through `replica_id` (ghost candidate).
    async fn add_connected_agent(&self, replica_id: Uuid) -> Uuid {
        let agent_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, last_connected_at, last_connected_replica_id)
             VALUES ($1, $2, 'agent', $3, 'arm64', 'linux', now(), $4)",
        )
        .bind(agent_id)
        .bind(Uuid::now_v7())
        .bind(vec![7_u8; 32])
        .bind(replica_id)
        .execute(&self.pool)
        .await
        .expect("seed agent");
        agent_id
    }

    async fn totals(&self) -> (i64, i64) {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT COALESCE(sum(active_ms), 0)::bigint, \
             COALESCE(sum(ping_count), 0)::bigint
             FROM usage_rollups",
        )
        .fetch_one(&self.pool)
        .await
        .expect("rollup totals")
    }

    async fn watermark_setting(&self) -> Option<String> {
        sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(libredev_server::scheduler::rollup::WATERMARK_SETTING_KEY)
            .fetch_optional(&self.pool)
            .await
            .expect("read watermark")
    }
}

/// Spec 21 section 2.6, the singleton contract end-to-end: every replica
/// ticks, the transaction-scoped advisory lock elects exactly one winner
/// per interval, losers no-op, and the winner's rollup plus watermark commit
/// atomically (exactly-once accounting across restarts).
#[tokio::test]
async fn usage_rollup_elects_one_winner_per_interval() {
    let Some(fix) = Fix::start("ha-rollup").await else {
        return;
    };
    let registry = prometheus::Registry::new();
    let metrics = CoordinationMetrics::install_into(&registry).expect("install counters");
    let telemetry: Arc<dyn CoordinationTelemetry> = Arc::new(metrics.clone());
    let rollup = Arc::new(Rollup::new(fix.pool.clone()).with_telemetry(Arc::clone(&telemetry)));

    let ws = fix.add_workspace("rolled").await;
    let now = Utc::now();
    // Three pings, 60 s apart: 2 intervals of 60 000 ms (each under the
    // 90 s cap), the first ping vouching only via its successor's lag.
    fix.add_ping(ws, now - TimeDelta::minutes(3)).await;
    fix.add_ping(ws, now - TimeDelta::minutes(2)).await;
    fix.add_ping(ws, now - TimeDelta::minutes(1)).await;

    // A peer replica holds the section: this tick must skip cleanly.
    let held = coord::acquire(&fix.pool, LockSection::Rollup)
        .await
        .expect("acquire holder")
        .expect("rollup section is free");
    let outcome = rollup.rollup_once().await.expect("losing rollup tick");
    assert_eq!(outcome, RollupOutcome::Skipped);
    assert_eq!(
        metrics.counter_value("rollup", SingletonOutcome::Skipped),
        1
    );
    assert_eq!(metrics.counter_value("rollup", SingletonOutcome::Ran), 0);
    assert_eq!(fix.totals().await, (0, 0), "losers write nothing");
    held.rollback().await.expect("release holder");

    // With the section free, the next tick wins and rolls the window.
    let outcome = rollup.rollup_once().await.expect("winning rollup tick");
    let RollupOutcome::Ran { watermark, rows } = outcome else {
        panic!("the free section must elect this tick's winner");
    };
    assert!(
        (1..=2).contains(&rows),
        "one or two (workspace, day) rows: {rows}"
    );
    // Ping pairs can straddle UTC midnight, so assert on totals.
    assert_eq!(fix.totals().await, (120_000, 3));
    assert_eq!(
        fix.watermark_setting().await.as_deref(),
        Some(watermark.to_rfc3339().as_str()),
        "the watermark advances in the same commit as the aggregates"
    );
    assert_eq!(metrics.counter_value("rollup", SingletonOutcome::Ran), 1);
    assert_eq!(metrics.counter_value("rollup", SingletonOutcome::Error), 0);

    // A repeat tick moves the watermark forward but double-counts nothing.
    let outcome = rollup.rollup_once().await.expect("second winning tick");
    let RollupOutcome::Ran { rows, .. } = outcome else {
        panic!("second tick owns the section");
    };
    assert_eq!(rows, 0, "the window since the watermark has no pings");
    assert_eq!(
        fix.totals().await,
        (120_000, 3),
        "exactly-once: rolled pings are never re-rolled"
    );
    assert_eq!(metrics.counter_value("rollup", SingletonOutcome::Ran), 2);
    fix.finish().await;
}

/// Spec 21 section 2.6 `replica_failure` plus the section 3 ghost fix:
/// the reap is singleton-elected, closes the stale replica row exactly
/// once, disconnects agents still marked connected through it, leaves the
/// reaper's own row alone, and the recomputed placement rehomed the dead
/// replica's shard slots.
#[tokio::test]
async fn membership_reap_closes_stale_replicas_and_ghost_connections() {
    let Some(fix) = Fix::start("ha-membership").await else {
        return;
    };
    let registry = prometheus::Registry::new();
    let metrics = CoordinationMetrics::install_into(&registry).expect("install counters");
    let telemetry: Arc<dyn CoordinationTelemetry> = Arc::new(metrics.clone());

    let (replica_a, replica_b) = (Uuid::now_v7(), Uuid::now_v7());
    let a = NodeMembership::new(fix.pool.clone(), replica_a, "host-a", "0.0.0-test")
        .with_telemetry(Arc::clone(&telemetry));
    let b = NodeMembership::new(fix.pool.clone(), replica_b, "host-b", "0.0.0-test");
    a.register().await.expect("register a");
    b.register().await.expect("register b");
    a.heartbeat().await.expect("heartbeat a");

    assert_eq!(
        a.live_replica_ids().await.expect("live view"),
        vec![replica_a.min(replica_b), replica_a.max(replica_b)],
        "both fresh replicas are live, sorted by id"
    );

    // Loser path first: a peer holds the reap section, so this tick skips.
    let held = coord::acquire(&fix.pool, LockSection::MembershipReap)
        .await
        .expect("acquire holder")
        .expect("reap section is free");
    let report = a.reap_once().await.expect("losing reap tick");
    assert!(report.skipped);
    assert_eq!(
        metrics.counter_value("membership-reap", SingletonOutcome::Skipped),
        1
    );
    held.rollback().await.expect("release holder");

    // b goes silent: its heartbeat is older than the dead-after threshold.
    let ghost = fix.add_connected_agent(replica_b).await;
    sqlx::query("UPDATE nodes SET heartbeat_at = now() - interval '30 seconds' WHERE id = $1")
        .bind(replica_b)
        .execute(&fix.pool)
        .await
        .expect("age replica b");

    let report = a.reap_once().await.expect("winning reap tick");
    assert!(!report.skipped);
    assert_eq!(report.reaped, vec![replica_b]);
    assert_eq!(report.ghosts_disconnected, 1);

    let row =
        sqlx::query("SELECT stopped_at IS NOT NULL AS closed, status FROM nodes WHERE id = $1")
            .bind(replica_b)
            .fetch_one(&fix.pool)
            .await
            .expect("b row");
    let closed: bool = row.get("closed");
    let status: String = row.get("status");
    assert!(closed, "the stale row gains stopped_at");
    assert_eq!(status, "unhealthy");

    let agent_row = sqlx::query(
        "SELECT disconnected_at IS NOT NULL AS dropped, last_connected_replica_id
         FROM workspace_agents WHERE id = $1",
    )
    .bind(ghost)
    .fetch_one(&fix.pool)
    .await
    .expect("agent row");
    let dropped: bool = agent_row.get("dropped");
    let remembered: Option<Uuid> = agent_row.get("last_connected_replica_id");
    assert!(dropped, "no ghost connected rows survive the reap");
    assert_eq!(
        remembered,
        Some(replica_b),
        "the replica attribution stays for observability"
    );

    assert_eq!(
        a.live_replica_ids().await.expect("live view"),
        vec![replica_a]
    );
    assert_eq!(
        metrics.counter_value("membership-reap", SingletonOutcome::Ran),
        1
    );
    assert_eq!(metrics.stale_replicas_value(), 1);
    assert_eq!(metrics.ghosts_disconnected_value(), 1);

    // Shard rehome is recomputed, not negotiated: with b gone every owner
    // hashing to b's slot now resolves to the remaining replica.
    let previous = {
        let mut ids = [replica_a, replica_b];
        ids.sort();
        ids
    };
    assert_eq!(
        NodeMembership::departed(&previous, &[replica_a]),
        vec![replica_b]
    );
    let moved = (0..256u128)
        .map(Uuid::from_u128)
        .filter(|owner| NodeMembership::shard_owner(*owner, &previous) == Some(replica_b))
        .filter(|owner| NodeMembership::shard_owner(*owner, &[replica_a]) == Some(replica_a))
        .count();
    assert!(
        moved > 0,
        "the departed replica's slots rehome deterministically"
    );

    // Self-exclusion: even past its own dead-after, a replica never reaps
    // its own row; the heartbeat path is what keeps it alive.
    sqlx::query("UPDATE nodes SET heartbeat_at = now() - interval '30 seconds' WHERE id = $1")
        .bind(replica_a)
        .execute(&fix.pool)
        .await
        .expect("age replica a");
    let report = a.reap_once().await.expect("self reap");
    assert!(report.reaped.is_empty(), "a reaper never reaps itself");
    let own_closed: bool =
        sqlx::query_scalar("SELECT stopped_at IS NOT NULL FROM nodes WHERE id = $1")
            .bind(replica_a)
            .fetch_one(&fix.pool)
            .await
            .expect("a row");
    assert!(!own_closed);

    // A heartbeat revives a row the reap closed (long pause, live process).
    a.heartbeat().await.expect("revive heartbeat");
    let revived: bool = sqlx::query_scalar("SELECT stopped_at IS NULL FROM nodes WHERE id = $1")
        .bind(replica_a)
        .fetch_one(&fix.pool)
        .await
        .expect("a row after revival");
    assert!(
        revived,
        "a live replica that resumes heartbeating is revived"
    );
    fix.finish().await;
}

/// Spec 21 section 2.6's atomic-acquisition guarantee, pinned against the
/// production claim SQL (candidate `FOR UPDATE SKIP LOCKED` plus
/// claim `UPDATE ... RETURNING`): two daemons racing one queued job yield
/// exactly one owner. This is the same double-claim property the
/// mesh/relay lanes rely on for job fan-out.
#[tokio::test]
async fn concurrent_daemon_claims_assign_one_job_to_one_daemon() {
    let Some(fix) = Fix::start("ha-claim").await else {
        return;
    };
    let store = PgStore::new(fix.pool.clone()).await.expect("PgStore");

    let daemon_one = register_daemon(&store, fix.organization_id, "one").await;
    let daemon_two = register_daemon(&store, fix.organization_id, "two").await;
    let job_id = store
        .enqueue_job(import_job(fix.organization_id))
        .await
        .expect("enqueue job");

    let claim_one_req = claim(fix.organization_id, &daemon_one);
    let claim_two_req = claim(fix.organization_id, &daemon_two);
    let (claim_one, claim_two) = tokio::join!(
        store.claim_job(&claim_one_req),
        store.claim_job(&claim_two_req),
    );
    let claim_one = claim_one.expect("claim one");
    let claim_two = claim_two.expect("claim two");
    // `SKIP LOCKED` lets only one transaction see the candidate row: the
    // loser finds the queue empty rather than contending on the row lock.
    let winners = [claim_one, claim_two]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(
        winners.len(),
        1,
        "exactly one daemon claims {job_id}: {winners:?}"
    );
    assert_eq!(winners[0].job_id, job_id);

    // A second queued job is claimable afterwards: the atomicity is per
    // row, not a global serialization.
    let job_two = store
        .enqueue_job(import_job(fix.organization_id))
        .await
        .expect("enqueue job two");
    let claim = store
        .claim_job(&claim(fix.organization_id, &daemon_two))
        .await
        .expect("claim two")
        .expect("the second job is claimable");
    assert_eq!(claim.job_id, job_two);
    // The store's LISTEN task parks a pool connection; `Pool::close` waits
    // for every connection to return, so the store must drop first.
    drop(store);
    fix.finish().await;
}

async fn register_daemon(store: &PgStore, organization_id: Uuid, name: &str) -> String {
    store
        .register_daemon(&DaemonRegistration {
            organization_id: organization_id.to_string(),
            // `psk:` key ids are the static-token flavor: no api_keys rows
            // are consulted, so the fixture stays small.
            key_id: format!("psk:key-{name}"),
            name: name.to_owned(),
            provisioners: vec!["terraform".to_owned()],
            tags: Tags::default(),
            api_version: "1.0".to_owned(),
            build_version: "test".to_owned(),
        })
        .await
        .expect("register daemon")
        .id
}

fn import_job(organization_id: Uuid) -> NewJob {
    NewJob {
        organization_id: organization_id.to_string(),
        kind: JobKind::TemplateImport,
        initiator: Initiator::Human,
        initiator_id: Uuid::now_v7().to_string(),
        provisioner: "terraform".to_owned(),
        tags: Tags::default(),
        user_name: "alice".to_owned(),
        template_source_archive: b"template".to_vec(),
        payload: pb::TemplateImportJob {
            metadata: Some(pb::Metadata {
                template_id: "template".into(),
                template_version_id: "version".into(),
                ..Default::default()
            }),
            user_variable_values: Vec::new(),
        }
        .encode_to_vec(),
    }
}

fn claim(organization_id: Uuid, daemon_id: &str) -> Claim {
    Claim {
        organization_id: organization_id.to_string(),
        provisioners: vec!["terraform".to_owned()],
        tags: Tags::default(),
        daemon_id: daemon_id.to_owned(),
        lease_ttl: TimeDelta::seconds(90),
    }
}
