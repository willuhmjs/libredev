//! Real-PostgreSQL tests for the historical agent-log retention lane: the
//! opt-in window, latest-build preservation through the
//! agent → resource → job → build chain, disconnected/never-connected
//! liveness clocks, live-agent immunity, unresolvable-chain immunity,
//! per-pass batch bounds (row and agent), the HA election (peer lock,
//! rollback, re-run after release), overflow-signal independence, and the
//! purge metrics.
//!
//! Run with: `cargo test -p libredev-server --test agent_log_retention_pg`

#![allow(clippy::pedantic)]

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_db::coord::{LockSection, try_lock};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::log_retention::{
    AgentLogPurger, AgentLogPurgeOutcome, AgentLogRetentionMetrics, purge_expired_tx,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// A clock fixed to microsecond precision for deterministic sweeps.
fn fixed_now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).expect("now")
}

const WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

struct Fixture {
    /// The Postgres container; `FreshDb` carries only URLs, so dropping this
    /// would kill the database out from under the still-open pool.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    organization: Uuid,
    owner: Uuid,
    template: Uuid,
    version: Uuid,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP agent-log-retention/{tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let organization = Uuid::now_v7();
        let owner = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name, display_name, is_default) \
             VALUES ($1, 'alpha', 'Alpha', TRUE)",
        )
        .bind(organization)
        .execute(&pool)
        .await
        .expect("seed organization");
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')")
            .bind(owner)
            .execute(&pool)
            .await
            .expect("seed user");
        let template: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, display_name, description, icon, \
             provisioner, created_by) \
             VALUES ($1, 'docker', 'Docker', '', '', 'terraform'::provisioner_type, $2) \
             RETURNING id",
        )
        .bind(organization)
        .bind(owner)
        .fetch_one(&pool)
        .await
        .expect("seed template");
        let version_job: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, \
             '{}'::jsonb) RETURNING id",
        )
        .bind(organization)
        .bind(owner)
        .fetch_one(&pool)
        .await
        .expect("seed version import job");
        let version: Uuid = sqlx::query_scalar(
            "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
             created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
        )
        .bind(template)
        .bind(organization)
        .bind(owner)
        .bind(version_job)
        .fetch_one(&pool)
        .await
        .expect("seed version");
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            organization,
            owner,
            template,
            version,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }

    async fn workspace(&self, name: &str) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(self.organization)
        .bind(self.owner)
        .bind(self.template)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("seed workspace")
    }

    /// Seed build `number` of `workspace`; returns the provisioning job id
    /// that resources (and therefore agents) hang off.
    async fn build(&self, workspace: Uuid, number: i32) -> Uuid {
        let job: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
             RETURNING id",
        )
        .bind(self.organization)
        .bind(self.owner)
        .fetch_one(&self.pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
             transition, initiator_id, job_id) VALUES ($1, $2, $3, 'start', $4, $5)",
        )
        .bind(workspace)
        .bind(self.version)
        .bind(number)
        .bind(self.owner)
        .bind(job)
        .execute(&self.pool)
        .await
        .expect("seed build");
        job
    }

    /// Seed an agent on the resource built by `job`.
    async fn agent(&self, job: Uuid, name: &str) -> Uuid {
        let resource: Uuid = sqlx::query_scalar(
            "INSERT INTO workspace_resources (job_id, transition, type, name) \
             VALUES ($1, 'start', 'docker_container', $2) RETURNING id",
        )
        .bind(job)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("seed resource");
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, \
             operating_system, directory, version) \
             VALUES ($1, $2, '\\x00'::bytea, 'amd64', 'linux', '/home/dev', 'v1.0.0') \
             RETURNING id",
        )
        .bind(resource)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("seed agent")
    }

    /// Backdate creation (the never-connected liveness clock).
    async fn set_created_at(&self, agent: Uuid, at: DateTime<Utc>) {
        sqlx::query("UPDATE workspace_agents SET created_at = $2 WHERE id = $1")
            .bind(agent)
            .bind(at)
            .execute(&self.pool)
            .await
            .expect("backdate agent");
    }

    /// Record a connected-then-disconnected history (the connected liveness
    /// clock). `disconnected_at = None` models an agent connected *now*.
    async fn set_liveness(&self, agent: Uuid, connected_at: DateTime<Utc>, disconnected_at: Option<DateTime<Utc>>) {
        sqlx::query(
            "UPDATE workspace_agents \
                SET first_connected_at = $2, last_connected_at = $2, disconnected_at = $3 \
              WHERE id = $1",
        )
        .bind(agent)
        .bind(connected_at)
        .bind(disconnected_at)
        .execute(&self.pool)
        .await
        .expect("set liveness");
    }

    async fn log(&self, agent: Uuid, at: DateTime<Utc>, output: &str) {
        sqlx::query(
            "INSERT INTO workspace_agent_logs (agent_id, created_at, level, output) \
             VALUES ($1, $2, 'info', $3)",
        )
        .bind(agent)
        .bind(at)
        .bind(output)
        .execute(&self.pool)
        .await
        .expect("seed log row");
    }

    async fn log_count(&self, agent: Uuid) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM workspace_agent_logs WHERE agent_id = $1")
            .bind(agent)
            .fetch_one(&self.pool)
            .await
            .expect("count logs")
    }

    async fn log_bytes(&self, agent: Uuid) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT COALESCE(sum(octet_length(output)), 0)::bigint FROM workspace_agent_logs \
             WHERE agent_id = $1",
        )
        .bind(agent)
        .fetch_one(&self.pool)
        .await
        .expect("log bytes")
    }
}

/// Opt-in contract: the zero window deletes nothing even for perfectly
/// purge-shaped history, proving the existing overflow flag (which never
/// deletes) stays the only byte-driven signal until retention is opted in.
#[tokio::test]
async fn disabled_window_purges_nothing() {
    let Some(fixture) = Fixture::start("agent_ret_disabled").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let latest_job = fixture.build(workspace, 2).await;
    let stale = fixture.agent(old_job, "stale").await;
    let _live = fixture.agent(latest_job, "live").await;
    fixture
        .set_liveness(stale, now - ChronoDuration::days(10), Some(now - ChronoDuration::days(9)))
        .await;
    for days in 5..8 {
        fixture.log(stale, now - ChronoDuration::days(days), "old line").await;
    }

    let purger = AgentLogPurger::new(fixture.pool.clone(), Duration::ZERO);
    assert!(!purger.enabled());
    assert_eq!(
        purger.purge_once().await.expect("disabled pass"),
        AgentLogPurgeOutcome::Disabled
    );
    assert_eq!(fixture.log_count(stale).await, 3);
    fixture.finish().await;
}

/// Latest-build preservation through the agent → resource → job → build
/// chain: a disconnected agent on a superseded build loses its aged rows,
/// while the workspace's latest-build agent keeps everything — even rows
/// older than the purged agent's, and even while other rules would allow
/// deletion. A *connected* agent on the old build is never a candidate.
#[tokio::test]
async fn latest_build_and_live_agents_survive_superseded_purge() {
    let Some(fixture) = Fixture::start("agent_ret_latest").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let latest_job = fixture.build(workspace, 2).await;

    let superseded = fixture.agent(old_job, "superseded").await;
    fixture
        .set_liveness(
            superseded,
            now - ChronoDuration::days(10),
            Some(now - ChronoDuration::days(9)),
        )
        .await;
    fixture.log(superseded, now - ChronoDuration::days(9), "superseded boot").await;
    fixture.log(superseded, now - ChronoDuration::days(2), "superseded tail").await;

    let live_on_latest = fixture.agent(latest_job, "live").await;
    fixture
        .set_liveness(live_on_latest, now - ChronoDuration::days(9), None)
        .await;
    fixture.log(live_on_latest, now - ChronoDuration::days(9), "latest-build material").await;

    // Connected (never disconnected) on the SUPERSEDED build: both the
    // liveness rule and its own age protect it.
    let connected_on_old = fixture.agent(old_job, "still-running").await;
    fixture
        .set_liveness(connected_on_old, now - ChronoDuration::days(12), None)
        .await;
    fixture.log(connected_on_old, now - ChronoDuration::days(11), "still streaming").await;

    let purger = AgentLogPurger::new(fixture.pool.clone(), WINDOW);
    let AgentLogPurgeOutcome::Ran(report) = purger
        .purge_once_at(now)
        .await
        .expect("purge")
    else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.rows_purged, 2);
    assert_eq!(report.agents_scanned, 1, "only the aged superseded agent is a candidate");
    assert_eq!(fixture.log_count(superseded).await, 0);
    assert_eq!(
        fixture.log_count(live_on_latest).await,
        1,
        "every log row belonging to the workspace's latest build survives"
    );
    assert_eq!(
        fixture.log_count(connected_on_old).await,
        1,
        "a connected agent is never a fleet-cleanup candidate"
    );
    fixture.finish().await;
}

/// Never-connected agents age from `created_at`: an old never-connected
/// agent on a superseded build drains, a recent one does not, and the
/// latest-build rule protects even an ancient never-connected agent.
#[tokio::test]
async fn never_connected_agents_age_from_created_at() {
    let Some(fixture) = Fixture::start("agent_ret_never").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let latest_job = fixture.build(workspace, 2).await;

    let ancient_unconnected = fixture.agent(old_job, "failed-build").await;
    fixture
        .set_created_at(ancient_unconnected, now - ChronoDuration::days(5))
        .await;
    // Server-written rows (devcontainer-child shape) before any connection.
    fixture.log(ancient_unconnected, now - ChronoDuration::days(5), "provision failed").await;

    let recent_unconnected = fixture.agent(old_job, "fresh-retry").await;
    fixture
        .set_created_at(recent_unconnected, now - ChronoDuration::hours(2))
        .await;
    fixture.log(recent_unconnected, now - ChronoDuration::hours(2), "still provisioning").await;

    let ancient_on_latest = fixture.agent(latest_job, "current").await;
    fixture
        .set_created_at(ancient_on_latest, now - ChronoDuration::days(5))
        .await;
    fixture.log(ancient_on_latest, now - ChronoDuration::days(5), "current build boot").await;

    let purger = AgentLogPurger::new(fixture.pool.clone(), WINDOW);
    let AgentLogPurgeOutcome::Ran(report) = purger.purge_once_at(now).await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.rows_purged, 1);
    assert_eq!(report.agents_scanned, 1);
    assert_eq!(fixture.log_count(ancient_unconnected).await, 0);
    assert_eq!(
        fixture.log_count(recent_unconnected).await,
        1,
        "recent creation is inside the window"
    );
    assert_eq!(
        fixture.log_count(ancient_on_latest).await,
        1,
        "the latest build is preserved regardless of creation age"
    );
    fixture.finish().await;
}

/// An agent whose resource/build chain does not resolve cannot be proven
/// non-latest for any workspace, so it is never a candidate.
#[tokio::test]
async fn unresolvable_chains_are_preserved() {
    let Some(fixture) = Fixture::start("agent_ret_chain").await else {
        return;
    };
    let now = fixed_now();
    // A resource whose job has no workspace_build row at all.
    let orphan_job: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
         input) VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
         RETURNING id",
    )
    .bind(fixture.organization)
    .bind(fixture.owner)
    .fetch_one(&fixture.pool)
    .await
    .expect("seed orphan job");
    let orphan = fixture.agent(orphan_job, "orphan").await;
    fixture
        .set_liveness(orphan, now - ChronoDuration::days(30), Some(now - ChronoDuration::days(20)))
        .await;
    fixture.log(orphan, now - ChronoDuration::days(25), "no build row").await;

    let purger = AgentLogPurger::new(fixture.pool.clone(), WINDOW);
    let AgentLogPurgeOutcome::Ran(report) = purger.purge_once_at(now).await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.rows_purged, 0);
    assert_eq!(report.agents_scanned, 0);
    assert_eq!(fixture.log_count(orphan).await, 1);
    fixture.finish().await;
}

/// Both batch bounds are hard per-pass caps and the sweep converges over
/// ticks: rows die oldest-first up to `row_batch` per pass; the candidate
/// scan visits at most `agent_batch` agents per pass.
#[tokio::test]
async fn batch_bounds_converge_over_ticks() {
    let Some(fixture) = Fixture::start("agent_ret_batch").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let _latest = fixture.build(workspace, 2).await;

    let first = fixture.agent(old_job, "first").await;
    fixture
        .set_liveness(first, now - ChronoDuration::days(10), Some(now - ChronoDuration::days(9)))
        .await;
    for minutes in 0..13i64 {
        fixture
            .log(first, now - ChronoDuration::days(9) + ChronoDuration::minutes(minutes), "x")
            .await;
    }

    // Row bound: 13 aged rows drain 5 at a time; the latest build shields
    // the workspace, so only this agent is eligible.
    let row_bounded = AgentLogPurger::new(fixture.pool.clone(), WINDOW).with_row_batch(5);
    let mut passes = Vec::new();
    loop {
        let AgentLogPurgeOutcome::Ran(report) = row_bounded.purge_once_at(now).await.expect("purge")
        else {
            panic!("single-replica purge must run");
        };
        assert!(report.rows_purged <= 5, "row batch bound");
        passes.push(report.rows_purged);
        if report.rows_purged == 0 {
            break;
        }
    }
    assert_eq!(passes, vec![5, 5, 3, 0]);
    assert_eq!(fixture.log_count(first).await, 0);

    // Agent bound: two fresh candidates, one visited per pass.
    let second = fixture.agent(old_job, "second").await;
    let third = fixture.agent(old_job, "third").await;
    for agent in [second, third] {
        fixture
            .set_liveness(agent, now - ChronoDuration::days(10), Some(now - ChronoDuration::days(9)))
            .await;
        fixture.log(agent, now - ChronoDuration::days(9), "y").await;
        fixture.log(agent, now - ChronoDuration::days(8), "z").await;
    }
    let agent_bounded = AgentLogPurger::new(fixture.pool.clone(), WINDOW)
        .with_agent_batch(1)
        .with_row_batch(10);
    let mut scanned = Vec::new();
    loop {
        let AgentLogPurgeOutcome::Ran(report) = agent_bounded.purge_once_at(now).await.expect("purge")
        else {
            panic!("single-replica purge must run");
        };
        assert!(report.agents_scanned <= 1, "agent batch bound");
        scanned.push(report.agents_scanned);
        if report.rows_purged == 0 {
            break;
        }
    }
    assert_eq!(fixture.log_count(second).await, 0);
    assert_eq!(fixture.log_count(third).await, 0);
    assert_eq!(scanned.iter().sum::<u64>(), 2, "each candidate visited exactly once");
    fixture.finish().await;
}

/// HA contract: a peer holding the section lock makes this replica skip
/// cleanly without deleting; an aborted pass deletes nothing durably; the
/// next tick after release converges.
#[tokio::test]
async fn ha_peer_lock_rollback_and_rerun() {
    let Some(fixture) = Fixture::start("agent_ret_ha").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let latest_job = fixture.build(workspace, 2).await;
    let stale = fixture.agent(old_job, "stale").await;
    let live = fixture.agent(latest_job, "live").await;
    fixture
        .set_liveness(stale, now - ChronoDuration::days(10), Some(now - ChronoDuration::days(9)))
        .await;
    fixture
        .set_liveness(live, now - ChronoDuration::days(9), None)
        .await;
    for day in 8..10 {
        fixture.log(stale, now - ChronoDuration::days(day), "old").await;
        fixture.log(live, now - ChronoDuration::days(day), "keep").await;
    }
    let purger = AgentLogPurger::new(fixture.pool.clone(), WINDOW);

    let cutoff = now - ChronoDuration::days(1);
    let mut peer = fixture.pool.begin().await.expect("peer tx");
    let won = try_lock(&mut peer, LockSection::AgentLogRetention)
        .await
        .expect("peer lock");
    assert!(won, "the peer wins the fresh section");
    assert_eq!(
        purger.purge_once_at(now).await.expect("locked pass"),
        AgentLogPurgeOutcome::Locked
    );
    assert_eq!(fixture.log_count(stale).await, 2, "the loser deletes nothing");
    peer.rollback().await.expect("release peer lock");

    // Rollback path: the same stages inside an aborted transaction leave
    // every row in place.
    let mut tx = fixture.pool.begin().await.expect("rollback tx");
    let report = purge_expired_tx(&mut tx, cutoff, 50, 1_000)
        .await
        .expect("purge inside tx");
    assert_eq!(report.rows_purged, 2);
    tx.rollback().await.expect("rollback");
    assert_eq!(fixture.log_count(stale).await, 2);
    assert_eq!(fixture.log_count(live).await, 2);

    // Restart-equivalent: the next tick after the lock frees runs.
    let AgentLogPurgeOutcome::Ran(ran) = purger.purge_once_at(now).await.expect("post-release")
    else {
        panic!("single-replica purge must run");
    };
    assert_eq!(ran.rows_purged, 2);
    assert_eq!(fixture.log_count(stale).await, 0);
    assert_eq!(fixture.log_count(live).await, 2);
    fixture.finish().await;
}

/// Overflow-signal independence in both directions: fleet cleanup never
/// consults byte totals (a tiny old row on a superseded build dies even
/// though the agent is nowhere near the overflow cap), and it never removes
/// latest-build logs because they are large (a multi-megabyte latest-build
/// row far past the overflow cap survives a full purge pass). The append
/// path's per-agent SUM keeps answering `logs_overflowed` from live storage
/// regardless of retention state.
#[tokio::test]
async fn overflow_signal_is_independent_of_fleet_cleanup() {
    let Some(fixture) = Fixture::start("agent_ret_overflow").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let latest_job = fixture.build(workspace, 2).await;

    let tiny = fixture.agent(old_job, "tiny").await;
    fixture
        .set_liveness(tiny, now - ChronoDuration::days(10), Some(now - ChronoDuration::days(9)))
        .await;
    fixture.log(tiny, now - ChronoDuration::days(9), "small").await; // nowhere near overflow

    let huge = fixture.agent(latest_job, "huge").await;
    fixture
        .set_liveness(huge, now - ChronoDuration::days(9), None)
        .await;
    let giant_output = "x".repeat(
        usize::try_from(libredev_server::agents::DEFAULT_MAX_AGENT_LOG_BYTES + 500_000)
            .expect("size"),
    );
    fixture.log(huge, now - ChronoDuration::days(9), &giant_output).await;

    // Retention on: bytes play no part — the tiny row dies, the giant row
    // stays because its build is the workspace's latest, not because of size.
    let purger = AgentLogPurger::new(fixture.pool.clone(), WINDOW);
    let AgentLogPurgeOutcome::Ran(report) = purger.purge_once_at(now).await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.rows_purged, 1);
    assert_eq!(fixture.log_count(tiny).await, 0);
    assert_eq!(fixture.log_bytes(huge).await, giant_output.len() as i64);

    // The overflow basis stays the live per-agent SUM: `tiny`'s total
    // honestly follows the committed cleanup, and the threshold constant is
    // a separate setting the sweep never reads.
    assert_eq!(fixture.log_bytes(tiny).await, 0);
    assert_eq!(libredev_server::agents::DEFAULT_MAX_AGENT_LOG_BYTES, 1_000_000);
    fixture.finish().await;
}

/// Metrics: purged rows, scanned candidates, and the cutoff gauge move only
/// on committed passes; an errored pass rolls back and counts nothing.
#[tokio::test]
async fn metrics_record_rows_agents_and_cutoff() {
    let Some(fixture) = Fixture::start("agent_ret_metrics").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("dev").await;
    let old_job = fixture.build(workspace, 1).await;
    let _latest = fixture.build(workspace, 2).await;
    let stale = fixture.agent(old_job, "stale").await;
    fixture
        .set_liveness(stale, now - ChronoDuration::days(10), Some(now - ChronoDuration::days(9)))
        .await;
    for day in 6..8 {
        fixture.log(stale, now - ChronoDuration::days(day), "line").await;
    }

    let registry = prometheus::Registry::new();
    let metrics = AgentLogRetentionMetrics::install_into(&registry).expect("install metrics");

    // A zero row batch fails inside the guarded transaction: the candidate
    // scan may run, but nothing deletes and nothing counts.
    let broken = AgentLogPurger::new(fixture.pool.clone(), WINDOW).with_row_batch(0);
    broken.purge_once_at(now).await.expect_err("zero row batch must fail");
    assert_eq!(metrics.rows_purged_value(), 0);
    assert_eq!(fixture.log_count(stale).await, 2);

    let purger = AgentLogPurger::new(fixture.pool.clone(), WINDOW).with_metrics(metrics.clone());
    let AgentLogPurgeOutcome::Ran(report) = purger.purge_once_at(now).await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.rows_purged, 2);
    assert_eq!(metrics.rows_purged_value(), 2);
    assert_eq!(metrics.agents_scanned_value(), 1);
    assert_eq!(metrics.cutoff_value(), (now - ChronoDuration::days(1)).timestamp());
    fixture.finish().await;
}
