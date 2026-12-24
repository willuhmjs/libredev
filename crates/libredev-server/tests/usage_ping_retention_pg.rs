//! Real-PostgreSQL tests for the usage-ping retention lane: the opt-in
//! window, the durable-watermark deletion clamp (unrolled rows can never
//! die), the per-workspace predecessor exception, first-interval `lag()`
//! attribution across a purge, per-pass batch bounds, the HA election
//! (peer lock, rollback, re-run after release), and the purged-row /
//! watermark metrics.
//!
//! Run with: `cargo test -p libredev-server --test usage_ping_retention_pg`

#![allow(clippy::pedantic)]

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_db::coord::{LockSection, try_lock};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::scheduler::rollup::{Rollup, RollupOutcome, WATERMARK_SETTING_KEY};
use libredev_server::scheduler::usage_retention::{
    PURGE_SAFETY_MARGIN, UsagePingPurger, UsagePurgeOutcome, UsageRetentionMetrics, purge_expired_tx,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    /// The Postgres container; `FreshDb` carries only URLs, so dropping this
    /// would kill the database out from under the still-open pool.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP usage-ping-retention/{tag}: Postgres is unavailable");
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
        Some(Self {
            _pg: pg,
            fresh,
            pool,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }

    async fn workspace(&self, name: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        id
    }

    async fn ping(&self, workspace: Uuid, at: DateTime<Utc>) {
        sqlx::query("INSERT INTO workspace_usage_pings (workspace_id, pinged_at) VALUES ($1, $2)")
            .bind(workspace)
            .bind(at)
            .execute(&self.pool)
            .await
            .expect("seed ping");
    }

    async fn set_watermark(&self, at: Option<DateTime<Utc>>) {
        match at {
            Some(at) => {
                sqlx::query(
                    "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now()) \
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
                )
                .bind(WATERMARK_SETTING_KEY)
                .bind(at.to_rfc3339())
                .execute(&self.pool)
                .await
                .expect("set watermark");
            }
            None => {
                sqlx::query("DELETE FROM settings WHERE key = $1")
                    .bind(WATERMARK_SETTING_KEY)
                    .execute(&self.pool)
                    .await
                    .expect("clear watermark");
            }
        }
    }

    async fn ping_count(&self, workspace: Option<Uuid>) -> i64 {
        let sql = match workspace {
            Some(_) => "SELECT count(*) FROM workspace_usage_pings WHERE workspace_id = $1",
            None => "SELECT count(*) FROM workspace_usage_pings",
        };
        let mut query = sqlx::query_scalar::<_, i64>(sql);
        if let Some(workspace) = workspace {
            query = query.bind(workspace);
        }
        query.fetch_one(&self.pool).await.expect("count pings")
    }

    async fn ping_times(&self, workspace: Uuid) -> Vec<DateTime<Utc>> {
        sqlx::query_scalar::<_, DateTime<Utc>>(
            "SELECT pinged_at FROM workspace_usage_pings WHERE workspace_id = $1 \
             ORDER BY pinged_at",
        )
        .bind(workspace)
        .fetch_all(&self.pool)
        .await
        .expect("list pings")
    }

    async fn rollup_totals(&self, workspace: Uuid) -> (i64, i64) {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT COALESCE(sum(active_ms), 0)::bigint, COALESCE(sum(ping_count), 0)::bigint \
             FROM usage_rollups WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_one(&self.pool)
        .await
        .expect("rollup totals")
    }
}

/// A clock fixed to microsecond precision: `timestamptz` stores microseconds,
/// and exact-time assertions need inputs that survive the round trip.
fn fixed_now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).expect("now")
}

/// Opt-in contract: the default (zero) window never deletes, never locks,
/// and leaves the pool untouched.
#[tokio::test]
async fn disabled_window_purges_nothing() {
    let Some(fixture) = Fixture::start("usage_ret_disabled").await else {
        return;
    };
    let workspace = fixture.workspace("old").await;
    for minutes in 100..103 {
        fixture.ping(workspace, Utc::now() - ChronoDuration::minutes(minutes)).await;
    }
    fixture.set_watermark(Some(Utc::now())).await;

    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::ZERO);
    assert!(!purger.enabled());
    let outcome = purger.purge_once().await.expect("disabled pass");
    assert_eq!(outcome, UsagePurgeOutcome::Disabled);
    assert_eq!(fixture.ping_count(Some(workspace)).await, 3);
    fixture.finish().await;
}

/// The deletion bound is `min(watermark, now - window) - margin`: nothing at
/// or above the watermark dies (unrolled rows are preserved even when older
/// than the window would allow), rows inside the window edge survive, and
/// below the bound exactly one predecessor per workspace survives.
#[tokio::test]
async fn purge_clamps_to_watermark_window_and_preserves_predecessor() {
    let Some(fixture) = Fixture::start("usage_ret_bounds").await else {
        return;
    };
    let now = fixed_now();
    // A fresh watermark: the window edge (`now - 1h`) — not the watermark —
    // clamps the delete bound here.
    let watermark = now - ChronoDuration::minutes(30);
    fixture.set_watermark(Some(watermark)).await;

    // ws1: `dead` is the only deletion victim; `pred` is the newest row at
    // or below the cutoff (preserved `lag()` predecessor); `at_watermark`
    // sits exactly at the watermark (covered but inside the margin);
    // `unrolled` is above the watermark.
    let ws1 = fixture.workspace("ws1").await;
    let dead = watermark - ChronoDuration::minutes(90);
    let pred = watermark - ChronoDuration::minutes(60);
    let at_watermark = watermark;
    let unrolled = watermark + ChronoDuration::minutes(10);
    for at in [dead, pred, at_watermark, unrolled] {
        fixture.ping(ws1, at).await;
    }

    // ws2: one row below the bound (preserved, nothing older to delete) and
    // one below the watermark but inside the window edge: the window clamp
    // protects it even though the watermark covers it.
    let ws2 = fixture.workspace("ws2").await;
    let sole_old = watermark - ChronoDuration::minutes(80);
    let recent_rolled = now - ChronoDuration::minutes(50);
    for at in [sole_old, recent_rolled] {
        fixture.ping(ws2, at).await;
    }

    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600));
    let UsagePurgeOutcome::Ran(report) = purger.purge_once().await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.purged_rows, 1, "only ws1's second-oldest row dies");
    assert_eq!(report.watermark, Some(watermark));
    assert_eq!(
        fixture.ping_times(ws1).await,
        vec![pred, at_watermark, unrolled],
        "newest-below-bound survives; watermark and unrolled rows never die"
    );
    assert_eq!(
        fixture.ping_times(ws2).await,
        vec![sole_old, recent_rolled],
        "a lone old row is the preserved predecessor; window-edge rows survive"
    );

    // A second pass is a no-op: the preserved rows are exactly the survivors
    // the contract promises to keep.
    let UsagePurgeOutcome::Ran(second) = purger.purge_once().await.expect("purge 2") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(second.purged_rows, 0);
    fixture.finish().await;
}

/// A stale watermark never widens the deletion horizon past itself: rows
/// above the watermark survive even when far older than the window, and
/// they only become eligible after the watermark durably advances past them
/// (with a newer predecessor taking over the attribution role).
#[tokio::test]
async fn unrolled_rows_survive_until_the_watermark_advances() {
    let Some(fixture) = Fixture::start("usage_ret_watermark").await else {
        return;
    };
    let now = fixed_now();
    let stale_watermark = now - ChronoDuration::days(30);
    fixture.set_watermark(Some(stale_watermark)).await;
    let workspace = fixture.workspace("stalled").await;
    let oldest = now - ChronoDuration::days(32);
    let older = now - ChronoDuration::days(31);
    let unrolled = now - ChronoDuration::days(20); // older than any sane window
    for at in [oldest, older, unrolled] {
        fixture.ping(workspace, at).await;
    }

    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(86_400));
    let UsagePurgeOutcome::Ran(first) = purger.purge_once().await.expect("purge 1") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(first.purged_rows, 1, "only the oldest rolled row dies");
    assert_eq!(
        fixture.ping_times(workspace).await,
        vec![older, unrolled],
        "unrolled rows survive no matter their age"
    );

    // The rollup durably advances past `unrolled`; now it is covered history
    // and the next purge pass may collect it — with the predecessor rule
    // migrating the preserved row from `older` to `unrolled`.
    fixture
        .set_watermark(Some(now - ChronoDuration::days(19)))
        .await;
    let UsagePurgeOutcome::Ran(second) = purger.purge_once().await.expect("purge 2") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(second.purged_rows, 1);
    assert_eq!(
        fixture.ping_times(workspace).await,
        vec![unrolled],
        "the newest covered row becomes the preserved predecessor"
    );
    fixture.finish().await;
}

/// With no watermark at all there is no durable coverage: nothing is ever
/// deleted, no matter how old the rows or how small the window.
#[tokio::test]
async fn no_watermark_deletes_nothing() {
    let Some(fixture) = Fixture::start("usage_ret_nowm").await else {
        return;
    };
    let workspace = fixture.workspace("never-rolled").await;
    for days in 90..95 {
        fixture
            .ping(workspace, Utc::now() - ChronoDuration::days(days))
            .await;
    }
    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600));
    let UsagePurgeOutcome::Ran(report) = purger.purge_once().await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.purged_rows, 0);
    assert_eq!(report.watermark, None);
    assert_eq!(fixture.ping_count(Some(workspace)).await, 5);
    fixture.finish().await;
}

/// The core correctness promise: after a purge, the first interval of the
/// next window is attributed from the same predecessor full history would
/// have named. The preserved row keeps `active_ms` at the capped full-history
/// value instead of undercounting to zero.
#[tokio::test]
async fn first_interval_after_purge_matches_full_history() {
    let Some(fixture) = Fixture::start("usage_ret_lag").await else {
        return;
    };
    let now = fixed_now();
    let workspace = fixture.workspace("lag").await;
    let watermark = now - ChronoDuration::hours(3);
    // Two rows deep below the cutoff (they die), one row below the cutoff
    // but newest-below-bound (preserved as the attribution predecessor),
    // and one unrolled ping at the live edge.
    let r1 = now - ChronoDuration::hours(7);
    let r2 = now - ChronoDuration::hours(6);
    let r3 = now - ChronoDuration::minutes(200); // rolled, below the cutoff
    let t2 = now - ChronoDuration::seconds(60);
    for at in [r1, r2, r3] {
        fixture.ping(workspace, at).await;
    }
    fixture.set_watermark(Some(watermark)).await;

    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600));
    let UsagePurgeOutcome::Ran(report) = purger.purge_once().await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.purged_rows, 2, "rows below the preserved predecessor die");
    assert_eq!(
        fixture.ping_times(workspace).await,
        vec![r3, t2],
        "the true predecessor of `t2` is exactly the surviving row"
    );

    // Fold forward to the live edge (catch-up is paced at one hour per
    // tick): `t2` is the window's first (and only) row.
    let rollup = Rollup::new(fixture.pool.clone());
    for _ in 0..4 {
        assert!(matches!(
            rollup.rollup_once().await.expect("rollup"),
            RollupOutcome::Ran { .. }
        ));
    }
    // Full history would attribute `t2` from `r3` (a ~3 h gap) capped at the
    // 90 s ping cap. Had the purge also removed `r3`, the predecessor probe
    // would miss and the first interval would contribute 0 ms.
    let (active_ms, ping_count) = fixture.rollup_totals(workspace).await;
    assert_eq!(ping_count, 1, "only the unrolled ping folds after the watermark");
    assert_eq!(
        active_ms, 90_000,
        "the first interval after a purge equals its capped full-history interval"
    );
    fixture.finish().await;
}

/// Each pass deletes at most `batch_limit` rows and the sweep converges
/// over ticks; the final survivor count is the contract's floor (one
/// preserved row per workspace with old rows).
#[tokio::test]
async fn batch_bounds_converge_over_ticks() {
    let Some(fixture) = Fixture::start("usage_ret_batch").await else {
        return;
    };
    let now = fixed_now();
    let watermark = now - ChronoDuration::hours(3);
    fixture.set_watermark(Some(watermark)).await;
    let workspace = fixture.workspace("backlog").await;
    let cutoff = watermark - chrono::Duration::from_std(PURGE_SAFETY_MARGIN).expect("margin");
    for minutes in 1..=10i64 {
        let at = cutoff - ChronoDuration::minutes(minutes * 7);
        fixture.ping(workspace, at).await;
    }
    // One row above the bound: never in any batch.
    fixture.ping(workspace, watermark).await;

    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600))
        .with_batch_limit(4);
    // Ten rows sit under the bound; nine are deletable, the newest one is
    // the preserved predecessor the contract keeps forever (until a newer
    // covered row replaces it).
    let deletable = 9i64;
    let mut purged_total = 0i64;
    let mut passes = Vec::new();
    loop {
        let UsagePurgeOutcome::Ran(report) = purger.purge_once().await.expect("purge") else {
            panic!("single-replica purge must run");
        };
        assert!(report.purged_rows <= 4, "batch bound");
        passes.push(report.purged_rows);
        purged_total += report.purged_rows as i64;
        assert_eq!(fixture.ping_count(Some(workspace)).await, 11 - purged_total);
        if report.purged_rows == 0 {
            break;
        }
    }
    assert_eq!(purged_total, deletable, "the backlog converges to the preserved row");
    assert_eq!(passes, vec![4, 4, 1, 0]);
    assert_eq!(
        fixture.ping_count(Some(workspace)).await,
        2,
        "one preserved predecessor plus the never-eligible row above the bound"
    );
    fixture.finish().await;
}

/// HA contract: a peer holding the section lock makes this replica skip
/// cleanly; an uncommitted pass vanishes on rollback; the next tick after
/// the peer commits converges normally.
#[tokio::test]
async fn ha_peer_lock_rollback_and_rerun() {
    let Some(fixture) = Fixture::start("usage_ret_ha").await else {
        return;
    };
    let now = Utc::now();
    let watermark = now - ChronoDuration::hours(6);
    fixture.set_watermark(Some(watermark)).await;
    let workspace = fixture.workspace("ha").await;
    for minutes in 400..412 {
        fixture.ping(workspace, now - ChronoDuration::minutes(minutes)).await;
    }
    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600));

    // A peer replica wins the section: this tick skips with `Locked` and
    // deletes nothing.
    let mut peer = fixture.pool.begin().await.expect("peer tx");
    let won = try_lock(&mut peer, LockSection::UsagePingRetention)
        .await
        .expect("peer lock");
    assert!(won, "the peer wins the fresh section");
    assert_eq!(
        purger.purge_once().await.expect("locked pass"),
        UsagePurgeOutcome::Locked
    );
    assert_eq!(fixture.ping_count(Some(workspace)).await, 12);
    peer.rollback().await.expect("release peer lock");

    // A pass that rolls back deletes nothing durably (crash/rollback path):
    // the same statement inside an aborted transaction leaves history whole.
    let cutoff = watermark - chrono::Duration::from_std(PURGE_SAFETY_MARGIN).expect("margin");
    let mut tx = fixture.pool.begin().await.expect("rollback tx");
    let purged = purge_expired_tx(&mut tx, cutoff, 100)
        .await
        .expect("purge inside tx");
    assert_eq!(purged, 11, "11 of 12 are below the bound (one preserved)");
    tx.rollback().await.expect("rollback");
    assert_eq!(
        fixture.ping_count(Some(workspace)).await,
        12,
        "an uncommitted purge leaves every row in place"
    );

    // Restart-equivalent: the next tick after the lock is free runs and
    // makes durable progress — the full backlog minus the preserved row.
    let UsagePurgeOutcome::Ran(report) = purger.purge_once().await.expect("post-release") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.purged_rows, 11);
    assert_eq!(fixture.ping_count(Some(workspace)).await, 1);
    fixture.finish().await;
}

/// Metrics: purged-row counter and watermark gauge move only on committed
/// passes; an errored pass rolls back and counts nothing.
#[tokio::test]
async fn metrics_track_purged_rows_and_watermark() {
    let Some(fixture) = Fixture::start("usage_ret_metrics").await else {
        return;
    };
    let now = Utc::now();
    let watermark = now - ChronoDuration::hours(3);
    fixture.set_watermark(Some(watermark)).await;
    let workspace = fixture.workspace("metered").await;
    for minutes in 250..254 {
        fixture.ping(workspace, now - ChronoDuration::minutes(minutes)).await;
    }

    let registry = prometheus::Registry::new();
    let metrics = UsageRetentionMetrics::install_into(&registry).expect("install metrics");
    let purger = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600))
        .with_metrics(metrics.clone());

    // An out-of-range batch bound fails inside the guarded transaction:
    // nothing deletes, nothing counts.
    let broken = UsagePingPurger::new(fixture.pool.clone(), Duration::from_secs(3_600))
        .with_batch_limit(0);
    broken.purge_once().await.expect_err("zero batch must fail");
    assert_eq!(metrics.purged_rows_value(), 0);
    assert_eq!(fixture.ping_count(Some(workspace)).await, 4);

    let UsagePurgeOutcome::Ran(report) = purger.purge_once().await.expect("purge") else {
        panic!("single-replica purge must run");
    };
    assert_eq!(report.purged_rows, 3);
    assert_eq!(
        metrics.purged_rows_value(),
        report.purged_rows,
        "the counter tracks exactly the committed deletes"
    );
    assert_eq!(metrics.watermark_value(), watermark.timestamp());
    fixture.finish().await;
}

/// Config lane: both windows default to disabled (safe projection), each is
/// its own opt-in, and enabled windows must clear their safety floors.
#[tokio::test]
async fn retention_windows_are_opt_in_with_safe_floors() {
    let flags = libredev_config::flag_names();
    assert!(flags.contains(&"usage-pings-retention"));
    assert!(flags.contains(&"agent-logs-retention"));
    let envs = libredev_config::supported_env_var_names();
    assert!(envs.contains(&"LIBREDEV_USAGE_PINGS_RETENTION"));
    assert!(envs.contains(&"LIBREDEV_AGENT_LOGS_RETENTION"));

    let defaults = libredev_config::ServerConfig::default();
    assert_eq!(defaults.retention.usage_pings, Duration::ZERO);
    assert_eq!(defaults.retention.agent_logs, Duration::ZERO);
    assert!(!defaults.retention.usage_pings_enabled());
    assert!(!defaults.retention.agent_logs_enabled());
    let problems = validation_problems(&defaults);
    assert!(
        !problems.iter().any(|p| p.contains("usage_pings"))
            && !problems.iter().any(|p| p.contains("agent_logs")),
        "disabled windows never validate as problems: {problems:?}"
    );

    // Below the one-hour floor the purge could outrun a rollup catch-up
    // step: refused. Exactly the floor validates.
    let mut config = libredev_config::ServerConfig::default();
    config.retention.usage_pings = Duration::from_secs(3_599);
    assert!(config.retention.usage_pings_enabled());
    assert!(
        validation_problems(&config)
            .iter()
            .any(|p| p.contains("retention.usage_pings")),
        "a sub-floor usage-ping window must be refused"
    );
    config.retention.usage_pings = Duration::from_secs(3_600);
    assert!(
        !validation_problems(&config)
            .iter()
            .any(|p| p.contains("retention.usage_pings"))
    );

    // The agent-log floor is one day: same opt-in/refuse/accept shape, and
    // the two windows validate independently of each other.
    config.retention.agent_logs = Duration::from_secs(86_399);
    assert!(
        validation_problems(&config)
            .iter()
            .any(|p| p.contains("retention.agent_logs"))
    );
    config.retention.agent_logs = Duration::from_secs(86_400);
    assert!(
        !validation_problems(&config)
            .iter()
            .any(|p| p.contains("retention.agent_logs")),
        "exactly the floor validates"
    );
}

fn validation_problems(config: &libredev_config::ServerConfig) -> Vec<String> {
    match config.validate() {
        Ok(()) => Vec::new(),
        Err(libredev_config::ConfigError::Validation { problems }) => problems,
        Err(other) => panic!("unexpected config error: {other}"),
    }
}
