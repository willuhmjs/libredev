//! Real-PostgreSQL tests for the agent-firewall decision-trail retention
//! lane: decision-window expiry, the childless-session stage, the
//! decisions-before-sessions ordering contract (decisions are never orphaned
//! at any commit point, and a session only dies once its whole trail is
//! gone), strict cutoff boundaries, per-stage batch bounds, the disabled
//! window, the HA election (peer lock, crash restart, rollback), and
//! redaction of the sweep's projection surface.
//!
//! Run with: `cargo test -p libredev-server --test firewall_retention_pg`

#![allow(clippy::pedantic)]

use std::sync::atomic::AtomicI64;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_db::coord::{self, LockSection};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::firewall::retention::{
    FirewallPurgeOutcome, FirewallPurger, FirewallRetention, purge_expired_tx,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// Destination text that must never surface in purge projections.
const DESTINATION_CANARY: &str = "firewall-destination-S3CRET.example";

const WINDOW_DAYS: u32 = 30;

/// Per-test-process source of unique `client_sequence_number` values.
static CLIENT_SEQ: AtomicI64 = AtomicI64::new(1);

struct TestCtx {
    /// The Postgres container; `FreshDb` carries only URLs, so dropping this
    /// would kill the database out from under the still-open pool.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    organization: Uuid,
}

impl TestCtx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP firewall-retention/{tag}: Postgres is unavailable");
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
            organization: Uuid::new_v4(),
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }

    /// Insert one session row arriving (`started_at`/`created_at`) at `at`.
    async fn session(&self, started_at: DateTime<Utc>) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO agent_network_sessions
                 (id, agent_id, workspace_id, organization_id, owner_id,
                  confined_process_name, last_sequence_number, started_at, created_at)
             VALUES ($1, $2, $3, $4, $5, 'app', 0, $6, $6)",
        )
        .bind(id)
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(self.organization)
        .bind(Uuid::now_v7())
        .bind(started_at)
        .execute(&self.pool)
        .await
        .expect("insert session");
        id
    }

    /// Insert one decision arriving (`created_at`) at `arrived_at`.
    /// `client_sequence_number` is drawn from a global counter so multiple
    /// decisions per session never collide with the replay-dedupe index.
    async fn decision(&self, session: Uuid, arrived_at: DateTime<Utc>) -> i64 {
        let client_seq = CLIENT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO agent_network_decisions
                 (session_id, agent_id, workspace_id, organization_id, owner_id,
                  client_sequence_number, action, protocol, direction, destination,
                  port, captured_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $8, 'deny', 'tcp', 'outbound', $6, 443,
                     $7, $7)
             RETURNING sequence_number",
        )
        .bind(session)
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(self.organization)
        .bind(Uuid::now_v7())
        .bind(DESTINATION_CANARY)
        .bind(arrived_at)
        .bind(client_seq)
        .fetch_one(&self.pool)
        .await
        .expect("insert decision")
    }

    async fn session_exists(&self, id: Uuid) -> bool {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM agent_network_sessions WHERE id = $1)",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .expect("session existence")
    }

    async fn decision_exists(&self, sequence: i64) -> bool {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM agent_network_decisions WHERE sequence_number = $1)",
        )
        .bind(sequence)
        .fetch_one(&self.pool)
        .await
        .expect("decision existence")
    }

    /// Decisions whose session row is gone — the orphan shape the ordering
    /// contract forbids at every commit point.
    async fn orphaned_decisions(&self) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM agent_network_decisions d
             LEFT JOIN agent_network_sessions s ON s.id = d.session_id
             WHERE s.id IS NULL",
        )
        .fetch_one(&self.pool)
        .await
        .expect("orphan probe")
    }

    fn purger(&self, window: Duration, batch_limit: i64) -> FirewallPurger {
        FirewallPurger::new(self.pool.clone(), FirewallRetention { decisions: window })
            .with_batch_limit(batch_limit)
    }
}

fn test_now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
        .expect("retention test time")
        .with_timezone(&Utc)
}

fn window() -> Duration {
    Duration::from_secs(u64::from(WINDOW_DAYS) * 24 * 60 * 60)
}

#[tokio::test]
async fn decisions_purge_first_and_only_childless_sessions_follow() {
    let Some(ctx) = TestCtx::start("firewall_retention_order").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let recent = now - ChronoDuration::days(1);

    // Session with a mixed trail: the old decision goes, the recent one (and
    // therefore the session) stays.
    let linked = ctx.session(old).await;
    let old_decision = ctx.decision(linked, old).await;
    let live_decision = ctx.decision(linked, recent).await;
    // Session whose entire trail is expired: both stages remove it in one pass.
    let drained = ctx.session(old).await;
    let drained_decision = ctx.decision(drained, old).await;
    // Old session that never reported a decision: childless by birth.
    let born_childless = ctx.session(old).await;
    // Recent childless session: inside the window, never removable.
    let young = ctx.session(recent).await;

    let outcome = ctx
        .purger(window(), 1_000)
        .purge_once_at(now)
        .await
        .expect("bounded purge");
    let FirewallPurgeOutcome::Ran(report) = outcome else {
        panic!("expected a completed retention pass: {outcome:?}");
    };
    assert_eq!(report.decisions, 2, "both expired decisions are removed");
    assert_eq!(report.sessions, 2, "only fully drained old sessions follow");

    assert!(!ctx.decision_exists(old_decision).await);
    assert!(!ctx.decision_exists(drained_decision).await);
    assert!(
        ctx.decision_exists(live_decision).await,
        "in-window decisions are retained"
    );
    assert!(
        ctx.session_exists(linked).await,
        "a session with a surviving decision keeps its parent row"
    );
    assert!(
        !ctx.session_exists(drained).await,
        "the session removed this pass lost its whole trail first"
    );
    assert!(
        !ctx.session_exists(born_childless).await,
        "an old session that never reported one is childless too"
    );
    assert!(
        ctx.session_exists(young).await,
        "a young childless session is lazily created pre-first-batch work and stays"
    );
    assert_eq!(
        ctx.orphaned_decisions().await,
        0,
        "no decision may reference a deleted session"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn retention_boundary_is_strict_for_both_stages() {
    let Some(ctx) = TestCtx::start("firewall_retention_boundary").await else {
        return;
    };
    let now = test_now();
    let cutoff = now - ChronoDuration::days(i64::from(WINDOW_DAYS));

    let boundary_session = ctx.session(cutoff).await;
    let older_session = ctx.session(cutoff - ChronoDuration::seconds(1)).await;
    let boundary_decision = ctx.decision(older_session, cutoff).await;
    // The older session is only eligible once it is childless: move the
    // boundary decision onto the boundary session's own trail shape by
    // giving the older session only expired rows.
    let older_decision = ctx
        .decision(older_session, cutoff - ChronoDuration::seconds(1))
        .await;

    let outcome = ctx
        .purger(window(), 1_000)
        .purge_once_at(now)
        .await
        .expect("boundary purge");
    let FirewallPurgeOutcome::Ran(report) = outcome else {
        panic!("expected a completed retention pass: {outcome:?}");
    };
    assert_eq!(
        report.decisions, 1,
        "the decision exactly at the arrival cutoff survives"
    );
    assert_eq!(
        report.sessions, 0,
        "the session exactly at the started_at cutoff survives, and the older
         session still carries the boundary decision at pass time"
    );
    assert!(ctx.decision_exists(boundary_decision).await);
    assert!(!ctx.decision_exists(older_decision).await);
    assert!(ctx.session_exists(boundary_session).await);
    assert!(ctx.session_exists(older_session).await);
    ctx.finish().await;
}

#[tokio::test]
async fn batch_bounds_converge_the_session_only_after_its_trail_clears() {
    let Some(ctx) = TestCtx::start("firewall_retention_batch").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 2);
    let session = ctx.session(old).await;
    let decisions = [
        ctx.decision(session, old).await,
        ctx.decision(session, old).await,
        ctx.decision(session, old).await,
    ];
    let purger = ctx.purger(window(), 2);

    let first = purger.purge_once_at(now).await.expect("first bounded pass");
    let FirewallPurgeOutcome::Ran(report) = first else {
        panic!("expected a pass: {first:?}");
    };
    assert_eq!(report.decisions, 2, "the decision stage is batch-bound");
    assert_eq!(
        report.sessions, 0,
        "the session still has a surviving (expired-but-queued) decision"
    );
    assert!(ctx.session_exists(session).await);
    assert_eq!(ctx.orphaned_decisions().await, 0);

    let second = purger
        .purge_once_at(now)
        .await
        .expect("second bounded pass");
    let FirewallPurgeOutcome::Ran(report) = second else {
        panic!("expected a pass: {second:?}");
    };
    assert_eq!(report.decisions, 1);
    assert_eq!(
        report.sessions, 1,
        "with the last decision gone in this same pass, the session stage follows"
    );
    for sequence in decisions {
        assert!(!ctx.decision_exists(sequence).await);
    }
    assert!(!ctx.session_exists(session).await);
    assert_eq!(ctx.orphaned_decisions().await, 0);
    ctx.finish().await;
}

#[tokio::test]
async fn zero_window_disables_the_sweep_without_locking() {
    let Some(ctx) = TestCtx::start("firewall_retention_disabled").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(365);
    let session = ctx.session(old).await;
    let decision = ctx.decision(session, old).await;
    // Hold the election lock: a disabled purge must not touch it at all.
    let holder = coord::acquire(&ctx.pool, LockSection::FirewallRetention)
        .await
        .expect("acquire")
        .expect("uncontended acquire wins");
    let outcome = ctx
        .purger(Duration::ZERO, 1_000)
        .purge_once_at(now)
        .await
        .expect("disabled purge");
    assert_eq!(outcome, FirewallPurgeOutcome::Disabled);
    holder.rollback().await.expect("rollback holder");
    assert!(ctx.decision_exists(decision).await);
    assert!(ctx.session_exists(session).await);
    ctx.finish().await;
}

#[tokio::test]
async fn peer_holder_locks_the_sweep_and_restart_reopens_it() {
    let Some(ctx) = TestCtx::start("firewall_retention_ha").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let session = ctx.session(old).await;
    let decision = ctx.decision(session, old).await;
    let purger = ctx.purger(window(), 1_000);

    let peer = PgPoolOptions::new()
        .max_connections(1)
        .connect(&ctx.fresh.url)
        .await
        .expect("peer pool");
    let guard = coord::acquire(&peer, LockSection::FirewallRetention)
        .await
        .expect("peer acquire")
        .expect("the peer wins the uncontended election");
    let outcome = purger.purge_once_at(now).await.expect("locked purge");
    assert_eq!(outcome, FirewallPurgeOutcome::Locked);
    assert!(
        ctx.decision_exists(decision).await,
        "the loser deletes nothing"
    );

    // The peer crashes mid-transaction: dropping the guard and closing its
    // pool releases the transaction-scoped lock; the restarted pass re-wins
    // and re-runs the full pass because the crashed work never committed.
    drop(guard);
    peer.close().await;
    drop(peer);
    let restarted = purger.purge_once_at(now).await.expect("restarted purge");
    let FirewallPurgeOutcome::Ran(report) = restarted else {
        panic!("expected the restarted pass to run: {restarted:?}");
    };
    assert_eq!(report.decisions, 1);
    assert_eq!(report.sessions, 1);
    assert!(!ctx.decision_exists(decision).await);
    assert!(!ctx.session_exists(session).await);
    assert_eq!(ctx.orphaned_decisions().await, 0);
    ctx.finish().await;
}

#[tokio::test]
async fn rollback_restores_everything_and_rejects_unbounded_arguments() {
    let Some(ctx) = TestCtx::start("firewall_retention_rollback").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let session = ctx.session(old).await;
    let decision = ctx.decision(session, old).await;
    let retention = FirewallRetention {
        decisions: window(),
    };

    // Plain-transaction rollback: inside the tx both stages have run (and
    // nothing is orphaned mid-flight); after the rollback every row is back.
    let mut tx = ctx.pool.begin().await.expect("begin tx");
    let report = purge_expired_tx(&mut *tx, now, retention, 1_000)
        .await
        .expect("purge inside tx");
    assert_eq!((report.decisions, report.sessions), (1, 1));
    let orphans_inside: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_network_decisions d
         LEFT JOIN agent_network_sessions s ON s.id = d.session_id
         WHERE s.id IS NULL",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("orphan probe inside tx");
    assert_eq!(
        orphans_inside, 0,
        "even mid-pass, no decision may outlive its session"
    );
    tx.rollback().await.expect("rollback");
    assert!(ctx.decision_exists(decision).await);
    assert!(ctx.session_exists(session).await);

    // Election-guard rollback: dropping the guard without committing restores
    // the rows and frees the section for the next tick.
    let mut guard = coord::acquire(&ctx.pool, LockSection::FirewallRetention)
        .await
        .expect("acquire")
        .expect("uncontended acquire wins");
    let report = purge_expired_tx(&mut *guard.tx(), now, retention, 1_000)
        .await
        .expect("purge inside election tx");
    assert_eq!((report.decisions, report.sessions), (1, 1));
    guard.rollback().await.expect("guard rollback");
    assert!(ctx.decision_exists(decision).await);
    assert!(ctx.session_exists(session).await);
    assert!(
        coord::acquire(&ctx.pool, LockSection::FirewallRetention)
            .await
            .expect("retry acquire")
            .is_some(),
        "the section is free again after the rollback"
    );

    // A zero window or non-positive batch is refused before any delete runs.
    let mut tx = ctx.pool.begin().await.expect("begin tx");
    purge_expired_tx(&mut *tx, now, FirewallRetention::default(), 10)
        .await
        .expect_err("zero window must be refused");
    purge_expired_tx(&mut *tx, now - ChronoDuration::days(1), retention, 0)
        .await
        .expect_err("zero batch must be refused");
    tx.rollback().await.expect("rollback refused tx");
    assert!(
        ctx.decision_exists(decision).await,
        "refusals delete nothing"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn purge_projection_carries_no_trail_content_or_identity() {
    let Some(ctx) = TestCtx::start("firewall_retention_redaction").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let session = ctx.session(old).await;
    ctx.decision(session, old).await;

    let purger = ctx.purger(window(), 1_000);
    let outcome = purger.purge_once_at(now).await.expect("purge");
    let projection = format!("{outcome:?}");
    assert!(
        projection.contains("decisions: 1") && projection.contains("sessions: 1"),
        "the projection reports counts: {projection}"
    );
    for secret in [
        DESTINATION_CANARY,
        &ctx.organization.to_string(),
        &session.to_string(),
    ] {
        assert!(
            !projection.contains(secret),
            "retention projections must not leak destinations or ids: {projection}"
        );
    }
    let knobs = format!("{:?}", purger.retention());
    assert!(knobs.contains("FirewallRetention"), "knobs project");
    assert!(
        !knobs.contains(DESTINATION_CANARY),
        "the config projection carries only the window"
    );
    ctx.finish().await;
}
