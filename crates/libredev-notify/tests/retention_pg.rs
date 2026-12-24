//! Real-PostgreSQL tests for the notification-message retention lane
//! (spec 14 retention integration): terminal-only deletion past a strict
//! cutoff, preservation of pending/leased/temporary-failure work, dedupe-key
//! and live-inbox preservation, batch bounds, the disabled window, the HA
//! election (peer lock, crash restart, rollback), the dispatcher integration,
//! and redaction of the sweep's projection surface.
//!
//! Run with: `cargo test -p libredev-notify --test retention_pg`

#![allow(clippy::pedantic)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_db::coord::{self, LockSection};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::store::TERMINAL_STATUSES;
use libredev_notify::{
    Dispatcher, DispatcherConfig, NewTemplate, NotificationPurgeOutcome, NotificationPurger,
    NotificationRetention, Store,
};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// Canary that must never surface in purge reports or retention projections.
const PAYLOAD_CANARY: &str = "notification-payload-S3CRET";
const DEDUPE_CANARY: &str = "dedupe-key-S3CRET";

const WINDOW_DAYS: u32 = 30;

struct TestCtx {
    /// The Postgres container; `FreshDb` carries only URLs, so dropping this
    /// would kill the database out from under the still-open pool.
    _pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    store: Store,
    user: Uuid,
    template: Uuid,
}

impl TestCtx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP notify-retention/{tag}: Postgres is unavailable");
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
        let store = Store::new(pool.clone());
        let user: Uuid = sqlx::query_scalar(
            "INSERT INTO users (username, name, email) VALUES ('retention', 'Retention', 'retention@example.invalid') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .expect("insert user");
        let template = store
            .put_template(&NewTemplate {
                name: "retention_event",
                title_template: "Retention title",
                body_template: "Retention body",
                group_name: "Retention",
                methods: &[libredev_notify::Method::Webhook],
                enabled_by_default: true,
            })
            .await
            .expect("put template");
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            store,
            user,
            template: template.id,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }

    /// Insert one message with an explicit status and terminal timestamp.
    async fn message(&self, status: &str, at: DateTime<Utc>, dedupe_key: Option<&str>) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO notification_messages
                 (notification_template_id, user_id, method, status, payload,
                  attempt_count, dedupe_key, created_at, updated_at)
             VALUES ($1, $2, 'webhook', $3, jsonb_build_object('body', $5),
                     0, $4, $6, $6)
             RETURNING id",
        )
        .bind(self.template)
        .bind(self.user)
        .bind(status)
        .bind(dedupe_key)
        .bind(PAYLOAD_CANARY)
        .bind(at)
        .fetch_one(&self.pool)
        .await
        .expect("insert message")
    }

    /// Attach an inbox row to a message, optionally already soft-deleted.
    async fn inbox_row(&self, message: Uuid, deleted: bool) {
        sqlx::query(
            "INSERT INTO inbox_notifications
                 (user_id, template_name, title, content, message_id, deleted_at)
             VALUES ($1, 'retention_event', 't', 'c', $2, $3)",
        )
        .bind(self.user)
        .bind(message)
        .bind(if deleted { Some(Utc::now()) } else { None })
        .execute(&self.pool)
        .await
        .expect("insert inbox row");
    }

    async fn exists(&self, id: Uuid) -> bool {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM notification_messages WHERE id = $1)",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .expect("existence probe")
    }

    async fn count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM notification_messages")
            .fetch_one(&self.pool)
            .await
            .expect("count")
    }

    fn purger(&self, window: Duration, batch_limit: i64) -> NotificationPurger {
        NotificationPurger::new(self.store.clone(), NotificationRetention { window })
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
async fn purge_removes_only_terminal_rows_past_the_window() {
    let Some(ctx) = TestCtx::start("notify_retention_terminal").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 10);
    let fresh = now - ChronoDuration::days(1);
    let mut terminal = Vec::new();
    for status in TERMINAL_STATUSES {
        terminal.push(ctx.message(status, old, None).await);
    }
    let mut in_flight = Vec::new();
    for status in ["pending", "leased", "temporary_failure"] {
        in_flight.push(ctx.message(status, old, None).await);
    }
    let recent_terminal = ctx.message("sent", fresh, None).await;

    let outcome = ctx
        .purger(window(), 1_000)
        .purge_once_at(now)
        .await
        .expect("bounded purge");
    let NotificationPurgeOutcome::Ran(report) = outcome else {
        panic!("expected a completed retention pass: {outcome:?}");
    };
    assert_eq!(
        report.messages, 3,
        "one batch removes the three old terminal rows"
    );
    for id in &terminal {
        assert!(
            !ctx.exists(*id).await,
            "{id} is terminal, aged, and removable"
        );
    }
    for id in &in_flight {
        assert!(
            ctx.exists(*id).await,
            "non-terminal work survives at any age"
        );
    }
    assert!(
        ctx.exists(recent_terminal).await,
        "in-window terminal rows are retained"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn retention_boundary_is_strict() {
    let Some(ctx) = TestCtx::start("notify_retention_boundary").await else {
        return;
    };
    let now = test_now();
    let cutoff = now - ChronoDuration::days(i64::from(WINDOW_DAYS));
    let boundary = ctx.message("sent", cutoff, None).await;
    let older = ctx
        .message("sent", cutoff - ChronoDuration::seconds(1), None)
        .await;

    let outcome = ctx
        .purger(window(), 1_000)
        .purge_once_at(now)
        .await
        .expect("boundary purge");
    let NotificationPurgeOutcome::Ran(report) = outcome else {
        panic!("expected a completed retention pass: {outcome:?}");
    };
    assert_eq!(
        report.messages, 1,
        "the cutoff row itself is not yet expired"
    );
    assert!(
        ctx.exists(boundary).await,
        "a row exactly at the cutoff survives"
    );
    assert!(
        !ctx.exists(older).await,
        "one second past the cutoff deletes"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn dedupe_keyed_and_inbox_linked_messages_are_preserved() {
    let Some(ctx) = TestCtx::start("notify_retention_relations").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let deduped = ctx.message("sent", old, Some(DEDUPE_CANARY)).await;
    let deduped_permanent = ctx
        .message("permanent_failure", old, Some("nightly:sent:webhook"))
        .await;
    let inbox_linked = ctx.message("sent", old, None).await;
    ctx.inbox_row(inbox_linked, false).await;
    let inbox_gone = ctx.message("sent", old, None).await;
    ctx.inbox_row(inbox_gone, true).await;
    let plain = ctx.message("sent", old, None).await;

    let outcome = ctx
        .purger(window(), 1_000)
        .purge_once_at(now)
        .await
        .expect("relation-aware purge");
    let NotificationPurgeOutcome::Ran(report) = outcome else {
        panic!("expected a completed retention pass: {outcome:?}");
    };
    assert_eq!(
        report.messages, 2,
        "only the rows with neither a dedupe key nor a live inbox row go"
    );
    assert!(
        ctx.exists(deduped).await,
        "the dedupe-keyed row is the unique-constraint dedupe memory; it stays"
    );
    assert!(ctx.exists(deduped_permanent).await);
    assert!(
        ctx.exists(inbox_linked).await,
        "a message referenced by a live inbox row is preserved"
    );
    assert!(
        !ctx.exists(inbox_gone).await,
        "a soft-deleted inbox row is not a live relationship"
    );
    assert!(!ctx.exists(plain).await);
    ctx.finish().await;
}

#[tokio::test]
async fn batch_limit_bounds_each_pass() {
    let Some(ctx) = TestCtx::start("notify_retention_batch").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 2);
    for _ in 0..3 {
        ctx.message("sent", old, None).await;
    }
    let purger = ctx.purger(window(), 2);

    let first = purger.purge_once_at(now).await.expect("first bounded pass");
    let NotificationPurgeOutcome::Ran(report) = first else {
        panic!("expected a pass: {first:?}");
    };
    assert_eq!(report.messages, 2, "one pass never exceeds the batch bound");
    assert_eq!(ctx.count().await, 1);
    let second = purger
        .purge_once_at(now)
        .await
        .expect("second bounded pass");
    let NotificationPurgeOutcome::Ran(report) = second else {
        panic!("expected a pass: {second:?}");
    };
    assert_eq!(report.messages, 1, "the backlog converges over ticks");
    assert_eq!(ctx.count().await, 0);
    ctx.finish().await;
}

#[tokio::test]
async fn zero_window_disables_the_sweep_without_locking() {
    let Some(ctx) = TestCtx::start("notify_retention_disabled").await else {
        return;
    };
    let now = test_now();
    let old = ctx
        .message("sent", now - ChronoDuration::days(365), None)
        .await;
    // Hold the election lock: a disabled purge must not touch it at all.
    let holder = coord::acquire(&ctx.pool, LockSection::NotificationRetention)
        .await
        .expect("acquire")
        .expect("uncontended acquire wins");
    let outcome = ctx
        .purger(Duration::ZERO, 1_000)
        .purge_once_at(now)
        .await
        .expect("disabled purge");
    assert_eq!(outcome, NotificationPurgeOutcome::Disabled);
    holder.rollback().await.expect("rollback holder");
    assert!(
        ctx.exists(old).await,
        "a disabled window keeps rows indefinitely"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn peer_holder_locks_the_sweep_and_restart_reopens_it() {
    let Some(ctx) = TestCtx::start("notify_retention_ha").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let ids = vec![
        ctx.message("sent", old, None).await,
        ctx.message("sent", old, None).await,
    ];
    let purger = ctx.purger(window(), 1_000);

    // A peer replica wins the election first: this replica cleanly skips.
    let peer = PgPoolOptions::new()
        .max_connections(1)
        .connect(&ctx.fresh.url)
        .await
        .expect("peer pool");
    let guard = coord::acquire(&peer, LockSection::NotificationRetention)
        .await
        .expect("peer acquire")
        .expect("the peer wins the uncontended election");
    let outcome = purger.purge_once_at(now).await.expect("locked purge");
    assert_eq!(outcome, NotificationPurgeOutcome::Locked);
    assert_eq!(ctx.count().await, 2, "the skipping replica deletes nothing");

    // The peer crashes mid-transaction: dropping the guard and killing its
    // connections releases the transaction-scoped lock; a restarted pass
    // re-wins and, since the crashed work never committed, deletes the full
    // batch (no rows were half-deleted by the crash).
    drop(guard);
    peer.close().await;
    drop(peer);
    let restarted = purger.purge_once_at(now).await.expect("restarted purge");
    let NotificationPurgeOutcome::Ran(report) = restarted else {
        panic!("expected the restarted pass to run: {restarted:?}");
    };
    assert_eq!(
        report.messages, 2,
        "the uncommitted crash left all rows to purge"
    );
    for id in &ids {
        assert!(!ctx.exists(*id).await);
    }
    ctx.finish().await;
}

#[tokio::test]
async fn failed_pass_rolls_back_everything() {
    let Some(ctx) = TestCtx::start("notify_retention_rollback").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let id = ctx.message("sent", old, None).await;

    let mut tx = ctx.pool.begin().await.expect("begin tx");
    let deleted = ctx
        .store
        .purge_expired_terminal_tx(
            &mut *tx,
            now,
            chrono::TimeDelta::days(i64::from(WINDOW_DAYS)),
            1_000,
        )
        .await
        .expect("delete inside tx");
    assert_eq!(deleted, 1, "the delete is visible inside its transaction");
    tx.rollback().await.expect("rollback");
    assert!(
        ctx.exists(id).await,
        "a rolled-back pass must restore the message"
    );

    // Guard-shape rollback: purge inside a coord election, drop without
    // committing, and the section reopens with the row intact.
    let mut guard = coord::acquire(&ctx.pool, LockSection::NotificationRetention)
        .await
        .expect("acquire")
        .expect("uncontended acquire wins");
    let deleted = ctx
        .store
        .purge_expired_terminal_tx(
            &mut *guard.tx(),
            now,
            chrono::TimeDelta::days(i64::from(WINDOW_DAYS)),
            1_000,
        )
        .await
        .expect("delete inside election tx");
    assert_eq!(deleted, 1);
    guard.rollback().await.expect("guard rollback");
    assert_eq!(ctx.count().await, 1, "the guard rollback restores the row");
    assert!(
        coord::acquire(&ctx.pool, LockSection::NotificationRetention)
            .await
            .expect("retry acquire")
            .is_some(),
        "the section is free again after the rollback"
    );

    // A zero window or non-positive batch is refused before any delete runs.
    let mut conn = ctx.pool.acquire().await.expect("acquire conn");
    let err = ctx
        .store
        .purge_expired_terminal_tx(&mut *conn, now, chrono::TimeDelta::zero(), 10)
        .await
        .expect_err("zero window must be refused");
    assert!(matches!(err, libredev_notify::NotifyError::Invalid(_)));
    drop(conn);
    assert_eq!(ctx.count().await, 1);
    ctx.finish().await;
}

#[tokio::test]
async fn dispatcher_tick_runs_the_purge_and_never_stalls_delivery() {
    let Some(ctx) = TestCtx::start("notify_retention_dispatcher").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let expired = ctx.message("sent", old, None).await;

    let purger = Arc::new(ctx.purger(window(), 1_000));
    let dispatcher = Dispatcher::new(ctx.store.clone(), DispatcherConfig::default())
        .with_retention(Arc::clone(&purger));
    let report = dispatcher.tick().await.expect("tick with retention");
    assert_eq!(
        report.claimed, 0,
        "only the aged terminal row was due-shaped"
    );
    assert!(!ctx.exists(expired).await, "the tick ran the bounded purge");

    // Even while the notifier is paused, retention still converges, but a
    // pending row is never purged by the attached dispatcher.
    ctx.store.set_notifier_paused(true).await.expect("pause");
    let paused_expired = ctx.message("sent", old, None).await;
    let pending = ctx.message("pending", old, None).await;
    let report = dispatcher.tick().await.expect("paused tick still purges");
    assert_eq!(
        report,
        libredev_notify::TickReport::default(),
        "a paused tick claims nothing"
    );
    assert!(
        !ctx.exists(paused_expired).await,
        "a paused deployment still converges its terminal backlog"
    );
    assert!(ctx.exists(pending).await, "pending work is never purged");
    ctx.store.set_notifier_paused(false).await.expect("resume");

    // A disabled purger attached to the dispatcher is a no-op, not an error.
    // The deployment is resumed and the aged `pending` row is due, so the
    // tick must still claim it (dispatch is unaffected) while retention
    // deletes nothing.
    let off = Arc::new(ctx.purger(Duration::ZERO, 1_000));
    let report = Dispatcher::new(ctx.store.clone(), DispatcherConfig::default())
        .with_retention(off)
        .tick()
        .await
        .expect("disabled retention tick");
    assert_eq!(
        report.claimed, 1,
        "a disabled retention purger never interferes with dispatch"
    );
    assert!(
        ctx.exists(pending).await,
        "a claimed pending row is never removed by retention"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn purge_projection_carries_no_message_content_or_identity() {
    let Some(ctx) = TestCtx::start("notify_retention_redaction").await else {
        return;
    };
    let now = test_now();
    let old = now - ChronoDuration::days(i64::from(WINDOW_DAYS) + 5);
    let deduped = ctx.message("sent", old, Some(DEDUPE_CANARY)).await;
    let plain = ctx.message("sent", old, None).await;

    let purger = ctx.purger(window(), 1_000);
    let outcome = purger.purge_once_at(now).await.expect("purge");
    let projection = format!("{outcome:?}");
    assert!(
        projection.contains("messages: 1"),
        "the projection reports counts: {projection}"
    );
    for secret in [
        PAYLOAD_CANARY,
        DEDUPE_CANARY,
        &ctx.user.to_string(),
        &ctx.template.to_string(),
        &plain.to_string(),
        &deduped.to_string(),
    ] {
        assert!(
            !projection.contains(secret),
            "retention projections must not leak payload, dedupe keys, or ids: {projection}"
        );
    }
    let knobs = format!("{:?}", purger.retention());
    assert!(knobs.contains("NotificationRetention"), "knobs project");
    for secret in [PAYLOAD_CANARY, DEDUPE_CANARY] {
        assert!(!knobs.contains(secret), "knobs carry only the window");
    }
    // The dispatcher Debug projection likewise only names the attachment.
    let dispatcher = Dispatcher::new(ctx.store.clone(), DispatcherConfig::default())
        .with_retention(Arc::new(purger));
    let rendered = format!("{dispatcher:?}");
    for secret in [PAYLOAD_CANARY, DEDUPE_CANARY] {
        assert!(
            !rendered.contains(secret),
            "the dispatcher projection carries no message content"
        );
    }
    ctx.finish().await;
}
