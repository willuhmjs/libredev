//! Notification pipeline tests against real Postgres (spec 14 "Testing").
//!
//! Migrations replay through `0007_notification_shape`, then the suite
//! proves: enqueue-time template rendering, one row per template method,
//! the `next_retry_at` gate (the folded `not_before`), inbox rows written on
//! delivery success, attempt counting on failure only, bounded backoff, the
//! max-attempts cap, dedupe skipping, and the watch-driven run loop.
//! Ticks are driven directly; no sleep masks dispatch timing (the only wait
//! polls a spawned production loop for its already-scheduled work).

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::{
    Channel, DeliverError, Delivered, Dispatcher, DispatcherConfig, EnqueueRequest, InboxChannel,
    Method, NewTemplate, RecordingChannel, Store,
};
use serde_json::json;
use sqlx::Row as _;
use uuid::Uuid;

struct TestCtx {
    /// The Postgres container; `FreshDb` carries only URLs, so dropping this
    /// would kill the database out from under the still-open pool.
    _pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    store: Store,
}

impl TestCtx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP notify/{tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        assert!(
            migrations
                .iter()
                .any(|migration| migration.version == "0007_notification_shape"),
            "the notify migration must be bundled"
        );
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());
        eprintln!(
            "REAL POSTGRES EXECUTING notify/{tag}: database={} migrations={}",
            fresh.name,
            outcome.applied.len()
        );
        let store = Store::new(pool.clone());
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            store,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop test database");
    }

    async fn user(&self, username: &str, name: &str) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO users (username, name, email) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(username)
        .bind(name)
        .bind(format!("{username}@example.invalid"))
        .fetch_one(&self.pool)
        .await
        .expect("insert user")
    }

    async fn template(&self, name: &str, methods: &[Method]) {
        self.store
            .put_template(&NewTemplate {
                name,
                title_template: "Created in {{ labels.env }}",
                body_template: "Hello {{ user.name }} of {{ labels.env }}",
                group_name: "Workspace Events",
                methods,
                enabled_by_default: true,
            })
            .await
            .expect("put template");
    }

    async fn enqueue(
        &self,
        user_id: Uuid,
        template_name: &str,
        not_before: Option<DateTime<Utc>>,
        dedupe_key: Option<&str>,
    ) -> Vec<Uuid> {
        self.store
            .enqueue(&EnqueueRequest {
                labels: Some(json!({"env": "dev"})),
                not_before,
                dedupe_key,
                ..EnqueueRequest::new(user_id, template_name)
            })
            .await
            .expect("enqueue")
    }

    /// `(status, attempt_count, next_retry_at, status_reason)` of one row.
    async fn message_state(&self, id: Uuid) -> (String, i16, Option<DateTime<Utc>>, String) {
        let row = sqlx::query(
            "SELECT status, attempt_count, next_retry_at, status_reason
               FROM notification_messages WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .expect("read message");
        (row.get(0), row.get(1), row.get(2), row.get(3))
    }

    fn config() -> DispatcherConfig {
        DispatcherConfig {
            poll_interval: Duration::from_millis(10),
            batch_size: 32,
            lease_duration: TimeDelta::minutes(1),
            retry_interval: TimeDelta::minutes(1),
            max_attempts: 5,
        }
    }
}

async fn columns(pool: &sqlx::PgPool, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
          WHERE table_name = $1 ORDER BY column_name",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("columns")
}

/// Test double that keeps failing (temporarily) on every attempt.
struct FailingChannel;

#[async_trait::async_trait]
impl Channel for FailingChannel {
    fn method(&self) -> Method {
        Method::Inbox
    }

    async fn deliver(&self, _message: &Delivered) -> Result<(), DeliverError> {
        Err(DeliverError::Temporary("boom".to_owned()))
    }
}

#[tokio::test]
async fn migration_0007_conforms_notification_shape() {
    let Some(ctx) = TestCtx::start("nshape").await else {
        return;
    };
    let messages = columns(&ctx.pool, "notification_messages").await;
    for spec_column in [
        "notification_template_id",
        "attempt_count",
        "next_retry_at",
        "status_reason",
        "targets",
        "leased_until",
        "dedupe_key",
    ] {
        assert!(
            messages.iter().any(|c| c == spec_column),
            "notification_messages missing {spec_column}: {messages:?}"
        );
    }
    for shipped_alias in ["template_id", "attempts", "not_before"] {
        assert!(
            !messages.iter().any(|c| c == shipped_alias),
            "notification_messages still carries pre-conform column {shipped_alias}"
        );
    }

    let templates = columns(&ctx.pool, "notification_templates").await;
    for spec_column in ["name", "methods", "body_template", "enabled_by_default"] {
        assert!(
            templates.iter().any(|c| c == spec_column),
            "notification_templates missing {spec_column}: {templates:?}"
        );
    }
    for shipped_alias in ["template_key", "body", "method"] {
        assert!(
            !templates.iter().any(|c| c == shipped_alias),
            "notification_templates still carries pre-conform column {shipped_alias}"
        );
    }
    let methods_type: String = sqlx::query_scalar(
        "SELECT data_type FROM information_schema.columns
          WHERE table_name = 'notification_templates' AND column_name = 'methods'",
    )
    .fetch_one(&ctx.pool)
    .await
    .expect("methods type");
    assert_eq!(methods_type, "ARRAY", "methods must be text[]");

    let inbox = columns(&ctx.pool, "inbox_notifications").await;
    for spec_column in ["content", "template_name", "actions", "targets"] {
        assert!(
            inbox.iter().any(|c| c == spec_column),
            "inbox_notifications missing {spec_column}: {inbox:?}"
        );
    }
    assert!(
        !inbox.iter().any(|c| c == "body"),
        "inbox_notifications kept the body alias instead of spec content"
    );

    let due_index_def: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'notification_messages_due_idx'",
    )
    .fetch_one(&ctx.pool)
    .await
    .expect("due index");
    assert!(
        due_index_def.contains("next_retry_at"),
        "due index must key on the canonical gate: {due_index_def}"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn enqueue_then_tick_delivers_inbox_and_gates_future_not_before() {
    let Some(ctx) = TestCtx::start("ndeliver").await else {
        return;
    };
    let user = ctx.user("alice", "Alice").await;
    ctx.template("ws-created", &[Method::Inbox]).await;

    let due_ids = ctx
        .enqueue(
            user,
            "ws-created",
            Some(Utc::now() - TimeDelta::minutes(5)),
            None,
        )
        .await;
    assert_eq!(due_ids.len(), 1);
    let due_id = due_ids[0];
    let gated_ids = ctx
        .enqueue(
            user,
            "ws-created",
            Some(Utc::now() + TimeDelta::hours(1)),
            None,
        )
        .await;
    assert_eq!(gated_ids.len(), 1);
    let gated_id = gated_ids[0];

    let dispatcher = Dispatcher::new(ctx.store.clone(), TestCtx::config())
        .with_channel(Arc::new(InboxChannel::new(ctx.store.clone())));
    let report = dispatcher.tick().await.expect("tick");
    assert_eq!(
        (report.claimed, report.delivered, report.failed),
        (1, 1, 0),
        "the future-gated row must not be claimed"
    );

    let inbox = sqlx::query(
        "SELECT template_name, title, content FROM inbox_notifications WHERE message_id = $1",
    )
    .bind(due_id)
    .fetch_optional(&ctx.pool)
    .await
    .expect("read inbox");
    let inbox = inbox.expect("inbox row written on delivery success");
    assert_eq!(inbox.get::<String, _>(0), "ws-created");
    assert_eq!(inbox.get::<String, _>(1), "Created in dev");
    assert_eq!(inbox.get::<String, _>(2), "Hello Alice of dev");

    let (status, attempts, next_retry, _) = ctx.message_state(due_id).await;
    assert_eq!(status, "sent");
    assert_eq!(attempts, 0, "success must not increment attempt_count");
    assert!(next_retry.is_none());

    let (status, attempts, _, _) = ctx.message_state(gated_id).await;
    assert_eq!(status, "pending", "future not_before row stays pending");
    assert_eq!(attempts, 0);
    ctx.finish().await;
}

#[tokio::test]
async fn template_methods_drive_which_channels_run() {
    let Some(ctx) = TestCtx::start("nmethods").await else {
        return;
    };
    let user = ctx.user("bob", "Bob").await;
    ctx.template("multi", &[Method::Inbox, Method::Slack]).await;
    let ids = ctx.enqueue(user, "multi", None, None).await;
    assert_eq!(ids.len(), 2, "one message row per template method");

    let inbox = RecordingChannel::new(Method::Inbox);
    let slack = RecordingChannel::new(Method::Slack);
    let webhook = RecordingChannel::new(Method::Webhook);
    let dispatcher = Dispatcher::new(ctx.store.clone(), TestCtx::config())
        .with_channel(Arc::new(inbox.clone()))
        .with_channel(Arc::new(slack.clone()))
        .with_channel(Arc::new(webhook.clone()));
    let report = dispatcher.tick().await.expect("tick");
    assert_eq!((report.claimed, report.delivered, report.failed), (2, 2, 0));

    assert_eq!(inbox.count(), 1);
    assert_eq!(slack.count(), 1);
    assert_eq!(webhook.count(), 0, "unused methods must not run");
    assert_eq!(inbox.deliveries()[0].method, Method::Inbox);
    assert_eq!(slack.deliveries()[0].method, Method::Slack);
    assert_eq!(slack.deliveries()[0].template_name(), "multi");
    ctx.finish().await;
}

#[tokio::test]
async fn failures_back_off_then_cap_at_max_attempts() {
    let Some(ctx) = TestCtx::start("nretry").await else {
        return;
    };
    let user = ctx.user("carol", "Carol").await;
    ctx.template("flaky", &[Method::Inbox]).await;
    let ids = ctx.enqueue(user, "flaky", None, None).await;
    let id = ids[0];

    let dispatcher = Dispatcher::new(
        ctx.store.clone(),
        DispatcherConfig {
            retry_interval: TimeDelta::zero(),
            max_attempts: 2,
            ..TestCtx::config()
        },
    )
    .with_channel(Arc::new(FailingChannel));

    let report = dispatcher.tick().await.expect("first tick");
    assert_eq!((report.claimed, report.delivered, report.failed), (1, 0, 1));
    let (status, attempts, next_retry, reason) = ctx.message_state(id).await;
    assert_eq!(status, "temporary_failure");
    assert_eq!(attempts, 1, "failures increment attempt_count");
    assert!(
        next_retry.is_some_and(|at| at <= Utc::now() + TimeDelta::seconds(5)),
        "zero-interval backoff keeps the row near-due: {next_retry:?}"
    );
    assert_eq!(reason, "boom");

    let report = dispatcher.tick().await.expect("second tick");
    assert_eq!((report.claimed, report.delivered, report.failed), (1, 0, 1));
    let (status, attempts, next_retry, _) = ctx.message_state(id).await;
    assert_eq!(status, "permanent_failure", "capped at max attempts");
    assert_eq!(attempts, 2);
    assert!(next_retry.is_none());

    let report = dispatcher.tick().await.expect("third tick");
    assert_eq!((report.claimed, report.delivered, report.failed), (0, 0, 0));
    let inbox_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inbox_notifications WHERE message_id = $1")
            .bind(id)
            .fetch_one(&ctx.pool)
            .await
            .expect("count inbox rows");
    assert_eq!(inbox_rows, 0, "failed deliveries must not write inbox rows");
    ctx.finish().await;
}

#[tokio::test]
async fn duplicate_dedupe_key_is_silently_skipped() {
    let Some(ctx) = TestCtx::start("ndedupe").await else {
        return;
    };
    let user = ctx.user("dave", "Dave").await;
    ctx.template("deduped", &[Method::Inbox]).await;
    let first = ctx.enqueue(user, "deduped", None, Some("evt-1")).await;
    assert_eq!(first.len(), 1);
    let second = ctx.enqueue(user, "deduped", None, Some("evt-1")).await;
    assert!(second.is_empty(), "collision must insert nothing");

    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_messages m
           JOIN notification_templates t ON t.id = m.notification_template_id
          WHERE t.name = 'deduped'",
    )
    .fetch_one(&ctx.pool)
    .await
    .expect("count rows");
    assert_eq!(rows, 1);
    ctx.finish().await;
}

#[tokio::test]
async fn run_loop_polls_and_shuts_down_via_watch() {
    let Some(ctx) = TestCtx::start("nrun").await else {
        return;
    };
    let user = ctx.user("erin", "Erin").await;
    ctx.template("loopy", &[Method::Inbox]).await;
    let id = ctx.enqueue(user, "loopy", None, None).await[0];

    let pool = ctx.pool.clone();
    let store = ctx.store.clone();
    let dispatcher = Dispatcher::new(store.clone(), TestCtx::config())
        .with_channel(Arc::new(InboxChannel::new(store)));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move { dispatcher.run(shutdown_rx).await });

    // Wait for the spawned production loop to deliver its pre-seeded row;
    // this observes the concurrent loop finishing, it does not gate a tick.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let delivered = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM inbox_notifications WHERE message_id = $1)",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("probe inbox");
            if delivered {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the run loop must deliver the queued row");

    shutdown_tx.send(true).expect("send shutdown signal");
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("run loop must stop on the watch signal")
        .expect("dispatch task");
    ctx.finish().await;
}
