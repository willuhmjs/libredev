//! Notification pipeline tests against real Postgres (spec 14 "Testing").
//!
//! Migrations replay through `0007_notification_shape`, then the suite
//! proves: enqueue-time template rendering, one row per template method,
//! the `next_retry_at` gate (the folded `not_before`), inbox rows written on
//! delivery success, attempt counting on failure only, bounded backoff, the
//! max-attempts cap, dedupe skipping, and the watch-driven run loop.
//! Ticks are driven directly; no sleep masks dispatch timing (the only wait
//! polls a spawned production loop for its already-scheduled work).

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use url::Url;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::{
    Channel, DeliverError, Delivered, Dispatcher, DispatcherConfig, EnqueueRequest, InboxChannel,
    Method, NewTemplate, NotificationTemplate, RecordingChannel, SmtpChannel, SmtpChannelConfig,
    Store, WebhookChannel,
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
async fn template_method_update_selects_singleton_route_and_reports_no_change() {
    let Some(ctx) = TestCtx::start("nmethod-update").await else {
        return;
    };
    let user = ctx.user("route-admin", "Route Admin").await;
    ctx.template("route", &[Method::Inbox, Method::Smtp]).await;
    let template_id: Uuid =
        sqlx::query_scalar("SELECT id FROM notification_templates WHERE name = 'route'")
            .fetch_one(&ctx.pool)
            .await
            .expect("template id");

    let updated = ctx
        .store
        .update_template_method(template_id, Method::Webhook)
        .await
        .expect("update route");
    assert!(updated.changed);
    assert_eq!(updated.after.methods, vec![Method::Webhook]);
    let projected = serde_json::to_value(NotificationTemplate::from_template(&updated.after))
        .expect("serialize template metadata");
    assert_eq!(projected["method"], "webhook");
    assert_eq!(projected["methods"], json!(["webhook"]));

    let unchanged = ctx
        .store
        .update_template_method(template_id, Method::Webhook)
        .await
        .expect("repeat route");
    assert!(!unchanged.changed);
    assert_eq!(unchanged.after.methods, unchanged.before.methods);

    let ids = ctx.enqueue(user, "route", None, None).await;
    assert_eq!(ids.len(), 1, "the selected route drives enqueueing");
    let method: String =
        sqlx::query_scalar("SELECT method FROM notification_messages WHERE id = $1")
            .bind(ids[0])
            .fetch_one(&ctx.pool)
            .await
            .expect("queued method");
    assert_eq!(method, "webhook");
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

#[tokio::test]
async fn preferences_and_pause_gate_direct_and_dispatched_inbox() {
    let Some(ctx) = TestCtx::start("npreferences").await else {
        return;
    };
    let user = ctx.user("prefs", "Prefs").await;
    ctx.template("prefs", &[Method::Inbox]).await;
    let template_id: Uuid =
        sqlx::query_scalar("SELECT id FROM notification_templates WHERE name = 'prefs'")
            .fetch_one(&ctx.pool)
            .await
            .expect("template id");
    let dispatcher = Dispatcher::new(ctx.store.clone(), TestCtx::config())
        .with_channel(Arc::new(InboxChannel::new(ctx.store.clone())));

    let disabled_id = ctx.enqueue(user, "prefs", None, None).await[0];
    ctx.store
        .update_preferences(user, &[(template_id, true)].into_iter().collect())
        .await
        .expect("opt out");
    let report = dispatcher.tick().await.expect("opt-out tick");
    assert_eq!((report.claimed, report.delivered, report.failed), (1, 0, 0));
    let status: String =
        sqlx::query_scalar("SELECT status FROM notification_messages WHERE id = $1")
            .bind(disabled_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("inhibited status");
    assert_eq!(status, "inhibited");
    let direct = ctx
        .store
        .insert_inbox(&libredev_notify::NewInboxNotification {
            user_id: user,
            template_name: "prefs",
            title: "direct",
            content: "direct",
            icon: "",
            actions: json!([]),
            targets: vec![],
            message_id: None,
        })
        .await;
    assert!(matches!(
        direct,
        Err(libredev_notify::NotifyError::Disabled)
    ));

    ctx.store
        .update_preferences(user, &[(template_id, false)].into_iter().collect())
        .await
        .expect("opt in");
    let queued_id = ctx.enqueue(user, "prefs", None, None).await[0];
    ctx.store.set_notifier_paused(true).await.expect("pause");
    let paused = dispatcher.tick().await.expect("paused tick");
    assert_eq!((paused.claimed, paused.delivered, paused.failed), (0, 0, 0));
    let pending: String =
        sqlx::query_scalar("SELECT status FROM notification_messages WHERE id = $1")
            .bind(queued_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("pending status");
    assert_eq!(pending, "pending");
    let direct = ctx
        .store
        .insert_inbox(&libredev_notify::NewInboxNotification {
            user_id: user,
            template_name: "prefs",
            title: "direct",
            content: "direct",
            icon: "",
            actions: json!([]),
            targets: vec![],
            message_id: None,
        })
        .await;
    assert!(matches!(direct, Err(libredev_notify::NotifyError::Paused)));

    ctx.store.set_notifier_paused(false).await.expect("resume");
    let resumed = dispatcher.tick().await.expect("resume tick");
    assert_eq!(
        (resumed.claimed, resumed.delivered, resumed.failed),
        (1, 1, 0)
    );
    let inbox: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inbox_notifications WHERE message_id = $1")
            .bind(queued_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("resumed inbox");
    assert_eq!(inbox, 1);
    ctx.finish().await;
}

#[tokio::test]
async fn disabled_by_default_requires_explicit_opt_in() {
    let Some(ctx) = TestCtx::start("ndefaultoff").await else {
        return;
    };
    let user = ctx.user("defaultoff", "Default Off").await;
    ctx.store
        .put_template(&NewTemplate {
            name: "default-off",
            title_template: "title",
            body_template: "body",
            group_name: "Workspace Events",
            methods: &[Method::Inbox],
            enabled_by_default: false,
        })
        .await
        .expect("put default-off template");
    let id = ctx.enqueue(user, "default-off", None, None).await[0];
    let dispatcher = Dispatcher::new(ctx.store.clone(), TestCtx::config())
        .with_channel(Arc::new(InboxChannel::new(ctx.store.clone())));
    let report = dispatcher.tick().await.expect("default-off tick");
    assert_eq!((report.claimed, report.delivered, report.failed), (1, 0, 0));
    let status: String =
        sqlx::query_scalar("SELECT status FROM notification_messages WHERE id = $1")
            .bind(id)
            .fetch_one(&ctx.pool)
            .await
            .expect("status");
    assert_eq!(status, "inhibited");
    ctx.finish().await;
}

fn transport_message(user: Uuid, method: Method) -> Delivered {
    Delivered {
        id: Uuid::now_v7(),
        user_id: user,
        method,
        targets: vec![],
        payload: json!({
            "notification": { "name": "transport" },
            "user": { "username": "transport", "email": "transport@example.invalid", "name": "Transport" },
            "title": "Subject",
            "body": ".leading\nbody",
            "actions": []
        }),
    }
}

async fn http_server(
    status: u16,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("HTTP listener");
    let addr = listener.local_addr().expect("HTTP address");
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("HTTP accept");
        let request = read_http_request(&mut socket).await;
        let _ = request_tx.send(request);
        socket
            .write_all(
                format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .expect("HTTP response");
    });
    (addr, request_rx, task)
}

async fn read_http_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 1024];
    let mut expected = None;
    loop {
        let read = socket.read(&mut buffer).await.expect("HTTP read");
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read]);
        if expected.is_none()
            && let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
        {
            let headers = String::from_utf8_lossy(&bytes[..header_end]);
            let length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            expected = Some(header_end + 4 + length);
        }
        if expected.is_some_and(|length| bytes.len() >= length) {
            break;
        }
    }
    bytes
}

async fn smtp_server(
    auth_status: u16,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Receiver<Vec<String>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("SMTP listener");
    let addr = listener.local_addr().expect("SMTP address");
    let (commands_tx, commands_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("SMTP accept");
        let mut connection = BufReader::new(stream);
        connection
            .get_mut()
            .write_all(b"220 localhost ESMTP\r\n")
            .await
            .expect("SMTP greeting");
        let mut commands = Vec::new();
        loop {
            let mut line = String::new();
            if connection.read_line(&mut line).await.expect("SMTP read") == 0 {
                break;
            }
            let command = line.trim_end().to_owned();
            if command.starts_with("AUTH") && auth_status != 235 {
                commands.push(command);
                connection
                    .get_mut()
                    .write_all(format!("{auth_status} denied\r\n").as_bytes())
                    .await
                    .expect("SMTP auth response");
                break;
            }
            if command.starts_with("DATA") {
                commands.push(command);
                connection
                    .get_mut()
                    .write_all(b"354 send data\r\n")
                    .await
                    .expect("SMTP data response");
                let mut data = String::new();
                loop {
                    let mut data_line = String::new();
                    connection
                        .read_line(&mut data_line)
                        .await
                        .expect("SMTP data read");
                    if data_line == ".\r\n" || data_line.is_empty() {
                        break;
                    }
                    data.push_str(&data_line);
                }
                commands.push(data);
                connection
                    .get_mut()
                    .write_all(b"250 queued\r\n")
                    .await
                    .expect("SMTP queued response");
                continue;
            }
            let response = if command.starts_with("EHLO") {
                "250-localhost\r\n250 AUTH PLAIN\r\n"
            } else if command.starts_with("AUTH") {
                "235 authenticated\r\n"
            } else if command.starts_with("QUIT") {
                "221 bye\r\n"
            } else {
                "250 ok\r\n"
            };
            let is_quit = command.starts_with("QUIT");
            commands.push(command);
            connection
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .expect("SMTP response");
            if is_quit {
                break;
            }
        }
        let _ = commands_tx.send(commands);
    });
    (addr, commands_rx, task)
}

#[tokio::test]
async fn webhook_transport_posts_coder_envelope_and_classifies_failures() {
    let Some(ctx) = TestCtx::start("nwebhook").await else {
        return;
    };
    let user = ctx.user("webhook", "Webhook").await;
    ctx.template("transport", &[Method::Webhook]).await;
    let (addr, request, server) = http_server(200).await;
    let channel = WebhookChannel::new(
        ctx.store.clone(),
        Url::parse(&format!("http://{addr}/hook")).expect("webhook URL"),
    );
    channel
        .deliver(&transport_message(user, Method::Webhook))
        .await
        .expect("webhook delivery");
    let request =
        String::from_utf8(request.await.expect("captured request")).expect("request text");
    server.await.expect("HTTP server");
    assert!(request.contains("_version"));
    assert!(request.contains("title_markdown"));
    assert!(request.to_ascii_lowercase().contains("x-message-id"));

    let (addr, _, server) = http_server(500).await;
    let channel = WebhookChannel::new(
        ctx.store.clone(),
        Url::parse(&format!("http://{addr}/hook?secret=do-not-log")).expect("webhook URL"),
    );
    let error = channel
        .deliver(&transport_message(user, Method::Webhook))
        .await
        .expect_err("HTTP 500 is retryable");
    assert!(matches!(error, DeliverError::Temporary(_)));
    assert!(!error.to_string().contains("do-not-log"));
    server.await.expect("HTTP failure server");
    ctx.finish().await;
}

#[tokio::test]
async fn smtp_transport_authenticates_dot_stuffs_and_redacts_passwords() {
    let Some(ctx) = TestCtx::start("nsmtp").await else {
        return;
    };
    let user = ctx.user("transport", "Transport").await;
    ctx.template("transport", &[Method::Smtp]).await;
    let make_config = || SmtpChannelConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        username: Some("mailer".to_owned()),
        password: Some("smtp-secret".to_owned()),
        from: Some("notifications@example.invalid".to_owned()),
        start_tls: false,
        tls_server_name: None,
        ca_file: None,
    };
    let (addr, commands, server) = smtp_server(235).await;
    let mut config = make_config();
    config.port = addr.port();
    let debug_config = format!("{config:?}");
    let channel = SmtpChannel::new(ctx.store.clone(), config);
    channel
        .deliver(&transport_message(user, Method::Smtp))
        .await
        .expect("SMTP delivery");
    let commands = commands.await.expect("captured SMTP commands").join("\n");
    server.await.expect("SMTP server");
    assert!(commands.contains("AUTH PLAIN"));
    assert!(commands.contains("..leading"));
    assert!(!debug_config.contains("smtp-secret"));

    let (addr, commands, server) = smtp_server(535).await;
    let mut config = make_config();
    config.port = addr.port();
    let channel = SmtpChannel::new(ctx.store.clone(), config);
    let error = channel
        .deliver(&transport_message(user, Method::Smtp))
        .await
        .expect_err("SMTP 535 is permanent");
    assert!(matches!(error, DeliverError::Permanent(_)));
    assert!(!error.to_string().contains("smtp-secret"));
    let _ = commands.await;
    server.await.expect("SMTP auth failure server");
    ctx.finish().await;
}

#[tokio::test]
async fn external_channels_enforce_pause_and_opt_out_before_network() {
    let Some(ctx) = TestCtx::start("ngates").await else {
        return;
    };
    let user = ctx.user("gates", "Gates").await;
    ctx.template("transport", &[Method::Webhook, Method::Smtp])
        .await;
    let template_id: Uuid =
        sqlx::query_scalar("SELECT id FROM notification_templates WHERE name = 'transport'")
            .fetch_one(&ctx.pool)
            .await
            .expect("template id");
    ctx.store
        .update_preferences(user, &[(template_id, true)].into_iter().collect())
        .await
        .expect("opt out");
    let channel = WebhookChannel::new(
        ctx.store.clone(),
        Url::parse("http://127.0.0.1:9/hook").expect("webhook URL"),
    );
    assert!(matches!(
        channel
            .deliver(&transport_message(user, Method::Webhook))
            .await,
        Err(DeliverError::Inhibited(_))
    ));
    ctx.store
        .update_preferences(user, &[(template_id, false)].into_iter().collect())
        .await
        .expect("opt in");
    ctx.store.set_notifier_paused(true).await.expect("pause");
    assert!(matches!(
        channel
            .deliver(&transport_message(user, Method::Webhook))
            .await,
        Err(DeliverError::Deferred(_))
    ));
    ctx.finish().await;
}

async fn write_test_smtp<S>(stream: &mut S, text: &str) -> Result<(), String>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    stream
        .write_all(text.as_bytes())
        .await
        .map_err(|error| error.to_string())?;
    stream.flush().await.map_err(|error| error.to_string())
}

async fn read_test_smtp<S>(reader: &mut BufReader<S>) -> Result<String, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Err("SMTP test connection closed".to_owned());
    }
    Ok(line)
}

async fn starttls_session<S>(
    mut reader: BufReader<S>,
    commands: Arc<std::sync::Mutex<Vec<String>>>,
    greet: bool,
    offer_starttls: bool,
) -> Result<Option<S>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if greet {
        write_test_smtp(reader.get_mut(), "220 localhost ESMTP\r\n").await?;
    }
    let ehlo = read_test_smtp(&mut reader).await?;
    commands.lock().expect("commands").push(ehlo);
    if offer_starttls {
        write_test_smtp(
            reader.get_mut(),
            "250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n",
        )
        .await?;
        let command = read_test_smtp(&mut reader).await?;
        commands.lock().expect("commands").push(command.clone());
        if !command.starts_with("STARTTLS") {
            return Err("expected STARTTLS".to_owned());
        }
        write_test_smtp(reader.get_mut(), "220 ready for TLS\r\n").await?;
        return Ok(Some(reader.into_inner()));
    }
    write_test_smtp(reader.get_mut(), "250-localhost\r\n250 AUTH PLAIN\r\n").await?;
    loop {
        let command = read_test_smtp(&mut reader).await?;
        if command.starts_with("QUIT") {
            commands.lock().expect("commands").push(command);
            write_test_smtp(reader.get_mut(), "221 bye\r\n").await?;
            break;
        }
        if command.starts_with("DATA") {
            commands.lock().expect("commands").push(command);
            write_test_smtp(reader.get_mut(), "354 send data\r\n").await?;
            let mut data = String::new();
            loop {
                let line = read_test_smtp(&mut reader).await?;
                if line == ".\r\n" {
                    break;
                }
                data.push_str(&line);
            }
            commands.lock().expect("commands").push(data);
            write_test_smtp(reader.get_mut(), "250 queued\r\n").await?;
            continue;
        }
        let response = if command.starts_with("AUTH") {
            "235 authenticated\r\n"
        } else {
            "250 ok\r\n"
        };
        commands.lock().expect("commands").push(command);
        write_test_smtp(reader.get_mut(), response).await?;
    }
    Ok(None)
}

fn starttls_material() -> (String, String, String) {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("CA key");
    let mut ca_params =
        rcgen::CertificateParams::new(vec!["starttls-ca".to_owned()]).expect("CA params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("CA certificate");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("server key");
    let mut server_params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("server params");
    server_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let server = server_params
        .signed_by(&server_key, &issuer)
        .expect("server certificate");
    (ca.pem(), server.pem(), server_key.serialize_pem())
}

fn starttls_acceptor(cert_pem: &str, key_pem: &str) -> TlsAcceptor {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(cert_pem.as_bytes()))
        .map(|cert| cert.expect("certificate"))
        .collect::<Vec<_>>();
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_pem.as_bytes()))
        .expect("private key")
        .expect("private key");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("TLS identity");
    TlsAcceptor::from(Arc::new(config))
}

async fn starttls_server(
    cert_pem: String,
    key_pem: String,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Receiver<Vec<String>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("STARTTLS listener");
    let addr = listener.local_addr().expect("STARTTLS address");
    let acceptor = starttls_acceptor(&cert_pem, &key_pem);
    let (commands_tx, commands_rx) = tokio::sync::oneshot::channel();
    let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task_commands = Arc::clone(&commands);
    let task = tokio::spawn(async move {
        let result = async {
            let (stream, _) = listener.accept().await.map_err(|error| error.to_string())?;
            let inner = starttls_session(
                BufReader::new(stream),
                Arc::clone(&task_commands),
                true,
                true,
            )
            .await?
            .ok_or_else(|| "STARTTLS was not negotiated".to_owned())?;
            let tls = acceptor
                .accept(inner)
                .await
                .map_err(|error| error.to_string())?;
            starttls_session(
                BufReader::new(tls),
                Arc::clone(&task_commands),
                false,
                false,
            )
            .await?;
            Ok::<(), String>(())
        }
        .await;
        let _ = commands_tx.send(commands.lock().expect("commands").clone());
        result.expect("STARTTLS test server");
    });
    (addr, commands_rx, task)
}

fn starttls_test_config(port: u16, ca_file: &std::path::Path) -> SmtpChannelConfig {
    SmtpChannelConfig {
        host: "127.0.0.1".to_owned(),
        port,
        username: Some("mailer".to_owned()),
        password: Some("smtp-secret".to_owned()),
        from: Some("notifications@example.invalid".to_owned()),
        start_tls: true,
        tls_server_name: Some("localhost".to_owned()),
        ca_file: Some(ca_file.to_owned()),
    }
}

#[tokio::test]
async fn starttls_verifies_tls_and_refuses_plaintext_fallback() {
    let Some(ctx) = TestCtx::start("nstarttls").await else {
        return;
    };
    let user = ctx.user("starttls", "Start TLS").await;
    ctx.template("transport", &[Method::Smtp]).await;
    let (ca_pem, cert_pem, key_pem) = starttls_material();
    let mut ca_file = tempfile::NamedTempFile::new().expect("CA temp file");
    ca_file.write_all(ca_pem.as_bytes()).expect("write CA");
    let (addr, commands, server) = starttls_server(cert_pem, key_pem).await;
    let channel = SmtpChannel::new(
        ctx.store.clone(),
        starttls_test_config(addr.port(), ca_file.path()),
    );
    channel
        .deliver(&transport_message(user, Method::Smtp))
        .await
        .expect("verified STARTTLS delivery");
    let commands = commands.await.expect("STARTTLS commands").join("\n");
    server.await.expect("STARTTLS server");
    assert!(commands.contains("STARTTLS"));
    assert!(commands.contains("AUTH PLAIN"));
    assert!(commands.contains("MAIL FROM"));

    let (addr, commands, server) = smtp_server(235).await;
    let mut config = starttls_test_config(addr.port(), ca_file.path());
    config.tls_server_name = None;
    config.ca_file = None;
    let channel = SmtpChannel::new(ctx.store.clone(), config);
    let error = channel
        .deliver(&transport_message(user, Method::Smtp))
        .await
        .expect_err("missing STARTTLS must not downgrade");
    assert!(error.to_string().contains("refusing plaintext fallback"));
    let commands = commands.await.expect("plaintext commands").join("\n");
    assert!(!commands.contains("MAIL FROM"));
    server.await.expect("plaintext server");
    ctx.finish().await;
}

#[tokio::test]
async fn starttls_rejects_wrong_hostname_and_untrusted_ca() {
    let Some(ctx) = TestCtx::start("nstarttlsverify").await else {
        return;
    };
    let user = ctx.user("starttlsverify", "Start TLS Verify").await;
    ctx.template("transport", &[Method::Smtp]).await;
    let (ca_pem, cert_pem, key_pem) = starttls_material();
    let (other_ca_pem, _, _) = starttls_material();
    for (server_name, trusted_ca) in [("wrong.example", ca_pem), ("localhost", other_ca_pem)] {
        let mut ca_file = tempfile::NamedTempFile::new().expect("CA temp file");
        ca_file.write_all(trusted_ca.as_bytes()).expect("write CA");
        let (addr, commands, server) = starttls_server(cert_pem.clone(), key_pem.clone()).await;
        let mut config = starttls_test_config(addr.port(), ca_file.path());
        config.tls_server_name = Some(server_name.to_owned());
        let channel = SmtpChannel::new(ctx.store.clone(), config);
        let error = channel
            .deliver(&transport_message(user, Method::Smtp))
            .await
            .expect_err("certificate and hostname verification must fail closed");
        assert!(
            error
                .to_string()
                .contains("certificate or hostname verification failed")
        );
        let commands = commands.await.expect("failed TLS commands").join("\n");
        assert!(!commands.contains("MAIL FROM"));
        let _ = server.await;
    }
    ctx.finish().await;
}
