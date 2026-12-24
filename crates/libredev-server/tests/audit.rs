use std::{
    io::Write,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use chrono::DateTime;
use hmac::{Hmac, KeyInit, Mac};
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::audit::{
    AuditAction, AuditEvent, AuditExportError, AuditFilters, AuditRecorder, AuditResource,
    AuditResourceType, AuditStore, Auditor, SqlAuditStore, StdoutAuditor, WebhookAuditor,
    WebhookConfig,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

#[derive(Serialize)]
struct AuditRow {
    name: String,
    updated_at: String,
    token: String,
    password_hash: String,
}

libredev_server::impl_audit!(AuditRow, {
    "name" => track,
    "updated_at" => ignore,
    "token" => secret,
    "password_hash" => hashed,
});

#[derive(Clone, Default)]
struct RecordingAuditor {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl RecordingAuditor {
    fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Auditor for RecordingAuditor {
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
        Ok(())
    }
}

async fn row_count(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(pool)
        .await
        .expect("count audit rows")
}

async fn event_by_request_id(store: &SqlAuditStore, request_id: &str) -> AuditEvent {
    let page = store
        .search(&AuditFilters {
            request_id: Some(request_id.to_owned()),
            ..AuditFilters::default()
        })
        .await
        .expect("read stored event");
    assert_eq!(page.total, 1);
    page.audits.into_iter().next().expect("one stored event")
}

#[tokio::test]
async fn postgres_transaction_preserves_diff_status_and_defers_export() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for audit integration test");
    let db = pg
        .fresh_db("audit_integration")
        .await
        .expect("fresh database");
    let pool = db.single_pool().expect("database pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");

    let exporter = RecordingAuditor::default();
    let recorder = AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())))
        .without_exporters()
        .with_exporter(Arc::new(exporter.clone()));
    let row = AuditRow {
        name: "ada".to_owned(),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
        token: "plain-text-token".to_owned(),
        password_hash: "private-password-hash".to_owned(),
    };
    let event = AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(AuditResourceType::User, Uuid::new_v4().to_string())
            .with_target("ada")
            .in_organization(Uuid::new_v4()),
    )
    .with_request_id("create-request")
    .with_audit_diff(None, Some(&row))
    .expect("create diff");

    let mut tx = pool.begin().await.expect("begin rolled-back transaction");
    recorder
        .record_tx(&mut tx, &event)
        .await
        .expect("record in transaction");
    let inside: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&mut *tx)
        .await
        .expect("count inside transaction");
    assert_eq!(inside, 1);
    assert!(exporter.events().is_empty(), "export precedes commit");
    tx.rollback().await.expect("roll back domain transaction");
    assert_eq!(row_count(&pool).await, 0, "rollback removed audit row");
    assert!(
        exporter.events().is_empty(),
        "rolled-back event was exported"
    );

    let mut tx = pool.begin().await.expect("begin committed transaction");
    recorder
        .record_tx(&mut tx, &event)
        .await
        .expect("record in transaction");
    tx.commit().await.expect("commit domain transaction");
    assert_eq!(row_count(&pool).await, 1, "commit retained audit row");
    assert!(
        exporter.events().is_empty(),
        "transaction recording exported before the caller's post-commit hook"
    );
    recorder.export(&event).await;
    assert_eq!(exporter.events().len(), 1, "post-commit export ran once");

    let store = SqlAuditStore::new(pool.clone());
    let stored = event_by_request_id(&store, "create-request").await;
    assert_eq!(stored.diff["name"].old, None, "create uses the zero row");
    assert_eq!(stored.diff["name"].new, Some(json!("ada")));
    assert!(!stored.diff.contains_key("updated_at"));
    for field in ["token", "password_hash"] {
        assert!(stored.diff[field].secret);
        assert_eq!(stored.diff[field].old, None);
        assert_eq!(stored.diff[field].new, None);
    }
    let rendered_diff = serde_json::to_string(&stored.diff).expect("render diff");
    assert!(!rendered_diff.contains("plain-text-token"));
    assert!(!rendered_diff.contains("private-password-hash"));

    let failed = AuditEvent::background(
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::User, Uuid::new_v4().to_string()).with_target("ada"),
    )
    .with_request_id("failed-request")
    .with_status_code(400);
    recorder
        .record(&failed)
        .await
        .expect("record failed attempt");
    let stored = event_by_request_id(&store, "failed-request").await;
    assert_eq!(stored.status_code, 400);
    assert!(
        stored
            .description
            .contains("unsuccessfully attempted to delete")
    );
    assert_eq!(
        exporter.events().len(),
        2,
        "standalone record exported after write"
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn exported_event(id: u128) -> AuditEvent {
    let mut event = AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(AuditResourceType::User, format!("user-{id}")).with_target("ada"),
    )
    .with_time(DateTime::from_timestamp_micros(1_700_000_000_000_000).expect("timestamp"))
    .with_request_id("request-1");
    event.id = Uuid::from_u128(id);
    event
}

#[tokio::test]
async fn stdout_emits_the_exact_json_line_contract() {
    let writer = SharedWriter::default();
    let output = writer.0.clone();
    StdoutAuditor::with_writer(writer)
        .export(&exported_event(7))
        .await
        .expect("stdout export");
    let bytes = output
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(bytes.ends_with(b"\n"));
    assert_eq!(bytes.split(|byte| *byte == b'\n').count(), 2);
    let actual: Value = serde_json::from_slice(&bytes).expect("JSON line");
    let expected = json!({
        "id": "00000000-0000-0000-0000-000000000007",
        "request_id": "request-1",
        "time": "2023-11-14T22:13:20Z",
        "ip": "",
        "user_agent": "",
        "resource_type": "user",
        "resource_id": "user-7",
        "resource_target": "ada",
        "resource_icon": "",
        "action": "create",
        "diff": {},
        "status_code": 200,
        "additional_fields": {},
        "description": "unknown created user ada",
        "resource_link": "",
        "is_deleted": false,
        "organization": null,
        "user": null
    });
    assert_eq!(actual, expected);
}

#[derive(Debug)]
struct RecordedRequest {
    headers: HeaderMap,
    body: Bytes,
}

#[derive(Clone, Default)]
struct WebhookState {
    attempts: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

async fn webhook_handler(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let attempt = state.attempts.fetch_add(1, Ordering::SeqCst);
    state
        .requests
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(RecordedRequest { headers, body });
    if attempt == 0 {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::NO_CONTENT
    }
}

fn independent_signature(key: &[u8], timestamp: &str, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

#[tokio::test]
async fn webhook_posts_signed_batches_and_retries_server_errors() {
    let state = WebhookState::default();
    let attempts = state.attempts.clone();
    let recorded = state.requests.clone();
    let app = Router::new()
        .route("/hook", post(webhook_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook listener");
    let address = listener.local_addr().expect("webhook address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve webhook");
    });

    WebhookAuditor::from_url(format!("http://{address}/hook"), "signing-key")
        .with_config(WebhookConfig {
            batch_size: 2,
            max_attempts: 2,
            initial_backoff: Duration::from_millis(1),
            allow_private_networks: true,
        })
        .export_batch(&[exported_event(1), exported_event(2), exported_event(3)])
        .await
        .expect("retry succeeds");
    server.abort();

    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let requests = recorded
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let batch_sizes = requests
        .iter()
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).expect("request JSON");
            let timestamp = request.headers["x-libredev-timestamp"]
                .to_str()
                .expect("timestamp header");
            let signature = request.headers["x-libredev-signature"]
                .to_str()
                .expect("signature header");
            let expected = independent_signature(b"signing-key", timestamp, &request.body);
            assert_eq!(signature, format!("sha256={expected}"));
            body["events"].as_array().expect("event batch").len()
        })
        .collect::<Vec<_>>();
    assert_eq!(batch_sizes, [2, 2, 1]);
}

/// Recorder+outbox fixture over one migrated database, with test-friendly
/// timings (zero backoff/lease) so retry passes run deterministically.
async fn outbox_fixture_with_backoff(
    pg: &TestPg,
    tag: &str,
    max_attempts: i32,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> (
    libredev_db::FreshDb,
    sqlx::PgPool,
    Arc<libredev_server::audit::AuditOutbox>,
) {
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("database pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    let outbox = Arc::new(
        libredev_server::audit::AuditOutbox::new(pool.clone()).with_config(
            libredev_server::audit::OutboxConfig {
                batch_size: 50,
                max_attempts,
                initial_backoff,
                max_backoff,
                claim_lease: Duration::ZERO,
            },
        ),
    );
    (db, pool, outbox)
}

async fn outbox_fixture(
    pg: &TestPg,
    tag: &str,
    max_attempts: i32,
) -> (
    libredev_db::FreshDb,
    sqlx::PgPool,
    Arc<libredev_server::audit::AuditOutbox>,
) {
    outbox_fixture_with_backoff(pg, tag, max_attempts, Duration::ZERO, Duration::ZERO).await
}

fn queue_event(request_id: &str) -> AuditEvent {
    AuditEvent::background(
        AuditAction::Create,
        AuditResource::new(AuditResourceType::User, Uuid::new_v4().to_string())
            .with_target("ada")
            .in_organization(Uuid::new_v4()),
    )
    .with_request_id(request_id)
    .with_actor_id(Uuid::new_v4())
}

async fn outbox_rows(pool: &sqlx::PgPool, state: &str) -> Vec<(i64, i32, String)> {
    sqlx::query_as::<_, (i64, i32, String)>(
        "SELECT id, attempts, last_error FROM audit_export_outbox WHERE state = $1 ORDER BY id",
    )
    .bind(state)
    .fetch_all(pool)
    .await
    .expect("read outbox rows")
}

#[derive(Clone, Default)]
struct SwitchAuditor {
    events: Arc<Mutex<Vec<AuditEvent>>>,
    fail: Arc<AtomicUsize>,
}

impl SwitchAuditor {
    fn set_failing(&self, failing: bool) {
        self.fail.store(usize::from(failing), Ordering::SeqCst);
    }

    fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Auditor for SwitchAuditor {
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError> {
        if self.fail.load(Ordering::SeqCst) > 0 {
            return Err(AuditExportError::Transport("exporter is down".to_owned()));
        }
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
        Ok(())
    }
}

/// The outbox closes the mutation/export crash window end to end: rollback
/// erases audit row and queue row together, a committed transaction keeps
/// both with no inline export, and a fresh dispatcher in a "new process"
/// delivers exactly the committed event with its internal join keys restored.
#[tokio::test]
async fn outbox_survives_rollback_and_a_dispatcher_restart_delivers_committed_events() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox crash-window test");
    let (db, pool, outbox) = outbox_fixture(&pg, "audit_outbox_crash_window", 12).await;
    let exporter = SwitchAuditor::default();
    let recorder = AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())))
        .without_exporters()
        .with_exporter(Arc::new(exporter.clone()))
        .with_outbox(Arc::clone(&outbox));

    // Rolled-back transaction: neither trail row survives.
    let event = queue_event("rolled-back");
    let mut tx = pool.begin().await.expect("begin");
    recorder
        .record_tx(&mut tx, &event)
        .await
        .expect("record in transaction");
    let pending_inside: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
        .fetch_one(&mut *tx)
        .await
        .expect("count inside transaction");
    assert_eq!(
        pending_inside, 1,
        "queue row is visible inside the transaction"
    );
    tx.rollback().await.expect("roll back");
    assert_eq!(row_count(&pool).await, 0, "rollback removed the audit row");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_export_outbox")
            .fetch_one(&pool)
            .await
            .expect("count outbox rows"),
        0,
        "rollback removed the queue row"
    );
    assert!(exporter.events().is_empty());

    // Committed transaction: both rows durable, export still pending.
    let committed = queue_event("committed");
    let mut tx = pool.begin().await.expect("begin");
    recorder
        .record_tx(&mut tx, &committed)
        .await
        .expect("record in transaction");
    tx.commit().await.expect("commit");
    assert_eq!(row_count(&pool).await, 1);
    assert_eq!(outbox_rows(&pool, "pending").await.len(), 1);
    assert!(
        exporter.events().is_empty(),
        "commit must not export inline; the dispatcher owns delivery"
    );

    // A fresh dispatcher built from the outbox and exporters (the crashed
    // process restarted) delivers exactly the committed event.
    let dispatcher = libredev_server::audit::AuditDispatcher::new(
        Arc::clone(&outbox),
        vec![Arc::new(exporter.clone())],
    );
    let report = dispatcher.dispatch_once().await.expect("dispatch pass");
    assert_eq!(report.claimed, 1);
    assert_eq!(report.published, 1);
    assert_eq!(report.retried, 0);
    assert_eq!(report.dead, 0);
    assert!(outbox_rows(&pool, "pending").await.is_empty());
    let delivered = exporter.events();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].id, committed.id);
    assert_eq!(delivered[0].request_id, "committed");
    assert_eq!(
        delivered[0].user_id, committed.user_id,
        "actor id is restored from the queue column"
    );
    assert_eq!(
        delivered[0].organization_id, committed.organization_id,
        "organization id is restored from the queue column"
    );
    let audit_row_still_there: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_logs WHERE id = $1)")
            .bind(committed.id)
            .fetch_one(&pool)
            .await
            .expect("audit row lookup");
    assert!(
        audit_row_still_there,
        "delivery never removes the durable row"
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

/// Exporter outage: the failed row retries with its attempt budget while the
/// ordered stream head-blocks (no later event overtakes it); after recovery
/// every event is delivered once, in insertion order.
#[tokio::test]
async fn dispatcher_retries_failed_rows_and_preserves_delivery_order() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox retry test");
    let (db, pool, outbox) = outbox_fixture(&pg, "audit_outbox_retry", 3).await;
    let exporter = SwitchAuditor::default();
    exporter.set_failing(true);
    let dispatcher = libredev_server::audit::AuditDispatcher::new(
        Arc::clone(&outbox),
        vec![Arc::new(exporter.clone())],
    );

    let first = queue_event("queue-first");
    let second = queue_event("queue-second");
    outbox
        .record_and_enqueue(&first)
        .await
        .expect("enqueue first");
    outbox
        .record_and_enqueue(&second)
        .await
        .expect("enqueue second");

    // Pass 1: the head fails; the second row is claimed but must not be
    // delivered ahead of it.
    let report = dispatcher.dispatch_once().await.expect("pass 1");
    assert_eq!(report.claimed, 2);
    assert_eq!(report.published, 0);
    assert_eq!(report.dead, 0);
    assert_eq!(report.retried, 2, "failed row plus head-blocked tail");
    assert!(
        exporter.events().is_empty(),
        "nothing overtakes the failed head"
    );
    let rows = outbox_rows(&pool, "pending").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, 1, "first row burned one attempt");
    assert!(
        rows[0].2.contains("exporter is down"),
        "transport reason recorded: {}",
        rows[0].2
    );
    assert_eq!(rows[1].1, 1, "the blocked row also consumed its claim");

    // Pass 2: still down; attempts climb toward the budget.
    let report = dispatcher.dispatch_once().await.expect("pass 2");
    assert_eq!(report.published, 0);
    assert_eq!(exporter.events().len(), 0);
    let rows = outbox_rows(&pool, "pending").await;
    assert_eq!(rows[0].1, 2, "second claim burned a second attempt");

    // Recovery: both rows land exactly once, in commit order.
    exporter.set_failing(false);
    let report = dispatcher.dispatch_once().await.expect("pass 3");
    assert_eq!(report.claimed, 2);
    assert_eq!(report.published, 2);
    assert!(outbox_rows(&pool, "pending").await.is_empty());
    let ids = exporter
        .events()
        .into_iter()
        .map(|event| event.request_id)
        .collect::<Vec<_>>();
    assert_eq!(ids, ["queue-first", "queue-second"], "delivery order held");

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

/// A failed row reschedules with a doubling delay that the claim query
/// honors: it stays invisible until its backoff window elapses, and each
/// further failure doubles the window up to the cap.
#[tokio::test]
async fn dispatcher_reschedules_failed_rows_with_exponential_backoff() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox backoff test");
    let (db, pool, outbox) = outbox_fixture_with_backoff(
        &pg,
        "audit_outbox_backoff",
        12,
        Duration::from_secs(60),
        Duration::from_secs(240),
    )
    .await;
    let exporter = SwitchAuditor::default();
    exporter.set_failing(true);
    let dispatcher = libredev_server::audit::AuditDispatcher::new(
        Arc::clone(&outbox),
        vec![Arc::new(exporter.clone())],
    );
    outbox
        .record_and_enqueue(&queue_event("backoff-row"))
        .await
        .expect("enqueue");

    // First failure waits one initial window.
    dispatcher.dispatch_once().await.expect("pass 1");
    let first = scheduled_delay(&pool).await;
    assert!((55.0..=61.0).contains(&first), "initial window: {first}s");
    // Not due yet: the claim leaves it alone.
    let idle = dispatcher.dispatch_once().await.expect("pass 2 (not due)");
    assert_eq!(idle.claimed, 0, "backoff hides the row from claims");

    // Simulate the window elapsing; the second failure doubles it.
    sqlx::query("UPDATE audit_export_outbox SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .expect("age the row");
    dispatcher.dispatch_once().await.expect("pass 3");
    let second = scheduled_delay(&pool).await;
    assert!(
        (115.0..=121.0).contains(&second),
        "doubled window: {second}s"
    );

    // Doubling stops at the configured cap.
    sqlx::query("UPDATE audit_export_outbox SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .expect("age the row");
    dispatcher.dispatch_once().await.expect("pass 4");
    let third = scheduled_delay(&pool).await;
    assert!((235.0..=241.0).contains(&third), "capped window: {third}s");
    sqlx::query("UPDATE audit_export_outbox SET next_attempt_at = now()")
        .execute(&pool)
        .await
        .expect("age the row");
    dispatcher.dispatch_once().await.expect("pass 5");
    let fourth = scheduled_delay(&pool).await;
    assert!((235.0..=241.0).contains(&fourth), "stays at cap: {fourth}s");

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

async fn scheduled_delay(pool: &sqlx::PgPool) -> f64 {
    sqlx::query_scalar::<_, f64>(
        "SELECT EXTRACT(EPOCH FROM (next_attempt_at - now()))::float8 FROM audit_export_outbox",
    )
    .fetch_one(pool)
    .await
    .expect("read scheduled delay")
}

/// Poison payloads never reach exporters: they are quarantined as `dead` with
/// the failure reason, rows that exhaust the attempt budget join them, and
/// operator requeue returns everything to the pending queue.
#[tokio::test]
async fn dispatcher_quarantines_poison_and_exhausted_rows_until_requeued() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox quarantine test");
    let (db, pool, outbox) = outbox_fixture(&pg, "audit_outbox_quarantine", 2).await;
    let exporter = SwitchAuditor::default();
    exporter.set_failing(true);
    let dispatcher = libredev_server::audit::AuditDispatcher::new(
        Arc::clone(&outbox),
        vec![Arc::new(exporter.clone())],
    );

    // Head row: payload that cannot deserialize into an AuditEvent.
    sqlx::query(
        "INSERT INTO audit_export_outbox (audit_id, occurred_at, payload)
         VALUES ($1, now(), '{\"bogus\": true}')",
    )
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("insert poison row");
    let good = queue_event("quarantine-good");
    outbox
        .record_and_enqueue(&good)
        .await
        .expect("enqueue good event");

    // Pass 1: poison quarantined without an export attempt; the healthy row
    // fails once and retries (max_attempts = 2).
    let report = dispatcher.dispatch_once().await.expect("pass 1");
    assert_eq!(report.claimed, 2);
    assert_eq!(report.dead, 1, "poison row quarantined immediately");
    assert_eq!(report.retried, 1);
    assert!(exporter.events().is_empty());
    let dead = outbox_rows(&pool, "dead").await;
    assert_eq!(dead.len(), 1);
    assert!(
        dead[0].2.contains("deserializ"),
        "reason recorded: {}",
        dead[0].2
    );

    // Pass 2: second failure exhausts the budget for the healthy row.
    let report = dispatcher.dispatch_once().await.expect("pass 2");
    assert_eq!(report.dead, 1, "exhausted row quarantined");
    assert_eq!(report.published, 0);
    assert_eq!(outbox.count_dead().await.expect("count dead"), 2);
    assert!(
        outbox_rows(&pool, "dead").await[1]
            .2
            .contains("exporter is down"),
        "transport reason recorded on quarantine: {}",
        outbox_rows(&pool, "dead").await[1].2
    );

    // Operator recovery: exporter fixed, quarantine requeued with a fresh
    // attempt budget; the healthy row delivers, the poison re-quarantines.
    exporter.set_failing(false);
    let requeued = outbox.requeue_dead(10).await.expect("requeue dead");
    assert_eq!(requeued, 2);
    let report = dispatcher.dispatch_once().await.expect("pass 3");
    assert_eq!(report.published, 1, "only the healthy row delivers");
    assert_eq!(report.dead, 1, "poison row cannot be saved by requeue");
    assert_eq!(outbox.count_pending().await.expect("count pending"), 0);
    let delivered = exporter.events();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].request_id, "quarantine-good");

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

/// The production composition path end to end: an exporter built by
/// `audit_webhook_exporter` from an `[audit.webhook]` deployment config
/// delivers through the outbox dispatcher. While the sink is down, the row
/// stays pending and retries; after recovery it arrives exactly once, in a
/// request verifiably signed with the configured key. The same config's
/// loopback URL stays blocked by the SSRF guard when
/// `allow_private_networks` is off, and export errors never echo the key.
#[tokio::test]
async fn deployment_configured_webhook_exporter_retries_through_the_outbox() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for outbox webhook test");
    let (db, pool, outbox) = outbox_fixture(&pg, "audit_outbox_webhook", 12).await;

    let state = WebhookState::default();
    let attempts = state.attempts.clone();
    let recorded = state.requests.clone();
    let app = Router::new()
        .route("/hook", post(webhook_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook listener");
    let address = listener.local_addr().expect("webhook address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve webhook");
    });

    // SSRF default: without the explicit private-network opt-in the very
    // same endpoint is refused, and the refusal never echoes the key.
    // (HTTPS so the private-address guard, not the scheme policy, rejects it.)
    let signing_key = "outbox-signing-key";
    let webhook_settings = libredev_config::AuditWebhookConfig {
        endpoint: libredev_config::SecretString::new(format!("http://{address}/hook")),
        signing_key: libredev_config::SecretString::new(signing_key),
        batch_size: 100,
        max_attempts: 1,
        initial_backoff: Duration::ZERO,
        allow_private_networks: true,
    };
    let webhook = libredev_server::audit_webhook_exporter(&webhook_settings);
    let blocked = libredev_server::audit_webhook_exporter(&libredev_config::AuditWebhookConfig {
        endpoint: libredev_config::SecretString::new(format!("https://{address}/hook")),
        allow_private_networks: false,
        ..webhook_settings.clone()
    });
    let error = blocked
        .export(&queue_event("ssrf-default"))
        .await
        .expect_err("loopback blocked by default");
    assert!(
        matches!(error, AuditExportError::SSRF(_)),
        "expected SSRF, got {error}"
    );
    assert!(
        !error.to_string().contains(signing_key),
        "SSRF error echoed the signing key: {error}"
    );

    let event = queue_event("webhook-dispatch");
    outbox
        .record_and_enqueue(&event)
        .await
        .expect("enqueue event");
    let dispatcher =
        libredev_server::audit::AuditDispatcher::new(Arc::clone(&outbox), vec![Arc::new(webhook)]);

    // Pass 1: the sink 500s; the queue row survives with its failure reason.
    let report = dispatcher.dispatch_once().await.expect("pass 1");
    assert_eq!(report.published, 0);
    assert_eq!(report.retried, 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    let rows = outbox_rows(&pool, "pending").await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].2.contains("HTTP 500"), "reason: {}", rows[0].2);

    // Pass 2: the sink recovers; the queued event is delivered once, signed
    // with the configured key, carrying the original event id.
    let report = dispatcher.dispatch_once().await.expect("pass 2");
    assert_eq!(report.published, 1);
    assert!(outbox_rows(&pool, "pending").await.is_empty());
    server.abort();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let requests = recorded
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(requests.len(), 2, "one request per dispatch attempt");
    let delivered = &requests[1];
    let timestamp = delivered.headers["x-libredev-timestamp"]
        .to_str()
        .expect("timestamp header");
    let signature = delivered.headers["x-libredev-signature"]
        .to_str()
        .expect("signature header");
    let expected = independent_signature(signing_key.as_bytes(), timestamp, &delivered.body);
    assert_eq!(signature, format!("sha256={expected}"));
    let body: Value = serde_json::from_slice(&delivered.body).expect("request JSON");
    assert_eq!(
        body["events"][0]["id"],
        serde_json::json!(event.id.to_string())
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}
