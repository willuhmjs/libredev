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
