//! Realtime transport acceptance tests (spec 21 sections 2.1-2.5).
//!
//! Pure-in-process scenarios cover the pubsub contract (payload cap, queue
//! overflow with the `Dropped` signal), the connection-cap registry, and
//! the pre-101 WebSocket guard chain (drain 503 + Retry-After, Origin 403,
//! auth 401) plus the SSE auth gate and the health section.
//!
//! The Postgres scenarios (same harness as `notify_pg.rs`: `TestPg` held
//! for the fixture's whole life so container teardown cannot race the
//! test) prove the parts that need real rows and a live stream: workspace
//! RBAC on the events route, exact `Last-Event-ID` resume, wake-driven
//! notification delivery, and the terminal drain `resync`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::realtime::pubsub::{Event, Publisher, Pubsub, Subscriber, handler};
use libredev_server::realtime::{
    AtCapacity, MAX_PAYLOAD_BYTES, RealtimeHub, RealtimeOptions, StreamKind, StreamRegistry, Topic,
};
use libredev_server::{AppState, health, realtime};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

fn test_hub() -> RealtimeHub {
    RealtimeHub::in_memory(RealtimeOptions::default())
}

// ---------------------------------------------------------------------------
// In-process pubsub contract (spec 21 section 2.1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oversized_publish_is_rejected_at_the_cap() {
    let hub = test_hub();
    let error = hub
        .pubsub()
        .publish(
            &Topic::notification(Uuid::now_v7()),
            &vec![b'x'; MAX_PAYLOAD_BYTES + 1],
        )
        .await
        .expect_err("oversize must be rejected");
    assert_eq!(error.code(), libredev_common::Code::EntityTooLarge);
    assert_eq!(hub.pubsub().health().oversized_rejected, 1);
    // Exactly at the cap is accepted (the cap is the Postgres wire limit).
    hub.pubsub()
        .publish(
            &Topic::notification(Uuid::now_v7()),
            &vec![b'x'; MAX_PAYLOAD_BYTES],
        )
        .await
        .expect("at-cap publish");
}

#[tokio::test(start_paused = true)]
async fn queue_overflow_signals_dropped_never_blocks_the_publisher() {
    let pubsub = libredev_server::realtime::pubsub::InMemoryPubsub::new(8);
    let topic = Topic::agent_metadata(Uuid::now_v7());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let sink = handler(move |event: Event| {
        let tx = tx.clone();
        async move {
            tx.send(matches!(event, Event::Dropped { .. })).ok();
            // A *slow* consumer (not a wedged one): the queue still
            // overflows under 16 publishes, and the test's final sleep
            // lets this drain fully on the paused clock.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let _sub = pubsub
        .subscribe_with_capacity(&topic, sink, 4)
        .await
        .expect("subscribe");
    for _ in 0..16 {
        tokio::time::timeout(Duration::from_secs(1), pubsub.publish(&topic, b"wake"))
            .await
            .expect("publish never blocks on a full subscriber queue")
            .expect("publish ok");
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        pubsub.health().dropped > 0,
        "overflow must count drops and signal Dropped"
    );
    let mut flags = Vec::new();
    while let Ok(flag) = rx.try_recv() {
        flags.push(flag);
    }
    assert!(
        flags.first() == Some(&false) && flags.iter().any(|dropped| *dropped),
        "the queue delivers payloads and then the Dropped signal (never a stall)"
    );
}

#[test]
fn topic_grammar_rejects_injection_and_wildcards() {
    assert!(Topic::parse("workspace_updates:all").is_ok());
    assert!(Topic::parse("agent_logs:0193ab7e-0000-7000-8000-000000000000").is_ok());
    assert!(Topic::parse("bad;channel").is_err(), "statement injection");
    assert!(Topic::parse("wild*card").is_err(), "wildcards are not v1");
    assert!(Topic::parse("").is_err(), "empty channel");
    assert!(Topic::parse(&"a".repeat(256)).is_err(), "length cap");
}

// ---------------------------------------------------------------------------
// Registry caps and health (spec 21 sections 2.4/2.1)
// ---------------------------------------------------------------------------

#[test]
fn connection_caps_reject_admission_not_eviction() {
    let registry = StreamRegistry::new(&RealtimeOptions {
        ws_max_connections: 1,
        ws_max_connections_per_user: 1,
        sse_max_streams_per_user: 2,
        ..RealtimeOptions::default()
    });
    let user_a = Uuid::now_v7();
    let user_b = Uuid::now_v7();
    let _ws = registry
        .register(StreamKind::Websocket, user_a)
        .expect("first ws admitted");
    assert!(
        matches!(
            registry.register(StreamKind::Websocket, user_b),
            Err(AtCapacity)
        ),
        "global cap"
    );
    let _sse1 = registry
        .register(StreamKind::Sse, user_a)
        .expect("sse is separate from ws");
    let sse2 = registry
        .register(StreamKind::Sse, user_a)
        .expect("second sse");
    assert!(
        matches!(registry.register(StreamKind::Sse, user_a), Err(AtCapacity)),
        "per-user sse cap"
    );
    drop(sse2);
    registry
        .register(StreamKind::Sse, user_a)
        .expect("capacity returns on drop");
}

#[tokio::test]
async fn health_report_carries_the_realtime_section() {
    let hub = test_hub();
    let report = health::build_report_with_realtime(
        None,
        &libredev_server::health::UnwiredMesh,
        "0.0.0-test",
        Some(&hub),
        libredev_config::HealthConfig::default().check_threshold_database,
    )
    .await;
    let section = report
        .sections
        .iter()
        .find(|section| {
            serde_json::to_value(section.section).expect("wire value")
                == serde_json::json!("realtime")
        })
        .expect("realtime section");
    assert_eq!(
        serde_json::to_value(section.severity).expect("wire value"),
        serde_json::json!("ok")
    );
    assert_eq!(section.detail["backend"], serde_json::json!("memory"));
    assert_eq!(
        section.detail["listener_connected"],
        serde_json::json!(true)
    );
}

// ---------------------------------------------------------------------------
// Guard chain (spec 21 section 2.3): every rejection is a plain HTTP
// answer, produced before any 101 exists.
// ---------------------------------------------------------------------------

fn guard_state() -> (AppState, AuthService) {
    let config = libredev_config::Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(auth_store, &config);
    let state = AppState::new(config).with_realtime(test_hub());
    (state, auth)
}

fn ws_request(uri: &str, origin: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(uri)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13");
    if let Some(origin) = origin {
        builder = builder.header(
            "origin",
            HeaderValue::from_str(origin).expect("origin header"),
        );
    }
    builder.body(Body::empty()).expect("request")
}

#[tokio::test]
async fn ws_guards_answer_before_the_upgrade() {
    let (state, auth) = guard_state();
    // AppState clones share the drain flag (Arc inside DrainState), so
    // marking this clone draining gates the router below too.
    let drain_state = state.clone();
    let app = Router::new()
        .nest(
            "/api/v1",
            realtime::routes()
                .layer(AddExtensionLayer::new(auth))
                .with_state(state.clone()),
        )
        .with_state(state);

    // Unauthenticated upgrade: 401, never a 101.
    let response = app
        .clone()
        .oneshot(ws_request("/api/v1/notifications/stream-ws", None))
        .await
        .expect("service");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Cross-origin upgrade (browsers): 403, before any credential is even
    // looked at.
    let response = app
        .clone()
        .oneshot(ws_request(
            "/api/v1/notifications/stream-ws",
            Some("https://evil.example"),
        ))
        .await
        .expect("service");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Drain gate first: 503 + Retry-After even ahead of Origin/auth.
    drain_state.drain.mark_draining();
    let response = app
        .oneshot(ws_request(
            "/api/v1/workspaces/0193ab7e-0000-7000-8000-000000000000/events-ws",
            Some("https://evil.example"),
        ))
        .await
        .expect("service");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get("retry-after")
            .map(axum::http::HeaderValue::as_bytes),
        Some(b"5".as_ref()),
        "503 must pace the retry"
    );
}

#[tokio::test]
async fn sse_without_a_session_is_rejected_before_any_stream_state() {
    let (state, auth) = guard_state();
    let app = Router::new()
        .nest(
            "/api/v1",
            realtime::routes()
                .layer(AddExtensionLayer::new(auth))
                .with_state(state.clone()),
        )
        .with_state(state);
    for path in [
        "/api/v1/notifications/stream",
        "/api/v1/workspaces/0193ab7e-0000-7000-8000-000000000000/events",
    ] {
        let response = axum::http::Request::get(path)
            .body(Body::empty())
            .map(|request| app.clone().oneshot(request))
            .expect("request")
            .await
            .expect("service");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}

// ---------------------------------------------------------------------------
// Postgres-backed stream behaviour (spec 21 sections 2.2/2.5)
// ---------------------------------------------------------------------------

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    server: tokio::task::JoinHandle<()>,
    hub: RealtimeHub,
    state: AppState,
    #[allow(dead_code)]
    user_id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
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
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://control.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let auth_user = auth_store
            .create_user(
                "ada@example.com",
                "ada",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create auth user");
        let issued = auth
            .issue_session(&auth_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");

        let user_id = auth_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed user");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("seed-{version_id}"))
        .bind(user_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(user_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(&pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(version_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed template");

        let hub = RealtimeHub::in_memory(RealtimeOptions::default());
        let mut state = AppState::new(config)
            .with_realtime(hub.clone())
            .with_auth(auth.clone());
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                realtime::routes()
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            session_token: issued.token,
            server,
            hub,
            state,
            user_id,
            organization_id,
            template_id,
            version_id,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            server,
            ..
        } = self;
        server.abort();
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Open an SSE stream; returns the streaming response for frame reads.
    async fn sse_open(&self, path: &str, last_event_id: Option<Uuid>) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(&self.session_token)
            .header("accept", "text/event-stream");
        if let Some(cursor) = last_event_id {
            request = request.header("last-event-id", cursor.to_string());
        }
        let response = request.send().await.expect("sse request");
        assert_eq!(response.status(), StatusCode::OK, "stream must open");
        response
    }

    async fn seed_workspace(&self, name: &str, organization_id: Uuid, owner_id: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) VALUES ($1, $2, $3, $4, $5)")
            .bind(id)
            .bind(organization_id)
            .bind(owner_id)
            .bind(self.template_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .expect("seed workspace");
        id
    }

    /// Seed one build (with its provisioner job) for `workspace`, newest
    /// first reads need distinct build numbers.
    async fn seed_build(&self, workspace: Uuid, organization_id: Uuid, build_number: i32) -> Uuid {
        let job_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
        )
        .bind(job_id)
        .bind(organization_id)
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("seed build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, $4, 'start', $5, $6)",
        )
        .bind(build_id)
        .bind(workspace)
        .bind(self.version_id)
        .bind(build_number)
        .bind(self.user_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        build_id
    }
}

/// Minimal SSE frame reader: yields `(id, data)` for data frames, skipping
/// the `retry:` preamble and comment heartbeats; `None` ends the stream.
struct SseReader {
    response: reqwest::Response,
    buffer: Vec<u8>,
}

impl SseReader {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
        }
    }

    async fn next_data_frame(&mut self) -> Option<(Option<String>, serde_json::Value)> {
        loop {
            if let Some(frame) = self.take_frame() {
                let data = field(&frame, "data");
                if data.is_none() {
                    continue;
                }
                return Some((
                    field(&frame, "id"),
                    serde_json::from_str(&data?).expect("json data"),
                ));
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("stream must keep delivering within 10s")
                .expect("read stream chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    async fn next_event_named(&mut self, name: &str) -> serde_json::Value {
        loop {
            let frame = self
                .next_frame()
                .await
                .unwrap_or_else(|| panic!("{name} frame expected"));
            if field(&frame, "event").as_deref() == Some(name) {
                return serde_json::from_str(&field(&frame, "data").expect("resync data"))
                    .expect("resync json");
            }
        }
    }

    async fn next_frame(&mut self) -> Option<String> {
        loop {
            if let Some(frame) = self.take_frame() {
                return Some(frame);
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("stream must keep delivering within 10s")
                .expect("read stream chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|w| w == b"\n\n")?;
        let raw: Vec<u8> = self.buffer.drain(..end + 2).collect();
        Some(String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned())
    }
}

/// A frame's first line with the `field:` prefix (SSE values carry no
/// newlines for our payloads).
fn field(frame: &str, key: &str) -> Option<String> {
    frame.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.strip_prefix(' ').unwrap_or(value).to_owned())
    })
}

#[tokio::test]
async fn workspace_events_denies_non_members() {
    let Some(fx) = Fixture::start("rt-rbac").await else {
        return;
    };
    // A workspace in another organization owned by another user.
    let other_org = Uuid::now_v7();
    let other_user = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'bob', 'bob@example.com', 'active')")
        .bind(other_user)
        .execute(&fx.pool)
        .await
        .expect("seed bob");
    let workspace = fx.seed_workspace("hidden", other_org, other_user).await;
    let status = reqwest::Client::new()
        .get(fx.url(&format!("/api/v1/workspaces/{workspace}/events")))
        .bearer_auth(&fx.session_token)
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "RBAC mirrors the resource 404"
    );
    fx.finish().await;
}

#[tokio::test]
async fn workspace_events_resume_exactly_from_the_cursor() {
    let Some(fx) = Fixture::start("rt-resume").await else {
        return;
    };
    let workspace = fx
        .seed_workspace("live", fx.organization_id, fx.user_id)
        .await;
    let build_one = fx.seed_build(workspace, fx.organization_id, 1).await;
    let build_two = fx.seed_build(workspace, fx.organization_id, 2).await;

    // Fresh connect: ascending replay, every build id is the SSE cursor.
    let mut reader = SseReader::new(
        fx.sse_open(&format!("/api/v1/workspaces/{workspace}/events"), None)
            .await,
    );
    let (id, data) = reader.next_data_frame().await.expect("first build");
    assert_eq!(id.as_deref(), Some(build_one.to_string().as_str()));
    assert_eq!(data["build_number"], serde_json::json!(1));
    let (id, data) = reader.next_data_frame().await.expect("second build");
    assert_eq!(id.as_deref(), Some(build_two.to_string().as_str()));
    assert_eq!(data["build_id"], serde_json::json!(build_two.to_string()));
    drop(reader);

    // Resume from build 1: inclusive replay (build 1's current state, then
    // everything newer) so a mid-update disconnect cannot skip it.
    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/events"),
            Some(build_one),
        )
        .await,
    );
    let (id, _) = reader.next_data_frame().await.expect("cursor build");
    assert_eq!(id.as_deref(), Some(build_one.to_string().as_str()));
    let (id, _) = reader.next_data_frame().await.expect("newer build");
    assert_eq!(id.as_deref(), Some(build_two.to_string().as_str()));
    drop(reader);

    // Resume from the newest build: only that build re-emits; nothing is
    // invented ahead of the cursor.
    let mut reader = SseReader::new(
        fx.sse_open(
            &format!("/api/v1/workspaces/{workspace}/events"),
            Some(build_two),
        )
        .await,
    );
    let (id, _) = reader.next_data_frame().await.expect("cursor re-emit");
    assert_eq!(id.as_deref(), Some(build_two.to_string().as_str()));
    drop(reader);
    fx.finish().await;
}

#[tokio::test]
async fn notification_wake_streams_the_new_row() {
    let Some(fx) = Fixture::start("rt-wake").await else {
        return;
    };
    // Baseline connect (no cursor): only deliveries after this point stream.
    let mut reader = SseReader::new(fx.sse_open("/api/v1/notifications/stream", None).await);
    let inbox_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO inbox_notifications (id, user_id, template_name, title, content, actions)
         VALUES ($1, $2, 'build_completed', 'done', 'workspace finished', '[]'::jsonb)",
    )
    .bind(inbox_id)
    .bind(fx.user_id)
    .execute(&fx.pool)
    .await
    .expect("seed inbox row");
    fx.hub
        .pubsub()
        .publish(&Topic::notification(fx.user_id), b"wake")
        .await
        .expect("publish wake");
    let (id, data) = reader.next_data_frame().await.expect("woken delivery");
    assert_eq!(id.as_deref(), Some(inbox_id.to_string().as_str()));
    assert_eq!(data["template_name"], serde_json::json!("build_completed"));
    // The cursor the server handed out resumes exactly this row onward.
    let cursor = Uuid::parse_str(&id.expect("cursor")).expect("uuid cursor");
    drop(reader);
    let mut reader = SseReader::new(
        fx.sse_open("/api/v1/notifications/stream", Some(cursor))
            .await,
    );
    // No newer rows exist: the re-emitted stream delivers nothing further
    // (opening succeeded is already asserted by `sse_open`).
    let second = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO inbox_notifications (id, user_id, template_name, title, content, actions)
         VALUES ($1, $2, 'build_failed', 'failed', 'workspace failed', '[]'::jsonb)",
    )
    .bind(second)
    .bind(fx.user_id)
    .execute(&fx.pool)
    .await
    .expect("seed second inbox row");
    fx.hub
        .pubsub()
        .publish(&Topic::notification(fx.user_id), b"wake")
        .await
        .expect("publish wake");
    let (id, _) = reader.next_data_frame().await.expect("second delivery");
    assert_eq!(id.as_deref(), Some(second.to_string().as_str()));
    fx.finish().await;
}

#[tokio::test]
async fn drain_closes_live_streams_with_terminal_resync() {
    let Some(fx) = Fixture::start("rt-drain").await else {
        return;
    };
    let mut reader = SseReader::new(fx.sse_open("/api/v1/notifications/stream", None).await);
    // The shutdown sequence: mark drain (admission gate), then signal the
    // realtime registry (what the ConnectionRegistry chain receives).
    fx.state.drain.mark_draining();
    fx.state.realtime.registry().close_all();
    let data = reader.next_event_named("resync").await;
    assert_eq!(
        data["reason"],
        serde_json::json!("connection-drain"),
        "terminal resync carries the drain reason"
    );
    assert!(
        reader.next_frame().await.is_none(),
        "the stream must end after the resync"
    );
    // New admission after the drain signal is refused with a paced 503.
    let response = reqwest::Client::new()
        .get(fx.url("/api/v1/notifications/stream"))
        .bearer_auth(&fx.session_token)
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    fx.finish().await;
}
