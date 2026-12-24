use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use libredev_common::shutdown::FixedClock;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, Role},
        tokens::TokenHasher,
    },
    health::{
        CODE_DB_PING_FAILED, CODE_MESH_PEERS, CODE_MESH_RELAY, HealthReportCache, HealthService,
        MeshProbe, Message, SETTINGS_KEY, SectionReport, Severity, UnwiredMesh,
    },
    router::api_router_with_auth,
};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Fixture {
    state: AppState,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    token: String,
}

impl Fixture {
    async fn new(db: Option<sqlx::PgPool>, mesh: Arc<dyn MeshProbe>) -> Self {
        Self::with_config(db, mesh, libredev_config::Deployment::default()).await
    }

    async fn with_config(
        db: Option<sqlx::PgPool>,
        mesh: Arc<dyn MeshProbe>,
        config: libredev_config::Deployment,
    ) -> Self {
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let user = store
            .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
            .await
            .expect("create user");
        let issued = auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let mut state = AppState::new(config);
        state.db = db;
        let state = state.with_mesh(mesh);
        Self {
            state,
            store,
            auth,
            token: issued.token,
        }
    }

    /// Issue a session for a second, non-owner principal (RBAC negatives).
    async fn member_token(&self) -> String {
        let member = self
            .store
            .create_user(
                "member@example.com",
                "member",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create member");
        self.auth
            .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue member session")
            .token
    }

    async fn authenticated_health(&self) -> Response {
        self.authenticated_get("/api/v1/health").await
    }

    async fn authenticated_get(&self, uri: &str) -> Response {
        self.raw_request(Method::GET, uri, Some(&self.token), None)
            .await
    }

    async fn authenticated_put(&self, uri: &str, body: Value) -> Response {
        self.raw_request(Method::PUT, uri, Some(&self.token), Some(body))
            .await
    }

    async fn raw_request(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        // The bearer path never trips the cookie CSRF guard (which lives on
        // `base_router`, not on this harness's `api_router` nest).
        let request = match body {
            Some(value) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(value.to_string()))
                .expect("request"),
            None => builder.body(Body::empty()).expect("request"),
        };
        let app = Router::new()
            .nest(
                "/api/v1",
                api_router_with_auth(&self.state, self.auth.clone()),
            )
            .with_state(self.state.clone());
        app.oneshot(request).await.expect("mounted response")
    }
}

struct StubMesh {
    report: Mutex<SectionReport>,
    calls: AtomicUsize,
}

impl StubMesh {
    fn new(report: SectionReport) -> Self {
        Self {
            report: Mutex::new(report),
            calls: AtomicUsize::new(0),
        }
    }

    fn set(&self, report: SectionReport) {
        *self.report.lock().expect("mesh report lock") = report;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl MeshProbe for StubMesh {
    async fn probe(&self) -> SectionReport {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.report.lock().expect("mesh report lock").clone()
    }
}

fn mesh_section(severity: Severity, code: &'static str) -> SectionReport {
    let healthy = severity == Severity::Ok;
    SectionReport {
        severity,
        warnings: if healthy {
            Vec::new()
        } else {
            vec![Message {
                code,
                message: "mesh probe detail".to_owned(),
            }]
        },
        dismissed: false,
        detail: json!({
            "connected_peers": 1,
            "expected_peers": if healthy { 1 } else { 2 },
            "relay": { "reachable": healthy },
        }),
    }
}

async fn response_json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("JSON response")
}

fn section<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["sections"]
        .as_array()
        .expect("sections array")
        .iter()
        .find(|section| section["section"] == name)
        .unwrap_or_else(|| panic!("missing {name} section in {report}"))
}

#[tokio::test]
async fn health_route_emits_canonical_report_and_omits_unwired_mesh() {
    let fixture = Fixture::new(None, Arc::new(UnwiredMesh)).await;
    let response = fixture.authenticated_health().await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;

    let keys = body
        .as_object()
        .expect("report object")
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        keys,
        BTreeSet::from(["time", "severity", "server_version", "sections"])
    );
    assert_eq!(body["severity"], "error");
    assert_eq!(body["server_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["sections"].as_array().expect("sections").len(), 2);

    let database = section(&body, "database");
    assert_eq!(database["severity"], "error");
    assert_eq!(database["warnings"][0]["code"], CODE_DB_PING_FAILED);
    assert_eq!(database["reachable"], false);
    assert_eq!(database["latency_ms"], Value::Null);
    assert_eq!(database["threshold_ms"], 15);
    assert!(database.get("detail").is_none());

    let realtime = section(&body, "realtime");
    assert_eq!(realtime["severity"], "ok");
    assert_eq!(realtime["warnings"].as_array().expect("warnings").len(), 0);
    assert_eq!(realtime["backend"], "memory");
    assert_eq!(realtime["listener_connected"], true);
}

#[tokio::test]
async fn mounted_route_rejects_anonymous_request_before_probing() {
    let mesh = Arc::new(StubMesh::new(mesh_section(Severity::Ok, CODE_MESH_PEERS)));
    let fixture = Fixture::new(None, mesh.clone()).await;

    let response = fixture
        .raw_request(Method::GET, "/api/v1/health", None, None)
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(mesh.calls(), 0, "anonymous request ran the mesh probe");
    let body = response_json(response).await;
    assert!(body.get("time").is_none());
    assert!(body.get("server_version").is_none());
    assert!(body.get("sections").is_none());

    let response = fixture.authenticated_health().await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(mesh.calls(), 1, "valid session did not reach the probe");
}

// ---------------------------------------------------------------------------
// Configured threshold.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn health_route_advertises_the_configured_latency_threshold() {
    // No pool: the LDB01 failure detail must still carry the DEPLOYMENT
    // threshold, not a hard-coded one (spec 17 `--health-check-threshold-
    // database` / `health.check_threshold_database`).
    let mut config = libredev_config::Deployment::default();
    config.health.check_threshold_database = Duration::from_millis(250);
    let fixture = Fixture::with_config(None, Arc::new(UnwiredMesh), config).await;

    let response = fixture.authenticated_health().await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    let database = section(&body, "database");
    assert_eq!(database["warnings"][0]["code"], CODE_DB_PING_FAILED);
    assert_eq!(
        database["threshold_ms"], 250,
        "the configured threshold must reach the report detail"
    );
}

#[tokio::test]
async fn short_refresh_serves_every_report_uncached_and_zero_never_caches() {
    // A deployment may shorten the cache; zero disables it entirely.
    let mut config = libredev_config::Deployment::default();
    config.health.check_refresh = Duration::ZERO;
    let mesh = Arc::new(StubMesh::new(mesh_section(Severity::Ok, CODE_MESH_PEERS)));
    let fixture = Fixture::with_config(None, mesh.clone(), config).await;

    fixture.authenticated_health().await;
    fixture.authenticated_health().await;
    assert_eq!(
        mesh.calls(),
        2,
        "a zero refresh window must never serve a cached report"
    );
}

#[tokio::test]
async fn reports_are_cached_within_the_refresh_window_and_force_rebuilds() {
    // Default `check_refresh` is 600 s: the second plain request must be
    // answered from cache (no second probe), and `?force=true` must rebuild
    // even inside the window (mirrors the reference implementation's
    // cached debug-health contract).
    let mesh = Arc::new(StubMesh::new(mesh_section(Severity::Ok, CODE_MESH_PEERS)));
    let fixture = Fixture::new(None, mesh.clone()).await;

    let first = fixture.authenticated_health().await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_time = response_json(first).await["time"]
        .as_str()
        .expect("time")
        .to_owned();

    let second = fixture.authenticated_health().await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = response_json(second).await;
    assert_eq!(mesh.calls(), 1, "the cached report must skip the probe");
    assert_eq!(
        second_body["time"].as_str().expect("time"),
        first_time,
        "the cached build is served byte-for-byte, stamp included"
    );

    // A mutation of the live mesh answer is invisible until forced.
    mesh.set(mesh_section(Severity::Warning, CODE_MESH_RELAY));
    let stale = response_json(fixture.authenticated_health().await).await;
    assert_eq!(mesh.calls(), 1, "plain reads keep answering from cache");
    assert_eq!(section(&stale, "wireguard")["severity"], "ok");

    let forced = fixture.authenticated_get("/api/v1/health?force=true").await;
    assert_eq!(forced.status(), StatusCode::OK);
    let forced_body = response_json(forced).await;
    assert_eq!(mesh.calls(), 2, "force=true must rebuild past the cache");
    assert_eq!(section(&forced_body, "wireguard")["severity"], "warning");
    assert_eq!(
        section(&forced_body, "wireguard")["warnings"][0]["code"],
        CODE_MESH_RELAY
    );
    assert_ne!(forced_body["time"].as_str().expect("time"), first_time);

    // Anything but the exact `true` literal keeps the cached answer.
    let pseudo = fixture.authenticated_get("/api/v1/health?force=1").await;
    assert_eq!(pseudo.status(), StatusCode::OK);
    assert_eq!(mesh.calls(), 2, "force=1 must not rebuild");
}

#[tokio::test]
async fn cached_report_expires_on_the_injected_clock() {
    // Direct service exercise with a shared FixedClock: fresh builds happen
    // once per configured window, forced rebuilds happen at any age, and
    // the probe counter is the observable (no wall-clock flakiness).
    let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
    let mesh = Arc::new(StubMesh::new(mesh_section(Severity::Ok, CODE_MESH_PEERS)));
    let service = HealthService::new(
        None,
        mesh.clone(),
        None,
        "0.0.0-test".to_owned(),
        Duration::from_millis(15),
        Duration::from_secs(30),
        Arc::new(HealthReportCache::new(Arc::clone(&clock) as Arc<_>)),
    );

    service.report(false).await;
    service.report(false).await;
    assert_eq!(mesh.calls(), 1, "within 30 s the cache answers");

    let _ = clock.advance(Duration::from_secs(30));
    service.report(false).await;
    assert_eq!(mesh.calls(), 2, "at the window the report rebuilds");

    service.report(false).await;
    assert_eq!(mesh.calls(), 2, "the rebuild republished freshness");

    service.report(true).await;
    assert_eq!(mesh.calls(), 3, "force rebuilds inside the window");
}

// ---------------------------------------------------------------------------
// Health settings (mute) routes: authn, RBAC, validation.
// ---------------------------------------------------------------------------

const SETTINGS_URI: &str = "/api/v1/debug/health/settings";

#[tokio::test]
async fn health_settings_routes_are_mounted_and_reject_anonymous_callers() {
    let fixture = Fixture::new(None, Arc::new(UnwiredMesh)).await;

    let response = fixture
        .raw_request(Method::GET, SETTINGS_URI, None, None)
        .await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "the settings tree exists and authenticates first"
    );
    let response = fixture
        .raw_request(
            Method::PUT,
            SETTINGS_URI,
            None,
            Some(json!({ "dismissed_sections": [] })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn health_settings_denies_non_owners_on_both_verbs() {
    let fixture = Fixture::new(None, Arc::new(UnwiredMesh)).await;
    let member = fixture.member_token().await;

    let response = fixture
        .raw_request(Method::GET, SETTINGS_URI, Some(&member), None)
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response_json(response).await;
    assert_eq!(body["code"], "FORBIDDEN");

    let response = fixture
        .raw_request(
            Method::PUT,
            SETTINGS_URI,
            Some(&member),
            Some(json!({ "dismissed_sections": ["database"] })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn health_settings_validates_before_touching_storage() {
    let fixture = Fixture::new(None, Arc::new(UnwiredMesh)).await;

    // Unknown vocabulary (decodes to the wire-enum fallback) is a 400...
    let response = fixture
        .authenticated_put(SETTINGS_URI, json!({ "dismissed_sections": ["nope"] }))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_json(response).await;
    assert_eq!(body["code"], "VALIDATION_FAILED");

    // ... same for duplicates ...
    let response = fixture
        .authenticated_put(
            SETTINGS_URI,
            json!({ "dismissed_sections": ["database", "database"] }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A valid write past validation reports the missing database honestly.
    let response = fixture
        .authenticated_put(SETTINGS_URI, json!({ "dismissed_sections": ["database"] }))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = response_json(response).await;
    assert_eq!(body["code"], "UNAVAILABLE");
}

#[tokio::test]
async fn settings_persist_and_mute_sections_in_every_report() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for health settings integration test");
    let database = pg
        .fresh_db("health-settings")
        .await
        .expect("fresh database");
    let pool = database.pool().await.expect("database pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");

    let mesh = Arc::new(StubMesh::new(mesh_section(
        Severity::Warning,
        CODE_MESH_PEERS,
    )));
    let fixture = Fixture::new(Some(pool.clone()), mesh.clone()).await;

    // Fresh deployment: absent settings row reads as "nothing muted".
    let response = fixture.authenticated_get(SETTINGS_URI).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({ "dismissed_sections": [] })
    );
    let report = response_json(fixture.authenticated_health().await).await;
    assert_eq!(section(&report, "database")["dismissed"], false);
    assert_eq!(section(&report, "wireguard")["dismissed"], false);

    // Mute the mesh section: the write is a full replace and echoes back.
    let response = fixture
        .authenticated_put(SETTINGS_URI, json!({ "dismissed_sections": ["wireguard"] }))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({ "dismissed_sections": ["wireguard"] })
    );

    let response = fixture.authenticated_get(SETTINGS_URI).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_json(response).await,
        json!({ "dismissed_sections": ["wireguard"] })
    );

    // The next report — cached build included — carries the mark, and only
    // on the listed section. Severities stay as probed.
    let report = response_json(fixture.authenticated_health().await).await;
    assert_eq!(section(&report, "wireguard")["dismissed"], true);
    assert_eq!(section(&report, "wireguard")["severity"], "warning");
    assert_eq!(section(&report, "database")["dismissed"], false);
    assert_eq!(
        report["severity"], "warning",
        "dismissal never rewrites severity"
    );

    // The document is durable, under the agreed settings key.
    let stored: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(SETTINGS_KEY)
        .fetch_optional(&pool)
        .await
        .expect("read settings row");
    assert_eq!(
        stored.as_deref(),
        Some(r#"{"dismissed_sections":["wireguard"]}"#)
    );

    // Unmute by replacement; the marking disappears from the next report.
    let response = fixture
        .authenticated_put(SETTINGS_URI, json!({ "dismissed_sections": [] }))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let report = response_json(fixture.authenticated_health().await).await;
    assert_eq!(section(&report, "wireguard")["dismissed"], false);

    pool.close().await;
    database.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn real_database_probe_preserves_detail_and_aggregates_severity() {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for health integration test");
    let database = pg.fresh_db("health").await.expect("fresh database");
    let pool = database.pool().await.expect("database pool");
    // The provisioners health section reads the registry tables.
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    let mesh = Arc::new(StubMesh::new(mesh_section(
        Severity::Warning,
        CODE_MESH_PEERS,
    )));
    let fixture = Fixture::new(Some(pool.clone()), mesh.clone()).await;

    let response = fixture.authenticated_health().await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["severity"], "warning", "report: {body}");
    let database_report = section(&body, "database");
    assert_eq!(database_report["reachable"], true);
    assert!(
        database_report["severity"] == "ok" || database_report["severity"] == "warning",
        "database ping failed: {database_report}"
    );
    assert!(database_report["latency_ms"].is_number());
    assert_eq!(database_report["threshold_ms"], 15);
    let wireguard = section(&body, "wireguard");
    assert_eq!(wireguard["severity"], "warning");
    assert_eq!(wireguard["warnings"][0]["code"], CODE_MESH_PEERS);
    assert_eq!(wireguard["connected_peers"], 1);
    assert_eq!(wireguard["expected_peers"], 2);
    assert_eq!(wireguard["relay"]["reachable"], false);
    assert!(wireguard.get("detail").is_none());

    // Live probe changes are only observable through a forced rebuild
    // inside the (default 600 s) refresh window.
    mesh.set(mesh_section(Severity::Error, CODE_MESH_RELAY));
    let response = fixture.authenticated_get("/api/v1/health?force=true").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["severity"], "error");
    assert_eq!(section(&body, "wireguard")["severity"], "error");
    assert_eq!(
        section(&body, "wireguard")["warnings"][0]["code"],
        CODE_MESH_RELAY
    );

    mesh.set(mesh_section(Severity::Ok, CODE_MESH_PEERS));
    pool.close().await;
    let response = fixture.authenticated_get("/api/v1/health?force=true").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["severity"], "error");
    let database_report = section(&body, "database");
    assert_eq!(database_report["severity"], "error");
    assert_eq!(database_report["warnings"][0]["code"], CODE_DB_PING_FAILED);
    assert_eq!(database_report["reachable"], false);
    assert_eq!(database_report["latency_ms"], Value::Null);
    assert_eq!(database_report["threshold_ms"], 15);
    assert_eq!(section(&body, "wireguard")["severity"], "ok");

    database.destroy().await.expect("destroy fresh database");
}

// ---------------------------------------------------------------------------
// Access surface: the debug WebSocket echo endpoint and the `websocket` /
// `access_url` probe sections. Every dial stays on a scripted local server
// (127.0.0.1) — nothing in this block reaches outside the machine.
// ---------------------------------------------------------------------------

use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use libredev_server::{
    health::{
        ACCESS_BODY_CAP, AccessProbes, CODE_AU_DIAL_FAILED, CODE_AU_POLICY_BLOCKED, CODE_AU_STATUS,
        CODE_AU_TIMEOUT, CODE_WS_DIAL_FAILED, CODE_WS_ECHO_MISMATCH, CODE_WS_POLICY_BLOCKED,
        CODE_WS_REFUSED, CODE_WS_TIMEOUT, HealthReport, HealthTicket, HealthTicketStore,
        ProbePolicy, TICKET_TTL, WS_ECHO_ROUNDS, default_ticket_store, healthz,
    },
    realtime::{RealtimeHub, RealtimeOptions},
};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::{
    Error as WsError, Message as WsFrame, client::IntoClientRequest,
};

type EchoSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// A port held by a bound-then-dropped listener: safe to rebind, and either
/// nothing answers (dial-failure cases) or the test rebinds it itself.
async fn reserved_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve a port");
    let addr = listener.local_addr().expect("reserved addr");
    drop(listener);
    addr
}

async fn wait_listening(addr: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server on {addr} never started listening");
}

/// Deadlines short enough that the timeout scenarios settle in
/// milliseconds while a healthy local round still passes comfortably.
fn fast_policy() -> ProbePolicy {
    ProbePolicy {
        dial: Duration::from_millis(400),
        handshake: Duration::from_millis(300),
        round: Duration::from_millis(300),
        http: Duration::from_millis(300),
        overall: Duration::from_secs(5),
    }
}

/// The ticket store the probes share with the mounted echo route when the
/// assembly has no pool (the process-global memory store).
fn shared_tickets() -> Arc<dyn HealthTicketStore> {
    default_ticket_store(None)
}

/// A ticket store that counts mints: one issue per `websocket` probe
/// build is the probe-execution counter.
struct CountingStore {
    inner: Arc<dyn HealthTicketStore>,
    issues: AtomicUsize,
}

#[async_trait]
impl HealthTicketStore for CountingStore {
    async fn issue(&self, ttl: Duration) -> Result<HealthTicket, String> {
        self.issues.fetch_add(1, Ordering::SeqCst);
        self.inner.issue(ttl).await
    }

    async fn redeem(&self, id: &str, secret: &str) -> Result<(), String> {
        self.inner.redeem(id, secret).await
    }
}

fn json_report(report: HealthReport) -> Value {
    serde_json::to_value(report).expect("the report serializes")
}

impl Fixture {
    /// A fixture whose deployment advertises `http://{addr}/` as its
    /// access URL — the exact shape that turns the probe sections on.
    async fn with_access_url(addr: SocketAddr) -> Self {
        Self::with_access_url_str(&format!("http://{addr}/")).await
    }

    async fn with_access_url_str(access_url: &str) -> Self {
        let mut config = libredev_config::Deployment::default();
        config.access_url = Some(access_url.parse().expect("access url"));
        Self::with_config(None, Arc::new(UnwiredMesh), config).await
    }

    /// Serve this fixture's full public surface — `/healthz` plus the
    /// authenticated `/api/v1` (including the debug echo endpoint) — on
    /// the given listener.
    async fn serve_on(&self, listener: TcpListener) -> tokio::task::JoinHandle<()> {
        let addr = listener.local_addr().expect("listener addr");
        let app = Router::new()
            .route("/healthz", get(healthz))
            .nest(
                "/api/v1",
                api_router_with_auth(&self.state, self.auth.clone()),
            )
            .with_state(self.state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        wait_listening(addr).await;
        server
    }

    /// A health service over the fixture's configured access URL, with the
    /// ticket store and probe deadlines under test control.
    fn probe_service(
        &self,
        tickets: Arc<dyn HealthTicketStore>,
        policy: ProbePolicy,
    ) -> HealthService {
        HealthService::new(
            None,
            Arc::new(UnwiredMesh),
            Some(self.state.realtime.clone()),
            "test".to_owned(),
            Duration::from_millis(15),
            Duration::from_secs(600),
            Arc::new(HealthReportCache::with_system_clock()),
        )
        .with_access_probes(AccessProbes {
            access_url: self
                .state
                .config
                .access_url
                .clone()
                .expect("fixture access url"),
            tickets,
            policy,
        })
    }

    /// An upgrade request against the mounted API: gates answer with plain
    /// HTTP, so rejections need no real socket, only well-formed headers.
    async fn upgrade_probe(
        &self,
        uri: &str,
        token: Option<&str>,
        origin: Option<&str>,
    ) -> Response {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        let request = builder.body(Body::empty()).expect("upgrade request");
        let app = Router::new()
            .nest(
                "/api/v1",
                api_router_with_auth(&self.state, self.auth.clone()),
            )
            .with_state(self.state.clone());
        app.oneshot(request).await.expect("mounted response")
    }
}

fn ws_request(url: &str, bearer: Option<&str>, origin: Option<&str>) -> http::Request<()> {
    let mut request = url.into_client_request().expect("client request");
    if let Some(bearer) = bearer {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().expect("bearer"),
        );
    }
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().expect("origin"));
    }
    request
}

async fn connect_ws(url: &str, bearer: Option<&str>) -> (EchoSocket, StatusCode) {
    connect_ws_with_origin(url, bearer, None).await
}

async fn connect_ws_with_origin(
    url: &str,
    bearer: Option<&str>,
    origin: Option<&str>,
) -> (EchoSocket, StatusCode) {
    let (socket, response) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, bearer, origin)),
    )
    .await
    .expect("ws handshake deadline")
    .expect("upgrade succeeds");
    (socket, response.status())
}

async fn rejection_response(
    url: &str,
    bearer: Option<&str>,
    origin: Option<&str>,
) -> http::Response<Option<Vec<u8>>> {
    let error = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, bearer, origin)),
    )
    .await
    .expect("ws handshake deadline")
    .expect_err("the upgrade must fail");
    match error {
        WsError::Http(response) => *response,
        other => panic!("expected an HTTP rejection, got {other:?}"),
    }
}

async fn echo_round(socket: &mut EchoSocket, frame: WsFrame) -> WsFrame {
    socket.send(frame.clone()).await.expect("echo send");
    tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("echo reply deadline")
        .expect("echo frame")
        .expect("echo transport")
}

#[derive(Clone, Copy)]
enum StubMode {
    /// Answer every frame with different text (content mismatch).
    Tamper,
    /// Answer text with binary (kind mismatch).
    WrongKind,
    /// Complete the handshake but never answer (round timeout).
    Silent,
    /// Close the socket after the first frame (mid-session drop).
    Drop,
    /// Accept the TCP connection and never speak HTTP (handshake timeout).
    Hang,
}

async fn serve_ws_stub(mode: StubMode) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws stub");
    let addr = listener.local_addr().expect("stub addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if matches!(mode, StubMode::Hang) {
                    std::future::pending::<()>().await;
                }
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(frame)) = socket.next().await {
                    if !matches!(frame, WsFrame::Text(_) | WsFrame::Binary(_)) {
                        continue;
                    }
                    match mode {
                        StubMode::Tamper => {
                            let _ = socket.send(WsFrame::Text("tampered".into())).await;
                        }
                        StubMode::WrongKind => {
                            let _ = socket.send(WsFrame::Binary(vec![9, 9].into())).await;
                        }
                        StubMode::Silent => {}
                        StubMode::Drop | StubMode::Hang => return,
                    }
                }
            });
        }
    });
    wait_listening(addr).await;
    addr
}

async fn serve_healthz_stub(status: StatusCode, body: &'static str, delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind healthz stub");
    let addr = listener.local_addr().expect("stub addr");
    let app = Router::new().route(
        "/healthz",
        get(move || async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            (status, body)
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve stub");
    });
    wait_listening(addr).await;
    addr
}

#[tokio::test]
async fn access_probes_pass_end_to_end_against_the_live_router() {
    let addr = reserved_addr().await;
    let listener = TcpListener::bind(addr).await.expect("rebind reserved port");
    let fixture = Fixture::with_access_url(addr).await;
    let _server = fixture.serve_on(listener).await;

    let counting = Arc::new(CountingStore {
        inner: shared_tickets(),
        issues: AtomicUsize::new(0),
    });
    let service = fixture.probe_service(counting.clone(), ProbePolicy::default());
    let body = json_report(service.report(true).await);

    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "ok", "live echo must pass: {body}");
    assert_eq!(websocket["reachable"], true);
    assert_eq!(websocket["upgraded"], true);
    assert_eq!(websocket["rounds_completed"], WS_ECHO_ROUNDS);
    assert_eq!(
        websocket["round_rtt_ms"].as_array().expect("rtts").len(),
        WS_ECHO_ROUNDS
    );
    assert_eq!(websocket["dismissed"], false);

    let access = section(&body, "access_url");
    assert_eq!(access["severity"], "ok", "live /healthz must pass: {body}");
    assert_eq!(access["reachable"], true);
    assert_eq!(access["status"], 200);
    assert_eq!(access["body"], "OK");
    assert_eq!(access["body_bytes"], 2);
    assert_eq!(access["body_truncated"], false);

    // One report build is one probe run: cached reads do not dial again,
    // a forced rebuild does.
    assert_eq!(counting.issues.load(Ordering::SeqCst), 1);
    service.report(false).await;
    assert_eq!(counting.issues.load(Ordering::SeqCst), 1, "cached report");
    service.report(true).await;
    assert_eq!(counting.issues.load(Ordering::SeqCst), 2, "forced rebuild");
}

#[tokio::test]
async fn route_reports_access_probe_sections_and_mutes_them_like_the_rest() {
    let addr = reserved_addr().await;
    let listener = TcpListener::bind(addr).await.expect("rebind reserved port");
    let fixture = Fixture::with_access_url(addr).await;
    let _server = fixture.serve_on(listener).await;
    let client = reqwest::Client::new();

    let report: Value = client
        .get(format!("http://{addr}/api/v1/health"))
        .bearer_auth(&fixture.token)
        .send()
        .await
        .expect("health request")
        .json()
        .await
        .expect("health json");
    assert_eq!(section(&report, "websocket")["severity"], "ok");
    assert_eq!(section(&report, "access_url")["severity"], "ok");
    assert_eq!(section(&report, "websocket")["dismissed"], false);
    assert_eq!(section(&report, "access_url")["dismissed"], false);

    let muted = client
        .put(format!("http://{addr}/api/v1/debug/health/settings"))
        .bearer_auth(&fixture.token)
        .json(&json!({"dismissed_sections": ["websocket", "access_url"]}))
        .send()
        .await
        .expect("settings request");
    assert_eq!(muted.status(), StatusCode::OK);

    let report: Value = client
        .get(format!("http://{addr}/api/v1/health"))
        .bearer_auth(&fixture.token)
        .send()
        .await
        .expect("health request")
        .json()
        .await
        .expect("health json");
    assert_eq!(section(&report, "websocket")["dismissed"], true);
    assert_eq!(section(&report, "access_url")["dismissed"], true);
    // Muting is display-only: the checks keep running and keep reporting
    // their results alongside the dismissed flag.
    assert_eq!(section(&report, "websocket")["severity"], "ok");
    assert_eq!(section(&report, "access_url")["severity"], "ok");
}

#[tokio::test]
async fn probes_report_dial_failures_and_policy_blocks_with_stable_codes() {
    // Nothing is listening on the reserved port: both dials fail to connect.
    let dead = reserved_addr().await;
    let fixture = Fixture::with_access_url(dead).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_DIAL_FAILED);
    assert_eq!(websocket["reachable"], false);
    let access = section(&body, "access_url");
    assert_eq!(access["severity"], "error");
    assert_eq!(access["warnings"][0]["code"], CODE_AU_DIAL_FAILED);
    assert_eq!(access["reachable"], false);

    // The metadata address is always blocked, private ranges or not.
    let fixture = Fixture::with_access_url_str("http://169.254.169.254/").await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_POLICY_BLOCKED);
    assert_eq!(websocket["failure"]["stage"], "policy");
    let access = section(&body, "access_url");
    assert_eq!(access["warnings"][0]["code"], CODE_AU_POLICY_BLOCKED);
    assert_eq!(access["failure"]["stage"], "policy");
}

#[tokio::test]
async fn access_url_probe_records_statuses_body_caps_and_timeouts() {
    // Non-200: reachable (a status arrived) but failing, with the body.
    let stub = serve_healthz_stub(StatusCode::SERVICE_UNAVAILABLE, "nope", Duration::ZERO).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let access = section(&body, "access_url");
    assert_eq!(access["severity"], "error");
    assert_eq!(access["warnings"][0]["code"], CODE_AU_STATUS);
    assert_eq!(access["reachable"], true);
    assert_eq!(access["status"], 503);
    assert!(
        access["failure"]["detail"]
            .as_str()
            .expect("detail")
            .contains("answered 503"),
        "the failure detail names the status: {}",
        access["failure"]["detail"]
    );
    // The echo endpoint does not exist on the stub: an HTTP refusal at
    // handshake time is its own stable code, not a dial failure.
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_REFUSED);
    assert_eq!(websocket["failure"]["status"], 404);
    assert_eq!(websocket["upgraded"], false);

    // Size-capped body: 8 KiB of O, recorded at the cap and flagged.
    let big: &'static str = Box::leak("O".repeat(8 * 1024).into_boxed_str());
    let stub = serve_healthz_stub(StatusCode::OK, big, Duration::ZERO).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let access = section(&body, "access_url");
    assert_eq!(access["severity"], "ok");
    assert_eq!(access["body_bytes"], ACCESS_BODY_CAP);
    assert_eq!(access["body_truncated"], true);
    assert_eq!(
        access["body"].as_str().expect("body").chars().count(),
        ACCESS_BODY_CAP
    );

    // Timeout: the request budget is the client's, not the server's pace.
    let stub = serve_healthz_stub(StatusCode::OK, "OK", Duration::from_secs(2)).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let access = section(&body, "access_url");
    assert_eq!(access["severity"], "error");
    assert_eq!(access["warnings"][0]["code"], CODE_AU_TIMEOUT);
    assert_eq!(access["reachable"], false);
}

#[tokio::test]
async fn websocket_probe_detects_mismatched_and_broken_echoes() {
    // Same kind, wrong content.
    let stub = serve_ws_stub(StubMode::Tamper).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_ECHO_MISMATCH);
    assert_eq!(websocket["upgraded"], true);
    assert_eq!(websocket["rounds_completed"], 0);

    // Wrong kind (text sent, binary echoed).
    let stub = serve_ws_stub(StubMode::WrongKind).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    assert_eq!(
        section(&body, "websocket")["warnings"][0]["code"],
        CODE_WS_ECHO_MISMATCH
    );

    // The socket dies mid-session: refused without an HTTP status.
    let stub = serve_ws_stub(StubMode::Drop).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_REFUSED);
    assert_eq!(websocket["failure"]["status"], Value::Null);
    assert_eq!(websocket["upgraded"], true);
}

#[tokio::test]
async fn websocket_probe_enforces_handshake_and_round_deadlines() {
    // TCP accepted, no HTTP ever answered: the handshake budget fires.
    let stub = serve_ws_stub(StubMode::Hang).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_TIMEOUT);
    assert_eq!(websocket["failure"]["stage"], "handshake");

    // Upgraded and reading, but no echo ever arrives: the round budget fires.
    let stub = serve_ws_stub(StubMode::Silent).await;
    let fixture = Fixture::with_access_url(stub).await;
    let body = json_report(
        fixture
            .probe_service(shared_tickets(), fast_policy())
            .report(true)
            .await,
    );
    let websocket = section(&body, "websocket");
    assert_eq!(websocket["severity"], "error");
    assert_eq!(websocket["warnings"][0]["code"], CODE_WS_TIMEOUT);
    assert_eq!(websocket["failure"]["stage"], "round 0 receive");
    assert_eq!(websocket["reachable"], true);
}

#[tokio::test]
async fn echo_endpoint_gates_anonymous_members_tickets_origins_and_drain() {
    let fixture = Fixture::new(None, Arc::new(UnwiredMesh)).await;
    let uri = "/api/v1/debug/ws/echo";

    let response = fixture.upgrade_probe(uri, None, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "no credential");

    let member = fixture.member_token().await;
    let response = fixture.upgrade_probe(uri, Some(&member), None).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "session without the deployment read grant"
    );

    let response = fixture
        .upgrade_probe(uri, Some("ldvh_not-a-ticket"), None)
        .await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "malformed ticket"
    );
    let unknown = format!("ldvh_0123456789abcdef_{}", "a".repeat(43));
    let response = fixture.upgrade_probe(uri, Some(&unknown), None).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "unknown ticket"
    );

    let response = fixture
        .upgrade_probe(uri, Some(&fixture.token), Some("http://evil.example"))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "foreign origin");

    // Drain sheds with the shared 503 + Retry-After before any credential
    // is consulted (last: it flips shared fixture state).
    fixture.state.drain.mark_draining();
    let response = fixture.upgrade_probe(uri, None, None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        response.headers().get("retry-after").is_some(),
        "drain must answer with Retry-After"
    );
}

#[tokio::test]
async fn echo_endpoint_serves_session_and_ticket_sockets_once_each() {
    let addr = reserved_addr().await;
    let listener = TcpListener::bind(addr).await.expect("rebind reserved port");
    let fixture = Fixture::with_access_url(addr).await;
    let _server = fixture.serve_on(listener).await;
    let url = format!("ws://{addr}/api/v1/debug/ws/echo");

    // The owner session opens the socket and both frame kinds round-trip.
    let (mut socket, status) = connect_ws(&url, Some(&fixture.token)).await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        echo_round(&mut socket, WsFrame::Text("hello".into())).await,
        WsFrame::Text("hello".into())
    );
    assert_eq!(
        echo_round(&mut socket, WsFrame::Binary(vec![1, 2, 3].into())).await,
        WsFrame::Binary(vec![1, 2, 3].into())
    );
    drop(socket);

    // A same-origin Origin header is the browser contract and must pass.
    let (mut socket, status) =
        connect_ws_with_origin(&url, Some(&fixture.token), Some(&format!("http://{addr}"))).await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        echo_round(&mut socket, WsFrame::Text("origin".into())).await,
        WsFrame::Text("origin".into())
    );
    drop(socket);

    // A health-scoped ticket opens exactly one socket: it grants the echo
    // and nothing else, and a redeemed ticket never redeems.
    let store = shared_tickets();
    let ticket = store.issue(TICKET_TTL).await.expect("issue ticket");
    let (mut socket, status) = connect_ws(&url, Some(ticket.raw())).await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        echo_round(&mut socket, WsFrame::Text("ticket".into())).await,
        WsFrame::Text("ticket".into())
    );
    drop(socket);
    let response = rejection_response(&url, Some(ticket.raw()), None).await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "tickets are single-use"
    );

    // A ticket is not a session: the API proper refuses it.
    let spare = store.issue(TICKET_TTL).await.expect("issue spare");
    let response = fixture
        .raw_request(Method::GET, "/api/v1/health", Some(spare.raw()), None)
        .await;
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "the ticket must not authenticate anything but the echo route"
    );
}

#[tokio::test]
async fn echo_sockets_shed_at_the_realtime_registry_cap_and_follow_drain() {
    let addr = reserved_addr().await;
    let mut config = libredev_config::Deployment::default();
    config.access_url = Some(format!("http://{addr}/").parse().expect("access url"));
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_hashers(
        store.clone(),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let user = store
        .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
        .await
        .expect("create owner");
    auth.issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    let state = AppState::new(config).with_realtime(RealtimeHub::in_memory(RealtimeOptions {
        ws_max_connections: 2,
        ..Default::default()
    }));
    let listener = TcpListener::bind(addr).await.expect("rebind reserved port");
    let app = Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/v1", api_router_with_auth(&state, auth.clone()))
        .with_state(state.clone());
    let addr = listener.local_addr().expect("addr");
    let _server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    wait_listening(addr).await;
    let url = format!("ws://{addr}/api/v1/debug/ws/echo");
    let tickets = shared_tickets();

    let first = tickets.issue(TICKET_TTL).await.expect("ticket 1");
    let second = tickets.issue(TICKET_TTL).await.expect("ticket 2");
    let (socket_one, status) = connect_ws(&url, Some(first.raw())).await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    let (mut socket_two, status) = connect_ws(&url, Some(second.raw())).await;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);

    // Global WebSocket cap reached: the third socket sheds with the shared
    // 503 + Retry-After rather than evicting a live stream.
    let third = tickets.issue(TICKET_TTL).await.expect("ticket 3");
    let response = rejection_response(&url, Some(third.raw()), None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get("retry-after").is_some());

    // Dropping a socket frees its slot.
    drop(socket_one);
    let mut admitted = None;
    for _ in 0..20 {
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(ws_request(
                &url,
                Some(tickets.issue(TICKET_TTL).await.expect("ticket 4").raw()),
                None,
            )),
        )
        .await
        {
            Ok(Ok(pair)) => {
                admitted = Some(pair.0);
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    let _admitted = admitted.expect("the slot frees once the socket task exits");

    // Graceful drain closes echo sockets with 1001 (going away).
    state.realtime.registry().close_all();
    let mut saw_going_away = false;
    for _ in 0..10 {
        match tokio::time::timeout(Duration::from_secs(5), socket_two.next()).await {
            Ok(Some(Ok(WsFrame::Close(Some(frame))))) if u16::from(frame.code) == 1001 => {
                saw_going_away = true;
                break;
            }
            Ok(Some(Ok(_))) | Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    assert!(saw_going_away, "drain must close the echo socket with 1001");
}
