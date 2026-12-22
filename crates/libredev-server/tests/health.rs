use std::{
    collections::BTreeSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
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
        CODE_DB_PING_FAILED, CODE_MESH_PEERS, CODE_MESH_RELAY, MeshProbe, Message, SectionReport,
        Severity, UnwiredMesh,
    },
    router::api_router_with_auth,
};
use serde_json::{Value, json};
use tower::ServiceExt;

struct Fixture {
    state: AppState,
    auth: AuthService,
    token: String,
}

impl Fixture {
    async fn new(db: Option<sqlx::PgPool>, mesh: Arc<dyn MeshProbe>) -> Self {
        let config = libredev_config::Deployment::default();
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
            auth,
            token: issued.token,
        }
    }

    async fn authenticated_health(&self) -> Response {
        self.mounted_health(Some(self.token.as_str())).await
    }

    async fn mounted_health(&self, token: Option<&str>) -> Response {
        let mut builder = Request::builder().uri("/api/v1/health");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = builder.body(Body::empty()).expect("request");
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

    let response = fixture.mounted_health(None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(mesh.calls(), 0, "anonymous request ran the mesh probe");
    let body = response_json(response).await;
    assert!(body.get("time").is_none());
    assert!(body.get("server_version").is_none());
    assert!(body.get("sections").is_none());

    let response = fixture.mounted_health(Some(fixture.token.as_str())).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(mesh.calls(), 1, "valid session did not reach the probe");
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

    mesh.set(mesh_section(Severity::Error, CODE_MESH_RELAY));
    let response = fixture.authenticated_health().await;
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
    let response = fixture.authenticated_health().await;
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
