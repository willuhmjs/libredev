//! HTTP-surface tests for the workspace/build API that need no database:
//! authentication, validation-before-storage, scope enforcement, and the
//! honest 503 shape when the services are unwired.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use http::StatusCode;
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind};
use libredev_server::authn::{AuthService, InMemoryAuthStore, tokens};
use libredev_server::builds;
use libredev_server::workspaces;
use tower_http::add_extension::AddExtensionLayer;

struct Fixture {
    addr: SocketAddr,
    session_token: String,
    server: tokio::task::JoinHandle<()>,
}

impl Fixture {
    /// Boots the workspace/build routes with an in-memory auth store and no
    /// database attached (`db: None`).
    async fn start() -> Self {
        let config = libredev_config::Deployment::default();
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(store.clone(), &config);
        let user = store
            .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
            .await
            .expect("create user");
        let issued = auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let state = AppState::new(config);
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes_with_log_poll(Duration::from_millis(20)))
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            addr,
            session_token: issued.token,
            server,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(&self.session_token)
    }

    fn post(&self, path: &str, body: serde_json::Value) -> reqwest::RequestBuilder {
        reqwest::Client::new()
            .post(self.url(path))
            .bearer_auth(&self.session_token)
            .json(&body)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Issues a restricted-scope token so scope enforcement is testable without
/// sessions (which always carry `libredev:all`).
async fn scoped_token(
    store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    user_id: uuid::Uuid,
    scopes: Vec<String>,
) -> String {
    let (id, secret, full) = tokens::mint("pat").expect("mint token");
    let hashed_secret = auth.tokens().hash_secret(&secret).expect("hash secret");
    store
        .create_token(
            &id,
            NewToken {
                user_id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes,
                name: "restricted".to_owned(),
                lifetime_secs: 3600,
                absolute_lifetime_secs: Some(7200),
                auth_method: AuthMethod::Token,
                amr: Amr::PWD,
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("create token");
    full
}

#[tokio::test]
async fn anonymous_requests_are_rejected() {
    let fixture = Fixture::start().await;
    let response = reqwest::Client::new()
        .get(fixture.url("/api/v1/workspaces"))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "UNAUTHENTICATED");
}

#[tokio::test]
async fn unwired_services_answer_unavailable() {
    let fixture = Fixture::start().await;
    let response = fixture
        .post(
            "/api/v1/workspaces",
            serde_json::json!({
                "name": "dev",
                "template_id": uuid::Uuid::now_v7().to_string(),
            }),
        )
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "UNAVAILABLE");

    let response = fixture
        .get("/api/v1/workspaces")
        .send()
        .await
        .expect("list");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let response = fixture
        .get(&format!("/api/v1/builds/{}", uuid::Uuid::now_v7()))
        .send()
        .await
        .expect("get build");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn list_query_validation_precedes_storage_access() {
    let fixture = Fixture::start().await;
    for (query, field) in [
        ("limit=abc", "limit"),
        ("limit=0", "limit"),
        ("limit=256", "limit"),
        ("after=not-a-cursor", "after"),
    ] {
        let response = fixture
            .get(&format!("/api/v1/workspaces?{query}"))
            .send()
            .await
            .expect("request");
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "query {query:?}"
        );
        let body: serde_json::Value = response.json().await.expect("envelope");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert_eq!(body["validations"][0]["field"], field);
    }
}

#[tokio::test]
async fn name_validation_precedes_storage_access() {
    let fixture = Fixture::start().await;
    for name in ["", "Dev", "9lives", &"x".repeat(65)] {
        let response = fixture
            .post(
                "/api/v1/workspaces",
                serde_json::json!({
                    "name": name,
                    "template_id": uuid::Uuid::now_v7().to_string(),
                }),
            )
            .send()
            .await
            .expect("request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "name {name:?}");
        let body: serde_json::Value = response.json().await.expect("envelope");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert_eq!(body["validations"][0]["field"], "name");
    }
}

#[tokio::test]
async fn malformed_bodies_are_rejected() {
    let fixture = Fixture::start().await;
    let response = fixture
        .post("/api/v1/workspaces", serde_json::json!({"name": "dev"}))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // The item path has no POST route; it is refused by the router (405)
    // before any body parsing happens.
    let response = fixture
        .post(
            &format!("/api/v1/workspaces/{}", uuid::Uuid::now_v7()),
            serde_json::json!({"nonsense": true}),
        )
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn scheduling_validation_precedes_storage_access() {
    let fixture = Fixture::start().await;
    let workspace_id = uuid::Uuid::now_v7();
    for (method, path, body, field) in [
        (
            reqwest::Method::PUT,
            format!("/api/v1/workspaces/{workspace_id}/scheduling"),
            serde_json::json!({"autostart_schedule": "not a cron"}),
            "autostart_schedule",
        ),
        (
            reqwest::Method::PUT,
            format!("/api/v1/workspaces/{workspace_id}/scheduling"),
            serde_json::json!({"ttl_ms": 1}),
            "ttl_ms",
        ),
        (
            reqwest::Method::PATCH,
            format!("/api/v1/workspaces/{workspace_id}"),
            serde_json::json!({"name": "Invalid"}),
            "name",
        ),
        (
            reqwest::Method::POST,
            format!("/api/v1/workspaces/{workspace_id}/extend"),
            serde_json::json!({"duration_ms": 0}),
            "duration_ms",
        ),
    ] {
        let response = reqwest::Client::new()
            .request(method, fixture.url(&path))
            .bearer_auth(&fixture.session_token)
            .json(&body)
            .send()
            .await
            .expect("request");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body: serde_json::Value = response.json().await.expect("envelope");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert_eq!(body["validations"][0]["field"], field);
    }
}

#[tokio::test]
async fn dormant_route_validates_body_before_storage() {
    let fixture = Fixture::start().await;
    let workspace_id = uuid::Uuid::now_v7();
    let client = reqwest::Client::new();
    let response = client
        .put(fixture.url(&format!("/api/v1/workspaces/{workspace_id}/dormant")))
        .bearer_auth(&fixture.session_token)
        .json(&serde_json::json!({"dormant": "yes"}))
        .send()
        .await
        .expect("malformed dormant request");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "VALIDATION_FAILED");

    let response = client
        .put(fixture.url(&format!("/api/v1/workspaces/{workspace_id}/dormant")))
        .bearer_auth(&fixture.session_token)
        .json(&serde_json::json!({"dormant": true}))
        .send()
        .await
        .expect("unwired dormant request");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "UNAVAILABLE");
}

#[tokio::test]
async fn token_without_workspace_write_scopes_is_forbidden() {
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store.clone(), &config);
    let user = store
        .create_user(
            "bob@example.com",
            "bob",
            "not-a-password-hash",
            Role::Member,
        )
        .await
        .expect("create user");
    let restricted = scoped_token(&store, &auth, user.id, vec!["read".to_owned()]).await;

    let state = AppState::new(config);
    let app = Router::new()
        .nest(
            "/api/v1",
            workspaces::routes()
                .merge(builds::routes())
                .layer(AddExtensionLayer::new(auth))
                .with_state(state.clone()),
        )
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/workspaces"))
        .bearer_auth(&restricted)
        .json(&serde_json::json!({
            "name": "dev",
            "template_id": uuid::Uuid::now_v7().to_string(),
        }))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "FORBIDDEN");

    let response = reqwest::Client::new()
        .put(format!(
            "http://{addr}/api/v1/workspaces/{}/scheduling",
            uuid::Uuid::now_v7()
        ))
        .bearer_auth(&restricted)
        .json(&serde_json::json!({"ttl_ms": 3_600_000}))
        .send()
        .await
        .expect("schedule request");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "FORBIDDEN");

    let response = reqwest::Client::new()
        .put(format!(
            "http://{addr}/api/v1/workspaces/{}/dormant",
            uuid::Uuid::now_v7()
        ))
        .bearer_auth(&restricted)
        .json(&serde_json::json!({"dormant": true}))
        .send()
        .await
        .expect("dormant request");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "FORBIDDEN");
    server.abort();
}
