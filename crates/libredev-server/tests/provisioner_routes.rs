//! Route-contract tests for the Core provisioner administration surface
//! (daemon inventory + job list/details/cancel + scoped-key CRUD).
//!
//! No database is attached, which is precisely the point: these tests pin
//! the API surface — auth requirements, the 503 pool contract on mounted
//! paths, 405 on wrong methods, and the deliberate absence of the still
//! unmounted surfaces: the REST token exchange
//! (`/provisioners/keys/{id}/token` — daemons present the minted key
//! directly to the daemon plane, no exchange) and job log streaming
//! (`/provisioner-jobs/{id}/logs`, which rides the existing
//! `/versions/{id}/logs` and build lanes instead).

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore as _, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::router::api_router_with_auth;
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions};
use tower::ServiceExt as _;

const JOB_ID: &str = "019a6da4-f6e1-7a10-8b6d-8fdb5ec4aa2f";

fn harness(auth: &AuthService) -> Router {
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        None,
        Arc::new(NoopRegistry),
    );
    Router::new().nest(
        "/api/v1",
        api_router_with_auth(&state, auth.clone())
            // Same existence-hiding 404 envelope `router.rs` installs at the
            // top level, so unmounted paths here answer like production.
            .fallback_service(libredev_server::embedded::api_fallback_service())
            .with_state(state),
    )
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    send_body(app, method, path, token, None).await
}

/// `send` with an optional JSON body. Body-extracting handlers (key create)
/// must be probed with a well-formed request, or the 415 from the extractor
/// masks the pool contract the test pins.
async fn send_body(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(axum::http::header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("service call");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("read body");
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

struct Fixture {
    app: Router,
    token: String,
}

async fn fixture(role: Role) -> Fixture {
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_hashers(
        store.clone(),
        &libredev_config::Deployment::default(),
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let member = store
        .create_user("prov@example.com", "prov", "seeded", role)
        .await
        .expect("user");
    let token = auth
        .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session")
        .token;
    Fixture {
        app: harness(&auth),
        token,
    }
}

/// The mounted paths answer 401 anonymously, and 503 (canonical
/// `UNAVAILABLE`, the same envelope as every pool-backed read) once a
/// session exists but the deployment database is disconnected.
#[tokio::test]
async fn provisioner_admin_surface_requires_session_then_the_pool() {
    let fixture = fixture(Role::Member).await;
    let routes: [(&str, &str); 8] = [
        ("GET", "/api/v1/provisioners"),
        ("GET", "/api/v1/provisioner-jobs"),
        ("GET", &format!("/api/v1/provisioner-jobs/{JOB_ID}")),
        ("POST", &format!("/api/v1/provisioner-jobs/{JOB_ID}/cancel")),
        ("GET", "/api/v1/provisioners/keys"),
        ("POST", "/api/v1/provisioners/keys"),
        ("GET", &format!("/api/v1/provisioners/keys/{JOB_ID}")),
        ("DELETE", &format!("/api/v1/provisioners/keys/{JOB_ID}")),
    ];

    for (method, path) in routes {
        let (status, body) = send(&fixture.app, method, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {body}");
        assert_eq!(body["code"], "UNAUTHENTICATED");
    }

    for (method, path) in routes {
        // Key create extracts a JSON body before the handler runs; probe it
        // with a well-formed one so the pool contract (not a 415) answers.
        let body = (path == "/api/v1/provisioners/keys" && method == "POST")
            .then(|| serde_json::json!({"name": "probe"}));
        let (status, body) =
            send_body(&fixture.app, method, path, Some(&fixture.token), body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path}: {body}"
        );
        assert_eq!(body["code"], "UNAVAILABLE");
        assert_eq!(body["message"], "The database is not connected.");
    }

    // Wrong methods on mounted paths answer 405 (route known), never 404.
    for (method, path) in [
        ("POST", "/api/v1/provisioners"),
        ("DELETE", "/api/v1/provisioners"),
        ("POST", "/api/v1/provisioner-jobs"),
        ("DELETE", &format!("/api/v1/provisioner-jobs/{JOB_ID}")),
        ("GET", &format!("/api/v1/provisioner-jobs/{JOB_ID}/cancel")),
        ("PUT", "/api/v1/provisioners/keys"),
        ("DELETE", "/api/v1/provisioners/keys"),
        ("PUT", &format!("/api/v1/provisioners/keys/{JOB_ID}")),
        ("POST", &format!("/api/v1/provisioners/keys/{JOB_ID}")),
    ] {
        let (status, _) = send(&fixture.app, method, path, Some(&fixture.token)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
    }
}

/// The REST token exchange and job-log streaming stay unmounted: scoped
/// keys mint a daemon credential once (the create response), and the
/// daemon presents it directly to the daemon plane, so an exchange route
/// would only widen the secret's exposure. Log reads ride the existing
/// version/build lanes. Both answer 404 even to deployment owners.
#[tokio::test]
async fn token_exchange_and_log_paths_stay_unmounted() {
    let fixture = fixture(Role::Owner).await;
    for (method, path) in [
        ("POST", &format!("/api/v1/provisioners/keys/{JOB_ID}/token")),
        ("GET", &format!("/api/v1/provisioner-jobs/{JOB_ID}/logs")),
        ("PATCH", &format!("/api/v1/provisioners/{JOB_ID}")),
        ("DELETE", &format!("/api/v1/provisioners/{JOB_ID}")),
    ] {
        let (status, body) = send(&fixture.app, method, path, Some(&fixture.token)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} must stay unmounted: {body}"
        );
        assert_eq!(body["code"], "NOT_FOUND");
    }
}

/// `PUT`/`PATCH` on the daemon collection stay unmounted too: daemons
/// register through the daemon plane, never over the administration API.
#[tokio::test]
async fn daemon_mutation_verbs_are_not_mounted() {
    let fixture = fixture(Role::Owner).await;
    let (status, _) = send(
        &fixture.app,
        "PATCH",
        "/api/v1/provisioners",
        Some(&fixture.token),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    // A non-UUID job id is a routing-valid request that must not reach the
    // store: the typed path extractor rejects it with 404-style 400.
    let (status, body) = send(
        &fixture.app,
        "GET",
        "/api/v1/provisioner-jobs/not-a-uuid",
        Some(&fixture.token),
    )
    .await;
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND,
        "bad id must be rejected before the pool: {status} {body}"
    );
}
