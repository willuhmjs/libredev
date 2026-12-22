//! Spec 18 §6 hardening gate: token and credential redaction (items 10, 13).
//!
//! Pins the invariant that a minted token is never recoverable from the
//! `Debug` rendering of any type that carries it, that the login surface
//! never echoes a submitted password, and that the error envelope's
//! detail field is (characterization: currently is *not*) scrubbed of
//! `ldv_` tokens even though [`libredev_common::redact::scrub_tokens`]
//! exists.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    response::Response,
};
use libredev_common::{Envelope, Error, redact::scrub_tokens};
use libredev_config::Deployment;
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, Role, StoreHandle},
        tokens::{self, TokenHasher},
    },
    router::base_router,
};
use tower::ServiceExt;

/// Mint a fresh access token and return `(full, secret_half)`.
fn minted_access_token() -> (String, String) {
    let (_id, secret, full) = tokens::mint("at").expect("mint");
    assert!(full.starts_with("ldv_at_"), "unexpected prefix: {full}");
    (full, secret)
}

fn test_service() -> AuthService {
    let store: StoreHandle = Arc::new(InMemoryAuthStore::new());
    AuthService::with_hashers(
        store,
        &Deployment::default(),
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    )
}

#[test]
fn token_parts_debug_never_shows_the_secret() {
    let (full, secret) = minted_access_token();
    let parts = tokens::parse(&full).expect("minted token parses");
    let debug = format!("{parts:?}");
    assert!(
        !debug.contains(&full) && !debug.contains(&secret),
        "TokenParts Debug leaks the token: {debug}"
    );
    assert!(
        debug.contains("<redacted>"),
        "Debug should mark redaction: {debug}"
    );
}

#[test]
fn token_hasher_debug_does_not_leak_the_root_key() {
    let key = [7u8; 32];
    let hasher = TokenHasher::from_root_key(&key);
    let debug = format!("{hasher:?}");
    let hex_key = hex::encode(key);
    assert!(
        !debug.contains(&hex_key) && !debug.contains("7, 7, 7"),
        "TokenHasher Debug leaks key material: {debug}"
    );
    assert!(
        debug.contains("KeyRing"),
        "positive control: Debug should still render ring metadata: {debug}"
    );
}

#[test]
fn auth_service_debug_is_opaque() {
    let service = AuthService::from_config(&Deployment::default());
    assert_eq!(
        "AuthService",
        format!("{service:?}"),
        "AuthService Debug must stay opaque: it transitively holds the \
         token hashers, password hasher, and credential store"
    );
}

#[tokio::test]
async fn issued_session_and_token_record_debug_do_not_leak_the_token() {
    let service = test_service();
    // Sessions issue against a persisted principal: seed the row through
    // the same store the service validates against.
    let user = service
        .store()
        .create_user(
            "redaction-gate@libredev.test",
            "redaction-gate",
            "$argon2id$placeholder",
            Role::Member,
        )
        .await
        .expect("seed user");
    let issued = service
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session issues");

    let debug = format!("{issued:?}");
    assert!(
        !debug.contains(&issued.token),
        "IssuedSession Debug leaks the session token: {debug}"
    );
    assert!(
        debug.contains("<redacted>"),
        "expected redaction marker: {debug}"
    );

    // The persisted row (hashes, csrf token) must not carry the raw token
    // either, so a Debug dump of a store hit is safe for logs.
    let record = service
        .store()
        .find_token_by_id(&issued.record.id)
        .await
        .expect("store lookup")
        .expect("row exists");
    let debug = format!("{record:?}");
    assert!(
        !debug.contains(&issued.token),
        "TokenRecord Debug leaks the session token: {debug}"
    );
    if let Some(csrf) = &issued.csrf_token {
        assert!(
            !debug.contains(csrf),
            "TokenRecord Debug leaks csrf: {debug}"
        );
    }
}

async fn post_json(app: &Router, uri: &str, body: serde_json::Value) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
async fn failed_login_does_not_echo_the_password() {
    // Item 13 at the HTTP surface: an unknown-account login must not
    // reflect the submitted password anywhere in the response body.
    let app = base_router(AppState::new(Deployment::default()));
    let response = post_json(
        &app,
        "/api/v1/auth/session",
        serde_json::json!({
            "email": "ghost@libredev.test",
            "password": "S3cr3t-Not-Echoed!",
        }),
    )
    .await;
    assert_eq!(StatusCode::UNAUTHORIZED, response.status());
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let body = String::from_utf8(bytes.to_vec()).expect("utf-8");
    assert!(
        !body.contains("S3cr3t-Not-Echoed!"),
        "login response echoes the password: {body}"
    );
    assert!(
        body.contains("message"),
        "login failure should carry the spec-17 envelope: {body}"
    );
}

/// Spec 18 §6 item 13 (finding F-RED-1, closed): `Envelope::from_error`
/// scrubs `ldv_` tokens out of error details, so an internal error that
/// embeds a credential never ships it to the client.
#[test]
fn envelope_detail_scrubs_tokens_at_the_wire_path() {
    let (full, secret) = minted_access_token();
    assert!(!scrub_tokens(&full).contains(&secret), "scrub helper broke");
    let err = Error::internal_detail(
        "upstream call failed",
        format!("credential {full} rejected"),
    );
    let envelope = Envelope::from_error(&err, "req-characterization");
    let detail = envelope.detail.expect("internal errors carry a detail");
    assert!(
        !detail.contains(&full) && !detail.contains(&secret),
        "envelope detail leaked a token: {detail}"
    );
    assert!(
        detail.contains("[redacted]"),
        "detail not scrubbed: {detail}"
    );
}

/// Minted tokens carry random secrets, so log-grepping for a leaked
/// token is only defeated by the type-level redaction pinned above.
#[test]
fn minted_tokens_are_random() {
    let (first, _) = minted_access_token();
    let (second, _) = minted_access_token();
    assert_ne!(first, second);
}
