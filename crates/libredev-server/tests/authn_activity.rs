//! Account-activity lane, in-memory half: every successful credential
//! event advances `users.last_seen_at` (the dormancy sweeper's cutoff
//! source). Pinned here against `InMemoryAuthStore` through the real
//! router:
//!
//! - session issuance (bootstrap) marks activity;
//! - the hourly authenticated credential touch in
//!   `authn::middleware::require_session` marks activity for credentials
//!   that never go through `issue_session` (a bearer PAT);
//! - sign-in over a dormant account reactivates it AND refreshes activity
//!   in the same store write, so the sweeper can never re-demote the
//!   account on the tick right after a login.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::from_fn,
    response::Response,
};
use chrono::Utc;
use tower::ServiceExt;

use libredev_config::{Deployment, SecretString};
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, NewToken, Role, StoreHandle, TokenKind, UserStatus},
        tokens::{self, TokenHasher},
    },
    middleware::csrf::csrf_guard,
    router::api_router_with_auth,
};
use serde_json::{Value, json};

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const SETUP_TOKEN: &str = "configured-setup-token";

fn test_app() -> (Router, Arc<InMemoryAuthStore>) {
    let store = Arc::new(InMemoryAuthStore::new());
    let handle: StoreHandle = Arc::clone(&store);
    let mut config = Deployment::default();
    config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
    let service = AuthService::with_hashers(
        handle,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let state = AppState::new(config);
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, service.clone()))
        .layer(from_fn(csrf_guard))
        .with_state(state);
    (app, store)
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    body: Value,
    headers: &[(&str, String)],
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let request = builder.body(Body::from(body.to_string())).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn owner_id(store: &Arc<InMemoryAuthStore>) -> uuid::Uuid {
    store
        .find_user_by_email("owner@example.com")
        .await
        .expect("store")
        .expect("owner exists")
        .id
}

/// The in-memory `last_seen` mirror is advanced by a detached task on the
/// middleware path; poll briefly instead of sleeping a fixed amount.
async fn last_seen_within(
    store: &Arc<InMemoryAuthStore>,
    user_id: uuid::Uuid,
) -> Option<chrono::DateTime<Utc>> {
    for _ in 0..100 {
        if let Some(seen) = store.last_seen_at(user_id) {
            return Some(seen);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    store.last_seen_at(user_id)
}

#[tokio::test]
async fn bootstrap_session_issuance_marks_activity() {
    let (app, store) = test_app();
    let before = Utc::now();
    let response = send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": SETUP_TOKEN,
        }),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let owner = owner_id(&store).await;
    let seen = store
        .last_seen_at(owner)
        .expect("issuance marks activity synchronously");
    assert!(seen >= before);
}

#[tokio::test]
async fn authenticated_bearer_touch_marks_activity() {
    let (app, store) = test_app();
    // Bootstrap once so the router has its owner, then work with a second
    // human whose activity was never observed through `issue_session`.
    send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": SETUP_TOKEN,
        }),
        &[],
    )
    .await;
    let user = store
        .create_user("pat@example.com", "pat-user", "x", Role::Member)
        .await
        .expect("create user");
    assert_eq!(store.last_seen_at(user.id), None);

    // Mint a PAT directly against the store (no session issuance) and use
    // it on an authenticated route.
    let (id, secret, full) = tokens::mint("pat").expect("mint");
    let hasher = TokenHasher::test_default();
    store
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind: TokenKind::Pat,
                hashed_secret: hasher.hash_secret(&secret).expect("hash"),
                scopes: vec!["read".to_owned(), "write".to_owned()],
                name: "activity-probe".to_owned(),
                lifetime_secs: 3_600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Token,
                amr: Amr::PWD,
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("seed PAT");

    let response = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens",
        Value::Null,
        &[("authorization", format!("Bearer {full}"))],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // The hourly touch branch fires on first use (last_used unset) and
    // carries the account-activity write along; it is detached, so poll.
    let seen = last_seen_within(&store, user.id)
        .await
        .expect("authenticated touch marks activity");
    assert!(seen <= Utc::now());
}

#[tokio::test]
async fn sign_in_reactivates_dormant_account_and_refreshes_activity() {
    let (app, store) = test_app();
    send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": SETUP_TOKEN,
        }),
        &[],
    )
    .await;
    let owner = owner_id(&store).await;

    // Simulate what the dormancy sweeper does to a stale account. The
    // mirror's monotonic contract (tested in last_seen_high_water_never_
    // rewinds and the store.rs unit tests) makes the sweeper's earlier
    // `last_seen_at` value unreproducible once issuance marked it, so the
    // store-level refresh contract is pinned there; here the end-to-end
    // contract is: after sign-in the account is Active and its activity
    // timestamp is no older than this login call.
    store
        .set_user_status(owner, UserStatus::Dormant)
        .await
        .expect("mark dormant");
    let before_login = Utc::now();

    let response = send(
        &app,
        Method::POST,
        "/api/v1/auth/session",
        json!({ "email": "owner@example.com", "password": PASSWORD }),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let user = store
        .find_user_by_id(owner)
        .await
        .expect("store")
        .expect("owner");
    assert_eq!(user.status, UserStatus::Active);
    let seen = store.last_seen_at(owner).expect("activity tracked");
    assert!(
        seen >= before_login,
        "sign-in must refresh last_seen_at to now, not leave the stale value"
    );
}

#[tokio::test]
async fn last_seen_high_water_never_rewinds() {
    // The sweeper reads last_seen_at as a cutoff; a lagging replica's old
    // touch must not rewind it past a newer one (durable side uses
    // GREATEST; the mirror keeps the same contract).
    let store = InMemoryAuthStore::new();
    let user = store
        .create_user("ops@example.com", "ops", "x", Role::Member)
        .await
        .expect("create");
    let now = Utc::now();
    store
        .mark_user_seen(user.id, now)
        .await
        .expect("mark");
    store
        .mark_user_seen(user.id, now - chrono::Duration::hours(5))
        .await
        .expect("stale mark");
    assert_eq!(store.last_seen_at(user.id), Some(now));
}
