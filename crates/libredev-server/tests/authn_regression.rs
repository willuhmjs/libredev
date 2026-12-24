//! Owner-boundary regression coverage for credential containment.
//!
//! These tests exercise the mounted HTTP surface and the `AuthStore`
//! contract so a future refactor cannot silently reopen containment gaps:
//! denied bootstrap writes nothing, first-owner claims are atomic, one-time
//! passcodes redeem exactly once with a store-supplied clock, passcode and
//! login responses stay generic, token lifetimes honor configured caps, and
//! derived tokens can neither outlive nor out-scope the token that mints them.

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::from_fn,
    response::Response,
};
use chrono::{DateTime, Utc};
use libredev_config::{Deployment, SecretString};
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, NewToken, Role, StoreHandle, TokenKind},
        tokens::{self, TokenHasher},
    },
    middleware::csrf::csrf_guard,
    router::api_router_with_auth,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const NEW_PASSWORD: &str = "NewCorrectHorseBatteryStaple94!";
const SETUP_TOKEN: &str = "configured-setup-token";

fn test_store() -> StoreHandle {
    Arc::new(InMemoryAuthStore::new())
}

fn test_service(store: StoreHandle, configure: fn(&mut Deployment)) -> AuthService {
    let mut config = Deployment::default();
    configure(&mut config);
    AuthService::with_hashers(
        store,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    )
}

fn test_app(configure: fn(&mut Deployment)) -> (Router, StoreHandle) {
    let store = test_store();
    let service = test_service(Arc::clone(&store), configure);
    let mut config = Deployment::default();
    configure(&mut config);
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
    headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(Body::from(body.to_string())).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn body_json(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

async fn message_text(response: Response) -> String {
    let value = body_json(response).await;
    value["message"].as_str().unwrap_or_default().to_owned()
}

fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn cookie_pair(cookies: &[String], name: &str) -> String {
    cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .cloned()
        .unwrap_or_default()
}

fn cookie_value(pair: &str) -> &str {
    pair.split_once('=').map_or("", |(_, value)| value)
}

/// Bootstrap a fresh owner and return `(session cookie pair, csrf header)`.
async fn bootstrap_owner(app: &Router, extra: &[(&str, &str)]) -> (String, (&'static str, String)) {
    let response = send(
        app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": SETUP_TOKEN,
        }),
        extra,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let cookies = set_cookies(&response);
    let session = cookie_pair(&cookies, "__Host-libredev_session_token");
    let csrf = cookie_value(&cookie_pair(&cookies, "libredev_csrf")).to_owned();
    (session, ("x-csrf-token", csrf))
}

/// Default fixture posture (decision C11): bootstrap requires the
/// applicable token, so tests that bootstrap configure one.
fn with_setup_token(config: &mut Deployment) {
    config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
}

#[tokio::test]
async fn bootstrap_denied_by_setup_token_writes_nothing() {
    let (app, store) = test_app(|config| {
        config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
    });

    let missing = send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
        }),
        &[],
    )
    .await;
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.count_users().await.expect("count"), 0);

    let wrong = send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": "guessed-setup-token",
        }),
        &[],
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.count_users().await.expect("count"), 0);

    let accepted = send(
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
    assert_eq!(accepted.status(), StatusCode::CREATED);
    assert_eq!(store.count_users().await.expect("count"), 1);
}

#[tokio::test]
async fn bootstrap_without_any_setup_token_is_refused() {
    // Decision C11 removed the bare state-gated posture: an empty
    // deployment whose service holds neither a configured token nor a
    // generated one-time token (router-level fixture; boot would have
    // generated one) refuses every bootstrap.
    let (app, store) = test_app(|_config| {});
    for body in [
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
        }),
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": "guessed-setup-token",
        }),
    ] {
        let response = send(&app, Method::POST, "/api/v1/bootstrap", body, &[]).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(store.count_users().await.expect("count"), 0);
}

#[tokio::test]
async fn bootstrap_disabled_by_config_refuses_even_without_users() {
    let (app, store) = test_app(|config| {
        config.initial_setup.password_enabled = false;
    });
    let response = send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
        }),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(store.count_users().await.expect("count"), 0);
}

#[tokio::test]
async fn concurrent_bootstrap_publishes_exactly_one_owner() {
    let (app, store) = test_app(with_setup_token);
    let mut handles = Vec::new();
    for _ in 0..5 {
        let app = app.clone();
        handles.push(tokio::spawn(async move {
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
            .await
            .status()
        }));
    }
    let mut created = 0;
    let mut conflicts = 0;
    for handle in handles {
        match handle.await.expect("task") {
            StatusCode::CREATED => created += 1,
            StatusCode::CONFLICT => conflicts += 1,
            status => panic!("unexpected bootstrap status: {status}"),
        }
    }
    assert_eq!(created, 1, "exactly one bootstrap may create the owner");
    assert_eq!(conflicts, 4);
    assert_eq!(store.count_users().await.expect("count"), 1);
}

#[tokio::test]
async fn store_first_owner_claim_is_atomic_across_callers() {
    let store = test_store();
    let mut handles = Vec::new();
    for index in 0..8 {
        let store = Arc::clone(&store);
        handles.push(tokio::spawn(async move {
            store
                .create_first_owner(
                    &format!("claimant{index}@example.com"),
                    "owner",
                    "hash-placeholder",
                )
                .await
                .is_ok()
        }));
    }
    let mut claimed = 0;
    for handle in handles {
        claimed += usize::from(handle.await.expect("task"));
    }
    assert_eq!(claimed, 1, "only one claimant may win first owner");
    assert_eq!(store.count_users().await.expect("count"), 1);
}

#[tokio::test]
async fn login_failures_are_generic_for_unknown_and_wrong_email() {
    let (app, _store) = test_app(with_setup_token);
    let (_session, _csrf) = bootstrap_owner(&app, &[]).await;

    let unknown = send(
        &app,
        Method::POST,
        "/api/v1/auth/session",
        json!({"email": "ghost@example.com", "password": PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    let unknown_message = message_text(unknown).await;

    let wrong_password = send(
        &app,
        Method::POST,
        "/api/v1/auth/session",
        json!({"email": "owner@example.com", "password": "wrong-password"}),
        &[],
    )
    .await;
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let wrong_message = message_text(wrong_password).await;

    assert_eq!(
        unknown_message, wrong_message,
        "login must not reveal whether an account exists"
    );
}

#[tokio::test]
async fn otp_requests_answer_generically_and_throttle_bursts() {
    let (app, store) = test_app(with_setup_token);
    for _ in 0..5 {
        let response = send(
            &app,
            Method::POST,
            "/api/v1/auth/otp/request",
            json!({"email": "ghost@example.com"}),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
    let throttled = send(
        &app,
        Method::POST,
        "/api/v1/auth/otp/request",
        json!({"email": "ghost@example.com"}),
        &[],
    )
    .await;
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        throttled
            .headers()
            .get(header::RETRY_AFTER)
            .is_some_and(|value| !value.is_empty()),
        "rate limits must carry Retry-After"
    );
    assert_eq!(store.count_users().await.expect("count"), 0);
}

#[tokio::test]
async fn otp_password_change_redeems_once_and_invalidates_sessions() {
    let (app, store) = test_app(with_setup_token);
    let (session, _csrf) = bootstrap_owner(&app, &[]).await;
    let service = test_service(Arc::clone(&store), with_setup_token);
    let user = store
        .find_user_by_email("owner@example.com")
        .await
        .expect("user")
        .expect("owner exists");
    let code = "246813".to_owned();
    let hashed = service
        .passwords()
        .hash(&code)
        .expect("hash one-time passcode");
    store
        .set_one_time_passcode(user.id, &hashed, Utc::now() + chrono::Duration::minutes(5))
        .await
        .expect("store passcode");

    let wrong = send(
        &app,
        Method::POST,
        "/api/v1/auth/otp/change-password",
        json!({"email": "owner@example.com", "otp": "000000", "password": NEW_PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let wrong_message = message_text(wrong).await;

    let unknown_email = send(
        &app,
        Method::POST,
        "/api/v1/auth/otp/change-password",
        json!({"email": "ghost@example.com", "otp": &code, "password": NEW_PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(unknown_email.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        message_text(unknown_email).await,
        wrong_message,
        "passcode endpoint must not reveal whether an account exists"
    );

    let redeemed = send(
        &app,
        Method::POST,
        "/api/v1/auth/otp/change-password",
        json!({"email": "owner@example.com", "otp": &code, "password": NEW_PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(redeemed.status(), StatusCode::NO_CONTENT);

    let replay = send(
        &app,
        Method::POST,
        "/api/v1/auth/otp/change-password",
        json!({"email": "owner@example.com", "otp": &code, "password": NEW_PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    let stale_session = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens",
        Value::Null,
        &[("cookie", &session)],
    )
    .await;
    assert_eq!(
        stale_session.status(),
        StatusCode::UNAUTHORIZED,
        "redeeming a passcode must revoke live sessions"
    );

    let old_login = send(
        &app,
        Method::POST,
        "/api/v1/auth/session",
        json!({"email": "owner@example.com", "password": PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);
    let new_login = send(
        &app,
        Method::POST,
        "/api/v1/auth/session",
        json!({"email": "owner@example.com", "password": NEW_PASSWORD}),
        &[],
    )
    .await;
    assert_eq!(new_login.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn passcode_redemption_is_atomic_and_honors_the_supplied_clock() {
    let store = test_store();
    let service = test_service(Arc::clone(&store), with_setup_token);
    let hashed = service.passwords().hash("135790").expect("hash");
    let fixed = DateTime::from_timestamp(1_768_000_000, 0).expect("fixed timestamp");
    let expiry = fixed + chrono::Duration::minutes(5);

    let early = store
        .create_user("early@example.com", "early", "hash", Role::Member)
        .await
        .expect("create user");
    let late = store
        .create_user("late@example.com", "late", "hash", Role::Member)
        .await
        .expect("create user");

    // Redeeming at exactly the expiry instant fails: the store compares
    // `expiry > now`, so the boundary belongs to expiry, not redemption.
    store
        .set_one_time_passcode(late.id, &hashed, expiry)
        .await
        .expect("store passcode");
    assert!(
        !store
            .consume_one_time_passcode(late.id, &hashed, "replacement", expiry)
            .await
            .expect("consume"),
        "a passcode must not redeem at its expiry instant"
    );
    assert!(
        store
            .find_user_by_id(late.id)
            .await
            .expect("lookup")
            .is_some_and(|user| user.hashed_password == "hash"),
        "a refused redemption must not rotate the password"
    );

    store
        .set_one_time_passcode(early.id, &hashed, expiry)
        .await
        .expect("store passcode");

    let mut handles = Vec::new();
    for _ in 0..6 {
        let store = Arc::clone(&store);
        let hashed = hashed.clone();
        handles.push(tokio::spawn(async move {
            store
                .consume_one_time_passcode(early.id, &hashed, "replacement-hash", fixed)
                .await
                .expect("consume")
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.expect("task"));
    }
    let wins = results.into_iter().filter(|won| *won).count();
    assert_eq!(wins, 1, "exactly one concurrent redemption may win");
    assert!(
        store
            .find_user_by_id(early.id)
            .await
            .expect("lookup")
            .is_some_and(|user| user.hashed_password == "replacement-hash"),
        "the winning redemption must rotate the password"
    );
    assert!(
        store
            .find_user_by_id(early.id)
            .await
            .expect("lookup")
            .is_some_and(|user| user.hashed_otp.is_none()),
        "redemption must clear the stored passcode"
    );
}

#[tokio::test]
async fn token_lifetimes_enforce_strict_fields_and_configured_maximum() {
    let (app, _store) = test_app(|config| {
        config.token.max_ttl = Duration::from_secs(60);
        config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
    });
    let (session, csrf) = bootstrap_owner(&app, &[]).await;
    let cookie_header = format!("{session}; libredev_csrf={}", csrf.1);
    let csrf_header = ("x-csrf-token", csrf.1.as_str());

    let unknown_field = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        json!({"name": "strict", "lifetime_ms": 30_000, "scopes": [], "sudo": true}),
        &[("cookie", &cookie_header), csrf_header],
    )
    .await;
    assert_eq!(unknown_field.status(), StatusCode::BAD_REQUEST);

    let negative = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        json!({"name": "strict", "lifetime_ms": -1, "scopes": []}),
        &[("cookie", &cookie_header), csrf_header],
    )
    .await;
    assert_eq!(negative.status(), StatusCode::BAD_REQUEST);

    let too_long = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        json!({"name": "strict", "lifetime_ms": 120_000, "scopes": []}),
        &[("cookie", &cookie_header), csrf_header],
    )
    .await;
    assert_eq!(too_long.status(), StatusCode::BAD_REQUEST);
    let body = body_json(too_long).await;
    assert!(
        body.to_string().contains("lifetime"),
        "the refusal must name the offending field: {body}"
    );

    let accepted = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        json!({"name": "strict", "lifetime_ms": 30_000, "scopes": []}),
        &[("cookie", &cookie_header), csrf_header],
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::CREATED);
    let created = body_json(accepted).await;
    assert!(
        created["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
}

/// Mint a PAT over the owner's session cookie and return the raw credential.
async fn mint_pat(app: &Router, body: Value, session: &str, csrf: &str) -> String {
    let cookie_header = format!("{session}; libredev_csrf={csrf}");
    let response = send(
        app,
        Method::POST,
        "/api/v1/users/me/tokens",
        body,
        &[("cookie", &cookie_header), ("x-csrf-token", csrf)],
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    created["token"].as_str().expect("issued token").to_owned()
}

#[tokio::test]
async fn derived_token_lifetime_clamps_to_short_parent() {
    // A derived token may not outlive the token that mints it. The config
    // cap here (1h) is deliberately far above the parent's ~10s so the
    // parent expiry is the only binding limit on the 30s child request.
    let (app, _store) = test_app(|config| {
        config.token.max_ttl = Duration::from_secs(3600);
        config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
    });
    let (session, csrf) = bootstrap_owner(&app, &[]).await;

    let parent = mint_pat(
        &app,
        json!({"name": "short-parent", "lifetime_ms": 10_000, "scopes": ["token:manage"]}),
        &session,
        &csrf.1,
    )
    .await;
    let bearer = format!("Bearer {parent}");

    let child = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        json!({"name": "clamped-child", "lifetime_ms": 30_000, "scopes": []}),
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(child.status(), StatusCode::CREATED);

    let list = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens",
        Value::Null,
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let tokens = body_json(list).await;
    let views = tokens.as_array().expect("token list");
    let child = views
        .iter()
        .find(|view| view["name"] == "clamped-child")
        .expect("child token listed");
    let parent_view = views
        .iter()
        .find(|view| view["name"] == "short-parent")
        .expect("parent token listed");

    // Unspecified scopes inherit the caller's scopes, they are not a
    // fixed least-privilege default the restricted parent lacks.
    assert_eq!(child["scopes"], json!(["token:manage"]));

    let created_at: DateTime<Utc> =
        serde_json::from_value(child["created_at"].clone()).expect("created_at");
    let expires_at: DateTime<Utc> =
        serde_json::from_value(child["expires_at"].clone()).expect("expires_at");
    let parent_expires_at: DateTime<Utc> =
        serde_json::from_value(parent_view["expires_at"].clone()).expect("parent expires_at");
    let lifetime_secs = (expires_at - created_at).num_seconds();
    assert!(
        lifetime_secs > 0 && lifetime_secs < 30,
        "child lifetime must be clamped below the requested 30s, got {lifetime_secs}s"
    );
    // Integer-second lifetimes floor the parent's remaining seconds; allow
    // that rounding, never a real extension past the parent.
    assert!(
        expires_at <= parent_expires_at + chrono::Duration::seconds(1),
        "child expiry {expires_at} must not pass parent expiry {parent_expires_at}"
    );
}

#[tokio::test]
async fn derived_token_scope_widening_is_refused() {
    let (app, _store) = test_app(with_setup_token);
    let (session, csrf) = bootstrap_owner(&app, &[]).await;

    let parent = mint_pat(
        &app,
        json!({"name": "scope-parent", "lifetime_ms": 600_000, "scopes": ["token:manage"]}),
        &session,
        &csrf.1,
    )
    .await;
    let bearer = format!("Bearer {parent}");

    // Neither the full scope nor a sibling scope the parent lacks may be
    // granted by a restricted parent.
    for widening in [
        json!({"name": "widened-all", "lifetime_ms": 60_000, "scopes": ["libredev:all"]}),
        json!({"name": "widened-read", "lifetime_ms": 60_000, "scopes": ["token:manage", "read"]}),
    ] {
        let response = send(
            &app,
            Method::POST,
            "/api/v1/users/me/tokens",
            widening,
            &[("authorization", &bearer)],
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body_json(response).await;
        assert!(
            body.to_string().contains("scope"),
            "the refusal must name the scope ceiling: {body}"
        );
    }

    // The subset check is not a blanket refusal: an in-scope child succeeds.
    let sibling = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        json!({"name": "same-scope", "lifetime_ms": 60_000, "scopes": ["token:manage"]}),
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(sibling.status(), StatusCode::CREATED);

    // The refused mint attempts persisted nothing.
    let list = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens",
        Value::Null,
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let listed = body_json(list).await;
    let mut names: Vec<&str> = listed
        .as_array()
        .expect("token list")
        .iter()
        .map(|view| view["name"].as_str().unwrap_or_default())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["same-scope", "scope-parent"]);
}

#[tokio::test]
async fn session_derived_tokens_keep_requested_lifetime_and_inherit_scopes() {
    // The owner session holds libredev:all, which exempts it from the
    // parent-expiry clamp; a below-cap request keeps its lifetime and an
    // omitted scope list inherits the session's scopes.
    let (app, _store) = test_app(|config| {
        config.token.max_ttl = Duration::from_secs(3600);
        config.initial_setup.setup_token = Some(SecretString::new(SETUP_TOKEN));
    });
    let (session, csrf) = bootstrap_owner(&app, &[]).await;

    let pat = mint_pat(
        &app,
        json!({"name": "full-scope", "lifetime_ms": 1_800_000, "scopes": []}),
        &session,
        &csrf.1,
    )
    .await;
    assert!(pat.starts_with("ldv_pat_"));

    let list = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens",
        Value::Null,
        &[("cookie", &session)],
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let views = body_json(list).await;
    let view = views
        .as_array()
        .expect("token list")
        .iter()
        .find(|view| view["name"] == "full-scope")
        .expect("token listed");
    assert_eq!(view["scopes"], json!(["libredev:all"]));
    let created_at: DateTime<Utc> =
        serde_json::from_value(view["created_at"].clone()).expect("created_at");
    let expires_at: DateTime<Utc> =
        serde_json::from_value(view["expires_at"].clone()).expect("expires_at");
    assert_eq!((expires_at - created_at).num_seconds(), 1800);
}

/// The default listing shows user-facing credentials: PATs and the
/// `oauth_app` tokens backing OAuth grants (the Applications settings page
/// revokes grants whose credentials must be visible here). Browser sessions
/// and provisioner daemons stay opt-in through `?kind=`.
#[tokio::test]
async fn token_listing_includes_oauth_app_credentials_by_default() {
    let (app, store) = test_app(with_setup_token);
    let (session, _csrf) = bootstrap_owner(&app, &[]).await;
    let owner = store
        .find_user_by_email("owner@example.com")
        .await
        .expect("lookup")
        .expect("owner");
    let hasher = TokenHasher::test_default();
    for (name, kind) in [
        ("listed-pat", TokenKind::Pat),
        ("listed-oauth-app", TokenKind::OauthApp),
        ("hidden-session", TokenKind::Session),
        ("hidden-provisioner", TokenKind::Provisioner),
    ] {
        let (id, secret, _full) = tokens::mint(kind.token_type()).expect("mint");
        store
            .create_token(
                &id,
                NewToken {
                    user_id: owner.id,
                    kind,
                    hashed_secret: hasher.hash_secret(&secret).expect("hash"),
                    scopes: vec!["libredev:all".to_owned()],
                    name: name.to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Token,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("seed token");
    }

    let list = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens",
        Value::Null,
        &[("cookie", &session)],
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let body = body_json(list).await;
    let names: Vec<&str> = body
        .as_array()
        .expect("token list")
        .iter()
        .map(|view| view["name"].as_str().unwrap_or_default())
        .collect();
    assert!(names.contains(&"listed-pat"), "{names:?}");
    assert!(
        names.contains(&"listed-oauth-app"),
        "grant credentials must appear in the default listing: {names:?}"
    );
    assert!(!names.contains(&"hidden-session"), "{names:?}");
    assert!(!names.contains(&"hidden-provisioner"), "{names:?}");

    // Opt-in kind filters still reach every kind.
    let list = send(
        &app,
        Method::GET,
        "/api/v1/users/me/tokens?kind=session",
        Value::Null,
        &[("cookie", &session)],
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let body = body_json(list).await;
    let names: Vec<&str> = body
        .as_array()
        .expect("token list")
        .iter()
        .map(|view| view["name"].as_str().unwrap_or_default())
        .collect();
    assert!(names.contains(&"hidden-session"), "{names:?}");
    assert!(!names.contains(&"listed-oauth-app"), "{names:?}");
}
