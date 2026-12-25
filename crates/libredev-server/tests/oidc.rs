//! OIDC relying-party coverage (spec 10 "OIDC RP flow").
//!
//! Three layers, mirroring the module boundaries: the sealed flow cookie
//! (pure crypto round-trips and tamper/expiry negatives), claim mapping and
//! email policy (pure table tests), and the mounted HTTP callback against a
//! scripted provider implementing the module's `OidcProvider` trait, which
//! drives the full spec error matrix without an `IdP`. The `#[ignore]` test at
//! the end exercises the real `openidconnect` discovery path against the
//! fixture `IdP` served by `wiremock` (dependency HANDOFFs; run with
//! `cargo test --test oidc -- --ignored`).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    response::Response,
};
use chrono::Utc;
use libredev_config::Deployment;
use libredev_server::{
    AppState,
    audit::{AuditRecorder, store::InMemoryStore},
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, NewToken, Role, StoreHandle, TokenKind, UserRecord},
        tokens::TokenHasher,
    },
    mfa::{MfaService, MfaSettings, RequiredFactor, store::InMemoryMfaStore, webauthn::WebauthnRs},
    oidc::{
        OidcService, OidcSettings, UserinfoMode,
        claims::{
            self, ClaimConfig, claim_path, claim_string, coerce_email_verified, extract_claims,
            merge_claims,
        },
        conversion as conversion_flow,
        flow::{self, FlowState, derive_flow_key},
        handlers::{oidc_routes, oidc_routes_for},
        provider::{AuthorizeRequest, OidcProvider, ProviderError, ProviderSettings, TokenSet},
        store::{IdpTokens, InMemoryOidcStore, OidcStore},
    },
};
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use url::Url;

const ISSUER: &str = "https://idp.invalid";
const CLIENT_SECRET: &str = "test-client-secret";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Scripted provider: each call pops the next scripted outcome; empty
/// queues fall back to a successful default shaped from the flow.
#[derive(Clone, Default)]
struct MockProvider {
    exchange: Arc<Mutex<Vec<Result<TokenSet, ProviderError>>>>,
    userinfo: Arc<Mutex<Option<Result<Value, ProviderError>>>>,
}

impl MockProvider {
    fn new() -> Self {
        Self::default()
    }

    fn push_exchange(&self, outcome: Result<TokenSet, ProviderError>) {
        self.exchange.lock().expect("lock").push(outcome);
    }

    fn push_userinfo(&self, outcome: Result<Value, ProviderError>) {
        *self.userinfo.lock().expect("lock") = Some(outcome);
    }
}

fn token_set(claims: Value) -> TokenSet {
    TokenSet {
        id_token_claims: claims,
        access_token: Some("mock-access-token".to_owned()),
        refresh_token: None,
        refresh_expires_at: None,
    }
}

fn verified_claims(subject: &str, email: &str) -> Value {
    json!({
        "iss": ISSUER,
        "sub": subject,
        "aud": "libredev-test",
        "email": email,
        "email_verified": true,
        "preferred_username": email.split('@').next().unwrap_or("user"),
        "name": "Test User",
        "exp": 4_102_444_800_i64,
        "iat": 1_768_000_000_i64,
    })
}

#[async_trait]
impl OidcProvider for MockProvider {
    fn issuer(&self) -> &str {
        ISSUER
    }

    async fn authorize_url(&self, request: &AuthorizeRequest<'_>) -> Result<Url, ProviderError> {
        Ok(Url::parse(&format!(
            "{ISSUER}/authorize?state={}&nonce={}&code_challenge_method=S256",
            request.flow.state, request.flow.nonce
        ))
        .expect("url"))
    }

    async fn exchange(
        &self,
        _code: &str,
        _pkce_verifier: &str,
        _nonce: &str,
    ) -> Result<TokenSet, ProviderError> {
        let mut queue = self.exchange.lock().expect("lock");
        if !queue.is_empty() {
            return queue.remove(0);
        }
        Ok(token_set(verified_claims(
            "fixture-sub-1",
            "alice@example.com",
        )))
    }

    async fn userinfo(&self, _access_token: &str) -> Result<Value, ProviderError> {
        self.userinfo
            .lock()
            .expect("lock")
            .take()
            .unwrap_or_else(|| Err(ProviderError::Transport("no userinfo scripted".to_owned())))
    }
}

struct Harness {
    app: Router,
    settings: OidcSettings,
    provider: MockProvider,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
    identities: Arc<InMemoryOidcStore>,
    audit: Arc<InMemoryStore>,
}

fn harness(configure: impl FnOnce(&mut OidcSettings)) -> Harness {
    harness_with_mfa(configure, None)
}

fn harness_with_mfa(
    configure: impl FnOnce(&mut OidcSettings),
    require_mfa: Option<RequiredFactor>,
) -> Harness {
    let mut settings = OidcSettings {
        provider: ProviderSettings {
            issuer: ISSUER.to_owned(),
            client_id: "libredev-test".to_owned(),
            client_secret: CLIENT_SECRET.to_owned(),
            redirect_url: "https://libredev.test/api/v1/auth/oidc/callback".to_owned(),
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            prompt: None,
            offline_access: false,
        },
        claims: ClaimConfig {
            username_field: None,
            email_field: None,
            name_field: None,
            group_field: None,
        },
        allowed_email_domains: Vec::new(),
        auto_provision: true,
        ignore_email_verified: false,
        allowed_groups: Vec::new(),
        group_mapping: Vec::new(),
        use_userinfo: UserinfoMode::Never,
        flow_cookie_key: derive_flow_key(CLIENT_SECRET.as_bytes()),
        group_sync: Default::default(),
    };
    configure(&mut settings);

    let memory = Arc::new(InMemoryAuthStore::new());
    let store: StoreHandle = memory.clone();
    let identities = Arc::new(InMemoryOidcStore::linked(memory.clone()));
    let provider = MockProvider::new();
    let audit = Arc::new(InMemoryStore::new());
    let service = Arc::new(OidcService::with_provider(
        settings.clone(),
        provider.clone(),
        store,
        Arc::clone(&identities) as Arc<dyn OidcStore>,
        Arc::new(AuditRecorder::new(audit.clone())),
    ));
    let config = Deployment::default();
    let auth = AuthService::with_hashers(
        Arc::clone(&memory) as StoreHandle,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let mut state = AppState::new(config);
    state.audit = Arc::new(AuditRecorder::new(audit.clone()));
    if let Some(factor) = require_mfa {
        let mfa_settings = MfaSettings {
            require_mfa: Some(factor),
            ..MfaSettings::default()
        };
        let backend = WebauthnRs::new(&mfa_settings).expect("test WebAuthn backend");
        state.mfa = Some(MfaService::new(
            auth.clone(),
            Arc::new(InMemoryMfaStore::new()),
            Arc::new(backend),
            mfa_settings,
        ));
    }
    let identity_store: Arc<dyn OidcStore> = identities.clone();
    let app = Router::new()
        .nest("/api/v1", oidc_routes(Arc::clone(&service), auth.clone()))
        .merge(libredev_server::users::routes())
        .layer(AddExtensionLayer::new(identity_store))
        .layer(AddExtensionLayer::new(auth.clone()))
        .with_state(state);
    Harness {
        app,
        settings,
        provider,
        auth,
        auth_store: memory,
        identities,
        audit,
    }
}

/// Mint a flow cookie the service accepts, with its matching state.
fn mint_flow(harness: &Harness, redirect: &str) -> (FlowState, String) {
    let state = FlowState::new(redirect, Utc::now()).expect("flow state");
    let value =
        flow::encode_flow_cookie(&harness.settings.flow_cookie_key, &state).expect("encode");
    (state, value)
}

fn mint_flow_with_state(
    harness: &Harness,
    redirect: &str,
    state_value: &str,
) -> (FlowState, String) {
    let mut state = FlowState::new(redirect, Utc::now()).expect("flow state");
    state.state = state_value.to_owned();
    let value =
        flow::encode_flow_cookie(&harness.settings.flow_cookie_key, &state).expect("encode");
    (state, value)
}

async fn send_json(app: &Router, uri: &str, body: Value, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder.body(Body::from(body.to_string())).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn send_with_cookies(app: &Router, uri: &str, cookies: &[String]) -> Response {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::COOKIE, cookies.join("; "))
        .body(Body::empty())
        .expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

fn cookie_pair(cookies: &[String], name: &str) -> String {
    cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .and_then(|cookie| cookie.split(';').next())
        .unwrap_or_default()
        .to_owned()
}

async fn seed_password_user(
    harness: &Harness,
    email: &str,
    username: &str,
    role: Role,
    password: &str,
) -> UserRecord {
    let hashed = harness
        .auth
        .passwords()
        .hash(password)
        .expect("hash password");
    harness
        .auth_store
        .create_user(email, username, &hashed, role)
        .await
        .expect("create user")
}

async fn issue_password_session(harness: &Harness, user: &UserRecord) -> (String, String) {
    let issued = harness
        .auth
        .issue_session(user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    (issued.token, issued.record.id)
}

async fn issue_pat(harness: &Harness, user: &UserRecord, scopes: &[&str]) -> String {
    let (id, secret, token) = libredev_server::authn::tokens::mint("pat").expect("mint PAT");
    let hashed_secret = harness
        .auth
        .tokens()
        .hash_secret(&secret)
        .expect("hash PAT secret");
    harness
        .auth_store
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                name: format!("oidc-claims-{id}"),
                lifetime_secs: 3600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Token,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("store PAT");
    token
}

async fn send_get(app: &Router, uri: &str, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("response")
}

async fn start_conversion(
    harness: &Harness,
    bearer: &str,
    target: Option<&str>,
    password: Option<&str>,
) -> (Value, Vec<String>) {
    let uri = target.map_or_else(
        || "/api/v1/users/me/oidc/convert".to_owned(),
        |target| format!("/api/v1/users/{target}/oidc/convert"),
    );
    let response = send_json(
        &harness.app,
        &uri,
        json!({"password": password, "redirect": "/security"}),
        Some(bearer),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let cookies = set_cookie_values(&response);
    let body = json_body(response).await;
    (body, cookies)
}

async fn send(app: &Router, uri: &str, flow_cookie: Option<&str>) -> Response {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(cookie) = flow_cookie {
        builder = builder.header(header::COOKIE, format!("{}={}", flow::FLOW_COOKIE, cookie));
    }
    let request = builder.body(Body::empty()).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn message(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let value: Value = serde_json::from_slice(&bytes).expect("json");
    value["message"].as_str().unwrap_or_default().to_owned()
}

fn set_cookie_values(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect()
}

fn location(response: &Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Callback URI echoing the minted flow's state plus extra query pairs.
fn callback_uri(state: &FlowState, params: &[(&str, &str)]) -> String {
    let mut query = format!("state={}", state.state);
    for (key, value) in params {
        query.push('&');
        query.push_str(key);
        query.push('=');
        query.push_str(value);
    }
    format!("/api/v1/auth/oidc/callback?{query}")
}

// ---------------------------------------------------------------------------
// Flow cookie (sealed browser state)
// ---------------------------------------------------------------------------

#[test]
fn flow_cookie_round_trips_under_the_derived_key() {
    let key = derive_flow_key(CLIENT_SECRET.as_bytes());
    let state = FlowState::new("/workspaces", Utc::now()).expect("flow state");
    let value = flow::encode_flow_cookie(&key, &state).expect("encode");
    let decoded = flow::decode_flow_cookie(&key, &value, Utc::now()).expect("decode");
    assert_eq!(decoded, state);
    assert_eq!(decoded.redirect, "/workspaces");
}

#[test]
fn flow_cookie_detects_payload_and_mac_tampering() {
    let key = derive_flow_key(CLIENT_SECRET.as_bytes());
    let state = FlowState::new("/", Utc::now()).expect("flow state");
    let value = flow::encode_flow_cookie(&key, &state).expect("encode");

    let (body, mac) = value.rsplit_once('.').expect("mac suffix");
    let mut forged: Value = serde_json::from_slice(&base64_bytes(body)).expect("flow json");
    forged["redirect"] = json!("/admin");
    let forged_body = base64_url(&serde_json::to_vec(&forged).expect("json"));
    let tampered = format!("{forged_body}.{mac}");
    assert_eq!(
        flow::decode_flow_cookie(&key, &tampered, Utc::now()),
        Err(flow::FlowError::Tampered),
        "editing the payload without re-mac-ing must be rejected"
    );

    let mut flipped = value.clone();
    let last = flipped.pop().expect("non-empty");
    flipped.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        flow::decode_flow_cookie(&key, &flipped, Utc::now()),
        Err(flow::FlowError::Tampered)
    );

    assert_eq!(
        flow::decode_flow_cookie(&derive_flow_key(b"other-secret"), &value, Utc::now()),
        Err(flow::FlowError::Tampered),
        "a different derived key must not authenticate the cookie"
    );
    assert_eq!(
        flow::decode_flow_cookie(&key, "nodothere", Utc::now()),
        Err(flow::FlowError::Malformed)
    );
}

#[test]
fn flow_cookie_expires_at_ten_minutes() {
    let key = derive_flow_key(CLIENT_SECRET.as_bytes());
    let state = FlowState::new("/", Utc::now()).expect("flow state");
    let value = flow::encode_flow_cookie(&key, &state).expect("encode");
    assert!(
        flow::decode_flow_cookie(&key, &value, Utc::now() + chrono::Duration::seconds(599)).is_ok()
    );
    assert_eq!(
        flow::decode_flow_cookie(&key, &value, Utc::now() + chrono::Duration::seconds(600)),
        Err(flow::FlowError::Expired),
        "the flow cookie must die at its 10-minute deadline"
    );
}

#[test]
fn flow_key_derivation_is_domain_separated() {
    let key = derive_flow_key(CLIENT_SECRET.as_bytes());
    assert_eq!(
        key,
        derive_flow_key(CLIENT_SECRET.as_bytes()),
        "deterministic"
    );
    assert_ne!(
        key,
        CLIENT_SECRET.as_bytes().to_vec(),
        "never the raw secret"
    );
    assert_ne!(key, derive_flow_key(b"other-secret"));
    assert_ne!(
        derive_flow_key(b""),
        derive_flow_key(b""),
        "an empty secret uses an ephemeral per-process key"
    );
}

#[test]
fn redirect_sanitizer_only_allows_plain_paths() {
    for (raw, expected) in [
        ("/workspaces", "/workspaces"),
        ("/", "/"),
        ("//evil.example", "/"),
        ("https://evil.example/x", "/"),
        ("/ok?a=1&b=2", "/ok?a=1&b=2"),
        ("/back\\slash", "/"),
        ("relative/path", "/"),
        ("", "/"),
        ("/newline\n@evil", "/"),
    ] {
        assert_eq!(flow::sanitize_redirect(raw), expected, "input {raw:?}");
    }
}

#[test]
fn pkce_challenge_is_s256_of_the_verifier() {
    use sha2::{Digest as _, Sha256};
    let state = FlowState::new("/", Utc::now()).expect("flow state");
    let expected = base64_url(&Sha256::digest(state.verifier.as_bytes()));
    assert_eq!(state.pkce_challenge(), expected);
    assert_ne!(state.verifier, "");
    assert!(!state.state.is_empty() && !state.nonce.is_empty());
}

// ---------------------------------------------------------------------------
// Claim mapping and email policy
// ---------------------------------------------------------------------------

#[test]
fn email_verified_coercion_fails_closed() {
    let cases: Vec<(Value, Option<bool>)> = vec![
        (json!(true), Some(true)),
        (json!(false), Some(false)),
        (json!("true"), Some(true)),
        (json!("TRUE"), Some(true)),
        (json!("false"), Some(false)),
        (json!(1), Some(true)),
        (json!(0), Some(false)),
        (json!(2), Some(false)),
        (json!("yes"), None),
        (json!(null), None),
        (json!(["true"]), None),
    ];
    for (value, expected) in cases {
        assert_eq!(
            coerce_email_verified(Some(&value)),
            expected,
            "value {value}"
        );
    }
    assert_eq!(coerce_email_verified(None), None);
}

#[test]
fn userinfo_never_overrides_id_token_claims() {
    let id_token = json!({"sub": "s", "email": "a@b.com", "name": "Verified"});
    let userinfo = json!({"email": "attacker@evil.test", "name": "Renamed", "nickname": "al"});
    let merged = merge_claims(&id_token, Some(&userinfo));
    assert_eq!(merged["email"], json!("a@b.com"));
    assert_eq!(merged["name"], json!("Verified"));
    assert_eq!(
        merged["nickname"],
        json!("al"),
        "absent fields may be filled"
    );
    assert_eq!(merge_claims(&id_token, None), id_token);
}

#[test]
fn claim_paths_and_strings_follow_the_mapping_rules() {
    let root = json!({
        "user": {"email": "a@b.com", "empty": "", "count": 7, "flag": true,
                 "one": ["only"], "two": ["x", "y"], "nested": {"deep": "d"}}
    });
    assert_eq!(
        claim_string(claim_path(&root, "user.email").expect("value")),
        Some("a@b.com".to_owned())
    );
    assert_eq!(
        claim_path(&root, "user.empty"),
        None,
        "empty strings are absent"
    );
    assert_eq!(claim_path(&root, "user.absent"), None);
    assert_eq!(
        claim_path(&root, "user.nested.deep").and_then(claim_string),
        Some("d".to_owned())
    );
    assert_eq!(
        claim_path(&root, "user.count").and_then(claim_string),
        Some("7".to_owned())
    );
    assert_eq!(
        claim_path(&root, "user.one").and_then(claim_string),
        Some("only".to_owned())
    );
    assert_eq!(claim_path(&root, "user.two").and_then(claim_string), None);
}

#[test]
fn extract_claims_honors_configured_fields_and_policy() {
    let config = ClaimConfig {
        username_field: Some("user.username".to_owned()),
        email_field: Some("user.email".to_owned()),
        name_field: Some("user.fullName".to_owned()),
        group_field: Some("groups".to_owned()),
    };
    let claims = json!({
        "sub": "subject-9",
        "user": {"email": " Ada.Love@Example.COM ", "username": "Ada.Love!", "fullName": "Ada"},
        "email_verified": "true",
        "groups": ["devs", "", "ops"],
    });
    let mapped = extract_claims(&claims, &config, &[], false).expect("mapped");
    assert_eq!(mapped.subject, "subject-9");
    assert_eq!(
        mapped.email, "ada.love@example.com",
        "trimmed and lowercased"
    );
    assert_eq!(mapped.username, "adalove", "username sanitized");
    assert_eq!(mapped.name.as_deref(), Some("Ada"));
    assert_eq!(mapped.groups, vec!["devs".to_owned(), "ops".to_owned()]);

    let missing_sub = json!({"email": "a@b.com", "email_verified": true});
    assert_eq!(
        extract_claims(&missing_sub, &config, &[], false),
        Err(claims::ClaimError::MissingSubject)
    );
    let unverified = json!({"sub": "s", "user": {"email": "a@b.com"}, "email_verified": false});
    assert_eq!(
        extract_claims(&unverified, &config, &[], false),
        Err(claims::ClaimError::EmailUnverified)
    );
    assert!(
        extract_claims(&unverified, &config, &[], true).is_ok(),
        "the ignore-email-verified override admits it"
    );
    let unverifiable = json!({"sub": "s", "user": {"email": "a@b.com"}, "email_verified": "maybe"});
    assert_eq!(
        extract_claims(&unverifiable, &config, &[], false),
        Err(claims::ClaimError::EmailUnverified),
        "uncoercable email_verified fails closed"
    );
    let allowlisted = json!({"sub": "s", "user": {"email": "a@corp.test"}, "email_verified": true});
    let mapped = extract_claims(
        &allowlisted,
        &config,
        &["CORP.test".to_owned(), "@other.test".to_owned()],
        false,
    )
    .expect("allowlisted domain passes, case-insensitively, @ prefix tolerated");
    assert_eq!(mapped.email, "a@corp.test");
    let denied = json!({"sub": "s", "user": {"email": "a@evil.test"}, "email_verified": true});
    assert_eq!(
        extract_claims(&denied, &config, &["corp.test".to_owned()], false),
        Err(claims::ClaimError::EmailDomainDenied)
    );
}

#[test]
fn username_candidates_are_base_then_ten_suffixed() {
    let candidates = claims::candidate_usernames("alice", (0..20).map(|i| format!("{i:05}")));
    assert_eq!(candidates.len(), 1 + claims::MAX_USERNAME_ATTEMPTS);
    assert_eq!(candidates[0], "alice");
    assert!(candidates[1].starts_with("alice-"));
    assert!(
        claims::normalize_username(None, "Ada.Love@example.com").starts_with("adalove"),
        "email local part is the fallback source"
    );
    assert_eq!(claims::normalize_username(Some("!!!"), "a@b.c"), "user");
}

// ---------------------------------------------------------------------------
// Callback error matrix (spec 10, over the mounted routes)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_without_valid_flow_state_is_401() {
    let harness = harness(|_| {});

    let missing = send(
        &harness.app,
        "/api/v1/auth/oidc/callback?state=x&code=y",
        None,
    )
    .await;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let (state, cookie) = mint_flow(&harness, "/");
    let uri = callback_uri(&state, &[("code", "opaque-code")]);
    let mismatched = send(&harness.app, &uri, Some(&format!("{cookie}x"))).await;
    assert_eq!(
        mismatched.status(),
        StatusCode::UNAUTHORIZED,
        "tampered cookie"
    );

    let (mut expired, _) = mint_flow(&harness, "/");
    expired.exp = Utc::now().timestamp() - 1;
    let expired_value =
        flow::encode_flow_cookie(&harness.settings.flow_cookie_key, &expired).expect("encode");
    let uri = callback_uri(&expired, &[("code", "opaque-code")]);
    let response = send(&harness.app, &uri, Some(&expired_value)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "expired flow");

    let uri = "/api/v1/auth/oidc/callback?code=opaque-code".to_owned();
    let response = send(&harness.app, &uri, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "missing state");
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 0);
}

#[tokio::test]
async fn callback_error_param_short_circuits_with_bad_request() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/");
    let uri = callback_uri(&state, &[("error", "access_denied")]);
    let response = send(&harness.app, &uri, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        message(response).await.contains("access_denied"),
        "the refusal must name the provider error"
    );
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 0);
}

#[tokio::test]
async fn callback_without_code_is_bad_request() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(&harness.app, &callback_uri(&state, &[]), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_maps_provider_failures() {
    let harness = harness(|_| {});
    harness
        .provider
        .push_exchange(Err(ProviderError::Exchange("invalid_grant".to_owned())));
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "used")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    harness
        .provider
        .push_exchange(Err(ProviderError::Verification(
            "nonce mismatch".to_owned(),
        )));
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "bad")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_enforces_email_policy() {
    let unverified = json!({"sub": "s1", "email": "a@example.com", "email_verified": false});
    {
        let harness = harness(|_| {});
        harness
            .provider
            .push_exchange(Ok(token_set(unverified.clone())));
        let (state, cookie) = mint_flow(&harness, "/");
        let response = send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "unverified email");
    }

    let domain = json!({"sub": "s2", "email": "a@evil.test", "email_verified": true});
    {
        let harness = harness(|settings| {
            settings.allowed_email_domains = vec!["example.com".to_owned()];
        });
        harness.provider.push_exchange(Ok(token_set(domain)));
        let (state, cookie) = mint_flow(&harness, "/");
        let response = send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "domain policy");
    }

    // The ignore-email-verified override admits the same unverified token.
    let harness = harness(|settings| settings.ignore_email_verified = true);
    harness.provider.push_exchange(Ok(token_set(unverified)));
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "flag override admits");
}

#[tokio::test]
async fn callback_refuses_email_fallback_linking() {
    // Spec 10: a verified provider email must never attach to an existing
    // unlinked local account; the admin bind path is the only link route.
    let harness = harness(|_| {});
    harness
        .auth_store
        .create_user("alice@example.com", "existing", "hash", Role::Member)
        .await
        .expect("create user");
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "fixture-sub-1")
            .await
            .expect("lookup")
            .is_none(),
        "a refused login must not bind an identity either"
    );
}

#[tokio::test]
async fn callback_refuses_service_account_even_with_linked_identity() {
    let harness = harness(|_| {});
    let machine = harness
        .auth_store
        .create_service_account(
            uuid::Uuid::now_v7(),
            "machine",
            Role::Member,
            libredev_server::authn::store::UserStatus::Active,
        )
        .await
        .expect("create machine principal");
    harness
        .identities
        .bind_identity(
            machine.id,
            ISSUER,
            "fixture-sub-1",
            &IdpTokens::default(),
            &json!({}),
        )
        .await
        .expect("link machine identity");
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        !set_cookie_values(&response)
            .iter()
            .any(|cookie| cookie.starts_with("__Host-libredev_session_token=")),
        "a machine principal must not receive an interactive session"
    );
}

#[tokio::test]
async fn callback_respects_auto_provision_flag() {
    let harness = harness(|settings| settings.auto_provision = false);
    // An unrelated existing account removes the first-owner escape hatch.
    harness
        .auth_store
        .create_user("someone@example.com", "someone", "hash", Role::Owner)
        .await
        .expect("create user");
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
}

#[tokio::test]
async fn callback_auto_userinfo_fills_missing_groups() {
    let harness = harness(|settings| {
        settings.claims.group_field = Some("groups".to_owned());
        settings.allowed_groups = vec!["syskids".to_owned()];
        settings.use_userinfo = UserinfoMode::Auto;
    });
    harness.provider.push_exchange(Ok(token_set(verified_claims(
        "fixture-sub-1",
        "alice@example.com",
    ))));
    harness.provider.push_userinfo(Ok(json!({
        "sub": "fixture-sub-1",
        "groups": ["syskids"]
    })));

    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn first_oidc_login_claims_owner_and_provisions() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/workspaces");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        "/workspaces",
        "sanitized flow redirect"
    );

    let cookies = set_cookie_values(&response);
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("__Host-libredev_session_token=")),
        "success sets the session cookie: {cookies:?}"
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("libredev_csrf="))
    );
    assert!(
        cookies.iter().any(|cookie| {
            cookie.starts_with(&format!("{}=;", flow::FLOW_COOKIE)) && cookie.contains("Max-Age=0")
        }),
        "success clears the flow cookie: {cookies:?}"
    );
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
    let user = harness
        .auth_store
        .find_user_by_email("alice@example.com")
        .await
        .expect("lookup")
        .expect("provisioned");
    assert_eq!(user.role, Role::Owner, "first login claims the owner role");
    assert_eq!(user.username, "alice");
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "fixture-sub-1")
            .await
            .expect("lookup")
            .is_some()
    );

    // A second login with the same subject reuses the account (no second
    // user, no second identity row).
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c2")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
    assert_eq!(
        harness
            .identities
            .find_identity(ISSUER, "fixture-sub-1")
            .await
            .expect("lookup")
            .expect("still linked")
            .user_id,
        user.id
    );
}

#[tokio::test]
async fn oidc_totp_policy_sets_only_a_pending_session_and_preserves_redirect() {
    let harness = harness_with_mfa(|_| {}, Some(RequiredFactor::Totp));
    let (state, cookie) = mint_flow(&harness, "/workspaces");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/auth/mfa?redirect_uri=%2Fworkspaces");
    let cookies = set_cookie_values(&response);
    assert!(
        cookies.iter().any(|cookie| {
            cookie.starts_with("__Host-libredev_mfa=") && cookie.contains("Max-Age=300")
        }),
        "pending cookie is bounded to five minutes: {cookies:?}"
    );
    assert!(
        cookies.iter().any(|cookie| {
            cookie.starts_with("__Host-libredev_session_token=") && cookie.contains("Max-Age=0")
        }),
        "any older full session is cleared: {cookies:?}"
    );
    assert!(
        !cookies.iter().any(|cookie| {
            cookie.starts_with("__Host-libredev_session_token=") && !cookie.contains("Max-Age=0")
        }),
        "a gated OIDC login must never set a full session: {cookies:?}"
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("libredev_csrf=") && cookie.contains("Max-Age=300"))
    );

    let user = harness
        .auth_store
        .find_user_by_email("alice@example.com")
        .await
        .expect("lookup")
        .expect("provisioned user");
    let tokens = harness
        .auth_store
        .list_tokens_for_user(user.id)
        .await
        .expect("session tokens");
    assert_eq!(tokens.len(), 1, "only the pending session was issued");
    assert!(tokens[0].pending_mfa);
    assert_eq!(tokens[0].auth_method, AuthMethod::Oidc);
}

#[tokio::test]
async fn provisioned_username_collisions_get_a_suffix() {
    let harness = harness(|_| {});
    let occupied = harness
        .auth_store
        .create_user("occupied@example.com", "alice", "hash", Role::Member)
        .await
        .expect("create user");
    // The identity store mirrors username uniqueness (the credential trait
    // has no username lookup), so externally created users must be
    // observed for the collision policy to see them.
    harness.identities.observe_user(&occupied);
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 2);
    let user = harness
        .auth_store
        .find_user_by_email("alice@example.com")
        .await
        .expect("lookup")
        .expect("provisioned");
    assert!(
        user.username.starts_with("alice-") && user.username != "alice",
        "collision must produce a suffixed username, got {:?}",
        user.username
    );
}

#[tokio::test]
async fn every_callback_outcome_clears_the_flow_cookie() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(&harness.app, &callback_uri(&state, &[]), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "missing code");
    assert!(
        set_cookie_values(&response)
            .iter()
            .any(|value| value.starts_with(&format!("{}=;", flow::FLOW_COOKIE))),
        "every callback response must clear the flow cookie"
    );
}

#[tokio::test]
async fn callback_rate_limits_at_ten_per_minute() {
    let harness = harness(|_| {});
    let mut statuses = Vec::new();
    for _ in 0..12 {
        let (state, cookie) = mint_flow(&harness, "/");
        let response = send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await;
        statuses.push(response.status());
    }
    let limited = statuses
        .iter()
        .filter(|status| **status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(
        limited >= 2,
        "a budget of 10/min must throttle the burst: {statuses:?}"
    );
    assert_eq!(statuses[10], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn login_redirects_with_sealed_flow_and_sanitized_target() {
    let harness = harness(|_| {});
    let response = send(
        &harness.app,
        "/api/v1/auth/oidc/login?redirect=https://evil.example/steal",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = location(&response);
    assert!(location.starts_with(ISSUER), "redirected to the provider");
    assert!(location.contains("state=") && location.contains("code_challenge_method=S256"));
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let cookies = set_cookie_values(&response);
    let flow_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{}=", flow::FLOW_COOKIE)))
        .expect("flow cookie set");
    for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
        assert!(
            flow_cookie.contains(attribute),
            "cookie attributes: {flow_cookie}"
        );
    }
    let value = flow_cookie
        .strip_prefix(&format!("{}=", flow::FLOW_COOKIE))
        .and_then(|rest| rest.split(';').next())
        .expect("cookie value");
    let decoded = flow::decode_flow_cookie(&harness.settings.flow_cookie_key, value, Utc::now())
        .expect("authentic flow cookie");
    assert_eq!(
        decoded.redirect, "/",
        "cross-host redirect targets collapse to the site root"
    );
    assert!(location.contains(&decoded.state), "state sealed and echoed");
}

#[tokio::test]
async fn unconfigured_deployment_mounts_no_oidc_routes() {
    let state = AppState::new(Deployment::default());
    let auth = AuthService::with_hashers(
        Arc::new(InMemoryAuthStore::new()),
        &Deployment::default(),
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    assert!(
        oidc_routes_for(&state, &auth).is_none(),
        "no oidc, no routes"
    );
}

// ---------------------------------------------------------------------------
// Password-proved OIDC account conversion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn conversion_route_requires_password_and_owner_rbac() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "correct-password",
    )
    .await;
    let owner = seed_password_user(
        &harness,
        "owner@example.com",
        "owner",
        Role::Owner,
        "owner-password",
    )
    .await;
    let member = seed_password_user(
        &harness,
        "member@example.com",
        "member",
        Role::Member,
        "member-password",
    )
    .await;
    let (alice_token, _) = issue_password_session(&harness, &alice).await;
    let (owner_token, _) = issue_password_session(&harness, &owner).await;
    let (member_token, _) = issue_password_session(&harness, &member).await;

    let wrong = send_json(
        &harness.app,
        "/api/v1/users/me/oidc/convert",
        json!({"password": "wrong-password"}),
        Some(&alice_token),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    assert!(
        !set_cookie_values(&wrong)
            .iter()
            .any(|cookie| cookie.starts_with(conversion_flow::CONVERSION_COOKIE))
    );

    let unauthenticated = send_json(
        &harness.app,
        "/api/v1/users/me/oidc/convert",
        json!({"password": "correct-password"}),
        None,
    )
    .await;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let (self_body, self_cookies) =
        start_conversion(&harness, &alice_token, None, Some("correct-password")).await;
    assert_eq!(self_body["admin_initiated"], json!(false));
    assert!(
        self_body["state"]
            .as_str()
            .is_some_and(conversion_flow::is_conversion_state)
    );
    assert!(
        self_body["login_url"]
            .as_str()
            .is_some_and(|url| url.contains("convert="))
    );
    let conversion_cookie = cookie_pair(&self_cookies, conversion_flow::CONVERSION_COOKIE);
    assert!(conversion_cookie.contains(&format!("{}=", conversion_flow::CONVERSION_COOKIE)));

    let target = alice.id.to_string();
    let denied = send_json(
        &harness.app,
        &format!("/api/v1/users/{target}/oidc/convert"),
        json!({"password": "correct-password"}),
        Some(&member_token),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // The recovery path is available only to a site owner, and is explicitly
    // marked in the signed-state response rather than masquerading as self-
    // service password proof.
    let (admin_body, _) = start_conversion(&harness, &owner_token, Some(&target), None).await;
    assert_eq!(admin_body["admin_initiated"], json!(true));
    assert_eq!(admin_body["user_id"], json!(alice.id));
}

#[tokio::test]
async fn conversion_login_rejects_invalid_state_and_callback_requires_signed_cookie() {
    let harness = harness(|_| {});
    let invalid = send(
        &harness.app,
        "/api/v1/auth/oidc/login?convert=not-a-conversion-state",
        None,
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "correct-password",
    )
    .await;
    let (token, _) = issue_password_session(&harness, &alice).await;
    let (body, _) = start_conversion(&harness, &token, None, Some("correct-password")).await;
    let state_value = body["state"].as_str().expect("state");
    let (flow_state, flow_cookie) = mint_flow_with_state(&harness, "/", state_value);
    let response = send(
        &harness.app,
        &callback_uri(&flow_state, &[("code", "missing-cookie")]),
        Some(&flow_cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "fixture-sub-1")
            .await
            .expect("identity lookup")
            .is_none()
    );
}

#[tokio::test]
async fn conversion_callback_links_audits_and_rejects_replay() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "correct-password",
    )
    .await;
    let (token, old_session_id) = issue_password_session(&harness, &alice).await;
    let (body, cookies) = start_conversion(&harness, &token, None, Some("correct-password")).await;
    let conversion_state = body["state"].as_str().expect("state").to_owned();
    let conversion_cookie = cookie_pair(&cookies, conversion_flow::CONVERSION_COOKIE);
    let (flow_state, flow_cookie) = mint_flow_with_state(&harness, "/security", &conversion_state);
    let uri = callback_uri(&flow_state, &[("code", "conversion-code")]);
    let request_cookies = vec![
        format!("{}={flow_cookie}", flow::FLOW_COOKIE),
        conversion_cookie,
    ];

    let response = send_with_cookies(&harness.app, &uri, &request_cookies).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/security");
    let identity = harness
        .identities
        .find_identity(ISSUER, "fixture-sub-1")
        .await
        .expect("identity lookup")
        .expect("linked identity");
    assert_eq!(identity.user_id, alice.id);

    let events = harness.audit.events();
    assert!(
        events.iter().any(|event| {
            event.additional_fields["oidc_conversion"] == json!("started")
                && event.resource_id == alice.id.to_string()
        }),
        "initiation must be audited"
    );
    assert!(
        events.iter().any(|event| {
            event.additional_fields["oidc_conversion"] == json!("completed")
                && event.additional_fields["external_id"] == json!("fixture-sub-1")
        }),
        "the verified callback link must be audited"
    );
    let old_session = harness
        .auth_store
        .find_token_by_id(&old_session_id)
        .await
        .expect("old session lookup")
        .expect("old session");
    assert!(
        old_session.revoked_at.is_some(),
        "old password session revoked"
    );
    let sessions = harness
        .auth_store
        .list_tokens_for_user(alice.id)
        .await
        .expect("sessions");
    assert_eq!(
        sessions
            .iter()
            .filter(|session| session.revoked_at.is_none())
            .count(),
        1,
        "only the new OIDC session remains active"
    );

    // Replaying the exact callback with the same cookies cannot mint another
    // session: the identity now exists, so the conversion is no longer valid.
    let replay = send_with_cookies(&harness.app, &uri, &request_cookies).await;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    let sessions_after_replay = harness
        .auth_store
        .list_tokens_for_user(alice.id)
        .await
        .expect("sessions after replay");
    assert_eq!(
        sessions_after_replay
            .iter()
            .filter(|session| session.revoked_at.is_none())
            .count(),
        1
    );
}

#[tokio::test]
async fn owner_conversion_callback_links_target_and_records_admin_initiation() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "alice-password",
    )
    .await;
    let owner = seed_password_user(
        &harness,
        "owner@example.com",
        "owner",
        Role::Owner,
        "owner-password",
    )
    .await;
    let (owner_token, _) = issue_password_session(&harness, &owner).await;
    let target = alice.id.to_string();
    let (body, cookies) = start_conversion(&harness, &owner_token, Some(&target), None).await;
    let conversion_state = body["state"].as_str().expect("state");
    let (flow_state, flow_cookie) = mint_flow_with_state(&harness, "/", conversion_state);
    let response = send_with_cookies(
        &harness.app,
        &callback_uri(&flow_state, &[("code", "owner-code")]),
        &[
            format!("{}={flow_cookie}", flow::FLOW_COOKIE),
            cookie_pair(&cookies, conversion_flow::CONVERSION_COOKIE),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        harness
            .identities
            .find_identity(ISSUER, "fixture-sub-1")
            .await
            .expect("identity lookup")
            .expect("linked identity")
            .user_id,
        alice.id
    );
    assert!(
        harness.audit.events().iter().any(|event| {
            event.additional_fields["oidc_conversion"] == json!("completed")
                && event.additional_fields["admin_initiated"] == json!(true)
                && event.additional_fields["initiator_id"] == json!(owner.id)
                && event.user_id == Some(owner.id)
        }),
        "the owner initiation must be attributed in the completion audit"
    );
}

#[tokio::test]
async fn conversion_callback_rejects_expired_state() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "correct-password",
    )
    .await;
    let (token, _) = issue_password_session(&harness, &alice).await;
    let (body, _) = start_conversion(&harness, &token, None, Some("correct-password")).await;
    let state_value = body["state"].as_str().expect("state").to_owned();
    let now = Utc::now();
    let expired = conversion_flow::ConversionState {
        state: state_value.clone(),
        user_id: alice.id,
        email: alice.email.clone(),
        issuer: ISSUER.to_owned(),
        deployment: harness.settings.provider.redirect_url.clone(),
        initiator_id: alice.id,
        admin_initiated: false,
        iat: now.timestamp() - 301,
        exp: now.timestamp() - 1,
    };
    let expired_cookie = conversion_flow::encode_state(
        &conversion_flow::conversion_key(&harness.settings.flow_cookie_key),
        &expired,
    )
    .expect("encode expired state");
    let (flow_state, flow_cookie) = mint_flow_with_state(&harness, "/", &state_value);
    let response = send_with_cookies(
        &harness.app,
        &callback_uri(&flow_state, &[("code", "expired-code")]),
        &[
            format!("{}={flow_cookie}", flow::FLOW_COOKIE),
            format!("{}={expired_cookie}", conversion_flow::CONVERSION_COOKIE),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "fixture-sub-1")
            .await
            .expect("identity lookup")
            .is_none()
    );
}

#[tokio::test]
async fn conversion_callback_rejects_email_collision_and_cross_user() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "correct-password",
    )
    .await;
    let bob = seed_password_user(
        &harness,
        "bob@example.com",
        "bob",
        Role::Member,
        "bob-password",
    )
    .await;
    let (token, _) = issue_password_session(&harness, &alice).await;
    let (body, cookies) = start_conversion(&harness, &token, None, Some("correct-password")).await;
    harness.provider.push_exchange(Ok(token_set(verified_claims(
        "bob-subject",
        "bob@example.com",
    ))));
    let conversion_state = body["state"].as_str().expect("state");
    let (flow_state, flow_cookie) = mint_flow_with_state(&harness, "/", conversion_state);
    let response = send_with_cookies(
        &harness.app,
        &callback_uri(&flow_state, &[("code", "cross-user-code")]),
        &[
            format!("{}={flow_cookie}", flow::FLOW_COOKIE),
            cookie_pair(&cookies, conversion_flow::CONVERSION_COOKIE),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "bob-subject")
            .await
            .expect("identity lookup")
            .is_none(),
        "another user's email must not be linked"
    );
    assert!(
        harness
            .identities
            .find_identity_by_user(bob.id)
            .await
            .expect("user identity lookup")
            .is_none()
    );
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 2);
}

#[tokio::test]
async fn conversion_callback_rejects_unknown_email_without_provisioning() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "alice@example.com",
        "alice",
        Role::Member,
        "correct-password",
    )
    .await;
    let (token, _) = issue_password_session(&harness, &alice).await;
    let (body, cookies) = start_conversion(&harness, &token, None, Some("correct-password")).await;
    harness.provider.push_exchange(Ok(token_set(verified_claims(
        "unknown-subject",
        "unknown@example.com",
    ))));
    let conversion_state = body["state"].as_str().expect("state");
    let (flow_state, flow_cookie) = mint_flow_with_state(&harness, "/", conversion_state);
    let response = send_with_cookies(
        &harness.app,
        &callback_uri(&flow_state, &[("code", "unknown-email")]),
        &[
            format!("{}={flow_cookie}", flow::FLOW_COOKIE),
            cookie_pair(&cookies, conversion_flow::CONVERSION_COOKIE),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "unknown-subject")
            .await
            .expect("identity lookup")
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// Owner-scoped claims read
// ---------------------------------------------------------------------------

#[tokio::test]
async fn personal_oidc_claims_are_owner_only_and_cross_user_isolated() {
    let harness = harness(|_| {});
    let alice = harness
        .identities
        .provision_user(
            "claims-alice@example.com",
            "claims-alice",
            Role::Member,
            ISSUER,
            "claims-alice-sub",
            &IdpTokens::default(),
            &json!({"sub": "claims-alice-sub", "marker": "alice"}),
        )
        .await
        .expect("provision alice");
    let bob = harness
        .identities
        .provision_user(
            "claims-bob@example.com",
            "claims-bob",
            Role::Member,
            ISSUER,
            "claims-bob-sub",
            &IdpTokens::default(),
            &json!({"sub": "claims-bob-sub", "marker": "bob"}),
        )
        .await
        .expect("provision bob");
    let (alice_token, _) = issue_password_session(&harness, &alice).await;
    let (bob_token, _) = issue_password_session(&harness, &bob).await;

    let alice_response = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&alice_token),
    )
    .await;
    assert_eq!(alice_response.status(), StatusCode::OK);
    let alice_claims = json_body(alice_response).await;
    assert_eq!(
        alice_claims,
        json!({"sub": "claims-alice-sub", "marker": "alice"})
    );

    let bob_response = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&bob_token),
    )
    .await;
    assert_eq!(bob_response.status(), StatusCode::OK);
    let bob_claims = json_body(bob_response).await;
    assert_eq!(
        bob_claims,
        json!({"sub": "claims-bob-sub", "marker": "bob"})
    );
    assert_ne!(alice_claims, bob_claims);

    // The owner route remains fixed; target inspection uses the separate
    // deployment-read `/debug/users/{user}/oidc-claims` route below.
    let foreign_response = send_get(
        &harness.app,
        &format!("/api/v1/users/{}/oidc-claims", alice.id),
        Some(&bob_token),
    )
    .await;
    assert_eq!(foreign_response.status(), StatusCode::NOT_FOUND);
    let anonymous_response = send_get(&harness.app, "/api/v1/users/me/oidc-claims", None).await;
    assert_eq!(anonymous_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn personal_oidc_claims_reject_non_oidc_and_return_empty_object() {
    let harness = harness(|_| {});
    let password_user = seed_password_user(
        &harness,
        "claims-password@example.com",
        "claims-password",
        Role::Member,
        "correct-password",
    )
    .await;
    let (password_token, _) = issue_password_session(&harness, &password_user).await;
    let non_oidc = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&password_token),
    )
    .await;
    assert_eq!(non_oidc.status(), StatusCode::BAD_REQUEST);

    let empty_user = harness
        .identities
        .provision_user(
            "claims-empty@example.com",
            "claims-empty",
            Role::Member,
            ISSUER,
            "claims-empty-sub",
            &IdpTokens::default(),
            &Value::Null,
        )
        .await
        .expect("provision empty claims identity");
    let (empty_token, _) = issue_password_session(&harness, &empty_user).await;
    let empty = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&empty_token),
    )
    .await;
    assert_eq!(empty.status(), StatusCode::OK);
    assert_eq!(json_body(empty).await, json!({}));
}

#[tokio::test]
async fn personal_oidc_claims_keep_merged_fidelity_and_redact_only_the_response() {
    let harness = harness(|_| {});
    let id_token = json!({
        "sub": "claims-merged-sub",
        "email": "claims-merged@example.com",
        "email_verified": true,
        "name": "ID token name",
        "access_token": "claim-access-canary",
        "nested": {"from_id": true}
    });
    let userinfo = json!({
        "name": "UserInfo must not override",
        "nickname": "merged-ada",
        "refresh_token": "claim-refresh-canary",
        "client_secret": "claim-client-canary",
        "profile": {"roles": ["engineering", "ops"]}
    });
    let merged = merge_claims(&id_token, Some(&userinfo));
    let user = harness
        .identities
        .provision_user(
            "claims-merged@example.com",
            "claims-merged",
            Role::Member,
            ISSUER,
            "claims-merged-sub",
            &IdpTokens {
                access_token: Some("column-access-canary".to_owned()),
                refresh_token: Some("column-refresh-canary".to_owned()),
                expiry: None,
            },
            &merged,
        )
        .await
        .expect("provision merged claims");
    let (token, _) = issue_password_session(&harness, &user).await;

    let response = send_get(&harness.app, "/api/v1/users/me/oidc-claims", Some(&token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("response body");
    let raw = String::from_utf8(bytes.to_vec()).expect("UTF-8 response");
    let body: Value = serde_json::from_str(&raw).expect("claims JSON");
    assert_eq!(
        body,
        json!({
            "sub": "claims-merged-sub",
            "email": "claims-merged@example.com",
            "email_verified": true,
            "name": "ID token name",
            "access_token": "[redacted]",
            "nested": {"from_id": true},
            "nickname": "merged-ada",
            "refresh_token": "[redacted]",
            "client_secret": "[redacted]",
            "profile": {"roles": ["engineering", "ops"]}
        })
    );
    for canary in [
        "claim-access-canary",
        "claim-refresh-canary",
        "claim-client-canary",
        "column-access-canary",
        "column-refresh-canary",
        CLIENT_SECRET,
    ] {
        assert!(!raw.contains(canary), "response leaked {canary}");
    }

    // Redaction is a read projection only: reconciliation still sees the
    // original merged document, including its sensitive fields.
    let stored = harness
        .identities
        .identity_claims_by_user(user.id)
        .await
        .expect("read stored claims")
        .expect("linked identity");
    assert_eq!(stored, merged);

    let refreshed = json!({"sub": "claims-merged-sub", "refreshed": true});
    harness
        .identities
        .refresh_identity(
            ISSUER,
            "claims-merged-sub",
            &IdpTokens::default(),
            &refreshed,
        )
        .await
        .expect("refresh in-memory claims");
    assert_eq!(
        harness
            .identities
            .identity_claims_by_user(user.id)
            .await
            .expect("read refreshed claims"),
        Some(refreshed)
    );
}

#[tokio::test]
async fn personal_oidc_claims_require_read_personal_not_generic_or_empty_pats() {
    let harness = harness(|_| {});
    let user = harness
        .identities
        .provision_user(
            "claims-scope@example.com",
            "claims-scope",
            Role::Member,
            ISSUER,
            "claims-scope-sub",
            &IdpTokens::default(),
            &json!({"sub": "claims-scope-sub", "scope_test": true}),
        )
        .await
        .expect("provision scope user");

    let personal = issue_pat(&harness, &user, &["read_personal"]).await;
    let allowed = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&personal),
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(json_body(allowed).await["scope_test"], json!(true));

    for scopes in [
        vec!["read"],
        vec!["update"],
        vec!["update_personal"],
        vec![],
    ] {
        let token = issue_pat(&harness, &user, &scopes).await;
        let response = send_get(&harness.app, "/api/v1/users/me/oidc-claims", Some(&token)).await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "scope {scopes:?} must not read personal claims"
        );
    }
}

// ---------------------------------------------------------------------------
// Deployment-read target-user claims inspection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn administrative_oidc_claims_require_deployment_read_and_hide_missing_targets() {
    let harness = harness(|_| {});
    let target = harness
        .identities
        .provision_user(
            "claims-admin-target@example.com",
            "claims-admin-target",
            Role::Member,
            ISSUER,
            "claims-admin-target-sub",
            &IdpTokens::default(),
            &json!({"sub": "claims-admin-target-sub", "marker": "target"}),
        )
        .await
        .expect("provision target");
    let owner = seed_password_user(
        &harness,
        "claims-admin-owner@example.com",
        "claims-admin-owner",
        Role::Owner,
        "correct-password",
    )
    .await;
    let member = seed_password_user(
        &harness,
        "claims-admin-member@example.com",
        "claims-admin-member",
        Role::Member,
        "correct-password",
    )
    .await;
    let (owner_token, _) = issue_password_session(&harness, &owner).await;
    let (member_token, _) = issue_password_session(&harness, &member).await;
    let target_uri = format!("/api/v1/debug/users/{}/oidc-claims", target.id);

    let anonymous = send_get(&harness.app, &target_uri, None).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let forbidden = send_get(&harness.app, &target_uri, Some(&member_token)).await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Authorization is checked before lookup, and an authorized lookup of an
    // unknown id or username has one generic existence-hiding response.
    let missing_name = send_get(
        &harness.app,
        "/api/v1/debug/users/no-such-user/oidc-claims",
        Some(&owner_token),
    )
    .await;
    assert_eq!(missing_name.status(), StatusCode::NOT_FOUND);
    let missing_id = send_get(
        &harness.app,
        &format!("/api/v1/debug/users/{}/oidc-claims", uuid::Uuid::now_v7()),
        Some(&owner_token),
    )
    .await;
    assert_eq!(missing_id.status(), StatusCode::NOT_FOUND);
    let missing_from_member = send_get(
        &harness.app,
        "/api/v1/debug/users/no-such-user/oidc-claims",
        Some(&member_token),
    )
    .await;
    assert_eq!(missing_from_member.status(), StatusCode::FORBIDDEN);

    // Both username and id address the same target and reuse the claims schema.
    for uri in [
        target_uri,
        format!("/api/v1/debug/users/{}/oidc-claims", target.username),
    ] {
        let allowed = send_get(&harness.app, &uri, Some(&owner_token)).await;
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(
            allowed
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            json_body(allowed).await,
            json!({"sub": "claims-admin-target-sub", "marker": "target"})
        );
    }
}

#[tokio::test]
async fn administrative_oidc_claims_reject_non_oidc_with_the_self_service_error() {
    let harness = harness(|_| {});
    let target = seed_password_user(
        &harness,
        "claims-admin-password@example.com",
        "claims-admin-password",
        Role::Member,
        "correct-password",
    )
    .await;
    let owner = seed_password_user(
        &harness,
        "claims-admin-password-owner@example.com",
        "claims-admin-password-owner",
        Role::Owner,
        "correct-password",
    )
    .await;
    let (owner_token, _) = issue_password_session(&harness, &owner).await;
    let (target_token, _) = issue_password_session(&harness, &target).await;

    let administrative = send_get(
        &harness.app,
        &format!("/api/v1/debug/users/{}/oidc-claims", target.id),
        Some(&owner_token),
    )
    .await;
    assert_eq!(administrative.status(), StatusCode::BAD_REQUEST);
    let administrative_message = message(administrative).await;

    let personal = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&target_token),
    )
    .await;
    assert_eq!(personal.status(), StatusCode::BAD_REQUEST);
    assert_eq!(message(personal).await, administrative_message);
}

#[tokio::test]
async fn administrative_oidc_claims_redact_recursively_without_changing_self_service() {
    let harness = harness(|_| {});
    let stored_claims = json!({
        "sub": "claims-admin-redacted-sub",
        "access_token": "admin-access-canary",
        "refresh_token": "admin-refresh-canary",
        "nested": {
            "safe": "visible-nested-value",
            "client_secret": "admin-client-canary",
            "list": [{"api_key": "admin-api-canary", "role": "admin"}]
        }
    });
    let target = harness
        .identities
        .provision_user(
            "claims-admin-redacted@example.com",
            "claims-admin-redacted",
            Role::Member,
            ISSUER,
            "claims-admin-redacted-sub",
            &IdpTokens {
                access_token: Some("column-access-canary".to_owned()),
                refresh_token: Some("column-refresh-canary".to_owned()),
                expiry: None,
            },
            &stored_claims,
        )
        .await
        .expect("provision redacted target");
    let owner = seed_password_user(
        &harness,
        "claims-admin-redacted-owner@example.com",
        "claims-admin-redacted-owner",
        Role::Owner,
        "correct-password",
    )
    .await;
    let (owner_token, _) = issue_password_session(&harness, &owner).await;
    let (target_token, _) = issue_password_session(&harness, &target).await;

    let response = send_get(
        &harness.app,
        &format!("/api/v1/debug/users/{}/oidc-claims", target.id),
        Some(&owner_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("administrative response body");
    let raw = String::from_utf8(bytes.to_vec()).expect("UTF-8 response");
    let body: Value = serde_json::from_str(&raw).expect("claims JSON");
    assert_eq!(body["sub"], json!("claims-admin-redacted-sub"));
    assert_eq!(body["access_token"], json!("[redacted]"));
    assert_eq!(body["refresh_token"], json!("[redacted]"));
    assert_eq!(body["nested"]["safe"], json!("visible-nested-value"));
    assert_eq!(body["nested"]["client_secret"], json!("[redacted]"));
    assert_eq!(body["nested"]["list"][0]["api_key"], json!("[redacted]"));
    assert_eq!(body["nested"]["list"][0]["role"], json!("admin"));
    for canary in [
        "admin-access-canary",
        "admin-refresh-canary",
        "admin-client-canary",
        "admin-api-canary",
        "column-access-canary",
        "column-refresh-canary",
    ] {
        assert!(!raw.contains(canary), "response leaked {canary}");
    }

    // The owner route still returns the identical redacted projection and the
    // stored reconciliation document is not mutated by either read.
    let personal = send_get(
        &harness.app,
        "/api/v1/users/me/oidc-claims",
        Some(&target_token),
    )
    .await;
    assert_eq!(personal.status(), StatusCode::OK);
    assert_eq!(json_body(personal).await, body);
    assert_eq!(
        harness
            .identities
            .identity_claims_by_user(target.id)
            .await
            .expect("read stored claims"),
        Some(stored_claims)
    );
}

#[tokio::test]
async fn administrative_oidc_claims_use_existing_deployment_read_scope() {
    let harness = harness(|_| {});
    let target = harness
        .identities
        .provision_user(
            "claims-admin-scope-target@example.com",
            "claims-admin-scope-target",
            Role::Member,
            ISSUER,
            "claims-admin-scope-target-sub",
            &IdpTokens::default(),
            &json!({"sub": "claims-admin-scope-target-sub"}),
        )
        .await
        .expect("provision scope target");
    let owner = seed_password_user(
        &harness,
        "claims-admin-scope-owner@example.com",
        "claims-admin-scope-owner",
        Role::Owner,
        "correct-password",
    )
    .await;
    let member = seed_password_user(
        &harness,
        "claims-admin-scope-member@example.com",
        "claims-admin-scope-member",
        Role::Member,
        "correct-password",
    )
    .await;
    let uri = format!("/api/v1/debug/users/{}/oidc-claims", target.id);

    let deployment_read = issue_pat(&harness, &owner, &["deployment:read"]).await;
    let allowed = send_get(&harness.app, &uri, Some(&deployment_read)).await;
    assert_eq!(allowed.status(), StatusCode::OK);

    let user_manage_only = issue_pat(&harness, &owner, &["user:manage"]).await;
    let wrong_scope = send_get(&harness.app, &uri, Some(&user_manage_only)).await;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);

    let member_with_scope = issue_pat(&harness, &member, &["deployment:read"]).await;
    let still_forbidden = send_get(&harness.app, &uri, Some(&member_with_scope)).await;
    assert_eq!(still_forbidden.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn administrative_claims_route_is_mounted_without_an_oidc_provider() {
    let config = Deployment::default();
    let auth = AuthService::with_store(Arc::new(InMemoryAuthStore::new()), &config);
    let state = AppState::new(config);
    let app = Router::new()
        .nest(
            "/api/v1",
            libredev_server::router::api_router_with_auth(&state, auth),
        )
        .with_state(state);

    let response = send_get(
        &app,
        "/api/v1/debug/users/no-such-user/oidc-claims",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Real `openidconnect` path (needs the openidconnect + wiremock HANDOFFs;
// run with `cargo test --test oidc -- --ignored`).
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires the openidconnect dependency HANDOFF and the wiremock dev-dependency"]
async fn discovery_and_authorize_url_against_fixture_idp() {
    use libredev_server::oidc::provider::OpenidConnectProvider;

    let server = wiremock::MockServer::start().await;
    let jwks: Value =
        serde_json::from_str(include_str!("fixtures/oidc/jwks.json")).expect("fixture");
    let base = server.uri();
    let discovery = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "jwks_uri": format!("{base}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["sub", "email"],
        "grant_types_supported": ["authorization_code"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
    });
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path(
            "/.well-known/openid-configuration",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(discovery),
        )
        .mount(&server)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/jwks"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(jwks),
        )
        .mount(&server)
        .await;

    let provider = OpenidConnectProvider::new(ProviderSettings {
        issuer: base.clone(),
        client_id: "libredev-test".to_owned(),
        client_secret: "fixture-secret".to_owned(),
        redirect_url: "https://libredev.test/api/v1/auth/oidc/callback".to_owned(),
        scopes: vec!["openid".to_owned(), "email".to_owned()],
        prompt: None,
        offline_access: false,
    })
    .expect("provider");
    let flow = FlowState::new("/", Utc::now()).expect("flow");
    let url = provider
        .authorize_url(&AuthorizeRequest { flow: &flow })
        .await
        .expect("authorize url");
    let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let param = |name: &str| {
        query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(param("client_id").as_deref(), Some("libredev-test"));
    assert_eq!(param("state").as_deref(), Some(flow.state.as_str()));
    assert_eq!(param("nonce").as_deref(), Some(flow.nonce.as_str()));
    assert_eq!(param("response_type").as_deref(), Some("code"));
    assert_eq!(param("code_challenge_method").as_deref(), Some("S256"));
    assert_eq!(
        param("code_challenge").as_deref(),
        Some(flow.pkce_challenge().as_str())
    );
    assert_eq!(
        param("redirect_uri").as_deref(),
        Some("https://libredev.test/api/v1/auth/oidc/callback")
    );
}

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

fn base64_bytes(value: &str) -> Vec<u8> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.decode(value).expect("base64url")
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(bytes)
}
