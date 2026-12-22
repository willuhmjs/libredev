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
        store::{AuthStore, Role, StoreHandle},
        tokens::TokenHasher,
    },
    oidc::{
        OidcService, OidcSettings, UserinfoMode,
        claims::{
            self, ClaimConfig, claim_path, claim_string, coerce_email_verified, extract_claims,
            merge_claims,
        },
        flow::{self, FlowState, derive_flow_key},
        handlers::{oidc_routes, oidc_routes_for},
        provider::{AuthorizeRequest, OidcProvider, ProviderError, ProviderSettings, TokenSet},
        store::{InMemoryOidcStore, OidcStore},
    },
};
use serde_json::{Value, json};
use tower::ServiceExt;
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
    auth_store: Arc<InMemoryAuthStore>,
    identities: Arc<InMemoryOidcStore>,
}

fn harness(configure: impl FnOnce(&mut OidcSettings)) -> Harness {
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
    };
    configure(&mut settings);

    let memory = Arc::new(InMemoryAuthStore::new());
    let store: StoreHandle = memory.clone();
    let identities = Arc::new(InMemoryOidcStore::linked(memory.clone()));
    let provider = MockProvider::new();
    let service = Arc::new(OidcService::with_provider(
        settings.clone(),
        provider.clone(),
        store,
        Arc::clone(&identities) as Arc<dyn OidcStore>,
        Arc::new(AuditRecorder::new(Arc::new(InMemoryStore::new()))),
    ));
    let config = Deployment::default();
    let auth = AuthService::with_hashers(
        Arc::clone(&memory) as StoreHandle,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let state = AppState::new(config);
    let app = Router::new()
        .nest("/api/v1", oidc_routes(Arc::clone(&service), auth))
        .with_state(state);
    Harness {
        app,
        settings,
        provider,
        auth_store: memory,
        identities,
    }
}

/// Mint a flow cookie the service accepts, with its matching state.
fn mint_flow(harness: &Harness, redirect: &str) -> (FlowState, String) {
    let state = FlowState::new(redirect, Utc::now()).expect("flow state");
    let value =
        flow::encode_flow_cookie(&harness.settings.flow_cookie_key, &state).expect("encode");
    (state, value)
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
