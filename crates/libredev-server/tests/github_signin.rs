//! GitHub relying-party sign-in coverage (GitHub sign-in lane).
//!
//! Mirrors the `oidc.rs` harness shape: a scripted provider implementing
//! the module's `GithubProvider` trait drives the full browser-callback
//! error matrix and the device pair without a network. The sealed flow
//! cookie, org/team gate, and email rule each have their unit tables in
//! the module; this file proves the assembled HTTP behavior: state/nonce
//! handling, PKCE, provisioning, allowlists, replay, MFA handoff, route
//! mounting, and the `/auth/methods` advertisement.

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
use libredev_config::{Deployment, GithubSigninConfig, SecretString};
use libredev_server::{
    AppState,
    audit::{AuditAction, AuditRecorder, store::InMemoryStore},
    authn::{
        AuthService, InMemoryAuthStore, auth_router,
        cookies::PENDING_MFA_COOKIE,
        passwords::{Argon2Params, PasswordHasher},
        store::{
            Amr, AuthMethod, AuthStore, NewToken, Role, StoreHandle, TokenKind, UserRecord,
            UserStatus,
        },
        tokens::{self, TokenHasher},
    },
    github_auth::{
        GithubAuthService, GithubAuthSettings, conversion as conversion_flow,
        flow::{self, FlowState, derive_device_key, derive_flow_key},
        handlers::{github_routes, github_routes_for, sign_in_enabled},
        policy::Gate,
        provider::{
            DeviceAuthorization, DevicePoll, GithubEmail, GithubEndpoints, GithubProvider,
            GithubToken, GithubUser, OrgMembership, ProviderError,
        },
        store::{GithubIdentityStore, InMemoryGithubStore},
    },
    mfa::{MfaService, MfaSettings, RequiredFactor, store::InMemoryMfaStore, webauthn::WebauthnRs},
    middleware::csrf::SESSION_COOKIE,
};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

const ISSUER: &str = "https://api.github.com";
const GHES_ISSUER: &str = "https://ghe.example.com/api/v3";
const CLIENT_ID: &str = "gh-client";
const CLIENT_SECRET: &str = "gh-test-secret";

// ---------------------------------------------------------------------------
// Scripted provider
// ---------------------------------------------------------------------------

/// A queued scripted outcome per call kind.
type Script<T> = Arc<Mutex<Vec<Result<T, ProviderError>>>>;
/// The org-membership script is a one-shot answer, not a queue.
type MembershipScript = Arc<Mutex<Option<Result<Vec<OrgMembership>, ProviderError>>>>;

/// Scripted provider: each call pops the next scripted outcome; empty
/// queues fall back to a successful default (an "ada" account with a
/// verified primary email). Recorded calls back the PKCE and scope proofs.
#[derive(Clone, Default)]
struct MockProvider {
    issuer: Arc<Mutex<String>>,
    exchange: Script<GithubToken>,
    users: Script<GithubUser>,
    emails: Script<Vec<GithubEmail>>,
    memberships: MembershipScript,
    teams: Script<bool>,
    polls: Arc<Mutex<Vec<DevicePoll>>>,
    last_exchange: Arc<Mutex<Option<(String, String)>>>,
    last_device_scopes: Arc<Mutex<Option<Vec<String>>>>,
}

impl MockProvider {
    fn new() -> Self {
        let mock = Self::default();
        {
            let mut issuer = mock.issuer.lock().expect("lock");
            issuer.clear();
            issuer.push_str(ISSUER);
        }
        mock
    }

    fn set_issuer(&self, issuer: &str) {
        let mut guard = self.issuer.lock().expect("lock");
        guard.clear();
        guard.push_str(issuer);
    }

    fn push_user(&self, outcome: Result<GithubUser, ProviderError>) {
        self.users.lock().expect("lock").push(outcome);
    }

    fn push_emails(&self, outcome: Result<Vec<GithubEmail>, ProviderError>) {
        self.emails.lock().expect("lock").push(outcome);
    }

    fn set_memberships(&self, outcome: Result<Vec<OrgMembership>, ProviderError>) {
        *self.memberships.lock().expect("lock") = Some(outcome);
    }

    fn push_team(&self, outcome: Result<bool, ProviderError>) {
        self.teams.lock().expect("lock").push(outcome);
    }

    fn push_poll(&self, outcome: DevicePoll) {
        self.polls.lock().expect("lock").push(outcome);
    }

    fn exchange_call(&self) -> Option<(String, String)> {
        self.last_exchange.lock().expect("lock").clone()
    }

    fn device_scopes(&self) -> Option<Vec<String>> {
        self.last_device_scopes.lock().expect("lock").clone()
    }
}

fn gh_user(id: i64, login: &str) -> GithubUser {
    GithubUser {
        id,
        login: login.to_owned(),
        name: Some("Test User".to_owned()),
        email: Some(format!("{login}@users.noreply.github.com")),
        avatar_url: format!("https://avatars.githubusercontent.com/u/{id}"),
    }
}

fn email(addr: &str, primary: bool, verified: bool) -> GithubEmail {
    GithubEmail {
        email: addr.to_owned(),
        primary,
        verified,
    }
}

fn membership(org: &str, state: &str) -> OrgMembership {
    OrgMembership {
        organization: org.to_owned(),
        state: state.to_owned(),
    }
}

fn device_authorization() -> DeviceAuthorization {
    DeviceAuthorization {
        device_code: "gh-device-code-1".to_owned(),
        user_code: "ABCD-1234".to_owned(),
        verification_uri: "https://github.com/login/device".to_owned(),
        verification_uri_complete: Some(
            "https://github.com/login/device?user_code=ABCD-1234".to_owned(),
        ),
        expires_in: 900,
        interval: 5,
    }
}

#[async_trait]
impl GithubProvider for MockProvider {
    fn issuer(&self) -> String {
        self.issuer.lock().expect("lock").clone()
    }

    fn authorize_url(&self, flow: &FlowState, scopes: &[String]) -> Result<Url, ProviderError> {
        let mut url = Url::parse("https://github.com/login/oauth/authorize").expect("static url");
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("state", &flow.state)
                .append_pair("code_challenge", &flow.pkce_challenge())
                .append_pair("code_challenge_method", "S256")
                .append_pair("scope", &scopes.join(" "));
        }
        Ok(url)
    }

    async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<GithubToken, ProviderError> {
        *self.last_exchange.lock().expect("lock") = Some((code.to_owned(), verifier.to_owned()));
        let mut queue = self.exchange.lock().expect("lock");
        if !queue.is_empty() {
            return queue.remove(0);
        }
        Ok(GithubToken {
            access_token: "mock-access-token".to_owned(),
        })
    }

    async fn authorize_device(
        &self,
        scopes: &[String],
    ) -> Result<DeviceAuthorization, ProviderError> {
        *self.last_device_scopes.lock().expect("lock") = Some(scopes.to_vec());
        Ok(device_authorization())
    }

    async fn poll_device(&self, _device_code: &str) -> DevicePoll {
        let mut queue = self.polls.lock().expect("lock");
        if !queue.is_empty() {
            return queue.remove(0);
        }
        DevicePoll::Pending
    }

    async fn user(&self, _token: &str) -> Result<GithubUser, ProviderError> {
        let mut queue = self.users.lock().expect("lock");
        if !queue.is_empty() {
            return queue.remove(0);
        }
        Ok(gh_user(1001, "ada"))
    }

    async fn emails(&self, _token: &str) -> Result<Vec<GithubEmail>, ProviderError> {
        let mut queue = self.emails.lock().expect("lock");
        if !queue.is_empty() {
            return queue.remove(0);
        }
        Ok(vec![email("ada@example.com", true, true)])
    }

    async fn org_memberships(&self, _token: &str) -> Result<Vec<OrgMembership>, ProviderError> {
        self.memberships
            .lock()
            .expect("lock")
            .take()
            .unwrap_or_else(|| Ok(vec![membership("acme", "active")]))
    }

    async fn team_member(
        &self,
        _token: &str,
        _org: &str,
        _slug: &str,
        _login: &str,
    ) -> Result<bool, ProviderError> {
        let mut queue = self.teams.lock().expect("lock");
        if !queue.is_empty() {
            return queue.remove(0);
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Harness {
    app: Router,
    settings: GithubAuthSettings,
    provider: MockProvider,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
    identities: Arc<InMemoryGithubStore>,
    audit: Arc<InMemoryStore>,
}

fn base_settings() -> GithubAuthSettings {
    GithubAuthSettings {
        client_id: CLIENT_ID.to_owned(),
        client_secret: CLIENT_SECRET.to_owned(),
        endpoints: GithubEndpoints::github_com(),
        redirect_url: "https://libredev.test/api/v1/auth/github/callback".to_owned(),
        gate: Gate {
            allow_everyone: true,
            ..Gate::default()
        },
        allow_signups: true,
        device_authorization: false,
        flow_cookie_key: derive_flow_key(CLIENT_SECRET.as_bytes(), None),
        device_state_key: derive_device_key(CLIENT_SECRET.as_bytes(), None),
    }
}

fn harness(configure: impl FnOnce(&mut GithubAuthSettings)) -> Harness {
    harness_with_mfa(configure, None)
}

fn harness_with_mfa(
    configure: impl FnOnce(&mut GithubAuthSettings),
    require_mfa: Option<RequiredFactor>,
) -> Harness {
    let mut settings = base_settings();
    configure(&mut settings);

    let memory = Arc::new(InMemoryAuthStore::new());
    let store: StoreHandle = memory.clone();
    let identities = Arc::new(InMemoryGithubStore::linked(memory.clone()));
    let provider = MockProvider::new();
    let audit = Arc::new(InMemoryStore::new());
    let service = Arc::new(GithubAuthService::with_provider(
        settings.clone(),
        provider.clone(),
        store,
        Arc::clone(&identities) as Arc<dyn GithubIdentityStore>,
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
    let app = Router::new()
        .nest(
            "/api/v1",
            github_routes(
                Arc::clone(&service),
                auth.clone(),
                state.mfa.clone(),
                Arc::clone(&state.audit),
            ),
        )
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

// ---------------------------------------------------------------------------
// Request helpers (mirror the oidc.rs harness conventions)
// ---------------------------------------------------------------------------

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
        builder = builder.header(
            header::COOKIE,
            format!("{}={}", flow::GITHUB_FLOW_COOKIE, cookie),
        );
    }
    let request = builder.body(Body::empty()).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn send_post(app: &Router, uri: &str, body: Value, cookies: &[String]) -> Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if !cookies.is_empty() {
        builder = builder.header(header::COOKIE, cookies.join("; "));
    }
    let request = builder.body(Body::from(body.to_string())).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

async fn envelope(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    (status, json_body(response).await)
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
    format!("/api/v1/auth/github/callback?{query}")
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

// ---------------------------------------------------------------------------
// Browser flow: login
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_redirects_with_state_and_pkce_and_seals_the_cookie() {
    let harness = harness(|_| {});
    let response = send(
        &harness.app,
        "/api/v1/auth/github/login?redirect=/workspaces",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = location(&response);
    assert!(
        location.starts_with("https://github.com/login/oauth/authorize?"),
        "{location}"
    );
    assert!(location.contains("code_challenge_method=S256"));
    assert!(location.contains("state="));

    let cookies = set_cookie_values(&response);
    let flow_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{}=", flow::GITHUB_FLOW_COOKIE)))
        .expect("flow cookie");
    assert!(flow_cookie.contains("HttpOnly"), "{flow_cookie}");
    assert!(flow_cookie.contains("Secure"), "{flow_cookie}");
    assert!(flow_cookie.contains("SameSite=Lax"), "{flow_cookie}");
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    // The sealed state and the challenge in the Location agree, and the
    // sanitized redirect rode the state.
    let value = flow_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value)
        .expect("cookie value");
    let sealed = flow::decode_flow_cookie(&harness.settings.flow_cookie_key, value, Utc::now())
        .expect("sealed state");
    assert_eq!(sealed.redirect, "/workspaces");
    assert!(location.contains(&sealed.state));
    assert!(location.contains(&sealed.pkce_challenge()));
}

#[tokio::test]
async fn login_sanitizes_cross_origin_redirects() {
    let harness = harness(|_| {});
    let response = send(
        &harness.app,
        "/api/v1/auth/github/login?redirect=https://evil.test/steal",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let cookies = set_cookie_values(&response);
    let flow_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{}=", flow::GITHUB_FLOW_COOKIE)))
        .expect("flow cookie")
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value)
        .expect("value");
    let sealed =
        flow::decode_flow_cookie(&harness.settings.flow_cookie_key, flow_cookie, Utc::now())
            .expect("sealed state");
    assert_eq!(
        sealed.redirect, "/",
        "cross-origin targets collapse to home"
    );
}

#[tokio::test]
async fn login_rate_limit_bites_after_the_budget() {
    let harness = harness(|_| {});
    for _ in 0..10 {
        let response = send(&harness.app, "/api/v1/auth/github/login", None).await;
        assert_eq!(response.status(), StatusCode::FOUND);
    }
    let (status, body) =
        envelope(send(&harness.app, "/api/v1/auth/github/login", None).await).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body["message"].is_string(), "{body}");
}

// ---------------------------------------------------------------------------
// Browser flow: callback validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_without_flow_cookie_is_an_authentication_failure() {
    let harness = harness(|_| {});
    let (status, body) = envelope(
        send(
            &harness.app,
            "/api/v1/auth/github/callback?code=code&state=whatever",
            None,
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body["message"].is_string(), "{body}");
}

#[tokio::test]
async fn callback_rejects_state_mismatch_tampering_and_expiry() {
    let harness = harness(|_| {});

    // Wrong state parameter.
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")])
                .replace(&format!("state={}", state.state), "state=forged"),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A re-sealed cookie from a foreign key.
    let forged = flow::encode_flow_cookie(
        &derive_flow_key(b"attacker-secret", None),
        &FlowState::new("/", Utc::now()).expect("flow"),
    )
    .expect("encode");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&forged),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An expired (but authentic) flow cookie.
    let past = Utc::now() - chrono::Duration::hours(1);
    let expired_state = FlowState::new("/", past).expect("flow state");
    let expired =
        flow::encode_flow_cookie(&harness.settings.flow_cookie_key, &expired_state).expect("seal");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&expired_state, &[("code", "c")]),
            Some(&expired),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn callback_surfaces_github_errors_and_missing_code() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, body) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("error", "access_denied")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("access_denied")),
        "{body}"
    );

    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &format!("/api/v1/auth/github/callback?state={}", state.state),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "missing code is a 400");
}

#[tokio::test]
async fn callback_exchanges_with_the_sealed_pkce_verifier() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "gh-code")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let (code, verifier) = harness.provider.exchange_call().expect("exchange ran");
    assert_eq!(code, "gh-code");
    assert_eq!(
        verifier, state.verifier,
        "the code exchange must present the sealed verifier"
    );
}

// ---------------------------------------------------------------------------
// Identity pipeline
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_provisions_the_first_user_as_owner_and_audits_github() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/workspaces");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), "/workspaces");

    let cookies = set_cookie_values(&response);
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{SESSION_COOKIE}="))),
        "a session cookie must ride the success redirect"
    );
    // The flow cookie is cleared on every outcome.
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{}=;", flow::GITHUB_FLOW_COOKIE))),
        "flow cookie must be cleared: {cookies:?}"
    );

    let user = harness
        .auth_store
        .find_user_by_email("ada@example.com")
        .await
        .expect("lookup")
        .expect("provisioned");
    assert_eq!(user.username, "ada");
    assert_eq!(
        user.role,
        Role::Owner,
        "first federated login owns the instance"
    );
    assert!(user.hashed_password.is_empty(), "identity-only account");

    let identity = harness
        .identities
        .find_identity(ISSUER, "1001")
        .await
        .expect("lookup")
        .expect("identity bound");
    assert_eq!(identity.user_id, user.id);

    let events = harness.audit.events();
    assert!(
        events.iter().any(|event| {
            event.action == AuditAction::Login
                && event.additional_fields["login_type"] == json!("github")
                && event.additional_fields["issuer"] == json!(ISSUER)
                && event.additional_fields["external_id"] == json!("1001")
        }),
        "login must be audited with github provenance: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == AuditAction::Register
                && event.additional_fields["login_type"] == json!("github")),
        "the provisioning must also record a register event"
    );
}

#[tokio::test]
async fn callback_requires_primary_verified_email() {
    let harness = harness(|_| {});
    harness.provider.push_emails(Ok(vec![
        email("unverified@example.com", true, false),
        email("secondary@example.com", false, true),
    ]));
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, body) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("verified")),
        "{body}"
    );
    assert!(
        harness
            .auth_store
            .find_user_by_email("unverified@example.com")
            .await
            .expect("lookup")
            .is_none(),
        "a refusal must not provision anyone"
    );
}

#[tokio::test]
async fn callback_refuses_email_matches_without_linking() {
    let harness = harness(|_| {});
    seed_password_user(&harness, "ada@example.com", "local-ada", Role::Member, "pw").await;
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, body) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("administrator")),
        "{body}"
    );
    let identity = harness
        .identities
        .find_identity(ISSUER, "1001")
        .await
        .expect("lookup");
    assert!(identity.is_none(), "no silent email-fallback linking");
}

#[tokio::test]
async fn callback_reuses_the_bound_identity_on_repeat_logins() {
    let harness = harness(|_| {});
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let first = harness
        .auth_store
        .find_user_by_email("ada@example.com")
        .await
        .expect("lookup")
        .expect("provisioned");

    // Login again (fresh flow): same user, no second identity, and the
    // register event count stays at one.
    harness.provider.push_user(Ok(gh_user(1001, "ada-renamed")));
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
    assert_eq!(
        harness
            .audit
            .events()
            .iter()
            .filter(|event| event.action == AuditAction::Register)
            .count(),
        1
    );
    let _ = first;
}

#[tokio::test]
async fn callback_suffixes_colliding_usernames() {
    let harness = harness(|_| {});
    let occupied =
        seed_password_user(&harness, "someone@example.com", "ada", Role::Member, "pw").await;
    // The identity store mirrors username uniqueness (the credential
    // trait has no username lookup), so externally created users must be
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
    let user = harness
        .auth_store
        .find_user_by_email("ada@example.com")
        .await
        .expect("lookup")
        .expect("provisioned");
    assert_ne!(user.username, "ada");
    assert!(user.username.starts_with("ada-"), "{}", user.username);
}

#[tokio::test]
async fn callback_honors_the_signup_kill_switch() {
    let harness = harness(|settings| settings.allow_signups = false);
    seed_password_user(
        &harness,
        "existing@example.com",
        "existing",
        Role::Owner,
        "pw",
    )
    .await;
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
}

#[tokio::test]
async fn identities_are_namespaced_per_issuer() {
    let harness = harness(|_| {});
    // Bind GitHub id 1001 under github.com directly…
    let first = harness
        .identities
        .provision_user(
            "ada@example.com",
            "ada",
            Role::Member,
            ISSUER,
            "1001",
            &json!({"login": "ada"}),
        )
        .await
        .expect("provision");

    // …then sign in from a GHES provider whose account reuses id 1001.
    // The github.com identity must not authenticate it: a distinct user
    // is provisioned under the GHES issuer instead.
    harness.provider.set_issuer(GHES_ISSUER);
    harness
        .provider
        .push_emails(Ok(vec![email("ghes-ada@example.com", true, true)]));
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);

    let home = harness
        .identities
        .find_identity(ISSUER, "1001")
        .await
        .expect("lookup")
        .expect("github.com identity");
    let enterprise = harness
        .identities
        .find_identity(GHES_ISSUER, "1001")
        .await
        .expect("lookup")
        .expect("ghes identity");
    assert_ne!(home.user_id, enterprise.user_id);
    assert_eq!(home.user_id, first.id);
}

// ---------------------------------------------------------------------------
// Org/team gate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn org_gate_requires_active_membership() {
    let harness = harness(|settings| {
        settings.gate = Gate {
            allow_everyone: false,
            allowed_organizations: vec!["acme".to_owned()],
            allowed_teams: Vec::new(),
        };
    });

    // Pending membership: refused.
    harness
        .provider
        .set_memberships(Ok(vec![membership("acme", "pending")]));
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Active membership in an unrelated org: refused.
    harness
        .provider
        .set_memberships(Ok(vec![membership("other", "active")]));
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Active membership in the allowed org: admitted.
    harness
        .provider
        .set_memberships(Ok(vec![membership("Acme", "active")]));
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
async fn team_gate_admits_only_members_and_stays_inside_allowed_orgs() {
    let harness = harness(|settings| {
        settings.gate = Gate {
            allow_everyone: false,
            allowed_organizations: vec!["acme".to_owned()],
            allowed_teams: vec![("acme".to_owned(), "devs".to_owned())],
        };
    });

    // Not a team member: refused even with the org membership.
    harness.provider.push_team(Ok(false));
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, body) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body["message"].as_str().is_some_and(|m| m.contains("team")),
        "{body}"
    );

    // A team lookup that errors (org token cannot see it) is "not a
    // member", honestly refused, not a 500.
    harness
        .provider
        .push_team(Err(ProviderError::Verification("boom".to_owned())));
    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Member: admitted.
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

// ---------------------------------------------------------------------------
// MFA policy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_hands_off_to_mfa_when_the_policy_requires_it() {
    let harness = harness_with_mfa(|_| {}, Some(RequiredFactor::Totp));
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
        "/auth/mfa?redirect_uri=%2Fworkspaces",
        "the sanitized target must survive the handoff"
    );
    let cookies = set_cookie_values(&response);
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{PENDING_MFA_COOKIE}="))),
        "pending MFA cookie: {cookies:?}"
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{SESSION_COOKIE}=;"))),
        "any old session must be cleared, {cookies:?}"
    );
    let events = harness.audit.events();
    assert!(events.iter().any(|event| {
        event.action == AuditAction::Login && event.additional_fields["mfa_pending"] == json!(true)
    }));
}

// ---------------------------------------------------------------------------
// Device flow
// ---------------------------------------------------------------------------

fn device_harness(configure: impl FnOnce(&mut GithubAuthSettings)) -> Harness {
    harness(|settings| {
        settings.device_authorization = true;
        configure(settings);
    })
}

async fn begin(harness: &Harness) -> Value {
    let response = send(&harness.app, "/api/v1/auth/github/device", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    json_body(response).await
}

#[tokio::test]
async fn device_routes_are_absent_when_unconfigured() {
    let harness = harness(|_| {});
    let response = send(&harness.app, "/api/v1/auth/github/device", None).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn device_begin_returns_github_codes_and_a_sealed_state() {
    let harness = device_harness(|_| {});
    let body = begin(&harness).await;
    assert_eq!(body["device_code"], json!("gh-device-code-1"));
    assert_eq!(body["user_code"], json!("ABCD-1234"));
    assert_eq!(
        body["verification_uri"],
        json!("https://github.com/login/device")
    );
    assert_eq!(body["expires_in"], json!(900));
    assert_eq!(body["interval"], json!(5));
    let sealed = body["state"].as_str().expect("sealed state");
    // The state opens only against the same device code.
    let opened = flow::open_device_state(
        &harness.settings.device_state_key,
        sealed,
        "gh-device-code-1",
        Utc::now(),
    )
    .expect("seal opens");
    assert_eq!(opened.digest.len(), 43, "base64url SHA-256");
}

#[tokio::test]
async fn device_poll_walks_the_rfc8628_states() {
    let harness = device_harness(|_| {});
    let begin_body = begin(&harness).await;
    let payload = json!({
        "device_code": begin_body["device_code"],
        "state": begin_body["state"],
    });

    harness.provider.push_poll(DevicePoll::Pending);
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            payload.clone(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("authorization_pending"), "{body}");

    harness.provider.push_poll(DevicePoll::SlowDown);
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            payload.clone(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("slow_down"));

    harness.provider.push_poll(DevicePoll::Denied);
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            payload.clone(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("access_denied"));
}

#[tokio::test]
async fn device_redemption_mints_a_session_and_burns_the_state() {
    let harness = device_harness(|_| {});
    let begin_body = begin(&harness).await;
    let payload = json!({
        "device_code": begin_body["device_code"],
        "state": begin_body["state"],
    });

    harness.provider.push_poll(DevicePoll::Token(GithubToken {
        access_token: "mock-access-token".to_owned(),
    }));
    let response = send_post(
        &harness.app,
        "/api/v1/auth/github/device",
        payload.clone(),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert!(
        body["session_token"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "{body}"
    );

    // A replayed pair gets the server-side refusal even though GitHub
    // would (scripted) hand out another token: the nonce is burned.
    harness.provider.push_poll(DevicePoll::Token(GithubToken {
        access_token: "mock-access-token-2".to_owned(),
    }));
    let (status, body) =
        envelope(send_post(&harness.app, "/api/v1/auth/github/device", payload, &[]).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("replayed"), "{body}");
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 1);
}

#[tokio::test]
async fn device_poll_rejects_foreign_or_tampered_states() {
    let harness = device_harness(|_| {});
    let begin_body = begin(&harness).await;

    // State bound to a different device code.
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            json!({"device_code": "other-code", "state": begin_body["state"]}),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("device_mismatch"), "{body}");

    // Tampered seal payload.
    let sealed = begin_body["state"].as_str().expect("state");
    let (body_part, mac) = sealed.rsplit_once('.').expect("mac suffix");
    let forged_body = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        serde_json::to_vec(&json!({
            "digest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "nonce": "x",
            "exp": u64::MAX / 2,
        }))
        .expect("json"),
    );
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            json!({"device_code": begin_body["device_code"], "state": format!("{forged_body}.{mac}")}),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["detail"], json!("tampered"));

    // Expired (but authentic) seal: minted in the past.
    let past = Utc::now() - chrono::Duration::hours(1);
    let expired = flow::seal_device_state(
        &harness.settings.device_state_key,
        begin_body["device_code"].as_str().expect("code"),
        60,
        past,
    )
    .expect("seal");
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            json!({"device_code": begin_body["device_code"], "state": expired}),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("expired"));
    let _ = body_part;
}

#[tokio::test]
async fn device_poll_requires_a_body() {
    let harness = device_harness(|_| {});
    let response = send_post(
        &harness.app,
        "/api/v1/auth/github/device",
        json!({"device_code": ""}),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn device_expired_terminal_state_closes_the_state_to_later_tokens() {
    let harness = device_harness(|_| {});
    let begin_body = begin(&harness).await;
    let payload = json!({
        "device_code": begin_body["device_code"],
        "state": begin_body["state"],
    });
    harness.provider.push_poll(DevicePoll::Expired);
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            payload.clone(),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("expired_token"));

    // Even if GitHub were to flip its answer afterwards, the burned
    // state can never mint a session.
    harness.provider.push_poll(DevicePoll::Token(GithubToken {
        access_token: "mock-access-token".to_owned(),
    }));
    let (status, body) =
        envelope(send_post(&harness.app, "/api/v1/auth/github/device", payload, &[]).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], json!("replayed"), "{body}");
}

#[tokio::test]
async fn device_redemption_refuses_when_mfa_is_required() {
    let harness = harness_with_mfa(
        |settings| settings.device_authorization = true,
        Some(RequiredFactor::Totp),
    );
    let begin_body = begin(&harness).await;
    harness.provider.push_poll(DevicePoll::Token(GithubToken {
        access_token: "mock-access-token".to_owned(),
    }));
    let (status, body) = envelope(
        send_post(
            &harness.app,
            "/api/v1/auth/github/device",
            json!({"device_code": begin_body["device_code"], "state": begin_body["state"]}),
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("second factor")),
        "{body}"
    );
}

#[tokio::test]
async fn device_begin_requests_org_scopes_for_the_gate() {
    let harness = device_harness(|settings| {
        settings.gate = Gate {
            allow_everyone: false,
            allowed_organizations: vec!["acme".to_owned()],
            allowed_teams: Vec::new(),
        };
    });
    begin(&harness).await;
    assert_eq!(
        harness.provider.device_scopes().expect("scopes recorded"),
        vec!["read:user", "user:email", "read:org"]
    );
}

// ---------------------------------------------------------------------------
// Wiring: route mounting and /auth/methods advertisement
// ---------------------------------------------------------------------------

fn signin_config() -> GithubSigninConfig {
    GithubSigninConfig {
        client_id: CLIENT_ID.to_owned(),
        client_secret: SecretString::new(CLIENT_SECRET),
        allow_everyone: true,
        ..GithubSigninConfig::default()
    }
}

fn deployment_with(github: Option<GithubSigninConfig>) -> Deployment {
    Deployment {
        access_url: Url::parse("https://libredev.test/").ok(),
        github_signin: github,
        ..Deployment::default()
    }
}

fn services() -> (AuthService, Arc<InMemoryAuthStore>) {
    let memory = Arc::new(InMemoryAuthStore::new());
    let config = Deployment::default();
    let auth = AuthService::with_hashers(
        Arc::clone(&memory) as StoreHandle,
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    (auth, memory)
}

#[test]
fn routes_mount_only_for_valid_config() {
    let (auth, _store) = services();

    // Unconfigured: nothing mounts and nothing is advertised.
    let state = AppState::new(deployment_with(None));
    assert!(github_routes_for(&state, &auth).is_none());
    assert!(!sign_in_enabled(&state.config));

    // Configured but nobody is allowed: fail closed (no posture).
    let state = AppState::new(deployment_with(Some(GithubSigninConfig {
        client_id: CLIENT_ID.to_owned(),
        client_secret: SecretString::new(CLIENT_SECRET),
        ..GithubSigninConfig::default()
    })));
    assert!(github_routes_for(&state, &auth).is_none());
    assert!(!sign_in_enabled(&state.config));

    // Valid section: mounted and advertised.
    let state = AppState::new(deployment_with(Some(signin_config())));
    assert!(github_routes_for(&state, &auth).is_some());
    assert!(sign_in_enabled(&state.config));
}

#[tokio::test]
async fn auth_methods_advertises_github_honestly() {
    // Off by default.
    let (auth, _store) = services();
    let app = Router::new()
        .nest("/api/v1", auth_router(auth.clone()))
        .with_state(AppState::new(deployment_with(None)));
    let body = json_body(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/auth/methods")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response"),
    )
    .await;
    assert_eq!(body["github"], json!(false), "{body}");

    // On with a valid section.
    let app = Router::new()
        .nest("/api/v1", auth_router(auth))
        .with_state(AppState::new(deployment_with(Some(signin_config()))));
    let body = json_body(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/auth/methods")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response"),
    )
    .await;
    assert_eq!(body["github"], json!(true), "{body}");
}

#[tokio::test]
async fn suspended_identity_holders_are_refused() {
    let harness = harness(|_| {});
    // Provision once, suspend, and retry the login.
    let (state, cookie) = mint_flow(&harness, "/");
    let response = send(
        &harness.app,
        &callback_uri(&state, &[("code", "c")]),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let user = harness
        .auth_store
        .find_user_by_email("ada@example.com")
        .await
        .expect("lookup")
        .expect("user");
    harness
        .auth_store
        .set_user_status(user.id, UserStatus::Suspended)
        .await
        .expect("suspend");

    let (state, cookie) = mint_flow(&harness, "/");
    let (status, _) = envelope(
        send(
            &harness.app,
            &callback_uri(&state, &[("code", "c")]),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// Password-proved GitHub account conversion
// ---------------------------------------------------------------------------

fn cookie_pair(cookies: &[String], name: &str) -> String {
    cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .and_then(|cookie| cookie.split(';').next())
        .unwrap_or_default()
        .to_owned()
}

async fn send_json_bearer(app: &Router, uri: &str, body: Value, bearer: Option<&str>) -> Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    app.clone()
        .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
        .await
        .expect("response")
}

async fn send_get_cookies(app: &Router, uri: &str, cookies: &[String]) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, cookies.join("; "))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn issue_password_session(harness: &Harness, user: &UserRecord) -> (String, String) {
    let issued = harness
        .auth
        .issue_session(user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue password session");
    (issued.token, issued.record.id)
}

async fn issue_pat(harness: &Harness, user: &UserRecord, scopes: Vec<String>) -> (String, String) {
    let (id, secret, full) = tokens::mint("pat").expect("mint pat");
    let hashed = harness
        .auth
        .tokens()
        .hash_secret(&secret)
        .expect("hash pat");
    harness
        .auth_store
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind: TokenKind::Pat,
                hashed_secret: hashed,
                scopes,
                name: "conversion-test".to_owned(),
                lifetime_secs: 3600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Password,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("store pat");
    (full, id)
}

async fn start_conversion(
    harness: &Harness,
    bearer: &str,
    target: Option<&str>,
    password: Option<&str>,
) -> (Value, Vec<String>) {
    let uri = target.map_or_else(
        || "/api/v1/users/me/github/convert".to_owned(),
        |target| format!("/api/v1/users/{target}/github/convert"),
    );
    let response = send_json_bearer(
        &harness.app,
        &uri,
        json!({"password": password, "redirect": "/security"}),
        Some(bearer),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED, "{response:?}");
    let cookies = set_cookie_values(&response);
    let body = json_body(response).await;
    (body, cookies)
}

struct ConversionHandoff {
    body: Value,
    conversion_cookie: String,
    flow: FlowState,
    flow_cookie: String,
}

async fn begin_conversion(
    harness: &Harness,
    bearer: &str,
    target: Option<&str>,
    password: Option<&str>,
) -> ConversionHandoff {
    let (body, cookies) = start_conversion(harness, bearer, target, password).await;
    let conversion_cookie = cookie_pair(&cookies, conversion_flow::CONVERSION_COOKIE);
    assert!(!conversion_cookie.is_empty(), "conversion cookie missing");
    let login_url = body["login_url"].as_str().expect("login url");
    let response = send_get_cookies(&harness.app, login_url, &[conversion_cookie.clone()]).await;
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    let flow_cookie = cookie_pair(&set_cookie_values(&response), flow::GITHUB_FLOW_COOKIE);
    let value = flow_cookie
        .split_once('=')
        .map(|(_, value)| value)
        .expect("flow value");
    let flow = flow::decode_flow_cookie(&harness.settings.flow_cookie_key, value, Utc::now())
        .expect("decode conversion flow");
    let authorize = Url::parse(&location(&response)).expect("authorize url");
    let query_state = authorize
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.into_owned())
        .expect("authorize state");
    assert_eq!(query_state, body["state"].as_str().expect("state"));
    assert_eq!(
        authorize
            .query_pairs()
            .find(|(key, _)| key == "code_challenge")
            .map(|(_, value)| value.into_owned())
            .expect("challenge"),
        flow.pkce_challenge()
    );
    ConversionHandoff {
        body,
        conversion_cookie,
        flow,
        flow_cookie,
    }
}

fn conversion_callback_cookies(handoff: &ConversionHandoff) -> Vec<String> {
    vec![
        handoff.flow_cookie.clone(),
        handoff.conversion_cookie.clone(),
    ]
}

#[tokio::test]
async fn conversion_initiation_requires_password_session_and_owner_permissions() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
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
    let (pat_token, _) = issue_pat(&harness, &alice, vec!["libredev:all".to_owned()]).await;

    let wrong = send_json_bearer(
        &harness.app,
        "/api/v1/users/me/github/convert",
        json!({"password": "wrong"}),
        Some(&alice_token),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
    assert!(
        !set_cookie_values(&wrong)
            .iter()
            .any(|cookie| cookie.starts_with(conversion_flow::CONVERSION_COOKIE))
    );

    let anonymous = send_json_bearer(
        &harness.app,
        "/api/v1/users/me/github/convert",
        json!({"password": "correct-password"}),
        None,
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let bearer_self = send_json_bearer(
        &harness.app,
        "/api/v1/users/me/github/convert",
        json!({"password": "correct-password"}),
        Some(&pat_token),
    )
    .await;
    assert_eq!(bearer_self.status(), StatusCode::FORBIDDEN);

    let no_email = seed_password_user(&harness, "", "no-email", Role::Member, "password").await;
    let (no_email_token, _) = issue_password_session(&harness, &no_email).await;
    let missing_email = send_json_bearer(
        &harness.app,
        "/api/v1/users/me/github/convert",
        json!({"password": "password"}),
        Some(&no_email_token),
    )
    .await;
    assert_eq!(missing_email.status(), StatusCode::FORBIDDEN);

    let cross_user = send_json_bearer(
        &harness.app,
        &format!("/api/v1/users/{}/github/convert", alice.id),
        json!({"password": "correct-password"}),
        Some(&member_token),
    )
    .await;
    assert_eq!(cross_user.status(), StatusCode::FORBIDDEN);

    let (self_body, self_cookies) =
        start_conversion(&harness, &alice_token, None, Some("correct-password")).await;
    assert_eq!(self_body["admin_initiated"], json!(false));
    assert!(conversion_flow::is_conversion_state(
        self_body["state"].as_str().expect("state")
    ));
    let conversion_cookie = self_cookies
        .iter()
        .find(|cookie| cookie.starts_with(conversion_flow::CONVERSION_COOKIE))
        .expect("conversion cookie");
    assert!(conversion_cookie.contains("Path=/"));
    assert!(conversion_cookie.contains("Max-Age=300"));
    assert!(conversion_cookie.contains("Secure"));
    assert!(conversion_cookie.contains("HttpOnly"));
    assert!(conversion_cookie.contains("SameSite=Lax"));

    let (owner_body, _) =
        start_conversion(&harness, &owner_token, Some(&alice.id.to_string()), None).await;
    assert_eq!(owner_body["admin_initiated"], json!(true));
    assert_eq!(owner_body["user_id"], json!(alice.id));
    let (full_owner_pat, _) = issue_pat(&harness, &owner, vec!["libredev:all".to_owned()]).await;
    let (full_pat_body, _) =
        start_conversion(&harness, &full_owner_pat, Some(&alice.id.to_string()), None).await;
    assert_eq!(full_pat_body["admin_initiated"], json!(true));

    let (readonly_owner_pat, _) = issue_pat(&harness, &owner, vec!["read".to_owned()]).await;
    let denied_scope = send_json_bearer(
        &harness.app,
        &format!("/api/v1/users/{}/github/convert", alice.id),
        json!({}),
        Some(&readonly_owner_pat),
    )
    .await;
    assert_eq!(denied_scope.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn conversion_callback_links_audits_revokes_only_sessions_and_rejects_replay() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    let (old_session, old_session_id) = issue_password_session(&harness, &alice).await;
    let (_pat, pat_id) = issue_pat(&harness, &alice, vec!["libredev:all".to_owned()]).await;
    let handoff = begin_conversion(&harness, &old_session, None, Some("correct-password")).await;
    let conversion_value = handoff
        .conversion_cookie
        .split_once('=')
        .map(|(_, value)| value)
        .expect("conversion value");
    let conversion = conversion_flow::decode_state(
        &conversion_flow::conversion_key(&harness.settings.flow_cookie_key),
        conversion_value,
        Utc::now(),
        handoff.body["state"].as_str().expect("state"),
        ISSUER,
        &harness.settings.redirect_url,
    )
    .expect("conversion state");
    assert!(conversion.matches_flow(&handoff.flow));
    assert_eq!(conversion.nonce, handoff.flow.nonce);
    assert_eq!(conversion.verifier, handoff.flow.verifier);

    let uri = callback_uri(&handoff.flow, &[("code", "conversion-code")]);
    let response =
        send_get_cookies(&harness.app, &uri, &conversion_callback_cookies(&handoff)).await;
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(location(&response), "/security");
    let identity = harness
        .identities
        .find_identity(ISSUER, "1001")
        .await
        .expect("identity lookup")
        .expect("linked identity");
    assert_eq!(identity.user_id, alice.id);
    let (_, verifier) = harness.provider.exchange_call().expect("exchange");
    assert_eq!(verifier, conversion.verifier);

    let old_session = harness
        .auth_store
        .find_token_by_id(&old_session_id)
        .await
        .expect("old session")
        .expect("old session row");
    assert!(old_session.revoked_at.is_some());
    let pat = harness
        .auth_store
        .find_token_by_id(&pat_id)
        .await
        .expect("pat")
        .expect("pat row");
    assert!(
        pat.revoked_at.is_none(),
        "PATs are not interactive sessions"
    );
    let active_sessions = harness
        .auth_store
        .list_tokens_for_user(alice.id)
        .await
        .expect("tokens")
        .into_iter()
        .filter(|token| token.kind == TokenKind::Session && token.revoked_at.is_none())
        .count();
    assert_eq!(active_sessions, 1, "only the new GitHub session remains");

    let events = harness.audit.events();
    assert!(events.iter().any(|event| {
        event.additional_fields["github_conversion"] == json!("started")
            && event.resource_id == alice.id.to_string()
    }));
    assert!(events.iter().any(|event| {
        event.additional_fields["github_conversion"] == json!("completed")
            && event.additional_fields["external_id"] == json!("1001")
            && event.additional_fields["initiator_id"] == json!(alice.id)
    }));
    for event in events
        .iter()
        .filter(|event| event.additional_fields["github_conversion"].is_string())
    {
        let fields = event.additional_fields.to_string();
        assert!(!fields.contains("password"));
        assert!(!fields.contains("access_token"));
        assert!(!fields.contains("verifier"));
        assert!(!fields.contains("nonce"));
    }

    let replay = send_get_cookies(&harness.app, &uri, &conversion_callback_cookies(&handoff)).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let active_after_replay = harness
        .auth_store
        .list_tokens_for_user(alice.id)
        .await
        .expect("tokens")
        .into_iter()
        .filter(|token| token.kind == TokenKind::Session && token.revoked_at.is_none())
        .count();
    assert_eq!(active_after_replay, 1);
}

#[tokio::test]
async fn owner_conversion_recovers_target_and_records_admin_attribution() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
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
    let handoff = begin_conversion(&harness, &owner_token, Some(&alice.id.to_string()), None).await;
    assert_eq!(handoff.body["admin_initiated"], json!(true));
    let response = send_get_cookies(
        &harness.app,
        &callback_uri(&handoff.flow, &[("code", "owner-code")]),
        &conversion_callback_cookies(&handoff),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(
        harness
            .identities
            .find_identity(ISSUER, "1001")
            .await
            .expect("lookup")
            .expect("identity")
            .user_id,
        alice.id
    );
    assert!(harness.audit.events().iter().any(|event| {
        event.additional_fields["github_conversion"] == json!("completed")
            && event.additional_fields["admin_initiated"] == json!(true)
            && event.additional_fields["initiator_id"] == json!(owner.id)
            && event.user_id == Some(owner.id)
    }));
}

#[tokio::test]
async fn conversion_rejects_expired_tampered_and_mismatched_state() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    let (session, _) = issue_password_session(&harness, &alice).await;
    let handoff = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    let uri = callback_uri(&handoff.flow, &[("code", "state-code")]);

    let value = handoff
        .conversion_cookie
        .split_once('=')
        .map(|(_, value)| value)
        .expect("conversion value");
    let mut expired = conversion_flow::decode_state(
        &conversion_flow::conversion_key(&harness.settings.flow_cookie_key),
        value,
        Utc::now(),
        handoff.body["state"].as_str().expect("state"),
        ISSUER,
        &harness.settings.redirect_url,
    )
    .expect("valid conversion");
    expired.iat -= 301;
    expired.exp -= 301;
    let expired_value = conversion_flow::encode_state(
        &conversion_flow::conversion_key(&harness.settings.flow_cookie_key),
        &expired,
    )
    .expect("encode expired");
    let expired_response = send_get_cookies(
        &harness.app,
        &uri,
        &[
            handoff.flow_cookie.clone(),
            format!("{}={expired_value}", conversion_flow::CONVERSION_COOKIE),
        ],
    )
    .await;
    assert_eq!(expired_response.status(), StatusCode::UNAUTHORIZED);

    let tampered = format!("{}={}x", conversion_flow::CONVERSION_COOKIE, value);
    let tampered_response =
        send_get_cookies(&harness.app, &uri, &[handoff.flow_cookie.clone(), tampered]).await;
    assert_eq!(tampered_response.status(), StatusCode::UNAUTHORIZED);

    // An authentic flow cookie with a different nonce is still not the
    // conversion's flow, even though its MAC is valid.
    let mut mismatched = handoff.flow.clone();
    mismatched.nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let mismatched_value = flow::encode_flow_cookie(&harness.settings.flow_cookie_key, &mismatched)
        .expect("seal mismatched flow");
    let mismatched_response = send_get_cookies(
        &harness.app,
        &uri,
        &[
            format!("{}={mismatched_value}", flow::GITHUB_FLOW_COOKIE),
            handoff.conversion_cookie.clone(),
        ],
    )
    .await;
    assert_eq!(mismatched_response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "1001")
            .await
            .expect("lookup")
            .is_none()
    );
}

#[tokio::test]
async fn conversion_rejects_email_collision_and_never_provisions() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    seed_password_user(
        &harness,
        "bob@example.com",
        "bob",
        Role::Member,
        "bob-password",
    )
    .await;
    let (session, _) = issue_password_session(&harness, &alice).await;
    let handoff = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    harness
        .provider
        .push_emails(Ok(vec![email("bob@example.com", true, true)]));
    let response = send_get_cookies(
        &harness.app,
        &callback_uri(&handoff.flow, &[("code", "wrong-email")]),
        &conversion_callback_cookies(&handoff),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.auth_store.count_users().await.expect("count"), 2);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "1001")
            .await
            .expect("lookup")
            .is_none()
    );
}

#[tokio::test]
async fn conversion_rejects_subject_collision_and_unverified_primary_email() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    harness
        .identities
        .provision_user(
            "other@example.com",
            "other",
            Role::Member,
            ISSUER,
            "1001",
            &json!({"login": "other"}),
        )
        .await
        .expect("existing subject");
    let (session, _) = issue_password_session(&harness, &alice).await;
    let handoff = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    let collision = send_get_cookies(
        &harness.app,
        &callback_uri(&handoff.flow, &[("code", "subject-collision")]),
        &conversion_callback_cookies(&handoff),
    )
    .await;
    assert_eq!(collision.status(), StatusCode::CONFLICT);
    assert!(
        harness
            .identities
            .find_identity_by_user(alice.id)
            .await
            .expect("lookup")
            .is_none()
    );

    let other = seed_password_user(
        &harness,
        "unverified@example.com",
        "unverified",
        Role::Member,
        "correct-password",
    )
    .await;
    let (session, _) = issue_password_session(&harness, &other).await;
    let handoff = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    harness.provider.push_emails(Ok(vec![
        email("unverified@example.com", true, false),
        email("secondary@example.com", false, true),
    ]));
    let unverified = send_get_cookies(
        &harness.app,
        &callback_uri(&handoff.flow, &[("code", "unverified")]),
        &conversion_callback_cookies(&handoff),
    )
    .await;
    assert_eq!(unverified.status(), StatusCode::BAD_REQUEST);
    assert!(
        harness
            .identities
            .find_identity_by_user(other.id)
            .await
            .expect("lookup")
            .is_none()
    );
}

#[tokio::test]
async fn conversion_namespaces_identities_by_github_issuer() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    harness
        .identities
        .provision_user(
            "enterprise@example.com",
            "enterprise",
            Role::Member,
            GHES_ISSUER,
            "1001",
            &json!({"login": "enterprise"}),
        )
        .await
        .expect("same numeric id on another issuer");
    let (session, _) = issue_password_session(&harness, &alice).await;
    let handoff = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    let response = send_get_cookies(
        &harness.app,
        &callback_uri(&handoff.flow, &[("code", "issuer-scoped")]),
        &conversion_callback_cookies(&handoff),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(
        harness
            .identities
            .find_identity(ISSUER, "1001")
            .await
            .expect("lookup")
            .expect("github.com identity")
            .user_id,
        alice.id
    );
    assert_ne!(
        harness
            .identities
            .find_identity(GHES_ISSUER, "1001")
            .await
            .expect("lookup")
            .expect("GHES identity")
            .user_id,
        alice.id
    );
}

#[tokio::test]
async fn concurrent_conversion_links_have_one_atomic_winner() {
    let harness = harness(|_| {});
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    let (session, _) = issue_password_session(&harness, &alice).await;
    let first = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    let second = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    assert_ne!(first.body["state"], second.body["state"]);
    harness.provider.push_user(Ok(gh_user(1001, "ada")));
    harness.provider.push_user(Ok(gh_user(2002, "ada-two")));

    let first_uri = callback_uri(&first.flow, &[("code", "first-code")]);
    let second_uri = callback_uri(&second.flow, &[("code", "second-code")]);
    let first_cookies = conversion_callback_cookies(&first);
    let second_cookies = conversion_callback_cookies(&second);
    let (first_response, second_response) = tokio::join!(
        send_get_cookies(&harness.app, &first_uri, &first_cookies),
        send_get_cookies(&harness.app, &second_uri, &second_cookies),
    );
    let statuses = [first_response.status(), second_response.status()];
    assert!(
        statuses.contains(&StatusCode::FOUND) && statuses.contains(&StatusCode::CONFLICT),
        "statuses: {statuses:?}"
    );
    assert_eq!(
        harness
            .identities
            .find_identity_by_user(alice.id)
            .await
            .expect("lookup")
            .is_some(),
        true
    );
    let first_identity = harness
        .identities
        .find_identity(ISSUER, "1001")
        .await
        .expect("lookup");
    let second_identity = harness
        .identities
        .find_identity(ISSUER, "2002")
        .await
        .expect("lookup");
    assert!(first_identity.is_some() != second_identity.is_some());
    let active_sessions = harness
        .auth_store
        .list_tokens_for_user(alice.id)
        .await
        .expect("tokens")
        .into_iter()
        .filter(|token| token.kind == TokenKind::Session && token.revoked_at.is_none())
        .count();
    assert_eq!(
        active_sessions, 1,
        "the losing callback must not mint a session"
    );
}

#[tokio::test]
async fn conversion_preserves_pat_and_uses_normal_mfa_handoff() {
    let harness = harness_with_mfa(|_| {}, Some(RequiredFactor::Totp));
    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    let (session, session_id) = issue_password_session(&harness, &alice).await;
    let (_pat, pat_id) = issue_pat(&harness, &alice, vec!["libredev:all".to_owned()]).await;
    let handoff = begin_conversion(&harness, &session, None, Some("correct-password")).await;
    let response = send_get_cookies(
        &harness.app,
        &callback_uri(&handoff.flow, &[("code", "mfa-code")]),
        &conversion_callback_cookies(&handoff),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(location(&response), "/auth/mfa?redirect_uri=%2Fsecurity");
    let cookies = set_cookie_values(&response);
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{PENDING_MFA_COOKIE}=")))
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{SESSION_COOKIE}=;")))
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{}=;", conversion_flow::CONVERSION_COOKIE)))
    );
    assert!(
        harness
            .auth_store
            .find_token_by_id(&session_id)
            .await
            .expect("old session")
            .expect("row")
            .revoked_at
            .is_some()
    );
    assert!(
        harness
            .auth_store
            .find_token_by_id(&pat_id)
            .await
            .expect("pat")
            .expect("row")
            .revoked_at
            .is_none()
    );
    assert!(harness.audit.events().iter().any(|event| {
        event.action == AuditAction::Login && event.additional_fields["mfa_pending"] == json!(true)
    }));
}

#[tokio::test]
async fn conversion_login_and_callback_require_the_signed_cookie() {
    let harness = harness(|_| {});
    let invalid = send(
        &harness.app,
        "/api/v1/auth/github/login?convert=not-a-conversion-state",
        None,
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let alice = seed_password_user(
        &harness,
        "ada@example.com",
        "local-ada",
        Role::Member,
        "correct-password",
    )
    .await;
    let (session, _) = issue_password_session(&harness, &alice).await;
    let (body, cookies) =
        start_conversion(&harness, &session, None, Some("correct-password")).await;
    let login_url = body["login_url"].as_str().expect("login url");
    let missing_at_login = send(&harness.app, login_url, None).await;
    assert_eq!(missing_at_login.status(), StatusCode::UNAUTHORIZED);

    let conversion_cookie = cookie_pair(&cookies, conversion_flow::CONVERSION_COOKIE);
    let response = send_get_cookies(&harness.app, login_url, &[conversion_cookie]).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let flow_cookie = cookie_pair(&set_cookie_values(&response), flow::GITHUB_FLOW_COOKIE);
    let flow_value = flow_cookie
        .split_once('=')
        .map(|(_, value)| value)
        .expect("flow");
    let flow = flow::decode_flow_cookie(&harness.settings.flow_cookie_key, flow_value, Utc::now())
        .expect("flow state");
    let missing_at_callback = send_get_cookies(
        &harness.app,
        &callback_uri(&flow, &[("code", "missing-conversion-cookie")]),
        &[flow_cookie],
    )
    .await;
    assert_eq!(missing_at_callback.status(), StatusCode::UNAUTHORIZED);
    assert!(
        harness
            .identities
            .find_identity(ISSUER, "1001")
            .await
            .expect("lookup")
            .is_none()
    );
}
