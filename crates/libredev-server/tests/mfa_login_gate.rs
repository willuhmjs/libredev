//! R6-A login-time MFA gate: `POST /auth/session` must enforce the spec-10
//! policy (passkey-only refusal, `--require-mfa` pending gate), answer the
//! pending state honestly (`201` + `mfa_required`, pending token on the
//! `__Host-libredev_mfa` cookie only), keep pending sessions contained to
//! the MFA routes, and upgrade the session on completion. Complements
//! `tests/mfa.rs` (ceremony internals) and `tests/mfa_security.rs` (budgets
//! and redaction); the harness pattern is shared deliberately so the login
//! surface is exercised through the same merged router the real server
//! builds (`authn::auth_router` + `mfa::mfa_router` under `csrf_guard`).

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::from_fn,
    response::Response,
};
use chrono::Utc;
use libredev_config::Deployment;
use libredev_server::{
    AppState,
    audit::{AuditAction, AuditRecorder, AuditResourceType, AuditStore, InMemoryStore},
    authn::{
        AuthService, InMemoryAuthStore, auth_router,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, Role, UserRecord},
        tokens,
        tokens::TokenHasher,
    },
    mfa::{
        self, MfaService, MfaSettings, PENDING_MFA_TTL_SECS, RECOVERY_CODE_COUNT, RequiredFactor,
        recovery,
        store::{InMemoryMfaStore, MfaStore, NewPasskey},
        totp,
        webauthn::{
            AuthenticatedAssertion, BegunCeremony, RegisteredCredential, StoredCredential,
            WebauthnBackend, WebauthnFailure,
        },
    },
    middleware::ClientIp,
};
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const MFA_COOKIE: &str = "__Host-libredev_mfa";

// ---------------------------------------------------------------------------
// Mock WebAuthn backend (the `tests/mfa_security.rs` fixture model)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockWebauthn;

#[async_trait]
impl WebauthnBackend for MockWebauthn {
    async fn begin_registration(
        &self,
        user_id: Uuid,
        _user_name: &str,
        _display_name: &str,
        _existing: &[StoredCredential],
    ) -> Result<BegunCeremony, WebauthnFailure> {
        Ok(BegunCeremony {
            challenge: json!({"mock": "register", "user": user_id.to_string()}),
            state: json!({"mode": "register", "user": user_id.to_string()}),
        })
    }

    async fn finish_registration(
        &self,
        _state: Value,
        input: Value,
    ) -> Result<RegisteredCredential, WebauthnFailure> {
        let raw_id = input["rawId"].as_str().unwrap_or("cred").to_owned();
        Ok(RegisteredCredential {
            credential_id: raw_id.into_bytes(),
            credential: json!({"fixture": input}),
            metadata: json!({"transports": []}),
            counter: 0,
        })
    }

    async fn begin_login(&self) -> Result<BegunCeremony, WebauthnFailure> {
        Ok(BegunCeremony {
            challenge: json!({"mock": "login", "allowCredentials": []}),
            state: json!({"mode": "login"}),
        })
    }

    async fn identify_login(
        &self,
        input: &Value,
    ) -> Result<Option<(Uuid, Vec<u8>)>, WebauthnFailure> {
        let user = input["user"]
            .as_str()
            .and_then(|raw| Uuid::parse_str(raw).ok());
        let raw_id = input["rawId"].as_str().map(str::as_bytes);
        Ok(user
            .zip(raw_id)
            .map(|(user, raw_id)| (user, raw_id.to_vec())))
    }

    async fn finish_login(
        &self,
        _state: Value,
        input: Value,
        credential: &StoredCredential,
    ) -> Result<AuthenticatedAssertion, WebauthnFailure> {
        Ok(AuthenticatedAssertion {
            credential_id: credential.credential_id.clone(),
            counter: input["counter"]
                .as_u64()
                .and_then(|counter| u32::try_from(counter).ok())
                .unwrap_or(1),
        })
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Harness {
    app: Router,
    auth: AuthService,
    /// `None` for the "no MFA mounted" arm (mirrors `router.rs` merging the
    /// mfa routes only when `state.mfa` is wired).
    mfa: Option<MfaService>,
    mfa_store: Option<Arc<dyn MfaStore>>,
    audit: Arc<InMemoryStore>,
}

impl Harness {
    fn service(&self) -> &MfaService {
        self.mfa
            .as_ref()
            .expect("harness built without the mfa module")
    }

    fn store(&self) -> &Arc<dyn MfaStore> {
        self.mfa_store
            .as_ref()
            .expect("harness built without the mfa module")
    }
}

/// Full mount: auth routes + mfa routes + the outer auth extension the
/// pending extractor needs, exactly like `router.rs`.
fn harness(settings: MfaSettings) -> Harness {
    let mut config = Deployment::default();
    config.initial_setup.setup_token = None;
    let auth = AuthService::with_hashers(
        Arc::new(InMemoryAuthStore::new()),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let mfa_store: Arc<dyn MfaStore> = Arc::new(InMemoryMfaStore::new());
    let service = MfaService::new(
        auth.clone(),
        Arc::clone(&mfa_store),
        Arc::new(MockWebauthn),
        settings,
    )
    .with_recovery_hasher(mfa::recovery::RecoveryCodeHasher::test_default());
    let audit = Arc::new(InMemoryStore::new());
    let mut state = AppState::new(config).with_audit(Arc::new(
        AuditRecorder::new(Arc::clone(&audit) as Arc<dyn AuditStore>).without_exporters(),
    ));
    state.mfa = Some(service.clone());
    let merged = Router::new()
        .merge(auth_router(auth.clone()))
        .merge(mfa::mfa_router(service.clone()))
        .layer(AddExtensionLayer::new(auth.clone()));
    let app = Router::new()
        .nest("/api/v1", merged)
        .layer(from_fn(libredev_server::middleware::csrf::csrf_guard))
        .with_state(state);
    Harness {
        app,
        auth,
        mfa: Some(service),
        mfa_store: Some(mfa_store),
        audit,
    }
}

/// Deployment without the MFA module: `GET /auth/methods` must stay honest
/// there too (no `mfa`, no `passkey_only_when_enrolled`).
fn harness_without_mfa() -> Harness {
    let mut config = Deployment::default();
    config.initial_setup.setup_token = None;
    let auth = AuthService::with_hashers(
        Arc::new(InMemoryAuthStore::new()),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let audit = Arc::new(InMemoryStore::new());
    let state = AppState::new(config).with_audit(Arc::new(
        AuditRecorder::new(Arc::clone(&audit) as Arc<dyn AuditStore>).without_exporters(),
    ));
    let app = Router::new()
        .nest("/api/v1", Router::new().merge(auth_router(auth.clone())))
        .layer(from_fn(libredev_server::middleware::csrf::csrf_guard))
        .with_state(state);
    Harness {
        app,
        auth,
        mfa: None,
        mfa_store: None,
        audit,
    }
}

/// Documented-test source addresses (RFC 5737 TEST-NET-3).
fn ip(slot: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, slot))
}

async fn send(
    harness: &Harness,
    method: Method,
    uri: &str,
    body: Value,
    headers: &[(&str, &str)],
    client_ip: IpAddr,
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(ClientIp(client_ip));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(Body::from(body.to_string())).expect("request");
    harness
        .app
        .clone()
        .oneshot(request)
        .await
        .expect("response")
}

async fn envelope(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("json envelope")
}

/// Like [`envelope`], but keeps the response usable (headers, cookies) by
/// taking the body in place.
async fn body_of(response: &mut Response) -> Value {
    let bytes = axum::body::to_bytes(std::mem::take(response.body_mut()), 1 << 20)
        .await
        .expect("body");
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("json envelope")
}

fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().expect("ascii cookie").to_owned())
        .collect()
}

/// Seed a user with the shared password.
async fn seed_user(harness: &Harness, email: &str, username: &str, role: Role) -> UserRecord {
    let hashed = harness
        .auth
        .passwords()
        .hash(PASSWORD)
        .expect("hash password");
    harness
        .auth
        .store()
        .create_user(email, username, &hashed, role)
        .await
        .expect("seed user")
}

async fn login(harness: &Harness, email: &str, password: &str, client_ip: IpAddr) -> Response {
    send(
        harness,
        Method::POST,
        "/api/v1/auth/session",
        json!({ "email": email, "password": password }),
        &[],
        client_ip,
    )
    .await
}

/// The pending credential and CSRF proof out of a gated login response
/// (also asserts the cookie pair shared by every gate test).
fn pending_pair(response: &Response) -> (String, String) {
    fn value_of(cookie: &str) -> &str {
        cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value)
            .expect("cookie value")
    }
    let cookies = set_cookies(response);
    assert_eq!(
        cookies.len(),
        2,
        "the pending login sets the pending cookie and its CSRF proof"
    );
    let mfa = cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{MFA_COOKIE}=")))
        .expect("pending cookie");
    assert!(
        mfa.starts_with(&format!("{MFA_COOKIE}=ldv_at_")),
        "the pending secret rides the `__Host-libredev_mfa` host cookie: {mfa}"
    );
    assert!(mfa.contains("HttpOnly") && mfa.contains("Secure"));
    assert!(mfa.contains("SameSite=Lax") && mfa.contains("Path=/"));
    assert!(mfa.contains(&format!("Max-Age={PENDING_MFA_TTL_SECS}")));
    let csrf = cookies
        .iter()
        .find(|cookie| cookie.starts_with("libredev_csrf="))
        .expect("pending CSRF proof cookie");
    assert!(
        !csrf.contains("HttpOnly"),
        "the double-submit proof must stay readable by the page: {csrf}"
    );
    assert!(csrf.contains("Secure") && csrf.contains("SameSite=Lax") && csrf.contains("Path=/"));
    assert!(
        csrf.contains(&format!("Max-Age={PENDING_MFA_TTL_SECS}")),
        "the CSRF proof never outlives the pending window: {csrf}"
    );
    (value_of(mfa).to_owned(), value_of(csrf).to_owned())
}

/// Direct full session (bypasses the login gate; the gate itself is the
/// subject of these tests and has dedicated coverage).
async fn full_session(harness: &Harness, user: &UserRecord) -> (String, String) {
    let session = harness
        .auth
        .issue_session(user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    (
        format!("__Host-libredev_session_token={}", session.token),
        session.csrf_token.expect("csrf token"),
    )
}

fn owned_headers(session_pair: &str, csrf: &str) -> Vec<(String, String)> {
    vec![
        (
            "cookie".to_owned(),
            format!("{session_pair}; libredev_csrf={csrf}"),
        ),
        ("x-csrf-token".to_owned(), csrf.to_owned()),
    ]
}

fn pending_headers(token: &str, csrf: &str) -> Vec<(String, String)> {
    vec![
        (
            "cookie".to_owned(),
            format!("{MFA_COOKIE}={token}; libredev_csrf={csrf}"),
        ),
        ("x-csrf-token".to_owned(), csrf.to_owned()),
    ]
}

fn as_refs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

fn current_code(secret_b32: &str) -> String {
    let now = u64::try_from(Utc::now().timestamp()).expect("post-epoch clock");
    totp::code_at(secret_b32, now).expect("derive code")
}

/// Seed a discoverable passkey row.
async fn seed_passkey(store: &Arc<dyn MfaStore>, user_id: Uuid, raw_id: &str) {
    store
        .create_passkey(NewPasskey {
            user_id,
            credential_id: raw_id.as_bytes().to_vec(),
            public_key: json!({"fixture": raw_id}).to_string().into_bytes(),
            nickname: "laptop".to_owned(),
            transports: vec!["internal".to_owned()],
            discoverable: true,
            sign_count: 5,
        })
        .await
        .expect("seed passkey");
}

/// Seed live TOTP + recovery codes directly through the module seams (the
/// enrollment ceremony is covered by `tests/mfa.rs`).
async fn seed_totp_and_codes(harness: &Harness, user_id: Uuid, secret_b32: &str) {
    let sealed = harness
        .service()
        .secret_box()
        .seal(secret_b32)
        .expect("seal secret");
    harness
        .store()
        .stage_totp(user_id, &sealed)
        .await
        .expect("stage totp");
    harness
        .store()
        .enable_totp(user_id, Utc::now())
        .await
        .expect("enable totp");
    let (_displays, hashed) =
        recovery::issue_set(harness.service().recovery_hasher(), RECOVERY_CODE_COUNT)
            .expect("issue recovery codes");
    harness
        .store()
        .replace_recovery_codes(user_id, &hashed)
        .await
        .expect("store recovery codes");
}

// ---------------------------------------------------------------------------
// The gate: 201 + `mfa_required`, cookie-only pending state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gated_login_answers_201_with_pending_cookie_only() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let mut response = login(&harness, "owner@libredev.test", PASSWORD, ip(1)).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        body_of(&mut response).await,
        json!({ "mfa_required": true }),
        "the pending body carries the flag and no session secret"
    );
    assert!(
        response.headers().contains_key(header::CACHE_CONTROL),
        "auth routes stay no-store through the gate"
    );
    let (token, csrf) = pending_pair(&response);
    let parsed = tokens::parse(&token).expect("pending token format");
    assert_eq!(parsed.kind, "at");
    let record = harness
        .auth
        .store()
        .find_token_by_id(parsed.id)
        .await
        .expect("store")
        .expect("pending session exists");
    assert!(record.pending_mfa, "the token is flagged pending");
    assert_eq!(
        record.csrf_token.as_deref(),
        Some(csrf.as_str()),
        "the readable CSRF cookie is the pending session's stored double-submit proof"
    );
    assert!(
        record.amr.contains(Amr::PWD) && !record.amr.contains(Amr::OTP),
        "the pending amr is the first factor only"
    );
}

#[tokio::test]
async fn pending_session_cannot_reach_protected_routes() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let login_response = login(&harness, "owner@libredev.test", PASSWORD, ip(2)).await;
    let (token, csrf) = pending_pair(&login_response);
    // Containment: the pending credential (cookie or bearer) reaches nothing
    // outside the MFA routes; `require_session` refuses it outright.
    for headers in [
        pending_headers(&token, &csrf),
        vec![("authorization".to_owned(), format!("Bearer {token}"))],
    ] {
        let refs = as_refs(&headers);
        let response = send(
            &harness,
            Method::GET,
            "/api/v1/users/me/tokens",
            json!({}),
            &refs,
            ip(2),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "pending credentials must not serve protected reads"
        );
    }
}

#[tokio::test]
async fn pending_mutation_without_the_csrf_header_is_forbidden() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let login_response = login(&harness, "owner@libredev.test", PASSWORD, ip(20)).await;
    let (token, _csrf) = pending_pair(&login_response);
    // The pending cookie is cookie authentication: an unsafe mutation that
    // rides it without the double-submit header is a CSRF attempt, refused
    // by the guard (403) before any MFA handler sees it.
    let bare = vec![("cookie".to_owned(), format!("{MFA_COOKIE}={token}"))];
    let response = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &as_refs(&bare),
        ip(20),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a pending-cookie mutation needs the CSRF header"
    );
    assert_eq!(envelope(response).await["code"], json!("FORBIDDEN"));
}

#[tokio::test]
async fn pending_gate_login_failures_stay_uniform() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let unknown = login(&harness, "nobody@libredev.test", PASSWORD, ip(3)).await;
    let wrong = login(&harness, "owner@libredev.test", "WrongPassword!1", ip(4)).await;
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        envelope(unknown).await,
        envelope(wrong).await,
        "the gate must not become an enumeration oracle: failed logins stay one message"
    );
}

// ---------------------------------------------------------------------------
// Completing the gate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_enroll_and_verify_upgrade_the_session() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let login_response = login(&harness, "owner@libredev.test", PASSWORD, ip(5)).await;
    let (pending, pending_csrf) = pending_pair(&login_response);
    let pending_parsed = tokens::parse(&pending).expect("pending format");

    // Enroll inside the gate: the pending session is a fresh first factor.
    let headers = pending_headers(&pending, &pending_csrf);
    let refs = as_refs(&headers);
    let enroll = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &refs,
        ip(5),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK, "pending enroll is allowed");
    let secret = envelope(enroll).await["secret"]
        .as_str()
        .expect("secret")
        .to_owned();

    let mut verify = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({ "code": current_code(&secret) }),
        &refs,
        ip(5),
    )
    .await;
    assert_eq!(verify.status(), StatusCode::OK, "verify completes the gate");
    let body = body_of(&mut verify).await;
    let new_token = body["session_token"]
        .as_str()
        .expect("completed login returns the session token")
        .to_owned();
    assert_eq!(
        body["recovery_codes"]
            .as_array()
            .expect("recovery codes")
            .len(),
        RECOVERY_CODE_COUNT
    );
    let cookies = set_cookies(&verify);
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("__Host-libredev_session_token=")),
        "the full session cookie arrives only after the second factor"
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("libredev_csrf=")),
        "the CSRF cookie rides the full session"
    );
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{MFA_COOKIE}="))
                && cookie.contains("Max-Age=0")),
        "the pending cookie is cleared on completion"
    );

    let parsed = tokens::parse(&new_token).expect("session format");
    let record = harness
        .auth
        .store()
        .find_token_by_id(parsed.id)
        .await
        .expect("store")
        .expect("session exists");
    assert!(!record.pending_mfa);
    assert!(record.amr.contains(Amr::PWD) && record.amr.contains(Amr::OTP));
    // The pending token is rotated out and can never be replayed.
    let old = harness
        .auth
        .store()
        .find_token_by_id(pending_parsed.id)
        .await
        .expect("store")
        .expect("old record");
    assert!(
        old.revoked_at.is_some(),
        "completion revokes the pending token"
    );

    // The upgraded session works against protected routes.
    let pair = format!("__Host-libredev_session_token={new_token}");
    let headers = owned_headers(&pair, &record.csrf_token.expect("session csrf"));
    let refs = as_refs(&headers);
    let protected = send(
        &harness,
        Method::GET,
        "/api/v1/users/me/tokens",
        json!({}),
        &refs,
        ip(5),
    )
    .await;
    assert_eq!(protected.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Policy refusals and honest `/auth/methods`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn passkey_only_policy_refuses_password_logins_once_enrolled() {
    let harness = harness(MfaSettings {
        passkey_only_when_enrolled: true,
        ..MfaSettings::default()
    });
    let user = seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let mut first = login(&harness, "owner@libredev.test", PASSWORD, ip(6)).await;
    assert_eq!(
        first.status(),
        StatusCode::CREATED,
        "before enrollment the password path still completes"
    );
    assert!(
        body_of(&mut first).await.get("mfa_required").is_none(),
        "a completed login body stays byte-identical to the old shape"
    );
    assert!(
        set_cookies(&first)
            .iter()
            .any(|cookie| cookie.starts_with("__Host-libredev_session_token="))
    );
    seed_passkey(harness.store(), user.id, "laptop-key").await;
    let second = login(&harness, "owner@libredev.test", PASSWORD, ip(7)).await;
    assert_eq!(second.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        envelope(second).await["message"],
        "Password sign-in is disabled for this account because a passkey is enrolled. Sign in with a passkey."
    );
}

#[tokio::test]
async fn require_mfa_oidc_refuses_local_password_logins() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Oidc),
        ..MfaSettings::default()
    });
    seed_user(&harness, "owner@libredev.test", "owner", Role::Owner).await;
    let response = login(&harness, "owner@libredev.test", PASSWORD, ip(8)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        envelope(response).await["message"],
        "This deployment requires signing in through the configured identity provider."
    );
}

#[tokio::test]
async fn methods_report_the_mfa_surface_honestly() {
    let mounted = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        passkey_only_when_enrolled: true,
        ..MfaSettings::default()
    });
    let response = send(
        &mounted,
        Method::GET,
        "/api/v1/auth/methods",
        json!({}),
        &[],
        ip(9),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = envelope(response).await;
    assert_eq!(body["password"], json!(true));
    assert_eq!(
        body["mfa"],
        json!(true),
        "with the module mounted, the gate is promised truthfully"
    );
    assert_eq!(body["passkey_only_when_enrolled"], json!(true));

    let bare = harness_without_mfa();
    let response = send(
        &bare,
        Method::GET,
        "/api/v1/auth/methods",
        json!({}),
        &[],
        ip(10),
    )
    .await;
    let body = envelope(response).await;
    assert_eq!(
        body["mfa"],
        json!(false),
        "without the module no pending gate may be promised"
    );
    assert!(
        body.get("passkey_only_when_enrolled").is_none(),
        "the flag rides the response only when true"
    );
}

// ---------------------------------------------------------------------------
// Administrator factor recovery
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn owner_factor_reset_clears_factors_and_reopens_enrollment() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    let admin = seed_user(&harness, "admin@libredev.test", "admin", Role::Owner).await;
    let member = seed_user(&harness, "member@libredev.test", "member", Role::Member).await;
    seed_totp_and_codes(&harness, member.id, "JBSWY3DPEHPK3PXP").await;
    seed_passkey(harness.store(), member.id, "lost-key").await;

    // Members (including the target themself) never reach the route.
    let (member_pair, member_csrf) = full_session(&harness, &member).await;
    let headers = owned_headers(&member_pair, &member_csrf);
    let refs = as_refs(&headers);
    let forbidden = send(
        &harness,
        Method::DELETE,
        &format!("/api/v1/auth/mfa/factors/{}", member.id),
        json!({}),
        &refs,
        ip(11),
    )
    .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Pending sessions (the mfa cookie alone) are not sessions at all.
    let member_login = login(&harness, "member@libredev.test", PASSWORD, ip(12)).await;
    let (member_pending, member_csrf) = pending_pair(&member_login);
    let headers = pending_headers(&member_pending, &member_csrf);
    let refs = as_refs(&headers);
    let pending_attempt = send(
        &harness,
        Method::DELETE,
        &format!("/api/v1/auth/mfa/factors/{}", member.id),
        json!({}),
        &refs,
        ip(12),
    )
    .await;
    assert_eq!(pending_attempt.status(), StatusCode::UNAUTHORIZED);

    // An owner session without a fresh primary proof steps up.
    let stale = harness
        .auth
        .issue_session(&admin, AuthMethod::Password, Amr::empty(), false)
        .await
        .expect("issue session");
    let pair = format!("__Host-libredev_session_token={}", stale.token);
    let headers = owned_headers(&pair, stale.csrf_token.as_deref().expect("csrf"));
    let refs = as_refs(&headers);
    let challenge = send(
        &harness,
        Method::DELETE,
        &format!("/api/v1/auth/mfa/factors/{}", member.id),
        json!({}),
        &refs,
        ip(13),
    )
    .await;
    assert_eq!(challenge.status(), StatusCode::PRECONDITION_REQUIRED);
    let body = envelope(challenge).await;
    assert_eq!(body["code"], json!("PRECONDITION_REQUIRED"));
    assert_eq!(body["challenge"]["reason"], json!("factor_removal"));

    // Unknown accounts answer 404 instead of a phantom success.
    let (admin_pair, admin_csrf) = full_session(&harness, &admin).await;
    let headers = owned_headers(&admin_pair, &admin_csrf);
    let refs = as_refs(&headers);
    let missing = send(
        &harness,
        Method::DELETE,
        &format!("/api/v1/auth/mfa/factors/{}", Uuid::new_v4()),
        json!({}),
        &refs,
        ip(14),
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // The recovery itself, with passkeys opted in.
    let response = send(
        &harness,
        Method::DELETE,
        &format!(
            "/api/v1/auth/mfa/factors/{}?include_passkeys=true",
            member.id
        ),
        json!({}),
        &refs,
        ip(14),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        envelope(response).await,
        json!({
            "user_id": member.id,
            "totp_cleared": true,
            "recovery_codes_cleared": true,
            "passkeys_deleted": 1,
        })
    );
    let security = harness.store().security(member.id).await.expect("security");
    assert!(
        security
            .as_ref()
            .is_none_or(|row| row.totp_secret.is_empty()),
        "the seed is wiped"
    );
    assert_eq!(
        harness
            .store()
            .count_active_recovery_codes(member.id)
            .await
            .expect("codes"),
        0
    );
    assert!(
        harness
            .store()
            .list_passkeys(member.id)
            .await
            .expect("keys")
            .is_empty()
    );

    // The event is audited with identity and counts, never factor material.
    let event = harness
        .audit
        .events()
        .into_iter()
        .find(|event| {
            event.action == AuditAction::Delete
                && event.resource_type == AuditResourceType::Other("user_mfa_factors".to_owned())
        })
        .expect("factor reset is audited");
    assert_eq!(event.resource_id, member.id.to_string());
    assert_eq!(event.user_id, Some(admin.id));
    assert!(event.is_deleted);
    assert_eq!(event.additional_fields["passkeys_deleted"], json!(1));

    // The recovery promise end to end: with the factors cleared, the still-
    // valid pending session stages a fresh enrollment (before the reset the
    // live TOTP made this a `409`).
    let blocked = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &as_refs(&pending_headers(&member_pending, &member_csrf)),
        ip(12),
    )
    .await;
    assert_eq!(
        blocked.status(),
        StatusCode::OK,
        "after the reset the account can enroll again"
    );
    assert!(envelope(blocked).await["secret"].is_string());
}

#[tokio::test]
async fn recovery_can_opt_out_of_touching_passkeys() {
    let harness = harness(MfaSettings {
        require_mfa: Some(RequiredFactor::Totp),
        ..MfaSettings::default()
    });
    let admin = seed_user(&harness, "admin@libredev.test", "admin", Role::Owner).await;
    let member = seed_user(&harness, "member@libredev.test", "member", Role::Member).await;
    seed_totp_and_codes(&harness, member.id, "JBSWY3DPEHPK3PXP").await;
    seed_passkey(harness.store(), member.id, "kept-key").await;
    let (pair, csrf) = full_session(&harness, &admin).await;
    let headers = owned_headers(&pair, &csrf);
    let refs = as_refs(&headers);
    let response = send(
        &harness,
        Method::DELETE,
        &format!("/api/v1/auth/mfa/factors/{}", member.id),
        json!({}),
        &refs,
        ip(15),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        envelope(response).await,
        json!({
            "user_id": member.id,
            "totp_cleared": true,
            "recovery_codes_cleared": true,
            "passkeys_deleted": 0,
        }),
        "passkeys survive the default recovery so a passwordless user is never stranded"
    );
    assert_eq!(
        harness
            .store()
            .list_passkeys(member.id)
            .await
            .expect("keys")
            .len(),
        1
    );
}
