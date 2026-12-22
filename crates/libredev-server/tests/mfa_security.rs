//! R6-A security posture for the mounted MFA surface: attempt throttles,
//! enumeration parity, and audit redaction.
//!
//! Complements `tests/mfa.rs` (functional spec-10 behavior, which this file
//! deliberately does not import from or edit). Every test drives the public
//! HTTP surface with the in-memory backends, one independent harness per
//! test, and pins security outcomes rather than internals:
//!
//! - `POST /auth/mfa/verify` (both code shapes) charges the shared
//!   per-account and per-IP budget: 10 attempts per fixed minute, then
//!   429 with `Retry-After` (spec 10 rejects persistent lockout; the window
//!   self-clears).
//! - Passkey ceremonies are already budgeted by `MfaService::check_ceremony`
//!   (10/min, per caller IP for public login, per account for enrollment
//!   and pending completion); these tests prove the enforcement rather than
//!   re-implementing it.
//! - Failed second-factor outcomes are indistinguishable per class: unknown
//!   credential, unknown account, counter regression, and spent/invalid/
//!   exhausted recovery codes all answer one status and one message.
//! - Factor-lifecycle audit events (enroll, enable, disable, recovery-code
//!   generation) carry identity only; no TOTP seed, `otpauth://` URI,
//!   recovery code, or session token may appear in any recorded event.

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
use libredev_config::Deployment;
use libredev_server::{
    AppState,
    audit::{AuditAction, AuditRecorder, AuditResourceType, AuditStore, InMemoryStore},
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, Role, UserRecord},
        tokens::TokenHasher,
    },
    mfa::{
        self, MfaService, MfaSettings,
        recovery::RecoveryCodeHasher,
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
/// Spec 10 pins every auth class (and the R6-A verify budget) at this rate.
const ATTEMPT_BUDGET: usize = 10;

// ---------------------------------------------------------------------------
// Mock WebAuthn backend (same fixture model as `tests/mfa.rs`)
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
            counter: input["counter"]
                .as_u64()
                .and_then(|c| u32::try_from(c).ok())
                .unwrap_or(0),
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
        if input.get("reject").and_then(Value::as_bool) == Some(true) {
            return Ok(None);
        }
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
                .and_then(|c| u32::try_from(c).ok())
                .unwrap_or(1),
        })
    }
}

// ---------------------------------------------------------------------------
// Harness: one isolated router, auth service, MFA store, and audit store
// per test. The attempt budgets ride the router mount, so each harness also
// starts with fresh windows; tests stay well under the budget everywhere
// except where exhausting it is the point.
// ---------------------------------------------------------------------------

struct Harness {
    app: Router,
    auth: AuthService,
    mfa_store: Arc<dyn MfaStore>,
    audit: Arc<InMemoryStore>,
}

fn build_harness() -> Harness {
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
        MfaSettings::default(),
    )
    .with_recovery_hasher(RecoveryCodeHasher::test_default());
    let audit = Arc::new(InMemoryStore::new());
    let state = AppState::new(config).with_audit(Arc::new(
        AuditRecorder::new(Arc::clone(&audit) as Arc<dyn AuditStore>).without_exporters(),
    ));
    let merged = Router::new()
        .merge(mfa::mfa_router(service))
        .layer(AddExtensionLayer::new(auth.clone()));
    let app = Router::new()
        .nest("/api/v1", merged)
        .layer(from_fn(libredev_server::middleware::csrf::csrf_guard))
        .with_state(state);
    Harness {
        app,
        auth,
        mfa_store,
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

async fn message(response: Response) -> String {
    envelope(response).await["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn assert_retry_after(response: &Response) {
    let value = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let seconds: u64 = value.parse().unwrap_or_else(|error| {
        panic!("Retry-After must be delta-seconds, got {value:?}: {error}")
    });
    assert!(
        (1..=60).contains(&seconds),
        "Retry-After out of the fixed window: {seconds}"
    );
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

fn as_refs(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

fn pending_cookie(token: &str) -> String {
    format!("{MFA_COOKIE}={token}")
}

/// The full header set for pending-session mutations: the pending cookie
/// rides with its readable CSRF proof, mirrored in `x-csrf-token`
/// (a pending login can still mutate state, so the double-submit applies).
fn pending_headers(token: &str, csrf: &str) -> Vec<(String, String)> {
    vec![
        (
            "cookie".to_owned(),
            format!("{MFA_COOKIE}={token}; libredev_csrf={csrf}"),
        ),
        ("x-csrf-token".to_owned(), csrf.to_owned()),
    ]
}

/// Seed an owner through the service and return the session cookie pair,
/// CSRF token, and record.
async fn bootstrap_owner(harness: &Harness, email: &str) -> (String, String, UserRecord) {
    let hashed = harness
        .auth
        .passwords()
        .hash(PASSWORD)
        .expect("hash password");
    let user = harness
        .auth
        .store()
        .create_user(email, "owner", &hashed, Role::Owner)
        .await
        .expect("seed owner");
    let session = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    (
        format!("__Host-libredev_session_token={}", session.token),
        session.csrf_token.expect("csrf token"),
        user,
    )
}

/// Enroll and confirm TOTP over HTTP; returns the base32 secret and the
/// plaintext recovery codes issued at confirmation.
async fn enroll_and_confirm(
    harness: &Harness,
    session_pair: &str,
    csrf: &str,
    client_ip: IpAddr,
) -> (String, Vec<String>) {
    let headers = owned_headers(session_pair, csrf);
    let refs = as_refs(&headers);
    let enroll = send(
        harness,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &refs,
        client_ip,
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK, "enroll must be accepted");
    let secret = envelope(enroll).await["secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    let code = current_code(&secret);
    let verify = send(
        harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": code}),
        &refs,
        client_ip,
    )
    .await;
    assert_eq!(verify.status(), StatusCode::OK, "confirm must be accepted");
    let codes: Vec<String> = envelope(verify).await["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10, "spec 10 issues ten codes");
    (secret, codes)
}

/// The code the server itself would accept for `secret` right now. The TOTP
/// math is exercised by `tests/mfa.rs` against an independent RFC 6238
/// oracle; here the code only needs to be valid so a throttled request
/// proves the budget, not the cipher.
fn current_code(secret_b32: &str) -> String {
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("post-epoch clock");
    totp::code_at(secret_b32, now).expect("derive code")
}

/// A six-digit code the server must reject at the current step *and* within
/// the +/-1 verification window, chosen deterministically.
fn wrong_code(secret_b32: &str) -> String {
    let now = u64::try_from(chrono::Utc::now().timestamp()).expect("post-epoch clock");
    let forbidden: Vec<String> = [now - 30, now, now + 30]
        .into_iter()
        .map(|step| totp::code_at(secret_b32, step).expect("derive code"))
        .collect();
    ["000000", "000001", "000002"]
        .into_iter()
        .map(str::to_owned)
        .find(|candidate| !forbidden.contains(candidate))
        .expect("one probe code is outside the three-step window")
}

/// Seed a discoverable passkey row.
async fn seed_passkey(store: &Arc<dyn MfaStore>, user_id: Uuid, raw_id: &str, counter: i64) {
    store
        .create_passkey(NewPasskey {
            user_id,
            credential_id: raw_id.as_bytes().to_vec(),
            public_key: json!({"fixture": raw_id}).to_string().into_bytes(),
            nickname: "laptop".to_owned(),
            transports: vec!["internal".to_owned()],
            discoverable: true,
            sign_count: counter,
        })
        .await
        .expect("seed passkey");
}

/// Begin a usernameless login ceremony and return its id.
async fn begin_login(harness: &Harness, client_ip: IpAddr) -> String {
    let response = send(
        harness,
        Method::POST,
        "/api/v1/auth/passkey/begin",
        json!({}),
        &[],
        client_ip,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "login begin");
    envelope(response).await["ceremony_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

// ---------------------------------------------------------------------------
// Attempt throttling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_locks_account_and_caller_after_ten_attempts_in_the_window() {
    let harness = build_harness();
    let ada_ip = ip(1);
    let (session, csrf, _ada) = bootstrap_owner(&harness, "ada@libredev.test").await;
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);

    let enroll = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &refs,
        ada_ip,
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let secret = envelope(enroll).await["secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    let wrong = wrong_code(&secret);

    let mut wrong_messages = Vec::new();
    for attempt in 1..=ATTEMPT_BUDGET {
        let response = send(
            &harness,
            Method::POST,
            "/api/v1/auth/mfa/verify",
            json!({"code": wrong}),
            &refs,
            ada_ip,
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} is a pre-budget wrong-code rejection"
        );
        wrong_messages.push(message(response).await);
    }
    for other in &wrong_messages[1..] {
        assert_eq!(other, &wrong_messages[0], "wrong-code answers are uniform");
    }
    assert_eq!(
        wrong_messages[0], "That code was not accepted.",
        "the budget window rejects with a constant message"
    );

    // The eleventh attempt is refused before the code is examined: even the
    // currently-valid code cannot slip through a spent budget, and the
    // enrollment must remain unconfirmed.
    let valid = current_code(&secret);
    let limited = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": valid}),
        &refs,
        ada_ip,
    )
    .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_retry_after(&limited);
    let body = envelope(limited).await;
    assert_eq!(body["code"], "RATE_LIMITED");
    assert_eq!(body["message"], "Too many verification attempts.");

    let status = send(
        &harness,
        Method::GET,
        "/api/v1/auth/mfa/status",
        json!({}),
        &refs,
        ada_ip,
    )
    .await;
    let status_body = envelope(status).await;
    assert_eq!(status_body["totp_enabled"], json!(false));
    assert_eq!(status_body["totp_staged"], json!(true));

    // A second account sharing the source address inherits the spent IP
    // budget on its very first attempt...
    let bob_headers = member_session(&harness, "bob@libredev.test").await;
    let bob_refs = as_refs(&bob_headers);
    let pooled = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": "123456"}),
        &bob_refs,
        ada_ip,
    )
    .await;
    assert_eq!(
        pooled.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the per-IP budget caps one address spraying accounts"
    );
    // ...while a different address keeps its own budget (a plain 400: bob
    // has no staged enrollment, so the attempt passed the throttle).
    let fresh = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": "123456"}),
        &bob_refs,
        ip(2),
    )
    .await;
    assert_eq!(fresh.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        message(fresh).await,
        "No authenticator enrollment is pending."
    );
}

#[tokio::test]
async fn passkey_ceremonies_are_throttled_per_caller_and_per_account() {
    let harness = build_harness();

    // Public usernameless login: 10/min per caller IP, budget pre-exists in
    // `MfaService::check_ceremony`; this proves the route enforces it.
    let caller = ip(10);
    for _ in 0..ATTEMPT_BUDGET {
        begin_login(&harness, caller).await;
    }
    let limited = send(
        &harness,
        Method::POST,
        "/api/v1/auth/passkey/begin",
        json!({}),
        &[],
        caller,
    )
    .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_retry_after(&limited);
    assert_eq!(envelope(limited).await["code"], "RATE_LIMITED");
    begin_login(&harness, ip(11)).await;

    // Enrollment ceremonies are budgeted per account, so a stolen session
    // cannot farm ceremonies from rotating addresses.
    let (session, csrf, _user) = bootstrap_owner(&harness, "ada@libredev.test").await;
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);
    for _ in 0..ATTEMPT_BUDGET {
        let begin = send(
            &harness,
            Method::POST,
            "/api/v1/auth/webauthn/passkeys",
            json!({}),
            &refs,
            ip(12),
        )
        .await;
        assert_eq!(begin.status(), StatusCode::OK);
    }
    let account_limited = send(
        &harness,
        Method::POST,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &refs,
        ip(13),
    )
    .await;
    assert_eq!(
        account_limited.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the account ceremony budget is independent of the source address"
    );
    assert_retry_after(&account_limited);
}

// ---------------------------------------------------------------------------
// Recovery codes: single use, and one indistinguishable failure message
// ---------------------------------------------------------------------------

#[tokio::test]
async fn spent_invalid_and_exhausted_recovery_codes_are_indistinguishable() {
    let harness = build_harness();
    let client = ip(20);
    let (session, csrf, user) = bootstrap_owner(&harness, "ada@libredev.test").await;
    let (_secret, codes) = enroll_and_confirm(&harness, &session, &csrf, client).await;

    let pending = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let pending_csrf = pending
        .csrf_token
        .clone()
        .expect("pending session CSRF proof");
    let headers = pending_headers(&pending.token, &pending_csrf);
    let accepted = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": codes[0]}),
        &as_refs(&headers),
        client,
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert!(envelope(accepted).await["session_token"].as_str().is_some());
    assert_eq!(
        harness
            .mfa_store
            .count_active_recovery_codes(user.id)
            .await
            .expect("count"),
        9,
        "the consumed code left the active set"
    );

    let pending2 = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let replay_csrf = pending2
        .csrf_token
        .clone()
        .expect("pending session CSRF proof");
    let headers2 = pending_headers(&pending2.token, &replay_csrf);

    let spent = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": codes[0]}),
        &as_refs(&headers2),
        client,
    )
    .await;
    assert_eq!(spent.status(), StatusCode::UNAUTHORIZED);
    let spent_message = message(spent).await;

    let bogus = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": "AAAAA-AAAAA-AAAAA"}),
        &as_refs(&headers2),
        client,
    )
    .await;
    assert_eq!(bogus.status(), StatusCode::UNAUTHORIZED);
    let bogus_message = message(bogus).await;

    // Post-exhaustion: with every remaining code burned, a once-valid code
    // shape answers the identical rejection (no "codes exhausted" oracle).
    harness
        .mfa_store
        .replace_recovery_codes(user.id, &[])
        .await
        .expect("burn remaining codes");
    let exhausted = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": codes[1]}),
        &as_refs(&headers2),
        client,
    )
    .await;
    assert_eq!(exhausted.status(), StatusCode::UNAUTHORIZED);
    let exhausted_message = message(exhausted).await;

    assert_eq!(spent_message, "That recovery code was not accepted.");
    assert_eq!(bogus_message, spent_message, "a wrong code cannot be told");
    assert_eq!(
        exhausted_message, spent_message,
        "an exhausted set cannot be told from a wrong code"
    );
}

// ---------------------------------------------------------------------------
// Enumeration parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_passkey_login_does_not_discriminate_identities() {
    let harness = build_harness();
    let (_pair, _csrf, ada) = bootstrap_owner(&harness, "ada@libredev.test").await;
    let mallory = harness
        .auth
        .store()
        .create_user("mallory@libredev.test", "mallory", "", Role::Member)
        .await
        .expect("seed member");
    seed_passkey(&harness.mfa_store, ada.id, "pk-ada", 0).await;
    seed_passkey(&harness.mfa_store, mallory.id, "pk-mallory", 9).await;

    // Control: a genuine credential completes the same ceremony the probes
    // below fail, so the failures below are about identity, not fixtures.
    let control = begin_login(&harness, ip(30)).await;
    let control = send(
        &harness,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({
            "ceremony_id": control,
            "credential": {"rawId": "pk-ada", "user": ada.id.to_string(), "counter": 3},
        }),
        &[],
        ip(30),
    )
    .await;
    assert_eq!(control.status(), StatusCode::CREATED);

    let arms: [(&str, Value); 4] = [
        (
            "unknown credential under a real account",
            json!({"rawId": "pk-nope", "user": ada.id.to_string(), "counter": 1}),
        ),
        (
            "real credential under an unknown account",
            json!({
                "rawId": "pk-ada",
                "user": Uuid::now_v7().to_string(),
                "counter": 99,
            }),
        ),
        (
            "backend cannot identify the assertion",
            json!({"reject": true, "rawId": "pk-nope", "user": ada.id.to_string(), "counter": 1}),
        ),
        (
            "counter regression (possible cloned credential)",
            json!({"rawId": "pk-mallory", "user": mallory.id.to_string(), "counter": 5}),
        ),
    ];
    let mut probe_messages = Vec::new();
    for (slot, (name, credential)) in arms.into_iter().enumerate() {
        let slot = u8::try_from(31 + slot).expect("within one octet");
        let ceremony = begin_login(&harness, ip(slot)).await;
        let probe = send(
            &harness,
            Method::POST,
            "/api/v1/auth/passkey/finish",
            json!({"ceremony_id": ceremony, "credential": credential}),
            &[],
            ip(slot),
        )
        .await;
        assert_eq!(probe.status(), StatusCode::UNAUTHORIZED, "arm: {name}");
        probe_messages.push((name, message(probe).await));
    }
    for (name, seen) in &probe_messages[1..] {
        assert_eq!(
            seen, &probe_messages[0].1,
            "arm {name} leaks a distinct message"
        );
    }
    // The class constant, pinned as the honest posture.
    assert_eq!(
        probe_messages[0].1, "That passkey response was rejected.",
        "failed assertions answer one constant rejection"
    );

    // A pending session presenting another account's passkey answers the
    // same constant: the gate cannot be used to test credential existence
    // under someone else's account.
    let pending = harness
        .auth
        .issue_session(&ada, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let pending_csrf = pending
        .csrf_token
        .clone()
        .expect("pending session CSRF proof");
    let headers = pending_headers(&pending.token, &pending_csrf);
    let begin = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/passkey/begin",
        json!({}),
        &as_refs(&headers),
        ip(40),
    )
    .await;
    assert_eq!(begin.status(), StatusCode::OK);
    let ceremony = envelope(begin).await["ceremony_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let crossed = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/passkey/finish",
        json!({
            "ceremony_id": ceremony,
            "credential": {"rawId": "pk-mallory", "user": mallory.id.to_string(), "counter": 10},
        }),
        &as_refs(&headers),
        ip(40),
    )
    .await;
    assert_eq!(crossed.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        message(crossed).await,
        "That passkey response was rejected.",
        "cross-account passkeys leak neither existence nor ownership"
    );
}

#[tokio::test]
async fn unauthenticated_gate_probes_answer_one_constant_rejection() {
    let harness = build_harness();
    let (session_pair, _csrf, _user) = bootstrap_owner(&harness, "ada@libredev.test").await;
    let session_token = session_pair
        .split_once('=')
        .expect("cookie pair")
        .1
        .to_owned();

    // None of these distinguish "no such token", "wrong token kind", and
    // "unparseable token": the gate answers one 401 with one message, and
    // a full-session token smuggled through the pending cookie is refused
    // exactly like a non-existent one.
    let cases: [(&str, Option<String>); 4] = [
        ("no credentials", None),
        ("unparseable pending token", Some("not-a-token".to_owned())),
        (
            "unknown pending token",
            Some("at_0191e0f2-0000-7000-8000-000000000000_deadbeefdeadbeefdeadbeef".to_owned()),
        ),
        (
            "full session token in the pending cookie",
            Some(session_token.clone()),
        ),
    ];
    for (name, token) in cases {
        let owned: Vec<(String, String)> =
            token.map_or_default(|token| vec![("cookie".to_owned(), pending_cookie(&token))]);
        let response = send(
            &harness,
            Method::GET,
            "/api/v1/auth/mfa/status",
            json!({}),
            &as_refs(&owned),
            ip(50),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "case: {name}");
        assert_eq!(
            message(response).await,
            "Missing, expired, or invalid credentials.",
            "case: {name}"
        );
    }
}

// ---------------------------------------------------------------------------
// Audit redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn factor_lifecycle_audit_events_carry_no_secret_material() {
    let harness = build_harness();
    let client = ip(60);
    let (session_pair, csrf, user) = bootstrap_owner(&harness, "ada@libredev.test").await;
    let session_token = session_pair.split_once('=').expect("pair").1.to_owned();
    let headers = owned_headers(&session_pair, &csrf);
    let refs = as_refs(&headers);

    let (secret, codes) = enroll_and_confirm(&harness, &session_pair, &csrf, client).await;
    let disabled = send(
        &harness,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        json!({}),
        &refs,
        client,
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::NO_CONTENT);

    let events = harness.audit.events();
    let has = |action: AuditAction, resource: &str| {
        events.iter().any(|event| {
            event.action == action
                && event.resource_type == AuditResourceType::Other(resource.to_owned())
                && event.user_id == Some(user.id)
        })
    };
    assert!(
        has(AuditAction::Create, "user_totp"),
        "staging the enrollment is audited"
    );
    assert!(
        has(AuditAction::Write, "user_totp"),
        "confirming (enabling) the factor is audited"
    );
    assert!(
        has(AuditAction::Delete, "user_totp"),
        "disabling the factor is audited"
    );
    let minted = events
        .iter()
        .find(|event| {
            event.action == AuditAction::Create
                && event.resource_type == AuditResourceType::Other("user_recovery_codes".to_owned())
        })
        .expect("recovery-code generation is audited");
    assert_eq!(
        minted.additional_fields["codes_issued"],
        json!(codes.len()),
        "generation carries the count only"
    );
    for event in events
        .iter()
        .filter(|event| event.resource_type == AuditResourceType::Other("user_totp".to_owned()))
    {
        assert_eq!(event.resource_target, user.username);
    }

    // The redaction proof: nothing secret-bearing appears in any recorded
    // event, rendered as stored (JSON) or as Debug output.
    let dump: String = events
        .iter()
        .map(|event| {
            format!(
                "{}\n{event:?}",
                serde_json::to_string(event).expect("serialize event")
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!dump.contains(&secret), "TOTP seed leaked into audit");
    assert!(!dump.contains("otpauth"), "otpauth URI leaked into audit");
    assert!(
        !dump.contains(&session_token),
        "session token leaked into audit"
    );
    assert!(!dump.contains("argon2"), "hash material leaked into audit");
    for code in &codes {
        assert!(!dump.contains(code), "recovery code leaked into audit");
        assert!(
            !dump.contains(&code.replace('-', "")),
            "normalized recovery code leaked into audit"
        );
    }
    // Positive control: the events are actually there and readable.
    assert!(dump.contains("user_totp"));
    assert!(dump.contains("user_recovery_codes"));
}

/// Issue a member session directly and return owned headers inputs.
async fn member_session(harness: &Harness, email: &str) -> Vec<(String, String)> {
    let hashed = harness
        .auth
        .passwords()
        .hash(PASSWORD)
        .expect("hash password");
    let user = harness
        .auth
        .store()
        .create_user(email, "member", &hashed, Role::Member)
        .await
        .expect("seed member");
    let session = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    owned_headers(
        &format!("__Host-libredev_session_token={}", session.token),
        session.csrf_token.as_deref().expect("csrf token"),
    )
}
