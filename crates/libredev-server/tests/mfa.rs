//! Spec-10 passkey/MFA behavior at the HTTP surface.
//!
//! Drives `mfa::mfa_router` with a mock `WebauthnBackend` (no browser, no
//! FIDO metadata). Ceremony fixtures are plain JSON: `{"rawId": "...",
//! "user": "<uuid>"}` for assertions, plus `reject`/`non_discoverable`
//! switches and a `counter` the mock echoes. TOTP codes are derived
//! in-test with an independent HMAC-SHA1
//! implementation, so the module's `totp-rs` path is cross-checked rather
//! than self-validated.
//!
//! The merge receiver wins on conflicting paths, so the real MFA routes
//! outrank the `authn` 503 stubs without editing them (see the module
//! handoffs for removing the stubs at mount time).

use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::{Extension, Request},
    http::{Method, StatusCode, header},
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{Duration, Utc};
use libredev_config::Deployment;
use libredev_server::mfa::store::{InMemoryMfaStore, MfaStore, NewPasskey};
use libredev_server::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        require_session,
        store::{Amr, AuthMethod, NewToken, Role, TokenKind, UserRecord, UserStatus},
        tokens::{self, TokenHasher},
    },
    mfa::{
        self, AMR_PASSKEY_UV, MfaService, MfaSettings, PrimaryOutcome, RequiredFactor,
        recovery::RecoveryCodeHasher,
        stepup::{self, StepUpMissing},
        webauthn::{
            AuthenticatedAssertion, BegunCeremony, RegisteredCredential, StoredCredential,
            WebauthnBackend, WebauthnFailure,
        },
    },
    middleware::csrf::csrf_guard,
};
use serde_json::{Value, json};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const MFA_COOKIE: &str = "__Host-libredev_mfa";

// ---------------------------------------------------------------------------
// Mock WebAuthn backend
// ---------------------------------------------------------------------------

/// Fixture-driven backend. Login identifies by the `user` field and looks
/// the stored credential up by `rawId`; registration mints a credential id
/// from the submission. `reject` and `non_discoverable` drive the refusal
/// arms; `counter` is echoed as the assertion counter.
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
        if input.get("non_discoverable").and_then(Value::as_bool) == Some(true) {
            return Err(WebauthnFailure::Invalid(
                "credential is not resident (discoverable)".to_owned(),
            ));
        }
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
        if input.get("non_discoverable").and_then(Value::as_bool) == Some(true) {
            return Err(WebauthnFailure::Invalid(
                "credential is not resident (discoverable)".to_owned(),
            ));
        }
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
// Harness
// ---------------------------------------------------------------------------

struct Harness {
    app: Router,
    auth: AuthService,
    mfa_store: Arc<dyn MfaStore>,
    clock_offset: Arc<AtomicI64>,
}

fn build_harness(mutate: fn(&mut MfaSettings)) -> Harness {
    let mut settings = MfaSettings::default();
    mutate(&mut settings);

    let mut config = Deployment::default();
    config.initial_setup.setup_token = None;
    let auth = AuthService::with_hashers(
        Arc::new(InMemoryAuthStore::new()),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let mfa_store: Arc<dyn MfaStore> = Arc::new(InMemoryMfaStore::new());
    let clock_offset = Arc::new(AtomicI64::new(0));
    let service = MfaService::new(
        auth.clone(),
        Arc::clone(&mfa_store),
        Arc::new(MockWebauthn),
        settings,
    )
    .with_recovery_hasher(RecoveryCodeHasher::test_default())
    .with_clock({
        let offset = Arc::clone(&clock_offset);
        move || Utc::now() + Duration::seconds(offset.load(Ordering::SeqCst))
    });
    // Mirror `api_router_with_auth` for the MFA surface: routes under
    // /api/v1, the auth service as a shared extension, and the CSRF guard
    // outside the nest. The primary `auth_router` is deliberately not
    // merged: `Router::merge` panics on the stub routes it will shed when
    // the wiring commit lands. `primary_api` stands in for an ordinary
    // authenticated route so the pending-session gate is observable.
    let merged = Router::new()
        .merge(mfa::mfa_router(service.clone()))
        .route("/users/me/tokens", get(primary_api))
        .layer(AddExtensionLayer::new(auth.clone()));
    let app = Router::new()
        .nest("/api/v1", merged)
        .layer(from_fn(csrf_guard))
        .with_state(AppState::new(config));
    Harness {
        app,
        auth,
        mfa_store,
        clock_offset,
    }
}

/// Stand-in for any ordinary authenticated endpoint: gated by the same
/// `require_session` the production routers apply, so a pending-MFA session
/// (which must only reach `/auth/mfa/*`) fails here with 401.
async fn primary_api(Extension(auth): Extension<AuthService>, request: Request) -> Response {
    match require_session(&auth, &request.into_parts().0).await {
        Ok(_) => "ok".into_response(),
        Err(error) => error.into_response(),
    }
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
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("json")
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

/// Current wall-clock Unix seconds as `u64`, used to mint test TOTP codes at
/// the current step. Panics only if the system clock predates the epoch.
fn now_unix() -> u64 {
    u64::try_from(Utc::now().timestamp()).expect("system clock is at or after the Unix epoch")
}

/// Bootstrap a fresh owner through the service (the HTTP `/bootstrap`
/// route belongs to `auth_router`, which is not merged here); returns the
/// session cookie pair and the CSRF token.
async fn bootstrap_owner(harness: &Harness, email: &str) -> (String, String) {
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
        .expect("bootstrap");
    let session = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    (
        format!("__Host-libredev_session_token={}", session.token),
        session.csrf_token.expect("csrf token"),
    )
}

/// Mint a PAT directly (mirrors `POST /users/me/tokens`); returns the full
/// secret for `Authorization: Bearer` use.
async fn seed_pat(harness: &Harness, email: &str) -> String {
    seed_pat_with_scopes(harness, email, &["libredev:all"]).await
}

/// Mint a PAT with an explicit scope list (plain names plus optional
/// `resource:<uuid>` allow-list entries); returns the bearer secret.
async fn seed_pat_with_scopes(harness: &Harness, email: &str, scopes: &[&str]) -> String {
    let user = harness
        .auth
        .store()
        .find_user_by_email(email)
        .await
        .expect("store")
        .expect("user");
    let (id, secret, full) = tokens::mint("pat").expect("mint pat");
    let hashed_secret = harness
        .auth
        .tokens()
        .hash_secret(&secret)
        .expect("hash pat");
    harness
        .auth
        .store()
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                name: "ci".to_owned(),
                lifetime_secs: 3_600,
                absolute_lifetime_secs: Some(3_600),
                auth_method: AuthMethod::Token,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("create pat");
    full
}

/// Bootstrap a fresh member; returns the session cookie pair and CSRF token.
async fn bootstrap_member(harness: &Harness, email: &str) -> (String, String) {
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
        .expect("member");
    let session = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    (
        format!("__Host-libredev_session_token={}", session.token),
        session.csrf_token.expect("csrf token"),
    )
}

/// Bearer header pair for a PAT secret.
fn bearer_headers(pat: &str) -> Vec<(String, String)> {
    vec![("authorization".to_owned(), format!("Bearer {pat}"))]
}

fn owned_headers(session_pair: &str, csrf: &str) -> Vec<(String, String)> {
    vec![
        // The double-submit guard compares `x-csrf-token` against the
        // `libredev_csrf` cookie, so a session POST carries both.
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

/// Enroll and confirm TOTP over HTTP; returns the base32 secret and the
/// plaintext recovery codes issued at confirmation.
async fn enroll_and_confirm(app: &Router, session_pair: &str, csrf: &str) -> (String, Vec<String>) {
    let headers = owned_headers(session_pair, csrf);
    let refs = as_refs(&headers);
    let enroll = send(
        app,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK, "enroll must be accepted");
    let enroll_body = body_json(enroll).await;
    let secret = enroll_body["secret"].as_str().expect("secret").to_owned();
    assert!(
        enroll_body["otpauth_url"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );

    let code = totp_at(&secret, now_unix());
    let verify = send(
        app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": code}),
        &refs,
    )
    .await;
    assert_eq!(verify.status(), StatusCode::OK, "confirm must be accepted");
    let codes: Vec<String> = body_json(verify).await["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10, "spec 10 issues ten codes");
    (secret, codes)
}

/// Seed a discoverable passkey row directly for `user_id`.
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

/// One begin/finish registration round trip through the HTTP surface.
async fn register_passkey(
    app: &Router,
    headers: &[(String, String)],
    raw_id: &str,
    nickname: &str,
    credential_extra: Value,
) -> Response {
    let refs = as_refs(headers);
    let begin = send(
        app,
        Method::POST,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(begin.status(), StatusCode::OK, "registration begin");
    let ceremony = body_json(begin).await["ceremony_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut credential = json!({"rawId": raw_id});
    if let Some(extra) = credential_extra.as_object() {
        credential.as_object_mut().unwrap().extend(extra.clone());
    }
    send(
        app,
        Method::POST,
        "/api/v1/auth/webauthn/passkeys/finish",
        json!({"ceremony_id": ceremony, "credential": credential, "nickname": nickname}),
        &refs,
    )
    .await
}

/// Begin a usernameless login ceremony and return its id.
async fn begin_login(app: &Router) -> String {
    let response = send(
        app,
        Method::POST,
        "/api/v1/auth/passkey/begin",
        json!({}),
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "login begin");
    body_json(response).await["ceremony_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The pending-MFA cookie pair for a freshly issued pending session.
fn pending_cookie(token: &str) -> String {
    format!("{MFA_COOKIE}={token}")
}

// ---------------------------------------------------------------------------
// Independent TOTP oracle (RFC 6238, SHA-1, six digits, 30-second step)
// ---------------------------------------------------------------------------

fn base32_decode(input: &str) -> Vec<u8> {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut accumulator: u32 = 0;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for symbol in input.trim().to_ascii_uppercase().chars() {
        if symbol == '=' {
            break;
        }
        if symbol == ' ' || symbol == '-' {
            continue;
        }
        // Alphabet indices are 0..32 by construction.
        #[allow(clippy::cast_possible_truncation)]
        let value = ALPHABET
            .find(symbol)
            .unwrap_or_else(|| panic!("invalid base32 symbol {symbol}")) as u32;
        accumulator = (accumulator << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((accumulator >> bits) & 0xFF) as u8);
        }
    }
    out
}

/// Independent RFC 6238 oracle: hand-rolled SHA-1/HMAC so the TOTP tests
/// never trust the implementation under test to validate itself, and so no
/// extra dev-dependency is required.
// Reference SHA-1 is written with its textbook names (h, w, a..e, f, k) and
// index loops; pedantic lints would only obscure the RFC correspondence.
#[allow(
    clippy::many_single_char_names,
    clippy::needless_range_loop,
    clippy::cast_possible_truncation,
    clippy::similar_names
)]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
            h[4].wrapping_add(e),
        ];
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1_digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5C).collect();
    let inner = sha1_digest(&[ipad.as_slice(), msg].concat());
    sha1_digest(&[opad.as_slice(), &inner].concat())
}

fn totp_at(secret_b32: &str, unix: u64) -> String {
    let counter = unix / 30;
    let digest = hmac_sha1(&base32_decode(secret_b32), &counter.to_be_bytes());
    let offset = (digest[19] & 0x0F) as usize;
    let binary = ((u32::from(digest[offset] & 0x7F)) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pat_sessions_are_refused_step_up_with_a_challenge() {
    let harness = build_harness(|_| {});
    bootstrap_owner(&harness, "owner@example.com").await;
    let pat = seed_pat(&harness, "owner@example.com").await;
    let bearer = format!("Bearer {pat}");

    // A PAT has no `pwd`/`otp`/`webauthn` element: enrollment steps up.
    let response = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
    let body = body_json(response).await;
    assert_eq!(body["code"], "PRECONDITION_REQUIRED");
    assert_eq!(body["challenge"]["reason"], "factor_enrollment");
    assert_eq!(body["challenge"]["max_age_secs"], 600);
    assert!(
        body["challenge"]["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("password"))
    );

    // Status does not require step-up: the same PAT reads it fine.
    let status = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/mfa/status",
        json!({}),
        &[("authorization", bearer.as_str())],
    )
    .await;
    assert_eq!(status.status(), StatusCode::OK);
}

#[tokio::test]
async fn usernameless_login_mints_a_webauthn_uv_session() {
    let harness = build_harness(|_| {});
    let user = harness
        .auth
        .store()
        .create_first_owner(
            "ada@example.com",
            "ada",
            &harness.auth.passwords().hash(PASSWORD).unwrap(),
        )
        .await
        .unwrap();
    seed_passkey(&harness.mfa_store, user.id, "pk-ada", 0).await;

    let ceremony = begin_login(&harness.app).await;
    let finish = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": ceremony, "credential": {"rawId": "pk-ada", "user": user.id.to_string(), "counter": 7}}),
        &[],
    )
    .await;
    assert_eq!(finish.status(), StatusCode::CREATED);
    // Cookies: session set, no pending-MFA cookie, counter stamped.
    let cookies = set_cookies(&finish);
    let body = body_json(finish).await;
    let session_token = body["session_token"].as_str().expect("session token");
    assert_ne!(
        cookie_pair(&cookies, "__Host-libredev_session_token"),
        String::new()
    );
    assert_eq!(cookie_pair(&cookies, MFA_COOKIE), String::new());
    let row = harness
        .mfa_store
        .find_passkey_by_credential_id(b"pk-ada")
        .await
        .unwrap()
        .expect("passkey row");
    assert_eq!(row.sign_count, 7);
    assert!(row.last_used_at.is_some());

    // The minted token is a `passkey` session with the webauthn+uv amr.
    let parts = tokens::parse(session_token).expect("token format");
    let record = harness
        .auth
        .store()
        .find_token_by_id(parts.id)
        .await
        .unwrap()
        .expect("session record");
    assert_eq!(record.auth_method, AuthMethod::Passkey);
    assert_eq!(record.amr, AMR_PASSKEY_UV);
    assert!(!record.pending_mfa);

    // An unidentifiable assertion never reaches verification.
    let ceremony = begin_login(&harness.app).await;
    let rejected = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": ceremony, "credential": {"reject": true}}),
        &[],
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ceremonies_are_single_use_unknown_and_expired_all_410() {
    let harness = build_harness(|_| {});
    let (session, csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let user = harness
        .auth
        .store()
        .find_user_by_email("ada@example.com")
        .await
        .unwrap()
        .expect("user");
    seed_passkey(&harness.mfa_store, user.id, "pk-ada", 0).await;

    // Consume one ceremony successfully, then reuse the id: 410.
    let id = begin_login(&harness.app).await;
    let finish = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": id, "credential": {"rawId": "pk-ada", "user": user.id.to_string(), "counter": 1}}),
        &[],
    )
    .await;
    assert_eq!(finish.status(), StatusCode::CREATED);
    let reused = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": id, "credential": {"rawId": "pk-ada", "user": user.id.to_string(), "counter": 2}}),
        &[],
    )
    .await;
    assert_eq!(reused.status(), StatusCode::GONE);
    assert_eq!(body_json(reused).await["code"], "CEREMONY_EXPIRED");

    // Unknown ids are indistinguishable from consumed ones.
    let unknown = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": "00000000-0000-0000-0000-000000000000", "credential": {}}),
        &[],
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::GONE);

    // Expired ceremonies are gone: advance the module clock past the TTL.
    let id = begin_login(&harness.app).await;
    harness.clock_offset.store(400, Ordering::SeqCst);
    let expired = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": id, "credential": {"rawId": "pk-ada", "user": user.id.to_string(), "counter": 3}}),
        &[],
    )
    .await;
    assert_eq!(expired.status(), StatusCode::GONE);
    harness.clock_offset.store(0, Ordering::SeqCst);

    // A login challenge cannot finish on the registration route (403).
    let id = begin_login(&harness.app).await;
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);
    let crossed = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/webauthn/passkeys/finish",
        json!({"ceremony_id": id, "credential": {}, "nickname": "n"}),
        &refs,
    )
    .await;
    assert_eq!(crossed.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn passkey_registration_enforces_cap_and_discoverability() {
    let harness = build_harness(|settings| settings.passkey_cap = 2);
    let (session, csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);

    // Missing nicknames are rejected before the ceremony is consumed.
    let response = register_passkey(&harness.app, &headers, "pk-x", "  ", json!({})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A non-resident credential is refused by the verifier.
    let response = register_passkey(
        &harness.app,
        &headers,
        "pk-nd",
        "phone",
        json!({"non_discoverable": true}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Two keys fit under the cap of two.
    for raw in ["pk-1", "pk-2"] {
        let response = register_passkey(&harness.app, &headers, raw, "key", json!({})).await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    // The third begin reports the cap before minting a challenge.
    let third = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(third.status(), StatusCode::CONFLICT);

    // The list carries the two registered keys, both discoverable.
    let list = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    let body = body_json(list).await;
    let keys = body.as_array().expect("array");
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|key| key["discoverable"] == json!(true)));

    // Self-service deletion works; a second delete is 404.
    let first_id = keys[0]["id"].as_str().unwrap().to_owned();
    let deleted = send(
        &harness.app,
        Method::DELETE,
        &format!("/api/v1/auth/webauthn/passkeys/{first_id}"),
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let again = send(
        &harness.app,
        Method::DELETE,
        &format!("/api/v1/auth/webauthn/passkeys/{first_id}"),
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn totp_verify_refuses_reuse_within_the_used_code_memory() {
    let harness = build_harness(|_| {});
    let (session, csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);

    let enroll = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll_body = body_json(enroll).await;
    let secret = enroll_body["secret"].as_str().unwrap().to_owned();
    assert!(
        enroll_body["otpauth_url"]
            .as_str()
            .unwrap()
            .contains("secret=")
    );

    let now = now_unix();
    let wrong = if totp_at(&secret, now) == "000000" {
        "000001"
    } else {
        "000000"
    };
    let rejected = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": wrong}),
        &refs,
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    let accepted = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": totp_at(&secret, now)}),
        &refs,
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let codes = body_json(accepted).await["recovery_codes"]
        .as_array()
        .expect("codes")
        .clone();
    assert_eq!(codes.len(), 10);

    // Re-presenting the same accepted code is refused like a wrong one.
    let reused = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": totp_at(&secret, now)}),
        &refs,
    )
    .await;
    assert_eq!(reused.status(), StatusCode::UNAUTHORIZED);

    // With the enrollment confirmed, re-verification is no longer a thing.
    let done = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": totp_at(&secret, now + 30)}),
        &refs,
    )
    .await;
    assert_eq!(done.status(), StatusCode::BAD_REQUEST);

    // A second enrollment attempt reports the existing factor.
    let again = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn pending_session_completes_with_recovery_code_exactly_once() {
    let harness = build_harness(|_| {});
    let (session, csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let (_secret, codes) = enroll_and_confirm(&harness.app, &session, &csrf).await;

    let user = harness
        .auth
        .store()
        .find_user_by_email("ada@example.com")
        .await
        .unwrap()
        .expect("user");

    // Mint a pending session the way the login hook will (5-minute TTL,
    // pending flag, and a CSRF proof — the pending cookie is cookie
    // authentication for the MFA mutations).
    let pending = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let pending_csrf = pending
        .csrf_token
        .clone()
        .expect("pending session CSRF proof");
    let cookie = pending_cookie(&pending.token);

    // The gate only routes /auth/mfa/*: ordinary API is a 401.
    let blocked = send(
        &harness.app,
        Method::GET,
        "/api/v1/users/me/tokens",
        json!({}),
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::UNAUTHORIZED);

    // The status route answers for the pending session.
    let status = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/mfa/status",
        json!({}),
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status.status(), StatusCode::OK);
    assert_eq!(body_json(status).await["totp_enabled"], json!(true));

    // Spend one recovery code: the pending session rotates to a full one.
    let pending_headers = owned_headers(&cookie, &pending_csrf);
    let pending_refs = as_refs(&pending_headers);
    let verify = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": codes[0]}),
        &pending_refs,
    )
    .await;
    assert_eq!(verify.status(), StatusCode::OK);
    let verify_body = body_json(verify).await;
    let session_token = verify_body["session_token"]
        .as_str()
        .expect("session token")
        .to_owned();
    assert!(verify_body.get("recovery_codes").is_none());

    // The rotated session is a real one: findable, not pending, amr gained
    // the verifying element while keeping the primary.
    let parts = tokens::parse(&session_token).expect("token format");
    let record = harness
        .auth
        .store()
        .find_token_by_id(parts.id)
        .await
        .unwrap()
        .expect("rotated token");
    assert!(!record.pending_mfa);
    assert!(record.amr.contains(Amr::OTP));
    assert!(record.amr.contains(Amr::PWD));

    // The pending token is revoked and can never be reused.
    let pending_record = harness
        .auth
        .store()
        .find_token_by_id(&pending.record.id)
        .await
        .unwrap()
        .expect("pending record");
    assert!(pending_record.revoked_at.is_some());

    // The spent code is dead: a fresh pending session cannot reuse it.
    let pending2 = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let spent_headers = owned_headers(
        &pending_cookie(&pending2.token),
        pending2.csrf_token.as_deref().expect("pending CSRF proof"),
    );
    let spent = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": codes[0]}),
        &as_refs(&spent_headers),
    )
    .await;
    assert_eq!(spent.status(), StatusCode::UNAUTHORIZED);

    // Recovery codes are not a full-session step-up.
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);
    let misuse = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": codes[1]}),
        &refs,
    )
    .await;
    assert_eq!(misuse.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pending_passkey_assertion_completes_the_gate() {
    let harness = build_harness(|_| {});
    let user = harness
        .auth
        .store()
        .create_first_owner(
            "ada@example.com",
            "ada",
            &harness.auth.passwords().hash(PASSWORD).unwrap(),
        )
        .await
        .unwrap();
    seed_passkey(&harness.mfa_store, user.id, "pk-ada", 0).await;

    let pending = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let headers = owned_headers(
        &pending_cookie(&pending.token),
        pending.csrf_token.as_deref().expect("pending CSRF proof"),
    );
    let refs = as_refs(&headers);

    let begin = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/begin",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(begin.status(), StatusCode::OK);
    let ceremony = body_json(begin).await["ceremony_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let finish = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/finish",
        json!({"ceremony_id": ceremony, "credential": {"rawId": "pk-ada", "user": user.id.to_string(), "counter": 4}}),
        &refs,
    )
    .await;
    assert_eq!(finish.status(), StatusCode::OK);
    let session_token = body_json(finish).await["session_token"]
        .as_str()
        .expect("session token")
        .to_owned();
    let parts = tokens::parse(&session_token).expect("token format");
    let record = harness
        .auth
        .store()
        .find_token_by_id(parts.id)
        .await
        .unwrap()
        .expect("rotated token");
    assert!(!record.pending_mfa);
    // The rotated session keeps the password proof and gains passkey+UV.
    assert!(record.amr.contains(AMR_PASSKEY_UV));
    assert!(record.amr.contains(Amr::PWD));

    // A passkey from another account cannot clear this account's gate.
    let other = harness
        .auth
        .store()
        .create_user("mallory@example.com", "mallory", "", Role::Member)
        .await
        .unwrap();
    seed_passkey(&harness.mfa_store, other.id, "pk-mallory", 0).await;
    let pending = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let headers = owned_headers(
        &pending_cookie(&pending.token),
        pending.csrf_token.as_deref().expect("pending CSRF proof"),
    );
    let refs = as_refs(&headers);
    let begin = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/begin",
        json!({}),
        &refs,
    )
    .await;
    let ceremony = body_json(begin).await["ceremony_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let crossed = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/passkey/finish",
        json!({"ceremony_id": ceremony, "credential": {"rawId": "pk-mallory", "user": other.id.to_string(), "counter": 4}}),
        &refs,
    )
    .await;
    assert_eq!(crossed.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn counter_regression_is_rejected_like_a_cloned_credential() {
    let harness = build_harness(|_| {});
    let user = harness
        .auth
        .store()
        .create_first_owner(
            "ada@example.com",
            "ada",
            &harness.auth.passwords().hash(PASSWORD).unwrap(),
        )
        .await
        .unwrap();
    // The stored counter is ahead of the fresh assertion's.
    seed_passkey(&harness.mfa_store, user.id, "pk-ada", 9).await;

    let ceremony = begin_login(&harness.app).await;
    let finish = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/passkey/finish",
        json!({"ceremony_id": ceremony, "credential": {"rawId": "pk-ada", "user": user.id.to_string(), "counter": 5}}),
        &[],
    )
    .await;
    assert_eq!(finish.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn disable_clears_factor_state_and_requires_a_full_session() {
    let harness = build_harness(|_| {});
    let (session, csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let (secret, _codes) = enroll_and_confirm(&harness.app, &session, &csrf).await;
    let headers = owned_headers(&session, &csrf);
    let refs = as_refs(&headers);

    let user = harness
        .auth
        .store()
        .find_user_by_email("ada@example.com")
        .await
        .unwrap()
        .expect("user");

    // Pending sessions cannot remove factors (with a valid CSRF proof so
    // the refusal below is the auth layer's, not the CSRF guard's).
    let pending = harness
        .auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let disabled_pending = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        json!({}),
        &as_refs(&owned_headers(
            &pending_cookie(&pending.token),
            pending.csrf_token.as_deref().expect("pending CSRF proof"),
        )),
    )
    .await;
    assert_eq!(disabled_pending.status(), StatusCode::UNAUTHORIZED);

    let disabled = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(disabled.status(), StatusCode::NO_CONTENT);

    let status = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/mfa/status",
        json!({}),
        &refs,
    )
    .await;
    let body = body_json(status).await;
    assert_eq!(body["totp_enabled"], json!(false));
    assert_eq!(body["recovery_codes_remaining"], json!(0));

    // The old seed is gone: verification reports nothing is pending.
    let verify = send(
        &harness.app,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        json!({"code": totp_at(&secret, now_unix())}),
        &refs,
    )
    .await;
    assert_eq!(verify.status(), StatusCode::BAD_REQUEST);
    // And the code rows are gone.
    let count = harness
        .mfa_store
        .count_active_recovery_codes(user.id)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn deployment_policy_branches() {
    let auth = AuthService::with_hashers(
        Arc::new(InMemoryAuthStore::new()),
        &Deployment::default(),
        PasswordHasher::new(Argon2Params::test_default()),
        TokenHasher::test_default(),
    );
    let store: Arc<dyn MfaStore> = Arc::new(InMemoryMfaStore::new());
    let base = MfaService::new(
        auth.clone(),
        Arc::clone(&store),
        Arc::new(MockWebauthn),
        MfaSettings::default(),
    );
    let member = |login: AuthMethod| UserRecord {
        id: Uuid::now_v7(),
        email: "ada@example.com".to_owned(),
        username: "ada".to_owned(),
        hashed_password: String::new(),
        login_type: login,
        role: Role::Member,
        status: UserStatus::Active,
        created_at: Utc::now(),
        hashed_otp: None,
        otp_expires_at: None,
    };

    // No policy: primary auth is complete.
    assert_eq!(
        base.primary_outcome(&member(AuthMethod::Password), AuthMethod::Password)
            .await
            .unwrap(),
        PrimaryOutcome::Complete
    );

    // --require-mfa=oidc: only the identity provider is a complete path.
    let oidc_policy = MfaService::new(
        auth.clone(),
        Arc::clone(&store),
        Arc::new(MockWebauthn),
        MfaSettings {
            require_mfa: Some(RequiredFactor::Oidc),
            ..MfaSettings::default()
        },
    );
    assert_eq!(
        oidc_policy
            .primary_outcome(&member(AuthMethod::Oidc), AuthMethod::Oidc)
            .await
            .unwrap(),
        PrimaryOutcome::Complete
    );
    assert_eq!(
        oidc_policy
            .primary_outcome(&member(AuthMethod::Password), AuthMethod::Oidc)
            .await
            .unwrap(),
        PrimaryOutcome::Complete,
        "the verified primary method, not a stale profile field, decides the policy"
    );
    assert!(
        oidc_policy
            .primary_outcome(&member(AuthMethod::Password), AuthMethod::Password)
            .await
            .is_err()
    );
    assert!(
        oidc_policy
            .primary_outcome(&member(AuthMethod::Oidc), AuthMethod::Password)
            .await
            .is_err(),
        "an OIDC profile field must not make a password primary satisfy the policy"
    );

    // --require-mfa=totp: password primaries land in the pending gate;
    // passkey logins are self-contained.
    let totp_policy = MfaService::new(
        auth.clone(),
        Arc::clone(&store),
        Arc::new(MockWebauthn),
        MfaSettings {
            require_mfa: Some(RequiredFactor::Totp),
            ..MfaSettings::default()
        },
    );
    assert_eq!(
        totp_policy
            .primary_outcome(&member(AuthMethod::Password), AuthMethod::Password)
            .await
            .unwrap(),
        PrimaryOutcome::Pending
    );
    assert_eq!(
        totp_policy
            .primary_outcome(&member(AuthMethod::Oidc), AuthMethod::Oidc)
            .await
            .unwrap(),
        PrimaryOutcome::Pending,
        "OIDC is only the primary factor under a TOTP policy"
    );
    assert_eq!(
        totp_policy
            .primary_outcome(&member(AuthMethod::Password), AuthMethod::Passkey)
            .await
            .unwrap(),
        PrimaryOutcome::Complete
    );

    // --passkey-only-when-enrolled: the refusal flips with enrollment.
    let passkey_only = MfaService::new(
        auth.clone(),
        Arc::clone(&store),
        Arc::new(MockWebauthn),
        MfaSettings {
            passkey_only_when_enrolled: true,
            ..MfaSettings::default()
        },
    );
    let member = member(AuthMethod::Password);
    assert!(passkey_only.password_login_refusal(&member).await.is_ok());
    store
        .create_passkey(NewPasskey {
            user_id: member.id,
            credential_id: b"pk".to_vec(),
            public_key: json!({}).to_string().into_bytes(),
            nickname: "laptop".to_owned(),
            transports: vec![],
            discoverable: true,
            sign_count: 0,
        })
        .await
        .unwrap();
    assert!(passkey_only.password_login_refusal(&member).await.is_err());
}

#[tokio::test]
async fn stepup_window_matrix_is_pure_and_closed() {
    // The HTTP 428 path is covered above; pin the remaining matrix arms on
    // the pure gate, including the OIDC arm no HTTP fixture needs.
    let created = Utc::now();
    let token = libredev_server::authn::store::TokenRecord {
        id: "tok".to_owned(),
        user_id: Uuid::now_v7(),
        kind: TokenKind::Session,
        hashed_secret: String::new(),
        scopes: vec![],
        name: "session".to_owned(),
        created_at: created,
        lifetime_secs: 3600,
        last_used_at: None,
        last_used_ip: None,
        expires_at: created + Duration::hours(1),
        absolute_expires_at: None,
        auth_method: AuthMethod::Oidc,
        amr: Amr::empty(),
        revoked_at: None,
        csrf_token: None,
        pending_mfa: false,
    };
    assert_eq!(
        stepup::fresh_primary_proof(&token, created, Duration::seconds(600)),
        Ok(())
    );
    let pat_token = libredev_server::authn::store::TokenRecord {
        auth_method: AuthMethod::Token,
        ..token.clone()
    };
    assert_eq!(
        stepup::fresh_primary_proof(&pat_token, created, Duration::seconds(600)),
        Err(StepUpMissing::NoPrimary)
    );
    // The same OIDC session one second past the window is refused.
    assert_eq!(
        stepup::fresh_primary_proof(
            &token,
            created + Duration::seconds(601),
            Duration::seconds(600)
        ),
        Err(StepUpMissing::TooOld)
    );
}

// ---------------------------------------------------------------------------
// Passkey personal gates and the factor-removal step-up
// ---------------------------------------------------------------------------

#[tokio::test]
async fn passkey_surface_gates_on_the_personal_credential_tiers() {
    let harness = build_harness(|_| {});
    bootstrap_owner(&harness, "ada@example.com").await;
    let ada = harness
        .auth
        .store()
        .find_user_by_email("ada@example.com")
        .await
        .unwrap()
        .expect("user");
    seed_passkey(&harness.mfa_store, ada.id, "pk-ada", 0).await;

    let read_personal = seed_pat_with_scopes(&harness, "ada@example.com", &["read_personal"]).await;
    let update_personal =
        seed_pat_with_scopes(&harness, "ada@example.com", &["update_personal"]).await;
    let read = seed_pat_with_scopes(&harness, "ada@example.com", &["read"]).await;
    let empty = seed_pat_with_scopes(&harness, "ada@example.com", &[]).await;
    let full = seed_pat(&harness, "ada@example.com").await;

    // Listing: `read_personal` and full-scope credentials pass; the generic
    // `read`, the personal-write-only, and the empty credential all fail
    // closed at the credential gate (before any passkey row is read).
    for (name, pat, expected) in [
        ("read_personal", &read_personal, StatusCode::OK),
        ("full scope", &full, StatusCode::OK),
        ("read", &read, StatusCode::FORBIDDEN),
        ("update_personal", &update_personal, StatusCode::FORBIDDEN),
        ("empty", &empty, StatusCode::FORBIDDEN),
    ] {
        let response = send(
            &harness.app,
            Method::GET,
            "/api/v1/auth/webauthn/passkeys",
            json!({}),
            &as_refs(&bearer_headers(pat)),
        )
        .await;
        assert_eq!(response.status(), expected, "list arm: {name}");
    }
    let listed = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &as_refs(&bearer_headers(&read_personal)),
    )
    .await;
    assert_eq!(body_json(listed).await.as_array().expect("rows").len(), 1);

    // Status answers the same read tiers as the listing.
    for (name, pat, expected) in [
        ("read_personal", &read_personal, StatusCode::OK),
        ("read", &read, StatusCode::FORBIDDEN),
        ("empty", &empty, StatusCode::FORBIDDEN),
    ] {
        let status = send(
            &harness.app,
            Method::GET,
            "/api/v1/auth/mfa/status",
            json!({}),
            &as_refs(&bearer_headers(pat)),
        )
        .await;
        assert_eq!(status.status(), expected, "status arm: {name}");
    }

    // Self-deletion needs the personal-write tier: a `read_personal`
    // credential is refused before the step-up and the row stays put.
    let row = harness
        .mfa_store
        .list_passkeys(ada.id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("seeded passkey");
    let refused = send(
        &harness.app,
        Method::DELETE,
        &format!("/api/v1/auth/webauthn/passkeys/{}", row.id),
        json!({}),
        &as_refs(&bearer_headers(&read_personal)),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(
        harness
            .mfa_store
            .find_passkey(row.id)
            .await
            .unwrap()
            .is_some(),
        "a scope-refused delete must not touch the row"
    );

    // A resource-allow-listed personal read pinned to a foreign id fails
    // closed through the engine even though the literal itself passes.
    let pinned = seed_pat_with_scopes(
        &harness,
        "ada@example.com",
        &["read_personal", &format!("resource:{}", Uuid::now_v7())],
    )
    .await;
    let pinned = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &as_refs(&bearer_headers(&pinned)),
    )
    .await;
    assert_eq!(
        pinned.status(),
        StatusCode::FORBIDDEN,
        "an allow-listed personal read must address its own user row"
    );
}

#[tokio::test]
async fn self_passkey_deletion_demands_a_fresh_primary_proof() {
    let harness = build_harness(|_| {});
    let (session, csrf) = bootstrap_member(&harness, "cara@example.com").await;
    let cara = harness
        .auth
        .store()
        .find_user_by_email("cara@example.com")
        .await
        .unwrap()
        .expect("user");
    seed_passkey(&harness.mfa_store, cara.id, "pk-cara", 0).await;
    let row = harness
        .mfa_store
        .list_passkeys(cara.id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("seeded passkey");
    let delete_path = format!("/api/v1/auth/webauthn/passkeys/{}", row.id);

    // A stale session (module clock past the 600s window; the session token
    // itself is well inside its hour lifetime) answers the 428 challenge and
    // the factor survives.
    harness.clock_offset.store(601, Ordering::SeqCst);
    let challenged = send(
        &harness.app,
        Method::DELETE,
        &delete_path,
        json!({}),
        &as_refs(&owned_headers(&session, &csrf)),
    )
    .await;
    assert_eq!(challenged.status(), StatusCode::PRECONDITION_REQUIRED);
    let body = body_json(challenged).await;
    assert_eq!(body["code"], "PRECONDITION_REQUIRED");
    assert_eq!(body["challenge"]["reason"], "factor_removal");
    assert!(
        body["challenge"]["methods"]
            .as_array()
            .unwrap()
            .contains(&json!("password"))
    );
    harness.clock_offset.store(0, Ordering::SeqCst);
    assert!(
        harness
            .mfa_store
            .find_passkey(row.id)
            .await
            .unwrap()
            .is_some(),
        "a refused proof leaves the passkey unchanged"
    );

    // A `update_personal` PAT passes the credential tiers but has no primary
    // `amr` element: it gets the same 428 challenge, never a bypass.
    let update_personal =
        seed_pat_with_scopes(&harness, "cara@example.com", &["update_personal"]).await;
    let pat_challenged = send(
        &harness.app,
        Method::DELETE,
        &delete_path,
        json!({}),
        &as_refs(&bearer_headers(&update_personal)),
    )
    .await;
    assert_eq!(
        pat_challenged.status(),
        StatusCode::PRECONDITION_REQUIRED,
        "PATs must receive the step-up challenge rather than bypass it"
    );
    assert_eq!(
        body_json(pat_challenged).await["challenge"]["reason"],
        "factor_removal"
    );
    assert!(
        harness
            .mfa_store
            .find_passkey(row.id)
            .await
            .unwrap()
            .is_some()
    );

    // A fresh first factor completes the removal.
    let deleted = send(
        &harness.app,
        Method::DELETE,
        &delete_path,
        json!({}),
        &as_refs(&owned_headers(&session, &csrf)),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(harness
        .mfa_store
        .find_passkey(row.id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn cross_user_passkey_deletion_requires_admin_rbac_and_a_fresh_proof() {
    let harness = build_harness(|_| {});
    let (ada_session, ada_csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let ada = harness
        .auth
        .store()
        .find_user_by_email("ada@example.com")
        .await
        .unwrap()
        .expect("ada");
    let _ = (ada_session, ada_csrf);
    seed_passkey(&harness.mfa_store, ada.id, "pk-ada", 0).await;
    let row = harness
        .mfa_store
        .list_passkeys(ada.id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("seeded passkey");
    let delete_path = format!("/api/v1/auth/webauthn/passkeys/{}", row.id);

    // A member without cross-user authority sees the foreign row exactly
    // like an unknown id: same status, same envelope.
    let (cara_session, cara_csrf) = bootstrap_member(&harness, "cara@example.com").await;
    let foreign = send(
        &harness.app,
        Method::DELETE,
        &delete_path,
        json!({}),
        &as_refs(&owned_headers(&cara_session, &cara_csrf)),
    )
    .await;
    let unknown = send(
        &harness.app,
        Method::DELETE,
        &format!("/api/v1/auth/webauthn/passkeys/{}", Uuid::now_v7()),
        json!({}),
        &as_refs(&owned_headers(&cara_session, &cara_csrf)),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(foreign).await["message"],
        body_json(unknown).await["message"],
        "foreign and unknown rows must be indistinguishable"
    );

    // Owner B can recover owner A's stuck key, but only through the same
    // fresh-primary gate as `admin_reset_factors`: first a stale session,
    // then two PAT classes, all refused and all leaving the row in place.
    let (bob_session, bob_csrf) = bootstrap_owner(&harness, "bob@example.com").await;
    harness.clock_offset.store(601, Ordering::SeqCst);
    let stale = send(
        &harness.app,
        Method::DELETE,
        &delete_path,
        json!({}),
        &as_refs(&owned_headers(&bob_session, &bob_csrf)),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::PRECONDITION_REQUIRED);
    assert_eq!(
        body_json(stale).await["challenge"]["reason"],
        "factor_removal"
    );
    harness.clock_offset.store(0, Ordering::SeqCst);

    for (name, pat) in [
        (
            "full scope",
            seed_pat(&harness, "bob@example.com").await,
        ),
        (
            "user:manage",
            seed_pat_with_scopes(&harness, "bob@example.com", &["user:manage"]).await,
        ),
        (
            "user:manage allow-listed",
            seed_pat_with_scopes(
                &harness,
                "bob@example.com",
                &["user:manage", &format!("resource:{}", Uuid::now_v7())],
            )
            .await,
        ),
    ] {
        let response = send(
            &harness.app,
            Method::DELETE,
            &delete_path,
            json!({}),
            &as_refs(&bearer_headers(&pat)),
        )
        .await;
        match name {
            // The allow-list cannot address owner A's row: fail closed with
            // the uniform unknown/foreign 404.
            "user:manage allow-listed" => assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "PAT arm: {name}"
            ),
            _ => assert_eq!(
                response.status(),
                StatusCode::PRECONDITION_REQUIRED,
                "PAT arm: {name}"
            ),
        }
        assert!(
            harness
                .mfa_store
                .find_passkey(row.id)
                .await
                .unwrap()
                .is_some(),
            "refused PAT arm {name} must leave the row unchanged"
        );
    }

    // Fresh proof on the owner's own session completes the recovery delete.
    let deleted = send(
        &harness.app,
        Method::DELETE,
        &delete_path,
        json!({}),
        &as_refs(&owned_headers(&bob_session, &bob_csrf)),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(harness
        .mfa_store
        .find_passkey(row.id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn pending_sessions_keep_their_mfa_only_reach_on_the_passkey_surface() {
    let harness = build_harness(|_| {});
    let (session, csrf) = bootstrap_owner(&harness, "ada@example.com").await;
    let (_secret, _codes) = enroll_and_confirm(&harness.app, &session, &csrf).await;
    let ada = harness
        .auth
        .store()
        .find_user_by_email("ada@example.com")
        .await
        .unwrap()
        .expect("user");
    seed_passkey(&harness.mfa_store, ada.id, "pk-ada", 0).await;
    let row = harness
        .mfa_store
        .list_passkeys(ada.id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("seeded passkey");

    let pending = harness
        .auth
        .issue_session(&ada, AuthMethod::Password, Amr::PWD, true)
        .await
        .expect("pending session");
    let headers = owned_headers(
        &pending_cookie(&pending.token),
        pending.csrf_token.as_deref().expect("pending CSRF proof"),
    );
    let refs = as_refs(&headers);

    // Status stays reachable: the signup gate polls its own factor state.
    let status = send(&harness.app, Method::GET, "/api/v1/auth/mfa/status", json!({}), &refs).await;
    assert_eq!(status.status(), StatusCode::OK);

    // The passkey listing and deletion stay full-session routes: a pending
    // session cannot enumerate or remove factors (401 from `require_session`,
    // not a widened personal gate).
    let list = send(
        &harness.app,
        Method::GET,
        "/api/v1/auth/webauthn/passkeys",
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(list.status(), StatusCode::UNAUTHORIZED);
    let deleted = send(
        &harness.app,
        Method::DELETE,
        &format!("/api/v1/auth/webauthn/passkeys/{}", row.id),
        json!({}),
        &refs,
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::UNAUTHORIZED);
    assert!(
        harness
            .mfa_store
            .find_passkey(row.id)
            .await
            .unwrap()
            .is_some(),
        "the pending refusal never reaches the store"
    );
}
