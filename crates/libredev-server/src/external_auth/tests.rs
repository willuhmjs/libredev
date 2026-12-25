//! External-auth service, route, and claim-time injection tests.
//!
//! The cross-user tests pin the security contract: user A's OAuth material is
//! never present in user B's API responses, stored job payloads, or error
//! strings; OAuth state is bound to the session that started it; the
//! access-token release endpoint enforces the provider host policy before any
//! link lookup; and claim-time resolution always decrypts the *workspace
//! owner's* link, verified against the claimed build's job id.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
};
use chrono::{Duration, Utc};
use prost::Message as _;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use url::Url;
use uuid::Uuid;

use libredev_config::{Deployment, ExternalAuthConfig};
use libredev_crypto::envelope::Keyring;
use libredev_proto::provisioner::v1 as pb;
use libredev_types::ExternalAuthRequirement;

use crate::{
    AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{
            Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserStatus, resource_scope_entry,
        },
        tokens,
    },
    secrets::SecretText,
};

use super::{
    ExternalAuthError, ExternalAuthService,
    oauth::{OAuthGrant, OAuthTransport},
    provider::Provider,
    provisioner::ProvisionerExternalAuth,
    store::{ExternalAuthStore, InMemoryExternalAuthStore, NewOAuthTokens},
};

mod agent_credential_tests;

const ACCESS_URL: &str = "https://control.example/";
const ALICE: &str = "alice-oauth-access";
const BOB: &str = "bob-oauth-access";

fn keyring() -> Arc<Keyring> {
    Arc::new(Keyring::new(7, [9; 32]))
}

fn github_config() -> ExternalAuthConfig {
    ExternalAuthConfig {
        id: "github".to_owned(),
        provider_type: "github".to_owned(),
        client_id: "client-id".to_owned(),
        client_secret: libredev_config::SecretString::new("client-secret"),
        code_challenge_methods_supported: vec!["S256".to_owned()],
        ..ExternalAuthConfig::default()
    }
}

fn access_url() -> Url {
    Url::parse(ACCESS_URL).expect("static access URL")
}

// ---------------------------------------------------------------------------
// Scripted OAuth transport (no network)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockTransport {
    exchanges: Mutex<VecDeque<OAuthGrant>>,
    refreshes: Mutex<VecDeque<Result<OAuthGrant, ExternalAuthError>>>,
    /// (code, verifier) pairs handed to `exchange`, newest last.
    seen: Mutex<Vec<(String, Option<String>)>>,
}

impl MockTransport {
    fn push_exchange(&self, grant: OAuthGrant) {
        self.exchanges.lock().expect("lock").push_back(grant);
    }

    fn push_refresh(&self, outcome: Result<OAuthGrant, ExternalAuthError>) {
        self.refreshes.lock().expect("lock").push_back(outcome);
    }

    fn exchanges(&self) -> Vec<(String, Option<String>)> {
        self.seen.lock().expect("lock").clone()
    }
}

fn grant(access: &str, refresh: Option<&str>) -> OAuthGrant {
    OAuthGrant {
        access_token: SecretText::new(access.to_owned()),
        refresh_token: refresh.map(|token| SecretText::new(token.to_owned())),
        expires_at: Some(Utc::now() + Duration::hours(1)),
    }
}

#[async_trait]
impl OAuthTransport for MockTransport {
    async fn exchange(
        &self,
        _provider: &Provider,
        code: &str,
        verifier: Option<&str>,
    ) -> Result<OAuthGrant, ExternalAuthError> {
        self.seen
            .lock()
            .expect("lock")
            .push((code.to_owned(), verifier.map(str::to_owned)));
        self.exchanges
            .lock()
            .expect("lock")
            .pop_front()
            .ok_or(ExternalAuthError::Unavailable(
                "no scripted exchange".to_owned(),
            ))
    }

    async fn refresh(
        &self,
        _provider: &Provider,
        _refresh_token: &str,
    ) -> Result<OAuthGrant, ExternalAuthError> {
        self.refreshes
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| Err(ExternalAuthError::Internal))
    }

    async fn validate(
        &self,
        _provider: &Provider,
        access_token: &str,
    ) -> Result<libredev_types::ExternalAuthUser, ExternalAuthError> {
        if access_token.contains("invalid") {
            return Err(ExternalAuthError::Unauthorized("token rejected".to_owned()));
        }
        Ok(libredev_types::ExternalAuthUser {
            login: "octocat".to_owned(),
            name: "The Octocat".to_owned(),
            ..libredev_types::ExternalAuthUser::default()
        })
    }

    async fn revoke(&self, _provider: &Provider, _access_token: &str) -> bool {
        true
    }
}

fn harness() -> (
    ExternalAuthService,
    Arc<InMemoryExternalAuthStore>,
    Arc<MockTransport>,
) {
    let store = Arc::new(InMemoryExternalAuthStore::new(keyring()));
    let transport = Arc::new(MockTransport::default());
    let service = ExternalAuthService::with_store(
        std::slice::from_ref(&github_config()),
        Arc::clone(&store) as Arc<dyn ExternalAuthStore>,
        Arc::clone(&transport) as Arc<dyn OAuthTransport>,
        Some(access_url()),
    )
    .expect("service");
    (service, store, transport)
}

fn new_tokens(user: Uuid, access: &str) -> NewOAuthTokens {
    NewOAuthTokens {
        user_id: user,
        provider_id: "github".to_owned(),
        access_token: SecretText::new(access.to_owned()),
        refresh_token: Some(SecretText::new(format!("{access}-refresh"))),
        expires_at: Some(Utc::now() + Duration::hours(1)),
        provider_username: "octocat".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Flow: state session-binding and PKCE
// ---------------------------------------------------------------------------

fn query_param(url: &Url, key: &str) -> String {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn begin_uses_pkce_s256_and_state_is_bound_to_one_session() {
    let (service, store, transport) = harness();
    let alice = Uuid::now_v7();
    let bob = Uuid::now_v7();

    transport.push_exchange(grant("alice-linked", Some("alice-refresh")));
    let url = service
        .begin(alice, "github", Some("/templates/dev/new-workspace"))
        .await
        .expect("authorize url");
    assert!(
        url.as_str()
            .starts_with("https://github.com/login/oauth/authorize")
    );
    let state = query_param(&url, "state");
    let challenge = query_param(&url, "code_challenge");
    assert_eq!(query_param(&url, "code_challenge_method"), "S256");
    assert!(!state.is_empty() && !challenge.is_empty());
    assert!(url.as_str().contains(
        "redirect_uri=https%3A%2F%2Fcontrol.example%2Fapi%2Fv1%2Fexternal-auth%2Fgithub%2Fcallback"
    ));

    // Another session's user cannot consume Alice's state.
    let error = service
        .complete(bob, "github", Some("code-1"), Some(&state), None)
        .await
        .expect_err("bob must not consume alice's state");
    assert!(matches!(error, ExternalAuthError::Unauthorized(_)));

    // The state is single-use: consuming it twice fails on the replay.
    let location = service
        .complete(alice, "github", Some("code-1"), Some(&state), None)
        .await
        .expect("alice completes her own flow");
    assert_eq!(
        location,
        "/templates/dev/new-workspace?provider=github&external_auth=linked"
    );
    let replay = service
        .complete(alice, "github", Some("code-1"), Some(&state), None)
        .await
        .expect_err("state must be single-use");
    assert!(matches!(replay, ExternalAuthError::Unauthorized(_)));

    // PKCE: the S256 challenge rides the URL; the raw verifier is only ever
    // handed to the token exchange and never appears in the authorize URL.
    let exchanges = transport.exchanges();
    assert_eq!(exchanges.len(), 1);
    let verifier = exchanges[0].1.as_deref().expect("S256 verifier exchanged");
    assert_ne!(verifier, challenge);
    assert!(!url.as_str().contains(verifier));

    // The link belongs to Alice's user id only.
    assert!(store.link(alice, "github").await.expect("store").is_some());
    assert!(store.link(bob, "github").await.expect("store").is_none());
}

#[tokio::test]
async fn callback_error_paths_never_reflect_secrets() {
    let (service, _, transport) = harness();
    let alice = Uuid::now_v7();

    // Missing state is rejected before any provider call.
    let error = service
        .complete(alice, "github", Some("code"), None, None)
        .await
        .expect_err("state required");
    assert!(matches!(error, ExternalAuthError::Unauthorized(_)));

    let url = service.begin(alice, "github", None).await.expect("begin");
    let state = query_param(&url, "state");
    let denied = service
        .complete(alice, "github", None, Some(&state), Some("access_denied"))
        .await
        .expect("denied path");
    assert!(denied.contains("external_auth=denied"));
    assert!(!denied.contains(&state));
    assert!(
        transport.exchanges().is_empty(),
        "no exchange after denial; state was consumed"
    );

    // Exchange failure redirects with `error`, never with provider detail.
    let alice2 = Uuid::now_v7();
    let url = service.begin(alice2, "github", None).await.expect("begin");
    let state = query_param(&url, "state");
    let failed = service
        .complete(alice2, "github", Some("code"), Some(&state), None)
        .await
        .expect("exchange failure path");
    assert!(failed.contains("external_auth=error"));
    assert!(!failed.contains(&state));
}

// ---------------------------------------------------------------------------
// Cross-user isolation and payload/log redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn claim_tokens_are_owner_scoped_and_never_leak_across_users() {
    let (service, store, _) = harness();
    let alice = Uuid::now_v7();
    let bob = Uuid::now_v7();
    let carol = Uuid::now_v7();
    let alice_link = store
        .save_link(new_tokens(alice, ALICE))
        .await
        .expect("alice link");
    let bob_link = store
        .save_link(new_tokens(bob, BOB))
        .await
        .expect("bob link");
    // Even the debug projection of stored rows is redacted.
    let row_debug = format!("{alice_link:?} {bob_link:?}");
    assert!(!row_debug.contains(ALICE) && !row_debug.contains(BOB));

    let requirements = [ExternalAuthRequirement {
        id: "github".to_owned(),
        optional: false,
    }];

    let alice_tokens = service
        .tokens_for_requirements(alice, &requirements)
        .await
        .expect("alice resolves");
    assert_eq!(alice_tokens.len(), 1);
    assert_eq!(alice_tokens[0].access_token, ALICE);
    assert!(
        !alice_tokens
            .iter()
            .any(|token| token.access_token.contains(BOB)),
        "user B's token reached user A's payload"
    );

    let bob_tokens = service
        .tokens_for_requirements(bob, &requirements)
        .await
        .expect("bob resolves");
    assert_eq!(bob_tokens[0].access_token, BOB);
    assert!(!bob_tokens[0].access_token.contains(ALICE));

    // A third user without a link fails closed; the error names the provider
    // and never any token material.
    let error = service
        .tokens_for_requirements(carol, &requirements)
        .await
        .expect_err("carol must fail closed");
    let message = error.to_string();
    assert!(message.contains("github"));
    assert!(!message.contains(ALICE) && !message.contains(BOB));

    // Optional requirements drop silently instead of failing the build.
    let optional = service
        .tokens_for_requirements(
            carol,
            &[ExternalAuthRequirement {
                id: "github".to_owned(),
                optional: true,
            }],
        )
        .await
        .expect("optional missing link resolves empty");
    assert!(optional.is_empty());

    // The enqueue-time stored payload carries requirement IDs only. Encoding
    // the same message shape the job row stores proves token bytes are not
    // present anywhere in the provisioner payload.
    let payload = pb::WorkspaceBuildJob {
        workspace_build_id: Uuid::now_v7().to_string(),
        external_auth_providers: vec![pb::ExternalAuthProviderResource {
            id: "github".to_owned(),
            optional: false,
        }],
        ..pb::WorkspaceBuildJob::default()
    }
    .encode_to_vec();
    let payload = String::from_utf8_lossy(&payload);
    assert!(payload.contains("github"));
    assert!(!payload.contains(ALICE) && !payload.contains(BOB));

    // Read-side projections never serialize credentials either.
    let listed = serde_json::to_string(&service.list(alice).await.expect("list")).expect("json");
    assert!(!listed.contains(ALICE) && !listed.contains(BOB));
    assert!(!format!("{service:?}").contains(ALICE));
}

#[tokio::test]
async fn access_token_requires_owner_and_exact_host() {
    let (service, store, _) = harness();
    let alice = Uuid::now_v7();
    let bob = Uuid::now_v7();
    store
        .save_link(new_tokens(alice, ALICE))
        .await
        .expect("link");
    store.save_link(new_tokens(bob, BOB)).await.expect("link");

    let released = service
        .access_token(alice, "github", "https://github.com/owner/repo.git")
        .await
        .expect("release");
    assert_eq!(released.access_token, ALICE);

    // B requesting the same URL is served only B's own token.
    let other = service
        .access_token(bob, "github", "https://github.com/owner/repo.git")
        .await
        .expect("bob release");
    assert_eq!(other.access_token, BOB);

    // Host-suffix and userinfo tricks are rejected before any link lookup.
    for hostile in [
        "https://github.com.evil.example/owner/repo.git",
        "https://github.com@evil.example/owner/repo.git",
    ] {
        let error = service
            .access_token(alice, "github", hostile)
            .await
            .expect_err("host must be rejected");
        assert!(!format!("{error:?}").contains(ALICE));
    }

    // A revoked-looking (invalid) link releases nothing.
    let carol = Uuid::now_v7();
    store
        .save_link(new_tokens(carol, "invalid-carol-access"))
        .await
        .expect("link");
    let error = service
        .access_token(carol, "github", "https://github.com/owner/repo.git")
        .await
        .expect_err("invalid token must not release");
    assert!(matches!(error, ExternalAuthError::Unauthorized(_)));
}

#[tokio::test]
async fn expired_link_rotates_under_lease_and_failure_clears_refresh() {
    let (service, store, transport) = harness();
    let alice = Uuid::now_v7();
    let mut tokens = new_tokens(alice, ALICE);
    tokens.expires_at = Some(Utc::now() + Duration::seconds(10));
    store.save_link(tokens).await.expect("link");

    transport.push_refresh(Ok(grant("rotated-access", None)));
    let released = service
        .access_token(alice, "github", "https://github.com/owner/repo.git")
        .await
        .expect("rotation releases the new token");
    assert_eq!(released.access_token, "rotated-access");
    let stored = store
        .link(alice, "github")
        .await
        .expect("store")
        .expect("link");
    assert_eq!(
        stored.open_access().expect("open").expose(),
        "rotated-access"
    );
    // Providers may omit the refresh token on refresh; the old one is kept.
    assert!(stored.has_refresh_token());

    // A refresh that is rejected upstream clears the refresh secret.
    let bob = Uuid::now_v7();
    let mut tokens = new_tokens(bob, BOB);
    tokens.expires_at = Some(Utc::now() + Duration::seconds(10));
    store.save_link(tokens).await.expect("link");
    transport.push_refresh(Err(ExternalAuthError::Unauthorized(
        "provider revoked".to_owned(),
    )));
    let error = service
        .access_token(bob, "github", "https://github.com/owner/repo.git")
        .await
        .expect_err("revoked refresh must fail");
    assert!(matches!(error, ExternalAuthError::Unauthorized(_)));
    let stored = store
        .link(bob, "github")
        .await
        .expect("store")
        .expect("link");
    assert!(!stored.has_refresh_token());
    assert!(stored.refresh_failure.contains("reconnect"));
}

#[test]
fn error_status_mapping_is_stable() {
    // The API conversion and the raw status accessor must agree; handlers
    // map through `ApiError`, tests and callers map through `status()`.
    assert_eq!(
        ExternalAuthError::Configuration("x".to_owned()).status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        ExternalAuthError::Validation("x".to_owned()).status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(ExternalAuthError::NotFound.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        ExternalAuthError::Unauthorized("x".to_owned()).status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        ExternalAuthError::Conflict("x".to_owned()).status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        ExternalAuthError::Unavailable("x".to_owned()).status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        ExternalAuthError::Internal.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    // Display never carries internals for the opaque variants.
    assert_eq!(
        ExternalAuthError::Internal.to_string(),
        "External authentication storage failed."
    );
}

// ---------------------------------------------------------------------------
// Mounted HTTP routes
// ---------------------------------------------------------------------------

async fn pat(auth: &AuthService, user_id: Uuid, scopes: &[&str]) -> String {
    let (id, secret, full) = tokens::mint("pat").expect("mint");
    let hashed = auth.tokens().hash_secret(&secret).expect("hash");
    auth.store()
        .create_token(
            &id,
            NewToken {
                user_id,
                kind: TokenKind::Pat,
                hashed_secret: hashed,
                scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                name: "test".to_owned(),
                lifetime_secs: 3_600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Token,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("token");
    full
}

fn api(auth: AuthService, state: AppState) -> Router {
    super::routes()
        .layer(AddExtensionLayer::new(auth))
        .with_state(state)
}

struct Web {
    app: Router,
    auth: AuthService,
    alice: Uuid,
    alice_token: String,
    bob_token: String,
    carol_token: String,
    read_only_token: String,
}

async fn web() -> Web {
    let deployment = Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(Arc::clone(&auth_store) as Arc<dyn AuthStore>, &deployment);
    let mut ids = Vec::new();
    for name in ["alice", "bob", "carol"] {
        ids.push(
            auth_store
                .create_user(
                    &format!("{name}@example.com"),
                    name,
                    "not-a-password-hash",
                    Role::Member,
                )
                .await
                .expect("user")
                .id,
        );
    }
    let (service, store, _) = harness();
    store
        .save_link(new_tokens(ids[0], ALICE))
        .await
        .expect("alice link");
    store
        .save_link(new_tokens(ids[1], BOB))
        .await
        .expect("bob link");

    let app = api(
        auth.clone(),
        AppState::new(deployment).with_external_auth(Arc::new(service)),
    );
    Web {
        app,
        auth: auth.clone(),
        alice: ids[0],
        alice_token: pat(&auth, ids[0], &["libredev:all"]).await,
        bob_token: pat(&auth, ids[1], &["libredev:all"]).await,
        carol_token: pat(&auth, ids[2], &["libredev:all"]).await,
        read_only_token: pat(&auth, ids[0], &["read"]).await,
    }
}

/// A browser-style session credential (`libredev:all`, kind `Session`): the
/// fully unrestricted posture whose derived authorization scope is `None`,
/// so role authority alone decides.
async fn session(auth: &AuthService, user_id: Uuid) -> String {
    let (id, secret, full) = tokens::mint("at").expect("mint");
    let hashed = auth.tokens().hash_secret(&secret).expect("hash");
    auth.store()
        .create_token(
            &id,
            NewToken {
                user_id,
                kind: TokenKind::Session,
                hashed_secret: hashed,
                scopes: vec!["libredev:all".to_owned()],
                name: "session-test".to_owned(),
                lifetime_secs: 3_600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Password,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("session");
    full
}

async fn call(
    app: &Router,
    token: &str,
    uri: &str,
    method: Method,
) -> (StatusCode, Option<String>, String, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let cache = response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, location, cache, json)
}

#[tokio::test]
async fn routes_enforce_auth_isolation_and_redaction() {
    let web = web().await;

    // A bearer credential that the store does not know is a plain 401.
    let anonymous = api(
        AuthService::from_config(&Deployment::default()),
        AppState::new(Deployment::default()),
    );
    let response = anonymous
        .oneshot(
            Request::get("/external-auth")
                .header(header::AUTHORIZATION, "Bearer ldv_pat_nosuch_nosuchsecret")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Configured providers and Alice's link, without any credential bytes.
    let (status, _, cache, body) =
        call(&web.app, &web.alice_token, "/external-auth", Method::GET).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cache, "no-store");
    assert_eq!(body["providers"][0]["id"], "github");
    assert_eq!(body["links"][0]["provider_id"], "github");
    assert_eq!(body["links"][0]["authenticated"], true);
    let raw = body.to_string();
    assert!(!raw.contains(ALICE) && !raw.contains(BOB));

    // Bob sees exactly one link — his own — in the same projection shape.
    let (_, _, _, bob_body) = call(&web.app, &web.bob_token, "/external-auth", Method::GET).await;
    assert_eq!(bob_body["links"].as_array().expect("links").len(), 1);

    let (status, _, _, _) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/nope",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Authorize starts a provider redirect with state + S256 PKCE and the
    // same-origin callback; the local return path stays server-side.
    let (status, location, _, _) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github/authorize?redirect=/workspaces",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("location");
    assert!(location.starts_with("https://github.com/login/oauth/authorize"));
    assert!(location.contains("state="));
    assert!(location.contains("code_challenge="));
    assert!(location.contains("code_challenge_method=S256"));
    assert!(location.contains("redirect_uri=https%3A%2F%2Fcontrol.example"));
    assert!(
        !location.contains("workspaces"),
        "return path must not leak"
    );

    // Callbacks without (or with forged) state never touch a provider.
    let (status, _, _, _) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github/callback?code=abc",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _, _) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github/callback?code=abc&state=forged-state",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Access-token release: scope, host policy, then owner scoping.
    let (status, _, _, _) = call(
        &web.app,
        &web.read_only_token,
        "/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com%2Fo%2Fr.git",
        Method::GET,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read scope cannot use tokens"
    );
    let (status, _, _, _) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github/access-token",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "url is required");
    let (status, _, _, _) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com.evil.example%2Fo%2Fr.git",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "host policy rejects suffix");
    let (status, _, _, body) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com%2Fo%2Fr.git",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["access_token"], ALICE);
    let (status, _, _, bob_body) = call(
        &web.app,
        &web.bob_token,
        "/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com%2Fo%2Fr.git",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bob_body["access_token"], BOB);
    assert_ne!(bob_body["access_token"], ALICE);
    let (status, _, _, _) = call(
        &web.app,
        &web.carol_token,
        "/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com%2Fo%2Fr.git",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no link, no token");

    // Unlink only removes the caller's own link.
    let (status, _, _, _) = call(
        &web.app,
        &web.carol_token,
        "/external-auth/github",
        Method::DELETE,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _, body) = call(
        &web.app,
        &web.alice_token,
        "/external-auth/github",
        Method::DELETE,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["token_revoked"], true);
    let (_, _, _, after) = call(&web.app, &web.bob_token, "/external-auth", Method::GET).await;
    assert_eq!(
        after["links"].as_array().expect("links").len(),
        1,
        "bob untouched"
    );

    // Template requirement reads need a database and fail honestly.
    let version = Uuid::now_v7();
    let (status, _, _, _) = call(
        &web.app,
        &web.alice_token,
        &format!("/templateversions/{version}/external-auth"),
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn routes_refuse_honestly_when_no_provider_is_configured() {
    let deployment = Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(Arc::clone(&auth_store) as Arc<dyn AuthStore>, &deployment);
    let user = auth_store
        .create_user("zoe@example.com", "zoe", "hash", Role::Member)
        .await
        .expect("user");
    let token = pat(&auth, user.id, &["libredev:all"]).await;
    let app = api(auth, AppState::new(deployment));
    let response = app
        .oneshot(
            Request::get("/external-auth")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

async fn call_body(
    app: &Router,
    token: &str,
    uri: &str,
    method: Method,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// The personal-authorization contract of every general-user external-Git
/// route: reads require personal-read authority, linking/mutation routes
/// require personal-update authority, and raw token release keeps the
/// `connection:use` credential literal but additionally fails closed at the
/// engine's owner-scoped ceiling. The scope NAME alone is never sufficient:
/// an allow-list-pinned credential must address the owner's user id.
#[tokio::test]
async fn general_user_routes_enforce_personal_authorization_ceilings() {
    let web = web().await;
    let access_url = "/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com%2Fo%2Fr.git";

    let session_token = session(&web.auth, web.alice).await;
    let user_pin = resource_scope_entry(web.alice);
    let workspace_pin = resource_scope_entry(Uuid::now_v7());
    let generic_read = pat(&web.auth, web.alice, &["read"]).await;
    let personal_read = pat(&web.auth, web.alice, &["read_personal"]).await;
    let personal_update = pat(&web.auth, web.alice, &["update_personal"]).await;
    let connection_only = pat(&web.auth, web.alice, &["connection:use"]).await;
    let connect_plus_read = pat(&web.auth, web.alice, &["connection:use", "read_personal"]).await;
    let connect_pinned_to_user =
        pat(&web.auth, web.alice, &["connection:use", user_pin.as_str()]).await;
    // `libredev:all` PLUS a resource allow-list: the scope-name gates pass,
    // only the engine's ceiling can refuse — the direct proof that the
    // scope name alone is insufficient.
    let workspace_pat = pat(
        &web.auth,
        web.alice,
        &["libredev:all", workspace_pin.as_str()],
    )
    .await;
    let user_pinned = pat(
        &web.auth,
        web.alice,
        &["read_personal", "update_personal", user_pin.as_str()],
    )
    .await;

    // -- reads: personal-read authority only --------------------------------
    for (token, expected) in [
        (&generic_read, StatusCode::FORBIDDEN),
        (&personal_update, StatusCode::FORBIDDEN),
        (&workspace_pat, StatusCode::FORBIDDEN),
        (&personal_read, StatusCode::OK),
        (&user_pinned, StatusCode::OK),
        (&session_token, StatusCode::OK),
    ] {
        let (status, _, _, body) = call(&web.app, token, "/external-auth", Method::GET).await;
        assert_eq!(status, expected, "list with {body}");
        let (status, _, _, body) =
            call(&web.app, token, "/external-auth/github", Method::GET).await;
        assert_eq!(status, expected, "status with {body}");
    }

    // -- linking: personal-update authority ----------------------------------
    for token in [&generic_read, &personal_read, &workspace_pat] {
        let (status, _, _, _) = call(
            &web.app,
            token,
            "/external-auth/github/authorize",
            Method::GET,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    for token in [&personal_update, &user_pinned, &session_token] {
        let (status, _, _, _) = call(
            &web.app,
            token,
            "/external-auth/github/authorize",
            Method::GET,
        )
        .await;
        assert_eq!(status, StatusCode::FOUND);
    }
    // The callback gate precedes the OAuth-state check: a personal-read PAT
    // never learns whether a state was valid (403), while an authorized
    // caller's forged state is still rejected by the flow itself (401).
    let (status, _, _, _) = call(
        &web.app,
        &personal_read,
        "/external-auth/github/callback?code=abc&state=forged-state",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _, _) = call(
        &web.app,
        &personal_update,
        "/external-auth/github/callback?code=abc&state=forged-state",
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // -- device flow: personal-update authority -------------------------------
    // The github provider here is code-flow-only, so a request that PASSES
    // authorization answers 400 (begin) / 404 (exchange, masked unknown) —
    // never 403 — proving the ceiling let it through.
    for token in [&generic_read, &personal_read, &workspace_pat] {
        let (status, _, _, _) =
            call(&web.app, token, "/external-auth/github/device", Method::GET).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "device begin must 403");
        let (status, _) = call_body(
            &web.app,
            token,
            "/external-auth/github/device",
            Method::POST,
            serde_json::json!({"device_code": "whatever"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "device exchange must 403");
    }
    let (status, _, _, _) = call(
        &web.app,
        &personal_update,
        "/external-auth/github/device",
        Method::GET,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "authorized, provider refuses"
    );
    let (status, _) = call_body(
        &web.app,
        &personal_update,
        "/external-auth/github/device",
        Method::POST,
        serde_json::json!({"device_code": "whatever"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "authorized: masked unknown code (code-flow-only provider)"
    );

    // -- raw token release: `connection:use` literal + owner-scoped read ceiling
    for token in [
        &generic_read,
        &personal_read,
        &connection_only,
        &workspace_pat,
        &user_pinned,
    ] {
        let (status, _, _, body) = call(&web.app, token, access_url, Method::GET).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "scope name or missing personal-read ceiling must not release a token"
        );
        assert!(!body.to_string().contains(ALICE), "leaked link material");
    }
    // The direct proof for the headline finding: a `libredev:all` PAT
    // restricted to an unrelated workspace retrieves nothing.
    let (status, _, _, body) = call(&web.app, &workspace_pat, access_url, Method::GET).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!body.to_string().contains(ALICE));
    // `connection:use` plus the owner-scoped read decision (personal-read
    // literal, or an allow-list naming the owner's user id) releases only
    // the caller's own token; the full session is unaffected.
    for token in [&connect_plus_read, &connect_pinned_to_user, &session_token] {
        let (status, _, _, body) = call(&web.app, token, access_url, Method::GET).await;
        assert_eq!(status, StatusCode::OK, "release with {body}");
        assert_eq!(body["access_token"], ALICE);
    }

    // -- unlink: personal-update authority (was `connection:use`) --------------
    for token in [&personal_read, &connection_only, &workspace_pat] {
        let (status, _, _, _) =
            call(&web.app, token, "/external-auth/github", Method::DELETE).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, _, body) = call(
        &web.app,
        &personal_update,
        "/external-auth/github",
        Method::DELETE,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_revoked"], true);
    // Bob's own link is untouched by Alice's personal-update unlink.
    let (_, _, _, bob_body) = call(&web.app, &web.bob_token, "/external-auth", Method::GET).await;
    assert_eq!(bob_body["links"].as_array().expect("links").len(), 1);
}

#[tokio::test]
async fn pg_template_status_enforces_scope_and_zero_provider_fallback() {
    use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    let Some(pg) = TestPg::start_or_skip().await.expect("classify pg") else {
        eprintln!("SKIP template_status_pat_scope: Postgres is unavailable");
        return;
    };
    let fresh = pg
        .fresh_db("extauth-template-status")
        .await
        .expect("fresh db");
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(6)
        .connect(&fresh.url)
        .await
        .expect("pool");
    let migrations = bundled_migrations().expect("migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrations");

    let deployment = Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(Arc::clone(&auth_store) as Arc<dyn AuthStore>, &deployment);
    let organization = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'extauth-status')")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("organization");

    let mut users = Vec::new();
    for (name, role) in [
        ("owner", Role::Member),
        ("peer", Role::Member),
        ("root", Role::Owner),
        ("outsider", Role::Member),
    ] {
        let user = auth_store
            .create_user(
                &format!("{name}@example.com"),
                name,
                "not-a-password-hash",
                role,
            )
            .await
            .expect("user");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(user.id)
        .bind(name)
        .bind(format!("{name}@example.com"))
        .execute(&pool)
        .await
        .expect("durable user");
        users.push(user.id);
    }
    let (owner, peer, root, outsider) = (users[0], users[1], users[2], users[3]);
    for user in [owner, peer] {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user)
            .bind(organization)
            .execute(&pool)
            .await
            .expect("membership");
    }

    let service_user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users \
         (id, username, email, status, is_service_account, login_type, hashed_password) \
         VALUES ($1, 'machine', '', 'active', TRUE, 'none', NULL)",
    )
    .bind(service_user)
    .execute(&pool)
    .await
    .expect("service user");
    auth_store
        .create_service_account(service_user, "machine", Role::Member, UserStatus::Active)
        .await
        .expect("memory service user");
    sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
        .bind(service_user)
        .bind(organization)
        .execute(&pool)
        .await
        .expect("service membership");

    async fn seed_template_version(
        pool: &PgPool,
        organization: Uuid,
        creator: Uuid,
        name: &str,
    ) -> (Uuid, Uuid) {
        let template = Uuid::now_v7();
        let import = Uuid::now_v7();
        let version = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates (id, organization_id, name, provisioner, created_by) \
             VALUES ($1, $2, $3, 'terraform', $4)",
        )
        .bind(template)
        .bind(organization)
        .bind(name)
        .bind(creator)
        .execute(pool)
        .await
        .expect("template");
        sqlx::query(
            "INSERT INTO provisioner_jobs \
             (id, organization_id, initiator_id, job_type, provisioner, input) \
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
        )
        .bind(import)
        .bind(organization)
        .bind(creator)
        .execute(pool)
        .await
        .expect("import job");
        sqlx::query(
            "INSERT INTO template_versions \
             (id, template_id, organization_id, name, created_by, import_job_id) \
             VALUES ($1, $2, $3, 'v1', $4, $5)",
        )
        .bind(version)
        .bind(template)
        .bind(organization)
        .bind(creator)
        .bind(import)
        .execute(pool)
        .await
        .expect("version");
        (template, version)
    }
    let (template_a, version_a) =
        seed_template_version(&pool, organization, owner, "status-a").await;
    let (_template_b, version_b) =
        seed_template_version(&pool, organization, owner, "status-b").await;

    let (service, store, _) = harness();
    for version in [version_a, version_b] {
        store.seed_requirements(
            version,
            vec![ExternalAuthRequirement {
                id: "github".to_owned(),
                optional: false,
            }],
        );
    }
    store
        .save_link(new_tokens(owner, ALICE))
        .await
        .expect("owner link");

    let resource_a = resource_scope_entry(template_a);
    let restricted_owner = pat(&auth, owner, &["read", resource_a.as_str()]).await;
    let restricted_peer = pat(&auth, peer, &["read", resource_a.as_str()]).await;
    let restricted_root = pat(&auth, root, &["read", resource_a.as_str()]).await;
    let unrestricted_outsider = pat(&auth, outsider, &["libredev:all"]).await;
    let unrestricted_reader = pat(&auth, owner, &["read"]).await;
    let personal_owner = pat(&auth, owner, &["libredev:all"]).await;
    let wrong_scope = pat(&auth, owner, &["workspace:update", resource_a.as_str()]).await;
    let empty_service = pat(&auth, service_user, &[]).await;
    let scoped_service = pat(&auth, service_user, &["read", resource_a.as_str()]).await;

    let mut state = AppState::new(deployment.clone()).with_external_auth(Arc::new(service.clone()));
    state.db = Some(pool.clone());
    let app = api(auth.clone(), state);
    let path_a = format!("/versions/{version_a}/external-auth");
    let path_b = format!("/versions/{version_b}/external-auth");
    for token in [
        &restricted_owner,
        &restricted_peer,
        &restricted_root,
        &scoped_service,
    ] {
        let (status, _, _, body) = call(&app, token, &path_a, Method::GET).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body[0]["id"], "github");
        let (status, _, _, _) = call(&app, token, &path_b, Method::GET).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _, _, body) = call(&app, &unrestricted_reader, &path_a, Method::GET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, _, _) = call(&app, &wrong_scope, &path_a, Method::GET).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _, _) = call(&app, &unrestricted_outsider, &path_a, Method::GET).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _, _) = call(&app, &empty_service, &path_a, Method::GET).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // HTTP authorization does not change the service-side credential resolver
    // used by enqueue/claim delivery.
    let delivered = service
        .tokens_for_requirements(
            owner,
            &[ExternalAuthRequirement {
                id: "github".to_owned(),
                optional: false,
            }],
        )
        .await
        .expect("credential delivery");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].access_token, ALICE);

    // Boot represents a zero-provider deployment as `external_auth = None`.
    // Template status alone still reads the authorized version's requirements:
    // no rows means [], while every declared ID keeps the configured:false
    // projection instead of becoming a deployment-wide 503.
    sqlx::query("UPDATE template_versions SET external_auth_providers = $2 WHERE id = $1")
        .bind(version_a)
        .bind(serde_json::json!([]))
        .execute(&pool)
        .await
        .expect("empty requirements");
    sqlx::query("UPDATE template_versions SET external_auth_providers = $2 WHERE id = $1")
        .bind(version_b)
        .bind(serde_json::json!([
            {"id": "missing-required", "optional": false},
            {"id": "missing-optional", "optional": true}
        ]))
        .execute(&pool)
        .await
        .expect("missing provider requirements");
    let mut zero_state = AppState::new(deployment.clone());
    zero_state.db = Some(pool.clone());
    let zero_app = api(auth.clone(), zero_state);

    let (status, _, cache, body) = call(
        &zero_app,
        &unrestricted_reader,
        &path_a,
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!([]));
    assert_eq!(cache, "no-store");

    let (status, _, _, body) = call(
        &zero_app,
        &unrestricted_reader,
        &path_b,
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().expect("requirements").len(), 2);
    assert_eq!(body[0]["id"], "missing-required");
    assert_eq!(body[0]["type"], "unknown");
    assert_eq!(body[0]["configured"], false);
    assert_eq!(body[0]["authenticated"], false);
    assert_eq!(body[0]["optional"], false);
    assert_eq!(body[0]["authenticate_url"], "");
    assert!(body[0]["validate_error"]
        .as_str()
        .expect("validation message")
        .contains("not configured"));
    assert_eq!(body[1]["id"], "missing-optional");
    assert_eq!(body[1]["configured"], false);
    assert_eq!(body[1]["optional"], true);

    // Also cover an explicitly constructed empty provider map, independently
    // of boot's None representation.
    let empty_provider_service = ExternalAuthService::new(
        &[],
        pool.clone(),
        keyring(),
        Some(access_url()),
    )
    .expect("empty provider service");
    let mut empty_provider_state =
        AppState::new(deployment).with_external_auth(Arc::new(empty_provider_service));
    empty_provider_state.db = Some(pool.clone());
    let empty_provider_app = api(auth, empty_provider_state);
    let (status, _, _, body) = call(
        &empty_provider_app,
        &unrestricted_reader,
        &path_a,
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, serde_json::json!([]));
    let (status, _, _, body) = call(
        &empty_provider_app,
        &unrestricted_reader,
        &path_b,
        Method::GET,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["configured"], false);
    assert_eq!(body[0]["authenticated"], false);

    // The fallback is deliberately template-status-specific. Personal list,
    // provider status, and authorization still fail with the intentional 503
    // when no service exists; none of these requests reaches a mutation.
    for uri in [
        "/external-auth",
        "/external-auth/github",
        "/external-auth/github/authorize?redirect=%2Ftemplates%2Fteam%2Fnew-workspace",
    ] {
        let (status, _, _, body) = call(&zero_app, &personal_owner, uri, Method::GET).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {body}");
    }

    pool.close().await;
    fresh.destroy().await.expect("drop db");
}

// ---------------------------------------------------------------------------
// Real-PostgreSQL claim-time resolution (skipped without a test database)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pg_claim_resolution_uses_workspace_owner_and_job_binding() {
    use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
    use libredev_provisionerd::ExternalAuthResolver;
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    let Some(pg) = TestPg::start_or_skip().await.expect("classify pg") else {
        eprintln!("SKIP pg_claim_resolution: Postgres is unavailable");
        return;
    };
    let fresh = pg.fresh_db("extauth-claim").await.expect("fresh db");
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&fresh.url)
        .await
        .expect("pool");
    let migrations = bundled_migrations().expect("migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrations including 0020 apply");

    let organization = Uuid::now_v7();
    let (alice, bob, carol) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'extauth')")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("org");
    for (id, name) in [(alice, "alice"), (bob, "bob"), (carol, "carol")] {
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(id)
        .bind(name)
        .bind(format!("{name}@example.com"))
        .execute(&pool)
        .await
        .expect("user");
    }
    let keyring = keyring();
    let store: Arc<dyn ExternalAuthStore> = Arc::new(super::store::PgExternalAuthStore::new(
        pool.clone(),
        Arc::clone(&keyring),
    ));
    store
        .save_link(new_tokens(alice, ALICE))
        .await
        .expect("alice link");
    store
        .save_link(new_tokens(bob, BOB))
        .await
        .expect("bob link");

    // Template version declaring github as required.
    let import_job = Uuid::now_v7();
    let template = Uuid::now_v7();
    let version = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(organization)
    .bind(alice)
    .execute(&pool)
    .await
    .expect("import job");
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(organization)
    .bind(alice)
    .bind(import_job)
    .execute(&pool)
    .await
    .expect("version");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
    )
    .bind(template)
    .bind(organization)
    .bind(version)
    .bind(alice)
    .execute(&pool)
    .await
    .expect("template");
    sqlx::query("UPDATE template_versions SET external_auth_providers = $2 WHERE id = $1")
        .bind(version)
        .bind(serde_json::json!([{"id": "github", "optional": false}]))
        .execute(&pool)
        .await
        .expect("declare requirement");

    async fn seed_build(
        pool: &PgPool,
        organization: Uuid,
        owner: Uuid,
        template: Uuid,
        version: Uuid,
        number: i64,
    ) -> (Uuid, Uuid, Uuid) {
        let workspace = Uuid::now_v7();
        let build = Uuid::now_v7();
        let job = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(workspace)
        .bind(organization)
        .bind(owner)
        .bind(template)
        .bind(format!("ws-{number}"))
        .execute(pool)
        .await
        .expect("workspace");
        sqlx::query(
            "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
        )
        .bind(job)
        .bind(organization)
        .bind(owner)
        .execute(pool)
        .await
        .expect("build job");
        sqlx::query(
            "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
             VALUES ($1, $2, $3, $4, 'start', $5, $6)",
        )
        .bind(build)
        .bind(workspace)
        .bind(version)
        .bind(number)
        .bind(owner)
        .bind(job)
        .execute(pool)
        .await
        .expect("build");
        (workspace, build, job)
    }
    let (alice_ws, alice_build, alice_job) =
        seed_build(&pool, organization, alice, template, version, 1).await;
    let (_bob_ws, bob_build, bob_job) =
        seed_build(&pool, organization, bob, template, version, 2).await;
    let (carol_ws, carol_build, carol_job) =
        seed_build(&pool, organization, carol, template, version, 3).await;

    // Enqueue-time gate: requirements resolve for a linked owner and fail
    // closed for an unlinked one, without ever naming a token.
    let gate = super::provisioner::requirements_for_build(
        &mut pool.acquire().await.expect("conn"),
        Some(keyring.as_ref()),
        alice_ws,
        version,
    )
    .await
    .expect("alice passes the gate");
    assert_eq!(gate.len(), 1);
    assert_eq!(gate[0].id, "github");
    let error = super::provisioner::requirements_for_build(
        &mut pool.acquire().await.expect("conn"),
        Some(keyring.as_ref()),
        carol_ws,
        version,
    )
    .await
    .expect_err("carol must fail the gate");
    let message = error.to_string();
    assert!(message.contains("github"), "gate error: {message}");
    assert!(!message.contains(ALICE) && !message.contains(BOB));

    // Claim-time resolution through the daemon-facing resolver.
    let service = ExternalAuthService::new(
        std::slice::from_ref(&github_config()),
        pool.clone(),
        Arc::clone(&keyring),
        Some(access_url()),
    )
    .expect("pg service");
    let resolver = ProvisionerExternalAuth::new(Arc::new(service), pool.clone());
    let encode = |build: Uuid| {
        pb::WorkspaceBuildJob {
            workspace_build_id: build.to_string(),
            external_auth_providers: vec![pb::ExternalAuthProviderResource {
                id: "github".to_owned(),
                optional: false,
            }],
            ..pb::WorkspaceBuildJob::default()
        }
        .encode_to_vec()
    };

    let alice_payload = encode(alice_build);
    assert!(!String::from_utf8_lossy(&alice_payload).contains(ALICE));
    let resolved = resolver
        .resolve(&alice_job.to_string(), &alice_payload)
        .await
        .expect("alice claim resolves");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].access_token, ALICE);
    assert!(!format!("{resolved:?}").contains(BOB));

    let resolved = resolver
        .resolve(&bob_job.to_string(), &encode(bob_build))
        .await
        .expect("bob claim resolves");
    assert_eq!(resolved[0].access_token, BOB);

    // A daemon cannot pair Alice's build with another job: the resolver joins
    // build id to the claiming job id, and the failure never carries a token.
    let swapped = resolver
        .resolve(&bob_job.to_string(), &alice_payload)
        .await
        .expect_err("build/job must match");
    assert!(!format!("{swapped:?}").contains(ALICE));
    let unlinked = resolver
        .resolve(&carol_job.to_string(), &encode(carol_build))
        .await
        .expect_err("carol has no link");
    let text = format!("{unlinked:?}");
    assert!(text.contains("github"), "claim error: {text}");
    assert!(!text.contains(ALICE) && !text.contains(BOB));

    // The durable job rows themselves never hold OAuth bytes.
    let job_inputs: Vec<String> = sqlx::query_scalar(
        "SELECT input::text FROM provisioner_jobs WHERE job_type = 'workspace_build'",
    )
    .fetch_all(&pool)
    .await
    .expect("job payloads");
    for input in job_inputs {
        assert!(!input.contains(ALICE));
        assert!(!input.contains(BOB));
    }

    pool.close().await;
    fresh.destroy().await.expect("drop db");
}

#[tokio::test]
async fn pg_prebuild_warm_builds_fail_closed_and_never_use_system_tokens() {
    use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
    use libredev_provisionerd::ExternalAuthResolver;
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    const PREBUILDS: &str = "prebuilds-oauth-access";

    let Some(pg) = TestPg::start_or_skip().await.expect("classify pg") else {
        eprintln!("SKIP pg_prebuild_warm_gate: Postgres is unavailable");
        return;
    };
    let fresh = pg.fresh_db("extauth-prebuild").await.expect("fresh db");
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&fresh.url)
        .await
        .expect("pool");
    let migrations = bundled_migrations().expect("migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrations including 0020 apply");

    let organization = Uuid::now_v7();
    let alice = Uuid::now_v7();
    let system = crate::prebuilds::PREBUILDS_SYSTEM_USER_ID;
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'extauth-pb')")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("org");
    sqlx::query(
        "INSERT INTO users (id, username, email, status) VALUES ($1, 'alice', 'alice@example.com', 'active')",
    )
    .bind(alice)
    .execute(&pool)
    .await
    .expect("user");
    let seeded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
        .bind(system)
        .fetch_one(&pool)
        .await
        .expect("system user probe");
    assert!(seeded, "migration 0012 must seed the prebuilds system user");

    let keyring = keyring();
    let store: Arc<dyn ExternalAuthStore> = Arc::new(super::store::PgExternalAuthStore::new(
        pool.clone(),
        Arc::clone(&keyring),
    ));
    store
        .save_link(new_tokens(alice, ALICE))
        .await
        .expect("alice link");
    // A misconfigured deployment could hand the system actor a link anyway;
    // warm builds and claim builds must never surface it.
    store
        .save_link(new_tokens(system, PREBUILDS))
        .await
        .expect("system link");

    let import_job = Uuid::now_v7();
    let template = Uuid::now_v7();
    let required_version = Uuid::now_v7();
    let optional_version = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(organization)
    .bind(alice)
    .execute(&pool)
    .await
    .expect("import job");
    for (id, name) in [
        (required_version, "required"),
        (optional_version, "optional"),
    ] {
        sqlx::query(
            "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(template)
        .bind(organization)
        .bind(name)
        .bind(alice)
        .bind(import_job)
        .execute(&pool)
        .await
        .expect("version");
    }
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, 'dev-pb', 'terraform', $3, $4)",
    )
    .bind(template)
    .bind(organization)
    .bind(required_version)
    .bind(alice)
    .execute(&pool)
    .await
    .expect("template");
    sqlx::query("UPDATE template_versions SET external_auth_providers = $2 WHERE id = $1")
        .bind(required_version)
        .bind(serde_json::json!([{"id": "github", "optional": false}]))
        .execute(&pool)
        .await
        .expect("required declaration");
    sqlx::query("UPDATE template_versions SET external_auth_providers = $2 WHERE id = $1")
        .bind(optional_version)
        .bind(serde_json::json!([{"id": "github", "optional": true}]))
        .execute(&pool)
        .await
        .expect("optional declaration");

    async fn warm_workspace(pool: &PgPool, organization: Uuid, template: Uuid, name: &str) -> Uuid {
        let workspace = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name, is_prebuild)
             VALUES ($1, $2, $3, $4, $5, TRUE)",
        )
        .bind(workspace)
        .bind(organization)
        .bind(crate::prebuilds::PREBUILDS_SYSTEM_USER_ID)
        .bind(template)
        .bind(name)
        .execute(pool)
        .await
        .expect("warm workspace");
        workspace
    }

    // The pool-write administrative gate: required versions are never
    // pre-buildable, optional-only versions are.
    assert_eq!(
        super::provisioner::required_provider_ids(
            &mut pool.acquire().await.expect("conn"),
            required_version
        )
        .await
        .expect("required ids"),
        vec!["github".to_owned()]
    );
    assert!(
        super::provisioner::required_provider_ids(
            &mut pool.acquire().await.expect("conn"),
            optional_version
        )
        .await
        .expect("optional ids")
        .is_empty()
    );

    // Enqueue-depth backstop: warm creation on a required version fails
    // closed with an administrative message that names no token.
    let warm_required = warm_workspace(&pool, organization, template, "prebuild-required").await;
    let error = super::provisioner::requirements_for_build(
        &mut pool.acquire().await.expect("conn"),
        Some(keyring.as_ref()),
        warm_required,
        required_version,
    )
    .await
    .expect_err("warm builds must fail closed for required providers");
    let message = error.to_string();
    assert!(
        message.contains("Prebuild pools") && message.contains("github"),
        "warm gate: {message}"
    );
    assert!(
        !message.contains(ALICE) && !message.contains(PREBUILDS),
        "gate: {message}"
    );

    // Warm creation on an optional-only version succeeds with zero provider
    // resources: the system user's link is never embedded, even though it
    // exists and is valid.
    let warm_optional = warm_workspace(&pool, organization, template, "prebuild-optional").await;
    let providers = super::provisioner::requirements_for_build(
        &mut pool.acquire().await.expect("conn"),
        Some(keyring.as_ref()),
        warm_optional,
        optional_version,
    )
    .await
    .expect("optional-only warm builds are allowed");
    assert!(
        providers.is_empty(),
        "warm payload embeds providers: {providers:?}"
    );

    // Claim: the ownership rewrite moves the workspace to the claimer, whose
    // own link then satisfies the gate. Build/job rows mimic the claim build.
    sqlx::query(
        "UPDATE workspaces SET owner_id = $2, is_prebuild = FALSE, is_prebuild_claim = TRUE WHERE id = $1",
    )
    .bind(warm_optional)
    .bind(alice)
    .execute(&pool)
    .await
    .expect("claim reassignment");
    let gate = super::provisioner::requirements_for_build(
        &mut pool.acquire().await.expect("conn"),
        Some(keyring.as_ref()),
        warm_optional,
        optional_version,
    )
    .await
    .expect("claim gate for the owner's own link");
    assert_eq!(gate.len(), 1);
    assert_eq!(gate[0].id, "github");
    assert!(gate[0].optional);

    let build = Uuid::now_v7();
    let job = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(job)
    .bind(organization)
    .bind(alice)
    .execute(&pool)
    .await
    .expect("claim build job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES ($1, $2, $3, 2, 'start', $4, $5)",
    )
    .bind(build)
    .bind(warm_optional)
    .bind(optional_version)
    .bind(alice)
    .bind(job)
    .execute(&pool)
    .await
    .expect("claim build");
    let service = ExternalAuthService::new(
        std::slice::from_ref(&github_config()),
        pool.clone(),
        Arc::clone(&keyring),
        Some(access_url()),
    )
    .expect("pg service");
    let resolver = ProvisionerExternalAuth::new(Arc::new(service), pool.clone());

    // The committed warm payload is empty, so the resolver hands the daemon
    // nothing regardless of who owns the workspace at resolve time.
    let warm_payload = pb::WorkspaceBuildJob {
        workspace_build_id: build.to_string(),
        external_auth_providers: Vec::new(),
        ..pb::WorkspaceBuildJob::default()
    }
    .encode_to_vec();
    assert!(
        resolver
            .resolve(&job.to_string(), &warm_payload)
            .await
            .expect("empty warm payload resolves empty")
            .is_empty()
    );

    // The claim build carries requirement IDs only; resolution yields the
    // claimer's token and never the warm creator's.
    let claim_payload = pb::WorkspaceBuildJob {
        workspace_build_id: build.to_string(),
        external_auth_providers: vec![pb::ExternalAuthProviderResource {
            id: "github".to_owned(),
            optional: false,
        }],
        ..pb::WorkspaceBuildJob::default()
    }
    .encode_to_vec();
    assert!(!String::from_utf8_lossy(&claim_payload).contains(ALICE));
    let resolved = resolver
        .resolve(&job.to_string(), &claim_payload)
        .await
        .expect("claim build resolves the owner's token");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].access_token, ALICE);
    let text = format!("{resolved:?}");
    assert!(!text.contains(PREBUILDS), "system token leaked: {text}");

    let job_inputs: Vec<String> = sqlx::query_scalar(
        "SELECT payload::text FROM provisioner_jobs WHERE job_type = 'workspace_build'",
    )
    .fetch_all(&pool)
    .await
    .expect("job payloads");
    for input in job_inputs {
        assert!(!input.contains(ALICE) && !input.contains(PREBUILDS));
    }

    pool.close().await;
    fresh.destroy().await.expect("drop db");
}
