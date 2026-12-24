//! `OAuth2` provider enable/registration settings lane: acceptance tests
//! for the two default-off deployment switches against real PostgreSQL.
//!
//! Covers the default-off posture (protocol, management, and discovery
//! routes all hidden as `404`), the enable/disable flip, the dynamic
//! registration gate (`403` on `POST /oauth2/register`, `registration_endpoint`
//! advertised only while it answers), the existing-client promise (token
//! exchange and revocation stay live with registration off), the
//! deployment-update RBAC on the settings route, the route contract of
//! `/api/v1/oauth2/settings` itself, and fail-closed behavior on a
//! malformed stored document.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::from_fn,
    response::Response,
};
use libredev_config::Deployment;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, NewToken, Role, StoreHandle, TokenKind},
        tokens::{self, TokenHasher},
    },
    middleware::csrf::csrf_guard,
    oauth2::{oauth2_provider_router, oauth2_wellknown_router},
    router,
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SETTINGS_KEY: &str = "oauth2_provider_settings";
const REDIRECT: &str = "https://app.example.com/callback";
const VERIFIER: &str = "LB-oauth2-test-verifier-2026-0123456789";
/// `BASE64URL(SHA256(VERIFIER))` without padding (RFC 7636 S256) for
/// `VERIFIER` above (same verified pair as the provider suite).
const CHALLENGE: &str = "fMGeL1-VvcpThlqjdbjqwCKIclkZ_U6y3ru4sYe9q2g";

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

async fn seed_org(pool: &PgPool, id: Uuid, name: &str) {
    sqlx::query(
        "INSERT INTO organizations (id, name, display_name, is_default) VALUES ($1, $2, $3, true)",
    )
    .bind(id)
    .bind(name)
    .bind(name)
    .execute(pool)
    .await
    .expect("insert default organization");
}

async fn seed_membership(pool: &PgPool, user: Uuid, organization: Uuid) {
    sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
        .bind(user)
        .bind(organization)
        .execute(pool)
        .await
        .expect("insert membership");
}

/// Organization-scope `oauth2_app:*` grant for the member persona:
/// management CRUD requires an administrative grant (audit P1), and this
/// lane's tests exercise the CRUD plane as an authorized manager.
async fn seed_org_oauth2_admin(pool: &PgPool, user: Uuid, organization: Uuid) {
    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name, is_system)
         VALUES ($1, $2, 'oauth2-admin', 'OAuth2 Admin', true)",
    )
    .bind(role_id)
    .bind(organization)
    .execute(pool)
    .await
    .expect("seed admin role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, 'org', 'allow', 'oauth2_app', '*')",
    )
    .bind(role_id)
    .execute(pool)
    .await
    .expect("seed admin grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user)
    .bind(organization)
    .execute(pool)
    .await
    .expect("assign admin role");
}

async fn seed_settings(pool: &PgPool, value: &str) {
    sqlx::query("INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())")
        .bind(SETTINGS_KEY)
        .bind(value)
        .execute(pool)
        .await
        .expect("seed provider settings");
}

struct Test {
    app: Router,
    pool: PgPool,
    store: StoreHandle,
    hasher: TokenHasher,
    /// Plain organization member (management-scope caller, settings-write denied).
    member: Uuid,
    organization: Uuid,
    /// Site owner (deployment update grant, settings-write allowed).
    owner: Uuid,
}

/// The production mount shape with no settings row: the provider lane's
/// spec-default posture is entirely off.
async fn test_with(tag: &str) -> (TestPg, Test) {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the oauth2 settings tests");
    let (_db, pool) = migrated_db(&pg, tag).await;
    let organization = Uuid::now_v7();
    // Registration lands clients in the default organization; make the
    // seeded org the landing target so the enabled-state tests work.
    seed_org(&pool, organization, &format!("{tag}-org")).await;
    let store: StoreHandle = Arc::new(InMemoryAuthStore::new());
    let member = store
        .create_user(
            &format!("{tag}-member@example.com"),
            tag,
            "not-used",
            Role::Member,
        )
        .await
        .expect("member user");
    let owner = store
        .create_user(
            &format!("{tag}-owner@example.com"),
            &format!("{tag}-owner"),
            "not-used",
            Role::Owner,
        )
        .await
        .expect("owner user");
    seed_membership(&pool, member.id, organization).await;
    seed_org_oauth2_admin(&pool, member.id, organization).await;
    let hasher = TokenHasher::test_default();
    let service = AuthService::with_hashers(
        Arc::clone(&store),
        &Deployment::default(),
        PasswordHasher::new(Argon2Params::test_default()),
        hasher.clone(),
    );
    let state = AppState::with_options(
        Deployment::default(),
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    );
    let api = router::api_router_with_auth(&state, service.clone());
    let app = Router::new()
        .nest("/api/v1", api)
        .merge(oauth2_wellknown_router(&state, service.clone()))
        .nest("/oauth2", oauth2_provider_router(&state, service))
        .layer(from_fn(csrf_guard))
        .with_state(state);
    (
        pg,
        Test {
            app,
            pool: pool.clone(),
            store,
            hasher,
            member: member.id,
            organization,
            owner: owner.id,
        },
    )
}

impl Test {
    /// Mint a `libredev:all` PAT for `user` and return its bearer header.
    async fn bearer_for(&self, user: Uuid) -> (&'static str, String) {
        self.bearer_for_scopes(user, &["libredev:all"]).await
    }

    /// Mint a PAT carrying exactly `scopes` for `user`.
    async fn bearer_for_scopes(&self, user: Uuid, scopes: &[&str]) -> (&'static str, String) {
        let (id, secret, token) = tokens::mint("pat").expect("mint");
        let hashed_secret = self.hasher.hash_secret(&secret).expect("hash");
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: user,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: format!("oauth2-gate-{}", Uuid::now_v7()),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Token,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("token");
        ("authorization", format!("Bearer {token}"))
    }

    async fn bearer(&self) -> (&'static str, String) {
        self.bearer_for(self.member).await
    }

    async fn owner_bearer(&self) -> (&'static str, String) {
        self.bearer_for(self.owner).await
    }

    async fn send_json(
        &self,
        method: Method,
        uri: &str,
        body: Value,
        auth: (&str, String),
    ) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(auth.0, auth.1)
            .body(Body::from(body.to_string()))
            .expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    async fn get_json(&self, uri: &str, auth: (&str, String)) -> Response {
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(auth.0, auth.1)
            .body(Body::empty())
            .expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    async fn get_public(&self, uri: &str) -> Response {
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::ORIGIN, "https://deploy.example.com")
            .body(Body::empty())
            .expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    async fn probe(&self, method: Method, uri: &str) -> StatusCode {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("request");
        self.app
            .clone()
            .oneshot(request)
            .await
            .expect("service")
            .status()
    }

    /// Unauthenticated POST with a JSON body (public provider endpoints).
    async fn post_public_json(&self, uri: &str, body: Value) -> Response {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    async fn send_form(
        &self,
        uri: &str,
        fields: &[(&str, String)],
        auth: Option<(&str, String)>,
    ) -> Response {
        let body = fields
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(auth) = auth {
            builder = builder.header(auth.0, auth.1);
        }
        let request = builder.body(Body::from(body)).expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    /// Owner write of both switches through the admin API.
    async fn set_settings(&self, enable: bool, dcr: bool) {
        let auth = self.owner_bearer().await;
        let response = self
            .send_json(
                Method::PUT,
                "/api/v1/oauth2/settings",
                json!({ "enable": enable, "allow_dynamic_registration": dcr }),
                auth,
            )
            .await;
        let status = response.status();
        let body = json_of(response).await;
        assert_eq!(status, StatusCode::OK, "owner settings write: {body}");
        assert_eq!(body["enable"], enable);
        assert_eq!(body["allow_dynamic_registration"], dcr);
    }
}

async fn json_of(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("body");
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("json body")
}

fn query_param(url: &str, key: &str) -> Option<String> {
    url.split_once('?')?.1.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| value.to_owned())
    })
}

/// Create a confidential client through the management API (enabled
/// state) and return `(client_id, plaintext_secret)`.
async fn create_client(test: &Test, name: &str) -> (String, String) {
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            json!({
                "name": name,
                "redirect_uris": [REDIRECT],
                "scopes": ["read"],
            }),
            auth,
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "create client: {body}");
    (
        body["client_id"].as_str().expect("client_id").to_owned(),
        body["client_secret"]
            .as_str()
            .expect("client_secret")
            .to_owned(),
    )
}

/// Consent + token exchange for an existing client; returns the token
/// response JSON.
async fn authorize_and_exchange(test: &Test, client_id: &str, secret: &str) -> Value {
    let auth = test.bearer().await;
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.to_owned()),
                ("redirect_uri", REDIRECT.to_owned()),
                ("response_type", "code".to_owned()),
                ("scope", "read".to_owned()),
                ("code_challenge", CHALLENGE.to_owned()),
                ("code_challenge_method", "S256".to_owned()),
                ("approve", "true".to_owned()),
            ],
            Some(auth),
        )
        .await;
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FOUND, "authorize redirect: {body}");
    let code = query_param(&location, "code").expect("code param");
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code".to_owned()),
                ("code", code),
                ("redirect_uri", REDIRECT.to_owned()),
                ("client_id", client_id.to_owned()),
                ("client_secret", secret.to_owned()),
                ("code_verifier", VERIFIER.to_owned()),
            ],
            None,
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "token exchange: {body}");
    body
}

// ----------------------------------------------------------------------
// Default-off posture
// ----------------------------------------------------------------------

#[tokio::test]
async fn default_off_hides_protocol_management_and_discovery() {
    let (_pg, test) = test_with("gateoff").await;

    // Discovery: the fallback 404 envelope, not an RFC document.
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = json_of(response).await;
    assert_eq!(body["code"], "NOT_FOUND", "envelope 404, not RFC: {body}");

    // RFC 9728 protected-resource metadata hides with the provider, in
    // both the bare and the path form.
    let response = test
        .get_public("/.well-known/oauth-protected-resource")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(json_of(response).await["code"], "NOT_FOUND");
    let response = test
        .get_public("/.well-known/oauth-protected-resource/api/v1")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Protocol tree: token/register/revoke all hidden (envelope shape,
    // never an RFC error — the tree is not mounted, per the gate).
    let response = test
        .send_form(
            "/oauth2/token",
            &[("grant_type", "refresh_token".to_owned())],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = json_of(response).await;
    assert_eq!(body["code"], "NOT_FOUND");
    assert!(body.get("error").is_none(), "not the RFC tree: {body}");

    let response = test
        .post_public_json("/oauth2/register", json!({ "redirect_uris": [REDIRECT] }))
        .await;
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "enable gate beats DCR gate"
    );

    // Management tree answers the same hidden 404 as the protocol tree.
    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // The settings admin route is the one oauth2 path still mounted.
    let request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/oauth2/settings")
        .body(Body::empty())
        .expect("request");
    let response = test.app.clone().oneshot(request).await.expect("service");
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "authenticated read only"
    );
    let auth = test.bearer().await;
    let response = test.get_json("/api/v1/oauth2/settings", auth).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["enable"], false, "enable defaults off: {body}");
    assert_eq!(
        body["allow_dynamic_registration"], false,
        "dynamic registration defaults off: {body}"
    );
}

#[tokio::test]
async fn absent_settings_row_is_the_all_off_default() {
    let (_pg, test) = test_with("gatekv").await;
    // No settings row at all: the provider behaves exactly as disabled.
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ----------------------------------------------------------------------
// Enable/disable flips
// ----------------------------------------------------------------------

#[tokio::test]
async fn enable_flip_opens_and_closes_every_gated_surface() {
    let (_pg, test) = test_with("flip").await;
    test.set_settings(true, false).await;

    // Enabled: discovery answers; management CRUD works; the token tree
    // is live. Registration stays admitted-off (dcr false, covered next).
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["issuer"], "https://deploy.example.com");
    assert_eq!(
        body["token_endpoint"],
        "https://deploy.example.com/oauth2/token"
    );

    // The RFC 9728 protected-resource document opens with the provider.
    let response = test
        .get_public("/.well-known/oauth-protected-resource")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["resource"], "https://deploy.example.com");
    assert_eq!(
        body["authorization_servers"],
        json!(["https://deploy.example.com"])
    );

    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Flip back off: every gated surface hides again, while the settings
    // route keeps working (no lockout).
    test.set_settings(false, false).await;
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = test
        .get_public("/.well-known/oauth-protected-resource")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let auth = test.bearer().await;
    let response = test.get_json("/api/v1/oauth2/settings", auth).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["enable"], false);
}

// ----------------------------------------------------------------------
// Dynamic registration gate + existing-client promise
// ----------------------------------------------------------------------

#[tokio::test]
async fn registration_gate_answers_403_and_discovery_tracks_the_switch() {
    let (_pg, test) = test_with("dcrgate").await;
    test.set_settings(true, false).await;

    // Off: register refuses inside the RFC tree (provider enabled, so we
    // are past the enable gate), and discovery hides the endpoint.
    let response = test
        .post_public_json("/oauth2/register", json!({ "redirect_uris": [REDIRECT] }))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = json_of(response).await;
    assert_eq!(body["error"], "invalid_request", "RFC shape: {body}");
    assert!(body.get("message").is_none(), "never the envelope: {body}");
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert!(
        body.get("registration_endpoint").is_none(),
        "discovery hides a registration endpoint that would answer 403: {body}"
    );

    // On: register answers and discovery advertises the endpoint.
    test.set_settings(true, true).await;
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    let body = json_of(response).await;
    assert_eq!(
        body["registration_endpoint"],
        "https://deploy.example.com/oauth2/register"
    );
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({
                "client_name": "gate-cli",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "scope": "read",
            }),
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "register while on: {body}");
    assert!(
        body["client_id"]
            .as_str()
            .expect("client_id")
            .starts_with("client_")
    );
}

#[tokio::test]
async fn existing_clients_keep_exchanging_when_registration_is_disabled() {
    let (_pg, test) = test_with("existing").await;

    // Register a client while the switch is on.
    test.set_settings(true, true).await;
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({
                "client_name": "incumbent",
                "redirect_uris": [REDIRECT],
                "scope": "read",
            }),
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let client_id = body["client_id"].as_str().expect("client_id").to_owned();
    let secret = body["client_secret"].as_str().expect("secret").to_owned();

    // Turn new registrations off. The discovery document keeps every
    // existing-client key while dropping only the registration pointer.
    test.set_settings(true, false).await;
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    let body = json_of(response).await;
    assert!(body.get("registration_endpoint").is_none());
    assert_eq!(
        body["token_endpoint"],
        "https://deploy.example.com/oauth2/token"
    );
    assert_eq!(body["grant_types_supported"][0], "authorization_code");
    assert_eq!(
        body["token_endpoint_auth_methods_supported"][0],
        "client_secret_basic"
    );

    // The incumbent client still completes the full flow: authorization
    // code exchange, token response, and RFC 7009 revocation.
    let tokens = authorize_and_exchange(&test, &client_id, &secret).await;
    assert!(
        tokens["access_token"]
            .as_str()
            .expect("at")
            .starts_with("ldv_at_")
    );
    let refresh = tokens["refresh_token"].as_str().expect("rt").to_owned();
    let response = test
        .send_form(
            "/oauth2/revoke",
            &[
                ("token", refresh),
                ("client_id", client_id.clone()),
                ("client_secret", secret.clone()),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK, "revocation stays live");

    // Management-plane client creation is not registration and stays
    // available to authorized callers with the switch off.
    let (_id, _secret) = create_client(&test, "managed-while-off").await;
}

// ----------------------------------------------------------------------
// RBAC on the settings route
// ----------------------------------------------------------------------

#[tokio::test]
async fn settings_write_requires_deployment_update() {
    let (_pg, test) = test_with("rbac").await;

    // A member (org `oauth2_app` admin, but no deployment-update grant)
    // reads but cannot write.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::PUT,
            "/api/v1/oauth2/settings",
            json!({ "enable": true, "allow_dynamic_registration": true }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    // The denial changed nothing.
    let auth = test.bearer().await;
    let response = test.get_json("/api/v1/oauth2/settings", auth).await;
    let body = json_of(response).await;
    assert_eq!(body["enable"], false);

    // The site owner (deployment update grant) writes.
    let auth = test.owner_bearer().await;
    let response = test
        .send_json(
            Method::PUT,
            "/api/v1/oauth2/settings",
            json!({ "enable": true, "allow_dynamic_registration": false }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["enable"], true);

    // Unauthenticated writes are rejected outright.
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/oauth2/settings")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "enable": true }).to_string()))
        .expect("request");
    let response = test.app.clone().oneshot(request).await.expect("service");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ----------------------------------------------------------------------
// Route contract + fail-closed storage
// ----------------------------------------------------------------------

/// Centralized PAT scope intersection on the provider-settings surface
/// (shared-core scope audit): the site owner's authority comes from roles
/// alone only for fully unrestricted credentials. A read-only owner PAT is
/// refused by the coarse `deployment:update` gate (and by scope
/// intersection even without it); the narrow deployment-scoped name and
/// the unrestricted credential write.
#[tokio::test]
async fn provider_settings_gate_intersects_owner_pat_scopes() {
    let (_pg, test) = test_with("patgate").await;

    // Read-only owner PAT: reads the settings, cannot flip the switch.
    let read_only = test.bearer_for_scopes(test.owner, &["read"]).await;
    let response = test.get_json("/api/v1/oauth2/settings", read_only).await;
    let body = json_of(response).await;
    assert_eq!(
        body["enable"], false,
        "read-only owner PAT can read the settings"
    );
    let read_only = test.bearer_for_scopes(test.owner, &["read"]).await;
    let response = test
        .send_json(
            Method::PUT,
            "/api/v1/oauth2/settings",
            json!({ "enable": true, "allow_dynamic_registration": true }),
            read_only,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let auth = test.bearer_for_scopes(test.owner, &["read"]).await;
    let body = json_of(test.get_json("/api/v1/oauth2/settings", auth).await).await;
    assert_eq!(body["enable"], false, "the denial changed nothing");

    // An empty-scope owner PAT fails closed too.
    let empty = test.bearer_for_scopes(test.owner, &[]).await;
    let response = test
        .send_json(
            Method::PUT,
            "/api/v1/oauth2/settings",
            json!({ "enable": true, "allow_dynamic_registration": true }),
            empty,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The narrow catalog name writes.
    let scoped = test
        .bearer_for_scopes(test.owner, &["deployment:update"])
        .await;
    let response = test
        .send_json(
            Method::PUT,
            "/api/v1/oauth2/settings",
            json!({ "enable": true, "allow_dynamic_registration": false }),
            scoped,
        )
        .await;
    let body = json_of(response).await;
    assert_eq!(body["enable"], true, "deployment:update PAT writes: {body}");

    // The unrestricted owner credential (full-scope posture) writes.
    test.set_settings(false, false).await;
}

#[tokio::test]
async fn settings_route_is_mounted_and_method_scoped() {
    let (_pg, test) = test_with("route").await;
    // TRACE is registered nowhere: a mounted path answers 405 from the
    // method router (the inventory probe relies on exactly this).
    assert_eq!(
        test.probe(Method::TRACE, "/api/v1/oauth2/settings").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        test.probe(Method::DELETE, "/api/v1/oauth2/settings").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    // The provider tree itself keeps its mounted-method contract while
    // enabled (POST /oauth2/token) and answers 404 from the gate when off.
    assert_eq!(
        test.probe(Method::TRACE, "/oauth2/token").await,
        StatusCode::NOT_FOUND,
        "disabled provider: the whole tree is hidden, methods included"
    );
    test.set_settings(true, false).await;
    assert_eq!(
        test.probe(Method::TRACE, "/oauth2/token").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn malformed_settings_document_fails_closed() {
    let (_pg, test) = test_with("malformed").await;
    seed_settings(&test.pool, "not-json").await;

    // Gated surfaces treat an unreadable document as disabled — the gate
    // never fails open on a parse error.
    let response = test
        .get_public("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // The settings API reports the damage loudly instead of silently
    // answering the default.
    let auth = test.bearer().await;
    let response = test.get_json("/api/v1/oauth2/settings", auth).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
