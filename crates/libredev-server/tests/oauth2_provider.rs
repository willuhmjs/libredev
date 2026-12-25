//! `OAuth2` provider lane acceptance tests against real PostgreSQL.
//!
//! Covers the client CRUD plane (org isolation, secret-once semantics),
//! the additive secret lifecycle (metadata inventory, `last_used_at`,
//! rotation-with-grace, per-credential retirement through the
//! `app_secret_id` lineage), the authorization-code flow (exact redirect
//! binding, PKCE S256, single-use codes, expiry), the subject-authorization
//! gate on every consent/grant operation (restricted/empty PATs can neither
//! read a consent prompt they could not approve, approve, nor revoke),
//! refresh rotation with family reuse
//! revocation, RFC 7009 revocation, the user token purge (spec-fixed
//! `DELETE /oauth2/token` plus the scheduled-removal plural alias),
//! RFC 7591 dynamic client registration, and the RFC 8414 discovery
//! document at the spec-fixed root path. Subjects authenticate with PAT
//! bearer tokens minted through the in-memory auth store; provider rows
//! live in the migrated database for the whole test.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::from_fn,
    response::Response,
};
use chrono::{DateTime, Utc};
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
    middleware::csrf::{CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, csrf_guard},
    oauth2::{oauth2_provider_router, oauth2_wellknown_router},
    router,
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const REDIRECT: &str = "https://app.example.com/callback";
const VERIFIER: &str = "LB-oauth2-test-verifier-2026-0123456789";
/// `BASE64URL(SHA256(VERIFIER))` without padding (RFC 7636 S256).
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
    sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(name)
        .bind(name)
        .execute(pool)
        .await
        .expect("insert organization");
}

async fn seed_membership(pool: &PgPool, user: Uuid, organization: Uuid) {
    sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
        .bind(user)
        .bind(organization)
        .execute(pool)
        .await
        .expect("insert membership");
}

/// Seed an organization-scope administrative role carrying
/// `oauth2_app:*` (the audit P1 posture: mutations require an org
/// administrative grant, membership alone is not authority) and
/// assign it to `user`.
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

struct Test {
    app: Router,
    pool: PgPool,
    store: StoreHandle,
    hasher: TokenHasher,
    user: Uuid,
    organization: Uuid,
}

struct BrowserAuth {
    cookie: String,
    csrf: String,
}

/// One container database, an authenticated member of `organization`,
/// and the full mount (api tree with the oauth2 routes merged, the
/// provider tree nested at /oauth2, both behind `csrf_guard`).
async fn test_with(tag: &str, second_org: Option<Uuid>) -> (TestPg, Test) {
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the oauth2 provider tests");
    let (_db, pool) = migrated_db(&pg, tag).await;
    let organization = Uuid::now_v7();
    seed_org(&pool, organization, &format!("{tag}-org")).await;
    if let Some(other) = second_org {
        seed_org(&pool, other, &format!("{tag}-other-org")).await;
    }
    let store: StoreHandle = Arc::new(InMemoryAuthStore::new());
    let user = store
        .create_user(&format!("{tag}@example.com"), tag, "not-used", Role::Member)
        .await
        .expect("user");
    seed_membership(&pool, user.id, organization).await;
    // Management mutations require an organization administrative grant
    // (audit P1), so the suite's primary actor is seeded as the org's
    // `oauth2_app` administrator. Denials for plain members and grants
    // for the site owner are covered by dedicated RBAC tests below.
    seed_org_oauth2_admin(&pool, user.id, organization).await;
    // This suite exercises the enabled provider: both safety switches
    // (`enable` and `allow_dynamic_registration`, each default-off) are
    // turned on so the pre-gate coverage keeps its meaning. The
    // default-off posture, the flips, and the gate answers live in
    // `tests/oauth2_provider_settings_pg.rs`.
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at)
         VALUES ('oauth2_provider_settings',
                 '{\"enable\":true,\"allow_dynamic_registration\":true}', now())",
    )
    .execute(&pool)
    .await
    .expect("enable the oauth2 provider for the suite");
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
    // `api_router_with_auth` already merges the oauth2 management routes;
    // a second merge panics axum's overlapping-route check. The
    // well-known document merges at the listener root, exactly like the
    // production `base_router` mount.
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
            user: user.id,
            organization,
        },
    )
}

impl Test {
    /// Mint a `libredev:all` PAT and return its bearer header pair.
    async fn bearer(&self) -> (&'static str, String) {
        self.bearer_for(self.user).await
    }

    /// Mint a `libredev:all` PAT owned by `user` (cross-subject grant
    /// tests authorize and revoke as two different subjects).
    async fn bearer_for(&self, user: Uuid) -> (&'static str, String) {
        self.bearer_with_scopes(user, &["libredev:all"]).await
    }

    /// Mint a PAT with an explicit scope list (the management-scope tests
    /// need tokens narrower than the wildcard).
    async fn bearer_with_scopes(&self, user: Uuid, scopes: &[&str]) -> (&'static str, String) {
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
                    name: format!("oauth2-test-{}", Uuid::now_v7()),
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

    /// A second live subject in the auth store (no organization membership;
    /// authorizing a client does not require one). Mirrored into the pg
    /// `users` table so subject resolution (`user_id_by_principal`) and the
    /// owner-role checks read the same rows production would.
    async fn second_user(&self) -> Uuid {
        let user = self
            .store
            .create_user(
                &format!("second-{}@example.com", Uuid::now_v7()),
                &format!("second-{}", Uuid::now_v7()),
                "not-used",
                Role::Member,
            )
            .await
            .expect("second user");
        sqlx::query("INSERT INTO users (id, username, email) VALUES ($1, $2, $3)")
            .bind(user.id)
            .bind(format!("second-{}", user.id))
            .bind(format!("second-{}@example.com", user.id))
            .execute(&self.pool)
            .await
            .expect("mirror second user");
        user.id
    }

    /// Grant `user` the site `owner` role so the grants-listing cross-user
    /// RBAC reads the same tables the engine does. The wildcard grant is
    /// part of the seed: the authorization engine votes from `role_grants`
    /// rows (or the store-side owner flag), so the assignment alone would
    /// be authority-less.
    async fn seed_site_owner(&self, user: Uuid) {
        let role_id: Uuid = sqlx::query_scalar(
            "INSERT INTO roles (name, display_name, is_system)
             VALUES ('owner', 'Owner', true) RETURNING id",
        )
        .fetch_one(&self.pool)
        .await
        .expect("owner role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'site', 'allow', '*', '*')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("owner wildcard grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user)
        .bind(self.organization)
        .execute(&self.pool)
        .await
        .expect("owner assignment");
        // The engine caches resolved principals; the seeded rows must be
        // visible to resolutions that started before this call.
        libredev_server::authorization::invalidate_role_cache();
    }

    /// A real cookie session with the same CSRF value in the readable cookie
    /// and the session record. Browser consent tests must not use the bearer
    /// exemption, which would bypass the guard under test.
    async fn browser(&self) -> BrowserAuth {
        let csrf = format!("csrf-{}", Uuid::now_v7());
        let (id, secret, token) = tokens::mint(TokenKind::Session.token_type()).expect("mint");
        let hashed_secret = self.hasher.hash_secret(&secret).expect("hash");
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: self.user,
                    kind: TokenKind::Session,
                    hashed_secret,
                    scopes: vec!["libredev:all".to_owned()],
                    name: format!("oauth2-browser-{}", Uuid::now_v7()),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: Some(csrf.clone()),
                },
            )
            .await
            .expect("browser session");
        BrowserAuth {
            cookie: format!("{SESSION_COOKIE}={token}; {CSRF_COOKIE}={csrf}"),
            csrf,
        }
    }

    async fn browser_get(&self, uri: &str, auth: Option<&BrowserAuth>) -> Response {
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        if let Some(auth) = auth {
            builder = builder.header(header::COOKIE, &auth.cookie);
        }
        let request = builder.body(Body::empty()).expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    async fn browser_form(
        &self,
        uri: &str,
        fields: &[(&str, String)],
        auth: &BrowserAuth,
        csrf: Option<&str>,
        accept_json: bool,
    ) -> Response {
        let body = fields
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::COOKIE, &auth.cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(csrf) = csrf {
            builder = builder.header(CSRF_HEADER, csrf);
        }
        if accept_json {
            builder = builder.header(header::ACCEPT, "application/json");
        }
        let request = builder.body(Body::from(body)).expect("request");
        self.app.clone().oneshot(request).await.expect("service")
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

    /// Unauthenticated POST with a JSON body (the public provider tree:
    /// registration carries no caller credential).
    async fn post_public_json(&self, uri: &str, body: Value) -> Response {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        self.app.clone().oneshot(request).await.expect("service")
    }

    /// Session-authenticated DELETE (the user token purge).
    async fn delete_with_bearer(&self, uri: &str, auth: (&str, String)) -> Response {
        let request = Request::builder()
            .method(Method::DELETE)
            .uri(uri)
            .header(auth.0, auth.1)
            .body(Body::empty())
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

fn location_of(response: &Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .expect("location")
        .to_str()
        .expect("utf8 location")
        .to_owned()
}

fn query_param(url: &str, key: &str) -> Option<String> {
    url.split_once('?')?.1.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| value.to_owned())
    })
}

fn decoded_query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn login_return(location: &str) -> String {
    let query = location.split_once('?').expect("login query").1;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "redirect_uri")
        .expect("redirect_uri")
        .1
        .into_owned()
}

/// Create a confidential client through the management API and return
/// `(body, client_id, plaintext_secret)`.
fn browser_authorization_query(client_id: &str, redirect_uri: &str) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("client_id", client_id);
    query.append_pair("redirect_uri", redirect_uri);
    query.append_pair("response_type", "code");
    query.append_pair("scope", "read");
    query.append_pair("state", "state 123");
    query.append_pair("code_challenge", CHALLENGE);
    query.append_pair("code_challenge_method", "S256");
    query.append_pair("custom", "one");
    query.append_pair("custom", "two");
    format!("?{}", query.finish())
}

async fn create_client(test: &Test, name: &str) -> (Value, String, String) {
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
                "scopes": ["read", "write"],
            }),
            auth,
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "create client: {body}");
    let client_id = body["client_id"].as_str().expect("client_id").to_owned();
    let secret = body["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();
    assert!(
        client_id.starts_with("client_") && client_id.len() == 19,
        "public id shape: {client_id}"
    );
    assert!(secret.starts_with("lcs_"), "secret shape: {secret}");
    (body, client_id, secret)
}

/// Run the full consent + exchange roundtrip and return the token
/// response JSON plus the issued code.
async fn authorize_and_exchange(
    test: &Test,
    client_id: &str,
    secret: &str,
    challenge: &str,
) -> (Value, String) {
    let auth = test.bearer().await;
    authorize_and_exchange_as(test, auth, client_id, secret, challenge).await
}

/// Same flow as [`authorize_and_exchange`] but under a caller-supplied
/// bearer, so cross-subject tests can authorize as a second user.
async fn authorize_and_exchange_as(
    test: &Test,
    auth: (&'static str, String),
    client_id: &str,
    secret: &str,
    challenge: &str,
) -> (Value, String) {
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.to_owned()),
                ("redirect_uri", REDIRECT.to_owned()),
                ("response_type", "code".to_owned()),
                ("scope", "read".to_owned()),
                ("state", "state-123".to_owned()),
                ("code_challenge", challenge.to_owned()),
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
    assert!(
        location.starts_with(&format!("{REDIRECT}?code=")),
        "{location}"
    );
    assert_eq!(
        query_param(&location, "state").as_deref(),
        Some("state-123")
    );
    let code = query_param(&location, "code").expect("code param");
    exchange_code(test, &code, client_id, secret).await
}

/// Authorize without exchanging: the returned code stays outstanding
/// until used or consumed by a per-app revocation.
async fn authorize_only(test: &Test, auth: (&'static str, String), client_id: &str) -> String {
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.to_owned()),
                ("redirect_uri", REDIRECT.to_owned()),
                ("response_type", "code".to_owned()),
                ("scope", "read".to_owned()),
                ("state", "state-123".to_owned()),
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
    assert_eq!(response.status(), StatusCode::FOUND, "{location}");
    query_param(&location, "code").expect("code param")
}

async fn exchange_code(test: &Test, code: &str, client_id: &str, secret: &str) -> (Value, String) {
    let mut fields = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", REDIRECT.to_owned()),
        ("client_id", client_id.to_owned()),
        ("code_verifier", VERIFIER.to_owned()),
    ];
    if !secret.is_empty() {
        fields.push(("client_secret", secret.to_owned()));
    }
    let response = test.send_form("/oauth2/token", &fields, None).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "token exchange: {body}");
    assert_eq!(body["token_type"], "Bearer");
    (body, code.to_owned())
}

/// Refresh-token grant POST; callers assert the status/error themselves
/// (revocation tests need both the success and the `invalid_grant` side).
async fn refresh_with(test: &Test, refresh_token: &str, client_id: &str, secret: &str) -> Response {
    test.send_form(
        "/oauth2/token",
        &[
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", refresh_token.to_owned()),
            ("client_id", client_id.to_owned()),
            ("client_secret", secret.to_owned()),
        ],
        None,
    )
    .await
}

/// The suite hasher signs sequence 1. Initializing durable token_hash at
/// sequence 2 makes every precomputed OAuth successor digest stale without
/// changing client-secret or predecessor verification.
async fn force_stale_oauth_successor_digests(test: &Test) {
    sqlx::query(
        "INSERT INTO encryption_keys (feature, sequence, secret, starts_at)
         VALUES ('token_hash', 2, 'c2VjcmV0', now() - interval '1 minute')",
    )
    .execute(&test.pool)
    .await
    .expect("force durable sequence 2");
}

async fn clear_forced_oauth_signing_sequence(test: &Test) {
    sqlx::query("DELETE FROM encryption_keys WHERE feature = 'token_hash' AND sequence = 2")
        .execute(&test.pool)
        .await
        .expect("restore the suite's uninitialized legacy policy");
}

/// Code-grant POST with every binding parameter caller-supplied; the
/// caller asserts status (the happy-path helper cannot observe failures).
#[allow(clippy::too_many_arguments)] // mirrors the wire form field-for-field
async fn raw_exchange(
    test: &Test,
    code: &str,
    client_id: &str,
    secret: &str,
    verifier: &str,
    redirect: &str,
) -> Response {
    let mut fields = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.to_owned()),
        ("redirect_uri", redirect.to_owned()),
        ("client_id", client_id.to_owned()),
    ];
    if !secret.is_empty() {
        fields.push(("client_secret", secret.to_owned()));
    }
    if !verifier.is_empty() {
        fields.push(("code_verifier", verifier.to_owned()));
    }
    test.send_form("/oauth2/token", &fields, None).await
}

/// PATCH a client through the management API and hand back
/// `(status, body)` for the caller's assertions.
async fn patch_client(test: &Test, client_id: &str, body: Value) -> (StatusCode, Value) {
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::PATCH,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            body,
            auth,
        )
        .await;
    (response.status(), json_of(response).await)
}

/// A valid-shape update body carrying only `grant_types` variation.
fn grant_patch(grants: Value) -> Value {
    json!({
        "name": "grant-meta",
        "redirect_uris": [REDIRECT],
        "grant_types": grants,
    })
}

#[tokio::test]
async fn client_crud_returns_the_secret_exactly_once() {
    let (_pg, test) = test_with("crud", None).await;
    let (created, client_id, secret) = create_client(&test, "crud-app").await;
    assert_eq!(created["client_type"], "confidential");
    assert_eq!(created["organization_id"], test.organization.to_string());

    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["has_secret"], true);
    assert!(body.get("client_secret").is_none(), "secret never rereads");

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
    let body = json_of(response).await;
    assert_eq!(body["clients"].as_array().expect("array").len(), 1);

    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::PATCH,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!({
                "name": "crud-app-renamed",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "scopes": ["read"],
            }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_of(response).await["name"], "crud-app-renamed");

    // The plaintext secret authenticates the client at the token
    // endpoint even with no grant present (wrong grant still authenticates
    // before rejecting, proving credential verification).
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code".to_owned()),
                ("code", "missing_missing".to_owned()),
                ("client_id", client_id.clone()),
                ("client_secret", secret.clone()),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");

    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::DELETE,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn discovery_document_describes_the_provider_at_the_root() {
    let (_pg, test) = test_with("discovery", None).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-authorization-server")
        .header(header::ORIGIN, "https://deploy.example.com")
        .body(Body::empty())
        .expect("request");
    let response = test.app.clone().oneshot(request).await.expect("service");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .expect("no-store on the provider tree")
            .to_str()
            .unwrap(),
        "no-store"
    );
    let body = json_of(response).await;
    // RFC 8414 required metadata, spec-fixed endpoint set.
    assert_eq!(body["issuer"], "https://deploy.example.com");
    assert_eq!(
        body["authorization_endpoint"],
        "https://deploy.example.com/oauth2/authorize"
    );
    assert_eq!(
        body["token_endpoint"],
        "https://deploy.example.com/oauth2/token"
    );
    assert_eq!(
        body["registration_endpoint"],
        "https://deploy.example.com/oauth2/register"
    );
    assert_eq!(
        body["revocation_endpoint"],
        "https://deploy.example.com/oauth2/revoke"
    );
    assert_eq!(body["response_types_supported"][0], "code");
    assert_eq!(body["grant_types_supported"][0], "authorization_code");
    assert_eq!(body["code_challenge_methods_supported"][0], "S256");
    // Provider policy fields carried over from the superseded stand-in.
    assert_eq!(body["refresh_token_reuse_detection"], "revoke_family");
    // The nonstandard stand-in is superseded, not kept alongside (G4).
    let stale = test
        .get_json(
            "/api/v1/oauth2/providers/config",
            ("authorization", String::new()),
        )
        .await;
    assert_eq!(stale.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn plural_token_path_keeps_only_the_scheduled_removal_delete() {
    let (_pg, test) = test_with("plural", None).await;
    // The rename dropped the plural POST: the path still exists (the
    // scheduled-removal DELETE), so the answer is 405, not 404.
    let response = test
        .post_public_json("/oauth2/tokens", json!({"grant_type": "refresh_token"}))
        .await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    // The plural DELETE still revokes (scheduled removal, not silently
    // deleted): a live grant dies through it — now scoped to the named
    // application like the singular path.
    let (_created, client_id, secret) = create_client(&test, "plural-purge").await;
    let (first, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let refresh = first["refresh_token"].as_str().expect("rt").to_owned();
    let auth = test.bearer().await;
    let unscoped = test
        .delete_with_bearer("/oauth2/tokens", test.bearer().await)
        .await;
    assert_eq!(unscoped.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(unscoped).await["error"], "invalid_request");
    let response = test
        .delete_with_bearer(&format!("/oauth2/tokens?client_id={client_id}"), auth)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_of(response).await["revoked"], 1);
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", refresh),
                ("client_id", client_id),
                ("client_secret", secret),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

/// RFC 7591: a public client registers unauthenticated, lands in the
/// default organization with no creator, and completes the code flow.
#[tokio::test]
async fn dynamic_registration_public_client_is_usable_immediately() {
    let (_pg, test) = test_with("dcr", None).await;
    sqlx::query("UPDATE organizations SET is_default = true WHERE id = $1")
        .bind(test.organization)
        .execute(&test.pool)
        .await
        .expect("mark the test organization default");
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({
                "client_name": "dcr-cli",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "scope": "read write",
            }),
        )
        .await;
    let status = response.status();
    let cache_control = response
        .headers()
        .get(header::CACHE_CONTROL)
        .expect("no-store")
        .to_str()
        .unwrap()
        .to_owned();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "register: {body}");
    assert_eq!(cache_control, "no-store");
    let client_id = body["client_id"].as_str().expect("client_id").to_owned();
    assert!(
        client_id.starts_with("client_") && client_id.len() == 19,
        "public id shape: {client_id}"
    );
    assert!(body["client_id_issued_at"].as_i64().expect("issued_at") > 0);
    assert_eq!(body["client_name"], "dcr-cli");
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert_eq!(body["response_types"][0], "code");
    assert!(
        body.get("client_secret").is_none() && body.get("registration_client_uri").is_none(),
        "public clients get no secret; no RFC 7592 surface exists: {body}"
    );

    // Storage facts: default organization landing, NULL creator, and
    // the requested grant types stored verbatim.
    let row: (Uuid, Option<Uuid>, Vec<String>) = sqlx::query_as(
        "SELECT organization_id, created_by, grant_types FROM oauth2_clients WHERE client_id = $1",
    )
    .bind(&client_id)
    .fetch_one(&test.pool)
    .await
    .expect("registered row");
    assert_eq!(row.0, test.organization, "default organization landing");
    assert_eq!(row.1, None, "no creator behind a public registration");
    assert_eq!(
        row.2,
        vec!["authorization_code".to_owned(), "refresh_token".to_owned()]
    );

    // The registered client completes the PKCE code flow end to end.
    let (tokens, _code) = authorize_and_exchange(&test, &client_id, "", CHALLENGE).await;
    assert!(
        tokens["access_token"]
            .as_str()
            .expect("at")
            .starts_with("ldv_at_")
    );
}

#[tokio::test]
async fn dynamic_registration_defaults_to_confidential_with_a_secret() {
    let (_pg, test) = test_with("dcrconf", None).await;
    sqlx::query("UPDATE organizations SET is_default = true WHERE id = $1")
        .bind(test.organization)
        .execute(&test.pool)
        .await
        .expect("mark the test organization default");
    let response = test
        .post_public_json("/oauth2/register", json!({ "redirect_uris": [REDIRECT] }))
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "register: {body}");
    // RFC 7591 defaults: client_secret_basic auth and the server's
    // grant-type set; the secret is returned once, like create.
    assert_eq!(body["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(body["client_name"], "dynamic");
    let secret = body["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();
    assert!(secret.starts_with("lcs_"), "secret shape: {secret}");
    assert_eq!(body["client_secret_expires_at"], 0);
    assert_eq!(body["grant_types"].as_array().expect("grants").len(), 2);

    // The registered credentials authenticate at the token endpoint.
    let client_id = body["client_id"].as_str().expect("client_id").to_owned();
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", "lrt_nosuch_nosuch".to_owned()),
                ("client_id", client_id),
                ("client_secret", secret),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_of(response).await["error"],
        "invalid_grant",
        "client authenticated; the bogus refresh token is the failure"
    );
}

#[tokio::test]
async fn dynamic_registration_refuses_unsupportable_metadata_with_rfc_codes() {
    let (_pg, test) = test_with("dcrerr", None).await;
    sqlx::query("UPDATE organizations SET is_default = true WHERE id = $1")
        .bind(test.organization)
        .execute(&test.pool)
        .await
        .expect("mark the test organization default");

    // Grant type the provider never implements (RFC 7591 section 3.2.2).
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({
                "redirect_uris": [REDIRECT],
                "grant_types": ["client_credentials"],
            }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_of(response).await;
    assert_eq!(body["error"], "invalid_client_metadata");
    assert!(
        body.get("message").is_none(),
        "RFC tree never uses the envelope"
    );

    // Response type outside the code flow.
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({ "redirect_uris": [REDIRECT], "response_types": ["token"] }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_client_metadata");

    // Token-endpoint auth method outside basic/none.
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "private_key_jwt",
            }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_client_metadata");

    // The code grant requires redirect URIs; a non-https URI is refused
    // with the dedicated RFC 7591 code.
    let response = test
        .post_public_json("/oauth2/register", json!({ "client_name": "x" }))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_redirect_uri");
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({ "redirect_uris": ["http://evil.example.com/cb"] }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_redirect_uri");
}

#[tokio::test]
async fn authorization_code_happy_path_backs_api_keys_and_grants() {
    let (_pg, test) = test_with("happy", None).await;
    let (_created, client_id, secret) = create_client(&test, "spa-bridge").await;
    let (body, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let access = body["access_token"].as_str().expect("access_token");
    assert!(
        access.starts_with("ldv_at_"),
        "access token shape: {access}"
    );
    assert_eq!(body["expires_in"], 3600);
    assert_eq!(body["scope"], "read");
    let refresh = body["refresh_token"].as_str().expect("refresh_token");
    assert!(refresh.starts_with("lrt_"), "refresh shape: {refresh}");

    // The access token is backed by an api_keys row of kind oauth_app
    // and a grant row; both are the middleware and revocation seams.
    // Token layout is `ldv_<kind>_<id12>_<secret43>`: the id is the third
    // `_`-separated segment, and counting from the LEFT is what keeps the
    // extraction correct when the base64url secret itself contains `_`.
    let api_key_id = access.split('_').nth(2).expect("token id segment");
    let kind: String = sqlx::query_scalar("SELECT kind::text FROM api_keys WHERE token_id = $1")
        .bind(api_key_id)
        .fetch_one(&test.pool)
        .await
        .expect("api key row exists");
    assert_eq!(kind, "oauth_app");
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM oauth2_tokens WHERE api_key_id = $1")
            .bind(api_key_id)
            .fetch_one(&test.pool)
            .await
            .expect("grant row exists");
    assert_eq!(grants, 1);
    // The presented code is consumed.
    let unused: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM oauth2_authorization_codes WHERE used_at IS NULL",
    )
    .fetch_one(&test.pool)
    .await
    .expect("codes");
    assert_eq!(unused, 0);
}

#[tokio::test]
async fn authorize_rejects_unregistered_redirect_uri_with_rfc_json() {
    let (_pg, test) = test_with("redirect", None).await;
    let (_created, client_id, _secret) = create_client(&test, "strict-redirect").await;
    let auth = test.bearer().await;
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id),
                ("redirect_uri", "https://evil.example.com/steal".to_owned()),
                ("response_type", "code".to_owned()),
                ("code_challenge", CHALLENGE.to_owned()),
                ("code_challenge_method", "S256".to_owned()),
                ("approve", "true".to_owned()),
            ],
            Some(auth),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        response.headers().get(header::LOCATION).is_none(),
        "no open redirect"
    );
    let body = json_of(response).await;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body.get("message").is_none(),
        "RFC tree never uses the envelope"
    );
}

#[tokio::test]
async fn public_client_requires_pkce_and_needs_no_secret() {
    let (_pg, test) = test_with("pkce", None).await;
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            json!({
                "name": "mobile-app",
                "client_type": "public",
                "redirect_uris": [REDIRECT],
                "scopes": ["read"],
            }),
            auth,
        )
        .await;
    let created = json_of(response).await;
    let client_id = created["client_id"].as_str().expect("client_id").to_owned();
    assert!(created.get("client_secret").is_none() || created["client_secret"] == Value::Null);

    let auth = test.bearer().await;
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.clone()),
                ("redirect_uri", REDIRECT.to_owned()),
                ("response_type", "code".to_owned()),
                ("scope", "read".to_owned()),
                ("approve", "true".to_owned()),
            ],
            Some(auth),
        )
        .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "PKCE required for public clients"
    );
    assert_eq!(json_of(response).await["error"], "invalid_request");

    // Full roundtrip without any client secret.
    let (body, _code) = authorize_and_exchange(&test, &client_id, "", CHALLENGE).await;
    assert!(
        body["access_token"]
            .as_str()
            .expect("at")
            .starts_with("ldv_at_")
    );
}

#[tokio::test]
async fn authorization_code_is_single_use() {
    let (_pg, test) = test_with("singleuse", None).await;
    let (_created, client_id, secret) = create_client(&test, "single-use").await;
    let auth = test.bearer().await;
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.clone()),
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
    let code = query_param(&location_of(&response), "code").expect("code");
    let exchange = |code: &str| {
        vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", REDIRECT.to_owned()),
            ("client_id", client_id.clone()),
            ("client_secret", secret.clone()),
            ("code_verifier", VERIFIER.to_owned()),
        ]
    };
    let first = test
        .send_form("/oauth2/token", &exchange(&code), None)
        .await;
    assert_eq!(first.status(), StatusCode::OK);
    let replay = test
        .send_form("/oauth2/token", &exchange(&code), None)
        .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(replay).await["error"], "invalid_grant");
}

#[tokio::test]
async fn pkce_mismatch_is_invalid_grant() {
    let (_pg, test) = test_with("pkcemismatch", None).await;
    let (_created, client_id, secret) = create_client(&test, "pkce-mismatch").await;
    let auth = test.bearer().await;
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.clone()),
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
    let code = query_param(&location_of(&response), "code").expect("code");
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code".to_owned()),
                ("code", code),
                ("redirect_uri", REDIRECT.to_owned()),
                ("client_id", client_id),
                ("client_secret", secret),
                (
                    "code_verifier",
                    "some-other-verifier-value-entirely-x".to_owned(),
                ),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn expired_authorization_code_is_invalid_grant() {
    let (_pg, test) = test_with("expired", None).await;
    let (_created, client_id, secret) = create_client(&test, "expired-code").await;
    // Seed a code directly (hashes come from the deterministic test
    // hasher), with expiry already past.
    let client_pk: Uuid = sqlx::query_scalar("SELECT id FROM oauth2_clients WHERE client_id = $1")
        .bind(&client_id)
        .fetch_one(&test.pool)
        .await
        .expect("client row");
    let secret_segment = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let hashed = test.hasher.hash_secret_bytes(secret_segment).expect("hash");
    sqlx::query(
        "INSERT INTO oauth2_authorization_codes (secret_prefix, hashed_secret, user_id,
                 client_id, redirect_uri, scope, expires_at)
         VALUES ('expseg', $1, $2, $3, 'https://app.example.com/callback', 'read',
                 now() - interval '1 minute')",
    )
    .bind(&hashed)
    .bind(test.user)
    .bind(client_pk)
    .execute(&test.pool)
    .await
    .expect("seed expired code");

    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code".to_owned()),
                ("code", format!("expseg_{secret_segment}")),
                ("redirect_uri", REDIRECT.to_owned()),
                ("client_id", client_id),
                ("client_secret", secret),
                ("code_verifier", VERIFIER.to_owned()),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_rotates_and_reuse_revokes_the_family() {
    let (_pg, test) = test_with("rotation", None).await;
    let (_created, client_id, secret) = create_client(&test, "rotating").await;
    let (first, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let refresh_one = first["refresh_token"].as_str().expect("rt1").to_owned();

    let refresh_with = |token: &str| {
        vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", token.to_owned()),
            ("client_id", client_id.clone()),
            ("client_secret", secret.clone()),
        ]
    };
    let response = test
        .send_form("/oauth2/token", &refresh_with(&refresh_one), None)
        .await;
    assert_eq!(response.status(), StatusCode::OK, "first rotation");
    let second = json_of(response).await;
    let refresh_two = second["refresh_token"].as_str().expect("rt2").to_owned();
    assert_ne!(
        refresh_one, refresh_two,
        "rotation issues a new refresh token"
    );

    // Replay of the rotated token: reuse detection revokes the family.
    let replay = test
        .send_form("/oauth2/token", &refresh_with(&refresh_one), None)
        .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(replay).await["error"], "invalid_grant");

    // The successor is now dead too (whole-family revoke).
    let after = test
        .send_form("/oauth2/token", &refresh_with(&refresh_two), None)
        .await;
    assert_eq!(after.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(after).await["error"], "invalid_grant");
}

#[tokio::test]
async fn wrong_client_secret_is_invalid_client_with_challenge() {
    let (_pg, test) = test_with("secret", None).await;
    let (_created, client_id, _secret) = create_client(&test, "secret-check").await;
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", "lrt_nosuch_nosuch".to_owned()),
                ("client_id", client_id),
                ("client_secret", "lcs_did-not-work-at-all".to_owned()),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .expect("challenge")
            .to_str()
            .unwrap(),
        "Basic realm=\"OAuth2\""
    );
    assert_eq!(json_of(response).await["error"], "invalid_client");
}

#[tokio::test]
async fn revoke_is_always_200_and_kills_the_grant() {
    let (_pg, test) = test_with("revoke", None).await;
    let (_created, client_id, secret) = create_client(&test, "revoker").await;
    let response = test
        .send_form(
            "/oauth2/revoke",
            &[
                ("token", "nonexistent_tokenvalue".to_owned()),
                ("client_id", client_id.clone()),
                ("client_secret", secret.clone()),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK, "unknown token still 200");

    let (first, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let refresh = first["refresh_token"].as_str().expect("rt").to_owned();
    let response = test
        .send_form(
            "/oauth2/revoke",
            &[
                ("token", refresh.clone()),
                ("client_id", client_id.clone()),
                ("client_secret", secret.clone()),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    // The revoked grant can no longer rotate.
    let response = test
        .send_form(
            "/oauth2/token",
            &[
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", refresh),
                ("client_id", client_id),
                ("client_secret", secret),
            ],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn user_token_purge_requires_client_id_and_revokes_only_that_app() {
    let (_pg, test) = test_with("purge-scope", None).await;
    let (_created, client_id, secret) = create_client(&test, "purge-scope-app").await;
    let (first, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let refresh = first["refresh_token"].as_str().expect("rt").to_owned();
    let auth = test.bearer().await;

    // The old silent revoke-everything default is gone: without an
    // application there is no safe target, so the route refuses (RFC shape,
    // never the spec-17 envelope).
    for path in ["/oauth2/token", "/oauth2/tokens"] {
        let response = test.delete_with_bearer(path, test.bearer().await).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            json_of(response).await["error"],
            "invalid_request",
            "{path}"
        );
    }
    // The refusal revoked nothing: the refresh token still works.
    let response = refresh_with(&test, &refresh, &client_id, &secret).await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = test
        .delete_with_bearer(&format!("/oauth2/token?client_id={client_id}"), auth)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["revoked"], 1);
    assert_eq!(body["codes"], 0);
    let response = refresh_with(&test, &refresh, &client_id, &secret).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn per_app_purge_spares_other_apps_and_consumes_outstanding_codes() {
    let (_pg, test) = test_with("purge-per-app", None).await;
    let (_created, removed_id, removed_secret) = create_client(&test, "removed-app").await;
    let (_created, kept_id, kept_secret) = create_client(&test, "kept-app").await;
    let (removed, _) = authorize_and_exchange(&test, &removed_id, &removed_secret, CHALLENGE).await;
    let (kept, _) = authorize_and_exchange(&test, &kept_id, &kept_secret, CHALLENGE).await;
    let removed_rt = removed["refresh_token"].as_str().expect("rt").to_owned();
    let kept_rt = kept["refresh_token"].as_str().expect("rt").to_owned();
    // A second, unexchanged approval leaves an outstanding code behind.
    authorize_only(&test, test.bearer().await, &removed_id).await;

    let auth = test.bearer().await;
    let response = test
        .delete_with_bearer(&format!("/oauth2/token?client_id={removed_id}"), auth)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["revoked"], 1);
    assert_eq!(body["codes"], 1, "the outstanding code is consumed too");

    let response = refresh_with(&test, &removed_rt, &removed_id, &removed_secret).await;
    assert_eq!(json_of(response).await["error"], "invalid_grant");
    let response = refresh_with(&test, &kept_rt, &kept_id, &kept_secret).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the other application survives"
    );

    // Backing credentials: the removed app's oauth_app api keys are revoked,
    // the kept app's are live.
    let revoked_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys k
         JOIN oauth2_tokens t ON t.api_key_id = k.token_id
         JOIN oauth2_clients c ON c.id = t.client_id
         WHERE c.client_id = $1 AND k.kind = 'oauth_app' AND k.revoked_at IS NOT NULL",
    )
    .bind(&removed_id)
    .fetch_one(&test.pool)
    .await
    .expect("count revoked keys");
    assert_eq!(revoked_keys, 1);
    let live_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys k
         JOIN oauth2_tokens t ON t.api_key_id = k.token_id
         JOIN oauth2_clients c ON c.id = t.client_id
         WHERE c.client_id = $1 AND k.kind = 'oauth_app' AND k.revoked_at IS NULL
           AND t.rotated_at IS NULL",
    )
    .bind(&kept_id)
    .fetch_one(&test.pool)
    .await
    .expect("count live keys");
    assert_eq!(live_keys, 1);
}

#[tokio::test]
async fn per_app_purge_is_subject_scoped() {
    let (_pg, test) = test_with("purge-subject", None).await;
    let (_created, client_id, secret) = create_client(&test, "shared-app").await;
    let second = test.second_user().await;
    let second_auth = test.bearer_for(second).await;
    let (mine, _) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let (theirs, _) =
        authorize_and_exchange_as(&test, second_auth, &client_id, &secret, CHALLENGE).await;
    let their_rt = theirs["refresh_token"].as_str().expect("rt").to_owned();
    let my_rt = mine["refresh_token"].as_str().expect("rt").to_owned();

    let response = test
        .delete_with_bearer(
            &format!("/api/v1/oauth2/grants/{client_id}"),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["revoked"], 1, "only the caller's grant is removed");

    let their_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth2_tokens t
         JOIN oauth2_clients c ON c.id = t.client_id
         WHERE c.client_id = $1 AND t.user_id = $2 AND t.revoked_at IS NULL",
    )
    .bind(&client_id)
    .bind(second)
    .fetch_one(&test.pool)
    .await
    .expect("count grants");
    assert_eq!(their_grants, 1);
    let response = refresh_with(&test, &their_rt, &client_id, &secret).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the other subject keeps working"
    );
    let response = refresh_with(&test, &my_rt, &client_id, &secret).await;
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn grants_listing_scopes_to_the_subject() {
    let (_pg, test) = test_with("grants-list", None).await;
    let (_created, client_id, secret) = create_client(&test, "listed-app").await;
    authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;

    let response = test
        .get_json("/api/v1/oauth2/grants", test.bearer().await)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    let grants = body["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["client_id"], client_id.as_str());
    assert_eq!(grants[0]["name"], "listed-app");
    assert_eq!(grants[0]["scopes"], serde_json::json!(["read"]));
    assert_eq!(grants[0]["active_grants"], 1);
    assert_eq!(grants[0]["pending_codes"], 0);

    let second = test.second_user().await;
    let (_created, other_id, other_secret) = create_client(&test, "other-app").await;
    let second_auth = test.bearer_for(second).await;
    authorize_and_exchange_as(&test, second_auth, &other_id, &other_secret, CHALLENGE).await;

    // Naming another subject without the site-owner bit is a refusal, and
    // an unknown subject is a 404, and `me` is the caller.
    let response = test
        .get_json(
            &format!("/api/v1/oauth2/grants?user_id={second}"),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test
        .get_json(
            &format!("/api/v1/oauth2/grants?user_id={}", Uuid::now_v7()),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = test
        .get_json("/api/v1/oauth2/grants?user_id=me", test.bearer().await)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_of(response).await["grants"]
            .as_array()
            .expect("array")
            .len(),
        1
    );

    // The site owner reads the same projection for another subject.
    test.seed_site_owner(test.user).await;
    let response = test
        .get_json(
            &format!("/api/v1/oauth2/grants?user_id={second}"),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    let grants = body["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["client_id"], other_id.as_str());
}

#[tokio::test]
async fn management_grant_routes_revoke_per_app_then_all() {
    let (_pg, test) = test_with("grants-routes", None).await;
    let (_created, first_id, first_secret) = create_client(&test, "route-app-a").await;
    let (_created, second_id, second_secret) = create_client(&test, "route-app-b").await;
    let (first, _) = authorize_and_exchange(&test, &first_id, &first_secret, CHALLENGE).await;
    let (second, _) = authorize_and_exchange(&test, &second_id, &second_secret, CHALLENGE).await;
    let first_rt = first["refresh_token"].as_str().expect("rt").to_owned();
    let second_rt = second["refresh_token"].as_str().expect("rt").to_owned();

    // Unknown application: uniform client-not-found posture (envelope 404).
    let response = test
        .delete_with_bearer("/api/v1/oauth2/grants/client_missing0", test.bearer().await)
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = test
        .delete_with_bearer(
            &format!("/api/v1/oauth2/grants/{first_id}"),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["revoked"], 1);
    let response = test
        .get_json("/api/v1/oauth2/grants", test.bearer().await)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    let grants = body["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["client_id"], second_id.as_str());

    // The explicit all-apps purge removes what remains.
    let response = test
        .delete_with_bearer("/api/v1/oauth2/grants", test.bearer().await)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_of(response).await["revoked"], 1);
    let response = test
        .get_json("/api/v1/oauth2/grants", test.bearer().await)
        .await;
    assert_eq!(json_of(response).await["grants"], json!([]));

    let response = refresh_with(&test, &first_rt, &first_id, &first_secret).await;
    assert_eq!(json_of(response).await["error"], "invalid_grant");
    let response = refresh_with(&test, &second_rt, &second_id, &second_secret).await;
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn cross_organization_calls_are_invisible() {
    let foreign = Uuid::now_v7();
    let (_pg, test) = test_with("crossorg", Some(foreign)).await;
    let (_created, client_id, _secret) = create_client(&test, "home-org-app").await;

    // Same authenticated user, foreign organization context: reads 404.
    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!("/api/v1/oauth2/clients?organization_id={foreign}"),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!("/api/v1/oauth2/clients/{client_id}?organization_id={foreign}"),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // And a write against the foreign org is refused, not silently scoped.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::DELETE,
            &format!("/api/v1/oauth2/clients/{client_id}?organization_id={foreign}"),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

// ----------------------------------------------------------------------
// Management RBAC (audit P1): mutations need the explicit manage scope
// PLUS an `oauth2_app` administrative grant; membership alone is not
// authority. Reads stay membership-scoped.
// ----------------------------------------------------------------------

/// A plain same-organization member — even holding a `libredev:all`
/// PAT — is denied every client mutation, and may still read.
#[tokio::test]
async fn plain_org_member_is_denied_every_client_mutation() {
    let (_pg, test) = test_with("memberdeny", None).await;
    let (_created, client_id, _secret) = create_client(&test, "admin-owned-app").await;
    let plain = test.second_user().await;
    seed_membership(&test.pool, plain, test.organization).await;
    let auth = test.bearer_for(plain).await;

    // Create.
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            json!({ "name": "member-attempt", "redirect_uris": [REDIRECT] }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_of(response).await["code"], "FORBIDDEN");

    // Update.
    let auth = test.bearer_for(plain).await;
    let response = test
        .send_json(
            Method::PATCH,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!({
                "name": "member-rename",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code"],
            }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Delete.
    let auth = test.bearer_for(plain).await;
    let response = test
        .send_json(
            Method::DELETE,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Secret rotation.
    let auth = test.bearer_for(plain).await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients/{client_id}/secret?organization_id={}",
                test.organization
            ),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Reads stay open to the member (the list shows the registry).
    let auth = test.bearer_for(plain).await;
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
    assert_eq!(
        json_of(response).await["clients"]
            .as_array()
            .expect("list")
            .len(),
        1
    );
}

/// A token without `oauth2_app:manage` cannot mutate even when the
/// subject holds the org grant; minting the new catalog scope works and
/// authorizes the same calls.
#[tokio::test]
async fn management_requires_the_explicit_manage_scope() {
    let (_pg, test) = test_with("managescope", None).await;

    // `read` on an org admin: scope gate refuses before roles are consulted.
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            json!({ "name": "scopeless", "redirect_uris": [REDIRECT] }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The catalog scope mints and authorizes (also proves `oauth2_app:manage`
    // is now a mintable scope and maps onto the engine's `oauth2_app` type).
    let auth = test
        .bearer_with_scopes(test.user, &["oauth2_app:manage"])
        .await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            json!({ "name": "scoped", "redirect_uris": [REDIRECT] }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = json_of(response).await;
    assert_eq!(body["name"], "scoped");
}

/// The deployment owner (site wildcard through the engine) mutates
/// without an organization grant.
#[tokio::test]
async fn site_owner_writes_any_organization() {
    let (_pg, test) = test_with("ownerwrite", None).await;
    let owner = test
        .store
        .create_user(
            "owner-write@example.com",
            "owner-write",
            "not-used",
            Role::Owner,
        )
        .await
        .expect("owner user");
    sqlx::query("INSERT INTO users (id, username, email) VALUES ($1, $2, $3)")
        .bind(owner.id)
        .bind(format!("owner-write-{}", owner.id))
        .bind("owner-write@example.com")
        .execute(&test.pool)
        .await
        .expect("mirror owner");
    // The store-level owner check (read gate) reads the pg role rows too.
    test.seed_site_owner(owner.id).await;
    assert_ne!(owner.id, test.user);

    let auth = test.bearer_for(owner.id).await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients?organization_id={}",
                test.organization
            ),
            json!({ "name": "owner-app", "redirect_uris": [REDIRECT] }),
            auth,
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "owner create: {body}");
    let client_id = body["client_id"].as_str().expect("client_id").to_owned();

    let auth = test.bearer_for(owner.id).await;
    let response = test
        .send_json(
            Method::PATCH,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!({
                "name": "owner-app-renamed",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code"],
            }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let auth = test.bearer_for(owner.id).await;
    let response = test
        .send_json(
            Method::POST,
            &format!(
                "/api/v1/oauth2/clients/{client_id}/secret?organization_id={}",
                test.organization
            ),
            json!(null),
            auth,
        )
        .await;
    let secret = json_of(response).await["client_secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    assert!(secret.starts_with("lcs_"));

    let auth = test.bearer_for(owner.id).await;
    let response = test
        .send_json(
            Method::DELETE,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

// ----------------------------------------------------------------------
// Per-flow grant enforcement + sane grant metadata (audit P2).
// ----------------------------------------------------------------------

/// Registration and update refuse grant sets this provider cannot honor:
/// refresh-only (nothing ever mints the first refresh token), unknown or
/// duplicate types, and the code flow without redirect URIs. Rejected
/// writes leave the stored metadata untouched.
#[tokio::test]
async fn registration_and_update_reject_unfulfillable_grant_sets() {
    let (_pg, test) = test_with("grantmeta", None).await;
    let (_created, client_id, _secret) = create_client(&test, "grant-meta").await;

    // Refresh-only: unfulfillable (the code flow is the only refresh source).
    let (status, body) =
        patch_client(&test, &client_id, grant_patch(json!(["refresh_token"]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "refresh-only: {body}");
    // Unknown grant type.
    let (status, _) = patch_client(
        &test,
        &client_id,
        grant_patch(json!(["client_credentials"])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Duplicate entries.
    let (status, _) = patch_client(
        &test,
        &client_id,
        grant_patch(json!(["authorization_code", "authorization_code"])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The code flow without redirect URIs.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::PATCH,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!({ "name": "grant-meta", "redirect_uris": [], "grant_types": ["authorization_code"] }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_status, body) = patch_client(
        &test,
        &client_id,
        grant_patch(json!(["authorization_code", "refresh_token"])),
    )
    .await;
    assert_eq!(body["name"], "grant-meta");

    // Nothing above touched the stored metadata.
    let auth = test.bearer().await;
    let response = test
        .get_json(
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            auth,
        )
        .await;
    let body = json_of(response).await;
    assert_eq!(
        body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );

    // DCR carries the same rule with the RFC 7591 code.
    sqlx::query("UPDATE organizations SET is_default = true WHERE id = $1")
        .bind(test.organization)
        .execute(&test.pool)
        .await
        .expect("mark the test organization default");
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({ "redirect_uris": [REDIRECT], "grant_types": ["refresh_token"] }),
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "refresh-only DCR: {body}");
    assert_eq!(body["error"], "invalid_client_metadata");
    let response = test
        .post_public_json(
            "/oauth2/register",
            json!({
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token", "refresh_token"],
            }),
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "duplicate DCR: {body}");
    assert_eq!(body["error"], "invalid_client_metadata");
}

/// A client whose registry entry lacks a flow's grant is refused on that
/// flow with `unauthorized_client` — checked before any credential is
/// consulted, so neither the code nor a refresh token is ever consumed.
#[tokio::test]
async fn client_without_a_flow_grant_is_refused_flow_by_flow() {
    let (_pg, test) = test_with("grantflow", None).await;
    let (_created, client_id, secret) = create_client(&test, "grant-flow").await;
    // Force a refresh-only registration below the metadata validator
    // (simulates a drifted row): the flow gates must still hold.
    sqlx::query("UPDATE oauth2_clients SET grant_types = '{refresh_token}' WHERE client_id = $1")
        .bind(&client_id)
        .execute(&test.pool)
        .await
        .expect("drift grants");

    // Authorize: the flow needs `authorization_code`.
    let auth = test.bearer().await;
    let response = test
        .send_form(
            "/oauth2/authorize",
            &[
                ("client_id", client_id.clone()),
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
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "unauthorized_client");

    // Exchange: same grant checked independently of the authorize gate.
    let response = raw_exchange(
        &test,
        "no_such_code_x",
        &client_id,
        &secret,
        VERIFIER,
        REDIRECT,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "unauthorized_client");

    // Refresh: the grant IS registered, so the gate passes and the uniform
    // unknown-token posture (`invalid_grant`) proves the difference.
    let response = refresh_with(
        &test,
        "lrt_nosuchsecret_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &client_id,
        &secret,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

/// A client registered only for `authorization_code` completes the code
/// flow but is never issued a refresh token.
#[tokio::test]
async fn authorization_only_client_gets_no_refresh_token() {
    let (_pg, test) = test_with("authzonly", None).await;
    let (_created, client_id, secret) = create_client(&test, "authz-only").await;
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::PATCH,
            &format!(
                "/api/v1/oauth2/clients/{client_id}?organization_id={}",
                test.organization
            ),
            json!({
                "name": "authz-only",
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code"],
            }),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let (body, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    assert!(
        body.get("refresh_token").is_none(),
        "no refresh grant registered: {body}"
    );
    assert!(
        body["access_token"]
            .as_str()
            .expect("access")
            .starts_with("ldv_at_")
    );
}

// ----------------------------------------------------------------------
// Atomic consume-then-issue (audit P2): binding checks run BEFORE the
// credential is consumed, and consumption + issuance share one
// transaction, so any rejection or storage failure leaves the code or
// refresh token redeemable.
// ----------------------------------------------------------------------

/// Wrong client, bad verifier, and redirect mismatch each answer
/// `invalid_grant` — and each leaves the code LIVE for the legitimate
/// redemption that follows.
#[tokio::test]
async fn binding_failures_leave_the_code_redeemable() {
    let (_pg, test) = test_with("atomiccode", None).await;
    let (_created, client_a, secret_a) = create_client(&test, "atomic-a").await;
    let (_created, client_b, secret_b) = create_client(&test, "atomic-b").await;
    let auth = test.bearer().await;
    let code = authorize_only(&test, auth, &client_a).await;

    // Wrong client.
    let response = raw_exchange(&test, &code, &client_b, &secret_b, VERIFIER, REDIRECT).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_of(response).await;
    assert_eq!(body["error"], "invalid_grant");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or_default()
            .contains("not issued to this client"),
        "{body}"
    );

    // Bad verifier.
    let response = raw_exchange(
        &test,
        &code,
        &client_a,
        &secret_a,
        "wrong-verifier-value-0000000000000",
        REDIRECT,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");

    // Redirect mismatch.
    let response = raw_exchange(
        &test,
        &code,
        &client_a,
        &secret_a,
        VERIFIER,
        "https://elsewhere.example.com/cb",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");

    // The code was never burned: the legitimate exchange succeeds.
    let response = raw_exchange(&test, &code, &client_a, &secret_a, VERIFIER, REDIRECT).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "code must survive failures: {body}");

    // And only NOW a second redemption fails (single use still enforced).
    let response = raw_exchange(&test, &code, &client_a, &secret_a, VERIFIER, REDIRECT).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_of(response).await["error"], "invalid_grant");
}

/// Presenting a refresh token to the wrong client answers
/// `invalid_grant` without consuming the rotation — the legitimate
/// client can still rotate it afterwards.
#[tokio::test]
async fn wrong_client_refresh_rotation_leaves_token_live() {
    let (_pg, test) = test_with("atomicrefresh", None).await;
    let (_created, client_a, secret_a) = create_client(&test, "rotate-a").await;
    let (_created, client_b, secret_b) = create_client(&test, "rotate-b").await;
    let (body, _code) = authorize_and_exchange(&test, &client_a, &secret_a, CHALLENGE).await;
    let refresh = body["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    let response = refresh_with(&test, &refresh, &client_b, &secret_b).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_of(response).await;
    assert_eq!(body["error"], "invalid_grant");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or_default()
            .contains("not issued to this client"),
        "{body}"
    );

    // The predecessor was NOT consumed: the real client rotates fine.
    let response = refresh_with(&test, &refresh, &client_a, &secret_a).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "rotation must survive mismatch: {body}"
    );
    assert_ne!(
        body["refresh_token"].as_str().expect("rotated"),
        refresh,
        "rotation issues a successor"
    );
}

/// A storage failure DURING issuance rolls the whole exchange back: the
/// code stays unused, no partial `api_keys`/grant rows exist, and the
/// retry after the fault clears succeeds.
#[tokio::test]
async fn mid_issuance_storage_failure_rolls_the_exchange_back() {
    let (_pg, test) = test_with("atomicfail", None).await;
    let (_created, client_id, secret) = create_client(&test, "fail-inject").await;
    let auth = test.bearer().await;
    let code = authorize_only(&test, auth, &client_id).await;

    // Deterministic mid-transaction failure: every `oauth2_tokens`
    // insert violates the injected CHECK from now on.
    sqlx::query(
        "ALTER TABLE oauth2_tokens ADD CONSTRAINT inject_issue_failure CHECK (false) NOT VALID",
    )
    .execute(&test.pool)
    .await
    .expect("inject failure");

    let response = raw_exchange(&test, &code, &client_id, &secret, VERIFIER, REDIRECT).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json_of(response).await["error"], "server_error");

    // Nothing was consumed, nothing was half-issued.
    let unused: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM oauth2_authorization_codes WHERE used_at IS NULL",
    )
    .fetch_one(&test.pool)
    .await
    .expect("codes");
    assert_eq!(unused, 1, "the failed exchange must roll the consume back");
    let keys: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM api_keys WHERE kind = 'oauth_app'")
            .fetch_one(&test.pool)
            .await
            .expect("api keys");
    assert_eq!(keys, 0, "no orphan access key from the rolled-back issue");

    // Fault clears: the same code still redeems successfully.
    sqlx::query("ALTER TABLE oauth2_tokens DROP CONSTRAINT inject_issue_failure")
        .execute(&test.pool)
        .await
        .expect("clear failure");
    let response = raw_exchange(&test, &code, &client_id, &secret, VERIFIER, REDIRECT).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "retry after fault: {body}");
}

#[tokio::test]
async fn stale_successor_rolls_back_code_consumption_and_returns_no_plaintext() {
    let (_pg, test) = test_with("stale-code", None).await;
    let (_created, client_id, secret) = create_client(&test, "stale-code").await;
    let code = authorize_only(&test, test.bearer().await, &client_id).await;
    force_stale_oauth_successor_digests(&test).await;

    let response = raw_exchange(&test, &code, &client_id, &secret, VERIFIER, REDIRECT).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let body = json_of(response).await;
    assert_eq!(body["error"], "server_error");
    assert!(body.get("access_token").is_none());
    assert!(body.get("refresh_token").is_none());
    assert!(!body.to_string().contains(&code), "error redacts {body}");

    let unused: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM oauth2_authorization_codes WHERE used_at IS NULL",
    )
    .fetch_one(&test.pool)
    .await
    .expect("code consumption rollback");
    assert_eq!(unused, 1, "every stale attempt rolls back its consume");
    let keys: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM api_keys WHERE kind = 'oauth_app'",
    )
    .fetch_one(&test.pool)
    .await
    .expect("access mirror rollback");
    assert_eq!(keys, 0);
    let grants: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM oauth2_tokens")
        .fetch_one(&test.pool)
        .await
        .expect("grant rollback");
    assert_eq!(grants, 0);

    // Once the durable signing view converges, an explicit new request can
    // redeem the still-live predecessor with entirely fresh material.
    clear_forced_oauth_signing_sequence(&test).await;
    let response = raw_exchange(&test, &code, &client_id, &secret, VERIFIER, REDIRECT).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "fresh explicit retry: {body}");
    assert!(body.get("access_token").is_some());
    assert!(body.get("refresh_token").is_some());
}

#[tokio::test]
async fn stale_successor_rolls_back_refresh_consumption_and_returns_no_plaintext() {
    let (_pg, test) = test_with("stale-refresh", None).await;
    let (_created, client_id, secret) = create_client(&test, "stale-refresh").await;
    let (issued, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let predecessor = issued["refresh_token"]
        .as_str()
        .expect("predecessor refresh")
        .to_owned();
    force_stale_oauth_successor_digests(&test).await;

    let response = refresh_with(&test, &predecessor, &client_id, &secret).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = json_of(response).await;
    assert_eq!(body["error"], "server_error");
    assert!(body.get("access_token").is_none());
    assert!(body.get("refresh_token").is_none());
    assert!(
        !body.to_string().contains(&predecessor),
        "error redacts predecessor and successor plaintext: {body}"
    );

    let lifecycle: (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT rotated_at, revoked_at FROM oauth2_tokens",
    )
    .fetch_one(&test.pool)
    .await
    .expect("predecessor lifecycle");
    assert_eq!(lifecycle.0, None, "rotation consumption rolled back");
    assert_eq!(lifecycle.1, None, "stale issuance is not refresh reuse");
    let grants: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM oauth2_tokens")
        .fetch_one(&test.pool)
        .await
        .expect("grant count");
    assert_eq!(grants, 1, "no successor grant leaked from any attempt");
    let keys: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM api_keys WHERE kind = 'oauth_app'",
    )
    .fetch_one(&test.pool)
    .await
    .expect("key count");
    assert_eq!(keys, 1, "no successor access mirror leaked");

    clear_forced_oauth_signing_sequence(&test).await;
    let response = refresh_with(&test, &predecessor, &client_id, &secret).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "fresh explicit retry: {body}");
    assert_ne!(
        body["refresh_token"].as_str().expect("successor"),
        predecessor
    );
}

#[tokio::test]
async fn normal_exchange_and_refresh_keep_fresh_authoritative_expiry_mirrors() {
    let (_pg, test) = test_with("fresh-normal", None).await;
    let (_created, client_id, secret) = create_client(&test, "fresh-normal").await;
    let (issued, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    assert_eq!(issued["expires_in"], 3_600);
    let access = issued["access_token"].as_str().expect("access");
    let api_key_id = access.split('_').nth(2).expect("access id");
    let mirror: (DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT k.expires_at, t.expires_at, t.refresh_expires_at
         FROM api_keys k JOIN oauth2_tokens t ON t.api_key_id = k.token_id
         WHERE k.token_id = $1",
    )
    .bind(api_key_id)
    .fetch_one(&test.pool)
    .await
    .expect("exchange expiry mirror");
    assert_eq!(mirror.0, mirror.1, "api_keys remains authoritative");
    assert!(mirror.0 > Utc::now());
    assert!(mirror.2.is_some_and(|expires_at| expires_at > Utc::now()));

    let predecessor = issued["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();
    let response = refresh_with(&test, &predecessor, &client_id, &secret).await;
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let status = response.status();
    let rotated = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "normal refresh: {rotated}");
    assert_eq!(rotated["expires_in"], 3_600);
    assert_ne!(
        rotated["refresh_token"].as_str().expect("new refresh"),
        predecessor
    );
    let access = rotated["access_token"].as_str().expect("new access");
    let api_key_id = access.split('_').nth(2).expect("new access id");
    let mirror: (DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT k.expires_at, t.expires_at, t.refresh_expires_at
         FROM api_keys k JOIN oauth2_tokens t ON t.api_key_id = k.token_id
         WHERE k.token_id = $1",
    )
    .bind(api_key_id)
    .fetch_one(&test.pool)
    .await
    .expect("rotation expiry mirror");
    assert_eq!(mirror.0, mirror.1);
    assert!(mirror.0 > Utc::now());
    assert!(mirror.2.is_some_and(|expires_at| expires_at > Utc::now()));
    let rotated_predecessors: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM oauth2_tokens WHERE rotated_at IS NOT NULL",
    )
    .fetch_one(&test.pool)
    .await
    .expect("normal predecessor consumption");
    assert_eq!(rotated_predecessors, 1);
}

/// Two concurrent redemptions of the same code issue exactly one token
/// pair: the loser is refused and the code's consumption is race-free.
#[tokio::test]
async fn concurrent_code_redemption_issues_exactly_one_pair() {
    let (_pg, test) = test_with("atomicrace", None).await;
    let (_created, client_id, secret) = create_client(&test, "race").await;
    let auth = test.bearer().await;
    let code = authorize_only(&test, auth, &client_id).await;

    let (first, second) = tokio::join!(
        raw_exchange(&test, &code, &client_id, &secret, VERIFIER, REDIRECT),
        raw_exchange(&test, &code, &client_id, &secret, VERIFIER, REDIRECT),
    );
    let first_body = json_of(first).await;
    let second_body = json_of(second).await;
    let successes = [
        first_body.get("access_token").is_some(),
        second_body.get("access_token").is_some(),
    ]
    .iter()
    .filter(|ok| **ok)
    .count();
    assert_eq!(
        successes, 1,
        "exactly one redemption: {first_body} / {second_body}"
    );

    let keys: i64 =
        sqlx::query_scalar("SELECT count(*)::bigint FROM api_keys WHERE kind = 'oauth_app'")
            .fetch_one(&test.pool)
            .await
            .expect("api keys");
    assert_eq!(keys, 1);
    let grants: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM oauth2_tokens")
        .fetch_one(&test.pool)
        .await
        .expect("grants");
    assert_eq!(grants, 1);
}

// ----------------------------------------------------------------------
// RFC 9728 protected-resource metadata (audit P2).
// ----------------------------------------------------------------------

#[tokio::test]
async fn protected_resource_metadata_documents_the_deployment() {
    let (_pg, test) = test_with("prmeta", None).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-protected-resource")
        .header(header::ORIGIN, "https://deploy.example.com")
        .body(Body::empty())
        .expect("request");
    let response = test.app.clone().oneshot(request).await.expect("service");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let body = json_of(response).await;
    assert_eq!(body["resource"], "https://deploy.example.com");
    assert_eq!(
        body["authorization_servers"],
        json!(["https://deploy.example.com"])
    );
    assert_eq!(body["bearer_methods_supported"], json!(["header"]));
    let scopes = body["scopes_supported"].as_array().expect("scopes");
    assert!(
        scopes.contains(&json!("oauth2_app:manage")),
        "catalog advertises the management scope: {scopes:?}"
    );

    // RFC 9728 path form documents a resource below the origin.
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/oauth-protected-resource/api/v1")
        .header(header::ORIGIN, "https://deploy.example.com")
        .body(Body::empty())
        .expect("request");
    let response = test.app.clone().oneshot(request).await.expect("service");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_of(response).await["resource"],
        "https://deploy.example.com/api/v1"
    );

    // Strict suffix validation: dot segments, empty segments, and
    // encoded separators are not resources; they answer the hidden 404.
    for bad in ["/..", "/a/../b", "//double", "/bad%2fsegment", "/a/"] {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/.well-known/oauth-protected-resource{bad}"))
            .header(header::ORIGIN, "https://deploy.example.com")
            .body(Body::empty())
            .expect("request");
        let response = test.app.clone().oneshot(request).await.expect("service");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "suffix {bad}");
    }
}

#[tokio::test]
async fn browser_consent_preserves_query_and_login_return() {
    let (_pg, test) = test_with("browser-query", None).await;
    let (_created, client_id, _secret) = create_client(&test, "browser-query-app").await;
    let query = browser_authorization_query(&client_id, REDIRECT);
    let authorize_uri = format!("/oauth2/authorize{query}");

    let response = test.browser_get(&authorize_uri, None).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let return_to = login_return(&location_of(&response));
    assert_eq!(return_to, authorize_uri);

    let browser = test.browser().await;
    let response = test.browser_get(&authorize_uri, Some(&browser)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location_of(&response), format!("/consent{query}"));

    // The Svelte route's data source returns the validated consent and the
    // signed-in subject, rather than making the browser consume raw JSON from
    // the authorization endpoint.
    let response = test
        .browser_get(&format!("/oauth2/consent{query}"), Some(&browser))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    assert_eq!(body["consent"]["client_name"], "browser-query-app");
    assert_eq!(body["consent"]["requested_scopes"][0], "read");
    assert_eq!(body["subject"]["username"], "browser-query");
}

#[tokio::test]
async fn browser_consent_rejects_csrf_and_unregistered_redirects() {
    let (_pg, test) = test_with("browser-guards", None).await;
    let (_created, client_id, _secret) = create_client(&test, "browser-guards-app").await;
    let browser = test.browser().await;
    let valid_query = browser_authorization_query(&client_id, REDIRECT);
    let valid_uri = format!("/oauth2/authorize{valid_query}");

    let response = test
        .browser_form(
            &valid_uri,
            &[("approve", "true".to_owned())],
            &browser,
            None,
            false,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::LOCATION).is_none());

    let response = test
        .browser_form(
            &valid_uri,
            &[("approve", "true".to_owned())],
            &browser,
            Some("wrong-csrf"),
            false,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::LOCATION).is_none());

    let evil_query = browser_authorization_query(&client_id, "https://evil.example.com/steal");
    let evil_uri = format!("/oauth2/authorize{evil_query}");
    let response = test.browser_get(&evil_uri, Some(&browser)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get(header::LOCATION).is_none());

    // Denial is validated too: it must never become an open redirect.
    let response = test
        .browser_form(
            &evil_uri,
            &[("approve", "false".to_owned())],
            &browser,
            Some(&browser.csrf),
            false,
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get(header::LOCATION).is_none());
}

#[tokio::test]
async fn browser_consent_approve_and_deny_use_the_validated_callback() {
    let (_pg, test) = test_with("browser-decisions", None).await;
    let (_created, client_id, _secret) = create_client(&test, "browser-decisions-app").await;
    let browser = test.browser().await;
    let query = browser_authorization_query(&client_id, REDIRECT);
    let uri = format!("/oauth2/authorize{query}");

    // The consent UI asks for JSON so fetch does not follow the external
    // callback. The destination is still produced by the normal approval path.
    let response = test
        .browser_form(
            &uri,
            &[("approve", "true".to_owned())],
            &browser,
            Some(&browser.csrf),
            true,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_of(response).await;
    let location = body["redirect"].as_str().expect("approved redirect");
    assert!(location.starts_with(&format!("{REDIRECT}?code=")));
    assert_eq!(
        decoded_query_param(location, "state").as_deref(),
        Some("state 123")
    );

    // Ordinary API posts retain the RFC 302 behavior, including denial.
    let response = test
        .browser_form(
            &uri,
            &[("approve", "false".to_owned())],
            &browser,
            Some(&browser.csrf),
            false,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = location_of(&response);
    assert!(location.starts_with(REDIRECT));
    assert_eq!(
        decoded_query_param(&location, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        decoded_query_param(&location, "state").as_deref(),
        Some("state 123")
    );
}

// ----------------------------------------------------------------------
// Subject authorization (consent/grant funnel): the ONE
// `authorize_subject` helper gates every consent/grant operation on the
// owner-scoped `oauth2_app_code_token` resource (roles ∩ credential
// scope, with a lane-local owner floor) and compares the requested
// scopes against the presenting credential before any code is stored.
// Restricted credentials — empty, narrowed, or allow-listed — can never
// mint (or read) OAuth grants beyond what they carry themselves.
// ----------------------------------------------------------------------

/// Create a client with an explicit scope list; returns the full create
/// body (which carries `client_secret_id`) plus `(client_id, secret)`.
async fn create_scoped_client(test: &Test, name: &str, scopes: &[&str]) -> (Value, String, String) {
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
                "scopes": scopes,
            }),
            auth,
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::CREATED, "create scoped client: {body}");
    let client_id = body["client_id"].as_str().expect("client_id").to_owned();
    let secret = body["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();
    (body, client_id, secret)
}

/// Approve-only POST under an explicit bearer; the caller asserts the
/// answer, because a denied approval must produce NO redirect.
async fn approve_form(
    test: &Test,
    auth: (&'static str, String),
    client_id: &str,
    scope: &str,
) -> Response {
    test.send_form(
        "/oauth2/authorize",
        &[
            ("client_id", client_id.to_owned()),
            ("redirect_uri", REDIRECT.to_owned()),
            ("response_type", "code".to_owned()),
            ("scope", scope.to_owned()),
            ("code_challenge", CHALLENGE.to_owned()),
            ("code_challenge_method", "S256".to_owned()),
            ("approve", "true".to_owned()),
        ],
        Some(auth),
    )
    .await
}

/// Consent-details GET under an explicit bearer. `scope` must already
/// carry URL encoding (`%20` between names).
async fn consent_details_with(
    test: &Test,
    auth: (&'static str, String),
    client_id: &str,
    scope: &str,
) -> Response {
    test.get_json(
        &format!(
            "/oauth2/consent?client_id={client_id}&redirect_uri={REDIRECT}\
             &response_type=code&scope={scope}&code_challenge={CHALLENGE}\
             &code_challenge_method=S256"
        ),
        auth,
    )
    .await
}

/// End-to-end: a restricted (`read`-only) PAT can NEVER approve a consent
/// — the subject-authorization helper denies `Create` on the subject's
/// grant surface before `store_code` runs, so no code exists to redeem.
/// Empty restrictions are refused outright, and the same flow under an
/// unrestricted credential still completes.
#[tokio::test]
async fn restricted_pat_cannot_approve_or_redeem_a_consent() {
    let (_pg, test) = test_with("patconsent", None).await;
    let (_created, client_id, secret) =
        create_scoped_client(&test, "pat-gate", &["read", "update"]).await;

    // Read-only credential approving a plain `read` consent: the engine
    // intersects the subject-owner floor with the credential's pairs,
    // and `create` is outside them. RFC JSON 403, no redirect, nothing
    // stored.
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = approve_form(&test, auth, &client_id, "read").await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only approve: {body}");
    assert_eq!(body["error"], "access_denied");
    assert!(response.headers().get(header::LOCATION).is_none());

    // Read-only credential approving a NARROWER posture (requests
    // `update` it does not hold): refused before the store as well.
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = approve_form(&test, auth, &client_id, "read%20update").await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "narrowed approve: {body}");

    // The empty restriction: an inert credential may not be escalated
    // into long-lived OAuth tokens.
    let auth = test.bearer_with_scopes(test.user, &[]).await;
    let response = approve_form(&test, auth, &client_id, "read").await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty-scope approve: {body}");
    assert_eq!(body["error"], "access_denied");

    // No approval ever reached the store: there is no code — and
    // therefore nothing — to redeem.
    let codes: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM oauth2_authorization_codes")
        .fetch_one(&test.pool)
        .await
        .expect("codes");
    assert_eq!(codes, 0, "a denied approval must not store a code");

    // Unrestricted credentials are unaffected: the same flow completes
    // end to end under the full-scope PAT.
    let (body, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    assert!(body["access_token"].is_string());
}

/// The consent-details read runs through the same helper: `Read`
/// authority plus the requested-scope comparison, so a narrowed or
/// empty credential never even sees a consent it could not approve.
#[tokio::test]
async fn consent_details_gate_matrix() {
    let (_pg, test) = test_with("consentgate", None).await;
    let (_created, client_id, _secret) =
        create_scoped_client(&test, "consent-gate", &["read", "update"]).await;

    // Unrestricted: the full consent payload.
    let response = consent_details_with(&test, test.bearer().await, &client_id, "read").await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "full-scope details: {body}");
    assert_eq!(body["consent"]["requested_scopes"][0], "read");

    // Restricted but covering the request: readable (it could approve
    // through an unrestricted channel; reading the prompt is not
    // escalation).
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = consent_details_with(&test, auth, &client_id, "read").await;
    assert_eq!(response.status(), StatusCode::OK);

    // Restricted but narrowed against the request: refused.
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = consent_details_with(&test, auth, &client_id, "read%20update").await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "narrowed details: {body}");
    assert_eq!(body["error"], "insufficient_scope");

    // Empty restriction: reaches nothing.
    let auth = test.bearer_with_scopes(test.user, &[]).await;
    let response = consent_details_with(&test, auth, &client_id, "read").await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty-scope details: {body}");
    assert_eq!(body["error"], "access_denied");
}

/// Revocation (provider-tree purge and the management aliases) requires
/// `Delete` authority through the helper: restricted credentials are
/// refused and the grants survive untouched.
#[tokio::test]
async fn restricted_pat_cannot_revoke_grants() {
    let (_pg, test) = test_with("patrevoke", None).await;
    let (_created, client_id, secret) = create_client(&test, "pat-revoke").await;
    let (_body, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;

    // Provider-tree purge: `Delete` is outside a read-only credential.
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = test
        .delete_with_bearer(&format!("/oauth2/token?client_id={client_id}"), auth)
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only purge: {body}");
    assert_eq!(body["error"], "access_denied");

    // Management per-app alias: same refusal in the API envelope.
    let auth = test.bearer_with_scopes(test.user, &[]).await;
    let response = test
        .delete_with_bearer(&format!("/api/v1/oauth2/grants/{client_id}"), auth)
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty-scope revoke: {body}");
    assert_eq!(body["code"], "FORBIDDEN");

    // Nothing was revoked: the grant is still listed for its owner.
    let response = test
        .get_json("/api/v1/oauth2/grants", test.bearer().await)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let grants = json_of(response).await["grants"]
        .as_array()
        .expect("grants");
    assert_eq!(grants.len(), 1);

    // A read-only credential MAY read its own grant list (`Read` authority).
    let auth = test.bearer_with_scopes(test.user, &["read"]).await;
    let response = test.get_json("/api/v1/oauth2/grants", auth).await;
    assert_eq!(response.status(), StatusCode::OK);

    // And the unrestricted owner still revokes.
    let response = test
        .delete_with_bearer(
            &format!("/api/v1/oauth2/grants/{client_id}"),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

// ----------------------------------------------------------------------
// Additive client-secret lifecycle: issuance never replaces, listings
// are metadata-only, `last_used_at` advances per credential, and
// retiring ONE row revokes exactly the grants issued through it
// (the `app_secret_id` lineage).
// ----------------------------------------------------------------------

fn org_clients_suffix(test: &Test, suffix: &str) -> String {
    format!(
        "/api/v1/oauth2/clients/{suffix}?organization_id={}",
        test.organization
    )
}

#[tokio::test]
async fn secret_inventory_is_metadata_only_and_tracks_last_use() {
    let (_pg, test) = test_with("secretsinv", None).await;
    let (created, client_id, secret) = create_client(&test, "inventory-app").await;
    let first_id = created["client_secret_id"]
        .as_str()
        .expect("create names the inventory row")
        .to_owned();

    let response = test
        .get_json(
            &org_clients_suffix(&test, &format!("{client_id}/secrets")),
            test.bearer().await,
        )
        .await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "inventory: {body}");
    let secrets = body["secrets"].as_array().expect("secrets");
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0]["id"], first_id.as_str());
    assert!(secrets[0]["last_used_at"].is_null(), "never used yet");
    assert!(
        !body.to_string().contains(&secret),
        "the inventory must never expose a usable secret"
    );
    assert!(!body.to_string().contains("hashed"), "no hash on the wire");

    // Authenticating the client advances THAT credential's last use.
    let (_body, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let response = test
        .get_json(
            &org_clients_suffix(&test, &format!("{client_id}/secrets")),
            test.bearer().await,
        )
        .await;
    let body = json_of(response).await;
    assert!(
        !body["secrets"][0]["last_used_at"].is_null(),
        "client authentication stamps last_used_at: {body}"
    );

    // A public client carries an empty inventory.
    let (_created, public_id, _none) = {
        let auth = test.bearer().await;
        let response = test
            .send_json(
                Method::POST,
                &format!(
                    "/api/v1/oauth2/clients?organization_id={}",
                    test.organization
                ),
                json!({
                    "name": "inventory-public",
                    "client_type": "public",
                    "redirect_uris": [REDIRECT],
                    "scopes": ["read"],
                }),
                auth,
            )
            .await;
        let body = json_of(response).await;
        assert_eq!(body.get("client_secret"), None, "public: no secret");
        (
            body.clone(),
            body["client_id"].as_str().expect("client_id").to_owned(),
            String::new(),
        )
    };
    let response = test
        .get_json(
            &org_clients_suffix(&test, &format!("{public_id}/secrets")),
            test.bearer().await,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_of(response).await["secrets"], json!([]));
}

/// Rotation MINTS a replacement (both secrets authenticate until one is
/// retired), and retirement by `app_secret_id` revokes exactly the
/// lineage issued through the retired credential.
#[tokio::test]
async fn rotation_is_additive_and_retirement_follows_the_secret_lineage() {
    let (_pg, test) = test_with("secretsrot", None).await;
    let (created, client_id, secret_one) = create_client(&test, "rotation-app").await;
    let id_one = created["client_secret_id"]
        .as_str()
        .expect("id one")
        .to_owned();

    // Rotation: additive mint, plaintext once, plus the new row id.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::POST,
            &org_clients_suffix(&test, &format!("{client_id}/secret")),
            json!(null),
            auth,
        )
        .await;
    let status = response.status();
    let rotated = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "rotation: {rotated}");
    let secret_two = rotated["client_secret"]
        .as_str()
        .expect("new secret")
        .to_owned();
    let id_two = rotated["client_secret_id"]
        .as_str()
        .expect("new row id")
        .to_owned();
    assert_ne!(secret_two, secret_one);
    assert_ne!(id_two, id_one);

    // BOTH unexpired credentials authenticate the client.
    let (tokens_one, _c) = authorize_and_exchange(&test, &client_id, &secret_one, CHALLENGE).await;
    let (tokens_two, _c) = authorize_and_exchange(&test, &client_id, &secret_two, CHALLENGE).await;
    let refresh_one = tokens_one["refresh_token"]
        .as_str()
        .expect("rt1")
        .to_owned();
    let refresh_two = tokens_two["refresh_token"]
        .as_str()
        .expect("rt2")
        .to_owned();

    // Lineage stamps are real rows.
    let stamped: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM oauth2_tokens WHERE app_secret_id IS NOT NULL",
    )
    .fetch_one(&test.pool)
    .await
    .expect("stamped grants");
    assert_eq!(stamped, 2, "both grants carry their issuing credential id");

    // Retire the PREDECESSOR explicitly.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::DELETE,
            &org_clients_suffix(&test, &format!("{client_id}/secrets/{id_one}")),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Only the retired credential's lineage died: its grant is revoked
    // (refresh answers the uniform invalid_grant), while the successor's
    // grant — and every token minted under the surviving secret —
    // rotates normally.
    let response = refresh_with(&test, &refresh_one, &client_id, &secret_two).await;
    assert_eq!(json_of(response).await["error"], "invalid_grant");
    let response = refresh_with(&test, &refresh_two, &client_id, &secret_two).await;
    let status = response.status();
    let body = json_of(response).await;
    assert_eq!(status, StatusCode::OK, "surviving lineage rotates: {body}");

    // The retired secret itself no longer authenticates (the row is
    // gone), while the successor still does.
    let response = refresh_with(&test, &refresh_two, &client_id, &secret_one).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_of(response).await["error"], "invalid_client");
    let response = refresh_with(&test, &refresh_two, &client_id, &secret_two).await;
    assert_eq!(json_of(response).await["error"], "invalid_grant"); // already rotated: reuse guard

    // The inventory now lists exactly the successor.
    let response = test
        .get_json(
            &org_clients_suffix(&test, &format!("{client_id}/secrets")),
            test.bearer().await,
        )
        .await;
    let body = json_of(response).await;
    let secrets = body["secrets"].as_array().expect("secrets");
    assert_eq!(secrets.len(), 1, "retired row is gone: {body}");
    assert_eq!(secrets[0]["id"], id_two.as_str());
}

/// Retirement inputs are existence-neutral (404 envelopes for unknown
/// or foreign rows), and the management RBAC split holds: inventory
/// reads follow the read gate, retirement the write gate.
#[tokio::test]
async fn secret_retirement_is_neutral_and_rbac_split() {
    let (_pg, test) = test_with("secretsrbac", None).await;
    let (_created, client_a, _secret_a) = create_client(&test, "rbac-app-a").await;
    let (created_b, client_b, _secret_b) = create_client(&test, "rbac-app-b").await;
    let secret_b = created_b["client_secret_id"]
        .as_str()
        .expect("id b")
        .to_owned();

    // Unknown inventory row: hidden 404 envelope.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::DELETE,
            &org_clients_suffix(&test, &format!("{client_a}/secrets/{}", Uuid::now_v7())),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // The other client's row is NOT addressable through this client:
    // the same existence-neutral 404.
    let auth = test.bearer().await;
    let response = test
        .send_json(
            Method::DELETE,
            &org_clients_suffix(&test, &format!("{client_a}/secrets/{secret_b}")),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // A plain organization member reads the inventory (read gate) but
    // cannot retire (write gate).
    let plain = test.second_user().await;
    seed_membership(&test.pool, plain, test.organization).await;
    let auth = test.bearer_for(plain).await;
    let response = test
        .get_json(
            &org_clients_suffix(&test, &format!("{client_a}/secrets")),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let auth = test.bearer_for(plain).await;
    let response = test
        .send_json(
            Method::DELETE,
            &org_clients_suffix(&test, &format!("{client_a}/secrets/{secret_b}")),
            json!(null),
            auth,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
