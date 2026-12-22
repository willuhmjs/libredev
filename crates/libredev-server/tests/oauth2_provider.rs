//! `OAuth2` provider lane acceptance tests against real PostgreSQL.
//!
//! Covers the client CRUD plane (org isolation, secret-once semantics),
//! the authorization-code flow (exact redirect binding, PKCE S256,
//! single-use codes, expiry), refresh rotation with family reuse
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

struct Test {
    app: Router,
    pool: PgPool,
    store: StoreHandle,
    hasher: TokenHasher,
    user: Uuid,
    organization: Uuid,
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
        .merge(oauth2_wellknown_router(service.clone()))
        .nest("/oauth2", oauth2_provider_router(service))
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
        let (id, secret, token) = tokens::mint("pat").expect("mint");
        let hashed_secret = self.hasher.hash_secret(&secret).expect("hash");
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: self.user,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: vec!["libredev:all".to_owned()],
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

/// Create a confidential client through the management API and return
/// `(body, client_id, plaintext_secret)`.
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
    let mut fields = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code.clone()),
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
    (body, code)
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

    // The plural DELETE still purges (scheduled removal, not silently
    // deleted): a live grant dies through it.
    let (_created, client_id, secret) = create_client(&test, "plural-purge").await;
    let (first, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let refresh = first["refresh_token"].as_str().expect("rt").to_owned();
    let auth = test.bearer().await;
    let response = test.delete_with_bearer("/oauth2/tokens", auth).await;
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
async fn user_token_purge_revokes_provider_grants() {
    let (_pg, test) = test_with("purge", None).await;
    let (_created, client_id, secret) = create_client(&test, "purge-app").await;
    let (first, _code) = authorize_and_exchange(&test, &client_id, &secret, CHALLENGE).await;
    let refresh = first["refresh_token"].as_str().expect("rt").to_owned();
    let auth = test.bearer().await;
    let response = test.delete_with_bearer("/oauth2/token", auth).await;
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
