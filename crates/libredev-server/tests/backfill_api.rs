//! Backfill API tests: the frontend-blocked read endpoints under
//! `src/backfill/` over the real router stack and a real PostgreSQL.
//!
//! The crate's `lib.rs` does not declare `pub mod backfill;` yet (router
//! mount and module declaration are lane HANDOFFS), so the module is
//! compiled into this test binary through `#[path]`. The `use` lines in
//! the shim block supply the `crate::` names the module expects; when
//! `pub mod backfill;` lands in `lib.rs` this include can stay as-is or
//! switch to `libredev_server::backfill`.
//!
//! Test naming: BF-NN. Fixtures follow `tests/audit.rs`: a real
//! `TestPg` held for the whole test, bundled migrations, and
//! `sqlx::AssertSqlSafe` around any runtime-built SQL.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    middleware::from_fn,
};
use chrono::{DateTime, Utc};
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{
    AuthService, InMemoryAuthStore,
    store::{Amr, AuthMethod, AuthStore, Role},
};
use libredev_server::middleware::csrf::csrf_guard;
use libredev_server::shutdown::NoopRegistry;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

// Shim for the `#[path]`-included module: its `use crate::{...}` lines
// resolve against this crate root.
#[allow(unused_imports)]
use libredev_server::{ApiError, ApiResult, AppState, authn, authorization, workspaces};

#[path = "../src/backfill/mod.rs"]
mod backfill;

use libredev_server::ServerOptions;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";

/// Owns the backing PostgreSQL database for one test; every pooled
/// connection and the mounted app share it until the test returns.
struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
    session: String,
    csrf_pair: String,
    csrf_token: String,
    user_id: Uuid,
}

impl Ctx {
    /// Boot a real database, mount the real API router plus the backfill
    /// router, bootstrap the owner through `/api/v1/bootstrap`, and seed
    /// the matching `users` row so profile reads have their DDL source.
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("postgres container error")
        else {
            eprintln!("postgres unavailable, skipping backfill test");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("bundled migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("apply migrations");

        let mut config = libredev_config::Deployment::default();
        // Decision C11: bootstrap requires the applicable token, so the
        // fixture configures the one it presents.
        config.initial_setup.setup_token =
            Some(libredev_config::SecretString::new("backfill-setup-token"));
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        );
        // `api_router_with_auth` already merges the backfill routes; a
        // second merge would panic with axum's overlapping-route check.
        let api = Router::new().merge(libredev_server::router::api_router_with_auth(
            &state,
            service.clone(),
        ));
        let app = Router::new()
            .nest("/api/v1", api)
            .layer(AddExtensionLayer::new(service.clone()))
            .layer(from_fn(csrf_guard))
            .with_state(state);

        let response = send(
            &app,
            Method::POST,
            "/api/v1/bootstrap",
            json!({
                "email": "owner@example.com",
                "username": "owner",
                "password": PASSWORD,
                "setup_token": "backfill-setup-token",
            }),
            &[],
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED, "bootstrap fails");
        let cookies = cookie_pairs(&response);
        let session = cookie(&cookies, "__Host-libredev_session_token").to_owned();
        let csrf_pair = cookie(&cookies, "libredev_csrf").to_owned();
        let csrf_token = cookie_value(&csrf_pair).to_owned();
        let body = body_json(response).await;
        let user_id: Uuid = body["user"]["id"].as_str().unwrap().parse().expect("id");
        seed_user_row(
            &pool,
            user_id,
            "owner",
            "owner@example.com",
            "active",
            Some("2026-01-02T03:04:05Z"),
        )
        .await;

        Some(Self {
            _pg: pg,
            pool,
            app,
            auth: service,
            auth_store,
            session,
            csrf_pair,
            csrf_token,
            user_id,
        })
    }

    fn cookie_header(&self) -> String {
        format!("{}; {}", self.session, self.csrf_pair)
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let response = send(&self.app, Method::GET, uri, Value::Null, &[]).await;
        let status = response.status();
        (status, body_json(response).await)
    }

    async fn get_auth(&self, uri: &str) -> (StatusCode, Value) {
        let response = send(
            &self.app,
            Method::GET,
            uri,
            Value::Null,
            &[("cookie", &self.cookie_header())],
        )
        .await;
        let status = response.status();
        (status, body_json(response).await)
    }

    async fn get_token(&self, token: &str, uri: &str) -> (StatusCode, Value) {
        let authorization = format!("Bearer {token}");
        let response = send(
            &self.app,
            Method::GET,
            uri,
            Value::Null,
            &[("authorization", &authorization)],
        )
        .await;
        let status = response.status();
        (status, body_json(response).await)
    }

    async fn add_member(&self, username: &str) -> (Uuid, String) {
        let user = self
            .auth_store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create member auth user");
        let issued = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue member session");
        seed_user_row(
            &self.pool,
            user.id,
            username,
            &format!("{username}@example.com"),
            "active",
            None,
        )
        .await;
        (user.id, issued.token)
    }

    async fn send_auth(&self, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
        let response = send(
            &self.app,
            method,
            uri,
            body,
            &[
                ("cookie", &self.cookie_header()),
                ("x-csrf-token", &self.csrf_token),
            ],
        )
        .await;
        let status = response.status();
        (status, body_json(response).await)
    }

    async fn close(self) {
        self.pool.close().await;
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(Body::from(body.to_string()))
        .expect("build request");
    app.clone().oneshot(request).await.expect("service call")
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .expect("read body");
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("json body")
}

fn cookie_pairs(response: &axum::response::Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn cookie<'a>(cookies: &'a [String], name: &str) -> &'a str {
    cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .map_or("", String::as_str)
}

fn cookie_value(pair: &str) -> &str {
    pair.split_once('=').map_or("", |(_, value)| value)
}

/// Deterministic ascending ids (uuidv7 within one millisecond is not
/// ordered, and pagination tests need stable order).
fn fixed_id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Insert a live `users` row with an explicit id. `status` is a
/// compile-time literal from each call site.
async fn seed_user_row(
    pool: &PgPool,
    id: Uuid,
    username: &str,
    email: &str,
    status: &'static str,
    last_seen_at: Option<&str>,
) {
    let last_seen: Option<DateTime<Utc>> =
        last_seen_at.map(|raw| raw.parse().expect("last_seen_at rfc3339"));
    let sql = format!(
        "INSERT INTO users (id, username, email, name, hashed_password, status, last_seen_at) \
         VALUES ('{id}', $1, $2, $3, 'seeded-hash'::bytea, '{status}', $4)"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(username)
        .bind(email)
        .bind(format!("User {username}"))
        .bind(last_seen)
        .execute(pool)
        .await
        .expect("seed user row");
}

async fn seed_org(pool: &PgPool, id: Uuid, name: &str) {
    sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(name)
        .bind(format!("Org {name}"))
        .execute(pool)
        .await
        .expect("seed organization");
}

async fn seed_membership(pool: &PgPool, organization_id: Uuid, user_id: Uuid) {
    sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
        .bind(organization_id)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("seed membership");
}

async fn seed_site_role(pool: &PgPool, user_id: Uuid, scope_org: Uuid) {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name, display_name) VALUES ($1, NULL, 'owner', 'Owner')")
        .bind(role_id)
        .execute(pool)
        .await
        .expect("seed role");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(scope_org)
    .execute(pool)
    .await
    .expect("seed role assignment");
}

async fn seed_grant(
    pool: &PgPool,
    user_id: Uuid,
    organization: Option<Uuid>,
    level: &'static str,
    resource_type: &'static str,
    action: &'static str,
) {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(role_id)
        .bind(organization)
        .bind(format!("insights-{role_id}"))
        .execute(pool)
        .await
        .expect("seed insights role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, $2, 'allow', $3, $4)",
    )
    .bind(role_id)
    .bind(level)
    .bind(resource_type)
    .bind(action)
    .execute(pool)
    .await
    .expect("seed insights grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(organization.unwrap_or(Uuid::nil()))
    .execute(pool)
    .await
    .expect("seed insights assignment");
    libredev_server::authorization::invalidate_role_cache();
}

async fn seed_inbox_row(
    pool: &PgPool,
    id: Uuid,
    user_id: Uuid,
    title: &str,
    read_at: Option<&str>,
    archived_at: Option<&str>,
) {
    let read_at: Option<DateTime<Utc>> = read_at.map(|raw| raw.parse().expect("read_at rfc3339"));
    let archived_at: Option<DateTime<Utc>> =
        archived_at.map(|raw| raw.parse().expect("archived_at rfc33339"));
    sqlx::query(
        "INSERT INTO inbox_notifications \
             (id, user_id, template_name, title, content, read_at, archived_at) \
         VALUES ($1, $2, 'workspace.built', $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(user_id)
    .bind(title)
    .bind(format!("{title} body"))
    .bind(read_at)
    .bind(archived_at)
    .execute(pool)
    .await
    .expect("seed inbox row");
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::fn_params_excessive_bools)] // one bool per seeded column toggle
async fn seed_activity(
    pool: &PgPool,
    organization_id: Uuid,
    owner_id: Uuid,
    workspace_id: Uuid,
    is_prebuild: bool,
    build_workspace: bool,
    connect_agent: bool,
    log_connection: bool,
) {
    let template_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name, is_prebuild) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(workspace_id)
    .bind(organization_id)
    .bind(owner_id)
    .bind(template_id)
    .bind(format!("ws-{workspace_id}"))
    .bind(is_prebuild)
    .execute(pool)
    .await
    .expect("seed workspace");
    if !build_workspace {
        return;
    }
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspace_builds \
             (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id) \
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(template_id)
    .bind(owner_id)
    .bind(job_id)
    .execute(pool)
    .await
    .expect("seed build");
    if connect_agent {
        let resource_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name) \
             VALUES ($1, $2, 'start', 'libredev_dev_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents \
                 (resource_id, name, auth_token_hash, architecture, operating_system, \
                  last_connected_at) \
             VALUES ($1, 'agent', 'hash'::bytea, 'amd64', 'linux', now())",
        )
        .bind(resource_id)
        .execute(pool)
        .await
        .expect("seed agent");
    }
    if log_connection {
        sqlx::query(
            "INSERT INTO connection_logs (organization_id, workspace_id, user_id, method, connect_time) \
             VALUES ($1, $2, $3, 'ssh', now())",
        )
        .bind(organization_id)
        .bind(workspace_id)
        .bind(owner_id)
        .execute(pool)
        .await
        .expect("seed connection log");
    }
}

/// BF-01: `GET /users/me` is the guard-gating endpoint; assert the full
/// field set the frontend `User` type declares, and the unauthenticated
/// 401 envelope.
#[tokio::test]
async fn bf_01_me_matches_the_frontend_user_contract() {
    let Some(ctx) = Ctx::start("bf01").await else {
        return;
    };

    let (status, body) = ctx.get("/api/v1/users/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "UNAUTHENTICATED");
    assert!(body["message"].is_string());

    let org_id = Uuid::now_v7();
    seed_org(&ctx.pool, org_id, "bf01-org").await;
    seed_membership(&ctx.pool, org_id, ctx.user_id).await;
    seed_site_role(&ctx.pool, ctx.user_id, org_id).await;

    let (status, body) = ctx.get_auth("/api/v1/users/me").await;
    assert_eq!(status, StatusCode::OK, "me body: {body}");
    let mut keys: Vec<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "avatar_url",
            "created_at",
            "email",
            "id",
            "is_service_account",
            "last_seen_at",
            "login_type",
            "name",
            "organization_ids",
            "roles",
            "status",
            "updated_at",
            "username",
        ]
    );
    assert_eq!(body["id"], ctx.user_id.to_string());
    assert_eq!(body["username"], "owner");
    assert_eq!(body["email"], "owner@example.com");
    assert_eq!(body["name"], "User owner");
    assert_eq!(body["avatar_url"], "");
    assert_eq!(body["status"], "active");
    assert_eq!(body["login_type"], "password");
    assert_eq!(body["is_service_account"], false);
    assert_eq!(body["last_seen_at"], "2026-01-02T03:04:05Z");
    assert_eq!(body["organization_ids"], json!([org_id.to_string()]));
    assert_eq!(
        body["roles"],
        json!([{"name": "owner", "display_name": "Owner", "organization_id": null}])
    );
    assert!(body["created_at"].is_string() && body["updated_at"].is_string());

    ctx.close().await;
}

/// BF-02: `PATCH /users/me` updates what the DDL backs, rejects what it
/// does not (appearance/theme fields), and enforces CSRF + uniqueness.
#[tokio::test]
async fn bf_02_patch_me_updates_supported_fields_only() {
    let Some(ctx) = Ctx::start("bf02").await else {
        return;
    };
    let other = fixed_id(7);
    seed_user_row(
        &ctx.pool,
        other,
        "taken",
        "taken@example.com",
        "active",
        None,
    )
    .await;

    let response = send(
        &ctx.app,
        Method::PATCH,
        "/api/v1/users/me",
        json!({"name": "Ada Lovelace"}),
        &[("cookie", &ctx.session)],
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "CSRF is bypassed");

    let (status, body) = ctx
        .send_auth(
            Method::PATCH,
            "/api/v1/users/me",
            json!({"theme_option": "dark"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "VALIDATION_FAILED");

    let (status, body) = ctx
        .send_auth(Method::PATCH, "/api/v1/users/me", json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "VALIDATION_FAILED");

    let (status, body) = ctx
        .send_auth(
            Method::PATCH,
            "/api/v1/users/me",
            json!({"username": "taken"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert_eq!(body["code"], "CONFLICT");

    let (status, body) = ctx
        .send_auth(
            Method::PATCH,
            "/api/v1/users/me",
            json!({"username": "ada", "name": "Ada Lovelace", "avatar_url": "https://example.com/a.png"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["username"], "ada");
    assert_eq!(body["name"], "Ada Lovelace");
    assert_eq!(body["avatar_url"], "https://example.com/a.png");

    let (status, body) = ctx
        .send_auth(
            Method::PATCH,
            "/api/v1/users/me",
            json!({"username": "no spaces!"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["validations"][0]["field"], "username");

    ctx.close().await;
}

/// BF-03: `GET /users` pagination (`limit`/`after`), `status` and `q`
/// filters, the organization filter, and `GET /users/{username-or-id}`.
#[tokio::test]
async fn bf_03_users_list_and_lookup() {
    let Some(ctx) = Ctx::start("bf03").await else {
        return;
    };
    let alice = fixed_id(101);
    let bob = fixed_id(102);
    let carol = fixed_id(103);
    seed_user_row(
        &ctx.pool,
        alice,
        "alice",
        "alice@example.com",
        "active",
        None,
    )
    .await;
    seed_user_row(&ctx.pool, bob, "bob", "bob@example.com", "suspended", None).await;
    seed_user_row(
        &ctx.pool,
        carol,
        "carol",
        "carol@other.example",
        "dormant",
        None,
    )
    .await;
    let org_id = Uuid::now_v7();
    seed_org(&ctx.pool, org_id, "bf03-org").await;
    seed_membership(&ctx.pool, org_id, alice).await;

    // Ascending `users.id` puts the fixed-id seeds (all-zero high bits)
    // before the bootstrap owner's uuidv7 id.
    let (status, page) = ctx.get_auth("/api/v1/users?limit=2").await;
    assert_eq!(status, StatusCode::OK, "page: {page}");
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert!(page["next_cursor"].is_string());
    assert_eq!(page["items"][0]["id"], alice.to_string());
    assert_eq!(page["items"][1]["id"], bob.to_string());

    let cursor = page["next_cursor"].as_str().unwrap();
    let (status, page2) = ctx
        .get_auth(&format!("/api/v1/users?limit=2&after={cursor}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["items"].as_array().unwrap().len(), 2);
    assert_eq!(page2["items"][0]["id"], carol.to_string());
    assert_eq!(page2["items"][1]["id"], ctx.user_id.to_string());
    assert_eq!(page2["next_cursor"], Value::Null);

    let (status, page) = ctx.get_auth("/api/v1/users?status=suspended").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["username"], "bob");
    assert_eq!(page["items"][0]["status"], "suspended");

    let (status, page) = ctx.get_auth("/api/v1/users?status=zzz").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(page["code"], "VALIDATION_FAILED");

    let (status, page) = ctx.get_auth("/api/v1/users?q=other.example").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["username"], "carol");

    let (status, page) = ctx
        .get_auth(&format!("/api/v1/users?organization_id={org_id}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let members: Vec<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["username"].as_str().unwrap())
        .collect();
    assert_eq!(members, ["alice"]);

    let (status, body) = ctx.get_auth("/api/v1/users/alice").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], alice.to_string());
    let (status, body) = ctx.get_auth(&format!("/api/v1/users/{bob}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["username"], "bob");

    let (status, body) = ctx.get_auth("/api/v1/users/ghost").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "NOT_FOUND");

    ctx.close().await;
}

/// BF-04: the inbox list (both spec paths), unread filter, cursor
/// pagination, ownership isolation, and `POST /notifications/read`.
#[tokio::test]
async fn bf_04_inbox_list_and_mark_read() {
    let Some(ctx) = Ctx::start("bf04").await else {
        return;
    };
    let stranger = fixed_id(200);
    seed_user_row(
        &ctx.pool,
        stranger,
        "stranger",
        "stranger@example.com",
        "active",
        None,
    )
    .await;
    let newest = fixed_id(303);
    let middle = fixed_id(302);
    let read = fixed_id(301);
    let archived = fixed_id(300);
    let foreign = fixed_id(400);
    seed_inbox_row(
        &ctx.pool,
        read,
        ctx.user_id,
        "oldest read",
        Some("2026-01-01T00:00:00Z"),
        None,
    )
    .await;
    seed_inbox_row(&ctx.pool, middle, ctx.user_id, "middle unread", None, None).await;
    seed_inbox_row(&ctx.pool, newest, ctx.user_id, "newest unread", None, None).await;
    seed_inbox_row(
        &ctx.pool,
        archived,
        ctx.user_id,
        "archived",
        None,
        Some("2026-01-01T00:00:00Z"),
    )
    .await;
    seed_inbox_row(&ctx.pool, foreign, stranger, "not mine", None, None).await;

    let (status, page) = ctx.get_auth("/api/v1/notifications").await;
    assert_eq!(status, StatusCode::OK, "page: {page}");
    let ids: Vec<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [newest.to_string(), middle.to_string(), read.to_string()]
    );
    assert_eq!(page["items"][0]["title"], "newest unread");
    assert_eq!(page["items"][0]["content"], "newest unread body");
    assert_eq!(page["items"][0]["read"], false);
    assert_eq!(page["items"][0]["template_name"], "workspace.built");
    assert!(page["items"][0]["created_at"].is_string());
    assert_eq!(page["items"][2]["read"], true);

    let (status, inbox) = ctx.get_auth("/api/v1/notifications/inbox").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inbox["items"], page["items"]);

    let (status, page) = ctx.get_auth("/api/v1/notifications?unread=true").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 2);

    let (status, page) = ctx.get_auth("/api/v1/notifications?limit=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let cursor = page["next_cursor"].as_str().unwrap();
    let (status, page2) = ctx
        .get_auth(&format!("/api/v1/notifications?limit=2&after={cursor}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert_eq!(page2["next_cursor"], Value::Null);

    let (status, page) = ctx.get_auth("/api/v1/notifications?unread=maybe").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(page["code"], "VALIDATION_FAILED");

    let (status, body) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/notifications/read",
            json!({"ids": [newest, foreign]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["updated"], 1, "only own rows are marked");

    let (status, page) = ctx.get_auth("/api/v1/notifications?unread=true").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["id"], middle.to_string());

    let (status, body) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/notifications/read",
            json!({"ids": ["not-a-uuid"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "VALIDATION_FAILED");

    ctx.close().await;
}

/// BF-05: `GET /insights/usage` aggregates only DDL-backed activity: the
/// monitoring page cards (active users, workspaces, period) and the
/// organization filter.
#[tokio::test]
async fn bf_05_insights_usage_aggregates() {
    let Some(ctx) = Ctx::start("bf05").await else {
        return;
    };
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    seed_org(&ctx.pool, org_a, "bf05-a").await;
    seed_org(&ctx.pool, org_b, "bf05-b").await;
    seed_membership(&ctx.pool, org_a, ctx.user_id).await;
    // Owner shows up through a build, an agent connect, and a connection
    // log; distinct-count must still be one.
    seed_activity(
        &ctx.pool,
        org_a,
        ctx.user_id,
        Uuid::now_v7(),
        false,
        true,
        true,
        true,
    )
    .await;
    // A prebuild pool workspace never counts as a user workspace.
    seed_activity(
        &ctx.pool,
        org_b,
        ctx.user_id,
        Uuid::now_v7(),
        true,
        false,
        false,
        false,
    )
    .await;

    let (status, body) = ctx.get_auth("/api/v1/insights/usage").await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["workspace_count"], 1);
    assert_eq!(body["active_user_count"], 1);
    assert!(body["period_start"].is_string() && body["period_end"].is_string());

    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/usage?organization_id={org_b}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["workspace_count"], 0);
    assert_eq!(body["active_user_count"], 0);

    let (status, body) = ctx
        .get_auth("/api/v1/insights/usage?offset=2026-10-01T00:00:00Z&width_days=1")
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["period_start"], "2026-10-01T00:00:00Z");
    assert_eq!(body["period_end"], "2026-10-02T00:00:00Z");
    assert_eq!(body["active_user_count"], 0, "activity is now()-based");

    let (status, body) = ctx.get_auth("/api/v1/insights/usage?width_days=1").await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let start =
        DateTime::parse_from_rfc3339(body["period_start"].as_str().unwrap()).expect("period start");
    let end =
        DateTime::parse_from_rfc3339(body["period_end"].as_str().unwrap()).expect("period end");
    assert_eq!(end.signed_duration_since(start).num_seconds(), 86_400);

    let (status, body) = ctx.get_auth("/api/v1/insights/usage?offset=nope").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "VALIDATION_FAILED");
    let (status, body) = ctx.get_auth("/api/v1/insights/usage?width_days=9999").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["validations"][0]["field"], "width_days");

    ctx.close().await;
}

/// BF-06: deployment-wide usage requires deployment-config read, and an
/// explicit organization filter additionally requires organization read.
#[tokio::test]
async fn bf_06_insights_usage_denies_insufficient_and_foreign_scope() {
    let Some(ctx) = Ctx::start("bf06").await else {
        return;
    };
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    seed_org(&ctx.pool, org_a, "bf06-a").await;
    seed_org(&ctx.pool, org_b, "bf06-b").await;
    let (member_id, member_token) = ctx.add_member("insights-member").await;
    seed_membership(&ctx.pool, org_a, member_id).await;

    let (status, body) = ctx.get_token(&member_token, "/api/v1/insights/usage").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/usage?organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    seed_grant(
        &ctx.pool,
        member_id,
        None,
        "site",
        "deployment_config",
        "read",
    )
    .await;
    let (status, body) = ctx.get_token(&member_token, "/api/v1/insights/usage").await;
    assert_eq!(status, StatusCode::OK, "body: {body}");

    // Deployment-config read does not imply access to every organization.
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/usage?organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    seed_grant(
        &ctx.pool,
        member_id,
        Some(org_a),
        "org",
        "organization",
        "read",
    )
    .await;
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/usage?organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/usage?organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    ctx.close().await;
}

/// BF-07: Core reports are computed from recorded activity, latency, app,
/// parameter, and user-status rows.
#[tokio::test]
async fn bf_07_core_insights_reports_use_recorded_activity() {
    let Some(ctx) = Ctx::start("bf07").await else {
        return;
    };
    let organization = Uuid::now_v7();
    let template = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    seed_org(&ctx.pool, organization, "bf07-org").await;
    seed_template_row(
        &ctx.pool,
        template,
        organization,
        "bf07-template",
        ctx.user_id,
    )
    .await;
    seed_core_activity(&ctx.pool, organization, template, workspace, ctx.user_id).await;
    let window = "start_time=2026-01-01T00:00:00Z&end_time=2026-01-08T00:00:00Z";

    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/daus?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let entries = body["entries"].as_array().expect("DAU entries");
    assert_eq!(entries.len(), 7);
    assert_eq!(
        entries
            .iter()
            .find(|entry| entry["date"] == "2026-01-02")
            .expect("January 2")["amount"],
        1
    );
    assert_eq!(
        entries
            .iter()
            .find(|entry| entry["date"] == "2026-01-01")
            .expect("January 1")["amount"],
        0
    );

    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/user-activity?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["report"]["users"].as_array().unwrap().len(), 1);
    assert_eq!(body["report"]["users"][0]["seconds"], 5_400);
    assert_eq!(body["report"]["template_ids"][0], template.to_string());

    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/user-latency?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let latency = &body["report"]["users"][0]["latency_ms"];
    assert_eq!(latency["p50"].as_f64(), Some(15.0));
    assert_eq!(latency["p95"].as_f64(), Some(19.5));

    let (status, body) = ctx
        .get_auth(&format!(
            "/api/v1/insights/templates?{window}&template_ids={template}&interval=day&sections=report,interval_reports"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["report"]["active_users"], 1);
    assert_eq!(body["report"]["usage_total_seconds"], 5_400);
    assert_eq!(body["report"]["apps_usage"][0]["seconds"], 1_800);
    assert_eq!(body["report"]["apps_usage"][0]["times_used"], 1);
    assert_eq!(
        body["report"]["parameters_usage"][0]["values"][0]["value"],
        "us"
    );
    assert_eq!(body["interval_reports"].as_array().unwrap().len(), 7);
    assert_eq!(
        body["interval_reports"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["start_time"]
                .as_str()
                .is_some_and(|time| time.starts_with("2026-01-02")))
            .expect("January 2 interval")["active_users"],
        1
    );

    sqlx::query("UPDATE users SET created_at = $1, status = 'active' WHERE id = $2")
        .bind(report_time("2026-01-01T00:00:00Z"))
        .bind(ctx.user_id)
        .execute(&ctx.pool)
        .await
        .expect("set status fixture creation time");
    for (status_name, changed_at) in [
        ("suspended", "2026-01-02T00:00:00Z"),
        ("active", "2026-01-04T00:00:00Z"),
    ] {
        sqlx::query(
            "INSERT INTO user_status_changes (user_id, new_status, changed_at) \
             VALUES ($1, $2::user_status, $3)",
        )
        .bind(ctx.user_id)
        .bind(status_name)
        .bind(report_time(changed_at))
        .execute(&ctx.pool)
        .await
        .expect("seed status change");
    }
    let (status, body) = ctx
        .get_auth(&format!(
            "/api/v1/insights/user-status-counts?{window}&timezone=UTC"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let suspended = body["status_counts"]["suspended"].as_array().unwrap();
    assert!(suspended.iter().any(|entry| {
        entry["date"]
            .as_str()
            .is_some_and(|date| date.starts_with("2026-01-02"))
            && entry["count"] == 1
    }));
    let active = body["status_counts"]["active"].as_array().unwrap();
    assert!(active.iter().any(|entry| {
        entry["date"]
            .as_str()
            .is_some_and(|date| date.starts_with("2026-01-04"))
            && entry["count"] == 1
    }));

    let (status, body) = ctx
        .get_auth(&format!(
            "/api/v1/insights/user-status-counts?{window}&timezone=America/New_York"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(body["status_counts"]["active"].is_array());

    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/daus?{window}&tz_offset=2"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["tz_hour_offset"], 2);

    ctx.close().await;
}

/// BF-08: Core reports retain deployment, organization, and per-template RBAC.
#[tokio::test]
async fn bf_08_core_insights_enforce_rbac_and_org_scope() {
    let Some(ctx) = Ctx::start("bf08").await else {
        return;
    };
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    let template_a = Uuid::now_v7();
    let template_b = Uuid::now_v7();
    seed_org(&ctx.pool, org_a, "bf08-a").await;
    seed_org(&ctx.pool, org_b, "bf08-b").await;
    seed_template_row(&ctx.pool, template_a, org_a, "bf08-a-template", ctx.user_id).await;
    seed_template_row(&ctx.pool, template_b, org_b, "bf08-b-template", ctx.user_id).await;
    seed_core_activity(&ctx.pool, org_a, template_a, Uuid::now_v7(), ctx.user_id).await;
    seed_core_activity(&ctx.pool, org_b, template_b, Uuid::now_v7(), ctx.user_id).await;
    let (member_id, member_token) = ctx.add_member("core-insights-member").await;
    seed_membership(&ctx.pool, org_a, member_id).await;
    let window = "start_time=2026-01-01T00:00:00Z&end_time=2026-01-08T00:00:00Z";

    let (status, body) = ctx
        .get_token(&member_token, &format!("/api/v1/insights/daus?{window}"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    seed_grant(
        &ctx.pool,
        member_id,
        None,
        "site",
        "deployment_config",
        "read",
    )
    .await;
    for (resource, organization) in [
        ("organization", org_a),
        ("template", org_a),
        ("user", org_a),
    ] {
        seed_grant(
            &ctx.pool,
            member_id,
            Some(organization),
            "org",
            resource,
            "read",
        )
        .await;
    }

    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/daus?{window}&organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/daus?{window}&organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!(
                "/api/v1/insights/templates?{window}&template_ids={template_a}&organization_id={org_a}&sections=report"
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!(
                "/api/v1/insights/templates?{window}&template_ids={template_b}&organization_id={org_a}&sections=report"
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!(
                "/api/v1/insights/templates?{window}&template_ids={template_b}&sections=report"
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-status-counts?{window}&organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-status-counts?{window}&organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    // Deployment-wide reports are narrowed to readable templates rather than
    // widening an org-local grant to every organization.
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let visible_templates = body["report"]["template_ids"].as_array().unwrap();
    assert!(visible_templates.contains(&json!(template_a.to_string())));
    assert!(!visible_templates.contains(&json!(template_b.to_string())));

    ctx.close().await;
}

/// BF-09: 0054 unknown end-user rows group NULL-tolerantly into one
/// explicit `user_id: null` bucket for site-scope callers. Named rows stay
/// byte-identical; the unknown bucket keeps its own recorded total (never
/// an owner fallback); count-style reports skip unknowns; rows reconcile to
/// the template totals; and an empty window never grows a phantom bucket.
#[tokio::test]
async fn bf_09_core_insights_emits_unknown_bucket_for_site_scope() {
    let Some(ctx) = Ctx::start("bf09").await else {
        return;
    };
    let organization = Uuid::now_v7();
    let template = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    seed_org(&ctx.pool, organization, "bf09-org").await;
    seed_template_row(
        &ctx.pool,
        template,
        organization,
        "bf09-template",
        ctx.user_id,
    )
    .await;
    seed_workspace_row(&ctx.pool, workspace, organization, template, ctx.user_id).await;
    seed_closed_connection(
        &ctx.pool,
        organization,
        workspace,
        Some(ctx.user_id),
        "2026-01-02T00:00:00Z",
        "2026-01-02T01:00:00Z",
    )
    .await;
    // Unknown end-user rows (0054): no `connection_log_attributions`
    // grant exists for them, and one lands on a later day.
    seed_closed_connection(
        &ctx.pool,
        organization,
        workspace,
        None,
        "2026-01-02T02:00:00Z",
        "2026-01-02T04:00:00Z",
    )
    .await;
    seed_closed_connection(
        &ctx.pool,
        organization,
        workspace,
        None,
        "2026-01-05T00:00:00Z",
        "2026-01-05T03:00:00Z",
    )
    .await;
    // Latency samples stay on the owner-semantics usage lane
    // (`agent_stats`), so they are named-only.
    for latency in [10.0_f32, 20.0] {
        sqlx::query(
            "INSERT INTO agent_stats
                 (user_id, agent_id, workspace_id, template_id, connections, latency_ms, created_at)
             VALUES ($1, $2, $3, $4, 1, $5, $6)",
        )
        .bind(ctx.user_id)
        .bind(Uuid::now_v7())
        .bind(workspace)
        .bind(template)
        .bind(latency)
        .bind(report_time("2026-01-04T12:00:00Z"))
        .execute(&ctx.pool)
        .await
        .expect("seed agent latency");
    }
    let window = "start_time=2026-01-01T00:00:00Z&end_time=2026-01-08T00:00:00Z";

    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/user-activity?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let users = body["report"]["users"].as_array().expect("activity users");
    assert_eq!(users.len(), 2, "named row plus unknown bucket: {users}");
    // The named row is byte-identical to the pre-0054 projection.
    assert_eq!(
        users[0],
        json!({
            "template_ids": [template.to_string()],
            "user_id": ctx.user_id.to_string(),
            "username": "owner",
            "avatar_url": "",
            "seconds": 3600,
        })
    );
    // The unknown rows are one explicit null bucket carrying their own
    // recorded sum, never the owner's id, username, or avatar.
    let unknown = &users[1];
    assert_eq!(unknown["user_id"], Value::Null);
    assert_eq!(unknown["username"], Value::Null);
    assert_eq!(unknown["avatar_url"], Value::Null);
    assert_eq!(unknown["seconds"], 18_000);
    assert_eq!(unknown["template_ids"], json!([template.to_string()]));

    // Row-versus-count consistency: the emitted rows sum exactly to the
    // template report's usage total, while `active_users` counts named
    // identities only.
    let (status, body) = ctx
        .get_auth(&format!(
            "/api/v1/insights/templates?{window}&template_ids={template}&sections=report"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["report"]["usage_total_seconds"], 3_600 + 18_000);
    assert_eq!(body["report"]["active_users"], 1);

    // Count-style reports skip unknowns: January 5 holds only unknown
    // activity and stays at zero daily users; named days are unchanged.
    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/daus?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let entries = body["entries"].as_array().expect("DAU entries");
    let amount = |date: &str| {
        entries
            .iter()
            .find(|entry| entry["date"] == date)
            .expect("day entry")["amount"]
            .clone()
    };
    assert_eq!(amount("2026-01-02"), 1);
    assert_eq!(amount("2026-01-05"), 0, "unknown activity is not a daily user");

    // Latency keeps its named-only projection: `agent_stats.user_id` is
    // the owner-semantics lane, so no unknown bucket materializes.
    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/user-latency?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let latency_users = body["report"]["users"]
        .as_array()
        .expect("latency users");
    assert_eq!(latency_users.len(), 1);
    assert_eq!(latency_users[0]["user_id"], ctx.user_id.to_string());
    assert_eq!(latency_users[0]["username"], "owner");
    assert_eq!(latency_users[0]["latency_ms"]["p50"].as_f64(), Some(15.0));
    assert_eq!(latency_users[0]["latency_ms"]["p95"].as_f64(), Some(19.5));

    // Empty reports: a window with no recorded activity stays empty and
    // never grows a phantom unknown bucket.
    let (status, body) = ctx
        .get_auth(
            "/api/v1/insights/user-activity?start_time=2026-02-01T00:00:00Z&end_time=2026-02-02T00:00:00Z",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["report"]["users"], json!([]));
    assert_eq!(body["report"]["template_ids"], json!([]));

    ctx.close().await;
}

/// BF-10: the unknown bucket is auditor/site-scope-only. Plain members get
/// exactly the pre-0054 named-row set, an organization `audit_log/read`
/// grant reveals unknown rows only for reports pinned to that
/// organization, and a deployment-wide report requires the site-level
/// grant. Organization B's unknown totals never join organization A's
/// auditor reports.
#[tokio::test]
async fn bf_10_unknown_buckets_follow_audit_visibility() {
    let Some(ctx) = Ctx::start("bf10").await else {
        return;
    };
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    let template_a = Uuid::now_v7();
    let template_b = Uuid::now_v7();
    let workspace_a = Uuid::now_v7();
    let workspace_b = Uuid::now_v7();
    seed_org(&ctx.pool, org_a, "bf10-a").await;
    seed_org(&ctx.pool, org_b, "bf10-b").await;
    seed_template_row(&ctx.pool, template_a, org_a, "bf10-a-template", ctx.user_id).await;
    seed_template_row(&ctx.pool, template_b, org_b, "bf10-b-template", ctx.user_id).await;
    seed_workspace_row(&ctx.pool, workspace_a, org_a, template_a, ctx.user_id).await;
    seed_workspace_row(&ctx.pool, workspace_b, org_b, template_b, ctx.user_id).await;
    // Org A: a named ten-minute session plus a fifteen-minute unknown.
    seed_closed_connection(
        &ctx.pool,
        org_a,
        workspace_a,
        Some(ctx.user_id),
        "2026-01-02T00:00:00Z",
        "2026-01-02T00:10:00Z",
    )
    .await;
    seed_closed_connection(
        &ctx.pool,
        org_a,
        workspace_a,
        None,
        "2026-01-02T01:00:00Z",
        "2026-01-02T01:15:00Z",
    )
    .await;
    // Org B: a five-minute unknown that must never join org-A reports.
    seed_closed_connection(
        &ctx.pool,
        org_b,
        workspace_b,
        None,
        "2026-01-02T02:00:00Z",
        "2026-01-02T02:05:00Z",
    )
    .await;
    let (member_id, member_token) = ctx.add_member("audit-visibility-member").await;
    seed_membership(&ctx.pool, org_a, member_id).await;
    for (resource, organization) in [("organization", org_a), ("template", org_a)] {
        seed_grant(
            &ctx.pool,
            member_id,
            Some(organization),
            "org",
            resource,
            "read",
        )
        .await;
    }
    let window = "start_time=2026-01-01T00:00:00Z&end_time=2026-01-08T00:00:00Z";

    // A plain member (template read, no audit grant) sees exactly the
    // named rows, org-pinned and deployment-wide alike.
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}&organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let member_users = body["report"]["users"].as_array().expect("users");
    assert_eq!(member_users.len(), 1, "named rows only: {member_users}");
    assert_eq!(member_users[0]["user_id"], ctx.user_id.to_string());
    assert_eq!(member_users[0]["seconds"], 600);
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let deployment_users = body["report"]["users"].as_array().expect("users");
    assert_eq!(deployment_users.len(), 1, "named rows only: {deployment_users}");
    assert!(!deployment_users.iter().any(|user| user["user_id"].is_null()));

    // An org-scoped auditor sees org A's unknown bucket in org-pinned
    // reports — and only org A's totals.
    seed_grant(&ctx.pool, member_id, Some(org_a), "org", "audit_log", "read").await;
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}&organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let auditor_users = body["report"]["users"].as_array().expect("users");
    assert_eq!(auditor_users.len(), 2, "named plus unknown: {auditor_users}");
    assert_eq!(auditor_users[0]["user_id"], ctx.user_id.to_string());
    assert_eq!(auditor_users[0]["seconds"], 600);
    assert_eq!(auditor_users[1]["user_id"], Value::Null);
    assert_eq!(auditor_users[1]["seconds"], 900, "org B stays excluded");

    // The org grant does not answer the bare (site-level) question, so a
    // deployment-wide report still suppresses unknowns.
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let scoped_users = body["report"]["users"].as_array().expect("users");
    assert!(
        !scoped_users.iter().any(|user| user["user_id"].is_null()),
        "org auditor must not see deployment-wide unknowns: {scoped_users}"
    );

    // A site-level audit grant reveals the bucket deployment-wide —
    // still narrowed to the caller's readable templates, so org B's
    // unknown stays out (cross-tenant isolation holds via template scope).
    seed_grant(&ctx.pool, member_id, None, "site", "audit_log", "read").await;
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let site_users = body["report"]["users"].as_array().expect("users");
    assert_eq!(site_users.len(), 2, "named plus unknown: {site_users}");
    assert_eq!(site_users[1]["user_id"], Value::Null);
    assert_eq!(site_users[1]["seconds"], 900, "org B stays excluded");
    let (status, body) = ctx
        .get_token(
            &member_token,
            &format!("/api/v1/insights/user-activity?{window}&organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");

    // The deployment owner (site wildcard) sees every organization's
    // unknown rows pooled in one bucket.
    let (status, body) = ctx
        .get_auth(&format!("/api/v1/insights/user-activity?{window}"))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let owner_users = body["report"]["users"].as_array().expect("users");
    assert_eq!(owner_users.len(), 2, "named plus unknown: {owner_users}");
    assert_eq!(owner_users[1]["user_id"], Value::Null);
    assert_eq!(owner_users[1]["seconds"], 900 + 300);

    ctx.close().await;
}

/// BF-11: legacy owner-attributed rows (not rewritten by 0054) keep their
/// named bucket while post-0054 unattributed rows stay unknown — there is
/// no owner fallback in either direction. Report windows and template
/// filters apply identically to both buckets, and an auditor's rows
/// reconcile to the template report totals exactly.
#[tokio::test]
async fn bf_11_unknown_rows_have_no_owner_fallback_across_windows() {
    let Some(ctx) = Ctx::start("bf11").await else {
        return;
    };
    let organization = Uuid::now_v7();
    let template = Uuid::now_v7();
    let other_template = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    let other_workspace = Uuid::now_v7();
    seed_org(&ctx.pool, organization, "bf11-org").await;
    seed_template_row(
        &ctx.pool,
        template,
        organization,
        "bf11-template",
        ctx.user_id,
    )
    .await;
    seed_template_row(
        &ctx.pool,
        other_template,
        organization,
        "bf11-other",
        ctx.user_id,
    )
    .await;
    seed_workspace_row(&ctx.pool, workspace, organization, template, ctx.user_id).await;
    seed_workspace_row(
        &ctx.pool,
        other_workspace,
        organization,
        other_template,
        ctx.user_id,
    )
    .await;
    // Legacy posture: pre-0054 rows carry (owner) attribution and 0054
    // deliberately does not rewrite them — they stay in the named bucket.
    seed_closed_connection(
        &ctx.pool,
        organization,
        workspace,
        Some(ctx.user_id),
        "2026-01-02T00:00:00Z",
        "2026-01-02T00:10:00Z",
    )
    .await;
    // Post-0054 rows without any attribution grant stay unknown on every
    // day they land, and never move into the workspace owner's row.
    seed_closed_connection(
        &ctx.pool,
        organization,
        workspace,
        None,
        "2026-01-02T01:00:00Z",
        "2026-01-02T01:12:00Z",
    )
    .await;
    seed_closed_connection(
        &ctx.pool,
        organization,
        workspace,
        None,
        "2026-01-03T00:00:00Z",
        "2026-01-03T00:13:00Z",
    )
    .await;
    // Unknown activity on another template: filtered out with its template.
    seed_closed_connection(
        &ctx.pool,
        organization,
        other_workspace,
        None,
        "2026-01-02T02:00:00Z",
        "2026-01-02T02:30:00Z",
    )
    .await;
    let (member_id, member_token) = ctx.add_member("no-fallback-member").await;
    seed_membership(&ctx.pool, organization, member_id).await;
    seed_grant(
        &ctx.pool,
        member_id,
        Some(organization),
        "org",
        "template",
        "read",
    )
    .await;
    let window = "start_time=2026-01-01T00:00:00Z&end_time=2026-01-08T00:00:00Z";
    let filtered = format!("/api/v1/insights/user-activity?{window}&template_ids={template}");

    let (status, body) = ctx.get_auth(&filtered).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let users = body["report"]["users"].as_array().expect("users");
    assert_eq!(users.len(), 2, "named row plus unknown bucket: {users}");
    // No owner fallback: the owner's row holds only the owner-attributed
    // legacy session; the unknown rows keep 720 + 780 (the other
    // template's 1800 is filtered out with its template).
    assert_eq!(users[0]["user_id"], ctx.user_id.to_string());
    assert_eq!(users[0]["seconds"], 600);
    assert_eq!(users[1]["user_id"], Value::Null);
    assert_eq!(users[1]["seconds"], 1_500);
    assert_eq!(body["report"]["template_ids"], json!([template.to_string()]));

    // Row-versus-count consistency for the auditor: rows reconcile to the
    // template report; `active_users` counts named identities only, which
    // matches the member's named-row count.
    let (status, totals) = ctx
        .get_auth(&format!(
            "/api/v1/insights/templates?{window}&template_ids={template}&sections=report"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {totals}");
    assert_eq!(totals["report"]["usage_total_seconds"], 600 + 1_500);
    assert_eq!(totals["report"]["active_users"], 1);
    let (status, body) = ctx.get_token(&member_token, &filtered).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let member_users = body["report"]["users"].as_array().expect("users");
    assert_eq!(member_users.len(), 1, "named rows only: {member_users}");
    assert_eq!(member_users[0]["seconds"], 600);

    // Window stability: shrinking the window past January 3 drops that
    // day's unknown session (780s) while the named row stays identical.
    let (status, body) = ctx
        .get_auth(
            "/api/v1/insights/user-activity?start_time=2026-01-01T00:00:00Z&end_time=2026-01-03T00:00:00Z",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let shrunken = body["report"]["users"].as_array().expect("users");
    assert_eq!(shrunken.len(), 2);
    assert_eq!(shrunken[0], users[0]);
    assert_eq!(shrunken[1]["user_id"], Value::Null);
    assert_eq!(shrunken[1]["seconds"], 720 + 1_800);

    // Empty report: an activity-free window emits no rows for anyone.
    let (status, body) = ctx
        .get_auth(
            "/api/v1/insights/user-activity?start_time=2026-02-01T00:00:00Z&end_time=2026-02-02T00:00:00Z",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["report"]["users"], json!([]));

    ctx.close().await;
}

fn report_time(raw: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(raw)
        .expect("report timestamp")
        .with_timezone(&Utc)
}

async fn seed_template_row(pool: &PgPool, id: Uuid, organization: Uuid, name: &str, creator: Uuid) {
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by) \
         VALUES ($1, $2, $3, 'echo', $4)",
    )
    .bind(id)
    .bind(organization)
    .bind(name)
    .bind(creator)
    .execute(pool)
    .await
    .expect("seed template");
}

async fn seed_core_activity(
    pool: &PgPool,
    organization: Uuid,
    template: Uuid,
    workspace: Uuid,
    user: Uuid,
) {
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(organization)
    .bind(user)
    .bind(template)
    .bind(format!("core-workspace-{workspace}"))
    .execute(pool)
    .await
    .expect("seed core workspace");
    sqlx::query(
        "INSERT INTO connection_logs
             (organization_id, workspace_id, user_id, method, connect_time, disconnect_time)
         VALUES ($1, $2, $3, 'ssh', $4, $5)",
    )
    .bind(organization)
    .bind(workspace)
    .bind(user)
    .bind(report_time("2026-01-02T00:00:00Z"))
    .bind(report_time("2026-01-02T01:00:00Z"))
    .execute(pool)
    .await
    .expect("seed closed connection");
    sqlx::query(
        "INSERT INTO workspace_app_stats
             (user_id, workspace_id, access_method, slug_or_port, session_id,
              session_started_at, session_ended_at, requests)
         VALUES ($1, $2, 'workspace_app', 'vscode', $3, $4, $5, 1)",
    )
    .bind(user)
    .bind(workspace)
    .bind(Uuid::now_v7())
    .bind(report_time("2026-01-03T00:00:00Z"))
    .bind(report_time("2026-01-03T00:30:00Z"))
    .execute(pool)
    .await
    .expect("seed closed app session");
    for (day, latency) in [(4, 10.0), (5, 20.0)] {
        sqlx::query(
            "INSERT INTO agent_stats
                 (user_id, agent_id, workspace_id, template_id, connections, latency_ms, created_at)
             VALUES ($1, $2, $3, $4, 1, $5, $6)",
        )
        .bind(user)
        .bind(Uuid::now_v7())
        .bind(workspace)
        .bind(template)
        .bind(latency as f32)
        .bind(report_time(&format!("2026-01-{day:02}T12:00:00Z")))
        .execute(pool)
        .await
        .expect("seed agent latency");
    }

    let version = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id) \
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(organization)
    .bind(user)
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("seed template version");
    sqlx::query(
        "INSERT INTO template_version_parameters (template_version_id, name, display_name, description, schema) \
         VALUES ($1, 'region', 'Region', 'Deployment region', $2::jsonb)",
    )
    .bind(version)
    .bind(serde_json::json!({
        "type": "string",
        "description": "Deployment region",
        "options": ["us", "eu"],
        "x-libredev": {"sensitive": false}
    }))
    .execute(pool)
    .await
    .expect("seed parameter schema");
    let build = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspace_builds
             (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id, created_at)
         VALUES ($1, $2, $3, 1, 'start', $4, $5, $6)",
    )
    .bind(build)
    .bind(workspace)
    .bind(version)
    .bind(user)
    .bind(Uuid::now_v7())
    .bind(report_time("2026-01-05T00:00:00Z"))
    .execute(pool)
    .await
    .expect("seed parameter build");
    sqlx::query(
        "INSERT INTO workspace_build_parameters (workspace_build_id, name, value) \
         VALUES ($1, 'region', 'us')",
    )
    .bind(build)
    .execute(pool)
    .await
    .expect("seed parameter value");
}

/// Insert a live `workspaces` row owned by `owner` on `template`.
async fn seed_workspace_row(
    pool: &PgPool,
    id: Uuid,
    organization: Uuid,
    template: Uuid,
    owner: Uuid,
) {
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(organization)
    .bind(owner)
    .bind(template)
    .bind(format!("null-agg-workspace-{id}"))
    .execute(pool)
    .await
    .expect("seed workspace");
}

/// Insert a closed `connection_logs` row. `user = None` records the 0054
/// unknown-end-user state (NULL `user_id`, and no
/// `connection_log_attributions` grant is ever written, so the row stays
/// honestly unattributed).
async fn seed_closed_connection(
    pool: &PgPool,
    organization: Uuid,
    workspace: Uuid,
    user: Option<Uuid>,
    connect: &str,
    disconnect: &str,
) {
    sqlx::query(
        "INSERT INTO connection_logs
             (organization_id, workspace_id, user_id, method, connect_time, disconnect_time)
         VALUES ($1, $2, $3, 'ssh', $4, $5)",
    )
    .bind(organization)
    .bind(workspace)
    .bind(user)
    .bind(report_time(connect))
    .bind(report_time(disconnect))
    .execute(pool)
    .await
    .expect("seed closed connection");
}
