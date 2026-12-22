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
use libredev_server::authn::{AuthService, InMemoryAuthStore};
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
use libredev_server::{ApiError, ApiResult, AppState, authn};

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
        let service = AuthService::with_hashers(
            Arc::new(InMemoryAuthStore::new()),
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
            .layer(AddExtensionLayer::new(service))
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

    let (status, body) = ctx.get_auth("/api/v1/insights/usage?offset=nope").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "VALIDATION_FAILED");
    let (status, body) = ctx.get_auth("/api/v1/insights/usage?width_days=9999").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["validations"][0]["field"], "width_days");

    ctx.close().await;
}
