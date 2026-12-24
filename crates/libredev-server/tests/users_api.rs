//! Users API tests: the `/users` mutation surface from `src/users/` over a
//! real PostgreSQL, plus the RBAC allow/deny matrix through seeded custom
//! roles.
//!
//! `lib.rs` does not declare `pub mod users;` yet (module mount is a lane
//! HANDOFFS item), so the module is compiled into this test binary through
//! `#[path]`; the shim `use` lines below supply the `crate::` names the
//! module expects. Sessions ride bearer tokens (cookie/CSRF behavior is
//! covered by the authn lane).
//!
//! Test naming: US-NN. Fixtures follow `tests/backfill_api.rs`: a real
//! `TestPg` held for the whole test, bundled migrations, and
//! `sqlx::AssertSqlSafe` around any runtime-built SQL.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
};
use chrono::{DateTime, Utc};
use libredev_crypto::envelope::Keyring as EnvelopeKeyring;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::backfill;
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::shutdown::NoopRegistry;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::Row as _;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

// Shim for the `#[path]`-included module: its `use crate::{...}` lines
// resolve against this crate root.
#[allow(unused_imports)]
use libredev_server::{ApiError, ApiResult, AppState, audit, authn, authorization};

#[path = "../src/users/mod.rs"]
mod users;

use libredev_server::ServerOptions;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const STRONG_NEW: &str = "AnotherHorseBatteryStaple!";

/// Owns the backing PostgreSQL database for one test. The mounted app is
/// `users::routes() + backfill::backfill_router()` under `/api/v1`, the
/// same combination `router.rs` will mount once the lane HANDOFFS land.
struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    owner_id: Uuid,
    owner_token: String,
}

impl Ctx {
    async fn start(tag: &str) -> Option<Self> {
        Self::start_with(tag, |_| {}).await
    }

    /// Like [`Ctx::start`], but lets the test mutate the merged deployment
    /// configuration before the app is assembled (deployment-policy switches
    /// such as `disable_password_auth`).
    async fn start_with(
        tag: &str,
        tune: impl FnOnce(&mut libredev_config::Deployment),
    ) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("postgres container error")
        else {
            eprintln!("postgres unavailable, skipping users test");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("bundled migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("apply migrations");

        let mut config = libredev_config::Deployment::default();
        tune(&mut config);
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let owner = store
            .create_user("owner@example.com", "owner", "seeded", Role::Owner)
            .await
            .expect("create owner");
        let owner_token = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        seed_user_row(
            &pool,
            owner.id,
            "owner",
            "owner@example.com",
            "active",
            "seeded",
        )
        .await;

        // `with_auth` keeps middleware and handlers on ONE AuthService:
        // revocation writes through `state.auth` while extraction reads the
        // extension; two stores would let sessions survive password
        // changes and deletes.
        let mut state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            EnvelopeKeyring::new(1, [0x73; 32]),
            SecretsBudgets::default(),
            DeliveryPolicy::default(),
        )));
        let app = Router::new()
            .nest(
                "/api/v1",
                users::routes()
                    .merge(backfill::backfill_router())
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .with_state(state.clone()),
            )
            .with_state(state);

        Some(Self {
            _pg: pg,
            pool,
            app,
            store,
            auth,
            owner_id: owner.id,
            owner_token,
        })
    }

    async fn req(
        &self,
        method: Method,
        uri: &str,
        body: Value,
        bearer: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = builder
            .body(Body::from(body.to_string()))
            .expect("build request");
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("service call");
        let status = response.status();
        (status, body_json(response).await)
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        self.req(Method::GET, uri, Value::Null, None).await
    }

    async fn get_auth(&self, uri: &str) -> (StatusCode, Value) {
        self.req(Method::GET, uri, Value::Null, Some(&self.owner_token))
            .await
    }

    async fn send_auth(&self, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
        self.req(method, uri, body, Some(&self.owner_token)).await
    }

    /// A `Role::Member` principal: an in-memory store user with a live
    /// session token plus the matching `users` DB row carrying the real
    /// password hash (so self-service password checks verify end to end).
    async fn member(&self, username: &str, email: &str) -> Member {
        let hashed = self.auth.passwords().hash(PASSWORD).expect("hash");
        let user = self
            .store
            .create_user(email, username, &hashed, Role::Member)
            .await
            .expect("create member");
        seed_user_row(&self.pool, user.id, username, email, "active", &hashed).await;
        let token = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session")
            .token;
        Member {
            id: user.id,
            token,
            username: username.to_owned(),
        }
    }

    async fn close(self) {
        self.pool.close().await;
    }
}

struct Member {
    id: Uuid,
    token: String,
    #[allow(dead_code)]
    username: String,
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

fn fixed_id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Insert a live `users` row with an explicit id and hash text.
async fn seed_user_row(
    pool: &PgPool,
    id: Uuid,
    username: &str,
    email: &str,
    status: &'static str,
    hashed_password: &str,
) {
    let sql = format!(
        "INSERT INTO users (id, username, email, name, hashed_password, status) \
         VALUES ('{id}', $1, $2, $3, $4, '{status}')"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(username)
        .bind(email)
        .bind(format!("User {username}"))
        .bind(hashed_password.as_bytes())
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

async fn seed_workspace(pool: &PgPool, organization_id: Uuid, owner_id: Uuid, id: Uuid) {
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name, is_prebuild) \
         VALUES ($1, $2, $3, $4, $5, false)",
    )
    .bind(id)
    .bind(organization_id)
    .bind(owner_id)
    .bind(Uuid::now_v7())
    .bind(format!("ws-{id}"))
    .execute(pool)
    .await
    .expect("seed workspace");
}

/// A live role with `(level, resource_type, action)` allow grants.
async fn seed_role(
    pool: &PgPool,
    id: Uuid,
    organization_id: Option<Uuid>,
    name: &str,
    grants: &[(&str, &str, &str)],
) {
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(organization_id)
    .bind(name)
    .bind(format!("{name} role"))
    .execute(pool)
    .await
    .expect("seed role");
    for (level, resource_type, action) in grants {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, $2, 'allow', $3, $4)",
        )
        .bind(id)
        .bind(level)
        .bind(resource_type)
        .bind(action)
        .execute(pool)
        .await
        .expect("seed grant");
    }
    libredev_server::authorization::invalidate_role_cache();
}

async fn assign_role(pool: &PgPool, role_id: Uuid, user_id: Uuid, organization_id: Uuid) {
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(organization_id)
    .execute(pool)
    .await
    .expect("seed assignment");
    libredev_server::authorization::invalidate_role_cache();
}

async fn audit_rows(
    pool: &PgPool,
    resource_type: &str,
    resource_id: &str,
) -> Vec<(String, String)> {
    let rows = sqlx::query(
        "SELECT action::text AS action, status::text AS status FROM audit_logs \
         WHERE resource_type = $1 AND resource_id = $2 ORDER BY created_at",
    )
    .bind(resource_type)
    .bind(resource_id)
    .fetch_all(pool)
    .await
    .expect("audit rows");
    rows.iter()
        .map(|row| (row.get("action"), row.get("status")))
        .collect()
}

async fn status_trail(pool: &PgPool, user_id: Uuid) -> Vec<String> {
    let rows = sqlx::query(
        "SELECT new_status::text AS status FROM user_status_changes \
         WHERE user_id = $1 ORDER BY changed_at, id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .expect("status trail");
    rows.iter().map(|row| row.get("status")).collect()
}

async fn role_names(pool: &PgPool, user_id: Uuid) -> Vec<String> {
    let rows = sqlx::query(
        "SELECT r.name FROM role_assignments ra JOIN roles r ON r.id = ra.role_id \
         WHERE ra.user_id = $1 ORDER BY r.name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .expect("role names");
    rows.iter().map(|row| row.get("name")).collect()
}

/// US-01: pure validators (no container). These also lock the shapes the
/// create/patch handlers surface as `VALIDATION_FAILED`.
#[test]
fn us_01_validators() {
    assert!(users::validate_username("bob").is_ok());
    assert!(users::validate_username("bob_99-builder").is_ok());
    assert!(users::validate_username("").is_err());
    assert!(users::validate_username("bob smith").is_err());
    assert!(users::validate_username("bob.smith").is_err());
    assert!(users::validate_username(&"a".repeat(64)).is_ok());
    assert!(users::validate_username(&"a".repeat(65)).is_err());

    assert!(users::validate_email("ops@example.com").is_ok());
    assert!(users::validate_email("ops@@example.com").is_err());
    assert!(users::validate_email("no-at-sign").is_err());
    assert!(users::validate_email("ops@exa mple.com").is_err());
    assert!(users::validate_email(&format!("{}@example.com", "a".repeat(250))).is_err());
}

/// US-02: `POST /users` happy path (dormant default, org membership,
/// status trail, audit) and every create-time rejection shape.
#[tokio::test]
async fn us_02_create_user() {
    let Some(ctx) = Ctx::start("us02").await else {
        return;
    };
    let org = fixed_id(1001);
    seed_org(&ctx.pool, org, "us02-org").await;

    let (status, body) = ctx.get("/api/v1/users").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "anon list: {body}");

    let (status, created) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({
                "username": "alice",
                "email": "alice@example.com",
                "name": "Alice A",
                "password": PASSWORD,
                "organization_ids": [org],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    assert_eq!(created["username"], "alice");
    assert_eq!(created["email"], "alice@example.com");
    assert_eq!(created["name"], "Alice A");
    assert_eq!(created["status"], "dormant", "spec default");
    assert_eq!(created["avatar_url"], "");
    assert_eq!(created["login_type"], "password");
    assert_eq!(created["is_service_account"], false);
    assert_eq!(created["organization_ids"], json!([org.to_string()]));
    assert_eq!(created["roles"], json!([]));
    let user_id: Uuid = created["id"].as_str().unwrap().parse().expect("id");

    let (status, fetched) = ctx.get_auth(&format!("/api/v1/users/{user_id}")).await;
    assert_eq!(status, StatusCode::OK, "backfill read: {fetched}");
    assert_eq!(fetched["username"], "alice");

    let trail = status_trail(&ctx.pool, user_id).await;
    assert_eq!(trail, ["dormant".to_owned()], "trail on create");

    let audits = audit_rows(&ctx.pool, "user", &user_id.to_string()).await;
    assert!(
        audits.iter().any(|(action, _)| action == "create"),
        "create audit: {audits:?}"
    );

    let (status, dup) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "alice", "email": "other@example.com", "password": PASSWORD,
                   "organization_ids": [org]}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate: {dup}");
    assert_eq!(dup["code"], "CONFLICT");

    let (status, weak) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "weakling", "email": "w@example.com", "password": "password"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "weak: {weak}");
    assert_eq!(weak["code"], "VALIDATION_FAILED");
    assert_eq!(weak["validations"][0]["field"], "password");

    let (status, bad_name) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "bad name", "email": "n@example.com", "password": PASSWORD}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad name: {bad_name}");
    assert_eq!(bad_name["validations"][0]["field"], "username");

    let (status, bad_org) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "orphan", "email": "o@example.com", "password": PASSWORD,
                   "organization_ids": [fixed_id(9999).to_string()]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad org: {bad_org}");
    assert_eq!(bad_org["validations"][0]["field"], "organization_ids");

    let (status, bad_login) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "spaced", "email": "s@example.com", "password": PASSWORD,
                   "login_type": "oidc"}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "bad login_type: {bad_login}"
    );
    assert_eq!(bad_login["validations"][0]["field"], "login_type");

    ctx.close().await;
}

/// US-03: admin `PATCH /users/{user}` and `PUT /users/{user}/profile`,
/// including uniqueness conflicts and audit diffs.
#[tokio::test]
async fn us_03_admin_edits() {
    let Some(ctx) = Ctx::start("us03").await else {
        return;
    };
    let org = fixed_id(1010);
    seed_org(&ctx.pool, org, "us03-org").await;
    let (status, created) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "alice", "email": "alice@example.com", "password": PASSWORD,
                   "status": "active", "organization_ids": [org]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    let alice: Uuid = created["id"].as_str().unwrap().parse().expect("id");

    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/users/{alice}"),
            json!({"username": "alice2", "email": "alice2@example.com"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "patch: {patched}");
    assert_eq!(patched["username"], "alice2");
    assert_eq!(patched["email"], "alice2@example.com");

    let (status, conflict) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/users/{alice}"),
            json!({"username": "owner"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "taken username: {conflict}");

    let (status, profile) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{alice}/profile"),
            json!({"name": "Alice Renamed", "avatar_url": "https://example.com/a.png"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "profile: {profile}");
    assert_eq!(profile["name"], "Alice Renamed");
    assert_eq!(profile["avatar_url"], "https://example.com/a.png");

    let diffs = sqlx::query(
        "SELECT diff FROM audit_logs WHERE resource_type = 'user' AND resource_id = $1 \
         ORDER BY created_at",
    )
    .bind(alice.to_string())
    .fetch_all(&ctx.pool)
    .await
    .expect("audit diffs");
    let diff_text: String = diffs
        .iter()
        .map(|row| {
            let diff: Value = row.get("diff");
            diff.to_string()
        })
        .collect();
    assert!(
        diff_text.contains("username"),
        "username in diffs: {diff_text}"
    );
    assert!(
        diff_text.contains("alice2"),
        "new value in diffs: {diff_text}"
    );

    ctx.close().await;
}

/// US-04: `PUT /users/{user}/password`. Self-service requires the current
/// password and revokes the caller's sessions; admins reset without it.
#[tokio::test]
async fn us_04_password_changes() {
    let Some(ctx) = Ctx::start("us04").await else {
        return;
    };
    let bob = ctx.member("bob", "bob@example.com").await;

    let (status, missing) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/password", bob.id),
            json!({"password": STRONG_NEW}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "missing old: {missing}");
    assert_eq!(missing["validations"][0]["field"], "old_password");

    let (status, wrong) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/password", bob.id),
            json!({"old_password": "WrongPassword123!", "password": STRONG_NEW}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong old: {wrong}");
    assert_eq!(wrong["code"], "FORBIDDEN");

    // Editing someone else's password without admin rights is denied.
    let (status, denied) = ctx
        .req(
            Method::PUT,
            "/api/v1/users/owner/password",
            json!({"password": STRONG_NEW}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "not self, not admin: {denied}"
    );

    let (status, changed) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/password", bob.id),
            json!({"old_password": PASSWORD, "password": STRONG_NEW}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "self change: {changed}");

    let (status, me) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "sessions revoked: {me}");

    let audits = audit_rows(&ctx.pool, "user", &bob.id.to_string()).await;
    assert!(
        audits.iter().any(|(action, _)| action == "write"),
        "password update audit: {audits:?}"
    );

    // Admin reset (no old_password) against the new hash, then revoke check.
    let (status, reset) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/password", bob.id),
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "admin reset: {reset}");

    ctx.close().await;
}

/// US-05: `PUT /users/{user}/status/{activate,suspend}` with the
/// lifecycle protections, trail rows, and revocation.
#[tokio::test]
async fn us_05_status_lifecycle() {
    let Some(ctx) = Ctx::start("us05").await else {
        return;
    };
    let bob = ctx.member("bob", "bob@example.com").await;

    let (status, suspended) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/status/suspend", bob.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "suspend: {suspended}");
    assert_eq!(suspended["status"], "suspended");

    let (status, me) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "suspended session: {me}");

    let trail = status_trail(&ctx.pool, bob.id).await;
    // The fixture seeds the member row directly (no POST /users), and the
    // 'active' trail row is written by the API creation path, so the trail
    // starts at the first API-driven transition.
    assert_eq!(trail, ["suspended".to_owned()]);

    // Self-suspension is refused even for the deployment owner.
    let (status, self_suspension) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/status/suspend", ctx.owner_id),
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "self suspend: {self_suspension}"
    );
    assert_eq!(self_suspension["code"], "VALIDATION_FAILED");

    // A holder of the site owner role cannot be suspended.
    let dave = ctx.member("dave", "dave@example.com").await;
    seed_role(
        &ctx.pool,
        fixed_id(1020),
        None,
        "owner",
        &[("site", "*", "*")],
    )
    .await;
    assign_role(&ctx.pool, fixed_id(1020), dave.id, Uuid::nil()).await;
    let (status, owner_target) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/status/suspend", dave.id),
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "owner target: {owner_target}"
    );

    let (status, activated) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/status/activate", bob.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "activate: {activated}");
    assert_eq!(activated["status"], "active");
    let trail = status_trail(&ctx.pool, bob.id).await;
    // The trail starts at the first API-driven transition (the fixture
    // seeds the member row directly; see the suspend leg above).
    assert_eq!(trail, ["suspended".to_owned(), "active".to_owned()]);

    ctx.close().await;
}

/// US-06: `DELETE /users/{user}` guards (self, live workspaces) and the
/// cascade: soft delete, role/group/session cleanup, audit.
#[tokio::test]
async fn us_06_delete_user() {
    let Some(ctx) = Ctx::start("us06").await else {
        return;
    };
    let (status, refusing) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/users/{}", ctx.owner_id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "self delete: {refusing}");

    let bob = ctx.member("bob", "bob@example.com").await;
    let org = fixed_id(1030);
    seed_org(&ctx.pool, org, "us06-org").await;
    seed_membership(&ctx.pool, org, bob.id).await;
    let workspace = fixed_id(1031);
    seed_workspace(&ctx.pool, org, bob.id, workspace).await;

    let (status, blocked) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/users/{}", bob.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "live workspaces: {blocked}");
    assert!(
        blocked["message"]
            .as_str()
            .is_some_and(|message| message.contains("workspaces")),
        "message: {blocked}"
    );

    // A site role inside the org is cleaned up on delete.
    let role = fixed_id(1032);
    seed_role(
        &ctx.pool,
        role,
        Some(org),
        "us06-role",
        &[("org", "user", "read")],
    )
    .await;
    assign_role(&ctx.pool, role, bob.id, org).await;

    // The workspace surface is owned by another lane; drop the row directly
    // so this test does not couple to its delete semantics.
    sqlx::query("DELETE FROM workspaces WHERE id = $1")
        .bind(workspace)
        .execute(&ctx.pool)
        .await
        .expect("drop workspace");

    let (status, ok) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/users/{}", bob.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delete: {ok}");
    assert_eq!(ok["deleted"], true);

    let (status, gone) = ctx.get_auth(&format!("/api/v1/users/{}", bob.id)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "after delete: {gone}");

    let (status, me) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "sessions revoked: {me}");

    assert_eq!(
        role_names(&ctx.pool, bob.id).await,
        [] as [std::string::String; 0]
    );
    let deleted_at = sqlx::query("SELECT deleted_at FROM users WHERE id = $1")
        .bind(bob.id)
        .fetch_one(&ctx.pool)
        .await
        .expect("deleted row");
    let deleted_at: Option<DateTime<Utc>> = deleted_at.get("deleted_at");
    assert!(deleted_at.is_some(), "soft delete tombstone set");

    let audits = audit_rows(&ctx.pool, "user", &bob.id.to_string()).await;
    assert!(
        audits.iter().any(|(action, _)| action == "delete"),
        "delete audit: {audits:?}"
    );

    ctx.close().await;
}

/// US-07: role catalog and site-role assignment.
#[tokio::test]
async fn us_07_site_roles() {
    let Some(ctx) = Ctx::start("us07").await else {
        return;
    };
    let role = fixed_id(1040);
    seed_role(
        &ctx.pool,
        role,
        None,
        "reviewer",
        &[("site", "user", "read"), ("site", "audit_log", "read")],
    )
    .await;

    let (status, catalog) = ctx.get_auth("/api/v1/users/roles").await;
    assert_eq!(status, StatusCode::OK, "catalog: {catalog}");
    let reviewer = catalog["roles"]
        .as_array()
        .expect("array")
        .iter()
        .find(|entry| entry["name"] == "reviewer")
        .cloned()
        .expect("reviewer listed");
    assert_eq!(reviewer["organization_id"], Value::Null);
    assert_eq!(reviewer["grants"].as_array().expect("grants").len(), 2);

    let bob = ctx.member("bob", "bob@example.com").await;
    let (status, assigned) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/roles", bob.id),
            json!({"roles": ["reviewer"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "assign: {assigned}");

    let assignments = sqlx::query(
        "SELECT organization_id FROM role_assignments WHERE user_id = $1 AND role_id = $2",
    )
    .bind(bob.id)
    .bind(role)
    .fetch_one(&ctx.pool)
    .await
    .expect("assignment row");
    let scope: Uuid = assignments.get("organization_id");
    assert_eq!(scope, Uuid::nil(), "site assignments use the sentinel");

    let (status, refreshed) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "me: {refreshed}");
    assert_eq!(refreshed["roles"][0]["name"], "reviewer");

    let (status, unknown) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/roles", bob.id),
            json!({"roles": ["nope"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown role: {unknown}");
    assert_eq!(unknown["validations"][0]["field"], "roles");

    ctx.close().await;
}

/// US-08: `GET /users/{user}/organizations` membership lookup (self and
/// admin paths).
#[tokio::test]
async fn us_08_user_organizations() {
    let Some(ctx) = Ctx::start("us08").await else {
        return;
    };
    let bob = ctx.member("bob", "bob@example.com").await;
    let org_a = fixed_id(1050);
    let org_b = fixed_id(1051);
    seed_org(&ctx.pool, org_a, "us08-a").await;
    seed_org(&ctx.pool, org_b, "us08-b").await;
    seed_membership(&ctx.pool, org_a, bob.id).await;
    seed_membership(&ctx.pool, org_b, bob.id).await;

    let (status, own) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/users/{}/organizations", bob.id),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "self lookup: {own}");
    let names: Vec<&str> = own["organizations"]
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["us08-a", "us08-b"]);

    let (status, admin) = ctx
        .get_auth(&format!("/api/v1/users/{}/organizations", bob.id))
        .await;
    assert_eq!(status, StatusCode::OK, "admin lookup: {admin}");
    assert_eq!(admin["organizations"].as_array().expect("array").len(), 2);

    ctx.close().await;
}

/// US-09: a `Role::Member` without grants is refused on every admin path
/// but keeps its self-service surfaces (edit, password change).
#[tokio::test]
async fn us_09_member_denials() {
    let Some(ctx) = Ctx::start("us09").await else {
        return;
    };
    let bob = ctx.member("bob", "bob@example.com").await;

    for (method, uri, body) in [
        (
            Method::POST,
            "/api/v1/users",
            json!({"username": "eve", "email": "eve@example.com", "password": PASSWORD}),
        ),
        (Method::GET, "/api/v1/users/roles", Value::Null),
        (
            Method::PATCH,
            &format!("/api/v1/users/{}", ctx.owner_id),
            json!({"name": "hijacked"}),
        ),
        (
            Method::PUT,
            &format!("/api/v1/users/{}/status/suspend", ctx.owner_id),
            Value::Null,
        ),
        (
            Method::DELETE,
            &format!("/api/v1/users/{}", ctx.owner_id),
            Value::Null,
        ),
        (
            Method::PUT,
            &format!("/api/v1/users/{}/roles", ctx.owner_id),
            json!({"roles": []}),
        ),
        (
            Method::GET,
            &format!("/api/v1/users/{}/organizations", ctx.owner_id),
            Value::Null,
        ),
    ] {
        let (status, body) = ctx.req(method.clone(), uri, body, Some(&bob.token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
        assert_eq!(body["code"], "FORBIDDEN", "{method} {uri}: {body}");
    }

    // Self-service: profile edit and password change need no grants.
    let (status, edited) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/users/{}", bob.id),
            json!({"name": "Bobby"}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "self edit: {edited}");
    assert_eq!(edited["name"], "Bobby");

    let (status, changed) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/password", bob.id),
            json!({"old_password": PASSWORD, "password": STRONG_NEW}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "self password: {changed}");

    // Rotating the password revokes every session for the user (us_04
    // pins the revocation): continue with a freshly issued session.
    let bob_user = ctx
        .store
        .find_user_by_email("bob@example.com")
        .await
        .expect("lookup")
        .expect("bob exists");
    let bob_token = ctx
        .auth
        .issue_session(&bob_user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("fresh session")
        .token;

    // Self-suspension still requires the admin grant (checked first).
    let (status, body) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/status/suspend", bob.id),
            Value::Null,
            Some(&bob_token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "self suspend ungranted: {body}"
    );

    ctx.close().await;
}

/// US-10: seeded custom grants open the admin paths, and org-scoped
/// surfaces enforce the grant's organization exactly.
#[tokio::test]
async fn us_10_grants_allow_and_org_scope() {
    let Some(ctx) = Ctx::start("us10").await else {
        return;
    };
    let bob = ctx.member("bob", "bob@example.com").await;
    let org_a = fixed_id(1060);
    let org_b = fixed_id(1061);
    seed_org(&ctx.pool, org_a, "us10-a").await;
    seed_org(&ctx.pool, org_b, "us10-b").await;
    seed_membership(&ctx.pool, org_a, bob.id).await;

    let role = fixed_id(1062);
    seed_role(
        &ctx.pool,
        role,
        Some(org_a),
        "user-admin-a",
        &[
            ("org", "user", "read"),
            ("org", "user", "update"),
            ("org", "user", "delete"),
        ],
    )
    .await;
    assign_role(&ctx.pool, role, bob.id, org_a).await;

    // Org-scoped read: allowed inside A, denied inside B.
    let (status, members_a) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_a}/members"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "members in A: {members_a}");
    let (status, members_b) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_b}/members"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "members in B: {members_b}");

    // Admin user mutation with the org grant (any-org resource shape;
    // per-target org scoping is a documented seam for the RBAC lane).
    let (status, alice) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "alice", "email": "alice@example.com", "password": PASSWORD,
                   "organization_ids": [org_b]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create alice: {alice}");
    let alice_id: Uuid = alice["id"].as_str().unwrap().parse().expect("id");

    let (status, edited) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/users/{alice_id}"),
            json!({"name": "Renamed by grant"}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "granted patch: {edited}");
    assert_eq!(edited["name"], "Renamed by grant");

    let (status, deleted) = ctx
        .req(
            Method::DELETE,
            &format!("/api/v1/users/{alice_id}"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "granted delete: {deleted}");

    // Create still requires the create grant, which role A lacks.
    let (status, denied) = ctx
        .req(
            Method::POST,
            "/api/v1/users",
            json!({"username": "eve", "email": "eve@example.com", "password": PASSWORD}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "create ungranted: {denied}");

    ctx.close().await;
}

/// US-11: the deployment password switch (`disable_password_auth`, owned by
/// the configuration-root lane). Password provisioning at create is refused
/// for every caller — an Owner session included — while password-free human
/// creation and machine principals stay available, and the RBAC-gated admin
/// reset keeps working as break-glass credential management.
#[tokio::test]
async fn us_11_password_switch_gates_provisioning_and_keeps_break_glass_reset() {
    let Some(ctx) = Ctx::start_with("us11", |config| config.disable_password_auth = true).await
    else {
        return;
    };
    let org = fixed_id(1011);
    seed_org(&ctx.pool, org, "us11-org").await;

    // Even the Owner session cannot provision a human account WITH a
    // password: the switch exempts no role, and the refusal names the field.
    let (status, refused) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "alice", "email": "alice@example.com", "password": PASSWORD,
                   "organization_ids": [org]}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "provisioning: {refused}");
    assert_eq!(refused["code"], "FORBIDDEN");
    assert_eq!(refused["validations"][0]["field"], "password");

    // Password-free human creation still provisions (the row carries no
    // credential while password sign-in is off).
    let (status, human) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "carol", "email": "carol@example.com",
                   "organization_ids": [org]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "password-free human: {human}");
    let carol_id: Uuid = human["id"].as_str().unwrap().parse().expect("id");

    // Machine principals are unaffected by the switch.
    let (status, machine) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/users",
            json!({"username": "bot", "service_account": true, "login_type": "none",
                   "organization_ids": [org]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "service account: {machine}");

    // Break-glass: the admin reset on the password-free human still works
    // while sign-in is disabled (the stored password becomes usable only
    // when password authentication is re-enabled).
    let (status, reset) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{carol_id}/password"),
            json!({"password": STRONG_NEW}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "break-glass reset: {reset}");

    ctx.close().await;
}
