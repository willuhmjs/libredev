//! Organization and group API tests: the org CRUD/membership/role surface
//! and the group tree from `src/users/`, plus the bootstrap first-user
//! primitive, over a real PostgreSQL.
//!
//! Same `#[path]` shim strategy as `tests/users_api.rs`; sessions ride
//! bearer tokens. Test naming: OG-NN.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
};
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::backfill;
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

struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    #[allow(dead_code)] // fixture identity; asserted via HTTP responses
    owner_id: Uuid,
    owner_token: String,
}

impl Ctx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("postgres container error")
        else {
            eprintln!("postgres unavailable, skipping orgs/groups test");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("bundled migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("apply migrations");

        let config = libredev_config::Deployment::default();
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
        seed_user_row(&pool, owner.id, "owner", "owner@example.com", "active").await;

        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        );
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

    async fn send_auth(&self, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
        self.req(method, uri, body, Some(&self.owner_token)).await
    }

    async fn get_auth(&self, uri: &str) -> (StatusCode, Value) {
        self.req(Method::GET, uri, Value::Null, Some(&self.owner_token))
            .await
    }

    async fn member(&self, username: &str, email: &str) -> Member {
        let hashed = self.auth.passwords().hash(PASSWORD).expect("hash");
        let user = self
            .store
            .create_user(email, username, &hashed, Role::Member)
            .await
            .expect("create member");
        seed_user_row(&self.pool, user.id, username, email, "active").await;
        let token = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session")
            .token;
        Member { id: user.id, token }
    }

    async fn close(self) {
        self.pool.close().await;
    }
}

struct Member {
    id: Uuid,
    token: String,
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

async fn seed_user_row(pool: &PgPool, id: Uuid, username: &str, email: &str, status: &'static str) {
    let sql = format!(
        "INSERT INTO users (id, username, email, name, hashed_password, status) \
         VALUES ('{id}', $1, $2, $3, 'seeded'::bytea, '{status}')"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(username)
        .bind(email)
        .bind(format!("User {username}"))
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

async fn seed_default_org(pool: &PgPool, id: Uuid, name: &str) {
    sqlx::query("INSERT INTO organizations (id, name, display_name, is_default) VALUES ($1, $2, 'Default', true)")
        .bind(id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed default organization");
}

async fn seed_membership(pool: &PgPool, organization_id: Uuid, user_id: Uuid) {
    sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
        .bind(organization_id)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("seed membership");
}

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

async fn group_member_count(pool: &PgPool, group_id: Uuid) -> i64 {
    let row = sqlx::query("SELECT count(*) AS total FROM group_members WHERE group_id = $1")
        .bind(group_id)
        .fetch_one(pool)
        .await
        .expect("member count");
    row.get("total")
}

/// OG-01: organization CRUD, name resolution, duplicate and guard errors.
#[tokio::test]
async fn og_01_org_crud() {
    let Some(ctx) = Ctx::start("og01").await else {
        return;
    };
    let default = fixed_id(2001);
    seed_default_org(&ctx.pool, default, "default").await;

    let (status, created) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "acme", "display_name": "Acme Inc", "description": "tools"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    assert_eq!(created["name"], "acme");
    assert_eq!(created["display_name"], "Acme Inc");
    assert_eq!(created["is_default"], false);
    let acme: Uuid = created["id"].as_str().unwrap().parse().expect("id");

    // The creator auto-joined so org-scoped checks work immediately.
    let (status, members) = ctx
        .get_auth(&format!("/api/v1/organizations/{acme}/members"))
        .await;
    assert_eq!(status, StatusCode::OK, "members: {members}");
    assert_eq!(members["members"].as_array().expect("array").len(), 1);

    let (status, by_name) = ctx.get_auth("/api/v1/organizations/acme").await;
    assert_eq!(status, StatusCode::OK, "by name: {by_name}");
    assert_eq!(by_name["id"], acme.to_string());

    let (status, list) = ctx.get_auth("/api/v1/organizations").await;
    assert_eq!(status, StatusCode::OK, "list: {list}");
    let names: Vec<&str> = list["organizations"]
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert!(
        names.contains(&"acme") && names.contains(&"default"),
        "names: {names:?}"
    );

    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            "/api/v1/organizations/acme",
            json!({"description": "updated tools", "display_name": "Acme LLC"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "patch: {patched}");
    assert_eq!(patched["description"], "updated tools");
    assert_eq!(patched["display_name"], "Acme LLC");

    let (status, dup) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "acme"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate: {dup}");

    let (status, bad) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "Bad Name"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad name: {bad}");
    assert_eq!(bad["validations"][0]["field"], "name");

    // Default organization and member-bearing organizations refuse delete.
    let (status, default_delete) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/organizations/{default}"),
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "default delete: {default_delete}"
    );
    let (status, member_delete) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/organizations/{acme}"),
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "member delete: {member_delete}"
    );

    sqlx::query("DELETE FROM organization_members WHERE organization_id = $1")
        .bind(acme)
        .execute(&ctx.pool)
        .await
        .expect("clear members");
    let (status, deleted) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/organizations/{acme}"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delete: {deleted}");
    let (status, gone) = ctx.get_auth("/api/v1/organizations/acme").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "after delete: {gone}");

    ctx.close().await;
}

/// OG-02: membership add/list/remove and in-org role assignment.
#[tokio::test]
async fn og_02_members_and_roles() {
    let Some(ctx) = Ctx::start("og02").await else {
        return;
    };
    let org = fixed_id(2010);
    seed_org(&ctx.pool, org, "og02-org").await;
    let bob = ctx.member("bob", "bob@example.com").await;

    let dev_role = fixed_id(2011);
    seed_role(
        &ctx.pool,
        dev_role,
        Some(org),
        "dev",
        &[("org_member", "workspace", "create")],
    )
    .await;

    let (status, catalog) = ctx
        .get_auth(&format!("/api/v1/organizations/{org}/members/roles"))
        .await;
    assert_eq!(status, StatusCode::OK, "catalog: {catalog}");
    assert_eq!(catalog["roles"].as_array().expect("array").len(), 1);
    assert_eq!(catalog["roles"][0]["name"], "dev");

    let (status, added) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/members"),
            json!({"user_id": bob.id, "roles": ["dev"]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "add: {added}");
    assert_eq!(added["user"]["username"], "bob");

    let (status, dup) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/members"),
            json!({"user_id": bob.id}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate: {dup}");

    let (status, unknown) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/members"),
            json!({"user_id": fixed_id(9999)}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown user: {unknown}");

    let (status, members) = ctx
        .get_auth(&format!("/api/v1/organizations/{org}/members"))
        .await;
    assert_eq!(status, StatusCode::OK, "members: {members}");
    let bob_row = members["members"]
        .as_array()
        .expect("array")
        .iter()
        .find(|entry| entry["user"]["id"] == bob.id.to_string())
        .cloned()
        .expect("bob listed");
    assert_eq!(bob_row["roles"], json!(["dev"]));
    assert!(bob_row["joined_at"].is_string());

    // Replace the in-org role set.
    let qa_role = fixed_id(2012);
    seed_role(
        &ctx.pool,
        qa_role,
        Some(org),
        "qa",
        &[("org", "audit_log", "read")],
    )
    .await;
    let (status, replaced) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/organizations/{org}/members/{}/roles", bob.id),
            json!({"roles": ["qa"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "replace: {replaced}");
    assert_eq!(replaced["roles"], json!(["qa"]));
    let (status, members) = ctx
        .get_auth(&format!("/api/v1/organizations/{org}/members"))
        .await;
    assert_eq!(status, StatusCode::OK, "members: {members}");
    let bob_row = members["members"]
        .as_array()
        .expect("array")
        .iter()
        .find(|entry| entry["user"]["id"] == bob.id.to_string())
        .expect("bob listed");
    assert_eq!(bob_row["roles"], json!(["qa"]));

    let (status, unknown_role) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/organizations/{org}/members/{}/roles", bob.id),
            json!({"roles": ["nope"]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown role: {unknown_role}"
    );

    // Removing the member also drops the in-org assignments.
    let (status, removed) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/organizations/{org}/members/{}", bob.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "remove: {removed}");
    let assignments =
        sqlx::query("SELECT count(*) AS total FROM role_assignments WHERE user_id = $1")
            .bind(bob.id)
            .fetch_one(&ctx.pool)
            .await
            .expect("assignments");
    let total: i64 = assignments.get("total");
    assert_eq!(total, 0, "in-org assignments cascaded");

    let (status, again) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/organizations/{org}/members/{}", bob.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "second remove: {again}");

    ctx.close().await;
}

/// OG-03: group CRUD, listing (org and global), member replacement, and
/// cascade on delete.
#[tokio::test]
async fn og_03_group_lifecycle() {
    let Some(ctx) = Ctx::start("og03").await else {
        return;
    };
    let org = fixed_id(2020);
    seed_org(&ctx.pool, org, "og03-org").await;
    let bob = ctx.member("bob", "bob@example.com").await;
    let carol = ctx.member("carol", "carol@example.com").await;

    let (status, created) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "team", "display_name": "Team", "quota_allowance_ms": 1000}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    let group: Uuid = created["id"].as_str().unwrap().parse().expect("id");
    assert_eq!(created["members_count"], 0);
    assert_eq!(created["source"], "user");

    let (status, dup) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "TEAM"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate: {dup}");

    let (status, bad_quota) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "neg", "quota_allowance_ms": -5}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "bad quota: {bad_quota}");

    let (status, org_groups) = ctx
        .get_auth(&format!("/api/v1/organizations/{org}/groups"))
        .await;
    assert_eq!(status, StatusCode::OK, "org groups: {org_groups}");
    assert_eq!(org_groups["groups"].as_array().expect("array").len(), 1);

    let (status, all) = ctx.get_auth("/api/v1/groups").await;
    assert_eq!(status, StatusCode::OK, "global list: {all}");
    assert_eq!(
        all["groups"].as_array().expect("array")[0]["id"],
        group.to_string()
    );

    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"display_name": "Team Renamed", "quota_allowance_ms": 3_600_000}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "patch: {patched}");
    assert_eq!(patched["display_name"], "Team Renamed");
    assert_eq!(patched["quota_allowance_ms"], 3_600_000);

    // Membership replacement, both directions.
    let (status, with_two) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id, carol.id]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "two members: {with_two}");
    assert_eq!(with_two["users"].as_array().expect("array").len(), 2);
    assert_eq!(group_member_count(&ctx.pool, group).await, 2);

    let (status, one_left) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "one member: {one_left}");
    assert_eq!(one_left["users"].as_array().expect("array").len(), 1);
    assert_eq!(one_left["users"][0]["username"], "bob");

    let audit_adds = sqlx::query(
        "SELECT additional_values FROM audit_logs WHERE resource_type = 'group' \
         AND resource_id = $1 ORDER BY created_at",
    )
    .bind(group.to_string())
    .fetch_all(&ctx.pool)
    .await
    .expect("group audits");
    let audit_text: String = audit_adds
        .iter()
        .map(|row| {
            let additional: Value = row.get("additional_values");
            additional.to_string()
        })
        .collect();
    assert!(audit_text.contains("added"), "member audit: {audit_text}");
    assert!(audit_text.contains("removed"), "member audit: {audit_text}");
    assert!(
        audit_text.contains("quota_allowance_ms"),
        "quota audit: {audit_text}"
    );

    let (status, unknown_member) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [fixed_id(9999)]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown member: {unknown_member}"
    );
    assert_eq!(unknown_member["validations"][0]["field"], "users");

    // Rename conflict against a sibling group, then delete cascade.
    let (status, second) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "ops"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "second group: {second}");
    let (status, conflict) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"name": "ops"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "rename conflict: {conflict}");

    let (status, deleted) = ctx
        .send_auth(
            Method::DELETE,
            &format!("/api/v1/groups/{group}"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delete: {deleted}");
    let (status, gone) = ctx.get_auth(&format!("/api/v1/groups/{group}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "after delete: {gone}");
    assert_eq!(group_member_count(&ctx.pool, group).await, 0);

    ctx.close().await;
}

/// OG-04: a `Role::Member` sees only organizations its grants cover, and
/// every mutation stays denied without the matching grant.
#[tokio::test]
async fn og_04_member_visibility() {
    let Some(ctx) = Ctx::start("og04").await else {
        return;
    };
    let org_a = fixed_id(2030);
    let org_b = fixed_id(2031);
    seed_org(&ctx.pool, org_a, "og04-a").await;
    seed_org(&ctx.pool, org_b, "og04-b").await;
    let bob = ctx.member("bob", "bob@example.com").await;

    let (status, list) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations",
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "member list: {list}");
    assert_eq!(list["organizations"].as_array().expect("array").len(), 0);

    let (status, created) = ctx
        .req(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "sneaky"}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "member create: {created}");

    let (status, added) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/organizations/{org_a}/members"),
            json!({"user_id": bob.id}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "self-add: {added}");

    // Grant org A read + group read only.
    let role = fixed_id(2032);
    seed_role(
        &ctx.pool,
        role,
        Some(org_a),
        "viewer-a",
        &[("org", "organization", "read"), ("org", "group", "read")],
    )
    .await;
    seed_membership(&ctx.pool, org_a, bob.id).await;
    assign_role(&ctx.pool, role, bob.id, org_a).await;

    let (status, list) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations",
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "granted list: {list}");
    assert_eq!(list["organizations"].as_array().expect("array").len(), 1);
    assert_eq!(list["organizations"][0]["name"], "og04-a");

    let (status, a) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_a}"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "read A: {a}");
    let (status, b) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_b}"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read B: {b}");

    let (status, groups) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_a}/groups"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "group read: {groups}");
    let (status, create_group) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/organizations/{org_a}/groups"),
            json!({"name": "nope"}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "group create: {create_group}"
    );
    let (status, patch) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org_a}"),
            json!({"description": "hijack"}),
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "org patch: {patch}");

    ctx.close().await;
}

/// OG-05: the bootstrap first-user primitive. Empty deployment creates
/// user + default org + owner role/wildcard grant + trail + audit; a
/// second call refuses.
#[tokio::test]
async fn og_05_bootstrap_first_user() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("postgres container error")
    else {
        return;
    };
    let fresh = pg.fresh_db("og05").await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");

    let recorder = libredev_server::audit::AuditRecorder::new(std::sync::Arc::new(
        libredev_server::audit::SqlAuditStore::new(pool.clone()),
    ));
    let first = users::bootstrap::create_first_user(
        &pool,
        &recorder,
        users::bootstrap::FirstUserParams {
            username: "root",
            email: "root@example.com",
            hashed_password: "$argon2id$seeded",
            name: None,
        },
    )
    .await
    .expect("bootstrap");

    let row = sqlx::query("SELECT status::text AS status, name, email FROM users WHERE id = $1")
        .bind(first.user_id)
        .fetch_one(&pool)
        .await
        .expect("user row");
    let status: String = row.get("status");
    let name: String = row.get("name");
    assert_eq!(status, "active", "bootstrap user is active");
    assert_eq!(name, "root", "name defaults to username");

    let org_row = sqlx::query(
        "SELECT name FROM organizations WHERE id = $1 AND is_default AND deleted_at IS NULL",
    )
    .bind(first.organization_id)
    .fetch_one(&pool)
    .await
    .expect("default org");
    let org_name: String = org_row.get("name");
    assert_eq!(org_name, "default");

    let grant_row = sqlx::query(
        "SELECT level, effect, resource_type, action FROM role_grants WHERE role_id = $1",
    )
    .bind(first.role_id)
    .fetch_one(&pool)
    .await
    .expect("wildcard grant");
    let level: String = grant_row.get("level");
    let resource_type: String = grant_row.get("resource_type");
    let action: String = grant_row.get("action");
    assert_eq!(
        (level.as_str(), resource_type.as_str(), action.as_str()),
        ("site", "*", "*")
    );

    let assignment = sqlx::query(
        "SELECT organization_id FROM role_assignments WHERE user_id = $1 AND role_id = $2",
    )
    .bind(first.user_id)
    .bind(first.role_id)
    .fetch_one(&pool)
    .await
    .expect("owner assignment");
    let scope: Uuid = assignment.get("organization_id");
    assert_eq!(scope, Uuid::nil(), "site sentinel organization");

    let trail = sqlx::query(
        "SELECT new_status::text AS status FROM user_status_changes WHERE user_id = $1",
    )
    .bind(first.user_id)
    .fetch_one(&pool)
    .await
    .expect("status trail");
    let trail_status: String = trail.get("status");
    assert_eq!(trail_status, "active");

    let audit_row = sqlx::query(
        "SELECT action FROM audit_logs WHERE resource_type = 'user' AND resource_id = $1",
    )
    .bind(first.user_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("bootstrap audit");
    let action: String = audit_row.get("action");
    assert_eq!(action, "create");

    // A second call refuses: first-user creation is once per deployment.
    let second = users::bootstrap::create_first_user(
        &pool,
        &recorder,
        users::bootstrap::FirstUserParams {
            username: "root2",
            email: "root2@example.com",
            hashed_password: "$argon2id$seeded",
            name: None,
        },
    )
    .await;
    assert!(
        matches!(second, Err(users::bootstrap::BootstrapError::NotEmpty)),
        "second bootstrap must refuse"
    );

    // Idempotent pieces: with the user gone but org/role in place, a fresh
    // bootstrap reuses them instead of duplicating.
    for table in [
        "user_status_changes",
        "role_assignments",
        "organization_members",
    ] {
        let sql = format!("DELETE FROM {table} WHERE user_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(first.user_id)
            .execute(&pool)
            .await
            .unwrap_or_else(|_| panic!("clear {table}"));
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(first.user_id)
        .execute(&pool)
        .await
        .expect("clear user");
    let again = users::bootstrap::create_first_user(
        &pool,
        &recorder,
        users::bootstrap::FirstUserParams {
            username: "root3",
            email: "root3@example.com",
            hashed_password: "$argon2id$seeded",
            name: None,
        },
    )
    .await
    .expect("reuse bootstrap");
    assert_eq!(again.organization_id, first.organization_id);
    assert_eq!(again.role_id, first.role_id);
    let org_count: i64 = {
        let row = sqlx::query("SELECT count(*) AS total FROM organizations")
            .fetch_one(&pool)
            .await
            .expect("org count");
        row.get("total")
    };
    assert_eq!(org_count, 1, "default org not duplicated");

    pool.close().await;
}
