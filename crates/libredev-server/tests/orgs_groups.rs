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
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind};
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

        // `with_auth` keeps middleware and handlers on ONE AuthService
        // (same pattern as tests/users_api.rs): status transitions reach
        // the fixture store the sessions actually live in.
        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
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

    /// Mint a PAT carrying exactly `scopes` (no resource allow-list) for
    /// the deployment owner and return its bearer string.
    async fn owner_pat(&self, scopes: &[&str]) -> String {
        let (id, secret, token) = libredev_server::authn::tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: self.owner_id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: format!("og-pat-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("create PAT");
        token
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

/// OG-03: group CRUD, listing (org and global), org-boundary member
/// replacement (outsiders refused, legacy cross-org rows hidden then
/// removable by omission), and cascade on delete.
#[tokio::test]
async fn og_03_group_lifecycle() {
    let Some(ctx) = Ctx::start("og03").await else {
        return;
    };
    let org = fixed_id(2020);
    seed_org(&ctx.pool, org, "og03-org").await;
    let bob = ctx.member("bob", "bob@example.com").await;
    let carol = ctx.member("carol", "carol@example.com").await;
    // Group membership is an organization-boundary surface: the whole-set
    // PUT refuses ids without a live `organization_members` row in the
    // group's organization, so the replacement fixture joins that org.
    seed_membership(&ctx.pool, org, bob.id).await;
    seed_membership(&ctx.pool, org, carol.id).await;

    let (status, created) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "team", "display_name": "Team", "quota_allowance_credits": 2, "quota_allowance_ms": 1000}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    let group: Uuid = created["id"].as_str().unwrap().parse().expect("id");
    assert_eq!(created["members_count"], 0);
    assert_eq!(created["source"], "user");
    assert_eq!(created["quota_allowance_credits"], 2);
    assert_eq!(created["quota_allowance_ms"], 1000);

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
            json!({"name": "neg", "quota_allowance_credits": -5}),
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
            json!({"display_name": "Team Renamed", "quota_allowance_credits": 3, "quota_allowance_ms": 3_600_000}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "patch: {patched}");
    assert_eq!(patched["display_name"], "Team Renamed");
    assert_eq!(patched["quota_allowance_credits"], 3);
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
        audit_text.contains("quota_allowance_credits") && audit_text.contains("quota_allowance_ms"),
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

    // Tenant boundary (direct API, bypassing the settings UI's client
    // check): a live user with no membership row in `org` cannot enter the
    // group, even for the deployment owner. A mixed valid/invalid set is
    // refused as a whole with the `users` validation, leaving membership
    // exactly as it was (bob only, from the replacement above).
    let mallory = ctx.member("mallory", "mallory@example.com").await; // in no org
    let (status, outsider) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id, mallory.id]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "outsider member: {outsider}"
    );
    assert_eq!(outsider["validations"][0]["field"], "users");
    assert_eq!(
        group_member_count(&ctx.pool, group).await,
        1,
        "refusal left bob only"
    );

    // A member of a DIFFERENT organization is an outsider here too, with
    // the same refusal.
    let foreign = fixed_id(2022);
    seed_org(&ctx.pool, foreign, "og03-foreign").await;
    let erin = ctx.member("erin", "erin@example.com").await;
    seed_membership(&ctx.pool, foreign, erin.id).await;
    let (status, cross_org) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id, erin.id]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "cross-org: {cross_org}");
    assert_eq!(cross_org["validations"][0]["field"], "users");
    assert_eq!(
        group_member_count(&ctx.pool, group).await,
        1,
        "cross-org refusal left bob only"
    );

    // Duplicate ids stay refused under the whole-set live-count contract.
    let (status, dup_members) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id, bob.id]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "duplicate ids: {dup_members}"
    );
    assert_eq!(dup_members["validations"][0]["field"], "users");
    assert_eq!(group_member_count(&ctx.pool, group).await, 1);

    // Legacy cross-organization rows (written before the boundary) neither
    // disclose profiles nor lock the group: the member read hides them, and
    // because the replacement validates the FINAL set, an authorized
    // caller cleans them up by omitting them.
    sqlx::query("INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)")
        .bind(group)
        .bind(mallory.id)
        .execute(&ctx.pool)
        .await
        .expect("seed legacy outsider row");
    let (status, listed) = ctx
        .get_auth(&format!("/api/v1/groups/{group}/members"))
        .await;
    assert_eq!(status, StatusCode::OK, "legacy listing: {listed}");
    let listed_ids: Vec<String> = listed["users"]
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry["id"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(
        listed_ids,
        [bob.id.to_string()],
        "legacy outsider is hidden, never disclosed"
    );
    // Re-adding the outsider is refused even though the row already exists…
    let (status, keep_outsider) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id, mallory.id]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "keep legacy outsider: {keep_outsider}"
    );
    // …while an omission-style replacement removes it honestly and atomically.
    let (status, cleaned) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/groups/{group}/members"),
            json!({"users": [bob.id]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "legacy cleanup: {cleaned}");
    assert_eq!(cleaned["users"].as_array().expect("array").len(), 1);
    assert_eq!(
        group_member_count(&ctx.pool, group).await,
        1,
        "legacy outsider row removed"
    );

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

/// OG-03b: credit allowances distinguish omitted, explicit NULL, and zero,
/// while legacy millisecond allowances remain independent.
#[tokio::test]
async fn og_03_group_credit_allowance_patch_semantics() {
    let Some(ctx) = Ctx::start("og03-credit-patch").await else {
        return;
    };
    let org = fixed_id(2021);
    seed_org(&ctx.pool, org, "og03-credit-patch-org").await;

    let (status, omitted) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "omitted", "quota_allowance_ms": 3_600_000}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "omitted create: {omitted}");
    let group: Uuid = omitted["id"].as_str().unwrap().parse().expect("group id");
    assert_eq!(omitted["quota_allowance_credits"], Value::Null);
    assert_eq!(omitted["quota_allowance_ms"], json!(3_600_000));

    let (status, explicit_null) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "explicit-null", "quota_allowance_credits": null, "quota_allowance_ms": 7_200_000}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "null create: {explicit_null}");
    assert_eq!(explicit_null["quota_allowance_credits"], Value::Null);
    assert_eq!(explicit_null["quota_allowance_ms"], json!(7_200_000));

    let (status, zero) = ctx
        .send_auth(
            Method::POST,
            &format!("/api/v1/organizations/{org}/groups"),
            json!({"name": "zero", "quota_allowance_credits": 0}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "zero create: {zero}");
    assert_eq!(zero["quota_allowance_credits"], json!(0));
    assert_eq!(zero["quota_allowance_ms"], json!(0));

    // Omitting both quota fields preserves the stored values.
    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"display_name": "Renamed"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "omitted patch: {patched}");
    assert_eq!(patched["display_name"], json!("Renamed"));
    assert_eq!(patched["quota_allowance_credits"], Value::Null);
    assert_eq!(patched["quota_allowance_ms"], json!(3_600_000));

    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"quota_allowance_credits": 4}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "positive patch: {patched}");
    assert_eq!(patched["quota_allowance_credits"], json!(4));
    assert_eq!(patched["quota_allowance_ms"], json!(3_600_000));

    // A legacy-only patch does not clear or reinterpret the credit value.
    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"quota_allowance_ms": 7_200_000}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "legacy patch: {patched}");
    assert_eq!(patched["quota_allowance_credits"], json!(4));
    assert_eq!(patched["quota_allowance_ms"], json!(7_200_000));

    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"quota_allowance_credits": 0}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "zero patch: {patched}");
    assert_eq!(patched["quota_allowance_credits"], json!(0));
    assert_eq!(patched["quota_allowance_ms"], json!(7_200_000));

    // Omission after zero preserves zero; explicit null then clears it.
    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"display_name": "Zero renamed"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "zero omission patch: {patched}");
    assert_eq!(patched["quota_allowance_credits"], json!(0));

    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/groups/{group}"),
            json!({"quota_allowance_credits": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "null patch: {patched}");
    assert_eq!(patched["quota_allowance_credits"], Value::Null);
    assert_eq!(patched["quota_allowance_ms"], json!(7_200_000));

    let (status, list) = ctx
        .get_auth(&format!("/api/v1/organizations/{org}/groups"))
        .await;
    assert_eq!(status, StatusCode::OK, "group list: {list}");
    let rows = list["groups"].as_array().expect("groups array");
    let stored = rows
        .iter()
        .find(|row| row["name"] == "omitted")
        .expect("patched group in list");
    assert_eq!(stored["quota_allowance_credits"], Value::Null);
    assert_eq!(stored["quota_allowance_ms"], json!(7_200_000));
    let zero_row = rows
        .iter()
        .find(|row| row["name"] == "zero")
        .expect("zero group in list");
    assert_eq!(zero_row["quota_allowance_credits"], json!(0));

    let stored_values: (Option<i64>, i64) = sqlx::query_as(
        "SELECT quota_allowance_credits, quota_allowance_ms FROM groups WHERE id = $1",
    )
    .bind(group)
    .fetch_one(&ctx.pool)
    .await
    .expect("stored group quota");
    assert_eq!(stored_values, (None, 7_200_000));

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

// ---------------------------------------------------------------------
// OG-06: centralized PAT scope intersection on the organization surface
// (shared-core scope audit). Owner roles must not leak through narrow
// credentials: the coarse `organization:manage` gate plus scope
// intersection refuse every organization mutation for read-only, generic,
// and empty owner PATs, while the catalog name and the unrestricted
// credential administer normally.
// ---------------------------------------------------------------------

#[tokio::test]
async fn og_06_org_administration_intersects_owner_pat_scopes() {
    let Some(ctx) = Ctx::start("og06").await else {
        return;
    };

    // A session-created org gives the surface a live row to address.
    let (status, created) = ctx
        .send_auth(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "gated", "display_name": "Gated"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");

    // Read-only owner PAT: reads everywhere, mutates nowhere. The coarse
    // gate refuses create/update/delete before roles are consulted — and
    // role authority alone (the site wildcard) would have allowed them.
    let read_only = ctx.owner_pat(&["read"]).await;
    let read_only = read_only.as_str();
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "pat-org"}),
            Some(read_only),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only PAT cannot create");
    let (status, _) = ctx
        .req(
            Method::PATCH,
            "/api/v1/organizations/gated",
            json!({"description": "escalated"}),
            Some(read_only),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only PAT cannot update");
    let (status, _) = ctx
        .req(
            Method::DELETE,
            "/api/v1/organizations/gated",
            Value::Null,
            Some(read_only),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only PAT cannot delete");
    let (status, listed) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations",
            Value::Null,
            Some(read_only),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "read-only PAT reads: {listed}");
    let names: Vec<&str> = listed["organizations"]
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert!(names.contains(&"gated"), "names: {names:?}");

    // A generic `update` PAT is not an organization administrator either:
    // the coarse gate demands the catalog name, not any write-ish scope.
    let generic_update = ctx.owner_pat(&["update"]).await;
    let generic_update = generic_update.as_str();
    let denials: [(Method, &str, Value); 3] = [
        (
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "esc"}),
        ),
        (
            Method::PATCH,
            "/api/v1/organizations/gated",
            json!({"description": "esc"}),
        ),
        (Method::DELETE, "/api/v1/organizations/gated", Value::Null),
    ];
    for (method, uri, body) in denials {
        let label = format!("{method} {uri}");
        let (status, _) = ctx.req(method, uri, body, Some(generic_update)).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "generic update PAT refused on {label}"
        );
    }

    // Empty scopes fail closed too.
    let empty = ctx.owner_pat(&[]).await;
    let empty = empty.as_str();
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "empty-org"}),
            Some(empty),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty PAT cannot create");

    // The catalog name on an owner PAT administers end to end: the coarse
    // gate passes and the owner's site-wildcard role authority (the
    // `organization:manage` scope pair covers every org verb) allows.
    let admin = ctx.owner_pat(&["organization:manage"]).await;
    let admin = admin.as_str();
    let (status, minted) = ctx
        .req(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "pat-minted"}),
            Some(admin),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "scoped admin PAT creates: {minted}"
    );
    let (status, patched) = ctx
        .req(
            Method::PATCH,
            "/api/v1/organizations/pat-minted",
            json!({"description": "by pat"}),
            Some(admin),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "scoped admin PAT updates: {patched}"
    );
    let pat_minted: Uuid = minted["id"].as_str().expect("id").parse().expect("uuid");
    // Delete carries a business precondition (member-bearing orgs refuse
    // with 409); clear the auto-joined creator row the same way `og_01`
    // does so the response exercises authorization, not the precondition.
    sqlx::query("DELETE FROM organization_members WHERE organization_id = $1")
        .bind(pat_minted)
        .execute(&ctx.pool)
        .await
        .expect("clear memberships");
    let (status, _) = ctx
        .req(
            Method::DELETE,
            "/api/v1/organizations/pat-minted",
            Value::Null,
            Some(admin),
        )
        .await;
    assert!(
        status == StatusCode::NO_CONTENT || status == StatusCode::OK,
        "scoped admin PAT deletes, got {status}"
    );

    // The unrestricted owner credential (session, `libredev:all`) still
    // administers byte-for-byte as before the intersection — and so does a
    // full-scope owner PAT (`libredev:all`, no allow-list: no derived
    // scope, roles alone decide).
    let full_pat = ctx.owner_pat(&["libredev:all"]).await;
    let full_pat = full_pat.as_str();
    let (status, minted) = ctx
        .req(
            Method::POST,
            "/api/v1/organizations",
            json!({"name": "full-scope"}),
            Some(full_pat),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "full-scope owner PAT creates: {minted}"
    );
    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            "/api/v1/organizations/gated",
            json!({"description": "session still works"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "owner session updates: {patched}");

    ctx.close().await;
}

// ---------------------------------------------------------------------
// OG-07: `PATCH /organizations/{organization}` owns `default_member_roles`.
// Before this lane the column was pre-seedable/readable but inert: the
// strict PATCH body rejected the field as unknown and the resolver never
// read it. Now it validates grammar, case-insensitive duplicates, and
// existence inside the organization, persists transactionally with its
// audit row, and stays behind the same coarse PAT scope gate as every
// other organization mutation.
// ---------------------------------------------------------------------

#[tokio::test]
async fn og_07_org_patch_updates_default_member_roles() {
    let Some(ctx) = Ctx::start("og07").await else {
        return;
    };
    let org = fixed_id(2040);
    seed_org_with_defaults(&ctx.pool, org, "og07-org", &["member"]).await;
    let member_role = fixed_id(2041);
    let admin_role = fixed_id(2042);
    seed_role(
        &ctx.pool,
        member_role,
        Some(org),
        "member",
        &[("org", "organization", "read")],
    )
    .await;
    seed_role(
        &ctx.pool,
        admin_role,
        Some(org),
        "organization-admin",
        &[("org", "organization", "read")],
    )
    .await;

    // The pre-seeded value reads back (the readable half of the old state).
    let (status, row) = ctx.get_auth(&format!("/api/v1/organizations/{org}")).await;
    assert_eq!(status, StatusCode::OK, "read: {row}");
    assert_eq!(row["default_member_roles"], json!(["member"]));

    // Replace the set; names normalize case-insensitively.
    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": [" Member ", "Organization-Admin"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "patch: {patched}");
    assert_eq!(
        patched["default_member_roles"],
        json!(["member", "organization-admin"])
    );
    let stored = stored_default_roles(&ctx.pool, org).await;
    assert_eq!(
        stored,
        vec!["member".to_owned(), "organization-admin".to_owned()]
    );

    // The audit trail carries the exact old→new transition.
    let audit_rows = sqlx::query(
        "SELECT additional_values FROM audit_logs WHERE resource_type = 'organization' \
         AND resource_id = $1 ORDER BY created_at",
    )
    .bind(org.to_string())
    .fetch_all(&ctx.pool)
    .await
    .expect("org audits");
    let audit_text: String = audit_rows
        .iter()
        .map(|row| {
            let additional: Option<Value> = row.get("additional_values");
            additional.unwrap_or(Value::Null).to_string()
        })
        .collect();
    assert!(
        audit_text.contains(r#""old":["member"]"#)
            && audit_text.contains(r#""new":["member","organization-admin"]"#),
        "defaults audit: {audit_text}"
    );

    // Omitting the field preserves the stored set.
    let (status, kept) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"description": "defaults untouched"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "omission patch: {kept}");
    assert_eq!(
        kept["default_member_roles"],
        json!(["member", "organization-admin"])
    );

    // Duplicates are refused, case-insensitively, naming the field.
    let (status, dup) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": ["member", " Member"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "duplicate: {dup}");
    assert_eq!(dup["validations"][0]["field"], "default_member_roles");

    // Unknown names refuse the write; the stored set is unchanged (the
    // validation runs before the transaction opens).
    let (status, unknown) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": ["ghost-role"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown role: {unknown}");
    assert_eq!(unknown["validations"][0]["field"], "default_member_roles");
    assert_eq!(stored_default_roles(&ctx.pool, org).await, stored);

    // A site-scope role of the same name never qualifies: defaults are an
    // organization-scoped knob.
    let site_role = fixed_id(2043);
    seed_role(
        &ctx.pool,
        site_role,
        None,
        "site-default",
        &[("site", "organization", "read")],
    )
    .await;
    let (status, cross) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": ["site-default"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "site-scope name: {cross}");
    assert_eq!(cross["validations"][0]["field"], "default_member_roles");

    // Grammar: empties, embedded whitespace.
    for bad in [json!([""]), json!(["two words"]), json!(["  "])] {
        let (status, body) = ctx
            .send_auth(
                Method::PATCH,
                &format!("/api/v1/organizations/{org}"),
                json!({"default_member_roles": bad}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "bad name {bad}: {body}");
        assert_eq!(body["validations"][0]["field"], "default_member_roles");
    }

    // Explicit `[]` clears the set.
    let (status, cleared) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": []}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "clear: {cleared}");
    assert_eq!(cleared["default_member_roles"], json!([]));
    assert!(stored_default_roles(&ctx.pool, org).await.is_empty());

    // Strict PAT gating is unchanged for the new field: read-only, generic,
    // and empty owner PATs all refuse; the catalog name administers.
    let read_only = ctx.owner_pat(&["read"]).await;
    let read_only = read_only.as_str();
    let (status, _) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": ["member"]}),
            Some(read_only),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read-only PAT cannot set defaults"
    );
    let generic = ctx.owner_pat(&["update"]).await;
    let generic = generic.as_str();
    let (status, _) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": ["member"]}),
            Some(generic),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "generic update PAT refused");
    let empty = ctx.owner_pat(&[]).await;
    let empty = empty.as_str();
    let (status, _) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": []}),
            Some(empty),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty PAT refused");
    let admin = ctx.owner_pat(&["organization:manage"]).await;
    let admin = admin.as_str();
    let (status, patched) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org}"),
            json!({"default_member_roles": ["member"]}),
            Some(admin),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "organization:manage PAT sets defaults: {patched}"
    );
    assert_eq!(patched["default_member_roles"], json!(["member"]));

    ctx.close().await;
}

async fn seed_org_with_defaults(pool: &PgPool, id: Uuid, name: &str, defaults: &[&str]) {
    let defaults: Vec<String> = defaults.iter().map(|name| (*name).to_owned()).collect();
    sqlx::query(
        "INSERT INTO organizations (id, name, display_name, default_member_roles) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(name)
    .bind(format!("Org {name}"))
    .bind(defaults)
    .execute(pool)
    .await
    .expect("seed organization with defaults");
}

async fn stored_default_roles(pool: &PgPool, organization_id: Uuid) -> Vec<String> {
    sqlx::query("SELECT default_member_roles FROM organizations WHERE id = $1")
        .bind(organization_id)
        .fetch_one(pool)
        .await
        .expect("stored defaults")
        .get("default_member_roles")
}

// ---------------------------------------------------------------------
// OG-08: the resolver folds `default_member_roles` into every member's
// grant set. Pre-seeded defaults used to be inert (the column existed, the
// API echoed it, nothing acted on it); now they apply at resolve time on
// top of explicit assignments, with deny precedence, organization scoping,
// membership gating, credential revocation on suspension, and unchanged
// cross-organization isolation.
// ---------------------------------------------------------------------

#[tokio::test]
async fn og_08_default_member_roles_apply_at_authorization_resolve() {
    let Some(ctx) = Ctx::start("og08").await else {
        return;
    };
    let org_a = fixed_id(2050);
    let org_b = fixed_id(2051);
    // A pre-seeds the `member` default; B ships the same-named role but no
    // defaults — the knob is the only difference between the organizations.
    seed_org_with_defaults(&ctx.pool, org_a, "og08-a", &["member"]).await;
    seed_org(&ctx.pool, org_b, "og08-b").await;
    for (role_id, organization) in [(fixed_id(2052), org_a), (fixed_id(2053), org_b)] {
        seed_role(
            &ctx.pool,
            role_id,
            Some(organization),
            "member",
            &[
                ("org", "organization", "read"),
                ("org", "workspace", "read"),
            ],
        )
        .await;
    }

    let bob = ctx.member("bob", "bob@example.com").await; // member of A only
    let carol = ctx.member("carol", "carol@example.com").await; // member of B only
    let dave = ctx.member("dave", "dave@example.com").await; // org-admin in B
    seed_membership(&ctx.pool, org_a, bob.id).await;
    seed_membership(&ctx.pool, org_b, carol.id).await;
    seed_membership(&ctx.pool, org_b, dave.id).await;
    let admin_b = fixed_id(2054);
    seed_role(
        &ctx.pool,
        admin_b,
        Some(org_b),
        "org-admin-b",
        &[("org", "*", "*")],
    )
    .await;
    assign_role(&ctx.pool, admin_b, dave.id, org_b).await;

    // "Previously inert" evidence: the pre-seeded default materialized no
    // assignment rows — everything below must come out of resolution.
    let assignments: i64 = {
        let row = sqlx::query("SELECT count(*) AS total FROM role_assignments WHERE user_id = $1")
            .bind(bob.id)
            .fetch_one(&ctx.pool)
            .await
            .expect("assignment count");
        row.get("total")
    };
    assert_eq!(assignments, 0, "defaults must not fabricate assignments");

    // HTTP surface: bob reads organization A through the default role...
    let (status, read_a) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_a}"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "default grants org read: {read_a}");
    // ...never B (not a member there), while carol — a B member facing the
    // identical role row without a default — still reads nothing.
    let (status, read_b) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_b}"),
            Value::Null,
            Some(&bob.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-org isolation: {read_b}"
    );
    let (status, carol_b) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_b}"),
            Value::Null,
            Some(&carol.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "no defaults configured in B: {carol_b}"
    );

    use libredev_server::authorization::{Action, Resource};
    let authz = libredev_server::authorization::resolve::Authz::new(ctx.pool.clone());
    let check = |user: Uuid, action: Action, resource: Resource| {
        let authz = authz.clone();
        async move {
            authz
                .check_user(user, false, action, &resource)
                .await
                .expect("resolve")
        }
    };
    let in_a = |kind: &str| Resource::new(kind).in_org(org_a);
    let in_b = |kind: &str| Resource::new(kind).in_org(org_b);

    // Explicit assignments and defaults combine: bob keeps the default's
    // organization read and gains the explicitly assigned qa role's audit
    // read; neither vote crosses into B.
    let qa = fixed_id(2055);
    seed_role(
        &ctx.pool,
        qa,
        Some(org_a),
        "qa",
        &[("org", "audit_log", "read")],
    )
    .await;
    assign_role(&ctx.pool, qa, bob.id, org_a).await;
    assert!(
        check(bob.id, Action::Read, in_a("organization"))
            .await
            .is_allow(),
        "default grant"
    );
    assert!(
        check(bob.id, Action::Read, in_a("audit_log"))
            .await
            .is_allow(),
        "explicit grant"
    );
    assert!(
        check(bob.id, Action::Read, in_b("organization"))
            .await
            .is_deny(),
        "org scope"
    );
    assert!(
        check(bob.id, Action::Read, in_b("audit_log"))
            .await
            .is_deny(),
        "org scope"
    );

    // Deny precedence: a defaulted role may carry an org-level Deny and it
    // outranks the same-level Allows from the explicit combination — and
    // the flip happens through the cached resolver without a manual
    // invalidation, proving the PATCH handler treats the cache bump as part
    // of the mutation.
    let creator = fixed_id(2056);
    seed_role(
        &ctx.pool,
        creator,
        Some(org_a),
        "creator",
        &[("org", "workspace", "create")],
    )
    .await;
    assign_role(&ctx.pool, creator, bob.id, org_a).await;
    assert!(
        check(bob.id, Action::Create, in_a("workspace"))
            .await
            .is_allow(),
        "pre-ban allow"
    );
    let ban = fixed_id(2057);
    seed_role_with_effect(
        &ctx.pool,
        ban,
        Some(org_a),
        "workspace-creation-ban",
        "deny",
        "workspace",
        "create",
    )
    .await;
    let (status, patched) = ctx
        .send_auth(
            Method::PATCH,
            &format!("/api/v1/organizations/{org_a}"),
            json!({"default_member_roles": ["member", "workspace-creation-ban"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "ban default: {patched}");
    let banned = check(bob.id, Action::Create, in_a("workspace")).await;
    assert!(banned.is_deny(), "defaulted deny must win at org level");
    assert_eq!(banned.reason_code(), "explicit_deny");
    // The defaulted allow half keeps working after the same PATCH.
    assert!(
        check(bob.id, Action::Read, in_a("organization"))
            .await
            .is_allow(),
        "allow side survives"
    );

    // Removing the membership revokes every default-derived grant (the
    // known-org asymmetry re-checks membership, cached or not).
    sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
        .bind(org_a)
        .bind(bob.id)
        .execute(&ctx.pool)
        .await
        .expect("drop membership");
    libredev_server::authorization::invalidate_role_cache();
    assert!(
        check(bob.id, Action::Read, in_a("organization"))
            .await
            .is_deny(),
        "membership gates defaults"
    );

    // Cross-organization escalation stays closed: B's org-admin updates B's
    // defaults for its own members (allowed) but cannot touch A's.
    let (status, foreign) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org_a}"),
            json!({"default_member_roles": ["member"]}),
            Some(&dave.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-org defaults write: {foreign}"
    );
    let (status, own) = ctx
        .req(
            Method::PATCH,
            &format!("/api/v1/organizations/{org_b}"),
            json!({"default_member_roles": ["member"]}),
            Some(&dave.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "in-org defaults write: {own}");
    assert_eq!(own["default_member_roles"], json!(["member"]));
    // The fresh default reaches B's members through the cache bump...
    assert!(
        check(carol.id, Action::Read, in_b("organization"))
            .await
            .is_allow(),
        "B defaults now apply"
    );
    // ...and never grants beyond organization: the default's grants are an
    // org read + workspace read, so member mutation still denies.
    assert!(
        check(carol.id, Action::Update, in_b("organization"))
            .await
            .is_deny(),
        "defaults stay narrow"
    );

    // Suspension revocation is untouched: a suspended member's credentials
    // are refused before the resolver ever sees them, defaulted roles
    // included.
    let (status, suspended) = ctx
        .send_auth(
            Method::PUT,
            &format!("/api/v1/users/{}/status/suspend", carol.id),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "suspend: {suspended}");
    let (status, _) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/organizations/{org_b}"),
            Value::Null,
            Some(&carol.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "suspended session refused"
    );

    ctx.close().await;
}

async fn seed_role_with_effect(
    pool: &PgPool,
    id: Uuid,
    organization_id: Option<Uuid>,
    name: &str,
    effect: &str,
    resource_type: &str,
    action: &str,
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
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
         VALUES ($1, 'org', $2, $3, $4)",
    )
    .bind(id)
    .bind(effect)
    .bind(resource_type)
    .bind(action)
    .execute(pool)
    .await
    .expect("seed deny grant");
    libredev_server::authorization::invalidate_role_cache();
}

// ---------------------------------------------------------------------
// OG-09: inventory list ceilings. `GET /organizations` and `GET /groups`
// route every row — deployment owners included — through
// `Authorizer::decision` with the credential scope attached. The owner bit
// is no longer a fast path: full-scope owner credentials regain the whole
// view through the site wildcard (regression), `read` answers the same
// projection, an org-pinned owner PAT projects exactly the organization it
// names (rows AND counts), restricted read scopes and empty PATs project
// nothing, and a site-level explicit deny outranks the owner wildcard for
// both the session and the full-scope PAT.
// ---------------------------------------------------------------------

#[tokio::test]
async fn og_09_inventory_lists_honor_owner_pat_ceilings() {
    let Some(ctx) = Ctx::start("og09").await else {
        return;
    };
    let org_a = fixed_id(2060);
    let org_b = fixed_id(2061);
    seed_org(&ctx.pool, org_a, "og09-a").await;
    seed_org(&ctx.pool, org_b, "og09-b").await;

    // One live group per organization, created through the owner session.
    for (org, name) in [(org_a, "team-a"), (org_b, "team-b")] {
        let (status, body) = ctx
            .send_auth(
                Method::POST,
                &format!("/api/v1/organizations/{org}/groups"),
                json!({"name": name}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create {name}: {body}");
    }

    let sorted = |body: &Value, list: &str| -> Vec<String> {
        let mut names: Vec<String> = body[list]
            .as_array()
            .expect("array")
            .iter()
            .map(|entry| entry["name"].as_str().expect("name").to_owned())
            .collect();
        names.sort();
        names
    };

    // Owner session baseline: both organizations, both groups.
    let (status, orgs) = ctx.get_auth("/api/v1/organizations").await;
    assert_eq!(status, StatusCode::OK, "{orgs}");
    assert_eq!(sorted(&orgs, "organizations"), ["og09-a", "og09-b"]);
    let (status, groups) = ctx.get_auth("/api/v1/groups").await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    assert_eq!(sorted(&groups, "groups"), ["team-a", "team-b"]);

    // Full-scope owner PAT: the unrestricted posture survives the funnel
    // byte-for-byte (no derived scope; roles alone decide).
    let full_pat = ctx.owner_pat(&["libredev:all"]).await;
    let full_pat = full_pat.as_str();
    let (status, orgs) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations",
            Value::Null,
            Some(&full_pat),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{orgs}");
    assert_eq!(sorted(&orgs, "organizations"), ["og09-a", "og09-b"]);
    let (status, groups) = ctx
        .req(Method::GET, "/api/v1/groups", Value::Null, Some(&full_pat))
        .await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    assert_eq!(sorted(&groups, "groups"), ["team-a", "team-b"]);

    // Broad `read` PAT (no allow-list): same full projection.
    let read_pat = ctx.owner_pat(&["read"]).await;
    let read_pat = read_pat.as_str();
    let (status, orgs) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations",
            Value::Null,
            Some(&read_pat),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{orgs}");
    assert_eq!(sorted(&orgs, "organizations"), ["og09-a", "og09-b"]);

    // Org-A-pinned owner PAT: rows and counts answer only organization A.
    let pinned = ctx.owner_pat(&["read", &format!("resource:{org_a}")]).await;
    let pinned = pinned.as_str();
    let (status, orgs) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations",
            Value::Null,
            Some(&pinned),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{orgs}");
    assert_eq!(sorted(&orgs, "organizations"), ["og09-a"]);
    let (status, groups) = ctx
        .req(Method::GET, "/api/v1/groups", Value::Null, Some(&pinned))
        .await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    assert_eq!(sorted(&groups, "groups"), ["team-a"]);

    // Restricted read scope and empty PAT: the row filter projects nothing.
    let audit_read = ctx.owner_pat(&["audit_log:read"]).await;
    let empty_pat = ctx.owner_pat(&[]).await;
    let audit_read = audit_read.as_str();
    let empty_pat = empty_pat.as_str();
    for bearer in [audit_read, empty_pat] {
        let (status, orgs) = ctx
            .req(
                Method::GET,
                "/api/v1/organizations",
                Value::Null,
                Some(bearer),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{orgs}");
        assert!(
            orgs["organizations"].as_array().expect("array").is_empty(),
            "org rows: {orgs}"
        );
        let (status, groups) = ctx
            .req(Method::GET, "/api/v1/groups", Value::Null, Some(bearer))
            .await;
        assert_eq!(status, StatusCode::OK, "{groups}");
        assert!(
            groups["groups"].as_array().expect("array").is_empty(),
            "group rows: {groups}"
        );
    }

    // Site-level explicit denies (organization read + group read) assigned
    // to the owner outrank the injected site wildcard within the level —
    // the removed owner fast path used to hide exactly this bypass.
    let deny_role = fixed_id(2062);
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name) VALUES ($1, NULL, $2, $3)",
    )
    .bind(deny_role)
    .bind("og09-site-deny")
    .bind("site deny")
    .execute(&ctx.pool)
    .await
    .expect("deny role");
    for (resource_type, action) in [("organization", "read"), ("group", "read")] {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'site', 'deny', $2, $3)",
        )
        .bind(deny_role)
        .bind(resource_type)
        .bind(action)
        .execute(&ctx.pool)
        .await
        .expect("deny grant");
    }
    // Site-scope assignments carry the nil-org sentinel.
    assign_role(&ctx.pool, deny_role, ctx.owner_id, Uuid::nil()).await;

    for token in [ctx.owner_token.as_str(), full_pat.as_str()] {
        let (status, orgs) = ctx
            .req(
                Method::GET,
                "/api/v1/organizations",
                Value::Null,
                Some(token),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{orgs}");
        assert!(
            orgs["organizations"].as_array().expect("array").is_empty(),
            "denied org rows: {orgs}"
        );
        let (status, groups) = ctx
            .req(Method::GET, "/api/v1/groups", Value::Null, Some(token))
            .await;
        assert_eq!(status, StatusCode::OK, "{groups}");
        assert!(
            groups["groups"].as_array().expect("array").is_empty(),
            "denied group rows: {groups}"
        );
    }

    // Removing the deny restores the owner view through the wildcard.
    sqlx::query("DELETE FROM role_assignments WHERE role_id = $1")
        .bind(deny_role)
        .execute(&ctx.pool)
        .await
        .expect("clear assignment");
    sqlx::query("DELETE FROM role_grants WHERE role_id = $1")
        .bind(deny_role)
        .execute(&ctx.pool)
        .await
        .expect("clear grants");
    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(deny_role)
        .execute(&ctx.pool)
        .await
        .expect("clear role");
    libredev_server::authorization::invalidate_role_cache();
    let (status, orgs) = ctx.get_auth("/api/v1/organizations").await;
    assert_eq!(status, StatusCode::OK, "{orgs}");
    assert_eq!(sorted(&orgs, "organizations"), ["og09-a", "og09-b"]);
    let (status, groups) = ctx.get_auth("/api/v1/groups").await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    assert_eq!(sorted(&groups, "groups"), ["team-a", "team-b"]);

    ctx.close().await;
}

/// OG-10: single-member reads resolve ids and names, join the full user,
/// reflect role replacement, and hide unknown/foreign memberships.
#[tokio::test]
async fn og_10_member_read_projection_and_identifier_resolution() {
    let Some(ctx) = Ctx::start("og10").await else {
        return;
    };
    let org_a = fixed_id(2070);
    let org_b = fixed_id(2071);
    seed_org(&ctx.pool, org_a, "og10-a").await;
    seed_org(&ctx.pool, org_b, "og10-b").await;
    let bob = ctx.member("bob", "bob@example.com").await;
    let carol = ctx.member("carol", "carol@example.com").await;
    seed_membership(&ctx.pool, org_a, bob.id).await;
    seed_membership(&ctx.pool, org_b, carol.id).await;

    let dev_role = fixed_id(2072);
    let qa_role = fixed_id(2073);
    seed_role(
        &ctx.pool,
        dev_role,
        Some(org_a),
        "dev",
        &[("org_member", "workspace", "create")],
    )
    .await;
    seed_role(
        &ctx.pool,
        qa_role,
        Some(org_a),
        "qa",
        &[("org", "audit_log", "read")],
    )
    .await;
    assign_role(&ctx.pool, dev_role, bob.id, org_a).await;

    // Username lookup is case-insensitive; the organization name and user id
    // forms resolve to the same row and full joined user payload.
    let (status, by_name) = ctx
        .get_auth("/api/v1/organizations/og10-a/members/BOB")
        .await;
    assert_eq!(status, StatusCode::OK, "name read: {by_name}");
    assert_eq!(by_name["user"]["id"], bob.id.to_string());
    assert_eq!(by_name["user"]["username"], "bob");
    assert_eq!(by_name["user"]["email"], "bob@example.com");
    assert_eq!(by_name["user"]["name"], "User bob");
    assert_eq!(by_name["roles"], json!(["dev"]));
    let joined_at = by_name["joined_at"].clone();

    let (status, by_id) = ctx
        .get_auth(&format!(
            "/api/v1/organizations/{org_a}/members/{}",
            bob.id
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "id read: {by_id}");
    assert_eq!(by_id["joined_at"], joined_at);
    assert_eq!(by_id["user"]["id"], bob.id.to_string());

    let (status, replaced) = ctx
        .send_auth(
            Method::PUT,
            "/api/v1/organizations/og10-a/members/bob/roles",
            json!({"roles": ["qa"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "role replacement: {replaced}");
    let (status, after) = ctx
        .get_auth("/api/v1/organizations/og10-a/members/bob")
        .await;
    assert_eq!(status, StatusCode::OK, "read after role update: {after}");
    assert_eq!(after["roles"], json!(["qa"]));
    assert_eq!(after["joined_at"], joined_at);

    // A missing user, a user who is only a member of another organization,
    // and an unknown organization all have the same not-found envelope
    // semantics (request ids are allowed to differ per request).
    for uri in [
        "/api/v1/organizations/og10-a/members/nobody".to_owned(),
        format!(
            "/api/v1/organizations/og10-a/members/{}",
            fixed_id(9999)
        ),
        "/api/v1/organizations/og10-a/members/carol".to_owned(),
        "/api/v1/organizations/og10-b/members/bob".to_owned(),
        "/api/v1/organizations/missing/members/bob".to_owned(),
    ] {
        let (status, body) = ctx.get_auth(&uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        assert_eq!(body["code"], "NOT_FOUND", "{uri}: {body}");
    }

    ctx.close().await;
}

/// OG-11: organization read alone is insufficient; the concrete member
/// resource and the credential's scope/resource ceilings decide visibility.
#[tokio::test]
async fn og_11_member_read_enforces_rbac_and_pat_ceilings() {
    let Some(ctx) = Ctx::start("og11").await else {
        return;
    };
    let org_a = fixed_id(2080);
    let org_b = fixed_id(2081);
    seed_org(&ctx.pool, org_a, "og11-a").await;
    seed_org(&ctx.pool, org_b, "og11-b").await;
    let bob = ctx.member("bob", "bob@example.com").await;
    let carol = ctx.member("carol", "carol@example.com").await;
    seed_membership(&ctx.pool, org_a, bob.id).await;
    seed_membership(&ctx.pool, org_a, carol.id).await;

    let org_reader = fixed_id(2082);
    seed_role(
        &ctx.pool,
        org_reader,
        Some(org_a),
        "org-reader",
        &[("org", "organization", "read")],
    )
    .await;
    assign_role(&ctx.pool, org_reader, carol.id, org_a).await;

    // Carol can read the organization but cannot read its concrete member
    // rows. Unknown, foreign, and unauthorized memberships stay uniform 404s.
    for uri in [
        "/api/v1/organizations/og11-a/members/nobody".to_owned(),
        "/api/v1/organizations/og11-b/members/bob".to_owned(),
        "/api/v1/organizations/og11-a/members/bob".to_owned(),
        "/api/v1/organizations/og11-a/members/carol".to_owned(),
    ] {
        let (status, body) = ctx
            .req(Method::GET, &uri, Value::Null, Some(&carol.token))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        assert_eq!(body["code"], "NOT_FOUND", "{uri}: {body}");
    }

    let member_reader = fixed_id(2083);
    seed_role(
        &ctx.pool,
        member_reader,
        Some(org_a),
        "member-reader",
        &[("org", "organization_member", "read")],
    )
    .await;
    assign_role(&ctx.pool, member_reader, carol.id, org_a).await;
    let (status, body) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations/og11-a/members/bob",
            Value::Null,
            Some(&carol.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "concrete member read: {body}");
    assert_eq!(body["user"]["username"], "bob");

    // An organization-pinned PAT passes the organization check but not the
    // concrete member check. A member-pinned PAT fails the organization
    // check. Both addresses are required; unrelated/empty scopes hide too.
    let org_only = ctx
        .owner_pat(&["read", &format!("resource:{org_a}")])
        .await;
    let member_only = ctx
        .owner_pat(&["read", &format!("resource:{}", bob.id)])
        .await;
    let both = ctx
        .owner_pat(&[
            "read",
            &format!("resource:{org_a}"),
            &format!("resource:{}", bob.id),
        ])
        .await;
    for bearer in [org_only.as_str(), member_only.as_str()] {
        let (status, body) = ctx
            .req(
                Method::GET,
                "/api/v1/organizations/og11-a/members/bob",
                Value::Null,
                Some(bearer),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "PAT ceiling: {body}");
        assert_eq!(body["code"], "NOT_FOUND", "PAT ceiling: {body}");
    }
    let (status, body) = ctx
        .req(
            Method::GET,
            "/api/v1/organizations/og11-a/members/bob",
            Value::Null,
            Some(both.as_str()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "org+member PAT: {body}");

    for scopes in [vec!["audit_log:read"], vec![]] {
        let pat = ctx.owner_pat(&scopes).await;
        let (status, body) = ctx
            .req(
                Method::GET,
                "/api/v1/organizations/og11-a/members/bob",
                Value::Null,
                Some(pat.as_str()),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "scope ceiling: {body}");
        assert_eq!(body["code"], "NOT_FOUND", "scope ceiling: {body}");
    }

    ctx.close().await;
}
