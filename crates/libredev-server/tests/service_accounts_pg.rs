//! Service-account lifecycle, projection, token-scope, and tenant RBAC tests.
//!
//! These tests use the real bundled migrations and the same user/auth routers
//! as the server. PostgreSQL-unavailable environments skip only the database
//! fixture; validation and auth-store unit tests remain independent.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
};
use libredev_crypto::envelope::Keyring as EnvelopeKeyring;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, backfill, router, users};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";

struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    owner_token: String,
}

impl Ctx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("postgres container") else {
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        migrate(
            &pool,
            &bundled_migrations().expect("migrations"),
            MigrateDirection::Up,
        )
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
            .expect("owner");
        let owner_token = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        seed_user(&pool, owner.id, "owner", "owner@example.com", "active").await;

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
        let api = users::routes()
            .merge(backfill::backfill_router())
            .merge(router::auth_routes(auth.clone()))
            .layer(AddExtensionLayer::new(auth.clone()))
            .with_state(state.clone());
        let app = Router::new().nest("/api/v1", api).with_state(state);

        Some(Self {
            _pg: pg,
            pool,
            app,
            store,
            auth,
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
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json")
        };
        (status, body)
    }

    async fn owner(&self, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
        self.req(method, uri, body, Some(&self.owner_token)).await
    }

    async fn member(&self, username: &str, organization: Uuid) -> Member {
        let hashed = self.auth.passwords().hash(PASSWORD).expect("hash");
        let user = self
            .store
            .create_user(
                &format!("{username}@example.com"),
                username,
                &hashed,
                Role::Member,
            )
            .await
            .expect("member");
        seed_user(
            &self.pool,
            user.id,
            username,
            &format!("{username}@example.com"),
            "active",
        )
        .await;
        sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
            .bind(organization)
            .bind(user.id)
            .execute(&self.pool)
            .await
            .expect("membership");
        let token = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session")
            .token;
        Member { id: user.id, token }
    }

    async fn create_service_account(&self, username: &str, organization: Uuid) -> Value {
        let (status, body) = self
            .owner(
                Method::POST,
                "/api/v1/users",
                json!({
                    "username": username,
                    "service_account": true,
                    "organization_ids": [organization],
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create: {body}");
        body
    }

    async fn create_token(&self, user: Uuid, scopes: &[&str]) -> String {
        let (status, body) = self
            .owner(
                Method::POST,
                &format!("/api/v1/users/{user}/tokens"),
                json!({ "name": "automation", "scopes": scopes }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "token: {body}");
        body["token"].as_str().expect("token").to_owned()
    }
}

struct Member {
    id: Uuid,
    token: String,
}

async fn seed_user(pool: &PgPool, id: Uuid, username: &str, email: &str, status: &str) {
    sqlx::query(
        "INSERT INTO users (id, username, email, name, hashed_password, status) \
         VALUES ($1, $2, $3, $4, $5, $6::user_status)",
    )
    .bind(id)
    .bind(username)
    .bind(email)
    .bind(format!("User {username}"))
    .bind(PASSWORD.as_bytes())
    .bind(status)
    .execute(pool)
    .await
    .expect("seed user");
}

async fn seed_org(pool: &PgPool, id: Uuid, name: &str) {
    sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(name)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed org");
}

async fn seed_role(
    pool: &PgPool,
    id: Uuid,
    organization: Option<Uuid>,
    name: &str,
    grants: &[(&str, &str, &str)],
) {
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(organization)
    .bind(name)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed role");
    for (level, resource, action) in grants {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, $2, 'allow', $3, $4)",
        )
        .bind(id)
        .bind(level)
        .bind(resource)
        .bind(action)
        .execute(pool)
        .await
        .expect("seed grant");
    }
    libredev_server::authorization::invalidate_role_cache();
}

async fn assign_role(pool: &PgPool, role: Uuid, user: Uuid, organization: Uuid) {
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role)
    .bind(user)
    .bind(organization)
    .execute(pool)
    .await
    .expect("assign role");
    libredev_server::authorization::invalidate_role_cache();
}

#[tokio::test]
async fn creation_validation_and_projection_cover_machine_and_human_users() {
    let Some(ctx) = Ctx::start("sa-create").await else {
        return;
    };
    let org = Uuid::now_v7();
    seed_org(&ctx.pool, org, "sa-create-org").await;

    for (field, body) in [
        (
            "email",
            json!({"username": "bad-email", "email": "machine@example.com", "service_account": true}),
        ),
        (
            "password",
            json!({"username": "bad-password", "password": PASSWORD, "service_account": true}),
        ),
        (
            "login_type",
            json!({"username": "bad-login", "login_type": "password", "service_account": true}),
        ),
        (
            "status",
            json!({"username": "bad-status", "status": "dormant", "service_account": true}),
        ),
    ] {
        let (status, response) = ctx.owner(Method::POST, "/api/v1/users", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {response}");
        assert_eq!(response["validations"][0]["field"], field);
    }

    let machine = ctx.create_service_account("ci", org).await;
    let machine_id: Uuid = machine["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(machine["is_service_account"], true);
    assert_eq!(machine["login_type"], "none");
    assert_eq!(machine["email"], "");
    assert_eq!(machine["status"], "active");
    let stored = sqlx::query(
        "SELECT login_type, is_service_account, hashed_password FROM users WHERE id = $1",
    )
    .bind(machine_id)
    .fetch_one(&ctx.pool)
    .await
    .expect("stored machine");
    assert_eq!(stored.get::<String, _>("login_type"), "none");
    assert!(stored.get::<bool, _>("is_service_account"));
    assert!(
        stored
            .get::<Option<Vec<u8>>, _>("hashed_password")
            .is_none()
    );

    let (status, human) = ctx
        .owner(
            Method::POST,
            "/api/v1/users",
            json!({"username": "human", "email": "human@example.com", "organization_ids": [org]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "human: {human}");
    assert_eq!(human["is_service_account"], false);
    assert_eq!(human["login_type"], "password");

    let (status, page) = ctx
        .owner(
            Method::GET,
            "/api/v1/users?service_account=true",
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "machine list: {page}");
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|user| user["id"] == machine["id"])
    );
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|user| user["is_service_account"] == true)
    );

    let record = ctx
        .store
        .find_user_by_id(machine_id)
        .await
        .expect("lookup")
        .expect("machine auth record");
    assert_eq!(record.login_type, AuthMethod::None);
    assert!(
        ctx.auth
            .issue_session(&record, AuthMethod::Password, Amr::PWD, false)
            .await
            .is_err()
    );
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/auth/session",
            json!({"email": "", "password": PASSWORD}),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_scope_disable_and_delete_revoke_machine_access() {
    let Some(ctx) = Ctx::start("sa-token").await else {
        return;
    };
    let org = Uuid::now_v7();
    seed_org(&ctx.pool, org, "sa-token-org").await;
    let machine = ctx.create_service_account("ci", org).await;
    let machine_id: Uuid = machine["id"].as_str().unwrap().parse().unwrap();
    let admin_role = Uuid::now_v7();
    seed_role(&ctx.pool, admin_role, None, "owner", &[("site", "*", "*")]).await;
    assign_role(&ctx.pool, admin_role, machine_id, Uuid::nil()).await;

    let read_token = ctx.create_token(machine_id, &["read"]).await;
    let (status, me) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&read_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "scoped read: {me}");
    assert_eq!(me["is_service_account"], true);
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/users",
            json!({"username": "not-allowed", "email": "no@example.com"}),
            Some(&read_token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read token must not create users"
    );

    let all_token = ctx.create_token(machine_id, &["libredev:all"]).await;
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/users",
            json!({"username": "allowed", "email": "allowed@example.com", "organization_ids": [org]}),
            Some(&all_token),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "all-scope token");

    let (status, disabled) = ctx
        .owner(
            Method::PUT,
            &format!("/api/v1/users/{machine_id}/status/suspend"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "disable: {disabled}");
    assert_eq!(disabled["status"], "suspended");
    for token in [&read_token, &all_token] {
        let (status, _) = ctx
            .req(Method::GET, "/api/v1/users/me", Value::Null, Some(token))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "disabled token");
    }
    let (status, _) = ctx
        .owner(
            Method::POST,
            &format!("/api/v1/users/{machine_id}/tokens"),
            json!({"name": "disabled", "scopes": ["read"]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "disabled principal cannot mint tokens"
    );

    let (status, deleted) = ctx
        .owner(
            Method::DELETE,
            &format!("/api/v1/users/{machine_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delete: {deleted}");
    let (status, _) = ctx
        .owner(
            Method::GET,
            &format!("/api/v1/users/{machine_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let deleted_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM users WHERE id = $1")
            .bind(machine_id)
            .fetch_one(&ctx.pool)
            .await
            .expect("deleted row");
    assert!(deleted_at.is_some());
    let (status, _) = ctx
        .owner(
            Method::POST,
            &format!("/api/v1/users/{machine_id}/tokens"),
            json!({"name": "after-delete", "scopes": ["read"]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "deleted principal cannot mint tokens"
    );
}

#[tokio::test]
async fn cross_org_machine_administration_and_token_routes_stay_isolated() {
    let Some(ctx) = Ctx::start("sa-cross-org").await else {
        return;
    };
    let org_a = Uuid::now_v7();
    let org_b = Uuid::now_v7();
    seed_org(&ctx.pool, org_a, "sa-a").await;
    seed_org(&ctx.pool, org_b, "sa-b").await;
    let admin = ctx.member("admin", org_a).await;
    let role = Uuid::now_v7();
    seed_role(
        &ctx.pool,
        role,
        Some(org_a),
        "machine-admin-a",
        &[
            ("org", "user", "read"),
            ("org", "user", "create"),
            ("org", "user", "update"),
            ("org", "user", "delete"),
            ("org", "api_token", "read"),
            ("org", "api_token", "create"),
            ("org", "api_token", "delete"),
        ],
    )
    .await;
    assign_role(&ctx.pool, role, admin.id, org_a).await;
    let foreign = ctx.create_service_account("foreign-ci", org_b).await;
    let foreign_id: Uuid = foreign["id"].as_str().unwrap().parse().unwrap();

    let (status, response) = ctx
        .req(
            Method::POST,
            "/api/v1/users",
            json!({"username": "foreign-created", "service_account": true, "organization_ids": [org_b]}),
            Some(&admin.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-org create: {response}"
    );
    let (status, response) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{foreign_id}/status/suspend"),
            Value::Null,
            Some(&admin.token),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-org disable: {response}"
    );
    let (status, response) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{foreign_id}/tokens"),
            json!({"name": "foreign", "scopes": ["read"]}),
            Some(&admin.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "cross-org token: {response}");
    let (status, response) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/users/{foreign_id}"),
            Value::Null,
            Some(&admin.token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "cross-org read: {response}");

    let (status, page) = ctx
        .req(
            Method::GET,
            "/api/v1/users?service_account=true",
            Value::Null,
            Some(&admin.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "filtered list: {page}");
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|user| user["id"] != foreign["id"]),
        "foreign machine account leaked: {page}"
    );

    let (status, tokens) = ctx
        .req(
            Method::GET,
            &format!("/api/v1/users/{foreign_id}/tokens?include_all=true"),
            Value::Null,
            Some(&admin.token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "fleet token list: {tokens}");
    assert!(
        tokens
            .as_array()
            .unwrap()
            .iter()
            .all(|token| token["user_id"] != foreign["id"]),
        "foreign machine token leaked: {tokens}"
    );
}
