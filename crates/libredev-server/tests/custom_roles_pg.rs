//! Postgres acceptance tests for organization custom roles.
//!
//! These tests use the real users router and the same transactional audit
//! recorder as the server. They intentionally exercise the existing whole-set
//! member-role endpoint as well as the new CRUD routes, so a bypass through
//! the older assignment path cannot hide an escalation.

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
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthService, InMemoryAuthStore, tokens};
use libredev_server::backfill;
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, authorization};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

#[allow(unused_imports)]
use libredev_server::{ApiError, ApiResult, audit, authn, authorization as authorization_shim};

#[path = "../src/users/mod.rs"]
mod users;

struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,
    owner_id: Uuid,
    owner_token: String,
}

struct Principal {
    id: Uuid,
    token: String,
}

impl Ctx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("postgres container") else {
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.single_pool().expect("single connection pool");
        migrate(
            &pool,
            &bundled_migrations().expect("bundled migrations"),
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
        seed_user(&pool, owner.id, "owner").await;
        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        // `create_user` provisions a Git SSH key per new user, which needs a
        // keyring-backed secrets service (same fixture shape as the git-ssh
        // lane) so full-scope owner user creation can reach 201.
        let mut state = state;
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            EnvelopeKeyring::new(1, [0x61; 32]),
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
        authorization::invalidate_role_cache();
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

    /// Mint a deployment-owner PAT with exactly `scopes`. Owner tokens are
    /// the audit surface: their RBAC resolution always carries the site
    /// wildcard, so these tests pin what the credential scope itself may
    /// delegate.
    async fn owner_pat(&self, scopes: &[&str]) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint owner pat");
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: self.owner_id,
                    kind: TokenKind::Pat,
                    hashed_secret: self
                        .auth
                        .tokens()
                        .hash_secret(&secret)
                        .expect("hash owner pat"),
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "owner-pat-lane-test".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("create owner pat");
        token
    }

    async fn principal(&self, username: &str, organization: Uuid) -> Principal {
        let user = self
            .store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "seeded",
                Role::Member,
            )
            .await
            .expect("principal");
        seed_user(&self.pool, user.id, username).await;
        seed_membership(&self.pool, user.id, organization).await;
        let token = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("principal session")
            .token;
        authorization::invalidate_role_cache();
        Principal { id: user.id, token }
    }

    async fn request(
        &self,
        method: Method,
        uri: &str,
        body: Value,
        token: &str,
    ) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json body")
        };
        (status, body)
    }

    async fn owner_request(&self, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
        self.request(method, uri, body, &self.owner_token).await
    }

    async fn close(self) {
        self.pool.close().await;
    }
}

async fn seed_user(pool: &PgPool, id: Uuid, username: &str) {
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status) \
         VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(id)
    .bind(username)
    .bind(format!("{username}@example.com"))
    .bind(username)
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
        .expect("seed organization");
}

async fn seed_membership(pool: &PgPool, user: Uuid, organization: Uuid) {
    sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
        .bind(user)
        .bind(organization)
        .execute(pool)
        .await
        .expect("seed membership");
}

async fn seed_role(
    pool: &PgPool,
    id: Uuid,
    organization: Option<Uuid>,
    name: &str,
    system: bool,
    grants: &[(&str, &str, &str, &str)],
) {
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name, is_system) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(organization)
    .bind(name)
    .bind(name)
    .bind(system)
    .execute(pool)
    .await
    .expect("seed role");
    for (level, effect, resource, action) in grants {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(level)
        .bind(effect)
        .bind(resource)
        .bind(action)
        .execute(pool)
        .await
        .expect("seed grant");
    }
    authorization::invalidate_role_cache();
}

async fn assign(pool: &PgPool, role: Uuid, user: Uuid, organization: Uuid) {
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3) \
         ON CONFLICT DO NOTHING",
    )
    .bind(role)
    .bind(user)
    .bind(organization)
    .execute(pool)
    .await
    .expect("assign role");
    authorization::invalidate_role_cache();
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

#[tokio::test]
async fn custom_role_crud_validates_and_writes_transactional_audit() {
    let Some(ctx) = Ctx::start("custom_roles_crud").await else {
        return;
    };
    let org = id(7001);
    seed_org(&ctx.pool, org, "roles-org").await;
    let path = format!("/api/v1/organizations/{org}/members/roles");

    let (status, created) = ctx
        .owner_request(
            Method::POST,
            &path,
            json!({
                "name": "Template-Reader",
                "display_name": "Template reader",
                "grants": [
                    {"effect": "allow", "resource_type": "template", "action": "read"},
                    {"effect": "deny", "resource_type": "workspace", "action": "create"}
                ]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    let role_id = created["id"].as_str().expect("role id").to_owned();
    assert_eq!(created["organization_id"], org.to_string());
    assert_eq!(created["grants"][0]["level"], "org");
    assert_eq!(created["built_in"], false);

    let (status, catalog) = ctx.owner_request(Method::GET, &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "catalog: {catalog}");
    assert!(
        catalog["permission_catalog"]
            .as_array()
            .expect("catalog")
            .len()
            > 0
    );
    assert!(
        catalog["roles"]
            .as_array()
            .expect("roles")
            .iter()
            .any(|role| role["id"] == role_id)
    );

    let (status, fetched) = ctx
        .owner_request(Method::GET, &format!("{path}/{role_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "fetch: {fetched}");
    assert_eq!(fetched["name"], "template-reader");

    let (status, updated) = ctx
        .owner_request(
            Method::PUT,
            &path,
            json!({
                "name": "template-reader",
                "display_name": "Updated reader",
                "grants": [{"effect": "allow", "resource_type": "template", "action": "update"}]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "update: {updated}");
    assert_eq!(updated["display_name"], "Updated reader");
    assert_eq!(updated["grants"][0]["action"], "update");

    // Invalid vocabulary and reserved names never reach the store.
    let (status, invalid) = ctx
        .owner_request(
            Method::POST,
            &path,
            json!({"name": "bad-role", "grants": [{"effect": "allow", "resource_type": "user", "action": "read"}]}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "invalid resource: {invalid}"
    );
    let (status, invalid) = ctx
        .owner_request(
            Method::POST,
            &path,
            json!({"name": "bad-role", "grants": [{"effect": "allow", "resource_type": "template", "action": "teleport"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "invalid action: {invalid}");
    let (status, reserved) = ctx
        .owner_request(Method::POST, &path, json!({"name": "owner", "grants": []}))
        .await;
    assert!(
        matches!(status, StatusCode::BAD_REQUEST | StatusCode::CONFLICT),
        "reserved: {reserved}"
    );

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE resource_type = 'custom_role' AND organization_id = $1",
    )
    .bind(org)
    .fetch_one(&ctx.pool)
    .await
    .expect("audit count");
    assert_eq!(
        audit_count, 2,
        "create and update are audited; rejected attempts are not"
    );
    let outbox_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
        .fetch_one(&ctx.pool)
        .await
        .expect("outbox count");
    assert!(
        outbox_count >= 2,
        "each committed mutation has an outbox row"
    );

    let (status, deleted) = ctx
        .owner_request(Method::DELETE, &format!("{path}/{role_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "delete: {deleted}");
    let (status, _) = ctx
        .owner_request(Method::GET, &format!("{path}/{role_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM role_grants WHERE role_id = $1")
        .bind(Uuid::parse_str(&role_id).expect("uuid"))
        .fetch_one(&ctx.pool)
        .await
        .expect("grants");
    assert_eq!(grants, 0);
    ctx.close().await;
}

#[tokio::test]
async fn cross_org_and_system_roles_cannot_be_mutated() {
    let Some(ctx) = Ctx::start("custom_roles_scope").await else {
        return;
    };
    let (org_a, org_b) = (id(7101), id(7102));
    seed_org(&ctx.pool, org_a, "org-a").await;
    seed_org(&ctx.pool, org_b, "org-b").await;
    let path_a = format!("/api/v1/organizations/{org_a}/members/roles");
    let path_b = format!("/api/v1/organizations/{org_b}/members/roles");
    let (status, created) = ctx
        .owner_request(
            Method::POST,
            &path_a,
            json!({"name": "a-role", "grants": [{"effect": "allow", "resource_type": "template", "action": "read"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create: {created}");
    let role_id = created["id"].as_str().expect("role id").to_owned();

    let (status, _) = ctx
        .owner_request(Method::GET, &format!("{path_b}/{role_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-org read");
    let (status, _) = ctx
        .owner_request(
            Method::PUT,
            &path_b,
            json!({"name": "a-role", "grants": []}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-org update");
    let (status, _) = ctx
        .owner_request(Method::DELETE, &format!("{path_b}/{role_id}"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-org delete");

    let system_id = id(7103);
    seed_role(
        &ctx.pool,
        system_id,
        Some(org_a),
        "system-role",
        true,
        &[("org", "allow", "template", "read")],
    )
    .await;
    let (status, protected) = ctx
        .owner_request(
            Method::PUT,
            &path_a,
            json!({"name": "system-role", "grants": []}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "system update: {protected}");
    let (status, protected) = ctx
        .owner_request(
            Method::DELETE,
            &format!("{path_a}/system-role"),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "system delete: {protected}");
    let (status, duplicate) = ctx
        .owner_request(
            Method::POST,
            &path_a,
            json!({"name": "system-role", "grants": []}),
        )
        .await;
    assert!(
        matches!(status, StatusCode::BAD_REQUEST | StatusCode::CONFLICT),
        "duplicate: {duplicate}"
    );

    // The Enterprise-style assign_org_role:read grant is sufficient for the
    // catalog, but it does not grant access to another organization's catalog.
    let reader = ctx.principal("catalog-reader", org_b).await;
    let catalog_reader_role = id(7104);
    seed_role(
        &ctx.pool,
        catalog_reader_role,
        Some(org_b),
        "catalog-reader",
        false,
        &[("org", "allow", "assign_org_role", "read")],
    )
    .await;
    assign(&ctx.pool, catalog_reader_role, reader.id, org_b).await;
    let (status, catalog) = ctx
        .request(Method::GET, &path_b, Value::Null, &reader.token)
        .await;
    assert_eq!(status, StatusCode::OK, "assignment-read catalog: {catalog}");
    let (status, _) = ctx
        .request(Method::GET, &path_a, Value::Null, &reader.token)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "cross-org catalog read");
    ctx.close().await;
}

#[tokio::test]
async fn assignment_checks_authority_deny_precedence_and_membership() {
    let Some(ctx) = Ctx::start("custom_roles_assignment").await else {
        return;
    };
    let (org_a, org_b) = (id(7201), id(7202));
    seed_org(&ctx.pool, org_a, "assign-a").await;
    seed_org(&ctx.pool, org_b, "assign-b").await;
    let grantor = ctx.principal("grantor", org_a).await;
    let target = ctx.principal("target", org_a).await;
    let outsider = ctx.principal("outsider", org_b).await;

    let management = id(7204);
    seed_role(
        &ctx.pool,
        management,
        Some(org_a),
        "role-manager",
        false,
        &[
            ("org", "allow", "assign_org_role", "read"),
            ("org", "allow", "assign_org_role", "create"),
            ("org", "allow", "assign_org_role", "update"),
            ("org", "allow", "assign_org_role", "delete"),
            ("org", "allow", "assign_org_role", "assign"),
            ("org", "allow", "assign_org_role", "unassign"),
            ("org", "allow", "organization", "read"),
            ("org", "allow", "template", "read"),
        ],
    )
    .await;
    assign(&ctx.pool, management, grantor.id, org_a).await;

    let path = format!("/api/v1/organizations/{org_a}/members/roles");
    let (status, limited) = ctx
        .request(
            Method::POST,
            &path,
            json!({"name": "limited", "grants": [{"effect": "allow", "resource_type": "template", "action": "read"}]}),
            &grantor.token,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "limited create: {limited}");
    let (status, escalation) = ctx
        .request(
            Method::POST,
            &path,
            json!({"name": "too-powerful", "grants": [{"effect": "allow", "resource_type": "template", "action": "delete"}]}),
            &grantor.token,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "create escalation: {escalation}"
    );

    let member_path = format!("/api/v1/organizations/{org_a}/members/{}/roles", target.id);
    let (status, assigned) = ctx
        .request(
            Method::PUT,
            &member_path,
            json!({"roles": ["limited"]}),
            &grantor.token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "assign limited: {assigned}");
    let powerful = id(7206);
    seed_role(
        &ctx.pool,
        powerful,
        Some(org_a),
        "powerful",
        false,
        &[("org", "allow", "template", "delete")],
    )
    .await;
    let (status, escalation) = ctx
        .request(
            Method::PUT,
            &member_path,
            json!({"roles": ["powerful"]}),
            &grantor.token,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "assign escalation: {escalation}"
    );
    let (status, unchanged) = ctx
        .request(
            Method::PUT,
            &member_path,
            json!({"roles": []}),
            &grantor.token,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unassign: {unchanged}");

    // A role from another organization cannot be assigned through the name
    // resolver, even when the target belongs to both organizations.
    seed_membership(&ctx.pool, target.id, org_b).await;
    let (status, cross) = ctx
        .request(
            Method::PUT,
            &format!("/api/v1/organizations/{org_b}/members/{}/roles", target.id),
            json!({"roles": ["limited"]}),
            &grantor.token,
        )
        .await;
    assert!(
        matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "cross-org assignment: {cross}"
    );

    // Assignment also requires the target to be a member of the organization
    // being changed, not merely a live user in another organization.
    let nonmember = ctx.principal("nonmember", org_b).await;
    let (status, nonmember_response) = ctx
        .request(
            Method::PUT,
            &format!(
                "/api/v1/organizations/{org_a}/members/{}/roles",
                nonmember.id
            ),
            json!({"roles": ["limited"]}),
            &grantor.token,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "non-member assignment: {nonmember_response}"
    );

    // An explicit deny at the same level prevents delegation even when an
    // allow for the same permission is also present.
    let denied_manager = id(7205);
    seed_role(
        &ctx.pool,
        denied_manager,
        Some(org_b),
        "denied-manager",
        false,
        &[
            ("org", "allow", "assign_org_role", "create"),
            ("org", "allow", "organization", "read"),
            ("org", "allow", "template", "read"),
            ("org", "deny", "template", "read"),
        ],
    )
    .await;
    assign(&ctx.pool, denied_manager, outsider.id, org_b).await;
    // The grantor in org B needs membership in org B (already present) and a
    // role with create authority; the deny must win over the template allow.
    let (status, denied) = ctx
        .request(
            Method::POST,
            &format!("/api/v1/organizations/{org_b}/members/roles"),
            json!({"name": "denied-role", "grants": [{"effect": "allow", "resource_type": "template", "action": "read"}]}),
            &outsider.token,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "deny precedence: {denied}");
    ctx.close().await;
}

#[tokio::test]
async fn site_role_assignment_cannot_grant_owner_authority() {
    let Some(ctx) = Ctx::start("custom_roles_site_assignment").await else {
        return;
    };
    let org = id(7301);
    seed_org(&ctx.pool, org, "site-assign-org").await;
    let grantor = ctx.principal("site-grantor", org).await;
    let target = ctx.principal("site-target", org).await;
    let assign_role = id(7302);
    seed_role(
        &ctx.pool,
        assign_role,
        None,
        "site-assign",
        false,
        &[("site", "allow", "assign_role", "assign")],
    )
    .await;
    assign(&ctx.pool, assign_role, grantor.id, Uuid::nil()).await;
    let owner_role = id(7303);
    seed_role(
        &ctx.pool,
        owner_role,
        None,
        "owner",
        true,
        &[("site", "allow", "*", "*")],
    )
    .await;
    let (status, denied) = ctx
        .request(
            Method::PUT,
            &format!("/api/v1/users/{}/roles", target.id),
            json!({"roles": ["owner"]}),
            &grantor.token,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "site escalation: {denied}");
    ctx.close().await;
}

// ---------------------------------------------------------------------------
// P0 audit: custom-role delegation through deployment-owner PATs. Owner
// credentials resolve the site wildcard whatever their token names, so every
// delegation and user-administration surface must be intersected with the
// credential itself: read-only owner PATs gain nothing from the owner bit,
// allow-listed (resource-id pinned) owner PATs fail closed on delegation,
// and only full-scope owner credentials keep break-glass.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn owner_pat_site_owner_assignment_requires_credential_authority() {
    let Some(ctx) = Ctx::start("owner_pat_site_roles").await else {
        return;
    };
    let org = id(7401);
    seed_org(&ctx.pool, org, "owner-pat-org").await;
    let target = ctx.principal("owner-pat-target", org).await;
    let owner_role = id(7402);
    seed_role(
        &ctx.pool,
        owner_role,
        None,
        "owner",
        true,
        &[("site", "allow", "*", "*")],
    )
    .await;
    let uri = format!("/api/v1/users/{}/roles", target.id);
    let body = json!({"roles": ["owner"]});

    let read_pat = ctx.owner_pat(&["read"]).await;
    let restricted_pat = ctx
        .owner_pat(&["libredev:all", resource_scope_entry(id(7409)).as_str()])
        .await;
    for (label, token) in [("read-only", &read_pat), ("allow-listed", &restricted_pat)] {
        let (status, denied) = ctx.request(Method::PUT, &uri, body.clone(), token).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} owner PAT must not assign the site owner role: {denied}"
        );
    }
    let assigned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_assignments WHERE user_id = $1 AND role_id = $2",
    )
    .bind(target.id)
    .bind(owner_role)
    .fetch_one(&ctx.pool)
    .await
    .expect("assignment count");
    assert_eq!(assigned, 0, "denied assignments wrote no role rows");

    // Full-scope regression: the owner's intended break-glass path.
    let full_pat = ctx.owner_pat(&["libredev:all"]).await;
    let (status, granted) = ctx.request(Method::PUT, &uri, body, &full_pat).await;
    assert_eq!(status, StatusCode::OK, "full-scope owner PAT: {granted}");
    let assigned: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_assignments WHERE user_id = $1 AND role_id = $2",
    )
    .bind(target.id)
    .bind(owner_role)
    .fetch_one(&ctx.pool)
    .await
    .expect("assignment count");
    assert_eq!(assigned, 1, "full-scope owner assignment committed");
    ctx.close().await;
}

#[tokio::test]
async fn owner_pat_scopes_gate_user_creation() {
    let Some(ctx) = Ctx::start("owner_pat_user_create").await else {
        return;
    };
    let org = id(7411);
    seed_org(&ctx.pool, org, "owner-pat-users").await;

    let read_pat = ctx.owner_pat(&["read"]).await;
    let (status, denied) = ctx
        .request(
            Method::POST,
            "/api/v1/users",
            json!({
                "username": "read-pat-user",
                "email": "read-pat-user@example.com",
                "organization_ids": [org],
            }),
            &read_pat,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read-only owner PAT must not create users: {denied}"
    );

    // Full-scope regression: owner break-glass user administration.
    let full_pat = ctx.owner_pat(&["libredev:all"]).await;
    let (status, created) = ctx
        .request(
            Method::POST,
            "/api/v1/users",
            json!({
                "username": "full-pat-user",
                "email": "full-pat-user@example.com",
                "organization_ids": [org],
            }),
            &full_pat,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "full-scope owner PAT: {created}"
    );
    ctx.close().await;
}

#[tokio::test]
async fn owner_pat_scopes_gate_custom_role_wildcards_and_replacement() {
    let Some(ctx) = Ctx::start("owner_pat_custom_roles").await else {
        return;
    };
    let (org_a, org_b) = (id(7421), id(7422));
    seed_org(&ctx.pool, org_a, "owner-pat-a").await;
    seed_org(&ctx.pool, org_b, "owner-pat-b").await;
    let path_a = format!("/api/v1/organizations/{org_a}/members/roles");
    let path_b = format!("/api/v1/organizations/{org_b}/members/roles");

    // Seed a custom role through the trusted owner session for the
    // replacement attempts below.
    let (status, seeded) = ctx
        .owner_request(
            Method::POST,
            &path_a,
            json!({"name": "base-role", "grants": [{"effect": "allow", "resource_type": "template", "action": "read"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "seed role: {seeded}");

    let read_pat = ctx.owner_pat(&["read"]).await;
    let restricted_pat = ctx
        .owner_pat(&["libredev:all", resource_scope_entry(id(7429)).as_str()])
        .await;
    let full_pat = ctx.owner_pat(&["libredev:all"]).await;

    // Wildcard resource grants: neither credential shape may mint them,
    // while the full-scope owner keeps the break-glass path (this also
    // proves the site wildcard covers org-scope delegation through the
    // engine now that the identity bypass is gone).
    let wildcard = json!({
        "name": "wild-role",
        "grants": [{"effect": "allow", "resource_type": "*", "action": "*"}],
    });
    let (status, denied) = ctx
        .request(Method::POST, &path_a, wildcard.clone(), &read_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read-only owner PAT wildcard create: {denied}"
    );
    let (status, denied) = ctx
        .request(Method::POST, &path_a, wildcard.clone(), &restricted_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "allow-listed owner PAT wildcard create: {denied}"
    );
    let (status, created) = ctx
        .request(Method::POST, &path_a, wildcard, &full_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "full-scope wildcard: {created}"
    );

    // Custom-role replacement: replacing the seeded role's grants with a
    // mutation is denied for the restricted shapes, allowed for the full
    // scope.
    let replacement = json!({
        "name": "base-role",
        "grants": [{"effect": "allow", "resource_type": "template", "action": "update"}],
    });
    let (status, denied) = ctx
        .request(Method::PUT, &path_a, replacement.clone(), &read_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read-only owner PAT replacement: {denied}"
    );
    let (status, denied) = ctx
        .request(Method::PUT, &path_a, replacement.clone(), &restricted_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "allow-listed owner PAT replacement: {denied}"
    );
    let (status, updated) = ctx
        .request(Method::PUT, &path_a, replacement, &full_pat)
        .await;
    assert_eq!(status, StatusCode::OK, "full-scope replacement: {updated}");

    // Cross-organization writes: the pinned credential fails closed even on
    // a pure-read grant in an organization the owner has no separate grant
    // for; the full-scope owner still reaches any organization.
    let cross_org = json!({
        "name": "b-role",
        "grants": [{"effect": "allow", "resource_type": "template", "action": "read"}],
    });
    let (status, denied) = ctx
        .request(Method::POST, &path_b, cross_org.clone(), &restricted_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "allow-listed owner PAT cross-org create: {denied}"
    );
    let (status, denied) = ctx
        .request(Method::POST, &path_b, cross_org.clone(), &read_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "read-only owner PAT cross-org create: {denied}"
    );
    let (status, created) = ctx
        .request(Method::POST, &path_b, cross_org, &full_pat)
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "full-scope cross-org: {created}"
    );
    ctx.close().await;
}

#[tokio::test]
async fn owner_pat_scopes_gate_org_role_assignment() {
    let Some(ctx) = Ctx::start("owner_pat_org_roles").await else {
        return;
    };
    let (org_a, org_b) = (id(7431), id(7432));
    seed_org(&ctx.pool, org_a, "owner-pat-assign-a").await;
    seed_org(&ctx.pool, org_b, "owner-pat-assign-b").await;
    let target = ctx.principal("owner-pat-assign-target", org_a).await;
    let power = id(7433);
    seed_role(
        &ctx.pool,
        power,
        Some(org_a),
        "power",
        false,
        &[("org", "allow", "template", "update")],
    )
    .await;
    let uri = format!("/api/v1/organizations/{org_a}/members/{}/roles", target.id);
    let body = json!({"roles": ["power"]});

    // The org member-role endpoint lives in the orgs lane but shares this
    // policy, so the fix must hold there without any orgs-lane change.
    let read_pat = ctx.owner_pat(&["read"]).await;
    let restricted_pat = ctx
        .owner_pat(&["libredev:all", resource_scope_entry(id(7439)).as_str()])
        .await;
    for (label, token) in [("read-only", &read_pat), ("allow-listed", &restricted_pat)] {
        let (status, denied) = ctx.request(Method::PUT, &uri, body.clone(), token).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} owner PAT must not assign the org role: {denied}"
        );
    }

    // A role from another organization stays unresolvable through the
    // cross-org endpoint even for the full-scope owner.
    let full_pat = ctx.owner_pat(&["libredev:all"]).await;
    let (status, cross) = ctx
        .request(
            Method::PUT,
            &format!("/api/v1/organizations/{org_b}/members/{}/roles", target.id),
            body.clone(),
            &full_pat,
        )
        .await;
    assert!(
        matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "cross-org assignment: {cross}"
    );

    // Full-scope regression.
    let (status, assigned) = ctx.request(Method::PUT, &uri, body, &full_pat).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "full-scope org assignment: {assigned}"
    );
    ctx.close().await;
}
