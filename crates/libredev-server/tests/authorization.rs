//! RBAC lane acceptance tests: the evaluator matrix against real Postgres
//! (owner / member / org-admin / system actors, cross-org denial,
//! deny-overrides, ACL shares, cache invalidation on grant removal) and the
//! `GET`/`POST /api/v1/authorization/check` endpoint contract.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind},
        tokens::{self, TokenHasher},
    },
    authorization::{
        self, Action, Resource, as_system_restricted, authorize_system, invalidate_role_cache,
        model::{Actor, Grant, Level, resources},
        resolve::Authz,
    },
    router,
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::PgPool;

/// The `Authz` role cache is process-global and several tests here assert on
/// invalidation semantics, so the cache-touching tests in this binary run one
/// at a time; each test still owns its own database.
static ROLE_CACHE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
use tower::ServiceExt;
use uuid::Uuid;

type GrantRow = (&'static str, &'static str, &'static str, &'static str);

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

async fn seed_user(pool: &PgPool, id: Uuid, username: &str) {
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status)
         VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(id)
    .bind(username)
    .bind(format!("{username}@example.com"))
    .bind(username)
    .execute(pool)
    .await
    .expect("insert user");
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

async fn seed_role(pool: &PgPool, id: Uuid, organization: Option<Uuid>, name: &str) {
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name, is_system)
         VALUES ($1, $2, $3, $3, TRUE)",
    )
    .bind(id)
    .bind(organization)
    .bind(name)
    .execute(pool)
    .await
    .expect("insert role");
}

async fn seed_grants(pool: &PgPool, role: Uuid, grants: &[GrantRow]) {
    for (level, effect, resource_type, action) in grants {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(role)
        .bind(level)
        .bind(effect)
        .bind(resource_type)
        .bind(action)
        .execute(pool)
        .await
        .expect("insert grant");
    }
}

/// Assign a role. `organization` is the assignment scope; site-scope roles
/// carry the zero-UUID sentinel (the `role_assignments.organization_id`
/// column is `NOT NULL`, see the lane report's DDL flags).
async fn assign(pool: &PgPool, role: Uuid, user: Uuid, organization: Uuid) {
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role)
    .bind(user)
    .bind(organization)
    .execute(pool)
    .await
    .expect("assign role");
}

async fn seed_workspace(pool: &PgPool, id: Uuid, organization: Uuid, owner: Uuid, user_acl: Value) {
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name, user_acl)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(organization)
    .bind(owner)
    .bind(Uuid::new_v4())
    .bind(format!("ws-{id}"))
    .bind(user_acl)
    .execute(pool)
    .await
    .expect("insert workspace");
}

async fn seed_template(pool: &PgPool, id: Uuid, organization: Uuid, created_by: Uuid) {
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, $3, 'echo', $4)",
    )
    .bind(id)
    .bind(organization)
    .bind(format!("tpl-{id}"))
    .bind(created_by)
    .execute(pool)
    .await
    .expect("insert template");
}

fn workspace(id: Uuid, owner: Uuid, organization: Uuid) -> Resource {
    Resource::new(resources::WORKSPACE)
        .with_id(id)
        .with_owner(owner)
        .in_org(organization)
}

#[tokio::test]
async fn evaluator_matrix_resolves_real_role_tables_in_postgres() {
    let _cache_lock = ROLE_CACHE_LOCK.lock().await;
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the RBAC matrix");
    let (db, pool) = migrated_db(&pg, "rbac_matrix").await;
    invalidate_role_cache();

    let (org_a, org_b, org_c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (member, owner_user, org_admin, outsider) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    for (id, name) in [(org_a, "alpha"), (org_b, "beta"), (org_c, "gamma")] {
        seed_org(&pool, id, name).await;
    }
    for (id, name) in [
        (member, "member"),
        (owner_user, "boss"),
        (org_admin, "orgadmin"),
        (outsider, "outsider"),
    ] {
        seed_user(&pool, id, name).await;
    }
    seed_membership(&pool, member, org_a).await;
    seed_membership(&pool, owner_user, org_a).await;
    seed_membership(&pool, owner_user, org_b).await;
    seed_membership(&pool, org_admin, org_a).await;
    seed_membership(&pool, outsider, org_b).await;

    let role_owner = Uuid::new_v4();
    let role_member = Uuid::new_v4();
    let role_org_admin_a = Uuid::new_v4();
    let role_org_admin_c = Uuid::new_v4();
    seed_role(&pool, role_owner, None, "owner").await;
    seed_role(&pool, role_member, None, "member").await;
    seed_role(&pool, role_org_admin_a, Some(org_a), "organization-admin").await;
    seed_role(&pool, role_org_admin_c, Some(org_c), "organization-admin").await;
    seed_grants(&pool, role_owner, &[("site", "allow", "*", "*")]).await;
    seed_grants(&pool, role_member, &[("user", "allow", "*", "*")]).await;
    seed_grants(&pool, role_org_admin_a, &[("org", "allow", "*", "*")]).await;
    seed_grants(&pool, role_org_admin_c, &[("org", "allow", "*", "*")]).await;

    // Site-scope assignments carry the zero-UUID sentinel organization.
    assign(&pool, role_owner, owner_user, Uuid::nil()).await;
    assign(&pool, role_member, member, Uuid::nil()).await;
    assign(&pool, role_member, org_admin, Uuid::nil()).await;
    assign(&pool, role_member, outsider, Uuid::nil()).await;
    assign(&pool, role_org_admin_a, org_admin, org_a).await;
    // Assigned in org C without an organization_members row: the known-org
    // asymmetry must drop every org-level vote for it.
    assign(&pool, role_org_admin_c, org_admin, org_c).await;

    let owned_in_a = Uuid::new_v4();
    let foreign_in_a = Uuid::new_v4();
    let owned_in_b = Uuid::new_v4();
    seed_workspace(&pool, owned_in_a, org_a, member, json!({})).await;
    seed_workspace(&pool, foreign_in_a, org_a, owner_user, json!({})).await;
    seed_workspace(&pool, owned_in_b, org_b, outsider, json!({})).await;

    let authz = Authz::new(pool.clone());
    let check = |user: Uuid, action: Action, resource: Resource| {
        let authz = authz.clone();
        async move { authz.check_user(user, false, action, &resource).await }
    };

    // Member: the user-level wildcard fires only on owned resources.
    assert!(
        check(member, Action::Read, workspace(owned_in_a, member, org_a))
            .await
            .expect("lookup")
            .is_allow(),
        "owner fast-path on own workspace"
    );
    assert!(
        check(
            member,
            Action::Read,
            workspace(foreign_in_a, owner_user, org_a)
        )
        .await
        .expect("lookup")
        .is_deny(),
        "no grant on someone else's workspace"
    );
    // Ownership authorizes across organizations at the user level.
    assert!(
        check(
            outsider,
            Action::Update,
            workspace(owned_in_b, outsider, org_b)
        )
        .await
        .expect("lookup")
        .is_allow()
    );

    // Site owner: wildcard everywhere.
    assert!(
        check(
            owner_user,
            Action::Delete,
            workspace(owned_in_a, member, org_a)
        )
        .await
        .expect("lookup")
        .is_allow()
    );

    // Org admin: full power in org A only; cross-org reads deny; the org C
    // assignment without membership grants nothing.
    assert!(
        check(
            org_admin,
            Action::Update,
            workspace(foreign_in_a, owner_user, org_a)
        )
        .await
        .expect("lookup")
        .is_allow()
    );
    assert!(
        check(
            org_admin,
            Action::Read,
            workspace(owned_in_b, outsider, org_b)
        )
        .await
        .expect("lookup")
        .is_deny(),
        "cross-org denial"
    );
    assert!(
        check(
            org_admin,
            Action::Read,
            workspace(Uuid::new_v4(), owner_user, org_c)
        )
        .await
        .expect("lookup")
        .is_deny(),
        "org grant without membership cannot vote"
    );

    // System actor: synthetic dormancy grants, org level across all orgs.
    let dormancy = as_system_restricted("dormancy");
    assert!(
        authorize_system(
            dormancy,
            Action::Update,
            &Resource::new(resources::WORKSPACE)
                .with_id(owned_in_a)
                .in_org(org_a)
        )
        .is_allow()
    );
    assert!(
        authorize_system(
            dormancy,
            Action::Stop,
            &Resource::new(resources::WORKSPACE).with_id(owned_in_a)
        )
        .is_allow()
    );
    assert!(
        authorize_system(
            dormancy,
            Action::Delete,
            &workspace(owned_in_a, member, org_a)
        )
        .is_deny()
    );
    assert!(
        authorize_system(
            dormancy,
            Action::Read,
            &Resource::new(resources::TEMPLATE).with_id(Uuid::new_v4())
        )
        .is_deny()
    );

    // The deployment-owner bit injects a site wildcard (matches the coarse
    // `Role::Owner` fallback the audit lane relies on today).
    let fallback = Actor {
        deployment_owner: true,
        ..Actor::user(Uuid::new_v4())
    };
    assert!(
        authorization::evaluate(
            &fallback,
            &[Grant::allow(Level::Site, "*", "*", None)],
            Action::Delete,
            &workspace(foreign_in_a, owner_user, org_a)
        )
        .is_allow()
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn explicit_org_deny_overrides_lower_allow() {
    let _cache_lock = ROLE_CACHE_LOCK.lock().await;
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the deny-override test");
    let (db, pool) = migrated_db(&pg, "rbac_deny_override").await;
    invalidate_role_cache();
    let org = Uuid::new_v4();
    let user = Uuid::new_v4();
    let owner_user = Uuid::new_v4();
    seed_org(&pool, org, "ban").await;
    seed_user(&pool, user, "banned").await;
    seed_user(&pool, owner_user, "banboss").await;
    seed_membership(&pool, user, org).await;

    let role_member = Uuid::new_v4();
    let role_access = Uuid::new_v4();
    let role_ban = Uuid::new_v4();
    let role_owner = Uuid::new_v4();
    seed_role(&pool, role_member, None, "member").await;
    seed_role(
        &pool,
        role_access,
        Some(org),
        "organization-workspace-access",
    )
    .await;
    seed_role(
        &pool,
        role_ban,
        Some(org),
        "organization-workspace-creation-ban",
    )
    .await;
    seed_role(&pool, role_owner, None, "owner").await;
    seed_grants(&pool, role_member, &[("user", "allow", "*", "*")]).await;
    seed_grants(
        &pool,
        role_access,
        &[("org", "allow", "workspace", "create")],
    )
    .await;
    seed_grants(&pool, role_ban, &[("org", "deny", "workspace", "create")]).await;
    seed_grants(&pool, role_owner, &[("site", "allow", "*", "*")]).await;
    assign(&pool, role_member, user, Uuid::nil()).await;
    assign(&pool, role_access, user, org).await;
    assign(&pool, role_ban, user, org).await;
    assign(&pool, role_owner, owner_user, Uuid::nil()).await;

    let authz = Authz::new(pool.clone());
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(Uuid::new_v4())
        .with_owner(user)
        .in_org(org);
    let decision = authz
        .check_user(user, false, Action::Create, &resource)
        .await
        .expect("lookup");
    assert_eq!(decision.reason_code(), "explicit_deny");

    // A site-level allow outranks the org-level deny (higher level wins).
    let boss = authz
        .check_user(owner_user, false, Action::Create, &resource)
        .await
        .expect("lookup");
    assert!(boss.is_allow());

    // The ban covers only create: reads still flow from the user wildcard.
    let read = authz
        .check_user(user, false, Action::Read, &resource)
        .await
        .expect("lookup");
    assert!(read.is_allow());

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn acl_shares_grant_org_member_access_via_postgres() {
    let _cache_lock = ROLE_CACHE_LOCK.lock().await;
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the ACL test");
    let (db, pool) = migrated_db(&pg, "rbac_acl").await;
    invalidate_role_cache();
    let org = Uuid::new_v4();
    let sharer = Uuid::new_v4();
    let recipient = Uuid::new_v4();
    let stranger = Uuid::new_v4();
    seed_org(&pool, org, "shared").await;
    for (id, name) in [
        (sharer, "sharer"),
        (recipient, "recipient"),
        (stranger, "nope"),
    ] {
        seed_user(&pool, id, name).await;
    }
    seed_membership(&pool, sharer, org).await;
    seed_membership(&pool, recipient, org).await;
    // `stranger` deliberately lacks membership: shares to non-members of the
    // resource's organization must not fire.

    let group = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (id, organization_id, name, display_name)
         VALUES ($1, $2, 'mates', 'Mates')",
    )
    .bind(group)
    .bind(org)
    .execute(&pool)
    .await
    .expect("insert group");
    sqlx::query("INSERT INTO group_members (user_id, group_id) VALUES ($1, $2)")
        .bind(recipient)
        .bind(group)
        .execute(&pool)
        .await
        .expect("group membership");

    let workspace_id = Uuid::new_v4();
    seed_workspace(
        &pool,
        workspace_id,
        org,
        sharer,
        json!({ recipient.to_string(): ["read"] }),
    )
    .await;
    sqlx::query("UPDATE workspaces SET group_acl = $1 WHERE id = $2")
        .bind(json!({ group.to_string(): ["update"] }))
        .bind(workspace_id)
        .execute(&pool)
        .await
        .expect("group acl");

    let authz = Authz::new(pool.clone());
    let resource = || {
        Resource::new(resources::WORKSPACE)
            .with_id(workspace_id)
            .with_owner(sharer)
            .in_org(org)
    };
    // The endpoint resolves ACLs through the probe; the check_user path
    // evaluates a caller-supplied Resource, so attach the same facts here.
    let with_acl = || {
        resource().with_acl(authorization::Acl::from_columns(
            &json!({ recipient.to_string(): ["read"] }),
            &json!({ group.to_string(): ["update"] }),
        ))
    };
    assert!(
        authz
            .check_user(recipient, false, Action::Read, &with_acl())
            .await
            .expect("lookup")
            .is_allow(),
        "direct user ACL grants read"
    );
    assert!(
        authz
            .check_user(recipient, false, Action::Update, &with_acl())
            .await
            .expect("lookup")
            .is_allow(),
        "group ACL grants update"
    );
    assert!(
        authz
            .check_user(recipient, false, Action::Delete, &with_acl())
            .await
            .expect("lookup")
            .is_deny()
    );
    assert!(
        authz
            .check_user(stranger, false, Action::Read, &with_acl())
            .await
            .expect("lookup")
            .is_deny()
    );
    // Without the ACL facts attached, nothing is shared (fail closed).
    assert!(
        authz
            .check_user(recipient, false, Action::Read, &resource())
            .await
            .expect("lookup")
            .is_deny()
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

#[tokio::test]
async fn grant_removal_takes_effect_only_via_invalidation() {
    let _cache_lock = ROLE_CACHE_LOCK.lock().await;
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the invalidation test");
    let (db, pool) = migrated_db(&pg, "rbac_invalidate").await;
    invalidate_role_cache();
    let org = Uuid::new_v4();
    let user = Uuid::new_v4();
    let foreign = Uuid::new_v4();
    seed_org(&pool, org, "epoch").await;
    seed_user(&pool, user, "admin-in-flux").await;
    seed_user(&pool, foreign, "foreign-owner").await;
    seed_membership(&pool, user, org).await;
    let role = Uuid::new_v4();
    seed_role(&pool, role, Some(org), "organization-admin").await;
    seed_grants(&pool, role, &[("org", "allow", "*", "*")]).await;
    assign(&pool, role, user, org).await;
    let workspace_id = Uuid::new_v4();
    seed_workspace(&pool, workspace_id, org, foreign, json!({})).await;

    let authz = Authz::new(pool.clone());
    let resource = workspace(workspace_id, foreign, org);
    assert!(
        authz
            .check_user(user, false, Action::Read, &resource)
            .await
            .expect("lookup")
            .is_allow()
    );

    sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .expect("remove assignment");
    assert!(
        authz
            .check_user(user, false, Action::Read, &resource)
            .await
            .expect("lookup")
            .is_allow(),
        "the 60s cache serves the pre-removal snapshot until invalidated"
    );

    invalidate_role_cache();
    assert!(
        authz
            .check_user(user, false, Action::Read, &resource)
            .await
            .expect("lookup")
            .is_deny(),
        "invalidation makes the grant removal take effect immediately"
    );

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}

// ---------------------------------------------------------------------------
// authorization/check endpoint contract
// ---------------------------------------------------------------------------

struct Harness {
    app: Router,
    token: String,
    user_id: Uuid,
}

/// Assemble `/api/v1` exactly like `base_router` would (domain routes plus
/// the authorization routes) with an in-memory authn store. The caller uses
/// `user_id` to seed matching Postgres role rows before issuing requests.
async fn harness(state: AppState, username: &str, role: Role) -> Harness {
    let config = libredev_config::Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-used",
            role,
        )
        .await
        .expect("user");
    let token_hasher = TokenHasher::test_default();
    let service = AuthService::with_hashers(
        auth_store.clone(),
        &config,
        PasswordHasher::new(Argon2Params::test_default()),
        token_hasher.clone(),
    );
    let (id, secret, token) = tokens::mint("pat").expect("mint token");
    let hashed_secret = token_hasher.hash_secret(&secret).expect("hash token");
    auth_store
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes: vec!["libredev:all".to_owned()],
                name: "rbac-test".to_owned(),
                lifetime_secs: 3600,
                absolute_lifetime_secs: Some(3600),
                auth_method: AuthMethod::Password,
                amr: Amr::PWD,
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("token");
    // `api_router_with_auth` owns the authorization surface (with the SQL
    // resource probe whenever the state carries a pool) and installs the
    // `AuthService` extension its handlers need.
    let authed = router::api_router_with_auth(&state, service.clone());
    let app = Router::new()
        .nest("/api/v1", authed)
        .layer(axum::Extension(service))
        .with_state(state);
    Harness {
        app,
        token,
        user_id: user.id,
    }
}

async fn post(app: &Router, token: &str, body: Value) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/authorization/check")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn post_unauthenticated(app: &Router, body: Value) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/authorization/check")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn get(app: &Router, token: &str, uri: &str) -> Response {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("JSON")
}

#[tokio::test]
async fn endpoint_owner_grants_and_validates_without_database() {
    let state = AppState::new(libredev_config::Deployment::default());
    let harness = harness(state, "boss", Role::Owner).await;

    let response = post_unauthenticated(
        &harness.app,
        json!({"action": "read", "resource_type": "workspace"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = get(
        &harness.app,
        &harness.token,
        "/api/v1/authorization/check?action=read&resource_type=workspace",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["allow"], true, "deployment-owner fallback");
    assert_eq!(body["reason"], "granted");

    let response = post(
        &harness.app,
        &harness.token,
        json!({"action": "read", "resource_type": "workspace"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["allow"], true);

    // Unknown actions are validation errors, not denials.
    let response = post(
        &harness.app,
        &harness.token,
        json!({"action": "teleport", "resource_type": "workspace"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["code"], "VALIDATION_FAILED");
    assert_eq!(body["validations"][0]["field"], "action");

    let response = get(
        &harness.app,
        &harness.token,
        "/api/v1/authorization/check?action=read&resource_type=workspace&resource_id=nope",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["validations"][0]["field"],
        "resource_id"
    );

    // An id-bearing check fails closed when no probe is wired.
    let response = post(
        &harness.app,
        &harness.token,
        json!({"action": "read", "resource_type": "workspace", "resource_id": Uuid::new_v4().to_string()}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["allow"], false);
    assert_eq!(body["reason"], "resource_unavailable");
}

#[tokio::test]
async fn endpoint_denies_plain_member_without_grants() {
    let state = AppState::new(libredev_config::Deployment::default());
    let harness = harness(state, "plain", Role::Member).await;
    let response = post(
        &harness.app,
        &harness.token,
        json!({"action": "read", "resource_type": "workspace"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["allow"], false);
    assert_eq!(body["reason"], "not_permitted");
}

#[tokio::test]
async fn endpoint_resolves_ids_through_the_sql_probe() {
    let _cache_lock = ROLE_CACHE_LOCK.lock().await;
    let pg = TestPg::start()
        .await
        .expect("start a real PostgreSQL container for the endpoint probe test");
    let (db, pool) = migrated_db(&pg, "rbac_endpoint").await;
    invalidate_role_cache();

    let config = libredev_config::Deployment::default();
    let state = AppState::with_options(
        config,
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    );
    let member = harness(state.clone(), "probe-member", Role::Member).await;
    let org_admin = harness(state.clone(), "probe-admin", Role::Member).await;

    let org = Uuid::new_v4();
    let foreign_owner = Uuid::new_v4();
    seed_org(&pool, org, "probe-org").await;
    seed_user(&pool, member.user_id, "probe-member").await;
    seed_user(&pool, org_admin.user_id, "probe-admin").await;
    seed_user(&pool, foreign_owner, "probe-foreign").await;
    seed_membership(&pool, member.user_id, org).await;
    seed_membership(&pool, org_admin.user_id, org).await;

    let role_member = Uuid::new_v4();
    seed_role(&pool, role_member, None, "member").await;
    seed_grants(&pool, role_member, &[("user", "allow", "*", "*")]).await;
    assign(&pool, role_member, member.user_id, Uuid::nil()).await;

    let role_org_admin = Uuid::new_v4();
    seed_role(&pool, role_org_admin, Some(org), "organization-admin").await;
    seed_grants(&pool, role_org_admin, &[("org", "allow", "*", "*")]).await;
    assign(&pool, role_org_admin, org_admin.user_id, org).await;

    let owned = Uuid::new_v4();
    let foreign = Uuid::new_v4();
    let template = Uuid::new_v4();
    seed_workspace(&pool, owned, org, member.user_id, json!({})).await;
    seed_workspace(&pool, foreign, org, foreign_owner, json!({})).await;
    seed_template(&pool, template, org, member.user_id).await;

    let response = post(
        &member.app,
        &member.token,
        json!({"action": "read", "resource_type": "workspace", "resource_id": owned.to_string()}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["allow"], true, "owner fast-path via probe");
    assert_eq!(body["reason"], "granted");

    let response = post(
        &member.app,
        &member.token,
        json!({"action": "update", "resource_type": "workspace", "resource_id": foreign.to_string()}),
    )
    .await;
    let body = json_body(response).await;
    assert_eq!(body["allow"], false);
    assert_eq!(body["reason"], "not_permitted");

    let response = post(
        &member.app,
        &member.token,
        json!({"action": "read", "resource_type": "template", "resource_id": template.to_string()}),
    )
    .await;
    assert_eq!(json_body(response).await["allow"], true);

    // A row the probe cannot see never allows by accident.
    let response = post(
        &member.app,
        &member.token,
        json!({"action": "read", "resource_type": "workspace", "resource_id": Uuid::new_v4().to_string()}),
    )
    .await;
    let body = json_body(response).await;
    assert_eq!(body["allow"], false);
    assert_eq!(body["reason"], "resource_unavailable");

    // No-id type-set check: the org admin may read somewhere (any-org
    // gating); the plain member may not.
    let response = get(
        &org_admin.app,
        &org_admin.token,
        "/api/v1/authorization/check?action=read&resource_type=workspace",
    )
    .await;
    assert_eq!(json_body(response).await["allow"], true);
    let response = post(
        &member.app,
        &member.token,
        json!({"action": "read", "resource_type": "workspace"}),
    )
    .await;
    assert_eq!(json_body(response).await["allow"], false);

    pool.close().await;
    db.destroy().await.expect("destroy fresh database");
}
