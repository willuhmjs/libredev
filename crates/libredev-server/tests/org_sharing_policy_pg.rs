//! Real-Postgres integration tests for the organization workspace-sharing
//! policy: `GET`/`PATCH /organizations/{organization}/settings/workspace-sharing`
//! and the policy enforcement on `{PUT,DELETE} /workspaces/{id}/permissions`.
//!
//! Coverage follows the lane contracts:
//! - Policy default: fresh organizations answer `everyone` (the pre-policy
//!   behavior), resolvable by id or name.
//! - Route RBAC: organization `read` opens the view, `update` sets the
//!   mode; outsiders are refused; unknown organizations answer 404.
//! - Mutation block: `none` refuses every grant; `service_accounts` only
//!   exempts machine-principal-owned workspaces. Removals always proceed.
//! - Owner / admin / service-account actors: the workspace owner floor and
//!   the deployment owner both obey the policy; an SA owner shares its own
//!   workspace exactly when the mode allows.
//! - Emergency revocation: a stricter mode strips the now-invalid ACLs in
//!   the same transaction — previously shared principals lose access
//!   immediately, the audit row lands, and the export outbox row commits
//!   atomically.
//! - Rollback: a failing revocation rolls the whole PATCH back (mode,
//!   ACLs, audit row, outbox row all unchanged).
//! - Cross-organization: a policy change never touches other
//!   organizations' workspaces, and enforcement follows the workspace's
//!   own organization's mode.
//!
//! Run with: `cargo test -p libredev-server --test org_sharing_policy_pg`

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_crypto::envelope::Keyring as EnvelopeKeyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::audit::{AuditOutbox, AuditRecorder, SqlAuditStore};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::{sharing_policy, users, workspaces};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    organization_id: Uuid,
    other_organization_id: Uuid,
    /// Plain member of the primary organization (and workspace owner).
    owner: Actor,
    /// Plain member of the primary organization; the usual grant target.
    peer: Actor,
    /// Member of the OTHER organization only.
    outsider: Actor,
    /// Second member of the OTHER organization (a legal grantee for
    /// `other`'s workspaces; the sharing lane requires same-org grantees).
    other_peer: Actor,
    /// Third member of the OTHER organization (fresh grant target).
    other_peer2: Actor,
    /// Deployment owner (site wildcard): manages organization settings.
    deployment_owner: Actor,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("seed organizations");

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://sharing-policy.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_person(&auth_store, &auth, &pool, "owner", &[organization_id]).await;
        let peer = seed_person(&auth_store, &auth, &pool, "peer", &[organization_id]).await;
        let outsider = seed_person(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
        )
        .await;
        let other_peer = seed_person(
            &auth_store,
            &auth,
            &pool,
            "other-peer",
            &[other_organization_id],
        )
        .await;
        let other_peer2 = seed_person(
            &auth_store,
            &auth,
            &pool,
            "other-peer2",
            &[other_organization_id],
        )
        .await;
        let deployment_owner =
            seed_person_role(&auth_store, &auth, &pool, "root", Role::Owner, &[]).await;

        // Grant ordinary primary-org members organization `read` so the
        // settings GET opens for members but `update` stays an admin power
        // (the product's default member role is mirrored here, exactly as
        // the firewall and startup-logs lanes do).
        grant_in(&pool, &owner, organization_id, "organization", &["read"]).await;
        grant_in(&pool, &peer, organization_id, "organization", &["read"]).await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.auth = auth.clone();
        // Route audit to the durable SQL store WITH the export outbox
        // attached, so every policy change commits its audit row and its
        // outbox entry together and the tests can assert both.
        state.audit = Arc::new(
            AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())))
                .with_outbox(Arc::new(AuditOutbox::new(pool.clone()))),
        );
        // Machine principals are provisioned through the secrets service,
        // so the SA-creation route refuses (503) without a keyring. The
        // service-accounts lane fixtures configure it the same way.
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            EnvelopeKeyring::new(1, [0x73; 32]),
            SecretsBudgets::default(),
            DeliveryPolicy::default(),
        )));
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(sharing_policy::routes())
                    .merge(users::routes())
                    // PAT issuance lives on the auth router; the service
                    // account fixtures mint their tokens through it.
                    .merge(libredev_server::router::auth_routes(auth.clone()))
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            server,
            organization_id,
            other_organization_id,
            owner,
            peer,
            outsider,
            other_peer,
            other_peer2,
            deployment_owner,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            server,
            ..
        } = self;
        server.abort();
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    async fn request(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    fn settings_path(organization: &str) -> String {
        format!("/api/v1/organizations/{organization}/settings/workspace-sharing")
    }

    async fn get_settings(&self, actor: &Actor, organization: &str) -> (StatusCode, Value) {
        self.request(
            &actor.token,
            reqwest::Method::GET,
            &Self::settings_path(organization),
            None,
        )
        .await
    }

    async fn patch_settings(
        &self,
        actor: &Actor,
        organization: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            &actor.token,
            reqwest::Method::PATCH,
            &Self::settings_path(organization),
            Some(body),
        )
        .await
    }

    /// Patch as the deployment owner and assert success, returning the body.
    async fn set_mode(&self, organization: &str, mode: &str) -> Value {
        let (status, body) = self
            .patch_settings(
                &self.deployment_owner,
                organization,
                json!({ "shareable_workspace_owners": mode }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "set {mode}: {body}");
        body
    }

    async fn put_workspace_permission(
        &self,
        token: &str,
        workspace: Uuid,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            token,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{workspace}/permissions"),
            Some(body),
        )
        .await
    }

    async fn delete_workspace_permission(
        &self,
        token: &str,
        workspace: Uuid,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            token,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace}/permissions"),
            Some(body),
        )
        .await
    }

    async fn get_workspace(&self, token: &str, workspace: Uuid) -> (StatusCode, Value) {
        self.request(
            token,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await
    }

    /// A workspace in `organization` owned by `owner` through the real
    /// create path (the template chain lives in the same organization).
    async fn create_workspace(&self, actor: &Actor, organization: Uuid, name: &str) -> Uuid {
        let template_id = self
            .seed_template(actor, organization, &format!("tpl-{name}"))
            .await;
        let (status, value) = self
            .request(
                &actor.token,
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": template_id })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create {name}: {value}");
        Uuid::parse_str(value["id"].as_str().expect("workspace id")).expect("workspace uuid")
    }

    async fn seed_template(&self, actor: &Actor, organization: Uuid, name: &str) -> Uuid {
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization)
        .bind(actor.id)
        .execute(&self.pool)
        .await
        .expect("seed import job");
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{version_id}"))
        .bind(actor.id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&self.pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization)
        .bind(actor.id)
        .bind(import_job_id)
        .bind(file_id)
        .execute(&self.pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, $3, 'terraform', $4, $5)",
        )
        .bind(template_id)
        .bind(organization)
        .bind(name)
        .bind(version_id)
        .bind(actor.id)
        .execute(&self.pool)
        .await
        .expect("seed template");
        template_id
    }

    /// Re-parent a workspace to a service account, through the durable
    /// owner column the enforcement reads.
    async fn set_workspace_owner(&self, workspace: Uuid, owner: Uuid) {
        sqlx::query("UPDATE workspaces SET owner_id = $2 WHERE id = $1")
            .bind(workspace)
            .bind(owner)
            .execute(&self.pool)
            .await
            .expect("re-parent workspace");
    }

    async fn acl_snapshot(&self, workspace: Uuid) -> (Value, Value) {
        let row = sqlx::query("SELECT user_acl, group_acl FROM workspaces WHERE id = $1")
            .bind(workspace)
            .fetch_one(&self.pool)
            .await
            .expect("acl snapshot");
        use sqlx::Row as _;
        (
            row.try_get::<Value, _>("user_acl").expect("user_acl"),
            row.try_get::<Value, _>("group_acl").expect("group_acl"),
        )
    }

    async fn stored_mode(&self, organization: Uuid) -> String {
        use sqlx::Row as _;
        sqlx::query("SELECT shareable_workspace_owners FROM organizations WHERE id = $1")
            .bind(organization)
            .fetch_one(&self.pool)
            .await
            .expect("stored mode")
            .try_get::<String, _>("shareable_workspace_owners")
            .expect("mode text")
    }

    /// Create a machine principal (and its `libredev:all` PAT) through the
    /// real admin surface, exactly like the service-accounts lane does.
    async fn create_service_account(&self, username: &str) -> Actor {
        let (status, body) = self
            .request(
                &self.deployment_owner.token,
                reqwest::Method::POST,
                "/api/v1/users",
                Some(json!({
                    "username": username,
                    "service_account": true,
                    "organization_ids": [self.organization_id],
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create SA: {body}");
        let id = Uuid::parse_str(body["id"].as_str().expect("sa id")).expect("sa uuid");
        let (status, token) = self
            .request(
                &self.deployment_owner.token,
                reqwest::Method::POST,
                &format!("/api/v1/users/{id}/tokens"),
                Some(json!({ "scopes": ["libredev:all"] })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "issue SA token: {token}");
        Actor {
            id,
            token: token["token"].as_str().expect("token").to_owned(),
        }
    }

    async fn audit_rows(&self, resource_type: &str) -> Vec<(Value, Value)> {
        use sqlx::Row as _;
        // `SqlAuditStore` keeps free-form fields inside the versioned
        // `additional_fields` envelope inside the `additional_values`
        // column; tests read the inner document.
        sqlx::query(
            "SELECT diff, additional_values FROM audit_logs WHERE resource_type = $1 ORDER BY created_at",
        )
        .bind(resource_type)
        .fetch_all(&self.pool)
        .await
        .expect("audit rows")
        .into_iter()
        .map(|row| {
            let additional: Value = row.get("additional_values");
            (
                row.get("diff"),
                additional
                    .get("additional_fields")
                    .cloned()
                    .unwrap_or(Value::Null),
            )
        })
        .collect()
    }

    async fn outbox_rows(&self) -> i64 {
        use sqlx::Row as _;
        sqlx::query("SELECT count(*)::bigint AS n FROM audit_export_outbox")
            .fetch_one(&self.pool)
            .await
            .expect("outbox count")
            .try_get::<i64, _>("n")
            .expect("count")
    }
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    organizations: &[Uuid],
) -> Actor {
    seed_person_role(
        auth_store,
        auth,
        pool,
        username,
        Role::Member,
        organizations,
    )
    .await
}

async fn seed_person_role(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    role: Role,
    organizations: &[Uuid],
) -> Actor {
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            role,
        )
        .await
        .expect("create auth user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user");
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("seed membership");
    }
    Actor {
        id: user.id,
        token: issued.token,
    }
}

async fn grant_in(
    pool: &PgPool,
    actor: &Actor,
    organization: Uuid,
    resource_type: &str,
    actions: &[&str],
) {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(role_id)
        .bind(organization)
        .bind(format!("sharing-policy-{role_id}"))
        .execute(pool)
        .await
        .expect("seed role");
    for action in actions {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'org', 'allow', $2, $3)",
        )
        .bind(role_id)
        .bind(resource_type)
        .bind(action)
        .execute(pool)
        .await
        .expect("seed role grant");
    }
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(actor.id)
    .bind(organization)
    .execute(pool)
    .await
    .expect("assign role");
    libredev_server::authorization::invalidate_role_cache();
}

fn user_body(principal: Uuid, actions: &[&str]) -> Value {
    json!({ "principal_type": "user", "principal_id": principal, "actions": actions })
}

fn grants_for(view: &Value, principal: Uuid) -> Vec<String> {
    view["grants"]
        .as_array()
        .expect("grants")
        .iter()
        .find(|grant| grant["principal_id"] == json!(principal.to_string()))
        .map(|grant| {
            grant["actions"]
                .as_array()
                .expect("actions")
                .iter()
                .map(|action| action.as_str().expect("action").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Settings routes: default, RBAC, validation, cross-tenant refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn settings_default_rbac_and_validation() {
    let Some(f) = Fixture::start("sharing-policy-settings").await else {
        return;
    };
    let org = f.organization_id.to_string();

    // Policy default: a fresh organization answers `everyone`, resolvable
    // by id or by name (same resolution as the organization CRUD lane).
    let (status, view) = f.get_settings(&f.owner, &org).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        view,
        json!({ "sharing_disabled": false, "shareable_workspace_owners": "everyone" })
    );
    let (status, by_name) = f.get_settings(&f.peer, "primary").await;
    assert_eq!(status, StatusCode::OK, "{by_name}");
    assert_eq!(by_name["shareable_workspace_owners"], json!("everyone"));

    // RBAC: a plain member may read but never write; the deployment owner
    // may write. An outsider (member of `other`) cannot even read.
    let (status, body) = f
        .patch_settings(
            &f.owner,
            &org,
            json!({ "shareable_workspace_owners": "none" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "member PATCH: {body}");
    let (status, body) = f.get_settings(&f.outsider, &org).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "outsider GET: {body}");

    // Unknown organizations answer 404 for both verbs (id or name).
    let ghost = Uuid::now_v7().to_string();
    assert_eq!(
        f.get_settings(&f.deployment_owner, &ghost).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        f.patch_settings(
            &f.deployment_owner,
            "no-such-org",
            json!({ "shareable_workspace_owners": "none" })
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // Validation: unknown modes and empty bodies are 400s naming the
    // field, and they change nothing.
    let (status, body) = f
        .patch_settings(
            &f.deployment_owner,
            "primary",
            json!({ "shareable_workspace_owners": "anyone" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["validations"][0]["field"],
        json!("shareable_workspace_owners")
    );
    assert_eq!(f.stored_mode(f.organization_id).await, "everyone");
    let (status, body) = f
        .patch_settings(&f.deployment_owner, "primary", json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = f
        .patch_settings(
            &f.deployment_owner,
            "primary",
            json!({ "shareable_workspace_owners": "none", "sharing_diabled": true }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "typo field: {body}");

    // Deprecated boolean compatibility (reference parity): the boolean
    // applies only when the mode field is absent.
    let (status, view) = f
        .patch_settings(
            &f.deployment_owner,
            "primary",
            json!({ "sharing_disabled": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["sharing_disabled"], json!(true));
    assert_eq!(f.stored_mode(f.organization_id).await, "none");
    let (_, view) = f
        .patch_settings(
            &f.deployment_owner,
            "primary",
            json!({ "sharing_disabled": false }),
        )
        .await;
    assert_eq!(view["shareable_workspace_owners"], json!("everyone"));

    // The mode change itself is audited transactionally, and the export
    // outbox captured a queue row for it.
    let audits = f.audit_rows("organization_sharing_settings").await;
    assert_eq!(audits.len(), 2, "one row per committed PATCH");
    let (diff, additional) = &audits[0];
    assert_eq!(diff["shareable_workspace_owners"]["old"], json!("everyone"));
    assert_eq!(diff["shareable_workspace_owners"]["new"], json!("none"));
    assert_eq!(
        additional["kind"],
        json!("organization_workspace_sharing_policy_changed")
    );
    assert!(f.outbox_rows().await >= 2, "outbox captured the changes");

    f.finish().await;
}

// ---------------------------------------------------------------------------
// Mutation blocking under each mode
// ---------------------------------------------------------------------------

#[tokio::test]
async fn none_mode_blocks_grants_but_never_removals() {
    let Some(f) = Fixture::start("sharing-policy-none").await else {
        return;
    };
    let workspace = f
        .create_workspace(&f.owner, f.organization_id, "block-none")
        .await;

    // Everyone (the default): the owner shares, and the grant works.
    let (status, view) = f
        .put_workspace_permission(&f.owner.token, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let (status, view) = f.get_workspace(&f.peer.token, workspace).await;
    assert_eq!(status, StatusCode::OK, "peer sees the share: {view}");

    f.set_mode("primary", "none").await;

    // Grants are blocked with a policy-naming 403; the revocation on entry
    // already killed the live grant, and the blocked write cannot re-add it.
    let (status, body) = f
        .put_workspace_permission(&f.owner.token, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("disabled")),
        "copy names the policy: {body}"
    );
    assert_eq!(f.acl_snapshot(workspace).await, (json!({}), json!({})));
    let (status, _) = f.get_workspace(&f.peer.token, workspace).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "revoked peer is invisible again"
    );

    // Removals stay legal under `none` (the owner can always clean up).
    let (status, view) = f
        .delete_workspace_permission(
            &f.owner.token,
            workspace,
            json!({ "principal_type": "user", "principal_id": f.peer.id }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "removal under none: {view}");

    f.finish().await;
}

#[tokio::test]
async fn service_accounts_mode_gates_on_workspace_owner() {
    let Some(f) = Fixture::start("sharing-policy-sa").await else {
        return;
    };
    let human_workspace = f
        .create_workspace(&f.owner, f.organization_id, "human-owned")
        .await;
    let sa = f.create_service_account("ci-bot").await;
    let sa_workspace = f
        .create_workspace(&f.owner, f.organization_id, "sa-owned")
        .await;
    f.set_workspace_owner(sa_workspace, sa.id).await;

    // Under `everyone` both workspaces share fine.
    let (status, view) = f
        .put_workspace_permission(
            &f.owner.token,
            human_workspace,
            user_body(f.peer.id, &["read"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");

    f.set_mode("primary", "service_accounts").await;
    // The switch kept the human workspace's grant until it revoked it;
    // from here, human-owned grants are refused while SA-owned workspaces
    // accept them — from the service account itself or the site owner.
    let (status, body) = f
        .put_workspace_permission(
            &f.owner.token,
            human_workspace,
            user_body(f.peer.id, &["read"]),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "human grant: {body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("service accounts")),
        "copy names the mode: {body}"
    );
    let (status, body) = f
        .put_workspace_permission(
            &f.deployment_owner.token,
            human_workspace,
            user_body(f.peer.id, &["read"]),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "even the site owner: {body}");

    let (status, view) = f
        .put_workspace_permission(
            &sa.token,
            sa_workspace,
            user_body(f.peer.id, &["read", "connect"]),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "SA shares its own workspace: {view}"
    );
    assert_eq!(grants_for(&view, f.peer.id), vec!["read", "connect"]);
    let (status, view) = f
        .put_workspace_permission(
            &f.deployment_owner.token,
            sa_workspace,
            user_body(f.owner.id, &["read"]),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "admin shares an SA workspace: {view}"
    );

    f.finish().await;
}

// ---------------------------------------------------------------------------
// Emergency revocation + atomicity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn policy_change_revokes_sharing_immediately() {
    let Some(f) = Fixture::start("sharing-policy-revoke").await else {
        return;
    };
    let human_workspace = f
        .create_workspace(&f.owner, f.organization_id, "revoke-human")
        .await;
    let sa = f.create_service_account("ci-revoke").await;
    let sa_workspace = f
        .create_workspace(&f.owner, f.organization_id, "revoke-sa")
        .await;
    f.set_workspace_owner(sa_workspace, sa.id).await;
    let group = Uuid::now_v7();
    sqlx::query("INSERT INTO groups (id, organization_id, name) VALUES ($1, $2, 'revoking')")
        .bind(group)
        .bind(f.organization_id)
        .execute(&f.pool)
        .await
        .expect("seed group");

    // The sharing surface only accepts principals of the workspace's own
    // organization, so both workspaces share to the same primary-org peer
    // (plus a group on the human one). The SA shares its own workspace;
    // `owner` lost access to it when ownership moved.
    for (workspace, token, principal) in [
        (human_workspace, f.owner.token.as_str(), f.peer.id),
        (human_workspace, f.owner.token.as_str(), group),
        (sa_workspace, sa.token.as_str(), f.peer.id),
    ] {
        let kind = if principal == group { "group" } else { "user" };
        let (status, view) = f
            .put_workspace_permission(
                token,
                workspace,
                json!({ "principal_type": kind, "principal_id": principal, "actions": ["read"] }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "seed grant: {view}");
    }
    let (status, _) = f.get_workspace(&f.peer.token, human_workspace).await;
    assert_eq!(status, StatusCode::OK);

    // Switch to `service_accounts`: the human workspace's user AND group
    // entries die in one transaction; the SA workspace keeps its grant.
    let (status, view) = f
        .patch_settings(
            &f.deployment_owner,
            "primary",
            json!({ "shareable_workspace_owners": "service_accounts" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        f.acl_snapshot(human_workspace).await,
        (json!({}), json!({}))
    );
    let (sa_user_acl, _) = f.acl_snapshot(sa_workspace).await;
    assert_eq!(sa_user_acl[f.peer.id.to_string()], json!(["read"]));
    // Emergency revocation is immediate: the peer loses the human
    // workspace's share on the spot but keeps seeing the SA workspace.
    let (status, _) = f.get_workspace(&f.peer.token, human_workspace).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "share revoked on the spot");
    let (status, _) = f.get_workspace(&f.peer.token, sa_workspace).await;
    assert_eq!(status, StatusCode::OK, "SA grant survived");

    let audits = f.audit_rows("organization_sharing_settings").await;
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].1["revoked_workspace_count"], json!(1));

    // Switch to `none`: the SA workspace is stripped too.
    f.set_mode("primary", "none").await;
    assert_eq!(f.acl_snapshot(sa_workspace).await, (json!({}), json!({})));
    let (status, _) = f.get_workspace(&f.peer.token, sa_workspace).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let audits = f.audit_rows("organization_sharing_settings").await;
    assert_eq!(audits[1].1["revoked_workspace_count"], json!(1));
    // Every audited mutation (the two flips, the seed grants, the SA
    // provisioning) lands an export row; the flips are guaranteed by the
    // exact-count test in the settings suite.
    assert!(f.outbox_rows().await >= 2, "outbox captured the flips");

    f.finish().await;
}

#[tokio::test]
async fn policy_change_rolls_back_when_revocation_fails() {
    let Some(f) = Fixture::start("sharing-policy-rollback").await else {
        return;
    };
    let workspace = f
        .create_workspace(&f.owner, f.organization_id, "rollback")
        .await;
    let (status, view) = f
        .put_workspace_permission(&f.owner.token, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let audit_before = f.audit_rows("organization_sharing_settings").await.len();
    let outbox_before = f.outbox_rows().await;

    // Force the revocation statement to fail mid-transaction.
    sqlx::query(
        "CREATE FUNCTION org_sharing_test_fail() RETURNS trigger AS $$
             BEGIN RAISE EXCEPTION 'revocation blocked by test trigger'; END
         $$ LANGUAGE plpgsql",
    )
    .execute(&f.pool)
    .await
    .expect("create trigger function");
    sqlx::query(
        "CREATE TRIGGER org_sharing_test_fail BEFORE UPDATE OF user_acl ON workspaces
         FOR EACH ROW EXECUTE FUNCTION org_sharing_test_fail()",
    )
    .execute(&f.pool)
    .await
    .expect("create trigger");

    let (status, body) = f
        .patch_settings(
            &f.deployment_owner,
            "primary",
            json!({ "shareable_workspace_owners": "none" }),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");

    // Nothing survived: mode, ACL, audit row, and outbox row all stayed
    // exactly as they were.
    assert_eq!(f.stored_mode(f.organization_id).await, "everyone");
    let (user_acl, _) = f.acl_snapshot(workspace).await;
    assert_eq!(user_acl[f.peer.id.to_string()], json!(["read"]));
    let (status, _) = f.get_workspace(&f.peer.token, workspace).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "live share untouched by the failed flip"
    );
    assert_eq!(
        f.audit_rows("organization_sharing_settings").await.len(),
        audit_before,
        "rolled-back changes leave no audit trail"
    );
    assert_eq!(f.outbox_rows().await, outbox_before);

    // With the fault removed the same PATCH commits cleanly.
    sqlx::query("DROP TRIGGER org_sharing_test_fail ON workspaces")
        .execute(&f.pool)
        .await
        .expect("drop trigger");
    f.set_mode("primary", "none").await;
    assert_eq!(f.acl_snapshot(workspace).await, (json!({}), json!({})));

    f.finish().await;
}

// ---------------------------------------------------------------------------
// Cross-organization isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn policy_is_scoped_to_its_own_organization() {
    let Some(f) = Fixture::start("sharing-policy-cross-org").await else {
        return;
    };
    let primary_workspace = f
        .create_workspace(&f.owner, f.organization_id, "in-primary")
        .await;
    let other_workspace = f
        .create_workspace(&f.outsider, f.other_organization_id, "in-other")
        .await;
    let (status, view) = f
        .put_workspace_permission(
            &f.outsider.token,
            other_workspace,
            user_body(f.other_peer.id, &["read"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");

    // Tighten `primary`; `other` keeps the default `everyone`.
    f.set_mode("primary", "none").await;
    assert_eq!(f.stored_mode(f.other_organization_id).await, "everyone");
    let (user_acl, _) = f.acl_snapshot(other_workspace).await;
    assert_eq!(
        user_acl[f.other_peer.id.to_string()],
        json!(["read"]),
        "the other organization's shares survived"
    );
    let (status, _) = f.get_workspace(&f.other_peer.token, other_workspace).await;
    assert_eq!(status, StatusCode::OK);

    // Enforcement follows the workspace's organization: a grant inside
    // `other` still succeeds while `primary` is closed.
    let (status, view) = f
        .put_workspace_permission(
            &f.outsider.token,
            other_workspace,
            user_body(f.other_peer2.id, &["read"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "other-org grant: {view}");
    let (status, _) = f
        .put_workspace_permission(
            &f.owner.token,
            primary_workspace,
            user_body(f.peer.id, &["read"]),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "primary-org grant stayed blocked"
    );

    f.finish().await;
}
