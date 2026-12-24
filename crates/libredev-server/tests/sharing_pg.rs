//! Real-Postgres integration tests for the sharing surfaces:
//! `{GET,PUT,DELETE} /workspaces/{id}/permissions` and
//! `{GET,PUT,DELETE} /templates/{id}/permissions`.
//!
//! Coverage follows the lane contracts:
//! - Reads follow visibility (404 when invisible, never a disclosure 403).
//! - Mutations require Share on top of the owner floors; org membership
//!   alone manages nothing.
//! - The escalation guard: a grantor can only hand out actions they hold
//!   themselves on the same row (explicit org denies included).
//! - Grant writes take effect through the engine (a shared principal can
//!   then read the resource and its own permission view).
//! - Principal eligibility (active member / live in-org group), action
//!   vocabulary, and legacy alias handling.
//!
//! Run with: `cargo test -p libredev-server --test sharing_pg`

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::audit::{AuditRecorder, SqlAuditStore};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserStatus, resource_scope_entry,
};
use libredev_server::authn::{AuthService, InMemoryAuthStore, tokens};
use libredev_server::templates::templates_routes;
use libredev_server::workspaces;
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
    owner: Actor,
    peer: Actor,
    outsider: Actor,
    deployment_owner: Actor,
    auth: AuthService,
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
            access_url: Some(url::Url::parse("http://sharing.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_person(
            &auth_store,
            &auth,
            &pool,
            "owner",
            Role::Member,
            &[organization_id],
        )
        .await;
        let peer = seed_person(
            &auth_store,
            &auth,
            &pool,
            "peer",
            Role::Member,
            &[organization_id],
        )
        .await;
        let outsider = seed_person(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            Role::Member,
            &[other_organization_id],
        )
        .await;
        let deployment_owner =
            seed_person(&auth_store, &auth, &pool, "root", Role::Owner, &[]).await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        // The workspace create path writes its audit event inside its
        // transaction, which the default recorder declines; route audit to
        // the SQL store like the other PG suites do.
        state.audit = Arc::new(AuditRecorder::new(Arc::new(SqlAuditStore::new(
            pool.clone(),
        ))));
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(templates_routes())
                    .layer(AddExtensionLayer::new(auth.clone()))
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
            deployment_owner,
            auth,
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
        actor: &Actor,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(&actor.token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn json_of(
        &self,
        actor: &Actor,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Value {
        let (status, value) = self.request(actor, method.clone(), path, body).await;
        assert!(status.is_success(), "{method} {path} -> {status}: {value}");
        value
    }

    async fn get_permissions(&self, actor: &Actor, workspace: Uuid) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}/permissions"),
            None,
        )
        .await
    }

    async fn put_workspace_permission(
        &self,
        actor: &Actor,
        workspace: Uuid,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{workspace}/permissions"),
            Some(body),
        )
        .await
    }

    async fn delete_workspace_permission(
        &self,
        actor: &Actor,
        workspace: Uuid,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace}/permissions"),
            Some(body),
        )
        .await
    }

    async fn get_template_permissions(&self, actor: &Actor, template: Uuid) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::GET,
            &format!("/api/v1/templates/{template}/permissions"),
            None,
        )
        .await
    }

    async fn put_template_permission(
        &self,
        actor: &Actor,
        template: Uuid,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::PUT,
            &format!("/api/v1/templates/{template}/permissions"),
            Some(body),
        )
        .await
    }

    /// A workspace owned by `owner` through the real create path.
    async fn create_workspace(&self, actor: &Actor, name: &str) -> Uuid {
        let template_id = self.seed_template(actor, &format!("tpl-{name}")).await;
        let (status, value) = self
            .request(
                actor,
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": template_id })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create {name}: {value}");
        Uuid::parse_str(value["id"].as_str().expect("workspace id")).expect("workspace uuid")
    }

    /// A template row owned by `actor` (created_by) in the primary org with
    /// a ready active version, seeded directly: sharing routes only read
    /// the row's facts, but the real workspace-create path needs the chain.
    async fn seed_template(&self, actor: &Actor, name: &str) -> Uuid {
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
        .bind(self.organization_id)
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
        .bind(self.organization_id)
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
        .bind(self.organization_id)
        .bind(name)
        .bind(version_id)
        .bind(actor.id)
        .execute(&self.pool)
        .await
        .expect("seed template");
        template_id
    }

    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(allowed.iter().map(|id| resource_scope_entry(*id)));
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id: actor.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("sharing-pat-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store PAT");
        Actor {
            id: actor.id,
            token,
        }
    }

    async fn service_account(&self, username: &str) -> Actor {
        let id = Uuid::now_v7();
        self.auth
            .store()
            .create_service_account(id, username, Role::Member, UserStatus::Active)
            .await
            .expect("create service account");
        sqlx::query(
            "INSERT INTO users \
             (id, username, email, status, login_type, is_service_account, hashed_password) \
             VALUES ($1, $2, '', 'active', 'none', true, NULL)",
        )
        .bind(id)
        .bind(username)
        .execute(&self.pool)
        .await
        .expect("seed service account");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(id)
            .bind(self.organization_id)
            .execute(&self.pool)
            .await
            .expect("service account membership");
        Actor {
            id,
            token: String::new(),
        }
    }

    async fn create_group(&self, organization: Uuid, name: &str) -> Uuid {
        let group_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups (id, organization_id, name, display_name)
             VALUES ($1, $2, $3, 'Group')",
        )
        .bind(group_id)
        .bind(organization)
        .bind(format!("{name}-{group_id}"))
        .execute(&self.pool)
        .await
        .expect("seed group");
        group_id
    }

    async fn join_group(&self, actor: &Actor, group: Uuid) {
        sqlx::query("INSERT INTO group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(actor.id)
            .bind(group)
            .execute(&self.pool)
            .await
            .expect("seed group membership");
    }

    async fn set_workspace_acl(&self, workspace: Uuid, user_acl: Value, group_acl: Value) {
        sqlx::query("UPDATE workspaces SET user_acl = $2, group_acl = $3 WHERE id = $1")
            .bind(workspace)
            .bind(user_acl)
            .bind(group_acl)
            .execute(&self.pool)
            .await
            .expect("set workspace ACL");
    }

    async fn grant_role(
        &self,
        actor: &Actor,
        organization: Uuid,
        resource: &str,
        level: &str,
        effect: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("sharing-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(role_id)
            .bind(level)
            .bind(effect)
            .bind(resource)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("seed role grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id)
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assign role");
        libredev_server::authorization::invalidate_role_cache();
    }
}

async fn seed_person(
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

fn grants_by_principal(view: &Value) -> Vec<(String, String, Vec<String>)> {
    view["grants"]
        .as_array()
        .expect("grants array")
        .iter()
        .map(|grant| {
            (
                grant["principal_type"].as_str().expect("type").to_owned(),
                grant["principal_id"].as_str().expect("id").to_owned(),
                grant["actions"]
                    .as_array()
                    .expect("actions")
                    .iter()
                    .map(|a| a.as_str().expect("action str").to_owned())
                    .collect(),
            )
        })
        .collect()
}

fn user_body(principal: Uuid, actions: &[&str]) -> Value {
    json!({ "principal_type": "user", "principal_id": principal, "actions": actions })
}

// ---------------------------------------------------------------------------
// Workspace lane
// ---------------------------------------------------------------------------

#[tokio::test]
async fn owner_grants_reads_and_revokes() {
    let Some(f) = Fixture::start("sharing-owner-flow").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-flow").await;

    // Fresh workspace: owner sees an empty view they can manage.
    let (status, view) = f.get_permissions(&f.owner, workspace).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["grants"].as_array().expect("grants").len(), 0);
    assert_eq!(view["can_manage"], json!(true));
    assert_eq!(
        view["available_actions"],
        json!(["read", "connect", "start", "stop", "update", "delete"])
    );

    // Owner grants peer read + connect.
    let (status, view) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            user_body(f.peer.id, &["read", "connect"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        grants_by_principal(&view),
        vec![(
            "user".to_owned(),
            f.peer.id.to_string(),
            vec!["read".to_owned(), "connect".to_owned()]
        )]
    );
    let peer_grant = &view["grants"][0];
    assert_eq!(peer_grant["principal_name"], json!("peer"));
    // The seed user has no full name, so the display name renders empty;
    // a missing row would instead render the `deleted-<id>` placeholder.
    assert_eq!(peer_grant["principal_display_name"], json!(""));

    // PUT replaces the set.
    let (_, view) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(grants_by_principal(&view)[0].2, vec!["read".to_owned()]);

    // Targeted removal of read empties the entry (entry dropped).
    let (status, view) = f
        .delete_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "user", "principal_id": f.peer.id, "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["grants"].as_array().expect("grants").len(), 0);

    f.finish().await;
}

#[tokio::test]
async fn grant_takes_effect_for_the_recipient() {
    let Some(f) = Fixture::start("sharing-effect").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-effect").await;

    // Invisible to the org peer without a grant: 404, never 403.
    let (status, _) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read"]))
        .await;

    // The stored ACL now authorizes the peer: the permission view itself is
    // readable (Read on the row), but not manageable.
    let (status, view) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["can_manage"], json!(false));

    // A read-only peer cannot manage sharing (readable-but-ungranted -> 403).
    let (status, _) = f
        .put_workspace_permission(&f.peer, workspace, user_body(f.outsider.id, &["read"]))
        .await;
    // outsider is not org-eligible, but the Share gate rejects first.
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .delete_workspace_permission(&f.peer, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    f.finish().await;
}

#[tokio::test]
async fn whole_principal_revoke_removes_access() {
    let Some(f) = Fixture::start("sharing-revoke").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-revoke").await;
    f.put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read", "stop"]))
        .await;
    let (status, _) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::OK);

    let (status, view) = f
        .delete_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "user", "principal_id": f.peer.id }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["grants"].as_array().expect("grants").len(), 0);

    // Revoked: back to invisible.
    let (status, _) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn group_grants_fire_for_members() {
    let Some(f) = Fixture::start("sharing-group").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-group").await;
    let group = f.create_group(f.organization_id, "mates").await;
    f.join_group(&f.peer, group).await;

    let (status, view) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "group", "principal_id": group, "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(grants_by_principal(&view)[0].0, "group");

    let (status, _) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::OK, "group membership must fire the ACL");

    f.delete_workspace_permission(
        &f.owner,
        workspace,
        json!({ "principal_type": "group", "principal_id": group }),
    )
    .await;
    let (status, _) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn escalation_guard_limits_grants_to_held_actions() {
    let Some(f) = Fixture::start("sharing-escalation").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-escalate").await;

    // Seed an entry carrying `share` + `read` (reachable only by direct
    // seeding: the API vocabulary excludes share). Such a principal manages
    // the list but may only hand out actions they hold themselves.
    f.set_workspace_acl(
        workspace,
        json!({ f.peer.id.to_string(): ["read", "share"] }),
        json!({}),
    )
    .await;
    let (status, view) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["can_manage"], json!(true), "ACL share does manage");

    // Cannot mint `delete` (not held on this row)...
    let (status, view) = f
        .put_workspace_permission(&f.peer, workspace, user_body(f.owner.id, &["delete"]))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "must not grant unheld delete: {view}"
    );
    // ...but can hand out the held `read`...
    let (status, view) = f
        .put_workspace_permission(&f.peer, workspace, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK, "may grant held read: {view}");
    // ...and removals never require holding the removed action.
    let (status, _) = f
        .delete_workspace_permission(&f.peer, workspace, user_body(f.owner.id, &["delete"]))
        .await;
    assert_eq!(status, StatusCode::OK);

    // Narrow the peer's ACL to read only (via the owner): the share gate
    // closes and management answers 403.
    f.put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read"]))
        .await;
    let (status, view) = f.get_permissions(&f.peer, workspace).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["can_manage"], json!(false));
    let (status, _) = f
        .put_workspace_permission(&f.peer, workspace, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A pure role-granted `share` (no ACL) manages without even granting
    // visibility of its own...
    f.grant_role(
        &f.peer,
        f.organization_id,
        "workspace",
        "org",
        "allow",
        &["share"],
    )
    .await;
    // (read still holds via the ACL, so the view stays visible.)
    let (status, view) = f
        .put_workspace_permission(&f.peer, workspace, user_body(f.owner.id, &["update"]))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "role share without held update: {view}"
    );

    f.finish().await;
}

#[tokio::test]
async fn owner_denial_blocks_granting_that_action() {
    let Some(f) = Fixture::start("sharing-deny").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-deny").await;
    // Explicit org-level deny beats the owner floor per action.
    f.grant_role(
        &f.owner,
        f.organization_id,
        "workspace",
        "org",
        "deny",
        &["delete"],
    )
    .await;

    let (status, _) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["delete"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK);

    f.finish().await;
}

#[tokio::test]
async fn cross_organization_callers_get_not_found() {
    let Some(f) = Fixture::start("sharing-cross-org").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-cross").await;

    let (status, _) = f.get_permissions(&f.outsider, workspace).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .put_workspace_permission(&f.outsider, workspace, user_body(f.outsider.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Deployment owners can manage any row (site wildcard).
    let (status, view) = f
        .put_workspace_permission(
            &f.deployment_owner,
            workspace,
            user_body(f.peer.id, &["read"]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");

    f.finish().await;
}

#[tokio::test]
async fn principal_eligibility_is_org_bounded_and_non_leaking() {
    let Some(f) = Fixture::start("sharing-eligible").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-elig").await;

    // Cross-org user.
    let (status, view) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.outsider.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{view}");
    // Uniform envelope: unknown uuid answers identically (no existence leak).
    let (unknown_status, unknown_view) = f
        .put_workspace_permission(&f.owner, workspace, user_body(Uuid::now_v7(), &["read"]))
        .await;
    assert_eq!(unknown_status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown_view["message"], view["message"]);

    // Suspended member of the same org is not eligible.
    let (suspended_status, _) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(suspended_status, StatusCode::OK, "baseline active peer");
    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(f.peer.id)
        .execute(&f.pool)
        .await
        .expect("suspend peer");
    let (status, _) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["read", "stop"]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Cross-org group is rejected; an in-org group is accepted.
    let foreign_group = f.create_group(f.other_organization_id, "foreign").await;
    let (status, _) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "group", "principal_id": foreign_group, "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let local_group = f.create_group(f.organization_id, "local").await;
    let (status, view) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "group", "principal_id": local_group, "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");

    // Removals do not require eligibility: revoking the now-suspended peer
    // (whose entry predates suspension) still works.
    let (status, _) = f
        .delete_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "user", "principal_id": f.peer.id }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    f.finish().await;
}

#[tokio::test]
async fn validation_rejects_bad_documents() {
    let Some(f) = Fixture::start("sharing-validation").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-valid").await;

    // Aliases are never grantable through the API.
    for alias in ["*", "owner"] {
        let (status, _) = f
            .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &[alias]))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "alias {alias}");
    }
    // `create` is not a row-level workspace action; `share` is excluded.
    for action in ["create", "share", "teleport"] {
        let (status, _) = f
            .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &[action]))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "action {action}");
    }
    // Empty or missing actions on PUT.
    let (status, _) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "user", "principal_id": f.peer.id, "actions": [] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "user", "principal_id": f.peer.id }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Bad principal type / id.
    let (status, _) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "everyone", "principal_id": f.peer.id, "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .put_workspace_permission(
            &f.owner,
            workspace,
            json!({ "principal_type": "user", "principal_id": "not-a-uuid", "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    f.finish().await;
}

#[tokio::test]
async fn legacy_alias_entries_render_and_narrow() {
    let Some(f) = Fixture::start("sharing-alias").await else {
        return;
    };
    let workspace = f.create_workspace(&f.owner, "share-alias").await;
    f.set_workspace_acl(
        workspace,
        json!({ f.peer.id.to_string(): ["owner"] }),
        json!({}),
    )
    .await;

    let (_, view) = f.get_permissions(&f.owner, workspace).await;
    assert_eq!(grants_by_principal(&view)[0].2, vec!["owner".to_owned()]);

    // Targeted removal expands the alias to the vocabulary minus the action.
    let (status, view) = f
        .delete_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["delete"]))
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        grants_by_principal(&view)[0].2,
        vec!["read", "connect", "start", "stop", "update"]
    );

    // PUT replaces verbatim (alias gone, explicit vocabulary).
    let (_, view) = f
        .put_workspace_permission(&f.owner, workspace, user_body(f.peer.id, &["connect"]))
        .await;
    assert_eq!(grants_by_principal(&view)[0].2, vec!["connect".to_owned()]);

    f.finish().await;
}

// ---------------------------------------------------------------------------
// Template lane
// ---------------------------------------------------------------------------

#[tokio::test]
async fn template_owner_shares_and_revokes() {
    let Some(f) = Fixture::start("sharing-template-flow").await else {
        return;
    };
    let template = f.seed_template(&f.owner, "shared-tpl").await;

    // Invisible to the org peer until shared.
    let (status, _) = f.get_template_permissions(&f.peer, template).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, view) = f
        .put_template_permission(&f.owner, template, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["can_manage"], json!(true));
    assert_eq!(
        view["available_actions"],
        json!(["read", "update", "delete"])
    );

    // The ACL read now lets the peer view permissions (but not manage).
    let (status, view) = f.get_template_permissions(&f.peer, template).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["can_manage"], json!(false));
    let (status, _) = f
        .put_template_permission(&f.peer, template, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Row-level template vocabulary: `start` does not exist here.
    let (status, _) = f
        .put_template_permission(&f.owner, template, user_body(f.peer.id, &["start"]))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Revoke: back to invisible.
    let (status, view) = f
        .request(
            &f.owner,
            reqwest::Method::DELETE,
            &format!("/api/v1/templates/{template}/permissions"),
            Some(json!({ "principal_type": "user", "principal_id": f.peer.id })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["grants"].as_array().expect("grants").len(), 0);
    let (status, _) = f.get_template_permissions(&f.peer, template).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn template_permissions_enforce_pat_resource_scope() {
    let Some(f) = Fixture::start("sharing-template-pat-scope").await else {
        return;
    };
    let template_a = f.seed_template(&f.owner, "pat-a").await;
    let template_b = f.seed_template(&f.owner, "pat-b").await;
    let restricted = f
        .pat(&f.owner, &["read", "template:manage"], &[template_a])
        .await;

    let (status, _) = f.get_template_permissions(&restricted, template_a).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f.get_template_permissions(&restricted, template_b).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .put_template_permission(&restricted, template_a, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .put_template_permission(&restricted, template_b, user_body(f.peer.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .request(
            &restricted,
            reqwest::Method::DELETE,
            &format!("/api/v1/templates/{template_b}/permissions"),
            Some(json!({"principal_type": "user", "principal_id": f.peer.id})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A non-creator with share/read roles gets the same row-level boundary.
    f.grant_role(
        &f.peer,
        f.organization_id,
        "template",
        "org",
        "allow",
        &["share", "read"],
    )
    .await;
    let peer_pat = f
        .pat(&f.peer, &["read", "template:manage"], &[template_a])
        .await;
    let (status, _) = f.get_template_permissions(&peer_pat, template_a).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .put_template_permission(&peer_pat, template_a, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .put_template_permission(&peer_pat, template_b, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Empty machine scopes fail closed; a valid scoped machine token works.
    let service = f.service_account("service").await;
    f.grant_role(
        &service,
        f.organization_id,
        "template",
        "org",
        "allow",
        &["share", "read"],
    )
    .await;
    let empty = f.pat(&service, &[], &[]).await;
    let (status, _) = f.get_template_permissions(&empty, template_a).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .put_template_permission(&empty, template_a, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .request(
            &empty,
            reqwest::Method::DELETE,
            &format!("/api/v1/templates/{template_a}/permissions"),
            Some(json!({"principal_type": "user", "principal_id": f.owner.id})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let scoped = f
        .pat(&service, &["read", "template:manage"], &[template_a])
        .await;
    let (status, _) = f.get_template_permissions(&scoped, template_a).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .put_template_permission(&scoped, template_a, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f.get_template_permissions(&scoped, template_b).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = f
        .request(
            &restricted,
            reqwest::Method::DELETE,
            &format!("/api/v1/templates/{template_a}/permissions"),
            Some(json!({"principal_type": "user", "principal_id": f.peer.id})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .request(
            &restricted,
            reqwest::Method::DELETE,
            &format!("/api/v1/templates/{template_b}/permissions"),
            Some(json!({"principal_type": "user", "principal_id": f.peer.id})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn template_cross_org_and_escalation() {
    let Some(f) = Fixture::start("sharing-template-rbac").await else {
        return;
    };
    let template = f.seed_template(&f.owner, "guarded-tpl").await;

    // Out-of-org caller cannot see or manage.
    let (status, _) = f.get_template_permissions(&f.outsider, template).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .put_template_permission(&f.outsider, template, user_body(f.outsider.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Peer with role `template share` manages, but the guard blocks
    // handing out `update` until they hold it.
    f.grant_role(
        &f.peer,
        f.organization_id,
        "template",
        "org",
        "allow",
        &["share", "read"],
    )
    .await;
    let (status, _) = f
        .put_template_permission(&f.peer, template, user_body(f.owner.id, &["update"]))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, view) = f
        .put_template_permission(&f.peer, template, user_body(f.owner.id, &["read"]))
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");

    // Org-level eligibility applies here too: out-of-org group rejected.
    let foreign_group = f.create_group(f.other_organization_id, "foreign-tpl").await;
    let (status, _) = f
        .put_template_permission(
            &f.peer,
            template,
            json!({ "principal_type": "group", "principal_id": foreign_group, "actions": ["read"] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    f.finish().await;
}
