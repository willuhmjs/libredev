//! Real-Postgres authorization matrix for workspace and build handlers.
//!
//! Organization membership is deliberately present without grants in the
//! cross-user cases: membership alone must not expose or mutate a peer's
//! workspace. Owners, ACL recipients, org admins, and deployment owners each
//! receive access only through their respective facts and action grants.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use http::StatusCode;
use libredev_crypto::envelope::{Keyring, Purpose};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserStatus, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::secrets::atrest;
use libredev_server::{builds, workspaces};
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
    auth: AuthService,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    organization_id: Uuid,
    template_id: Uuid,
    owner: Actor,
    peer: Actor,
    outsider: Actor,
    admin: Actor,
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
            access_url: Some(url::Url::parse("http://authz.test/").expect("access url")),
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
        let admin = seed_person(
            &auth_store,
            &auth,
            &pool,
            "admin",
            Role::Member,
            &[organization_id],
        )
        .await;
        // No organization membership: only the deployment-owner site grant can
        // authorize this actor on the primary organization's workspace.
        let deployment_owner =
            seed_person(&auth_store, &auth, &pool, "root", Role::Owner, &[]).await;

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
        .bind(organization_id)
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{version_id}"))
        .bind(owner.id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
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
        .bind(organization_id)
        .bind(owner.id)
        .bind(import_job_id)
        .bind(file_id)
        .execute(&pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(version_id)
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed template");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.audit = Arc::new(
            libredev_server::audit::AuditRecorder::new(Arc::new(
                libredev_server::audit::SqlAuditStore::new(pool.clone()),
            ))
            .with_outbox(Arc::new(libredev_server::audit::AuditOutbox::new(
                pool.clone(),
            ))),
        );
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes_with_log_poll(Duration::from_millis(20)))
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
            auth,
            addr,
            server,
            organization_id,
            template_id,
            owner,
            peer,
            outsider,
            admin,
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

    async fn create_workspace(&self, actor: &Actor, name: &str) -> Value {
        let (status, value) = self
            .request(
                actor,
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": self.template_id })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create {name}: {value}");
        value
    }

    async fn post_build(
        &self,
        actor: &Actor,
        workspace: Uuid,
        transition: &str,
    ) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace}/builds"),
            Some(json!({ "transition": transition })),
        )
        .await
    }

    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id: actor.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("workspace-authz-{id}"),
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
            "INSERT INTO users
                 (id, username, email, status, login_type, is_service_account, hashed_password)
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

    async fn complete_latest_build(&self, workspace: Uuid) {
        let job_id: Uuid = sqlx::query_scalar(
            "SELECT j.id
               FROM workspace_builds b
               JOIN provisioner_jobs j ON j.id = b.job_id
              WHERE b.workspace_id = $1
              ORDER BY b.build_number DESC
              LIMIT 1",
        )
        .bind(workspace)
        .fetch_one(&self.pool)
        .await
        .expect("latest job id");
        sqlx::query("UPDATE provisioner_jobs SET completed_at = now(), error = '' WHERE id = $1")
            .bind(job_id)
            .execute(&self.pool)
            .await
            .expect("complete latest job");
    }

    async fn set_acl(&self, workspace: Uuid, user_acl: Value, group_acl: Value) {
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
        level: &str,
        effect: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("workspace-authz-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, $3, 'workspace', $4)",
            )
            .bind(role_id)
            .bind(level)
            .bind(effect)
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

    async fn add_membership(&self, actor: &Actor, organization: Uuid) {
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(actor.id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("add membership");
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn grant_group_acl(&self, actor: &Actor, workspace: Uuid, actions: &[&str]) {
        let group_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups (id, organization_id, name, display_name)
             VALUES ($1, $2, $3, 'Workspace peers')",
        )
        .bind(group_id)
        .bind(self.organization_id)
        .bind(format!("peers-{group_id}"))
        .execute(&self.pool)
        .await
        .expect("seed group");
        sqlx::query("INSERT INTO group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(actor.id)
            .bind(group_id)
            .execute(&self.pool)
            .await
            .expect("seed group membership");
        self.set_acl(
            workspace,
            json!({}),
            json!({ group_id.to_string(): actions }),
        )
        .await;
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn list_names(&self, actor: &Actor, query: &str) -> (Vec<String>, Option<String>) {
        let page = self
            .json_of(
                actor,
                reqwest::Method::GET,
                &format!("/api/v1/workspaces{query}"),
                None,
            )
            .await;
        let names = page["items"]
            .as_array()
            .expect("list items")
            .iter()
            .map(|item| item["name"].as_str().expect("workspace name").to_owned())
            .collect();
        let cursor = page["next_cursor"].as_str().map(str::to_owned);
        (names, cursor)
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

fn workspace_id(created: &Value) -> Uuid {
    Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("workspace uuid")
}

fn build_id(created: &Value) -> Uuid {
    Uuid::parse_str(created["latest_build"]["id"].as_str().expect("build id")).expect("build uuid")
}

fn acl_for(actor: &Actor, actions: &[&str]) -> Value {
    json!({ actor.id.to_string(): actions })
}

#[tokio::test]
async fn membership_does_not_expose_or_mutate_cross_user_workspaces_or_builds() {
    let Some(f) = Fixture::start("workspace_authz_membership").await else {
        return;
    };
    let created = f.create_workspace(&f.owner, "private").await;
    let workspace = workspace_id(&created);
    let build = build_id(&created);
    // Even an explicit share cannot cross the organization boundary. The
    // same-org peer has no ACL at all, covering both denial cases in one loop.
    f.set_acl(
        workspace,
        acl_for(&f.outsider, &["read", "stop"]),
        json!({}),
    )
    .await;

    for actor in [&f.peer, &f.outsider] {
        for path in [
            format!("/api/v1/workspaces/{workspace}"),
            format!("/api/v1/workspaces/{workspace}/builds"),
            format!("/api/v1/builds/{build}"),
            format!("/api/v1/builds/{build}/resources"),
            format!("/api/v1/builds/{build}/parameters"),
        ] {
            let (status, body) = f.request(actor, reqwest::Method::GET, &path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "GET {path}: {body}");
        }
        let (status, body) = f.post_build(actor, workspace, "stop").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "peer stop: {body}");
        let (status, body) = f
            .request(
                actor,
                reqwest::Method::DELETE,
                &format!("/api/v1/workspaces/{workspace}?orphan=true"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "peer delete: {body}");
        let (names, _) = f.list_names(actor, "").await;
        assert!(
            !names.contains(&"private".to_owned()),
            "list leaked: {names:?}"
        );
    }

    // The owner floor preserves legitimate ownership without any database role.
    let (status, _) = f
        .request(
            &f.owner,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .request(
            &f.owner,
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (names, _) = f.list_names(&f.owner, "").await;
    assert_eq!(names, ["private"]);

    f.complete_latest_build(workspace).await;
    let (status, body) = f.post_build(&f.owner, workspace, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "owner stop: {body}");
    f.finish().await;
}

#[tokio::test]
async fn build_parameters_route_is_mounted_and_redacts_for_authorized_readers_only() {
    let Some(f) = Fixture::start("workspace_authz_build_parameters").await else {
        return;
    };
    let created = f
        .json_of(
            &f.owner,
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "parameter-read",
                "template_id": f.template_id,
                "parameters": [
                    {"name": "region", "value": "visible-region"},
                    {"name": "token", "value": "token-secret-marker"}
                ]
            })),
        )
        .await;
    let build = build_id(&created);

    // Seal a real envelope for the sensitive row. The read projection must not
    // need to decrypt it: authorization and redaction happen before any value
    // could be returned to the caller.
    let keyring = Keyring::new(1, [7_u8; 32]);
    let (version, ciphertext) = atrest::seal(
        &keyring,
        "workspace_build_parameters",
        Uuid::now_v7(),
        Purpose::WorkspaceSecret,
        b"token-secret-marker",
    )
    .expect("seal parameter");
    let encrypted = atrest::encode_workspace_text(version, &ciphertext);
    sqlx::query(
        "UPDATE workspace_build_parameters
            SET value = $2, sensitive = true, key_version = $3
          WHERE workspace_build_id = $1 AND name = 'token'",
    )
    .bind(build)
    .bind(encrypted)
    .bind(1_i32)
    .execute(&f.pool)
    .await
    .expect("mark sensitive parameter");

    let path = format!("/api/v1/builds/{build}/parameters");
    let (status, body) = f.request(&f.owner, reqwest::Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::OK, "mounted owner read: {body}");
    assert!(!body.to_string().contains("token-secret-marker"));
    let region = body
        .as_array()
        .expect("parameter array")
        .iter()
        .find(|parameter| parameter["name"] == "region")
        .expect("region parameter");
    assert_eq!(region["value"], "visible-region");
    let token = body
        .as_array()
        .expect("parameter array")
        .iter()
        .find(|parameter| parameter["name"] == "token")
        .expect("token parameter");
    assert_eq!(token["value"], "<redacted>");

    for actor in [&f.peer, &f.outsider] {
        let (status, body) = f.request(actor, reqwest::Method::GET, &path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "cross-user read: {body}");
        assert!(!body.to_string().contains("token-secret-marker"));
    }
    f.finish().await;
}

#[tokio::test]
async fn acl_reads_lists_and_each_mutation_are_action_specific() {
    let Some(f) = Fixture::start("workspace_authz_acl_actions").await else {
        return;
    };
    f.create_workspace(&f.owner, "alpha").await;
    let bravo = f.create_workspace(&f.owner, "bravo").await;
    f.create_workspace(&f.peer, "charlie").await;
    let bravo_id = workspace_id(&bravo);
    let bravo_build = build_id(&bravo);
    f.complete_latest_build(bravo_id).await;
    f.set_acl(bravo_id, acl_for(&f.peer, &["read"]), json!({}))
        .await;

    for path in [
        format!("/api/v1/workspaces/{bravo_id}"),
        format!("/api/v1/workspaces/{bravo_id}/builds"),
        format!("/api/v1/builds/{bravo_build}"),
        format!("/api/v1/builds/{bravo_build}/resources"),
    ] {
        let (status, body) = f.request(&f.peer, reqwest::Method::GET, &path, None).await;
        assert_eq!(status, StatusCode::OK, "ACL GET {path}: {body}");
    }
    // Build authorization reloads current parent facts rather than trusting
    // the owner/org columns denormalized onto the build row.
    f.set_acl(bravo_id, json!({}), json!({})).await;
    let (status, _) = f
        .request(
            &f.peer,
            reqwest::Method::GET,
            &format!("/api/v1/builds/{bravo_build}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "revoked parent ACL");
    f.set_acl(bravo_id, acl_for(&f.peer, &["read"]), json!({}))
        .await;

    // Denied alpha sorts before readable bravo. It must not consume a page slot
    // or leak through a cursor; peer-owned charlie remains visible on page two.
    let (first, cursor) = f.list_names(&f.peer, "?limit=1").await;
    assert_eq!(first, ["bravo"]);
    let cursor = cursor.expect("second readable workspace");
    let (second, next) = f
        .list_names(&f.peer, &format!("?limit=1&after={cursor}"))
        .await;
    assert_eq!(second, ["charlie"]);
    assert!(next.is_none());
    let (owner_names, _) = f.list_names(&f.owner, "").await;
    assert_eq!(owner_names, ["alpha", "bravo"]);
    assert!(!owner_names.contains(&"charlie".to_owned()));

    // Read does not imply start, stop, update, or delete.
    for transition in ["start", "stop", "delete"] {
        let (status, body) = f.post_build(&f.peer, bravo_id, transition).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{transition}: {body}");
    }
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{bravo_id}?orphan=true"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "delete route: {body}");
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{bravo_id}/scheduling"),
            Some(json!({ "ttl_ms": 3_600_000_i64 })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "update route: {body}");

    // Stop and update grants work independently; start and delete remain denied.
    f.set_acl(
        bravo_id,
        acl_for(&f.peer, &["read", "stop", "update"]),
        json!({}),
    )
    .await;
    let (status, body) = f.post_build(&f.peer, bravo_id, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "ACL stop: {body}");
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{bravo_id}/scheduling"),
            Some(json!({ "ttl_ms": 3_600_000_i64 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "ACL update: {body}");
    for transition in ["start", "delete"] {
        let (status, body) = f.post_build(&f.peer, bravo_id, transition).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{transition}: {body}");
    }

    // Start is separate from stop/update and works after the prior job ends.
    f.complete_latest_build(bravo_id).await;
    f.set_acl(bravo_id, acl_for(&f.peer, &["read", "start"]), json!({}))
        .await;
    let (status, body) = f.post_build(&f.peer, bravo_id, "start").await;
    assert_eq!(status, StatusCode::CREATED, "ACL start: {body}");
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{bravo_id}/scheduling"),
            Some(json!({ "ttl_ms": 7_200_000_i64 })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "start implied update: {body}"
    );

    // Group ACLs use the same action-specific path.
    let grouped = f.create_workspace(&f.owner, "group-shared").await;
    let grouped_id = workspace_id(&grouped);
    f.grant_group_acl(&f.peer, grouped_id, &["read"]).await;
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{grouped_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "group ACL read: {body}");
    let (status, body) = f.post_build(&f.peer, grouped_id, "stop").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "group ACL stop: {body}");

    // Delete follows its own grant, and subsequent build reads follow the
    // now-deleted parent rather than stale build owner/org columns.
    let deleted = f.create_workspace(&f.owner, "delete-me").await;
    let deleted_id = workspace_id(&deleted);
    let deleted_build = build_id(&deleted);
    f.complete_latest_build(deleted_id).await;
    f.set_acl(deleted_id, acl_for(&f.peer, &["read", "delete"]), json!({}))
        .await;
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::GET,
            &format!("/api/v1/builds/{deleted_build}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "build before delete: {body}");
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{deleted_id}?orphan=true"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "ACL delete: {body}");
    let (status, _) = f
        .request(
            &f.peer,
            reqwest::Method::GET,
            &format!("/api/v1/builds/{deleted_build}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn list_authorization_scan_preserves_pages_across_batch_boundaries() {
    let Some(f) = Fixture::start("workspace_authz_list_batches").await else {
        return;
    };
    // Fill one complete candidate batch with rows the peer cannot read.
    sqlx::query(
        "INSERT INTO workspaces (organization_id, owner_id, template_id, name)
         SELECT $1, $2, $3, 'a-denied-' || lpad(g::text, 4, '0')
           FROM generate_series(1, 256) AS g",
    )
    .bind(f.organization_id)
    .bind(f.owner.id)
    .bind(f.template_id)
    .execute(&f.pool)
    .await
    .expect("seed denied candidate batch");
    let shared = f.create_workspace(&f.owner, "zshared").await;
    f.create_workspace(&f.peer, "zzown").await;
    f.set_acl(
        workspace_id(&shared),
        acl_for(&f.peer, &["read"]),
        json!({}),
    )
    .await;

    let (first, cursor) = f.list_names(&f.peer, "?limit=1").await;
    assert_eq!(first, ["zshared"]);
    let cursor = cursor.expect("peer-owned row on the next page");
    let (second, next) = f
        .list_names(&f.peer, &format!("?limit=1&after={cursor}"))
        .await;
    assert_eq!(second, ["zzown"]);
    assert!(next.is_none());
    f.finish().await;
}

#[tokio::test]
async fn org_and_deployment_admins_use_actual_grants_and_org_scope() {
    let Some(f) = Fixture::start("workspace_authz_admins").await else {
        return;
    };
    let created = f.create_workspace(&f.owner, "admined").await;
    let workspace = workspace_id(&created);
    let build = build_id(&created);
    f.complete_latest_build(workspace).await;

    // An org member with no role is not an administrator.
    let (status, _) = f
        .request(
            &f.admin,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (names, _) = f.list_names(&f.admin, "").await;
    assert!(names.is_empty());
    let (status, _) = f.post_build(&f.admin, workspace, "stop").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Org read grants item/build/list reads, but not mutations.
    f.grant_role(&f.admin, f.organization_id, "org", "allow", &["read"])
        .await;
    for path in [
        format!("/api/v1/workspaces/{workspace}"),
        format!("/api/v1/builds/{build}"),
    ] {
        let (status, body) = f.request(&f.admin, reqwest::Method::GET, &path, None).await;
        assert_eq!(status, StatusCode::OK, "org read {path}: {body}");
    }
    let (names, _) = f.list_names(&f.admin, "").await;
    assert_eq!(names, ["admined"]);
    let (status, body) = f.post_build(&f.admin, workspace, "stop").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read implied stop: {body}");

    // A separate actual stop grant permits the mutation; start/delete remain
    // denied. The deployment owner's built-in site grant covers the same row.
    f.grant_role(&f.admin, f.organization_id, "org", "allow", &["stop"])
        .await;
    let (status, body) = f.post_build(&f.admin, workspace, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "org stop: {body}");
    for transition in ["start", "delete"] {
        let (status, body) = f.post_build(&f.admin, workspace, transition).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "org {transition}: {body}");
    }
    let (status, body) = f
        .request(
            &f.deployment_owner,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "deployment read: {body}");
    let (names, _) = f.list_names(&f.deployment_owner, "").await;
    assert_eq!(names, ["admined"]);
    f.complete_latest_build(workspace).await;
    let (status, body) = f.post_build(&f.deployment_owner, workspace, "start").await;
    assert_eq!(status, StatusCode::CREATED, "deployment start: {body}");

    // An org-A role assigned to a user who is only an org-B member cannot vote.
    f.grant_role(&f.outsider, f.organization_id, "org", "allow", &["read"])
        .await;
    let (status, _) = f
        .request(
            &f.outsider,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Adding the real membership activates that same scoped role; it still
    // grants read only, not stop.
    f.add_membership(&f.outsider, f.organization_id).await;
    let (status, body) = f
        .request(
            &f.outsider,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "membership plus role: {body}");
    let (status, body) = f.post_build(&f.outsider, workspace, "stop").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "cross-org read implied stop: {body}"
    );

    f.finish().await;
}

#[tokio::test]
async fn explicit_org_deny_overrides_the_owner_floor_per_action() {
    let Some(f) = Fixture::start("workspace_authz_owner_deny").await else {
        return;
    };
    let created = f.create_workspace(&f.owner, "denied-stop").await;
    let workspace = workspace_id(&created);
    f.complete_latest_build(workspace).await;
    f.grant_role(&f.owner, f.organization_id, "org", "deny", &["stop"])
        .await;

    let (status, _) = f
        .request(
            &f.owner,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = f.post_build(&f.owner, workspace, "stop").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "owner deny: {body}");
    let (status, body) = f.post_build(&f.owner, workspace, "start").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "stop deny leaked to start: {body}"
    );

    f.grant_role(&f.owner, f.organization_id, "org", "deny", &["read"])
        .await;
    let (status, _) = f
        .request(
            &f.owner,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (names, _) = f.list_names(&f.owner, "").await;
    assert!(names.is_empty(), "denied owner row leaked: {names:?}");
    f.finish().await;
}

#[tokio::test]
async fn pat_resource_allowlist_covers_workspace_and_build_authorization() {
    let Some(f) = Fixture::start("workspace_authz_pat_resources").await else {
        return;
    };
    let alpha = f.create_workspace(&f.owner, "alpha").await;
    let bravo = f.create_workspace(&f.owner, "bravo").await;
    let alpha_id = workspace_id(&alpha);
    let bravo_id = workspace_id(&bravo);
    let alpha_build = build_id(&alpha);
    let bravo_build = build_id(&bravo);

    // The peer's role permits both rows. The PAT, rather than missing RBAC,
    // must be what hides bravo.
    f.grant_role(
        &f.peer,
        f.organization_id,
        "org",
        "allow",
        &["read", "update", "delete", "start", "stop", "share"],
    )
    .await;
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{bravo_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "role permits bravo: {body}");
    f.complete_latest_build(alpha_id).await;
    f.complete_latest_build(bravo_id).await;

    let restricted = f.pat(&f.peer, &["libredev:all"], &[alpha_id]).await;
    let page = f
        .json_of(
            &restricted,
            reqwest::Method::GET,
            "/api/v1/workspaces",
            None,
        )
        .await;
    let listed = page["items"]
        .as_array()
        .expect("list items")
        .iter()
        .map(|item| item["id"].as_str().expect("workspace id").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(listed, [alpha_id.to_string()], "bravo leaked into list");

    for path in [
        format!("/api/v1/workspaces/{alpha_id}"),
        format!("/api/v1/builds/{alpha_build}"),
    ] {
        let (status, body) = f
            .request(&restricted, reqwest::Method::GET, &path, None)
            .await;
        assert_eq!(status, StatusCode::OK, "allowlisted read {path}: {body}");
    }
    for path in [
        format!("/api/v1/workspaces/{bravo_id}"),
        format!("/api/v1/workspaces/{bravo_id}/builds"),
        format!("/api/v1/builds/{bravo_build}"),
        format!("/api/v1/builds/{bravo_build}/resources"),
    ] {
        let (status, body) = f
            .request(&restricted, reqwest::Method::GET, &path, None)
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "non-allowlisted read {path}: {body}"
        );
    }

    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{bravo_id}/scheduling"),
            Some(json!({ "ttl_ms": 3_600_000_i64 })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "bravo update: {body}");
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{bravo_id}?orphan=true"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "bravo delete: {body}");
    for transition in ["start", "stop"] {
        let (status, body) = f.post_build(&restricted, bravo_id, transition).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "bravo {transition}: {body}");
    }

    // The same credential retains all ordinary access to alpha.
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{alpha_id}/scheduling"),
            Some(json!({ "ttl_ms": 7_200_000_i64 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "alpha update: {body}");
    let (status, body) = f.post_build(&restricted, alpha_id, "start").await;
    assert_eq!(status, StatusCode::CREATED, "alpha start: {body}");
    f.complete_latest_build(alpha_id).await;
    let (status, body) = f.post_build(&restricted, alpha_id, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "alpha stop: {body}");

    // No resource entries means no resource restriction for a human PAT;
    // the coarse full scope still permits the same role-authorized read.
    let unrestricted = f.pat(&f.peer, &["libredev:all"], &[]).await;
    let (status, body) = f
        .request(
            &unrestricted,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{bravo_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unrestricted PAT: {body}");

    // Empty scopes remain empty: they do not become an unrestricted grant.
    let empty = f.pat(&f.peer, &[], &[]).await;
    let (status, _) = f
        .request(
            &empty,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{alpha_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty coarse scope");
    f.finish().await;
}

#[tokio::test]
async fn service_account_resource_allowlist_cannot_bypass_workspace_or_build_gates() {
    let Some(f) = Fixture::start("workspace_authz_service_account_resources").await else {
        return;
    };
    let alpha = f.create_workspace(&f.owner, "alpha").await;
    let bravo = f.create_workspace(&f.owner, "bravo").await;
    let alpha_id = workspace_id(&alpha);
    let bravo_id = workspace_id(&bravo);
    let bravo_build = build_id(&bravo);
    let machine = f.service_account("workspace-ci").await;
    f.grant_role(
        &machine,
        f.organization_id,
        "org",
        "allow",
        &["read", "update", "delete", "start", "stop", "share"],
    )
    .await;

    // An unrestricted machine PAT retains the intended role-authorized
    // access, proving that the restricted case below is a scope decision.
    let unrestricted = f.pat(&machine, &["libredev:all"], &[]).await;
    let (status, body) = f
        .request(
            &unrestricted,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{bravo_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unrestricted machine PAT: {body}");
    f.complete_latest_build(alpha_id).await;
    f.complete_latest_build(bravo_id).await;

    let restricted = f.pat(&machine, &["libredev:all"], &[alpha_id]).await;
    let page = f
        .json_of(
            &restricted,
            reqwest::Method::GET,
            "/api/v1/workspaces",
            None,
        )
        .await;
    let listed = page["items"]
        .as_array()
        .expect("list items")
        .iter()
        .map(|item| item["id"].as_str().expect("workspace id").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(listed, [alpha_id.to_string()], "machine bravo leaked");
    for path in [
        format!("/api/v1/workspaces/{bravo_id}"),
        format!("/api/v1/builds/{bravo_build}"),
    ] {
        let (status, body) = f
            .request(&restricted, reqwest::Method::GET, &path, None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "machine read {path}: {body}");
    }
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{bravo_id}/scheduling"),
            Some(json!({ "ttl_ms": 3_600_000_i64 })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "machine bravo update: {body}"
    );
    for transition in ["start", "stop"] {
        let (status, body) = f.post_build(&restricted, bravo_id, transition).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "machine bravo {transition}: {body}"
        );
    }

    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{alpha_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "machine alpha read: {body}");
    let (status, body) = f.post_build(&restricted, alpha_id, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "machine alpha stop: {body}");

    let empty = f.pat(&machine, &[], &[]).await;
    let (status, _) = f
        .request(
            &empty,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{alpha_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "empty machine scope");
    f.finish().await;
}

async fn stored_workspace_schedule(f: &Fixture, workspace: Uuid) -> (Option<String>, Option<i64>) {
    sqlx::query_as("SELECT autostart_cron, auto_stop_ttl_ms FROM workspaces WHERE id = $1")
        .bind(workspace)
        .fetch_one(&f.pool)
        .await
        .expect("stored workspace schedule")
}

async fn stored_default_schedule(f: &Fixture, user: Uuid) -> Option<String> {
    sqlx::query_scalar(
        "SELECT value FROM user_configs WHERE user_id = $1 AND key = 'default_workspace_schedule'",
    )
    .bind(user)
    .fetch_optional(&f.pool)
    .await
    .expect("stored default schedule")
}

fn ordered_workspace_ids(alpha: Uuid, bravo: Uuid) -> (Uuid, Uuid) {
    if alpha < bravo {
        (alpha, bravo)
    } else {
        (bravo, alpha)
    }
}

#[tokio::test]
async fn bulk_default_schedule_enforces_pat_resources_atomically() {
    let Some(f) = Fixture::start("workspace_authz_bulk_pat").await else {
        return;
    };
    f.grant_role(
        &f.owner,
        f.organization_id,
        "org",
        "allow",
        &["read", "update"],
    )
    .await;
    let alpha = f.create_workspace(&f.owner, "bulk-alpha").await;
    let bravo = f.create_workspace(&f.owner, "bulk-bravo").await;
    let alpha_id = workspace_id(&alpha);
    let bravo_id = workspace_id(&bravo);
    let (first_id, second_id) = ordered_workspace_ids(alpha_id, bravo_id);
    let first_before = stored_workspace_schedule(&f, first_id).await;
    let second_before = stored_workspace_schedule(&f, second_id).await;
    assert_eq!(stored_default_schedule(&f, f.owner.id).await, None);

    // The role grants permit both rows, but the PAT permits only the first.
    // The second row is encountered after the first update, proving that
    // denial rolls back that earlier write and the saved default too.
    let restricted = f
        .pat(&f.owner, &["read", "workspace:update"], &[first_id])
        .await;
    let update = json!({
        "autostart_schedule": "30 9 * * 1-5",
        "ttl_ms": 7_200_000_i64,
        "apply_to_existing_workspaces": true
    });
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(update.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "bulk denial: {body}");
    assert_eq!(stored_workspace_schedule(&f, first_id).await, first_before);
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    assert_eq!(stored_default_schedule(&f, f.owner.id).await, None);

    // An explicit exclusion is the skip mechanism. The allowlisted row is
    // updated and the non-allowlisted row is neither authorized nor changed.
    let mut excluded = update.clone();
    excluded["excluded_workspace_ids"] = json!([second_id]);
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(excluded),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bulk exclusion: {body}");
    let first_after = stored_workspace_schedule(&f, first_id).await;
    assert_eq!(first_after.0.as_deref(), Some("30 9 * * 1-5"));
    assert_eq!(first_after.1, Some(7_200_000));
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    let saved = stored_default_schedule(&f, f.owner.id)
        .await
        .expect("saved default after exclusion");
    let saved: Value = serde_json::from_str(&saved).expect("saved default JSON");
    assert_eq!(saved["apply_to_existing_workspaces"], true);
    assert_eq!(saved["excluded_workspace_ids"], json!([second_id]));

    // An unrestricted full-scope PAT retains the valid bulk update path for
    // both rows, and the ordinary owner session retains the direct route.
    // The exclusion from the previous save is cleared explicitly: omitted
    // fields now preserve the stored document, so an intended clear must
    // supply `excluded_workspace_ids: []` rather than leave the field out.
    let unrestricted = f.pat(&f.owner, &["libredev:all"], &[]).await;
    let (status, body) = f
        .request(
            &unrestricted,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(json!({
                "autostart_schedule": "0 10 * * *",
                "ttl_ms": 3_600_000_i64,
                "apply_to_existing_workspaces": true,
                "excluded_workspace_ids": []
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unrestricted bulk: {body}");
    for id in [first_id, second_id] {
        let stored = stored_workspace_schedule(&f, id).await;
        assert_eq!(stored.0.as_deref(), Some("0 10 * * *"));
        assert_eq!(stored.1, Some(3_600_000));
    }
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{second_id}/scheduling"),
            Some(json!({ "ttl_ms": 7_200_000_i64 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "valid owner direct route: {body}");

    // A readable owned row without an update grant follows the direct route's
    // 403 contract, and the default write is rolled back with the row write.
    let peer_workspace = f.create_workspace(&f.peer, "peer-bulk").await;
    let peer_id = workspace_id(&peer_workspace);
    let peer_before = stored_workspace_schedule(&f, peer_id).await;
    let (status, body) = f
        .request(
            &f.peer,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(json!({
                "autostart_schedule": "30 9 * * 1-5",
                "ttl_ms": 7_200_000_i64,
                "apply_to_existing_workspaces": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only bulk role: {body}");
    assert_eq!(stored_workspace_schedule(&f, peer_id).await, peer_before);
    assert_eq!(stored_default_schedule(&f, f.peer.id).await, None);
    f.finish().await;
}

#[tokio::test]
async fn bulk_default_schedule_locks_and_template_policy_roll_back() {
    let Some(f) = Fixture::start("workspace_authz_bulk_policy").await else {
        return;
    };
    f.grant_role(
        &f.owner,
        f.organization_id,
        "org",
        "allow",
        &["read", "update"],
    )
    .await;
    let alpha = f.create_workspace(&f.owner, "policy-alpha").await;
    let bravo = f.create_workspace(&f.owner, "policy-bravo").await;
    let (first_id, second_id) = ordered_workspace_ids(workspace_id(&alpha), workspace_id(&bravo));
    let first_before = stored_workspace_schedule(&f, first_id).await;
    let second_before = stored_workspace_schedule(&f, second_id).await;
    let original_default = json!({
        "autostart_schedule": "0 8 * * *",
        "ttl_ms": 60_000_i64
    })
    .to_string();
    sqlx::query(
        "INSERT INTO user_configs (user_id, key, value) VALUES ($1, 'default_workspace_schedule', $2)",
    )
    .bind(f.owner.id)
    .bind(&original_default)
    .execute(&f.pool)
    .await
    .expect("seed original default");
    let update = json!({
        "autostart_schedule": "30 9 * * 1-5",
        "ttl_ms": 7_200_000_i64,
        "apply_to_existing_workspaces": true
    });

    // Autostart lock: the first row is updated before the locked second row
    // rejects the request, and the whole transaction is rolled back.
    sqlx::query("UPDATE workspaces SET lock_autostart = true WHERE id = $1")
        .bind(second_id)
        .execute(&f.pool)
        .await
        .expect("lock autostart");
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(update.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "locked autostart: {body}");
    assert_eq!(stored_workspace_schedule(&f, first_id).await, first_before);
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    assert_eq!(
        stored_default_schedule(&f, f.owner.id).await.as_deref(),
        Some(original_default.as_str())
    );

    // Autostop lock has the same all-or-nothing contract.
    sqlx::query("UPDATE workspaces SET lock_autostart = false, lock_autostop = true WHERE id = $1")
        .bind(second_id)
        .execute(&f.pool)
        .await
        .expect("lock autostop");
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(update.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "locked autostop: {body}");
    assert_eq!(stored_workspace_schedule(&f, first_id).await, first_before);
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    assert_eq!(
        stored_default_schedule(&f, f.owner.id).await.as_deref(),
        Some(original_default.as_str())
    );

    // Template policy is also checked per workspace, rather than silently
    // skipping a field the template does not allow.
    sqlx::query("UPDATE workspaces SET lock_autostop = false WHERE id = $1")
        .bind(second_id)
        .execute(&f.pool)
        .await
        .expect("unlock autostop");
    sqlx::query("UPDATE templates SET allow_user_autostop = false WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("disallow autostop");
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(update.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "template policy: {body}");
    assert_eq!(stored_workspace_schedule(&f, first_id).await, first_before);
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    assert_eq!(
        stored_default_schedule(&f, f.owner.id).await.as_deref(),
        Some(original_default.as_str())
    );
    sqlx::query("UPDATE templates SET allow_user_autostop = true WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("restore autostop");

    // Exclusions bypass both authorization and policy for the skipped row.
    sqlx::query("UPDATE workspaces SET lock_autostart = true, lock_autostop = true WHERE id = $1")
        .bind(second_id)
        .execute(&f.pool)
        .await
        .expect("lock both schedules");
    let mut excluded = update;
    excluded["excluded_workspace_ids"] = json!([second_id]);
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(excluded),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "locked exclusion: {body}");
    assert_ne!(stored_workspace_schedule(&f, first_id).await, first_before);
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    f.finish().await;
}

#[tokio::test]
async fn bulk_default_schedule_database_fault_rolls_back_every_write() {
    let Some(f) = Fixture::start("workspace_authz_bulk_fault").await else {
        return;
    };
    f.grant_role(
        &f.owner,
        f.organization_id,
        "org",
        "allow",
        &["read", "update"],
    )
    .await;
    let alpha = f.create_workspace(&f.owner, "fault-alpha").await;
    let bravo = f.create_workspace(&f.owner, "fault-bravo").await;
    let (first_id, second_id) = ordered_workspace_ids(workspace_id(&alpha), workspace_id(&bravo));
    let first_before = stored_workspace_schedule(&f, first_id).await;
    let second_before = stored_workspace_schedule(&f, second_id).await;
    let original_default = json!({"autostart_schedule": "0 8 * * *"}).to_string();
    sqlx::query(
        "INSERT INTO user_configs (user_id, key, value) VALUES ($1, 'default_workspace_schedule', $2)",
    )
    .bind(f.owner.id)
    .bind(&original_default)
    .execute(&f.pool)
    .await
    .expect("seed original default");

    // A test-only trigger faults the second row after the first row has been
    // updated. No production fault hook or migration is needed.
    let function = format!("scheduling_fault_{}", Uuid::now_v7().simple());
    // Both interpolated values are generated identifiers/UUIDs, never request data.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected scheduling fault'; END;
         $$"
    )))
    .execute(&f.pool)
    .await
    .expect("create fault function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER scheduling_fault BEFORE UPDATE ON workspaces
         FOR EACH ROW WHEN (NEW.id = '{second_id}')
         EXECUTE FUNCTION {function}()"
    )))
    .execute(&f.pool)
    .await
    .expect("create fault trigger");
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            "/api/v1/users/me/workspace-schedule",
            Some(json!({
                "autostart_schedule": "30 9 * * 1-5",
                "ttl_ms": 7_200_000_i64,
                "apply_to_existing_workspaces": true
            })),
        )
        .await;
    assert!(status.is_server_error(), "injected fault: {status} {body}");
    assert_eq!(stored_workspace_schedule(&f, first_id).await, first_before);
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before
    );
    assert_eq!(
        stored_default_schedule(&f, f.owner.id).await.as_deref(),
        Some(original_default.as_str())
    );
    f.finish().await;
}

#[tokio::test]
async fn bulk_default_schedule_omitted_fields_preserve_scope_for_omitting_clients() {
    let Some(f) = Fixture::start("workspace_authz_bulk_merge").await else {
        return;
    };
    f.grant_role(
        &f.owner,
        f.organization_id,
        "org",
        "allow",
        &["read", "update"],
    )
    .await;
    let alpha = f.create_workspace(&f.owner, "merge-alpha").await;
    let bravo = f.create_workspace(&f.owner, "merge-bravo").await;
    let (first_id, second_id) = ordered_workspace_ids(workspace_id(&alpha), workspace_id(&bravo));
    let second_before = stored_workspace_schedule(&f, second_id).await;
    assert_eq!(stored_default_schedule(&f, f.owner.id).await, None);
    let path = "/api/v1/users/me/workspace-schedule";

    // Save a bulk-enabled default with an explicit exclusion; the included
    // row adopts the schedule inside the same transaction.
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            path,
            Some(json!({
                "autostart_schedule": "30 9 * * 1-5",
                "ttl_ms": 7_200_000_i64,
                "apply_to_existing_workspaces": true,
                "excluded_workspace_ids": [second_id]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bulk save: {body}");

    // The exact legacy body that previously erased the saved bulk scope and
    // exclusion list: a PUT that omits both fields must now preserve them,
    // and the preserved exclusion must keep its row skipped by the bulk pass.
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            path,
            Some(json!({
                "autostart_schedule": "0 10 * * *",
                "ttl_ms": 3_600_000_i64
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "legacy omitting body: {body}");
    let saved = stored_default_schedule(&f, f.owner.id)
        .await
        .expect("saved default after omitting PUT");
    let saved: Value = serde_json::from_str(&saved).expect("saved default JSON");
    assert_eq!(saved["apply_to_existing_workspaces"], true);
    assert_eq!(saved["excluded_workspace_ids"], json!([second_id]));
    let first_after = stored_workspace_schedule(&f, first_id).await;
    assert_eq!(first_after.0.as_deref(), Some("0 10 * * *"));
    assert_eq!(first_after.1, Some(3_600_000));
    assert_eq!(
        stored_workspace_schedule(&f, second_id).await,
        second_before,
        "the preserved exclusion must still be skipped"
    );

    // Malformed and not-owned exclusion ids are honest per-field validation
    // errors: every stored row and the saved default stay exactly as they
    // were, because the refusal happens before any write in the transaction.
    let saved_before = stored_default_schedule(&f, f.owner.id)
        .await
        .expect("saved default before invalid saves");
    let stranger = Uuid::now_v7();
    for invalid in [json!(["not-a-uuid"]), json!([stranger])] {
        let mut update = json!({ "autostart_schedule": "0 7 * * *" });
        update["excluded_workspace_ids"] = invalid;
        let (status, body) = f
            .request(&f.owner, reqwest::Method::PUT, path, Some(update))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "invalid exclusion: {body}");
        assert_eq!(body["validations"][0]["field"], "excluded_workspace_ids");
        assert_eq!(
            stored_default_schedule(&f, f.owner.id).await.as_deref(),
            Some(saved_before.as_str()),
            "a refused merge must not rewrite the stored default"
        );
        assert_eq!(stored_workspace_schedule(&f, first_id).await, first_after);
    }
    f.finish().await;
}

#[tokio::test]
async fn template_schedule_pat_allowlist_and_scope_matrix() {
    let Some(f) = Fixture::start("workspace_authz_template_schedule").await else {
        return;
    };
    let other_template = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by)
         SELECT $1, organization_id, 'dev-other', provisioner, active_version_id, created_by
         FROM templates WHERE id = $2",
    )
    .bind(other_template)
    .bind(f.template_id)
    .execute(&f.pool)
    .await
    .expect("seed second template");
    let first_path = format!("/api/v1/templates/{}/schedule", f.template_id);
    let second_path = format!("/api/v1/templates/{other_template}/schedule");

    // The unrestricted deployment owner is the valid baseline.
    let (status, body) = f
        .request(
            &f.deployment_owner,
            reqwest::Method::PUT,
            &second_path,
            Some(json!({ "autostop_requirement_weeks": 2 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "owner template update: {body}");

    let restricted = f
        .pat(
            &f.deployment_owner,
            &["read", "template:manage"],
            &[f.template_id],
        )
        .await;
    let (status, body) = f
        .request(&restricted, reqwest::Method::GET, &first_path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "allowlisted template read: {body}");
    assert_eq!(body["can_update"], true);
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            &first_path,
            Some(json!({ "autostart_block_days_of_week": 1 })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "allowlisted template update: {body}"
    );

    // B remains existence-hidden on read and cannot be mutated on write.
    let (status, body) = f
        .request(&restricted, reqwest::Method::GET, &second_path, None)
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign template read: {body}"
    );
    let (status, body) = f
        .request(
            &restricted,
            reqwest::Method::PUT,
            &second_path,
            Some(json!({ "autostart_block_days_of_week": 4 })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "foreign template write: {body}"
    );
    let second: (i64, i16) = sqlx::query_as(
        "SELECT autostop_requirement_weeks, autostart_block_days_of_week
         FROM templates WHERE id = $1",
    )
    .bind(other_template)
    .fetch_one(&f.pool)
    .await
    .expect("second template policy");
    assert_eq!(second, (2, 0));

    let read_only = f
        .pat(&f.deployment_owner, &["read"], &[f.template_id])
        .await;
    let (status, body) = f
        .request(&read_only, reqwest::Method::GET, &first_path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "read-only template read: {body}");
    assert_eq!(body["can_update"], false);
    let (status, _) = f
        .request(
            &read_only,
            reqwest::Method::PUT,
            &first_path,
            Some(json!({ "autostart_block_days_of_week": 2 })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only template write");

    let wrong_scope = f
        .pat(&f.deployment_owner, &["workspace:update"], &[f.template_id])
        .await;
    let (status, _) = f
        .request(&wrong_scope, reqwest::Method::GET, &first_path, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong template read scope");

    let unrestricted = f
        .pat(&f.deployment_owner, &["read", "template:manage"], &[])
        .await;
    let (status, body) = f
        .request(
            &unrestricted,
            reqwest::Method::PUT,
            &second_path,
            Some(json!({ "autostop_requirement_weeks": 3 })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unrestricted template update: {body}"
    );
    let (status, body) = f
        .request(&unrestricted, reqwest::Method::GET, &second_path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "unrestricted template read: {body}");
    assert_eq!(body["autostop_requirement_weeks"], 3);
    f.finish().await;
}

async fn deployment_setting_values(f: &Fixture) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT value FROM settings
         WHERE key IN ('allow_custom_quiet_hours', 'default_quiet_hours_schedule')
         ORDER BY key",
    )
    .fetch_all(&f.pool)
    .await
    .expect("deployment quiet-hours settings")
}

#[tokio::test]
async fn deployment_quiet_hours_requires_scope_and_deployment_rbac() {
    let Some(f) = Fixture::start("workspace_authz_deployment_quiet").await else {
        return;
    };
    let path = "/api/v1/deployment/quiet-hours";
    let update = json!({
        "schedule": "CRON_TZ=UTC 0 2 * * *",
        "allow_custom": true
    });

    // Full session scope does not replace deployment-resource RBAC.
    for method in [reqwest::Method::GET, reqwest::Method::PUT] {
        let (status, body) = f
            .request(
                &f.owner,
                method.clone(),
                path,
                (method == reqwest::Method::PUT).then(|| update.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "member quiet-hours: {body}");
    }
    assert!(deployment_setting_values(&f).await.is_empty());

    // A read-only owner PAT can read but cannot write; a workspace-only scope
    // cannot read or write deployment settings.
    let read_only = f.pat(&f.deployment_owner, &["read"], &[]).await;
    let (status, body) = f
        .request(&read_only, reqwest::Method::GET, path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "read-only deployment read: {body}");
    let (status, _) = f
        .request(&read_only, reqwest::Method::PUT, path, Some(update.clone()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only deployment write");
    let wrong_scope = f.pat(&f.deployment_owner, &["workspace:update"], &[]).await;
    for method in [reqwest::Method::GET, reqwest::Method::PUT] {
        let (status, _) = f
            .request(
                &wrong_scope,
                method.clone(),
                path,
                (method == reqwest::Method::PUT).then(|| update.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "wrong deployment scope");
    }

    // Even a full-scope owner PAT pinned to unrelated resource IDs cannot
    // authorize this ID-less global pseudo-resource.
    let restricted = f
        .pat(&f.deployment_owner, &["libredev:all"], &[f.template_id])
        .await;
    for method in [reqwest::Method::GET, reqwest::Method::PUT] {
        let (status, body) = f
            .request(
                &restricted,
                method.clone(),
                path,
                (method == reqwest::Method::PUT).then(|| update.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "restricted owner: {body}");
    }
    // The new narrow write scope is also fail-closed when its resource
    // allow-list does not include this global pseudo-resource.
    let restricted_narrow = f
        .pat(
            &f.deployment_owner,
            &["deployment:update"],
            &[f.template_id],
        )
        .await;
    let (status, body) = f
        .request(
            &restricted_narrow,
            reqwest::Method::PUT,
            path,
            Some(update.clone()),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "restricted narrow owner: {body}"
    );
    assert!(deployment_setting_values(&f).await.is_empty());

    // Unrestricted owner PAT and session regressions still read and write.
    let unrestricted = f.pat(&f.deployment_owner, &["libredev:all"], &[]).await;
    let (status, body) = f
        .request(
            &unrestricted,
            reqwest::Method::PUT,
            path,
            Some(update.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unrestricted owner write: {body}");
    let narrow_write = f
        .pat(&f.deployment_owner, &["deployment:update"], &[])
        .await;
    let (status, body) = f
        .request(
            &narrow_write,
            reqwest::Method::PUT,
            path,
            Some(update.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "narrow owner write: {body}");
    let (status, body) = f
        .request(&f.deployment_owner, reqwest::Method::GET, path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "owner session read: {body}");
    assert_eq!(body["raw_schedule"], "CRON_TZ=UTC 0 2 * * *");

    // A non-owner with explicit site deployment read/update grants is also
    // authorized, proving the route no longer checks Role::Owner alone.
    let role = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, NULL, $2)")
        .bind(role)
        .bind(format!("deployment-quiet-{role}"))
        .execute(&f.pool)
        .await
        .expect("seed deployment quiet-hours role");
    for action in ["read", "update"] {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'site', 'allow', 'deployment', $2)",
        )
        .bind(role)
        .bind(action)
        .execute(&f.pool)
        .await
        .expect("grant deployment quiet-hours action");
    }
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id)
         VALUES ($1, $2, $3)",
    )
    .bind(role)
    .bind(f.owner.id)
    .bind(Uuid::nil())
    .execute(&f.pool)
    .await
    .expect("assign deployment quiet-hours role");
    libredev_server::authorization::invalidate_role_cache();
    let delegated = f.pat(&f.owner, &["deployment:update"], &[]).await;
    let (status, body) = f
        .request(
            &delegated,
            reqwest::Method::PUT,
            path,
            Some(json!({
                "schedule": "CRON_TZ=UTC 0 3 * * *",
                "allow_custom": false
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delegated deployment write: {body}");
    assert_eq!(deployment_setting_values(&f).await.len(), 2);
    f.finish().await;
}

#[tokio::test]
async fn user_quiet_hours_delegation_requires_rbac_and_audits_only_changes() {
    let Some(f) = Fixture::start("workspace_authz_user_quiet_hours").await else {
        return;
    };
    let foreign_path = "/api/v1/users/owner/quiet-hours";
    let self_path = "/api/v1/users/me/quiet-hours";
    let schedule = json!({"schedule": "CRON_TZ=UTC 0 4 * * *"});

    // The delegated scope does not replace the original self-service scope.
    let peer_manage = f.pat(&f.peer, &["user:manage"], &[]).await;
    let (status, _) = f
        .request(
            &peer_manage,
            reqwest::Method::PUT,
            self_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let peer_workspace = f.pat(&f.peer, &["workspace:update"], &[]).await;
    let (status, body) = f
        .request(
            &peer_workspace,
            reqwest::Method::PUT,
            self_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "self-service write: {body}");

    // A narrow scope without an explicit user grant cannot act for another
    // user, and an unrelated mutation scope is rejected before RBAC.
    let (status, _) = f
        .request(
            &peer_manage,
            reqwest::Method::PUT,
            foreign_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "cross-user without grant");
    let wrong_scope = f.pat(&f.admin, &["workspace:update"], &[]).await;
    let (status, _) = f
        .request(
            &wrong_scope,
            reqwest::Method::PUT,
            foreign_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong delegated scope");

    let role = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, NULL, $2)")
        .bind(role)
        .bind(format!("user-quiet-hours-{role}"))
        .execute(&f.pool)
        .await
        .expect("seed user quiet-hours role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, 'site', 'allow', 'user', 'update')",
    )
    .bind(role)
    .execute(&f.pool)
    .await
    .expect("grant user quiet-hours update");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id)
         VALUES ($1, $2, $3)",
    )
    .bind(role)
    .bind(f.admin.id)
    .bind(Uuid::nil())
    .execute(&f.pool)
    .await
    .expect("assign user quiet-hours role");
    libredev_server::authorization::invalidate_role_cache();

    // A concrete resource allow-list must include the target user, not merely
    // some other user or organization row.
    let pinned = f.pat(&f.admin, &["user:manage"], &[f.peer.id]).await;
    let (status, _) = f
        .request(
            &pinned,
            reqwest::Method::PUT,
            foreign_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "wrong target resource pin");

    let delegated = f.pat(&f.admin, &["user:manage"], &[]).await;
    let (status, body) = f
        .request(
            &delegated,
            reqwest::Method::PUT,
            foreign_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delegated write: {body}");
    assert_eq!(body["raw_schedule"], "CRON_TZ=UTC 0 4 * * *");
    assert_eq!(body["user_set"], true);

    // Update permission alone does not silently widen cross-user reads.
    let (status, _) = f
        .request(&delegated, reqwest::Method::GET, foreign_path, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "update-only delegated read");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, 'site', 'allow', 'user', 'read')",
    )
    .bind(role)
    .execute(&f.pool)
    .await
    .expect("grant user quiet-hours read");
    libredev_server::authorization::invalidate_role_cache();
    let (status, body) = f
        .request(&delegated, reqwest::Method::GET, foreign_path, None)
        .await;
    assert_eq!(status, StatusCode::OK, "delegated read: {body}");
    assert_eq!(body["raw_schedule"], "CRON_TZ=UTC 0 4 * * *");

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_type = 'user' AND resource_id = $1
           AND additional_values -> 'additional_fields' ->> 'kind'
               = 'delegated_quiet_hours_update'",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("delegated audit count");
    assert_eq!(audit_count, 1);
    let actor: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM audit_logs
         WHERE resource_type = 'user' AND resource_id = $1
           AND additional_values -> 'additional_fields' ->> 'kind'
               = 'delegated_quiet_hours_update'",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("delegated audit actor");
    assert_eq!(
        actor, f.admin.id,
        "operator, not target user, must be actor"
    );
    let target: String = sqlx::query_scalar(
        "SELECT resource_target FROM audit_logs
         WHERE resource_type = 'user' AND resource_id = $1
           AND additional_values -> 'additional_fields' ->> 'kind'
               = 'delegated_quiet_hours_update'",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("delegated audit target");
    assert_eq!(target, "owner");
    let additional: Value = sqlx::query_scalar(
        "SELECT additional_values -> 'additional_fields' FROM audit_logs
         WHERE resource_type = 'user' AND resource_id = $1
           AND additional_values -> 'additional_fields' ->> 'kind'
               = 'delegated_quiet_hours_update'",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("delegated audit fields");
    assert_eq!(additional["target_user_id"], f.owner.id.to_string());
    assert_eq!(additional["previous_schedule"], "");
    assert_eq!(additional["schedule"], "CRON_TZ=UTC 0 4 * * *");
    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_export_outbox o
         JOIN audit_logs a ON a.id = o.audit_id
         WHERE a.resource_type = 'user' AND a.resource_id = $1",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("audit outbox count");
    assert_eq!(outbox_count, 1);

    // Replaying the normalized value is a true no-op: no timestamp change and
    // no second audit/outbox event.
    let updated_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT updated_at FROM users WHERE id = $1")
            .bind(f.owner.id)
            .fetch_one(&f.pool)
            .await
            .expect("target updated_at");
    let (status, _) = f
        .request(
            &delegated,
            reqwest::Method::PUT,
            foreign_path,
            Some(schedule.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let replayed_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT updated_at FROM users WHERE id = $1")
            .bind(f.owner.id)
            .fetch_one(&f.pool)
            .await
            .expect("replayed updated_at");
    assert_eq!(replayed_at, updated_at);
    let replay_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_type = 'user' AND resource_id = $1
           AND additional_values -> 'additional_fields' ->> 'kind'
               = 'delegated_quiet_hours_update'",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("replay audit count");
    assert_eq!(replay_audit_count, 1);

    // Deployment policy still wins over delegated RBAC and leaves the prior
    // value and audit trail untouched.
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES ('allow_custom_quiet_hours', 'false', now())
         ON CONFLICT (key) DO UPDATE SET value = 'false', updated_at = now()",
    )
    .execute(&f.pool)
    .await
    .expect("disable custom quiet hours");
    let (status, _) = f
        .request(
            &delegated,
            reqwest::Method::PUT,
            foreign_path,
            Some(json!({"schedule": "CRON_TZ=UTC 0 5 * * *"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "deployment policy denial");
    let stored: String = sqlx::query_scalar("SELECT quiet_hours_schedule FROM users WHERE id = $1")
        .bind(f.owner.id)
        .fetch_one(&f.pool)
        .await
        .expect("stored quiet hours");
    assert_eq!(stored, "CRON_TZ=UTC 0 4 * * *");
    let final_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_type = 'user' AND resource_id = $1
           AND additional_values -> 'additional_fields' ->> 'kind'
               = 'delegated_quiet_hours_update'",
    )
    .bind(f.owner.id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("final audit count");
    assert_eq!(final_audit_count, 1);
    f.finish().await;
}
