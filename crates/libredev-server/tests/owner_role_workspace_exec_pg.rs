//! Real-Postgres matrix for `disable_owner_role_workspace_execution`.
//!
//! With the deployment setting on, the owner role loses its site-wide
//! workspace `connect` reach — through BOTH sources of that privilege: the
//! injected `deployment_owner` wildcard and the seeded system `owner` role's
//! mirror wildcard grant (which the resolver rewrites pair-free under the
//! flag). Everything else the owner role holds is untouched, and every
//! non-owner authority path is byte-identical:
//!
//! * owner-role users cannot connect to FOREIGN workspaces (terminal
//!   ticket and SSH transport both refuse);
//! * owner-role users keep connecting to their OWN workspaces;
//! * owner-role users keep every other deployment privilege;
//! * ordinary workspace owners keep their own-row connect (User-level
//!   owner floors);
//! * delegated organization administrators keep their granted connect;
//! * an explicit deny still outranks a lower-level allow (ladder
//!   semantics unchanged by the expansion);
//! * PAT resource-scope intersection keeps applying: an allow-list is a
//!   ceiling, never a grant, and removing the role's connect is not undone
//!   by listing the workspace in the token.
//!
//! This binary runs EVERY fixture with the flag set: the authorization
//! resolver latch is process-global and synced from each fixture's
//! configuration by the authentication middleware, so mixed postures in one
//! binary would race. The default (flag-off) posture — today's behavior —
//! is the one every other suite in the repository runs under.

use std::collections::HashMap;
use std::net::SocketAddr;

use async_trait::async_trait;
use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::ApiError;
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authorization::Authz;
use libredev_server::router::api_router_with_auth;
use libredev_server::terminal::{
    AgentWorkspace, TerminalService, UnavailablePtyDial, WorkspaceDirectory,
};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

const ZONE: &str = "apps.example.com";
/// The site-scope assignment sentinel (same zero UUID the bootstrap lane
/// uses for `role_assignments.organization_id` on site roles).
const SITE_SENTINEL: Uuid = Uuid::nil();

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct MapDirectory {
    workspaces: HashMap<Uuid, AgentWorkspace>,
}

#[async_trait]
impl WorkspaceDirectory for MapDirectory {
    async fn workspace_for_agent(&self, agent_id: Uuid) -> Result<AgentWorkspace, ApiError> {
        self.workspaces
            .get(&agent_id)
            .copied()
            .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
    }
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    auth: AuthService,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    /// Coarse `Role::Owner` principal holding the seeded system owner role.
    owner_role: Actor,
    /// Ordinary member owning `workspace_home`.
    member: Actor,
    /// Member with a delegated organization `connect` grant.
    delegate: Actor,
    /// Member with an org `connect` grant under a site-level explicit deny.
    denied: Actor,
    workspace_own: Uuid,
    workspace_home: Uuid,
    agent_own: Uuid,
    agent_home: Uuid,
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
            .max_connections(8)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://control.test/").expect("access url")),
            wildcard_domain: Some(format!("*.{ZONE}")),
            disable_owner_role_workspace_execution: true,
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(libredev_server::authn::InMemoryAuthStore::new());
        let store_handle: Arc<dyn AuthStore> = auth_store.clone();
        let auth = AuthService::with_store(store_handle, &config);

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
            .bind(organization_id)
            .bind(format!("org-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");

        let owner_role = Self::make_user(&auth_store, &auth, &pool, &format!("oroot-{tag}"), Role::Owner).await;
        let member = Self::make_user(&auth_store, &auth, &pool, &format!("member-{tag}"), Role::Member).await;
        let delegate = Self::make_user(&auth_store, &auth, &pool, &format!("delegate-{tag}"), Role::Member).await;
        let denied = Self::make_user(&auth_store, &auth, &pool, &format!("denied-{tag}"), Role::Member).await;
        for actor in [&owner_role, &member, &delegate, &denied] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(actor.id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }

        // The seeded system owner role, exactly the shape
        // `users::bootstrap::ensure_owner_role` produces: a site-scope
        // system role named `owner` whose single wildcard grant mirrors the
        // injected deployment-owner privilege.
        Self::seed_system_owner_role(&pool, owner_role.id).await;

        // Delegated organization admin: org-level workspace connect allow.
        Self::grant_org_role(
            &pool,
            organization_id,
            delegate.id,
            "delegate-connect",
            &[("allow", "workspace", "connect"), ("allow", "workspace", "read")],
        )
        .await;
        // Org allow PLUS a site-scope explicit deny on the same pair: the
        // ladder must keep the deny in charge.
        Self::grant_org_role(
            &pool,
            organization_id,
            denied.id,
            "denied-connect",
            &[("allow", "workspace", "connect"), ("allow", "workspace", "read")],
        )
        .await;
        Self::grant_site_role(
            &pool,
            denied.id,
            &format!("denied-site-{tag}"),
            &[("deny", "workspace", "connect")],
        )
        .await;

        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, created_by, max_port_sharing_level)
             VALUES ($1, $2, $3, 'terraform'::provisioner_type, $4, 'public')",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(format!("template-{tag}"))
        .bind(member.id)
        .execute(&pool)
        .await
        .expect("seed template");

        // `workspace_home` belongs to the ordinary member; the owner-role
        // principal is a foreigner there. It is also the delegate's and the
        // denied user's target.
        let (workspace_home, agent_home) =
            Self::seed_workspace(&pool, organization_id, &member, template_id, "home").await;
        // `workspace_own` belongs to the owner-role user: its own-row
        // floor must survive the flag.
        let (workspace_own, agent_own) =
            Self::seed_workspace(&pool, organization_id, &owner_role, template_id, "own").await;

        let mut workspaces = HashMap::new();
        for (agent, workspace, owner) in [
            (agent_home, workspace_home, member.id),
            (agent_own, workspace_own, owner_role.id),
        ] {
            workspaces.insert(
                agent,
                AgentWorkspace {
                    workspace_id: workspace,
                    organization_id,
                    owner_id: owner,
                },
            );
        }

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state = state.with_terminal(Arc::new(
            TerminalService::builder()
                .transport(Arc::new(UnavailablePtyDial))
                .authorizer(Arc::new(
                    libredev_server::terminal::RbacTerminalAuthorizer::new(
                        Arc::new(MapDirectory { workspaces }),
                        Authz::new(pool.clone()),
                    ),
                ))
                .build(),
        ));
        let app = Router::new()
            .nest("/api/v1", api_router_with_auth(&state, auth.clone()))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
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
            owner_role,
            member,
            delegate,
            denied,
            workspace_own,
            workspace_home,
            agent_own,
            agent_home,
        })
    }

    async fn make_user(
        auth_store: &Arc<libredev_server::authn::InMemoryAuthStore>,
        auth: &AuthService,
        pool: &PgPool,
        username: &str,
        role: Role,
    ) -> Actor {
        let record = auth_store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "not-a-password-hash",
                role,
            )
            .await
            .expect("create auth user");
        sqlx::query(
            "INSERT INTO users (id, username, email, name, status)
             VALUES ($1, $2, $3, $2, 'active')",
        )
        .bind(record.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user row");
        let issued = auth
            .issue_session(&record, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        Actor {
            id: record.id,
            token: issued.token,
        }
    }

    async fn seed_system_owner_role(pool: &PgPool, user_id: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system)
             VALUES ($1, NULL, 'owner', 'Owner', TRUE)",
        )
        .bind(role_id)
        .execute(pool)
        .await
        .expect("seed owner role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'site', 'allow', '*', '*')",
        )
        .bind(role_id)
        .execute(pool)
        .await
        .expect("seed owner wildcard grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(SITE_SENTINEL)
        .execute(pool)
        .await
        .expect("assign owner role");
    }

    async fn grant_org_role(
        pool: &PgPool,
        organization_id: Uuid,
        user_id: Uuid,
        name: &str,
        grants: &[(&str, &str, &str)],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system)
             VALUES ($1, $2, $3, $3, FALSE)",
        )
        .bind(role_id)
        .bind(organization_id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed org role");
        for (effect, resource_type, action) in grants {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'org', $2, $3, $4)",
            )
            .bind(role_id)
            .bind(effect)
            .bind(resource_type)
            .bind(action)
            .execute(pool)
            .await
            .expect("seed org grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(pool)
        .await
        .expect("assign org role");
    }

    async fn grant_site_role(pool: &PgPool, user_id: Uuid, name: &str, grants: &[(&str, &str, &str)]) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system)
             VALUES ($1, NULL, $2, $2, FALSE)",
        )
        .bind(role_id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed site role");
        for (effect, resource_type, action) in grants {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'site', $2, $3, $4)",
            )
            .bind(role_id)
            .bind(effect)
            .bind(resource_type)
            .bind(action)
            .execute(pool)
            .await
            .expect("seed site grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(SITE_SENTINEL)
        .execute(pool)
        .await
        .expect("assign site role");
    }

    #[allow(clippy::too_many_lines)] // straight-line seed chain mirroring production joins
    async fn seed_workspace(
        pool: &PgPool,
        organization_id: Uuid,
        owner: &Actor,
        template_id: Uuid,
        name: &str,
    ) -> (Uuid, Uuid) {
        let workspace_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let agent_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(template_id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(Uuid::now_v7())
        .bind(owner.id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, first_connected_at)
             VALUES ($1, $2, 'main', $3, 'amd64', 'linux', now())",
        )
        .bind(agent_id)
        .bind(resource_id)
        .bind(agent_id.as_bytes().as_slice())
        .execute(pool)
        .await
        .expect("seed agent");
        (workspace_id, agent_id)
    }

    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
        let mut canonical_scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect::<Vec<_>>();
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
                    name: format!("ownerexec-pat-{id}"),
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
        Actor { id: actor.id, token }
    }

    async fn post_ticket(&self, bearer: &str, agent: Uuid) -> (StatusCode, String) {
        let response = reqwest::Client::new()
            .post(format!(
                "http://{}/api/v1/agents/{agent}/terminal/ticket",
                self.addr
            ))
            .bearer_auth(bearer)
            .json(&json!({}))
            .send()
            .await
            .expect("ticket request");
        let status = response.status();
        (status, response.text().await.unwrap_or_default())
    }

    async fn get(&self, bearer: &str, path: &str) -> (StatusCode, String) {
        let response = reqwest::Client::new()
            .get(format!("http://{}{path}", self.addr))
            .bearer_auth(bearer)
            .send()
            .await
            .expect("request");
        let status = response.status();
        (status, response.text().await.unwrap_or_default())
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
}

#[tokio::test]
async fn owner_role_loses_foreign_workspace_connect_on_every_transport() {
    let Some(fx) = Fixture::start("ownerexec-foreign").await else {
        return;
    };
    // The owner-role principal is a foreigner in `workspace_home`: the
    // injected wildcard is expanded pair-free, the seeded owner role's
    // mirror wildcard is rewritten pair-free, and the terminal/SSH
    // owner-role shortcuts are gated — so every connect entry refuses.
    let (status, body) = fx.post_ticket(&fx.owner_role.token, fx.agent_home).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "foreign ticket: {body}");
    let (status, body) = fx
        .get(
            &fx.owner_role.token,
            &format!("/api/v1/agents/{}/ssh", fx.agent_home),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "foreign ssh: {body}");
    let (status, body) = fx
        .get(
            &fx.owner_role.token,
            &format!("/api/v1/agents/{}/listen?port=8080", fx.agent_home),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "foreign listen: {body}");
    // Listing the foreign workspace in a connection:use PAT is a ceiling,
    // never a grant: with the role reach removed, intersection denies.
    let listed = fx
        .pat(&fx.owner_role, &["connection:use"], &[fx.workspace_home])
        .await;
    let (status, body) = fx.post_ticket(&listed.token, fx.agent_home).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "allow-listed foreign ticket: {body}");
    fx.finish().await;
}

#[tokio::test]
async fn owner_role_keeps_own_workspace_and_everything_else() {
    let Some(fx) = Fixture::start("ownerexec-own").await else {
        return;
    };
    // Own workspace: the workspace-owner floor is independent of the flag.
    let (status, body) = fx.post_ticket(&fx.owner_role.token, fx.agent_own).await;
    assert_eq!(status, StatusCode::OK, "own ticket: {body}");
    let (status, _) = fx
        .get(
            &fx.owner_role.token,
            &format!("/api/v1/agents/{}/ssh", fx.agent_own),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "own ssh upgrade step");

    // Everything except workspace connect survives: site administration
    // surfaces (user listing, audit log) answer for the owner role exactly
    // as before the setting.
    let (status, body) = fx.get(&fx.owner_role.token, "/api/v1/users").await;
    assert_eq!(status, StatusCode::OK, "owner-role user listing: {body}");
    let (status, body) = fx.get(&fx.owner_role.token, "/api/v1/auditlogs").await;
    assert_eq!(status, StatusCode::OK, "owner-role audit read: {body}");
    // Reading the foreign workspace itself is also untouched — only the
    // EXECUTION half of the owner role is removed.
    let (status, body) = fx
        .get(
            &fx.owner_role.token,
            &format!("/api/v1/workspaces/{}", fx.workspace_home),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "owner-role workspace read: {body}");
    fx.finish().await;
}

#[tokio::test]
async fn delegated_admins_and_workspace_owners_are_untouched() {
    let Some(fx) = Fixture::start("ownerexec-delegated").await else {
        return;
    };
    // Ordinary workspace owner: own-row connect through the User-level
    // owner floor keeps working under the flag.
    let (status, body) = fx.post_ticket(&fx.member.token, fx.agent_home).await;
    assert_eq!(status, StatusCode::OK, "workspace owner own ticket: {body}");
    // Delegated organization administrator: a real (workspace, connect)
    // role grant is exactly what the setting preserves.
    let (status, body) = fx.post_ticket(&fx.delegate.token, fx.agent_home).await;
    assert_eq!(status, StatusCode::OK, "delegated admin foreign ticket: {body}");
    let delegate_listed = fx
        .pat(&fx.delegate, &["connection:use"], &[fx.workspace_home])
        .await;
    let (status, body) = fx.post_ticket(&delegate_listed.token, fx.agent_home).await;
    assert_eq!(status, StatusCode::OK, "delegated admin PAT ticket: {body}");
    // Explicit deny outranks the org-level allow through the normal ladder:
    // the expansion changed nothing about deny precedence.
    let (status, body) = fx.post_ticket(&fx.denied.token, fx.agent_home).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "explicit-deny ticket: {body}");
    // And an ungranted member still cannot reach the foreign workspace.
    let (status, body) = fx.post_ticket(&fx.member.token, fx.agent_own).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "member foreign ticket: {body}");
    fx.finish().await;
}
