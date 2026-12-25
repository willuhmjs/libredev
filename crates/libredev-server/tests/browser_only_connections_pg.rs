//! Real-Postgres matrix for the browser-only connection policy.
//!
//! Two stacked settings refuse NON-BROWSER connections (bearer PAT) while
//! cookie sessions (the browser dashboard plane) keep working:
//!
//! * the per-template `templates.browser_only` column (migration 0061),
//!   read live per connection — a saved change applies to EXISTING
//!   workspaces at their next attempt, no restart;
//! * the deployment-wide `browser_only` configuration, which covers every
//!   template.
//!
//! The boundary under test is the authz verdict: refused callers answer 403
//! with the reference wording; admitted callers on the WebSocket routes
//! reach the upgrade step and honestly fail as plain GETs (400), and the
//! terminal ticket mints 200 with a ticket. READ surfaces (the
//! listening-ports registry) are connections-adjacent but not connections:
//! they stay open under both settings, mirroring the reference behavior.

use std::collections::HashMap;
use std::net::SocketAddr;

use async_trait::async_trait;
use axum::Router;
use http::StatusCode;
use http::header;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::ApiError;
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authorization::Authz;
use libredev_server::router::api_router_with_auth;
use libredev_server::terminal::{
    AgentWorkspace, TerminalService, UnavailablePtyDial, WorkspaceDirectory,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tokio::net::TcpListener;
use uuid::Uuid;

const ZONE: &str = "apps.example.com";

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
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    owner: Actor,
    agent_plain: Uuid,
    agent_browser_only: Uuid,
}

impl Fixture {
    /// `browser_only` is the DEPLOYMENT-wide configuration for this fixture;
    /// the seeded template pair carries the per-template half.
    async fn start(tag: &str, browser_only: bool) -> Option<Self> {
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
            browser_only,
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

        let owner = Self::make_user(&auth_store, &auth, &pool, &format!("owner-{tag}")).await;
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
        )
        .bind(owner.id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed membership");

        // One ordinary template and one browser-only template: the column's
        // schema default (false) must keep the pre-migration posture.
        let template_plain = Uuid::now_v7();
        let template_browser_only = Uuid::now_v7();
        for (template_id, name, flag) in [
            (template_plain, format!("plain-{tag}"), false),
            (template_browser_only, format!("locked-{tag}"), true),
        ] {
            sqlx::query(
                "INSERT INTO templates
                     (id, organization_id, name, provisioner, created_by,
                      max_port_sharing_level, browser_only)
                 VALUES ($1, $2, $3, 'terraform'::provisioner_type, $4, 'public', $5)",
            )
            .bind(template_id)
            .bind(organization_id)
            .bind(&name)
            .bind(owner.id)
            .bind(flag)
            .execute(&pool)
            .await
            .expect("seed template");
        }

        let (workspace_plain, agent_plain) =
            Self::seed_workspace(&pool, organization_id, &owner, template_plain, "plain").await;
        let (workspace_locked, agent_browser_only) = Self::seed_workspace(
            &pool,
            organization_id,
            &owner,
            template_browser_only,
            "locked",
        )
        .await;

        let mut workspaces = HashMap::new();
        for (agent, workspace) in [
            (agent_plain, workspace_plain),
            (agent_browser_only, workspace_locked),
        ] {
            workspaces.insert(
                agent,
                AgentWorkspace {
                    workspace_id: workspace,
                    organization_id,
                    owner_id: owner.id,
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
            addr,
            server,
            owner,
            agent_plain,
            agent_browser_only,
        })
    }

    async fn make_user(
        auth_store: &Arc<libredev_server::authn::InMemoryAuthStore>,
        auth: &AuthService,
        pool: &PgPool,
        username: &str,
    ) -> Actor {
        let record = auth_store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "not-a-password-hash",
                Role::Member,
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

    /// A browser-plane GET: the legacy session cookie is the cookie
    /// transport the policy classifies as BROWSER.
    async fn get_with_cookie(&self, session_token: &str, path: &str) -> StatusCode {
        let response = reqwest::Client::new()
            .get(format!("http://{}{path}", self.addr))
            .header(
                header::COOKIE,
                format!("libredev_session_token={session_token}"),
            )
            .send()
            .await
            .expect("cookie request");
        response.status()
    }

    async fn post_ticket(&self, bearer: &str, agent: Uuid) -> (StatusCode, String) {
        let response = reqwest::Client::new()
            .post(format!(
                "http://{}/api/v1/agents/{agent}/terminal/ticket",
                self.addr
            ))
            .bearer_auth(bearer)
            .json(&serde_json::json!({}))
            .send()
            .await
            .expect("ticket request");
        let status = response.status();
        (status, response.text().await.unwrap_or_default())
    }

    async fn set_template_browser_only(&self, workspace_name: &str, flag: bool) {
        sqlx::query("UPDATE templates SET browser_only = $1 WHERE name = $2")
            .bind(flag)
            .bind(workspace_name)
            .execute(&self.pool)
            .await
            .expect("flip template flag");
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

/// Admitted shape on a WebSocket route through the policy: the plain
/// (non-upgrade) GET reaches the upgrade step and honestly answers 400.
const WS_ADMITTED: StatusCode = StatusCode::BAD_REQUEST;

#[tokio::test]
async fn template_browser_only_refuses_pats_and_admits_cookies() {
    let Some(fx) = Fixture::start("tmpl-bo", false).await else {
        return;
    };
    let owner = &fx.owner;
    let locked_ssh = format!("/api/v1/agents/{}/ssh", fx.agent_browser_only);
    let locked_listen = format!("/api/v1/agents/{}/listen?port=8080", fx.agent_browser_only);
    let plain_ssh = format!("/api/v1/agents/{}/ssh", fx.agent_plain);

    // Non-browser (bearer) refusals name the template half.
    let (status, body) = fx.get(&owner.token, &locked_ssh).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "locked ssh: {body}");
    assert!(
        body.contains("Non-browser connections are disabled for this template"),
        "reference wording: {body}"
    );
    let (status, body) = fx.get(&owner.token, &locked_listen).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "locked listen: {body}");
    let (status, body) = fx.post_ticket(&owner.token, fx.agent_browser_only).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "locked ticket: {body}");
    assert!(body.contains("template"), "ticket detail names the template: {body}");

    // The cookie (browser dashboard) plane is unaffected by either half.
    assert_eq!(
        fx.get_with_cookie(&owner.token, &locked_ssh).await,
        WS_ADMITTED,
        "cookie sessions keep the locked template's SSH transport"
    );
    assert_eq!(
        fx.get_with_cookie(&owner.token, &locked_listen).await,
        WS_ADMITTED,
        "cookie sessions keep the locked template's TCP transport"
    );

    // The ordinary template keeps today's posture for bearer tokens.
    let (status, body) = fx.get(&owner.token, &plain_ssh).await;
    assert_eq!(status, WS_ADMITTED, "plain ssh: {body}");
    let (status, body) = fx.post_ticket(&owner.token, fx.agent_plain).await;
    assert_eq!(status, StatusCode::OK, "plain ticket: {body}");

    // Reading the reported listening-port registry is not a connection: it
    // stays open for non-browser callers on the locked template too.
    let (status, body) = fx
        .get(
            &owner.token,
            &format!(
                "/api/v1/agents/{}/listening-ports",
                fx.agent_browser_only
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "listening-ports read: {body}");

    fx.finish().await;
}

#[tokio::test]
async fn template_flag_applies_live_without_a_restart() {
    let Some(fx) = Fixture::start("tmpl-live", false).await else {
        return;
    };
    let owner = &fx.owner;
    let plain_ssh = format!("/api/v1/agents/{}/ssh", fx.agent_plain);

    let (status, _) = fx.get(&owner.token, &plain_ssh).await;
    assert_eq!(status, WS_ADMITTED);

    // Flip the column under the plain template: the boundary reads the row
    // live per connection, so EXISTING workspaces refuse immediately.
    let template_name: String =
        sqlx::query_scalar("SELECT name FROM templates WHERE name LIKE 'plain-%'")
            .fetch_one(&fx.pool)
            .await
            .expect("plain template name");
    fx.set_template_browser_only(&template_name, true).await;
    let (status, body) = fx.get(&owner.token, &plain_ssh).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "live flip on: {body}");

    // Flipping back reopens without any restart either.
    fx.set_template_browser_only(&template_name, false).await;
    let (status, _) = fx.get(&owner.token, &plain_ssh).await;
    assert_eq!(status, WS_ADMITTED);

    fx.finish().await;
}

#[tokio::test]
async fn deployment_browser_only_covers_every_template() {
    let Some(fx) = Fixture::start("dep-bo", true).await else {
        return;
    };
    let owner = &fx.owner;
    let plain_ssh = format!("/api/v1/agents/{}/ssh", fx.agent_plain);
    let locked_ticket = fx.agent_browser_only;

    // The deployment half refuses on the ORDINARY template too, and its
    // detail names the deployment, not a template.
    let (status, body) = fx.get(&owner.token, &plain_ssh).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "deployment ssh: {body}");
    assert!(
        body.contains("Non-browser connections are disabled for this deployment"),
        "reference wording: {body}"
    );
    let (status, body) = fx.post_ticket(&owner.token, locked_ticket).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "deployment ticket: {body}");

    // Browser cookie sessions still ride every transport untouched.
    assert_eq!(
        fx.get_with_cookie(&owner.token, &plain_ssh).await,
        WS_ADMITTED,
        "the deployment half must not touch browser traffic"
    );
    assert_eq!(
        fx.get_with_cookie(
            &owner.token,
            &format!("/api/v1/agents/{}/ssh", fx.agent_browser_only)
        )
        .await,
        WS_ADMITTED
    );

    // And the read surfaces stay open for non-browser callers as well.
    let (status, _) = fx
        .get(
            &owner.token,
            &format!("/api/v1/agents/{}/listening-ports", fx.agent_plain),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    fx.finish().await;
}
