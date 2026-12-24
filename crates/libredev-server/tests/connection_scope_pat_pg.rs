//! Real-Postgres security matrix for connection-plane PATs.
//!
//! Every terminal/SSH/TCP/listening-port/app-handoff entry must require the
//! `connection:use` token scope AND treat the token's `resource:<uuid>`
//! allow-list as a ceiling over the role decision: an allow-listed token
//! reaches nothing outside its list, not even through the workspace- or
//! deployment-owner floors. The matrix pins, for owner and ungranted
//! non-owner actors against resource B:
//!
//! * an empty-scope PAT (no scope names, no allow-list) is refused;
//! * a read-only PAT is refused at the entry scope check;
//! * a `connection:use` PAT allow-listed to workspace A is refused on B
//!   (including by B's owner — the ceiling caps the owner fast-path);
//! * a `connection:use` PAT allow-listed to B still works for the owner,
//!   and the ceiling rides through terminal-ticket redemption;
//! * an ungranted non-owner with a B-allow-listed PAT is refused by RBAC —
//!   the allow-list is a ceiling, never a grant.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use http::StatusCode;
use http::header;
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
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Error as WsError, client::IntoClientRequest},
};
use uuid::Uuid;

const ZONE: &str = "apps.example.com";

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

/// Agent-to-workspace facts for the RBAC terminal authorizer; the pg rows
/// below mirror these facts, the directory keeps the test independent of
/// the coordination join SQL.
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
    owner: Actor,
    stranger: Actor,
    workspace_a: Uuid,
    workspace_b: Uuid,
    agent_a: Uuid,
    agent_b: Uuid,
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
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(libredev_server::authn::InMemoryAuthStore::new());
        let store_handle: Arc<dyn libredev_server::authn::store::AuthStore> = auth_store.clone();
        let auth = AuthService::with_store(store_handle, &config);

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
            .bind(organization_id)
            .bind(format!("org-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");

        let owner = Self::make_user(&auth_store, &auth, &pool, "owner").await;
        let stranger = Self::make_user(&auth_store, &auth, &pool, "stranger").await;
        for member in [&owner, &stranger] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(member.id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }
        // No role grants for `stranger`: an allow-list is a ceiling, never
        // a grant. `owner` carries the plain org-member role (matching the
        // apps lane's owner fixture); the terminal owner floors hold even
        // without it, which the ceiling matrix exercises separately.
        Self::grant_member_role(&pool, organization_id, owner.id).await;

        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, created_by, max_port_sharing_level)
             VALUES ($1, $2, $3, 'terraform'::provisioner_type, $4, 'public')",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(format!("template-{tag}"))
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed template");

        let (workspace_a, agent_a) =
            Self::seed_workspace(&pool, organization_id, &owner, template_id, "alpha").await;
        let (workspace_b, agent_b) =
            Self::seed_workspace(&pool, organization_id, &owner, template_id, "beta").await;

        let mut workspaces = HashMap::new();
        for (agent, workspace) in [(agent_a, workspace_a), (agent_b, workspace_b)] {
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
            auth,
            addr,
            server,
            owner,
            stranger,
            workspace_a,
            workspace_b,
            agent_a,
            agent_b,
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

    /// Workspace with one live agent (same build/resource/agent chain the
    /// production joins walk).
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

    /// Org-member-level `read`/`update`/`connect` role assigned to `user_id`
    /// (fires on that user's own workspaces, the shape the apps handlers
    /// engine needs for owner-side operations).
    async fn grant_member_role(pool: &PgPool, organization_id: Uuid, user_id: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system)
             VALUES ($1, $2, $3, $3, TRUE)",
        )
        .bind(role_id)
        .bind(organization_id)
        .bind("connpat-member")
        .execute(pool)
        .await
        .expect("seed role");
        for action in ["read", "update", "connect"] {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'org_member', 'allow', 'workspace', $2)",
            )
            .bind(role_id)
            .bind(action)
            .execute(pool)
            .await
            .expect("seed grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(pool)
        .await
        .expect("assign role");
    }

    /// Mint a real PAT through the auth store: `scopes` are the plain scope
    /// names, `allowed_resources` become `resource:<uuid>` allow-list
    /// entries (the shape `TokenRecord::authorization_scope` reads).
    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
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
                    name: format!("scope-pat-{id}"),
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

    async fn call(&self, bearer: &str, method: reqwest::Method, path: &str) -> StatusCode {
        let response = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(bearer)
            .send()
            .await
            .expect("request");
        response.status()
    }

    async fn json_call(
        &self,
        bearer: &str,
        method: reqwest::Method,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(bearer)
            .json(&body)
            .send()
            .await
            .expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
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

/// Every refused shape for agent-target routes against workspace B: the
/// scope-less PAT, the read-only PAT, and the A-allow-listed connect PAT
/// (even for B's owner). `allowed_a` must still fully work on A.
async fn assert_connection_pat_matrix(
    fx: &Fixture,
    method: reqwest::Method,
    path_b: &str,
    path_a: &str,
    allowed_status: StatusCode,
) {
    let owner = &fx.owner;
    let a_only = fx.pat(owner, &["connection:use"], &[fx.workspace_a]).await;
    let b_listed = fx.pat(owner, &["connection:use"], &[fx.workspace_b]).await;
    let read_only = fx.pat(owner, &["read"], &[fx.workspace_b]).await;
    let empty = fx.pat(owner, &[], &[]).await;
    let stranger_b = fx
        .pat(&fx.stranger, &["connection:use"], &[fx.workspace_b])
        .await;

    assert_eq!(
        fx.call(&empty.token, method.clone(), path_b).await,
        StatusCode::FORBIDDEN,
        "{method} {path_b}: empty-scope PAT must be refused"
    );
    assert_eq!(
        fx.call(&read_only.token, method.clone(), path_b).await,
        StatusCode::FORBIDDEN,
        "{method} {path_b}: read-only PAT must be refused"
    );
    assert_eq!(
        fx.call(&a_only.token, method.clone(), path_b).await,
        StatusCode::FORBIDDEN,
        "{method} {path_b}: A-allow-listed connect PAT must be refused even for the owner"
    );
    assert_eq!(
        fx.call(&stranger_b.token, method.clone(), path_b).await,
        StatusCode::FORBIDDEN,
        "{method} {path_b}: an allow-list is a ceiling, never a grant"
    );
    assert_eq!(
        fx.call(&b_listed.token, method.clone(), path_b).await,
        allowed_status,
        "{method} {path_b}: owner with a B-allow-listed connect PAT passes"
    );
    assert_eq!(
        fx.call(&a_only.token, method.clone(), path_a).await,
        allowed_status,
        "{method} {path_a}: the allow-listed workspace keeps working"
    );
}

#[tokio::test]
async fn terminal_ticket_entries_enforce_the_pat_ceiling() {
    let Some(fx) = Fixture::start("connpat-ticket").await else {
        return;
    };
    // A successful mint is a 201-shaped JSON ticket; only assert admission
    // here, the allow-case runs through the matrix below with a 404-shaped
    // path swap avoided, so issue separately.
    let path_b = format!("/api/v1/agents/{}/terminal/ticket", fx.agent_b);
    let path_a = format!("/api/v1/agents/{}/terminal/ticket", fx.agent_a);
    let owner = &fx.owner;
    let a_only = fx.pat(owner, &["connection:use"], &[fx.workspace_a]).await;
    let b_listed = fx.pat(owner, &["connection:use"], &[fx.workspace_b]).await;
    let read_only = fx.pat(owner, &["read"], &[fx.workspace_b]).await;
    let empty = fx.pat(owner, &[], &[]).await;
    let stranger_b = fx
        .pat(&fx.stranger, &["connection:use"], &[fx.workspace_b])
        .await;

    for (bearer, label) in [
        (&empty.token, "empty-scope"),
        (&read_only.token, "read-only"),
        (&a_only.token, "A-allow-listed (B's owner)"),
        (&stranger_b.token, "ungranted non-owner"),
    ] {
        let (status, value) = fx
            .json_call(bearer, reqwest::Method::POST, &path_b, json!({}))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {value}");
    }
    let (status, value) = fx
        .json_call(&b_listed.token, reqwest::Method::POST, &path_b, json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "B-allow-listed owner: {value}");
    assert!(value["ticket"].is_string(), "ticket minted: {value}");
    let (status, value) = fx
        .json_call(&a_only.token, reqwest::Method::POST, &path_a, json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "allow-listed A: {value}");

    fx.finish().await;
}

#[tokio::test]
async fn ssh_tcp_and_listening_ports_enforce_the_pat_ceiling() {
    let Some(fx) = Fixture::start("connpat-ssh-tcp").await else {
        return;
    };
    // Plain (non-upgrade) GETs: denied callers see the authorization verdict
    // (403); admitted callers reach the WebSocket-upgrade step and honestly
    // fail as non-upgrade requests (400). The dial backend stays unavailable
    // either way, so 400 vs 403 is exactly the auth boundary.
    for (suffix, allowed) in [
        ("ssh", StatusCode::BAD_REQUEST),
        ("listen?port=8080", StatusCode::BAD_REQUEST),
        ("listening-ports", StatusCode::OK),
        ("listening-ports/watch", StatusCode::OK),
    ] {
        assert_connection_pat_matrix(
            &fx,
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/{suffix}", fx.agent_b),
            &format!("/api/v1/agents/{}/{suffix}", fx.agent_a),
            allowed,
        )
        .await;
    }
    fx.finish().await;
}

#[tokio::test]
async fn app_handoff_entries_enforce_the_pat_ceiling() {
    let Some(fx) = Fixture::start("connpat-apps").await else {
        return;
    };
    // Register an app on B's agent as the owner (session token).
    let (status, value) = fx
        .json_call(
            &fx.owner.token,
            reqwest::Method::POST,
            &format!("/api/v1/agents/{}/apps", fx.agent_b),
            json!({
                "slug": "hub",
                "display_name": "hub app",
                "url": "http://127.0.0.1:8080",
                "subdomain": true,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "register app: {value}");
    let host_b = format!("hub--beta--owner.{ZONE}");

    let owner = &fx.owner;
    let a_only = fx.pat(owner, &["connection:use"], &[fx.workspace_a]).await;
    let b_listed = fx.pat(owner, &["connection:use"], &[fx.workspace_b]).await;
    let read_only = fx.pat(owner, &["read"], &[fx.workspace_b]).await;
    let empty = fx.pat(owner, &[], &[]).await;
    let stranger_b = fx
        .pat(&fx.stranger, &["connection:use"], &[fx.workspace_b])
        .await;

    for (bearer, label) in [
        (&empty.token, "empty-scope"),
        (&read_only.token, "read-only"),
        (&a_only.token, "A-allow-listed (B's owner)"),
    ] {
        let (status, value) = fx
            .json_call(
                bearer,
                reqwest::Method::POST,
                "/api/v1/apps/host-token",
                json!({ "host": host_b }),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "host-token {label}: {value}");
        let response = reqwest::Client::new()
            .get(format!(
                "http://{}/api/v1/apps/auth-redirect?host={host_b}&redirect_uri=http://{host_b}/cb",
                fx.addr
            ))
            .bearer_auth(bearer)
            .send()
            .await
            .expect("auth-redirect");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "auth-redirect {label}"
        );
    }
    // An ungranted non-owner cannot even read the app row: the resolution
    // hides it as 404 before any connect decision is reached (the
    // existence-hiding contract of the apps store, unchanged by the gate).
    let (status, value) = fx
        .json_call(
            &stranger_b.token,
            reqwest::Method::POST,
            "/api/v1/apps/host-token",
            json!({ "host": host_b }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "host-token hides: {value}");
    let response = reqwest::Client::new()
        .get(format!(
            "http://{}/api/v1/apps/auth-redirect?host={host_b}&redirect_uri=http://{host_b}/cb",
            fx.addr
        ))
        .bearer_auth(&stranger_b.token)
        .send()
        .await
        .expect("auth-redirect");
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "auth-redirect resolves for the org viewer but the connect gate denies"
    );
    // The allow-listed B handoff still works for the owner.
    let (status, value) = fx
        .json_call(
            &b_listed.token,
            reqwest::Method::POST,
            "/api/v1/apps/host-token",
            json!({ "host": host_b }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "host-token for B: {value}");
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("no-redirect client")
        .get(format!(
            "http://{}/api/v1/apps/auth-redirect?host={host_b}&redirect_uri=http://{host_b}/cb",
            fx.addr
        ))
        .bearer_auth(&b_listed.token)
        .send()
        .await
        .expect("auth-redirect");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);

    fx.finish().await;
}

fn ws_request(url: &str, bearer: Option<&str>) -> http::Request<()> {
    let mut request = url.into_client_request().expect("WebSocket request");
    if let Some(bearer) = bearer {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {bearer}")
                .parse()
                .expect("authorization header"),
        );
    }
    request
}

/// The HTTP status a WebSocket handshake was refused with (panics if the
/// upgrade succeeded — this helper is only for the rejection shapes).
async fn ws_rejection(url: &str, bearer: Option<&str>) -> StatusCode {
    match tokio::time::timeout(
        Duration::from_secs(5),
        connect_async(ws_request(url, bearer)),
    )
    .await
    .expect("WebSocket connect timeout")
    {
        Err(WsError::Http(response)) => response.status(),
        Ok((_socket, response)) => response.status(),
        Err(other) => panic!("expected an HTTP refusal, got {other}"),
    }
}

/// Terminal tickets carry the issuing credential's ceiling through to
/// redemption and the dial mint: a B-allow-listed ticket redeems under the
/// same B ceiling (reaching the dial step), while a ticket minted without a
/// ceiling cannot be redeemed by an A-allow-listed ambient bearer.
#[tokio::test]
async fn terminal_ticket_redemption_keeps_the_pat_ceiling() {
    let Some(fx) = Fixture::start("connpat-redeem").await else {
        return;
    };
    let ticket_path_b = format!("/api/v1/agents/{}/terminal/ticket", fx.agent_b);
    let session = Uuid::now_v7();
    let ws_url_b = format!(
        "ws://{}/api/v1/agents/{}/terminal?session={session}&cols=80&rows=24",
        fx.addr, fx.agent_b
    );

    // Mint through a B-allow-listed connect PAT: the ticket inherits the
    // ceiling. Redemption under the same credential passes every gate and
    // honestly fails at the (unwired) dial transport with 503.
    let b_listed = fx
        .pat(&fx.owner, &["connection:use"], &[fx.workspace_b])
        .await;
    let (status, value) = fx
        .json_call(
            &b_listed.token,
            reqwest::Method::POST,
            &ticket_path_b,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "mint: {value}");
    let ticket = value["ticket"].as_str().expect("ticket").to_owned();
    assert_eq!(
        ws_rejection(
            &format!("{ws_url_b}&ticket={ticket}"),
            Some(&b_listed.token)
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        "authorization passes; only the unavailable transport refuses"
    );

    // A ticket minted under the owner's ceiling-free session must not be
    // redeemable by an A-allow-listed ambient bearer on workspace B.
    let (status, value) = fx
        .json_call(
            &fx.owner.token,
            reqwest::Method::POST,
            &ticket_path_b,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "session mint: {value}");
    let ticket = value["ticket"].as_str().expect("ticket").to_owned();
    let a_only = fx
        .pat(&fx.owner, &["connection:use"], &[fx.workspace_a])
        .await;
    assert_eq!(
        ws_rejection(&format!("{ws_url_b}&ticket={ticket}"), Some(&a_only.token)).await,
        StatusCode::UNAUTHORIZED,
        "the ambient allow-list must not redeem a ticket for another workspace"
    );
    // An ambient credential without the connection scope is refused at the
    // entry scope check, before the ticket is even consumed.
    let read_only = fx.pat(&fx.owner, &["read"], &[]).await;
    let (status, value) = fx
        .json_call(
            &fx.owner.token,
            reqwest::Method::POST,
            &ticket_path_b,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "session mint 3: {value}");
    let ticket = value["ticket"].as_str().expect("ticket").to_owned();
    assert_eq!(
        ws_rejection(
            &format!("{ws_url_b}&ticket={ticket}"),
            Some(&read_only.token)
        )
        .await,
        StatusCode::FORBIDDEN,
        "a read-only ambient credential cannot redeem at all"
    );

    // …and the same session-minted ticket does redeem for the ceiling-free
    // owner session itself (guard against over-tightening).
    let (status, value) = fx
        .json_call(
            &fx.owner.token,
            reqwest::Method::POST,
            &ticket_path_b,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "session mint 2: {value}");
    let ticket = value["ticket"].as_str().expect("ticket").to_owned();
    assert_eq!(
        ws_rejection(
            &format!("{ws_url_b}&ticket={ticket}"),
            Some(&fx.owner.token)
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE,
        "session redemption keeps working"
    );

    fx.finish().await;
}
