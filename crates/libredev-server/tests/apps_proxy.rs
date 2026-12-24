//! The wildcard proxy surface (spec 09 "Request flow", spec 22 section 3.7):
//! the hop, the query-mode token exchange, the grant-cookie lifecycle, the
//! header contract at the mesh dial seam, WebSocket bridging, and the
//! honest failure pages. The workload behind the dial seam is a fake
//! `AppDialBackend` over `tokio::io::duplex` that speaks canned HTTP/1.1 (or
//! a real WebSocket handshake when the request carries the upgrade).
//!
//! App-host requests are issued as raw TCP exchanges so the `Host` header
//! is fully controlled; API-origin legs use reqwest with bearer sessions,
//! as `apps_crud_pg.rs` does.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use futures_util::{SinkExt as _, StreamExt as _};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_mesh::dial::{ByteStream, DialError, MeshStream};
use libredev_server::apps::{
    self, APP_GRANT_COOKIE, AppDialBackend, AppTokenRing, UnavailableAppDialBackend,
};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::middleware::csrf::SESSION_COOKIE;
use libredev_server::{AppState, ServerOptions};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ZONE: &str = "apps.example.com";
const CONTROL: &str = "control.test";

/// The dial seam: hands the proxy one end of a duplex pipe and serves a
/// canned workload on the other, recording every request head it sees.
struct FakeDial {
    observed: Arc<Mutex<Vec<String>>>,
    unavailable: bool,
}

#[async_trait]
impl AppDialBackend for FakeDial {
    async fn dial_upstream(&self, agent_id: Uuid, service: &str) -> Result<MeshStream, DialError> {
        assert!(!agent_id.is_nil(), "the proxy must dial the resolved agent");
        assert!(
            service.starts_with("app.v1:"),
            "service name must carry the app.v1 prefix: {service}"
        );
        if self.unavailable {
            return UnavailableAppDialBackend
                .dial_upstream(agent_id, service)
                .await;
        }
        let (proxy_side, workload_side) = tokio::io::duplex(64 * 1024);
        let observed = Arc::clone(&self.observed);
        tokio::spawn(async move { fake_workload(workload_side, observed).await });
        Ok(MeshStream::new(
            ByteStream::new(proxy_side),
            Uuid::new_v4(),
            Uuid::new_v4(),
            service,
            1,
        ))
    }

    async fn dial_upstream_for_user(
        &self,
        user: &libredev_server::authn::store::UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
        service: &str,
    ) -> Result<MeshStream, DialError> {
        assert!(
            !user.id.is_nil(),
            "the proxy must resolve an active subject"
        );
        assert!(
            !workspace_id.is_nil(),
            "the proxy must supply the workspace"
        );
        self.dial_upstream(agent_id, service).await
    }
}

/// Reads one request head, records it, then answers with a canned body (or
/// bridges a WebSocket handshake with the real tungstenite server).
async fn fake_workload(io: tokio::io::DuplexStream, observed: Arc<Mutex<Vec<String>>>) {
    let mut io = tokio::io::BufReader::new(io);
    let mut head = String::new();
    loop {
        let mut line = Vec::new();
        if io.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
            return;
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        head.push_str(&text);
        if text == "\r\n" || text == "\n" {
            break;
        }
    }
    observed.lock().expect("unpoisoned").push(head.clone());
    if head.to_ascii_lowercase().contains("upgrade: websocket") {
        // The request head was already consumed for observation, so
        // `accept_async` could never see it: complete the handshake from
        // the captured bytes, then adopt the raw stream as a server socket.
        let key = head
            .lines()
            .find(|line| {
                line.split(':')
                    .next()
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("sec-websocket-key"))
            })
            .and_then(|line| line.split_once(':'))
            .map_or(String::new(), |(_, value)| value.trim().to_owned());
        if key.is_empty() {
            return;
        }
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             upgrade: websocket\r\nconnection: upgrade\r\n\
             sec-websocket-accept: {accept}\r\n\r\n"
        );
        if io.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            io,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        let _ = ws
            .send(tokio_tungstenite::tungstenite::Message::Text(
                "upstream-hi".into(),
            ))
            .await;
        let _ = ws.close(None).await;
        return;
    }
    let body = "hello";
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\n\
         set-cookie: app=c1; Domain={ZONE}; Path=/\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let _ = io.write_all(response.as_bytes()).await;
}

struct Replica {
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    state: AppState,
}

impl Replica {
    async fn finish(self) {
        self.server.abort();
    }
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    alice: String,
    bob: String,
    carol: String,
    alice_id: Uuid,
    auth: AuthService,
    config: libredev_config::Deployment,
    options: Arc<ServerOptions>,
    app_root: [u8; 32],
    workspace_a: Uuid,
    workspace_b: Uuid,
    agent_id: Uuid,
    agent_b: Uuid,
    observed: Arc<Mutex<Vec<String>>>,
}

impl Fixture {
    async fn start(tag: &str, path_apps: bool, unavailable: bool) -> Option<Self> {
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
            access_url: Some(url::Url::parse(&format!("http://{CONTROL}/")).expect("access url")),
            wildcard_domain: Some(format!("*.{ZONE}")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
            .bind(organization_id)
            .bind(format!("org-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");
        let alice = make_actor(&auth_store, &auth, &pool, "alice").await;
        let bob = make_actor(&auth_store, &auth, &pool, "bob").await;
        let carol = make_actor(&auth_store, &auth, &pool, "carol").await;
        for member in [&alice, &bob, &carol] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(member.0)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }
        // alice owns `devbox` and carries org_member-level grants (the
        // owner fast-path alone must not be assumed by these tests); bob
        // holds org-level read/connect but owns nothing; carol is an org
        // member with no role grants at all: shares may admit her, but no
        // dial may mint without `connect`.
        grant_role(
            &pool,
            organization_id,
            "member-role",
            "org_member",
            &["read", "update", "connect"],
            alice.0,
        )
        .await;
        grant_role(
            &pool,
            organization_id,
            "peer-role",
            "org",
            &["read", "connect"],
            bob.0,
        )
        .await;

        // One live agent in alice's `devbox` workspace (same seed shape as
        // `apps_crud_pg.rs`). Existing proxy scenarios use the broadest cap;
        // cap-specific tests lower it explicitly.
        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, created_by, max_port_sharing_level)
             VALUES ($1, $2, $3, 'terraform'::provisioner_type, $4, 'public')",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(format!("template-{tag}"))
        .bind(alice.0)
        .execute(&pool)
        .await
        .expect("seed template");
        let workspace_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let agent_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, 'devbox')",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(alice.0)
        .bind(template_id)
        .execute(&pool)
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
        .bind(alice.0)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, first_connected_at)
             VALUES ($1, $2, 'main', '\\x00', 'amd64', 'linux', now())",
        )
        .bind(agent_id)
        .bind(resource_id)
        .execute(&pool)
        .await
        .expect("seed agent");
        let (workspace_b, agent_b) =
            Self::seed_workspace(&pool, organization_id, template_id, alice.0, "otherbox").await;

        let observed = Arc::new(Mutex::new(Vec::new()));
        let app_root = [81_u8; 32];
        let options = Arc::new(ServerOptions {
            path_apps_enable: path_apps,
            ..ServerOptions::default()
        });
        let mut state = AppState::new(config.clone());
        state.db = Some(pool.clone());
        state.options = options.clone();
        state = state.with_app_tokens(AppTokenRing::from_root(&app_root, 1));
        state = state.with_auth(auth.clone());
        state = state.with_app_dial(Arc::new(FakeDial {
            observed: observed.clone(),
            unavailable,
        }));
        let app = Router::new()
            .nest(
                "/api/v1",
                apps::routes()
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .with_state(state.clone()),
            )
            .fallback(get(|| async { (StatusCode::NOT_FOUND, "dashboard") }))
            .layer(from_fn_with_state(state.clone(), apps::proxy_guard))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            server,
            alice: alice.1,
            bob: bob.1,
            carol: carol.1,
            alice_id: alice.0,
            auth,
            config,
            options,
            app_root,
            workspace_a: workspace_id,
            workspace_b,
            agent_id,
            agent_b,
            observed,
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

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    #[expect(
        clippy::unused_self,
        reason = "fixture shape parity with the url helper"
    )]
    fn host(&self, label: &str) -> String {
        format!("{label}--devbox--alice.{ZONE}")
    }

    fn host_b(&self, label: &str) -> String {
        format!("{label}--otherbox--alice.{ZONE}")
    }

    /// Registers an app and (optionally) widens its sharing beyond the
    /// default `owner` level.
    async fn register(&self, slug: &str, share_level: Option<&str>) {
        self.register_on(self.agent_id, slug, share_level).await;
    }

    async fn register_on(&self, agent_id: Uuid, slug: &str, share_level: Option<&str>) {
        let mut body = json!({
            "slug": slug,
            "display_name": format!("{slug} app"),
            "url": "http://127.0.0.1:8080",
            "subdomain": true,
        });
        let response = no_redirect_client()
            .post(self.url(&format!("/api/v1/agents/{agent_id}/apps")))
            .bearer_auth(&self.alice)
            .json(&body)
            .send()
            .await
            .expect("register");
        assert_eq!(response.status(), StatusCode::CREATED, "register {slug}");
        if let Some(level) = share_level {
            body = json!({ "share_level": level });
            let response = no_redirect_client()
                .patch(self.url(&format!("/api/v1/agents/{agent_id}/apps/{slug}")))
                .bearer_auth(&self.alice)
                .json(&body)
                .send()
                .await
                .expect("share");
            assert_eq!(response.status(), StatusCode::OK, "share {slug}");
        }
    }

    fn observed(&self) -> Vec<String> {
        self.observed.lock().expect("unpoisoned").clone()
    }

    /// Seed a second live workspace with the same build/resource/agent shape
    /// as the primary fixture, so resource-ceiling tests have distinct A/B
    /// workspace ids rather than merely different app slugs.
    async fn seed_workspace(
        pool: &sqlx::PgPool,
        organization_id: Uuid,
        template_id: Uuid,
        owner_id: Uuid,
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
        .bind(owner_id)
        .bind(template_id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed second workspace");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(Uuid::now_v7())
        .bind(owner_id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed second build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed second resource");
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
        .expect("seed second agent");
        (workspace_id, agent_id)
    }

    /// Mint a real connection PAT whose resource ceiling contains only
    /// `allowed_workspace`.
    async fn restricted_pat(&self, user_id: Uuid, allowed_workspace: Uuid) -> String {
        let (id, secret, token) = libredev_server::authn::tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: vec![
                        "connection:use".to_owned(),
                        resource_scope_entry(allowed_workspace),
                    ],
                    name: format!("app-proxy-restricted-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store restricted PAT");
        token
    }

    /// Spawn an independent replica with its own ring derived from the same
    /// deployment root, sharing only Postgres and the authentication service.
    async fn spawn_replica(&self) -> Replica {
        let mut state = AppState::new(self.config.clone());
        state.db = Some(self.pool.clone());
        state.options = self.options.clone();
        state = state.with_auth(self.auth.clone());
        state = state.with_app_tokens(AppTokenRing::from_root(&self.app_root, 1));
        state = state.with_app_dial(Arc::new(FakeDial {
            observed: self.observed.clone(),
            unavailable: false,
        }));
        let app = Router::new()
            .nest(
                "/api/v1",
                apps::routes()
                    .layer(AddExtensionLayer::new(self.auth.clone()))
                    .with_state(state.clone()),
            )
            .fallback(get(|| async { (StatusCode::NOT_FOUND, "dashboard") }))
            .layer(from_fn_with_state(state.clone(), apps::proxy_guard))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind replica listener");
        let addr = listener.local_addr().expect("replica address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Replica {
            addr,
            server,
            state,
        }
    }
}

/// Creates the auth-store user, the `users` row, and a bearer session.
async fn make_actor(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &sqlx::PgPool,
    username: &str,
) -> (Uuid, String) {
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
    (record.id, issued.token)
}

/// Seeds an org role granting `workspace` actions (same shape as the
/// `apps_crud_pg.rs` fixture).
async fn grant_role(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    name: &str,
    level: &str,
    actions: &[&'static str],
    user_id: Uuid,
) {
    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name, is_system)
         VALUES ($1, $2, $3, $3, TRUE)",
    )
    .bind(role_id)
    .bind(organization_id)
    .bind(name)
    .execute(pool)
    .await
    .expect("seed role");
    for action in actions {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, $2, 'allow', 'workspace', $3)",
        )
        .bind(role_id)
        .bind(level)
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

async fn set_port_cap(fx: &Fixture, level: &str) {
    let template_id: Uuid =
        sqlx::query_scalar("SELECT template_id FROM workspaces WHERE name = 'devbox'")
            .fetch_one(&fx.pool)
            .await
            .expect("workspace template");
    sqlx::query(
        "UPDATE templates SET max_port_sharing_level = $2::app_sharing_level WHERE id = $1",
    )
    .bind(template_id)
    .bind(level)
    .execute(&fx.pool)
    .await
    .expect("set port cap");
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

/// One raw HTTP/1.1 exchange against the listener with an arbitrary Host
/// header; reads to close (the client asks `connection: close`).
async fn raw(
    addr: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    extra: &[(&str, String)],
) -> (u16, Vec<(String, String)>, String) {
    use std::fmt::Write as _;
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut request = format!("{method} {path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n");
    for (name, value) in extra {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        panic!("malformed response: {text:?}");
    };
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .expect("code")
        .parse()
        .expect("numeric code");
    let headers = lines
        .map(|line| {
            line.split_once(": ")
                .map_or((line.to_owned(), String::new()), |(name, value)| {
                    (name.to_ascii_lowercase(), value.to_owned())
                })
        })
        .collect();
    (status, headers, body.to_owned())
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.to_owned())
}

fn headers_named(headers: &[(String, String)], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.to_owned())
        .collect()
}

/// Walks the API hop for `identity`/`return_path` with a bearer session
/// and returns the single-use sign-in token the 303 carries in the query.
async fn hop_token(fixture: &Fixture, bearer: &str, identity: &str, return_path: &str) -> String {
    hop_token_at(fixture.addr, bearer, identity, return_path).await
}

async fn hop_token_at(addr: SocketAddr, bearer: &str, identity: &str, return_path: &str) -> String {
    let redirect_uri = format!("http://{identity}{return_path}");
    let response = no_redirect_client()
        .get(format!("http://{addr}/api/v1/apps/auth-redirect"))
        .bearer_auth(bearer)
        .query(&[
            ("host", identity),
            ("redirect_uri", redirect_uri.as_str()),
            ("mode", "query"),
        ])
        .send()
        .await
        .expect("auth-redirect");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get("location")
        .expect("location")
        .to_str()
        .expect("location text")
        .to_owned();
    location
        .rsplit_once("libredev_token=")
        .unwrap_or_else(|| panic!("token in location: {location}"))
        .1
        .to_owned()
}

/// Runs the sign-in hop as `bearer` and completes the proxy-side exchange,
/// returning the raw grant cookie pair for follow-up requests.
async fn owner_grant(fixture: &Fixture, bearer: &str, host: &str) -> String {
    let token = hop_token(fixture, bearer, host, "/").await;
    let (status, headers, body) = raw(
        fixture.addr,
        host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(
        status, 307,
        "grant exchange must set a cookie (body: {body})"
    );
    header(&headers, "set-cookie")
        .expect("grant cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned()
}

#[tokio::test]
async fn hop_exchange_then_proxied_request_with_grant_cookie() {
    let Some(fx) = Fixture::start("apps-proxy-hop", false, false).await else {
        return;
    };
    fx.register("staff", Some("authenticated")).await;
    let host = fx.host("staff");

    // Anonymous traffic to a non-public app is bounced through the hop,
    // pointed back at the exact URL it requested.
    let (status, headers, _) = raw(fx.addr, &host, "GET", "/dash.js?x=1", &[]).await;
    assert_eq!(status, 302);
    let location = header(&headers, "location").expect("hop location");
    assert!(
        location.starts_with("http://control.test/api/v1/apps/auth-redirect"),
        "{location}"
    );
    assert!(
        location.contains("host=staff--devbox--alice.apps.example.com"),
        "{location}"
    );
    assert!(location.contains("mode=query"), "{location}");
    assert!(
        location.contains(
            "redirect_uri=http%3A%2F%2Fstaff--devbox--alice.apps.example.com%2Fdash.js%3Fx%3D1"
        ),
        "{location}"
    );

    // The hop mints a single-use token and bounces back with it in the
    // query for the proxy to consume.
    let token = hop_token(&fx, &fx.alice, &host, "/dash.js?x=1").await;
    let (status, headers, _) = raw(
        fx.addr,
        &host,
        "GET",
        &format!("/dash.js?x=1&libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 307);
    assert_eq!(
        header(&headers, "location").as_deref(),
        Some("/dash.js?x=1")
    );
    let cookie = header(&headers, "set-cookie").expect("grant cookie");
    assert!(
        cookie.starts_with(&format!("{APP_GRANT_COOKIE}=")),
        "{cookie}"
    );
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(cookie.contains("Path=/"), "{cookie}");
    let grant = cookie[APP_GRANT_COOKIE.len() + 1..]
        .split(';')
        .next()
        .expect("value");
    assert!(fx.observed().is_empty(), "the exchange leg must not dial");

    // The cookie leg proxies for real: canned upstream bytes, the fresh
    // grant refreshed downstream, and the header contract at the seam.
    let (status, headers, body) = raw(
        fx.addr,
        &host,
        "GET",
        "/dash.js?x=1",
        &[(
            "cookie",
            format!("{APP_GRANT_COOKIE}={grant}; {SESSION_COOKIE}=stolen"),
        )],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello");
    let set_cookies = headers_named(&headers, "set-cookie");
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("app=c1") && !c.contains("Domain=")),
        "upstream cookie must lose its Domain: {set_cookies:?}"
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with(&format!("{APP_GRANT_COOKIE}="))),
        "grant refreshed per request: {set_cookies:?}"
    );
    let observed = fx.observed();
    assert_eq!(observed.len(), 1, "one proxied request, one dial");
    let head = &observed[0];
    assert!(head.starts_with("GET /dash.js?x=1 HTTP/1.1"), "{head}");
    assert!(head.contains(&format!("host: {host}")), "{head}");
    assert!(head.contains("x-forwarded-for: 127.0.0.1"), "{head}");
    assert!(head.contains("x-forwarded-proto: http"), "{head}");
    assert!(head.contains("connection: close"), "{head}");
    assert!(
        head.contains(&format!("cookie: {APP_GRANT_COOKIE}=")),
        "{head}"
    );
    assert!(
        !head.contains("stolen"),
        "deployment cookies must not reach the workload: {head}"
    );
    assert!(
        !head.contains("libredev_token"),
        "the sign-in token must not leak: {head}"
    );

    fx.finish().await;
}

#[tokio::test]
async fn public_share_alone_does_not_authorize_anonymous_mesh_dial() {
    let Some(fx) = Fixture::start("apps-proxy-public", false, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    let host = fx.host("hub");

    // A public share no longer authorizes a mesh dial by itself: an
    // anonymous viewer is bounced through the sign-in hop (identity might
    // carry `connect`), and the hop leg never dials.
    let (status, headers, _) = raw(fx.addr, &host, "GET", "/", &[]).await;
    assert_eq!(status, 302);
    assert!(
        header(&headers, "location")
            .expect("hop location")
            .starts_with("http://control.test/api/v1/apps/auth-redirect"),
        "{headers:?}"
    );
    assert!(fx.observed().is_empty(), "the hop leg must not dial");

    // carol is an organization member with no role grants: signed in,
    // admitted by the public share, but without workspace `connect` she
    // gets an honest 403 at the exchange leg, still without a dial.
    let token = hop_token(&fx, &fx.carol, &host, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("Workspace connect"), "{body}");
    assert!(
        fx.observed().is_empty(),
        "share-only access without connect must not reach the dial backend"
    );

    // bob carries org-level `connect`: the same public app opens for him
    // through the ordinary exchange + cookie flow.
    let grant = owner_grant(&fx, &fx.bob, &host).await;
    let (status, _, body) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant)]).await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello");

    fx.finish().await;
}

#[tokio::test]
async fn organization_share_without_connect_denies_with_honest_403() {
    let Some(fx) = Fixture::start("apps-proxy-orgshare", false, false).await else {
        return;
    };
    fx.register("team", Some("organization")).await;
    let host = fx.host("team");

    // carol satisfies the organization share (membership) but holds no
    // `connect` grant: honest 403, never a dial, never a 502.
    let token = hop_token(&fx, &fx.carol, &host, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("Workspace connect"), "{body}");
    assert!(
        fx.observed().is_empty(),
        "an org share without connect must not dial"
    );

    // The workspace owner with `connect` opens the same app normally.
    let grant = owner_grant(&fx, &fx.alice, &host).await;
    let (status, _, body) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant)]).await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello");

    fx.finish().await;
}

#[tokio::test]
async fn port_share_public_admits_visibility_but_only_connect_authorizes_the_dial() {
    let Some(fx) = Fixture::start("apps-proxy-portshare", false, false).await else {
        return;
    };
    let workspace_id: Uuid = sqlx::query_scalar("SELECT id FROM workspaces WHERE name = 'devbox'")
        .fetch_one(&fx.pool)
        .await
        .expect("seed workspace id");
    sqlx::query(
        "INSERT INTO workspace_agent_port_shares
             (workspace_id, agent_name, port, share_level, protocol)
         VALUES ($1, 'main', 5500, 'public', 'http')",
    )
    .bind(workspace_id)
    .execute(&fx.pool)
    .await
    .expect("seed public port share");
    let host = fx.host("5500--main");

    // Anonymous on a public port share: visibility yes, dial never; the
    // viewer is sent through the sign-in hop first.
    let (status, headers, _) = raw(fx.addr, &host, "GET", "/", &[]).await;
    assert_eq!(status, 302);
    assert!(
        header(&headers, "location")
            .expect("hop location")
            .starts_with("http://control.test/api/v1/apps/auth-redirect"),
        "{headers:?}"
    );

    // carol signs in: the public share admits her identity, but without
    // `connect` the dial gate answers an honest 403.
    let token = hop_token(&fx, &fx.carol, &host, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("Workspace connect"), "{body}");

    // bob's org-level `connect` is what authorizes the same dial.
    let grant = owner_grant(&fx, &fx.bob, &host).await;
    let (status, _, body) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant)]).await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello");
    let observed = fx.observed();
    assert_eq!(observed.len(), 1, "only bob's dial reaches the agent");
    assert!(
        observed[0].contains(&format!("host: {host}")),
        "{}",
        observed[0]
    );

    fx.finish().await;
}

#[tokio::test]
async fn outsider_exchanging_on_an_owner_app_finds_nothing() {
    let Some(fx) = Fixture::start("apps-proxy-outsider", false, false).await else {
        return;
    };
    fx.register("topsecret", None).await;
    let host = fx.host("topsecret");

    // bob passes the identity hop (the API only mints a sign-in token) and
    // the proxy's re-authorization finds no readable app: owner-level apps
    // are invisible (404), matching `host_token`.
    let token = hop_token(&fx, &fx.bob, &host, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 404);
    assert!(body.contains("App not found"), "{body}");
    assert!(fx.observed().is_empty(), "a denied open must not dial");

    fx.finish().await;
}

#[tokio::test]
async fn offline_agent_and_dial_failure_answer_honestly() {
    let Some(fx) = Fixture::start("apps-proxy-offline", false, true).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    let host = fx.host("hub");
    let grant = owner_grant(&fx, &fx.alice, &host).await;

    let (status, _, body) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant)]).await;
    assert_eq!(status, 502);
    assert!(body.contains("Workspace"), "{body}");

    fx.finish().await;
}

#[tokio::test]
async fn reserved_port_hosts_are_rejected_before_resolution() {
    let Some(fx) = Fixture::start("apps-proxy-reserved", false, false).await else {
        return;
    };
    let (status, _, body) = raw(fx.addr, &fx.host("7--main"), "GET", "/", &[]).await;
    assert_eq!(status, 400);
    assert!(body.contains("Reserved port"), "{body}");
    fx.finish().await;
}

#[tokio::test]
async fn non_app_traffic_falls_through_untouched() {
    let Some(fx) = Fixture::start("apps-proxy-pass", false, false).await else {
        return;
    };
    // The control host and an unrelated host both reach the dashboard
    // router (the sentinel fallback), even though the guard is mounted.
    for host in [CONTROL, "elsewhere.test"] {
        let (status, _, body) = raw(fx.addr, host, "GET", "/whatever", &[]).await;
        assert_eq!(status, 404, "{host}");
        assert_eq!(body, "dashboard", "{host}");
    }
    fx.finish().await;
}

#[tokio::test]
async fn path_apps_are_owner_forced_behind_the_flag() {
    let Some(fx) = Fixture::start("apps-proxy-path", true, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    fx.register("staff", Some("authenticated")).await;
    let path = "/@alice/devbox.main/apps/hub/";

    // Anonymous on the dashboard origin: bounced through the hop like the
    // wildcard surface (same identity discipline).
    let (status, headers, _) = raw(fx.addr, CONTROL, "GET", path, &[]).await;
    assert_eq!(status, 302);
    assert!(
        header(&headers, "location")
            .expect("hop location")
            .starts_with("http://control.test/api/v1/apps/auth-redirect"),
        "{headers:?}"
    );

    // The owner rides a session (safe method, same-origin) and proxies.
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        path,
        &[("authorization", format!("Bearer {}", fx.alice))],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello");
    let observed = fx.observed();
    assert!(
        observed[0].starts_with("GET / HTTP/1.1"),
        "prefix stripped: {}",
        observed[0]
    );

    // bob reads nothing here: path opens are forced to the owner level no
    // matter the app's sharing level.
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        path,
        &[("authorization", format!("Bearer {}", fx.bob))],
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("Access denied"), "{body}");

    // The agentless form works the same, and the exchange loop binds
    // the cookie to the canonical path prefix (no agent segment).
    let identity = "control.test/@alice/devbox/apps/staff";
    let token = hop_token(&fx, &fx.alice, identity, "/").await;
    let (status, headers, _) = raw(
        fx.addr,
        CONTROL,
        "GET",
        &format!("/@alice/devbox/apps/staff?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 307);
    let cookie = header(&headers, "set-cookie").expect("grant cookie");
    assert!(
        cookie.contains("Path=/@alice/devbox/apps/staff"),
        "path-scope cookie: {cookie}"
    );

    fx.finish().await;
}

#[tokio::test]
async fn path_form_disabled_by_default() {
    let Some(fx) = Fixture::start("apps-proxy-path-off", false, false).await else {
        return;
    };
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        "/@alice/devbox.main/apps/hub/",
        &[],
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(body, "dashboard", "path traffic falls through when off");
    fx.finish().await;
}

/// Test-side `IntoClientRequest` mirroring the proxy's own: the WebSocket
/// URI names the app host while the TCP connection stays on localhost.
struct AppWsRequest {
    uri: String,
    host: String,
    cookie: Option<String>,
}

impl tokio_tungstenite::tungstenite::client::IntoClientRequest for AppWsRequest {
    fn into_client_request(
        self,
    ) -> tokio_tungstenite::tungstenite::Result<
        tokio_tungstenite::tungstenite::handshake::client::Request,
    > {
        use axum::http::{HeaderName, HeaderValue};
        use tokio_tungstenite::tungstenite as ts;
        let mut request = http::Request::get(self.uri.as_str())
            .body(())
            .map_err(|_| ts::Error::Http(Box::new(http::Response::new(None))))?;
        let headers = request.headers_mut();
        headers.insert(
            axum::http::header::HOST,
            HeaderValue::from_str(&self.host).expect("host"),
        );
        if let Some(cookie) = self.cookie {
            headers.insert(
                axum::http::header::COOKIE,
                HeaderValue::from_str(&cookie).expect("grant cookie"),
            );
        }
        headers.insert(
            axum::http::header::CONNECTION,
            HeaderValue::from_static("Upgrade"),
        );
        headers.insert(
            axum::http::header::UPGRADE,
            HeaderValue::from_static("websocket"),
        );
        headers.insert(
            HeaderName::from_static("sec-websocket-version"),
            HeaderValue::from_static("13"),
        );
        headers.insert(
            HeaderName::from_static("sec-websocket-key"),
            HeaderValue::from_str(&ts::handshake::client::generate_key()).expect("key"),
        );
        Ok(request)
    }
}

#[tokio::test]
async fn websocket_upgrades_bridge_through_the_dial() {
    let Some(fx) = Fixture::start("apps-proxy-ws", false, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    let host = fx.host("hub");
    let grant = owner_grant(&fx, &fx.alice, &host).await;

    let stream = TcpStream::connect(fx.addr).await.expect("connect");
    let (ws, response) = tokio_tungstenite::client_async(
        AppWsRequest {
            uri: format!("ws://{host}/ws"),
            host: host.clone(),
            cookie: Some(grant),
        },
        stream,
    )
    .await
    .expect("handshake");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    let mut ws = ws;
    let mut first = None;
    while let Some(message) = ws.next().await {
        match message {
            Ok(tokio_tungstenite::tungstenite::Message::Text(text)) => {
                first = Some(text.to_string());
                break;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert_eq!(first.as_deref(), Some("upstream-hi"));

    let observed = fx.observed();
    assert_eq!(observed.len(), 1);
    // The upgrade head is written by tungstenite's client handshake, which
    // uses canonical header casing (unlike the byte pump's lowercased names).
    let observed_head = observed[0].to_ascii_lowercase();
    assert!(
        observed_head.contains("upgrade: websocket"),
        "{}",
        observed[0]
    );
    assert!(
        observed_head.contains(&format!("host: {host}")),
        "{}",
        observed[0]
    );
    assert!(
        observed_head.contains("sec-websocket-key"),
        "{}",
        observed[0]
    );
    fx.finish().await;
}

#[tokio::test]
async fn port_cap_denies_anonymous_and_stale_opens_but_preserves_implicit_owner() {
    let Some(fx) = Fixture::start("apps-proxy-port-cap", false, false).await else {
        return;
    };
    let workspace_id: Uuid = sqlx::query_scalar("SELECT id FROM workspaces WHERE name = 'devbox'")
        .fetch_one(&fx.pool)
        .await
        .expect("workspace id");
    sqlx::query(
        "INSERT INTO workspace_agent_port_shares
             (workspace_id, agent_name, port, share_level, protocol)
         VALUES ($1, 'main', 5500, 'public', 'http')",
    )
    .bind(workspace_id)
    .execute(&fx.pool)
    .await
    .expect("seed public share");
    let public_host = fx.host("5500--main");
    fx.register("hub", Some("public")).await;
    let app_host = fx.host("hub");

    // Lowering the cap without reconciliation must not leave an anonymous
    // public bypass for either an app or a port. Requests are denied before
    // the sign-in hop or dial.
    set_port_cap(&fx, "owner").await;
    let (status, _, body) = raw(fx.addr, &app_host, "GET", "/", &[]).await;
    assert_eq!(status, 403, "{body}");
    let (status, _, body) = raw(fx.addr, &public_host, "GET", "/", &[]).await;
    assert_eq!(status, 403, "{body}");
    assert!(fx.observed().is_empty());

    // The same stale row is denied for an identified connect holder too.
    let token = hop_token(&fx, &fx.bob, &public_host, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &public_host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(fx.observed().is_empty());

    // Public visibility returns only when the cap permits it; anonymous users
    // still go through the normal sign-in hop rather than dialing directly.
    set_port_cap(&fx, "public").await;
    let (status, headers, _) = raw(fx.addr, &app_host, "GET", "/", &[]).await;
    assert_eq!(status, 302);
    assert!(header(&headers, "location").is_some());
    let (status, headers, _) = raw(fx.addr, &public_host, "GET", "/", &[]).await;
    assert_eq!(status, 302);
    assert!(header(&headers, "location").is_some());
    assert!(fx.observed().is_empty());

    // With no share row, the implicit owner route works under the strictest
    // cap for the owner, while a share-only viewer still needs connect.
    set_port_cap(&fx, "owner").await;
    let implicit_host = fx.host("5699--main");
    let grant = owner_grant(&fx, &fx.alice, &implicit_host).await;
    let (status, _, body) = raw(fx.addr, &implicit_host, "GET", "/", &[("cookie", grant)]).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(fx.observed().len(), 1);

    let token = hop_token(&fx, &fx.carol, &implicit_host, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &implicit_host,
        "GET",
        &format!("/?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        fx.observed().len(),
        1,
        "only the owner dial reached the agent"
    );

    fx.finish().await;
}

#[tokio::test]
async fn path_routes_stay_owner_forced_under_a_strict_cap() {
    let Some(fx) = Fixture::start("apps-proxy-path-cap", true, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    set_port_cap(&fx, "owner").await;
    let path = "/@alice/devbox.main/apps/hub/";

    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        path,
        &[("authorization", format!("Bearer {}", fx.alice))],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        path,
        &[("authorization", format!("Bearer {}", fx.bob))],
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, headers, _) = raw(fx.addr, CONTROL, "GET", path, &[]).await;
    assert_eq!(status, 302);
    assert!(header(&headers, "location").is_some());

    fx.finish().await;
}

#[tokio::test]
async fn path_grant_does_not_cross_agent_route_identities() {
    let Some(fx) = Fixture::start("apps-proxy-path-identity", true, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    let identity = "control.test/@alice/devbox.main/apps/hub";
    let token = hop_token(&fx, &fx.alice, identity, "/").await;
    let path = "/@alice/devbox.main/apps/hub/";
    let (status, headers, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        &format!("{path}?libredev_token={token}"),
        &[],
    )
    .await;
    assert_eq!(status, 307, "{body}");
    let cookie = header(&headers, "set-cookie")
        .expect("path grant cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();

    // The agent segment is route identity even though database lookup folds
    // its ASCII case. A manually presented cookie must not cross that route.
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        "/@alice/devbox.MAIN/apps/hub/",
        &[("cookie", cookie.clone())],
    )
    .await;
    assert_eq!(status, 302, "cross-agent grant replay: {body}");
    assert!(fx.observed().is_empty(), "replay must not dial");

    // The same identity still works, and DNS host case folding remains valid.
    for host in [CONTROL, "CONTROL.TEST"] {
        let (status, _, body) =
            raw(fx.addr, host, "GET", path, &[("cookie", cookie.clone())]).await;
        assert_eq!(status, 200, "same path grant on {host}: {body}");
    }
    assert_eq!(fx.observed().len(), 2);

    fx.finish().await;
}

#[tokio::test]
async fn restricted_pat_and_grants_stay_within_workspace_identity() {
    let Some(fx) = Fixture::start("apps-proxy-pat-identity", true, false).await else {
        return;
    };
    fx.register("alpha", Some("public")).await;
    fx.register_on(fx.agent_b, "beta", Some("public")).await;
    let host_a = fx.host("alpha");
    let host_b = fx.host_b("beta");
    assert_ne!(fx.workspace_a, fx.workspace_b);
    let pat = fx.restricted_pat(fx.alice_id, fx.workspace_a).await;

    // Alice owns both workspaces, but an A-ceiling PAT is not an owner
    // bypass: neither handoff endpoint may mint for B.
    let redirect_b = format!("http://{host_b}/");
    let response = no_redirect_client()
        .get(fx.url("/api/v1/apps/auth-redirect"))
        .bearer_auth(&pat)
        .query(&[
            ("host", host_b.as_str()),
            ("redirect_uri", redirect_b.as_str()),
            ("mode", "query"),
        ])
        .send()
        .await
        .expect("foreign auth redirect");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = no_redirect_client()
        .post(fx.url("/api/v1/apps/host-token"))
        .bearer_auth(&pat)
        .json(&json!({ "host": host_b }))
        .send()
        .await
        .expect("foreign host token");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // The same PAT may complete A's handoff. Present its sign-in at B first:
    // identity verification rejects it without consuming the jti, so the
    // legitimate A exchange still succeeds and a later replay is refused.
    let signin = hop_token(&fx, &pat, &host_a, "/").await;
    let (status, _, body) = raw(
        fx.addr,
        &host_b,
        "GET",
        &format!("/?libredev_token={signin}"),
        &[],
    )
    .await;
    assert_eq!(status, 403, "A sign-in at B: {body}");
    assert!(fx.observed().is_empty());
    let (status, headers, body) = raw(
        fx.addr,
        &host_a,
        "GET",
        &format!("/?libredev_token={signin}"),
        &[],
    )
    .await;
    assert_eq!(status, 307, "A sign-in at A: {body}");
    let cookie = header(&headers, "set-cookie")
        .expect("A grant cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();
    let (status, _, _) = raw(
        fx.addr,
        &host_a,
        "GET",
        &format!("/?libredev_token={signin}"),
        &[],
    )
    .await;
    assert_eq!(status, 403, "sign-in replay must fail");
    assert!(fx.observed().is_empty());

    // A's grant cannot be used at B, while the same-identity cookie leg still
    // proxies and re-mints normally.
    let before = fx.observed().len();
    let (status, _, body) = raw(fx.addr, &host_b, "GET", "/", &[("cookie", cookie.clone())]).await;
    assert_eq!(status, 302, "A grant at B: {body}");
    assert_eq!(fx.observed().len(), before);
    let (status, _, body) = raw(fx.addr, &host_a, "GET", "/", &[("cookie", cookie)]).await;
    assert_eq!(status, 200, "A grant at A: {body}");
    assert_eq!(fx.observed().len(), before + 1);

    // Direct path-form bearer legs carry the PAT ceiling on every request,
    // including the owner fast-path: B is denied and A still dials.
    let before = fx.observed().len();
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        "/@alice/otherbox/apps/beta/",
        &[("authorization", format!("Bearer {pat}"))],
    )
    .await;
    assert_eq!(status, 403, "A-ceiling PAT at path B: {body}");
    assert_eq!(fx.observed().len(), before);
    let (status, _, body) = raw(
        fx.addr,
        CONTROL,
        "GET",
        "/@alice/devbox/apps/alpha/",
        &[("authorization", format!("Bearer {pat}"))],
    )
    .await;
    assert_eq!(status, 200, "A-ceiling PAT at path A: {body}");
    assert_eq!(fx.observed().len(), before + 1);

    fx.finish().await;
}

#[tokio::test]
async fn cookie_requests_recheck_share_and_role_revocation() {
    let Some(fx) = Fixture::start("apps-proxy-revocation", false, false).await else {
        return;
    };
    fx.register("staff", Some("authenticated")).await;
    let host = fx.host("staff");
    let grant = owner_grant(&fx, &fx.bob, &host).await;
    let (status, _, body) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant.clone())]).await;
    assert_eq!(status, 200, "initial cookie open: {body}");
    let before = fx.observed().len();

    // Revoking the share must invalidate the already-issued cookie on the
    // next request, rather than trusting its stateless subject claim.
    sqlx::query(
        "UPDATE workspace_apps SET sharing_level = 'owner' WHERE agent_id = $1 AND slug = 'staff'",
    )
    .bind(fx.agent_id)
    .execute(&fx.pool)
    .await
    .expect("revoke app share");
    let (status, _, _) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant.clone())]).await;
    assert_eq!(status, 404, "revoked share must hide the owner app");
    assert_eq!(fx.observed().len(), before);

    // Restore visibility, then revoke Bob's connect-bearing role. The role
    // cache is invalidated as the role writer does; the next cookie request
    // must still re-evaluate connect and refuse the dial.
    sqlx::query(
        "UPDATE workspace_apps SET sharing_level = 'authenticated' WHERE agent_id = $1 AND slug = 'staff'",
    )
    .bind(fx.agent_id)
    .execute(&fx.pool)
    .await
    .expect("restore app share");
    sqlx::query(
        "DELETE FROM role_assignments WHERE user_id = (SELECT id FROM users WHERE username = 'bob')",
    )
    .execute(&fx.pool)
    .await
    .expect("revoke role");
    libredev_server::authorization::invalidate_role_cache();
    let (status, _, body) = raw(fx.addr, &host, "GET", "/", &[("cookie", grant)]).await;
    assert_eq!(status, 403, "revoked connect role: {body}");
    assert_eq!(fx.observed().len(), before);

    fx.finish().await;
}

#[tokio::test]
async fn concurrent_http_signin_redemption_is_single_use_across_replicas() {
    let Some(fx) = Fixture::start("apps-proxy-ha-http", false, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;
    let replica = fx.spawn_replica().await;
    let expected = AppTokenRing::from_root(&fx.app_root, 1);
    assert_eq!(
        replica.state.app_tokens.jwks(),
        expected.jwks(),
        "independent replicas publish the same root-derived JWKS"
    );
    let host = fx.host("hub");
    let token = hop_token_at(replica.addr, &fx.alice, &host, "/").await;

    let first_addr = fx.addr;
    let second_addr = replica.addr;
    let first_host = host.clone();
    let second_host = host.clone();
    let first_token = token.clone();
    let first = tokio::spawn(async move {
        raw(
            first_addr,
            &first_host,
            "GET",
            &format!("/?libredev_token={first_token}"),
            &[],
        )
        .await
    });
    let second = tokio::spawn(async move {
        raw(
            second_addr,
            &second_host,
            "GET",
            &format!("/?libredev_token={token}"),
            &[],
        )
        .await
    });
    let (status_a, headers_a, body_a) = first.await.expect("first redemption");
    let (status_b, headers_b, body_b) = second.await.expect("second redemption");
    let mut statuses = [status_a, status_b];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [307, 403],
        "exactly one HTTP redemption wins: {status_a} ({body_a}), {status_b} ({body_b})"
    );
    let (winner, winner_headers) = if status_a == 307 {
        (fx.addr, headers_a)
    } else {
        (replica.addr, headers_b)
    };
    let cookie = header(&winner_headers, "set-cookie")
        .expect("winning grant cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();
    let other = if winner == fx.addr {
        replica.addr
    } else {
        fx.addr
    };
    let (status, _, body) = raw(other, &host, "GET", "/", &[("cookie", cookie)]).await;
    assert_eq!(status, 200, "grant verifies on the other replica: {body}");

    replica.finish().await;
    fx.finish().await;
}
