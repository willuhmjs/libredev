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
use libredev_server::apps::{self, APP_GRANT_COOKIE, AppDialBackend, UnavailableAppDialBackend};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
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

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    alice: String,
    bob: String,
    agent_id: Uuid,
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
        for member in [&alice, &bob] {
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
        // holds org-level read/connect but owns nothing.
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
        // `apps_crud_pg.rs`).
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
        .bind(Uuid::now_v7())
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

        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.options = Arc::new(ServerOptions {
            path_apps_enable: path_apps,
            ..ServerOptions::default()
        });
        state = state.with_auth(auth.clone());
        state = state.with_app_dial(Arc::new(FakeDial {
            observed: observed.clone(),
            unavailable,
        }));
        let app = Router::new()
            .nest(
                "/api/v1",
                apps::routes()
                    .layer(AddExtensionLayer::new(auth))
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
            agent_id,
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

    /// Registers an app and (optionally) widens its sharing beyond the
    /// default `owner` level.
    async fn register(&self, slug: &str, share_level: Option<&str>) {
        let mut body = json!({
            "slug": slug,
            "display_name": format!("{slug} app"),
            "url": "http://127.0.0.1:8080",
            "subdomain": true,
        });
        let response = no_redirect_client()
            .post(self.url(&format!("/api/v1/agents/{}/apps", self.agent_id)))
            .bearer_auth(&self.alice)
            .json(&body)
            .send()
            .await
            .expect("register");
        assert_eq!(response.status(), StatusCode::CREATED, "register {slug}");
        if let Some(level) = share_level {
            body = json!({ "share_level": level });
            let response = no_redirect_client()
                .patch(self.url(&format!("/api/v1/agents/{}/apps/{slug}", self.agent_id)))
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
    let redirect_uri = format!("http://{identity}{return_path}");
    let response = no_redirect_client()
        .get(fixture.url("/api/v1/apps/auth-redirect"))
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
async fn public_app_proxies_anonymously_without_a_cookie() {
    let Some(fx) = Fixture::start("apps-proxy-public", false, false).await else {
        return;
    };
    fx.register("hub", Some("public")).await;

    let (status, headers, body) = raw(fx.addr, &fx.host("hub"), "GET", "/", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(body, "hello");
    assert!(
        !headers_named(&headers, "set-cookie")
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{APP_GRANT_COOKIE}="))),
        "anonymous opens get no grant"
    );
    let observed = fx.observed();
    assert_eq!(observed.len(), 1);
    assert!(
        !observed[0].contains("cookie:"),
        "no cookie to forward: {}",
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

    let (status, _, body) = raw(fx.addr, &fx.host("hub"), "GET", "/", &[]).await;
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

    let stream = TcpStream::connect(fx.addr).await.expect("connect");
    let (ws, response) = tokio_tungstenite::client_async(
        AppWsRequest {
            uri: format!("ws://{host}/ws"),
            host: host.clone(),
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
