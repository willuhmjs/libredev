//! Route-contract coverage for the TCP port-forward surface
//! (`crates/libredev-server/src/portforward.rs`).
//!
//! These tests pin the authorization boundary end-to-end over the mounted
//! HTTP surface with an in-memory auth store: anonymous callers are refused,
//! a principal without workspace `connect` is refused *before* any dial,
//! unknown agents read as not-found, port parameters are validated before
//! the backend is consulted, unwired or refused dials answer `UNAVAILABLE`
//! instead of upgrading, the authorized path dials the exact signed
//! `tcp.v1:localhost:{port}` scope (never the unscoped fallback), bytes
//! relay both ways over the upgraded tunnel, and listening-port reads are
//! honest *no data* until an agent reports. Forged/replayed scoped grants
//! are pinned by `tests/apps_dial.rs` against the real minter, gateway, and
//! agent-side verifier this route's `MeshAppDialBackend` shares.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use http::header;
use libredev_mesh::dial::{ByteStream, DialError, DialRejectCode, MeshStream};
use libredev_server::{
    ApiError, AppState,
    apps::{AppDialBackend, UnavailableAppDialBackend},
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore, Role, UserRecord},
    },
    router::api_router_with_auth,
    terminal::{TerminalAuthorizer, TerminalGrant, TerminalService, UnavailablePtyDial},
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest, error::Error as WsError, http::StatusCode},
};
use uuid::Uuid;

const FORBIDDEN_MESSAGE: &str = "Workspace connect permission is required.";

/// One recorded `dial_upstream_for_user` call.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DialCall {
    workspace_id: Uuid,
    agent_id: Uuid,
    service: String,
}

/// Backend that records scoped dial calls and hands out one duplex half per
/// authorized dial (the test keeps the peer half to assert relay traffic).
/// The unscoped `dial_upstream` path must never be reached.
struct RecordingDial {
    scoped: Arc<Mutex<Vec<DialCall>>>,
    unscoped: Arc<AtomicUsize>,
    peers: Arc<Mutex<Vec<tokio::io::DuplexStream>>>,
}

impl RecordingDial {
    fn new() -> Self {
        Self {
            scoped: Arc::default(),
            unscoped: Arc::default(),
            peers: Arc::default(),
        }
    }
}

#[async_trait]
impl AppDialBackend for RecordingDial {
    async fn dial_upstream(
        &self,
        _agent_id: Uuid,
        _service: &str,
    ) -> Result<MeshStream, DialError> {
        self.unscoped.fetch_add(1, Ordering::SeqCst);
        Err(DialError::refused(
            DialRejectCode::NotPermitted,
            "port-forward must dial through the scoped user path",
        ))
    }

    async fn dial_upstream_for_user(
        &self,
        _user: &UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
        service: &str,
    ) -> Result<MeshStream, DialError> {
        self.scoped.lock().expect("lock").push(DialCall {
            workspace_id,
            agent_id,
            service: service.to_owned(),
        });
        let (server_half, peer_half) = tokio::io::duplex(4096);
        self.peers.lock().expect("lock").push(peer_half);
        Ok(MeshStream::new(
            ByteStream::new(server_half),
            Uuid::nil(),
            Uuid::nil(),
            service,
            1,
        ))
    }
}

/// Directory-free authorizer keyed on the fixture agent: `allowed` user ids
/// hold workspace `connect`; everyone else gets the canonical denial and
/// unknown agents read as hidden not-found.
struct FixtureAuthorizer {
    agent_id: Uuid,
    workspace_id: Uuid,
    allowed: Vec<Uuid>,
}

#[async_trait]
impl TerminalAuthorizer for FixtureAuthorizer {
    async fn authorize_connect(
        &self,
        user: &UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        if agent_id != self.agent_id {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        }
        if self.allowed.contains(&user.id) {
            return Ok(TerminalGrant {
                workspace_id: self.workspace_id,
            });
        }
        Err(ApiError::from(libredev_common::Error::forbidden(
            FORBIDDEN_MESSAGE,
        )))
    }
}

struct Deployed {
    addr: SocketAddr,
    ada_token: String,
    bob_token: String,
    agent_id: Uuid,
    workspace_id: Uuid,
    scoped: Arc<Mutex<Vec<DialCall>>>,
    unscoped: Arc<AtomicUsize>,
    peers: Arc<Mutex<Vec<tokio::io::DuplexStream>>>,
    server: JoinHandle<()>,
}

impl Drop for Deployed {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Boot the API with `ada` (workspace connect) and `bob` (none) plus an
/// injected dial backend.
async fn deploy(backend: RecordingDial) -> Deployed {
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store.clone(), &config);
    store
        .create_user("owner@example.com", "owner", "hash", Role::Owner)
        .await
        .expect("owner");
    let ada = store
        .create_user("ada@example.com", "ada", "hash", Role::Member)
        .await
        .expect("ada");
    let bob = store
        .create_user("bob@example.com", "bob", "hash", Role::Member)
        .await
        .expect("bob");
    let mut tokens = Vec::new();
    for user in [&ada, &bob] {
        let issued = auth
            .issue_session(user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        tokens.push(issued.token);
    }
    let agent_id = Uuid::now_v7();
    let workspace_id = Uuid::now_v7();
    let scoped = Arc::clone(&backend.scoped);
    let unscoped = Arc::clone(&backend.unscoped);
    let peers = Arc::clone(&backend.peers);
    let terminal = TerminalService::new(
        Arc::new(UnavailablePtyDial),
        Arc::new(FixtureAuthorizer {
            agent_id,
            workspace_id,
            allowed: vec![ada.id],
        }),
    );
    let state = AppState::new(config)
        .with_terminal(Arc::new(terminal))
        .with_app_dial(Arc::new(backend));
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    Deployed {
        addr,
        ada_token: tokens[0].clone(),
        bob_token: tokens[1].clone(),
        agent_id,
        workspace_id,
        scoped,
        unscoped,
        peers,
        server,
    }
}

fn http_url(deployed: &Deployed, path: &str) -> String {
    format!("http://{}/api/v1{path}", deployed.addr)
}

fn listen_url(deployed: &Deployed, agent_id: Uuid, port: &str) -> String {
    format!(
        "ws://{}/api/v1/agents/{agent_id}/listen?port={port}",
        deployed.addr
    )
}

fn ws_request(url: &str, token: Option<&str>) -> http::Request<()> {
    let mut request = url.into_client_request().expect("client request");
    if let Some(token) = token {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().expect("bearer"),
        );
    }
    request
}

async fn connect_ws(
    url: &str,
    token: Option<&str>,
) -> Result<
    (
        WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        StatusCode,
    ),
    WsError,
> {
    let (socket, response) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, token)),
    )
    .await
    .expect("ws connect timeout")?;
    Ok((socket, response.status()))
}

async fn rejection_status(url: &str, token: Option<&str>) -> StatusCode {
    let error = connect_ws(url, token)
        .await
        .expect_err("handshake must fail");
    match error {
        WsError::Http(response) => response.status(),
        other => panic!("expected an HTTP rejection, got {other:?}"),
    }
}

async fn next_peer(deployed: &Deployed) -> tokio::io::DuplexStream {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(peer) = deployed.peers.lock().expect("lock").pop() {
                return peer;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dial peer timeout")
}

#[tokio::test]
async fn listening_ports_requires_authentication() {
    let deployed = Deployed::for_test().await;
    let response = reqwest::Client::new()
        .get(http_url(
            &deployed,
            &format!("/agents/{}/listening-ports", deployed.agent_id),
        ))
        .send()
        .await
        .expect("anonymous read");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body: Value = response.json().await.expect("envelope");
    assert_eq!(body["code"], "UNAUTHENTICATED");
}

impl Deployed {
    async fn for_test() -> Self {
        deploy(RecordingDial::new()).await
    }
}

#[tokio::test]
async fn wrong_user_is_forbidden_and_a_foreign_agent_stays_hidden() {
    let deployed = Deployed::for_test().await;

    // bob has no workspace `connect`: the read is a 403 before any state.
    let denial = reqwest::Client::new()
        .get(http_url(
            &deployed,
            &format!("/agents/{}/listening-ports", deployed.agent_id),
        ))
        .bearer_auth(&deployed.bob_token)
        .send()
        .await
        .expect("denied read");
    assert_eq!(denial.status(), StatusCode::FORBIDDEN);
    let body: Value = denial.json().await.expect("envelope");
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["message"], FORBIDDEN_MESSAGE);

    // bob must not upgrade the forward tunnel either, and nothing dials.
    let url = listen_url(&deployed, deployed.agent_id, "8080");
    let status = rejection_status(&url, Some(&deployed.bob_token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        deployed.scoped.lock().expect("lock").is_empty(),
        "denied principal dialed"
    );

    // An agent outside the fixture reads as hidden not-found even for ada.
    let foreign = Uuid::now_v7();
    let response = reqwest::Client::new()
        .get(http_url(
            &deployed,
            &format!("/agents/{foreign}/listening-ports"),
        ))
        .bearer_auth(&deployed.ada_token)
        .send()
        .await
        .expect("foreign read");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let url = listen_url(&deployed, foreign, "8080");
    let status = rejection_status(&url, Some(&deployed.ada_token)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        deployed.scoped.lock().expect("lock").is_empty(),
        "hidden agent dialed"
    );
}

#[tokio::test]
async fn port_parameters_are_validated_before_any_dial() {
    let deployed = Deployed::for_test().await;
    for raw in ["", "abc", "-1", "8", "0", "70000"] {
        let url = listen_url(&deployed, deployed.agent_id, raw);
        let status = rejection_status(&url, Some(&deployed.ada_token)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "port {raw:?}");
    }
    // Missing parameter entirely.
    let url = format!(
        "ws://{}/api/v1/agents/{}/listen",
        deployed.addr, deployed.agent_id
    );
    let status = rejection_status(&url, Some(&deployed.ada_token)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        deployed.scoped.lock().expect("lock").is_empty(),
        "invalid ports must not reach the dial backend"
    );
    assert_eq!(deployed.unscoped.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refused_dials_answer_unavailable_without_upgrading() {
    // The unwired default backend must produce a 503 envelope, never a
    // half-open upgrade.
    let deployed = Deployed::for_test().await;
    // Deployed's own backend refuses only via the route; replace dial path:
    // an anonymous-free path first — use a second server with the default.
    drop(deployed);
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store.clone(), &config);
    let ada = store
        .create_user("ada@example.com", "ada", "hash", Role::Member)
        .await
        .expect("ada");
    let issued = auth
        .issue_session(&ada, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session");
    let agent_id = Uuid::now_v7();
    let workspace_id = Uuid::now_v7();
    let terminal = TerminalService::new(
        Arc::new(UnavailablePtyDial),
        Arc::new(FixtureAuthorizer {
            agent_id,
            workspace_id,
            allowed: vec![ada.id],
        }),
    );
    let state = AppState::new(config)
        .with_terminal(Arc::new(terminal))
        .with_app_dial(Arc::new(UnavailableAppDialBackend));
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    let url = format!("ws://{addr}/api/v1/agents/{agent_id}/listen?port=9090");
    let status = rejection_status(&url, Some(&issued.token)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    server.abort();
}

#[tokio::test]
async fn authorized_forward_dials_the_exact_tcp_scope_and_relays_bytes() {
    let deployed = Deployed::for_test().await;
    let url = listen_url(&deployed, deployed.agent_id, "9999");
    let (mut socket, status) = connect_ws(&url, Some(&deployed.ada_token))
        .await
        .expect("authorized upgrade");
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);

    // The exact scoped service name was presented — never the unscoped
    // fallback (which the backend would have counted).
    let calls = deployed.scoped.lock().expect("lock").clone();
    assert_eq!(
        calls,
        vec![DialCall {
            workspace_id: deployed.workspace_id,
            agent_id: deployed.agent_id,
            service: "tcp.v1:localhost:9999".to_owned(),
        }]
    );
    assert_eq!(deployed.unscoped.load(Ordering::SeqCst), 0);

    let mut peer = next_peer(&deployed).await;
    socket
        .send(Message::Binary(b"tcp bytes".to_vec().into()))
        .await
        .expect("send binary");
    let mut received = [0_u8; 9];
    peer.read_exact(&mut received).await.expect("relay up");
    assert_eq!(&received, b"tcp bytes");
    peer.write_all(b"back").await.expect("relay down");
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("relay down timeout")
        .expect("relay down message")
        .expect("relay down frame");
    let Message::Binary(bytes) = message else {
        panic!("expected binary, got {message:?}");
    };
    assert_eq!(bytes.as_ref(), b"back");

    drop(socket);
    drop(peer);
}

#[tokio::test]
async fn listening_ports_watch_requires_connect_and_emits_honest_no_data() {
    let deployed = Deployed::for_test().await;
    let url = format!(
        "http://{}/api/v1/agents/{}/listening-ports/watch",
        deployed.addr, deployed.agent_id
    );
    let client = reqwest::Client::new();

    let anonymous = client
        .get(&url)
        .header(header::ACCEPT, "text/event-stream")
        .send()
        .await
        .expect("anonymous watch");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let denied = client
        .get(&url)
        .header(header::ACCEPT, "text/event-stream")
        .bearer_auth(&deployed.bob_token)
        .send()
        .await
        .expect("denied watch");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let foreign = format!(
        "http://{}/api/v1/agents/{}/listening-ports/watch",
        deployed.addr,
        Uuid::now_v7()
    );
    let hidden = client
        .get(foreign)
        .header(header::ACCEPT, "text/event-stream")
        .bearer_auth(&deployed.ada_token)
        .send()
        .await
        .expect("foreign watch");
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);

    let mut response = client
        .get(&url)
        .header(header::ACCEPT, "text/event-stream")
        .bearer_auth(&deployed.ada_token)
        .send()
        .await
        .expect("authorized watch");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"))
    );
    let mut body = String::new();
    for _ in 0..6 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), response.chunk())
            .await
            .expect("SSE chunk timeout")
            .expect("SSE chunk");
        let Some(chunk) = chunk else { break };
        body.push_str(&String::from_utf8_lossy(&chunk));
        if body.contains("listening-ports") && body.contains("collected_at") {
            break;
        }
    }
    assert!(body.contains("listening-ports"), "SSE body: {body}");
    assert!(body.contains("collected_at"), "SSE body: {body}");
    assert!(
        body.contains("null"),
        "no report must remain no data: {body}"
    );
    assert!(body.contains("ports"), "SSE body: {body}");
}

#[tokio::test]
async fn listening_ports_reads_honest_no_data_until_the_agent_reports() {
    let deployed = Deployed::for_test().await;
    let response = reqwest::Client::new()
        .get(http_url(
            &deployed,
            &format!("/agents/{}/listening-ports", deployed.agent_id),
        ))
        .bearer_auth(&deployed.ada_token)
        .send()
        .await
        .expect("read");
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.expect("json");
    // No report is *no data*: empty list, null collected_at, not stale.
    assert_eq!(body["ports"], serde_json::json!([]));
    assert_eq!(body["collected_at"], Value::Null);
    assert_eq!(body["stale"], serde_json::json!(false));
    assert_eq!(body["protocol"], "tcp");
    assert_eq!(body["agent_id"], deployed.agent_id.to_string());
    // The read never dials and never falls back to unscoped transport.
    assert!(deployed.scoped.lock().expect("lock").is_empty());
    assert_eq!(deployed.unscoped.load(Ordering::SeqCst), 0);
}
