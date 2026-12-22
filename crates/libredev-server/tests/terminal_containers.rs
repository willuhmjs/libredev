//! Container terminal coverage for the spec 38 section 10 matrix: the
//! `container` selector resolves server-side to a child of the addressed
//! parent, the workspace `connect` action stays on the parent, the dial
//! targets the resolved child (never the parent), tickets bind the
//! selectors they were minted with, and `container_user` is pattern-checked
//! on the wire. Child rows land with migration 0016 (DC-DB); these tests
//! drive the same resolution semantics through a fake directory.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{Router, http::header};
use futures_util::StreamExt;
use libredev_agent_api::{TerminalControl, TerminalInit, decode_terminal_init};
use libredev_server::{
    ApiError, AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore, Role},
    },
    router::api_router_with_auth,
    terminal::{
        AgentWorkspace, LoopbackDial, LoopbackPtyDial, PtyCommand, PtyConnection, PtyDial,
        PtyDialError, PtyEvent, RbacTerminalAuthorizer, ResolvedContainer, TerminalService,
        TerminalTicketResponse, WorkspaceDirectory,
    },
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest, error::Error as WsError},
};
use uuid::Uuid;

/// Loopback dial that records every accepted `dial` call so tests can assert
/// both the dial target and that authorization refused before the transport.
struct CountingDial {
    inner: LoopbackPtyDial,
    dials: Arc<AtomicUsize>,
}

#[async_trait]
impl PtyDial for CountingDial {
    async fn dial(&self, agent_id: Uuid) -> Result<PtyConnection, PtyDialError> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        self.inner.dial(agent_id).await
    }
}

/// Parent agent with child rows: an owned `build` child, an owned `extra`
/// child, a `foreign` child whose ownership coordinates point at another
/// workspace, and a duplicate-name `dup` pair for the ambiguous case.
/// `resolve_container` mirrors the SQL semantics: child agent id or
/// case-insensitive name unique among the parent's children.
struct ContainerDirectory {
    parent: Uuid,
    workspace: AgentWorkspace,
    children: Vec<ResolvedContainer>,
}

#[async_trait]
impl WorkspaceDirectory for ContainerDirectory {
    async fn workspace_for_agent(&self, agent_id: Uuid) -> Result<AgentWorkspace, ApiError> {
        if agent_id == self.parent {
            Ok(self.workspace)
        } else {
            Err(ApiError::from(libredev_common::Error::not_found()))
        }
    }

    async fn resolve_container(
        &self,
        parent_agent_id: Uuid,
        container: &str,
    ) -> Result<ResolvedContainer, ApiError> {
        if parent_agent_id != self.parent {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        }
        let selector_id = container.parse::<Uuid>().ok();
        let matches: Vec<&ResolvedContainer> = self
            .children
            .iter()
            .filter(|child| {
                Some(child.agent_id) == selector_id || child.name.eq_ignore_ascii_case(container)
            })
            .collect();
        match matches.as_slice() {
            [child] => Ok((*child).clone()),
            [] => Err(ApiError::from(libredev_common::Error::not_found())),
            _ => Err(ApiError::from(libredev_common::Error::conflict(
                "Terminal container selector is ambiguous.",
            ))),
        }
    }
}

/// One bring-up: a deployment `owner`, `ada` (workspace owner of the
/// fixture parent), `bob` (no grant), plus the child roster.
struct Deployed {
    addr: SocketAddr,
    parent: Uuid,
    build: ResolvedContainer,
    #[allow(dead_code)]
    extra: ResolvedContainer,
    ada_token: String,
    bob_token: String,
    dials: Arc<AtomicUsize>,
    requests: mpsc::Receiver<LoopbackDial>,
    server: JoinHandle<()>,
}

impl Drop for Deployed {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn deploy() -> Deployed {
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store.clone(), &config);
    let owner = store
        .create_user("owner@example.com", "owner", "hash", Role::Owner)
        .await
        .expect("create owner");
    let ada = store
        .create_user("ada@example.com", "ada", "hash", Role::Member)
        .await
        .expect("create member");
    let bob = store
        .create_user("bob@example.com", "bob", "hash", Role::Member)
        .await
        .expect("create second member");
    let mut tokens = Vec::new();
    for user in [&owner, &ada, &bob] {
        let issued = auth
            .issue_session(user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        tokens.push(issued.token);
    }
    let parent = Uuid::new_v4();
    let workspace = AgentWorkspace {
        workspace_id: Uuid::new_v4(),
        organization_id: Uuid::new_v4(),
        owner_id: ada.id,
    };
    let child = |name: &str, workspace: AgentWorkspace| ResolvedContainer {
        agent_id: Uuid::new_v4(),
        name: name.to_owned(),
        workspace_id: workspace.workspace_id,
        organization_id: workspace.organization_id,
    };
    let build = child("build", workspace);
    let extra = child("extra", workspace);
    let foreign = child("foreign", {
        let mut other = workspace;
        other.workspace_id = Uuid::new_v4();
        other
    });
    let dup_a = child("dup", workspace);
    let dup_b = child("dup", workspace);
    let (inner, requests) = LoopbackPtyDial::pair(8);
    let dials = Arc::new(AtomicUsize::new(0));
    let service = TerminalService::builder()
        .transport(Arc::new(CountingDial {
            inner,
            dials: Arc::clone(&dials),
        }))
        .authorizer(Arc::new(RbacTerminalAuthorizer::new(
            Arc::new(ContainerDirectory {
                parent,
                workspace,
                children: vec![build.clone(), extra.clone(), foreign, dup_a, dup_b],
            }),
            libredev_server::authorization::Authz::unwired(),
        )))
        .build();
    let state = AppState::new(config).with_terminal(Arc::new(service));
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("test listener address");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let [owner_token, ada_token, bob_token] = <[String; 3]>::try_from(tokens)
        .unwrap_or_else(|tokens| panic!("expected three session tokens, got {}", tokens.len()));
    let _ = owner_token;
    Deployed {
        addr,
        parent,
        build,
        extra,
        ada_token,
        bob_token,
        dials,
        requests,
        server,
    }
}

fn ticket_url(addr: SocketAddr, agent_id: Uuid, query: &str) -> String {
    let base = format!("http://{addr}/api/v1/agents/{agent_id}/terminal/ticket");
    if query.is_empty() {
        base
    } else {
        format!("{base}?{query}")
    }
}

fn terminal_url(
    addr: SocketAddr,
    agent_id: Uuid,
    session: Uuid,
    ticket: &str,
    extra: &str,
) -> String {
    let mut url =
        format!("ws://{addr}/api/v1/agents/{agent_id}/terminal?session={session}&cols=100&rows=40");
    if !extra.is_empty() {
        url.push('&');
        url.push_str(extra);
    }
    if !ticket.is_empty() {
        url.push_str("&ticket=");
        url.push_str(ticket);
    }
    url
}

async fn mint_ticket(deployed: &Deployed, token: &str, query: &str) -> TerminalTicketResponse {
    let response = reqwest::Client::new()
        .post(ticket_url(deployed.addr, deployed.parent, query))
        .bearer_auth(token)
        .send()
        .await
        .expect("mint terminal ticket");
    assert_eq!(response.status(), http::StatusCode::OK);
    response
        .json()
        .await
        .expect("decode terminal ticket response")
}

async fn ticket_denial(deployed: &Deployed, token: &str, query: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .post(ticket_url(deployed.addr, deployed.parent, query))
        .bearer_auth(token)
        .send()
        .await
        .expect("attempt terminal ticket");
    let status = response.status().as_u16();
    let body: String = response.text().await.expect("denial body");
    (status, body)
}

type ClientSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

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

async fn rejection(url: &str, bearer: Option<&str>) -> (u16, String) {
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, bearer)),
    )
    .await
    .expect("WebSocket connect timeout")
    {
        Err(WsError::Http(response)) => (
            response.status().as_u16(),
            response
                .into_body()
                .and_then(|body| String::from_utf8(body).ok())
                .unwrap_or_default(),
        ),
        Err(other) => panic!("expected an HTTP refusal, got {other}"),
        Ok((socket, _)) => {
            drop(socket);
            panic!("expected an HTTP refusal, got a WebSocket upgrade");
        }
    }
}

async fn connect(url: &str, bearer: Option<&str>) -> ClientSocket {
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, bearer)),
    )
    .await
    .expect("WebSocket connect timeout")
    {
        Ok((socket, response)) => {
            assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
            socket
        }
        Err(WsError::Http(response)) => {
            panic!(
                "expected a WebSocket upgrade, got HTTP {}",
                response.status()
            );
        }
        Err(other) => panic!("WebSocket connect failed: {other}"),
    }
}

async fn next_message(socket: &mut ClientSocket) -> Message {
    tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("WebSocket message timeout")
        .expect("WebSocket stream ended")
        .expect("WebSocket message")
}

fn expect_control(message: Message) -> TerminalControl {
    let Message::Text(text) = message else {
        panic!("expected text control frame, got {message:?}");
    };
    serde_json::from_str(&text).expect("decode terminal control")
}

/// Accept one loopback dial, assert the targeted agent id, and hand back the
/// stream plus the decoded init frame.
async fn accept_dial(
    requests: &mut mpsc::Receiver<LoopbackDial>,
    expected_agent: Uuid,
) -> (LoopbackDial, TerminalInit) {
    let mut dial = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .expect("loopback dial timeout")
        .expect("loopback dial");
    assert_eq!(
        dial.agent_id, expected_agent,
        "dial must target the resolved agent"
    );
    let frame = match tokio::time::timeout(Duration::from_secs(5), dial.commands.recv())
        .await
        .expect("host command timeout")
        .expect("host command channel")
    {
        PtyCommand::Init(frame) => frame,
        other => panic!("expected init, got {other:?}"),
    };
    let init = decode_terminal_init(&frame).expect("decode init frame");
    (dial, init)
}

#[tokio::test]
async fn container_ticket_and_socket_dial_the_resolved_child() {
    let mut deployed = deploy().await;
    // Resolution by child name, with the switch minted and redeemed as one
    // bound selection.
    let issued = mint_ticket(
        &deployed,
        &deployed.ada_token,
        "container=build&container_user=dev_1",
    )
    .await;
    let session = Uuid::new_v4();
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        session,
        &issued.ticket,
        "container=build&container_user=dev_1",
    );
    let mut socket = connect(&url, None).await;
    let (dial, init) = accept_dial(&mut deployed.requests, deployed.build.agent_id).await;
    assert_eq!(init.session, session);
    assert_eq!(
        init.user.as_deref(),
        Some("dev_1"),
        "the switch rides the init frame"
    );
    dial.events
        .send(PtyEvent::Ready { session })
        .await
        .expect("send ready");
    assert_eq!(
        expect_control(next_message(&mut socket).await),
        TerminalControl::Ready { session }
    );
    drop(socket);
    drop(dial);
    // Resolution by child agent id reaches the same child.
    let by_id = format!("container={}", deployed.build.agent_id);
    let issued = mint_ticket(&deployed, &deployed.ada_token, &by_id).await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &issued.ticket,
        &by_id,
    );
    let socket = connect(&url, None).await;
    let (dial, _) = accept_dial(&mut deployed.requests, deployed.build.agent_id).await;
    drop(socket);
    drop(dial);
    assert_eq!(
        deployed.dials.load(Ordering::SeqCst),
        2,
        "both container dials must reach the transport at the child"
    );
}

#[tokio::test]
async fn container_user_switch_without_container_targets_the_path_agent() {
    let mut deployed = deploy().await;
    // Spec 38 section 11: a terminal aimed directly at an agent needs no
    // container parameter; the switch rides along for that agent.
    let issued = mint_ticket(&deployed, &deployed.ada_token, "container_user=dev_1").await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &issued.ticket,
        "container_user=dev_1",
    );
    let socket = connect(&url, None).await;
    let (dial, init) = accept_dial(&mut deployed.requests, deployed.parent).await;
    assert_eq!(
        init.user.as_deref(),
        Some("dev_1"),
        "the path-agent switch rides the init frame"
    );
    drop(socket);
    drop(dial);
    assert_eq!(deployed.dials.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unknown_and_foreign_container_values_are_hidden() {
    let deployed = deploy().await;
    for selector in ["nope", "foreign"] {
        let (status, body) = ticket_denial(
            &deployed,
            &deployed.ada_token,
            &format!("container={selector}"),
        )
        .await;
        assert_eq!(status, http::StatusCode::NOT_FOUND.as_u16(), "body: {body}");
        assert!(body.contains("NOT_FOUND"), "envelope: {body}");
        let url = terminal_url(
            deployed.addr,
            deployed.parent,
            Uuid::new_v4(),
            "",
            &format!("container={selector}"),
        );
        let (status, body) = rejection(&url, Some(&deployed.ada_token)).await;
        assert_eq!(status, http::StatusCode::NOT_FOUND.as_u16(), "body: {body}");
        assert!(body.contains("NOT_FOUND"), "envelope: {body}");
    }
    assert_eq!(
        deployed.dials.load(Ordering::SeqCst),
        0,
        "unresolved selectors must never dial"
    );
}

#[tokio::test]
async fn ambiguous_container_selector_conflicts() {
    let deployed = deploy().await;
    let (status, body) = ticket_denial(&deployed, &deployed.ada_token, "container=dup").await;
    assert_eq!(status, http::StatusCode::CONFLICT.as_u16(), "body: {body}");
    assert!(body.contains("CONFLICT"), "envelope: {body}");
    assert_eq!(deployed.dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn stranger_is_denied_parent_connect_before_resolution() {
    let deployed = deploy().await;
    // Denied regardless of whether the selector names a real child: the
    // parent `connect` gate answers first and leaks nothing.
    for query in ["container=build", "container=nope"] {
        let (status, body) = ticket_denial(&deployed, &deployed.bob_token, query).await;
        assert_eq!(status, http::StatusCode::FORBIDDEN.as_u16(), "body: {body}");
        assert!(body.contains("FORBIDDEN"), "envelope: {body}");
    }
    assert_eq!(
        deployed.dials.load(Ordering::SeqCst),
        0,
        "denied principal dialed"
    );
}

#[tokio::test]
async fn container_user_pattern_is_enforced_on_the_wire() {
    let deployed = deploy().await;
    let (status, body) = ticket_denial(
        &deployed,
        &deployed.ada_token,
        "container=build&container_user=Bad",
    )
    .await;
    assert_eq!(
        status,
        http::StatusCode::BAD_REQUEST.as_u16(),
        "body: {body}"
    );
    assert!(body.contains("VALIDATION_FAILED"), "envelope: {body}");
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        "",
        "container=build&container_user=dev%20user",
    );
    let (status, body) = rejection(&url, Some(&deployed.ada_token)).await;
    assert_eq!(
        status,
        http::StatusCode::BAD_REQUEST.as_u16(),
        "body: {body}"
    );
    assert!(body.contains("VALIDATION_FAILED"), "envelope: {body}");
    assert_eq!(deployed.dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tickets_bind_their_container_selectors() {
    let mut deployed = deploy().await;
    // A container ticket redeemed without the selector is refused.
    let issued = mint_ticket(&deployed, &deployed.ada_token, "container=build").await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &issued.ticket,
        "",
    );
    let (status, _) = rejection(&url, None).await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED.as_u16());
    // The same selection bound to a different owned child is refused (a
    // fresh ticket, so the refusal is the binding, not a replay).
    let other = mint_ticket(&deployed, &deployed.ada_token, "container=build").await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &other.ticket,
        "container=extra",
    );
    let (status, _) = rejection(&url, None).await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED.as_u16());
    // A plain ticket redeemed with a container selector is refused too.
    let plain = mint_ticket(&deployed, &deployed.ada_token, "").await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &plain.ticket,
        "container=build",
    );
    let (status, _) = rejection(&url, None).await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED.as_u16());
    assert_eq!(
        deployed.dials.load(Ordering::SeqCst),
        0,
        "mismatched selector redemption dialed"
    );
    // The correctly-bound redemption still works.
    let issued = mint_ticket(&deployed, &deployed.ada_token, "container=build").await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &issued.ticket,
        "container=build",
    );
    let socket = connect(&url, None).await;
    let (dial, _) = accept_dial(&mut deployed.requests, deployed.build.agent_id).await;
    drop(socket);
    drop(dial);
}

#[tokio::test]
async fn plain_agent_tickets_stay_selector_free() {
    let mut deployed = deploy().await;
    // No selectors anywhere: the pre-spec-38 flow, targeting the parent.
    let issued = mint_ticket(&deployed, &deployed.ada_token, "").await;
    let url = terminal_url(
        deployed.addr,
        deployed.parent,
        Uuid::new_v4(),
        &issued.ticket,
        "",
    );
    let socket = connect(&url, None).await;
    let (dial, init) = accept_dial(&mut deployed.requests, deployed.parent).await;
    assert!(
        init.user.is_none(),
        "selector-free terminals carry no user field"
    );
    drop(socket);
    drop(dial);
    assert_eq!(deployed.dials.load(Ordering::SeqCst), 1);
}
