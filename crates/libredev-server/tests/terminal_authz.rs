//! Authorization-boundary coverage for the terminal endpoints.
//!
//! These tests pin the production contract: the ticket endpoint and the
//! WebSocket both refuse anonymous callers, workspace `connect` permission is
//! enforced before any dial, a ticket minted for one principal cannot be
//! redeemed by another authenticated principal, a granted owner's connection
//! actually reaches the injected transport, and the default (mesh-less)
//! transport fails closed with `UNAVAILABLE` instead of a silent success.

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
use libredev_agent_api::{TerminalControl, decode_terminal_init};
use libredev_server::{
    ApiError, AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore, Role, UserRecord},
    },
    router::api_router_with_auth,
    terminal::{
        AgentWorkspace, LoopbackDial, LoopbackPtyDial, PtyCommand, PtyConnection, PtyDial,
        PtyDialError, PtyEvent, RbacTerminalAuthorizer, TerminalAuthorizer, TerminalGrant,
        TerminalService, TerminalTicketResponse, UnavailablePtyDial, WorkspaceDirectory,
    },
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest, error::Error as WsError},
};
use uuid::Uuid;

/// Loopback dial that records every accepted `dial` call so tests can assert
/// authorization refused before the transport was consulted.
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

/// Fixed single-agent directory; unknown agents answer the hidden 404.
struct FixedDirectory {
    agent_id: Uuid,
    workspace: AgentWorkspace,
}

#[async_trait]
impl WorkspaceDirectory for FixedDirectory {
    async fn workspace_for_agent(&self, agent_id: Uuid) -> Result<AgentWorkspace, ApiError> {
        if agent_id == self.agent_id {
            Ok(self.workspace)
        } else {
            Err(ApiError::from(libredev_common::Error::not_found()))
        }
    }
}

/// Test-only grant used to reach the transport seam without a directory.
struct AllowAll {
    workspace_id: Uuid,
}

#[async_trait]
impl TerminalAuthorizer for AllowAll {
    async fn authorize_connect(
        &self,
        _user: &UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        _agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        Ok(TerminalGrant {
            workspace_id: self.workspace_id,
        })
    }
}

struct Deployed {
    addr: SocketAddr,
    owner_token: String,
    ada_token: String,
    bob_token: String,
    server: JoinHandle<()>,
}

impl Drop for Deployed {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Boot the API with three principals: a deployment `owner`, `ada` (a member
/// whose workspace owns the fixture agent), and `bob` (a member with no
/// grant). `build` receives ada's user id so authorizers can bind ownership.
async fn deploy(build: impl FnOnce(Uuid) -> TerminalService) -> Deployed {
    let config = libredev_config::Deployment::default();
    let store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(store.clone(), &config);
    let owner = store
        .create_user(
            "owner@example.com",
            "owner",
            "not-a-password-hash",
            Role::Owner,
        )
        .await
        .expect("create owner");
    let ada = store
        .create_user(
            "ada@example.com",
            "ada",
            "not-a-password-hash",
            Role::Member,
        )
        .await
        .expect("create member");
    let bob = store
        .create_user(
            "bob@example.com",
            "bob",
            "not-a-password-hash",
            Role::Member,
        )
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
    let state = AppState::new(config).with_terminal(Arc::new(build(ada.id)));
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
    Deployed {
        addr,
        owner_token,
        ada_token,
        bob_token,
        server,
    }
}

/// RBAC authorizer over a fixed directory plus the counting loopback dial.
async fn rbac_fixture(
    agent_id: Uuid,
) -> (Deployed, mpsc::Receiver<LoopbackDial>, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let (inner, requests) = LoopbackPtyDial::pair(8);
    let deployed = deploy(|ada_id| {
        TerminalService::builder()
            .transport(Arc::new(CountingDial {
                inner,
                dials: Arc::clone(&dials),
            }))
            .authorizer(Arc::new(RbacTerminalAuthorizer::new(
                Arc::new(FixedDirectory {
                    agent_id,
                    workspace: AgentWorkspace {
                        workspace_id: Uuid::new_v4(),
                        organization_id: Uuid::new_v4(),
                        owner_id: ada_id,
                    },
                }),
                libredev_server::authorization::Authz::unwired(),
            )))
            .build()
    })
    .await;
    (deployed, requests, dials)
}

fn ticket_url(addr: SocketAddr, agent_id: Uuid) -> String {
    format!("http://{addr}/api/v1/agents/{agent_id}/terminal/ticket")
}

fn terminal_url(addr: SocketAddr, agent_id: Uuid, session: Uuid, ticket: &str) -> String {
    let base = format!(
        "ws://{addr}/api/v1/agents/{agent_id}/terminal?session={session}&cols=100&rows=40&shell=%2Fbin%2Fsh"
    );
    if ticket.is_empty() {
        base
    } else {
        format!("{base}&ticket={ticket}")
    }
}

async fn mint_ticket(deployed: &Deployed, token: &str, agent_id: Uuid) -> TerminalTicketResponse {
    let response = reqwest::Client::new()
        .post(ticket_url(deployed.addr, agent_id))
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

async fn connect(url: &str, bearer: Option<&str>) -> (ClientSocket, http::StatusCode) {
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(ws_request(url, bearer)),
    )
    .await
    .expect("WebSocket connect timeout")
    {
        Ok((socket, response)) => (socket, response.status()),
        Err(WsError::Http(response)) => {
            panic!(
                "expected a WebSocket upgrade, got HTTP {}",
                response.status()
            )
        }
        Err(other) => panic!("WebSocket connect failed: {other}"),
    }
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

async fn accept_dial(
    requests: &mut mpsc::Receiver<LoopbackDial>,
    expected_agent: Uuid,
) -> (LoopbackDial, Uuid) {
    let mut dial = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .expect("loopback dial timeout")
        .expect("loopback dial");
    assert_eq!(dial.agent_id, expected_agent);
    let frame = match tokio::time::timeout(Duration::from_secs(5), dial.commands.recv())
        .await
        .expect("host command timeout")
        .expect("host command channel")
    {
        PtyCommand::Init(frame) => frame,
        other => panic!("expected init, got {other:?}"),
    };
    let init = decode_terminal_init(&frame).expect("decode init frame");
    (dial, init.session)
}

#[tokio::test]
async fn ticket_minting_requires_authentication() {
    let agent_id = Uuid::new_v4();
    let (deployed, _requests, dials) = rbac_fixture(agent_id).await;
    let response = reqwest::Client::new()
        .post(ticket_url(deployed.addr, agent_id))
        .send()
        .await
        .expect("anonymous ticket request");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    let body: serde_json::Value = response.json().await.expect("denial envelope");
    assert_eq!(body["code"], "UNAUTHENTICATED");
    assert_eq!(dials.load(Ordering::SeqCst), 0, "anonymous mint dialed");
}

#[tokio::test]
async fn terminal_socket_without_credentials_is_unauthorized() {
    let agent_id = Uuid::new_v4();
    let (deployed, _requests, dials) = rbac_fixture(agent_id).await;
    let url = terminal_url(deployed.addr, agent_id, Uuid::new_v4(), "");
    let (status, body) = rejection(&url, None).await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED.as_u16());
    assert!(body.contains("UNAUTHENTICATED"), "envelope: {body}");
    assert_eq!(dials.load(Ordering::SeqCst), 0, "anonymous dial");
}

#[tokio::test]
async fn member_without_workspace_permission_gets_forbidden() {
    let agent_id = Uuid::new_v4();
    let (deployed, _requests, dials) = rbac_fixture(agent_id).await;

    let denial = reqwest::Client::new()
        .post(ticket_url(deployed.addr, agent_id))
        .bearer_auth(&deployed.bob_token)
        .send()
        .await
        .expect("denied ticket mint");
    assert_eq!(denial.status(), http::StatusCode::FORBIDDEN);
    let body: serde_json::Value = denial.json().await.expect("denial envelope");
    assert_eq!(body["code"], "FORBIDDEN");
    assert_eq!(body["message"], "Workspace connect permission is required.");

    let url = terminal_url(deployed.addr, agent_id, Uuid::new_v4(), "");
    let (status, body) = rejection(&url, Some(&deployed.bob_token)).await;
    assert_eq!(status, http::StatusCode::FORBIDDEN.as_u16());
    assert!(body.contains("FORBIDDEN"), "envelope: {body}");
    assert_eq!(dials.load(Ordering::SeqCst), 0, "denied principal dialed");
}

#[tokio::test]
async fn workspace_owner_and_site_owner_tickets_reach_the_transport() {
    let agent_id = Uuid::new_v4();
    let (deployed, mut requests, dials) = rbac_fixture(agent_id).await;

    for (token, present_session) in [(&deployed.ada_token, false), (&deployed.owner_token, true)] {
        let issued = mint_ticket(&deployed, token, agent_id).await;
        assert!(issued.ticket.starts_with("ldv_dl_"));
        assert_eq!(issued.expires_in_seconds, 60);
        let session = Uuid::new_v4();
        let url = terminal_url(deployed.addr, agent_id, session, &issued.ticket);
        let bearer = present_session.then_some(token.as_str());
        let (mut socket, upgrade_status) = connect(&url, bearer).await;
        assert_eq!(upgrade_status, http::StatusCode::SWITCHING_PROTOCOLS);

        let (dial, init_session) = accept_dial(&mut requests, agent_id).await;
        assert_eq!(init_session, session);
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
    }
    assert_eq!(
        dials.load(Ordering::SeqCst),
        2,
        "granted dials must reach the transport"
    );
}

#[tokio::test]
async fn ticket_cannot_be_replayed_by_another_principal() {
    let agent_id = Uuid::new_v4();
    let (deployed, _requests, dials) = rbac_fixture(agent_id).await;
    let issued = mint_ticket(&deployed, &deployed.ada_token, agent_id).await;
    let url = terminal_url(deployed.addr, agent_id, Uuid::new_v4(), &issued.ticket);

    let (status, _) = rejection(&url, Some(&deployed.bob_token)).await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED.as_u16());
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "cross-principal ticket dialed"
    );

    // The refusal still burns the ticket: redemption is single-use.
    let (status, _) = rejection(&url, None).await;
    assert_eq!(status, http::StatusCode::UNAUTHORIZED.as_u16());
    assert_eq!(dials.load(Ordering::SeqCst), 0, "replayed ticket dialed");
}

#[tokio::test]
async fn unwired_transport_answers_unavailable_not_success() {
    let agent_id = Uuid::new_v4();
    let deployed = deploy(|_ada_id| {
        TerminalService::builder()
            .authorizer(Arc::new(AllowAll {
                workspace_id: Uuid::new_v4(),
            }))
            .build()
    })
    .await;
    let issued = mint_ticket(&deployed, &deployed.ada_token, agent_id).await;
    let url = terminal_url(deployed.addr, agent_id, Uuid::new_v4(), &issued.ticket);
    let (status, body) = rejection(&url, None).await;
    assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE.as_u16());
    assert!(body.contains("UNAVAILABLE"), "envelope: {body}");
}

#[tokio::test]
async fn default_dial_reports_the_unavailable_error() {
    let error = UnavailablePtyDial
        .dial(Uuid::new_v4())
        .await
        .err()
        .expect("the default transport must refuse");
    assert_eq!(error, PtyDialError::unavailable());
}
