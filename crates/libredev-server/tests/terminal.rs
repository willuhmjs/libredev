use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use libredev_agent_api::{TerminalControl, TerminalInit, decode_terminal_init};
use libredev_server::{
    ApiError, AppState,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore, Role, UserRecord},
    },
    router::api_router_with_auth,
    terminal::{
        DenyTerminalAuthorizer, LoopbackDial, LoopbackPtyDial, PtyCommand, PtyEvent,
        TerminalAuthorizer, TerminalGrant, TerminalService, TerminalTicketResponse,
    },
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{
        Message, client::IntoClientRequest, error::Error as WsError,
        handshake::client::Response as WsResponse,
    },
};
use uuid::Uuid;

#[derive(Clone)]
struct TestAuthorizer {
    workspace_id: Uuid,
    allow: bool,
    calls: Arc<Mutex<Vec<(Uuid, Uuid)>>>,
}

impl TestAuthorizer {
    fn new(allow: bool) -> Self {
        Self {
            workspace_id: Uuid::new_v4(),
            allow,
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn calls(&self) -> usize {
        self.calls.lock().expect("authorizer calls lock").len()
    }
}

#[async_trait]
impl TerminalAuthorizer for TestAuthorizer {
    async fn authorize_connect(
        &self,
        user: &UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        self.calls
            .lock()
            .expect("authorizer calls lock")
            .push((user.id, agent_id));
        if self.allow {
            Ok(TerminalGrant {
                workspace_id: self.workspace_id,
            })
        } else {
            Err(ApiError::from(libredev_common::Error::forbidden(
                "connect denied",
            )))
        }
    }
}

struct Fixture {
    addr: SocketAddr,
    agent_id: Uuid,
    session_token: String,
    authorizer: TestAuthorizer,
    server: JoinHandle<()>,
}

impl Fixture {
    async fn new(allow: bool) -> (Self, mpsc::Receiver<LoopbackDial>) {
        Self::with_authorizer(TestAuthorizer::new(allow)).await
    }

    async fn with_authorizer(authorizer: TestAuthorizer) -> (Self, mpsc::Receiver<LoopbackDial>) {
        let config = libredev_config::Deployment::default();
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(store.clone(), &config);
        let user = store
            .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
            .await
            .expect("create user");
        let issued = auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let agent_id = Uuid::new_v4();
        let (dial, requests) = LoopbackPtyDial::pair(8);
        let terminal = TerminalService::new(Arc::new(dial), Arc::new(authorizer.clone()));
        let state = AppState::new(config).with_terminal(Arc::new(terminal));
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
        (
            Self {
                addr,
                agent_id,
                session_token: issued.token,
                authorizer,
                server,
            },
            requests,
        )
    }

    fn ticket_url(&self) -> String {
        format!(
            "http://{}/api/v1/agents/{}/terminal/ticket",
            self.addr, self.agent_id
        )
    }

    fn terminal_url(&self, agent_id: Uuid, session: Uuid, ticket: Option<&str>) -> String {
        let ticket = ticket.map_or_else(String::new, |ticket| format!("&ticket={ticket}"));
        format!(
            "ws://{}/api/v1/agents/{}/terminal?session={}&cols=100&rows=40&shell=%2Fbin%2Fsh{}",
            self.addr, agent_id, session, ticket
        )
    }

    async fn mint_ticket(&self) -> reqwest::Response {
        reqwest::Client::new()
            .post(self.ticket_url())
            .bearer_auth(&self.session_token)
            .send()
            .await
            .expect("mint terminal ticket")
    }

    async fn ticket(&self) -> TerminalTicketResponse {
        let response = self.mint_ticket().await;
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(http::header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        response.json().await.expect("decode ticket response")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

type ClientSocket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(url: &str) -> Result<(ClientSocket, WsResponse), WsError> {
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async(url),
    )
    .await
    .expect("WebSocket connect timeout")
}

async fn expect_http_error(url: &str, status: http::StatusCode) {
    match connect(url).await {
        Err(WsError::Http(response)) => assert_eq!(response.status(), status),
        Err(other) => panic!("expected HTTP {status}, got {other}"),
        Ok(_) => panic!("expected HTTP {status}, got a WebSocket upgrade"),
    }
}

async fn next_message(socket: &mut ClientSocket) -> Message {
    tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("WebSocket message timeout")
        .expect("WebSocket stream ended")
        .expect("WebSocket message")
}

async fn next_command(commands: &mut mpsc::Receiver<PtyCommand>) -> PtyCommand {
    tokio::time::timeout(Duration::from_secs(5), commands.recv())
        .await
        .expect("host command timeout")
        .expect("host command channel ended")
}

fn expect_control(message: Message) -> TerminalControl {
    let Message::Text(text) = message else {
        panic!("expected text control frame, got {message:?}");
    };
    serde_json::from_str(&text).expect("decode terminal control")
}

#[tokio::test]
async fn websocket_without_auth_is_401_before_upgrade_or_dial() {
    let (fixture, mut requests) = Fixture::new(true).await;
    let url = fixture.terminal_url(fixture.agent_id, Uuid::new_v4(), None);
    expect_http_error(&url, http::StatusCode::UNAUTHORIZED).await;
    assert!(requests.try_recv().is_err(), "unauthorized request dialed");
}

#[tokio::test]
async fn workspace_connect_is_checked_before_upgrade() {
    let (fixture, mut requests) = Fixture::new(false).await;
    let response = fixture.mint_ticket().await;
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);

    let url = fixture.terminal_url(fixture.agent_id, Uuid::new_v4(), None);
    let mut request = url.into_client_request().expect("WebSocket request");
    request.headers_mut().insert(
        http::header::AUTHORIZATION,
        format!("Bearer {}", fixture.session_token)
            .parse()
            .expect("authorization header"),
    );
    match tokio_tungstenite::connect_async(request).await {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
        }
        Err(other) => panic!("expected 403, got {other}"),
        Ok(_) => panic!("denied workspace connected"),
    }
    assert!(requests.try_recv().is_err(), "denied request dialed");
    assert_eq!(fixture.authorizer.calls(), 2);
}

#[tokio::test]
async fn ticket_opens_one_terminal_and_cannot_be_replayed_or_retargeted() {
    let (fixture, mut requests) = Fixture::new(true).await;
    let issued = fixture.ticket().await;
    assert!(issued.ticket.starts_with("ldv_dl_"));
    assert_eq!(issued.expires_in_seconds, 60);
    let session = Uuid::new_v4();
    let url = fixture.terminal_url(fixture.agent_id, session, Some(&issued.ticket));
    let expected_agent = fixture.agent_id;

    let host = tokio::spawn(async move {
        let mut dial = requests.recv().await.expect("loopback dial");
        assert_eq!(dial.agent_id, expected_agent);
        let Some(PtyCommand::Init(frame)) = dial.commands.recv().await else {
            panic!("first host command was not init");
        };
        let init = decode_terminal_init(&frame).expect("decode init frame");
        dial.events
            .send(PtyEvent::Ready {
                session: init.session,
            })
            .await
            .expect("send ready");
        dial.events
            .send(PtyEvent::Exit { code: Some(0) })
            .await
            .expect("send exit");
        init
    });

    let (mut socket, _) = connect(&url).await.expect("ticket WebSocket");
    assert_eq!(
        expect_control(next_message(&mut socket).await),
        TerminalControl::Ready { session }
    );
    assert_eq!(
        expect_control(next_message(&mut socket).await),
        TerminalControl::Exit { code: Some(0) }
    );
    let Message::Close(Some(frame)) = next_message(&mut socket).await else {
        panic!("expected exit close frame");
    };
    assert_eq!(u16::from(frame.code), 4000);
    assert_eq!(frame.reason, "0");
    let init = host.await.expect("host task");
    assert_eq!(init.session, session);
    assert_eq!((init.cols, init.rows), (100, 40));
    assert_eq!(init.shell.as_deref(), Some("/bin/sh"));
    drop(socket);

    expect_http_error(&url, http::StatusCode::UNAUTHORIZED).await;

    let other_ticket = fixture.ticket().await;
    let other_url =
        fixture.terminal_url(Uuid::new_v4(), Uuid::new_v4(), Some(&other_ticket.ticket));
    expect_http_error(&other_url, http::StatusCode::UNAUTHORIZED).await;
    assert_eq!(fixture.authorizer.calls(), 3);
}

#[tokio::test]
async fn binary_input_output_resize_and_exit_round_trip() {
    let (fixture, mut requests) = Fixture::new(true).await;
    let issued = fixture.ticket().await;
    let session = Uuid::new_v4();
    let url = fixture.terminal_url(fixture.agent_id, session, Some(&issued.ticket));
    let expected_agent = fixture.agent_id;

    let host = tokio::spawn(async move {
        let mut dial = requests.recv().await.expect("loopback dial");
        assert_eq!(dial.agent_id, expected_agent);
        let init = match next_command(&mut dial.commands).await {
            PtyCommand::Init(frame) => decode_terminal_init(&frame).expect("decode init"),
            other => panic!("expected init, got {other:?}"),
        };
        assert_eq!(
            init,
            TerminalInit {
                session,
                cols: 100,
                rows: 40,
                shell: Some("/bin/sh".to_owned()),
                user: None,
                app: None,
            }
        );
        dial.events
            .send(PtyEvent::Ready { session })
            .await
            .expect("send ready");
        dial.events
            .send(PtyEvent::Output(b"ready> ".to_vec()))
            .await
            .expect("send greeting");
        assert_eq!(
            next_command(&mut dial.commands).await,
            PtyCommand::Input(b"echo hello\n".to_vec())
        );
        dial.events
            .send(PtyEvent::Output(b"hello\r\n".to_vec()))
            .await
            .expect("send echo");
        assert_eq!(
            next_command(&mut dial.commands).await,
            PtyCommand::Resize {
                cols: 120,
                rows: 50
            }
        );
        dial.events
            .send(PtyEvent::Exit { code: Some(7) })
            .await
            .expect("send exit");
    });

    let (mut socket, _) = connect(&url).await.expect("ticket WebSocket");
    assert_eq!(
        expect_control(next_message(&mut socket).await),
        TerminalControl::Ready { session }
    );
    let Message::Binary(greeting) = next_message(&mut socket).await else {
        panic!("expected binary greeting");
    };
    assert_eq!(greeting.as_ref(), b"ready> ");

    socket
        .send(Message::Binary(b"echo hello\n".to_vec().into()))
        .await
        .expect("send terminal input");
    let Message::Binary(output) = next_message(&mut socket).await else {
        panic!("expected binary output");
    };
    assert_eq!(output.as_ref(), b"hello\r\n");

    socket
        .send(Message::Text(
            serde_json::to_string(&TerminalControl::Resize {
                cols: 120,
                rows: 50,
            })
            .expect("encode resize")
            .into(),
        ))
        .await
        .expect("send resize");
    assert_eq!(
        expect_control(next_message(&mut socket).await),
        TerminalControl::Exit { code: Some(7) }
    );
    let Message::Close(Some(frame)) = next_message(&mut socket).await else {
        panic!("expected exit close frame");
    };
    assert_eq!(u16::from(frame.code), 4000);
    assert_eq!(frame.reason, "7");
    host.await.expect("host task");
}

#[tokio::test]
async fn default_authorizer_denies_ticket_minting() {
    let store = Arc::new(InMemoryAuthStore::new());
    let user = store
        .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
        .await
        .expect("create user");
    let service = TerminalService::new(
        Arc::new(LoopbackPtyDial::pair(1).0),
        Arc::new(DenyTerminalAuthorizer),
    );
    let error = service
        .issue_ticket(&user, None, Uuid::new_v4())
        .await
        .expect_err("default deny must reject");
    assert_eq!(error.status(), http::StatusCode::FORBIDDEN);
}
