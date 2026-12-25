//! Authenticated raw-byte WebSocket tunnel to a workspace's loopback SSH server.
//!
//! The workspace runs Coder's `agentssh` server with `NoClientAuth` on
//! `127.0.0.1:2222`. The authorized mesh tunnel is therefore the only
//! authentication boundary; this module does not handle keys or agent tokens.

use std::sync::Arc;

use axum::{
    Router,
    extract::{
        FromRequestParts, Path, Request, State, WebSocketUpgrade,
        ws::{CloseFrame, Message},
    },
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
};

use crate::{
    ApiError, AppState,
    authn::AuthContext,
    terminal::{self, CloseSignal, TerminalConnectionPermit},
};

const MAX_SSH_MESSAGE_BYTES: usize = 1024 * 1024;
const SSH_READ_BUFFER_BYTES: usize = 16 * 1024;

/// Mount the workspace SSH transport route.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/agents/{agent_id}/ssh", get(ssh_websocket))
}

async fn ssh_websocket(
    State(state): State<AppState>,
    Path(raw_agent_id): Path<String>,
    auth: AuthContext,
    request: Request,
) -> Response {
    match ssh_websocket_inner(state, &raw_agent_id, &auth, request).await {
        Ok(response) | Err(response) => response,
    }
}

async fn ssh_websocket_inner(
    state: AppState,
    raw_agent_id: &str,
    auth: &AuthContext,
    request: Request,
) -> Result<Response, Response> {
    let (mut parts, _) = request.into_parts();
    if !terminal::origin_allowed(&parts.headers, &state.config) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace SSH origin is not allowed.",
        ))
        .into_response());
    }
    let agent_id = terminal::parse_agent_id(raw_agent_id).map_err(api_response)?;
    // SSH is a connection-plane action: the bearer token must carry
    // `connection:use` (session tokens hold `libredev:all` and pass), and
    // its resource allow-list caps the entry authorization and the dial
    // mint alike.
    auth.require_scope("connection:use")
        .map_err(|error| error.into_response())?;
    let token_scope = auth.authorization_scope();
    let grant = state
        .terminal
        .authorize_connect(&auth.user, token_scope.clone(), agent_id)
        .await
        .map_err(api_response)?;
    // Browser-only connection policy (deployment-wide or template-scoped):
    // non-browser credentials (bearer token, token echo header) are refused
    // before any upgrade or capacity permit; cookie sessions pass untouched.
    crate::connection_policy::refuse_non_browser(&state, auth, agent_id)
        .await
        .map_err(api_response)?;
    let permit = state.terminal.acquire_connection(auth.user.id)?;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    let upstream = state
        .app_dial
        .dial_upstream_for_user(
            &auth.user,
            token_scope,
            grant.workspace_id,
            agent_id,
            libredev_ssh::SSH_DIAL_SERVICE,
        )
        .await
        .map_err(|_| {
            ApiError::from(
                libredev_common::Error::unavailable("Workspace SSH is unavailable.")
                    .with_detail("the agent SSH service could not be reached"),
            )
            .into_response()
        })?;
    // Usage accounting: an authorized SSH tunnel is live usage — it extends
    // the workspace's autostop deadline and dormancy clock. The workspace id
    // comes from the authorized grant; the bump is best-effort and can never
    // fail the already-authorized tunnel.
    crate::workspaces::usage::bump_best_effort(
        state.db.as_ref(),
        crate::workspaces::usage::ActivityFacts {
            workspace_id: grant.workspace_id,
            agent_id: Some(agent_id),
            user_id: Some(auth.user.id),
        },
        crate::workspaces::usage::ActivitySource::Ssh,
    )
    .await;

    let terminal_service = state.terminal.clone();
    Ok(upgrade
        .max_message_size(MAX_SSH_MESSAGE_BYTES)
        .max_frame_size(MAX_SSH_MESSAGE_BYTES)
        .max_write_buffer_size(2 * MAX_SSH_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let permit = Arc::new(permit);
            let task = tokio::spawn(run_ssh_connection(socket, upstream, Arc::clone(&permit)));
            terminal_service.arm_connection(&permit, task.abort_handle());
            let _ = task.await;
        }))
}

fn api_response(error: ApiError) -> Response {
    error.into_response()
}

async fn run_ssh_connection<S, I, E>(socket: S, upstream: I, permit: Arc<TerminalConnectionPermit>)
where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    let close = permit.close_signal();
    relay_ssh(socket, upstream, close).await;
    // Keep the connection slot held until both relay directions have ended.
    drop(permit);
}

async fn relay_ssh<S, I, E>(socket: S, upstream: I, mut close: watch::Receiver<CloseSignal>)
where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    let (mut socket_writer, mut socket_reader) = socket.split();
    let (mut upstream_reader, mut upstream_writer) = tokio::io::split(upstream);
    let mut buffer = vec![0_u8; SSH_READ_BUFFER_BYTES];
    let mut close_message = None;

    loop {
        tokio::select! {
            changed = close.changed() => {
                if changed.is_ok() {
                    match *close.borrow_and_update() {
                        CloseSignal::None => continue,
                        CloseSignal::Graceful => {
                            close_message = Some(websocket_close(1001, "server shutting down"));
                        }
                        CloseSignal::Force => {}
                    }
                }
                break;
            }
            message = socket_reader.next() => {
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if write_upstream(&mut upstream_writer, &bytes).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        if socket_writer.send(Message::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Text(_))) => {
                        close_message = Some(websocket_close(1003, "binary SSH frames required"));
                        break;
                    }
                    Some(Ok(Message::Close(frame))) => {
                        close_message = Some(Message::Close(frame));
                        break;
                    }
                    Some(Err(_)) | None => break,
                }
            }
            read = upstream_reader.read(&mut buffer) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        let bytes = buffer[..count].to_vec().into();
                        if socket_writer.send(Message::Binary(bytes)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = upstream_writer.shutdown().await;
    if let Some(message) = close_message {
        let _ = socket_writer.send(message).await;
    } else {
        let _ = socket_writer.close().await;
    }
}

async fn write_upstream<W>(writer: &mut W, bytes: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    writer.write_all(bytes).await?;
    writer.flush().await
}

fn websocket_close(code: u16, reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
    };
    use uuid::Uuid;

    use super::*;
    use crate::{shutdown::ConnectionRegistry as _, terminal::TerminalService};

    #[derive(Debug)]
    struct TestSocketError;

    type TestResult = Result<Message, TestSocketError>;

    struct TestSocket {
        incoming: mpsc::UnboundedReceiver<TestResult>,
        outgoing: Option<mpsc::UnboundedSender<Message>>,
    }

    impl Stream for TestSocket {
        type Item = TestResult;

        fn poll_next(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.get_mut().incoming.poll_recv(context)
        }
    }

    impl Sink<Message> for TestSocket {
        type Error = TestSocketError;

        fn poll_ready(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            let closed = self
                .outgoing
                .as_ref()
                .is_none_or(mpsc::UnboundedSender::is_closed);
            if closed {
                Poll::Ready(Err(TestSocketError))
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), Self::Error> {
            self.get_mut()
                .outgoing
                .as_ref()
                .ok_or(TestSocketError)?
                .send(message)
                .map_err(|_| TestSocketError)
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            self.get_mut().outgoing.take();
            Poll::Ready(Ok(()))
        }
    }

    fn socket_pair() -> (
        TestSocket,
        mpsc::UnboundedSender<TestResult>,
        mpsc::UnboundedReceiver<Message>,
    ) {
        let (client_tx, client_rx) = mpsc::unbounded_channel();
        let (server_tx, server_rx) = mpsc::unbounded_channel();
        (
            TestSocket {
                incoming: client_rx,
                outgoing: Some(server_tx),
            },
            client_tx,
            server_rx,
        )
    }

    fn permit(service: &TerminalService) -> TerminalConnectionPermit {
        let Ok(permit) = service.acquire_connection(Uuid::new_v4()) else {
            panic!("test connection permit");
        };
        permit
    }

    #[tokio::test]
    async fn relay_is_bidirectional_and_handles_ping_pong_close_and_permit_lifetime() {
        let (socket, client_tx, mut client_rx) = socket_pair();
        let (upstream, mut peer) = tokio::io::duplex(1024);
        let service = TerminalService::default();
        let registry = service.connection_registry();
        let permit = Arc::new(permit(&service));
        assert_eq!(registry.live(), 1);
        let task = tokio::spawn(run_ssh_connection(socket, upstream, permit));

        client_tx
            .send(Ok(Message::Binary(b"client ssh bytes".to_vec().into())))
            .expect("send client bytes");
        let mut received = [0_u8; 16];
        peer.read_exact(&mut received).await.expect("client bytes");
        assert_eq!(&received, b"client ssh bytes");

        peer.write_all(b"server ssh bytes")
            .await
            .expect("server bytes");
        let message = tokio::time::timeout(Duration::from_secs(1), client_rx.recv())
            .await
            .expect("server relay timeout")
            .expect("server relay message");
        let Message::Binary(bytes) = message else {
            panic!("server bytes were not relayed as binary");
        };
        assert_eq!(bytes.as_ref(), b"server ssh bytes");

        client_tx
            .send(Ok(Message::Ping(b"ping".to_vec().into())))
            .expect("send ping");
        let message = tokio::time::timeout(Duration::from_secs(1), client_rx.recv())
            .await
            .expect("pong relay timeout")
            .expect("pong relay message");
        let Message::Pong(bytes) = message else {
            panic!("ping was not answered with a pong");
        };
        assert_eq!(bytes.as_ref(), b"ping");

        // A pong is control traffic, not SSH payload. The following binary
        // frame must be the next bytes written upstream.
        client_tx
            .send(Ok(Message::Pong(b"pong".to_vec().into())))
            .expect("send pong");
        client_tx
            .send(Ok(Message::Binary(b"after pong".to_vec().into())))
            .expect("send post-pong bytes");
        let mut received = [0_u8; 10];
        peer.read_exact(&mut received)
            .await
            .expect("post-pong bytes");
        assert_eq!(&received, b"after pong");
        assert_eq!(registry.live(), 1);

        client_tx
            .send(Ok(Message::Close(Some(CloseFrame {
                code: 1000,
                reason: "done".into(),
            }))))
            .expect("send close");
        let message = tokio::time::timeout(Duration::from_secs(1), client_rx.recv())
            .await
            .expect("close relay timeout")
            .expect("close relay message");
        let Message::Close(Some(frame)) = message else {
            panic!("close was not echoed");
        };
        assert_eq!(frame.code, 1000);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("relay exits on close")
            .expect("relay task");
        assert_eq!(registry.live(), 0);
        let mut byte = [0_u8; 1];
        assert_eq!(peer.read(&mut byte).await.expect("upstream EOF"), 0);
    }

    #[tokio::test]
    async fn upstream_eof_ends_the_relay_and_releases_the_permit() {
        let (socket, _client_tx, mut client_rx) = socket_pair();
        let (upstream, peer) = tokio::io::duplex(1024);
        let service = TerminalService::default();
        let registry = service.connection_registry();
        let task = tokio::spawn(run_ssh_connection(
            socket,
            upstream,
            Arc::new(permit(&service)),
        ));
        assert_eq!(registry.live(), 1);
        drop(peer);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("relay exits on EOF")
            .expect("relay task");
        assert_eq!(registry.live(), 0);
        assert!(client_rx.recv().await.is_none());
    }
}
