//! Authorized TCP port-forward transport and agent listening-port reads.
//!
//! Two surfaces live here, both modeled on the workspace SSH route
//! ([`crate::ssh`]):
//!
//! * `GET /api/v1/agents/{agent_id}/listen?port=N` upgrades to a raw-byte
//!   WebSocket tunnel that dials the agent's loopback port over the mesh with
//!   a scoped `tcp.v1` grant. This is the CLI `libredev port-forward`
//!   transport. Workspace `connect` is required to open the upgrade, and the
//!   exact agent/port is enforced *again* at dial acceptance: the mint path
//!   re-evaluates `connect` RBAC and agent liveness per dial, and the agent
//!   verifies the signed scope before it touches loopback. TCP only — UDP is
//!   not tunneled and no route here pretends otherwise.
//! * `GET /api/v1/agents/{agent_id}/listening-ports` answers what the agent's
//!   own scanner last reported (see `libredev_agent::listenports`), fed by
//!   the agent-facing `POST /api/v1/agent/listening-ports`. The read is
//!   honest: never-reported reads as no data, an old snapshot reads as
//!   `stale`, and nothing is ever fabricated — there is no health, process
//!   name, or port the agent did not report.
//!
//! Reported snapshots live in the shared PostgreSQL `agent_listening_ports`
//! table. Every replica reads the same latest row, so a restart or failover
//! does not erase the projection. No forwarding decision depends on the
//! registry — only the Ports read does; the authorized dial path is unchanged.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{
        FromRequestParts, Path, Query, Request, State, WebSocketUpgrade,
        ws::{CloseFrame, Message},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
};
use uuid::Uuid;

use libredev_mesh_proto::dial::TCP_DIAL_SERVICE;

use crate::{
    ApiError, ApiResult, AppState,
    apps::AGENT_MIN_LISTENING_PORT,
    authn::AuthContext,
    listening_ports::{ListeningPortStore, is_stale},
    terminal::{self, CloseSignal, TerminalConnectionPermit},
};

/// Largest WebSocket frame on the forward tunnel (parity with SSH).
const MAX_LISTEN_MESSAGE_BYTES: usize = 1024 * 1024;
/// Relay chunk size on the forward tunnel.
const LISTEN_READ_BUFFER_BYTES: usize = 16 * 1024;
/// Mount the user-facing forward and listening-port routes (relative to
/// `/api/v1`).
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/agents/{agent_id}/listen", get(listen_websocket))
        .route(
            "/agents/{agent_id}/listening-ports",
            get(listening_ports_read),
        )
}

/// Mount the agent-facing scan report route (relative to `/api/v1`), with
/// the same [`crate::agents::AuthenticatedAgent`] token service the other
/// `/agent/*` routes verify against.
pub(crate) fn agent_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/agent/listening-ports", post(report_listening_ports))
        .layer(tower_http::add_extension::AddExtensionLayer::new(
            state.agents.clone(),
        ))
}

/// Query for the forward tunnel. The port arrives as text so a malformed
/// value produces a validation error, never a confusing 400 from a typed
/// extractor.
#[derive(Debug, Deserialize)]
struct ListenQuery {
    #[serde(default)]
    port: Option<String>,
}

/// The exact loopback port a forward request asks to dial, validated against
/// the same floor the grant scope and the agent handler enforce.
fn parse_listen_port(raw: Option<&str>) -> Result<u16, ApiError> {
    let provided = raw.ok_or_else(|| {
        ApiError::from(
            libredev_common::Error::validation("The port query parameter is required.")
                .with_detail("usage: ?port=LOCAL_PORT_TARGET with 9 <= port <= 65535"),
        )
    })?;
    let port = provided.parse::<u16>().map_err(|_| {
        ApiError::from(
            libredev_common::Error::validation("The port query parameter must be a number.")
                .with_detail(format!("got {provided:?}")),
        )
    })?;
    if port < AGENT_MIN_LISTENING_PORT {
        return Err(ApiError::from(
            libredev_common::Error::validation(format!(
                "Ports below {AGENT_MIN_LISTENING_PORT} are reserved for agent services."
            ))
            .with_detail(format!("port {port} is not forwardable")),
        ));
    }
    Ok(port)
}

/// The `tcp.v1` dial service for one loopback port. The routing host is the
/// fixed `localhost` identity: the agent always dials 127.0.0.1 and the
/// signed scope binds this exact name.
fn tcp_dial_service(port: u16) -> String {
    format!("{TCP_DIAL_SERVICE}:localhost:{port}")
}

async fn listen_websocket(
    State(state): State<AppState>,
    Path(raw_agent_id): Path<String>,
    Query(query): Query<ListenQuery>,
    auth: AuthContext,
    request: Request,
) -> Response {
    match listen_websocket_inner(state, &raw_agent_id, query.port.as_deref(), &auth, request).await
    {
        Ok(response) | Err(response) => response,
    }
}

async fn listen_websocket_inner(
    state: AppState,
    raw_agent_id: &str,
    raw_port: Option<&str>,
    auth: &AuthContext,
    request: Request,
) -> Result<Response, Response> {
    let (mut parts, _) = request.into_parts();
    if !terminal::origin_allowed(&parts.headers, &state.config) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace port-forward origin is not allowed.",
        ))
        .into_response());
    }
    let agent_id = terminal::parse_agent_id(raw_agent_id).map_err(api_response)?;
    let port = parse_listen_port(raw_port).map_err(api_response)?;
    // Forwarding is a connection-plane action: the bearer token must carry
    // `connection:use` (session tokens hold `libredev:all` and pass), and
    // its resource allow-list caps the entry authorization and the dial
    // mint alike. Workspace `connect` authorization gates the upgrade; the
    // same action and liveness are evaluated again inside the dial mint
    // below.
    auth.require_scope("connection:use")
        .map_err(|error| error.into_response())?;
    let token_scope = auth.authorization_scope();
    let grant = state
        .terminal
        .authorize_connect(&auth.user, token_scope.clone(), agent_id)
        .await
        .map_err(api_response)?;
    // Browser-only connection policy (deployment-wide or template-scoped):
    // non-browser credentials are refused before any upgrade or capacity
    // permit; cookie sessions pass untouched.
    crate::connection_policy::refuse_non_browser(&state, auth, agent_id)
        .await
        .map_err(api_response)?;
    let permit = state.terminal.acquire_connection(auth.user.id)?;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    let service = tcp_dial_service(port);
    // Dial acceptance re-enforces the scope: `dial_upstream_for_user` mints
    // a fresh single-use grant for this exact agent/workspace/port after a
    // second `connect` RBAC and liveness check, and the agent verifies the
    // signed scope before connecting its loopback port.
    let upstream = state
        .app_dial
        .dial_upstream_for_user(
            &auth.user,
            token_scope,
            grant.workspace_id,
            agent_id,
            &service,
        )
        .await
        .map_err(|_| {
            ApiError::from(
                libredev_common::Error::unavailable("The workspace port could not be reached.")
                    .with_detail(format!("agent {agent_id} port {port} is not available")),
            )
            .into_response()
        })?;
    // Usage accounting: an authorized port-forward listener is live usage —
    // it extends the workspace's autostop deadline and dormancy clock. The
    // workspace id comes from the authorized grant; the bump is best-effort
    // and never fails the already-authorized forward.
    crate::workspaces::usage::bump_best_effort(
        state.db.as_ref(),
        crate::workspaces::usage::ActivityFacts {
            workspace_id: grant.workspace_id,
            agent_id: Some(agent_id),
            user_id: Some(auth.user.id),
        },
        crate::workspaces::usage::ActivitySource::PortForward,
    )
    .await;

    let terminal_service = state.terminal.clone();
    Ok(upgrade
        .max_message_size(MAX_LISTEN_MESSAGE_BYTES)
        .max_frame_size(MAX_LISTEN_MESSAGE_BYTES)
        .max_write_buffer_size(2 * MAX_LISTEN_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let permit = Arc::new(permit);
            let task = tokio::spawn(run_forward_connection(
                socket,
                upstream,
                Arc::clone(&permit),
            ));
            terminal_service.arm_connection(&permit, task.abort_handle());
            let _ = task.await;
        }))
}

fn api_response(error: ApiError) -> Response {
    error.into_response()
}

async fn run_forward_connection<S, I, E>(
    socket: S,
    upstream: I,
    permit: Arc<TerminalConnectionPermit>,
) where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    let close = permit.close_signal();
    relay_forward(socket, upstream, close).await;
    // Keep the connection slot held until both relay directions have ended.
    drop(permit);
}

async fn relay_forward<S, I, E>(socket: S, upstream: I, mut close: watch::Receiver<CloseSignal>)
where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    I: AsyncRead + AsyncWrite + Unpin,
{
    let (mut socket_writer, mut socket_reader) = socket.split();
    let (mut upstream_reader, mut upstream_writer) = tokio::io::split(upstream);
    let mut buffer = vec![0_u8; LISTEN_READ_BUFFER_BYTES];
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
                        close_message = Some(websocket_close(1003, "binary forward frames required"));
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

/// `POST /api/v1/agent/listening-ports`: record one scanner snapshot for the
/// reporting agent. The token is the scope: reports only ever key to the
/// authenticated agent's own id, and ports outside the forwardable range are
/// refused rather than stored.
pub(crate) async fn report_listening_ports(
    State(state): State<AppState>,
    agent: crate::agents::AuthenticatedAgent,
    Json(body): Json<libredev_agent_api::ListeningPortsRequest>,
) -> ApiResult<Json<libredev_agent_api::Ack>> {
    let ports = validate_reported_ports(&body.ports)?;
    let agent_id = agent.agent_id();
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Listening-port reports require the control-plane database.",
        ))
    })?;
    let store = ListeningPortStore::new(pool);
    store.record(agent_id, ports).await.map_err(|error| {
        if matches!(&error, crate::listening_ports::StoreError::AgentNotFound(_)) {
            ApiError::from(libredev_common::Error::not_found())
        } else {
            listening_port_store_error(error)
        }
    })?;
    // The local wake is only a latency optimization. The backup poll and the
    // shared row provide the cross-replica/restart correctness guarantee.
    crate::ports_stream::notify(agent_id);
    // GC is best-effort and bounded; a cleanup failure must not reject an
    // already-durable agent report.
    if let Err(error) = store.collect_garbage(Utc::now()).await {
        tracing::debug!(%error, agent_id = %agent_id, "listening-port GC failed");
    }
    Ok(Json(libredev_agent_api::Ack::ok()))
}

fn listening_port_store_error(error: crate::listening_ports::StoreError) -> ApiError {
    ApiError::from(libredev_common::Error::internal_detail(
        "Listening-port registry failure.",
        error,
    ))
}

/// Sort/dedup a reported port list and refuse out-of-range values.
fn validate_reported_ports(reported: &[u16]) -> Result<Vec<u16>, ApiError> {
    let mut ports: Vec<u16> = Vec::with_capacity(reported.len());
    for port in reported {
        if *port < AGENT_MIN_LISTENING_PORT {
            return Err(ApiError::from(
                libredev_common::Error::validation(format!(
                    "Ports below {AGENT_MIN_LISTENING_PORT} are reserved for agent services."
                ))
                .with_detail(format!("port {port} is not reportable")),
            ));
        }
    }
    ports.extend_from_slice(reported);
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// The user-facing listening-ports answer. `collected_at` is `null` and
/// `stale` is `false` when the agent has never reported (freshly started,
/// scanner unsupported, or a server restart): that is *no data*, not an
/// empty set claimed as current.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ListeningPortsResponse {
    pub(crate) agent_id: Uuid,
    /// Only TCP listeners are scanned and forwarded; the field pins the
    /// protocol so no client can read UDP support into this answer.
    pub(crate) protocol: &'static str,
    pub(crate) ports: Vec<u16>,
    pub(crate) collected_at: Option<DateTime<Utc>>,
    pub(crate) stale: bool,
}

/// `GET /api/v1/agents/{agent_id}/listening-ports`: the last snapshot the
/// agent's own scanner reported, gated on the same workspace `connect`
/// action that guards forwarding (see the module note: deliberately as
/// strict as dialing, not the looser workspace `read`).
async fn listening_ports_read(
    State(state): State<AppState>,
    Path(raw_agent_id): Path<String>,
    auth: AuthContext,
) -> ApiResult<Json<ListeningPortsResponse>> {
    // As strict as dialing, including the `connection:use` token scope and
    // its resource allow-list ceiling (session tokens hold `libredev:all`).
    auth.require_scope("connection:use")?;
    let agent_id = terminal::parse_agent_id(&raw_agent_id)?;
    let grant = state
        .terminal
        .authorize_connect(&auth.user, auth.authorization_scope(), agent_id)
        .await?;
    Ok(Json(
        listening_ports_answer(&state, agent_id, grant.workspace_id).await?,
    ))
}

/// Load and fold the shared snapshot into the wire answer. Pool-less state
/// shells retain the old honest no-data behavior; durable deployments always
/// have a pool and therefore never use a process-local fallback.
pub(crate) async fn listening_ports_answer(
    state: &AppState,
    agent_id: Uuid,
    workspace_id: Uuid,
) -> ApiResult<ListeningPortsResponse> {
    let Some(pool) = state.db.clone() else {
        return Ok(listening_ports_answer_from_snapshot(
            agent_id,
            None,
            Utc::now(),
        ));
    };
    let store = ListeningPortStore::new(pool);
    let snapshot = store
        .snapshot_for_workspace(agent_id, workspace_id)
        .await
        .map_err(listening_port_store_error)?;
    let response = listening_ports_answer_from_snapshot(agent_id, snapshot, Utc::now());
    if let Err(error) = store.collect_garbage(Utc::now()).await {
        tracing::debug!(%error, agent_id = %agent_id, "listening-port GC failed");
    }
    Ok(response)
}

/// Fold a snapshot into the wire answer (no report is *no data*, not
/// "nothing is listening right now"). Kept pure so stream projections and
/// tests use exactly the same staleness calculation as the JSON route.
pub(crate) fn listening_ports_answer_from_snapshot(
    agent_id: Uuid,
    snapshot: Option<crate::listening_ports::ListeningPortsSnapshot>,
    now: DateTime<Utc>,
) -> ListeningPortsResponse {
    let collected_at = snapshot.as_ref().map(|snapshot| snapshot.collected_at);
    let stale = snapshot
        .as_ref()
        .is_some_and(|snapshot| is_stale(snapshot, now));
    ListeningPortsResponse {
        agent_id,
        protocol: "tcp",
        ports: snapshot.map_or_else(Vec::new, |snapshot| snapshot.ports),
        collected_at,
        stale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listening_ports::LISTENING_PORTS_STALE_AFTER;

    #[test]
    fn listen_port_must_be_present_and_forwardable() {
        let missing = parse_listen_port(None).expect_err("port is required");
        assert_eq!(missing.status().as_u16(), 400);
        for raw in ["", "abc", "-1", "0", "8", "70000"] {
            let error = parse_listen_port(Some(raw)).expect_err("{raw} must not parse");
            assert_eq!(error.status().as_u16(), 400, "{raw}: {error:?}");
        }
        assert_eq!(parse_listen_port(Some("9")).expect("floor"), 9);
        assert_eq!(parse_listen_port(Some("8080")).expect("typical"), 8080);
        assert_eq!(parse_listen_port(Some("65535")).expect("ceiling"), 65535);
    }

    #[test]
    fn dial_service_binds_the_tcp_family_and_exact_port() {
        assert_eq!(tcp_dial_service(8080), "tcp.v1:localhost:8080");
        // The name must parse under the grant grammar the agent enforces.
        let (family, host, port) =
            libredev_mesh_proto::dial::DialScope::parse_service(&tcp_dial_service(3000))
                .expect("parses");
        assert_eq!(family, TCP_DIAL_SERVICE);
        assert_eq!(host, "localhost");
        assert_eq!(port, 3000);
    }

    #[test]
    fn reported_ports_are_validated_sorted_and_deduped() {
        assert_eq!(
            validate_reported_ports(&[9, 9, 443, 22]).expect("valid"),
            vec![9, 22, 443]
        );
        assert_eq!(
            validate_reported_ports(&[]).expect("empty is honest"),
            Vec::<u16>::new()
        );
        for bad in [&[8_u16][..], &[1][..], &[8080, 0][..]] {
            let error = validate_reported_ports(bad).expect_err("reserved ports refused");
            assert_eq!(error.status().as_u16(), 400, "{bad:?}: {error:?}");
        }
    }

    #[test]
    fn absent_and_stale_snapshots_are_projected_honestly() {
        let agent = Uuid::new_v4();
        let now = Utc::now();
        let empty = listening_ports_answer_from_snapshot(agent, None, now);
        assert!(!empty.stale);
        assert_eq!(empty.ports, Vec::<u16>::new());
        assert!(empty.collected_at.is_none());

        let snapshot = crate::listening_ports::ListeningPortsSnapshot {
            agent_id: agent,
            organization_id: Uuid::new_v4(),
            workspace_id: Uuid::new_v4(),
            ports: vec![3000],
            collected_at: now - LISTENING_PORTS_STALE_AFTER * 2,
            received_at: now,
        };
        let response = listening_ports_answer_from_snapshot(agent, Some(snapshot), now);
        assert!(response.stale, "an over-aged report reads stale");
        assert_eq!(response.ports, vec![3000]);
    }

    #[tokio::test]
    async fn relay_refuses_text_frames_and_pumps_binary_both_ways() {
        // The socket double below keeps this to the relay contract; the
        // integration test covers the full route stack.
        let (socket, client_tx, mut client_rx) = test_socket_pair();
        let (upstream, mut peer) = tokio::io::duplex(1024);
        let (close_tx, close_rx) = watch::channel(CloseSignal::None);
        let relay = tokio::spawn(relay_forward(socket, upstream, close_rx));

        client_tx
            .send(Ok(Message::Binary(b"tcp bytes".to_vec().into())))
            .expect("send binary");
        let mut received = [0_u8; 9];
        peer.read_exact(&mut received).await.expect("binary relay");
        assert_eq!(&received, b"tcp bytes");

        peer.write_all(b"back").await.expect("write back");
        let message = tokio::time::timeout(std::time::Duration::from_secs(1), client_rx.recv())
            .await
            .expect("relay timeout")
            .expect("relay message");
        let Message::Binary(bytes) = message else {
            panic!("expected binary, got {message:?}");
        };
        assert_eq!(bytes.as_ref(), b"back");

        client_tx
            .send(Ok(Message::Text("nope".into())))
            .expect("send text");
        let message = tokio::time::timeout(std::time::Duration::from_secs(1), client_rx.recv())
            .await
            .expect("close timeout")
            .expect("close message");
        let Message::Close(Some(frame)) = message else {
            panic!("expected close, got {message:?}");
        };
        assert_eq!(frame.code, 1003);
        tokio::time::timeout(std::time::Duration::from_secs(1), relay)
            .await
            .expect("relay ends")
            .expect("relay task");
        drop(close_tx);
    }

    // --- small socket double (mirrors the ssh route's test harness) ---

    #[derive(Debug)]
    struct TestSocketError;

    type TestResult = Result<Message, TestSocketError>;

    struct TestSocket {
        incoming: tokio::sync::mpsc::UnboundedReceiver<TestResult>,
        outgoing: Option<tokio::sync::mpsc::UnboundedSender<Message>>,
    }

    impl Stream for TestSocket {
        type Item = TestResult;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.get_mut().incoming.poll_recv(context)
        }
    }

    impl Sink<Message> for TestSocket {
        type Error = TestSocketError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            let closed = self
                .outgoing
                .as_ref()
                .is_none_or(tokio::sync::mpsc::UnboundedSender::is_closed);
            if closed {
                std::task::Poll::Ready(Err(TestSocketError))
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        }

        fn start_send(self: std::pin::Pin<&mut Self>, message: Message) -> Result<(), Self::Error> {
            self.get_mut()
                .outgoing
                .as_ref()
                .ok_or(TestSocketError)?
                .send(message)
                .map_err(|_| TestSocketError)
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            self.get_mut().outgoing.take();
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn test_socket_pair() -> (
        TestSocket,
        tokio::sync::mpsc::UnboundedSender<TestResult>,
        tokio::sync::mpsc::UnboundedReceiver<Message>,
    ) {
        let (client_tx, client_rx) = tokio::sync::mpsc::unbounded_channel();
        let (server_tx, server_rx) = tokio::sync::mpsc::unbounded_channel();
        (
            TestSocket {
                incoming: client_rx,
                outgoing: Some(server_tx),
            },
            client_tx,
            server_rx,
        )
    }
}
