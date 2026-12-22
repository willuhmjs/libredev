//! Agent-side mesh attach loop (spec 08, spec 07 ordering, spec 37 note).
//!
//! This is the integration pass the acceptance path in [`crate::mesh`] was
//! written for. Once the epoch has a manifest (spec 07: mesh membership
//! starts only after hello/manifest), the agent:
//!
//! 1. binds its mesh TCP listener and serves [`DialHost`] with the terminal
//!    service registered, so a server-side dialer reaches
//!    [`MeshAcceptor::accept_connection`] (the terminal dial path of
//!    spec 37);
//! 2. loads (or creates, mode 0600) the mesh node key at
//!    `LIBREDEV_AGENT_MESH_KEY_FILE` or `<state_dir>/mesh/node.key`, bound to
//!    the manifest `agent_id`: the file refuses to load for any other
//!    participant, so the mesh `node_id` and the workspace `agent_id` are
//!    the same identity everywhere the coordinator observes. That is the
//!    binding spec 37 relies on: an operator can trace a terminal dial from
//!    the node the coordinator authenticated straight to this agent, and
//!    the acceptor's HELLO credential checks the same live agent token.
//! 3. connects the coordination WebSocket
//!    (`ws(s)://<server>/api/v1/mesh/coordinate?session_nonce=<32B hex>`,
//!    subprotocol `libremesh.v1`), authenticates with `Hello` proving the
//!    node key against the fresh nonce as a `destination`, publishes
//!    `UpsertSelf` with its advertised endpoints, acknowledges
//!    `reason: "tunnel"` peer updates with `ReadyForHandshake` so server
//!    dials can proceed, and tracks the resume token/journal cursor in
//!    `<state_dir>/mesh/resume.json` across backoff reconnects.
//!
//! The module stays default-off: nothing here runs unless
//! `LIBREDEV_AGENT_MESH` is set explicitly ([`AgentConfig::mesh_enabled`]).
//!
//! Deferred by design (integration gaps, not silent omissions): relay-routed
//! data channels need a relay client the agent does not depend on yet (the
//! relay JWT mint path is `POST /api/v1/mesh/relay-token`, spec 31 F3, whose
//! server-side minter is still unconfigured); coordinator-pushed
//! `relay_token` events are observed but unused. `tun` routing behind the
//! tunnel connector needs host privileges (see `libredev_mesh::connect`).

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use libredev_mesh::protocol as pb;
use libredev_mesh::ws::{CoordinationClient, coordinate_url, generate_session_nonce};
use libredev_mesh::{
    DialError, DialHandler, DialHost, DialRejectCode, IncomingDial, Node, TERMINAL_SERVICE,
    TcpStreamListener,
};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, sync::watch};
use uuid::Uuid;

use crate::{
    backoff::ReconnectBackoff,
    config::AgentConfig,
    mesh::{MeshAcceptor, MeshError},
};

/// Idle budget on the coordinate stream before a keepalive ping is sent;
/// well inside the relay's 30s idle ceiling.
const KEEPALIVE: Duration = Duration::from_secs(20);
/// Budget for one coordination exchange before the stream is considered
/// stuck and reconnected.
const ATTACH_STEP_TIMEOUT: Duration = Duration::from_secs(15);

/// Attach-loop failures. Never carries key material.
#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    #[error("manifest agent_id {0:?} is not a UUID; mesh attach refuses")]
    InvalidAgentId(String),
    #[error("mesh listen address {0:?} is invalid")]
    InvalidListen(String),
    #[error("mesh identity could not be loaded or created: {0}")]
    Identity(String),
    #[error("mesh listener could not be bound: {0}")]
    Bind(std::io::Error),
    #[error("coordination failed: {0}")]
    Coordinate(String),
}

/// Persisted resume cursor (`<state_dir>/mesh/resume.json`). Owner-only;
/// losing it costs a fresh session, never security.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResumeRecord {
    /// Coordinator-minted resume token.
    pub token: Option<String>,
    /// Per-connection journal cursor to replay from on resume.
    pub last_seq: u64,
}

/// Location of the resume record for a state directory.
#[must_use]
pub fn resume_path(state_dir: &Path) -> PathBuf {
    state_dir.join("mesh").join("resume.json")
}

fn load_resume(path: &Path) -> ResumeRecord {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn store_resume(path: &Path, record: &ResumeRecord) {
    let bytes = serde_json::to_vec(record).expect("resume record is serializable");
    if let Err(error) = crate::config::atomic_write_owner_only(path, &bytes) {
        tracing::debug!(%error, "mesh resume record not persisted");
    }
}

/// Outcome of one bounded wait on the coordinate stream.
enum SessionEvent {
    Stopped,
    Elapsed,
    Response(Box<Result<pb::CoordResponse, AttachError>>),
}

/// Owns one agent mesh attachment: the dial listener, the node identity, and
/// the reconnecting coordinate loop.
pub struct MeshAttachment {
    identity: Node,
    coordinate_base: String,
    /// The agent's control-plane token, presented as the bearer credential
    /// on coordinate upgrades (spec 08: agents authenticate the mesh with
    /// their agent token).
    agent_token: String,
    endpoints: Vec<String>,
    allow_direct: bool,
    resume_file: PathBuf,
    resume: ResumeRecord,
    acceptor: MeshAcceptor,
    dial_host: Arc<DialHost>,
    dial_listener: Arc<TcpStreamListener>,
    local_addr: SocketAddr,
}

impl std::fmt::Debug for MeshAttachment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshAttachment")
            .field("node_id", &self.identity.node_id())
            .field("coordinate_base", &self.coordinate_base)
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl MeshAttachment {
    /// Prepare (does not yet connect): validate ids, load or create the
    /// node key bound to `agent_id`, bind the dial listener, and register
    /// the terminal service on the dial host.
    ///
    /// # Errors
    ///
    /// Returns [`AttachError`] for an unparsable agent id or listen address,
    /// an identity file bound to another agent, or a listener bind failure.
    pub fn prepare(
        cfg: &AgentConfig,
        agent_id: &str,
        disable_direct_connections: bool,
        acceptor: MeshAcceptor,
    ) -> Result<Self, AttachError> {
        let agent_uuid = Uuid::parse_str(agent_id.trim())
            .map_err(|_| AttachError::InvalidAgentId(agent_id.to_owned()))?;
        // Spec 37: dial grants must name this exact agent as `sub`; until
        // bound, the verifier refuses every grant.
        acceptor.bind_dial_identity(agent_uuid);
        let listen: SocketAddr = cfg
            .mesh_listen
            .parse()
            .map_err(|_| AttachError::InvalidListen(cfg.mesh_listen.clone()))?;
        let key_path = cfg
            .mesh_key_file
            .clone()
            .unwrap_or_else(|| Node::key_path(&cfg.state_dir));
        let identity = Node::load_or_create_file_bound(&key_path, agent_uuid)
            .map_err(|error| AttachError::Identity(error.to_string()))?;
        let std_listener = std::net::TcpListener::bind(listen).map_err(AttachError::Bind)?;
        std_listener
            .set_nonblocking(true)
            .map_err(AttachError::Bind)?;
        let listener = TcpListener::from_std(std_listener).map_err(AttachError::Bind)?;
        let local_addr = listener.local_addr().map_err(AttachError::Bind)?;
        tracing::info!(
            node_id = %identity.node_id(),
            node_pub = %identity.public_key().to_hex(),
            key_path = %key_path.display(),
            "mesh node identity ready; agent_id and mesh node_id are one identity (spec 37)",
        );
        let dial_host = Arc::new(DialHost::new(
            identity.node_id(),
            Arc::new(RoutingDialHandler {
                terminal: TerminalDialHandler {
                    acceptor: acceptor.clone(),
                },
                app: AppDialHandler,
            }) as Arc<dyn DialHandler>,
        ));
        Ok(Self {
            identity,
            coordinate_base: cfg.url.clone(),
            agent_token: cfg.token.clone(),
            endpoints: cfg.mesh_endpoints.clone(),
            allow_direct: !disable_direct_connections,
            resume_file: resume_path(&cfg.state_dir),
            resume: load_resume(&resume_path(&cfg.state_dir)),
            acceptor,
            dial_host,
            dial_listener: Arc::new(TcpStreamListener::new(listener)),
            local_addr,
        })
    }

    /// The bound mesh dial listener address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The mesh node identity (`node_id` equals the manifest `agent_id`).
    #[must_use]
    pub fn identity(&self) -> &Node {
        &self.identity
    }

    /// Resume bookkeeping file path.
    #[must_use]
    pub fn resume_file(&self) -> &Path {
        &self.resume_file
    }

    /// Serve inbound dials and drive the coordinate loop until `stop` flips.
    /// Reconnects with the supervisor's golden-ratio backoff.
    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        let host = Arc::clone(&self.dial_host);
        let listener = Arc::clone(&self.dial_listener);
        let dialing = tokio::spawn(async move { DialHost::spawn(host, listener).await });
        let mut backoff = ReconnectBackoff::new();
        let mut refresh = self.acceptor.subscribe_mesh_refresh();
        let mut refresh_baseline = *refresh.borrow_and_update();
        loop {
            if Self::stopped(&mut stop) || self.acceptor.is_draining() {
                break;
            }
            let started = tokio::time::Instant::now();
            let outcome = self
                .attach_once(&mut stop, &mut refresh, &mut refresh_baseline)
                .await;
            match outcome {
                Ok(()) => break,
                Err(error) => {
                    if Self::stopped(&mut stop) || self.acceptor.is_draining() {
                        break;
                    }
                    tracing::warn!(%error, "mesh coordinate session ended; reconnecting");
                }
            }
            backoff.note_connection_lived(started.elapsed());
            let delay = backoff.next_delay();
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                () = Self::wait_stop(&mut stop) => break,
            }
            let _ = &dialing;
        }
    }

    /// True when stop flipped or the supervisor dropped the sender.
    /// Non-consuming: `wait_stop` may have already marked the `true` value
    /// as seen, so the current value is always checked directly.
    fn stopped(stop: &mut watch::Receiver<bool>) -> bool {
        *stop.borrow() || stop.has_changed().is_err()
    }

    async fn wait_stop(stop: &mut watch::Receiver<bool>) {
        loop {
            match stop.changed().await {
                Ok(()) => {
                    if *stop.borrow_and_update() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    /// One coordinate session. `Ok(())` only on clean shutdown; any other
    /// outcome (including coordinator refusals) triggers reconnect.
    async fn attach_once(
        &mut self,
        stop: &mut watch::Receiver<bool>,
        refresh: &mut watch::Receiver<u64>,
        refresh_baseline: &mut u64,
    ) -> Result<(), AttachError> {
        let nonce =
            generate_session_nonce().map_err(|error| AttachError::Coordinate(error.to_string()))?;
        let url = coordinate_url(&self.coordinate_base, &nonce)
            .map_err(|error| AttachError::Coordinate(error.to_string()))?;
        let mut client = tokio::time::timeout(
            ATTACH_STEP_TIMEOUT,
            CoordinationClient::connect_with_bearer(&url, &self.agent_token),
        )
        .await
        .map_err(|_| AttachError::Coordinate("connect timed out".into()))?
        .map_err(|error| AttachError::Coordinate(error.to_string()))?;

        let hello = self.identity.hello(
            &nonce,
            self.resume.token.clone(),
            self.resume.last_seq,
            true,
        );
        self.send(&mut client, pb::coord_request::Msg::Hello(hello))
            .await?;

        let init = match self.recv(&mut client).await?.msg {
            Some(pb::coord_response::Msg::Init(init)) => init,
            Some(pb::coord_response::Msg::Error(message)) => {
                return Err(AttachError::Coordinate(format!("hello refused: {message}")));
            }
            other => {
                return Err(AttachError::Coordinate(format!(
                    "expected Init, got {other:?}"
                )));
            }
        };
        if init.node_id != self.identity.node_id().to_string() {
            return Err(AttachError::Coordinate(format!(
                "coordinator bound our session to {}, refusing to join as it",
                init.node_id
            )));
        }
        tracing::info!(
            node_id = %self.identity.node_id(),
            resumed = init.resumed,
            "mesh coordination established"
        );
        self.send(&mut client, self.upsert_self()).await?;

        loop {
            if Self::stopped(stop) {
                self.best_effort_delete(&mut client).await;
                return Ok(());
            }
            if refresh.has_changed().unwrap_or(true)
                && *refresh.borrow_and_update() != *refresh_baseline
            {
                *refresh_baseline = *refresh.borrow_and_update();
                tracing::info!("mesh refresh requested; re-establishing the coordinate session");
                return Err(AttachError::Coordinate("mesh refresh requested".into()));
            }
            // Wait for the next response without masking a stop request:
            // the stop watch shares the select so shutdown is observed
            // within one event, not within one KEEPALIVE window.
            let event = tokio::select! {
                () = Self::wait_stop(stop) => SessionEvent::Stopped,
                result = tokio::time::timeout(KEEPALIVE, self.recv(&mut client)) => {
                    match result {
                        Ok(response) => SessionEvent::Response(Box::new(response)),
                        Err(_elapsed) => SessionEvent::Elapsed,
                    }
                }
            };
            match event {
                SessionEvent::Stopped => {
                    self.best_effort_delete(&mut client).await;
                    return Ok(());
                }
                SessionEvent::Elapsed => {
                    client
                        .ping()
                        .await
                        .map_err(|error| AttachError::Coordinate(error.to_string()))?;
                }
                SessionEvent::Response(result) => match *result {
                    Ok(response) => {
                        if !self.handle_response(&mut client, response).await? {
                            return Err(AttachError::Coordinate(
                                "coordinator refused the session".into(),
                            ));
                        }
                    }
                    Err(error) => return Err(error),
                },
            }
        }
    }

    /// Apply one response envelope. Returns `false` when the coordinator
    /// refused the session outright (resume rejected).
    async fn handle_response(
        &mut self,
        client: &mut CoordinationClient,
        response: pb::CoordResponse,
    ) -> Result<bool, AttachError> {
        match response.msg {
            Some(pb::coord_response::Msg::PeerUpdate(update)) => {
                self.note_seq(update.seq);
                if update.kind == pb::peer_update::Kind::Upsert as i32 && update.reason == "tunnel"
                {
                    tracing::info!(source = %update.node_id, "mesh tunnel requested; acknowledging");
                    if let Ok(source) = Uuid::parse_str(&update.node_id) {
                        self.send(
                            client,
                            pb::coord_request::Msg::ReadyForHandshake(source.as_bytes().to_vec()),
                        )
                        .await?;
                    }
                }
            }
            Some(pb::coord_response::Msg::Refreshed(refreshed)) => {
                self.store_resume(Some(refreshed.token));
            }
            Some(pb::coord_response::Msg::Error(message)) => {
                tracing::warn!(%message, "coordinator refused a coordination request");
            }
            Some(
                pb::coord_response::Msg::Init(_)
                | pb::coord_response::Msg::RelayMap(_)
                | pb::coord_response::Msg::RelayToken(_),
            ) => {
                // Relay bootstrap material is observed only; the relay data
                // channel is a later lane (see module docs).
                tracing::debug!("coordination event observed");
            }
            None => {}
        }
        Ok(true)
    }

    fn upsert_self(&self) -> pb::coord_request::Msg {
        pb::coord_request::Msg::UpsertSelf(pb::Node {
            node_pub: self.identity.public_key().as_bytes().to_vec(),
            endpoints: self.endpoints.clone(),
            allow_direct: self.allow_direct,
            ..pb::Node::default()
        })
    }

    fn store_resume(&mut self, token: Option<String>) {
        self.resume.token = token.or_else(|| self.resume.token.clone());
        store_resume(&self.resume_file, &self.resume);
    }

    fn note_seq(&mut self, seq: u64) {
        if seq > self.resume.last_seq {
            self.resume.last_seq = seq;
            store_resume(&self.resume_file, &self.resume);
        }
    }

    async fn send(
        &self,
        client: &mut CoordinationClient,
        msg: pb::coord_request::Msg,
    ) -> Result<(), AttachError> {
        let request = pb::CoordRequest { msg: Some(msg) };
        tokio::time::timeout(ATTACH_STEP_TIMEOUT, client.send(&request))
            .await
            .map_err(|_| AttachError::Coordinate("send timed out".into()))?
            .map_err(|error| AttachError::Coordinate(error.to_string()))
    }

    async fn recv(
        &self,
        client: &mut CoordinationClient,
    ) -> Result<pb::CoordResponse, AttachError> {
        tokio::time::timeout(ATTACH_STEP_TIMEOUT, client.recv())
            .await
            .map_err(|_| AttachError::Coordinate("recv timed out".into()))?
            .map_err(|error| AttachError::Coordinate(error.to_string()))
    }

    async fn best_effort_delete(&self, client: &mut CoordinationClient) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            client.send(&pb::CoordRequest {
                msg: Some(pb::coord_request::Msg::DeleteSelf(pb::DeleteSelf {
                    reason: "agent shutting down".to_owned(),
                })),
            }),
        )
        .await;
        client.close().await;
    }
}

/// Bridges an authenticated mesh dial into the acceptance path: the stream
/// arrives through [`DialHost`], and [`MeshAcceptor::accept_connection`]
/// performs the credential handshake and terminal attach. The dial itself
/// is attributed to a mesh node the coordinator authenticated; spec 37's
/// `HELLO_AUTH` would additionally bind the HELLO credential on-wire.
struct TerminalDialHandler {
    acceptor: MeshAcceptor,
}

#[async_trait]
impl DialHandler for TerminalDialHandler {
    fn handles(&self, service: &str) -> bool {
        service == TERMINAL_SERVICE
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        let IncomingDial { stream, .. } = dial;
        match self
            .acceptor
            .accept_connection(stream.into_byte_stream())
            .await
        {
            // A completed session, or a refusal that already reached the
            // peer as HELLO_NACK: end without a second error frame.
            Ok(()) | Err(MeshError::Attach(_) | MeshError::TokenRejected) => Ok(()),
            Err(error) => Err(DialError::protocol(error.to_string())),
        }
    }
}

/// The service prefix the control plane's app proxy dials with; the shared
/// wire grammar with the server (`apps/proxy.rs::DIAL_SERVICE_PREFIX`).
const APP_DIAL_PREFIX: &str = "app.v1:";

/// Parse the port out of `app.v1:{host}:{port}`. The host segment is the
/// ROUTING identity (the wildcard subdomain or the request host the
/// grant was bound to), never a dial target: spec 09 dials the app on
/// loopback inside the workspace, so the agent connects 127.0.0.1:{port}
/// whatever the host text says. Authorization for the open lives in the
/// one-time dial grant (connect + host claim), not in this string.
/// Answering None - i.e. refusing as unknown service - is reserved for
/// grammar failures: missing/invalid port or the port floor (below 9 is
/// not an app), which no legitimate proxy plan produces.
fn app_dial_port(service: &str) -> Option<u16> {
    let rest = service.strip_prefix(APP_DIAL_PREFIX)?;
    let (host, port) = rest.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    (port >= 9).then_some(port)
}

/// Answers the control plane's app dials: connect the workspace-local
/// port on loopback and pump bytes. The dial is already
/// grant-authenticated at connect time (spec 08: the handshake
/// authenticates the one-time dial grant), so the session is a plain
/// byte pipe to the app's listener - the agent never dials the service
/// string's host segment.
struct AppDialHandler;

#[async_trait]
impl DialHandler for AppDialHandler {
    fn handles(&self, service: &str) -> bool {
        app_dial_port(service).is_some()
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        let Some(port) = app_dial_port(&dial.service) else {
            return Err(DialError::refused(
                DialRejectCode::UnknownService,
                "malformed app dial",
            ));
        };
        let target = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        let mut app = tokio::net::TcpStream::connect(target)
            .await
            .map_err(|error| {
                DialError::unavailable(format!("workspace app port {port} refused: {error}"))
            })?;
        let mut peer = dial.stream.into_byte_stream();
        // Either side ending ends the session; the proxy owns HTTP
        // framing above this pipe, so half-close subtleties are its own.
        let _ = tokio::io::copy_bidirectional(&mut peer, &mut app).await;
        Ok(())
    }
}

/// Routes inbound dials to the terminal or app handler by service name.
struct RoutingDialHandler {
    terminal: TerminalDialHandler,
    app: AppDialHandler,
}

#[async_trait]
impl DialHandler for RoutingDialHandler {
    fn handles(&self, service: &str) -> bool {
        self.terminal.handles(service) || self.app.handles(service)
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        if self.terminal.handles(&dial.service) {
            self.terminal.handle(dial).await
        } else {
            self.app.handle(dial).await
        }
    }
}

#[cfg(test)]
mod app_dial_tests {
    use super::app_dial_port;

    #[test]
    fn app_dials_take_the_port_and_ignore_the_routing_host() {
        // The host segment is the grant-bound routing identity (request
        // Host or wildcard subdomain), never a dial target: even the
        // control-plane host:port form the path grammar carries must
        // dial, and it does so on loopback via the parsed port.
        assert_eq!(app_dial_port("app.v1:localhost:8080"), Some(8080));
        assert_eq!(app_dial_port("app.v1:localhost:3001:8080"), Some(8080));
        assert_eq!(
            app_dial_port("app.v1:ws-agent.apps.libre.dev:12345"),
            Some(12345)
        );
        assert_eq!(app_dial_port("app.v1:127.0.0.1:9"), Some(9));
    }

    #[test]
    fn malformed_dials_are_not_ours() {
        // Grammar failures only; no legitimate plan produces these.
        assert_eq!(app_dial_port("app.v1:localhost:0"), None);
        assert_eq!(app_dial_port("app.v1:localhost:8"), None);
        assert_eq!(app_dial_port("app.v1:localhost:70000"), None);
        assert_eq!(app_dial_port("app.v1:localhost"), None);
        assert_eq!(app_dial_port("app.v1::80"), None);
        assert_eq!(app_dial_port("term"), None);
    }
}
