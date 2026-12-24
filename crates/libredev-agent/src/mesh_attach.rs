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
//! Every inbound dial must carry a scoped one-time grant binding the
//! authenticated subject, manifest workspace/agent, service/host, and allowed
//! loopback ports. Terminal grants are verified again in HELLO. App, SSH,
//! future `tcp.v1` forwarding, and `agent-local.v1` grants are consumed at
//! outer acceptance before any loopback connection; unknown services and
//! out-of-scope ports deny. The `agent-local.v1` family carries no host or
//! port anywhere: its handler ([`crate::agent_local_bridge`]) answers only
//! from the agent's own `<state_dir>/agent.sock` local API socket, so no
//! dialer can repoint it at another target.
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
    time::{Duration, Instant},
};

use async_trait::async_trait;
use libredev_mesh::protocol as pb;
use libredev_mesh::ws::{CoordinationClient, coordinate_url, generate_session_nonce};
use libredev_mesh::{
    AGENT_LOCAL_API_SERVICE, DialAuthorizer, DialError, DialHandler, DialHost, DialRejectCode,
    DialRequest, IncomingDial, Node, TERMINAL_SERVICE, TcpStreamListener,
};
use libredev_mesh_proto::dial::{DialScope, HelloDial};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
};
use uuid::Uuid;

use crate::{
    agent_local_bridge::AgentLocalBridge,
    backoff::ReconnectBackoff,
    config::AgentConfig,
    mesh::{DialVerifier, MeshAcceptor, MeshError},
    stats::StatsCounters,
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
    #[error("manifest workspace_id {0:?} is not a UUID; mesh attach refuses")]
    InvalidWorkspaceId(String),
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
    /// the terminal, loopback app/SSH/forward, and `agent-local.v1` debug-log
    /// services on the dial host.
    ///
    /// # Errors
    ///
    /// Returns [`AttachError`] for an unparsable agent id or listen address,
    /// an identity file bound to another agent, or a listener bind failure.
    pub fn prepare(
        cfg: &AgentConfig,
        agent_id: &str,
        workspace_id: &str,
        disable_direct_connections: bool,
        acceptor: MeshAcceptor,
        stats_counters: Arc<StatsCounters>,
    ) -> Result<Self, AttachError> {
        let agent_uuid = Uuid::parse_str(agent_id.trim())
            .map_err(|_| AttachError::InvalidAgentId(agent_id.to_owned()))?;
        let workspace_uuid = Uuid::parse_str(workspace_id.trim())
            .map_err(|_| AttachError::InvalidWorkspaceId(workspace_id.to_owned()))?;
        // Every grant must name both manifest identities; until bound, the
        // verifier refuses everything.
        acceptor.bind_dial_identity(agent_uuid, workspace_uuid);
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
        let dial_host = Arc::new(
            DialHost::new(
                identity.node_id(),
                Arc::new(RoutingDialHandler {
                    terminal: TerminalDialHandler {
                        acceptor: acceptor.clone(),
                    },
                    app: AppDialHandler {
                        counters: stats_counters,
                    },
                    // Fixed path: the agent's own local API socket for this
                    // epoch's state dir. No dial or request byte selects it.
                    local: AgentLocalBridge::for_state_dir(&cfg.state_dir),
                }) as Arc<dyn DialHandler>,
            )
            .with_authorizer(Arc::new(AgentDialAuthorizer {
                verifier: Arc::clone(acceptor.dial_verifier()),
                workspace_id: workspace_uuid,
            })),
        );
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
        // Spec 37 session binding: every dial grant presented for this
        // agent must carry exactly this coordination session's nonce, so a
        // grant minted for (or intercepted from) any earlier or different
        // session - reconnect, resume, HA-failover rejoin - fails closed
        // with `bad-nonce` before it can consume a `jti` or attach a PTY.
        // The binding is replaced by the next session and never cleared
        // back to an accept-anything posture.
        self.acceptor.dial_verifier().bind_session(&nonce);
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

/// Verifies the authenticated subject and exact resource/service scope before
/// [`DialHost`] accepts a stream. Terminal grants are consumed later by HELLO;
/// app, SSH, TCP-forward, and `agent-local.v1` grants are consumed here
/// because they have no second handshake. The scoped verifier is the single
/// gate for all of them: it enforces the live coordination nonce, the
/// manifest identity pair, and the exact service scope (the agent-local scope
/// admits no host and no ports, so it can never be repointed). No loopback
/// or local-socket handler runs without this check.
struct AgentDialAuthorizer {
    verifier: Arc<DialVerifier>,
    workspace_id: Uuid,
}

#[async_trait]
impl DialAuthorizer for AgentDialAuthorizer {
    async fn authorize_request(&self, request: &DialRequest) -> Result<(), DialError> {
        let jwt = request.grant.as_deref().ok_or_else(|| {
            DialError::refused(
                DialRejectCode::NotPermitted,
                "mesh dial requires a verified one-time scoped grant",
            )
        })?;
        let scope =
            DialScope::for_service(request.destination, self.workspace_id, &request.service)
                .map_err(|error| {
                    DialError::refused(DialRejectCode::NotPermitted, error.to_string())
                })?;
        let hello = HelloDial {
            agent_id: request.destination,
            subject: request.subject,
            jwt: jwt.to_owned(),
        };
        let verified = if request.service == TERMINAL_SERVICE {
            self.verifier
                .verify_dial_preview_scoped(&hello, scope)
                .await
        } else {
            self.verifier
                .verify_dial_acceptance_scoped(&hello, scope)
                .await
        };
        verified.map_err(|error| {
            DialError::refused(
                DialRejectCode::NotPermitted,
                format!("dial grant rejected: {error}"),
            )
        })?;
        Ok(())
    }
}

/// Bridges an authenticated mesh dial into the acceptance path: the stream
/// arrives through [`DialHost`] after its grant is verified, and
/// [`MeshAcceptor::accept_connection`] consumes that grant during the
/// credential handshake before terminal attach.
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
            Ok(())
            | Err(MeshError::Attach(_) | MeshError::TokenRejected | MeshError::DialRejected(_)) => {
                Ok(())
            }
            Err(error) => Err(DialError::protocol(error.to_string())),
        }
    }
}

/// Parse the loopback port from an app/SSH/TCP-forward service. Authorization
/// has already checked the exact family, host, workspace, agent, subject, and
/// port range before this handler is called.
fn loopback_dial_port(service: &str) -> Option<u16> {
    let (_, _, port) = DialScope::parse_service(service).ok()?;
    (port >= 9).then_some(port)
}

/// The SSH loopback service (`libredev_ssh::SSH_DIAL_SERVICE`, restated to
/// keep this crate dependency-free). SSH sessions belong to terminal/SSH
/// activity accounting, so they are deliberately excluded from the
/// per-application session gauge; their connect latency and traffic still
/// count as connection telemetry.
const SSH_LOOPBACK_SERVICE: &str = "app.v1:localhost:2222";

/// Per-app session-gauge label (`{host}:{port}` of the authorized loopback
/// service). Returns `None` for non-app families and for the SSH loopback.
fn app_session_label(service: &str) -> Option<String> {
    if service == SSH_LOOPBACK_SERVICE {
        return None;
    }
    let (family, host, port) = DialScope::parse_service(service).ok()?;
    if family != "app.v1" && family != "tcp.v1" {
        return None;
    }
    Some(format!("{host}:{port}"))
}

/// Copy buffer per pump direction; each drained chunk counts as one packet,
/// mirroring how the reference tunnel counts framed segments, not L3 frames.
const PUMP_BUF_BYTES: usize = 8 * 1024;

/// Loopback byte pump for authorized app, SSH, and future CLI TCP streams.
/// The routing host is deliberately ignored: only the verified port is used,
/// and the target is always 127.0.0.1 inside this workspace. The pump feeds
/// the shared stats counters — connect latency, per-direction bytes and
/// packets, and the live-session gauge for apps — so the stats report can
/// retain what the data plane actually observed instead of dropping it.
struct AppDialHandler {
    counters: Arc<StatsCounters>,
}

#[async_trait]
impl DialHandler for AppDialHandler {
    fn handles(&self, service: &str) -> bool {
        loopback_dial_port(service).is_some()
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        let Some(port) = loopback_dial_port(&dial.service) else {
            return Err(DialError::refused(
                DialRejectCode::UnknownService,
                "malformed loopback dial",
            ));
        };
        let app_label = app_session_label(&dial.service);
        let target = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        let started = Instant::now();
        let mut app = tokio::net::TcpStream::connect(target)
            .await
            .map_err(|error| {
                DialError::unavailable(format!("workspace loopback port {port} refused: {error}"))
            })?;
        self.counters.record_connection_latency_ms(f64::from(
            started.elapsed().as_millis().try_into().unwrap_or(u32::MAX),
        ));
        let gauge_open = app_label
            .as_deref()
            .is_some_and(|label| self.counters.app_session_opened(label));
        let mut peer = dial.stream.into_byte_stream();
        pump_counted(&mut peer, &mut app, &self.counters).await;
        if gauge_open && let Some(label) = app_label.as_deref() {
            self.counters.app_session_closed(label);
        }
        Ok(())
    }
}

/// Bidirectional pump that retains what it moves: `rx` is peer→loopback,
/// `tx` is loopback→peer, each drained chunk counts as one packet. Failure
/// on either side ends both directions, matching `copy_bidirectional`'s
/// fail-open behaviour for this best-effort data plane. Each direction
/// writes-shutdowns only its destination half, so a half-close propagates
/// exactly as it did through `copy_bidirectional`.
async fn pump_counted<P, A>(peer: &mut P, app: &mut A, counters: &StatsCounters)
where
    P: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
{
    // Split so the two directions hold disjoint borrows: read one side's
    // read-half, write the other's write-half.
    let (mut peer_read, mut peer_write) = tokio::io::split(&mut *peer);
    let (mut app_read, mut app_write) = tokio::io::split(&mut *app);
    let peer_to_app = async {
        let mut buf = vec![0_u8; PUMP_BUF_BYTES];
        loop {
            match peer_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = app_write.shutdown().await;
                    break;
                }
                Ok(size) => {
                    counters.record_rx_bytes(size as u64);
                    counters.record_rx_packets(1);
                    if app_write.write_all(&buf[..size]).await.is_err() {
                        break;
                    }
                }
            }
        }
    };
    let app_to_peer = async {
        let mut buf = vec![0_u8; PUMP_BUF_BYTES];
        loop {
            match app_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = peer_write.shutdown().await;
                    break;
                }
                Ok(size) => {
                    counters.record_tx_bytes(size as u64);
                    counters.record_tx_packets(1);
                    if peer_write.write_all(&buf[..size]).await.is_err() {
                        break;
                    }
                }
            }
        }
    };
    tokio::join!(peer_to_app, app_to_peer);
}

/// Routes inbound dials to the terminal, local API bridge, or app handler by
/// service name. The agent-local service is exact-name (no host, no port);
/// anything else with an agent-local prefix is not handled at all and is
/// refused as an unknown service before authorization.
struct RoutingDialHandler {
    terminal: TerminalDialHandler,
    app: AppDialHandler,
    local: AgentLocalBridge,
}

#[async_trait]
impl DialHandler for RoutingDialHandler {
    fn handles(&self, service: &str) -> bool {
        self.terminal.handles(service) || self.app.handles(service) || self.local.handles(service)
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        if self.terminal.handles(&dial.service) {
            self.terminal.handle(dial).await
        } else if dial.service == AGENT_LOCAL_API_SERVICE {
            self.local.handle(dial).await
        } else {
            self.app.handle(dial).await
        }
    }
}

#[cfg(test)]
mod app_dial_tests {
    use super::{SSH_LOOPBACK_SERVICE, app_session_label, loopback_dial_port};

    #[test]
    fn app_dials_take_the_port_and_ignore_the_routing_host() {
        // The host segment is the grant-bound routing identity (request
        // Host or wildcard subdomain), never a dial target: even the
        // control-plane host:port form the path grammar carries must
        // dial, and it does so on loopback via the parsed port.
        assert_eq!(loopback_dial_port("app.v1:localhost:8080"), Some(8080));
        assert_eq!(loopback_dial_port("app.v1:localhost:3001:8080"), Some(8080));
        assert_eq!(
            loopback_dial_port("app.v1:ws-agent.apps.libre.dev:12345"),
            Some(12345)
        );
        assert_eq!(loopback_dial_port("app.v1:127.0.0.1:9"), Some(9));
        assert_eq!(loopback_dial_port("tcp.v1:localhost:8080"), Some(8080));
    }

    #[test]
    fn malformed_dials_are_not_ours() {
        // Grammar failures only; no legitimate plan produces these.
        assert_eq!(loopback_dial_port("app.v1:localhost:0"), None);
        assert_eq!(loopback_dial_port("app.v1:localhost:8"), None);
        assert_eq!(loopback_dial_port("app.v1:localhost:70000"), None);
        assert_eq!(loopback_dial_port("app.v1:localhost"), None);
        assert_eq!(loopback_dial_port("app.v1::80"), None);
        assert_eq!(loopback_dial_port("term"), None);
        assert_eq!(loopback_dial_port("terminal.v1"), None);
    }

    #[test]
    fn app_labels_track_apps_and_ports_but_never_ssh_or_terminal() {
        assert_eq!(
            app_session_label("app.v1:dev.docker:9000"),
            Some("dev.docker:9000".to_owned())
        );
        assert_eq!(
            app_session_label("tcp.v1:localhost:8080"),
            Some("localhost:8080".to_owned())
        );
        // SSH rides the app.v1 grammar but belongs to SSH activity
        // accounting; the per-app gauge must never count it.
        assert_eq!(app_session_label(SSH_LOOPBACK_SERVICE), None);
        assert_eq!(app_session_label("terminal.v1"), None);
        assert_eq!(app_session_label("nonsense"), None);
        assert_eq!(app_session_label("app.v1::80"), None);
    }
}
