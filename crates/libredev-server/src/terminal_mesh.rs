//! Mesh transport adapter for the terminal dial boundary.
//!
//! [`MeshPtyDial`] implements [`crate::terminal::PtyDial`] over the mesh dial
//! substrate in `libredev_mesh::dial`: each user-authorized dial mints a
//! one-time grant from [`DialGrantSource`], presents it in the outer dial
//! request so the agent can refuse unauthorized streams before `Accept`, and
//! presents it again inside `HELLO` so the agent atomically consumes the
//! `jti` before attaching a PTY (spec 37, Option A: a server-minted, ~10s,
//! single-use JWT verified against the server JWKS). It then relays
//! [`PtyCommand`] and [`PtyEvent`] values across the resulting
//! [`libredev_mesh::dial::MeshStream`].
//!
//! The plaintext `ldv_ag_` agent token no longer appears anywhere on this
//! path (the retired `AgentTokenSource`/`FixedTokenSource` seam was its only
//! consumer): terminal access is authorized by RBAC + agent liveness at
//! mint time, not by the rotation-cycle agent credential. The grant codec
//! (claim set, ES256 signing, `HELLO` payload shape) lives in
//! [`libredev_mesh_proto::dial`], shared with the agent's verification path
//! so mint and verify cannot drift. Minting itself is the `terminal_auth`
//! module's job; this file only carries the ticket onto the wire.
//!
//! The wire contract (`type:u8 | length:u32be | payload`, payloads capped at
//! [`MAX_FRAME_BYTES`]) lives in [`libredev_mesh_proto`]: the frame-type
//! table, the payload cap, and the codec shared with the agent's acceptance
//! path (`crates/libredev-agent/src/mesh.rs`). The constants re-exported here
//! and [`encode_frame`] carry that crate's single set of values, and the wire
//! bytes are pinned by unit tests inside `libredev-mesh-proto`.
//!
//! Failure posture:
//!
//! - Credential material never reaches logs or error text. Grant JWTs are
//!   redacted from dial-request debug output; `HELLO_NACK` reasons are
//!   sanitized (grant echoes dropped, control characters stripped,
//!   length-bounded) before they appear in a [`PtyDialError`].
//! - Backend failures keep their [`libredev_mesh::dial::DialErrorKind`]
//!   distinction: a refusal is reported as refused, never collapsed into the
//!   generic [`PtyDialError::unavailable`] default, which stays reserved for
//!   a deployment with no dial transport installed.
//! - After `Ready`, any peer-side close or read error surfaces to the
//!   control plane as `PtyEvent::Exit` with no code followed by channel
//!   close, mirroring the loopback dial's teardown discipline so the
//!   WebSocket pump never leaks a task waiting on a dead stream.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use libredev_agent_api::{Ack, TerminalControl, decode_terminal_init};
use libredev_mesh::dial::{
    DialError, DialErrorKind, DialRejectCode, Dialer, MeshStream, TERMINAL_SERVICE,
};
use libredev_mesh_proto as wire;
use libredev_mesh_proto::dial::HelloDial;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{mpsc, oneshot},
};
use uuid::Uuid;

use crate::ApiError;
use crate::authn::store::UserRecord;
use crate::terminal::{PtyCommand, PtyConnection, PtyDial, PtyDialError, PtyEvent};

/// The frame-type constants and [`MAX_FRAME_BYTES`] are re-exported from
/// `libredev_mesh_proto`, the shared terminal-over-mesh frame table that the
/// agent's acceptance path compiles against as well. Do not redefine them
/// here; wire bytes are pinned by tests in that crate.
pub use libredev_mesh_proto::{
    FRAME_CONTROL, FRAME_HELLO, FRAME_HELLO_ACK, FRAME_HELLO_NACK, FRAME_INIT, FRAME_INPUT,
    FRAME_OUTPUT, FRAME_RESIZE, MAX_FRAME_BYTES,
};

/// Default budget for the `HELLO/HELLO_ACK` handshake before the session is
/// refused. Mirrors `MeshAcceptorConfig::DEFAULT_HANDSHAKE_TIMEOUT`.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Channel depth for one dialed stream, matching the loopback dial queue.
const CHANNEL_QUEUE: usize = 256;
/// Bounded wait for the synthesized exit notice during teardown.
const EXIT_NOTICE_TIMEOUT: Duration = Duration::from_secs(1);

type Reader = ReadHalf<MeshStream>;
type Writer = WriteHalf<MeshStream>;

/// One minted dial grant: the compact JWT to present in the outer dial
/// request and `HELLO`, plus the instant it stops being acceptable (≤10s
/// after mint, spec 37).
#[derive(Debug, Clone)]
pub struct DialTicket {
    /// Compact ES256 JWS with the [`libredev_mesh_proto::dial::DialClaims`]
    /// claim set. Secret material: never log it.
    pub jwt: String,
    /// Authenticated end-user subject bound into the grant and dial request.
    pub subject: Uuid,
    /// Expiry the mint stamped into `exp`.
    pub expires_at: DateTime<Utc>,
}

/// Why a dial grant could not be minted. Carries the HTTP status the
/// terminal route should surface; a denial is produced *before* any JWT
/// exists, so no error text can contain grant material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialMintError(pub StatusCode, pub String);

impl std::fmt::Display for DialMintError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.1)
    }
}

impl std::error::Error for DialMintError {}

impl DialMintError {
    #[must_use]
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self(status, message.into())
    }

    /// The caller may not connect to this agent's workspace (403).
    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self(StatusCode::FORBIDDEN, message.into())
    }

    /// The agent is gone or not connected now; no live peer could verify a
    /// grant anyway (503, mirroring the terminal route's transport stance).
    #[must_use]
    pub fn agent_gone() -> Self {
        Self(
            StatusCode::SERVICE_UNAVAILABLE,
            "The requested agent is not connected.".to_owned(),
        )
    }

    /// Store or signing failure (500).
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "Terminal dial authorization is unavailable: {}",
                message.into()
            ),
        )
    }
}

impl From<DialMintError> for ApiError {
    fn from(error: DialMintError) -> Self {
        let base = match error.0 {
            StatusCode::FORBIDDEN => libredev_common::Error::forbidden(error.1),
            StatusCode::NOT_FOUND => libredev_common::Error::not_found().with_detail(error.1),
            StatusCode::SERVICE_UNAVAILABLE => libredev_common::Error::unavailable(error.1),
            _ => libredev_common::Error::internal("Terminal dial authorization is unavailable.")
                .with_detail(error.1),
        };
        ApiError::from(base)
    }
}

/// Resolves the one-time dial grant for one agent immediately before the
/// dial. Implementations mint through the `terminal_auth` module: RBAC and
/// agent liveness are decided there, *before* any JWT is signed. The ticket
/// is secret material for the handshake only: implementations and callers
/// must never write it to logs, traces, or error messages.
#[async_trait]
pub trait DialGrantSource: Send + Sync + 'static {
    /// Mint a fresh single-use grant for `agent_id`.
    ///
    /// # Errors
    ///
    /// [`DialMintError`] when no grant may be minted (denied, agent gone,
    /// or store failure). Never returns a JWT on error.
    async fn grant_for(&self, agent_id: Uuid) -> Result<DialTicket, DialMintError>;

    /// Mint for an authenticated end user. `token_scope` carries the
    /// caller's bearer-token resource allow-list (when any) so the mint
    /// enforces the same ceiling the route-level authorization applied.
    /// Production implementations must override this to evaluate workspace
    /// RBAC. The default denies rather than silently falling back to a
    /// user-less grant.
    async fn grant_for_user(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _agent_id: Uuid,
    ) -> Result<DialTicket, DialMintError> {
        Err(DialMintError::forbidden(
            "Terminal grant source does not support user-scoped workspace authorization.",
        ))
    }
}

/// Object-safe seam onto the mesh dial substrate.
///
/// Production uses [`Dialer`] (through [`MeshPtyDial::from_dialer`]); tests
/// inject in-process [`MeshStream`] pairs. Implementations must keep the
/// [`DialError`] kind distinction honest (unavailable versus refused versus
/// timeout) because the adapter names the kind in the public
/// [`PtyDialError`] text.
#[async_trait]
pub trait TerminalDialBackend: Send + Sync + 'static {
    /// Open the terminal service stream to `agent_id`.
    ///
    /// # Errors
    ///
    /// Propagates the mesh dial failure unchanged for the adapter to map.
    async fn dial_terminal(&self, agent_id: Uuid) -> Result<MeshStream, DialError>;

    /// Open a terminal stream and present `grant` in the outer dial request
    /// so the agent can authorize it before accepting the stream. Backends
    /// that cannot carry the credential must fail closed rather than silently
    /// dropping it and falling back to an unauthenticated dial.
    async fn dial_terminal_with_grant(
        &self,
        _agent_id: Uuid,
        _subject: Uuid,
        _grant: &str,
    ) -> Result<MeshStream, DialError> {
        Err(DialError::refused(
            DialRejectCode::NotPermitted,
            "terminal backend does not support grant-authenticated dials",
        ))
    }
}

#[async_trait]
impl TerminalDialBackend for Dialer {
    async fn dial_terminal(&self, agent_id: Uuid) -> Result<MeshStream, DialError> {
        self.dial(agent_id, TERMINAL_SERVICE).await
    }

    async fn dial_terminal_with_grant(
        &self,
        agent_id: Uuid,
        subject: Uuid,
        grant: &str,
    ) -> Result<MeshStream, DialError> {
        Dialer::dial_terminal_with_grant(self, agent_id, subject, grant).await
    }
}

/// Terminal dial over the mesh: opens the stream, presents a freshly minted
/// one-time grant in `HELLO`, waits for the agent's `HELLO_ACK`, then relays
/// frames until either side ends the session.
pub struct MeshPtyDial {
    backend: Arc<dyn TerminalDialBackend>,
    grants: Arc<dyn DialGrantSource>,
    handshake_timeout: Duration,
}

impl std::fmt::Debug for MeshPtyDial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshPtyDial")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish_non_exhaustive()
    }
}

impl MeshPtyDial {
    /// Assemble from an injected backend and grant source. Keeping both as
    /// seams is what lets the lane tests drive a full handshake in-process.
    #[must_use]
    pub fn new(backend: Arc<dyn TerminalDialBackend>, grants: Arc<dyn DialGrantSource>) -> Self {
        Self {
            backend,
            grants,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Production constructor over a real mesh [`Dialer`].
    #[must_use]
    pub fn from_dialer(dialer: Dialer, grants: Arc<dyn DialGrantSource>) -> Self {
        Self::new(Arc::new(dialer), grants)
    }

    /// Override the HELLO handshake budget.
    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    async fn dial_with_ticket(
        &self,
        agent_id: Uuid,
        ticket: DialTicket,
    ) -> Result<PtyConnection, PtyDialError> {
        let stream = self
            .backend
            .dial_terminal_with_grant(agent_id, ticket.subject, &ticket.jwt)
            .await
            .map_err(|error| dial_failure(&error))?;
        let presented = ticket.jwt.clone();
        let hello = encode_frame(
            FRAME_HELLO,
            &serde_json::to_vec(&HelloDial {
                agent_id,
                subject: ticket.subject,
                jwt: ticket.jwt,
            })
            .map_err(|error| {
                PtyDialError::new(format!("terminal mesh hello could not be encoded: {error}"))
            })?,
        )?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let reply = tokio::time::timeout(self.handshake_timeout, async {
            write_bytes(&mut writer, &hello).await?;
            read_frame(&mut reader).await
        })
        .await
        .map_err(|_| PtyDialError::new("terminal mesh dial timed out during the agent hello"))?
        .map_err(|error| io_failure(&error))?;
        match reply {
            Some((FRAME_HELLO_ACK, payload)) => {
                let ack = serde_json::from_slice::<Ack>(&payload)
                    .map_err(|error| protocol_failure(format!("malformed hello ack: {error}")))?;
                if !ack.ok {
                    return Err(refusal("the agent hello ack was negative"));
                }
            }
            Some((FRAME_HELLO_NACK, payload)) => return Err(nack_failure(&payload, &presented)),
            Some((kind, _)) => {
                return Err(protocol_failure(format!(
                    "expected a hello ack, received frame type {kind}"
                )));
            }
            None => {
                return Err(PtyDialError::new(
                    "terminal mesh dial closed during the agent hello",
                ));
            }
        }
        let (commands, command_rx) = mpsc::channel(CHANNEL_QUEUE);
        let (event_tx, events) = mpsc::channel(CHANNEL_QUEUE);
        tokio::spawn(run_stream(reader, writer, command_rx, event_tx));
        Ok(PtyConnection { commands, events })
    }
}

#[async_trait]
impl PtyDial for MeshPtyDial {
    async fn dial(&self, agent_id: Uuid) -> Result<PtyConnection, PtyDialError> {
        let ticket =
            self.grants.grant_for(agent_id).await.map_err(|error| {
                PtyDialError::new(format!("terminal mesh dial denied: {error}"))
            })?;
        self.dial_with_ticket(agent_id, ticket).await
    }

    async fn dial_for_user(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<PtyConnection, PtyDialError> {
        let ticket = self
            .grants
            .grant_for_user(user, token_scope, agent_id)
            .await
            .map_err(|error| PtyDialError::new(format!("terminal mesh dial denied: {error}")))?;
        self.dial_with_ticket(agent_id, ticket).await
    }
}

/// Encode one wire frame for transmission: `type:u8 | length:u32be |
/// payload`, delegating to the shared codec in `libredev-mesh-proto` and
/// enforcing the shared payload cap.
///
/// # Errors
///
/// Returns an error when `payload` exceeds [`MAX_FRAME_BYTES`].
pub fn encode_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>, PtyDialError> {
    wire::encode_frame(kind, payload).map_err(|error| PtyDialError::new(error.to_string()))
}

/// Write a length-prefixed frame in one buffered pass, through the shared
/// codec.
async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
) -> Result<(), ()> {
    wire::write_frame(writer, kind, payload)
        .await
        .map_err(|_| ())
}

/// Write bytes and flush, so a frame is never left in a local buffer.
async fn write_bytes<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    bytes: &[u8],
) -> std::io::Result<()> {
    writer.write_all(bytes).await?;
    writer.flush().await
}

/// Read one frame through the shared codec. `Ok(None)` is a clean
/// end-of-stream at a frame boundary; a truncated header or payload, or an
/// oversized length, is an error, so a partial message is never mistaken for
/// a complete one. Framing failures map back onto I/O errors so they keep
/// flowing through the mesh's honest [`DialError::from_io`] classification.
async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    wire::read_frame(reader).await.map_err(std::io::Error::from)
}

/// Own both stream halves for one session: relay commands outward and peer
/// frames inward until either side ends the session, then release the
/// stream. The task exits when both pumps exit; the read pump signals the
/// write pump through `peer_done` so a closed stream can never leave a
/// writer parked on the command channel.
async fn run_stream(
    reader: Reader,
    writer: Writer,
    commands: mpsc::Receiver<PtyCommand>,
    events: mpsc::Sender<PtyEvent>,
) {
    let (peer_done_tx, peer_done_rx) = oneshot::channel();
    let reads = async move {
        pump_reads(reader, events).await;
        drop(peer_done_tx);
    };
    tokio::join!(reads, pump_writes(writer, commands, peer_done_rx));
}

/// Forward commands as wire frames until the control plane hangs up, a
/// write fails, or the peer side is already gone.
async fn pump_writes(
    mut writer: Writer,
    mut commands: mpsc::Receiver<PtyCommand>,
    mut peer_done: oneshot::Receiver<()>,
) {
    loop {
        let command = tokio::select! {
            command = commands.recv() => command,
            received = &mut peer_done => {
                let _ = received;
                break;
            }
        };
        let Some(command) = command else { break };
        if write_command(&mut writer, command).await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Forward peer frames as events until EOF, a read error, a protocol
/// violation, or an explicit exit. Once `Ready` was forwarded, any of those
/// ends (except the explicit exit) still notifies the control plane with
/// `PtyEvent::Exit` carrying no code, bounded so a wedged consumer cannot
/// pin the task.
async fn pump_reads(mut reader: Reader, events: mpsc::Sender<PtyEvent>) {
    let mut ready = false;
    loop {
        let stop = match read_frame(&mut reader).await {
            Ok(Some((FRAME_OUTPUT, payload))) => {
                events.send(PtyEvent::Output(payload)).await.is_err()
            }
            Ok(Some((FRAME_CONTROL, payload))) => {
                match serde_json::from_slice::<TerminalControl>(&payload) {
                    Ok(TerminalControl::Ready { session }) => {
                        ready = true;
                        events.send(PtyEvent::Ready { session }).await.is_err()
                    }
                    Ok(TerminalControl::Exit { code }) => {
                        // The peer already stated the outcome; forwarding it
                        // ends the session without a synthesized notice.
                        let _ = events.send(PtyEvent::Exit { code }).await;
                        return;
                    }
                    Ok(TerminalControl::Resize { .. }) | Err(_) => true,
                }
            }
            _ => true,
        };
        if stop {
            if ready {
                let _ = tokio::time::timeout(
                    EXIT_NOTICE_TIMEOUT,
                    events.send(PtyEvent::Exit { code: None }),
                )
                .await;
            }
            return;
        }
    }
}

/// Encode one command onto the wire. `Init` carries the
/// [`libredev_agent_api::TerminalInit`] JSON document the agent-side mesh
/// wire expects, translated from the length-prefixed [`PtyCommand::Init`]
/// bytes the control plane builds with `encode_terminal_init` (bytes that do
/// not decode as that document are forwarded verbatim); input is chunked to
/// the shared frame cap, mirroring the agent-side pump.
async fn write_command(writer: &mut Writer, command: PtyCommand) -> Result<(), ()> {
    match command {
        PtyCommand::Init(bytes) => {
            let payload = match decode_terminal_init(&bytes) {
                Ok(init) => serde_json::to_vec(&init).map_err(|_| ())?,
                Err(_) => bytes,
            };
            write_frame(writer, FRAME_INIT, &payload).await
        }
        PtyCommand::Input(bytes) => {
            for chunk in bytes.chunks(MAX_FRAME_BYTES) {
                write_frame(writer, FRAME_INPUT, chunk).await?;
            }
            Ok(())
        }
        PtyCommand::Resize { cols, rows } => {
            let payload =
                serde_json::to_vec(&TerminalControl::Resize { cols, rows }).map_err(|_| ())?;
            write_frame(writer, FRAME_RESIZE, &payload).await
        }
    }
}

#[derive(Deserialize)]
struct NackPayload {
    #[serde(default)]
    reason: String,
}

/// Map a mesh dial failure onto a `PtyDialError` that names the failure
/// kind, so a refusal never reads like the unconfigured default.
fn dial_failure(error: &DialError) -> PtyDialError {
    PtyDialError::new(format!(
        "terminal mesh dial {}: {error}",
        kind_phrase(error.kind())
    ))
}

/// Map a transport I/O failure through the mesh's honest I/O classification
/// so a reset reads as closed and a refused socket as refused.
fn io_failure(error: &std::io::Error) -> PtyDialError {
    dial_failure(&DialError::from_io(error))
}

const fn kind_phrase(kind: DialErrorKind) -> &'static str {
    match kind {
        DialErrorKind::Unavailable => "is unavailable",
        DialErrorKind::Refused => "was refused",
        DialErrorKind::Timeout => "timed out",
        DialErrorKind::Protocol => "hit a protocol error",
        DialErrorKind::Closed => "closed",
    }
}

fn protocol_failure(detail: impl Into<String>) -> PtyDialError {
    PtyDialError::new(format!(
        "terminal mesh dial protocol error: {}",
        detail.into()
    ))
}

fn refusal(reason: impl Into<String>) -> PtyDialError {
    PtyDialError::new(format!(
        "terminal mesh dial refused by agent: {}",
        reason.into()
    ))
}

/// Surface a `HELLO_NACK` refusal with a sanitized reason: echoes of the
/// just-presented grant are dropped (a refusal arriving within the grant's
/// ~10s life must not launder live credential material into logs), control
/// characters are stripped, and the text is length-bounded. A well-behaved
/// agent only names the verification reason (`bad-signature`, `expired`,
/// `replayed`, ...), never the grant.
fn nack_failure(payload: &[u8], grant: &str) -> PtyDialError {
    let reason = serde_json::from_slice::<NackPayload>(payload).map_or_else(
        |_| "refused without a decodable reason".to_owned(),
        |nack| sanitize_reason(&nack.reason, grant),
    );
    refusal(reason)
}

fn sanitize_reason(reason: &str, grant: &str) -> String {
    let replaced = if grant.is_empty() {
        reason.to_owned()
    } else {
        reason.replace(grant, "[redacted]")
    };
    let cleaned: String = replaced
        .chars()
        .filter(|character| !character.is_control())
        .take(256)
        .collect();
    if cleaned.is_empty() {
        return "refused without a reason".to_owned();
    }
    cleaned
}
