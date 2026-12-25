//! Dial client and server surface over mesh byte streams (spec 08).
//!
//! This module is the substrate consumed by `libredev-server` (the
//! `PtyDial` adapter) and `libredev-agent` (the terminal host listener).
//! Establishing a dial has three phases, each with honest failures:
//!
//! 1. Coordination ([`DialGateway`]): subscribe to the destination through
//!    the coordinator and wait for `READY_FOR_HANDSHAKE`, mirroring spec 08
//!    routing. Unknown or disconnected nodes fail as
//!    [`DialError::Unavailable`]; a policy refusal fails as
//!    [`DialError::Refused`]; nothing ever reports success without a
//!    destination acknowledgement.
//! 2. Stream connect ([`StreamConnector`]): open the raw byte stream to the
//!    peer (direct socket, relay session, or in-process duplex). The relay
//!    v1 `BYTE_STREAM` stream type is reserved (spec 08 answers
//!    `NOT_IMPLEMENTED` for it today), so the connector is the seam where a
//!    relay or direct transport attaches; the mesh crate stays transport
//!    agnostic.
//! 3. Dial request/response ([`DialRequest`], [`DialFrame`] codec): the
//!    source announces `{dial_id, source, destination, service}`; the
//!    destination ([`DialHost`]) validates routing, service support, and
//!    policy, then answers exactly one `Accept` or `Reject`. A `Reject`
//!    surfaces as [`DialError::Refused`] with a stable [`DialRejectCode`].
//!
//! Accepted dials hand out [`MeshStream`], a byte-stream session with
//! explicit graceful close (flush, half-close, wait for peer EOF) versus
//! abort. Errors distinguish unavailable (no route/peer), refused
//! (a participant said no), and timeout (a deadline elapsed); a failed
//! dial never yields a stream.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use crate::coordinator::{ConnectionHandle, Coordinator, FrameOutcome};
use crate::proto::libredev::mesh::v1 as pb;

/// Conventional service name for the server terminal host stream.
pub const TERMINAL_SERVICE: &str = "terminal.v1";
/// Service name for an authenticated stream to an agent's local Unix-socket
/// API. The agent maps this fixed service to that socket; no host or port is
/// accepted in the service name.
pub const AGENT_LOCAL_API_SERVICE: &str = "agent-local.v1";
/// Default end-to-end budget for one dial, coordination included.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Default budget for reading and authorizing one inbound dial request.
pub const DEFAULT_DIAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

const DIAL_FRAME_VERSION: u8 = 1;
const DIAL_FRAME_HEADER_LEN: usize = 6;
const MAX_DIAL_FRAME_BYTES: usize = 16 * 1024;
const MAX_SERVICE_LEN: usize = 128;
const MAX_DIAL_GRANT_LEN: usize = 4096;
const FRAME_REQUEST: u8 = 0x01;
const FRAME_ACCEPT: u8 = 0x02;
const FRAME_REJECT: u8 = 0x03;
const IN_PROCESS_BUFFER: usize = 64 * 1024;
const IN_PROCESS_ACCEPT_QUEUE: usize = 64;

/// Broad category of a [`DialError`], for consumers that map dial outcomes
/// onto their own error types (for example the server's `PtyDialError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DialErrorKind {
    /// No route or no live peer: unknown node, lost connection, closed
    /// coordination stream, or an unreachable transport.
    Unavailable,
    /// A participant or policy actively said no: tunnel refused, unknown
    /// service, authorization denial, or a connection-level refusal.
    Refused,
    /// A deadline elapsed before the peer answered.
    Timeout,
    /// The peer spoke the dial protocol incorrectly.
    Protocol,
    /// The stream closed before the operation completed.
    Closed,
}

/// Stable refusal reasons carried on the wire and in [`DialError::Refused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialRejectCode {
    /// The destination host does not serve this service.
    UnknownService,
    /// Policy denied the dial (misrouted, unauthorized, tunnel refused).
    NotPermitted,
    /// The destination is live but cannot take another session.
    Overloaded,
    /// The transport itself refused the connection (nothing listening).
    ConnectionRefused,
    /// The coordinator refused the tunnel for this pair.
    TunnelRefused,
    /// A protocol-level violation was treated as a refusal.
    Protocol,
    /// An internal failure on the accepting side.
    Internal,
    /// A code this build does not define, preserved verbatim.
    Other(u16),
}

impl DialRejectCode {
    /// Wire value for this reason.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::UnknownService => 0x01,
            Self::NotPermitted => 0x02,
            Self::Overloaded => 0x03,
            Self::ConnectionRefused => 0x04,
            Self::TunnelRefused => 0x05,
            Self::Protocol => 0x06,
            Self::Internal => 0x00FF,
            Self::Other(code) => code,
        }
    }

    /// Decode a wire value; unknown codes round-trip through [`Self::Other`].
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        match value {
            0x01 => Self::UnknownService,
            0x02 => Self::NotPermitted,
            0x03 => Self::Overloaded,
            0x04 => Self::ConnectionRefused,
            0x05 => Self::TunnelRefused,
            0x06 => Self::Protocol,
            0x00FF => Self::Internal,
            other => Self::Other(other),
        }
    }
}

impl std::fmt::Display for DialRejectCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::UnknownService => "unknown_service",
            Self::NotPermitted => "not_permitted",
            Self::Overloaded => "overloaded",
            Self::ConnectionRefused => "connection_refused",
            Self::TunnelRefused => "tunnel_refused",
            Self::Protocol => "protocol",
            Self::Internal => "internal",
            Self::Other(code) => return write!(f, "unknown_code({code:#06x})"),
        };
        f.write_str(name)
    }
}

/// Failure to establish or use a mesh dial. The variants are deliberately
/// split between unavailable, refused, and timeout so callers never see a
/// false success and can distinguish retryable from terminal failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DialError {
    /// The destination (or the coordination path to it) is not reachable.
    #[error("mesh unavailable: {message}")]
    Unavailable {
        /// Human-readable detail suitable for logs.
        message: String,
    },
    /// The destination or an intermediary rejected the dial.
    #[error("dial refused ({code}): {message}")]
    Refused {
        /// Stable refusal reason.
        code: DialRejectCode,
        /// Human-readable detail suitable for logs.
        message: String,
    },
    /// A dial deadline elapsed before the destination answered.
    #[error("dial timed out")]
    Timeout,
    /// The peer violated the dial protocol.
    #[error("dial protocol error: {message}")]
    Protocol {
        /// Human-readable detail suitable for logs.
        message: String,
    },
    /// The stream ended before the operation completed.
    #[error("dial stream closed")]
    Closed,
}

impl From<serde_json::Error> for DialError {
    fn from(error: serde_json::Error) -> Self {
        Self::Protocol {
            message: error.to_string(),
        }
    }
}

impl DialError {
    /// Construct an unavailable failure.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
        }
    }

    /// Construct a refused failure.
    #[must_use]
    pub fn refused(code: DialRejectCode, message: impl Into<String>) -> Self {
        Self::Refused {
            code,
            message: message.into(),
        }
    }

    /// Construct a protocol failure.
    #[must_use]
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol {
            message: message.into(),
        }
    }

    /// The category for consumer-side error mapping.
    #[must_use]
    pub fn kind(&self) -> DialErrorKind {
        match self {
            Self::Unavailable { .. } => DialErrorKind::Unavailable,
            Self::Refused { .. } => DialErrorKind::Refused,
            Self::Timeout => DialErrorKind::Timeout,
            Self::Protocol { .. } => DialErrorKind::Protocol,
            Self::Closed => DialErrorKind::Closed,
        }
    }

    /// Map a transport I/O failure onto an honest dial outcome. A refused
    /// socket is a refusal, a timed-out socket is a timeout, and a torn
    /// connection is a close; anything else is an unavailable transport.
    #[must_use]
    pub fn from_io(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotConnected => {
                Self::refused(DialRejectCode::ConnectionRefused, error.to_string())
            }
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::WriteZero => Self::Closed,
            _ => Self::unavailable(error.to_string()),
        }
    }
}

/// Object-safe poll surface for a duplex byte stream. Implemented
/// automatically for every `AsyncRead + AsyncWrite + Send + Unpin` type so
/// [`ByteStream`] can own a boxed transport without relying on
/// `dyn AsyncRead` implementations.
trait StreamDyn: Unpin {
    fn poll_read_dyn(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;
    fn poll_write_dyn(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>>;
    fn poll_flush_dyn(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_shutdown_dyn(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl<T> StreamDyn for T
where
    T: AsyncRead + AsyncWrite + Send + Unpin,
{
    fn poll_read_dyn(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, buf)
    }

    fn poll_write_dyn(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }

    fn poll_flush_dyn(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_dyn(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

/// A boxed duplex byte stream: one accepted or dialed mesh connection
/// before the dial handshake has been wrapped in a [`MeshStream`].
pub struct ByteStream {
    inner: Box<dyn StreamDyn + Send + Unpin>,
}

impl std::fmt::Debug for ByteStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByteStream").finish_non_exhaustive()
    }
}

impl ByteStream {
    /// Wrap any duplex transport (socket, relay stream, `tokio::io::duplex`).
    #[must_use]
    pub fn new<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(io: T) -> Self {
        Self {
            inner: Box::new(io),
        }
    }
}

impl AsyncRead for ByteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let inner = &mut *self.get_mut().inner;
        StreamDyn::poll_read_dyn(Pin::new(inner), cx, buf)
    }
}

impl AsyncWrite for ByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let inner = &mut *self.get_mut().inner;
        StreamDyn::poll_write_dyn(Pin::new(inner), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &mut *self.get_mut().inner;
        StreamDyn::poll_flush_dyn(Pin::new(inner), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner = &mut *self.get_mut().inner;
        StreamDyn::poll_shutdown_dyn(Pin::new(inner), cx)
    }
}

/// One dial request announced by the source over a freshly connected
/// byte stream.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialRequest {
    /// Source-chosen identifier echoed by the response for this stream.
    pub dial_id: u64,
    /// Source-chosen node identifier. [`DialHost`] does not independently
    /// authenticate this claim on a raw stream; authorizers must verify a
    /// service credential or a transport-provided identity instead.
    pub source: Uuid,
    /// Authenticated end-user subject on whose behalf the dial is made. It
    /// must match the signed grant subject; nil is rejected for granted dials.
    #[serde(default, skip_serializing_if = "Uuid::is_nil")]
    pub subject: Uuid,
    /// Node the stream must be terminating at.
    pub destination: Uuid,
    /// Service selector, for example [`TERMINAL_SERVICE`].
    pub service: String,
    /// Optional service credential presented for authorization before the
    /// host accepts the stream. Terminal dials carry their one-time dial
    /// grant here; services without a wired credential flow must deny.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
}

impl std::fmt::Debug for DialRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DialRequest")
            .field("dial_id", &self.dial_id)
            .field("source", &self.source)
            .field("subject", &self.subject)
            .field("destination", &self.destination)
            .field("service", &self.service)
            .field("grant", &self.grant.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct AcceptPayload {
    dial_id: u64,
}

#[derive(Serialize, Deserialize)]
struct RejectPayload {
    dial_id: u64,
    code: u16,
    message: String,
}

/// One frame of the dial handshake codec:
/// `version:u8(=1) | type:u8 | length:u32be | payload`.
/// Payloads are JSON for debuggability of a small message set.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DialFrame {
    Request(DialRequest),
    Accept {
        dial_id: u64,
    },
    Reject {
        dial_id: u64,
        code: DialRejectCode,
        message: String,
    },
}

fn encode_frame(frame: &DialFrame) -> Result<(u8, Vec<u8>), DialError> {
    match frame {
        DialFrame::Request(request) => Ok((FRAME_REQUEST, serde_json::to_vec(request)?)),
        DialFrame::Accept { dial_id } => Ok((
            FRAME_ACCEPT,
            serde_json::to_vec(&AcceptPayload { dial_id: *dial_id })?,
        )),
        DialFrame::Reject {
            dial_id,
            code,
            message,
        } => Ok((
            FRAME_REJECT,
            serde_json::to_vec(&RejectPayload {
                dial_id: *dial_id,
                code: code.as_u16(),
                message: message.clone(),
            })?,
        )),
    }
}

fn decode_frame(kind: u8, payload: &[u8]) -> Result<DialFrame, DialError> {
    match kind {
        FRAME_REQUEST => {
            let request: DialRequest = serde_json::from_slice(payload)
                .map_err(|e| DialError::protocol(format!("bad dial request: {e}")))?;
            if request.service.is_empty() || request.service.len() > MAX_SERVICE_LEN {
                return Err(DialError::protocol("dial service name is invalid"));
            }
            if request
                .grant
                .as_deref()
                .is_some_and(|grant| grant.is_empty() || grant.len() > MAX_DIAL_GRANT_LEN)
            {
                return Err(DialError::protocol("dial grant is invalid"));
            }
            if request.grant.is_some() && request.subject.is_nil() {
                return Err(DialError::protocol("dial grant subject is missing"));
            }
            Ok(DialFrame::Request(request))
        }
        FRAME_ACCEPT => {
            let accept: AcceptPayload = serde_json::from_slice(payload)
                .map_err(|e| DialError::protocol(format!("bad dial accept: {e}")))?;
            Ok(DialFrame::Accept {
                dial_id: accept.dial_id,
            })
        }
        FRAME_REJECT => {
            let reject: RejectPayload = serde_json::from_slice(payload)
                .map_err(|e| DialError::protocol(format!("bad dial reject: {e}")))?;
            Ok(DialFrame::Reject {
                dial_id: reject.dial_id,
                code: DialRejectCode::from_u16(reject.code),
                message: reject.message,
            })
        }
        other => Err(DialError::protocol(format!(
            "unknown dial frame type {other:#04x}"
        ))),
    }
}

async fn write_frame(stream: &mut ByteStream, frame: &DialFrame) -> Result<(), DialError> {
    let (kind, payload) = encode_frame(frame)?;
    if payload.len() > MAX_DIAL_FRAME_BYTES {
        return Err(DialError::protocol(format!(
            "dial frame length {} exceeds {MAX_DIAL_FRAME_BYTES}",
            payload.len()
        )));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| DialError::protocol("dial frame length does not fit u32"))?;
    let mut header = [0u8; DIAL_FRAME_HEADER_LEN];
    header[0] = DIAL_FRAME_VERSION;
    header[1] = kind;
    header[2..DIAL_FRAME_HEADER_LEN].copy_from_slice(&length.to_be_bytes());
    stream
        .write_all(&header)
        .await
        .map_err(|e| DialError::from_io(&e))?;
    stream
        .write_all(&payload)
        .await
        .map_err(|e| DialError::from_io(&e))?;
    stream.flush().await.map_err(|e| DialError::from_io(&e))
}

async fn read_frame(stream: &mut ByteStream) -> Result<DialFrame, DialError> {
    let mut header = [0u8; DIAL_FRAME_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| DialError::from_io(&e))?;
    if header[0] != DIAL_FRAME_VERSION {
        return Err(DialError::protocol(format!(
            "unsupported dial frame version {}",
            header[0]
        )));
    }
    let declared = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if declared > MAX_DIAL_FRAME_BYTES {
        return Err(DialError::protocol(format!(
            "dial frame length {declared} exceeds {MAX_DIAL_FRAME_BYTES}"
        )));
    }
    let mut payload = vec![0u8; declared];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| DialError::from_io(&e))?;
    decode_frame(header[1], &payload)
}

/// An established mesh byte stream for one dialed service.
///
/// Implements [`AsyncRead`]/[`AsyncWrite`] for the service protocol. Close
/// semantics are explicit: [`Self::graceful_close`] flushes, half-closes,
/// and waits for the peer to reach EOF, while [`Self::abort`] tears the
/// stream down immediately. Dropping without either aborts.
pub struct MeshStream {
    stream: ByteStream,
    local_node_id: Uuid,
    peer_node_id: Uuid,
    service: String,
    dial_id: u64,
}

impl std::fmt::Debug for MeshStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshStream")
            .field("local_node_id", &self.local_node_id)
            .field("peer_node_id", &self.peer_node_id)
            .field("service", &self.service)
            .field("dial_id", &self.dial_id)
            .finish_non_exhaustive()
    }
}

impl MeshStream {
    /// Wrap an established stream. Callers on the dialing side must only
    /// construct this after an `Accept`; hosts construct it after sending
    /// their own `Accept`.
    #[must_use]
    pub fn new(
        stream: ByteStream,
        local_node_id: Uuid,
        peer_node_id: Uuid,
        service: impl Into<String>,
        dial_id: u64,
    ) -> Self {
        Self {
            stream,
            local_node_id,
            peer_node_id,
            service: service.into(),
            dial_id,
        }
    }

    /// The local mesh node owning this stream.
    #[must_use]
    pub const fn local_node_id(&self) -> Uuid {
        self.local_node_id
    }

    /// The authenticated peer node on the far end.
    #[must_use]
    pub const fn peer_node_id(&self) -> Uuid {
        self.peer_node_id
    }

    /// Negotiated service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Dial identifier from the handshake.
    #[must_use]
    pub const fn dial_id(&self) -> u64 {
        self.dial_id
    }

    /// Flush pending bytes, half-close the write direction, and wait for
    /// the peer to signal EOF. Any bytes the peer sends after the local
    /// half-close are drained and discarded, so readers must finish with
    /// the stream before closing it. A peer that never reaches EOF within
    /// `timeout` yields [`DialError::Timeout`], never a silent success.
    pub async fn graceful_close(mut self, timeout: Duration) -> Result<(), DialError> {
        tokio::time::timeout(timeout, async move {
            self.stream
                .flush()
                .await
                .map_err(|e| DialError::from_io(&e))?;
            self.stream
                .shutdown()
                .await
                .map_err(|e| DialError::from_io(&e))?;
            let mut scratch = [0u8; 512];
            loop {
                match self.stream.read(&mut scratch).await {
                    Ok(0) => return Ok(()),
                    Ok(_) => {}
                    Err(error) => return Err(DialError::from_io(&error)),
                }
            }
        })
        .await
        .map_err(|_| DialError::Timeout)?
    }

    /// Tear the stream down immediately without notifying the peer.
    pub fn abort(self) {
        drop(self);
    }

    /// Consume the session and return the raw duplex transport.
    #[must_use]
    pub fn into_byte_stream(self) -> ByteStream {
        self.stream
    }
}

impl AsyncRead for MeshStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for MeshStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Opens the raw byte stream to a peer node after coordination has
/// confirmed the route. Implementations bind the transport's own
/// authentication (relay session, direct `WireGuard` path, in-process
/// pair); the dial layer trusts the returned stream to be bound to the
/// requested destination node.
///
/// Implementations must map failures honestly:
/// [`DialError::Unavailable`] for an unreachable peer,
/// [`DialError::Refused`] with [`DialRejectCode::ConnectionRefused`] when
/// the connection is refused, and [`DialError::Timeout`] for expired
/// deadlines.
#[async_trait]
pub trait StreamConnector: Send + Sync + 'static {
    /// Connect to `destination`, whose current coordinator state is `node`.
    async fn connect(&self, destination: Uuid, node: &pb::Node) -> Result<ByteStream, DialError>;
}

/// Accept side of the dial substrate: yields inbound duplex streams bound
/// to the local node. One accept source per local mesh node; the
/// [`DialHost`] performs the dial handshake on each stream.
#[async_trait]
pub trait StreamListener: Send + Sync + 'static {
    /// Next inbound stream, or [`DialError::Closed`] when the source is
    /// finished, which stops [`DialHost::serve`].
    async fn accept(&self) -> Result<ByteStream, DialError>;
}

/// Shared in-process endpoint registry used for tests and for embedding a
/// terminal host inside the same process (for example the server's own
/// agents in integration tests). It implements [`StreamConnector`] for the
/// dialing side and hands out [`InProcessListener`] values for hosts.
#[derive(Clone, Default)]
pub struct InProcessMesh {
    endpoints: Arc<std::sync::RwLock<HashMap<Uuid, mpsc::Sender<ByteStream>>>>,
}

impl InProcessMesh {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `node_id` as a dialable endpoint and return its accept
    /// side. The registration is removed when the listener is dropped.
    pub fn register(&self, node_id: Uuid) -> Result<InProcessListener, DialError> {
        let (tx, rx) = mpsc::channel(IN_PROCESS_ACCEPT_QUEUE);
        {
            let mut endpoints = match self.endpoints.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if endpoints.contains_key(&node_id) {
                return Err(DialError::protocol(format!(
                    "in-process endpoint {node_id} is already registered"
                )));
            }
            endpoints.insert(node_id, tx);
        }
        Ok(InProcessListener {
            mesh: self.clone(),
            node_id,
            incoming: Mutex::new(Some(rx)),
        })
    }

    fn unregister(&self, node_id: Uuid) {
        let mut endpoints = match self.endpoints.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        endpoints.remove(&node_id);
    }
}

#[async_trait]
impl StreamConnector for InProcessMesh {
    async fn connect(&self, destination: Uuid, _node: &pb::Node) -> Result<ByteStream, DialError> {
        let sender = {
            let endpoints = match self.endpoints.read() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            endpoints.get(&destination).cloned()
        }
        .ok_or_else(|| {
            DialError::unavailable(format!("no in-process endpoint for {destination}"))
        })?;
        let (client, host) = tokio::io::duplex(IN_PROCESS_BUFFER);
        match sender.try_send(ByteStream::new(host)) {
            Ok(()) => Ok(ByteStream::new(client)),
            Err(mpsc::error::TrySendError::Full(_)) => Err(DialError::refused(
                DialRejectCode::Overloaded,
                format!("in-process endpoint {destination} is not accepting"),
            )),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(DialError::unavailable(format!(
                "in-process endpoint {destination} is gone"
            ))),
        }
    }
}

/// Accept side of [`InProcessMesh`]. Unregisters the endpoint on drop.
pub struct InProcessListener {
    mesh: InProcessMesh,
    node_id: Uuid,
    incoming: Mutex<Option<mpsc::Receiver<ByteStream>>>,
}

impl Drop for InProcessListener {
    fn drop(&mut self) {
        self.mesh.unregister(self.node_id);
    }
}

#[async_trait]
impl StreamListener for InProcessListener {
    async fn accept(&self) -> Result<ByteStream, DialError> {
        let mut incoming = self.incoming.lock().await;
        let receiver = incoming.as_mut().ok_or(DialError::Closed)?;
        receiver.recv().await.ok_or(DialError::Closed)
    }
}

#[derive(Default)]
struct GatewayState {
    /// Destination nodes with dials waiting for `READY_FOR_HANDSHAKE`.
    waiters: HashMap<Uuid, Vec<oneshot::Sender<Result<pb::Node, DialError>>>>,
    /// Last node state observed per peer, used when a ready update carries
    /// no inline node payload.
    latest: HashMap<Uuid, pb::Node>,
    /// FIFO of subscriptions whose coordinator outcome (accept via ready
    /// update, or an `error` response) has not been attributed yet. The
    /// coordinator answers requests in arrival order, so the oldest entry
    /// owns the next `error`.
    subscribed: VecDeque<Uuid>,
}

/// Coordination half of dialing for one authenticated connection.
///
/// The gateway is the exclusive reader of its [`ConnectionHandle`]; any
/// non-dial responses (Init, relay maps, tokens) are forwarded to the
/// optional notices channel. Drive it with [`Self::run`] or [`Self::spawn`]
/// for as long as dials may occur.
///
/// Honesty rules (spec 08): an unknown node fails fast as unavailable; a
/// coordinator `error` (tunnel refused by policy) fails the attributed dial
/// as refused; a peer `DISCONNECTED` fails waiting dials as unavailable;
/// `LOST` keeps dials waiting so the dial deadline decides, matching the
/// "keep the old node, mark the path suspect" rule.
#[derive(Clone)]
pub struct DialGateway {
    local_node_id: Uuid,
    coordinator: Coordinator,
    handle: ConnectionHandle,
    state: Arc<Mutex<GatewayState>>,
    subscribe_lock: Arc<Mutex<()>>,
    notices: Arc<Mutex<Option<mpsc::UnboundedSender<pb::CoordResponse>>>>,
}

impl DialGateway {
    /// Create a gateway over an authenticated coordinate connection.
    pub fn new(coordinator: Coordinator, handle: ConnectionHandle) -> Result<Self, DialError> {
        let local_node_id = handle.node_id().ok_or_else(|| {
            DialError::unavailable("coordination connection must complete Hello before dialing")
        })?;
        Ok(Self {
            local_node_id,
            coordinator,
            handle,
            state: Arc::default(),
            subscribe_lock: Arc::default(),
            notices: Arc::default(),
        })
    }

    /// The authenticated local node identity.
    #[must_use]
    pub const fn local_node_id(&self) -> Uuid {
        self.local_node_id
    }

    /// Route coordination responses the gateway does not consume (Init,
    /// relay maps, relay and resume tokens) to `notices`. Only the first
    /// registration wins.
    pub async fn with_notices(&self, notices: mpsc::UnboundedSender<pb::CoordResponse>) {
        let mut slot = self.notices.lock().await;
        if slot.is_none() {
            *slot = Some(notices);
        }
    }

    /// Read the coordinate connection until it closes, dispatching peer
    /// updates to waiting dials. Returns the close cause.
    pub async fn run(&self) -> DialError {
        loop {
            match self.handle.recv().await {
                Ok(response) => self.deliver(response).await,
                Err(error) => {
                    let reason =
                        DialError::unavailable(format!("coordination connection closed: {error}"));
                    let waiters: Vec<_> = {
                        let mut state = self.state.lock().await;
                        std::mem::take(&mut state.waiters)
                    }
                    .into_values()
                    .flatten()
                    .collect();
                    for waiter in waiters {
                        let _ = waiter.send(Err(reason.clone()));
                    }
                    return reason;
                }
            }
        }
    }

    /// Spawn [`Self::run`] on the local runtime.
    #[must_use]
    pub fn spawn(self: Arc<Self>) -> tokio::task::JoinHandle<DialError> {
        tokio::spawn(async move { self.run().await })
    }

    /// Subscribe to `destination` and resolve once the coordinator reports
    /// it ready for handshake, carrying its current node state.
    pub async fn await_ready(&self, destination: Uuid) -> Result<pb::Node, DialError> {
        if destination == self.local_node_id {
            return Err(DialError::protocol("cannot dial the local node"));
        }
        if self.coordinator.node_snapshot(destination).await.is_none() {
            return Err(DialError::unavailable(format!(
                "mesh node {destination} is not registered"
            )));
        }
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .await
            .waiters
            .entry(destination)
            .or_default()
            .push(tx);
        let subscribed = {
            // Serialize subscriptions so `error` responses attribute to
            // the oldest unacknowledged subscription (FIFO in `subscribed`).
            let _serial = self.subscribe_lock.lock().await;
            self.state.lock().await.subscribed.push_back(destination);
            let request = pb::CoordRequest {
                msg: Some(pb::coord_request::Msg::Subscribe(pb::Subscribe {
                    node_id: destination.to_string(),
                })),
            };
            match self.handle.send_request(&request).await {
                Ok(FrameOutcome::Accepted) => Ok(()),
                Ok(FrameOutcome::ReauthRequired) => Err(DialError::unavailable(
                    "coordination re-authentication required",
                )),
                Ok(FrameOutcome::Closed(reason)) => Err(DialError::unavailable(format!(
                    "coordination connection closed: {reason}"
                ))),
                Err(error) => Err(DialError::unavailable(error.to_string())),
            }
        };
        if let Err(error) = subscribed {
            self.forget(destination).await;
            return Err(error);
        }
        rx.await.map_err(|_| {
            DialError::unavailable("dial wait cancelled before the destination answered")
        })?
    }

    /// Drop the subscription to `destination`. Best effort; already
    /// established streams are unaffected.
    pub async fn unsubscribe(&self, destination: Uuid) {
        let request = pb::CoordRequest {
            msg: Some(pb::coord_request::Msg::Unsubscribe(pb::Subscribe {
                node_id: destination.to_string(),
            })),
        };
        let _ = self.handle.send_request(&request).await;
        self.forget(destination).await;
    }

    async fn forget(&self, destination: Uuid) {
        let mut state = self.state.lock().await;
        if let Some(waiters) = state.waiters.get_mut(&destination) {
            waiters.retain(|waiter| !waiter.is_closed());
            if waiters.is_empty() {
                state.waiters.remove(&destination);
            }
        }
        if let Some(index) = state.subscribed.iter().position(|id| *id == destination) {
            state.subscribed.remove(index);
        }
    }

    async fn wake(&self, node_id: Uuid, result: Result<pb::Node, DialError>) {
        let waiters = {
            let mut state = self.state.lock().await;
            if let Some(index) = state.subscribed.iter().position(|id| *id == node_id) {
                state.subscribed.remove(index);
            }
            state.waiters.remove(&node_id).unwrap_or_default()
        };
        for waiter in waiters {
            let _ = waiter.send(result.clone());
        }
    }

    async fn deliver(&self, response: pb::CoordResponse) {
        match response.msg {
            Some(pb::coord_response::Msg::PeerUpdate(update)) => {
                let Ok(node_id) = Uuid::parse_str(&update.node_id) else {
                    return;
                };
                match update.kind {
                    kind if kind == pb::peer_update::Kind::Disconnected as i32 => {
                        let reason = if update.reason.is_empty() {
                            "peer disconnected".to_string()
                        } else {
                            update.reason.clone()
                        };
                        self.wake(node_id, Err(DialError::unavailable(reason)))
                            .await;
                    }
                    kind if kind == pb::peer_update::Kind::Lost as i32 => {
                        // Spec 08: LOST keeps the old node and the path
                        // suspect. Waiting dials keep retrying; the dial
                        // deadline is what eventually fails them.
                    }
                    kind if kind == pb::peer_update::Kind::ReadyForHandshake as i32 => {
                        let fallback = self.state.lock().await.latest.get(&node_id).cloned();
                        let node = match update.node.or(fallback) {
                            Some(node) => Some(node),
                            None => self.coordinator.node_snapshot(node_id).await,
                        };
                        match node {
                            Some(node) => self.wake(node_id, Ok(node)).await,
                            None => {
                                self.wake(
                                    node_id,
                                    Err(DialError::protocol(
                                        "ready_for_handshake carried no node state",
                                    )),
                                )
                                .await;
                            }
                        }
                    }
                    // UPSERT and any future kind with node state update the
                    // cache; an UPSERT without a node means the peer is gone.
                    _ => {
                        if let Some(node) = update.node {
                            self.state.lock().await.latest.insert(node_id, node);
                        } else {
                            self.wake(node_id, Err(DialError::unavailable("peer was removed")))
                                .await;
                        }
                    }
                }
            }
            Some(pb::coord_response::Msg::Error(message)) => {
                let attributed = self.state.lock().await.subscribed.pop_front();
                match attributed {
                    Some(node_id) => {
                        self.wake(
                            node_id,
                            Err(DialError::refused(DialRejectCode::TunnelRefused, message)),
                        )
                        .await;
                    }
                    None => {
                        tracing::debug!(message, "ignoring unattributed coordination error");
                    }
                }
            }
            other => {
                if let Some(msg) = other {
                    let sender = self.notices.lock().await.as_ref().cloned();
                    if let Some(sender) = sender {
                        let _ = sender.send(pb::CoordResponse { msg: Some(msg) });
                    }
                }
            }
        }
    }
}

/// Dials agents and other mesh destinations for one local mesh node.
///
/// Cheap to clone shares nothing beyond the gateway and connector; each
/// dial is independent and bounded by the configured timeout covering
/// coordination wait, transport connect, and the dial response together.
#[derive(Clone)]
pub struct Dialer {
    gateway: DialGateway,
    connector: Arc<dyn StreamConnector>,
    timeout: Duration,
    next_dial_id: Arc<AtomicU64>,
}

impl Dialer {
    /// Build a dialer over a running gateway and a byte-stream transport.
    #[must_use]
    pub fn new(gateway: DialGateway, connector: Arc<dyn StreamConnector>) -> Self {
        Self {
            gateway,
            connector,
            timeout: DEFAULT_DIAL_TIMEOUT,
            next_dial_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Override the end-to-end dial budget.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The local node identity used as the dial source.
    #[must_use]
    pub fn local_node_id(&self) -> Uuid {
        self.gateway.local_node_id()
    }

    /// Dial `service` on `destination` and return the accepted stream.
    ///
    /// Errors are honest: an unregistered or disconnected destination is
    /// `Unavailable`, a policy or service denial is `Refused`, a peer that
    /// never answers yields `Timeout`. Success always means the
    /// destination itself accepted this exact dial.
    pub async fn dial(
        &self,
        destination: Uuid,
        service: impl Into<String>,
    ) -> Result<MeshStream, DialError> {
        self.dial_inner(destination, service.into(), Uuid::nil(), None)
            .await
    }

    /// Dial with a service credential that the destination must verify
    /// before accepting the stream. The credential is never logged.
    pub async fn dial_with_grant(
        &self,
        destination: Uuid,
        service: impl Into<String>,
        subject: Uuid,
        grant: impl Into<String>,
    ) -> Result<MeshStream, DialError> {
        self.dial_inner(destination, service.into(), subject, Some(grant.into()))
            .await
    }

    /// Dial the conventional terminal host service on `agent_id`.
    ///
    /// This unauthenticated form is useful only to hosts that explicitly
    /// install another authorizer. Production terminal hosts should use
    /// [`Self::dial_terminal_with_grant`].
    pub async fn dial_terminal(&self, agent_id: Uuid) -> Result<MeshStream, DialError> {
        self.dial(agent_id, TERMINAL_SERVICE).await
    }

    /// Dial the terminal service with its one-time authorization grant.
    pub async fn dial_terminal_with_grant(
        &self,
        agent_id: Uuid,
        subject: Uuid,
        grant: impl Into<String>,
    ) -> Result<MeshStream, DialError> {
        self.dial_with_grant(agent_id, TERMINAL_SERVICE, subject, grant)
            .await
    }

    async fn dial_inner(
        &self,
        destination: Uuid,
        service: String,
        subject: Uuid,
        grant: Option<String>,
    ) -> Result<MeshStream, DialError> {
        if service.is_empty() || service.len() > MAX_SERVICE_LEN {
            return Err(DialError::protocol("dial service name is invalid"));
        }
        if grant
            .as_deref()
            .is_some_and(|grant| grant.is_empty() || grant.len() > MAX_DIAL_GRANT_LEN)
        {
            return Err(DialError::protocol("dial grant is invalid"));
        }
        if grant.is_some() && subject.is_nil() {
            return Err(DialError::protocol("dial grant subject is missing"));
        }
        tokio::time::timeout(
            self.timeout,
            self.dial_connected(destination, service, subject, grant),
        )
        .await
        .unwrap_or(Err(DialError::Timeout))
    }

    async fn dial_connected(
        &self,
        destination: Uuid,
        service: String,
        subject: Uuid,
        grant: Option<String>,
    ) -> Result<MeshStream, DialError> {
        let node = self.gateway.await_ready(destination).await?;
        let mut stream = self.connector.connect(destination, &node).await?;
        let dial_id = self.next_dial_id.fetch_add(1, Ordering::Relaxed);
        let request = DialRequest {
            dial_id,
            source: self.local_node_id(),
            subject,
            destination,
            service: service.clone(),
            grant,
        };
        write_frame(&mut stream, &DialFrame::Request(request)).await?;
        match read_frame(&mut stream).await {
            Ok(DialFrame::Accept { dial_id: echo }) if echo == dial_id => Ok(MeshStream::new(
                stream,
                self.local_node_id(),
                destination,
                service,
                dial_id,
            )),
            Ok(DialFrame::Accept { dial_id: echo }) => Err(DialError::protocol(format!(
                "dial accept echoed {echo}, expected {dial_id}"
            ))),
            Ok(DialFrame::Reject {
                dial_id: echo,
                code,
                message,
            }) => {
                if echo != dial_id {
                    return Err(DialError::protocol(format!(
                        "dial reject echoed {echo}, expected {dial_id}"
                    )));
                }
                Err(DialError::refused(code, message))
            }
            Ok(DialFrame::Request(_)) => Err(DialError::protocol(
                "peer sent a dial request while answering one",
            )),
            Err(error) => Err(error),
        }
    }
}

/// Policy hook consulted by [`DialHost`] before accepting a dial. Denials
/// should use [`DialError::Refused`] so the wire code stays meaningful. The
/// request's `source` UUID is only a claim on raw transports; production
/// authorization must verify the service grant or an authenticated transport
/// identity rather than trusting that UUID alone.
#[async_trait]
pub trait DialAuthorizer: Send + Sync + 'static {
    /// Legacy node/service authorization hook. The default denies; new
    /// production authorizers should override [`Self::authorize_request`] so
    /// they can verify the presented service credential.
    async fn authorize(
        &self,
        _service: &str,
        _source: Uuid,
        _destination: Uuid,
    ) -> Result<(), DialError> {
        Err(DialError::refused(
            DialRejectCode::NotPermitted,
            "dial authorization is not configured",
        ))
    }

    /// Authorize the complete request, including its optional grant. The
    /// default preserves the legacy hook for explicit test/topology policies.
    async fn authorize_request(&self, request: &DialRequest) -> Result<(), DialError> {
        self.authorize(&request.service, request.source, request.destination)
            .await
    }
}

/// Fail-closed authorizer used by [`DialHost::new`].
#[derive(Debug, Default)]
pub struct DenyAllDials;

#[async_trait]
impl DialAuthorizer for DenyAllDials {}

/// Explicit opt-in for tests and trusted embedded topologies. Never use this
/// as the production agent authorizer: it admits every handled service.
pub struct AllowAllDials;

#[async_trait]
impl DialAuthorizer for AllowAllDials {
    async fn authorize(
        &self,
        _service: &str,
        _source: Uuid,
        _destination: Uuid,
    ) -> Result<(), DialError> {
        Ok(())
    }
}

/// One accepted inbound dial handed to a [`DialHandler`].
pub struct IncomingDial {
    /// Dial identifier chosen by the source.
    pub dial_id: u64,
    /// Source identifier claimed by the dial request. This is not a
    /// substitute for the credential/transport identity checked by the
    /// authorizer before acceptance.
    pub source_node_id: Uuid,
    /// Requested service, guaranteed handled and authorized.
    pub service: String,
    /// The live session. The handler owns its lifetime and close style.
    pub stream: MeshStream,
}

/// Service side of the dial substrate: declares supported services and
/// runs each accepted session.
#[async_trait]
pub trait DialHandler: Send + Sync + 'static {
    /// Whether this host serves `service` at all. Unknown services are
    /// rejected with [`DialRejectCode::UnknownService`] before authorization.
    fn handles(&self, service: &str) -> bool;

    /// Run one accepted session. Returning ends the session; the stream is
    /// aborted unless the handler closed it first.
    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError>;
}

/// Connection tasks belonging to one dial accept loop. The accept task and
/// its owner share this set so the owner can abort and join every handshake
/// and accepted session after the accept task has stopped.
type ConnectionTasks = Arc<Mutex<JoinSet<()>>>;

/// Owns a running dial accept loop and all of its per-connection tasks.
///
/// Unlike dropping a raw [`JoinHandle`], dropping this handle never leaves a
/// detached accept loop: it aborts the accept task immediately and, on the
/// current runtime, schedules the same join-and-drain used by
/// [`Self::shutdown`]. That drop path covers task cancellation and panic
/// unwinding. Explicit shutdown is preferred because it is an awaitable
/// teardown barrier.
pub struct DialServerHandle {
    task: Option<JoinHandle<Result<(), DialError>>>,
    connections: ConnectionTasks,
    accept_abort_requested: bool,
    connections_drained: bool,
}

impl DialServerHandle {
    /// Abort and await the accept task, then abort and await every inbound
    /// handshake and accepted session. No new connection can be registered
    /// after the accept task has been joined. Successful shutdown leaves the
    /// handle inert. If the caller is cancelled during either await, `Drop`
    /// resumes only the unfinished step and never polls a joined accept handle
    /// or requests accept-task abortion a second time.
    pub async fn shutdown(&mut self) {
        if self.connections_drained {
            return;
        }
        if let Some(task) = self.task.as_mut() {
            if !self.accept_abort_requested {
                task.abort();
                self.accept_abort_requested = true;
            }
            join_accept_task(task).await;
            // Do not leave a completed JoinHandle to be polled again if the
            // connection drain below is cancelled.
            self.task = None;
        }
        abort_connections(&self.connections).await;
        self.connections_drained = true;
    }
}

impl Drop for DialServerHandle {
    fn drop(&mut self) {
        let task = self.task.take();
        if task.is_none() && self.connections_drained {
            return;
        }
        let connections = Arc::clone(&self.connections);
        // Mark the accept task cancelled before scheduling any asynchronous
        // cleanup, including when its owner is itself being aborted. The flag
        // also covers cancellation part-way through an explicit shutdown.
        if let Some(task) = &task
            && !self.accept_abort_requested
        {
            task.abort();
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            // Dropping this JoinHandle detaches only the cleanup waiter; the
            // waiter owns and joins any unfinished accept/connection steps.
            let _cleanup = runtime.spawn(async move {
                if let Some(mut task) = task {
                    join_accept_task(&mut task).await;
                }
                abort_connections(&connections).await;
            });
        } else if let Ok(mut tasks) = connections.try_lock() {
            // There is no runtime on which to await joins during drop. Abort
            // synchronously; dropping the final set reference also aborts any
            // tasks if the accept task still holds the lock.
            tasks.abort_all();
        }
    }
}

/// Join an accept task whose cancellation has already been requested. Its
/// mutex guard is released before the caller locks the set for draining, and
/// no concurrent producer can add another task after this join completes.
async fn join_accept_task(task: &mut JoinHandle<Result<(), DialError>>) {
    match task.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::debug!(%error, "dial accept loop ended with an error");
        }
        Err(error) if error.is_cancelled() => {}
        Err(error) => {
            tracing::debug!(%error, "dial accept loop panicked");
        }
    }
}

/// Abort and join all connection tasks. Call only after the accept task has
/// stopped; connection tasks never lock this set, so draining cannot deadlock
/// behind a handler or transport operation.
async fn abort_connections(connections: &ConnectionTasks) {
    let mut tasks = connections.lock().await;
    tasks.abort_all();
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined
            && !error.is_cancelled()
        {
            tracing::debug!(%error, "dial connection task failed during teardown");
        }
    }
}

/// Accepts dial requests on inbound mesh streams for one local node.
#[derive(Clone)]
pub struct DialHost {
    node_id: Uuid,
    authorizer: Arc<dyn DialAuthorizer>,
    handler: Arc<dyn DialHandler>,
    request_timeout: Duration,
}

impl DialHost {
    /// Build a host for `node_id` served by `handler`. Authorization denies
    /// every dial until an explicit policy is installed with
    /// [`Self::with_authorizer`].
    #[must_use]
    pub fn new(node_id: Uuid, handler: Arc<dyn DialHandler>) -> Self {
        Self {
            node_id,
            authorizer: Arc::new(DenyAllDials),
            handler,
            request_timeout: DEFAULT_DIAL_REQUEST_TIMEOUT,
        }
    }

    /// Install an explicit authorization policy. The default denies every
    /// dial; production hosts must verify a service-specific credential.
    #[must_use]
    pub fn with_authorizer(mut self, authorizer: Arc<dyn DialAuthorizer>) -> Self {
        self.authorizer = authorizer;
        self
    }

    /// Override the budget for reading and authorizing one inbound dial request.
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// The node this host answers for.
    #[must_use]
    pub const fn node_id(&self) -> Uuid {
        self.node_id
    }

    /// Accept streams until the listener closes ([`DialError::Closed`]
    /// ends the loop successfully). Each stream is processed on its own
    /// owned task after the request frame has been read under
    /// `request_timeout`. Listener exit aborts and joins those tasks.
    pub async fn serve(
        self: Arc<Self>,
        listener: Arc<dyn StreamListener>,
    ) -> Result<(), DialError> {
        let connections: ConnectionTasks = Arc::new(Mutex::new(JoinSet::new()));
        let result = self
            .serve_inner(listener, Arc::clone(&connections))
            .await;
        abort_connections(&connections).await;
        result
    }

    /// Spawn an accept loop whose connection tasks can be explicitly joined.
    /// The returned handle must be retained for the whole serving epoch.
    #[must_use]
    pub fn spawn_managed(
        self: Arc<Self>,
        listener: Arc<dyn StreamListener>,
    ) -> DialServerHandle {
        let connections: ConnectionTasks = Arc::new(Mutex::new(JoinSet::new()));
        let task_connections = Arc::clone(&connections);
        let task = tokio::spawn(async move {
            let result = self
                .serve_inner(listener, Arc::clone(&task_connections))
                .await;
            // Natural listener closure/error is also a final server path.
            // Explicit handle shutdown remains responsible for cancellation
            // and panic paths, where this post-await cleanup cannot run.
            abort_connections(&task_connections).await;
            result
        });
        DialServerHandle {
            task: Some(task),
            connections,
            accept_abort_requested: false,
            connections_drained: false,
        }
    }

    /// Spawn [`Self::serve`] on the local runtime.
    ///
    /// This raw-handle API remains for existing embedders. Epoch owners that
    /// must prove accepted sessions are gone should use [`Self::spawn_managed`]
    /// and await [`DialServerHandle::shutdown`] instead of detaching a handle.
    #[must_use]
    pub fn spawn(
        self: Arc<Self>,
        listener: Arc<dyn StreamListener>,
    ) -> JoinHandle<Result<(), DialError>> {
        tokio::spawn(async move { self.serve(listener).await })
    }

    async fn serve_inner(
        self: Arc<Self>,
        listener: Arc<dyn StreamListener>,
        connections: ConnectionTasks,
    ) -> Result<(), DialError> {
        loop {
            // Holding the set lock across accept makes registration and
            // reaping serial. Teardown first aborts and joins this task, which
            // releases the guard before it locks the set for draining.
            let mut tasks = connections.lock().await;
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok(stream) => {
                            let host = Arc::clone(&self);
                            tasks.spawn(async move { host.handle_stream(stream).await });
                        }
                        Err(DialError::Closed) => return Ok(()),
                        Err(error) => return Err(error),
                    }
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = joined
                        && !error.is_cancelled()
                    {
                        tracing::debug!(%error, "dial connection task failed");
                    }
                }
            }
        }
    }

    async fn handle_stream(self: Arc<Self>, mut stream: ByteStream) {
        let request =
            match tokio::time::timeout(self.request_timeout, read_frame(&mut stream)).await {
                Ok(Ok(DialFrame::Request(request))) => request,
                Ok(Ok(other)) => {
                    tracing::debug!(?other, "expected a dial request, dropping stream");
                    return;
                }
                Ok(Err(error)) => {
                    tracing::debug!(%error, "inbound dial handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!("inbound dial request timed out before it was readable");
                    return;
                }
            };
        if request.destination != self.node_id {
            self.reject(
                &mut stream,
                request.dial_id,
                DialRejectCode::NotPermitted,
                format!("dial is not addressed to node {}", self.node_id),
            )
            .await;
            return;
        }
        if !self.handler.handles(&request.service) {
            self.reject(
                &mut stream,
                request.dial_id,
                DialRejectCode::UnknownService,
                format!("service {} is not served here", request.service),
            )
            .await;
            return;
        }
        let authorization = tokio::time::timeout(
            self.request_timeout,
            self.authorizer.authorize_request(&request),
        )
        .await;
        if let Err(error) = match authorization {
            Ok(result) => result,
            Err(_) => Err(DialError::Timeout),
        } {
            let code = match &error {
                DialError::Refused { code, .. } => *code,
                DialError::Timeout | DialError::Closed | DialError::Unavailable { .. } => {
                    DialRejectCode::Internal
                }
                DialError::Protocol { .. } => DialRejectCode::Protocol,
            };
            self.reject(&mut stream, request.dial_id, code, error.to_string())
                .await;
            return;
        }
        if let Err(error) = write_frame(
            &mut stream,
            &DialFrame::Accept {
                dial_id: request.dial_id,
            },
        )
        .await
        {
            tracing::debug!(%error, "dial accept could not be written");
            return;
        }
        let mesh = MeshStream::new(
            stream,
            self.node_id,
            request.source,
            request.service.clone(),
            request.dial_id,
        );
        let dial = IncomingDial {
            dial_id: request.dial_id,
            source_node_id: request.source,
            service: request.service,
            stream: mesh,
        };
        if let Err(error) = self.handler.handle(dial).await {
            tracing::debug!(%error, "dial handler finished with an error");
        }
    }

    async fn reject(
        &self,
        stream: &mut ByteStream,
        dial_id: u64,
        code: DialRejectCode,
        message: String,
    ) {
        tracing::debug!(%code, %message, "rejecting dial");
        let _ = write_frame(
            stream,
            &DialFrame::Reject {
                dial_id,
                code,
                message,
            },
        )
        .await;
    }
}
