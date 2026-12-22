#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]
#![allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
#![allow(clippy::cast_possible_wrap, clippy::cast_precision_loss)]
#![allow(clippy::too_many_lines, clippy::too_many_arguments)]
#![allow(clippy::redundant_closure_for_method_calls, clippy::double_must_use)]
#![allow(clippy::must_use_candidate, clippy::unused_self, clippy::map_unwrap_or)]

//! Relay server forwarding mesh traffic over WebSocket connections.
//!
//! The crate provides the spec-08 frame codec, hardened token admission using
//! `libredev-mesh` claims, yamux control streams, bounded session forwarding,
//! dial coordination (`NOTE{ROUTE_READY}` on attach, `NOTE{SESSION_CLOSED}`
//! on graceful detach), embedded routes, an in-process connection, and
//! standalone serving with honest readiness: a relay without attached routes
//! reports `degraded`, never `OK`.
//!
//! [`edge`] assembles the standalone edge daemon: the relay listener, an
//! optional coordination bridge on a shared in-process coordinator, and the
//! ops listener with graceful drain (specs 08/17, binary `librerelay`).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::Extension;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::io::{AsyncRead, AsyncWrite};
use futures_util::{Sink, Stream, StreamExt};
use serde::Serialize;
use thiserror::Error;
use tokio::io::DuplexStream;
use tokio_util::compat::TokioAsyncReadCompatExt;
use uuid::Uuid;

pub mod edge;
pub mod frame;
mod metrics;
mod session;
pub mod stun;
mod transport;

pub use frame::{
    ErrorCode, ErrorMessage, Frame, FrameError, FrameType, Hello, HelloAck, HelloErr,
    MAX_FRAME_LEN, MAX_PACKET_LEN, NOTE_ROUTE_READY, NOTE_SESSION_CLOSED, Note, PROTO_VERSION,
    SUBPROTOCOL, WS_PATH, decode_error, decode_hello, decode_hello_ack, decode_nonce, decode_note,
    decode_recv, decode_send, encode_error, encode_hello, encode_hello_ack, encode_nonce,
    encode_note, encode_recv, encode_send,
};
pub use libredev_mesh::{RelayTokenClaims as TokenClaims, RelayTokenTrust as TokenTrust};
pub use metrics::Metrics;
pub use session::{SERVICE_BYTE_STREAM, SERVICE_FRAMES, read_frame};
pub use stun as STUN;
pub use tokio_util::compat::Compat as CompatIo;
pub use transport::RelayTransport;

#[must_use]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("frame: {0}")]
    Frame(#[from] FrameError),
    #[error("mesh: {0}")]
    Mesh(#[from] libredev_mesh::Error),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("edge: {0}")]
    Edge(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_sessions: usize,
    pub max_connections: usize,
    pub keepalive_interval: Duration,
    pub keepalive_max: u32,
    pub slow_consumer_queue_bytes: u64,
    pub slow_consumer_max_age: Duration,
    pub rate_limit_bytes_per_sec: u64,
    pub rate_limit_burst: u64,
    pub preauth_timeout: Duration,
    pub max_streams_per_conn: usize,
    pub max_packet: usize,
    /// How long a `NO_SESSION` sender stays registered to be released by
    /// `NOTE{ROUTE_READY}` when the dialed node attaches.
    pub route_wait_ttl: Duration,
    /// Total waiter entries across all destinations (bounds the wait map).
    pub max_route_waiters: usize,
    /// Waiter entries per destination.
    pub max_waiters_per_route: usize,
    /// Window in which a peer's recent senders are notified with
    /// `NOTE{SESSION_CLOSED}` on graceful detach (spec 08: 10s).
    pub detach_notice_window: Duration,
    /// Cap on tracked recent senders per session.
    pub max_recent_senders_per_session: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_sessions: 10_000,
            max_connections: 20_000,
            keepalive_interval: Duration::from_secs(30),
            keepalive_max: 3,
            slow_consumer_queue_bytes: 4 * 1024 * 1024,
            slow_consumer_max_age: Duration::from_secs(10),
            rate_limit_bytes_per_sec: 12_500_000,
            rate_limit_burst: 12_500_000,
            preauth_timeout: Duration::from_secs(10),
            max_streams_per_conn: 8,
            max_packet: MAX_PACKET_LEN,
            route_wait_ttl: Duration::from_secs(60),
            max_route_waiters: 4_096,
            max_waiters_per_route: 64,
            detach_notice_window: Duration::from_secs(10),
            max_recent_senders_per_session: 128,
        }
    }
}

pub struct Relay {
    pub(crate) trust: libredev_mesh::RelayTokenTrust,
    pub(crate) cfg: RelayConfig,
    pub(crate) metrics: Metrics,
    sessions: std::sync::Mutex<HashMap<Uuid, session::SessionHandle>>,
    jtis: std::sync::Mutex<HashMap<String, i64>>,
    /// Authenticated senders waiting for a destination to attach, keyed by
    /// destination node. Bounded by `max_route_waiters` total and
    /// `max_waiters_per_route` per entry; expired entries are pruned on every
    /// insert and take.
    waiters: std::sync::Mutex<HashMap<Uuid, Vec<RouteWaiter>>>,
    connections: AtomicU64,
    generation: AtomicU64,
    started_unix: i64,
}

/// One authenticated session waiting to route to a destination that was not
/// attached when the sender last tried. Keyed by the sender's generation so a
/// replaced or closed session is never notified.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RouteWaiter {
    node: Uuid,
    generation_id: u64,
    added_at: std::time::Instant,
}

/// Counts one live transport against `max_connections` while held.
pub(crate) struct ConnectionSlot {
    relay: Arc<Relay>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.relay.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How the relay judges itself for orchestration and operators. A relay with
/// no attached routes is `Degraded`, never `Ok`: the process being up is
/// liveness (`/healthz`), routing traffic is readiness (`/readyz`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Ok,
    Degraded,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayDropCounts {
    pub no_session: u64,
    pub slow_consumer: u64,
    pub rate_limited: u64,
    pub replaced: u64,
    pub malformed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayStatus {
    pub state: HealthState,
    pub ready: bool,
    pub connections_active: u64,
    pub sessions_active: u64,
    pub max_sessions: usize,
    pub max_connections: usize,
    pub bytes_total: u64,
    pub last_forward_unix: i64,
    pub started_unix: i64,
    pub drops: RelayDropCounts,
}

impl Relay {
    #[must_use]
    pub fn new(trust: libredev_mesh::RelayTokenTrust, cfg: RelayConfig) -> Arc<Self> {
        Arc::new(Self {
            trust,
            cfg,
            metrics: Metrics::default(),
            sessions: std::sync::Mutex::new(HashMap::new()),
            jtis: std::sync::Mutex::new(HashMap::new()),
            waiters: std::sync::Mutex::new(HashMap::new()),
            connections: AtomicU64::new(0),
            generation: AtomicU64::new(1),
            started_unix: now_unix(),
        })
    }

    #[must_use]
    pub fn config(&self) -> &RelayConfig {
        &self.cfg
    }

    #[must_use]
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    #[must_use]
    pub fn metrics_text(&self) -> String {
        self.metrics.render()
    }

    #[must_use]
    pub fn sessions_active(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    #[must_use]
    pub fn connections_active(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// Attached routes: one per live authenticated session.
    #[must_use]
    pub fn routes_active(&self) -> u64 {
        self.metrics.sessions_active()
    }

    /// A relay is ready to serve traffic only while it has routes. This is
    /// deliberately false for a fresh relay with no attached peers.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.metrics.sessions_active() > 0
    }

    #[must_use]
    pub fn status(&self) -> RelayStatus {
        let active = self.metrics.sessions_active();
        RelayStatus {
            state: if active == 0 {
                HealthState::Degraded
            } else {
                HealthState::Ok
            },
            ready: active > 0,
            connections_active: self.connections_active(),
            sessions_active: active,
            max_sessions: self.cfg.max_sessions,
            max_connections: self.cfg.max_connections,
            bytes_total: self.metrics.bytes_total(),
            last_forward_unix: self.metrics.last_forward_unix(),
            started_unix: self.started_unix,
            drops: RelayDropCounts {
                no_session: self.metrics.drop_total("no_session"),
                slow_consumer: self.metrics.drop_total("slow_consumer"),
                rate_limited: self.metrics.drop_total("rate_limited"),
                replaced: self.metrics.drop_total("replaced"),
                malformed: self.metrics.drop_total("malformed"),
            },
        }
    }

    pub(crate) fn accept_slot(self: &Arc<Self>) -> ConnectionSlot {
        self.connections.fetch_add(1, Ordering::Relaxed);
        ConnectionSlot {
            relay: Arc::clone(self),
        }
    }

    pub(crate) fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::Relaxed)
    }

    /// Verify the same hardened claims used by the mesh mint path and consume
    /// the token id while holding the replay-cache lock.
    pub(crate) fn admit(
        &self,
        token: &str,
    ) -> std::result::Result<libredev_mesh::RelayTokenClaims, (ErrorCode, String)> {
        self.admit_at(token, now_unix())
    }

    fn admit_at(
        &self,
        token: &str,
        now: i64,
    ) -> std::result::Result<libredev_mesh::RelayTokenClaims, (ErrorCode, String)> {
        let claims =
            libredev_mesh::RelayTokenClaims::verify(token, &self.trust, now).map_err(|error| {
                let detail = error.to_string();
                let code = if detail.contains("expired") {
                    ErrorCode::TokenExpired
                } else {
                    ErrorCode::BadToken
                };
                (code, detail)
            })?;
        let mut jtis = self.jtis.lock().unwrap_or_else(|e| e.into_inner());
        jtis.retain(|_, expires_at| *expires_at > now);
        if jtis.contains_key(&claims.jti) {
            return Err((ErrorCode::BadToken, "token replay detected".into()));
        }
        let replay_expires_at = claims.exp.saturating_add(libredev_mesh::token::CLOCK_SKEW);
        jtis.insert(claims.jti.clone(), replay_expires_at);
        Ok(claims)
    }

    pub(crate) fn register(
        &self,
        handle: session::SessionHandle,
    ) -> std::result::Result<Option<session::SessionHandle>, ()> {
        let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if !table.contains_key(&handle.node) && table.len() >= self.cfg.max_sessions {
            return Err(());
        }
        let replaced = table.insert(handle.node, handle);
        self.metrics.inc_session();
        Ok(replaced)
    }

    /// Remove `handle` from the session table if it is still the current
    /// entry for its node. Does not touch the metrics gauge: the paired
    /// `SessionGuard` decrements exactly once per registration.
    pub(crate) fn forget_session(&self, handle: &session::SessionHandle) {
        let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if table
            .get(&handle.node)
            .is_some_and(|current| current.generation_id == handle.generation_id)
        {
            table.remove(&handle.node);
        }
    }

    pub(crate) fn lookup_session(&self, node: Uuid) -> Option<session::SessionHandle> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&node)
            .cloned()
    }

    /// Record that an authenticated sender wants to route to `dst` and should
    /// be released from `NO_SESSION` backoff when `dst` attaches. Overflow is
    /// dropped silently (the sender already has its `NO_SESSION` error), so
    /// the wait map stays bounded under unreachable-destination floods.
    pub(crate) fn add_route_waiter(&self, dst: Uuid, sender: &session::SessionHandle) {
        let ttl = self.cfg.route_wait_ttl;
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        for list in waiters.values_mut() {
            list.retain(|waiter| waiter.added_at.elapsed() < ttl);
        }
        waiters.retain(|_, list| !list.is_empty());
        if waiters.values().map(Vec::len).sum::<usize>() >= self.cfg.max_route_waiters {
            return;
        }
        let list = waiters.entry(dst).or_default();
        if list.len() >= self.cfg.max_waiters_per_route {
            return;
        }
        if list.iter().any(|waiter| {
            waiter.node == sender.node && waiter.generation_id == sender.generation_id
        }) {
            return;
        }
        list.push(RouteWaiter {
            node: sender.node,
            generation_id: sender.generation_id,
            added_at: std::time::Instant::now(),
        });
    }

    pub(crate) fn take_route_waiters(&self, dst: Uuid) -> Vec<RouteWaiter> {
        let ttl = self.cfg.route_wait_ttl;
        let mut waiters = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
        waiters
            .remove(&dst)
            .map(|list| {
                list.into_iter()
                    .filter(|waiter| waiter.added_at.elapsed() < ttl)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Release still-live authenticated waiters: the node they dialed now has
    /// a relay route (spec 08 dial coordination).
    pub(crate) fn notify_route_ready(&self, attached: Uuid) {
        for waiter in self.take_route_waiters(attached) {
            let Some(peer) = self
                .lookup_session(waiter.node)
                .filter(|peer| peer.generation_id == waiter.generation_id && !peer.is_closed())
            else {
                continue;
            };
            let note = Note::new(NOTE_ROUTE_READY, format!("node {attached} attached"));
            match Frame::new(FrameType::Note, encode_note(&note)).encode() {
                Ok(bytes) => {
                    peer.enqueue(self, bytes);
                }
                Err(error) => tracing::debug!(%error, "route-ready encode failed"),
            }
        }
    }

    pub(crate) fn yamux_config(&self) -> yamux::Config {
        let mut cfg = yamux::Config::default();
        cfg.set_max_num_streams(self.cfg.max_streams_per_conn);
        cfg
    }

    /// Mount the WebSocket and latency-check routes on an existing router.
    #[must_use]
    pub fn attach(self: Arc<Self>, router: Router) -> Router {
        router.merge(
            Router::new()
                .route(WS_PATH, get(ws_handler))
                .route("/api/v1/relay/latency-check", get(latency_handler))
                .layer(Extension(self)),
        )
    }

    #[must_use]
    pub fn ws_router(self: Arc<Self>) -> Router {
        self.attach(Router::new())
    }

    /// Operational listeners: liveness, honest readiness, structured status,
    /// and Prometheus metrics.
    #[must_use]
    pub fn health_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/healthz", get(healthz_handler))
            .route("/readyz", get(readyz_handler))
            .route("/api/v1/relay/status", get(status_handler))
            .route("/metrics", get(metrics_handler))
            .layer(Extension(self))
    }

    /// Create an in-process byte stream running the same yamux and frame
    /// protocol as a socket connection. Dropping it cancels the server task.
    pub fn local_endpoint(self: &Arc<Self>) -> LocalConn {
        let (client, relay_side) = tokio::io::duplex(64 * 1024);
        let relay = Arc::clone(self);
        let server = tokio::spawn(session::serve_connection(relay, relay_side.compat()));
        LocalConn {
            inner: client.compat(),
            server,
        }
    }
}

/// Free-function form for hosts that prefer `attach(relay, router)`.
#[must_use]
pub fn attach(relay: Arc<Relay>, router: Router) -> Router {
    relay.attach(router)
}

pub struct LocalConn {
    inner: CompatIo<DuplexStream>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for LocalConn {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl AsyncRead for LocalConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub listen: SocketAddr,
    pub health_listen: SocketAddr,
    pub stun_listen: Option<SocketAddr>,
}

impl Default for ServeConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 3001)),
            health_listen: SocketAddr::from(([127, 0, 0, 1], 9120)),
            stun_listen: None,
        }
    }
}

/// Run the standalone relay until Ctrl-C or a listener fails.
pub async fn serve(relay: Arc<Relay>, cfg: ServeConfig) -> Result<()> {
    serve_with_shutdown(relay, cfg, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

/// Run standalone HTTP, health, metrics, and optional STUN listeners until
/// `shutdown` resolves or a listener fails.
pub async fn serve_with_shutdown<F>(relay: Arc<Relay>, cfg: ServeConfig, shutdown: F) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send,
{
    let http = tokio::net::TcpListener::bind(cfg.listen).await?;
    let health = tokio::net::TcpListener::bind(cfg.health_listen).await?;
    let stun_socket = match cfg.stun_listen {
        Some(addr) => Some(tokio::net::UdpSocket::bind(addr).await?),
        None => None,
    };
    tracing::info!(
        ws = %http.local_addr()?,
        health = %health.local_addr()?,
        stun = ?cfg.stun_listen,
        "relay listening"
    );
    let ws_srv = axum::serve(http, relay.clone().ws_router());
    let health_srv = axum::serve(health, relay.clone().health_router());
    let stun_srv = async move {
        match stun_socket {
            Some(socket) => stun::serve(socket).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        result = ws_srv => result?,
        result = health_srv => result?,
        result = stun_srv => result?,
        () = shutdown => tracing::info!("shutting down relay"),
    }
    Ok(())
}

async fn ws_handler(
    headers: HeaderMap,
    ws: WebSocketUpgrade,
    Extension(relay): Extension<Arc<Relay>>,
) -> Response {
    let supported = headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|protocol| protocol.trim() == SUBPROTOCOL)
        });
    if !supported {
        return (
            StatusCode::BAD_REQUEST,
            format!("missing {SUBPROTOCOL} subprotocol"),
        )
            .into_response();
    }
    if relay.sessions_active() >= relay.cfg.max_sessions
        || usize::try_from(relay.connections_active()).unwrap_or(usize::MAX)
            >= relay.cfg.max_connections
    {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay at capacity").into_response();
    }
    ws.protocols([SUBPROTOCOL])
        .on_upgrade(move |socket| async move {
            let (writer, reader) = socket.split();
            session::serve_connection(relay, WsByte::new(reader, writer)).await;
        })
}

async fn latency_handler() -> Response {
    (
        StatusCode::NO_CONTENT,
        [(header::CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

/// Liveness only: a constant 200 `OK` (spec 17 section 2.2). Process-up is
/// never a routing statement; route state lives on `/readyz` and
/// `/api/v1/relay/status`.
async fn healthz_handler() -> Response {
    (StatusCode::OK, "OK").into_response()
}

/// Readiness for relay traffic. A relay with no attached routes is degraded
/// and answers 503 with the spec 17 error envelope (stable code
/// `UNAVAILABLE`); it never reports `OK` while it cannot forward anything.
async fn readyz_handler(Extension(relay): Extension<Arc<Relay>>) -> Response {
    if relay.ready() {
        return (StatusCode::OK, "OK").into_response();
    }
    let body = serde_json::json!({
        "message": "relay has no attached routes",
        "detail": format!("state=degraded sessions_active={}", relay.routes_active()),
        "code": "UNAVAILABLE",
    });
    (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response()
}

/// Machine-readable relay state for `libre mesh status` style tooling.
async fn status_handler(Extension(relay): Extension<Arc<Relay>>) -> Response {
    axum::Json(relay.status()).into_response()
}

async fn metrics_handler(Extension(relay): Extension<Arc<Relay>>) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        relay.metrics_text(),
    )
        .into_response()
}

struct WsByte {
    reader: futures_util::stream::SplitStream<WebSocket>,
    writer: futures_util::stream::SplitSink<WebSocket, Message>,
    inflight: Vec<u8>,
    pos: usize,
}

impl WsByte {
    fn new(
        reader: futures_util::stream::SplitStream<WebSocket>,
        writer: futures_util::stream::SplitSink<WebSocket, Message>,
    ) -> Self {
        Self {
            reader,
            writer,
            inflight: Vec::new(),
            pos: 0,
        }
    }
}

impl AsyncRead for WsByte {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if self.pos < self.inflight.len() {
                let n = (self.inflight.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.inflight[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos == self.inflight.len() {
                    self.inflight.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(n));
            }
            match Pin::new(&mut self.reader).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(bytes)))) => {
                    self.inflight = bytes.to_vec();
                    self.pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text frames not allowed",
                    )));
                }
                Poll::Ready(Some(Ok(Message::Close(_))) | None) => {
                    return Poll::Ready(Ok(0));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(io::Error::other(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsByte {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.writer).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.writer).start_send(Message::Binary(buf.to_vec().into())) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(error) => Poll::Ready(Err(io::Error::other(error))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use ed25519_dalek::SigningKey;
    use libredev_mesh::token::{AUDIENCE, ISSUER, MAX_TTL};

    use super::*;

    fn test_handle(node: Uuid, generation_id: u64) -> session::SessionHandle {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let (close_tx, _close_rx) = tokio::sync::watch::channel(None);
        session::SessionHandle::new(
            node,
            [0; 32],
            generation_id,
            tx,
            Arc::new(AtomicU64::new(0)),
            close_tx,
            session::TokenBucket::new(1, 1),
        )
    }

    #[test]
    fn route_waiters_are_bounded_and_expire() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let trust = libredev_mesh::RelayTokenTrust::from([("w".to_string(), key.verifying_key())]);
        let relay = Relay::new(
            trust,
            RelayConfig {
                route_wait_ttl: Duration::from_millis(20),
                max_route_waiters: 10,
                max_waiters_per_route: 2,
                ..RelayConfig::default()
            },
        );
        let dst = Uuid::from_u128(0xd5);

        relay.add_route_waiter(dst, &test_handle(Uuid::from_u128(1), 1));
        assert_eq!(relay.take_route_waiters(dst).len(), 1);

        relay.add_route_waiter(dst, &test_handle(Uuid::from_u128(2), 2));
        relay.add_route_waiter(dst, &test_handle(Uuid::from_u128(3), 3));
        relay.add_route_waiter(dst, &test_handle(Uuid::from_u128(4), 4));
        assert_eq!(
            relay.take_route_waiters(dst).len(),
            2,
            "per-route waiters are capped"
        );

        relay.add_route_waiter(dst, &test_handle(Uuid::from_u128(5), 5));
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            relay.take_route_waiters(dst).is_empty(),
            "expired waiters are reclaimed"
        );
    }

    #[test]
    fn register_caps_sessions_and_guard_releases_both_maps() {
        let key = SigningKey::from_bytes(&[10; 32]);
        let trust =
            libredev_mesh::RelayTokenTrust::from([("cap".to_string(), key.verifying_key())]);
        let relay = Relay::new(
            trust,
            RelayConfig {
                max_sessions: 1,
                ..RelayConfig::default()
            },
        );
        let first = test_handle(Uuid::from_u128(1), 1);
        let first_guard = session::SessionGuard::new(Arc::clone(&relay), first.clone());
        assert!(matches!(relay.register(first.clone()), Ok(None)));
        assert_eq!(relay.sessions_active(), 1);
        assert_eq!(relay.metrics.sessions_active(), 1);
        assert!(
            relay.register(test_handle(Uuid::from_u128(2), 2)).is_err(),
            "a distinct node cannot displace a full table"
        );
        let second = test_handle(Uuid::from_u128(1), 3);
        assert!(
            matches!(
                relay.register(second.clone()),
                Ok(Some(replaced)) if replaced.generation_id == 1
            ),
            "same-node replacement is allowed and bounded"
        );
        assert_eq!(relay.sessions_active(), 1);

        // The replaced session's teardown releases only its gauge: the
        // generation check must not let a stale guard drop the new entry.
        drop(first_guard);
        assert_eq!(relay.sessions_active(), 1);
        assert_eq!(relay.metrics.sessions_active(), 1);

        let second_guard = session::SessionGuard::new(Arc::clone(&relay), second);
        drop(second_guard);
        assert_eq!(relay.sessions_active(), 0);
        assert_eq!(relay.metrics.sessions_active(), 0);
    }

    #[test]
    fn status_degrades_without_routes() {
        let key = SigningKey::from_bytes(&[11; 32]);
        let trust = libredev_mesh::RelayTokenTrust::from([("h".to_string(), key.verifying_key())]);
        let relay = Relay::new(trust, RelayConfig::default());
        let status = relay.status();
        assert_eq!(status.state, HealthState::Degraded);
        assert!(!status.ready);
        assert_eq!(status.sessions_active, 0);
        assert_eq!(status.last_forward_unix, 0);

        let handle = test_handle(Uuid::from_u128(7), 1);
        let guard = session::SessionGuard::new(Arc::clone(&relay), handle.clone());
        assert!(matches!(relay.register(handle), Ok(None)));
        assert_eq!(relay.status().state, HealthState::Ok);
        assert!(relay.ready());
        drop(guard);
        assert!(!relay.ready());
    }

    #[test]
    fn replay_cache_retains_jti_through_clock_skew() {
        let key = SigningKey::from_bytes(&[51; 32]);
        let trust =
            libredev_mesh::RelayTokenTrust::from([("cache-test".to_string(), key.verifying_key())]);
        let relay = Relay::new(trust, RelayConfig::default());
        let issued_at = 1_000;
        let claims = libredev_mesh::RelayTokenClaims {
            iss: ISSUER.into(),
            aud: AUDIENCE.into(),
            sub: Uuid::from_u128(0x1234).to_string(),
            wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 32]),
            exp: issued_at + MAX_TTL,
            iat: issued_at,
            jti: "cache-test-jti".into(),
        };
        let token = claims.encode(&key, "cache-test").expect("mint token");

        relay.admit_at(&token, issued_at).expect("first use");
        let replay_error = relay
            .admit_at(&token, claims.exp)
            .expect_err("replay during skew must fail");
        assert_eq!(replay_error.0, ErrorCode::BadToken);
        assert!(replay_error.1.contains("replay"));

        let expired = relay
            .admit_at(&token, claims.exp + 1)
            .expect_err("token beyond the maximum-age boundary must fail");
        assert_eq!(expired.0, ErrorCode::TokenExpired);
    }
}
