//! Connection handling for the relay-v1 yamux control plane.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures::io::{AsyncReadExt, AsyncWriteExt};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::frame::{
    ErrorCode, Frame, FrameError, FrameType, HEADER_LEN, HelloAck, MAX_FRAME_LEN,
    NOTE_SESSION_CLOSED, Note, decode_hello, decode_nonce, decode_send, encode_error,
    encode_hello_ack, encode_nonce, encode_note, encode_recv,
};
use crate::{Error, Relay};

pub const SERVICE_FRAMES: u8 = 0x00;
pub const SERVICE_BYTE_STREAM: u8 = 0x01;

const WRITER_QUEUE: usize = 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) enum Out {
    Ctrl(Vec<u8>),
    Data { at: Instant, bytes: Vec<u8> },
}

pub(crate) struct TokenBucket {
    inner: std::sync::Mutex<Bucket>,
}

struct Bucket {
    tokens: u64,
    last: Instant,
    rate_per_sec: u64,
    burst: u64,
}

impl TokenBucket {
    pub(crate) fn new(rate_per_sec: u64, burst: u64) -> Self {
        Self {
            inner: std::sync::Mutex::new(Bucket {
                tokens: burst,
                last: Instant::now(),
                rate_per_sec,
                burst,
            }),
        }
    }

    fn try_consume(&self, n: u64) -> bool {
        let mut bucket = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        let refill = (elapsed * bucket.rate_per_sec as f64).floor() as u64;
        bucket.tokens = bucket.tokens.saturating_add(refill).min(bucket.burst);
        bucket.last = now;
        if bucket.tokens >= n {
            bucket.tokens -= n;
            true
        } else {
            false
        }
    }
}

struct SessionInner {
    tx_data: mpsc::Sender<Out>,
    queued_bytes: Arc<AtomicU64>,
    closed: AtomicBool,
    bucket: TokenBucket,
    /// Sessions that forwarded to this node recently, keyed by sender with
    /// `(sender generation, last seen)`, so a graceful detach can emit
    /// `NOTE{SESSION_CLOSED}` to peers that still believe the route exists.
    recent_senders: std::sync::Mutex<HashMap<Uuid, (u64, Instant)>>,
}

#[derive(Clone)]
pub(crate) struct SessionHandle {
    pub node: Uuid,
    pub wg: [u8; 32],
    pub generation_id: u64,
    inner: Arc<SessionInner>,
    close_sig: watch::Sender<Option<ErrorCode>>,
}

impl SessionHandle {
    pub(crate) fn new(
        node: Uuid,
        wg: [u8; 32],
        generation_id: u64,
        tx_data: mpsc::Sender<Out>,
        queued_bytes: Arc<AtomicU64>,
        close_sig: watch::Sender<Option<ErrorCode>>,
        bucket: TokenBucket,
    ) -> Self {
        Self {
            node,
            wg,
            generation_id,
            inner: Arc::new(SessionInner {
                tx_data,
                queued_bytes,
                closed: AtomicBool::new(false),
                bucket,
                recent_senders: std::sync::Mutex::new(HashMap::new()),
            }),
            close_sig,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub(crate) fn enqueue(&self, relay: &Relay, bytes: Vec<u8>) -> bool {
        if self.is_closed() {
            return false;
        }
        let n = bytes.len() as u64;
        let queued = self.inner.queued_bytes.fetch_add(n, Ordering::AcqRel) + n;
        if queued > relay.cfg.slow_consumer_queue_bytes {
            self.inner.queued_bytes.fetch_sub(n, Ordering::AcqRel);
            relay.metrics.inc_drop_slow_consumer();
            self.signal(Some(ErrorCode::SlowConsumer));
            return false;
        }
        match self.inner.tx_data.try_send(Out::Data {
            at: Instant::now(),
            bytes,
        }) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_) | mpsc::error::TrySendError::Closed(_)) => {
                self.inner.queued_bytes.fetch_sub(n, Ordering::AcqRel);
                relay.metrics.inc_drop_slow_consumer();
                self.signal(Some(ErrorCode::SlowConsumer));
                false
            }
        }
    }

    /// Signal the owning connection task. The receiver closes and drains the
    /// data queue; no sender clone can close a tokio mpsc channel.
    fn signal(&self, reason: Option<ErrorCode>) {
        self.inner.closed.store(true, Ordering::Release);
        self.close_sig.send_replace(reason);
    }

    /// Record that `sender` (at `generation_id`) forwarded a packet here,
    /// pruning entries older than `window` and capping the map at `max`
    /// entries by evicting the stalest-seen sender.
    pub(crate) fn record_sender(
        &self,
        sender: Uuid,
        generation_id: u64,
        window: Duration,
        max: usize,
    ) {
        let mut recent = self
            .inner
            .recent_senders
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        recent.retain(|_, (_, seen)| seen.elapsed() < window);
        recent.insert(sender, (generation_id, Instant::now()));
        while recent.len() > max {
            let Some(stalest) = recent
                .iter()
                .min_by_key(|(_, (_, seen))| seen.elapsed())
                .map(|(node, _)| *node)
            else {
                break;
            };
            recent.remove(&stalest);
        }
    }

    /// Senders seen within `window` as `(node, generation at last send)`.
    pub(crate) fn recent_senders(&self, window: Duration) -> Vec<(Uuid, u64)> {
        let mut recent = self
            .inner
            .recent_senders
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        recent.retain(|_, (_, seen)| seen.elapsed() < window);
        recent
            .iter()
            .map(|(node, (generation_id, _))| (*node, *generation_id))
            .collect()
    }
}

/// Deregisters the session table entry and the active-session gauge when the
/// owning `run_frame_stream` future is dropped, including when the connection
/// task is cancelled mid-flight. Registration always pairs with exactly one
/// guard, so neither the session map nor the gauge can outlive a connection.
pub(crate) struct SessionGuard {
    relay: Arc<Relay>,
    handle: SessionHandle,
}

impl SessionGuard {
    pub(crate) fn new(relay: Arc<Relay>, handle: SessionHandle) -> Self {
        Self { relay, handle }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.handle.signal(None);
        self.relay.forget_session(&self.handle);
        self.relay.metrics.dec_session();
    }
}

type StreamTask = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Drive one yamux server connection. Stream futures are owned and drained by
/// this task, so connection shutdown never leaves detached stream writers.
pub(crate) async fn serve_connection<T>(relay: Arc<Relay>, io: T)
where
    T: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin + Send + 'static,
{
    // Counts this transport against `max_connections` for its whole life,
    // including cancelled futures (the guard drops on task cancellation).
    let _slot = relay.accept_slot();
    let mut conn = yamux::Connection::new(io, relay.yamux_config(), yamux::Mode::Server);
    let mut streams: FuturesUnordered<StreamTask> = FuturesUnordered::new();
    loop {
        tokio::select! {
            inbound = futures_util::future::poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                match inbound {
                    Some(Ok(stream)) => {
                        let relay = Arc::clone(&relay);
                        streams.push(Box::pin(async move {
                            if let Err(error) = handle_stream(relay, stream).await {
                                tracing::debug!(%error, "relay control stream ended");
                            }
                        }));
                    }
                    Some(Err(error)) => {
                        tracing::debug!(%error, "yamux connection error");
                        break;
                    }
                    None => break,
                }
            }
            _ = streams.next(), if !streams.is_empty() => {}
        }
    }
    while streams.next().await.is_some() {}
}

async fn handle_stream(relay: Arc<Relay>, mut stream: yamux::Stream) -> Result<(), Error> {
    let mut service = [0u8; 1];
    if stream.read_exact(&mut service).await.is_err() {
        return Ok(());
    }
    match service[0] {
        SERVICE_FRAMES => run_frame_stream(relay, stream).await,
        SERVICE_BYTE_STREAM => {
            write_error(
                &mut stream,
                ErrorCode::NotImplemented,
                "byte streams are not implemented",
            )
            .await
        }
        _ => {
            write_error(&mut stream, ErrorCode::BadFrame, "unknown control service").await?;
            Ok(())
        }
    }
}

/// Read one frame. Clean EOF is allowed only before the first header byte.
pub async fn read_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Option<Frame>, FrameError> {
    let mut header = [0u8; HEADER_LEN];
    match reader.read(&mut header[..1]).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!("one-byte read buffer"),
    }
    reader.read_exact(&mut header[1..]).await?;
    if header[0] != crate::frame::PROTO_VERSION {
        return Err(FrameError::BadVersion(header[0]));
    }
    let kind = FrameType::from_u8(header[1]).ok_or(FrameError::BadType(header[1]))?;
    let len = u32::from_be_bytes(header[2..6].try_into().expect("six-byte header")) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(Frame::new(kind, payload)))
}

async fn run_frame_stream(relay: Arc<Relay>, mut stream: yamux::Stream) -> Result<(), Error> {
    let hello = match tokio::time::timeout(relay.cfg.preauth_timeout, read_frame(&mut stream)).await
    {
        Err(_) | Ok(Ok(None)) => return Ok(()),
        Ok(Ok(Some(frame))) => frame,
        Ok(Err(error)) => {
            let _ = write_hello_error(&mut stream, ErrorCode::BadFrame, &error.to_string()).await;
            return Ok(());
        }
    };
    if hello.kind != FrameType::Hello {
        let _ = write_hello_error(&mut stream, ErrorCode::BadFrame, "expected HELLO").await;
        return Ok(());
    }
    let hello = match decode_hello(&hello.payload) {
        Ok(hello) => hello,
        Err(error) => {
            let _ = write_hello_error(&mut stream, ErrorCode::BadFrame, &error.to_string()).await;
            return Ok(());
        }
    };
    let claims = match relay.admit(&hello.token) {
        Ok(claims) => claims,
        Err((code, detail)) => {
            let _ = write_hello_error(&mut stream, code, &detail).await;
            return Ok(());
        }
    };
    let node = Uuid::parse_str(&claims.sub)
        .map_err(|_| Error::Protocol("verified token has an invalid node id".into()))?;
    let wg = claims
        .wg_bytes()
        .map_err(|_| Error::Protocol("verified token has an invalid WG key".into()))?;
    let (data_tx, data_rx) = mpsc::channel::<Out>(WRITER_QUEUE);
    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<Out>();
    let (close_sig, close_rx) = watch::channel(None);
    let queued_bytes = Arc::new(AtomicU64::new(0));
    let generation_id = relay.next_generation();
    let handle = SessionHandle::new(
        node,
        wg,
        generation_id,
        data_tx,
        Arc::clone(&queued_bytes),
        close_sig,
        TokenBucket::new(
            relay.cfg.rate_limit_bytes_per_sec,
            relay.cfg.rate_limit_burst,
        ),
    );
    let Ok(replaced) = relay.register(handle.clone()) else {
        let _ = write_hello_error(&mut stream, ErrorCode::ServerFull, "relay at capacity").await;
        return Ok(());
    };
    // Cancellation-safe teardown: any exit from here on (error return,
    // graceful close, or task cancellation) deregisters the session exactly
    // once through this guard.
    let _session_guard = SessionGuard::new(Arc::clone(&relay), handle.clone());
    if let Some(old) = replaced {
        old.signal(Some(ErrorCode::Replaced));
        relay.metrics.inc_drop_replaced();
    }

    let ack = HelloAck {
        session_id: generation_id,
        observed_addr: String::new(),
        keepalive_ms: relay.cfg.keepalive_interval.as_millis() as u32,
        max_packet: relay.cfg.max_packet as u16,
    };
    let ack = Frame::new(
        FrameType::HelloAck,
        encode_hello_ack(&ack).map_err(Error::Frame)?,
    );
    write_frame(&mut stream, &ack.encode()?).await?;
    // Dial coordination: authenticated peers that dialed this node before it
    // attached were told NO_SESSION; release them from that backoff now.
    relay.notify_route_ready(node);

    let (mut read_half, write_half) = futures_util::AsyncReadExt::split(stream);
    let reader = reader_loop(&relay, &mut read_half, &handle, close_rx.clone(), &ctrl_tx);
    let mut reader = Box::pin(reader);
    let writer = writer_task(
        write_half,
        data_rx,
        ctrl_rx,
        Arc::clone(&queued_bytes),
        handle.close_sig.clone(),
        close_rx,
        Arc::clone(&relay),
        node,
    );
    let mut writer = Box::pin(writer);

    let reason = tokio::select! {
        reason = &mut reader => reason,
        () = &mut writer => {
            handle.signal(Some(ErrorCode::Internal));
            relay.forget_session(&handle);
            return Ok(());
        }
    };
    drop(reader);
    handle.signal(reason);
    relay.forget_session(&handle);
    if reason.is_none() {
        // Graceful exit (spec 08): the peer closed the transport. Tell the
        // senders that were still routing here so they stop forwarding into
        // a dead route before their next NO_SESSION round-trip.
        notify_peers_detached(&relay, node, &handle);
    }
    drop(handle);
    drop(ctrl_tx);

    // This is a pinned future in the connection task. Timing it out drops and
    // cancels it rather than detaching a blocked writer.
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut writer)
        .await
        .is_err()
    {
        tracing::debug!(%node, "writer cancelled after shutdown timeout");
    }
    Ok(())
}

async fn reader_loop<R: AsyncReadExt + Unpin>(
    relay: &Relay,
    stream: &mut R,
    handle: &SessionHandle,
    mut close_rx: watch::Receiver<Option<ErrorCode>>,
    ctrl_tx: &mpsc::UnboundedSender<Out>,
) -> Option<ErrorCode> {
    let mut strikes = 0u8;
    let mut nonce = 0u64;
    let mut awaiting_pong = false;
    let mut ticker = tokio::time::interval(relay.cfg.keepalive_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            changed = close_rx.changed() => {
                if changed.is_err() {
                    return None;
                }
                let reason = *close_rx.borrow_and_update();
                if let Some(code) = reason {
                    send_control(ctrl_tx, error_frame(code, &format!("session closed: {}", code.as_str())));
                }
                return reason;
            }
            _ = ticker.tick() => {
                if awaiting_pong {
                    strikes += 1;
                    if strikes >= relay.cfg.keepalive_max as u8 {
                        return Some(ErrorCode::Internal);
                    }
                }
                nonce = nonce.wrapping_add(1);
                awaiting_pong = true;
                let ping = Frame::new(FrameType::Ping, encode_nonce(nonce)).encode().expect("ping encodes");
                if ctrl_tx.send(Out::Ctrl(ping)).is_err() {
                    return None;
                }
            }
            frame = read_frame(stream) => {
                let inbound = match frame {
                    Ok(Some(frame)) => frame,
                    // A clean EOF is teardown, not a protocol violation:
                    // leave cleanly so the session is reclaimed and recent
                    // senders learn the route is gone. So is an I/O failure.
                    Ok(None) | Err(FrameError::Io(_)) => return None,
                    Err(_) => {
                        send_control(ctrl_tx, error_frame(ErrorCode::BadFrame, "invalid frame"));
                        return Some(ErrorCode::BadFrame);
                    }
                };
                match inbound.kind {
                    FrameType::Send => {
                        if let Some(code) = forward_send(relay, handle, ctrl_tx, &inbound.payload) {
                            return Some(code);
                        }
                    }
                    FrameType::Hello => {
                        refresh(relay, handle, ctrl_tx, &inbound.payload);
                    }
                    FrameType::Ping => {
                        if let Ok(nonce) = decode_nonce(&inbound.payload) {
                            let pong = Frame::new(FrameType::Pong, encode_nonce(nonce)).encode().expect("pong encodes");
                            if ctrl_tx.send(Out::Ctrl(pong)).is_err() {
                                return None;
                            }
                        } else {
                            send_control(ctrl_tx, error_frame(ErrorCode::BadFrame, "invalid PING"));
                            return Some(ErrorCode::BadFrame);
                        }
                    }
                    FrameType::Pong => {
                        match decode_nonce(&inbound.payload) {
                            Ok(received) if awaiting_pong && received == nonce => {
                                awaiting_pong = false;
                                strikes = 0;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                send_control(ctrl_tx, error_frame(ErrorCode::BadFrame, "invalid PONG"));
                                return Some(ErrorCode::BadFrame);
                            }
                        }
                    }
                    FrameType::Error => return decode_error_code(&inbound.payload),
                    _ => {
                        send_control(ctrl_tx, error_frame(ErrorCode::BadFrame, "unexpected frame"));
                        return Some(ErrorCode::BadFrame);
                    }
                }
            }
        }
    }
}

fn decode_error_code(payload: &[u8]) -> Option<ErrorCode> {
    crate::frame::decode_error(payload)
        .ok()
        .map(|error| error.code)
}

/// Forward one `SEND`. Returns the fatal error code when the session must be
/// torn down (malformed frames, rate-limit faults). `NO_SESSION` is the
/// spec-08 dial-time backoff signal and is explicitly not fatal: the relay
/// session is shared across all peers routed through the region, the sender
/// only backs off relaying to that one destination, and its bounded waiter
/// entry releases the backoff with `NOTE{ROUTE_READY}` when the target
/// attaches.
fn forward_send(
    relay: &Relay,
    sender: &SessionHandle,
    ctrl_tx: &mpsc::UnboundedSender<Out>,
    payload: &[u8],
) -> Option<ErrorCode> {
    let Some(parts) = decode_send(payload) else {
        relay.metrics.inc_drop_malformed();
        send_control(ctrl_tx, error_frame(ErrorCode::BadFrame, "invalid SEND"));
        return Some(ErrorCode::BadFrame);
    };
    if parts.data.len() > relay.cfg.max_packet {
        relay.metrics.inc_drop_malformed();
        send_control(
            ctrl_tx,
            error_frame(ErrorCode::BadFrame, "packet exceeds max_packet"),
        );
        return Some(ErrorCode::BadFrame);
    }
    if !sender.inner.bucket.try_consume(parts.data.len() as u64) {
        relay.metrics.inc_drop_rate_limited();
        send_control(
            ctrl_tx,
            error_frame(ErrorCode::RateLimited, "ingress rate limit exceeded"),
        );
        return Some(ErrorCode::RateLimited);
    }
    let Some(dst) = relay
        .lookup_session(parts.dst)
        .filter(|dst| !dst.is_closed())
    else {
        relay.metrics.inc_drop_no_session();
        // Dial coordination: remember this authenticated sender's interest
        // (bounded), so attaching `dst` can send NOTE{ROUTE_READY} instead of
        // leaving the dialer in blind backoff until its coordinator state
        // changes.
        relay.add_route_waiter(parts.dst, sender);
        send_control(
            ctrl_tx,
            error_frame(
                ErrorCode::NoSession,
                &format!("session {} not attached", parts.dst),
            ),
        );
        return None;
    };
    let recv = Frame::new(FrameType::Recv, encode_recv(sender.node, parts.data))
        .encode()
        .expect("validated RECV encodes");
    if dst.enqueue(relay, recv) {
        relay.metrics.add_bytes(parts.data.len() as u64);
        dst.record_sender(
            sender.node,
            sender.generation_id,
            relay.cfg.detach_notice_window,
            relay.cfg.max_recent_senders_per_session,
        );
    }
    None
}

/// Refresh on an established control stream. A bad refresh does not tear down
/// the existing authenticated session.
fn refresh(
    relay: &Relay,
    handle: &SessionHandle,
    ctrl_tx: &mpsc::UnboundedSender<Out>,
    payload: &[u8],
) {
    let result = decode_hello(payload)
        .map_err(|error| error.to_string())
        .and_then(|hello| {
            let claims = relay.admit(&hello.token).map_err(|(_, detail)| detail)?;
            let node = Uuid::parse_str(&claims.sub).map_err(|error| error.to_string())?;
            let wg = claims.wg_bytes().map_err(|error| error.to_string())?;
            if node != handle.node || wg != handle.wg {
                return Err("refresh binding does not match the session".into());
            }
            Ok(claims)
        });
    match result {
        Ok(claims) => {
            let ack = HelloAck {
                session_id: handle.generation_id,
                observed_addr: String::new(),
                keepalive_ms: relay.cfg.keepalive_interval.as_millis() as u32,
                max_packet: relay.cfg.max_packet as u16,
            };
            match encode_hello_ack(&ack) {
                Ok(payload) => {
                    let frame = Frame::new(FrameType::HelloAck, payload)
                        .encode()
                        .expect("ack encodes");
                    send_control(ctrl_tx, frame);
                }
                Err(error) => send_control(
                    ctrl_tx,
                    error_frame(ErrorCode::Internal, &error.to_string()),
                ),
            }
            tracing::debug!(node = %handle.node, expires_at = claims.exp, "relay token refreshed");
        }
        Err(detail) => send_control(ctrl_tx, error_frame(ErrorCode::BadToken, &detail)),
    }
}

fn send_control(ctrl_tx: &mpsc::UnboundedSender<Out>, bytes: Vec<u8>) {
    let _ = ctrl_tx.send(Out::Ctrl(bytes));
}

/// Emit `NOTE{SESSION_CLOSED}` (spec 08, graceful exit) to sessions that
/// forwarded to `departed` within the configured window. Notification is
/// best-effort: waiters whose generation was replaced or whose stream closed
/// are skipped, and a full destination queue kills that slow consumer rather
/// than blocking teardown.
fn notify_peers_detached(relay: &Relay, departed: Uuid, handle: &SessionHandle) {
    let senders = handle.recent_senders(relay.cfg.detach_notice_window);
    if senders.is_empty() {
        return;
    }
    let note = Note::new(NOTE_SESSION_CLOSED, format!("node {departed} detached"));
    let Ok(frame) = Frame::new(FrameType::Note, encode_note(&note)).encode() else {
        return;
    };
    for (node, generation_id) in senders {
        if let Some(peer) = relay.lookup_session(node)
            && peer.generation_id == generation_id
            && !peer.is_closed()
        {
            peer.enqueue(relay, frame.clone());
        }
    }
}

fn error_frame(code: ErrorCode, message: &str) -> Vec<u8> {
    let payload = encode_error(code, message)
        .unwrap_or_else(|_| encode_error(code, code.as_str()).expect("error encodes"));
    Frame::new(FrameType::Error, payload)
        .encode()
        .expect("error frame encodes")
}

fn hello_error_frame(code: ErrorCode, message: &str) -> Vec<u8> {
    let payload = encode_error(code, message)
        .unwrap_or_else(|_| encode_error(code, code.as_str()).expect("error encodes"));
    Frame::new(FrameType::HelloErr, payload)
        .encode()
        .expect("hello error encodes")
}

async fn writer_task<W: AsyncWriteExt + Unpin>(
    mut writer: W,
    mut data_rx: mpsc::Receiver<Out>,
    mut ctrl_rx: mpsc::UnboundedReceiver<Out>,
    queued_bytes: Arc<AtomicU64>,
    close_sig: watch::Sender<Option<ErrorCode>>,
    mut close_rx: watch::Receiver<Option<ErrorCode>>,
    relay: Arc<Relay>,
    node: Uuid,
) {
    let mut data_open = true;
    let mut ctrl_open = true;
    while data_open || ctrl_open {
        let item = tokio::select! {
            biased;
            changed = close_rx.changed(), if data_open => {
                if changed.is_ok() {
                    close_rx.borrow_and_update();
                    discard_data(&mut data_rx, &queued_bytes);
                    data_open = false;
                    continue;
                }
                data_open = false;
                continue;
            }
            control = ctrl_rx.recv(), if ctrl_open => match control {
                Some(Out::Ctrl(bytes)) => Out::Ctrl(bytes),
                Some(Out::Data { .. }) => continue,
                None => { ctrl_open = false; continue; }
            },
            data = data_rx.recv(), if data_open => match data {
                Some(Out::Data { at, bytes }) => {
                    let age = at.elapsed();
                    if age >= relay.cfg.slow_consumer_max_age {
                        relay.metrics.inc_drop_slow_consumer();
                        close_sig.send_replace(Some(ErrorCode::SlowConsumer));
                        discard_data(&mut data_rx, &queued_bytes);
                        data_open = false;
                        continue;
                    }
                    Out::Data { at, bytes }
                }
                Some(Out::Ctrl(bytes)) => Out::Ctrl(bytes),
                None => { data_open = false; continue; }
            },
        };
        let (bytes, is_data, at) = match &item {
            Out::Ctrl(bytes) => (bytes, false, None),
            Out::Data { at, bytes } => (bytes, true, Some(*at)),
        };
        if is_data {
            let remaining = relay
                .cfg
                .slow_consumer_max_age
                .saturating_sub(at.expect("data age").elapsed());
            match tokio::time::timeout(remaining, writer.write_all(bytes)).await {
                Ok(Ok(())) => {
                    queued_bytes.fetch_sub(bytes.len() as u64, Ordering::AcqRel);
                }
                Ok(Err(error)) => {
                    tracing::debug!(%node, %error, "writer io error");
                    queued_bytes.fetch_sub(bytes.len() as u64, Ordering::AcqRel);
                    return;
                }
                Err(_) => {
                    relay.metrics.inc_drop_slow_consumer();
                    close_sig.send_replace(Some(ErrorCode::SlowConsumer));
                    return;
                }
            }
        } else if let Err(error) = writer.write_all(bytes).await {
            tracing::debug!(%node, %error, "writer io error");
            return;
        }
        if let Err(error) = writer.flush().await {
            tracing::debug!(%node, %error, "writer flush error");
            return;
        }
    }
}

fn discard_data(data_rx: &mut mpsc::Receiver<Out>, queued_bytes: &AtomicU64) {
    data_rx.close();
    while let Ok(item) = data_rx.try_recv() {
        if let Out::Data { bytes, .. } = item {
            queued_bytes.fetch_sub(bytes.len() as u64, Ordering::AcqRel);
        }
    }
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), Error> {
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_error<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    code: ErrorCode,
    message: &str,
) -> Result<(), Error> {
    write_frame(writer, &error_frame(code, message)).await
}

async fn write_hello_error<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    code: ErrorCode,
    message: &str,
) -> Result<(), Error> {
    write_frame(writer, &hello_error_frame(code, message)).await
}
