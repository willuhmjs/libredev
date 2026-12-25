//! HTTP connection and request deadlines.
//!
//! `http.read_timeout`, `http.write_timeout`, and `http.idle_timeout` are all
//! consumed here. The socket wrapper bounds slow headers, stalled request
//! bodies, response writes, and idle connections. Body wrappers add an absolute
//! deadline for request bodies and finite responses, so a slow-drip peer cannot
//! keep a request alive forever.
//!
//! WebSocket upgrades and long-lived event streams are explicit exceptions:
//! once their response is established, the connection is not subject to the
//! finite-request read/write/idle deadlines. Uploads are not exempt; they use
//! the configured read deadline as a separate, bounded upload policy. This is
//! deliberately different from a blanket `ReadHeaderTimeout`, which can break
//! tunnelled WebSockets before the upgrade is established.

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::Response,
};
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};
use tower::{Layer, Service};

use super::canonicalization::RedirectOnly;

/// Resolved HTTP timeout configuration. Zero is treated as disabled, matching
/// the conventional HTTP server setting; `None` is the default.
#[derive(Clone, Debug, Default)]
pub struct HttpTimeouts {
    read: Option<Duration>,
    write: Option<Duration>,
    idle: Option<Duration>,
}

impl HttpTimeouts {
    #[must_use]
    pub fn from_config(config: &libredev_config::HttpConfig) -> Self {
        fn nonzero(value: Option<Duration>) -> Option<Duration> {
            value.filter(|duration| !duration.is_zero())
        }
        Self {
            read: nonzero(config.read_timeout),
            write: nonzero(config.write_timeout),
            idle: nonzero(config.idle_timeout),
        }
    }

    #[must_use]
    pub const fn read(&self) -> Option<Duration> {
        self.read
    }

    #[must_use]
    pub const fn write(&self) -> Option<Duration> {
        self.write
    }

    #[must_use]
    pub const fn idle(&self) -> Option<Duration> {
        self.idle
    }
}

#[derive(Debug)]
struct RequestState {
    exempt: bool,
    read_body: bool,
}

#[derive(Debug)]
struct ControlState {
    next_id: u64,
    requests: BTreeMap<u64, RequestState>,
    // False initially means the first request header is still being read.
    // True means the connection is between requests.
    idle: bool,
    #[cfg(test)]
    finish_calls: BTreeMap<u64, usize>,
}

/// Shared per-connection state used by the socket wrapper and request middleware.
/// Request IDs make overlapping HTTP/2 requests independent; a connection is
/// exempt only when every active request is exempt.
#[derive(Clone, Debug)]
pub struct ConnectionControl {
    inner: Arc<Mutex<ControlState>>,
}

impl ConnectionControl {
    #[must_use]
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ControlState {
                next_id: 0,
                requests: BTreeMap::new(),
                idle: false,
                #[cfg(test)]
                finish_calls: BTreeMap::new(),
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControlState> {
        self.inner.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn begin_request(&self, read_body: bool) -> u64 {
        let mut state = self.lock();
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.idle = false;
        state.requests.insert(
            id,
            RequestState {
                exempt: false,
                read_body,
            },
        );
        id
    }

    fn set_exempt(&self, id: u64, exempt: bool) {
        if let Some(request) = self.lock().requests.get_mut(&id) {
            request.exempt = exempt;
        }
    }

    fn finish_request(&self, id: u64) {
        let mut state = self.lock();
        #[cfg(test)]
        {
            *state.finish_calls.entry(id).or_default() += 1;
        }
        state.requests.remove(&id);
        if state.requests.is_empty() {
            state.idle = true;
        }
    }

    #[cfg(test)]
    fn finish_count(&self, id: u64) -> usize {
        self.lock()
            .finish_calls
            .get(&id)
            .copied()
            .unwrap_or_default()
    }

    fn note_read(&self) {
        let mut state = self.lock();
        if state.idle {
            // The first byte of a new request ends the idle period and starts
            // the read-header deadline.
            state.idle = false;
        }
    }

    fn phase(&self) -> Phase {
        let state = self.lock();
        if state.requests.is_empty() {
            return if state.idle { Phase::Idle } else { Phase::Header };
        }
        if state.requests.values().all(|request| request.exempt) {
            Phase::Exempt
        } else if state.requests.values().any(|request| request.read_body) {
            Phase::ActiveRead
        } else {
            Phase::Active
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Header,
    Active,
    ActiveRead,
    Idle,
    Exempt,
}

/// RAII owner for one request's connection state. Response bodies carry this
/// guard until their final frame/drop; WebSocket upgrades deliberately keep it
/// alive until the connection itself goes away.
struct RequestGuard {
    control: ConnectionControl,
    id: Option<u64>,
    keep_alive: bool,
}

impl RequestGuard {
    fn new(control: ConnectionControl, read_body: bool) -> Self {
        let id = control.begin_request(read_body);
        Self {
            control,
            id: Some(id),
            keep_alive: false,
        }
    }

    fn mark_exempt(&mut self) {
        if let Some(id) = self.id {
            self.control.set_exempt(id, true);
        }
    }

    fn set_exempt(&mut self, exempt: bool) {
        if let Some(id) = self.id {
            self.control.set_exempt(id, exempt);
        }
    }

    fn keep_alive(&mut self) {
        self.keep_alive = true;
    }

    fn finish(&mut self) {
        if let Some(id) = self.id.take() {
            self.control.finish_request(id);
        }
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        if !self.keep_alive {
            self.finish();
        }
    }
}

#[derive(Clone, Copy)]
enum DeadlineKind {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeadlineBodyState {
    Open,
    Ended,
    Failed,
}

/// A frame-preserving body wrapper with an absolute deadline and, for
/// responses, the connection guard that returns the socket to idle when the
/// body is finished. Polling frames rather than a data stream keeps trailers
/// and their ordering intact.
///
/// While open, the deadline has priority over the inner body. Observing inner
/// end moves to `Ended`; returning a timeout or inner body error moves to
/// `Failed` after that first error. Both states are terminal: every later poll
/// returns `None`, the deadline is cleared, and the guard has finished. In
/// particular, errors are neither cloned nor emitted repeatedly. Dropping an
/// open body still finishes its guard through `RequestGuard::drop`.
struct DeadlineBody {
    inner: Pin<Box<Body>>,
    deadline: Option<Pin<Box<Sleep>>>,
    kind: DeadlineKind,
    guard: Option<RequestGuard>,
    state: DeadlineBodyState,
}

impl DeadlineBody {
    fn new(
        body: Body,
        deadline: Option<Instant>,
        kind: DeadlineKind,
        guard: Option<RequestGuard>,
    ) -> Self {
        Self {
            inner: Box::pin(body),
            deadline: deadline.map(|deadline| Box::pin(tokio::time::sleep_until(deadline))),
            kind,
            guard,
            state: DeadlineBodyState::Open,
        }
    }

    fn terminate(&mut self, state: DeadlineBodyState) {
        debug_assert_eq!(self.state, DeadlineBodyState::Open);
        debug_assert!(state != DeadlineBodyState::Open);
        self.state = state;
        self.deadline = None;
        if let Some(mut guard) = self.guard.take() {
            guard.finish();
        }
    }

    fn deadline_expired(&self) -> bool {
        // `Sleep::is_elapsed` is false until the sleep is first polled, so
        // compare its absolute deadline to keep hints correct before polling.
        self.deadline
            .as_ref()
            .is_some_and(|deadline| deadline.deadline() <= Instant::now())
    }
}

impl HttpBody for DeadlineBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.state != DeadlineBodyState::Open {
            return Poll::Ready(None);
        }

        if let Some(deadline) = this.deadline.as_mut()
            && deadline.as_mut().poll(cx).is_ready()
        {
            let message = match this.kind {
                DeadlineKind::Read => "HTTP request body read timeout",
                DeadlineKind::Write => "HTTP response body write timeout",
            };
            let error = axum::Error::new(io::Error::new(io::ErrorKind::TimedOut, message));
            this.terminate(DeadlineBodyState::Failed);
            return Poll::Ready(Some(Err(error)));
        }

        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(None) => {
                this.terminate(DeadlineBodyState::Ended);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.terminate(DeadlineBodyState::Failed);
                Poll::Ready(Some(Err(error)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        if self.state != DeadlineBodyState::Open {
            return true;
        }
        // An expired open wrapper will return one timeout, even when its inner
        // body is empty, so it must not advertise end before that error.
        !self.deadline_expired() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.state != DeadlineBodyState::Open {
            return SizeHint::with_exact(0);
        }
        if self.deadline_expired() {
            // The next item is an error, not a known number of data bytes.
            return SizeHint::default();
        }
        self.inner.size_hint()
    }
}

fn deadline_body(
    body: Body,
    deadline: Option<Instant>,
    kind: DeadlineKind,
    guard: Option<RequestGuard>,
) -> Body {
    Body::new(DeadlineBody::new(body, deadline, kind, guard))
}

#[derive(Clone, Copy, Debug)]
struct RequestClass {
    websocket: bool,
    sse: bool,
    long_running: bool,
    has_body: bool,
}

impl RequestClass {
    fn from_request(request: &Request) -> Self {
        let websocket = super::canonicalization::is_websocket(request);
        let path = request.uri().path();
        let accepts_sse = request
            .headers()
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().starts_with("text/event-stream"))
            });
        let follow_logs = path.ends_with("/startup-logs")
            && request
                .uri()
                .query()
                .is_some_and(|query| query.split('&').any(|part| part == "follow=true"));
        let known_stream = path.ends_with("/events")
            || path.ends_with("/agent-events")
            || path.ends_with("/notifications/stream")
            || path.ends_with("/fleet-build-updates")
            || path.ends_with("/listening-ports/watch")
            || follow_logs;
        let sse = accepts_sse || known_stream;
        let content_length = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > 0);
        let chunked = request.headers().contains_key(header::TRANSFER_ENCODING);
        let multipart = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("multipart/form-data"));
        Self {
            websocket,
            sse,
            long_running: websocket || sse,
            has_body: !websocket && (content_length || chunked || multipart),
        }
    }
}

/// Request/response deadline middleware. The connection control extension is
/// installed by [`serve_listener`]; direct router tests simply get the body and
/// handler deadlines without socket deadlines.
pub async fn http_timeouts(
    State(timeouts): State<HttpTimeouts>,
    request: Request,
    next: Next,
) -> Response {
    if timeouts.read.is_none() && timeouts.write.is_none() && timeouts.idle.is_none() {
        return next.run(request).await;
    }
    let class = RequestClass::from_request(&request);
    let control = request.extensions().get::<ConnectionControl>().cloned();
    let mut guard = control.map(|control| RequestGuard::new(control, class.has_body));
    if class.websocket || class.sse {
        if let Some(guard) = guard.as_mut() {
            guard.mark_exempt();
        }
    }

    let read_deadline = if class.has_body && !class.websocket {
        timeouts.read.map(|duration| Instant::now() + duration)
    } else {
        None
    };
    let (parts, body) = request.into_parts();
    let request = if let Some(deadline) = read_deadline {
        Request::from_parts(
            parts,
            deadline_body(body, Some(deadline), DeadlineKind::Read, None),
        )
    } else {
        Request::from_parts(parts, body)
    };

    let write_deadline = if class.websocket || class.sse {
        None
    } else {
        timeouts.write.map(|duration| Instant::now() + duration)
    };
    let mut response = if let Some(deadline) = write_deadline {
        match tokio::time::timeout_at(deadline, next.run(request)).await {
            Ok(response) => response,
            Err(_) => {
                if let Some(guard) = guard.as_mut() {
                    guard.finish();
                }
                return timeout_response(StatusCode::GATEWAY_TIMEOUT);
            }
        }
    } else {
        next.run(request).await
    };

    let switching_protocols = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching_protocols {
        if let Some(guard) = guard.as_mut() {
            guard.mark_exempt();
            guard.keep_alive();
        }
        return response;
    }

    preserve_content_length(&mut response);
    let streaming = is_streaming_response(&response, class);
    if streaming {
        if guard.is_none() {
            return response;
        }
        if let Some(guard) = guard.as_mut() {
            guard.mark_exempt();
        }
        return response.map(|body| {
            deadline_body(body, None, DeadlineKind::Write, guard)
        });
    }

    // An SSE/WebSocket request can receive an ordinary error response. Re-arm
    // finite deadlines for that response instead of leaving the connection
    // permanently exempt.
    if let Some(guard) = guard.as_mut() {
        guard.set_exempt(false);
    }
    if write_deadline.is_none() && (timeouts.idle.is_none() || guard.is_none()) {
        if let Some(guard) = guard.as_mut() {
            guard.finish();
        }
        return response;
    }
    response.map(|body| {
        deadline_body(body, write_deadline, DeadlineKind::Write, guard)
    })
}

fn preserve_content_length(response: &mut Response) {
    if response.headers().contains_key(header::CONTENT_LENGTH) {
        return;
    }
    let Some(length) = response.body().size_hint().exact() else {
        return;
    };
    if let Ok(value) = header::HeaderValue::from_str(&length.to_string()) {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, value);
    }
}

fn is_streaming_response(response: &Response, class: RequestClass) -> bool {
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let no_buffer = response
        .headers()
        .get("x-accel-buffering")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("no"));
    content_type.starts_with("text/event-stream")
        || no_buffer
        || (class.long_running
            && !class.websocket
            && response.status().is_success()
            && !response.headers().contains_key(header::CONTENT_LENGTH))
}

fn timeout_response(status: StatusCode) -> Response {
    let mut response = Response::new(Body::from("HTTP request timeout"));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// Listener wrapper which attaches one timeout controller to each accepted
/// socket. Axum retains ownership of the actual serving and shutdown loops.
struct TimeoutListener<L> {
    inner: L,
    timeouts: HttpTimeouts,
}

impl<L> axum::serve::Listener for TimeoutListener<L>
where
    L: axum::serve::Listener,
{
    type Io = TimeoutIo<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, address) = self.inner.accept().await;
        let control = ConnectionControl::new();
        (
            TimeoutIo::new(io, control, self.timeouts.clone()),
            address,
        )
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Make-service wrapper for the concrete axum Router used by the server. It
/// adds the same `ConnectInfo<SocketAddr>` that axum's standard connector adds,
/// plus the per-connection timeout state and redirect-only marker.
#[derive(Clone)]
struct TimeoutMakeService {
    app: Router,
    redirect_only: bool,
}

impl<'a, L> Service<axum::serve::IncomingStream<'a, TimeoutListener<L>>>
    for TimeoutMakeService
where
    L: axum::serve::Listener<Addr = SocketAddr>,
{
    type Response = ConnectionService<Router>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(
        &mut self,
        stream: axum::serve::IncomingStream<'a, TimeoutListener<L>>,
    ) -> Self::Future {
        let remote_addr = *stream.remote_addr();
        let control = stream.io().control().clone();
        let app = self
            .app
            .clone()
            .layer(axum::Extension(ConnectInfo(remote_addr)));
        std::future::ready(Ok(ConnectionService {
            inner: app,
            control,
            redirect_only: self.redirect_only,
        }))
    }
}

#[derive(Clone)]
struct ConnectionService<S> {
    inner: S,
    control: ConnectionControl,
    redirect_only: bool,
}

impl<S> Service<Request> for ConnectionService<S>
where
    S: Service<Request>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request) -> Self::Future {
        request.extensions_mut().insert(self.control.clone());
        if self.redirect_only {
            request.extensions_mut().insert(RedirectOnly);
        }
        self.inner.call(request)
    }
}

/// Serve one axum listener with timeout wrappers. TLS remains in the existing
/// RustlsListener; HTTP/1, HTTP/2, upgrades, and graceful shutdown stay in
/// axum's own serving implementation.
pub(crate) async fn serve_listener<L, F>(
    listener: L,
    app: Router,
    timeouts: HttpTimeouts,
    redirect_only: bool,
    graceful: F,
) -> io::Result<()>
where
    L: axum::serve::Listener<Addr = SocketAddr>,
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TimeoutListener {
        inner: listener,
        timeouts,
    };
    let make_service = TimeoutMakeService {
        app,
        redirect_only,
    };
    axum::serve(listener, make_service)
        .with_graceful_shutdown(graceful)
        .await
}

/// Tokio IO wrapper implementing the socket-side deadlines. Timers are boxed
/// so the wrapper remains `Unpin` for Hyper's connection API.
struct TimeoutIo<S> {
    inner: S,
    control: ConnectionControl,
    config: HttpTimeouts,
    phase: Phase,
    configured: bool,
    header_enabled: bool,
    read_enabled: bool,
    write_enabled: bool,
    idle_enabled: bool,
    header_deadline: Option<Pin<Box<Sleep>>>,
    read_deadline: Option<Pin<Box<Sleep>>>,
    write_deadline: Option<Pin<Box<Sleep>>>,
    idle_deadline: Option<Pin<Box<Sleep>>>,
}

impl<S> TimeoutIo<S> {
    fn control(&self) -> &ConnectionControl {
        &self.control
    }

    fn new(inner: S, control: ConnectionControl, config: HttpTimeouts) -> Self {
        let phase = control.phase();
        let mut this = Self {
            inner,
            control,
            config,
            phase: Phase::Idle,
            configured: false,
            header_enabled: false,
            read_enabled: false,
            write_enabled: false,
            idle_enabled: false,
            header_deadline: None,
            read_deadline: None,
            write_deadline: None,
            idle_deadline: None,
        };
        this.set_phase(phase);
        this
    }

    fn sync_phase(&mut self) {
        let phase = self.control.phase();
        if phase != self.phase || !self.configured {
            self.set_phase(phase);
        }
    }

    fn set_phase(&mut self, phase: Phase) {
        if self.configured && phase == self.phase {
            return;
        }
        self.phase = phase;
        self.configured = true;
        self.header_enabled = phase == Phase::Header;
        self.read_enabled = phase == Phase::ActiveRead;
        self.write_enabled = phase != Phase::Exempt;
        self.idle_enabled = matches!(phase, Phase::Header | Phase::Idle);
        self.header_deadline = None;
        self.read_deadline = None;
        self.write_deadline = None;
        self.idle_deadline = None;
        if self.header_enabled {
            if let Some(duration) = self.config.read {
                arm(&mut self.header_deadline, duration);
            }
        }
        if self.idle_enabled {
            if let Some(duration) = self.config.idle {
                arm(&mut self.idle_deadline, duration);
            }
        }
    }

    fn reset_idle(&mut self) {
        if self.idle_enabled {
            if let Some(duration) = self.config.idle {
                arm(&mut self.idle_deadline, duration);
            }
        }
    }

    fn poll_read_timers(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if self.header_enabled
            && poll_optional_sleep(&mut self.header_deadline, cx).is_ready()
        {
            return Some(timeout_error("HTTP read header timeout"));
        }
        if self.read_enabled && poll_optional_sleep(&mut self.read_deadline, cx).is_ready() {
            return Some(timeout_error("HTTP request body read timeout"));
        }
        if self.idle_enabled && poll_optional_sleep(&mut self.idle_deadline, cx).is_ready() {
            return Some(timeout_error("HTTP idle connection timeout"));
        }
        None
    }

    fn poll_write_timers(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if self.write_enabled && poll_optional_sleep(&mut self.write_deadline, cx).is_ready() {
            return Some(timeout_error("HTTP response write timeout"));
        }
        if self.idle_enabled && poll_optional_sleep(&mut self.idle_deadline, cx).is_ready() {
            return Some(timeout_error("HTTP idle connection timeout"));
        }
        None
    }

    fn write_poll_done<T>(
        &mut self,
        result: &Poll<io::Result<T>>,
        cx: &mut Context<'_>,
    ) -> Option<io::Error> {
        match result {
            Poll::Ready(_) => {
                self.write_deadline = None;
                self.reset_idle();
                None
            }
            Poll::Pending => {
                if self.write_enabled && self.write_deadline.is_none() {
                    if let Some(duration) = self.config.write {
                        arm(&mut self.write_deadline, duration);
                    }
                }
                if self.idle_enabled && self.idle_deadline.is_none() {
                    if let Some(duration) = self.config.idle {
                        arm(&mut self.idle_deadline, duration);
                    }
                }
                self.poll_write_timers(cx)
            }
        }
    }
}

impl<S> AsyncRead for TimeoutIo<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.sync_phase();
        if let Some(error) = self.poll_read_timers(cx) {
            return Poll::Ready(Err(error));
        }
        let filled_before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                self.read_deadline = None;
                if buf.filled().len() > filled_before {
                    self.control.note_read();
                    self.reset_idle();
                    self.sync_phase();
                }
            }
            Poll::Ready(Err(_)) => {}
            Poll::Pending => {
                if self.read_enabled && self.read_deadline.is_none() {
                    if let Some(duration) = self.config.read {
                        arm(&mut self.read_deadline, duration);
                    }
                }
                if self.idle_enabled && self.idle_deadline.is_none() {
                    if let Some(duration) = self.config.idle {
                        arm(&mut self.idle_deadline, duration);
                    }
                }
                if let Some(error) = self.poll_read_timers(cx) {
                    return Poll::Ready(Err(error));
                }
            }
        }
        result
    }
}

impl<S> AsyncWrite for TimeoutIo<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.sync_phase();
        if let Some(error) = self.poll_write_timers(cx) {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Some(error) = self.write_poll_done(&result, cx) {
            return Poll::Ready(Err(error));
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sync_phase();
        if let Some(error) = self.poll_write_timers(cx) {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        if let Some(error) = self.write_poll_done(&result, cx) {
            return Poll::Ready(Err(error));
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sync_phase();
        if let Some(error) = self.poll_write_timers(cx) {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        if let Some(error) = self.write_poll_done(&result, cx) {
            return Poll::Ready(Err(error));
        }
        result
    }
}

fn arm(sleep: &mut Option<Pin<Box<Sleep>>>, duration: Duration) {
    let deadline = Instant::now() + duration;
    if let Some(sleep) = sleep {
        sleep.as_mut().reset(deadline);
    } else {
        *sleep = Some(Box::pin(tokio::time::sleep_until(deadline)));
    }
}

fn poll_optional_sleep(sleep: &mut Option<Pin<Box<Sleep>>>, cx: &mut Context<'_>) -> Poll<()> {
    match sleep {
        Some(sleep) => sleep.as_mut().poll(cx),
        None => Poll::Pending,
    }
}

fn timeout_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        routing::{get, post},
    };
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    fn config(read: u64, write: u64, idle: u64) -> HttpTimeouts {
        HttpTimeouts {
            read: (read > 0).then(|| Duration::from_millis(read)),
            write: (write > 0).then(|| Duration::from_millis(write)),
            idle: (idle > 0).then(|| Duration::from_millis(idle)),
        }
    }

    struct TestBody {
        frames: VecDeque<Result<Frame<Bytes>, io::Error>>,
        size_hint: SizeHint,
    }

    impl TestBody {
        fn new(frames: Vec<Result<Frame<Bytes>, io::Error>>) -> Self {
            Self {
                frames: frames.into_iter().collect(),
                size_hint: SizeHint::default(),
            }
        }
    }

    impl HttpBody for TestBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.get_mut().frames.pop_front())
        }

        fn is_end_stream(&self) -> bool {
            self.frames.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            self.size_hint
        }
    }

    fn data_frame(value: &'static [u8]) -> Result<Frame<Bytes>, io::Error> {
        Ok(Frame::data(Bytes::from_static(value)))
    }

    fn trailer_frame() -> Result<Frame<Bytes>, io::Error> {
        let mut trailers = header::HeaderMap::new();
        trailers.insert(
            header::HeaderName::from_static("x-trailer"),
            header::HeaderValue::from_static("preserved"),
        );
        Ok(Frame::trailers(trailers))
    }

    fn data_and_trailers() -> Body {
        Body::new(TestBody::new(vec![
            data_frame(b"one"),
            data_frame(b"two"),
            trailer_frame(),
        ]))
    }

    async fn next_frame<B>(body: &mut B) -> Option<Result<Frame<Bytes>, B::Error>>
    where
        B: HttpBody<Data = Bytes> + Unpin,
    {
        std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
    }

    async fn assert_next_data<B>(body: &mut B, expected: &'static [u8])
    where
        B: HttpBody<Data = Bytes> + Unpin,
        B::Error: std::fmt::Debug,
    {
        let frame = next_frame(body)
            .await
            .expect("data frame")
            .expect("successful data frame");
        assert_eq!(frame.data_ref().map(|data| &data[..]), Some(expected));
    }

    async fn assert_next_trailers<B>(body: &mut B)
    where
        B: HttpBody<Data = Bytes> + Unpin,
        B::Error: std::fmt::Debug,
    {
        let trailers = next_frame(body)
            .await
            .expect("trailer frame")
            .expect("successful trailer frame")
            .into_trailers()
            .expect("trailers after data");
        assert_eq!(
            trailers
                .get("x-trailer")
                .and_then(|value| value.to_str().ok()),
            Some("preserved")
        );
    }

    async fn assert_data_then_trailers<B>(body: &mut B)
    where
        B: HttpBody<Data = Bytes> + Unpin,
        B::Error: std::fmt::Debug,
    {
        assert_next_data(body, b"one").await;
        assert_next_data(body, b"two").await;
        assert_next_trailers(body).await;
        assert!(next_frame(body).await.is_none(), "body must end");
    }

    fn guarded_body(control: &ConnectionControl, body: Body) -> Body {
        deadline_body(
            body,
            None,
            DeadlineKind::Write,
            Some(RequestGuard::new(control.clone(), false)),
        )
    }

    fn guarded_deadline_body(
        control: &ConnectionControl,
        body: Body,
        deadline: Option<Instant>,
    ) -> (DeadlineBody, u64) {
        let guard = RequestGuard::new(control.clone(), false);
        let id = guard.id.expect("new guard must have a request ID");
        (
            DeadlineBody::new(body, deadline, DeadlineKind::Write, Some(guard)),
            id,
        )
    }

    fn expect_io_error(error: axum::Error) -> io::Error {
        *error
            .into_inner()
            .downcast::<io::Error>()
            .expect("body error must retain its io error")
    }

    #[test]
    fn all_advertised_timeouts_are_projected_and_zero_means_disabled() {
        let resolved = HttpTimeouts::from_config(&libredev_config::HttpConfig {
            read_timeout: Some(Duration::from_secs(1)),
            write_timeout: Some(Duration::from_secs(2)),
            idle_timeout: Some(Duration::from_secs(3)),
            ..libredev_config::HttpConfig::default()
        });
        assert_eq!(resolved.read(), Some(Duration::from_secs(1)));
        assert_eq!(resolved.write(), Some(Duration::from_secs(2)));
        assert_eq!(resolved.idle(), Some(Duration::from_secs(3)));
        let disabled = HttpTimeouts::from_config(&libredev_config::HttpConfig {
            read_timeout: Some(Duration::ZERO),
            write_timeout: Some(Duration::ZERO),
            idle_timeout: Some(Duration::ZERO),
        });
        assert_eq!(disabled.read(), None);
        assert_eq!(disabled.write(), None);
        assert_eq!(disabled.idle(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_headers_are_bounded() {
        let (client, server) = tokio::io::duplex(64);
        let control = ConnectionControl::new();
        let mut io = TimeoutIo::new(server, control, config(50, 0, 0));
        let read = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            io.read(&mut byte).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(60)).await;
        let error = read.await.expect("task").expect_err("header must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(client);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_request_body_is_bounded() {
        let (_client, server) = tokio::io::duplex(64);
        let control = ConnectionControl::new();
        let id = control.begin_request(true);
        let mut io = TimeoutIo::new(server, control.clone(), config(50, 0, 0));
        let read = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            io.read(&mut byte).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(60)).await;
        let error = read.await.expect("task").expect_err("body must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        control.finish_request(id);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_clients_are_bounded_between_requests() {
        let (_client, server) = tokio::io::duplex(64);
        let control = ConnectionControl::new();
        let id = control.begin_request(false);
        control.finish_request(id);
        let mut io = TimeoutIo::new(server, control, config(0, 0, 50));
        let read = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            io.read(&mut byte).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(60)).await;
        let error = read.await.expect("task").expect_err("idle client must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writes_are_bounded() {
        let (_client, server) = tokio::io::duplex(1);
        let control = ConnectionControl::new();
        let id = control.begin_request(false);
        let mut io = TimeoutIo::new(server, control.clone(), config(0, 50, 0));
        let write = tokio::spawn(async move { io.write_all(&[1, 2, 3]).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(60)).await;
        let error = write.await.expect("task").expect_err("write must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        control.finish_request(id);
    }

    #[tokio::test(start_paused = true)]
    async fn websocket_and_stream_phases_disable_socket_deadlines() {
        let control = ConnectionControl::new();
        let id = control.begin_request(false);
        assert_eq!(control.phase(), Phase::Active);
        control.set_exempt(id, true);
        assert_eq!(control.phase(), Phase::Exempt);
        let (_client, server) = tokio::io::duplex(64);
        let mut io = TimeoutIo::new(server, control.clone(), config(1, 1, 1));
        io.sync_phase();
        assert!(!io.read_enabled && !io.write_enabled && !io.idle_enabled);
        control.finish_request(id);
    }

    async fn assert_body_deadline(kind: DeadlineKind, expected_message: &'static str) {
        let body = Body::from_stream(futures_util::stream::pending::<Result<Bytes, io::Error>>());
        let mut body = DeadlineBody::new(
            body,
            Some(Instant::now() + Duration::from_millis(10)),
            kind,
            None,
        );
        let task = tokio::spawn(async move { next_frame(&mut body).await });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(20)).await;
        let error = task
            .await
            .expect("body task")
            .expect("timeout frame")
            .expect_err("body must time out");
        let error = error
            .into_inner()
            .downcast::<io::Error>()
            .expect("timeout must retain its io error");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), expected_message);
    }

    #[tokio::test(start_paused = true)]
    async fn read_and_write_body_deadlines_are_enforced() {
        assert_body_deadline(DeadlineKind::Read, "HTTP request body read timeout").await;
        assert_body_deadline(DeadlineKind::Write, "HTTP response body write timeout").await;
    }

    #[tokio::test(start_paused = true)]
    async fn poll_after_inner_end_is_none_before_and_after_deadline() {
        let control = ConnectionControl::new();
        let (mut body, id) = guarded_deadline_body(
            &control,
            Body::empty(),
            Some(Instant::now() + Duration::from_millis(10)),
        );

        assert!(next_frame(&mut body).await.is_none());
        assert_eq!(body.state, DeadlineBodyState::Ended);
        assert!(body.deadline.is_none());
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert_eq!(control.finish_count(id), 1);

        assert!(next_frame(&mut body).await.is_none());
        tokio::time::advance(Duration::from_millis(20)).await;
        assert!(next_frame(&mut body).await.is_none());
        assert_eq!(control.finish_count(id), 1);
        drop(body);
        assert_eq!(control.finish_count(id), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_poll_after_timeout_is_none_and_guard_finishes_once() {
        let control = ConnectionControl::new();
        let inner = Body::from_stream(futures_util::stream::pending::<Result<Bytes, io::Error>>());
        let (mut body, id) = guarded_deadline_body(
            &control,
            inner,
            Some(Instant::now() + Duration::from_millis(10)),
        );
        tokio::time::advance(Duration::from_millis(20)).await;
        assert!(!body.is_end_stream());

        let error = next_frame(&mut body)
            .await
            .expect("timeout frame")
            .expect_err("body must time out");
        let error = expect_io_error(error);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "HTTP response body write timeout");
        assert_eq!(body.state, DeadlineBodyState::Failed);
        assert!(body.deadline.is_none());
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert_eq!(control.finish_count(id), 1);

        assert!(next_frame(&mut body).await.is_none());
        assert!(next_frame(&mut body).await.is_none());
        tokio::time::advance(Duration::from_millis(20)).await;
        assert!(next_frame(&mut body).await.is_none());
        assert_eq!(control.finish_count(id), 1);
        drop(body);
        assert_eq!(control.finish_count(id), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_poll_after_body_error_is_none_and_guard_finishes_once() {
        let control = ConnectionControl::new();
        let inner = Body::new(TestBody::new(vec![
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "body failed",
            )),
            data_frame(b"must not follow an error"),
        ]));
        let (mut body, id) = guarded_deadline_body(
            &control,
            inner,
            Some(Instant::now() + Duration::from_millis(10)),
        );

        let error = next_frame(&mut body)
            .await
            .expect("error frame")
            .expect_err("inner body must fail");
        let error = expect_io_error(error);
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "body failed");
        assert_eq!(body.state, DeadlineBodyState::Failed);
        assert!(body.deadline.is_none());
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert_eq!(control.finish_count(id), 1);

        assert!(next_frame(&mut body).await.is_none());
        tokio::time::advance(Duration::from_millis(20)).await;
        assert!(next_frame(&mut body).await.is_none());
        assert_eq!(control.finish_count(id), 1);
        drop(body);
        assert_eq!(control.finish_count(id), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_empty_body_hint_agrees_with_timeout_then_terminal_none() {
        let mut body = DeadlineBody::new(
            Body::empty(),
            Some(Instant::now() + Duration::from_millis(10)),
            DeadlineKind::Read,
            None,
        );
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));

        tokio::time::advance(Duration::from_millis(20)).await;
        assert!(!body.is_end_stream());
        let hint = body.size_hint();
        assert_eq!(hint.lower(), 0);
        assert_eq!(hint.upper(), None);
        assert_eq!(hint.exact(), None);

        let error = next_frame(&mut body)
            .await
            .expect("timeout frame")
            .expect_err("expired open wrapper must time out");
        let error = expect_io_error(error);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "HTTP request body read timeout");
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(next_frame(&mut body).await.is_none());
    }

    #[tokio::test]
    async fn hints_transition_from_inner_to_terminal_wrapper_state() {
        let inner = TestBody {
            frames: vec![data_frame(b"one")].into_iter().collect(),
            size_hint: SizeHint::with_exact(3),
        };
        let mut body = DeadlineBody::new(
            Body::new(inner),
            None,
            DeadlineKind::Read,
            None,
        );
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(3));

        assert_next_data(&mut body, b"one").await;
        assert!(body.is_end_stream(), "inner hint is delegated while open");
        assert!(next_frame(&mut body).await.is_none());
        assert_eq!(body.state, DeadlineBodyState::Ended);
        assert!(body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(next_frame(&mut body).await.is_none());
        assert_eq!(body.size_hint().exact(), Some(0));
    }

    #[tokio::test]
    async fn guard_finishes_exactly_once_when_open_body_is_dropped() {
        let control = ConnectionControl::new();
        let (mut body, id) = guarded_deadline_body(&control, data_and_trailers(), None);
        assert_next_data(&mut body, b"one").await;
        assert_eq!(control.finish_count(id), 0);
        drop(body);
        assert_eq!(control.finish_count(id), 1);
        assert_eq!(control.phase(), Phase::Idle);
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_wrapper_preserves_data_then_trailers() {
        let mut body = DeadlineBody::new(
            data_and_trailers(),
            Some(Instant::now() + Duration::from_secs(60)),
            DeadlineKind::Read,
            None,
        );
        assert_data_then_trailers(&mut body).await;
        assert_eq!(body.state, DeadlineBodyState::Ended);
        assert!(next_frame(&mut body).await.is_none());
    }

    #[tokio::test]
    async fn request_read_wrapper_preserves_data_then_trailers() {
        let app = Router::new()
            .route("/upload", post(|request: Request| async move {
                let mut body = request.into_body();
                assert_data_then_trailers(&mut body).await;
                StatusCode::NO_CONTENT
            }))
            .layer(axum::middleware::from_fn_with_state(
                config(1_000, 0, 0),
                http_timeouts,
            ));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/upload")
                    .header(header::TRANSFER_ENCODING, "chunked")
                    .body(data_and_trailers())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn response_write_wrapper_preserves_data_then_trailers() {
        let app = Router::new()
            .route("/download", get(|| async { Response::new(data_and_trailers()) }))
            .layer(axum::middleware::from_fn_with_state(
                config(0, 1_000, 0),
                http_timeouts,
            ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/download")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let mut body = response.into_body();
        assert_data_then_trailers(&mut body).await;
    }

    #[tokio::test]
    async fn guard_only_wrapper_preserves_frames_and_finishes_at_end() {
        let control = ConnectionControl::new();
        let app = Router::new()
            .route("/download", get(|| async { Response::new(data_and_trailers()) }))
            .layer(axum::middleware::from_fn_with_state(
                config(0, 0, 1_000),
                http_timeouts,
            ));
        let mut request = Request::builder()
            .uri("/download")
            .body(Body::empty())
            .expect("request");
        request.extensions_mut().insert(control.clone());
        let response = app.oneshot(request).await.expect("response");
        assert_eq!(control.phase(), Phase::Active);

        let mut body = response.into_body();
        assert_next_data(&mut body, b"one").await;
        assert_eq!(control.phase(), Phase::Active);
        assert_next_data(&mut body, b"two").await;
        assert_eq!(control.phase(), Phase::Active);
        assert_next_trailers(&mut body).await;
        assert_eq!(control.phase(), Phase::Active);
        assert!(next_frame(&mut body).await.is_none(), "body must end");
        assert_eq!(control.phase(), Phase::Idle);
    }

    #[tokio::test]
    async fn guard_finishes_on_error_and_drop() {
        let error_control = ConnectionControl::new();
        let error_body = Body::new(TestBody::new(vec![
            data_frame(b"one"),
            Err(io::Error::other("body failed")),
            trailer_frame(),
        ]));
        let mut body = guarded_body(&error_control, error_body);
        assert_eq!(error_control.phase(), Phase::Active);
        assert_next_data(&mut body, b"one").await;
        assert_eq!(error_control.phase(), Phase::Active);
        assert!(
            next_frame(&mut body)
                .await
                .expect("error frame")
                .is_err()
        );
        assert_eq!(error_control.phase(), Phase::Idle);

        let drop_control = ConnectionControl::new();
        let mut body = guarded_body(&drop_control, data_and_trailers());
        assert_next_data(&mut body, b"one").await;
        assert_next_data(&mut body, b"two").await;
        assert_next_trailers(&mut body).await;
        assert_eq!(drop_control.phase(), Phase::Active);
        drop(body);
        assert_eq!(drop_control.phase(), Phase::Idle);
    }

    #[tokio::test]
    async fn disabled_timeouts_pass_request_and_response_frames_through() {
        let control = ConnectionControl::new();
        let app = Router::new()
            .route("/echo", post(|request: Request| async move {
                let mut body = request.into_body();
                assert_data_then_trailers(&mut body).await;
                Response::new(data_and_trailers())
            }))
            .layer(axum::middleware::from_fn_with_state(
                config(0, 0, 0),
                http_timeouts,
            ));
        let mut request = Request::builder()
            .method("POST")
            .uri("/echo")
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(data_and_trailers())
            .expect("request");
        request.extensions_mut().insert(control.clone());
        let response = app.oneshot(request).await.expect("response");
        assert_eq!(control.phase(), Phase::Header);
        let mut body = response.into_body();
        assert_data_then_trailers(&mut body).await;
        assert_eq!(control.phase(), Phase::Header);
    }

    #[test]
    fn deadline_body_delegates_size_hint_and_end_stream() {
        let inner = TestBody {
            frames: vec![data_frame(b"one")].into_iter().collect(),
            size_hint: SizeHint::with_exact(3),
        };
        let body = DeadlineBody::new(Body::new(inner), None, DeadlineKind::Read, None);
        assert_eq!(body.size_hint().exact(), Some(3));
        assert!(!body.is_end_stream());

        let empty = DeadlineBody::new(Body::empty(), None, DeadlineKind::Read, None);
        assert!(empty.is_end_stream());
    }

    #[tokio::test]
    async fn healthy_sse_response_is_not_given_a_finite_write_deadline() {
        let app = Router::new()
            .route("/events", get(|| async {
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from_stream(futures_util::stream::pending::<Result<Bytes, io::Error>>()))
                    .expect("response")
            }))
            .layer(axum::middleware::from_fn_with_state(
                config(1, 1, 1),
                http_timeouts,
            ));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/events")
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::CONTENT_TYPE));
    }
}

#[cfg(test)]
mod wire_tests {
    //! Loopback wire tests for the two transports. They intentionally use real
    //! TCP/TLS sockets rather than only calling the middleware in-process.

    use super::*;
    use axum::{
        extract::ws::{Message, WebSocketUpgrade},
        routing::{get, post},
    };
    use futures_util::{SinkExt, stream};
    use rustls::pki_types::ServerName;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use tokio_rustls::TlsConnector;

    trait TestIo: AsyncRead + AsyncWrite + Unpin + Send {}
    impl<T> TestIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
    type BoxIo = Box<dyn TestIo>;

    struct TestServer {
        addr: SocketAddr,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<()>,
        client_config: Option<Arc<rustls::ClientConfig>>,
        // Keeps the generated certificate files alive for the server task.
        _dir: Option<tempfile::TempDir>,
    }

    impl TestServer {
        async fn connect(&self) -> BoxIo {
            let tcp = TcpStream::connect(self.addr).await.expect("connect");
            if let Some(config) = &self.client_config {
                let connector = TlsConnector::from(Arc::clone(config));
                let name = ServerName::try_from("localhost")
                    .expect("localhost server name")
                    .to_owned();
                Box::new(
                    connector
                        .connect(name, tcp)
                        .await
                        .expect("TLS connect"),
                )
            } else {
                Box::new(tcp)
            }
        }

        fn shutdown(mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            self.task.abort();
        }
    }

    fn stream_app() -> Router {
        Router::new()
            .route("/sse", get(|| async {
                let events = stream::iter(vec![Ok::<_, std::convert::Infallible>(
                    Bytes::from_static(b"data: ok\n\n"),
                )])
                .chain(stream::pending());
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from_stream(events))
                    .expect("SSE response")
            }))
            .route("/api/v1/workspaces/id/events", get(|| async {
                let events = stream::iter(vec![Ok::<_, std::convert::Infallible>(
                    Bytes::from_static(b"long-running"),
                )])
                .chain(stream::pending());
                Response::builder()
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from_stream(events))
                    .expect("long stream response")
            }))
            .route("/ws", get(|upgrade: WebSocketUpgrade| async move {
                upgrade.on_upgrade(|mut socket| async move {
                    let _ = socket.send(Message::Text("ok".into())).await;
                    std::future::pending::<()>().await;
                })
            }))
            .route("/api/v1/files", post(|request: Request| async move {
                let bytes = axum::body::to_bytes(request.into_body(), 1024)
                    .await
                    .expect("upload body");
                bytes.len().to_string()
            }))
    }

    fn certificate() -> (
        tempfile::TempDir,
        crate::shutdown::TlsAcceptor,
        Arc<rustls::ClientConfig>,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .expect("CA key");
        let mut ca_params = rcgen::CertificateParams::new(vec!["wire-test-ca".to_owned()])
            .expect("CA params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("CA cert");
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
            .expect("server key");
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("server params");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).expect("server cert");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("certificate");
        std::fs::write(&key_path, key.serialize_pem()).expect("key");
        let acceptor = crate::shutdown::load_tls_acceptor(&cert_path, &key_path).expect("acceptor");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).expect("CA root");
        let provider: Arc<rustls::crypto::CryptoProvider> =
            rustls::crypto::aws_lc_rs::default_provider().into();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[
                &rustls::version::TLS12,
                &rustls::version::TLS13,
            ])
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        (dir, acceptor, Arc::new(client))
    }

    async fn spawn_server(tls: bool) -> TestServer {
        let (dir, acceptor, client_config) = if tls {
            let (dir, acceptor, client) = certificate();
            (Some(dir), Some(acceptor), Some(client))
        } else {
            (None, None, None)
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local address");
        let mut deployment = libredev_config::Deployment::default();
        deployment.access_url = Some(
            url::Url::parse(if tls {
                "https://canonical.example"
            } else {
                "http://canonical.example"
            })
            .expect("access URL"),
        );
        deployment.redirect_to_access_url = false;
        if tls {
            deployment.tls = Some(libredev_config::TlsConfig {
                redirect_http_to_https: false,
                ..libredev_config::TlsConfig::default()
            });
        }
        deployment.http = libredev_config::HttpConfig {
            read_timeout: Some(Duration::from_millis(80)),
            write_timeout: Some(Duration::from_millis(80)),
            idle_timeout: Some(Duration::from_millis(80)),
        };
        let policy = crate::middleware::canonicalization::CanonicalPolicy::from_config(
            &deployment,
        );
        let timeouts = HttpTimeouts::from_config(&deployment.http);
        let app = stream_app()
            .layer(axum::middleware::from_fn_with_state(
                policy,
                crate::middleware::canonicalization::canonicalize,
            ))
            .layer(axum::middleware::from_fn_with_state(
                timeouts.clone(),
                http_timeouts,
            ));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let graceful = async move {
                let _ = stopped.await;
            };
            if let Some(acceptor) = acceptor {
                use axum::serve::ListenerExt;
                let listener = crate::shutdown::RustlsListener::new(listener, acceptor).tap_io(|_| ());
                let app = app.layer(axum::Extension(
                    crate::middleware::security_headers::HttpsRequest,
                ));
                let _ = serve_listener(listener, app, timeouts, false, graceful).await;
            } else {
                let _ = serve_listener(listener, app, timeouts, false, graceful).await;
            }
        });
        TestServer {
            addr,
            stop: Some(stop),
            task,
            client_config,
            _dir: dir,
        }
    }

    async fn read_head(io: &mut BoxIo) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 1024];
        loop {
            let read = io.read(&mut buffer).await.expect("read response head");
            assert!(read > 0, "connection closed before response head");
            bytes.extend_from_slice(&buffer[..read]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                return bytes;
            }
        }
    }

    async fn assert_remains_open(io: &mut BoxIo) {
        let deadline = Instant::now() + Duration::from_millis(180);
        let mut byte = [0_u8; 1];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, io.read(&mut byte)).await {
                Err(_) => return,
                Ok(Ok(0)) => panic!("established stream reached EOF"),
                Ok(Ok(_)) => {
                    // Buffered WebSocket/SSE data is healthy; keep watching for
                    // an EOF rather than mistaking it for a closed connection.
                }
                Ok(Err(error)) => panic!("established stream failed: {error}"),
            }
        }
    }

    async fn check_streams(server: &TestServer) {
        let scheme_host = "canonical.example";

        let mut sse = server.connect().await;
        let request = format!(
            "GET /sse HTTP/1.1\r\nHost: {scheme_host}\r\nConnection: close\r\n\r\n"
        );
        sse.write_all(request.as_bytes())
            .await
            .expect("SSE request");
        let head = read_head(&mut sse).await;
        assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
        assert_remains_open(&mut sse).await;
        drop(sse);

        let mut long = server.connect().await;
        let request = format!(
            "GET /api/v1/workspaces/id/events HTTP/1.1\r\nHost: {scheme_host}\r\nConnection: close\r\n\r\n"
        );
        long.write_all(request.as_bytes())
            .await
            .expect("long stream request");
        let head = read_head(&mut long).await;
        assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
        assert_remains_open(&mut long).await;
        drop(long);

        let mut websocket = server.connect().await;
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {scheme_host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        websocket
            .write_all(request.as_bytes())
            .await
            .expect("WebSocket request");
        let head = read_head(&mut websocket).await;
        assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
        assert_remains_open(&mut websocket).await;
        drop(websocket);

        let mut upload = server.connect().await;
        upload
            .write_all(
                b"POST /api/v1/files HTTP/1.1\r\nHost: canonical.example\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("upload headers");
        upload.write_all(b"te").await.expect("first upload chunk");
        tokio::time::sleep(Duration::from_millis(10)).await;
        upload.write_all(b"st").await.expect("second upload chunk");
        let head = read_head(&mut upload).await;
        assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
    }

    #[tokio::test]
    async fn healthy_streams_and_uploads_on_plain_http() {
        let server = spawn_server(false).await;
        check_streams(&server).await;
        server.shutdown();
    }

    #[tokio::test]
    async fn healthy_streams_and_uploads_on_tls() {
        let server = spawn_server(true).await;
        check_streams(&server).await;
        server.shutdown();
    }
}
