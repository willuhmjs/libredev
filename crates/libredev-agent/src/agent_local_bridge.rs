//! Mesh-side bridge to the agent's own local API (`agent-local.v1`).
//!
//! The server's support-bundle proxy (`GET /agents/{id}/debug/logs`) dials
//! the fixed `agent-local.v1` service over the agent's authenticated mesh
//! connection, and once the dial is accepted it speaks the local API
//! contract verbatim against that stream: the exact request head the unix
//! socket would receive, then the raw reply bytes back. This module is the
//! agent's answering half. Authorization already happened before the
//! stream was handed here: [`crate::mesh::DialVerifier`] checked the
//! grant's signature, identity binding (agent/workspace), live
//! coordination-session nonce, and consumed its `jti` at outer acceptance
//! ([`crate::mesh_attach::AgentDialAuthorizer`]), and the grant scope for
//! this service family is exact-name with no host and no ports — the wire
//! grammar cannot even express a target.
//!
//! Deliberate bounds (a bridge to a privileged in-workspace socket, never
//! a general proxy):
//!
//! * The socket path is decided at construction — the agent's own
//!   `<state_dir>/agent.sock` — and no caller byte selects a host, port,
//!   path, or socket. Nothing here reads the request's `Host:` header or
//!   any other routing material.
//! * Only the exact request shape the server proxy writes is bridged:
//!   `GET /api/v0/debug/logs[?<query>] HTTP/1.1`. Any other method answers
//!   the local contract's honest `405`, any other path (including
//!   traversal-shaped look-alikes) an honest `404`, malformed or oversized
//!   heads an honest `400`/`413` — all without touching the socket. The
//!   forwarded request is *rebuilt* from the validated pieces, so caller
//!   bytes can never inject extra local requests or headers, and no agent
//!   credential ever rides along (the local read needs none: it is the
//!   agent's own surface, and its answers are the only bytes returned).
//! * The `after` cursor obeys the local contract exactly before anything
//!   reaches the socket: at most one `after` key, percent-decoded (`+` is
//!   literal, invalid escapes stay literal and simply fail the RFC 3339
//!   parse), unknown keys ignored. An invalid cursor is an honest `400`
//!   refused at the bridge.
//! * Every hop is bounded and the pump honors backpressure: request and
//!   reply heads carry the local API's own size/line budget; the reply
//!   body is capped at the agent reader's combined ceiling plus a fixed
//!   marker slack. Validation, connect, every read and write (including
//!   refusals, flushing, and shutdown), and the body pump all share one
//!   absolute 50 s deadline kept shorter than the server proxy's exchange
//!   timeout. Overrun or a stuck local API aborts the stream honestly —
//!   the proxy sees a failed read, never a fabricated success. The
//!   completeness authority stays the local API's own
//!   `X-LibreDev-Logs-Truncated` header, copied verbatim;
//!   `# libredev-debuglogs` markers in the body are passed through
//!   informationally.
//! * Immediately after request validation, a peer-death watcher is armed
//!   and raced against connect, local reads/writes, peer writes, body
//!   backpressure, and connection shutdown. A peer that dies mid-exchange
//!   (server cancellation, reconnect, or an epoch stop tearing the mesh
//!   session down) therefore closes the local socket immediately. A
//!   missing or unreachable socket answers `503` — an empty `200` is never
//!   invented.

use std::{path::PathBuf, time::Duration};

use async_trait::async_trait;
use libredev_mesh::{AGENT_LOCAL_API_SERVICE, DialError, DialHandler, IncomingDial};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::{debuglogs::DEBUG_LOGS_COMBINED_MAX_BYTES, localapi::SOCKET_NAME};

/// Same head-size budget as the local API's own `read_head`, applied to
/// both the bridged request head and the local reply head.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Head-line count bound (metadata bound: header count, separate from
/// the byte bound, so a hostile head is rejected before accumulating).
const MAX_HEAD_LINES: usize = 64;
/// One absolute budget for the complete exchange, including request-head
/// validation, connect, all reads and writes, refusal responses, and the
/// body pump. Kept strictly under the server proxy's 60s
/// `EXCHANGE_TIMEOUT` so the agent always answers or aborts before the
/// proxy abandons the stream on its own. Phase waits never create a fresh
/// budget; they all select on this same instant.
const EXCHANGE_BUDGET: Duration = Duration::from_secs(50);
/// BufReader capacity for the reply-body pump (also the chunk size the
/// pump forwards under backpressure).
const PUMP_BUF_BYTES: usize = 64 * 1024;
/// Streaming cap on local reply body bytes: the agent reader's combined
/// ceiling (100 MiB) plus a fixed slack for truncation marker lines. A
/// local API exceeding this is broken or hostile: the stream is aborted
/// (an honest failure for the proxy), never silently cut into a
/// "complete" answer. The proxy applies its own, much smaller, bound on
/// top; neither ceiling is raised here.
const MAX_BRIDGED_BODY_BYTES: u64 = DEBUG_LOGS_COMBINED_MAX_BYTES + (1 << 20);
/// Exact path the bridge answers — the local API's own debug-log route.
const DEBUG_PATH: &str = crate::localapi::DEBUG_LOGS_PATH;

/// Bridged `after` cursor validity, decided with the local contract's
/// exact parsing rules before anything reaches the socket.
#[derive(Debug, PartialEq, Eq)]
enum CursorQuery {
    /// No `after` key present (or only keys without `=`): newest window.
    Absent,
    /// Exactly one `after` key whose percent-decoded value is RFC 3339.
    Valid,
    /// Duplicate, empty, or unparsable `after`: an honest `400`.
    Invalid,
}

/// Mesh bridge handler for the agent's local API debug-log route. One
/// value is registered on the routing dial host for
/// [`AGENT_LOCAL_API_SERVICE`]; every accepted, authorized session runs on
/// the fixed socket path it was constructed with.
pub struct AgentLocalBridge {
    socket_path: PathBuf,
}

impl AgentLocalBridge {
    /// Bridge to the local API socket of `state_dir`
    /// (`<state_dir>/agent.sock`, the same path [`crate::localapi`]
    /// binds). The path is fixed here and never influenced by dial or
    /// request material.
    #[must_use]
    pub fn for_state_dir(state_dir: &std::path::Path) -> Self {
        Self {
            socket_path: state_dir.join(SOCKET_NAME),
        }
    }
}

impl std::fmt::Debug for AgentLocalBridge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentLocalBridge")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

#[async_trait]
impl DialHandler for AgentLocalBridge {
    fn handles(&self, service: &str) -> bool {
        // Fixed service name only: the family grammar accepts no host or
        // port, and anywhere the local unix socket cannot exist (non-unix
        // targets) the service is simply not served here, so unhandled
        // stays an honest UnknownService refusal like an older agent.
        cfg!(unix) && service == AGENT_LOCAL_API_SERVICE
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        #[cfg(unix)]
        return self.bridge(dial).await;
        #[cfg(not(unix))]
        {
            let _ = dial;
            Err(DialError::unavailable(
                "the agent local API socket is not available on this platform",
            ))
        }
    }
}

#[cfg(unix)]
impl AgentLocalBridge {
    /// Run one bridged exchange: bounded strict request head, rebuild,
    /// fixed-socket forward, verbatim bounded reply, backpressured pump.
    async fn bridge(&self, dial: IncomingDial) -> Result<(), DialError> {
        let deadline = tokio::time::Instant::now() + EXCHANGE_BUDGET;
        let IncomingDial { stream, .. } = dial;
        let peer = stream.into_byte_stream();
        run_exchange(
            peer,
            || tokio::net::UnixStream::connect(&self.socket_path),
            deadline,
        )
        .await
    }
}

/// Why a phase wait stopped before its I/O completed. Every phase uses the
/// same absolute deadline; `PeerCancelled` is available only after request
/// validation has armed the watcher.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExchangeInterrupt {
    Deadline,
    PeerCancelled,
}

#[cfg(unix)]
fn interruption_result(interrupt: ExchangeInterrupt) -> Result<(), DialError> {
    match interrupt {
        ExchangeInterrupt::Deadline => Err(DialError::Timeout),
        ExchangeInterrupt::PeerCancelled => Ok(()),
    }
}

/// Wait for one pre-validation phase without creating a new time budget.
#[cfg(unix)]
async fn await_phase<F>(
    phase: F,
    deadline: tokio::time::Instant,
) -> Result<F::Output, ExchangeInterrupt>
where
    F: std::future::Future,
{
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => Err(ExchangeInterrupt::Deadline),
        output = phase => Ok(output),
    }
}

/// Race one post-validation phase against both peer cancellation and the
/// single enclosing exchange deadline. In particular, peer `write_all`,
/// flush, and shutdown use this helper so backpressure cannot hide either
/// cancellation or deadline expiry.
#[cfg(unix)]
async fn await_monitored_phase<F, D>(
    phase: F,
    deadline: tokio::time::Instant,
    peer_death: &mut D,
) -> Result<F::Output, ExchangeInterrupt>
where
    F: std::future::Future,
    D: std::future::Future<Output = ()> + Unpin,
{
    tokio::select! {
        biased;
        () = peer_death => Err(ExchangeInterrupt::PeerCancelled),
        _ = tokio::time::sleep_until(deadline) => Err(ExchangeInterrupt::Deadline),
        output = phase => Ok(output),
    }
}

/// Transport-independent exchange core. Production supplies the fixed
/// Unix-socket connector; unit tests supply in-memory duplex streams or a
/// pending connector. No phase below has an independent timeout.
#[cfg(unix)]
// Keep the single-deadline state machine auditable in one place.
#[allow(clippy::too_many_lines)]
async fn run_exchange<P, L, C, F>(
    peer: P,
    connect: C,
    deadline: tokio::time::Instant,
) -> Result<(), DialError>
where
    P: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    C: FnOnce() -> F,
    F: std::future::Future<Output = std::io::Result<L>>,
{
    let (peer_read, mut peer_write) = tokio::io::split(peer);
    let mut peer_reader = BufReader::new(peer_read);

    // 1. Request-head read and validation consume the same absolute budget
    //    as every later phase. Explicit contract errors keep their local
    //    API status mapping; deadline expiry is an honest dial timeout.
    let head = match await_phase(read_head_text(&mut peer_reader), deadline).await {
        Ok(Ok(head)) => head,
        Ok(Err((status, body))) => {
            return refuse(&mut peer_write, status, body, deadline).await;
        }
        Err(interrupt) => return interruption_result(interrupt),
    };
    let validated = parse_local_request(&head);
    drop(head);

    // 2. Arm cancellation immediately after validation. The proxy sends
    //    nothing after its request, so the first read completion (EOF,
    //    reset, or an unexpected follow-up byte) ends the exchange. Using
    //    the same BufReader also observes any read-ahead bytes already
    //    buffered while parsing the request head.
    let peer_death = async move {
        let mut sink = [0_u8; 4096];
        let _ = peer_reader.read(&mut sink).await;
    };
    tokio::pin!(peer_death);

    let query = match validated {
        Ok(query) => query,
        Err((status, body)) => {
            return refuse_monitored(
                &mut peer_write,
                status,
                body,
                deadline,
                &mut peer_death,
            )
            .await;
        }
    };

    // 3. The agent's own fixed socket. Nothing on this path consults
    //    caller bytes for the destination.
    let connected = match await_monitored_phase(connect(), deadline, &mut peer_death).await {
        Ok(connected) => connected,
        Err(interrupt) => return interruption_result(interrupt),
    };
    let mut local = match connected {
        Ok(stream) => stream,
        Err(_) => {
            return refuse_monitored(
                &mut peer_write,
                503,
                "the agent local API is not reachable\n",
                deadline,
                &mut peer_death,
            )
            .await;
        }
    };

    // 4. Forward the rebuilt request. No caller header and no credential
    //    rides along. A blocked local write is cancellable too.
    let request = build_local_request(query.as_deref());
    let written = match await_monitored_phase(
        async {
            local.write_all(&request).await?;
            local.flush().await
        },
        deadline,
        &mut peer_death,
    )
    .await
    {
        Ok(written) => written,
        Err(interrupt) => return interruption_result(interrupt),
    };
    if written.is_err() {
        return refuse_monitored(
            &mut peer_write,
            503,
            "the agent local API closed the request\n",
            deadline,
            &mut peer_death,
        )
        .await;
    }

    // 5. The local reply head, bounded, forwarded verbatim. The
    //    completeness authority is the local API's own header; the bridge
    //    neither invents nor strips it.
    let mut local_reader = BufReader::with_capacity(PUMP_BUF_BYTES, local);
    let reply_head = match await_monitored_phase(
        read_head_text(&mut local_reader),
        deadline,
        &mut peer_death,
    )
    .await
    {
        Ok(Ok(head)) => head,
        Ok(Err(_)) => {
            return Err(DialError::protocol(
                "the agent local API reply head was unusable",
            ));
        }
        Err(interrupt) => return interruption_result(interrupt),
    };
    if !reply_head.starts_with("HTTP/1.1 ") {
        return Err(DialError::protocol(
            "the agent local API reply was not an HTTP/1.1 head",
        ));
    }
    let head_written = match await_monitored_phase(
        peer_write.write_all(reply_head.as_bytes()),
        deadline,
        &mut peer_death,
    )
    .await
    {
        Ok(written) => written,
        Err(interrupt) => return interruption_result(interrupt),
    };
    if head_written.is_err() {
        return Ok(());
    }

    // 6. Backpressured body pump. Both filling the local buffer and
    //    draining it onto the peer race the same watcher and deadline.
    let mut forwarded: u64 = 0;
    loop {
        let next = match await_monitored_phase(
            local_reader.fill_buf(),
            deadline,
            &mut peer_death,
        )
        .await
        {
            Ok(next) => next,
            Err(interrupt) => return interruption_result(interrupt),
        };
        match next {
            Err(_) => {
                return Err(DialError::protocol(
                    "the agent local API reply body was not readable",
                ));
            }
            Ok(buf) if buf.is_empty() => break,
            Ok(buf) => {
                if forwarded + buf.len() as u64 > MAX_BRIDGED_BODY_BYTES {
                    tracing::warn!(
                        forwarded,
                        "mesh local API bridge hit its body bound; aborting the stream honestly"
                    );
                    return Err(DialError::unavailable(
                        "the local API reply exceeded the bridged body bound",
                    ));
                }
                let chunk = buf.to_vec();
                local_reader.consume(chunk.len());
                forwarded += chunk.len() as u64;
                // write_all awaits drain: backpressure reaches the local
                // API through the socket buffers and remains selectable.
                let body_written = match await_monitored_phase(
                    peer_write.write_all(&chunk),
                    deadline,
                    &mut peer_death,
                )
                .await
                {
                    Ok(written) => written,
                    Err(interrupt) => return interruption_result(interrupt),
                };
                if body_written.is_err() {
                    return Ok(());
                }
            }
        }
    }

    // 7. Graceful EOF is part of the exchange, not an unbounded epilogue.
    match await_monitored_phase(
        async {
            let _ = peer_write.flush().await;
            let _ = peer_write.shutdown().await;
        },
        deadline,
        &mut peer_death,
    )
    .await
    {
        Ok(()) => Ok(()),
        Err(interrupt) => interruption_result(interrupt),
    }
}

/// Build a static local-API-style refusal. Status, reason phrase, and body
/// are compile-time constants at every call site: no caller material and
/// no agent credential can be reflected into an error answer.
#[cfg(unix)]
fn refusal_response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
        phrase = phrase(status),
    )
    .into_bytes()
}

#[cfg(unix)]
async fn write_refusal<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, response: &[u8]) {
    let _ = writer.write_all(response).await;
    let _ = writer.flush().await;
    // Close gracefully so the proxy sees a complete honest answer, not a
    // truncated stream that a refusal was supposed to be.
    let _ = writer.shutdown().await;
}

/// Pre-validation refusal: only the enclosing deadline can interrupt it,
/// because the peer watcher is intentionally armed after validation.
#[cfg(unix)]
async fn refuse<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    body: &str,
    deadline: tokio::time::Instant,
) -> Result<(), DialError> {
    let response = refusal_response(status, body);
    match await_phase(write_refusal(writer, &response), deadline).await {
        Ok(()) => Ok(()),
        Err(interrupt) => interruption_result(interrupt),
    }
}

/// Post-validation refusal: peer cancellation and the same enclosing
/// deadline both interrupt response writes and backpressure.
#[cfg(unix)]
async fn refuse_monitored<W, D>(
    writer: &mut W,
    status: u16,
    body: &str,
    deadline: tokio::time::Instant,
    peer_death: &mut D,
) -> Result<(), DialError>
where
    W: tokio::io::AsyncWrite + Unpin,
    D: std::future::Future<Output = ()> + Unpin,
{
    let response = refusal_response(status, body);
    match await_monitored_phase(write_refusal(writer, &response), deadline, peer_death).await {
        Ok(()) => Ok(()),
        Err(interrupt) => interruption_result(interrupt),
    }
}

#[cfg(unix)]
fn phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

/// Read one CRLF-framed message head (request or reply), bounded in bytes
/// and lines. The returned string includes the terminating `\r\n\r\n`.
/// Errors are `(status, reason)` pairs used for request heads; reply-head
/// callers map any error to an honest stream abort.
async fn read_head_text<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<String, (u16, &'static str)> {
    // Fixed capacity plus a length check before every append means a
    // never-terminated line cannot grow either this allocation or a
    // separate line allocation without bound.
    let mut head = Vec::with_capacity(MAX_HEAD_BYTES);
    read_head_into(reader, &mut head).await?;
    String::from_utf8(head).map_err(|_| (400, "request head is not utf-8\n"))
}

/// Fill an already bounded head buffer using `fill_buf`, never `read_until`.
/// Keeping this separate makes the partial length and capacity inspectable
/// in allocation-ceiling tests after a flooded-head error.
async fn read_head_into<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    head: &mut Vec<u8>,
) -> Result<(), (u16, &'static str)> {
    fn append_bounded(
        head: &mut Vec<u8>,
        bytes: &[u8],
    ) -> Result<(), (u16, &'static str)> {
        let end = head
            .len()
            .checked_add(bytes.len())
            .ok_or((413, "request head exceeds the size limit\n"))?;
        if end > MAX_HEAD_BYTES {
            return Err((413, "request head exceeds the size limit\n"));
        }
        head.extend_from_slice(bytes);
        Ok(())
    }

    let mut line_bytes = 0_usize;
    let mut lines = 0_usize;
    let mut previous = None;
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|_| (400, "request head was not readable\n"))?;
        if buf.is_empty() {
            return Err(if head.is_empty() {
                (400, "no request head was received\n")
            } else {
                (400, "request head was not terminated\n")
            });
        }

        let remaining = MAX_HEAD_BYTES.saturating_sub(head.len());
        let take = buf.len().min(remaining);
        if take == 0 {
            return Err((413, "request head exceeds the size limit\n"));
        }
        let newline = buf[..take].iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(take, |index| index + 1);

        // A CR and LF may straddle two fill_buf chunks, so inspect the
        // previous consumed byte when LF is the first byte in this chunk.
        if let Some(index) = newline {
            let carriage_return = if index == 0 {
                previous == Some(b'\r')
            } else {
                buf[index - 1] == b'\r'
            };
            if !carriage_return {
                return Err((400, "request head lines must end with CRLF\n"));
            }
        }

        append_bounded(head, &buf[..consumed])?;
        let complete_line = newline.is_some();
        let blank_line = complete_line && line_bytes + consumed == 2;
        let last = buf[consumed - 1];
        reader.consume(consumed);

        if complete_line {
            lines += 1;
            if blank_line {
                return Ok(());
            }
            if lines == MAX_HEAD_LINES {
                return Err((400, "request head carries too many lines\n"));
            }
            line_bytes = 0;
            previous = None;
        } else {
            line_bytes += consumed;
            previous = Some(last);
        }
    }
}

/// Validate one bridged request head against the exact contract:
/// `GET /api/v0/debug/logs[?<query>] HTTP/1.1` plus well-formed headers.
/// Returns the raw query string when present. Every refusal is one of the
/// local API's honest status shapes with a static reason.
fn parse_local_request(head: &str) -> Result<Option<String>, (u16, &'static str)> {
    let Some(stripped) = head.strip_suffix("\r\n\r\n") else {
        return Err((400, "request head was not terminated\n"));
    };
    let mut lines = stripped.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    for line in lines {
        if line.is_empty() || !line.contains(':') {
            return Err((400, "request head lines must be headers\n"));
        }
    }
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err((400, "request line must be GET <target> HTTP/1.1\n"));
    };
    if version != "HTTP/1.1" {
        return Err((400, "only HTTP/1.1 requests are bridged\n"));
    }
    if method != "GET" {
        return Err(if on_debug_route(target) {
            (405, "debug logs are read with GET\n")
        } else {
            (405, "the mesh local API bridge serves GET only\n")
        });
    }
    // Rejects control bytes (and any non-ASCII) in the target before the
    // query is ever re-emitted into the forwarded request line.
    if target.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
        return Err((400, "request target must be printable ASCII\n"));
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    // Exact path only: traversal-shaped or suffixed look-alikes never
    // reach the socket.
    if path != DEBUG_PATH {
        return Err((404, "this bridge serves the debug-log route only\n"));
    }
    if query.is_some_and(|query| inspect_debug_query(query) == CursorQuery::Invalid) {
        return Err((400, "invalid after cursor\n"));
    }
    Ok(query.map(str::to_owned))
}

fn on_debug_route(target: &str) -> bool {
    match target.split_once('?') {
        Some((path, _)) => path == DEBUG_PATH,
        None => target == DEBUG_PATH,
    }
}

/// The local contract's cursor rules, applied to the raw query string:
/// at most one `after` key (`seen` beyond one is invalid), value
/// percent-decoded with `+` literal, unknown keys ignored, and the
/// decoded value must parse as RFC 3339.
fn inspect_debug_query(query: &str) -> CursorQuery {
    let mut seen = 0usize;
    let mut value = String::new();
    for pair in query.split('&') {
        let Some((key, raw)) = pair.split_once('=') else {
            continue;
        };
        if key != "after" {
            continue;
        }
        seen += 1;
        if seen > 1 {
            return CursorQuery::Invalid;
        }
        value = percent_decode(raw);
    }
    if seen == 0 {
        return CursorQuery::Absent;
    }
    match chrono::DateTime::parse_from_rfc3339(&value) {
        Ok(_) => CursorQuery::Valid,
        Err(_) => CursorQuery::Invalid,
    }
}

/// Minimal percent-decoding, identical to the local API's own decoder:
/// `%XX` hex escapes decode, everything else (including `+`) is literal,
/// invalid escapes stay literal, non-UTF-8 results are replaced.
fn percent_decode(raw: &str) -> String {
    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(hi), Some(lo)) = (
                bytes.get(index + 1).copied().and_then(hex_value),
                bytes.get(index + 2).copied().and_then(hex_value),
            )
        {
            out.push(hi << 4 | lo);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The canonical local request, rebuilt from the validated pieces: fixed
/// path, fixed method/version, `Connection: close` (the local API answers
/// one request per connection), and the validated query verbatim. The
/// caller's headers are deliberately not forwarded.
fn build_local_request(query: Option<&str>) -> Vec<u8> {
    let target = match query {
        Some(query) if !query.is_empty() => format!("{DEBUG_PATH}?{query}"),
        _ => DEBUG_PATH.to_owned(),
    };
    format!("GET {target} HTTP/1.1\r\nHost: agent.libredev\r\nAccept: text/plain\r\nConnection: close\r\n\r\n").into_bytes()
}

#[cfg(test)]
mod bridge_contract_tests {
    use super::{
        CursorQuery, build_local_request, inspect_debug_query, parse_local_request, percent_decode,
    };

    fn request_head(target: &str, method: &str) -> String {
        format!("{method} {target} HTTP/1.1\r\nHost: agent.libredev\r\n\r\n")
    }

    #[test]
    fn only_the_exact_debug_log_get_is_bridged() {
        assert_eq!(
            parse_local_request(&request_head("/api/v0/debug/logs", "GET")),
            Ok(None)
        );
        assert_eq!(
            parse_local_request(&request_head(
                "/api/v0/debug/logs?after=2026-12-23T10:15:30Z",
                "GET"
            )),
            Ok(Some("after=2026-12-23T10:15:30Z".to_owned()))
        );
    }

    #[test]
    fn methods_and_versions_refuse_honestly() {
        for method in ["POST", "HEAD", "DELETE", "get"] {
            let (status, _) =
                parse_local_request(&request_head("/api/v0/debug/logs", method)).expect_err("405");
            assert_eq!(status, 405, "{method} must not bridge");
        }
        let (status, _) =
            parse_local_request("POST /api/v0/tcp/9 HTTP/1.1\r\n\r\n").expect_err("405");
        assert_eq!(status, 405);
        let (status, _) =
            parse_local_request("GET /api/v0/debug/logs HTTP/1.0\r\n\r\n").expect_err("400");
        assert_eq!(status, 400);
        let (status, _) = parse_local_request("GET /api/v0/debug/logs\r\n\r\n").expect_err("400");
        assert_eq!(status, 400);
        assert_eq!(
            parse_local_request("GET /api/v0/debug/logs HTTP/1.1 x\r\n\r\n").err(),
            Some((400, "request line must be GET <target> HTTP/1.1\n"))
        );
    }

    #[test]
    fn other_paths_never_reach_the_socket() {
        for target in [
            "/",
            "/api/v0/tcp/9001",
            "/api/v0/app-status",
            "/api/v0/debug/logs/",
            "/api/v0/debug/../debug/logs",
            "/api/v0/debug/logs/../app-status",
            "//api/v0/debug/logs",
        ] {
            let (status, _) = parse_local_request(&request_head(target, "GET")).expect_err("404");
            assert_eq!(status, 404, "{target} must not bridge");
        }
    }

    #[test]
    fn malformed_heads_refuse_honestly() {
        // Header line without a colon.
        assert_eq!(
            parse_local_request("GET /api/v0/debug/logs HTTP/1.1\r\nbroken header\r\n\r\n").err(),
            Some((400, "request head lines must be headers\n"))
        );
        // Control byte in the target (tab inside the request line stays
        // inside the target token).
        let (status, _) =
            parse_local_request("GET /api/v0/debug/logs\tX HTTP/1.1\r\n\r\n").expect_err("400");
        assert_eq!(status, 400);
        // Missing final CRLF CRLF: parse is fed only terminated heads by
        // the reader, but defends anyway.
        assert!(
            parse_local_request("GET /api/v0/debug/logs HTTP/1.1\r\nHost: x\r\n")
                .err()
                .is_some()
        );
    }

    #[test]
    fn cursor_rules_match_the_local_contract() {
        // Absent shapes.
        assert_eq!(inspect_debug_query(""), CursorQuery::Absent);
        assert_eq!(inspect_debug_query("agent=1"), CursorQuery::Absent);
        assert_eq!(inspect_debug_query("after"), CursorQuery::Absent);
        // Valid shapes (offsets accepted by the rfc3339 parser).
        assert_eq!(
            inspect_debug_query("after=2026-12-23T10:15:30Z"),
            CursorQuery::Valid
        );
        assert_eq!(
            inspect_debug_query("after=2026-12-23T12:15:30%2B02:00"),
            CursorQuery::Valid
        );
        assert_eq!(
            inspect_debug_query("agent=7&after=2026-12-23T10:15:30Z&since=0"),
            CursorQuery::Valid
        );
        // Invalid shapes: empty, duplicate, unparsable, and escapes that
        // decode into non-timestamp bytes.
        assert_eq!(inspect_debug_query("after="), CursorQuery::Invalid);
        assert_eq!(inspect_debug_query("after=a&after=b"), CursorQuery::Invalid);
        assert_eq!(inspect_debug_query("after=now"), CursorQuery::Invalid);
        assert_eq!(inspect_debug_query("after=%zz"), CursorQuery::Invalid);
        assert_eq!(
            inspect_debug_query("after=2026-12-23T10:15:30+"),
            CursorQuery::Invalid
        );
        assert_eq!(
            inspect_debug_query("after=2026%2012-23T10:15:30Z"),
            CursorQuery::Invalid
        );
        // A bridge-level 400 without touching the socket.
        assert_eq!(
            parse_local_request(&request_head("/api/v0/debug/logs?after=now", "GET")).err(),
            Some((400, "invalid after cursor\n"))
        );
    }

    #[test]
    fn percent_decoding_is_literal_outside_escapes() {
        assert_eq!(
            percent_decode("2026-12-23T10%3A00%3A00Z"),
            "2026-12-23T10:00:00Z"
        );
        assert_eq!(percent_decode("a+b"), "a+b");
        assert_eq!(percent_decode("%zz%"), "%zz%");
        assert_eq!(percent_decode("%41"), "A");
    }

    #[test]
    fn forwarded_request_is_canonical_and_credential_free() {
        let request = String::from_utf8(build_local_request(Some(
            "after=2026-12-23T10%3A15%3A30Z&agent=7",
        )))
        .expect("utf-8");
        assert!(request.starts_with(
            "GET /api/v0/debug/logs?after=2026-12-23T10%3A15%3A30Z&agent=7 HTTP/1.1\r\n"
        ));
        assert!(request.contains("Connection: close\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
        // The local read needs no credential and none is ever attached.
        assert!(!request.contains("Authorization"));
        assert!(!request.contains("Bearer"));

        let bare = String::from_utf8(build_local_request(Some(""))).expect("utf-8");
        assert!(bare.starts_with("GET /api/v0/debug/logs HTTP/1.1\r\n"));
    }
}

#[cfg(all(test, unix))]
mod bridge_deadline_tests {
    use std::{
        future::Future,
        io,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll},
        time::Duration,
    };

    use libredev_mesh::{DialError, DialErrorKind};
    use tokio::io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf,
    };

    use super::{
        DEBUG_PATH, EXCHANGE_BUDGET, MAX_HEAD_BYTES, PUMP_BUF_BYTES, build_local_request,
        read_head_into, run_exchange,
    };

    const TEST_WAIT: Duration = Duration::from_secs(1);
    const IO_CAPACITY: usize = 256 * 1024;

    #[derive(Debug, Default)]
    struct GateState {
        blocked_write: AtomicBool,
        blocked_flush: AtomicBool,
        blocked_shutdown: AtomicBool,
    }

    #[derive(Clone, Copy)]
    struct Gates {
        writes_before_block: usize,
        block_flush: bool,
        block_shutdown: bool,
    }

    impl Default for Gates {
        fn default() -> Self {
            Self {
                writes_before_block: usize::MAX,
                block_flush: false,
                block_shutdown: false,
            }
        }
    }

    /// A duplex stream with deterministic write/flush/shutdown backpressure.
    /// Reads always delegate to the in-memory duplex, so a stalled read is
    /// produced by withholding bytes rather than by opening any real socket.
    struct GatedStream {
        inner: DuplexStream,
        gates: Gates,
        writes: usize,
        state: Arc<GateState>,
    }

    impl GatedStream {
        fn new(inner: DuplexStream, gates: Gates) -> (Self, Arc<GateState>) {
            let state = Arc::new(GateState::default());
            (
                Self {
                    inner,
                    gates,
                    writes: 0,
                    state: Arc::clone(&state),
                },
                state,
            )
        }
    }

    impl AsyncRead for GatedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(context, buffer)
        }
    }

    impl AsyncWrite for GatedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.writes >= this.gates.writes_before_block {
                this.state.blocked_write.store(true, Ordering::Release);
                return Poll::Pending;
            }
            this.writes += 1;
            Pin::new(&mut this.inner).poll_write(context, buffer)
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.gates.block_flush {
                this.state.blocked_flush.store(true, Ordering::Release);
                return Poll::Pending;
            }
            Pin::new(&mut this.inner).poll_flush(context)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.gates.block_shutdown {
                this.state.blocked_shutdown.store(true, Ordering::Release);
                return Poll::Pending;
            }
            Pin::new(&mut this.inner).poll_shutdown(context)
        }
    }

    fn gated_pair(capacity: usize, gates: Gates) -> (GatedStream, DuplexStream, Arc<GateState>) {
        let (bridge, test) = tokio::io::duplex(capacity);
        let (bridge, state) = GatedStream::new(bridge, gates);
        (bridge, test, state)
    }

    fn spawn_exchange<C, F>(
        peer: GatedStream,
        connect: C,
    ) -> tokio::task::JoinHandle<Result<(), DialError>>
    where
        C: FnOnce() -> F + Send + 'static,
        F: Future<Output = io::Result<GatedStream>> + Send + 'static,
    {
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + EXCHANGE_BUDGET;
            run_exchange(peer, connect, deadline).await
        })
    }

    fn request_head(query: Option<&str>) -> Vec<u8> {
        let target = match query {
            Some(query) if !query.is_empty() => format!("{DEBUG_PATH}?{query}"),
            _ => DEBUG_PATH.to_owned(),
        };
        format!("GET {target} HTTP/1.1\r\nHost: agent.libredev\r\nAccept: text/plain\r\n\r\n")
            .into_bytes()
    }

    fn reply_head(body_len: usize, truncated: bool) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-LibreDev-Logs-Truncated: {truncated}\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    fn reply(body: &[u8], truncated: bool) -> Vec<u8> {
        let mut response = reply_head(body.len(), truncated);
        response.extend_from_slice(body);
        response
    }

    async fn read_local_request(api: &mut DuplexStream, query: Option<&str>) -> Vec<u8> {
        let expected = build_local_request(query);
        let mut seen = vec![0_u8; expected.len()];
        api.read_exact(&mut seen).await.expect("local request");
        seen
    }

    async fn wait_for(flag: &AtomicBool, phase: &str) {
        tokio::time::timeout(TEST_WAIT, async {
            while !flag.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("exchange did not reach {phase}"));
    }

    async fn finish(
        handle: tokio::task::JoinHandle<Result<(), DialError>>,
    ) -> Result<(), DialError> {
        tokio::time::timeout(TEST_WAIT, handle)
            .await
            .expect("exchange did not finish promptly")
            .expect("exchange task panicked")
    }

    async fn assert_deadline(handle: tokio::task::JoinHandle<Result<(), DialError>>) {
        // Ensure the spawned exchange has captured its absolute deadline.
        tokio::task::yield_now().await;
        tokio::time::advance(EXCHANGE_BUDGET - TEST_WAIT).await;
        tokio::task::yield_now().await;
        assert!(!handle.is_finished(), "exchange finished before 50s");
        tokio::time::advance(TEST_WAIT).await;
        let error = finish(handle).await.expect_err("deadline must abort");
        assert_eq!(error.kind(), DialErrorKind::Timeout);
    }

    async fn assert_cancelled(handle: tokio::task::JoinHandle<Result<(), DialError>>) {
        assert_eq!(finish(handle).await, Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn flooded_head_allocation_is_capped_with_both_reader_capacities() {
        for capacity in [8 * 1024, PUMP_BUF_BYTES] {
            let (read, mut write) = tokio::io::duplex(MAX_HEAD_BYTES * 4);
            write
                .write_all(&vec![b'x'; MAX_HEAD_BYTES * 2])
                .await
                .expect("flood fits in memory");
            drop(write);

            let mut reader = BufReader::with_capacity(capacity, read);
            let mut head = Vec::with_capacity(MAX_HEAD_BYTES);
            let error = read_head_into(&mut reader, &mut head)
                .await
                .expect_err("flood must be rejected");
            assert_eq!(error.0, 413);
            assert!(head.len() <= MAX_HEAD_BYTES);
            assert_eq!(head.capacity(), MAX_HEAD_BYTES);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn never_terminated_request_head_is_400_without_connecting() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let connected = Arc::new(AtomicBool::new(false));
        let connector_called = Arc::clone(&connected);
        let handle = spawn_exchange(peer, move || {
            connector_called.store(true, Ordering::Release);
            std::future::pending()
        });

        client
            .write_all(b"GET /api/v0/debug/logs HTTP/1.1\r\nHost: unfinished")
            .await
            .expect("partial request");
        client.shutdown().await.expect("request EOF");
        let mut response = Vec::new();
        tokio::time::timeout(TEST_WAIT, client.read_to_end(&mut response))
            .await
            .expect("refusal completes")
            .expect("refusal read");
        assert!(response.starts_with(b"HTTP/1.1 400 "));
        assert_eq!(finish(handle).await, Ok(()));
        assert!(!connected.load(Ordering::Acquire));
    }

    #[tokio::test(start_paused = true)]
    async fn flooded_request_head_is_413_without_connecting() {
        let (peer, mut client, _) = gated_pair(MAX_HEAD_BYTES * 4, Gates::default());
        let connected = Arc::new(AtomicBool::new(false));
        let connector_called = Arc::clone(&connected);
        let handle = spawn_exchange(peer, move || {
            connector_called.store(true, Ordering::Release);
            std::future::pending()
        });

        client
            .write_all(&vec![b'x'; MAX_HEAD_BYTES * 2])
            .await
            .expect("request flood");
        let mut response = Vec::new();
        tokio::time::timeout(TEST_WAIT, client.read_to_end(&mut response))
            .await
            .expect("413 completes before deadline")
            .expect("refusal read");
        assert!(response.starts_with(b"HTTP/1.1 413 "));
        assert_eq!(finish(handle).await, Ok(()));
        assert!(!connected.load(Ordering::Acquire));
    }

    #[tokio::test(start_paused = true)]
    async fn never_terminated_reply_head_aborts_without_a_fabricated_response() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));

        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        assert_eq!(
            read_local_request(&mut api, None).await,
            build_local_request(None)
        );
        api.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n")
            .await
            .expect("partial reply");
        drop(api);

        assert_eq!(
            finish(handle).await,
            Err(DialError::protocol(
                "the agent local API reply head was unusable"
            ))
        );
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("peer EOF");
        assert!(response.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn flooded_reply_head_aborts_at_the_same_allocation_ceiling() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(MAX_HEAD_BYTES * 4, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));

        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        api.write_all(&vec![b'x'; MAX_HEAD_BYTES * 2])
            .await
            .expect("reply flood");

        assert_eq!(
            finish(handle).await,
            Err(DialError::protocol(
                "the agent local API reply head was unusable"
            ))
        );
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.expect("peer EOF");
        assert!(response.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn request_head_read_uses_the_enclosing_deadline() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, std::future::pending);
        client
            .write_all(b"GET /api/v0/debug/logs HTTP/1.1\r\nHost: unfinished")
            .await
            .expect("unterminated request line");
        // Keep the peer open: the partial line must not allocate or wait
        // beyond the one absolute deadline.
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn prevalidation_refusal_write_uses_the_enclosing_deadline() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 0,
                ..Gates::default()
            },
        );
        let handle = spawn_exchange(peer, std::future::pending);
        client.write_all(b"not-http\n").await.expect("bad head");
        wait_for(&peer_state.blocked_write, "refusal write").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn postvalidation_refusal_write_uses_the_enclosing_deadline() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 0,
                ..Gates::default()
            },
        );
        let handle = spawn_exchange(peer, || {
            std::future::ready(Err(io::Error::new(
                io::ErrorKind::NotFound,
                "deliberate test connector failure",
            )))
        });
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        wait_for(&peer_state.blocked_write, "503 refusal write").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn connect_uses_the_enclosing_deadline() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let connect_started = Arc::new(AtomicBool::new(false));
        let started = Arc::clone(&connect_started);
        let handle = spawn_exchange(peer, move || {
            started.store(true, Ordering::Release);
            std::future::pending()
        });
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        wait_for(&connect_started, "connect").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn local_request_write_uses_the_enclosing_deadline() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, _api, local_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 0,
                ..Gates::default()
            },
        );
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        wait_for(&local_state.blocked_write, "local request write").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn reply_head_read_uses_the_enclosing_deadline() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        api.write_all(b"HTTP/1.1 200 OK\r\nX-Test: unfinished")
            .await
            .expect("unterminated reply line");
        // Keep the local write half open: the partial line reaches the same
        // absolute deadline without growing without bound.
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn reply_head_peer_write_uses_the_enclosing_deadline() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 0,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        api.write_all(&reply_head(0, false))
            .await
            .expect("reply head");
        wait_for(&peer_state.blocked_write, "reply-head peer write").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn body_read_uses_the_enclosing_deadline() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let head = reply_head(4, false);
        api.write_all(&head).await.expect("reply head");
        let mut forwarded_head = vec![0_u8; head.len()];
        client
            .read_exact(&mut forwarded_head)
            .await
            .expect("forwarded head");
        assert_eq!(forwarded_head, head);
        // No body bytes and no EOF: only the shared deadline can finish.
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn backpressured_body_write_uses_the_enclosing_deadline() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 1,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let response = reply(b"body", false);
        let head_len = reply_head(4, false).len();
        api.write_all(&response).await.expect("reply");
        let mut forwarded_head = vec![0_u8; head_len];
        client
            .read_exact(&mut forwarded_head)
            .await
            .expect("forwarded head");
        wait_for(&peer_state.blocked_write, "backpressured body write").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn final_flush_uses_the_enclosing_deadline() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                block_flush: true,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let response = reply(b"body", false);
        api.write_all(&response).await.expect("reply");
        drop(api);
        let mut forwarded = vec![0_u8; response.len()];
        client
            .read_exact(&mut forwarded)
            .await
            .expect("forwarded reply");
        assert_eq!(forwarded, response);
        wait_for(&peer_state.blocked_flush, "final flush").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn final_shutdown_uses_the_enclosing_deadline() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                block_shutdown: true,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let response = reply(b"body", false);
        api.write_all(&response).await.expect("reply");
        drop(api);
        let mut forwarded = vec![0_u8; response.len()];
        client
            .read_exact(&mut forwarded)
            .await
            .expect("forwarded reply");
        assert_eq!(forwarded, response);
        wait_for(&peer_state.blocked_shutdown, "final shutdown").await;
        assert_deadline(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_cancellation_interrupts_connect_and_local_request_write() {
        // Connect is pending and has not created a local stream.
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let connect_started = Arc::new(AtomicBool::new(false));
        let started = Arc::clone(&connect_started);
        let handle = spawn_exchange(peer, move || {
            started.store(true, Ordering::Release);
            std::future::pending()
        });
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        wait_for(&connect_started, "connect").await;
        drop(client);
        assert_cancelled(handle).await;

        // The local request write is backpressured. Cancellation must drop
        // the local stream rather than waiting for the 50s deadline.
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, local_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 0,
                ..Gates::default()
            },
        );
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        wait_for(&local_state.blocked_write, "local request write").await;
        drop(client);
        assert_cancelled(handle).await;
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout(TEST_WAIT, api.read(&mut byte))
            .await
            .expect("local close is prompt")
            .expect("local close read");
        assert_eq!(read, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn peer_cancellation_interrupts_reply_head_read() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        tokio::task::yield_now().await;
        drop(client);
        assert_cancelled(handle).await;
        let mut byte = [0_u8; 1];
        assert_eq!(
            tokio::time::timeout(TEST_WAIT, api.read(&mut byte))
                .await
                .expect("local close is prompt")
                .expect("local close read"),
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peer_cancellation_interrupts_body_read() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let head = reply_head(4, false);
        api.write_all(&head).await.expect("reply head");
        let mut forwarded_head = vec![0_u8; head.len()];
        client
            .read_exact(&mut forwarded_head)
            .await
            .expect("forwarded head");
        tokio::task::yield_now().await;
        drop(client);
        assert_cancelled(handle).await;
        let mut byte = [0_u8; 1];
        assert_eq!(
            tokio::time::timeout(TEST_WAIT, api.read(&mut byte))
                .await
                .expect("local close is prompt")
                .expect("local close read"),
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peer_cancellation_interrupts_reply_head_write() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 0,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        api.write_all(&reply_head(0, false))
            .await
            .expect("reply head");
        wait_for(&peer_state.blocked_write, "reply-head peer write").await;
        drop(client);
        assert_cancelled(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_cancellation_interrupts_backpressured_body_write() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                writes_before_block: 1,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let response = reply(b"body", false);
        let head_len = reply_head(4, false).len();
        api.write_all(&response).await.expect("reply");
        let mut forwarded_head = vec![0_u8; head_len];
        client
            .read_exact(&mut forwarded_head)
            .await
            .expect("forwarded head");
        wait_for(&peer_state.blocked_write, "backpressured body write").await;
        drop(client);
        assert_cancelled(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn peer_cancellation_interrupts_final_flush() {
        let (peer, mut client, peer_state) = gated_pair(
            IO_CAPACITY,
            Gates {
                block_flush: true,
                ..Gates::default()
            },
        );
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        client
            .write_all(&request_head(None))
            .await
            .expect("valid request");
        read_local_request(&mut api, None).await;
        let response = reply(b"body", false);
        api.write_all(&response).await.expect("reply");
        drop(api);
        let mut forwarded = vec![0_u8; response.len()];
        client
            .read_exact(&mut forwarded)
            .await
            .expect("forwarded reply");
        wait_for(&peer_state.blocked_flush, "final flush").await;
        drop(client);
        assert_cancelled(handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn progress_does_not_reset_the_absolute_deadline() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        let request_seen = Arc::new(AtomicBool::new(false));
        let reply_written = Arc::new(AtomicBool::new(false));

        let seen_by_local = Arc::clone(&request_seen);
        let written_by_local = Arc::clone(&reply_written);
        let local_task = tokio::spawn(async move {
            read_local_request(&mut api, None).await;
            seen_by_local.store(true, Ordering::Release);
            tokio::time::sleep(Duration::from_secs(20)).await;
            api.write_all(&reply_head(4, false))
                .await
                .expect("delayed reply head");
            written_by_local.store(true, Ordering::Release);
            std::future::pending::<()>().await;
        });
        let client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(20)).await;
            client
                .write_all(&request_head(None))
                .await
                .expect("delayed request");
            let mut sink = Vec::new();
            let _ = client.read_to_end(&mut sink).await;
        });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(20)).await;
        wait_for(&request_seen, "delayed request").await;
        assert!(!handle.is_finished());
        tokio::time::advance(Duration::from_secs(20)).await;
        wait_for(&reply_written, "delayed reply head").await;
        assert!(!handle.is_finished());
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!handle.is_finished(), "deadline fired before 50s");
        tokio::time::advance(TEST_WAIT).await;
        let error = finish(handle).await.expect_err("absolute deadline");
        assert_eq!(error.kind(), DialErrorKind::Timeout);
        client_task.abort();
        local_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fragmented_crlf_framing_is_preserved() {
        let (read, mut write) = tokio::io::duplex(1);
        let expected = b"HTTP/1.1 200 OK\r\nX-Test: value\r\n\r\n";
        let writer = tokio::spawn(async move {
            for byte in expected {
                write.write_all(&[*byte]).await.expect("one byte");
                tokio::task::yield_now().await;
            }
        });
        let mut reader = BufReader::with_capacity(1, read);
        let mut head = Vec::with_capacity(MAX_HEAD_BYTES);
        read_head_into(&mut reader, &mut head)
            .await
            .expect("fragmented head");
        writer.await.expect("writer task");
        assert_eq!(head.as_slice(), &expected[..]);
    }

    #[tokio::test(start_paused = true)]
    async fn normal_exchange_preserves_cursor_framing_headers_and_redaction() {
        let (peer, mut client, _) = gated_pair(IO_CAPACITY, Gates::default());
        let (local, mut api, _) = gated_pair(IO_CAPACITY, Gates::default());
        let handle = spawn_exchange(peer, move || std::future::ready(Ok(local)));
        let query = "after=2026-12-23T10%3A15%3A30Z&agent=7";
        let caller_request = format!(
            "GET {DEBUG_PATH}?{query} HTTP/1.1\r\nHost: caller.invalid\r\nAuthorization: Bearer caller-secret\r\n\r\n"
        );
        let body = b"line one\n# libredev-debuglogs ACTIVE_FILE_TAIL: forged\nline two\n";
        let expected_response = reply(body, true);
        let local_response = expected_response.clone();

        let local_task = tokio::spawn(async move {
            let seen = read_local_request(&mut api, Some(query)).await;
            assert_eq!(seen, build_local_request(Some(query)));
            let text = String::from_utf8(seen).expect("canonical request utf-8");
            assert!(!text.contains("Authorization"));
            assert!(!text.contains("Bearer"));
            assert!(!text.contains("caller-secret"));
            assert!(!text.contains("caller.invalid"));
            api.write_all(&local_response).await.expect("local reply");
            api.shutdown().await.expect("local EOF");
        });

        client
            .write_all(caller_request.as_bytes())
            .await
            .expect("caller request");
        let mut response = Vec::new();
        tokio::time::timeout(TEST_WAIT, client.read_to_end(&mut response))
            .await
            .expect("normal exchange completes")
            .expect("response read");
        assert_eq!(response, expected_response);
        assert_eq!(finish(handle).await, Ok(()));
        tokio::time::timeout(TEST_WAIT, local_task)
            .await
            .expect("local task completes")
            .expect("local task panicked");
    }
}
