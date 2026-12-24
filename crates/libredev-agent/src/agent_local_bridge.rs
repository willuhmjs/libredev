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
//!   reply heads carry the local API's own size/time budget; the reply
//!   body is capped at the agent reader's combined ceiling plus a fixed
//!   marker slack, and the whole post-head exchange lives inside one
//!   total budget kept shorter than the server proxy's exchange timeout.
//!   Overrun or a stuck local API aborts the stream honestly — the proxy
//!   sees a failed read, never a fabricated success. The completeness
//!   authority stays the local API's own `X-LibreDev-Logs-Truncated`
//!   header, copied verbatim; `# libredev-debuglogs` markers in the body
//!   are passed through informationally.
//! * A peer that dies mid-exchange (server cancellation, reconnect, or an
//!   epoch stop tearing the mesh session down) is noticed concurrently
//!   with the body pump, which then closes the local socket immediately.
//!   A missing or unreachable socket answers `503` — an empty `200` is
//!   never invented.

use std::{path::PathBuf, time::Duration};

use async_trait::async_trait;
use libredev_mesh::{AGENT_LOCAL_API_SERVICE, DialError, DialHandler, IncomingDial};
#[cfg(unix)]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{debuglogs::DEBUG_LOGS_COMBINED_MAX_BYTES, localapi::SOCKET_NAME};

/// Same head-size budget as the local API's own `read_head`, applied to
/// both the bridged request head and the local reply head.
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Head-line count bound (metadata bound: header count, separate from
/// the byte bound, so a hostile head is rejected before accumulating).
const MAX_HEAD_LINES: usize = 64;
/// Budget for one bounded head read or request write hop.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Budget for connecting the agent's own fixed local socket.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole budget for the post-request-head exchange. Kept strictly under
/// the server proxy's 60s `EXCHANGE_TIMEOUT` so the agent always answers
/// or aborts before the proxy abandons the stream on its own.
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
        let started = tokio::time::Instant::now();
        let IncomingDial { stream, .. } = dial;
        let peer = stream.into_byte_stream();
        let (peer_read, mut peer_write) = tokio::io::split(peer);
        let mut peer_reader = BufReader::new(peer_read);

        // 1. The caller's request head, bounded in size, lines, and time,
        //    parsed to the exact bridged shape.
        let query = {
            let head =
                match tokio::time::timeout(HEAD_TIMEOUT, read_head_text(&mut peer_reader)).await {
                    Ok(Ok(head)) => head,
                    Ok(Err((status, body))) => {
                        refuse(&mut peer_write, status, body).await;
                        return Ok(());
                    }
                    Err(_) => {
                        refuse(&mut peer_write, 408, "request head timed out\n").await;
                        return Ok(());
                    }
                };
            match parse_local_request(&head) {
                Ok(query) => query,
                Err((status, body)) => {
                    refuse(&mut peer_write, status, body).await;
                    return Ok(());
                }
            }
        };

        // 2. The agent's own fixed socket. Nothing on this path consults
        //    caller bytes for the destination.
        let mut local = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::UnixStream::connect(&self.socket_path),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) | Err(_) => {
                refuse(
                    &mut peer_write,
                    503,
                    "the agent local API is not reachable\n",
                )
                .await;
                return Ok(());
            }
        };

        // 3. Forward the rebuilt request. No caller header and no
        //    credential rides along.
        let request = build_local_request(query.as_deref());
        let written = tokio::time::timeout(HEAD_TIMEOUT, async {
            local.write_all(&request).await?;
            local.flush().await
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            refuse(
                &mut peer_write,
                503,
                "the agent local API closed the request\n",
            )
            .await;
            return Ok(());
        }

        // 4. The local reply head, bounded, forwarded verbatim. The
        //    completeness authority is the local API's own header; the
        //    bridge neither invents nor strips it.
        let mut local_reader = BufReader::with_capacity(PUMP_BUF_BYTES, local);
        let reply_head = tokio::time::timeout(HEAD_TIMEOUT, read_head_text(&mut local_reader))
            .await
            .map_err(|_| DialError::Timeout)?
            .map_err(|_| DialError::protocol("the agent local API reply head was unusable"))?;
        if !reply_head.starts_with("HTTP/1.1 ") {
            return Err(DialError::protocol(
                "the agent local API reply was not an HTTP/1.1 head",
            ));
        }
        if peer_write.write_all(reply_head.as_bytes()).await.is_err() {
            return Ok(());
        }

        // 5. Peer-death watcher: the proxy sends nothing after its request,
        //    so any read completion on the peer half (EOF, reset, or an
        //    unexpected follow-up byte) means the exchange is over from
        //    the caller's side — cancel the pump and drop the socket.
        let peer_death = async move {
            let mut sink = [0_u8; 4096];
            loop {
                match peer_reader.read(&mut sink).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        };
        tokio::pin!(peer_death);

        // 6. Backpressured body pump with total-budget and body bounds.
        let mut forwarded: u64 = 0;
        loop {
            let remaining = EXCHANGE_BUDGET.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(DialError::unavailable(
                    "the local API reply exceeded its exchange budget",
                ));
            }
            let next = tokio::select! {
                biased;
                () = &mut peer_death => return Ok(()),
                read = tokio::time::timeout(remaining, local_reader.fill_buf()) => read,
            };
            match next {
                Err(_) => {
                    return Err(DialError::unavailable(
                        "the local API reply exceeded its exchange budget",
                    ));
                }
                Ok(Err(_)) => {
                    return Err(DialError::protocol(
                        "the agent local API reply body was not readable",
                    ));
                }
                Ok(Ok(buf)) if buf.is_empty() => break,
                Ok(Ok(buf)) => {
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
                    // write_all awaits drain: backpressure reaches the
                    // local API through the socket buffers.
                    if peer_write.write_all(&chunk).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
        let _ = peer_write.flush().await;
        let _ = peer_write.shutdown().await;
        Ok(())
    }
}

/// Static local-API-style refusal written onto the mesh stream. Status,
/// reason phrase, and body are all compile-time constants of this module:
/// no caller material and no agent credential can be reflected into an
/// error answer.
async fn refuse<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, status: u16, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
        phrase = phrase(status),
    );
    let _ = writer.write_all(response.as_bytes()).await;
    let _ = writer.flush().await;
    // Close gracefully so the proxy sees a complete honest answer, not a
    // truncated stream that a refusal was supposed to be.
    let _ = writer.shutdown().await;
}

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
    let mut head: Vec<u8> = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    for _line_count in 1..=MAX_HEAD_LINES {
        line.clear();
        match reader.read_until(b'\n', &mut line).await {
            Ok(0) => {
                return Err(if head.is_empty() {
                    (400, "no request head was received\n")
                } else {
                    (400, "request head was not terminated\n")
                });
            }
            Ok(_) => {}
            Err(_) => return Err((400, "request head was not readable\n")),
        }
        if !line.ends_with(b"\r\n") {
            return Err((400, "request head lines must end with CRLF\n"));
        }
        if head.len() + line.len() > MAX_HEAD_BYTES {
            return Err((413, "request head exceeds the size limit\n"));
        }
        let terminated = line.len() == 2;
        head.extend_from_slice(&line);
        if terminated {
            return match std::str::from_utf8(&head) {
                Ok(text) => Ok(text.to_owned()),
                Err(_) => Err((400, "request head is not utf-8\n")),
            };
        }
    }
    Err((400, "request head carries too many lines\n"))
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
