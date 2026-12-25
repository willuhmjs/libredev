//! Workspace-read-authorized runtime debug-log proxy
//! (`GET /agents/{agent_id}/debug/logs`).
//!
//! The agent's own debug-log surface lives on its in-workspace local API
//! (`GET /api/v0/debug/logs` on the agent Unix-socket API, spec 13 local
//! surface): raw `text/plain; charset=utf-8` bytes with no JSON envelope, an
//! `X-LibreDev-Logs-Truncated: true|false` header on every success, bounded
//! active (10 MiB) and combined (100 MiB) ceilings, newest-first rotations
//! delivered oldest-first with explicit truncation markers, an optional
//! RFC3339 `after` cursor with an honest `400` for invalid cursors, and
//! explicit errors for missing/unreadable logs. That socket is a loopback
//! surface inside the workspace — nothing outside the workspace may dial it
//! directly. This module is the authorized *remote* half: it opens a stream
//! to the agent over the agent's existing authenticated mesh connection
//! (the same dial plane the terminal, app, and port-forward lanes ride),
//! speaks the local contract verbatim against it, and re-serves the bytes
//! under the workspace-read gate every agent log read uses.
//!
//! # Route (mounted by [`crate::agents::agent_detail_routes`] under `/api/v1`)
//!
//! `GET /api/v1/agents/{agent_id}/debug/logs?after=<RFC3339>`: the agent's
//! runtime debug log stream — `text/plain; charset=utf-8` raw bytes,
//! `X-LibreDev-Logs-Truncated: true|false`, `Cache-Control: no-store`.
//! The `after` cursor is optional; anything that is not RFC 3339 answers
//! the validation envelope (the server pre-validates so the agent's own
//! `400` can never be the client's first encounter with a bad cursor).
//!
//! # Authorization boundary
//!
//! The exact gate [`crate::agents::detail`] runs for the agent-detail read:
//! session `read` scope, then `devcontainers::store::agent_facts` (unknown,
//! deleted, or non-latest-build agents are the existence-hiding `404`) plus
//! a `workspace/read` RBAC check on the resolved owner/org-scoped resource
//! — so owner and organization isolation is decided by the same funnel as
//! every other agent read, never by the dial backend. **The gate runs in
//! full before any dial is attempted**: a denied caller cannot use dial
//! timing or liveness errors as an existence oracle, and the agent
//! credential plane (`/api/v1/agent/*`) and the agent token are not part
//! of this path at all — the dial carries a scoped user grant, the same
//! model the terminal and app lanes use.
//!
//! # Dial seam and the honest default
//!
//! Reaching the agent's local API through the mesh requires a dial service
//! the agent maps onto that socket. Boot installs the leader-swappable mesh
//! provider once; before leadership, on followers, or when no suitable agent
//! service exists, [`UnwiredAgentLocalApiDial`] answers an honest
//! `503 UNAVAILABLE` — exactly the [`crate::apps::UnavailableAppDialBackend`]
//! / [`crate::debug::profile::DisabledProfileSource`] precedent. Older agents
//! (no local debug-log route) and unsupported services answer the same honest
//! `503`, never an empty `200`: an empty success would claim "no log bytes"
//! where the truth is "this agent cannot be asked".
//!
//! # Size and time bounds
//!
//! One exchange is hard-bounded on every side: the dialed stream has a
//! connect budget ([`DIAL_TIMEOUT`]), the whole request/response exchange
//! an exchange budget ([`EXCHANGE_TIMEOUT`]), the response head
//! [`MAX_UPSTREAM_HEAD_BYTES`] bytes, and the body
//! [`MAX_PROXY_BODY_BYTES`] bytes. The proxy's 12 MiB ceiling is deliberately
//! below the agent's 100 MiB combined ceiling; when local output is larger,
//! the proxy is the hard wall and honestly marks the omitted suffix. When the
//! body bound trips, the proxy
//! stops reading, appends an explicit truncation marker to the bytes, and
//! flips `X-LibreDev-Logs-Truncated` to `true`: partial data plus an honest
//! marker, because log bodies have no parse contract a truncation could
//! break (contrast the profile lane, where a partial archive is garbage
//! and a truncated `200` would lie). A `2xx` success whose truncation
//! header is missing, unparseable, or conflicting across repeated fields is
//! served with `truncated: true`: when the out-of-band completeness signal is
//! absent or ambiguous, the only honest claim is "may be incomplete". Invalid
//! or ambiguous HTTP body framing is different: it is a sanitized `503`, never
//! a complete (or partially complete) `200`. Only the proxy's own body bound
//! may produce a partial `200`, with its marker and `truncated: true`.
//!
//! # Redaction posture
//!
//! The proxy passes the agent's bytes through unchanged: the caller is
//! workspace-read-authorized (the same caller who can already read the
//! agent's startup logs), the bytes are the contract, and re-encoding raw
//! log bytes server-side would break byte fidelity for every consumer.
//! Consumers that persist the stream somewhere weaker-authorized — the
//! support-bundle writer in `libredev-cli` — apply
//! `libredev_common::redact` before writing. No error path echoes the
//! agent's body or any credential material: upstream failures use stable
//! status-specific reasons, dial failures do not reflect peer messages, and
//! any remaining local detail passes through [`sanitize_detail`] (token/JWS
//! redaction, control characters collapsed, bounded). Successful log bytes
//! remain byte-faithful by contract; persistence redaction is the CLI's job.

use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    Router,
    extract::{Extension, OriginalUri, Path, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, SecondsFormat, Utc};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use uuid::Uuid;

use libredev_mesh::dial::DialError;

use crate::authn::AuthContext;
use crate::authn::store::UserRecord;
use crate::authorization::Authorizer;
use crate::{ApiError, ApiResult, AppState};

/// Header carrying stream completeness, on every successful read at both
/// hops (agent local API → this proxy → client). Wire name is lowercase
/// here; HTTP header names are case-insensitive (`X-LibreDev-Logs-Truncated`
/// on the wire).
pub const LOGS_TRUNCATED_HEADER: &str = "x-libredev-logs-truncated";

/// The agent-side local contract path this proxy speaks over the dialed
/// stream (the agent Unix-socket API's debug-log route).
pub const AGENT_LOCAL_DEBUG_LOGS_PATH: &str = "/api/v0/debug/logs";

/// Budget for establishing the mesh stream to the agent.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Budget for the whole request/response exchange once the stream is open.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard bound on the upstream response head (status line + headers).
pub const MAX_UPSTREAM_HEAD_BYTES: usize = 16 * 1024;
/// Hard bound on the upstream body. Sits above the agent's own 10 MiB
/// active-file ceiling so a compliant agent always fits, and bounds proxy
/// memory regardless of what a non-compliant upstream streams.
pub const MAX_PROXY_BODY_BYTES: usize = 12 * 1024 * 1024;
/// Bound on the upstream error body read for the failure detail (never the
/// whole error body — it is only ever a sanitized hint).
const MAX_UPSTREAM_ERROR_BODY_BYTES: usize = 2048;
/// Chunk sizes and trailers are metadata, not log bytes, but they still need
/// a hard bound so a hostile agent cannot grow memory before the body limit.
const MAX_CHUNK_METADATA_BYTES: usize = 1024;

/// The marker the proxy appends when *it* had to cut the stream at
/// [`MAX_PROXY_BODY_BYTES`]. Explicit in-band marking is already the
/// agent-side contract; a proxy-side cut follows the same rule.
const PROXY_TRUNCATION_MARKER: &[u8] =
    b"\n[libredev-proxy: response truncated at 12582912 bytes]\n";

/// A duplex byte stream to an agent-local surface. The boot backend boxes
/// the mesh `MeshStream` (or any duplex pipe, including a duplex in tests);
/// keeping the seam generic stops this module from depending on concrete
/// mesh stream types.
pub trait DuplexStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> DuplexStream for T {}

/// Dial seam: opens the stream to one agent's local API over the agent's
/// existing authenticated mesh connection. The route has *already* run the
/// full workspace-read gate before calling; an implementation must still
/// mint only user-scoped, workspace-`read`-backed grants bound to this exact
/// `(user, workspace, agent)` tuple. It must not use the connect-scoped
/// workspace-app dial and must never present the agent token anywhere on this
/// path.
#[async_trait]
pub trait AgentLocalApiDial: Send + Sync + 'static {
    /// Open the local-API control stream for `agent_id` in `workspace_id`
    /// on behalf of `user`. `token_scope` is the bearer credential's
    /// resource allow-list ceiling, capped again by the backend.
    ///
    /// # Errors
    ///
    /// Propagates the mesh [`DialError`] with honest kind distinctions;
    /// the route maps every variant onto the `503` envelope.
    async fn dial_local_api(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Box<dyn DuplexStream>, DialError>;
}

/// The unwired default: every read fails honestly `unavailable` with a
/// pointer to the wiring contract, exactly like
/// [`crate::apps::UnavailableAppDialBackend`]. A stock deployment therefore
/// answers `503` on this route, and support bundles record an honest
/// "unavailable" collection issue rather than an empty log file.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnwiredAgentLocalApiDial;

#[async_trait]
impl AgentLocalApiDial for UnwiredAgentLocalApiDial {
    async fn dial_local_api(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _workspace_id: Uuid,
        _agent_id: Uuid,
    ) -> Result<Box<dyn DuplexStream>, DialError> {
        Err(DialError::unavailable(
            "no agent local-API dial backend is wired (see reports/support-bundle-dial-wiring.md handoffs)",
        ))
    }
}

/// The per-process proxy service. Cheap to clone behind an [`Arc`];
/// [`Self::shared`] is the process-wide instance the mounted route uses
/// (AppState and boot stay untouched, per the profile-lane precedent), and
/// [`Self::routes_with`] is the seam for boot wiring and tests.
pub struct AgentDebugProxy {
    // The mounted route can be assembled before boot installs the production
    // provider. Keep the service stable and swap only the honest unwired
    // default to the first real provider; explicit `new` services remain
    // isolated for tests.
    dial: RwLock<Arc<dyn AgentLocalApiDial>>,
}

/// Process-wide shared service and its one-time production provider. The
/// provider slot is separate from the service slot so constructing the route
/// with the honest default cannot prevent a later boot installation.
#[derive(Default)]
struct SharedAgentDebugProxy {
    service: OnceLock<Arc<AgentDebugProxy>>,
    provider: OnceLock<Arc<dyn AgentLocalApiDial>>,
}

impl SharedAgentDebugProxy {
    fn shared(&self) -> Arc<AgentDebugProxy> {
        Arc::clone(self.service.get_or_init(|| {
            let dial = self.provider.get().cloned().unwrap_or_else(|| {
                Arc::new(UnwiredAgentLocalApiDial) as Arc<dyn AgentLocalApiDial>
            });
            Arc::new(AgentDebugProxy::new(dial))
        }))
    }

    fn set_shared(&self, dial: Arc<dyn AgentLocalApiDial>) -> bool {
        if self.provider.set(Arc::clone(&dial)).is_err() {
            return false;
        }
        if let Some(service) = self.service.get() {
            let mut slot = service
                .dial
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = dial;
        }
        true
    }
}

/// The process-wide service instance backing the mounted route (the
/// profile lane's `OnceLock` precedent: `AppState` stays untouched until
/// boot owns a field for it).
static SHARED: SharedAgentDebugProxy = SharedAgentDebugProxy {
    service: OnceLock::new(),
    provider: OnceLock::new(),
};

impl AgentDebugProxy {
    /// Wrap an explicit dial backend.
    #[must_use]
    pub fn new(dial: Arc<dyn AgentLocalApiDial>) -> Self {
        Self {
            dial: RwLock::new(dial),
        }
    }

    /// The process-wide service used by the mounted route: the honest
    /// unwired default until [`Self::set_shared`] installs the first provider.
    /// Mounting the route with this default does not consume the provider slot.
    #[must_use]
    pub fn shared() -> Arc<Self> {
        SHARED.shared()
    }

    /// Install the process-wide production dial backend once (boot wiring).
    /// Constructing the mounted route with the honest default does not consume
    /// this slot. Returns `false` when another provider already won; the first
    /// provider is never silently replaced.
    pub fn set_shared(dial: Arc<dyn AgentLocalApiDial>) -> bool {
        SHARED.set_shared(dial)
    }

    /// One authorized proxy read: dial (bounded), speak the local contract,
    /// and fold the upstream answer into the served response or the
    /// honest-error envelope. The gate already ran; this function never
    /// consults authorization state.
    async fn read_debug_logs(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
        after: Option<DateTime<Utc>>,
    ) -> Result<Response, ApiError> {
        let dial = {
            let guard = self
                .dial
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        let stream = tokio::time::timeout(
            DIAL_TIMEOUT,
            dial.dial_local_api(user, token_scope, workspace_id, agent_id),
        )
        .await
        .map_err(|_| unavailable("the dial to the agent timed out before the connection opened"))?
        .map_err(|error| unavailable(&dial_reason(&error)))?;
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let exchange = async {
            write_half
                .write_all(&build_local_request(after))
                .await
                .map_err(|error| unavailable(&format!("writing the request failed: {error}")))?;
            write_half
                .flush()
                .await
                .map_err(|error| unavailable(&format!("flushing the request failed: {error}")))?;
            let mut reader = BufReader::new(&mut read_half);
            let reply = read_reply_head(&mut reader).await.map_err(|error| {
                unavailable(&format!(
                    "the agent local API reply head was unusable: {error}"
                ))
            })?;
            if (200..300).contains(&reply.status) {
                let (mut bytes, hit_bound) =
                    read_body(&mut reader, reply.framing)
                        .await
                        .map_err(|error| {
                            unavailable(&format!("reading the log body failed: {error}"))
                        })?;
                // Completeness is the conjunction of the out-of-band
                // signal and our own bound; an absent/unparseable header
                // on a 2xx cannot honestly claim completeness.
                let mut truncated =
                    parse_truncated_header(reply.truncated.as_deref()).unwrap_or(true);
                if hit_bound {
                    bytes.extend_from_slice(PROXY_TRUNCATION_MARKER);
                    truncated = true;
                }
                return Ok(logs_response(bytes, truncated));
            }
            // Failure half: read a bounded hint, never the whole upstream
            // body, and answer the honest envelope. A 400 means the agent
            // refused a cursor the server already validated (version
            // skew); a 404 means no such route (older agent) or missing
            // logs; 5xx is the agent's own read failure. None of these
            // are the caller's fault and none fabricate an empty success.
            // Drain only a bounded hint for stream hygiene, but never reflect
            // upstream bytes into the public envelope. A hostile or older
            // agent could otherwise echo an agent token or a dial grant in an
            // error body. The stable status-specific reason is sufficient to
            // distinguish a bad cursor from missing/unreadable logs.
            let _ = read_body_limited(&mut reader, reply.framing, MAX_UPSTREAM_ERROR_BODY_BYTES)
                .await;
            let hint = match reply.status {
                400 => "the agent rejected the log cursor",
                404 => "the agent has no readable runtime log route or log file",
                _ => "the agent could not read its runtime logs",
            };
            Err(unavailable(&format!(
                "the agent answered HTTP {} for its runtime logs: {hint}",
                reply.status
            )))
        };
        tokio::time::timeout(EXCHANGE_TIMEOUT, exchange)
            .await
            .map_err(|_| unavailable("the agent local API exceeded its exchange budget"))?
    }
}

/// `GET /agents/{agent_id}/debug/logs`: the authorized runtime debug-log
/// read. Order: token scope, database, agent facts + workspace-read RBAC,
/// drain, cursor validation — all before the first dial — then the bounded
/// proxy exchange.
async fn debug_logs(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
    OriginalUri(uri): OriginalUri,
    Extension(proxy): Extension<Arc<AgentDebugProxy>>,
) -> ApiResult<Response> {
    auth.require_scope("read")?;
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Agent runtime logs require a database connection.",
        ))
    })?;
    // The exact gate the agent detail read runs (existence-hiding 404 +
    // workspace/read RBAC); the resolved workspace id is what the dial
    // grant must bind. Denied callers never reach the dial seam.
    let resource = super::detail::require_workspace_read(&pool, &authz, agent_id).await?;
    let workspace_id = resource
        .id
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    if state.drain.is_draining() {
        return Err(ApiError::from(libredev_common::Error::unavailable(
            "Server is draining.",
        )));
    }
    let after = parse_after_query(uri.query())?;
    proxy
        .read_debug_logs(
            &auth.user,
            auth.authorization_scope(),
            workspace_id,
            agent_id,
            after,
        )
        .await
}

/// Validate one already-decoded `after` value. Absence means the newest
/// window; a present but empty/blank value is invalid, matching the agent's
/// strict local contract rather than silently widening the read.
fn parse_after_cursor(raw: Option<&str>) -> ApiResult<Option<DateTime<Utc>>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    DateTime::parse_from_rfc3339(raw)
        .map(|moment| Some(moment.with_timezone(&Utc)))
        .map_err(|_| invalid_after_cursor())
}

/// Parse the public query using the agent local API's exact cursor grammar:
/// at most one literal `after` key, percent-decoded value, unknown keys
/// ignored, and empty/duplicate/unparsable values rejected before any dial.
/// In particular, `+` is literal (not a form-encoded space), and malformed
/// percent escapes remain literal so RFC3339 parsing rejects them honestly.
fn parse_after_query(query: Option<&str>) -> ApiResult<Option<DateTime<Utc>>> {
    let Some(query) = query else {
        return Ok(None);
    };
    let mut seen = 0usize;
    let mut value = None;
    for pair in query.split('&') {
        let Some((key, raw)) = pair.split_once('=') else {
            continue;
        };
        if key != "after" {
            continue;
        }
        seen += 1;
        if seen > 1 {
            return Err(invalid_after_cursor());
        }
        value = Some(percent_decode_cursor(raw));
    }
    match value {
        Some(value) => parse_after_cursor(Some(&value)),
        None => Ok(None),
    }
}

fn invalid_after_cursor() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid log cursor.")
            .with_validation("after", "expected one RFC 3339 timestamp"),
    )
}

/// The agent's deliberately small percent decoder: well-formed `%XX` escapes
/// decode, `+` stays literal, and invalid escapes stay literal for the
/// subsequent strict timestamp parse to reject.
fn percent_decode_cursor(raw: &str) -> String {
    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(index + 1).copied().and_then(hex_value),
                bytes.get(index + 2).copied().and_then(hex_value),
            )
        {
            out.push(high << 4 | low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The request sent to the agent local API. The cursor rides as the same
/// `after=<RFC 3339>` query the local contract defines, canonicalized to
/// UTC (`Z` suffix) so the agent parses exactly what was validated.
fn build_local_request(after: Option<DateTime<Utc>>) -> Vec<u8> {
    let target = match after {
        Some(after) => format!(
            "{AGENT_LOCAL_DEBUG_LOGS_PATH}?after={}",
            after.to_rfc3339_opts(SecondsFormat::AutoSi, true)
        ),
        None => AGENT_LOCAL_DEBUG_LOGS_PATH.to_owned(),
    };
    format!("GET {target} HTTP/1.1\r\nHost: agent.libredev\r\nAccept: text/plain\r\n\r\n")
        .into_bytes()
}

/// Parse the `X-LibreDev-Logs-Truncated` value. Only exact `true`/`false`
/// (case-insensitive, trimmed) are trusted; anything else is `None` and
/// the caller decides the honest default.
fn parse_truncated_header(raw: Option<&str>) -> Option<bool> {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref()? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// How the upstream body is delimited, decided from the reply head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

/// The parsed upstream reply head (status, completeness hint, framing).
struct LocalApiReply {
    status: u16,
    truncated: Option<String>,
    framing: Framing,
}

/// Read one HTTP/1.x reply head (bounded), then parse it. The head is
/// consumed byte-by-byte through the *same* `BufReader` the body read
/// later uses, so bytes the transport already buffered past the blank
/// line stay queued for the body instead of being lost in a second
/// reader; the byte bound is checked as bytes arrive, so a hostile
/// upstream can never grow this read past [`MAX_UPSTREAM_HEAD_BYTES`].
/// Any framing violation or over-long head is an error the caller turns
/// into the honest `503`.
async fn read_reply_head<R>(reader: &mut BufReader<R>) -> Result<LocalApiReply, String>
where
    R: AsyncRead + Send + Unpin,
{
    let mut head: Vec<u8> = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let read = reader
            .read(&mut byte)
            .await
            .map_err(|error| format!("head read failed: {error}"))?;
        if read == 0 {
            return Err("the stream ended before the reply head completed".to_owned());
        }
        if head.len() + line.len() + 1 > MAX_UPSTREAM_HEAD_BYTES {
            return Err("the reply head exceeded its byte bound".to_owned());
        }
        if byte[0] == b'\n' {
            let trimmed: &[u8] = match line.last() {
                Some(b'\r') => &line[..line.len() - 1],
                _ => &line,
            };
            head.extend_from_slice(trimmed);
            head.push(b'\n');
            if trimmed.is_empty() {
                break;
            }
            line.clear();
        } else {
            line.push(byte[0]);
        }
    }
    parse_reply_head(&head)
}

/// Parse the collected head bytes: status line plus the two headers this
/// contract cares about (completeness hint, body framing). Kept pure so
/// framing behavior is testable without a stream.
fn parse_reply_head(head: &[u8]) -> Result<LocalApiReply, String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n');
    let status_line = lines.next().ok_or("missing status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|status| (100..600).contains(status))
        .ok_or("malformed status line")?;
    let mut truncated: Option<String> = None;
    let mut truncation_conflict = false;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or("malformed reply header line")?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "x-libredev-logs-truncated" => {
                if let Some(previous) = truncated.as_deref() {
                    if previous != value {
                        // Conflicting completeness signals must never collapse
                        // to a later, more optimistic value.
                        truncation_conflict = true;
                    }
                } else {
                    truncated = Some(value.to_owned());
                }
            }
            "transfer-encoding" => {
                if chunked {
                    return Err("duplicate transfer-encoding header".to_owned());
                }
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err("unsupported transfer-encoding header".to_owned());
                }
                chunked = true;
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err("duplicate content-length header".to_owned());
                }
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("invalid content-length header".to_owned());
                }
                content_length = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "content-length header is out of range".to_owned())?,
                );
            }
            _ => {}
        }
    }
    if truncation_conflict {
        // Preserve the existing fail-closed success behavior for an absent or
        // unparseable completeness hint rather than turning it into a framing
        // error. The empty sentinel parses as unknown and therefore `true`.
        truncated = Some(String::new());
    }
    let framing = match (chunked, content_length) {
        (true, Some(_)) => {
            return Err("transfer-encoding and content-length are conflicting".to_owned());
        }
        (true, None) => Framing::Chunked,
        (false, Some(length)) => Framing::ContentLength(length),
        (false, None) => Framing::CloseDelimited,
    };
    Ok(LocalApiReply {
        status,
        truncated,
        framing,
    })
}

/// Read the full body under [`MAX_PROXY_BODY_BYTES`]. Returns the bytes
/// and whether the bound cut the read (the caller appends the marker and
/// flips the completeness flag — reading never errors on size).
async fn read_body<R>(
    reader: &mut BufReader<R>,
    framing: Framing,
) -> Result<(Vec<u8>, bool), String>
where
    R: AsyncRead + Send + Unpin,
{
    read_body_limited(reader, framing, MAX_PROXY_BODY_BYTES).await
}

/// Framing-aware bounded body read shared by the success path (full
/// bound) and the failure path (tiny bound, detail only).
async fn read_body_limited<R>(
    reader: &mut BufReader<R>,
    framing: Framing,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String>
where
    R: AsyncRead + Send + Unpin,
{
    match framing {
        Framing::Chunked => read_chunked(reader, max_bytes).await,
        Framing::ContentLength(length) => read_content_length(reader, length, max_bytes).await,
        Framing::CloseDelimited => read_until_eof(reader, max_bytes).await,
    }
}

async fn read_content_length<R>(
    reader: &mut BufReader<R>,
    length: u64,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String>
where
    R: AsyncRead + Send + Unpin,
{
    let declared = usize::try_from(length).unwrap_or(usize::MAX);
    let take = declared.min(max_bytes);
    let mut buffer = vec![0_u8; take];
    reader
        .read_exact(&mut buffer)
        .await
        .map_err(|error| format!("body read failed: {error}"))?;
    Ok((buffer, declared > max_bytes))
}

async fn read_until_eof<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String>
where
    R: AsyncRead + Send + Unpin,
{
    let mut body = Vec::new();
    let mut hit_bound = false;
    loop {
        let chunk = reader
            .fill_buf()
            .await
            .map_err(|e| format!("body read failed: {e}"))?;
        if chunk.is_empty() {
            return Ok((body, hit_bound));
        }
        let room = max_bytes.saturating_sub(body.len());
        let take = chunk.len().min(room);
        body.extend_from_slice(&chunk[..take]);
        let consumed = take;
        reader.consume(consumed);
        if take < chunk.len() {
            // The bound tripped mid-chunk: stop reading, honest truncation.
            hit_bound = true;
            return Ok((body, hit_bound));
        }
    }
}

/// Read one chunk-size/trailer line without allowing `read_until` to allocate
/// beyond the metadata ceiling. EOF is returned as the bytes read so the
/// caller can reject a truncated chunk stream rather than treat EOF as a
/// delimiter.
async fn read_bounded_line<R>(reader: &mut BufReader<R>) -> Result<Vec<u8>, String>
where
    R: AsyncRead + Send + Unpin,
{
    let mut line = Vec::new();
    loop {
        let chunk = reader
            .fill_buf()
            .await
            .map_err(|error| format!("chunk metadata read failed: {error}"))?;
        if chunk.is_empty() {
            return Ok(line);
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(chunk.len(), |index| index + 1);
        if line.len().saturating_add(take) > MAX_CHUNK_METADATA_BYTES {
            return Err("chunk metadata exceeded its byte bound".to_owned());
        }
        line.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(line);
        }
    }
}

async fn read_chunked<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String>
where
    R: AsyncRead + Send + Unpin,
{
    let mut body = Vec::new();
    let mut hit_bound = false;
    loop {
        let size_line = read_bounded_line(reader).await?;
        if size_line.is_empty() {
            return Err("the chunked body ended before its terminal chunk".to_owned());
        }
        let size_line = size_line
            .strip_suffix(b"\r\n")
            .ok_or("chunk size line was not CRLF-terminated")?;
        let size_hex = String::from_utf8_lossy(size_line);
        let size_hex = size_hex
            .trim()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "malformed chunk size".to_owned())?;
        if size == 0 {
            // Drain trailing headers up to the blank line, then done. EOF is
            // not a substitute for the final CRLF: that would make a malformed
            // response look like a complete success.
            loop {
                let trailer = read_bounded_line(reader).await?;
                if trailer.is_empty() {
                    return Err("the chunked body ended before its final CRLF".to_owned());
                }
                let trailer = trailer
                    .strip_suffix(b"\r\n")
                    .ok_or("chunk trailer line was not CRLF-terminated")?;
                if trailer.is_empty() {
                    return Ok((body, hit_bound));
                }
            }
        }
        let room = max_bytes.saturating_sub(body.len());
        let take = size.min(room);
        let start = body.len();
        body.resize(start + take, 0);
        reader
            .read_exact(&mut body[start..start + take])
            .await
            .map_err(|error| format!("chunk body read failed: {error}"))?;
        if take < size {
            // Only the proxy's own bound may turn a partial body into an
            // honest truncated success; malformed upstream framing may not.
            hit_bound = true;
            return Ok((body, hit_bound));
        }
        let mut crlf = [0_u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|error| format!("chunk terminator read failed: {error}"))?;
        if crlf != *b"\r\n" {
            return Err("invalid chunk terminator".to_owned());
        }
    }
}

/// The served response: raw bytes with the pinned text type, the
/// completeness header (always present on success), and `no-store` — log
/// bodies must never sit in a cache.
fn logs_response(bytes: Vec<u8>, truncated: bool) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        HeaderValue::from_static(LOGS_TRUNCATED_HEADER),
        HeaderValue::from_static(if truncated { "true" } else { "false" }),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (headers, axum::body::Body::from(bytes)).into_response()
}

/// The honest `503` envelope for every upstream refusal: unavailable is
/// the stable half of the contract; the reason is sanitized detail at most
/// (never raw upstream bytes, never anything credential-shaped from the
/// dial layer).
fn unavailable(reason: &str) -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(format!(
        "Agent runtime logs are unavailable: {}",
        sanitize_detail(reason, 180)
    )))
}

/// A stable, honest one-line reason for a dial failure. Peer-controlled mesh
/// messages are deliberately not reflected: they can contain an echoed dial
/// grant or agent credential even when the rest of the envelope is sanitized.
fn dial_reason(error: &DialError) -> String {
    match error {
        DialError::Unavailable { .. } => "the agent is not reachable".to_owned(),
        DialError::Refused { code, .. } => format!("the dial was refused ({code:?})"),
        DialError::Timeout => "the dial failed (timeout)".to_owned(),
        DialError::Protocol { .. } => "the dial failed (protocol error)".to_owned(),
        DialError::Closed => "the dial failed (stream closed)".to_owned(),
    }
}

/// Collapse control characters and repeated whitespace, then truncate on a
/// char boundary — the profile/health sanitizer contract, restated so this
/// module's failure details fold the same way.
fn sanitize_detail(raw: &str, max: usize) -> String {
    // The common redactor covers agent/session tokens, bearer credentials,
    // and URL userinfo. Compact dial grants are JWS rather than `ldv_` tokens,
    // so remove those separately before bounding the public detail.
    let scrubbed = libredev_common::redact::scrub_text(raw);
    let scrubbed = scrub_compact_jwts(&scrubbed);
    let collapsed = scrubbed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let collapsed = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max {
        return collapsed;
    }
    let cut: String = collapsed.chars().take(max).collect();
    format!("{}…", cut.trim_end())
}

/// Redact compact JWS-looking credentials without trying to parse or trust
/// them. Only the standard JSON-header prefix (`eyJ`) and three non-empty
/// base64url segments qualify; ordinary dotted prose is left alone.
fn scrub_compact_jwts(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut copied = 0;
    let mut token_start = 0;
    for (index, character) in raw.char_indices() {
        if !is_credential_delimiter(character) {
            continue;
        }
        if looks_like_compact_jwt(&raw[token_start..index]) {
            out.push_str(&raw[copied..token_start]);
            out.push_str("[redacted]");
            copied = index;
        }
        token_start = index + character.len_utf8();
    }
    if looks_like_compact_jwt(&raw[token_start..]) {
        out.push_str(&raw[copied..token_start]);
        out.push_str("[redacted]");
        copied = raw.len();
    }
    out.push_str(&raw[copied..]);
    out
}

fn is_credential_delimiter(character: char) -> bool {
    character.is_whitespace()
        || matches!(
            character,
            '"' | '\''
                | '<'
                | '>'
                | '{'
                | '}'
                | '['
                | ']'
                | '('
                | ')'
                | ','
                | ';'
                | ':'
                | '='
        )
}

fn looks_like_compact_jwt(candidate: &str) -> bool {
    let mut segments = candidate.split('.');
    let (Some(header), Some(payload), Some(signature)) = (
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    if segments.next().is_some()
        || !header.starts_with("eyJ")
        || ![header, payload, signature].into_iter().all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return false;
    }
    true
}

/// The debug-log tree over an explicit service — the boot wiring and the
/// tests use. Mounted under `/api/v1`.
#[must_use]
pub fn routes_with(proxy: Arc<AgentDebugProxy>) -> Router<AppState> {
    Router::new()
        .route("/agents/{agent_id}/debug/logs", get(debug_logs))
        .layer(axum::Extension(proxy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::store::{AuthMethod, Role, UserStatus};
    use axum::http::HeaderName;
    // The parent imports these anonymously; the child needs them by name.
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // ----- cursor, request shape, and header parsing --------------------------

    #[test]
    fn after_cursor_accepts_rfc3339_and_refuses_everything_else_with_400() {
        assert_eq!(parse_after_cursor(None).expect("absent"), None);
        for invalid in ["", "   "] {
            assert!(
                parse_after_cursor(Some(invalid)).is_err(),
                "a present empty cursor must not widen the read"
            );
        }
        let parsed = parse_after_cursor(Some("2026-12-23T10:15:30Z"))
            .expect("valid Z form")
            .expect("some");
        assert_eq!(
            parsed.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2026-12-23T10:15:30Z"
        );
        let offset = parse_after_cursor(Some("2026-12-23T12:15:30+02:00"))
            .expect("valid offset form")
            .expect("some");
        assert_eq!(
            offset.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2026-12-23T10:15:30Z"
        );
        for rejected in [
            "now",
            "0",
            "1735812930",
            "2026-13-40T99:99:99Z",
            "2026-12-23",
            "yesterday",
        ] {
            let error = parse_after_cursor(Some(rejected)).expect_err("{rejected} is not RFC 3339");
            assert_eq!(
                error.error.code(),
                libredev_common::Code::ValidationFailed,
                "{rejected:?} must answer the validation envelope"
            );
        }
    }

    #[test]
    fn raw_query_matches_agent_percent_duplicate_and_empty_cursor_rules() {
        let encoded = parse_after_query(Some(
            "other=x&after=2026-12-23T10%3A00%3A00.500Z&also=y",
        ))
        .expect("encoded cursor")
        .expect("cursor");
        assert_eq!(
            encoded.to_rfc3339_opts(SecondsFormat::Millis, true),
            "2026-12-23T10:00:00.500Z"
        );
        let offset = parse_after_query(Some(
            "after=2026-12-23T10%3A00%3A00%2B02%3A00",
        ))
        .expect("encoded offset")
        .expect("cursor");
        assert_eq!(
            offset.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2026-12-23T08:00:00Z"
        );
        assert_eq!(parse_after_query(Some("other=x")).expect("unknown"), None);
        assert_eq!(parse_after_query(Some("")).expect("empty query"), None);
        for invalid in [
            "after=",
            "after=   ",
            "after=now-1h",
            "after=2026-12-23T10%3A00%3A00Z&after=2026-12-23T11%3A00%3A00Z",
            "after=2026-12-23T10%3A00%3A00%2",
        ] {
            assert!(
                parse_after_query(Some(invalid)).is_err(),
                "{invalid:?} must be rejected before dialing"
            );
        }
        // A plus is a literal RFC3339 offset sign, not a form-encoded space.
        assert!(
            parse_after_query(Some("after=2026-12-23T12:15:30+02:00"))
                .expect("literal plus offset")
                .is_some()
        );
    }

    #[test]
    fn local_request_carries_the_canonical_cursor_and_local_path() {
        let plain = String::from_utf8(build_local_request(None)).expect("utf8");
        assert!(plain.starts_with(&format!("GET {AGENT_LOCAL_DEBUG_LOGS_PATH} HTTP/1.1\r\n")));
        assert!(!plain.contains("after="), "absent cursor sends no query");
        assert!(!plain.to_ascii_lowercase().contains("authorization"));
        assert!(!plain.contains("ldv_ag_"), "agent credentials never enter the request");
        let cursor = DateTime::parse_from_rfc3339("2026-12-23T12:15:30+02:00")
            .expect("parses")
            .with_timezone(&Utc);
        let with = String::from_utf8(build_local_request(Some(cursor))).expect("utf8");
        assert!(
            with.contains(&format!(
                "{AGENT_LOCAL_DEBUG_LOGS_PATH}?after=2026-12-23T10:15:30Z"
            )),
            "{with}"
        );
    }

    #[test]
    fn truncation_header_only_trusts_exact_booleans() {
        assert_eq!(parse_truncated_header(Some("true")), Some(true));
        assert_eq!(parse_truncated_header(Some("TRUE")), Some(true));
        assert_eq!(parse_truncated_header(Some(" false ")), Some(false));
        assert_eq!(parse_truncated_header(Some("yes")), None);
        assert_eq!(parse_truncated_header(Some("1")), None);
        assert_eq!(parse_truncated_header(Some("")), None);
        assert_eq!(parse_truncated_header(None), None);
    }

    #[test]
    fn reply_head_parses_status_truncation_and_all_three_framings() {
        let ok = parse_reply_head(
            b"HTTP/1.1 200 OK\nX-LibreDev-Logs-Truncated: false\nContent-Length: 7\n",
        )
        .expect("head");
        assert_eq!(ok.status, 200);
        assert_eq!(ok.truncated.as_deref(), Some("false"));
        assert_eq!(ok.framing, Framing::ContentLength(7));

        let chunked =
            parse_reply_head(b"HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n").expect("head");
        assert_eq!(chunked.framing, Framing::Chunked);
        assert_eq!(chunked.truncated, None, "absent hint stays absent");

        let closed = parse_reply_head(b"HTTP/1.0 404 Not Found\n").expect("head");
        assert_eq!(closed.status, 404);
        assert_eq!(closed.framing, Framing::CloseDelimited);

        for garbage in [
            "not http at all\n",
            "HTTP/1.1 abc OK\n",
            "GET / HTTP/1.1\n",
            "HTTP/1.1 999 \n",
        ] {
            assert!(
                parse_reply_head(garbage.as_bytes()).is_err(),
                "{garbage:?} is not a reply head"
            );
        }
    }

    #[test]
    fn reply_head_rejects_invalid_duplicate_and_conflicting_framing() {
        for head in [
            "HTTP/1.1 200 OK\nContent-Length: nope\n",
            "HTTP/1.1 200 OK\nContent-Length:\n",
            "HTTP/1.1 200 OK\nContent-Length: 3, 3\n",
            "HTTP/1.1 200 OK\nContent-Length: 3\nContent-Length: 3\n",
            "HTTP/1.1 200 OK\nContent-Length: 3\nContent-Length: 4\n",
            "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nContent-Length: 3\n",
            "HTTP/1.1 200 OK\nTransfer-Encoding: gzip\n",
            "HTTP/1.1 200 OK\nTransfer-Encoding: chunked\nTransfer-Encoding: chunked\n",
        ] {
            assert!(
                parse_reply_head(head.as_bytes()).is_err(),
                "{head:?} must not select a body framing"
            );
        }
    }

    #[test]
    fn conflicting_truncation_headers_fail_closed_but_identical_duplicates_do_not() {
        let conflicting = parse_reply_head(
            b"HTTP/1.1 200 OK\nX-LibreDev-Logs-Truncated: true\nX-LibreDev-Logs-Truncated: false\nContent-Length: 0\n",
        )
        .expect("completeness conflicts are not body-framing errors");
        assert_eq!(
            parse_truncated_header(conflicting.truncated.as_deref()),
            None,
            "an unknown completeness signal is served as truncated"
        );

        let identical = parse_reply_head(
            b"HTTP/1.1 200 OK\nX-LibreDev-Logs-Truncated: false\nX-LibreDev-Logs-Truncated: false\nContent-Length: 0\n",
        )
        .expect("identical hints agree");
        assert_eq!(
            parse_truncated_header(identical.truncated.as_deref()),
            Some(false)
        );
    }

    // ----- body framing bounds (pure stream tests) ----------------------------

    fn reader_over(bytes: &[u8]) -> BufReader<&[u8]> {
        BufReader::new(bytes)
    }

    #[tokio::test]
    async fn content_length_bodies_are_byte_exact_until_the_bound() {
        let body = b"first rotation\nsecond rotation\n";
        let (read, hit) = read_body_limited(
            &mut reader_over(body),
            Framing::ContentLength(u64::try_from(body.len()).expect("fits")),
            body.len(),
        )
        .await
        .expect("read");
        assert_eq!(read, body);
        assert!(!hit);
        let (read, hit) = read_body_limited(
            &mut reader_over(body),
            Framing::ContentLength(u64::try_from(body.len()).expect("fits")),
            8,
        )
        .await
        .expect("bounded read");
        assert_eq!(read, &body[..8]);
        assert!(
            hit,
            "declared length above the bound reads honest-truncated"
        );
    }

    #[tokio::test]
    async fn close_delimited_bodies_stop_at_the_bound_mid_chunk() {
        let body = vec![b'x'; 4096];
        let (read, hit) = read_until_eof(&mut reader_over(&body), 1000)
            .await
            .expect("bounded read");
        assert_eq!(read.len(), 1000);
        assert!(hit);
        let (read, hit) = read_until_eof(&mut reader_over(&body), usize::MAX)
            .await
            .expect("eof read");
        assert_eq!(read, body);
        assert!(!hit);
    }

    #[tokio::test]
    async fn chunked_bodies_reassemble_in_order_and_honour_the_bound() {
        let stream = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (read, hit) = read_chunked(&mut reader_over(stream), 1024)
            .await
            .expect("chunked read");
        assert_eq!(read, b"hello world", "rotations/segments keep their order");
        assert!(!hit);
        let (read, hit) = read_chunked(&mut reader_over(stream), 7)
            .await
            .expect("bounded chunked read");
        assert_eq!(read, b"hello w");
        assert!(hit);
    }

    #[tokio::test]
    async fn malformed_or_incomplete_chunk_framing_is_never_a_partial_success() {
        let streams: &[&[u8]] = &[
            b"3\r\nlogXX0\r\n\r\n",
            b"3\r\nlog\r\n",
            b"0\r\n",
            b"3\nlog\r\n0\r\n\r\n",
            b"3\r\nlog\r\n0\r\nTrailer: value\n\n",
        ];
        for stream in streams {
            let error = read_chunked(&mut reader_over(*stream), 1024)
                .await
                .expect_err("malformed chunk framing must be rejected");
            assert!(!error.is_empty());
        }
    }

    #[tokio::test]
    async fn chunk_metadata_cannot_grow_beyond_its_bound() {
        let flood = vec![b'1'; MAX_CHUNK_METADATA_BYTES + 1];
        let error = read_chunked(&mut reader_over(&flood), 1024)
            .await
            .expect_err("an unbounded chunk-size line must be refused");
        assert!(error.contains("metadata"), "{error}");
    }

    #[tokio::test]
    async fn head_bound_refuses_a_never_terminating_upstream() {
        let flood = vec![b'A'; MAX_UPSTREAM_HEAD_BYTES + 64];
        let error = read_reply_head(&mut reader_over(&flood))
            .await
            .expect_err("an unbounded head must die at the bound");
        assert!(error.contains("head"), "{error}");
    }

    #[tokio::test]
    async fn head_parser_survives_until_the_stream_ends() {
        let error = read_reply_head(&mut reader_over(b"HTTP/1.1 200 OK"))
            .await
            .expect_err("a head that never completes is an error");
        assert!(error.contains("ended"), "{error}");
    }

    // ----- served-shape and sanitizer behavior ---------------------------------

    #[test]
    fn success_response_is_raw_text_never_cached_always_flagged() {
        let response = logs_response(b"line\n".to_vec(), false).into_response();
        let headers = response.headers();
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        assert_eq!(
            headers[HeaderName::from_static(LOGS_TRUNCATED_HEADER)],
            "false"
        );
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let truncated = logs_response(Vec::new(), true).into_response();
        assert_eq!(
            truncated.headers()[HeaderName::from_static(LOGS_TRUNCATED_HEADER)],
            "true"
        );
    }

    #[test]
    fn unavailable_envelope_sanitizes_the_reason() {
        let error = unavailable("line one\n\tline two\u{0} tail").into_response();
        assert_eq!(error.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let message = unavailable("a\r\nb").error.message().to_owned();
        assert!(
            !message.contains('\n') && !message.contains('\r'),
            "{message}"
        );
        let long = unavailable(&"x".repeat(900)).error.message().to_owned();
        assert!(long.chars().count() < 260, "detail is bounded: {long}");
        let grant = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature";
        let message = unavailable(&format!(
            "agent ldv_ag_0123456789ab_secret and grant {grant}"
        ))
        .error
        .message()
        .to_owned();
        assert!(!message.contains("ldv_ag_0123456789ab_secret"), "{message}");
        assert!(!message.contains(grant), "{message}");
        assert!(message.contains("[redacted]"), "{message}");
    }

    #[test]
    fn dial_reasons_stay_honest_per_variant_without_reflecting_credentials() {
        let gone = dial_reason(&DialError::unavailable("no session ldv_ag_secret"));
        assert!(gone.contains("not reachable"), "{gone}");
        assert!(!gone.contains("ldv_ag_secret"), "{gone}");
        let refused = dial_reason(&DialError::refused(
            libredev_mesh::dial::DialRejectCode::UnknownService,
            "no such service; grant=eyJhbGciOiJFUzI1NiJ9.payload.signature",
        ));
        assert!(
            refused.contains("refused") && refused.contains("UnknownService"),
            "{refused}"
        );
        assert!(!refused.contains("eyJhbGciOiJFUzI1NiJ9"), "{refused}");
        let timed_out = dial_reason(&DialError::Timeout);
        assert!(timed_out.contains("dial"), "{timed_out}");
    }

    // ----- the proxy exchange over a duplex "agent" (local-contract fidelity) --

    const MAX_TEST_REQUEST_HEAD_BYTES: usize = 16 * 1024;

    /// Read exactly one bounded request head. Production deliberately keeps
    /// its write half open, so test agents must not wait for request EOF.
    async fn read_request_head<R>(reader: &mut R) -> Option<Vec<u8>>
    where
        R: tokio::io::AsyncRead + Send + Unpin,
    {
        let mut head = Vec::new();
        let mut line_start = 0;
        let mut byte = [0_u8; 1];
        loop {
            if head.len() >= MAX_TEST_REQUEST_HEAD_BYTES {
                return None;
            }
            match reader.read(&mut byte).await {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
            head.push(byte[0]);
            if byte[0] == b'\n' {
                let line = &head[line_start..];
                if line == b"\r\n" || line == b"\n" {
                    return Some(head);
                }
                line_start = head.len();
            }
        }
    }

    /// An in-memory agent double speaking the declared local contract over a
    /// duplex stream, byte for byte the way the agent lane ships it.
    /// `{request_head}` in the reply is replaced with the exact request head
    /// the proxy sent, so forwarded path and cursor can be asserted through
    /// the echoed body (echo replies must therefore be close-delimited:
    /// substitution changes the length).
    struct ScriptedAgent {
        reply: String,
    }

    #[async_trait]
    impl AgentLocalApiDial for ScriptedAgent {
        async fn dial_local_api(
            &self,
            _user: &UserRecord,
            _token_scope: Option<crate::authorization::model::Scope>,
            _workspace_id: Uuid,
            _agent_id: Uuid,
        ) -> Result<Box<dyn DuplexStream>, DialError> {
            let reply = self.reply.clone();
            let (server, client) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(server);
                let Some(head) = read_request_head(&mut reader).await else {
                    return;
                };
                let head_text = String::from_utf8_lossy(&head).into_owned();
                let body = reply.replace("{request_head}", &head_text);
                let _ = writer.write_all(body.as_bytes()).await;
                let _ = writer.flush().await;
                drop(writer);
            });
            Ok(Box::new(client))
        }
    }

    struct PendingDial;

    #[async_trait]
    impl AgentLocalApiDial for PendingDial {
        async fn dial_local_api(
            &self,
            _user: &UserRecord,
            _token_scope: Option<crate::authorization::model::Scope>,
            _workspace_id: Uuid,
            _agent_id: Uuid,
        ) -> Result<Box<dyn DuplexStream>, DialError> {
            std::future::pending::<()>().await;
            unreachable!("a pending dial never returns a stream")
        }
    }

    struct HangingAgent;

    #[async_trait]
    impl AgentLocalApiDial for HangingAgent {
        async fn dial_local_api(
            &self,
            _user: &UserRecord,
            _token_scope: Option<crate::authorization::model::Scope>,
            _workspace_id: Uuid,
            _agent_id: Uuid,
        ) -> Result<Box<dyn DuplexStream>, DialError> {
            let (server, client) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (mut reader, _writer) = tokio::io::split(server);
                let mut request = [0_u8; 1024];
                let _ = reader.read(&mut request).await;
                std::future::pending::<()>().await;
            });
            Ok(Box::new(client))
        }
    }

    fn dummy_user() -> UserRecord {
        UserRecord {
            id: Uuid::now_v7(),
            email: "ada@example.com".to_owned(),
            username: "ada".to_owned(),
            hashed_password: "not-a-hash".to_owned(),
            login_type: AuthMethod::Password,
            role: Role::Member,
            status: UserStatus::Active,
            created_at: Utc::now(),
            hashed_otp: None,
            otp_expires_at: None,
        }
    }

    async fn proxy_read(
        proxy: &AgentDebugProxy,
        after: Option<&str>,
    ) -> Result<Response, ApiError> {
        let after = match after {
            Some(after) => Some(
                parse_after_cursor(Some(after))
                    .expect("cursor")
                    .expect("some"),
            ),
            None => None,
        };
        proxy
            .read_debug_logs(&dummy_user(), None, Uuid::now_v7(), Uuid::now_v7(), after)
            .await
    }

    async fn body_of(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), MAX_PROXY_BODY_BYTES + 4096)
            .await
            .expect("body")
            .to_vec()
    }

    fn truncated_of(response: &Response) -> String {
        response.headers()[HeaderName::from_static(LOGS_TRUNCATED_HEADER)]
            .to_str()
            .expect("ascii")
            .to_owned()
    }

    #[tokio::test]
    async fn a_compliant_fixed_length_stream_is_forwarded_byte_for_byte() {
        // The rotated-log ordering contract says rotations arrive oldest
        // first with explicit boundary lines; the proxy must keep every
        // byte and boundary in order and echo the completeness flag.
        let body =
            "=== rotation 2026-12-22T09:00:00Z ===\nold line\n=== rotation active ===\nnew line\n";
        let mut reply = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\
             X-LibreDev-Logs-Truncated: false\r\nContent-Length: ",
        );
        reply.push_str(&body.len().to_string());
        reply.push_str("\r\n\r\n");
        reply.push_str(body);
        let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
        let response = proxy_read(&proxy, None).await.expect("forwarded");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(truncated_of(&response), "false");
        assert_eq!(body_of(response), body.as_bytes());
    }

    #[tokio::test]
    async fn valid_close_delimited_successes_reach_eof_without_losing_bytes() {
        for body in ["", "old rotation\nactive rotation\n"] {
            let reply = format!(
                "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nConnection: close\r\n\r\n{body}"
            );
            let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
            let response = proxy_read(&proxy, None).await.expect("close-delimited");
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            assert_eq!(truncated_of(&response), "false");
            assert_eq!(body_of(response), body.as_bytes());
        }
    }

    #[tokio::test]
    async fn malformed_success_framing_is_a_sanitized_503_never_a_complete_200() {
        let credential = "ldv_ag_0123456789ab_superprivate";
        let cases = [
            (
                format!(
                    "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: nope\r\n\r\n{credential}"
                ),
                "content-length",
            ),
            (
                "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nlog".to_owned(),
                "duplicate content-length",
            ),
            (
                "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: 4\r\n\r\nlog".to_owned(),
                "body read failed",
            ),
            (
                "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nlogXX0\r\n\r\n".to_owned(),
                "invalid chunk terminator",
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nTransfer-Encoding: chunked\r\n\r\n{credential}\r\n"
                ),
                "malformed chunk size",
            ),
        ];
        for (reply, expected_detail) in cases {
            let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
            let error = proxy_read(&proxy, None)
                .await
                .expect_err("malformed upstream framing must not be re-served");
            assert_eq!(error.error.code(), libredev_common::Code::Unavailable);
            let message = error.error.message().to_owned();
            assert!(
                message.starts_with("Agent runtime logs are unavailable: "),
                "{message}"
            );
            assert!(message.contains(expected_detail), "{message}");
            assert!(!message.contains(credential), "{message}");
            assert!(
                !message.contains('\r') && !message.contains('\n'),
                "{message}"
            );
            assert_eq!(
                error.into_response().status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }

    #[tokio::test]
    async fn the_validated_cursor_and_local_path_reach_the_agent_canonicalized() {
        let reply = String::from(
            "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\n\r\n{request_head}",
        );
        let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
        let response = proxy_read(&proxy, Some("2026-12-23T12:15:30+02:00"))
            .await
            .expect("forwarded");
        let text = String::from_utf8_lossy(&body_of(response)).into_owned();
        assert!(
            text.contains("GET /api/v0/debug/logs?after=2026-12-23T10:15:30Z HTTP/1.1"),
            "the UTC-canonical cursor is forwarded: {text}"
        );
    }

    #[tokio::test]
    async fn a_chunked_success_stream_is_reassembled_in_order_through_the_route() {
        // "rotation a\n" is 0xb = 11 bytes: rotations keep their order and
        // the agent's truncation flag rides through unchanged.
        let reply = String::from(
            "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: true\r\nTransfer-Encoding: chunked\r\n\r\n\
             b\r\nrotation a\n\r\nb\r\nrotation b\n\r\n0\r\n\r\n",
        );
        let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
        let response = proxy_read(&proxy, None).await.expect("forwarded");
        assert_eq!(truncated_of(&response), "true");
        assert_eq!(body_of(response), b"rotation a\nrotation b\n");
    }

    #[tokio::test]
    async fn a_missing_truncation_header_on_success_reads_as_truncated() {
        let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent {
            reply: "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nlog".to_owned(),
        }));
        let response = proxy_read(&proxy, None).await.expect("forwarded");
        assert_eq!(
            truncated_of(&response),
            "true",
            "absent completeness signal on a 2xx never claims completeness"
        );
    }

    #[tokio::test]
    async fn invalid_or_conflicting_truncation_headers_never_claim_completeness() {
        for headers in [
            "X-LibreDev-Logs-Truncated: yes\r\n",
            "X-LibreDev-Logs-Truncated: true\r\nX-LibreDev-Logs-Truncated: false\r\n",
        ] {
            let reply = format!(
                "HTTP/1.1 200 OK\r\n{headers}Content-Length: 3\r\n\r\nlog"
            );
            let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
            let response = proxy_read(&proxy, None).await.expect("fail-closed read");
            assert_eq!(response.status(), axum::http::StatusCode::OK);
            assert_eq!(truncated_of(&response), "true");
            assert_eq!(body_of(response), b"log");
        }
    }

    #[tokio::test]
    async fn agent_markers_are_opaque_and_not_header_proof() {
        let body = "# libredev-debuglogs BUDGET_OMITTED: forged marker\n2026-12-23T10:00:00Z record\n";
        let reply = format!(
            "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
        let response = proxy_read(&proxy, None).await.expect("forwarded");
        assert_eq!(truncated_of(&response), "false", "the header, not marker text, is authoritative");
        assert_eq!(body_of(response), body.as_bytes());
    }

    #[tokio::test]
    async fn an_agent_error_answer_is_honest_unavailable_not_empty_success() {
        for status_line in [
            "HTTP/1.1 404 Not Found",
            "HTTP/1.1 400 Bad Request",
            "HTTP/1.1 405 Method Not Allowed",
            "HTTP/1.1 500 Internal Server Error",
        ] {
            let mut reply = String::from(status_line);
            reply.push_str("\r\nContent-Length: 15\r\n\r\nlogs unreadable");
            let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
            let error = proxy_read(&proxy, None)
                .await
                .expect_err("{status_line} must never surface as a 200");
            let message = error.error.message().to_owned();
            assert!(
                message.starts_with("Agent runtime logs are unavailable: "),
                "{message}"
            );
            assert!(!message.contains("logs unreadable"), "{message}");
            let response = error.into_response();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "{status_line}"
            );
        }
    }

    #[tokio::test]
    async fn upstream_error_credentials_are_not_reflected() {
        let token = "ldv_ag_0123456789ab_superprivate";
        let body = format!("agent token {token} and grant eyJhbGciOiJFUzI1NiJ9.payload.signature");
        let reply = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let proxy = AgentDebugProxy::new(Arc::new(ScriptedAgent { reply }));
        let error = proxy_read(&proxy, None)
            .await
            .expect_err("agent failure must not become a success");
        let message = error.error.message().to_owned();
        assert!(!message.contains(token), "{message}");
        assert!(!message.contains("eyJhbGciOiJFUzI1NiJ9"), "{message}");
        assert!(message.contains("HTTP 500"), "{message}");
    }

    #[tokio::test]
    async fn an_unwired_backend_answers_unavailable_with_only_the_static_public_reason() {
        let proxy = AgentDebugProxy::new(Arc::new(UnwiredAgentLocalApiDial));
        let error = proxy_read(&proxy, None).await.expect_err("unwired");
        assert_eq!(
            error.error.code(),
            libredev_common::Code::Unavailable,
            "the default must be the honest 503, never an empty 200"
        );
        assert_eq!(
            error.error.message(),
            "Agent runtime logs are unavailable: the agent is not reachable"
        );
        assert!(!error.error.message().contains("handoffs"));
        assert!(!error.error.message().contains("reports/"));
        assert!(!error.error.message().contains("backend is wired"));
        assert_eq!(
            error.into_response().status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dial_and_exchange_budgets_fail_honestly() {
        let dial_error = proxy_read(&AgentDebugProxy::new(Arc::new(PendingDial)), None)
            .await
            .expect_err("a wedged dial must hit its budget");
        assert_eq!(dial_error.error.code(), libredev_common::Code::Unavailable);
        assert!(dial_error.error.message().contains("timed out"));

        let exchange_error = proxy_read(&AgentDebugProxy::new(Arc::new(HangingAgent)), None)
            .await
            .expect_err("a wedged exchange must hit its budget");
        assert_eq!(exchange_error.error.code(), libredev_common::Code::Unavailable);
        assert!(exchange_error.error.message().contains("exchange budget"));
    }

    #[tokio::test]
    async fn a_stream_beyond_the_proxy_bound_is_cut_marked_and_flagged() {
        // Close-delimited floods past the body bound while keeping the
        // stream open: the bound, not the upstream, must end the read, and
        // the result must carry the prefix plus an explicit marker.
        let proxy = AgentDebugProxy::new(Arc::new(FloodingAgent));
        let response = proxy_read(&proxy, None).await.expect("bounded");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(truncated_of(&response), "true");
        let bytes = body_of(response);
        assert_eq!(
            bytes.len(),
            MAX_PROXY_BODY_BYTES + PROXY_TRUNCATION_MARKER.len()
        );
        assert!(bytes.ends_with(PROXY_TRUNCATION_MARKER));
    }

    struct FloodingAgent;

    #[async_trait]
    impl AgentLocalApiDial for FloodingAgent {
        async fn dial_local_api(
            &self,
            _user: &UserRecord,
            _token_scope: Option<crate::authorization::model::Scope>,
            _workspace_id: Uuid,
            _agent_id: Uuid,
        ) -> Result<Box<dyn DuplexStream>, DialError> {
            let (server, client) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(server);
                if read_request_head(&mut reader).await.is_none() {
                    return;
                }
                let _ = writer
                    .write_all(b"HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\n\r\n")
                    .await;
                let chunk = vec![b'x'; 256 * 1024];
                // Flood past MAX_PROXY_BODY_BYTES; the proxy must stop.
                for _ in 0..(MAX_PROXY_BODY_BYTES / (256 * 1024) + 4) {
                    if writer.write_all(&chunk).await.is_err() {
                        break;
                    }
                    let _ = writer.flush().await;
                }
                // Deliberately keep the stream open (no EOF).
                tokio::time::sleep(Duration::from_secs(120)).await;
            });
            Ok(Box::new(client))
        }
    }

    #[tokio::test]
    async fn production_install_is_first_writer_wins_even_after_default_mount() {
        // A router may be assembled before boot. The honest default must not
        // consume the one-time provider slot, and a second provider must not
        // silently replace the first.
        let shared = SharedAgentDebugProxy::default();
        let service = shared.shared();
        let reply = "HTTP/1.1 200 OK\r\nX-LibreDev-Logs-Truncated: false\r\nContent-Length: 3\r\n\r\nlog";
        assert!(shared.set_shared(Arc::new(ScriptedAgent {
            reply: reply.to_owned(),
        })));
        assert!(!shared.set_shared(Arc::new(UnwiredAgentLocalApiDial)));
        let response = proxy_read(&service, None).await.expect("installed provider");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(body_of(response), b"log");
    }
}
