//! Local API server on the agent unix socket (spec 13 "IDE and SSH").
//!
//! Serves `<state_dir>/agent.sock` for in-workspace tooling (`libredev
//! ssh-config` `ProxyCommand` consumers, editors). No token: loopback-socket
//! access is the authority, matching the spec 07 local-surface rule. Routes:
//!
//! - `GET /` hello marker for liveness probes.
//! - `GET /api/v0/tcp/<port>` with `Upgrade: tcp` and `Connection: upgrade`
//!   proxies the stream to `127.0.0.1:<port>` (the "tcp upgrade" tunnel the
//!   CLI/server agent connector uses, Coder-compatible handshake). Per spec 13
//!   the `Libredev-Client-Session-Id` header is mandatory (stricter than
//!   Coder, which only warns) so every forward is auditable, and ports 1..=8
//!   are refused: the spec 13 port plan reserves them for agent-internal
//!   services (2 reconnecting PTY, 3 speedtest, 4 this API, 22 SSH).
//!   Forwards audit as canonical `port_forwarding` events under one
//!   connection id per forward: the id is allocated when the dial starts
//!   and reused by both the `connect` and the single `disconnect`. When the
//!   supervisor installs its firewall reporter, the outbound loopback attempt
//!   is decided and reported before dialing; a deny answers 403 without a
//!   target connection, while disabled/unpublished policy intentionally allows.
//! - `POST /api/v0/app-status` with a bounded JSON body
//!   `{"app": "<slug>", "state": "working"|"idle"|"complete"|"failure",
//!   "message": "...", "uri": "..."}` accepts one app-status transition from
//!   an in-workspace app (see [`crate::appstatus`]). The slug resolves
//!   through the agent's own manifest — only this agent's apps are
//!   resolvable — state, message, and uri are validated against the wire
//!   bounds, and the resolved transition is queued for the credentialed
//!   forwarder. The agent credential never crosses this socket: answers are
//!   static strings, and control-plane outcomes (success or any failure)
//!   never reach the submitting app.
//! - `GET /api/v0/debug/logs` with an optional `?after=<RFC3339>` cursor
//!   answers with the agent's rotating runtime debug log as raw
//!   `text/plain; charset=utf-8` bytes (never a JSON envelope) plus the
//!   authoritative `X-LibreDev-Logs-Truncated: true|false` header, per
//!   [`crate::debuglogs`]. The read is bounded (newest-first, 10 MiB
//!   active-file ceiling, 100 MiB combined ceiling) with explicit
//!   machine-tagged truncation markers for every omission; missing or
//!   unreadable logs answer 503/500 explicitly, never an empty success.
//!   This is the support-bundle source for the server proxy and CLI — it
//!   exists on the unix socket only, and the agent credential stays inside
//!   the agent by construction (the read never consults the API).
//!
//! Serve failures (e.g. an over-long socket path) degrade the epoch to
//! "no local API" with a warning; the supervisor never fails on them. The
//! socket itself is unix-only; other targets keep the handle inert.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::watch;

use crate::ptyhost::ConnectionEventHook;

/// Socket file name under the state dir.
pub const SOCKET_NAME: &str = "agent.sock";
/// Lowest user-forwardable TCP port; 1..=8 are reserved agent services.
pub const MIN_FORWARD_PORT: u16 = 9;
/// Required header carrying the server session id on tcp upgrades.
pub const CLIENT_SESSION_HEADER: &str = "libredev-client-session-id";
/// Path prefix of the tcp-forward upgrade route.
pub const FORWARD_PREFIX: &str = "/api/v0/tcp/";
/// Exact path of the in-workspace app-status intake route.
pub const APP_STATUS_PATH: &str = "/api/v0/app-status";
/// Exact path of the runtime debug-log read route (query `?after=` optional).
pub const DEBUG_LOGS_PATH: &str = "/api/v0/debug/logs";
/// Authoritative truncation signal on a successful debug-log response: a
/// constant the response writer sets from the read outcome, never derived
/// from log bytes, so body content cannot forge it. Casing is the pinned
/// display casing on the wire (HTTP names are case-insensitive).
pub const LOGS_TRUNCATED_HEADER: &str = "X-LibreDev-Logs-Truncated";

/// Handle to the local API server; created per epoch, stopped via [`Self::stop`]
/// (shutdown step 3, `stop` class) or the supervisor's stop receiver.
pub struct LocalApi {
    socket_path: PathBuf,
    event_hook: Option<ConnectionEventHook>,
    app_status: Option<Arc<crate::appstatus::AppStatusReporter>>,
    /// Shared epoch enforcement/reporting handle. The supervisor installs the
    /// same reporter in the epoch worker; standalone users may leave it off.
    firewall: Option<Arc<crate::firewall::FirewallReporter>>,
    /// Root of the rotating runtime debug log (see [`crate::debuglogs`]).
    /// Without it the debug-log route honestly reports itself unavailable.
    debug_log_root: Option<PathBuf>,
    stop_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for LocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalApi")
            .field("socket_path", &self.socket_path)
            .field("event_hook", &self.event_hook.is_some())
            .field("app_status", &self.app_status.is_some())
            .field("firewall", &self.firewall.is_some())
            .field("debug_log_root", &self.debug_log_root)
            .finish_non_exhaustive()
    }
}

impl LocalApi {
    /// Record the socket path `<state_dir>/agent.sock`; binding happens in
    /// [`Self::run`] so construction never fails.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        let (stop_tx, _) = watch::channel(false);
        Self {
            socket_path: state_dir.join(SOCKET_NAME),
            event_hook: None,
            app_status: None,
            firewall: None,
            debug_log_root: None,
            stop_tx,
        }
    }

    /// Report forward connect/disconnect audit events through `hook`
    /// (same destination as the PTY host's events: the conn reporter).
    #[must_use]
    pub fn with_connection_event_hook(mut self, hook: ConnectionEventHook) -> Self {
        self.event_hook = Some(hook);
        self
    }

    /// Accept app-status submissions resolved by `reporter` against the
    /// agent's own manifest. The reporter is a submission handle only:
    /// the agent credential stays inside its forwarding task, and the
    /// socket's answers are static regardless of what the control plane
    /// does with the queued transition. Without this builder the intake
    /// route honestly reports itself unavailable.
    #[must_use]
    pub fn with_app_status(mut self, reporter: Arc<crate::appstatus::AppStatusReporter>) -> Self {
        self.app_status = Some(reporter);
        self
    }

    /// Enforce and report TCP forward decisions through the epoch's shared
    /// firewall reporter. The reporter owns the authenticated API handle; this
    /// socket receives only the fixed loopback destination and never a token.
    #[must_use]
    pub fn with_firewall(mut self, reporter: Arc<crate::firewall::FirewallReporter>) -> Self {
        self.firewall = Some(reporter);
        self
    }

    /// Serve `GET /api/v0/debug/logs` from `root` (the rotating runtime
    /// debug log directory; see [`crate::debuglogs`]). The read is
    /// credential-free and confined to `root`, so the agent credential and
    /// every other state-dir file stay out of reach of this socket. Without
    /// this builder the route honestly reports itself 503-unavailable.
    #[must_use]
    pub fn with_debug_logs(mut self, root: PathBuf) -> Self {
        self.debug_log_root = Some(root);
        self
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Signal the serve loop to exit (shutdown step 3). Safe no-op when
    /// [`Self::run`] never started; a stop that arrives before the loop
    /// subscribes still ends it immediately because watch keeps the value.
    #[allow(clippy::unused_async)] // awaited as a step of the close sequence
    pub async fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// No local API surface off unix targets: return without touching the
    /// socket path so the epoch proceeds identically.
    #[cfg(not(unix))]
    #[allow(clippy::unused_async)] // same serve-task signature as unix
    pub async fn run(self: Arc<Self>, _stop: watch::Receiver<bool>) {
        tracing::debug!("local api is unix-only; no socket served");
    }
}

/// Raw byte budget for one request head; requests are one-line GETs (or a
/// one-line POST head for the app-status intake).
#[cfg(unix)]
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Read budget for a client request head before the socket is dropped.
#[cfg(unix)]
const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Read budget for the app-status intake body after the head completed.
#[cfg(unix)]
const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Byte budget for one app-status intake JSON body. Generous against the
/// message/uri wire bounds ([`libredev_agent_api::MAX_APP_STATUS_MESSAGE_BYTES`],
/// [`libredev_agent_api::MAX_APP_STATUS_URI_BYTES`]) yet small enough that a
/// hostile body can never strain the agent: the full JSON must fit inside
/// this cap before it is even parsed.
#[cfg(unix)]
const MAX_APP_STATUS_BODY_BYTES: usize = 8 * 1024;
/// Connect budget to the forwarded localhost target.
#[cfg(unix)]
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Exact bytes written on a successful upgrade (spec 13 handshake).
#[cfg(unix)]
const SWITCHING_PROTOCOLS: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n";

/// The unix-socket serving half: accept loop, request routing, forwarding.
#[cfg(unix)]
impl LocalApi {
    /// Serve the unix socket until `stop` flips, this handle is stopped, or
    /// the supervisor drops the stop sender. Bind failures warn and return:
    /// the local API is an extra surface, never a reason to end an epoch.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        // Subscribe before the liveness check so a stop that lands while
        // binding still wakes the loop (watch only signals new values).
        let mut inner_stop = self.stop_tx.subscribe();
        if *stop.borrow() || *inner_stop.borrow_and_update() {
            return;
        }
        let listener = match self.bind().await {
            Ok(listener) => listener,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    socket = %self.socket_path.display(),
                    "local api bind failed; local routes stay unavailable this epoch"
                );
                return;
            }
        };
        tracing::debug!(socket = %self.socket_path.display(), "local api serving");
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    let _ = changed;
                    break;
                }
                changed = inner_stop.changed() => {
                    let _ = changed;
                    break;
                }
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = joined {
                        if !error.is_cancelled() {
                            tracing::debug!(error = %error, "local api connection task failed");
                        }
                    }
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let this = Arc::clone(&self);
                        tasks.spawn(async move {
                            if let Err(error) = this.handle(stream).await {
                                tracing::debug!(error = %error, "local api connection ended");
                            }
                        });
                    }
                    Err(error) => tracing::warn!(error = %error, "local api accept failed"),
                },
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        let _ = tokio::fs::remove_file(&self.socket_path).await;
    }

    /// Bind the unix socket, clearing a stale socket file from a previous
    /// epoch (the agent owns this path inside its state dir).
    async fn bind(&self) -> std::io::Result<tokio::net::UnixListener> {
        if let Some(parent) = self.socket_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        match tokio::fs::remove_file(&self.socket_path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        tokio::net::UnixListener::bind(&self.socket_path)
    }

    /// Read one request head and act on the routed decision.
    async fn handle(&self, mut stream: tokio::net::UnixStream) -> std::io::Result<()> {
        let head = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream))
            .await
            .map_err(|_| io_error(std::io::ErrorKind::TimedOut, "request head timed out"))??;
        match decide(&head) {
            Decision::Respond { status, body } => respond(&mut stream, status, body).await,
            Decision::Forward { port, session } => self.forward(&mut stream, port, &session).await,
            Decision::AppStatus => self.intake_app_status(&mut stream, &head).await,
            Decision::DebugLogs(cursor) => self.serve_debug_logs(&mut stream, cursor).await,
        }
    }

    /// Route the bounded `POST /api/v0/app-status` intake: read the
    /// `Content-Length`-delimited JSON body (already size-capped before a
    /// single body byte is read), hand it to the manifest-resolving
    /// reporter, and answer with one of a few static strings. Control-plane
    /// outcomes never surface here — [`crate::appstatus::AppStatusReporter::submit`]
    /// acknowledges queueing, and the credentialed forwarder owns whatever
    /// happens next — so neither the agent credential nor any server error
    /// material can reach a workspace app.
    async fn intake_app_status(
        &self,
        stream: &mut tokio::net::UnixStream,
        head: &HeadRequest,
    ) -> std::io::Result<()> {
        let Some(reporter) = &self.app_status else {
            return respond(stream, 503, "app status intake is unavailable\n").await;
        };
        let Some(declared) = content_length(head) else {
            return respond(stream, 400, "app status intake requires a JSON body\n").await;
        };
        if declared == 0 {
            return respond(stream, 400, "app status intake requires a JSON body\n").await;
        }
        if declared > MAX_APP_STATUS_BODY_BYTES {
            // Refuse on the head alone: oversized bodies are never read.
            return respond(stream, 413, "app status body is too large\n").await;
        }
        let body = match tokio::time::timeout(BODY_TIMEOUT, read_body(stream, declared)).await {
            Ok(result) => result?,
            Err(_) => {
                return respond(stream, 400, "app status body did not arrive in time\n").await;
            }
        };
        let Ok(intake) = serde_json::from_slice::<IntakeBody>(&body) else {
            return respond(
                stream,
                400,
                "app status body must be a JSON object with app and state\n",
            )
            .await;
        };
        match reporter.submit(
            &intake.app,
            &intake.state,
            &intake.message,
            intake.uri.as_deref(),
        ) {
            Ok(()) => respond(stream, 202, "app status accepted\n").await,
            Err(error) => {
                let (status, reason) = intake_rejection(error);
                respond(stream, status, reason).await
            }
        }
    }

    /// Serve `GET /api/v0/debug/logs[?after=<RFC3339>]` (contract pinned in
    /// `reports/agent-runtime-debug-logs.md`). The filesystem walk is
    /// blocking and may read up to the combined ceiling, so it runs on the
    /// blocking pool, never on the accept-loop task. Success is raw
    /// `text/plain; charset=utf-8` with the authoritative
    /// [`LOGS_TRUNCATED_HEADER`]; every failure mode — unwired route,
    /// malformed cursor, missing root/active file, read error — answers an
    /// explicit status with a one-line reason. The reason strings carry only
    /// fixed text plus OS error material for paths under the agent's own
    /// log root: no request body, no environment value, and no credential
    /// ever reaches this socket by construction.
    async fn serve_debug_logs(
        &self,
        stream: &mut tokio::net::UnixStream,
        cursor: DebugCursor,
    ) -> std::io::Result<()> {
        let Some(root) = self.debug_log_root.clone() else {
            return respond(stream, 503, "debug logs are unavailable on this agent\n").await;
        };
        let after = match cursor {
            DebugCursor::Absent => None,
            DebugCursor::Invalid => {
                return respond(stream, 400, "after must be one RFC 3339 timestamp\n").await;
            }
            DebugCursor::Valid(timestamp) => Some(timestamp),
        };
        let outcome = tokio::task::spawn_blocking(move || {
            crate::debuglogs::read_debug_logs(
                &root,
                after,
                &crate::debuglogs::ReadLimits::default(),
            )
        })
        .await;
        match outcome {
            Err(_) => respond(stream, 500, "debug log read failed inside the agent\n").await,
            Ok(Err(crate::debuglogs::DebugLogReadError::Root { source, .. })) => {
                // Covers an older agent's missing runtime directory and the
                // no-active-file case: explicitly "not available", never an
                // empty 200 the CLI would archive as "logs were clean".
                respond(
                    stream,
                    503,
                    &format!("debug logs are not available yet: {source}\n"),
                )
                .await
            }
            Ok(Err(error)) => respond(stream, 500, &format!("{error}\n")).await,
            Ok(Ok(read)) => respond_debug_logs(stream, read).await,
        }
    }

    /// Evaluate the exact outbound TCP attempt used by [`Self::forward`].
    /// This crate-visible seam keeps policy tests independent of live sockets;
    /// production calls it immediately before `TcpStream::connect`.
    pub(crate) fn firewall_allows(
        &self,
        port: u16,
        destination: &str,
    ) -> Result<bool, crate::firewall::ReporterError> {
        let Some(reporter) = &self.firewall else {
            return Ok(true);
        };
        let flow = libredev_agent_api::ConnectionAttempt {
            direction: libredev_agent_api::FirewallDirection::Outbound,
            protocol: libredev_agent_api::FirewallProtocol::Tcp,
            address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            port: Some(port),
        };
        let decision = reporter.decide(&flow, destination)?;
        Ok(decision.action == libredev_agent_api::FirewallAction::Allow)
    }

    /// Upgrade handshake then bidirectional copy to `127.0.0.1:<port>`.
    ///
    /// Audit lifecycle: one connection id (UUID v7, allocated here) names
    /// the whole forward. The canonical `port_forwarding` method plus the
    /// `host:port` destination ride every event; the `connect` opens the
    /// row and exactly one `disconnect` closes it — after the copy settles
    /// (with byte totals), after a copy error, or when the serve loop
    /// aborts the task during shutdown ([`ForwardAudit`]'s drop path). A
    /// failed dial (502/504) or policy refusal (403/503) pairs its `connect`
    /// with an immediate close under the same id so no row stays open forever.
    async fn forward<S>(&self, stream: &mut S, port: u16, session: &str) -> std::io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let destination = format!("{}:{port}", std::net::Ipv4Addr::LOCALHOST);
        let mut audit = ForwardAudit::new(self.event_hook.clone(), session.to_owned(), destination);
        let target = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        match self.firewall_allows(port, &audit.destination) {
            Ok(true) => {}
            Ok(false) => {
                audit.report_failed_connect(403, Some("denied by firewall policy".to_owned()));
                return respond(stream, 403, "forward denied by firewall policy\n").await;
            }
            Err(_) => {
                // A valid published disabled/unpublished policy returns an
                // allow decision above. Only an internal decision/queue error
                // reaches this fail-closed branch; never dial unattributed.
                tracing::warn!("firewall decision failed; refusing the TCP forward");
                audit.report_failed_connect(
                    503,
                    Some("firewall decision unavailable".to_owned()),
                );
                return respond(stream, 503, "firewall decision unavailable\n").await;
            }
        }
        let mut tcp =
            match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(target))
                .await
            {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(error)) => {
                    audit.report_failed_connect(502, Some(error.to_string()));
                    return respond(stream, 502, "forward target unreachable\n").await;
                }
                Err(_) => {
                    audit.report_failed_connect(504, Some("connect timeout".to_owned()));
                    return respond(stream, 504, "forward target timeout\n").await;
                }
            };
        tokio::io::AsyncWriteExt::write_all(stream, SWITCHING_PROTOCOLS).await?;
        tokio::io::AsyncWriteExt::flush(stream).await?;
        audit.report_connect(101);
        match tokio::io::copy_bidirectional(stream, &mut tcp).await {
            Ok((to_target, to_client)) => {
                audit.settle(101, None, Some(to_target), Some(to_client));
                Ok(())
            }
            Err(error) => {
                audit.settle(500, Some(error.to_string()), None, None);
                Err(error)
            }
        }
    }
}

/// Per-forward connection audit: one id for the whole lifecycle, exactly
/// one `disconnect` once the `connect` has been reported. Dropping an armed
/// guard without a settled close (task abort during shutdown) still emits
/// the close — with an "interrupted" reason and no byte totals — so every
/// opened row closes even when the copy never returns.
#[cfg(unix)]
struct ForwardAudit {
    hook: Option<ConnectionEventHook>,
    connection_id: String,
    client_session_id: String,
    destination: String,
    /// True once the `connect` event has been reported; only then does a
    /// drop owe the server a `disconnect`.
    armed: bool,
    close: Option<(u16, Option<String>, Option<u64>, Option<u64>)>,
}

#[cfg(unix)]
impl ForwardAudit {
    fn new(
        hook: Option<ConnectionEventHook>,
        client_session_id: String,
        destination: String,
    ) -> Self {
        Self {
            hook,
            connection_id: uuid::Uuid::now_v7().to_string(),
            client_session_id,
            destination,
            armed: false,
            close: None,
        }
    }

    fn event(
        &self,
        action: &str,
        status_code: u16,
        reason: Option<String>,
        rx_bytes: Option<u64>,
        tx_bytes: Option<u64>,
    ) -> libredev_agent_api::ConnectionEvent {
        libredev_agent_api::ConnectionEvent {
            id: self.connection_id.clone(),
            action: action.to_owned(),
            method: "port_forwarding".to_owned(),
            app_name: self.destination.clone(),
            ip: std::net::Ipv4Addr::LOCALHOST.to_string(),
            status_code,
            reason,
            client_session_id: self.client_session_id.clone(),
            rx_bytes,
            tx_bytes,
            timestamp: chrono::Utc::now(),
        }
    }

    fn emit(&self, event: libredev_agent_api::ConnectionEvent) {
        if let Some(hook) = &self.hook {
            hook(event);
        }
    }

    fn report_connect(&mut self, status: u16) {
        self.armed = true;
        self.emit(self.event("connect", status, None, None, None));
    }

    /// Stages the single close; the drop path emits it exactly once.
    fn settle(
        &mut self,
        status: u16,
        reason: Option<String>,
        rx_bytes: Option<u64>,
        tx_bytes: Option<u64>,
    ) {
        self.close = Some((status, reason, rx_bytes, tx_bytes));
    }

    /// Failed dial: the row opens and closes inside one batch, sharing the
    /// one connection id, so the audit never keeps a dead dial open.
    fn report_failed_connect(&self, status: u16, reason: Option<String>) {
        self.emit(self.event("connect", status, reason.clone(), None, None));
        self.emit(self.event("disconnect", status, reason, None, None));
    }
}

#[cfg(unix)]
impl Drop for ForwardAudit {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (status, reason, rx_bytes, tx_bytes) = self
            .close
            .take()
            .unwrap_or_else(|| (500, Some("forward interrupted".to_owned()), None, None));
        self.emit(self.event("disconnect", status, reason, rx_bytes, tx_bytes));
    }
}

#[cfg(unix)]
fn io_error(kind: std::io::ErrorKind, message: &'static str) -> std::io::Error {
    std::io::Error::new(kind, message)
}

/// A parsed request head: method, target, headers with lowercased names.
#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct HeadRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

#[cfg(unix)]
impl HeadRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Routing outcome for one request head.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Respond {
        status: u16,
        body: &'static str,
    },
    Forward {
        port: u16,
        session: String,
    },
    AppStatus,
    /// `GET /api/v0/debug/logs` with the query's `after` cursor parsed (or
    /// flagged invalid) against the RFC 3339 contract.
    DebugLogs(DebugCursor),
}

/// Parsed `after` cursor of a debug-log request. `Invalid` answers an
/// honest 400: a silently ignored malformed cursor would silently widen
/// (or empty) the returned window.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DebugCursor {
    Absent,
    Valid(chrono::DateTime<chrono::Utc>),
    Invalid,
}

#[cfg(unix)]
impl Decision {
    fn reject(reason: &'static str) -> Self {
        Self::Respond {
            status: 400,
            body: reason,
        }
    }
}

/// Pure routing/policy for the local API (unit-tested directly).
#[cfg(unix)]
fn decide(request: &HeadRequest) -> Decision {
    if request.target == APP_STATUS_PATH {
        return if request.method == "POST" {
            Decision::AppStatus
        } else {
            Decision::Respond {
                status: 405,
                body: "app status intake requires POST\n",
            }
        };
    }
    // The debug-log route may carry `?after=`; only this route interprets a
    // query, every other target keeps its exact-path semantics.
    if let Some((path, query)) = request.target.split_once('?')
        && path == DEBUG_LOGS_PATH
    {
        if request.method != "GET" {
            return Decision::Respond {
                status: 405,
                body: "debug logs are read with GET\n",
            };
        }
        return Decision::DebugLogs(parse_debug_cursor(query));
    }
    if request.target == DEBUG_LOGS_PATH {
        return if request.method == "GET" {
            Decision::DebugLogs(DebugCursor::Absent)
        } else {
            Decision::Respond {
                status: 405,
                body: "debug logs are read with GET\n",
            }
        };
    }
    if request.method != "GET" {
        return Decision::Respond {
            status: 405,
            body: "only GET and the app-status POST are supported\n",
        };
    }
    if request.target == "/" {
        return Decision::Respond {
            status: 200,
            body: "{\"agent\":\"libredev-agent\"}\n",
        };
    }
    let Some(suffix) = request.target.strip_prefix(FORWARD_PREFIX) else {
        return Decision::Respond {
            status: 404,
            body: "not found\n",
        };
    };
    let Ok(port) = suffix.parse::<u16>() else {
        return Decision::reject("port must be a TCP port number\n");
    };
    if port < MIN_FORWARD_PORT {
        return Decision::reject("port is reserved for agent services\n");
    }
    let upgrades_tcp = request
        .header("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("tcp"));
    let connection_upgrade = request
        .header("connection")
        .is_some_and(|value| token_list_contains(value, "upgrade"));
    if !upgrades_tcp || !connection_upgrade {
        return Decision::reject("tcp forward requires Connection: upgrade and Upgrade: tcp\n");
    }
    let session = request
        .header(CLIENT_SESSION_HEADER)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let Some(session) = session else {
        return Decision::reject("tcp forward requires the Libredev-Client-Session-Id header\n");
    };
    Decision::Forward {
        port,
        session: session.to_owned(),
    }
}

/// True when `value` is a comma-separated token list containing `wanted`.
#[cfg(unix)]
fn token_list_contains(value: &str, wanted: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(wanted))
}

/// The app-status intake wire body, local to this socket: an in-workspace
/// app names its own slug (never a UUID) and the transition. Unknown fields
/// are rejected so schema drift fails loudly at the submitter.
#[cfg(unix)]
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IntakeBody {
    app: String,
    state: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    uri: Option<String>,
}

/// Parsed `Content-Length` of an intake head; absent or non-numeric is a
/// malformed intake request.
#[cfg(unix)]
fn content_length(head: &HeadRequest) -> Option<usize> {
    head.header("content-length")?.trim().parse().ok()
}

/// Parse the debug-log query string. Contract: at most one `after` key,
/// value is a full RFC 3339 timestamp (percent-decoded); a missing key is
/// "read the newest window", an empty/duplicate/unparsable value is
/// [`DebugCursor::Invalid`]. Unknown keys are ignored — they cannot widen
/// or narrow what the read is permitted to return.
#[cfg(unix)]
fn parse_debug_cursor(query: &str) -> DebugCursor {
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
            return DebugCursor::Invalid;
        }
        value = percent_decode(raw);
    }
    if seen == 0 {
        return DebugCursor::Absent;
    }
    match chrono::DateTime::parse_from_rfc3339(&value) {
        Ok(parsed) => DebugCursor::Valid(parsed.with_timezone(&chrono::Utc)),
        Err(_) => DebugCursor::Invalid,
    }
}

/// Minimal percent-decoding for one query value: `%XX` hex escapes decode,
/// everything else (including `+`) is literal. An over-long or invalid
/// escape stays literal so a hostile value simply fails the timestamp
/// parse. Non-UTF-8 results are replaced, never propagated as bytes.
#[cfg(unix)]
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

/// Raw successful debug-log answer: `text/plain; charset=utf-8` bytes (no
/// JSON envelope), the authoritative truncation header, `Connection: close`
/// and an exact `Content-Length` so a proxy can bound the stream. The
/// header value is a constant chosen from the read outcome — log bytes,
/// including lines forged to look like markers, cannot set it.
#[cfg(unix)]
async fn respond_debug_logs<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    outcome: crate::debuglogs::DebugLogRead,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n{LOGS_TRUNCATED_HEADER}: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        if outcome.truncated { "true" } else { "false" },
        outcome.body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(&outcome.body).await?;
    writer.flush().await
}

/// Read exactly `declared` body bytes (already validated against
/// [`MAX_APP_STATUS_BODY_BYTES`]); an early close is an `UnexpectedEof`.
#[cfg(unix)]
async fn read_body<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    declared: usize,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut body = vec![0_u8; declared];
    reader.read_exact(&mut body).await?;
    Ok(body)
}

/// Static socket answer per intake refusal: status plus one-line reason.
/// Every string here is a compile-time constant — the refusal vocabulary is
/// entirely local, so nothing a control plane could ever say (including an
/// error body that reflects request material) is echoed to the app, and the
/// agent credential has no path to this socket by construction.
#[cfg(unix)]
fn intake_rejection(error: crate::appstatus::IntakeError) -> (u16, &'static str) {
    use crate::appstatus::IntakeError;
    match error {
        IntakeError::UnknownApp => (404, "unknown app slug for this agent\n"),
        IntakeError::ManifestMismatch => (503, "app manifest entry is unusable\n"),
        IntakeError::InvalidState => (
            400,
            "state must be one of working, idle, complete, failure\n",
        ),
        IntakeError::MessageTooLarge => (413, "app status message exceeds the size limit\n"),
        IntakeError::UriTooLarge => (413, "app status uri exceeds the size limit\n"),
        IntakeError::InvalidUri => (400, "uri must be an absolute http, https, or file URL\n"),
        IntakeError::QueueFull => (503, "app status intake queue is full\n"),
    }
}

/// Read bytes until the CRLF-CRLF head terminator, bounded in size.
#[cfg(unix)]
async fn read_head<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<HeadRequest> {
    use tokio::io::AsyncReadExt;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = find_head_end(&buffer) {
            return parse_head(&buffer[..end + 4]);
        }
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Err(io_error(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before the request head completed",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(io_error(
                std::io::ErrorKind::InvalidInput,
                "request head exceeds the size limit",
            ));
        }
    }
}

#[cfg(unix)]
fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

#[cfg(unix)]
fn parse_head(bytes: &[u8]) -> std::io::Result<HeadRequest> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        io_error(
            std::io::ErrorKind::InvalidInput,
            "request head is not utf-8",
        )
    })?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .filter(|line| !line.is_empty())
        .ok_or_else(|| io_error(std::io::ErrorKind::InvalidInput, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let (method, target) = parts
        .next()
        .and_then(|method| {
            parts
                .next()
                .map(|target| (method.to_owned(), target.to_owned()))
        })
        .ok_or_else(|| io_error(std::io::ErrorKind::InvalidInput, "malformed request line"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io_error(
                std::io::ErrorKind::InvalidInput,
                "malformed header line",
            ));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(HeadRequest {
        method,
        target,
        headers,
    })
}

/// Write a minimal `Connection: close` response (pre-upgrade errors only).
#[cfg(unix)]
async fn respond<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    body: &str,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(body.as_bytes()).await?;
    writer.flush().await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn head(target: &str) -> HeadRequest {
        parse_head(format!("GET {target} HTTP/1.1\r\n\r\n").as_bytes()).expect("parses")
    }

    fn forward_head(port: u16, headers: &[(&str, &str)]) -> HeadRequest {
        use std::fmt::Write as _;
        let mut raw = format!("GET {FORWARD_PREFIX}{port} HTTP/1.1\r\n");
        for (name, value) in headers {
            let _ = write!(raw, "{name}: {value}\r\n");
        }
        raw.push_str("\r\n");
        parse_head(raw.as_bytes()).expect("parses")
    }

    fn valid_forward(port: u16) -> HeadRequest {
        forward_head(
            port,
            &[
                ("Connection", "upgrade"),
                ("Upgrade", "tcp"),
                ("Libredev-Client-Session-Id", "session-42"),
            ],
        )
    }

    #[test]
    fn parses_head_with_lowercase_header_names() {
        let request =
            parse_head(b"POST /api/v0/tcp/9999 HTTP/1.1\r\nX-Test: value\r\n\r\n").expect("parses");
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/api/v0/tcp/9999");
        assert_eq!(request.header("x-test"), Some("value"));
        assert_eq!(request.header("missing"), None);
    }

    #[test]
    fn rejects_malformed_heads() {
        assert!(parse_head(b"garbage\r\n\r\n").is_err());
        assert!(parse_head(b"GET / HTTP/1.1\r\nbroken header\r\n\r\n").is_err());
        assert!(parse_head("GET / HTTP/1.1\r\nX: yes \u{1f4a9}\r\n\r\n".as_bytes()).is_ok());
        assert!(parse_head(b"\xff\xfe / HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn routes_hello_and_unknown_targets() {
        assert!(matches!(
            decide(&head("/")),
            Decision::Respond { status: 200, .. }
        ));
        assert!(matches!(
            decide(&head("/api/v0/other")),
            Decision::Respond { status: 404, .. }
        ));
        assert!(matches!(
            decide(&HeadRequest {
                method: "POST".to_owned(),
                target: "/".to_owned(),
                headers: Vec::new(),
            }),
            Decision::Respond { status: 405, .. }
        ));
    }

    #[test]
    fn accepts_wellformed_tcp_upgrade() {
        assert!(matches!(
            decide(&valid_forward(4321)),
            Decision::Forward { port: 4321, session } if session == "session-42"
        ));
    }

    #[test]
    fn upgrade_headers_are_case_insensitive() {
        let request = forward_head(
            4321,
            &[
                ("connection", "Keep-Alive, UPGRADE"),
                ("UPGRADE", "TCP"),
                ("libredev-client-session-id", "s1"),
            ],
        );
        assert!(matches!(decide(&request), Decision::Forward { .. }));
    }

    #[test]
    fn refuses_reserved_and_malformed_ports() {
        for port in [0, 1, 8] {
            let decision = decide(&valid_forward(port));
            assert!(
                matches!(decision, Decision::Respond { status: 400, .. }),
                "port {port} must be refused: {decision:?}"
            );
        }
        assert_eq!(MIN_FORWARD_PORT, 9);
        let not_a_port = head("/api/v0/tcp/notaport");
        assert!(matches!(
            decide(&not_a_port),
            Decision::Respond { status: 400, .. }
        ));
    }

    #[test]
    fn requires_upgrade_and_session_headers() {
        let missing_upgrade = head("/api/v0/tcp/4321");
        assert!(matches!(
            decide(&missing_upgrade),
            Decision::Respond { status: 400, .. }
        ));
        let wrong_upgrade = forward_head(
            4321,
            &[
                ("Connection", "upgrade"),
                ("Upgrade", "websocket"),
                ("Libredev-Client-Session-Id", "s1"),
            ],
        );
        assert!(matches!(
            decide(&wrong_upgrade),
            Decision::Respond { status: 400, .. }
        ));
        let missing_session = forward_head(4321, &[("Connection", "upgrade"), ("Upgrade", "tcp")]);
        assert!(matches!(
            decide(&missing_session),
            Decision::Respond { status: 400, .. }
        ));
        let blank_session = forward_head(
            4321,
            &[
                ("Connection", "upgrade"),
                ("Upgrade", "tcp"),
                ("Libredev-Client-Session-Id", "  "),
            ],
        );
        assert!(matches!(
            decide(&blank_session),
            Decision::Respond { status: 400, .. }
        ));
    }

    #[tokio::test]
    async fn read_head_stops_at_terminator_and_bounds_size() {
        let mut reader: &[u8] = b"GET / HTTP/1.1\r\nA: b\r\n\r\ntrailing body ignored";
        let request = read_head(&mut reader).await.expect("reads head");
        assert_eq!(request.method, "GET");
        assert_eq!(request.header("a"), Some("b"));

        let mut truncated: &[u8] = b"GET / HTTP/1.1\r\n";
        let error = read_head(&mut truncated).await.expect_err("eof");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);

        let mut oversized = Vec::new();
        oversized.extend_from_slice(b"GET / HTTP/1.1\r\n");
        oversized.extend_from_slice(&vec![b'x'; MAX_HEAD_BYTES]);
        let mut reader: &[u8] = &oversized;
        let error = read_head(&mut reader).await.expect_err("bounded");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn token_list_membership_matches_http_semantics() {
        assert!(token_list_contains("keep-alive, Upgrade", "upgrade"));
        assert!(token_list_contains("upgrade", "upgrade"));
        assert!(!token_list_contains("upgradeable", "upgrade"));
    }

    // -- app-status intake ----------------------------------------------------------

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Duration;

    use crate::appstatus::{AppStatusReporter, INTAKE_QUEUE_DEPTH};
    use crate::testutil::MockApi;
    use libredev_agent_api::{AppSpec, AppStatusState, Manifest};

    const DASHBOARD_ID: &str = "0a9ebe6a-466d-4d6e-a9f8-3f0f2a6d1f2a";

    fn request_head(method: &str, target: &str, headers: &[(&str, &str)]) -> HeadRequest {
        use std::fmt::Write as _;
        let mut raw = format!("{method} {target} HTTP/1.1\r\n");
        for (name, value) in headers {
            let _ = write!(raw, "{name}: {value}\r\n");
        }
        raw.push_str("\r\n");
        parse_head(raw.as_bytes()).expect("parses")
    }

    #[test]
    fn intake_route_is_post_only_and_other_routes_keep_their_methods() {
        assert_eq!(
            decide(&request_head("POST", APP_STATUS_PATH, &[])),
            Decision::AppStatus
        );
        assert!(matches!(
            decide(&request_head("GET", APP_STATUS_PATH, &[])),
            Decision::Respond { status: 405, .. }
        ));
        // A POST must never reach the tcp forward path either.
        let mut headers = vec![("Content-Length", "2")];
        headers.extend_from_slice(&[
            ("Connection", "upgrade"),
            ("Upgrade", "tcp"),
            ("Libredev-Client-Session-Id", "s1"),
        ]);
        assert!(matches!(
            decide(&request_head("POST", "/api/v0/tcp/4321", &headers)),
            Decision::Respond { status: 405, .. }
        ));
    }

    #[test]
    fn intake_content_length_must_be_present_and_numeric() {
        assert_eq!(
            content_length(&request_head(
                "POST",
                APP_STATUS_PATH,
                &[("Content-Length", "42")]
            )),
            Some(42)
        );
        assert_eq!(
            content_length(&request_head(
                "POST",
                APP_STATUS_PATH,
                &[("Content-Length", " 7 ")]
            )),
            Some(7)
        );
        assert_eq!(
            content_length(&request_head("POST", APP_STATUS_PATH, &[])),
            None
        );
        assert_eq!(
            content_length(&request_head(
                "POST",
                APP_STATUS_PATH,
                &[("Content-Length", "many")]
            )),
            None
        );
    }

    #[test]
    fn intake_refusals_use_static_local_answers() {
        use crate::appstatus::IntakeError;
        let cases = [
            (IntakeError::UnknownApp, 404),
            (IntakeError::ManifestMismatch, 503),
            (IntakeError::InvalidState, 400),
            (IntakeError::MessageTooLarge, 413),
            (IntakeError::UriTooLarge, 413),
            (IntakeError::InvalidUri, 400),
            (IntakeError::QueueFull, 503),
        ];
        for (error, status) in cases {
            let (actual, reason) = intake_rejection(error);
            assert_eq!(actual, status, "{error:?}");
            assert!(!reason.is_empty());
            assert!(reason.ends_with('\n'));
        }
    }

    fn temp_state_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "libredev-localapi-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp state dir");
        dir
    }

    fn intake_manifest() -> Manifest {
        Manifest {
            apps: vec![
                AppSpec {
                    id: DASHBOARD_ID.to_owned(),
                    slug: "dashboard".to_owned(),
                    display_name: "Dashboard".to_owned(),
                    ..Default::default()
                },
                AppSpec {
                    id: "not-a-uuid".to_owned(),
                    slug: "broken".to_owned(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    /// Serve one `LocalApi` epoch over `dir` with the intake wired to `mock`
    /// through a fresh reporter (the same construction the supervisor does
    /// per epoch), waiting for the socket to appear. `queue_first` pre-fills
    /// that many slots through the reporter; a primed run models the
    /// backpressure case, so its forwarder task is deliberately not started
    /// and the queue stays full.
    async fn start_intake_api(
        dir: &std::path::Path,
        mock: &Arc<MockApi>,
        queue_first: usize,
    ) -> (Arc<LocalApi>, watch::Sender<bool>) {
        let reporter = AppStatusReporter::new(Arc::clone(mock), &intake_manifest());
        for _ in 0..queue_first {
            reporter
                .submit("dashboard", "working", "", None)
                .expect("priming fits");
        }
        let local = Arc::new(LocalApi::new(dir).with_app_status(Arc::clone(&reporter)));
        let (stop_tx, stop_rx) = watch::channel(false);
        if queue_first == 0 {
            // The stop-class forwarder task the supervisor spawns per epoch.
            tokio::spawn(reporter.run(stop_rx.clone()));
        }
        tokio::spawn(local.clone().run(stop_rx));
        for _ in 0..400 {
            if dir.join(SOCKET_NAME).exists() {
                return (local, stop_tx);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("local api socket never appeared under {}", dir.display());
    }

    async fn raw_request(dir: &std::path::Path, raw: &str) -> String {
        let stream = tokio::net::UnixStream::connect(dir.join(SOCKET_NAME))
            .await
            .expect("connect");
        let (mut reader, mut writer) = stream.into_split();
        writer.write_all(raw.as_bytes()).await.expect("write");
        writer.flush().await.ok();
        // Half-close the write side: a request that declared more body than
        // it will ever send then reads as EOF at the agent instead of
        // idling against the body timeout.
        writer.shutdown().await.ok();
        let mut response = String::new();
        reader.read_to_string(&mut response).await.expect("read");
        response
    }

    async fn post_status(dir: &std::path::Path, body: &str) -> String {
        raw_request(
            dir,
            &format!(
                "POST {APP_STATUS_PATH} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    }

    async fn wait_for_app_status(mock: &MockApi, count: usize) {
        for _ in 0..400 {
            if mock.app_status_calls().len() >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!(
            "only {} of {count} app statuses arrived",
            mock.app_status_calls().len()
        );
    }

    async fn stop_and_wait(local: Arc<LocalApi>, stop_tx: watch::Sender<bool>) {
        stop_tx.send(true).expect("stop delivered");
        local.stop().await;
        for _ in 0..400 {
            if !local.socket_path().exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("socket was not removed after stop");
    }

    #[tokio::test]
    async fn local_intake_forwards_a_validated_transition_to_the_http_api() {
        let dir = temp_state_dir("forward");
        let mock = Arc::new(MockApi::default());
        let (local, stop_tx) = start_intake_api(&dir, &mock, 0).await;
        let response = post_status(
            &dir,
            r#"{"app":"dashboard","state":"working","message":"building","uri":"http://localhost:3000"}"#,
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 202 "), "{response}");
        assert!(response.contains("app status accepted"));
        wait_for_app_status(&mock, 1).await;
        let forwarded = mock.app_status_calls().remove(0);
        assert_eq!(
            forwarded.app_id, DASHBOARD_ID,
            "slug must resolve via manifest"
        );
        assert_eq!(forwarded.state, AppStatusState::Working);
        assert_eq!(forwarded.message, "building");
        assert_eq!(forwarded.uri.as_deref(), Some("http://localhost:3000"));
        // Independence: statuses never ride the app-health path.
        assert_eq!(mock.app_health_calls(), 0);
        stop_and_wait(local, stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn intake_refuses_foreign_slugs_without_forwarding() {
        let dir = temp_state_dir("foreign");
        let mock = Arc::new(MockApi::default());
        let (local, stop_tx) = start_intake_api(&dir, &mock, 0).await;
        // A slug that is not this agent's app (renamed away, another
        // workspace's app, plain invention) can never be resolved locally;
        // the server's ownership check is never reached with it.
        let response = post_status(&dir, r#"{"app":"foreign","state":"idle"}"#).await;
        assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
        assert!(response.contains("unknown app slug"));
        // A manifest entry with an unusable app id is refused distinctly.
        let response = post_status(&dir, r#"{"app":"broken","state":"idle"}"#).await;
        assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
        assert!(response.contains("manifest entry is unusable"));
        assert!(mock.app_status_calls().is_empty());
        stop_and_wait(local, stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn intake_rejects_invalid_states_sizes_and_uris() {
        let dir = temp_state_dir("invalid");
        let mock = Arc::new(MockApi::default());
        let (local, stop_tx) = start_intake_api(&dir, &mock, 0).await;
        let long_message = "m".repeat(161);
        let long_uri = format!("http://example.com/{}", "u".repeat(2048));
        let cases = [
            (
                r#"{"app":"dashboard","state":"running"}"#.to_owned(),
                "HTTP/1.1 400 ",
            ),
            (
                format!(r#"{{"app":"dashboard","state":"","message":""}}"#),
                "HTTP/1.1 400 ",
            ),
            (
                format!(r#"{{"app":"dashboard","state":"idle","message":"{long_message}"}}"#),
                "HTTP/1.1 413 ",
            ),
            (
                r#"{"app":"dashboard","state":"complete","uri":"javascript:alert(1)"}"#.to_owned(),
                "HTTP/1.1 400 ",
            ),
            (
                format!(r#"{{"app":"dashboard","state":"complete","uri":"{long_uri}"}}"#),
                "HTTP/1.1 413 ",
            ),
        ];
        for (body, want) in cases {
            let response = post_status(&dir, &body).await;
            assert!(response.starts_with(want), "{body} -> {response}");
        }
        assert!(mock.app_status_calls().is_empty());
        stop_and_wait(local, stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn intake_bounds_malformed_oversized_and_truncated_bodies() {
        let dir = temp_state_dir("bounded");
        let mock = Arc::new(MockApi::default());
        let (local, stop_tx) = start_intake_api(&dir, &mock, 0).await;
        // Non-JSON body: refused without touching the reporter.
        let response = post_status(&dir, "not json").await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        // Unknown field: the intake schema is exact.
        let response = post_status(&dir, r#"{"app":"dashboard","state":"idle","token":"x"}"#).await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        // Missing content length: a JSON body is required.
        let response = raw_request(
            &dir,
            &format!("POST {APP_STATUS_PATH} HTTP/1.1\r\n\r\n{{}}"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        // Declared body over the cap is refused from the head alone.
        let oversized_head = format!(
            "POST {APP_STATUS_PATH} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{{}}",
            64 * 1024
        );
        let response = raw_request(&dir, &oversized_head).await;
        assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
        // Truncated body (declared longer than ever sent): the connection
        // ends without a response — an honest failure, never a partial
        // submission.
        let response = raw_request(
            &dir,
            &format!("POST {APP_STATUS_PATH} HTTP/1.1\r\nContent-Length: 50\r\n\r\nshort"),
        )
        .await;
        assert!(response.is_empty(), "truncated body answered: {response}");
        assert!(mock.app_status_calls().is_empty());
        stop_and_wait(local, stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn intake_queue_backpressure_answers_503_without_queueing() {
        let dir = temp_state_dir("backpressure");
        let mock = Arc::new(MockApi::default());
        // Prime the queue to capacity (no forwarder task is running, so it
        // stays full), then a socket submission must be refused, not queued.
        let (local, stop_tx) = start_intake_api(&dir, &mock, INTAKE_QUEUE_DEPTH).await;
        let response = post_status(&dir, r#"{"app":"dashboard","state":"working"}"#).await;
        assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
        assert!(response.contains("queue is full"));
        assert!(mock.app_status_calls().is_empty());
        stop_and_wait(local, stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn intake_answers_never_disclose_credentials_or_control_plane_state() {
        let dir = temp_state_dir("redaction");
        let mock = Arc::new(MockApi::default());
        mock.fail_app_status(10);
        let (local, stop_tx) = start_intake_api(&dir, &mock, 0).await;
        // Every control-plane report fails, yet the socket answer is the
        // same static acceptance: the credential (and any server error
        // material) has no path to this socket.
        let response = post_status(&dir, r#"{"app":"dashboard","state":"working"}"#).await;
        wait_for_app_status(&mock, 1).await; // the failure actually happened
        assert!(response.starts_with("HTTP/1.1 202 "), "{response}");
        for forbidden in ["ldv_ag", "bearer", "authorization", "agent api http"] {
            assert!(
                !response.to_ascii_lowercase().contains(forbidden),
                "{forbidden} leaked to a workspace app: {response}"
            );
        }
        stop_and_wait(local, stop_tx).await;
        // Without a reporter the route reports itself unavailable — and
        // still never says anything credential-shaped.
        let bare = Arc::new(LocalApi::new(&dir));
        let (bare_stop_tx, bare_stop_rx) = watch::channel(false);
        tokio::spawn(bare.clone().run(bare_stop_rx));
        for _ in 0..400 {
            if dir.join(SOCKET_NAME).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let response = post_status(&dir, r#"{"app":"dashboard","state":"working"}"#).await;
        assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
        assert!(!response.to_ascii_lowercase().contains("token"));
        stop_and_wait(bare, bare_stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn intake_serves_again_after_the_epoch_reconnects() {
        // Reconnect contract: one epoch's socket stops cleanly and the next
        // epoch's LocalApi (with a reporter built from the fresh manifest)
        // binds the same path and serves the intake again.
        let dir = temp_state_dir("reconnect");
        let first_mock = Arc::new(MockApi::default());
        let (first, first_stop) = start_intake_api(&dir, &first_mock, 0).await;
        let response = post_status(&dir, r#"{"app":"dashboard","state":"working"}"#).await;
        assert!(response.starts_with("HTTP/1.1 202 "), "{response}");
        // Let the first epoch's forward land before the epoch ends, so the
        // epoch-separation assertion at the end is deterministic.
        wait_for_app_status(&first_mock, 1).await;
        stop_and_wait(first, first_stop).await;

        let second_mock = Arc::new(MockApi::default());
        let (second, second_stop) = start_intake_api(&dir, &second_mock, 0).await;
        let response = post_status(&dir, r#"{"app":"dashboard","state":"complete"}"#).await;
        assert!(response.starts_with("HTTP/1.1 202 "), "{response}");
        wait_for_app_status(&second_mock, 1).await;
        let forwarded = second_mock.app_status_calls().remove(0);
        assert_eq!(forwarded.app_id, DASHBOARD_ID);
        assert_eq!(forwarded.state, AppStatusState::Complete);
        assert_eq!(
            first_mock.app_status_calls().len(),
            1,
            "epochs stay separate"
        );
        stop_and_wait(second, second_stop).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn get_routes_still_work_alongside_the_intake() {
        // The intake must not disturb liveness or forwarding semantics.
        let dir = temp_state_dir("coexist");
        let mock = Arc::new(MockApi::default());
        let (local, stop_tx) = start_intake_api(&dir, &mock, 0).await;
        let response = raw_request(&dir, "GET / HTTP/1.1\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let response = raw_request(&dir, "GET /api/v0/tcp/7 HTTP/1.1\r\n\r\n").await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");
        assert_eq!(mock.app_status_calls().len(), 0);
        stop_and_wait(local, stop_tx).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    // -- debug-log routing ---------------------------------------------------

    #[test]
    fn debug_logs_route_is_get_only_and_carries_the_cursor_decision() {
        assert!(matches!(
            decide(&head(DEBUG_LOGS_PATH)),
            Decision::DebugLogs(DebugCursor::Absent)
        ));
        let with_cursor = head(&format!("{DEBUG_LOGS_PATH}?after=2026-12-23T10:00:00Z"));
        assert!(matches!(
            with_cursor_result(&with_cursor),
            DebugCursor::Valid(_)
        ));
        assert!(matches!(
            decide(&request_head("POST", DEBUG_LOGS_PATH, &[])),
            Decision::Respond { status: 405, .. }
        ));
        // Unrelated targets keep their exact-path semantics, query included.
        assert!(matches!(
            decide(&head("/api/v0/debug/logging")),
            Decision::Respond { status: 404, .. }
        ));
        assert!(matches!(
            decide(&head("/api/v0/debug/logs/extra")),
            Decision::Respond { status: 404, .. }
        ));
    }

    /// Route a head with a cursor and unwrap the decision variant.
    fn with_cursor_result(request: &HeadRequest) -> DebugCursor {
        match decide(request) {
            Decision::DebugLogs(cursor) => cursor,
            other => panic!("expected a debug logs decision, got {other:?}"),
        }
    }

    #[test]
    fn after_cursor_parsing_is_strict_but_percent_decodes() {
        // Exact RFC 3339, encoded colons, and an offset all parse.
        assert!(matches!(
            parse_debug_cursor("after=2026-12-23T10:00:00Z"),
            DebugCursor::Valid(_)
        ));
        assert!(matches!(
            parse_debug_cursor("after=2026-12-23T10%3A00%3A00.500Z"),
            DebugCursor::Valid(_)
        ));
        assert!(matches!(
            parse_debug_cursor("other=x&after=2026-12-23T10%3A00%3A00%2B02%3A00&also=y"),
            DebugCursor::Valid(_)
        ));
        // Absent key stays "read the newest window".
        assert_eq!(parse_debug_cursor("other=x"), DebugCursor::Absent);
        assert_eq!(parse_debug_cursor(""), DebugCursor::Absent);
        // Honest 400 material: empty, non-RFC3339, duplicated, partial.
        assert_eq!(parse_debug_cursor("after="), DebugCursor::Invalid);
        assert_eq!(parse_debug_cursor("after=now-1h"), DebugCursor::Invalid);
        assert_eq!(
            parse_debug_cursor("after=2026-13-99T99:00:00Z"),
            DebugCursor::Invalid
        );
        assert_eq!(
            parse_debug_cursor("after=2026-12-23T10:00:00Z&after=2026-12-23T11:00:00Z"),
            DebugCursor::Invalid
        );
    }

    #[test]
    fn percent_decode_is_literal_unless_wellformed() {
        assert_eq!(percent_decode("plain%20text"), "plain text");
        assert_eq!(percent_decode("keep+plus"), "keep+plus");
        assert_eq!(percent_decode("trailing%2"), "trailing%2");
        assert_eq!(percent_decode("bad%zzvalue"), "bad%zzvalue");
        assert_eq!(percent_decode("%2Fetc%2Fpasswd"), "/etc/passwd");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn debug_logs_endpoint_contract_over_the_socket() {
        use crate::debuglogs;
        use tracing_subscriber::fmt::MakeWriter as _;

        let dir = temp_state_dir("debuglogs-contract");
        let log_dir = dir.join("logs");
        std::fs::create_dir_all(&log_dir).expect("log dir");
        let root = debuglogs::debug_log_root(&log_dir);
        let writer =
            debuglogs::RuntimeLogWriter::create(&root, debuglogs::RotationConfig::default())
                .expect("runtime writer");
        // Emit one record through the same MakeWriter seam the fmt layer
        // uses, so the file carries the writer's exact line format.
        {
            let mut sink = writer.make_writer();
            std::io::Write::write_all(
                &mut sink,
                b"2026-12-23T10:00:00.000Z INFO app: debug-log contract marker\n",
            )
            .expect("buffered write");
            drop(sink);
        }
        drop(writer);

        let local = Arc::new(LocalApi::new(&dir).with_debug_logs(root.clone()));
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(local.clone().run(stop_rx));
        for _ in 0..400 {
            if dir.join(SOCKET_NAME).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let request = |raw: String| {
            let socket_dir = dir.clone();
            async move {
                let stream = tokio::net::UnixStream::connect(socket_dir.join(SOCKET_NAME))
                    .await
                    .expect("connect");
                let (mut reader, mut writer) = stream.into_split();
                writer.write_all(raw.as_bytes()).await.expect("write");
                writer.flush().await.ok();
                let mut response = Vec::new();
                reader.read_to_end(&mut response).await.expect("read");
                String::from_utf8_lossy(&response).into_owned()
            }
        };

        // Success: raw text/plain with the authoritative header.
        let response = request(format!("GET {DEBUG_LOGS_PATH} HTTP/1.1\r\n\r\n")).await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        let head = &response[..response.find("\r\n\r\n").expect("head terminator")];
        assert!(
            head.contains("Content-Type: text/plain; charset=utf-8"),
            "{head}"
        );
        assert!(head.contains("X-LibreDev-Logs-Truncated: false"), "{head}");
        assert!(response.contains("debug-log contract marker"), "{response}");

        // A future cursor legitimately empties the window: still 200, still
        // header-bearing, and honest (the marker is genuinely gone).
        let response = request(format!(
            "GET {DEBUG_LOGS_PATH}?after=2999-01-01T00:00:00Z HTTP/1.1\r\n\r\n"
        ))
        .await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(!response.contains("debug-log contract marker"));

        // Malformed cursor: honest 400.
        let response = request(format!(
            "GET {DEBUG_LOGS_PATH}?after=not-a-time HTTP/1.1\r\n\r\n"
        ))
        .await;
        assert!(response.starts_with("HTTP/1.1 400 "), "{response}");

        // Method discipline.
        let response = request(format!("POST {DEBUG_LOGS_PATH} HTTP/1.1\r\n\r\n")).await;
        assert!(response.starts_with("HTTP/1.1 405 "), "{response}");

        // An unwired agent (no debug-log builder) is explicit, never empty.
        // Same socket path: the first serve loop must release it first.
        stop_and_wait(local, stop_tx).await;
        let bare = Arc::new(LocalApi::new(&dir));
        let (bare_stop_tx, bare_stop_rx) = watch::channel(false);
        tokio::spawn(bare.clone().run(bare_stop_rx));
        for _ in 0..400 {
            if dir.join(SOCKET_NAME).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let response = request(format!("GET {DEBUG_LOGS_PATH} HTTP/1.1\r\n\r\n")).await;
        assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
        stop_and_wait(bare, bare_stop_tx).await;

        // A wired agent whose log root is missing (older agent) is also
        // explicit: 503 with a reason, never an empty 200.
        let ghost_root = dir.join("gone-runtime");
        let ghost = Arc::new(LocalApi::new(&dir).with_debug_logs(ghost_root));
        let (ghost_stop_tx, ghost_stop_rx) = watch::channel(false);
        tokio::spawn(ghost.clone().run(ghost_stop_rx));
        for _ in 0..400 {
            if dir.join(SOCKET_NAME).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let response = request(format!("GET {DEBUG_LOGS_PATH} HTTP/1.1\r\n\r\n")).await;
        assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
        assert!(
            response.contains("debug logs are not available yet"),
            "{response}"
        );
        stop_and_wait(ghost, ghost_stop_tx).await;

        // No credential-shaped material ever surfaces from this route.
        for forbidden in ["ldv_ag", "bearer", "authorization", "token"] {
            assert!(
                !response.to_ascii_lowercase().contains(forbidden),
                "{forbidden} leaked: {response}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
