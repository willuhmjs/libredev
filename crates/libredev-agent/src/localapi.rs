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

/// Handle to the local API server; created per epoch, stopped via [`Self::stop`]
/// (shutdown step 3, `stop` class) or the supervisor's stop receiver.
pub struct LocalApi {
    socket_path: PathBuf,
    event_hook: Option<ConnectionEventHook>,
    stop_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for LocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalApi")
            .field("socket_path", &self.socket_path)
            .field("event_hook", &self.event_hook.is_some())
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

/// Raw byte budget for one request head; requests are one-line GETs.
#[cfg(unix)]
const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Read budget for a client request head before the socket is dropped.
#[cfg(unix)]
const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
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
        }
    }

    /// Upgrade handshake then bidirectional copy to `127.0.0.1:<port>`.
    async fn forward<S>(&self, stream: &mut S, port: u16, session: &str) -> std::io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let target = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        let tcp =
            match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(target))
                .await
            {
                Ok(Ok(tcp)) => tcp,
                Ok(Err(error)) => {
                    self.report("connect", 502, session, Some(error.to_string()), None, None);
                    return respond(stream, 502, "forward target unreachable\n").await;
                }
                Err(_) => {
                    self.report(
                        "connect",
                        504,
                        session,
                        Some("connect timeout".to_owned()),
                        None,
                        None,
                    );
                    return respond(stream, 504, "forward target timeout\n").await;
                }
            };
        let mut tcp = tcp;
        tokio::io::AsyncWriteExt::write_all(stream, SWITCHING_PROTOCOLS).await?;
        tokio::io::AsyncWriteExt::flush(stream).await?;
        self.report("connect", 101, session, None, None, None);
        let (to_target, to_client) = match tokio::io::copy_bidirectional(stream, &mut tcp).await {
            Ok(copied) => copied,
            Err(error) => {
                self.report(
                    "disconnect",
                    500,
                    session,
                    Some(error.to_string()),
                    None,
                    None,
                );
                return Err(error);
            }
        };
        self.report(
            "disconnect",
            101,
            session,
            None,
            Some(to_target),
            Some(to_client),
        );
        Ok(())
    }

    fn report(
        &self,
        action: &str,
        status: u16,
        session: &str,
        reason: Option<String>,
        rx_bytes: Option<u64>,
        tx_bytes: Option<u64>,
    ) {
        let Some(hook) = &self.event_hook else {
            return;
        };
        hook(libredev_agent_api::ConnectionEvent {
            id: uuid::Uuid::now_v7().to_string(),
            action: action.to_owned(),
            method: "tcp".to_owned(),
            app_name: String::new(),
            ip: std::net::Ipv4Addr::LOCALHOST.to_string(),
            status_code: status,
            reason,
            client_session_id: session.to_owned(),
            rx_bytes,
            tx_bytes,
            timestamp: chrono::Utc::now(),
        });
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
    Respond { status: u16, body: &'static str },
    Forward { port: u16, session: String },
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
    if request.method != "GET" {
        return Decision::Respond {
            status: 405,
            body: "only GET is supported\n",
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
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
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
}
