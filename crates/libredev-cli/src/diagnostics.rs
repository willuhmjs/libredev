//! Bounded relay and authorized workspace-mesh diagnostics.
//!
//! LibreDev does not expose Coder's DERP report or a STUN-identical netcheck.
//! These commands therefore report only observations made here: relay-map and
//! control-plane HTTP observations, or an authenticated TCP tunnel to an
//! explicitly selected agent port. No direct/DERP route is inferred from a
//! successful WebSocket handshake. Agent resolution retains devcontainer
//! children through the shared resolver; authorization denials are returned
//! before any diagnostic report is rendered.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use futures_util::{SinkExt as _, StreamExt as _};
use libredev_common::redact;
use libredev_db::SupportBundleMetadata;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_tls_with_config};
use url::Url;

use crate::agentresolve::{self, AgentCandidate};
use crate::cli::{self, OutputFormat, SpeedDirection};
use crate::client::{ClientError, ControlPlane};
use crate::{Context, EXIT_ERROR, EXIT_OK, render_table};

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_RELAY_FRAME_BYTES: usize = 1024 * 1024;
const ECHO_CHUNK_BYTES: usize = 64 * 1024;
const MAX_ECHO_BYTES: usize = 16 * 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

#[async_trait]
trait RelayStream: Send {
    async fn ping(&mut self, payload: &[u8]) -> Result<()>;
    async fn write_binary(&mut self, bytes: &[u8]) -> Result<()>;
    async fn read_binary(&mut self) -> Result<Vec<u8>>;
    async fn close(&mut self) -> Result<()>;
}

#[async_trait]
trait RelayConnector: Send + Sync {
    async fn connect(&self, agent_id: &str, port: u16) -> Result<Box<dyn RelayStream>>;
}

struct WebSocketRelay {
    base: Url,
    ctx: Context,
}

impl WebSocketRelay {
    fn new(ctx: &Context) -> Result<Self> {
        Ok(Self {
            base: ctx.require_url()?.clone(),
            ctx: ctx.clone(),
        })
    }
}

#[async_trait]
impl RelayConnector for WebSocketRelay {
    async fn connect(&self, agent_id: &str, port: u16) -> Result<Box<dyn RelayStream>> {
        if port < 9 {
            bail!("agent TCP port {port} is reserved; choose a port from 9 through 65535");
        }
        let url = listen_url(&self.base, agent_id, port)?;
        let request = websocket_request(&url, &self.ctx).await?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_RELAY_FRAME_BYTES))
            .max_frame_size(Some(MAX_RELAY_FRAME_BYTES))
            .max_write_buffer_size(2 * MAX_RELAY_FRAME_BYTES);
        let (socket, _) = connect_async_tls_with_config(
            request,
            Some(config),
            false,
            crate::client::ws_connector(&self.ctx),
        )
        .await
        .context("authorized mesh WebSocket handshake failed")?;
        Ok(Box::new(WebSocketRelayStream { socket }))
    }
}

struct WebSocketRelayStream {
    socket: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
}

#[async_trait]
impl RelayStream for WebSocketRelayStream {
    async fn ping(&mut self, payload: &[u8]) -> Result<()> {
        self.socket
            .send(Message::Ping(payload.to_vec().into()))
            .await
            .context("failed to send mesh WebSocket ping")?;
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Pong(bytes))) if bytes.as_ref() == payload => return Ok(()),
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Ping(bytes))) => {
                    self.socket
                        .send(Message::Pong(bytes))
                        .await
                        .context("failed to answer mesh WebSocket ping")?;
                }
                Some(Ok(Message::Binary(_))) => {
                    bail!("mesh tunnel sent binary data during a ping probe");
                }
                Some(Ok(Message::Text(_))) => {
                    bail!("mesh tunnel sent text during a ping probe");
                }
                Some(Ok(Message::Close(frame))) => {
                    bail!("mesh tunnel closed during ping: {frame:?}");
                }
                Some(Ok(Message::Frame(_))) => {}
                Some(Err(error)) => return Err(error).context("mesh WebSocket ping failed"),
                None => bail!("mesh WebSocket closed before the ping response"),
            }
        }
    }

    async fn write_binary(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_RELAY_FRAME_BYTES {
            bail!("relay frame exceeds the {MAX_RELAY_FRAME_BYTES}-byte bound");
        }
        self.socket
            .send(Message::Binary(bytes.to_vec().into()))
            .await
            .context("failed to write mesh relay frame")
    }

    async fn read_binary(&mut self) -> Result<Vec<u8>> {
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    if bytes.len() > MAX_RELAY_FRAME_BYTES {
                        bail!("relay frame exceeds the {MAX_RELAY_FRAME_BYTES}-byte bound");
                    }
                    return Ok(bytes.to_vec());
                }
                Some(Ok(Message::Ping(bytes))) => {
                    self.socket
                        .send(Message::Pong(bytes))
                        .await
                        .context("failed to answer mesh WebSocket ping")?;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Text(_))) => {
                    bail!("mesh tunnel sent text instead of binary relay data");
                }
                Some(Ok(Message::Close(frame))) => {
                    bail!("mesh tunnel closed: {frame:?}");
                }
                Some(Err(error)) => return Err(error).context("mesh relay read failed"),
                None => bail!("mesh relay closed before the expected frame"),
            }
        }
    }

    async fn close(&mut self) -> Result<()> {
        self.socket
            .close(None)
            .await
            .context("failed to close mesh relay")
    }
}

fn listen_url(base: &Url, agent_id: &str, port: u16) -> Result<Url> {
    let scheme = match base.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => bail!("cannot construct a mesh WebSocket URL from scheme {other:?}"),
    };
    let mut url = base.clone();
    url.set_scheme(scheme)
        .map_err(|()| anyhow!("failed to change deployment URL scheme to {scheme}"))?;
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|_| anyhow!("deployment URL cannot contain API path segments"))?
        .push("api")
        .push("v1")
        .push("agents")
        .push(agent_id)
        .push("listen");
    url.query_pairs_mut().append_pair("port", &port.to_string());
    Ok(url)
}

async fn websocket_request(
    url: &Url,
    ctx: &Context,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    // Apply the same stored-credential/URL isolation as HTTP before opening a
    // second transport. In particular, a stored token must never follow a URL
    // override into the WebSocket handshake.
    crate::client::HttpClient::guard_context(ctx).map_err(|error| anyhow!("{error}"))?;
    let mut request = url
        .as_str()
        .into_client_request()
        .context("failed to construct the mesh WebSocket handshake")?;
    let authorization = HeaderValue::from_str(&format!("Bearer {}", ctx.require_token()?))
        .context("session token is not valid for an Authorization header")?;
    request.headers_mut().insert(AUTHORIZATION, authorization);
    for (name, value) in crate::client::effective_headers(ctx)
        .await
        .map_err(|error| anyhow!("{error}"))?
    {
        let name = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid mesh header name {name:?}"))?;
        let value = HeaderValue::from_str(&value)
            .with_context(|| format!("invalid value for mesh header {name}"))?;
        request.headers_mut().append(name, value);
    }
    Ok(request)
}

async fn resolve_agent(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    wanted: Option<&str>,
) -> Result<AgentCandidate> {
    let agents = agentresolve::latest_build_agents(cp, ctx, workspace).await?;
    let selected = agentresolve::select_agent(
        &agents,
        wanted,
        workspace,
        "pass --agent with an agent name or id (dev container children included)",
    )?;
    Ok(selected.clone())
}

fn is_authorization_denial_message(message: &str) -> bool {
    message.contains("HTTP 401")
        || message.contains("HTTP 403")
        || message.contains("HTTP error: 401")
        || message.contains("HTTP error: 403")
        || message.contains("401 Unauthorized")
        || message.contains("403 Forbidden")
}

fn is_authorization_denial_read_message(message: &str) -> bool {
    message.starts_with("control plane returned HTTP 401:")
        || message.starts_with("control plane returned HTTP 403:")
}

fn is_authorization_denial_read(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<ClientError>().is_some_and(|error| {
            matches!(
                error,
                ClientError::Api {
                    status: 401 | 403,
                    ..
                }
            )
        })
    })
}

fn is_authorization_denial(error: &anyhow::Error) -> bool {
    is_authorization_denial_read(error)
        || is_authorization_denial_message(&format!("{error:#}"))
}

fn denial_error(error: anyhow::Error) -> anyhow::Error {
    anyhow!(clean_error(format!("{error:#}")))
}

fn parse_duration(raw: &str) -> Result<Duration> {
    let raw = raw.trim();
    let (number, multiplier) = if let Some(number) = raw.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = raw.strip_suffix('s') {
        (number, 1000)
    } else if let Some(number) = raw.strip_suffix('m') {
        (number, 60_000)
    } else if let Some(number) = raw.strip_suffix('h') {
        (number, 3_600_000)
    } else {
        (raw, 1000)
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid duration {raw:?}: use an integer followed by ms, s, m, or h");
    }
    let number = number
        .parse::<u64>()
        .map_err(|_| anyhow!("invalid duration {raw:?}: value is too large"))?;
    let millis = number
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow!("invalid duration {raw:?}: value is too large"))?;
    if millis == 0 {
        bail!("duration must be greater than zero");
    }
    let duration = Duration::from_millis(millis);
    if duration > MAX_TIMEOUT {
        bail!("duration {raw:?} exceeds the {MAX_TIMEOUT:?} bound");
    }
    Ok(duration)
}

async fn bounded_json(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    timeout: Duration,
) -> std::result::Result<(Value, Duration), String> {
    let started = Instant::now();
    let bytes = match tokio::time::timeout(
        timeout,
        cp.get_bytes(ctx, path, MAX_RESPONSE_BYTES, timeout),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => return Err(format!("request timed out after {timeout:?}")),
    };
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).map_err(|error| format!("invalid JSON response: {error}"))?
    };
    Ok((value, started.elapsed()))
}

fn clean_error(error: impl AsRef<str>) -> String {
    redact::scrub_text(error.as_ref())
}

fn write_json(out: &mut dyn std::io::Write, value: &Value) -> Result<()> {
    let value = redact::redacted_json(value);
    writeln!(out, "{}", serde_json::to_string_pretty(&value)?)?;
    Ok(())
}

fn write_rows(out: &mut dyn std::io::Write, rows: Value, columns: &[&str]) -> Result<()> {
    let columns = columns
        .iter()
        .map(|column| (*column).to_owned())
        .collect::<Vec<_>>();
    let rows = redact::redacted_json(&rows);
    write!(out, "{}", render_table(&rows, &columns)?)?;
    Ok(())
}

/// `libredev netcheck`: relay observations plus an optional authorized mesh
/// TCP handshake/ping. The HTTP latency-check is labelled as a control-plane
/// observation, not as proof of data-plane relay reachability.
pub(crate) async fn netcheck(
    args: cli::NetcheckArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    // Gate 100 (`reports/rds-production-metadata-integration.md`): resolve
    // the credential-free runtime metadata over the server's authenticated
    // deployment-config transport. A missing, denied (RBAC-gated readers
    // legitimately lack this permission), or malformed read resolves to
    // `None` without echoing anything, keeping the additive projection's
    // honest unavailable state; unlike the requested diagnostics reads, an
    // unavailable metadata projection is never fatal. `netcheck_with_metadata`
    // remains the internal test seam, not a public API.
    let metadata = crate::operations::postgres_authentication_metadata(cp, ctx).await;
    netcheck_with_metadata(args, cp, ctx, out, metadata.as_ref()).await
}

async fn netcheck_with_metadata(
    args: cli::NetcheckArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn std::io::Write,
    metadata: Option<&SupportBundleMetadata>,
) -> Result<i32> {
    let timeout = parse_duration(&args.timeout)?;
    if args.workspace.is_some() && args.port.is_none() {
        bail!("netcheck with a workspace requires --port for the authorized mesh probe");
    }
    let (relay_map, relay_map_elapsed, relay_map_error) =
        match bounded_json(cp, ctx, "/api/v1/mesh/relaymap", timeout).await {
            Ok((value, elapsed)) => (Some(value), Some(elapsed), None),
            Err(error) => (None, None, Some(clean_error(error))),
        };
    let (latency, latency_elapsed, latency_error) =
        match bounded_json(cp, ctx, "/api/v1/relay/latency-check", timeout).await {
            Ok((value, elapsed)) => (Some(value), Some(elapsed), None),
            Err(error) => (None, None, Some(clean_error(error))),
        };
    // Authorization failures are not best-effort observations: returning them
    // before rendering prevents a denied read from looking like a diagnostic
    // report that happened to contain an error row.
    if let Some(error) = relay_map_error
        .as_deref()
        .filter(|error| is_authorization_denial_read_message(error))
    {
        return Err(anyhow!("netcheck relay map read was denied: {error}"));
    }
    if let Some(error) = latency_error
        .as_deref()
        .filter(|error| is_authorization_denial_read_message(error))
    {
        return Err(anyhow!("netcheck latency read was denied: {error}"));
    }

    let mut mesh = Value::Null;
    let mut mesh_ok = true;
    if let (Some(workspace), Some(port)) = (args.workspace.as_deref(), args.port) {
        mesh_ok = false;
        let target = match tokio::time::timeout(
            timeout,
            resolve_agent(cp, ctx, workspace, args.agent.as_deref()),
        )
        .await
        {
            Ok(Ok(target)) => Some(target),
            Ok(Err(error)) => {
                if is_authorization_denial_read(&error) {
                    return Err(denial_error(error));
                }
                mesh = json!({"error": clean_error(format!("{error:#}"))});
                None
            }
            Err(_) => {
                mesh = json!({"error": "workspace/agent resolution timed out"});
                None
            }
        };
        if let Some(target) = target {
            let relay = WebSocketRelay::new(ctx)?;
            match ping_once(&relay, &target.id, port, timeout).await {
                Ok(latency) => {
                    mesh_ok = true;
                    mesh = json!({
                        "workspace": workspace,
                        "agent": target.name,
                        "port": port,
                        "reachable": true,
                        "latency_ms": milliseconds(latency),
                        "probe": "authorized TCP tunnel handshake and WebSocket ping/pong",
                    });
                }
                Err(error) => {
                    if is_authorization_denial(&error) {
                        return Err(denial_error(error));
                    }
                    mesh = json!({
                        "workspace": workspace,
                        "agent": target.name,
                        "port": port,
                        "reachable": false,
                        "error": clean_error(format!("{error:#}")),
                    });
                }
            }
        }
    }

    let healthy = relay_map_error.is_none()
        && latency_error.is_none()
        && mesh_ok
        && (args.workspace.is_none() || mesh.is_object());
    let postgres_authentication =
        crate::support_bundle::postgres_authentication_projection(metadata);
    let postgres_status = postgres_authentication["status"].clone();
    let postgres_detail = match (
        postgres_authentication["authentication_mode"].as_str(),
        postgres_authentication["refresh_before_seconds"].as_u64(),
    ) {
        (Some(mode), Some(seconds)) => {
            format!("authentication_mode={mode} refresh_before_seconds={seconds}")
        }
        _ => postgres_authentication["note"]
            .as_str()
            .unwrap_or("runtime metadata unavailable")
            .to_owned(),
    };
    let report = json!({
        "probe": "libredev-relay-and-authorized-mesh",
        "postgres_authentication": postgres_authentication.clone(),
        "relay_map": relay_map,
        "relay_map_latency_ms": relay_map_elapsed.map(milliseconds),
        "relay_map_error": relay_map_error.clone(),
        "control_plane_latency_check": latency,
        "control_plane_latency_ms": latency_elapsed.map(milliseconds),
        "control_plane_latency_error": latency_error.clone(),
        "control_plane_note": "HTTP response time only; not a data-plane relay or DERP measurement",
        "relay_data_plane_reachable": mesh.get("reachable").cloned().unwrap_or(Value::Null),
        "mesh": mesh.clone(),
        "derp": {"available": false, "note": "LibreDev does not expose a Coder-compatible DERP report"},
        "stun": {"available": false, "note": "No STUN-identical netcheck data is claimed by this command"},
    });
    match args.output {
        OutputFormat::Json => write_json(out, &report)?,
        OutputFormat::Table => {
            let rows = json!([
                {"check": "relay_map", "status": if relay_map_error.is_some() { "error" } else { "ok" }, "latency_ms": relay_map_elapsed.map(milliseconds), "detail": relay_map_error.clone().unwrap_or_else(|| "relay map retrieved".to_owned())},
                {"check": "control_plane_latency_check", "status": if latency_error.is_some() { "error" } else { "ok" }, "latency_ms": latency_elapsed.map(milliseconds), "detail": latency_error.clone().unwrap_or_else(|| "HTTP response only".to_owned())},
                {"check": "mesh", "status": if args.workspace.is_none() { "not_requested" } else if mesh_ok { "ok" } else { "error" }, "latency_ms": mesh.get("latency_ms").cloned().unwrap_or(Value::Null), "detail": mesh.get("error").and_then(Value::as_str).unwrap_or(if args.workspace.is_none() { "pass workspace and --port to probe" } else { "authorized tunnel probe" })},
                {"check": "derp", "status": "unavailable", "latency_ms": Value::Null, "detail": "not a LibreDev data source"},
                {"check": "stun", "status": "unavailable", "latency_ms": Value::Null, "detail": "not a LibreDev data source"},
                {"check": "postgres_authentication", "status": postgres_status, "latency_ms": Value::Null, "detail": postgres_detail},
            ]);
            write_rows(out, rows, &["check", "status", "latency_ms", "detail"])?;
        }
    }
    Ok(if healthy { EXIT_OK } else { EXIT_ERROR })
}

async fn ping_once(
    connector: &dyn RelayConnector,
    agent_id: &str,
    port: u16,
    timeout: Duration,
) -> Result<Duration> {
    let started = Instant::now();
    let payload = b"libredev-ping-v1";
    tokio::time::timeout(timeout, async {
        let mut stream = connector.connect(agent_id, port).await?;
        stream.ping(payload).await?;
        let elapsed = started.elapsed();
        let _ = stream.close().await;
        Ok(elapsed)
    })
    .await
    .map_err(|_| anyhow!("ping timed out after {timeout:?}"))?
}

fn milliseconds(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn write_ping_failure(
    args: &cli::PingArgs,
    port: u16,
    error: String,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let error = clean_error(error);
    let report = json!({
        "workspace": args.workspace.clone(),
        "agent": args.agent.clone(),
        "port": port,
        "probe": "authorized TCP tunnel handshake and WebSocket ping/pong (not ICMP)",
        "attempts": [],
        "summary": {"total": 0, "successful": 0, "min_ms": Value::Null, "avg_ms": Value::Null, "max_ms": Value::Null},
        "error": error.clone(),
    });
    match args.output {
        OutputFormat::Json => write_json(out, &report)?,
        OutputFormat::Table => writeln!(out, "error: {error}")?,
    }
    Ok(EXIT_ERROR)
}

/// `libredev ping`: a bounded number of authorized tunnel handshakes and
/// WebSocket ping/pong exchanges. It is not an ICMP or DERP ping.
pub(crate) async fn ping(
    args: cli::PingArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let port = args.port.ok_or_else(|| {
        anyhow!("ping requires --port <9-65535> for an authorized TCP tunnel probe")
    })?;
    if !(1..=100).contains(&args.count) {
        bail!("ping --count must be between 1 and 100");
    }
    let timeout = parse_duration(&args.timeout)?;
    let interval = parse_duration(&args.interval)?;
    let target = match tokio::time::timeout(
        timeout,
        resolve_agent(cp, ctx, &args.workspace, args.agent.as_deref()),
    )
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => {
            if is_authorization_denial_read(&error) {
                return Err(denial_error(error));
            }
            return write_ping_failure(&args, port, format!("{error:#}"), out);
        }
        Err(_) => {
            return write_ping_failure(
                &args,
                port,
                format!("workspace/agent resolution timed out after {timeout:?}"),
                out,
            );
        }
    };
    let relay = WebSocketRelay::new(ctx)?;
    let mut attempts = Vec::new();
    let mut successful = Vec::new();
    for sequence in 0..args.count {
        if sequence > 0 {
            tokio::time::sleep(interval).await;
        }
        match ping_once(&relay, &target.id, port, timeout).await {
            Ok(latency) => {
                successful.push(latency);
                attempts.push(json!({
                    "sequence": sequence + 1,
                    "status": "ok",
                    "latency_ms": milliseconds(latency),
                    "error": Value::Null,
                }));
            }
            Err(error) => {
                if is_authorization_denial(&error) {
                    return Err(denial_error(error));
                }
                attempts.push(json!({
                    "sequence": sequence + 1,
                    "status": "error",
                    "latency_ms": Value::Null,
                    "error": clean_error(format!("{error:#}")),
                }));
            }
        }
    }
    let summary = latency_summary(&successful, attempts.len());
    let report = json!({
        "workspace": args.workspace,
        "agent": target.name,
        "port": port,
        "probe": "authorized TCP tunnel handshake and WebSocket ping/pong (not ICMP)",
        "attempts": attempts.clone(),
        "summary": summary.clone(),
    });
    match args.output {
        OutputFormat::Json => write_json(out, &report)?,
        OutputFormat::Table => {
            write_rows(
                out,
                Value::Array(attempts),
                &["sequence", "status", "latency_ms", "error"],
            )?;
            writeln!(
                out,
                "total={} successful={} min_ms={} avg_ms={} max_ms={}",
                summary["total"],
                summary["successful"],
                summary["min_ms"],
                summary["avg_ms"],
                summary["max_ms"]
            )?;
        }
    }
    Ok(if successful.is_empty() {
        EXIT_ERROR
    } else {
        EXIT_OK
    })
}

fn latency_summary(latencies: &[Duration], attempts: usize) -> Value {
    if latencies.is_empty() {
        return json!({"total": attempts, "successful": 0, "min_ms": Value::Null, "avg_ms": Value::Null, "max_ms": Value::Null});
    }
    let successful = latencies.len();
    let min = latencies.iter().min().copied().unwrap_or_default();
    let max = latencies.iter().max().copied().unwrap_or_default();
    let avg = latencies
        .iter()
        .map(|duration| duration.as_secs_f64())
        .sum::<f64>()
        / successful as f64;
    json!({
        "total": attempts,
        "successful": successful,
        "min_ms": milliseconds(min),
        "avg_ms": avg * 1000.0,
        "max_ms": milliseconds(max),
    })
}

struct EchoOutcome {
    sent: usize,
    received: usize,
    elapsed: Duration,
    error: Option<String>,
}

async fn read_echo(stream: &mut dyn RelayStream, expected: &[u8], deadline: Instant) -> Result<()> {
    let mut offset = 0_usize;
    while offset < expected.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("echo read timed out");
        }
        let frame = tokio::time::timeout(remaining, stream.read_binary())
            .await
            .map_err(|_| anyhow!("echo read timed out"))??;
        if frame.is_empty() {
            bail!("echo returned an empty frame");
        }
        if frame.len() > expected.len() - offset {
            bail!("echo returned more bytes than the requested chunk");
        }
        if frame.as_slice() != &expected[offset..offset + frame.len()] {
            bail!("echo payload did not match the uploaded chunk");
        }
        offset += frame.len();
    }
    Ok(())
}

async fn measure_echo(stream: &mut dyn RelayStream, duration: Duration) -> EchoOutcome {
    let started = Instant::now();
    let deadline = started + duration;
    let mut sent = 0_usize;
    let mut received = 0_usize;
    let mut sequence = 0_u8;
    let result = async {
        while sent < MAX_ECHO_BYTES {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let length = ECHO_CHUNK_BYTES.min(MAX_ECHO_BYTES - sent);
            let payload = vec![sequence; length];
            tokio::time::timeout(remaining, stream.write_binary(&payload))
                .await
                .map_err(|_| anyhow!("echo upload timed out"))??;
            read_echo(stream, &payload, deadline).await?;
            sent += length;
            received += length;
            sequence = sequence.wrapping_add(1);
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    EchoOutcome {
        sent,
        received,
        elapsed: started.elapsed(),
        error: result.err().map(|error| clean_error(format!("{error:#}"))),
    }
}

fn throughput_mbps(bytes: usize, elapsed: Duration) -> f64 {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 {
        0.0
    } else {
        bytes as f64 * 8.0 / seconds / 1_000_000.0
    }
}

fn write_speedtest_failure(
    args: &cli::SpeedtestArgs,
    agent: &str,
    port: u16,
    error: String,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let error = clean_error(error);
    let report = json!({
        "workspace": args.workspace.clone(),
        "agent": agent,
        "port": port,
        "method": "bounded TCP echo round trips over authorized mesh relay",
        "echo_service_required": true,
        "elapsed_ms": 0.0,
        "upload": Value::Null,
        "download": Value::Null,
        "error": error.clone(),
    });
    match args.output {
        OutputFormat::Json => write_json(out, &report)?,
        OutputFormat::Table => writeln!(out, "error: {error}")?,
    }
    Ok(EXIT_ERROR)
}

/// `libredev speedtest`: bounded echo round trips over the same authorized
/// mesh TCP tunnel. A non-echo service is reported as a protocol error, never
/// converted into a bandwidth number.
pub(crate) async fn speedtest(
    args: cli::SpeedtestArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let port = args.port.ok_or_else(|| {
        anyhow!("speedtest requires --port <9-65535> for a byte-echo TCP service")
    })?;
    let duration = parse_duration(&args.time)?;
    let target = match tokio::time::timeout(
        duration,
        resolve_agent(cp, ctx, &args.workspace, args.agent.as_deref()),
    )
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => {
            if is_authorization_denial_read(&error) {
                return Err(denial_error(error));
            }
            return write_speedtest_failure(
                &args,
                args.agent.as_deref().unwrap_or("unknown"),
                port,
                format!("{error:#}"),
                out,
            );
        }
        Err(_) => {
            return write_speedtest_failure(
                &args,
                args.agent.as_deref().unwrap_or("unknown"),
                port,
                format!("workspace/agent resolution timed out after {duration:?}"),
                out,
            );
        }
    };
    let relay = WebSocketRelay::new(ctx)?;
    let mut stream = match tokio::time::timeout(duration, relay.connect(&target.id, port)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            if is_authorization_denial(&error) {
                return Err(denial_error(error));
            }
            return write_speedtest_failure(&args, &target.name, port, format!("{error:#}"), out);
        }
        Err(_) => {
            return write_speedtest_failure(
                &args,
                &target.name,
                port,
                format!("mesh connection timed out after {duration:?}"),
                out,
            );
        }
    };
    let outcome = measure_echo(stream.as_mut(), duration).await;
    let _ = stream.close().await;
    if let Some(error) = outcome
        .error
        .as_deref()
        .filter(|error| is_authorization_denial_message(error))
    {
        return Err(anyhow!("speedtest mesh read was denied: {error}"));
    }
    let upload = (args.direction == SpeedDirection::Up || args.direction == SpeedDirection::Both)
        .then(|| {
            json!({
                "direction": "upload",
                "bytes": outcome.sent,
                "mbps": throughput_mbps(outcome.sent, outcome.elapsed),
            })
        });
    let download = (args.direction == SpeedDirection::Down
        || args.direction == SpeedDirection::Both)
        .then(|| {
            json!({
                "direction": "download",
                "bytes": outcome.received,
                "mbps": throughput_mbps(outcome.received, outcome.elapsed),
            })
        });
    let report = json!({
        "workspace": args.workspace,
        "agent": target.name,
        "port": port,
        "method": "bounded TCP echo round trips over authorized mesh relay; payload bytes divided by round-trip time",
        "echo_service_required": true,
        "elapsed_ms": milliseconds(outcome.elapsed),
        "upload": upload.clone(),
        "download": download.clone(),
        "error": outcome.error.clone(),
    });
    match args.output {
        OutputFormat::Json => write_json(out, &report)?,
        OutputFormat::Table => {
            let mut rows = Vec::new();
            if let Some(upload) = upload {
                rows.push(json!({"direction": "upload", "bytes": upload["bytes"], "mbps": upload["mbps"]}));
            }
            if let Some(download) = download {
                rows.push(json!({"direction": "download", "bytes": download["bytes"], "mbps": download["mbps"]}));
            }
            write_rows(out, Value::Array(rows), &["direction", "bytes", "mbps"])?;
            if let Some(error) = report.get("error").and_then(Value::as_str) {
                writeln!(out, "error: {error}")?;
            }
        }
    }
    Ok(if outcome.error.is_some() {
        EXIT_ERROR
    } else {
        EXIT_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_postgres_metadata() -> SupportBundleMetadata {
        SupportBundleMetadata {
            authentication_mode: "awsiamrds",
            refresh_before_seconds: 30,
        }
    }

    fn netcheck_args(output: OutputFormat) -> cli::NetcheckArgs {
        cli::NetcheckArgs {
            workspace: None,
            agent: None,
            port: None,
            output,
            timeout: "1s".to_owned(),
        }
    }

    fn assert_no_runtime_fields(value: &Value) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let key = key.to_ascii_lowercase();
                    for forbidden in [
                        "token",
                        "request",
                        "signer",
                        "factory",
                        "url",
                        "credential",
                        "password",
                    ] {
                        assert!(!key.contains(forbidden), "forbidden key {key}");
                    }
                    assert_no_runtime_fields(child);
                }
            }
            Value::Array(rows) => {
                for row in rows {
                    assert_no_runtime_fields(row);
                }
            }
            Value::String(text) => {
                let text = text.to_ascii_lowercase();
                for forbidden in [
                    "ldv_at_",
                    "rds_token",
                    "connectioncredentials",
                    "connectionfactory",
                    "token",
                    "request",
                    "signer",
                    "factory",
                    "url",
                    "credential",
                    "postgresql://",
                    "postgres://",
                    "password",
                ] {
                    assert!(!text.contains(forbidden), "forbidden value {text}");
                }
            }
            _ => {}
        }
    }

    #[test]
    fn durations_are_bounded_and_explicit() {
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("2s").unwrap(), Duration::from_secs(2));
        assert!(parse_duration("2m").is_err());
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("61s").is_err());
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn mesh_urls_keep_prefixes_and_never_use_coder_paths() {
        let url = listen_url(
            &Url::parse("https://example.test/deploy").unwrap(),
            "agent-1",
            9090,
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "wss://example.test/deploy/api/v1/agents/agent-1/listen?port=9090"
        );
    }

    #[test]
    fn throughput_uses_payload_bits_not_frame_claims() {
        assert_eq!(throughput_mbps(1_000_000, Duration::from_secs(1)), 8.0);
        assert_eq!(throughput_mbps(100, Duration::ZERO), 0.0);
    }

    #[test]
    fn ping_summary_counts_failed_attempts() {
        let summary = latency_summary(&[Duration::from_millis(10)], 3);
        assert_eq!(summary["total"], 3);
        assert_eq!(summary["successful"], 1);
        assert_eq!(summary["min_ms"], 10.0);
    }

    fn context(dir: &std::path::Path) -> Context {
        Context {
            url: Some(Url::parse("https://dev.example.com").unwrap()),
            token: Some("secret-token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: None,
            headers: vec![("x-extra".to_owned(), "yes".to_owned())],
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.to_owned(),
            store: crate::session::SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        }
    }

    const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";

    struct AgentControlPlane {
        resources: Value,
        deny_resources: bool,
    }

    #[async_trait::async_trait]
    impl ControlPlane for AgentControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> std::result::Result<Value, ClientError> {
            if path == "/api/v1/mesh/relaymap" {
                return Ok(json!({"regions": []}));
            }
            if path == "/api/v1/relay/latency-check" {
                return Ok(json!({}));
            }
            if path == format!("/api/v1/workspaces/{WORKSPACE_ID}") {
                return Ok(json!({"id": WORKSPACE_ID, "latest_build": {"id": "build-1"}}));
            }
            if path == "/api/v1/builds/build-1/resources" {
                if self.deny_resources {
                    return Err(ClientError::Api {
                        status: 403,
                        message: "workspace resources are not authorized".to_owned(),
                    });
                }
                return Ok(self.resources.clone());
            }
            Err(ClientError::Unsupported(format!(
                "unexpected diagnostic path {path}"
            )))
        }
    }

    fn agent_resources() -> Value {
        json!([{"agents": [
            {"id": "name-collision", "name": "agent-child", "parent_id": "agent-main"},
            {"id": "agent-child", "name": "db", "parent_id": "agent-main"},
            {"id": "agent-main", "name": "main", "parent_id": null},
            {"name": "idless"},
            {"id": 42, "name": "numeric-id"},
            {"id": "bad-parent", "name": "bad", "parent_id": 42},
        ]}])
    }

    #[tokio::test]
    async fn netcheck_projects_only_mock_postgres_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = AgentControlPlane {
            resources: json!([]),
            deny_resources: false,
        };
        let metadata = mock_postgres_metadata();
        let mut out = Vec::new();
        let code = netcheck_with_metadata(
            netcheck_args(OutputFormat::Json),
            &cp,
            &ctx,
            &mut out,
            Some(&metadata),
        )
        .await
        .expect("netcheck with closed metadata");
        assert_eq!(code, EXIT_OK);
        let report: Value = serde_json::from_slice(&out).expect("netcheck JSON");
        assert_eq!(
            report["postgres_authentication"],
            json!({
                "status": "available",
                "authentication_mode": "awsiamrds",
                "refresh_before_seconds": 30
            })
        );
        assert_no_runtime_fields(&report);

        let debug = format!("{:?}", mock_postgres_metadata()).to_ascii_lowercase();
        for forbidden in [
            "token",
            "request",
            "signer",
            "factory",
            "url",
            "credential",
            "password",
            "://",
        ] {
            assert!(!debug.contains(forbidden), "Debug leaked {forbidden}");
        }

        let mut table = Vec::new();
        let table_metadata = mock_postgres_metadata();
        netcheck_with_metadata(
            netcheck_args(OutputFormat::Table),
            &cp,
            &ctx,
            &mut table,
            Some(&table_metadata),
        )
        .await
        .expect("table netcheck with closed metadata");
        let table = String::from_utf8(table).expect("table UTF-8");
        assert!(table.contains("postgres_authentication"), "{table}");
        assert!(table.contains("awsiamrds"), "{table}");
        assert!(table.contains("refresh_before_seconds=30"), "{table}");
    }

    #[tokio::test]
    async fn netcheck_reports_unavailable_postgres_metadata_without_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = AgentControlPlane {
            resources: json!([]),
            deny_resources: false,
        };
        let mut out = Vec::new();
        // The production wrapper has no runtime connector metadata.
        netcheck(
            netcheck_args(OutputFormat::Json),
            &cp,
            &ctx,
            &mut out,
        )
        .await
        .expect("netcheck with unavailable metadata");
        let report: Value = serde_json::from_slice(&out).expect("netcheck JSON");
        let projection = &report["postgres_authentication"];
        assert_eq!(projection["status"], "unavailable");
        assert!(projection.get("authentication_mode").is_none());
        assert!(projection.get("refresh_before_seconds").is_none());
        assert!(!projection.to_string().contains("password"));
        assert_no_runtime_fields(&report);
    }

    /// Serves a real-shaped `deployment/config` document on top of the
    /// diagnostics fake, standing in for a server whose boot composition
    /// published runtime metadata through the reviewed transport (gate 100).
    /// The denial is stored closed and rebuilt per call because
    /// `ClientError` is not `Clone`.
    enum Served {
        Document(Value),
        Denied,
    }

    impl Served {
        fn answer(&self) -> std::result::Result<Value, ClientError> {
            match self {
                Served::Document(document) => Ok(document.clone()),
                Served::Denied => Err(ClientError::Api {
                    status: 403,
                    message: "deployment configuration is not authorized".to_owned(),
                }),
            }
        }
    }

    struct MetadataControlPlane {
        inner: AgentControlPlane,
        deployment_config: Served,
    }

    #[async_trait::async_trait]
    impl ControlPlane for MetadataControlPlane {
        async fn send(
            &self,
            ctx: &Context,
            method: &str,
            path: &str,
            body: Option<Value>,
        ) -> std::result::Result<Value, ClientError> {
            if path == "/api/v1/deployment/config" {
                return self.deployment_config.answer();
            }
            self.inner.send(ctx, method, path, body).await
        }
    }

    fn served_deployment_config(mode: &str, seconds: u64) -> Value {
        json!({
            "read_only": true,
            "config": {
                "postgres.authentication_mode": mode,
                "postgres.refresh_before_seconds": seconds,
                "postgres.url": Value::Null,
            },
            "options": [],
        })
    }

    #[tokio::test]
    async fn netcheck_production_wrapper_projects_server_resolved_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = MetadataControlPlane {
            inner: AgentControlPlane {
                resources: json!([]),
                deny_resources: false,
            },
            deployment_config: Served::Document(served_deployment_config("awsiamrds", 45)),
        };
        let mut out = Vec::new();
        let code = netcheck(netcheck_args(OutputFormat::Json), &cp, &ctx, &mut out)
            .await
            .expect("netcheck with server-resolved metadata");
        assert_eq!(code, EXIT_OK);
        let report: Value = serde_json::from_slice(&out).expect("netcheck JSON");
        assert_eq!(
            report["postgres_authentication"],
            json!({
                "status": "available",
                "authentication_mode": "awsiamrds",
                "refresh_before_seconds": 45
            })
        );
        assert_no_runtime_fields(&report);

        let mut table = Vec::new();
        netcheck(netcheck_args(OutputFormat::Table), &cp, &ctx, &mut table)
            .await
            .expect("table netcheck with server-resolved metadata");
        let table = String::from_utf8(table).expect("table UTF-8");
        assert!(table.contains("postgres_authentication"), "{table}");
        assert!(table.contains("awsiamrds"), "{table}");
        assert!(table.contains("refresh_before_seconds=45"), "{table}");
    }

    #[tokio::test]
    async fn netcheck_production_wrapper_keeps_denied_metadata_probe_non_fatal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        // RBAC-gated readers legitimately lack the deployment-config
        // permission; netcheck must stay reportable with the honest
        // unavailable projection and must not echo the denial envelope.
        let cp = MetadataControlPlane {
            inner: AgentControlPlane {
                resources: json!([]),
                deny_resources: false,
            },
            deployment_config: Served::Denied,
        };
        let mut out = Vec::new();
        let code = netcheck(netcheck_args(OutputFormat::Json), &cp, &ctx, &mut out)
            .await
            .expect("a denied metadata probe is not fatal");
        assert_eq!(code, EXIT_OK);
        let report: Value = serde_json::from_slice(&out).expect("netcheck JSON");
        let projection = &report["postgres_authentication"];
        assert_eq!(projection["status"], "unavailable");
        assert!(projection.get("authentication_mode").is_none());
        assert!(projection.get("refresh_before_seconds").is_none());
        let rendered = report.to_string().to_ascii_lowercase();
        assert!(!rendered.contains("not authorized"), "echoed denial text");
        assert!(!rendered.contains("password"));
        assert_no_runtime_fields(&report);
    }

    #[tokio::test]
    async fn netcheck_production_wrapper_rejects_hostile_metadata_without_echo() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = MetadataControlPlane {
            inner: AgentControlPlane {
                resources: json!([]),
                deny_resources: false,
            },
            deployment_config: Served::Document(served_deployment_config(
                "postgresql://user:rds-secret@db.internal",
                30,
            )),
        };
        let mut out = Vec::new();
        netcheck(netcheck_args(OutputFormat::Json), &cp, &ctx, &mut out)
            .await
            .expect("hostile metadata remains the honest unavailable state");
        let report: Value = serde_json::from_slice(&out).expect("netcheck JSON");
        let projection = &report["postgres_authentication"];
        assert_eq!(projection["status"], "unavailable");
        assert!(projection.get("authentication_mode").is_none());
        assert!(projection.get("refresh_before_seconds").is_none());
        let rendered = report.to_string();
        assert!(!rendered.contains("rds-secret"), "echoed hostile mode");
        assert!(!rendered.contains("postgresql://"), "echoed URL-shaped mode");
        assert_no_runtime_fields(&report);
    }

    #[tokio::test]
    async fn diagnostics_resolution_selects_children_and_keeps_root_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = AgentControlPlane {
            resources: agent_resources(),
            deny_resources: false,
        };
        for wanted in ["db", "agent-child"] {
            let selected = resolve_agent(&cp, &ctx, WORKSPACE_ID, Some(wanted))
                .await
                .expect("explicit child selection");
            assert_eq!(selected.id.as_str(), "agent-child");
            assert!(selected.is_child());
        }
        let selected = resolve_agent(&cp, &ctx, WORKSPACE_ID, None)
            .await
            .expect("single-root default");
        assert_eq!(selected.id.as_str(), "agent-main");
        let error = resolve_agent(&cp, &ctx, WORKSPACE_ID, Some("idless"))
            .await
            .expect_err("idless rows cannot be dialed");
        assert!(error.to_string().contains("unknown agent"), "{error}");
    }

    #[tokio::test]
    async fn diagnostics_resolution_preserves_multi_root_and_honest_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = AgentControlPlane {
            resources: json!([{"agents": [
                {"id": "root-one", "name": "one", "parent_id": null},
                {"id": "root-two", "name": "two", "parent_id": null},
                {"id": "child-one", "name": "db", "parent_id": "root-one"},
                {"id": "child-two", "name": "db", "parent_id": "root-two"},
                {"id": "orphan", "name": "orphan", "parent_id": "gone"},
            ]}]),
            deny_resources: false,
        };
        let error = resolve_agent(&cp, &ctx, WORKSPACE_ID, None)
            .await
            .expect_err("diagnostics must retain multi-root ambiguity");
        assert!(error.to_string().contains("multiple root agents"), "{error}");
        let error = resolve_agent(&cp, &ctx, WORKSPACE_ID, Some("db"))
            .await
            .expect_err("duplicate child names must be ambiguous");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(error.to_string().contains("child-one, child-two"), "{error}");
        let selected = resolve_agent(&cp, &ctx, WORKSPACE_ID, Some("orphan"))
            .await
            .expect("an orphan child remains explicitly selectable");
        assert_eq!(selected.id.as_str(), "orphan");
        let error = resolve_agent(&cp, &ctx, WORKSPACE_ID, Some("missing"))
            .await
            .expect_err("unknown references must not fall back");
        assert!(error.to_string().contains("orphan (under gone)"), "{error}");
    }

    #[tokio::test]
    async fn denied_diagnostic_read_propagates_without_output() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let cp = AgentControlPlane {
            resources: agent_resources(),
            deny_resources: true,
        };
        let args = cli::PingArgs {
            workspace: WORKSPACE_ID.to_owned(),
            agent: Some("db".to_owned()),
            port: Some(9090),
            count: 1,
            interval: "1ms".to_owned(),
            timeout: "1s".to_owned(),
            output: OutputFormat::Json,
        };
        let mut out = Vec::new();
        let error = ping(args, &cp, &ctx, &mut out)
            .await
            .expect_err("the server denial must be returned");
        assert!(error.to_string().contains("HTTP 403"), "{error}");
        assert!(out.is_empty(), "denied diagnostics wrote output: {out:?}");
    }

    #[tokio::test]
    async fn websocket_handshake_carries_authorization_and_extra_headers() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let url = listen_url(ctx.url.as_ref().unwrap(), "agent-1", 9090).unwrap();
        let request = websocket_request(&url, &ctx).await.unwrap();
        assert_eq!(request.headers()[AUTHORIZATION], "Bearer secret-token");
        assert_eq!(request.headers()["x-extra"], "yes");
        assert_eq!(request.uri().path(), "/api/v1/agents/agent-1/listen");
    }

    #[tokio::test]
    async fn websocket_handshake_refuses_a_foreign_stored_token() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        ctx.token_from_store = true;
        ctx.stored_token_url = Some(Url::parse("https://other.example.com").unwrap());
        let url = listen_url(ctx.url.as_ref().unwrap(), "agent-1", 9090).unwrap();
        let error = websocket_request(&url, &ctx).await.unwrap_err();
        assert!(error.to_string().contains("belongs to"), "{error}");
    }

    #[tokio::test]
    async fn loopback_websocket_transport_pings_and_relays_binary_frames() {
        use tokio_tungstenite::accept_async;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut socket = accept_async(stream).await.expect("websocket handshake");
            while let Some(message) = socket.next().await {
                match message.expect("server frame") {
                    Message::Ping(payload) => {
                        socket.send(Message::Pong(payload)).await.expect("pong");
                    }
                    Message::Binary(bytes) => {
                        socket.send(Message::Binary(bytes)).await.expect("echo");
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ctx = context(dir.path());
        ctx.url = Some(Url::parse(&format!("http://{address}")).expect("URL"));
        let relay = WebSocketRelay::new(&ctx).expect("relay");
        let mut stream = relay.connect("agent-1", 9090).await.expect("connect");
        stream.ping(b"loopback-ping").await.expect("ping");
        stream.write_binary(b"loopback-echo").await.expect("write");
        assert_eq!(
            stream.read_binary().await.expect("echo"),
            b"loopback-echo".to_vec()
        );
        stream.close().await.expect("close");
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server task")
            .expect("join");
    }

    struct PendingConnector;

    #[async_trait]
    impl RelayConnector for PendingConnector {
        async fn connect(&self, _agent_id: &str, _port: u16) -> Result<Box<dyn RelayStream>> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn ping_transport_timeout_is_an_error_not_a_pong() {
        let error = ping_once(
            &PendingConnector,
            "agent-1",
            9090,
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    struct FakeStream {
        incoming: std::collections::VecDeque<Vec<u8>>,
        echo: bool,
    }

    #[async_trait]
    impl RelayStream for FakeStream {
        async fn ping(&mut self, _payload: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn write_binary(&mut self, bytes: &[u8]) -> Result<()> {
            if self.echo {
                self.incoming.push_back(bytes.to_vec());
            } else {
                self.incoming.push_back(vec![b'X'; bytes.len()]);
            }
            Ok(())
        }

        async fn read_binary(&mut self) -> Result<Vec<u8>> {
            match self.incoming.pop_front() {
                Some(bytes) => Ok(bytes),
                None => std::future::pending().await,
            }
        }

        async fn close(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn echo_transport_rejects_mismatched_payloads() {
        let mut stream = FakeStream {
            incoming: std::collections::VecDeque::new(),
            echo: false,
        };
        let outcome = measure_echo(&mut stream, Duration::from_secs(1)).await;
        assert!(
            outcome.error.is_some(),
            "non-echo peer must not produce throughput"
        );
        assert!(outcome.error.unwrap().contains("did not match"));
    }

    #[tokio::test]
    async fn echo_read_deadline_bounds_a_silent_peer() {
        let mut stream = FakeStream {
            incoming: std::collections::VecDeque::new(),
            echo: true,
        };
        let error = read_echo(
            &mut stream,
            b"expected",
            Instant::now() + Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
    }
}
