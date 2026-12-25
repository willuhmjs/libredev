//! `libredev port-forward` (TCP) and `libredev ports list`.
//!
//! TCP only: the mesh grant lane carries `tcp.v1` scoped dials and nothing
//! else, so the CLI offers no `--udp` flag at all rather than a flag that
//! would lie. Each requested `[host:]localPort:remotePort` spec gets a real
//! local `TcpListener`; every accepted connection opens its own authorized
//! WebSocket (`/api/v1/agents/{id}/listen?port=N`) over the same
//! bearer/header transport the SSH command uses, and bytes pump in both
//! directions until either side ends. Ctrl-C (or SIGTERM/SIGINT) stops the
//! accept loops, drops the listeners (the bound ports are released), and
//! closes in-flight tunnels.
//!
//! `ports list` reads only what the agent's own scanner reported through
//! `/api/v1/agents/{id}/listening-ports`: an agent that never reported reads
//! as *no data*, and an old snapshot is labelled stale — nothing is
//! fabricated.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use url::Url;

use crate::cli::{OutputFormat, PortForwardArgs};
use crate::client::{ControlPlane, remote};
use crate::{Context, EXIT_OK, render_table, write_response};

/// Same floor the server route, the grant scope, and the agent handler
/// enforce: ports 1..=8 are reserved agent services and never forwardable.
pub const MIN_FORWARD_PORT: u16 = 9;

/// One parsed `--tcp` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardSpec {
    /// Local bind host (default `127.0.0.1`; `0.0.0.0`/`::` for wildcard).
    pub listen_host: String,
    /// Local port; `0` asks the OS for an ephemeral port.
    pub listen_port: u16,
    /// Agent-side TCP port to dial over the mesh (9..=65535).
    pub remote_port: u16,
}

/// Parse `[host:]localPort:remotePort`. Bracketed IPv6 hosts are accepted;
/// the remote port must sit in the forwardable range the whole chain
/// enforces. Trailing colons, junk, and out-of-range parts are refused
/// before anything binds or dials.
///
/// # Errors
///
/// Returns a parse error naming the offending part for malformed specs,
/// unbracketed IPv6 bind hosts, and reserved remote ports.
pub fn parse_forward_spec(raw: &str) -> Result<ForwardSpec> {
    // Accepted forms: `local:remote`, `ipv4-or-name:local:remote`, and
    // `[ipv6]:local:remote`. Unbracketed IPv6 bind hosts stay refused:
    // splitting them is ambiguous with the port separators.
    let (host, rest) = match raw.strip_prefix('[') {
        Some(rest) => {
            let (host, rest) = rest
                .split_once(']')
                .with_context(|| format!("invalid forward spec {raw:?}: unterminated [host]"))?;
            let rest = rest
                .strip_prefix(':')
                .with_context(|| format!("invalid forward spec {raw:?}: expected :local:remote"))?;
            (host.to_owned(), rest)
        }
        None => ("127.0.0.1".to_owned(), raw),
    };
    let (listen_raw, remote_raw) = rest
        .rsplit_once(':')
        .with_context(|| format!("invalid forward spec {raw:?}: expected [host:]local:remote"))?;
    let (host, listen_raw) = if listen_raw.parse::<u16>().is_ok() {
        (host, listen_raw)
    } else {
        // A colon remains in the local half: try an unbracketed
        // IPv4/name host prefix. The host must be colon-free so an
        // IPv6 address never parses here.
        let (host_candidate, local_candidate) = listen_raw.rsplit_once(':').with_context(|| {
            format!("invalid forward spec {raw:?}: expected [host:]local:remote")
        })?;
        local_candidate.parse::<u16>().with_context(|| {
            format!("invalid local port {local_candidate:?} in forward spec {raw:?}")
        })?;
        if host_candidate.contains(':') || host_candidate.is_empty() {
            bail!(
                "invalid forward spec {raw:?}: wrap IPv6 bind hosts in brackets \
                 or pass an IPv4/host name"
            );
        }
        (host_candidate.to_owned(), local_candidate)
    };
    let listen_port: u16 = listen_raw
        .parse()
        .with_context(|| format!("invalid local port {listen_raw:?} in forward spec {raw:?}"))?;
    let remote_port: u16 = remote_raw
        .parse()
        .with_context(|| format!("invalid remote port {remote_raw:?} in forward spec {raw:?}"))?;
    if remote_port < MIN_FORWARD_PORT {
        bail!(
            "remote port {remote_port} in forward spec {raw:?} is reserved (min {MIN_FORWARD_PORT})"
        );
    }
    if host.parse::<IpAddr>().is_err() && !is_domain_name(&host) {
        bail!("invalid forward host {host:?} in spec {raw:?}");
    }
    Ok(ForwardSpec {
        listen_host: host,
        listen_port,
        remote_port,
    })
}

fn is_domain_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host != "."
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'%'))
}

/// WebSocket endpoint for one forward tunnel. Mirrors the SSH URL builder:
/// scheme mapped, deployment path prefix preserved, `port` query added.
fn listen_url(base: &Url, agent_id: &str, remote_port: u16) -> Result<Url> {
    let scheme = match base.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => bail!("cannot construct a port-forward WebSocket URL from scheme {other:?}"),
    };
    let mut url = base.clone();
    url.set_scheme(scheme)
        .map_err(|()| anyhow::anyhow!("failed to change deployment URL scheme to {scheme}"))?;
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("deployment URL cannot contain API path segments"))?
        .push("api")
        .push("v1")
        .push("agents")
        .push(agent_id)
        .push("listen");
    url.query_pairs_mut()
        .append_pair("port", &remote_port.to_string());
    Ok(url)
}

/// Bearer + extra-header handshake, identical in policy to the SSH tunnel
/// (client.rs credential isolation still gates the resolved URL upstream).
async fn listen_request(
    url: &Url,
    ctx: &Context,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let mut request = url
        .as_str()
        .into_client_request()
        .context("failed to construct the port-forward WebSocket handshake")?;
    let authorization = HeaderValue::from_str(&format!("Bearer {}", ctx.require_token()?))
        .context("session token is not valid for an Authorization header")?;
    request.headers_mut().insert(AUTHORIZATION, authorization);
    for (name, value) in crate::client::effective_headers(ctx)
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?
    {
        let name = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid port-forward header name {name:?}"))?;
        let value = HeaderValue::from_str(&value)
            .with_context(|| format!("invalid value for port-forward header {name}"))?;
        request.headers_mut().append(name, value);
    }
    Ok(request)
}

/// Resolved agent for one workspace (same fan-out the SSH command walks:
/// workspace → latest build → resources). Every latest-build agent is
/// retained through the shared resolver — dev container children are real
/// forward targets the server authorizes; `parent_id` only keeps the
/// root-only default and the error explanations.
struct WorkspaceAgent {
    id: String,
    name: String,
}

async fn resolve_agent(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    wanted: Option<&str>,
) -> Result<WorkspaceAgent> {
    let agents = crate::agentresolve::latest_build_agents(cp, ctx, workspace).await?;
    let selected = crate::agentresolve::select_agent(
        &agents,
        wanted,
        workspace,
        "pass --agent with an agent name or id (dev container children included)",
    )?;
    Ok(WorkspaceAgent {
        id: selected.id.clone(),
        name: selected.name.clone(),
    })
}

/// `libredev port-forward` / `libredev ports forward`.
///
/// # Errors
///
/// Returns argument-resolution, workspace/agent-selection, and transport
/// errors; a refused forward on one spec never aborts the others.
pub async fn run(
    args: &PortForwardArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    if args.tcp.is_empty() {
        bail!("port-forward requires at least one --tcp [host:]LOCAL:REMOTE pair (TCP only)");
    }
    let mut specs = Vec::with_capacity(args.tcp.len());
    for raw in &args.tcp {
        specs.push(parse_forward_spec(raw).with_context(|| format!("invalid --tcp {raw:?}"))?);
    }
    let agent = resolve_agent(cp, ctx, &args.workspace, args.agent.as_deref()).await?;
    let base = ctx.require_url()?.clone();

    let mut bound = Vec::with_capacity(specs.len());
    for spec in &specs {
        let listener = TcpListener::bind((spec.listen_host.as_str(), spec.listen_port))
            .await
            .with_context(|| format!("failed to bind {}:{}", spec.listen_host, spec.listen_port))?;
        let local = listener
            .local_addr()
            .context("bound forward listener lost its address")?;
        writeln!(
            out,
            "Forwarding {local} => workspace {} agent {} port {} (TCP)",
            args.workspace, agent.name, spec.remote_port
        )?;
        bound.push((spec.clone(), local, listener));
    }
    serve(bound, &base, &agent, ctx).await
}

/// Accept + tunnel loop; returns when `stop` fires (the public entry points
/// wire it to Ctrl-C/SIGTERM/SIGINT). Dropping the listeners here is the
/// cleanup contract: the bound local ports come back.
async fn serve(
    bound: Vec<(ForwardSpec, std::net::SocketAddr, TcpListener)>,
    base: &Url,
    agent: &WorkspaceAgent,
    ctx: &Context,
) -> Result<i32> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let stop = async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .context("failed to install SIGTERM handler")?;
            let mut sigint =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .context("failed to install SIGINT handler")?;
            tokio::select! {
                signal = ctrl_c => signal.context("ctrl-c stream failed")?,
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
        }
        #[cfg(not(unix))]
        ctrl_c.await.context("ctrl-c stream failed")?;
        Ok::<(), anyhow::Error>(())
    };
    let ctx = Arc::new(ctx.clone());
    let mut loops = Vec::new();
    for (spec, local, listener) in bound {
        let ctx = Arc::clone(&ctx);
        let base = base.clone();
        let agent_id = agent.id.clone();
        let stop = stop_rx.clone();
        loops.push(tokio::spawn(async move {
            accept_loop(listener, spec, local, base, agent_id, ctx, stop).await;
        }));
    }
    let shutdown = stop.await;
    let _ = stop_tx.send(true);
    for task in loops {
        let _ = task.await;
    }
    shutdown?;
    Ok(EXIT_OK)
}

async fn accept_loop(
    listener: TcpListener,
    spec: ForwardSpec,
    local: std::net::SocketAddr,
    base: Url,
    agent_id: String,
    ctx: Arc<Context>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow_and_update() {
                    return;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let base = base.clone();
                        let agent_id = agent_id.clone();
                        let ctx = Arc::clone(&ctx);
                        let spec = spec.clone();
                        let remote_port = spec.remote_port;
                        tokio::spawn(async move {
                            if let Err(error) =
                                tunnel(stream, peer, local, base, agent_id, spec, ctx).await
                            {
                                eprintln!("forward {local} => port {remote_port}: {error:#}");
                            }
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        eprintln!("forward listener {local} failed: {error}");
                        return;
                    }
                }
            }
        }
    }
}

async fn tunnel(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    base: Url,
    agent_id: String,
    spec: ForwardSpec,
    ctx: Arc<Context>,
) -> Result<()> {
    let url = listen_url(&base, &agent_id, spec.remote_port)?;
    let request = listen_request(&url, &ctx).await?;
    // `connect_async_tls_with_config` opens its own connection to the
    // deployment (TCP + TLS + WS handshake); `stream` stays the user's local
    // connection that the pump bridges over the tunnel. The custom-CA
    // connector keeps this tunnel on the same root store as the HTTP client.
    let (socket, _response) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio_tungstenite::connect_async_tls_with_config(
            request,
            None,
            false,
            crate::client::ws_connector(&ctx),
        ),
    )
    .await
    .with_context(|| format!("timed out opening the forward tunnel to {url}"))?
    .with_context(|| format!("forward tunnel to {url} failed"))?;
    // Frame-size policy is enforced server-side (1 MiB cap); the client
    // accepts what the server sends without re-tuning the defaults.
    pump(socket, &mut stream)
        .await
        .with_context(|| format!("tunnel {peer} via {local} ended in error"))
}

/// Bidirectional pump between the WebSocket tunnel and the local TCP
/// connection: binary frames carry bytes; text and raw control frames are
/// protocol violations answered with an explicit 1003 close (never
/// silently swallowed); Close mirrors with its frame; transport errors and
/// EOF end the tunnel cleanly in both directions.
async fn pump<S, T, E>(mut socket: S, tcp: &mut T) -> Result<()>
where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    E: std::fmt::Debug,
{
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);
    let mut buffer = vec![0_u8; 16 * 1024];
    loop {
        tokio::select! {
            read = tcp_read.read(&mut buffer) => match read {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    if socket
                        .send(Message::Binary(buffer[..count].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            },
            message = socket.next() => match message {
                Some(Ok(Message::Binary(bytes))) => {
                    if tcp_write.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Ping(bytes))) => {
                    if socket.send(Message::Pong(bytes)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Text(_))) => {
                    // The tunnel is a TCP byte relay: UTF-8 text payloads are
                    // a contract violation, answered honestly.
                    close_unsupported(&mut socket, "binary forward frames required").await;
                    break;
                }
                Some(Ok(Message::Frame(_))) => {
                    // Raw protocol frames (pings/pongs arrive decoded as
                    // messages above): an undecoded frame on this relay is a
                    // protocol violation, not something to ignore.
                    close_unsupported(&mut socket, "unexpected raw websocket frame").await;
                    break;
                }
                Some(Ok(Message::Close(frame))) => {
                    let _ = socket.send(Message::Close(frame)).await;
                    break;
                }
                Some(Err(_)) | None => break,
            },
        }
    }
    let _ = tcp_write.shutdown().await;
    let _ = socket.close().await;
    Ok(())
}

async fn close_unsupported<S, E>(socket: &mut S, reason: &'static str)
where
    S: Sink<Message, Error = E> + Unpin,
{
    let _ = socket
        .send(Message::Close(Some(
            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Iana(
                    1003,
                ),
                reason: reason.into(),
            },
        )))
        .await;
}

/// `libredev ports list`: real scanner-reported TCP listeners per agent of
/// the latest build — root agents and dev container children are ordinary
/// reporting agents — or an explicit *no data* line when an agent never
/// reported.
///
/// # Errors
///
/// Returns workspace-resolution and per-agent read errors verbatim; a
/// missing report is data ("no data"), not an error, and a server denial
/// stays a denial (the list never substitutes a guess).
pub async fn list(
    workspace: &str,
    output: OutputFormat,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let agents = crate::agentresolve::latest_build_agents(cp, ctx, workspace).await?;
    let mut entries = Vec::new();
    for agent in &agents {
        let (agent_id, agent_name) = (agent.id.as_str(), agent.name.as_str());
        let path = format!("/api/v1/agents/{agent_id}/listening-ports");
        let report = remote(cp, ctx, "GET", &path, None).await?;
        let ports = report
            .get("ports")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let collected_at = report.get("collected_at").cloned().unwrap_or(Value::Null);
        let stale = report
            .get("stale")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if ports.is_empty() && collected_at.is_null() {
            entries.push(Value::Object(serde_json::Map::from_iter([
                ("agent".to_owned(), Value::String(agent_name.to_owned())),
                ("port".to_owned(), Value::Null),
                ("protocol".to_owned(), Value::String("tcp".to_owned())),
                ("collected_at".to_owned(), Value::Null),
                ("stale".to_owned(), Value::Bool(false)),
            ])));
            continue;
        }
        for port in ports {
            entries.push(Value::Object(serde_json::Map::from_iter([
                ("agent".to_owned(), Value::String(agent_name.to_owned())),
                ("port".to_owned(), port),
                ("protocol".to_owned(), Value::String("tcp".to_owned())),
                ("collected_at".to_owned(), collected_at.clone()),
                ("stale".to_owned(), Value::Bool(stale)),
            ])));
        }
    }
    match output {
        OutputFormat::Json => write_response(&Value::Array(entries.clone()), output, &[], out)?,
        OutputFormat::Table => {
            if entries.is_empty() {
                writeln!(out, "workspace {workspace} has no agents to report ports")?;
                return Ok(EXIT_OK);
            }
            write!(
                out,
                "{}",
                render_table(
                    &Value::Array(entries.clone()),
                    &[
                        "agent".to_owned(),
                        "port".to_owned(),
                        "protocol".to_owned(),
                        "collected_at".to_owned(),
                        "stale".to_owned()
                    ]
                )?
            )?;
            if entries
                .iter()
                .any(|entry| entry.get("port").is_some_and(Value::is_null))
            {
                writeln!(
                    out,
                    "note: agents with no port have not reported listeners yet \
                     (never-reported is no data, not \"nothing listening\")"
                )?;
            }
            if entries
                .iter()
                .any(|entry| entry.get("stale").and_then(Value::as_bool) == Some(true))
            {
                writeln!(
                    out,
                    "note: some reports are stale (agent stopped reporting)"
                )?;
            }
        }
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::client::ClientError;

    #[test]
    fn specs_parse_default_host_and_explicit_forms() {
        let spec = parse_forward_spec("8080:3000").expect("default host");
        assert_eq!(
            spec,
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port: 8080,
                remote_port: 3000
            }
        );
        let spec = parse_forward_spec("0.0.0.0:0:9090").expect("wildcard + ephemeral");
        assert_eq!(spec.listen_host, "0.0.0.0");
        assert_eq!(spec.listen_port, 0);
        assert_eq!(spec.remote_port, 9090);
        let spec = parse_forward_spec("[::1]:1234:8080").expect("bracketed v6");
        assert_eq!(spec.listen_host, "::1");
        assert_eq!(spec.listen_port, 1234);
        assert_eq!(spec.remote_port, 8080);
        assert_eq!(
            parse_forward_spec("example.invalid:5:443")
                .expect("name + ephemeral-low")
                .remote_port,
            443
        );
    }

    #[test]
    fn specs_refuse_reserved_malformed_and_unbracketed_v6() {
        for raw in [
            "8080:8",          // reserved remote
            "8080:0",          // zero remote
            "8080",            // missing half
            "",                // empty
            ":8080:3000",      // empty local
            "8080:3000:",      // empty remote
            "[::18080:3000",   // unterminated bracket
            "::1:8080:3000",   // unbracketed IPv6
            "8080:3000.5",     // fractional remote
            "[fe80::1%]:3000", // host half missing after %zone bracket
        ] {
            let error = parse_forward_spec(raw).expect_err("{raw} must be refused");
            let _ = error.to_string();
        }
        assert!(parse_forward_spec("8080:65535").is_ok());
        assert!(parse_forward_spec("8080:9").is_ok());
    }

    #[test]
    fn listen_urls_map_schemes_and_keep_deployment_prefixes() {
        let url = listen_url(
            &Url::parse("https://host/deploy").expect("base"),
            "agent-9",
            8080,
        )
        .expect("url");
        assert_eq!(
            url.as_str(),
            "wss://host/deploy/api/v1/agents/agent-9/listen?port=8080"
        );
        let url = listen_url(&Url::parse("http://host").expect("base"), "a", 9).expect("url");
        assert_eq!(url.as_str(), "ws://host/api/v1/agents/a/listen?port=9");
        let error =
            listen_url(&Url::parse("ftp://host").expect("base"), "a", 9).expect_err("bad scheme");
        assert!(error.to_string().contains("ftp"));
    }

    fn context(dir: &std::path::Path) -> Context {
        Context {
            url: Some(Url::parse("https://dev.example.com").expect("url")),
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

    /// Root agents plus a dev container child, mirroring the SSH harness:
    /// selection must retain the child and keep the root-only default.
    struct FakeControlPlane;

    #[async_trait::async_trait]
    impl ControlPlane for FakeControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> Result<Value, ClientError> {
            assert_eq!(method, "GET");
            match path {
                // The shared resolver always sends a bounded `?owner=...&name=...`
                // query; the fake answers any filtered listing identically.
                p if p.starts_with("/api/v1/workspaces?") => Ok(json!({
                    "items": [{"id": "workspace-1", "name": "dev", "owner_name": "alice"}]
                })),
                "/api/v1/workspaces/workspace-1" => Ok(json!({
                    "id": "workspace-1",
                    "name": "dev",
                    "latest_build": {"id": "build-1"}
                })),
                "/api/v1/builds/build-1/resources" => Ok(json!([{
                    "agents": [
                        {"id": "agent-main", "name": "main", "parent_id": null},
                        {"id": "agent-child", "name": "db", "parent_id": "agent-main"}
                    ]
                }])),
                "/api/v1/agents/agent-main/listening-ports" => Ok(json!({
                    "agent_id": "agent-main",
                    "protocol": "tcp",
                    "ports": [8080],
                    "collected_at": "2026-01-01T00:00:00Z",
                    "stale": false
                })),
                "/api/v1/agents/agent-child/listening-ports" => Ok(json!({
                    "agent_id": "agent-child",
                    "protocol": "tcp",
                    "ports": [5432],
                    "collected_at": "2026-01-01T00:00:00Z",
                    "stale": false
                })),
                _ => Err(ClientError::Unsupported(format!(
                    "unexpected control-plane request: {path}"
                ))),
            }
        }
    }

    /// Workspace without a latest build (stopped before any build): the
    /// resolver must say so instead of inventing agents.
    struct NoBuildControlPlane;

    #[async_trait::async_trait]
    impl ControlPlane for NoBuildControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> Result<Value, ClientError> {
            match path {
                // The shared resolver always sends a bounded `?owner=...&name=...`
                // query; the fake answers any filtered listing identically.
                p if p.starts_with("/api/v1/workspaces?") => Ok(json!({
                    "items": [{"id": "workspace-1", "name": "dev", "owner_name": "alice"}]
                })),
                "/api/v1/workspaces/workspace-1" => Ok(json!({
                    "id": "workspace-1",
                    "name": "dev",
                    "latest_build": null
                })),
                _ => Err(ClientError::Unsupported(format!(
                    "unexpected control-plane request: {path}"
                ))),
            }
        }
    }

    /// A server denial (connect/scope) must propagate verbatim through both
    /// resolution and the listening-ports read: the CLI never forwards,
    /// lists, or guesses past a refusal.
    struct DeniedControlPlane;

    #[async_trait::async_trait]
    impl ControlPlane for DeniedControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            _path: &str,
            _body: Option<Value>,
        ) -> Result<Value, ClientError> {
            Err(ClientError::Api {
                status: 403,
                message: "workspace connect is not authorized".to_owned(),
            })
        }
    }

    #[tokio::test]
    async fn resolve_agent_keeps_the_root_default_when_children_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let agent = resolve_agent(&FakeControlPlane, &ctx, "alice/dev", None)
            .await
            .expect("the single root keeps the default even with a child");
        assert_eq!(agent.id, "agent-main");
        assert_eq!(agent.name, "main");
    }

    #[tokio::test]
    async fn resolve_agent_selects_a_child_by_name_and_by_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let by_name = resolve_agent(&FakeControlPlane, &ctx, "alice/dev", Some("db"))
            .await
            .expect("the child is selectable by name");
        assert_eq!(by_name.id, "agent-child");
        let by_id = resolve_agent(&FakeControlPlane, &ctx, "alice/dev", Some("agent-child"))
            .await
            .expect("the child is selectable by id");
        assert_eq!(by_id.name, "db");
    }

    #[tokio::test]
    async fn resolve_agent_reports_missing_agents_with_annotated_options() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let error = resolve_agent(&FakeControlPlane, &ctx, "alice/dev", Some("nope"))
            .await
            .expect_err("an unknown reference is a not-found error");
        let message = error.to_string();
        assert!(message.contains("unknown agent"), "{message}");
        assert!(message.contains("db (under main)"), "{message}");
        assert!(
            message.contains("pass --agent"),
            "port-forward answers with its own flag: {message}"
        );
    }

    #[tokio::test]
    async fn resolve_agent_refuses_latest_build_without_a_build_or_agents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let error = resolve_agent(&NoBuildControlPlane, &ctx, "alice/dev", None)
            .await
            .expect_err("a workspace without a latest build is honest");
        assert!(
            error.to_string().contains("has no latest build"),
            "{error}"
        );
        // A latest build whose resources carry no agents stays an honest
        // not-found rather than a forwarded guess.
        struct EmptyBuildControlPlane;

        #[async_trait::async_trait]
        impl ControlPlane for EmptyBuildControlPlane {
            async fn send(
                &self,
                _ctx: &Context,
                _method: &str,
                path: &str,
                _body: Option<Value>,
            ) -> Result<Value, ClientError> {
                match path {
                    // The shared resolver always sends a bounded `?owner=...&name=...`
                    // query; the fake answers any filtered listing identically.
                    p if p.starts_with("/api/v1/workspaces?") => Ok(json!({
                        "items": [{"id": "workspace-1", "name": "dev", "owner_name": "alice"}]
                    })),
                    "/api/v1/workspaces/workspace-1" => Ok(json!({
                        "id": "workspace-1",
                        "name": "dev",
                        "latest_build": {"id": "build-1"}
                    })),
                    "/api/v1/builds/build-1/resources" => Ok(json!([{"agents": []}])),
                    _ => Err(ClientError::Unsupported(format!(
                        "unexpected control-plane request: {path}"
                    ))),
                }
            }
        }
        let error = resolve_agent(&EmptyBuildControlPlane, &ctx, "alice/dev", None)
            .await
            .expect_err("no agents means no forward target");
        assert!(
            error
                .to_string()
                .contains("has no agents in its latest build"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn resolve_agent_propagates_server_connect_denials() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let error = resolve_agent(&DeniedControlPlane, &ctx, "alice/dev", Some("db"))
            .await
            .expect_err("a 403 during resolution is reported, not bypassed");
        let message = format!("{error:#}");
        assert!(message.contains("403"), "{message}");
        assert!(message.contains("not authorized"), "{message}");
    }

    #[tokio::test]
    async fn ports_list_reports_child_agents_next_to_roots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let mut out = Vec::new();
        let code = list(
            "alice/dev",
            crate::cli::OutputFormat::Json,
            &FakeControlPlane,
            &ctx,
            &mut out,
        )
        .await
        .expect("list reads what each agent reported");
        assert_eq!(code, crate::EXIT_OK);
        let rows: Vec<Value> = serde_json::from_slice(&out).expect("json rows");
        let by_agent: Vec<(&str, i64)> = rows
            .iter()
            .map(|row| {
                (
                    row["agent"].as_str().expect("agent name"),
                    row["port"].as_i64().expect("port"),
                )
            })
            .collect();
        assert!(
            by_agent.contains(&("main", 8080)),
            "root ports must keep listing: {by_agent:?}"
        );
        assert!(
            by_agent.contains(&("db", 5432)),
            "the dev container child's listeners are real data and must list: {by_agent:?}"
        );
    }

    #[tokio::test]
    async fn ports_list_propagates_server_denials_verbatim() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let mut out = Vec::new();
        let error = list(
            "alice/dev",
            crate::cli::OutputFormat::Json,
            &DeniedControlPlane,
            &ctx,
            &mut out,
        )
        .await
        .expect_err("the list never fabricates past a denial");
        let message = format!("{error:#}");
        assert!(message.contains("403"), "{message}");
        assert!(out.is_empty(), "a denied read writes nothing: {out:?}");
    }

    #[tokio::test]
    async fn listen_handshake_carries_bearer_and_extra_headers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path());
        let url = listen_url(ctx.url.as_ref().unwrap(), "agent-1", 9090).unwrap();
        let request = listen_request(&url, &ctx).await.expect("request");
        assert_eq!(request.headers()[AUTHORIZATION], "Bearer secret-token");
        assert_eq!(request.headers()["x-extra"], "yes");
        assert_eq!(
            request.uri().path(),
            "/api/v1/agents/agent-1/listen",
            "uri: {}",
            request.uri()
        );
        assert_eq!(request.uri().query(), Some("port=9090"));
    }

    #[tokio::test]
    async fn pump_relays_bytes_both_ways_and_text_closes_1003() {
        let (socket, incoming, mut outgoing) = test_socket_pair();
        let (mut client_end, server) = tokio::io::duplex(1024);
        let mut server = server;
        let pump = tokio::spawn(async move { pump(socket, &mut server).await });

        client_end.write_all(b"tcp>ws").await.expect("write tcp");
        let message = tokio::time::timeout(std::time::Duration::from_secs(10), outgoing.recv())
            .await
            .expect("binary timeout")
            .expect("binary message");
        let Message::Binary(bytes) = message else {
            panic!("expected binary, got {message:?}");
        };
        assert_eq!(bytes.as_ref(), b"tcp>ws");

        incoming
            .send(Ok(Message::Binary(b"ws>tcp".to_vec().into())))
            .expect("send binary");
        let mut received = [0_u8; 6];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client_end.read_exact(&mut received),
        )
        .await
        .expect("read timeout")
        .expect("read bytes");
        assert_eq!(&received, b"ws>tcp");

        incoming
            .send(Ok(Message::Text("nope".into())))
            .expect("send text");
        let message = tokio::time::timeout(std::time::Duration::from_secs(10), outgoing.recv())
            .await
            .expect("close timeout")
            .expect("close message");
        let Message::Close(Some(frame)) = message else {
            panic!("expected close, got {message:?}");
        };
        assert_eq!(
            frame.code,
            tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Iana(1003)
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), pump)
            .await
            .expect("pump ends")
            .expect("pump task")
            .expect("pump result");
    }

    #[tokio::test]
    async fn serve_stops_and_releases_bound_listeners() {
        // Bind a real ephemeral listener, run one accept loop, stop it, and
        // require the exact address to be bindable again: the cleanup the
        // signal path depends on.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let local = listener.local_addr().expect("addr");
        let (stop_tx, stop_rx) = watch::channel(false);
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = ForwardSpec {
            listen_host: "127.0.0.1".into(),
            listen_port: local.port(),
            remote_port: 8080,
        };
        let loop_task = tokio::spawn(accept_loop(
            listener,
            spec,
            local,
            Url::parse("https://unused.invalid").expect("url"),
            "agent".to_owned(),
            Arc::new(context(dir.path())),
            stop_rx,
        ));
        stop_tx.send(true).expect("stop");
        tokio::time::timeout(std::time::Duration::from_secs(10), loop_task)
            .await
            .expect("loop ends")
            .expect("loop task");
        let rebound = TcpListener::bind(local).await;
        assert!(
            rebound.is_ok(),
            "listener did not release {local}: {rebound:?}"
        );
    }

    // --- small socket double (mirrors the server route's test harness) ---

    #[derive(Debug)]
    struct TestSocketError;

    type TestResult = std::result::Result<Message, TestSocketError>;

    struct TestSocket {
        incoming: tokio::sync::mpsc::UnboundedReceiver<TestResult>,
        outgoing: Option<tokio::sync::mpsc::UnboundedSender<Message>>,
    }

    impl Stream for TestSocket {
        type Item = TestResult;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            self.get_mut().incoming.poll_recv(context)
        }
    }

    impl Sink<Message> for TestSocket {
        type Error = TestSocketError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
            let closed = self
                .outgoing
                .as_ref()
                .is_none_or(tokio::sync::mpsc::UnboundedSender::is_closed);
            std::task::Poll::Ready(if closed { Err(TestSocketError) } else { Ok(()) })
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            message: Message,
        ) -> std::result::Result<(), Self::Error> {
            self.get_mut()
                .outgoing
                .as_ref()
                .ok_or(TestSocketError)?
                .send(message)
                .map_err(|_| TestSocketError)
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
            self.get_mut().outgoing.take();
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn test_socket_pair() -> (
        TestSocket,
        tokio::sync::mpsc::UnboundedSender<TestResult>,
        tokio::sync::mpsc::UnboundedReceiver<Message>,
    ) {
        let (incoming_tx, incoming_rx) = tokio::sync::mpsc::unbounded_channel();
        let (outgoing_tx, outgoing_rx) = tokio::sync::mpsc::unbounded_channel();
        (
            TestSocket {
                incoming: incoming_rx,
                outgoing: Some(outgoing_tx),
            },
            incoming_tx,
            outgoing_rx,
        )
    }
}
