//! Workspace SSH target resolution and OpenSSH transport.
//!
//! The `--stdio` form is the OpenSSH `ProxyCommand`: it tunnels raw bytes over
//! the control-plane authorized WebSocket. The interactive form wraps the
//! system OpenSSH client and always delegates its transport back to `--stdio`,
//! so there is only one tunnel implementation. The workspace's SSH server
//! accepts the handshake inside that authorized tunnel without client keys.
//!
//! Target resolution keeps every latest-build agent (dev container children
//! included) through the shared `agentresolve` module: roots keep
//! the unqualified default, and a child is reached by naming it in the
//! target. The server still authorizes the dial — the CLI only chooses which
//! id to hand the authorized WebSocket.

use std::ffi::OsString;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::{WebSocketStream, connect_async_tls_with_config};
use url::Url;

use crate::agentresolve::{collect_agents, select_agent};
use crate::cli::SshArgs;
use crate::client::{ControlPlane, remote};
use crate::{Context, EXIT_OK, EXIT_TUNNEL, resolve_workspace_id, workspace_owner_name};
use libredev_ssh::{SSH_PORT, SSH_USER};

/// Run either the stdio tunnel or the system OpenSSH wrapper.
///
/// # Errors
///
/// Returns target-resolution, WebSocket, and process-launch errors.
pub async fn run(args: &SshArgs, cp: &dyn ControlPlane, ctx: &Context) -> Result<i32> {
    let original = args
        .workspace
        .as_deref()
        .ok_or_else(|| anyhow!("ssh requires a workspace or SSH host target"))?;
    if args.stdio && !args.command.is_empty() {
        bail!("ssh --stdio does not accept a remote command");
    }

    let target = resolve_target(cp, ctx, original, args).await?;

    if args.stdio {
        let url = websocket_url(ctx.require_url()?, &target.agent_id)?;
        let request = websocket_request(&url, ctx).await?;
        // A resolved `--client-tls-ca-file` pins the same rustls config the
        // HTTP transport uses; without one the connector stays `None` and
        // tokio-tungstenite's compiled-in roots apply.
        let (socket, _) = connect_async_tls_with_config(
            request,
            None,
            false,
            crate::client::ws_connector(ctx),
        )
        .await
        .context("failed to connect to the workspace SSH WebSocket")?;
        Box::pin(pump_websocket(
            socket,
            tokio::io::stdin(),
            tokio::io::stdout(),
        ))
        .await?;
        return Ok(EXIT_OK);
    }

    let invocation = openssh_invocation(args, ctx, &target, original)?;
    let status = tokio::process::Command::new(&invocation.program)
        .args(&invocation.args)
        // The ProxyCommand inherits the session through its environment and
        // global config, never through an argv visible to other local users.
        .env("LIBREDEV_SESSION_TOKEN", ctx.require_token()?)
        .status()
        .await
        .context("failed to execute the system OpenSSH client")?;
    Ok(status.code().unwrap_or(EXIT_TUNNEL))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTarget {
    workspace: String,
    agent: Option<String>,
}

#[derive(Debug)]
struct ResolvedTarget {
    agent_id: String,
    agent_name: String,
    workspace_name: String,
    owner_name: String,
    root_count: usize,
    /// True when the selected agent is a dev container child. Children must
    /// always get the agent-qualified host: the bare workspace host would
    /// re-resolve to the root on the ProxyCommand side.
    child: bool,
}

impl ResolvedTarget {
    fn host(&self, prefix: &str) -> Result<String> {
        // The bare `libredev-<workspace>` host is honest only when it maps
        // back to the selected agent on the stdio side: exactly one root and
        // that root selected. A child (or a multi-root workspace) needs the
        // agent-qualified form.
        let host = if self.root_count == 1 && !self.child {
            format!("{prefix}{}", self.workspace_name)
        } else {
            format!(
                "{prefix}{}.{}.{}",
                self.agent_name, self.workspace_name, self.owner_name
            )
        };
        if !is_safe_host(&host) {
            bail!(
                "SSH host {host:?} is unsafe: workspace, owner, agent, and prefix must contain only ASCII letters, digits, '-', '_', and '.'"
            );
        }
        Ok(host)
    }
}

fn parse_target(raw: &str, prefix: Option<&str>, suffix: Option<&str>) -> Result<ParsedTarget> {
    if raw.is_empty() {
        bail!("SSH target cannot be empty");
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        bail!("SSH target {raw:?} contains whitespace or control characters");
    }

    let mut value = raw;
    let suffix = suffix.unwrap_or("libredev.internal");
    if !suffix.is_empty() {
        let dotted_suffix = format!(".{suffix}");
        if let Some(stripped) = value.strip_suffix(&dotted_suffix) {
            value = stripped;
        }
    }
    let prefix = prefix.unwrap_or("libredev-");
    if !prefix.is_empty()
        && let Some(stripped) = value.strip_prefix(prefix)
    {
        value = stripped;
    }
    if value.is_empty() {
        bail!("SSH target {raw:?} is empty after removing its host prefix/suffix");
    }

    let mut slash_parts = value.split('/');
    let first = slash_parts.next().unwrap_or_default();
    let second = slash_parts.next();
    if slash_parts.next().is_some() {
        bail!("invalid SSH target {raw:?}: expected owner/workspace[.agent]");
    }

    if let Some(remainder) = second {
        if first.is_empty() || remainder.is_empty() {
            bail!("invalid SSH target {raw:?}: expected owner/workspace[.agent]");
        }
        let (workspace, agent) = split_workspace_agent(remainder, raw)?;
        return Ok(ParsedTarget {
            workspace: format!("{first}/{workspace}"),
            agent,
        });
    }

    let parts: Vec<&str> = value.split('.').collect();
    match parts.as_slice() {
        [workspace] if !workspace.is_empty() => Ok(ParsedTarget {
            workspace: (*workspace).to_owned(),
            agent: None,
        }),
        [workspace, agent] if !workspace.is_empty() && !agent.is_empty() => Ok(ParsedTarget {
            workspace: (*workspace).to_owned(),
            agent: Some((*agent).to_owned()),
        }),
        [agent, workspace, owner]
            if !agent.is_empty() && !workspace.is_empty() && !owner.is_empty() =>
        {
            Ok(ParsedTarget {
                workspace: format!("{owner}/{workspace}"),
                agent: Some((*agent).to_owned()),
            })
        }
        _ => bail!(
            "invalid SSH target {raw:?}: expected workspace, workspace.agent, owner/workspace[.agent], or agent.workspace.owner"
        ),
    }
}

fn split_workspace_agent<'a>(value: &'a str, raw: &str) -> Result<(&'a str, Option<String>)> {
    if let Some((workspace, agent)) = value.rsplit_once('.') {
        if workspace.is_empty() || agent.is_empty() {
            bail!("invalid SSH target {raw:?}: empty workspace or agent name");
        }
        Ok((workspace, Some(agent.to_owned())))
    } else {
        Ok((value, None))
    }
}

async fn resolve_target(
    cp: &dyn ControlPlane,
    ctx: &Context,
    original: &str,
    args: &SshArgs,
) -> Result<ResolvedTarget> {
    let parsed = parse_target(
        original,
        args.ssh_host_prefix.as_deref(),
        args.hostname_suffix.as_deref(),
    )?;
    let workspace_id = resolve_workspace_id(cp, ctx, &parsed.workspace).await?;
    let workspace = remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}"),
        None,
    )
    .await?;
    let owner_name = workspace_owner_name(&workspace)
        .ok_or_else(|| anyhow!("workspace lookup returned no owner name"))?;
    let workspace_name = workspace
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| anyhow!("workspace lookup returned no name"))?;
    let build_id = workspace
        .get("latest_build")
        .and_then(|build| build.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("workspace {workspace_name} has no latest build for SSH"))?;
    let resources = remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/builds/{build_id}/resources"),
        None,
    )
    .await?;
    let rows = resources
        .as_array()
        .or_else(|| resources.get("resources").and_then(Value::as_array))
        .or_else(|| resources.get("items").and_then(Value::as_array))
        .ok_or_else(|| anyhow!("malformed build resources response: expected an array"))?;
    // Every latest-build agent is retained (dev container children are
    // ordinary SSH targets the server authorizes); parent_id only drives the
    // root default and the explanations inside the shared resolver.
    let agents = collect_agents(rows);
    let reference = format!("{owner_name}/{workspace_name}");
    let agent = select_agent(
        &agents,
        parsed.agent.as_deref(),
        &reference,
        "specify agent.workspace.owner or owner/workspace.agent",
    )?;
    let root_count = agents.iter().filter(|agent| agent.is_root()).count();

    Ok(ResolvedTarget {
        agent_id: agent.id.clone(),
        agent_name: agent.name.clone(),
        workspace_name: workspace_name.to_owned(),
        owner_name: owner_name.to_owned(),
        root_count,
        child: agent.is_child(),
    })
}

fn is_safe_host(host: &str) -> bool {
    !host.is_empty()
        && host != "."
        && host != ".."
        && host.len() <= 255
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn websocket_url(base: &Url, agent_id: &str) -> Result<Url> {
    let scheme = match base.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => bail!("cannot construct an SSH WebSocket URL from scheme {other:?}"),
    };
    let mut url = base.clone();
    url.set_scheme(scheme)
        .map_err(|()| anyhow!("failed to change deployment URL scheme to {scheme}"))?;
    url.set_query(None);
    url.set_fragment(None);
    // The base path is a deployment prefix (`https://host/deploy`), so the
    // API path is appended behind it exactly like `client::api_url` does;
    // clearing it would bypass the prefix a path-prefix proxy strips.
    url.path_segments_mut()
        .map_err(|()| anyhow!("deployment URL cannot contain API path segments"))?
        .push("api")
        .push("v1")
        .push("agents")
        .push(agent_id)
        .push("ssh");
    Ok(url)
}

async fn websocket_request(url: &Url, ctx: &Context) -> Result<Request> {
    let mut request = url
        .as_str()
        .into_client_request()
        .context("failed to construct the workspace SSH WebSocket handshake")?;
    let authorization = HeaderValue::from_str(&format!("Bearer {}", ctx.require_token()?))
        .context("session token is not valid for an Authorization header")?;
    request.headers_mut().insert(AUTHORIZATION, authorization);
    for (name, value) in crate::client::effective_headers(ctx)
        .await
        .map_err(|e| anyhow!("{e}"))?
    {
        let name = HeaderName::from_bytes(name.as_bytes())
            .with_context(|| format!("invalid SSH WebSocket header name {name:?}"))?;
        let value = HeaderValue::from_str(&value)
            .with_context(|| format!("invalid value for SSH WebSocket header {name}"))?;
        request.headers_mut().append(name, value);
    }
    Ok(request)
}

async fn pump_websocket<S, R, W>(
    socket: WebSocketStream<S>,
    mut input: R,
    mut output: W,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut sink, mut stream) = socket.split();
    let mut buffer = [0_u8; 16 * 1024];
    let mut input_open = true;
    let mut close_sent = false;
    loop {
        tokio::select! {
            read = input.read(&mut buffer), if input_open => {
                let count = read.context("failed to read SSH stdin")?;
                if count == 0 {
                    input_open = false;
                    sink.send(Message::Close(None)).await.context("failed to send SSH WebSocket close")?;
                    close_sent = true;
                } else {
                    sink.send(Message::Binary(buffer[..count].to_vec().into()))
                        .await
                        .context("failed to send SSH stdin over WebSocket")?;
                }
            }
            message = stream.next() => {
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        output.write_all(&bytes).await.context("failed to write SSH stdout")?;
                        output.flush().await.context("failed to flush SSH stdout")?;
                    }
                    Some(Ok(Message::Ping(_))) => {
                        // Tungstenite queues pong frames automatically while reading.
                        sink.flush().await.context("failed to flush SSH WebSocket pong")?;
                    }
                    Some(Ok(Message::Pong(_) | Message::Frame(_))) => {}
                    Some(Ok(Message::Close(_))) => {
                        // This flushes Tungstenite's automatic close response.
                        sink.flush().await.context("failed to flush SSH WebSocket close")?;
                        break;
                    }
                    Some(Ok(Message::Text(_))) => {
                        bail!("workspace SSH WebSocket sent text instead of raw binary data");
                    }
                    Some(Err(error)) => {
                        return Err(error).context("workspace SSH WebSocket failed");
                    }
                    None if close_sent => break,
                    None => bail!("workspace SSH WebSocket closed without a close frame"),
                }
            }
        }
    }
    output.flush().await.context("failed to flush SSH stdout")?;
    Ok(())
}

struct OpenSshInvocation {
    program: OsString,
    args: Vec<OsString>,
}

fn openssh_invocation(
    args: &SshArgs,
    ctx: &Context,
    target: &ResolvedTarget,
    original: &str,
) -> Result<OpenSshInvocation> {
    let binary = std::env::current_exe().context("failed to locate the libredev executable")?;
    let host = target.host(args.ssh_host_prefix.as_deref().unwrap_or("libredev-"))?;
    let proxy = proxy_command(&binary, args, ctx, original)?;
    let mut rendered = vec![
        OsString::from("-o"),
        OsString::from("StrictHostKeyChecking=no"),
        OsString::from("-o"),
        OsString::from("UserKnownHostsFile=/dev/null"),
        OsString::from("-p"),
        OsString::from(SSH_PORT.to_string()),
        OsString::from("-l"),
        OsString::from(SSH_USER),
        OsString::from("-o"),
        OsString::from(format!("ProxyCommand={proxy}")),
    ];
    if args.tty {
        rendered.push(OsString::from("-t"));
    }
    if args.forward_agent {
        rendered.push(OsString::from("-A"));
    }
    for forward in &args.remote_forward {
        reject_config_controls(forward, "remote forward")?;
        rendered.push(OsString::from("-R"));
        rendered.push(OsString::from(forward));
    }
    for environment in &args.env {
        reject_config_controls(environment, "remote environment")?;
        rendered.push(OsString::from("-o"));
        rendered.push(OsString::from(format!("SetEnv={environment}")));
    }
    rendered.push(OsString::from("--"));
    rendered.push(OsString::from(host));
    // Match OpenSSH itself: concatenate the remote command arguments and let
    // the remote shell interpret the result. Local callers quote arguments
    // when they want spaces or metacharacters preserved as data.
    rendered.extend(args.command.iter().map(OsString::from));
    Ok(OpenSshInvocation {
        program: OsString::from("ssh"),
        args: rendered,
    })
}

fn proxy_command(binary: &Path, args: &SshArgs, ctx: &Context, original: &str) -> Result<String> {
    let mut values = vec![
        binary.as_os_str().to_owned(),
        OsString::from("--url"),
        OsString::from(ctx.require_url()?.as_str()),
        OsString::from("--global-config"),
        ctx.global_config_dir.as_os_str().to_owned(),
    ];
    if ctx.proxy_headers.is_empty() {
        for (name, value) in &ctx.headers {
            values.push(OsString::from("--header"));
            values.push(OsString::from(format!("{name}={value}")));
        }
    } else {
        for header in &ctx.proxy_headers {
            values.push(OsString::from("--header"));
            values.push(OsString::from(header));
        }
    }
    if let Some(command) = &ctx.header_command {
        values.push(OsString::from("--header-command"));
        values.push(OsString::from(command));
    }
    values.push(OsString::from("ssh"));
    values.push(OsString::from("--stdio"));
    if let Some(prefix) = &args.ssh_host_prefix {
        values.push(OsString::from("--ssh-host-prefix"));
        values.push(OsString::from(prefix));
    }
    if let Some(suffix) = &args.hostname_suffix {
        values.push(OsString::from("--hostname-suffix"));
        values.push(OsString::from(suffix));
    }
    values.push(OsString::from(format!("--wait={}", args.wait.as_str())));
    if args.disable_autostart {
        values.push(OsString::from("--disable-autostart=true"));
    }
    values.push(OsString::from("--"));
    values.push(OsString::from(original));

    values
        .iter()
        .map(|value| {
            let value = value
                .to_str()
                .ok_or_else(|| anyhow!("SSH ProxyCommand arguments must be valid UTF-8"))?;
            reject_config_controls(value, "ProxyCommand")?;
            // OpenSSH expands percent tokens after parsing ProxyCommand.
            // Doubling them preserves literal percent signs in every argument.
            Ok(shell_quote(&value.replace('%', "%%")))
        })
        .collect::<Result<Vec<_>>>()
        .map(|values| values.join(" "))
}

fn reject_config_controls(value: &str, description: &str) -> Result<()> {
    if value.chars().any(|ch| matches!(ch, '\0' | '\r' | '\n')) {
        bail!("{description} contains a NUL or newline character");
    }
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use serde_json::json;
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;
    use crate::cli::{Cli, Command};
    use crate::client::ClientError;
    use crate::configssh::WaitPolicy;
    use crate::session::SessionStore;

    fn args(workspace: &str) -> SshArgs {
        SshArgs {
            workspace: Some(workspace.to_owned()),
            command: Vec::new(),
            stdio: false,
            ssh_host_prefix: None,
            hostname_suffix: None,
            wait: WaitPolicy::Auto,
            disable_autostart: false,
            tty: false,
            forward_agent: false,
            remote_forward: Vec::new(),
            env: Vec::new(),
        }
    }

    fn context(dir: &Path) -> Context {
        Context {
            url: Some(Url::parse("https://dev.example.com").unwrap()),
            token: Some("secret-token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: None,
            headers: vec![("x-test".to_owned(), "a b".to_owned())],
            proxy_headers: vec!["x-test=a b".to_owned()],
            header_command: None,
            global_config_dir: dir.to_owned(),
            store: SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        }
    }

    const USER_ID: &str = "user-1";

    fn current_user() -> Value {
        json!({"id": USER_ID, "username": "alice"})
    }

    fn workspace_row() -> Value {
        json!({
            "id": "workspace-1",
            "name": "dev",
            "owner_name": "alice",
            "owner": {"id": USER_ID, "username": "alice"}
        })
    }

    #[derive(Default)]
    struct FakeControlPlane {
        requests: std::sync::Mutex<Vec<String>>,
    }

    impl FakeControlPlane {
        fn paths(&self) -> Vec<String> {
            self.requests.lock().expect("lock").clone()
        }

        fn clear(&self) {
            self.requests.lock().expect("lock").clear();
        }
    }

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
            self.requests
                .lock()
                .expect("lock")
                .push(path.to_owned());
            match path {
                // The shared resolver always sends a bounded `?owner=...&name=...`
                // query; the fake answers any filtered listing identically.
                p if p.starts_with("/api/v1/workspaces?") => {
                    Ok(json!({"items": [workspace_row()]}))
                }
                "/api/v1/users/me" => Ok(current_user()),
                "/api/v1/workspaces/workspace-1" => Ok(json!({
                    "id": "workspace-1",
                    "name": "dev",
                    "owner": {"id": USER_ID, "username": "alice", "name": ""},
                    "latest_build": {"id": "build-1"}
                })),
                "/api/v1/builds/build-1/resources" => Ok(json!([{
                    "agents": [
                        {"id": "agent-main", "name": "main", "parent_id": null},
                        {"id": "agent-worker", "name": "worker", "parent_id": null},
                        {"id": "agent-child", "name": "child", "parent_id": "agent-main"}
                    ]
                }])),
                _ => Err(ClientError::Unsupported(format!(
                    "unexpected control-plane request: {path}"
                ))),
            }
        }
    }

    /// One root plus one dev container child: the shape where the root
    /// default must survive and the child must still be nameable.
    struct SingleRootWithChildControlPlane;

    #[async_trait::async_trait]
    impl ControlPlane for SingleRootWithChildControlPlane {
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
                p if p.starts_with("/api/v1/workspaces?") => {
                    Ok(json!({"items": [workspace_row()]}))
                }
                "/api/v1/users/me" => Ok(current_user()),
                "/api/v1/workspaces/workspace-1" => Ok(json!({
                    "id": "workspace-1",
                    "name": "dev",
                    "owner": {"id": USER_ID, "username": "alice", "name": ""},
                    "latest_build": {"id": "build-1"}
                })),
                "/api/v1/builds/build-1/resources" => Ok(json!([{
                    "agents": [
                        {"id": "agent-main", "name": "main", "parent_id": null},
                        {"id": "agent-child", "name": "db", "parent_id": "agent-main"}
                    ]
                }])),
                _ => Err(ClientError::Unsupported(format!(
                    "unexpected control-plane request: {path}"
                ))),
            }
        }
    }

    /// The server refusing the read (scope/connect denial) must surface
    /// verbatim — resolution never papers over a server decision.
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
    async fn bare_name_fetches_one_consistent_identity_while_explicit_owner_fetches_none() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cp = FakeControlPlane::default();
        let detail = "/api/v1/workspaces/workspace-1".to_owned();
        let resources = "/api/v1/builds/build-1/resources".to_owned();

        resolve_target(
            &cp,
            &ctx,
            "libredev-main.dev.alice",
            &args("unused"),
        )
        .await
        .expect("explicit-owner target resolves");
        assert_eq!(
            cp.paths(),
            vec![
                "/api/v1/workspaces?owner=alice&name=dev&limit=2".to_owned(),
                detail.clone(),
                resources.clone(),
            ],
            "explicit owner keeps three requests and never reads identity"
        );

        cp.clear();
        resolve_target(&cp, &ctx, "libredev-dev.main", &args("unused"))
            .await
            .expect("bare-name target resolves against the current user");
        assert_eq!(
            cp.paths(),
            vec![
                "/api/v1/workspaces?owner=me&name=dev&limit=2".to_owned(),
                "/api/v1/users/me".to_owned(),
                detail,
                resources,
            ],
            "bare name adds exactly one identity request"
        );
        let me = current_user();
        let row = workspace_row();
        let owner = &row["owner"];
        assert_eq!(owner["id"], me["id"]);
        assert_eq!(owner["username"], me["username"]);
    }

    #[tokio::test]
    async fn resolves_agents_from_latest_build_resources() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cp = FakeControlPlane::default();
        let selected = resolve_target(&cp, &ctx, "libredev-main.dev.alice", &args("unused"))
            .await
            .unwrap();
        assert_eq!(selected.agent_id, "agent-main");
        assert_eq!(selected.root_count, 2);
        assert!(!selected.child);

        let ambiguous = resolve_target(&cp, &ctx, "libredev-dev", &args("unused"))
            .await
            .unwrap_err();
        assert!(ambiguous.to_string().contains("multiple root agents"));
        let unknown = resolve_target(&cp, &ctx, "libredev-missing.dev.alice", &args("unused"))
            .await
            .unwrap_err();
        assert!(unknown.to_string().contains("unknown agent"));
        assert!(
            unknown.to_string().contains("child (under main)"),
            "the suggestion list must name the child as selectable: {unknown}"
        );
    }

    #[tokio::test]
    async fn explicit_child_agent_resolves_by_name_and_qualifies_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cp = FakeControlPlane::default();
        let selected = resolve_target(&cp, &ctx, "libredev-child.dev.alice", &args("unused"))
            .await
            .expect("the child is an ordinary named SSH target");
        assert_eq!(selected.agent_id, "agent-child");
        assert!(selected.child);
        assert_eq!(selected.root_count, 2);
        // Children always ride the agent-qualified host; the bare workspace
        // host would re-resolve to the root inside the ProxyCommand.
        assert_eq!(
            selected.host("libredev-").unwrap(),
            "libredev-child.dev.alice"
        );
    }

    #[tokio::test]
    async fn single_root_keeps_the_default_and_children_stay_nameable() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cp = SingleRootWithChildControlPlane;
        // Bare workspace target: unchanged root-only default.
        let default = resolve_target(&cp, &ctx, "libredev-dev", &args("unused"))
            .await
            .expect("the single root keeps the default");
        assert_eq!(default.agent_id, "agent-main");
        assert!(!default.child);
        assert_eq!(default.host("libredev-").unwrap(), "libredev-dev");
        // Explicit child: selected by name, agent-qualified host.
        let child = resolve_target(&cp, &ctx, "libredev-db.dev.alice", &args("unused"))
            .await
            .expect("an explicit child name resolves");
        assert_eq!(child.agent_id, "agent-child");
        assert!(child.child);
        assert_eq!(child.host("libredev-").unwrap(), "libredev-db.dev.alice");
        // Child selected by id through owner/workspace.<id>.
        let by_id = resolve_target(&cp, &ctx, "alice/dev.agent-child", &args("unused"))
            .await
            .expect("an explicit child id resolves");
        assert_eq!(by_id.agent_id, "agent-child");
    }

    #[tokio::test]
    async fn server_denials_surface_verbatim_from_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cp = DeniedControlPlane;
        let error = resolve_target(&cp, &ctx, "libredev-dev", &args("unused"))
            .await
            .expect_err("a server denial is never downgraded to a local default");
        let message = format!("{error:#}");
        assert!(message.contains("403"), "{message}");
        assert!(message.contains("not authorized"), "{message}");
    }

    #[test]
    fn stdio_separator_preserves_hyphen_leading_targets() {
        let cli = Cli::try_parse_from(["libredev", "ssh", "--stdio", "--", "-dev"]).unwrap();
        let Command::Ssh(parsed) = cli.command else {
            panic!("expected ssh command");
        };
        assert_eq!(parsed.workspace.as_deref(), Some("-dev"));
        assert!(parsed.stdio);
    }

    #[test]
    fn parses_workspace_agent_and_config_host_forms() {
        assert_eq!(
            parse_target("dev", None, None).unwrap(),
            ParsedTarget {
                workspace: "dev".to_owned(),
                agent: None,
            }
        );
        assert_eq!(
            parse_target("alice/dev.main", None, None).unwrap(),
            ParsedTarget {
                workspace: "alice/dev".to_owned(),
                agent: Some("main".to_owned()),
            }
        );
        assert_eq!(
            parse_target("libredev-main.dev.alice", None, None).unwrap(),
            ParsedTarget {
                workspace: "alice/dev".to_owned(),
                agent: Some("main".to_owned()),
            }
        );
        assert_eq!(
            parse_target("ld-worker.dev.alice", Some("ld-"), Some("")).unwrap(),
            ParsedTarget {
                workspace: "alice/dev".to_owned(),
                agent: Some("worker".to_owned()),
            }
        );
        assert_eq!(
            parse_target(
                "main.dev.alice.example.internal",
                Some(""),
                Some("example.internal"),
            )
            .unwrap(),
            ParsedTarget {
                workspace: "alice/dev".to_owned(),
                agent: Some("main".to_owned()),
            }
        );
        assert!(parse_target("libredev-", None, None).is_err());
        assert!(parse_target("too.many.host.parts", None, None).is_err());
    }

    #[tokio::test]
    async fn ssh_ambiguity_error_keeps_the_ssh_disambiguation_hint() {
        // Selection moved to the shared resolver, but the SSH command must
        // still answer with ITS syntax (host forms, not a flag it lacks).
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cp = FakeControlPlane::default();
        let error = resolve_target(&cp, &ctx, "libredev-dev", &args("unused"))
            .await
            .expect_err("two roots must never guess");
        assert!(
            error
                .to_string()
                .contains("specify agent.workspace.owner or owner/workspace.agent"),
            "{error}"
        );
    }

    #[test]
    fn websocket_urls_use_secure_schemes_and_exact_api_paths() {
        // The base path is a deployment prefix and must survive.
        assert_eq!(
            websocket_url(
                &Url::parse("http://localhost:3000/base?q=x").unwrap(),
                "a/b"
            )
            .unwrap()
            .as_str(),
            "ws://localhost:3000/base/api/v1/agents/a%2Fb/ssh"
        );
        assert_eq!(
            websocket_url(&Url::parse("https://dev.example.com").unwrap(), "agent-1")
                .unwrap()
                .as_str(),
            "wss://dev.example.com/api/v1/agents/agent-1/ssh"
        );
    }

    #[tokio::test]
    async fn websocket_handshake_has_bearer_and_extra_headers() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let url = websocket_url(ctx.url.as_ref().unwrap(), "agent-1").unwrap();
        let request = websocket_request(&url, &ctx).await.unwrap();
        assert_eq!(request.headers()[AUTHORIZATION], "Bearer secret-token");
        assert_eq!(request.headers()["x-test"], "a b");
    }

    #[tokio::test]
    async fn websocket_handshake_appends_header_command_output() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        ctx.header_command = Some("printf 'x-dyn: from-command\\nx-test: override\\n'".to_owned());
        let url = websocket_url(ctx.url.as_ref().unwrap(), "agent-1").unwrap();
        let request = websocket_request(&url, &ctx).await.unwrap();
        assert_eq!(request.headers()["x-dyn"], "from-command");
        // Explicit --header values win over the command's output.
        assert_eq!(request.headers()["x-test"], "a b");
    }

    #[test]
    fn proxy_command_forwards_header_command() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = context(dir.path());
        ctx.header_command = Some("printf 'x-dynamic: from-command'".to_owned());
        let rendered = proxy_command(
            Path::new("/usr/local/bin/libredev"),
            &args("dev"),
            &ctx,
            "dev",
        )
        .unwrap();
        assert!(rendered.contains("--header-command"), "{rendered}");
        assert!(rendered.contains("x-dynamic"), "{rendered}");
    }

    #[test]
    fn openssh_arguments_quote_proxy_and_preserve_remote_command() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let mut arguments = args("alice/dev");
        arguments.command = vec![
            "printf".to_owned(),
            "%s".to_owned(),
            "a b;$(touch /tmp/not-run)".to_owned(),
        ];
        let target = ResolvedTarget {
            agent_id: "agent-1".to_owned(),
            agent_name: "main".to_owned(),
            workspace_name: "dev".to_owned(),
            owner_name: "alice".to_owned(),
            root_count: 1,
            child: false,
        };
        let invocation = openssh_invocation(&arguments, &ctx, &target, "alice/dev").unwrap();
        let rendered: Vec<String> = invocation
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(!rendered.iter().any(|arg| arg == "-i"));
        assert!(
            !rendered
                .iter()
                .any(|arg| arg.starts_with("IdentitiesOnly") || arg.starts_with("IdentityFile"))
        );
        assert!(rendered.contains(&SSH_PORT.to_string()));
        assert!(rendered.contains(&SSH_USER.to_owned()));
        let proxy = rendered
            .iter()
            .find_map(|arg| arg.strip_prefix("ProxyCommand="))
            .unwrap();
        assert!(proxy.contains("'--' 'alice/dev'"));
        assert!(proxy.contains("'ssh' '--stdio'"));
        assert!(!proxy.contains(" --stdio alice/dev"));
        assert!(!proxy.contains("secret-token"));
        assert!(!proxy.contains("'--token'"));
        assert_eq!(
            &rendered[rendered.len() - 3..],
            &["printf", "%s", "a b;$(touch /tmp/not-run)",]
        );
        assert_eq!(shell_quote("a'b"), "'a'\"'\"'b'");
    }

    #[tokio::test]
    async fn stdio_pump_relays_binary_and_close_frames() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let server_task = tokio::spawn(async move {
            let message = server.next().await.unwrap().unwrap();
            assert_eq!(message.into_data().as_ref(), b"ping".as_slice());
            server
                .send(Message::Binary(b"pong".to_vec().into()))
                .await
                .unwrap();
            let message = server.next().await.unwrap().unwrap();
            assert!(matches!(message, Message::Close(_)));
            server.flush().await.unwrap();
        });

        let mut output = Vec::new();
        Box::pin(pump_websocket(client, &b"ping"[..], &mut output))
            .await
            .unwrap();
        server_task.await.unwrap();
        assert_eq!(output, b"pong");
    }

    #[test]
    fn resolved_host_uses_agent_only_for_multiple_roots_or_children() {
        let mut target = ResolvedTarget {
            agent_id: "agent".to_owned(),
            agent_name: "main".to_owned(),
            workspace_name: "dev".to_owned(),
            owner_name: "alice".to_owned(),
            root_count: 1,
            child: false,
        };
        assert_eq!(target.host("libredev-").unwrap(), "libredev-dev");
        target.root_count = 2;
        assert_eq!(target.host("libredev-").unwrap(), "libredev-main.dev.alice");
        // A single root plus a selected child: the bare host would dial the
        // root, so children always ride the qualified form.
        target.root_count = 1;
        target.child = true;
        target.agent_name = "db".to_owned();
        assert_eq!(target.host("libredev-").unwrap(), "libredev-db.dev.alice");
    }
}
