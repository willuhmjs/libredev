//! `libredev edge run`: the self-hosted workspace-proxy daemon.
//!
//! The daemon is the control plane's registration client plus the
//! [`libredev_relay`] edge runtime. Registration binds the region facts
//! (advertised host, WSS path, STUN port) and returns the heartbeat
//! budget; the loop below keeps the region inside it; shutdown drains the
//! relay listeners and deregisters so the region leaves the relay map
//! immediately instead of waiting out the TTL.
//!
//! The credential (`ldv_px_...`, minted by `workspace-proxy create`) comes
//! from stdin or the environment, never argv. Relay tokens are admitted
//! against the operator-supplied trust file — the same canonical kid/pub
//! set the standalone `librerelay` daemon consumes. Coordination stays on
//! the control plane: a standalone proxy serves relay forwarding only.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::client::{self, ClientError, ControlPlane};
use crate::{Context, Env};

/// Parsed `edge run` flags (decoupled from clap so dispatch stays thin).
pub(crate) struct EdgeRunFlags {
    pub listen_address: Option<String>,
    pub advertise_host: Option<String>,
    pub advertise_wss_path: Option<String>,
    pub stun_port: Option<u16>,
    pub stun_listen: Option<String>,
    pub ops_address: Option<String>,
    pub token_trust_file: Option<PathBuf>,
    pub token_stdin: bool,
    pub version: Option<String>,
}

const DEFAULT_LISTEN: &str = "127.0.0.1:3001";
const DEFAULT_OPS: &str = "127.0.0.1:9121";
/// Floor for the heartbeat cadence; the control plane's TTL is the budget,
/// a third of it is the cadence, and nothing shorter than this is polite.
const MIN_HEARTBEAT: Duration = Duration::from_secs(5);

/// Run the proxy daemon until ctrl-c/SIGTERM (exit 0) or a revoked
/// credential (exit with error).
pub(crate) async fn run(
    env: &Env,
    cp: &dyn ControlPlane,
    ctx: &Context,
    flags: EdgeRunFlags,
    err: &mut dyn Write,
) -> Result<i32> {
    let advertise_host = flags
        .advertise_host
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "the edge needs --advertise-host <HOST>: the bare hostname agents dial \
                 for this proxy (published in the relay map; no scheme, no port)"
            )
        })?;
    if advertise_host.contains("://") || advertise_host.contains(['/', ':']) {
        bail!("--advertise-host must be bare: no scheme, port, or path (got {advertise_host:?})");
    }
    let listen: SocketAddr = flags
        .listen_address
        .as_deref()
        .unwrap_or(DEFAULT_LISTEN)
        .parse()
        .with_context(|| format!("invalid --listen-address {:?}", flags.listen_address))?;
    let ops_listen: SocketAddr = flags
        .ops_address
        .as_deref()
        .unwrap_or(DEFAULT_OPS)
        .parse()
        .with_context(|| format!("invalid --ops-address {:?}", flags.ops_address))?;
    let stun_listen = flags
        .stun_listen
        .as_deref()
        .map(|addr| {
            addr.parse::<SocketAddr>()
                .with_context(|| format!("invalid --stun-listen {addr:?}"))
        })
        .transpose()?;
    let stun_port = flags.stun_port.unwrap_or(0);
    if stun_port > 0 && stun_listen.is_none() {
        bail!(
            "--stun-port {stun_port} is advertised but nothing would serve it: pass --stun-listen"
        );
    }

    let token = read_token(env, flags.token_stdin)?;
    let trust_path = flags.token_trust_file.as_ref().ok_or_else(|| {
        anyhow!(
            "the edge needs --token-trust-file <FILE>: without the relay token trust set \
             every agent admission would fail closed, so starting would advertise a region \
             that serves nothing"
        )
    })?;
    let trust_text = std::fs::read_to_string(trust_path)
        .with_context(|| format!("cannot read --token-trust-file {}", trust_path.display()))?;
    let trust = libredev_relay::edge::parse_token_trust(&trust_text)
        .with_context(|| format!("invalid relay trust file {}", trust_path.display()))?;

    let config = libredev_relay::edge::EdgeConfig {
        relay: libredev_relay::Relay::new(trust, libredev_relay::RelayConfig::default()),
        listen,
        ops_listen,
        stun_listen,
        ..libredev_relay::edge::EdgeConfig::default()
    };
    let runtime = libredev_relay::edge::Edge::new(config)
        .assemble()
        .await
        .context("edge listeners failed to bind")?;
    let relay_addr = runtime.relay_addr();
    let ops_addr = runtime.ops_addr();

    // The daemon authenticates with its own credential, never a session:
    // the same control-plane client drives the plane with the token
    // swapped in, so URL resolution, TLS, and error mapping are shared.
    let mut proxy_ctx = ctx.clone();
    proxy_ctx.token = Some(token);
    proxy_ctx.token_from_store = false;

    let mut body = json!({
        "endpoint_host": advertise_host,
        "version": flags
            .version
            .filter(|version| !version.trim().is_empty())
            .unwrap_or_else(|| format!("libredev-cli {}", env!("CARGO_PKG_VERSION"))),
    });
    if let Some(path) = flags
        .advertise_wss_path
        .filter(|path| !path.trim().is_empty())
    {
        body["wss_path"] = json!(path.trim());
    }
    if stun_port > 0 {
        body["stun_port"] = json!(stun_port);
    }
    let registered = match register(cp, &proxy_ctx, &body).await {
        Ok(response) => response,
        Err(error) => {
            // Listeners are bound: drain them before reporting the failure
            // so a bad token never leaves sockets half-open.
            drop(runtime);
            return Err(classify(error, "registration"));
        }
    };
    let ttl = registered
        .get("heartbeat_ttl_seconds")
        .and_then(Value::as_i64)
        .unwrap_or(120);
    let interval = Duration::from_secs(((ttl.max(15) as u64) / 3).max(MIN_HEARTBEAT.as_secs()));

    // Serve behind an explicit shutdown handle: dropping the sender drains
    // the relay exactly like the standalone daemon's signal path.
    let (shutdown, waiter) = tokio::sync::oneshot::channel::<()>();
    let serve = runtime.spawn_with_shutdown(async move {
        let _ = waiter.await;
    });
    writeln!(
        err,
        "workspace proxy registered: relay ws://{relay_addr} ops http://{ops_addr} \
         (heartbeat every {}s, TTL {ttl}s)",
        interval.as_secs()
    )?;

    let mut revoked = false;
    loop {
        tokio::select! {
            _ = libredev_relay::edge::shutdown_signal() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        match cp
            .send(
                &proxy_ctx,
                "POST",
                "/api/v1/workspaceproxies/me/heartbeat",
                None,
            )
            .await
        {
            Ok(response) => {
                if response.get("deregistered").and_then(Value::as_bool) == Some(true) {
                    writeln!(err, "control plane deregistered this proxy; draining")?;
                    break;
                }
            }
            Err(error) => {
                if matches!(error, ClientError::Api { status: 401, .. }) {
                    // Revocation is deletion: the credential is gone for
                    // good, so holding a registered region up is a lie.
                    writeln!(
                        err,
                        "error: the workspace proxy token was rejected (revoked or \
                         recreated); stopping: {error}"
                    )?;
                    revoked = true;
                    break;
                }
                // Transient control-plane trouble must not drop a live
                // region early: the TTL is the budget, keep trying.
                writeln!(err, "warning: workspace proxy heartbeat failed: {error}")?;
            }
        }
    }

    drop(shutdown);
    let serve_result = serve.await.context("edge serve task panicked")?;
    if let Err(error) = serve_result {
        writeln!(
            err,
            "warning: edge listeners stopped with an error: {error}"
        )?;
    }
    // Best-effort graceful exit: tell the control plane now so the region
    // leaves the relay map immediately, not when the TTL lapses.
    if let Err(error) = client::remote(
        cp,
        &proxy_ctx,
        "POST",
        "/api/v1/workspaceproxies/me/deregister",
        None,
    )
    .await
    {
        writeln!(
            err,
            "warning: deregistration did not land ({error}); the region drops when its TTL lapses"
        )?;
    }
    if revoked {
        bail!("workspace proxy stopped: credential revoked");
    }
    Ok(0)
}

/// Register (first call binds the facts; the daemon registers on every
/// start, which also revives a gracefully deregistered proxy).
async fn register(
    cp: &dyn ControlPlane,
    ctx: &Context,
    body: &Value,
) -> Result<Value, ClientError> {
    cp.send(
        ctx,
        "POST",
        "/api/v1/workspaceproxies/me/register",
        Some(body.clone()),
    )
    .await
}

/// Map a registration failure to an actionable message.
fn classify(error: ClientError, stage: &str) -> anyhow::Error {
    match error {
        ClientError::Api { status: 401, .. } => anyhow!(
            "workspace proxy registration failed: the token was rejected. It was minted by \
             `workspace-proxies create` for this deployment and is shown once; a deleted or \
             recreated proxy invalidates it (HTTP 401)"
        ),
        other => anyhow::Error::new(other).context(format!("workspace proxy {stage} failed")),
    }
}

/// The registration token: stdin with `--token-stdin`, then
/// `LIBREDEV_WORKSPACE_PROXY_TOKEN` / `..._TOKEN_FILE`. Never argv.
fn read_token(env: &Env, token_stdin: bool) -> Result<String> {
    let mut token = String::new();
    if token_stdin {
        use std::io::Read as _;
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("cannot read the workspace proxy token from stdin")?;
        line.trim_end_matches(['\r', '\n']).clone_into(&mut token);
    }
    if token.is_empty() {
        token = env
            .lookup("LIBREDEV_WORKSPACE_PROXY_TOKEN")
            .map(str::to_owned)
            .or_else(|| {
                env.lookup("LIBREDEV_WORKSPACE_PROXY_TOKEN_FILE")
                    .and_then(|path| std::fs::read_to_string(path).ok())
                    .map(|secret| secret.trim().to_owned())
            })
            .unwrap_or_default();
    }
    if token.is_empty() {
        bail!(
            "the workspace proxy token is read from stdin only: pipe it with --token-stdin \
             or set LIBREDEV_WORKSPACE_PROXY_TOKEN (a token on argv is visible to every \
             local process, so there is no --token flag)"
        );
    }
    if !token.starts_with("ldv_px_") {
        bail!(
            "the workspace proxy token is malformed: expected `ldv_px_<id12>_<secret43>` \
             exactly as printed by `libredev workspace-proxies create`"
        );
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_with(pairs: &[(&str, &str)]) -> Env {
        let mut env = Env::from_process();
        // Blank the real environment's token sources so the test is a
        // hermetic statement about the two accepted sources.
        env = env
            .with("LIBREDEV_WORKSPACE_PROXY_TOKEN", "")
            .with("LIBREDEV_WORKSPACE_PROXY_TOKEN_FILE", "");
        for (key, value) in pairs {
            env = env.with(*key, *value);
        }
        env
    }

    #[test]
    fn token_never_comes_from_argv_layers() {
        let env = env_with(&[("LIBREDEV_WORKSPACE_PROXY_TOKEN", "ldv_px_aaaaaaaaaaaa_x")]);
        assert_eq!(
            read_token(&env, false).expect("token"),
            "ldv_px_aaaaaaaaaaaa_x"
        );
        let empty = env_with(&[]);
        assert!(
            read_token(&empty, false)
                .expect_err("no token")
                .to_string()
                .contains("stdin")
        );
    }

    #[test]
    fn foreign_credentials_are_rejected_locally() {
        let env = env_with(&[("LIBREDEV_WORKSPACE_PROXY_TOKEN", "ldv_pat_aaaaaaaaaaaa_x")]);
        assert!(read_token(&env, false).is_err());
    }
}
