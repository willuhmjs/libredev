//! `libredev_agent`: the in-workspace agent runtime (spec 07).
//!
//! Startup contract: read `LIBREDEV_AGENT_URL` plus either a fixed
//! `LIBREDEV_AGENT_TOKEN` or a cloud `LIBREDEV_AGENT_AUTH` provider. Identity
//! mode exchanges a fresh proof before constructing the authenticated API,
//! then uses `POST /hello` and `GET /manifest`. Nothing else about the workspace
//! is baked in. A supervisor loop owns the connection epoch
//! (golden-ratio backoff, 100ms..10s, 1s jitter, 10s stability reset) and
//! spawns the subsystem tasks, classified `stop` vs `remain` exactly as the
//! shutdown ordering requires.

// Pedantic lints relaxed per the workspace shared conventions (spec 30
// section 3); lock-poisoning panics and doc ergonomics are not load-bearing
// for the agent runtime.
#![allow(
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::collapsible_if,
    clippy::map_unwrap_or
)]

pub mod agent_local_bridge;
pub mod api;
pub mod apphealth;
pub mod appstatus;
pub mod backoff;
pub mod config;
pub mod connreport;
pub mod credentials;
pub mod debuglogs;
pub mod devcontainer;
// CLI dotfiles lifecycle reporter (reports/dotfiles-lifecycle-ingestion.md):
// projects the workspace's `.libredev-dotfiles.json` through
// `POST /agent/dotfiles-state`; advisory, `stop` class.
pub mod dotfiles;
pub mod firewall;
pub mod heartbeat;
pub mod identity;
pub mod lifecycle;
pub mod listenports;
pub mod localapi;
pub mod logs;
pub mod mesh;
pub mod mesh_attach;
pub mod metadata;
pub mod ptyhost;
pub mod scripts;
pub mod shutdown;
pub mod stats;

#[cfg(test)]
mod firewall_runtime_tests;

pub use api::{AgentApi, ApiError, ExternalAuthResponse, GitSshKeyResponse, HttpAgentApi};
pub use config::AgentConfig;
pub use credentials::{
    CredentialError, GitSshIdentity, TemporaryIdentity, retrieve_external_auth,
    retrieve_git_ssh_identity, retrieve_git_ssh_key,
};
pub use identity::{IdentityConfig, InstanceIdentityProvider};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use libredev_agent_api::{
    AgentLifecycle, HeartbeatControl, HelloRequest, LogLimits, Manifest, ScriptSpec, ScriptStage,
    ScriptStatus, ScriptTiming, SecretsAckRequest, StartupRequest,
};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, Instant};

use crate::logs::LogSender;
use crate::scripts::{
    ScriptRunner, mark_startup_completed, order_start_scripts, prerequisite_unmet,
    startup_marker_present,
};

/// Exit code: clean stop.
pub const EXIT_CLEAN: i32 = 0;
/// Exit code: fatal configuration or bootstrap contract error (`LDC10`..
/// `LDC13`, spec 38 section 4/16).
pub const EXIT_CONFIG_ERROR: i32 = 2;
/// Exit code: terminal startup failure (`LIBREDEV_AGENT_EXIT_ON_START_ERROR`).
pub const EXIT_START_ERROR: i32 = 3;

/// Run the agent against the configured control plane.
///
/// `bootstrap_in_use` marks the controller's child exec form (spec 38
/// section 3 step 7); for such a process a 401 on the first hello means the
/// injected bootstrap credential was consumed or expired (`LDC13`) and is
/// fatal rather than retryable.
///
/// # Errors
///
/// Returns an error for internal failures; the binary maps configuration
/// errors to exit 2 before reaching here.
pub async fn run(cfg: AgentConfig, bootstrap_in_use: bool) -> anyhow::Result<i32> {
    let mut cfg = cfg;
    // Identity bootstrap is deliberately completed before HttpAgentApi is
    // constructed. The exchange route is anonymous; the authenticated API
    // must never be the first thing asked to acquire a credential.
    let identity = bootstrap_identity(&mut cfg).await?;
    let http =
        HttpAgentApi::new(&cfg.url, &cfg.token).map_err(|e| anyhow::anyhow!("agent api: {e}"))?;
    run_with_api_and_identity(cfg, Arc::new(http), bootstrap_in_use, identity).await
}

async fn bootstrap_identity(
    cfg: &mut AgentConfig,
) -> anyhow::Result<Option<Arc<identity::HttpIdentityExchange>>> {
    let Some(identity) = cfg.identity.clone() else {
        return Ok(None);
    };
    std::fs::create_dir_all(&cfg.state_dir).map_err(|error| {
        anyhow::anyhow!("create agent state directory for identity bootstrap: {error}")
    })?;
    let exchange = identity::HttpIdentityExchange::new(&cfg.url, identity)
        .map_err(|error| anyhow::anyhow!("agent identity configuration: {error}"))?;
    let token = exchange
        .exchange()
        .await
        .map_err(|error| anyhow::anyhow!("instance-identity bootstrap failed: {error}"))?;
    let path = config::persisted_token_path(&cfg.state_dir);
    config::atomic_write_owner_only(&path, format!("{token}\n").as_bytes())
        .map_err(|error| anyhow::anyhow!("persist exchanged agent credential: {error}"))?;
    cfg.token = token;
    Ok(Some(Arc::new(exchange)))
}

/// Entry point shared with `libredev agent`; `api` is the test seam.
///
/// # Errors
///
/// Internal runtime failures only; connectivity never fails the process,
/// except for the `LDC13` bootstrap rejection, which exits [`EXIT_CONFIG_ERROR`].
pub async fn run_with_api(
    mut cfg: AgentConfig,
    api: Arc<dyn AgentApi>,
    bootstrap_in_use: bool,
) -> anyhow::Result<i32> {
    let identity = bootstrap_identity(&mut cfg).await?;
    run_with_api_and_identity(cfg, api, bootstrap_in_use, identity).await
}

#[allow(clippy::too_many_lines)]
async fn run_with_api_and_identity(
    mut cfg: AgentConfig,
    api: Arc<dyn AgentApi>,
    bootstrap_in_use: bool,
    identity: Option<Arc<identity::HttpIdentityExchange>>,
) -> anyhow::Result<i32> {
    std::fs::create_dir_all(&cfg.state_dir)?;
    std::fs::create_dir_all(&cfg.log_dir)?;
    // Only a child whose credential is still the injected bootstrap can be
    // rejected with LDC13. Identity bootstrap has already exchanged a fresh
    // credential and is not an injected devcontainer bootstrap.
    let mut bootstrap_pending = bootstrap_in_use && identity.is_none();
    if let Some(token) = config::load_persisted_token(&cfg.state_dir)? {
        api.replace_token(&token)?;
        cfg.token = token;
        bootstrap_pending = false;
    }

    let log_sender = Arc::new(LogSender::new(
        api.clone(),
        LogLimits::default(),
        cfg.state_dir.join("log-spool"),
        cfg.spool_bytes,
    ));
    let conn = Arc::new(connreport::ConnReporter::new());
    // One agent-runtime network session survives connection epochs. Its
    // sequence queue therefore replays after redial without reuse or gaps,
    // while each epoch owns and tears down only the worker that drains it.
    let firewall_reporter = Arc::new(firewall::FirewallReporter::new(
        api.clone(),
        uuid::Uuid::now_v7().to_string(),
        "libredev-agent",
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_signal_handler(shutdown_tx);

    let mut backoff = backoff::ReconnectBackoff::new();
    let mut pty_host = None;
    // `run` has already performed the initial exchange. Authentication
    // failures schedule a fresh proof/token exchange; ordinary reconnects keep
    // a valid credential instead of needlessly rotating it. A heartbeat-only
    // failure is covered by the next hello's authentication result.
    let mut identity_refresh_pending = false;
    loop {
        let refresh_identity = std::mem::take(&mut identity_refresh_pending);
        if refresh_identity {
            if let Some(exchange) = &identity {
                match exchange.exchange().await {
                    Ok(token) => {
                        adopt_rotated_token(&mut cfg, &api, &token, None)?;
                        bootstrap_pending = false;
                    }
                    Err(error) => {
                        // Keep the last durable credential, but do not run an
                        // epoch with a credential we know may have rotated.
                        // The clear provider-attributed error is logged and
                        // the bounded reconnect backoff retries the exchange.
                        tracing::error!(
                            error = %error,
                            "instance-identity refresh failed; retaining persisted credential and retrying"
                        );
                        identity_refresh_pending = true;
                        let delay = backoff.next_delay();
                        tokio::select! {
                            () = tokio::time::sleep(delay) => {}
                            changed = wait_shutdown(shutdown_rx.clone()) => {
                                if changed { return Ok(EXIT_CLEAN); }
                            }
                        }
                        continue;
                    }
                }
            }
        }

        let mut refresh_after_redial = false;
        let epoch_start = Instant::now();
        let outcome = match run_epoch(
            &mut cfg,
            &api,
            &log_sender,
            &conn,
            &firewall_reporter,
            shutdown_rx.clone(),
            pty_host.clone(),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => match error.downcast_ref::<ApiError>() {
                Some(ApiError::Http { status, .. })
                    if bootstrap_pending
                        && devcontainer::bootstrap::is_bootstrap_rejection(*status) =>
                {
                    tracing::error!(
                        error = %devcontainer::bootstrap::BootstrapRejected,
                        "exiting fatal: the injected bootstrap credential was rejected"
                    );
                    return Ok(EXIT_CONFIG_ERROR);
                }
                Some(ApiError::Http { status: 401, .. }) => {
                    refresh_after_redial = identity.is_some();
                    tracing::warn!(error = %error, "agent credential was rejected; refreshing identity before redial");
                    EpochOutcome::Redial(None)
                }
                Some(ApiError::InvalidToken) => {
                    refresh_after_redial = identity.is_some();
                    tracing::warn!(error = %error, "agent credential was malformed; refreshing identity before redial");
                    EpochOutcome::Redial(None)
                }
                Some(_) => {
                    tracing::warn!(error = %error, "connection attempt failed; redialing");
                    EpochOutcome::Redial(None)
                }
                None => return Err(error),
            },
        };
        let (host, discard_pty) = match outcome {
            EpochOutcome::Shutdown(code) => return Ok(code),
            EpochOutcome::Redial(host) => (host, false),
            EpochOutcome::RedialDiscardPty => (None, true),
        };
        // The epoch reached past hello, so the credential in use is no longer
        // a fresh bootstrap presentation.
        bootstrap_pending = false;
        identity_refresh_pending = refresh_after_redial;
        if discard_pty {
            // `Redial(None)` normally preserves the PTY. A temporary Git
            // identity instead requires an explicit discard so the next epoch
            // cannot reuse a command containing the deleted path.
            pty_host = None;
        }
        if let Some(host) = host {
            pty_host = Some(host);
        }
        backoff.note_connection_lived(epoch_start.elapsed());
        let delay = backoff.next_delay();
        tracing::info!(?delay, "epoch ended, redialing");
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            changed = wait_shutdown(shutdown_rx.clone()) => {
                if changed { return Ok(EXIT_CLEAN); }
            }
        }
    }
}

enum EpochOutcome {
    Shutdown(i32),
    Redial(Option<ptyhost::PtyHost>),
    RedialDiscardPty,
}

// The epoch body is a straight-line startup sequence; splitting it would
// scatter the ordering constraints the spec cares about.
#[allow(clippy::too_many_lines)]
async fn run_epoch(
    cfg: &mut AgentConfig,
    api: &Arc<dyn AgentApi>,
    log_sender: &Arc<LogSender>,
    conn: &Arc<connreport::ConnReporter>,
    firewall_reporter: &Arc<firewall::FirewallReporter>,
    mut shutdown_rx: watch::Receiver<bool>,
    pty_host: Option<ptyhost::PtyHost>,
) -> anyhow::Result<EpochOutcome> {
    if *shutdown_rx.borrow() {
        return Ok(EpochOutcome::Shutdown(EXIT_CLEAN));
    }

    // Mesh acceptance stays default-off: the verifier guard exists exactly
    // while the config carries a canonical credential, and the attach loop
    // is additionally constructed only under `LIBREDEV_AGENT_MESH`.
    let mesh_token = config::canonical_agent_token(&cfg.token)
        .then(|| mesh::ActiveToken::new(&cfg.token))
        .transpose()?;

    // hello -> manifest (the only sources of workspace truth at startup).
    let hello = api.hello(hello_request(cfg)).await.map_err(|e| {
        tracing::warn!(error = %e, "hello failed");
        anyhow::Error::from(e)
    })?;
    if let Some(rotated) = &hello.rotated_token {
        adopt_rotated_token(cfg, api, rotated, mesh_token.as_ref())?;
    }
    let clock_offset_ms = hello
        .server_time
        .signed_duration_since(Utc::now())
        .num_milliseconds();
    log_sender.set_limits(hello.log_limits.clone());
    log_sender.load_spool()?;
    let manifest = Arc::new(api.manifest().await?);

    // Secrets land before anything user-visible runs.
    ack_secrets(api, &manifest).await;

    let lifecycle = Arc::new(Mutex::new(
        lifecycle::LifecycleQueue::open_for_build(&cfg.state_dir, &manifest.workspace_build_id)
            .map_err(|error| match error {
                lifecycle::LifecycleError::InvalidBuildId => anyhow::Error::new(ApiError::Decode(
                    "manifest returned an invalid workspace_build_id".to_owned(),
                )),
                other => anyhow::Error::new(other),
            })?,
    ));
    {
        let mut queue = lifecycle.lock().expect("lifecycle lock poisoned");
        match queue.last() {
            None => {
                queue.push(AgentLifecycle::Created)?;
                queue.push(AgentLifecycle::Starting)?;
            }
            Some(AgentLifecycle::Created) => {
                queue.push(AgentLifecycle::Starting)?;
            }
            Some(_) => {}
        }
    }
    drain_lifecycle(api, &lifecycle).await;

    let cwd = scripts::shell::resolve_working_dir(&manifest.directory);
    std::fs::create_dir_all(&cwd).ok();
    let inherited = std::env::vars().collect::<HashMap<String, String>>();
    let mut env = config::command_environment(cfg, &manifest, &inherited);

    // Git SSH retrieval is best-effort: a deployment without a key or an
    // older control plane must not prevent the rest of the epoch from
    // starting. An explicitly supplied Git SSH command always wins, and an
    // existing identity is never overwritten. The guard lives through start
    // and stop scripts, then is dropped on every return path (including
    // redial and signal shutdown).
    let git_identity = prepare_git_identity(api, cfg, &mut env, &hello.features).await;
    let temporary_git_identity = git_identity
        .as_ref()
        .is_some_and(credentials::GitSshIdentity::is_temporary);
    if *shutdown_rx.borrow() {
        // The signal may have arrived while the credential request was in
        // flight, before the guard's signal task was armed. Do not leave a
        // newly written identity behind in that case.
        drop(git_identity);
        return Ok(EpochOutcome::Shutdown(EXIT_CLEAN));
    }

    let startup_ack = api
        .startup(StartupRequest {
            epoch: hello.epoch,
            version: agent_version(),
            expanded_directory: cwd.display().to_string(),
            subsystems: Vec::new(),
        })
        .await?;
    if !startup_ack.ok {
        return Err(ApiError::Decode("startup was not acknowledged".to_owned()).into());
    }

    let pty = pty_host
        .unwrap_or_else(|| ptyhost::PtyHost::with_config(terminal_config(&manifest, &cwd, &env)));
    let event_reporter = conn.clone();
    pty.set_connection_event_hook(Some(Arc::new(move |event| {
        event_reporter.report(event);
    })));

    // Local API unix socket (spec 13): serves the tcp-forward upgrade to
    // in-workspace tooling for the life of the epoch. Bind failures degrade
    // inside `run` (warn), never the epoch; forward events reach the same
    // conn reporter as PTY events.
    //
    // The app-status reporter is built from this epoch's manifest before
    // the socket: it resolves in-workspace app slugs to their manifest app
    // ids and forwards transitions with the agent credential from its own
    // task. The local API only ever holds that submission handle, so the
    // credential stays out of reach of workspace apps.
    let forward_reporter = conn.clone();
    let app_status = appstatus::AppStatusReporter::new(api.clone(), &manifest);
    // Install the last published policy before any epoch socket or dial worker
    // starts. A first-pull failure leaves the intentional disabled/fail-open
    // engine in place; later failures retain the last good published version.
    if firewall_reporter.refresh_policy().await.is_err() {
        tracing::warn!(
            "firewall policy refresh failed; retaining the last published policy"
        );
    }
    let local_api = Arc::new(
        localapi::LocalApi::new(&cfg.state_dir)
            .with_connection_event_hook(Arc::new(move |event| forward_reporter.report(event)))
            .with_app_status(Arc::clone(&app_status))
            .with_firewall(Arc::clone(firewall_reporter))
            .with_debug_logs(debuglogs::debug_log_root(&cfg.log_dir)),
    );

    // The acceptor is the terminal-service core: it holds the dial-grant
    // verifier and the PTY attach path. With `LIBREDEV_AGENT_MESH` set it
    // additionally receives mesh dials through the attach loop below;
    // otherwise it stays the MeshRefresh seam, and it is absent without a
    // canonical token.
    let mesh_acceptor = build_mesh_acceptor(cfg, mesh_token.as_ref(), &pty);

    // The stats counters are shared by the mesh loopback pump and the stats
    // reporter: what the data plane observes is exactly what the report
    // retains (bytes, packets, connect latency, per-app live sessions).
    let stats_counters = Arc::new(stats::StatsCounters::new());

    // Spec 07 ordering: mesh membership starts only after hello/manifest,
    // because the attach advertises manifest facts (agent id, direct policy)
    // to the coordinator. Preparation binds the dial listener and loads or
    // creates the agent_id-bound mesh node key (spec 37: one identity for
    // agent_id and mesh node_id); a failure degrades this epoch to no-mesh
    // instead of ending it.
    let mesh_attach = match (&mesh_acceptor, cfg.mesh_enabled) {
        (Some(acceptor), true) => {
            match mesh_attach::MeshAttachment::prepare(
                cfg,
                &manifest.agent_id,
                &manifest.workspace_id,
                manifest.disable_direct_connections,
                acceptor.clone(),
                Arc::clone(&stats_counters),
                Arc::clone(firewall_reporter),
            ) {
                Ok(attachment) => Some(attachment),
                Err(error) => {
                    tracing::warn!(%error, "mesh attach preparation failed; mesh stays off this epoch");
                    None
                }
            }
        }
        (Some(_), false) => {
            tracing::debug!("mesh acceptance armed but not attached; LIBREDEV_AGENT_MESH unset");
            None
        }
        (None, _) => None,
    };

    // Start scripts: at most once per build, guarded by a durable marker, so
    // a redial or a process restart inside the workspace never re-runs them.
    let mut start_failed = false;
    if !startup_marker_present(&cfg.state_dir, &manifest.workspace_build_id) {
        let runner = Arc::new(ScriptRunner::new(
            api.clone(),
            log_sender.clone(),
            cfg.log_dir.clone(),
            cfg.state_dir.join("script-data"),
        ));
        let mut outcomes: HashMap<String, Option<i32>> = HashMap::new();
        for spec in order_start_scripts(&manifest.scripts) {
            if prerequisite_unmet(&spec, &outcomes) {
                ScriptRunner::report_timing_detached(
                    api,
                    ScriptTiming {
                        script_id: spec.id.clone(),
                        stage: ScriptStage::Start,
                        status: ScriptStatus::Skipped,
                        exit_code: None,
                        start: Utc::now(),
                        end: Utc::now(),
                    },
                );
                outcomes.insert(spec.resource_address.clone(), None);
                start_failed = true;
                continue;
            }
            let outcome = runner.run(&spec, ScriptStage::Start, &cwd, &env).await;
            outcomes.insert(
                spec.resource_address.clone(),
                scripts::record_outcome(&outcome),
            );
            if outcome.is_failure() {
                start_failed = true;
            }
        }
        mark_startup_completed(&cfg.state_dir, &manifest.workspace_build_id)?;
    }

    {
        let mut queue = lifecycle.lock().expect("lifecycle lock poisoned");
        if queue.last() == Some(AgentLifecycle::Starting) {
            let state = if start_failed {
                AgentLifecycle::StartError
            } else {
                AgentLifecycle::Ready
            };
            queue.push(state)?;
        }
    }
    drain_lifecycle(api, &lifecycle).await;

    if start_failed && cfg.exit_on_start_error {
        graceful_close(
            cfg,
            api,
            log_sender,
            &lifecycle,
            conn,
            mesh_acceptor.as_ref(),
            &pty,
            &local_api,
            hello.epoch,
            &manifest,
            &cwd,
            &env,
            EXIT_START_ERROR,
            "start_error",
            Vec::new(),
            Vec::new(),
        )
        .await;
        return Ok(EpochOutcome::Shutdown(EXIT_START_ERROR));
    }

    // Subsystems: `stop` class gets its own cancellation; `remain` class runs
    // on the surviving runtime until close drains it.
    let (stop_tx, stop_rx) = watch::channel(false);
    let (log_stop_tx, log_stop_rx) = watch::channel(false);
    let (conn_stop_tx, conn_stop_rx) = watch::channel(false);
    let (hb_tx, mut hb_rx) = mpsc::unbounded_channel::<HeartbeatControl>();

    let mut stop_tasks = vec![
        // The reporter and its queue survive redial, but this worker does not:
        // it belongs to the same stop class and cancellation path as the
        // sockets and dial workers whose decisions it services.
        tokio::spawn(firewall_reporter.clone().run(stop_rx.clone())),
        tokio::spawn(stats::run_with_counters(
            api.clone(),
            hello.epoch,
            Duration::from_millis(
                u64::try_from(hello.stats_interval_ms.max(1000)).unwrap_or(60_000),
            ),
            Arc::clone(&stats_counters),
            stop_rx.clone(),
        )),
        tokio::spawn(
            metadata::MetadataReporter::new(
                Arc::new(ScriptRunner::new(
                    api.clone(),
                    log_sender.clone(),
                    cfg.log_dir.clone(),
                    cfg.state_dir.join("script-data"),
                )),
                log_sender.clone(),
                clock_offset_ms,
                cfg.state_dir.clone(),
            )
            .run(
                api.clone(),
                Arc::new(Mutex::new(manifest.metadata.clone())),
                cwd.clone(),
                Arc::new(env.clone()),
                stop_rx.clone(),
            ),
        ),
        tokio::spawn(apphealth::run(
            api.clone(),
            reqwest::Client::new(),
            manifest.apps.clone(),
            stop_rx.clone(),
        )),
        tokio::spawn(listenports::run(api.clone(), stop_rx.clone())),
        // Advisory lifecycle projection: reads one small state file beside
        // the home and reports it; failures never end the epoch.
        tokio::spawn(dotfiles::run(api.clone(), stop_rx.clone())),
    ];
    // The local API serve loop is `stop` class: shutdown step 3 stops it via
    // the shared handle, and the supervisor's `stop_rx` covers redial.
    stop_tasks.push(tokio::spawn(local_api.clone().run(stop_rx.clone())));
    // App-status forwarding drains the local intake to the control plane;
    // advisory like app health, so it is `stop` class and never ends the
    // epoch on report failures. A redial rebuilds it from the new manifest.
    stop_tasks.push(tokio::spawn(app_status.run(stop_rx.clone())));

    // Spec 08: the reconnecting coordinate session, the served dial listener,
    // and the terminal-service registration run as one stop-class task.
    if let Some(attachment) = mesh_attach {
        stop_tasks.push(tokio::spawn(attachment.run(stop_rx.clone())));
    }

    // Remain class: log shipper + connection reporter.
    let log_handle = tokio::spawn(log_sender.clone().run(log_stop_rx));
    let conn_handle = tokio::spawn(conn.clone().run(api.clone(), conn_stop_rx));

    // Heartbeat lease.
    let mut hb_handle = tokio::spawn(heartbeat::run(
        api.clone(),
        hello.epoch,
        Duration::from_millis(
            u64::try_from(hello.heartbeat_interval_ms.max(1000)).unwrap_or(20_000),
        ),
        Instant::now(),
        stop_rx.clone(),
        hb_tx,
    ));

    // Wait for: shutdown signal, shutdown control, lease loss, or reconnect.
    let outcome = loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow_and_update() {
                    break CloseReason::Signal;
                }
            }
            Some(control) = hb_rx.recv() => {
                match control {
                    HeartbeatControl::Shutdown => break CloseReason::Signal,
                    HeartbeatControl::FlushLogs => { log_sender.flush_all().await; }
                    HeartbeatControl::ManifestChanged | HeartbeatControl::Reconnect => {
                        break CloseReason::Redial;
                    }
                    HeartbeatControl::MeshRefresh => {
                        if let Some(acceptor) = &mesh_acceptor {
                            acceptor.request_mesh_refresh();
                        } else {
                            tracing::warn!("mesh refresh requested but production mesh dialing is unavailable");
                        }
                    }
                    HeartbeatControl::None | HeartbeatControl::Unknown => {}
                }
            }
            res = &mut hb_handle => {
                if let Ok(Err(e)) = res {
                    tracing::warn!(error = %e, "heartbeat ended epoch");
                }
                break CloseReason::Redial;
            }
        }
    };

    hb_handle.abort();
    match outcome {
        CloseReason::Redial => {
            let _ = stop_tx.send(true);
            for task in &stop_tasks {
                task.abort();
            }
            for task in stop_tasks {
                let _ = task.await;
            }
            stop_remain_tasks(log_stop_tx, log_handle, conn_stop_tx, conn_handle).await;
            // The PTY hook is deliberately kept installed across a redial:
            // surviving sessions may finish (exit, reap) while the epoch is
            // down, and their single close must land in the connection
            // reporter's durable queue for the next epoch to deliver.
            // A temporary identity is removed when this epoch returns. Do
            // not carry a PTY configured with its now-deleted path into the
            // next epoch; an existing identity can safely reuse the PTY.
            if temporary_git_identity {
                // The discard must still close what it drops: bounded
                // drain so every live session emits its single audit
                // close into the connection reporter's queue (the same
                // reporter survives into the next epoch to deliver it),
                // instead of leaving rows open forever.
                tokio::time::timeout(Duration::from_secs(2), pty.drain(Duration::from_secs(2)))
                    .await
                    .ok();
                Ok(EpochOutcome::RedialDiscardPty)
            } else {
                Ok(EpochOutcome::Redial(Some(pty)))
            }
        }
        CloseReason::Signal => {
            graceful_close(
                cfg,
                api,
                log_sender,
                &lifecycle,
                conn,
                mesh_acceptor.as_ref(),
                &pty,
                &local_api,
                hello.epoch,
                &manifest,
                &cwd,
                &env,
                EXIT_CLEAN,
                "signal",
                vec![stop_tx],
                stop_tasks,
            )
            .await;
            stop_remain_tasks(log_stop_tx, log_handle, conn_stop_tx, conn_handle).await;
            Ok(EpochOutcome::Shutdown(EXIT_CLEAN))
        }
    }
}

enum CloseReason {
    Signal,
    Redial,
}

async fn stop_remain_tasks(
    log_stop_tx: watch::Sender<bool>,
    mut log_handle: tokio::task::JoinHandle<()>,
    conn_stop_tx: watch::Sender<bool>,
    mut conn_handle: tokio::task::JoinHandle<()>,
) {
    let _ = log_stop_tx.send(true);
    let _ = conn_stop_tx.send(true);
    let wait = async {
        let _ = (&mut log_handle).await;
        let _ = (&mut conn_handle).await;
    };
    if tokio::time::timeout(Duration::from_secs(2), wait)
        .await
        .is_err()
    {
        log_handle.abort();
        conn_handle.abort();
        let _ = log_handle.await;
        let _ = conn_handle.await;
    }
}

// The close sequence is defined by its argument set (everything the ten
// steps may touch); bundling into a context struct would only rename fields.
#[allow(clippy::too_many_arguments)]
async fn graceful_close(
    cfg: &AgentConfig,
    api: &Arc<dyn AgentApi>,
    log_sender: &Arc<LogSender>,
    lifecycle: &Arc<Mutex<lifecycle::LifecycleQueue>>,
    conn: &Arc<connreport::ConnReporter>,
    mesh_acceptor: Option<&mesh::MeshAcceptor>,
    pty: &ptyhost::PtyHost,
    local_api: &localapi::LocalApi,
    epoch: u64,
    manifest: &Manifest,
    cwd: &Path,
    env: &HashMap<String, String>,
    exit_code: i32,
    reason: &str,
    stop_class: Vec<watch::Sender<bool>>,
    stop_class_tasks: Vec<tokio::task::JoinHandle<()>>,
) {
    let runner = ScriptRunner::new(
        api.clone(),
        log_sender.clone(),
        cfg.log_dir.clone(),
        cfg.state_dir.join("script-data"),
    );
    let stop_scripts: Vec<ScriptSpec> = manifest
        .scripts
        .iter()
        .filter(|s| s.run_on_stop)
        .cloned()
        .collect();
    // With an acceptor, live mesh sessions drain through the participant in
    // the close sequence; without one it stays inert, exactly as before the
    // acceptance path existed.
    let mesh = match mesh_acceptor {
        Some(acceptor) => mesh::MeshParticipant::with_acceptor(acceptor.clone()),
        None => mesh::MeshParticipant::new(),
    };
    let (trace, terminal) = shutdown::close(shutdown::CloseContext {
        api: api.clone(),
        epoch,
        lifecycle,
        log_sender,
        conn_reporter: conn,
        pty,
        mesh: &mesh,
        local_api,
        stop_class,
        stop_class_tasks,
        stop_scripts,
        runner: Some(&runner),
        cwd: cwd.to_path_buf(),
        env: Arc::new(env.clone()),
        exit_code,
        reason: reason.to_owned(),
    })
    .await;
    debug_assert_eq!(trace, shutdown::SHUTDOWN_ORDER.to_vec());
    tracing::info!(terminal = ?terminal, "agent closed");
}

async fn drain_lifecycle(
    api: &Arc<dyn AgentApi>,
    lifecycle: &Arc<Mutex<lifecycle::LifecycleQueue>>,
) {
    // Snapshot one pending record, send it without holding the lock, then
    // re-lock to ack; the queue keeps append order across concurrent pushes.
    loop {
        let Some(req) = lifecycle
            .lock()
            .expect("lifecycle lock poisoned")
            .pending()
            .into_iter()
            .next()
        else {
            break;
        };
        match api.lifecycle(req.clone()).await {
            Ok(response) if response.ok && response.applied_state == req.state => {
                let mut queue = lifecycle.lock().expect("lifecycle lock poisoned");
                if let Err(error) = queue.ack(&req.idempotency_key) {
                    tracing::warn!(error = %error, "lifecycle ack persist failed");
                    break;
                }
            }
            Ok(response) => {
                tracing::warn!(
                    ok = response.ok,
                    applied = ?response.applied_state,
                    expected = ?req.state,
                    "lifecycle report was not exactly acknowledged"
                );
                break;
            }
            Err(error) => {
                tracing::warn!(error = %error, "lifecycle drain failed");
                break;
            }
        }
    }
}

async fn ack_secrets(api: &Arc<dyn AgentApi>, manifest: &Manifest) {
    let mut wrote_files = Vec::new();
    let mut env_names = Vec::new();
    let mut failed = Vec::new();
    for secret in &manifest.secrets {
        if !secret.name.is_empty()
            && secret.file_path.is_empty()
            && !config::is_reserved_credential_env(&secret.name)
        {
            env_names.push(secret.name.clone());
        }
        if !secret.file_path.is_empty() {
            let path = scripts::shell::expand_home(&secret.file_path);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).ok();
            }
            match write_secret_file(&path, &secret.value) {
                Ok(()) => wrote_files.push(path.display().to_string()),
                Err(e) => {
                    tracing::warn!(error = %e, "secret file write failed");
                    failed.push(secret.name.clone());
                }
            }
        }
    }
    let req = SecretsAckRequest {
        wrote_files,
        env_names,
        failed,
    };
    match api.secrets_ack(req).await {
        Ok(ack) if ack.ok => {}
        Ok(_) => tracing::debug!("secrets ack was negative"),
        Err(error) => tracing::debug!(error = %error, "secrets ack failed"),
    }
}

fn write_secret_file(path: &Path, value: &str) -> std::io::Result<()> {
    config::atomic_write_owner_only(path, value.as_bytes())
}

fn terminal_config(
    manifest: &Manifest,
    cwd: &Path,
    env: &HashMap<String, String>,
) -> ptyhost::PtyHostConfig {
    let login_shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());
    let apps = manifest
        .apps
        .iter()
        .filter(|app| !app.command.is_empty())
        .map(|app| {
            (
                app.slug.clone(),
                ptyhost::TrustedCommand::shell(app.command.clone()),
            )
        })
        .collect();
    ptyhost::PtyHostConfig {
        allowed_shells: vec![login_shell.clone()],
        login_shell,
        apps,
        environment: config::terminal_environment(env),
        working_directory: Some(cwd.to_path_buf()),
        ..ptyhost::PtyHostConfig::default()
    }
}

/// Build the runtime mesh acceptor for one epoch. It exists exactly while a
/// canonical credential exists (the credential stays the health gate for the
/// epoch; the handshake itself authenticates one-time dial grants per spec
/// 37, verified against the server JWKS at `cfg.url`); with
/// `LIBREDEV_AGENT_MESH` set, the mesh attach loop ([`mesh_attach`]) feeds
/// it dialed connections, and without the flag it stays the refresh seam
/// described by [`mesh::MeshAcceptor`].
fn build_mesh_acceptor(
    cfg: &AgentConfig,
    token: Option<&mesh::ActiveToken>,
    pty: &ptyhost::PtyHost,
) -> Option<mesh::MeshAcceptor> {
    token?;
    let source = mesh::HttpJwksSource::new(&cfg.url);
    // Pin the grant issuer to the server base the keys come from; the
    // advertised `Jwks::issuer` (spec 37) overrides this per verify, so an
    // aliased dial URL (docker host-gateway) still accepts grants signed
    // with the deployment's canonical access_url.
    let issuer = source
        .url()
        .trim_end_matches(libredev_mesh_proto::dial::DIAL_KEYS_PATH)
        .to_owned();
    let verifier = std::sync::Arc::new(mesh::DialVerifier::new(std::sync::Arc::new(source)));
    verifier.set_issuer(Some(issuer));
    let config = mesh::MeshAcceptorConfig::new(verifier);
    match mesh::MeshAcceptor::new(Some(config), mesh::pty_attach(pty.clone())) {
        Ok(acceptor) => Some(acceptor),
        Err(error) => {
            tracing::warn!(%error, "mesh acceptor construction failed; mesh acceptance stays off");
            None
        }
    }
}

fn hello_request(cfg: &AgentConfig) -> HelloRequest {
    HelloRequest {
        agent_version: agent_version(),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        pid: std::process::id(),
        boot_id: read_boot_id(&cfg.state_dir),
        hostname: std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_owned()),
        capabilities: Vec::new(),
        resume: None,
    }
}

fn agent_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

async fn prepare_git_identity(
    api: &Arc<dyn AgentApi>,
    cfg: &AgentConfig,
    env: &mut HashMap<String, String>,
    features: &[String],
) -> Option<credentials::GitSshIdentity> {
    let identity_file =
        existing_git_identity_file().unwrap_or_else(|| cfg.state_dir.join("git-ssh/id_ed25519"));
    prepare_git_identity_at(api, env, features, &identity_file).await
}

async fn prepare_git_identity_at(
    api: &Arc<dyn AgentApi>,
    env: &mut HashMap<String, String>,
    features: &[String],
    identity_file: &Path,
) -> Option<credentials::GitSshIdentity> {
    if !features
        .iter()
        .any(|feature| feature == credentials::GIT_SSH_FEATURE)
        || env.contains_key("GIT_SSH_COMMAND")
    {
        return None;
    }
    match credentials::retrieve_git_ssh_identity(api, identity_file).await {
        Ok(identity) => {
            if identity.is_temporary() {
                env.insert(
                    "GIT_SSH_COMMAND".to_owned(),
                    credentials::git_ssh_command(identity.path()),
                );
            }
            Some(identity)
        }
        Err(error) => {
            tracing::debug!(error = %error, "Git SSH credential unavailable for this epoch");
            None
        }
    }
}

fn existing_git_identity_file() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let identity = home.join(".ssh/id_ed25519");
    identity.is_file().then_some(identity)
}

fn read_boot_id(state_dir: &Path) -> String {
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        return raw.trim().to_owned();
    }
    // Fallback: a stable per-state-dir boot marker.
    let path = state_dir.join("boot-id");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        return existing.trim().to_owned();
    }
    let fresh = uuid::Uuid::new_v4().to_string();
    let _ = std::fs::write(&path, &fresh);
    fresh
}

fn adopt_rotated_token(
    cfg: &mut AgentConfig,
    api: &Arc<dyn AgentApi>,
    token: &str,
    mesh_token: Option<&mesh::ActiveToken>,
) -> anyhow::Result<()> {
    if !config::canonical_agent_token(token) {
        return Err(ApiError::InvalidToken.into());
    }
    let previous = cfg.token.clone();
    // Mesh verification goes dark while the adoption is in flight. Every
    // early return below drops the unsettled guard, aborting the rotation so
    // the previous credential verifies again; commit retires it at exactly
    // the moment the new token is adopted here.
    let rotation = mesh_token.map(mesh::ActiveToken::begin_rotation);
    api.replace_token(token)?;
    let path = config::persisted_token_path(&cfg.state_dir);
    if let Err(error) =
        config::atomic_write_owner_only(path.as_path(), format!("{token}\n").as_bytes())
    {
        let _ = api.replace_token(&previous);
        return Err(error.into());
    }
    if let Some(rotation) = rotation {
        // The candidate was checked canonical above, so a commit failure
        // here is unreachable state; fail loudly rather than let the mesh
        // verifier diverge from the adopted credential.
        rotation.commit(token)?;
    }
    cfg.token.clear();
    cfg.token.push_str(token);
    tracing::info!("rotated agent token adopted and persisted");
    Ok(())
}

fn spawn_signal_handler(shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        let ctrl = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let Ok(mut terms) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            else {
                return;
            };
            let term = terms.recv();
            tokio::select! {
                Ok(()) = ctrl => {}
                Some(()) = term => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl.await;
        }
        let _ = shutdown_tx.send(true);
    });
}

async fn wait_shutdown(mut rx: watch::Receiver<bool>) -> bool {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return true;
        }
    }
    true
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Shared mock of [`AgentApi`] for the crate's tests.

    use super::*;
    use async_trait::async_trait;
    use libredev_agent_api::{
        Ack, AppHealthRequest, AppStatusRequest, ConnectionEventsRequest, FirewallLogsRequest,
        FirewallRulesResponse, HeartbeatResponse, HelloResponse, LifecycleResponse, LogBatchRequest,
        LogBatchResponse, LogSource, LogSourcesResponse, MetadataRequest, ScriptTimingsRequest,
        StatsResponse,
    };
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};

    type LogResponder = Box<dyn Fn(&LogBatchRequest) -> LogBatchResponse + Send + Sync>;

    pub struct MockApi {
        pub timing_count: AtomicU64,
        lifecycle: Mutex<Vec<AgentLifecycle>>,
        closes: Mutex<Vec<libredev_agent_api::CloseRequest>>,
        sent_logs: Mutex<Vec<(String, LogBatchRequest)>>,
        log_fn: Mutex<Option<LogResponder>>,
        log_queue: Mutex<VecDeque<LogBatchResponse>>,
        app_status: Mutex<Vec<AppStatusRequest>>,
        app_status_failures: AtomicU64,
        app_health_calls: AtomicU64,
        pub hello_response: Mutex<Option<HelloResponse>>,
        pub manifest_response: Mutex<Option<Manifest>>,
        pub git_ssh_response: Mutex<Option<api::GitSshKeyResponse>>,
        pub git_ssh_calls: AtomicU64,
        firewall_rules: Mutex<VecDeque<Result<FirewallRulesResponse, ApiError>>>,
        firewall_reports: Mutex<Vec<FirewallLogsRequest>>,
        firewall_report_results: Mutex<VecDeque<Result<Ack, ApiError>>>,
        firewall_report_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
    }

    impl Default for MockApi {
        fn default() -> Self {
            Self {
                timing_count: AtomicU64::new(0),
                lifecycle: Mutex::new(Vec::new()),
                closes: Mutex::new(Vec::new()),
                sent_logs: Mutex::new(Vec::new()),
                log_fn: Mutex::new(None),
                log_queue: Mutex::new(VecDeque::new()),
                app_status: Mutex::new(Vec::new()),
                app_status_failures: AtomicU64::new(0),
                app_health_calls: AtomicU64::new(0),
                hello_response: Mutex::new(None),
                manifest_response: Mutex::new(None),
                git_ssh_response: Mutex::new(None),
                git_ssh_calls: AtomicU64::new(0),
                firewall_rules: Mutex::new(VecDeque::new()),
                firewall_reports: Mutex::new(Vec::new()),
                firewall_report_results: Mutex::new(VecDeque::new()),
                firewall_report_gate: Mutex::new(None),
            }
        }
    }

    impl MockApi {
        pub fn set_log_response(
            &self,
            f: impl Fn(&LogBatchRequest) -> LogBatchResponse + Send + Sync + 'static,
        ) {
            *self.log_fn.lock().expect("mock lock poisoned") = Some(Box::new(f));
        }

        pub fn push_log_response(&self, resp: LogBatchResponse) {
            self.log_queue
                .lock()
                .expect("mock lock poisoned")
                .push_back(resp);
        }

        pub fn take_sent_logs(&self) -> Vec<(String, LogBatchRequest)> {
            std::mem::take(&mut *self.sent_logs.lock().expect("mock lock poisoned"))
        }

        pub fn lifecycle_calls(&self) -> Vec<AgentLifecycle> {
            self.lifecycle.lock().expect("mock lock poisoned").clone()
        }

        pub fn close_count(&self) -> usize {
            self.closes.lock().expect("mock lock poisoned").len()
        }

        pub fn close_requests(&self) -> Vec<libredev_agent_api::CloseRequest> {
            self.closes.lock().expect("mock lock poisoned").clone()
        }

        /// Every `app_status` call seen, in order (failed forwards count
        /// too: the record is what was attempted).
        pub fn app_status_calls(&self) -> Vec<AppStatusRequest> {
            self.app_status.lock().expect("mock lock poisoned").clone()
        }

        /// Make the next `times` `app_status` calls fail with a transport
        /// error while still recording them.
        pub fn fail_app_status(&self, times: u64) {
            self.app_status_failures.store(times, Ordering::SeqCst);
        }

        pub fn app_health_calls(&self) -> u64 {
            self.app_health_calls.load(Ordering::SeqCst)
        }

        pub fn push_firewall_rules(
            &self,
            result: Result<FirewallRulesResponse, ApiError>,
        ) {
            self.firewall_rules
                .lock()
                .expect("mock lock poisoned")
                .push_back(result);
        }

        pub fn push_firewall_report_result(&self, result: Result<Ack, ApiError>) {
            self.firewall_report_results
                .lock()
                .expect("mock lock poisoned")
                .push_back(result);
        }

        pub fn firewall_reports(&self) -> Vec<FirewallLogsRequest> {
            self.firewall_reports
                .lock()
                .expect("mock lock poisoned")
                .clone()
        }

        pub fn set_firewall_report_gate(&self, gate: Option<Arc<tokio::sync::Notify>>) {
            let mut slot = self
                .firewall_report_gate
                .lock()
                .expect("mock lock poisoned");
            *slot = gate;
        }
    }

    #[async_trait]
    impl AgentApi for MockApi {
        async fn hello(&self, _req: HelloRequest) -> api::Result<HelloResponse> {
            Ok(self
                .hello_response
                .lock()
                .expect("mock lock poisoned")
                .clone()
                .unwrap_or(HelloResponse {
                    epoch: 1,
                    session_id: "mock".to_owned(),
                    server_time: Utc::now(),
                    heartbeat_interval_ms: 60_000,
                    stats_interval_ms: 60_000,
                    log_limits: LogLimits::default(),
                    features: Vec::new(),
                    mesh: None,
                    rotated_token: None,
                }))
        }

        async fn manifest(&self) -> api::Result<Manifest> {
            Ok(self
                .manifest_response
                .lock()
                .expect("mock lock poisoned")
                .clone()
                .unwrap_or_default())
        }

        async fn git_ssh_key(&self) -> api::Result<api::GitSshKeyResponse> {
            self.git_ssh_calls.fetch_add(1, Ordering::SeqCst);
            self.git_ssh_response
                .lock()
                .expect("mock lock poisoned")
                .clone()
                .ok_or_else(|| ApiError::Transport("no scripted Git SSH key".to_owned()))
        }

        async fn startup(&self, _req: StartupRequest) -> api::Result<Ack> {
            Ok(Ack::ok())
        }

        async fn heartbeat(
            &self,
            _req: libredev_agent_api::HeartbeatRequest,
        ) -> api::Result<HeartbeatResponse> {
            Ok(HeartbeatResponse {
                next_interval_ms: 60_000,
                control: HeartbeatControl::None,
                control_payload: None,
            })
        }

        async fn lifecycle(
            &self,
            req: libredev_agent_api::LifecycleRequest,
        ) -> api::Result<LifecycleResponse> {
            self.lifecycle
                .lock()
                .expect("mock lock poisoned")
                .push(req.state);
            Ok(LifecycleResponse {
                ok: true,
                applied_state: req.state,
            })
        }

        async fn log_sources(&self) -> api::Result<LogSourcesResponse> {
            Ok(LogSourcesResponse {
                sources: Vec::new(),
            })
        }

        async fn create_log_source(&self, source: LogSource) -> api::Result<LogSource> {
            Ok(source)
        }

        async fn send_logs(
            &self,
            source_id: &str,
            req: LogBatchRequest,
        ) -> api::Result<LogBatchResponse> {
            self.sent_logs
                .lock()
                .expect("mock lock poisoned")
                .push((source_id.to_owned(), req.clone()));
            if let Some(f) = self.log_fn.lock().expect("mock lock poisoned").as_ref() {
                return Ok(f(&req));
            }
            if let Some(resp) = self
                .log_queue
                .lock()
                .expect("mock lock poisoned")
                .pop_front()
            {
                return Ok(resp);
            }
            Ok(LogBatchResponse {
                accepted: req.seq_len,
                next_seq: req.seq_from + req.seq_len,
                logs_length: i64::try_from(req.seq_len).unwrap_or(0),
                logs_overflowed: false,
            })
        }

        async fn script_timings(&self, _req: ScriptTimingsRequest) -> api::Result<Ack> {
            self.timing_count.fetch_add(1, Ordering::SeqCst);
            Ok(Ack::ok())
        }

        async fn metadata(&self, _req: MetadataRequest) -> api::Result<Ack> {
            Ok(Ack::ok())
        }

        async fn app_health(&self, _req: AppHealthRequest) -> api::Result<Ack> {
            self.app_health_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Ack::ok())
        }

        async fn app_status(&self, req: AppStatusRequest) -> api::Result<Ack> {
            let ordinal = {
                let mut calls = self.app_status.lock().expect("mock lock poisoned");
                calls.push(req);
                u64::try_from(calls.len()).unwrap_or(u64::MAX)
            };
            if ordinal <= self.app_status_failures.load(Ordering::SeqCst) {
                return Err(ApiError::Transport(
                    "scripted app status failure".to_owned(),
                ));
            }
            Ok(Ack::ok())
        }

        async fn firewall_rules(&self) -> api::Result<FirewallRulesResponse> {
            self.firewall_rules
                .lock()
                .expect("mock lock poisoned")
                .pop_front()
                .unwrap_or_else(|| Ok(FirewallRulesResponse::default()))
        }

        async fn report_firewall_logs(
            &self,
            req: FirewallLogsRequest,
        ) -> api::Result<Ack> {
            self.firewall_reports
                .lock()
                .expect("mock lock poisoned")
                .push(req);
            let gate = self
                .firewall_report_gate
                .lock()
                .expect("mock lock poisoned")
                .clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            self.firewall_report_results
                .lock()
                .expect("mock lock poisoned")
                .pop_front()
                .unwrap_or_else(|| Ok(Ack::ok()))
        }

        async fn stats(
            &self,
            _req: libredev_agent_api::StatsRequest,
        ) -> api::Result<StatsResponse> {
            Ok(StatsResponse {
                report_interval_ms: 60_000,
            })
        }

        async fn connections(&self, _req: ConnectionEventsRequest) -> api::Result<Ack> {
            Ok(Ack::ok())
        }

        async fn secrets_ack(&self, _req: SecretsAckRequest) -> api::Result<Ack> {
            Ok(Ack::ok())
        }

        async fn close(&self, req: libredev_agent_api::CloseRequest) -> api::Result<Ack> {
            self.closes.lock().expect("mock lock poisoned").push(req);
            Ok(Ack::ok())
        }
    }
}

#[cfg(test)]
mod credential_runtime_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn negotiated_ssh_retrieval_cleans_up_across_epochs() {
        let directory = std::env::temp_dir().join(format!(
            "libredev-agent-epoch-credentials-{}",
            uuid::Uuid::new_v4()
        ));
        let identity_file = directory.join("id_ed25519");
        let mock = Arc::new(testutil::MockApi::default());
        *mock.git_ssh_response.lock().expect("mock lock") = Some(api::GitSshKeyResponse {
            public_key: "ssh-ed25519 public".to_owned(),
            private_key: "private-key-canary".to_owned(),
        });
        let api: Arc<dyn AgentApi> = mock.clone();
        let mut env = HashMap::new();

        assert!(
            prepare_git_identity_at(&api, &mut env, &[], &identity_file)
                .await
                .is_none(),
            "an old server without the capability must not be probed"
        );
        assert_eq!(mock.git_ssh_calls.load(Ordering::SeqCst), 0);

        let features = vec![credentials::GIT_SSH_FEATURE.to_owned()];
        let first = prepare_git_identity_at(&api, &mut env, &features, &identity_file)
            .await
            .expect("first epoch identity");
        assert!(first.is_temporary());
        let first_path = first.path().to_path_buf();
        assert!(first_path.exists());
        assert!(env["GIT_SSH_COMMAND"].contains("IdentitiesOnly=yes"));
        assert!(!env["GIT_SSH_COMMAND"].contains("private-key-canary"));
        first.close().expect("first epoch cleanup");
        assert!(!first_path.exists());
        env.clear();

        let second = prepare_git_identity_at(&api, &mut env, &features, &identity_file)
            .await
            .expect("second epoch identity");
        let second_path = second.path().to_path_buf();
        assert_ne!(first_path, second_path);
        assert!(!first_path.exists());
        second.close().expect("second epoch cleanup");
        assert!(!second_path.exists());
        assert_eq!(mock.git_ssh_calls.load(Ordering::SeqCst), 2);

        let mut explicit = HashMap::from([(
            "GIT_SSH_COMMAND".to_owned(),
            "custom-ssh-command".to_owned(),
        )]);
        assert!(
            prepare_git_identity_at(&api, &mut explicit, &features, &identity_file)
                .await
                .is_none()
        );
        assert_eq!(explicit["GIT_SSH_COMMAND"], "custom-ssh-command");
        assert_eq!(mock.git_ssh_calls.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(directory);
    }
}
