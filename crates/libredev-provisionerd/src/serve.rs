//! Daemon-side client: dials the control plane, holds the `AcquireJobs`
//! stream, and runs jobs against a [`Provisioner`] implementation.
//!
//! Spec 06 daemon behavior: exponential backoff 50ms..10s between sessions,
//! permanent stop on credential rejection (HTTP/2 `PERMISSION_DENIED` /
//! `UNAUTHENTICATED` or an unsupported protocol major), one active job at a
//! time, log flush at ~250ms, lease-renewing heartbeat updates, push-style
//! cancel with a force-cancel timeout that fails the job.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use libredev_proto::provisioner::v1 as pb;
use libredev_proto::provisioner::v1::provisioner_daemon_client::ProvisionerDaemonClient;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::metadata::{MetadataKey, MetadataMap};
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Request, Status};
use tracing::{debug, info, warn};

use crate::auth::{PROTO_MINOR, RawToken, SUPPORTED_PROTO_MAJOR, TOKEN_PREFIX};
use crate::session::{LogSink, Provisioner, ProvisionerError, ProvisionerResult, stage_log};
use crate::tags::Tags;
use crate::tls::DaemonTlsConfig;

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("server rejected credentials or protocol: {0}")]
    Fatal(String),
    #[error("transport: {0}")]
    Transport(#[from] Status),
    #[error("endpoint: {0}")]
    Endpoint(#[from] tonic::transport::Error),
}

/// Everything needed to run one daemon against one control plane.
#[derive(Clone)]
pub struct DaemonConfig {
    /// Control-plane gRPC URI. Production uses `https://`; plain `http://` is
    /// accepted only for loopback tests and has no TLS configuration.
    pub server_url: String,
    /// Optional custom CA and client identity. HTTPS uses standard WebPKI roots
    /// when this is `None`.
    pub tls: Option<DaemonTlsConfig>,
    /// `ldv_pr_` credential (PSK, scoped key, or session-minted).
    pub token: String,
    pub name: String,
    pub organization: Option<String>,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub build_version: String,
    /// Lease-renewing `UpdateJob` heartbeat period.
    pub update_interval: Duration,
    /// Log batch flush period.
    pub log_flush_interval: Duration,
    /// Grace for a cooperative cancel before `FailJob("Cancel timed out")`.
    pub force_cancel_interval: Duration,
}

impl std::fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("server_url", &self.server_url)
            .field("tls", &self.tls)
            .field("token", &"[redacted]")
            .field("name", &self.name)
            .field("organization", &self.organization)
            .field("provisioners", &self.provisioners)
            .field("tags", &self.tags)
            .field("build_version", &self.build_version)
            .field("update_interval", &self.update_interval)
            .field("log_flush_interval", &self.log_flush_interval)
            .field("force_cancel_interval", &self.force_cancel_interval)
            .finish()
    }
}

impl DaemonConfig {
    #[must_use]
    pub fn new(
        server_url: impl Into<String>,
        token: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            server_url: server_url.into(),
            tls: None,
            token: token.into(),
            name: name.into(),
            organization: None,
            provisioners: vec!["terraform".to_string()],
            tags: Tags::new(),
            build_version: env!("CARGO_PKG_VERSION").to_string(),
            update_interval: Duration::from_secs(5),
            log_flush_interval: Duration::from_millis(250),
            force_cancel_interval: Duration::from_secs(600),
        }
    }

    fn endpoint(&self) -> Result<Endpoint, DaemonError> {
        let uri = self.server_url.parse::<Uri>().map_err(|error| {
            DaemonError::Fatal(format!("invalid control-plane server URL: {error}"))
        })?;
        let endpoint = Endpoint::from_shared(self.server_url.clone())?
            .connect_timeout(Duration::from_secs(10));
        match uri.scheme_str() {
            Some("https") => self
                .tls
                .clone()
                .unwrap_or_default()
                .apply(endpoint)
                .map_err(DaemonError::Endpoint),
            Some("http") if self.tls.is_none() && uri.host().is_some_and(is_loopback_host) => {
                Ok(endpoint)
            }
            Some("http") if self.tls.is_some() => Err(DaemonError::Fatal(
                "TLS configuration requires an https:// control-plane server URL".to_string(),
            )),
            Some("http") => Err(DaemonError::Fatal(
                "plaintext daemon transport is restricted to loopback URLs; use https://"
                    .to_string(),
            )),
            _ => Err(DaemonError::Fatal(
                "control-plane server URL must use https://, or http:// only on loopback"
                    .to_string(),
            )),
        }
    }

    /// Dial the configured control plane and negotiate its transport.
    pub async fn connect(&self) -> Result<Channel, DaemonError> {
        Ok(self.endpoint()?.connect().await?)
    }

    fn validate_token(&self) -> Result<(), DaemonError> {
        if RawToken::parse(&self.token).is_ok() || RawToken::parse_session(&self.token).is_ok() {
            Ok(())
        } else {
            Err(DaemonError::Fatal(format!(
                "daemon token must be a valid {TOKEN_PREFIX} or user session token"
            )))
        }
    }

    fn apply_metadata(&self, md: &mut MetadataMap) -> Result<(), DaemonError> {
        let mut set = |k: &'static str, v: String| -> Result<(), DaemonError> {
            let key = MetadataKey::from_bytes(k.as_bytes()).expect("valid key");
            md.insert(
                key,
                v.parse()
                    .map_err(|_| DaemonError::Fatal(format!("invalid {k}")))?,
            );
            Ok(())
        };
        set("authorization", format!("Bearer {}", self.token))?;
        set("x-libredev-daemon-name", self.name.clone())?;
        if let Some(org) = &self.organization {
            set("x-libredev-organization", org.clone())?;
        }
        set("x-libredev-provisioners", self.provisioners.join(","))?;
        if !self.tags.is_empty() {
            let raw: Vec<String> = self.tags.iter().map(|(k, v)| format!("{k}={v}")).collect();
            set("x-libredev-tags", raw.join(","))?;
        }
        set("x-libredev-proto-major", SUPPORTED_PROTO_MAJOR.to_string())?;
        set("x-libredev-proto-minor", PROTO_MINOR.to_string())?;
        set("x-libredev-build-version", self.build_version.clone())?;
        Ok(())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn is_fatal(status: &Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unauthenticated
            | tonic::Code::PermissionDenied
            | tonic::Code::FailedPrecondition
    )
}

type DaemonClient =
    ProvisionerDaemonClient<tonic::service::interceptor::InterceptedService<Channel, Meta>>;

#[derive(Clone)]
struct Meta(Arc<DaemonConfig>);

impl tonic::service::Interceptor for Meta {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        self.0
            .apply_metadata(req.metadata_mut())
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(req)
    }
}

/// Run the daemon until `shutdown` fires. Invalid configuration and
/// credentials/protocol rejection are returned; transient failures retry with backoff.
pub async fn run_daemon(
    cfg: DaemonConfig,
    provisioner: Arc<dyn Provisioner>,
    shutdown: CancellationToken,
) -> Result<(), DaemonError> {
    cfg.validate_token()?;
    let endpoint = cfg.endpoint()?;
    let mut backoff = Duration::from_millis(50);
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        match session(&cfg, &endpoint, &provisioner, &shutdown).await {
            Ok(()) => backoff = Duration::from_millis(50),
            Err(DaemonError::Fatal(msg)) => return Err(DaemonError::Fatal(msg)),
            Err(e) => {
                warn!(error = %e, backoff_ms = backoff.as_millis(), "daemon session ended; retrying");
                tokio::select! {
                    () = shutdown.cancelled() => return Ok(()),
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
        }
    }
}

async fn session(
    cfg: &DaemonConfig,
    endpoint: &Endpoint,
    provisioner: &Arc<dyn Provisioner>,
    shutdown: &CancellationToken,
) -> Result<(), DaemonError> {
    let channel = endpoint.connect().await?;
    let mut client =
        ProvisionerDaemonClient::with_interceptor(channel, Meta(Arc::new(cfg.clone())));

    let (ctl_tx, ctl_rx) = mpsc::channel::<pb::AcquireControl>(1);
    let mut jobs = client
        .acquire_jobs(ReceiverStream::new(ctl_rx))
        .await
        .map_err(|e| {
            if is_fatal(&e) {
                DaemonError::Fatal(e.message().to_string())
            } else {
                DaemonError::Transport(e)
            }
        })?
        .into_inner();
    info!(server = %cfg.server_url, daemon = %cfg.name, "acquire stream established");

    loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                let _ = ctl_tx.send(pb::AcquireControl {
                    control: Some(pb::acquire_control::Control::Cancel(pb::CancelAcquire {})),
                }).await;
                // Drain until the server closes the stream (~one RTT).
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    async { while jobs.next().await.is_some() {} },
                ).await;
                return Ok(());
            }
            msg = jobs.next() => match msg {
                Some(Ok(job)) => {
                    debug!(job_id = %job.job_id, "job acquired");
                    run_job(&mut client, cfg, provisioner, job, shutdown).await?;
                }
                Some(Err(status)) => {
                    if is_fatal(&status) {
                        return Err(DaemonError::Fatal(status.message().to_string()));
                    }
                    return Err(DaemonError::Transport(status));
                }
                None => return Ok(()),
            },
        }
    }
}

fn update(job_id: &str, logs: Vec<pb::Log>) -> pb::JobUpdate {
    pb::JobUpdate {
        job_id: job_id.to_string(),
        logs,
        template_variables: Vec::new(),
        readme: Vec::new(),
        workspace_tags: Default::default(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateDriveResult {
    Drained,
    AlreadyTerminal,
}

struct ActiveUpdateStream {
    sender: mpsc::Sender<pb::JobUpdate>,
    signals: tonic::codec::Streaming<pb::JobSignal>,
}

async fn open_update_stream(
    client: &mut DaemonClient,
    first: pb::JobUpdate,
) -> Result<ActiveUpdateStream, Status> {
    let (sender, receiver) = mpsc::channel(1);
    // The server reads the first update before returning response headers.
    sender
        .send(first)
        .await
        .map_err(|error| Status::internal(error.to_string()))?;
    let signals = client
        .update_job(ReceiverStream::new(receiver))
        .await?
        .into_inner();
    Ok(ActiveUpdateStream { sender, signals })
}

fn terminal_update(status: &Status) -> bool {
    status.code() == tonic::Code::FailedPrecondition
        && (status.message().contains("job already completed")
            || status
                .message()
                .contains(crate::store::error_codes::REQUIRED_TEMPLATE_VARIABLES))
}

/// Owns the update RPC across reconnects. The front of `pending` remains
/// queued until its `JobSignal` arrives, so a dropped response cannot discard
/// an unacknowledged log or schema update.
async fn drive_updates(
    mut client: DaemonClient,
    mut log_rx: mpsc::Receiver<pb::Log>,
    mut update_rx: mpsc::Receiver<pb::JobUpdate>,
    job_id: String,
    cfg: DaemonConfig,
    cancel: CancellationToken,
    shutdown: CancellationToken,
) -> Result<UpdateDriveResult, DaemonError> {
    let mut flush = tokio::time::interval(cfg.log_flush_interval);
    let mut heartbeat = tokio::time::interval(cfg.update_interval);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    flush.tick().await;
    heartbeat.tick().await;

    let mut pending: VecDeque<pb::JobUpdate> = VecDeque::new();
    let mut logs: Vec<pb::Log> = Vec::new();
    let mut logs_open = true;
    let mut updates_open = true;
    let mut active: Option<ActiveUpdateStream> = None;
    let mut in_flight = false;
    let mut delay = Duration::from_millis(50);
    let mut attempt = 1u32;

    loop {
        if !logs_open && !updates_open && logs.is_empty() && pending.is_empty() {
            return Ok(UpdateDriveResult::Drained);
        }

        if active.is_none() && !pending.is_empty() {
            let first = pending.front().expect("pending update").clone();
            match open_update_stream(&mut client, first).await {
                Ok(stream) => {
                    active = Some(stream);
                    in_flight = true;
                }
                Err(error) if terminal_update(&error) => {
                    return Ok(UpdateDriveResult::AlreadyTerminal);
                }
                Err(error) if !retryable_transport(&error) => {
                    return Err(terminal_error("UpdateJob", error));
                }
                Err(error) => {
                    delay = retry_backoff("UpdateJob", attempt, delay, &error, &shutdown).await?;
                    attempt = attempt.saturating_add(1);
                    continue;
                }
            }
        }

        if active.is_some() && !in_flight && !pending.is_empty() {
            let next = pending.front().expect("pending update").clone();
            let sent = active
                .as_ref()
                .expect("active update stream")
                .sender
                .send(next)
                .await;
            if sent.is_err() {
                active = None;
                let error = Status::unavailable("update stream closed");
                delay = retry_backoff("UpdateJob", attempt, delay, &error, &shutdown).await?;
                attempt = attempt.saturating_add(1);
                continue;
            }
            in_flight = true;
        }

        tokio::select! {
            () = shutdown.cancelled() => {
                return Err(DaemonError::Transport(Status::cancelled("daemon shutdown")));
            }
            msg = async {
                active.as_mut().expect("active update stream").signals.message().await
            }, if active.is_some() => {
                match msg {
                    Ok(Some(signal)) => {
                        if in_flight {
                            pending.pop_front();
                            in_flight = false;
                            delay = Duration::from_millis(50);
                            attempt = 1;
                        }
                        if signal.canceled {
                            if !cancel.is_cancelled() {
                                info!(job_id, "cancel requested; canceling provisioner session");
                                cancel.cancel();
                            }
                            active = None;
                        }
                    }
                    Ok(None) => {
                        active = None;
                        in_flight = false;
                        if !cancel.is_cancelled() && pending.is_empty() {
                            pending.push_back(update(&job_id, Vec::new()));
                        }
                        let error = Status::unavailable("update stream closed");
                        delay = retry_backoff("UpdateJob", attempt, delay, &error, &shutdown).await?;
                        attempt = attempt.saturating_add(1);
                    }
                    Err(error) => {
                        active = None;
                        in_flight = false;
                        if terminal_update(&error) {
                            return Ok(UpdateDriveResult::AlreadyTerminal);
                        }
                        if !retryable_transport(&error) {
                            return Err(terminal_error("UpdateJob", error));
                        }
                        if !cancel.is_cancelled() && pending.is_empty() {
                            pending.push_back(update(&job_id, Vec::new()));
                        }
                        delay = retry_backoff("UpdateJob", attempt, delay, &error, &shutdown).await?;
                        attempt = attempt.saturating_add(1);
                    }
                }
            }
            next = log_rx.recv(), if !in_flight && logs_open => {
                match next {
                    Some(log) => {
                        logs.push(log);
                        while logs.len() < 512 {
                            match log_rx.try_recv() {
                                Ok(log) => logs.push(log),
                                Err(_) => break,
                            }
                        }
                        if logs.len() >= 512 {
                            pending.push_back(update(&job_id, std::mem::take(&mut logs)));
                        }
                    }
                    None => {
                        logs_open = false;
                        if !logs.is_empty() {
                            pending.push_back(update(&job_id, std::mem::take(&mut logs)));
                        }
                    }
                }
            }
            next = update_rx.recv(), if !in_flight && updates_open => {
                match next {
                    Some(next) => pending.push_back(next),
                    None => updates_open = false,
                }
            }
            _ = flush.tick(), if !in_flight && !logs.is_empty() => {
                pending.push_back(update(&job_id, std::mem::take(&mut logs)));
            }
            _ = heartbeat.tick(), if !in_flight && !cancel.is_cancelled() => {
                pending.push_back(update(&job_id, Vec::new()));
            }
        }
    }
}

fn join_update_driver(
    result: Result<Result<UpdateDriveResult, DaemonError>, tokio::task::JoinError>,
) -> Result<UpdateDriveResult, DaemonError> {
    result.unwrap_or_else(|error| {
        Err(DaemonError::Transport(Status::internal(format!(
            "update driver task failed: {error}"
        ))))
    })
}

fn early_update_result(
    result: Result<Result<UpdateDriveResult, DaemonError>, tokio::task::JoinError>,
) -> Result<(), DaemonError> {
    match join_update_driver(result)? {
        UpdateDriveResult::AlreadyTerminal => Ok(()),
        UpdateDriveResult::Drained => Err(DaemonError::Transport(Status::internal(
            "update stream drained before provisioner steps finished",
        ))),
    }
}

enum StepOutcome {
    Completed(pb::CompletedJob),
    /// Terminal failure whose payload is already shaped for the store;
    /// workspace builds use it to keep committed state alive through a
    /// failed apply or a post-apply graph failure (spec 06 `FailedJob`).
    Failed(pb::FailedJob),
}

/// Fail a workspace build, attaching whatever state the provisioner
/// committed so partial applies survive the terminal write. An empty state
/// still retains a oneof type when timings are present so failed-build
/// diagnostics are not discarded.
fn failed_workspace_build(
    job_id: &str,
    error: String,
    state: Vec<u8>,
    timings: Vec<pb::Timing>,
) -> pb::FailedJob {
    pb::FailedJob {
        job_id: job_id.to_string(),
        error,
        error_code: String::new(),
        // Timings are useful even when apply committed no state. Keep the
        // workspace-build payload whenever either diagnostic payload exists;
        // the projector reads them independently of partial state.
        r#type: (!state.is_empty() || !timings.is_empty()).then_some(
            pb::failed_job::Type::WorkspaceBuild(pb::FailedWorkspaceBuild { state, timings }),
        ),
    }
}

async fn run_steps(
    provisioner: &Arc<dyn Provisioner>,
    client: &mut DaemonClient,
    _cfg: &DaemonConfig,
    job: &pb::AcquiredJob,
    log_tx: LogSink,
    upd_tx: mpsc::Sender<pb::JobUpdate>,
    cancel: CancellationToken,
) -> ProvisionerResult<StepOutcome> {
    let job_id = job.job_id.as_str();
    let meta = match &job.r#type {
        Some(pb::acquired_job::Type::WorkspaceBuild(j)) => j.metadata.clone(),
        Some(pb::acquired_job::Type::TemplateImport(j)) => j.metadata.clone(),
        Some(pb::acquired_job::Type::TemplateDryRun(j)) => j.metadata.clone(),
        None => None,
    };
    let session_cfg = pb::Config {
        provisioner_log_level: pb::LogLevel::Info as i32,
        template_id: meta
            .as_ref()
            .map_or_else(String::new, |m| m.template_id.clone()),
        template_version_id: meta
            .as_ref()
            .map_or_else(String::new, |m| m.template_version_id.clone()),
        external_auth_providers: job.external_auth_providers.clone(),
    };
    let mut session = provisioner.session(session_cfg).await;
    let send = |log_tx: &LogSink, stage: &str, output: &str| {
        let log_tx = log_tx.clone();
        let stage = stage.to_string();
        let output = output.to_string();
        async move {
            let _ = log_tx.send(stage_log(&stage, &output)).await;
        }
    };

    send(&log_tx, "Setting up", "Initializing provisioner").await;
    let init = session
        .init(
            pb::InitRequest {
                template_source_archive: job.template_source_archive.clone(),
                // Template import is the only consumer of the uploaded
                // module archive reference, so every other job omits it.
                omit_module_files: !matches!(
                    job.r#type,
                    Some(pb::acquired_job::Type::TemplateImport(_))
                ),
                initial_module_tar_hash: Vec::new(),
            },
            log_tx.clone(),
            cancel.clone(),
        )
        .await?;
    if !init.error.is_empty() {
        let error = init.error.clone();
        if matches!(&job.r#type, Some(pb::acquired_job::Type::WorkspaceBuild(_))) {
            return Ok(StepOutcome::Failed(failed_workspace_build(
                job_id,
                error,
                Vec::new(),
                init.timings.clone(),
            )));
        }
        return Err(ProvisionerError::job(error));
    }

    match job.r#type.clone() {
        Some(pb::acquired_job::Type::TemplateImport(import)) => {
            send(&log_tx, "Parsing template parameters", "Reading schema").await;
            let parse = session
                .parse(pb::ParseRequest {}, log_tx.clone(), cancel.clone())
                .await?;
            if !parse.error.is_empty() {
                return Err(ProvisionerError::job(parse.error));
            }
            let tags: std::collections::HashMap<String, String> = parse.workspace_tags.clone();
            let _ = upd_tx
                .send(pb::JobUpdate {
                    job_id: job_id.to_string(),
                    logs: Vec::new(),
                    template_variables: parse.template_variables.clone(),
                    readme: parse.readme.clone(),
                    workspace_tags: tags,
                })
                .await;
            send(
                &log_tx,
                "Detecting persistent resources",
                "Planning template import",
            )
            .await;
            let plan = session
                .plan(
                    pb::PlanRequest {
                        metadata: import.metadata.clone(),
                        rich_parameter_values: Vec::new(),
                        variable_values: import.user_variable_values.clone(),
                        previous_parameter_values: Vec::new(),
                        state: Vec::new(),
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            if !plan.error.is_empty() {
                return Err(ProvisionerError::job(plan.error));
            }
            let graph = session
                .graph(
                    pb::GraphRequest {
                        metadata: import.metadata.clone(),
                        source: pb::GraphSource::Plan as i32,
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            if !graph.error.is_empty() {
                return Err(ProvisionerError::job(graph.error));
            }
            // The reference may only appear after the transport has uploaded
            // the archive; failures here terminalize the job with no
            // dangling module_files reference.
            let module_files = upload_module_archive(client, &init).await?;
            send(&log_tx, "Cleaning Up", "Import complete").await;
            Ok(StepOutcome::Completed(pb::CompletedJob {
                job_id: job_id.to_string(),
                r#type: Some(pb::completed_job::Type::TemplateImport(
                    pb::CompletedTemplateImport {
                        start_resources: graph.resources.clone(),
                        stop_resources: Vec::new(),
                        rich_parameters: if graph.parameters.is_empty() {
                            parse
                                .template_variables
                                .into_iter()
                                .map(|v| pb::RichParameter {
                                    name: v.name,
                                    description: v.description,
                                    r#type: v.r#type,
                                    default_value: v.default_value,
                                    required: v.required,
                                    sensitive: v.sensitive,
                                    ephemeral: v.ephemeral,
                                    validations: v.validations,
                                    options: v.options,
                                    form_type: String::new(),
                                    icon: v.icon,
                                })
                                .collect()
                        } else {
                            graph.parameters.clone()
                        },
                        presets: graph.presets.clone(),
                        plan: plan.plan.clone(),
                        start_modules: init.modules.clone(),
                        module_files,
                        has_external_agents: graph.has_external_agents,
                    },
                )),
            }))
        }
        Some(pb::acquired_job::Type::TemplateDryRun(dry)) => {
            send(&log_tx, "Detecting persistent resources", "Dry-run plan").await;
            let plan = session
                .plan(
                    pb::PlanRequest {
                        metadata: dry.metadata.clone(),
                        rich_parameter_values: dry.rich_parameter_values.clone(),
                        variable_values: dry.variable_values.clone(),
                        previous_parameter_values: Vec::new(),
                        state: Vec::new(),
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            if !plan.error.is_empty() {
                return Err(ProvisionerError::job(plan.error));
            }
            let graph = session
                .graph(
                    pb::GraphRequest {
                        metadata: dry.metadata.clone(),
                        source: pb::GraphSource::Plan as i32,
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            if !graph.error.is_empty() {
                return Err(ProvisionerError::job(graph.error));
            }
            Ok(StepOutcome::Completed(pb::CompletedJob {
                job_id: job_id.to_string(),
                r#type: Some(pb::completed_job::Type::TemplateDryRun(
                    pb::CompletedTemplateDryRun {
                        resources: graph.resources.clone(),
                        modules: init.modules.clone(),
                    },
                )),
            }))
        }
        Some(pb::acquired_job::Type::WorkspaceBuild(build)) => {
            send(&log_tx, "Detecting persistent resources", "Planning").await;
            let plan = session
                .plan(
                    pb::PlanRequest {
                        metadata: build.metadata.clone(),
                        rich_parameter_values: build.rich_parameter_values.clone(),
                        variable_values: build.variable_values.clone(),
                        previous_parameter_values: build.previous_parameter_values.clone(),
                        state: build.state.clone(),
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            if !plan.error.is_empty() {
                let mut timings = init.timings.clone();
                timings.extend(plan.timings.clone());
                return Ok(StepOutcome::Failed(failed_workspace_build(
                    job_id,
                    plan.error.clone(),
                    Vec::new(),
                    timings,
                )));
            }
            let stage = match build.transition() {
                pb::WorkspaceTransition::Start => "Starting workspace",
                pb::WorkspaceTransition::Stop => "Stopping workspace",
                pb::WorkspaceTransition::Delete => "Destroying workspace",
                _ => "Applying plan",
            };
            send(&log_tx, stage, "Applying").await;
            let apply = session
                .apply(
                    pb::ApplyRequest {
                        metadata: build.metadata.clone(),
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            let mut timings = init.timings.clone();
            timings.extend(plan.timings.clone());
            timings.extend(apply.timings.clone());
            if !apply.error.is_empty() {
                // A failed apply still returns the state terraform committed
                // before the error. Terminalizing with FailedWorkspaceBuild
                // keeps that partial state alive for the next build
                // (spec 06 `FailedJob`).
                return Ok(StepOutcome::Failed(failed_workspace_build(
                    job_id,
                    apply.error,
                    apply.state,
                    timings,
                )));
            }
            let graph = session
                .graph(
                    pb::GraphRequest {
                        metadata: build.metadata.clone(),
                        source: pb::GraphSource::State as i32,
                    },
                    log_tx.clone(),
                    cancel.clone(),
                )
                .await?;
            timings.extend(graph.timings.clone());
            if !graph.error.is_empty() {
                return Ok(StepOutcome::Failed(failed_workspace_build(
                    job_id,
                    graph.error,
                    apply.state,
                    timings,
                )));
            }
            Ok(StepOutcome::Completed(pb::CompletedJob {
                job_id: job_id.to_string(),
                r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                    pb::CompletedWorkspaceBuild {
                        state: apply.state.clone(),
                        resources: graph.resources.clone(),
                        timings,
                        modules: init.modules.clone(),
                        resource_replacements: plan.resource_replacements.clone(),
                        daily_cost: plan.daily_cost,
                    },
                )),
            }))
        }
        None => Err(ProvisionerError::with_code(
            crate::store::error_codes::MISSING_TEMPLATE_PARAMETER,
            "acquired job carries no payload",
        )),
    }
}

/// Upload the session's module archive through the daemon file transport.
///
/// Only a reference accepted by a completed `UploadFile` is returned; hash
/// mismatches, contract violations, and RPC failures terminalize the job so
/// a `CompletedTemplateImport` can never carry a reference to bytes that
/// were never stored.
async fn upload_module_archive(
    client: &mut DaemonClient,
    init: &pb::InitComplete,
) -> ProvisionerResult<Option<pb::FileRef>> {
    use sha2::Digest as _;

    if init.module_archive.is_empty() {
        if init.module_files_hash.is_empty() {
            return Ok(None);
        }
        return Err(ProvisionerError::job(
            "init reported a module archive hash without archive bytes",
        ));
    }
    if init.module_files_hash.is_empty() {
        return Err(ProvisionerError::job(
            "init reported module archive bytes without a hash",
        ));
    }
    let digest = sha2::Sha256::digest(&init.module_archive).to_vec();
    if digest != init.module_files_hash {
        return Err(ProvisionerError::job(
            "module archive bytes do not match the reported hash",
        ));
    }
    let pieces: Vec<&[u8]> = init
        .module_archive
        .chunks(crate::service::FILE_CHUNK_BYTES)
        .collect();
    let chunks = i32::try_from(pieces.len())
        .map_err(|_| ProvisionerError::job("module archive has too many upload chunks"))?;
    let size = i64::try_from(init.module_archive.len())
        .map_err(|_| ProvisionerError::job("module archive size exceeds the transfer limit"))?;
    // Every frame is buffered before the RPC starts receiving, so the channel
    // needs room for the header in addition to all pieces.
    let (tx, rx) = mpsc::channel(pieces.len().saturating_add(1));
    tx.send(pb::FileChunk {
        chunk: Some(pb::file_chunk::Chunk::Header(pb::FileHeader {
            kind: pb::FileKind::ModuleArchive as i32,
            size,
            chunks,
        })),
    })
    .await
    .map_err(|error| ProvisionerError::job(format!("module archive chunking failed: {error}")))?;
    for (index, piece) in pieces.into_iter().enumerate() {
        let piece_index = i32::try_from(index)
            .map_err(|_| ProvisionerError::job("module archive has too many upload chunks"))?;
        tx.send(pb::FileChunk {
            chunk: Some(pb::file_chunk::Chunk::Piece(pb::ChunkPiece {
                data: piece.to_vec(),
                piece_index,
            })),
        })
        .await
        .map_err(|error| {
            ProvisionerError::job(format!("module archive chunking failed: {error}"))
        })?;
    }
    drop(tx);
    match client.upload_file(ReceiverStream::new(rx)).await {
        Ok(response) => {
            let reference = response.into_inner();
            if reference.kind != pb::FileKind::ModuleArchive as i32 || reference.sha256 != digest {
                return Err(ProvisionerError::job(
                    "module archive upload returned a mismatched file reference",
                ));
            }
            Ok(Some(reference))
        }
        Err(status) => Err(ProvisionerError::job(format!(
            "module archive upload failed: {status}"
        ))),
    }
}

fn failed_job(job_id: &str, err: &ProvisionerError) -> pb::FailedJob {
    pb::FailedJob {
        job_id: job_id.to_string(),
        error: err.to_string(),
        error_code: err.error_code().unwrap_or_default(),
        r#type: None,
    }
}

fn retryable_transport(status: &Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable
            | tonic::Code::DeadlineExceeded
            | tonic::Code::Aborted
            | tonic::Code::Unknown
    )
}

fn terminal_error(rpc: &'static str, status: Status) -> DaemonError {
    if is_fatal(&status) {
        DaemonError::Fatal(status.message().to_string())
    } else {
        warn!(rpc, error = %status, "terminal rpc rejected");
        DaemonError::Transport(status)
    }
}

async fn retry_backoff(
    rpc: &'static str,
    attempt: u32,
    delay: Duration,
    error: &Status,
    shutdown: &CancellationToken,
) -> Result<Duration, DaemonError> {
    warn!(rpc, attempt, error = %error, "rpc interrupted; retrying");
    tokio::select! {
        () = shutdown.cancelled() => Err(DaemonError::Transport(Status::cancelled("daemon shutdown"))),
        () = tokio::time::sleep(delay) => Ok((delay * 2).min(Duration::from_secs(10))),
    }
}

/// Terminal RPCs retain the job id across reconnects. An already-terminal
/// response also acknowledges an earlier attempt whose response was lost.
async fn complete_with_retry(
    client: &mut DaemonClient,
    job: pb::CompletedJob,
    shutdown: &CancellationToken,
) -> Result<(), DaemonError> {
    let mut delay = Duration::from_millis(50);
    let mut attempt = 1u32;
    loop {
        match client.complete_job(job.clone()).await {
            Ok(_) => return Ok(()),
            Err(error)
                if error.code() == tonic::Code::FailedPrecondition
                    && error.message().contains("job already completed") =>
            {
                return Ok(());
            }
            Err(error) if !retryable_transport(&error) => {
                return Err(terminal_error("CompleteJob", error));
            }
            Err(error) => {
                delay = retry_backoff("CompleteJob", attempt, delay, &error, shutdown).await?;
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

async fn fail_with_retry(
    client: &mut DaemonClient,
    job: pb::FailedJob,
    shutdown: &CancellationToken,
) -> Result<(), DaemonError> {
    let mut delay = Duration::from_millis(50);
    let mut attempt = 1u32;
    loop {
        match client.fail_job(job.clone()).await {
            Ok(_) => return Ok(()),
            Err(error)
                if error.code() == tonic::Code::FailedPrecondition
                    && error.message().contains("job already completed") =>
            {
                return Ok(());
            }
            Err(error) if !retryable_transport(&error) => {
                return Err(terminal_error("FailJob", error));
            }
            Err(error) => {
                delay = retry_backoff("FailJob", attempt, delay, &error, shutdown).await?;
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

async fn run_job(
    client: &mut DaemonClient,
    cfg: &DaemonConfig,
    provisioner: &Arc<dyn Provisioner>,
    job: pb::AcquiredJob,
    shutdown: &CancellationToken,
) -> Result<(), DaemonError> {
    let job_id = job.job_id.clone();
    let (upd_tx, upd_rx) = mpsc::channel::<pb::JobUpdate>(64);
    upd_tx
        .send(update(
            &job_id,
            vec![stage_log("Setting up", "Job acquired")],
        ))
        .await
        .map_err(|e| DaemonError::Transport(Status::internal(e.to_string())))?;

    let (log_tx, log_rx) = mpsc::channel::<pb::Log>(1024);
    let cancel = CancellationToken::new();
    let mut driver = tokio::spawn(drive_updates(
        client.clone(),
        log_rx,
        upd_rx,
        job_id.clone(),
        cfg.clone(),
        cancel.clone(),
        shutdown.clone(),
    ));

    let mut step_client = client.clone();
    let steps = run_steps(
        provisioner,
        &mut step_client,
        cfg,
        &job,
        log_tx.clone(),
        upd_tx.clone(),
        cancel.clone(),
    );
    let mut steps = Box::pin(steps);
    let mut cancel_started = false;
    let force_cancel = tokio::time::sleep(cfg.force_cancel_interval);
    tokio::pin!(force_cancel);

    let outcome: ProvisionerResult<StepOutcome> = loop {
        tokio::select! {
            result = &mut steps => break result,
            driven = &mut driver => return early_update_result(driven),
            () = cancel.cancelled(), if !cancel_started => {
                cancel_started = true;
                force_cancel.as_mut().reset(tokio::time::Instant::now() + cfg.force_cancel_interval);
            }
            () = &mut force_cancel, if cancel_started => {
                warn!(job_id, "cancel timed out; failing job");
                break Err(ProvisionerError::with_code(
                    crate::store::error_codes::CANCEL_TIMED_OUT,
                    "Cancel timed out",
                ));
            }
        }
    };

    // Dropping a timed-out session and both input halves lets the driver
    // finish every acknowledged update before the terminal RPC starts.
    drop(steps);
    drop(log_tx);
    drop(upd_tx);
    match join_update_driver(driver.await)? {
        UpdateDriveResult::Drained => {}
        UpdateDriveResult::AlreadyTerminal => return Ok(()),
    }

    match outcome {
        Ok(StepOutcome::Completed(completed)) => {
            complete_with_retry(client, completed, shutdown).await
        }
        Ok(StepOutcome::Failed(failed)) => fail_with_retry(client, failed, shutdown).await,
        Err(e) => {
            let fail = failed_job(&job_id, &e);
            fail_with_retry(client, fail, shutdown).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fatal_classification_covers_handshake_rejections() {
        // Permanent credential/configuration rejections must exit the
        // daemon; transport-shaped codes (including Unavailable, which the
        // service returns while the deployment has no organization yet)
        // must keep it retrying with backoff.
        for code in [
            tonic::Code::Unauthenticated,
            tonic::Code::PermissionDenied,
            tonic::Code::FailedPrecondition,
        ] {
            assert!(is_fatal(&Status::new(code, "no")), "{code} must be fatal");
        }
        for code in [
            tonic::Code::InvalidArgument,
            tonic::Code::Unavailable,
            tonic::Code::Internal,
        ] {
            assert!(!is_fatal(&Status::new(code, "later")), "{code} must retry");
        }
    }

    #[test]
    fn failed_workspace_build_retains_timings_when_state_is_empty() {
        let failed = failed_workspace_build(
            "job-id",
            "apply failed".into(),
            Vec::new(),
            vec![pb::Timing {
                stage: "apply".into(),
                duration_ms: 25,
                ..Default::default()
            }],
        );
        let Some(pb::failed_job::Type::WorkspaceBuild(build)) = failed.r#type else {
            panic!("failed workspace build payload was discarded");
        };
        assert!(build.state.is_empty());
        assert_eq!(build.timings.len(), 1);
        assert_eq!(build.timings[0].stage, "apply");
    }
}
