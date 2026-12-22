//! Driver abstraction over the deployment under test.
//!
//! Two traits isolate the endpoint shapes that are still landing with the
//! R5.3 realtime lane from the scenario logic:
//!
//! - [`LoadDriver`] covers the stable surface: health, workspace lifecycle,
//!   SSE streams per spec 21 s.2.2, Prometheus telemetry, and chaos hooks.
//! - [`AgentControl`] covers the F1 agent control plane (spec 07
//!   `/api/v1/agent/*` with the build-scoped `ldv_ag_` token) and the
//!   transition driver. `as_agent_control()` returns `None` when the live
//!   shape is not wired yet, and scenarios then report those checks
//!   `BLOCKED` instead of inventing behavior.
//!
//! [`FakeDriver`] is an in-memory double used by the unit tests and for
//! harness dry-runs; it never touches the network.

use crate::config::{ChaosConfig, TargetConfig};
use crate::setup::ResourceRef;
use async_trait::async_trait;
use futures_util::StreamExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::mpsc;

/// Driver failures. Every variant maps to a report state: `Unsupported`
/// and `Chaos` produce `BLOCKED` checks, `Api`/`Transport` abort the
/// scenario as incomplete.
#[derive(Debug, Error)]
pub enum DriverError {
    #[error("api failure: {0}")]
    Api(String),
    #[error("transport failure: {0}")]
    Transport(String),
    #[error("dependency missing or endpoint not live: {0}")]
    Unsupported(String),
    #[error("chaos hook not configured or failed: {0}")]
    Chaos(String),
}

/// Result alias for driver calls.
pub type DriverResult<T> = Result<T, DriverError>;

/// A created workspace awaiting agent observation.
#[derive(Debug, Clone)]
pub struct WorkspaceHandle {
    pub id: String,
    pub name: String,
}

/// An agent visible under a workspace build.
#[derive(Debug, Clone)]
pub struct AgentHandle {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
}

/// A harness-held agent control connection (F1 REST/SSE surface).
#[derive(Debug, Clone)]
pub struct ConnectionHandle {
    pub agent_id: String,
}

/// Which spec 21 s.2.2 SSE stream to follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// `/api/v1/jobs/{id}/logs` (resume by offset).
    JobLogs,
    /// `/api/v1/agents/{id}/logs` (resume by offset).
    AgentLogs,
    /// `/api/v1/workspaces/{id}/events` (resume by cursor).
    WorkspaceEvents,
    /// `/api/v1/notifications/stream` (deferred product; unsupported).
    Notifications,
}

impl StreamKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::JobLogs => "job_logs",
            Self::AgentLogs => "agent_logs",
            Self::WorkspaceEvents => "workspace_events",
            Self::Notifications => "notifications",
        }
    }
}

/// One SSE event delivered by a followed stream.
#[derive(Debug, Clone)]
pub struct StreamEvent {
    /// SSE `id:` field (a monotonic cursor for resumable streams).
    pub id: Option<String>,
    /// SSE `event:` field; `Some("resync")` marks a server Dropped signal.
    pub event: Option<String>,
    pub payload: Vec<u8>,
    /// Server emit timestamp (unix seconds) when the payload carries one.
    pub emitted_at: Option<f64>,
}

/// Live SSE follower; drop the handle to cancel the follow task.
#[derive(Debug)]
pub struct StreamHandle {
    pub rx: mpsc::UnboundedReceiver<DriverResult<StreamEvent>>,
}

/// A Prometheus metric fetched from the deployment under test: `total` is
/// the sum over label sets (counters), `values` the per-series values
/// (gauges/histogram observations).
#[derive(Debug, Clone, Default)]
pub struct PromMetric {
    pub total: f64,
    pub values: Vec<f64>,
}

/// Out-of-band chaos operations. They are executed by the driver because
/// the commands are deployment-specific (`[chaos]` config).
#[derive(Debug, Clone, Copy)]
pub enum ChaosCommand {
    KillReplica { index: usize },
    RollingRestart,
}

/// Stable deployment-facing operations. See the module docs.
#[async_trait]
pub trait LoadDriver: Send + Sync {
    /// Prove the target reachable and credentialed before any resource is
    /// created. Failure aborts the run as incomplete (never green).
    async fn ensure_target(&self) -> DriverResult<()>;

    async fn create_workspace(&self, name: &str) -> DriverResult<WorkspaceHandle>;

    async fn delete_workspace(&self, id: &str) -> DriverResult<()>;

    /// Poll until `count` agents are visible under the workspace's latest
    /// build; returns elapsed seconds with each agent.
    async fn wait_agents(
        &self,
        workspace_id: &str,
        count: u32,
        timeout: Duration,
    ) -> DriverResult<(Vec<AgentHandle>, f64)>;

    /// Open an SSE stream, optionally resuming after `last_event_id`
    /// (spec 21 s.2.2 `Last-Event-ID`).
    async fn open_stream(
        &self,
        kind: StreamKind,
        resource_id: &str,
        resume: Option<&str>,
    ) -> DriverResult<StreamHandle>;

    /// Fetch one Prometheus metric by exact name.
    async fn metric(&self, name: &str) -> DriverResult<PromMetric>;

    /// Execute a configured chaos command.
    async fn run_chaos(&self, command: ChaosCommand) -> DriverResult<()>;

    /// Agent control plane availability (F1 endpoints, spec 07). `None`
    /// means the checks that need it report BLOCKED.
    fn as_agent_control(&self) -> Option<&dyn AgentControl> {
        None
    }

    /// Release one registered resource during unconditional cleanup.
    async fn release(&self, resource: &ResourceRef) -> DriverResult<()> {
        match resource.kind {
            crate::setup::ResourceKind::Workspace => match resource.id.as_deref() {
                Some(id) => self.delete_workspace(id).await,
                None => Ok(()),
            },
            _ => Ok(()),
        }
    }
}

/// F1 agent control plane and transition driving. Implemented by the fake
/// today; the live implementation lands with the R5.3 realtime endpoints.
#[async_trait]
pub trait AgentControl: Send + Sync {
    /// Establish the agent's control connection (REST/SSE heartbeat per
    /// spec 07; F1 dropped the yamux/WS RPC framing).
    async fn connect_agent(&self, agent: &AgentHandle) -> DriverResult<ConnectionHandle>;

    /// Sever one harness-held connection (simulates an agent process kill
    /// from the client side; replica kills use the chaos hook).
    async fn kill_connection(&self, conn: &ConnectionHandle) -> DriverResult<()>;

    /// Seconds until the deployment marks the agent disconnected.
    async fn wait_disconnect_detected(
        &self,
        agent: &AgentHandle,
        timeout: Duration,
    ) -> DriverResult<f64>;

    /// Seconds until the agent is reconnected and its shard rehomed.
    async fn wait_reconnect_rehome(
        &self,
        agent: &AgentHandle,
        timeout: Duration,
    ) -> DriverResult<f64>;

    /// Rows still marked connected past their disconnect timeout.
    async fn ghost_agent_rows(&self) -> DriverResult<u64>;

    /// Put one agent metadata entry through the product API.
    async fn write_agent_metadata(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
    ) -> DriverResult<()>;

    /// Seconds until a written metadata value is visible through the
    /// watch/refetch path the UI consumes.
    async fn watch_metadata_visible(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
        timeout: Duration,
    ) -> DriverResult<f64>;

    /// Drive build transitions at `rate_per_s` across `workspaces` for
    /// `duration`; returns the number actually initiated.
    async fn drive_transitions(
        &self,
        workspaces: &[WorkspaceHandle],
        rate_per_s: u32,
        duration: Duration,
    ) -> DriverResult<u64>;

    /// Publish synthetic pubsub load. Explicitly not a product
    /// notification path (C14); every result uses it must be labeled
    /// synthetic.
    async fn publish_synthetic(&self, topic: &str, count: u32, payload: &[u8]) -> DriverResult<()>;
}

// ---------------------------------------------------------------------------
// Prometheus text parsing (no network; unit-tested)
// ---------------------------------------------------------------------------

/// Parse one metric out of Prometheus text exposition format. The metric
/// name must match exactly (label braces or whitespace must follow).
#[must_use]
pub fn parse_prom_metric(text: &str, name: &str) -> Option<PromMetric> {
    let mut out = PromMetric::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix(name) else {
            continue;
        };
        let value_field = if let Some(stripped) = rest.strip_prefix('{') {
            let Some(end) = stripped.find('}') else {
                continue;
            };
            &stripped[end + 1..]
        } else if rest.starts_with(' ') || rest.starts_with('\t') {
            rest
        } else {
            continue;
        };
        let Some(token) = value_field.split_whitespace().next() else {
            continue;
        };
        let Ok(value) = token.parse::<f64>() else {
            continue;
        };
        out.total += value;
        out.values.push(value);
    }
    (!out.values.is_empty()).then_some(out)
}

// ---------------------------------------------------------------------------
// SSE frame parsing (no network; unit-tested)
// ---------------------------------------------------------------------------

/// One parsed SSE frame.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

fn parse_sse_frame(frame: &str) -> SseFrame {
    let mut out = SseFrame::default();
    for line in frame.lines() {
        if let Some(value) = line.strip_prefix("id:") {
            out.id = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("event:") {
            out.event = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("data:") {
            if !out.data.is_empty() {
                out.data.push('\n');
            }
            out.data.push_str(value.strip_prefix(' ').unwrap_or(value));
        }
        // Comment lines (`:` heartbeats) and other fields are ignored.
    }
    out
}

/// Drain complete frames (terminated by a blank line) from a growing
/// buffer, keeping the partial tail.
fn take_sse_frames(buf: &mut String) -> Vec<SseFrame> {
    let mut frames = Vec::new();
    while let Some(pos) = buf.find("\n\n") {
        let frame: String = buf.drain(..pos + 2).collect();
        let body = frame.trim_matches('\n');
        if body.trim().is_empty() {
            continue;
        }
        let frame = parse_sse_frame(body);
        // Keepalive comments (`: heartbeat`) are traffic, not events;
        // counting them as frames would corrupt gap and overlap math.
        if frame.id.is_some() || frame.event.is_some() || !frame.data.is_empty() {
            frames.push(frame);
        }
    }
    frames
}

/// Extract a server emit timestamp from an event payload when present
/// (`emitted_at`, `updated_at`, or `created_at` RFC 3339 fields).
fn frame_emitted_at(data: &str) -> Option<f64> {
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    for field in ["emitted_at", "updated_at", "created_at"] {
        if let Some(raw) = value.get(field).and_then(serde_json::Value::as_str)
            && let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw)
        {
            return Some(parsed.timestamp_millis() as f64 / 1000.0);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// FakeDriver: in-memory double for unit tests and dry-runs
// ---------------------------------------------------------------------------

/// Knobs controlling [`FakeDriver`] verdicts. Defaults keep everything
/// green with zero latencies so tests flip one knob at a time.
#[allow(clippy::struct_excessive_bools)] // each knob is an independent toggle
#[derive(Debug, Clone)]
pub struct FakeOptions {
    pub target_reachable: bool,
    pub agent_control: bool,
    pub telemetry: bool,
    pub chaos: bool,
    pub fail_create: bool,
    pub emit_gap: bool,
    pub emit_resync: bool,
    pub disconnect_detection_s: f64,
    pub rehome_s: f64,
    pub metadata_visible_s: f64,
    pub ghost_rows: u64,
    /// Millisecond RTT gauge values exposed per sample.
    pub rtt_ms: Vec<f64>,
    /// Increment added to the publish counter on each `metric` call
    /// (metadata NOTIFY-rate simulation).
    pub publish_step: f64,
    pub dropped_total: f64,
    /// Simulated rollup runs per second (exactly one per interval means
    /// `1.0 / rollup_interval_secs`).
    pub rollup_runs_per_s: f64,
    pub rollup_duration_s: f64,
}

impl Default for FakeOptions {
    fn default() -> Self {
        Self {
            target_reachable: true,
            agent_control: true,
            telemetry: true,
            chaos: true,
            fail_create: false,
            emit_gap: false,
            emit_resync: false,
            disconnect_detection_s: 1.0,
            rehome_s: 1.0,
            metadata_visible_s: 0.5,
            ghost_rows: 0,
            rtt_ms: vec![10.0, 20.0, 15.0],
            publish_step: 0.0,
            dropped_total: 0.0,
            rollup_runs_per_s: 0.0,
            rollup_duration_s: 2.0,
        }
    }
}

#[derive(Debug)]
struct FakeState {
    workspaces: AtomicU64,
    kill_generation: AtomicU64,
    publish_calls: AtomicU64,
    rollup_started: std::time::Instant,
}

/// In-memory [`LoadDriver`]/[`AgentControl`] double. No sockets are ever
/// opened; timing knobs are returned as observations without sleeping.
#[derive(Debug)]
pub struct FakeDriver {
    pub opts: FakeOptions,
    state: Arc<FakeState>,
}

impl Default for FakeDriver {
    fn default() -> Self {
        Self::new(FakeOptions::default())
    }
}

impl FakeDriver {
    #[must_use]
    pub fn new(opts: FakeOptions) -> Self {
        Self {
            opts,
            state: Arc::new(FakeState {
                workspaces: AtomicU64::new(0),
                kill_generation: AtomicU64::new(0),
                publish_calls: AtomicU64::new(0),
                rollup_started: std::time::Instant::now(),
            }),
        }
    }
}

#[async_trait]
impl LoadDriver for FakeDriver {
    async fn ensure_target(&self) -> DriverResult<()> {
        if self.opts.target_reachable {
            Ok(())
        } else {
            Err(DriverError::Transport("fake target unreachable".to_owned()))
        }
    }

    async fn create_workspace(&self, name: &str) -> DriverResult<WorkspaceHandle> {
        if self.opts.fail_create {
            return Err(DriverError::Api("fake create failure".to_owned()));
        }
        let seq = self.state.workspaces.fetch_add(1, Ordering::SeqCst);
        Ok(WorkspaceHandle {
            id: format!("fake-ws-{seq}"),
            name: name.to_owned(),
        })
    }

    async fn delete_workspace(&self, _id: &str) -> DriverResult<()> {
        Ok(())
    }

    async fn wait_agents(
        &self,
        workspace_id: &str,
        _count: u32,
        _timeout: Duration,
    ) -> DriverResult<(Vec<AgentHandle>, f64)> {
        Ok((
            vec![AgentHandle {
                id: format!("{workspace_id}-agent"),
                workspace_id: workspace_id.to_owned(),
                name: "dev".to_owned(),
            }],
            0.01,
        ))
    }

    async fn open_stream(
        &self,
        kind: StreamKind,
        resource_id: &str,
        resume: Option<&str>,
    ) -> DriverResult<StreamHandle> {
        if kind == StreamKind::Notifications {
            return Err(DriverError::Unsupported(
                "notification stream product is deferred (C14)".to_owned(),
            ));
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::clone(&self.state);
        let gap = self.opts.emit_gap;
        let resync = self.opts.emit_resync;
        // Streams carry the kill generation they were opened under; a
        // later chaos kill drops them (reopened streams resume exactly).
        let opened_generation = self.state.kill_generation.load(Ordering::SeqCst);
        let mut next_id = resume
            .and_then(|value| value.parse::<u64>().ok())
            .map_or(0, |last| last + 8);
        tokio::spawn(async move {
            let mut emitted = 0u64;
            loop {
                if tx.is_closed() {
                    return;
                }
                if state.kill_generation.load(Ordering::SeqCst) > opened_generation {
                    let _ = tx.send(Err(DriverError::Transport(
                        "fake replica killed mid-stream".to_owned(),
                    )));
                    return;
                }
                if gap && emitted == 2 {
                    next_id += 100;
                }
                let frame_event = if resync && emitted == 1 {
                    Some("resync".to_owned())
                } else {
                    None
                };
                let event = StreamEvent {
                    id: Some(next_id.to_string()),
                    event: frame_event,
                    payload: vec![b'x'; 8],
                    emitted_at: None,
                };
                next_id += 8;
                emitted += 1;
                if tx.send(Ok(event)).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let _ = resource_id;
        Ok(StreamHandle { rx })
    }

    async fn metric(&self, name: &str) -> DriverResult<PromMetric> {
        if !self.opts.telemetry {
            return Err(DriverError::Unsupported(format!(
                "fake telemetry disabled for {name}"
            )));
        }
        let metric = PromMetric {
            total: 0.0,
            values: Vec::new(),
        };
        if name.ends_with("publish_total") {
            let calls = self.state.publish_calls.fetch_add(1, Ordering::SeqCst);
            Ok(PromMetric {
                total: f64::from(u32::try_from(calls).unwrap_or(u32::MAX)) * self.opts.publish_step,
                values: vec![self.opts.publish_step],
            })
        } else if name.ends_with("dropped_total") {
            Ok(PromMetric {
                total: if self.state.kill_generation.load(Ordering::SeqCst) > 0 {
                    self.opts.dropped_total
                } else {
                    0.0
                },
                values: vec![self.opts.dropped_total],
            })
        } else if name.ends_with("rtt_ms") {
            Ok(PromMetric {
                total: self.opts.rtt_ms.iter().copied().fold(f64::MIN, f64::max),
                values: self.opts.rtt_ms.clone(),
            })
        } else if name.ends_with("rollup_runs_total") {
            let elapsed = self.state.rollup_started.elapsed().as_secs_f64();
            let total = elapsed * self.opts.rollup_runs_per_s;
            Ok(PromMetric {
                total,
                values: vec![total],
            })
        } else if name.ends_with("rehome_seconds") {
            Ok(PromMetric {
                total: self.opts.rehome_s,
                values: vec![self.opts.rehome_s],
            })
        } else if name.ends_with("ghost_rows") {
            Ok(PromMetric {
                total: self.opts.ghost_rows as f64,
                values: vec![self.opts.ghost_rows as f64],
            })
        } else if name.ends_with("duration_seconds") {
            Ok(PromMetric {
                total: self.opts.rollup_duration_s,
                values: vec![self.opts.rollup_duration_s],
            })
        } else {
            Ok(metric)
        }
    }

    async fn run_chaos(&self, _command: ChaosCommand) -> DriverResult<()> {
        if !self.opts.chaos {
            return Err(DriverError::Chaos("fake chaos disabled".to_owned()));
        }
        self.state.kill_generation.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn as_agent_control(&self) -> Option<&dyn AgentControl> {
        self.opts.agent_control.then_some(self as &dyn AgentControl)
    }
}

#[async_trait]
impl AgentControl for FakeDriver {
    async fn connect_agent(&self, agent: &AgentHandle) -> DriverResult<ConnectionHandle> {
        Ok(ConnectionHandle {
            agent_id: agent.id.clone(),
        })
    }

    async fn kill_connection(&self, _conn: &ConnectionHandle) -> DriverResult<()> {
        Ok(())
    }

    async fn wait_disconnect_detected(
        &self,
        _agent: &AgentHandle,
        _timeout: Duration,
    ) -> DriverResult<f64> {
        Ok(self.opts.disconnect_detection_s)
    }

    async fn wait_reconnect_rehome(
        &self,
        _agent: &AgentHandle,
        _timeout: Duration,
    ) -> DriverResult<f64> {
        Ok(self.opts.rehome_s)
    }

    async fn ghost_agent_rows(&self) -> DriverResult<u64> {
        Ok(self.opts.ghost_rows)
    }

    async fn write_agent_metadata(
        &self,
        _agent: &AgentHandle,
        _key: &str,
        _value: &str,
    ) -> DriverResult<()> {
        Ok(())
    }

    async fn watch_metadata_visible(
        &self,
        _agent: &AgentHandle,
        _key: &str,
        _value: &str,
        _timeout: Duration,
    ) -> DriverResult<f64> {
        Ok(self.opts.metadata_visible_s)
    }

    async fn drive_transitions(
        &self,
        _workspaces: &[WorkspaceHandle],
        rate_per_s: u32,
        duration: Duration,
    ) -> DriverResult<u64> {
        Ok(u64::from(rate_per_s) * duration.as_secs().max(1))
    }

    async fn publish_synthetic(
        &self,
        _topic: &str,
        _count: u32,
        _payload: &[u8],
    ) -> DriverResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// RestDriver: live adapter (stable admin surface + SSE per spec 21 s.2.2)
// ---------------------------------------------------------------------------

/// Live driver over the spec 02 admin API plus spec 21 s.2.2 SSE paths.
/// F1 agent control (`AgentControl`) is deliberately not implemented until
/// the R5.3 endpoint shapes land: `as_agent_control()` returns `None` so
/// affected checks report BLOCKED.
pub struct RestDriver {
    client: libredev_client::Client,
    http: reqwest::Client,
    target: TargetConfig,
    chaos: ChaosConfig,
}

impl RestDriver {
    #[must_use]
    pub fn new(
        base_url: &str,
        token: Option<&str>,
        target: TargetConfig,
        chaos: ChaosConfig,
    ) -> Self {
        let client = match token {
            Some(token) => libredev_client::Client::new(base_url, token),
            None => libredev_client::Client::anonymous(base_url),
        };
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(token) = token
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
        {
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .expect("reqwest client with default builder settings");
        Self {
            client,
            http,
            target,
            chaos,
        }
    }

    fn template_id(&self) -> DriverResult<uuid::Uuid> {
        self.target
            .template_id
            .as_deref()
            .ok_or_else(|| {
                DriverError::Unsupported("target.template_id is not configured".to_owned())
            })
            .and_then(|raw| {
                uuid::Uuid::parse_str(raw)
                    .map_err(|err| DriverError::Unsupported(format!("bad template id: {err}")))
            })
    }

    fn base_url(&self) -> String {
        self.client.base_url().to_owned()
    }

    async fn run_command(command: &[String]) -> DriverResult<()> {
        let Some((program, args)) = command.split_first() else {
            return Err(DriverError::Chaos("empty command".to_owned()));
        };
        let status = tokio::process::Command::new(program)
            .args(args)
            .status()
            .await
            .map_err(|err| DriverError::Chaos(format!("{program}: {err}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(DriverError::Chaos(format!(
                "{program} exited with {status}"
            )))
        }
    }
}

#[async_trait]
impl LoadDriver for RestDriver {
    async fn ensure_target(&self) -> DriverResult<()> {
        self.client
            .health_report()
            .await
            .map(|_| ())
            .map_err(|err| DriverError::Transport(err.to_string()))
    }

    async fn create_workspace(&self, name: &str) -> DriverResult<WorkspaceHandle> {
        let template_id = self.template_id()?;
        let workspace = self
            .client
            .create_workspace(&libredev_client::types::CreateWorkspaceRequest {
                name: name.to_owned(),
                template_id,
                template_version_id: None,
                preset_id: None,
                parameters: Vec::new(),
                autostart_schedule: None,
                ttl_ms: None,
            })
            .await
            .map_err(|err| DriverError::Api(err.to_string()))?;
        Ok(WorkspaceHandle {
            id: workspace.id.to_string(),
            name: workspace.name,
        })
    }

    async fn delete_workspace(&self, id: &str) -> DriverResult<()> {
        let Ok(id) = uuid::Uuid::parse_str(id) else {
            return Ok(()); // not a server id; nothing remote to release
        };
        self.client
            .delete_workspace(id)
            .await
            .map(|_| ())
            .map_err(|err| DriverError::Api(err.to_string()))
    }

    async fn wait_agents(
        &self,
        workspace_id: &str,
        count: u32,
        timeout: Duration,
    ) -> DriverResult<(Vec<AgentHandle>, f64)> {
        let Ok(id) = uuid::Uuid::parse_str(workspace_id) else {
            return Err(DriverError::Api(format!("bad workspace id {workspace_id}")));
        };
        let started = tokio::time::Instant::now();
        loop {
            let workspace = self
                .client
                .workspace(id)
                .await
                .map_err(|err| DriverError::Api(err.to_string()))?;
            let agents: Vec<AgentHandle> = workspace
                .latest_build
                .resources
                .iter()
                .flat_map(|resource| resource.agents.iter())
                .map(|agent| AgentHandle {
                    id: agent.id.to_string(),
                    workspace_id: workspace_id.to_owned(),
                    name: agent.name.clone(),
                })
                .collect();
            if agents.len() as u32 >= count {
                return Ok((agents, started.elapsed().as_secs_f64()));
            }
            let status = workspace.latest_build.status;
            if matches!(
                status,
                libredev_client::types::WorkspaceStatus::Failed
                    | libredev_client::types::WorkspaceStatus::Canceled
            ) {
                return Err(DriverError::Api(format!(
                    "workspace {workspace_id} build {status:?} produced no agents"
                )));
            }
            if started.elapsed() >= timeout {
                return Err(DriverError::Api(format!(
                    "workspace {workspace_id} showed {} of {count} agents within {timeout:?}",
                    agents.len()
                )));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn open_stream(
        &self,
        kind: StreamKind,
        resource_id: &str,
        resume: Option<&str>,
    ) -> DriverResult<StreamHandle> {
        let path = match kind {
            StreamKind::JobLogs => format!("/jobs/{resource_id}/logs"),
            StreamKind::AgentLogs => format!("/agents/{resource_id}/logs"),
            StreamKind::WorkspaceEvents => format!("/workspaces/{resource_id}/events"),
            StreamKind::Notifications => {
                return Err(DriverError::Unsupported(
                    "notification stream is a deferred product area (C14)".to_owned(),
                ));
            }
        };
        let url = format!("{}{}{path}", self.base_url(), libredev_client::API_PREFIX);
        let (tx, rx) = mpsc::unbounded_channel();
        let http = self.http.clone();
        let resume = resume.map(str::to_owned);
        tokio::spawn(async move {
            let mut request = http
                .get(&url)
                .header(reqwest::header::ACCEPT, "text/event-stream");
            if let Some(id) = resume {
                request = request.header("Last-Event-ID", id);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(err) => {
                    let _ = tx.send(Err(DriverError::Transport(err.to_string())));
                    return;
                }
            };
            if !response.status().is_success() {
                let _ = tx.send(Err(DriverError::Api(format!(
                    "stream {url}: HTTP {}",
                    response.status()
                ))));
                return;
            }
            let mut stream = response.bytes_stream();
            let mut buf = String::new();
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(bytes) => {
                        buf.push_str(&String::from_utf8_lossy(&bytes));
                        for frame in take_sse_frames(&mut buf) {
                            let emitted_at = frame_emitted_at(&frame.data);
                            let event = StreamEvent {
                                id: frame.id,
                                event: frame.event,
                                payload: frame.data.into_bytes(),
                                emitted_at,
                            };
                            if tx.send(Ok(event)).is_err() {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(DriverError::Transport(err.to_string())));
                        return;
                    }
                }
            }
            let _ = tx.send(Err(DriverError::Transport(
                "stream ended by server".to_owned(),
            )));
        });
        Ok(StreamHandle { rx })
    }

    async fn metric(&self, name: &str) -> DriverResult<PromMetric> {
        let url = self.target.metrics_url.as_deref().ok_or_else(|| {
            DriverError::Unsupported("target.metrics_url is not configured".to_owned())
        })?;
        let text = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|err| DriverError::Transport(err.to_string()))?
            .error_for_status()
            .map_err(|err| DriverError::Api(err.to_string()))?
            .text()
            .await
            .map_err(|err| DriverError::Transport(err.to_string()))?;
        parse_prom_metric(&text, name).ok_or_else(|| {
            DriverError::Unsupported(format!("metric `{name}` not exposed at {url}"))
        })
    }

    async fn run_chaos(&self, command: ChaosCommand) -> DriverResult<()> {
        let configured = match command {
            ChaosCommand::KillReplica { .. } => &self.chaos.kill_replica_command,
            ChaosCommand::RollingRestart => &self.chaos.rolling_restart_command,
        };
        let configured = configured.as_deref().ok_or_else(|| {
            DriverError::Chaos(
                "no [chaos] command configured for this operation; the harness never fakes a kill"
                    .to_owned(),
            )
        })?;
        Self::run_command(configured).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prom_metric_parses_exact_names_and_labels() {
        let text = "# HELP x\n# TYPE x counter\nlibredev_pubsub_publish_total 41\nlibredev_pubsub_publish_total{replica=\"a\"} 7\nlibredev_pubsub_publish_total{replica=\"b\"} 2\nlibredev_pubsub_publish_total_extra 999\nother_metric 5\n";
        let metric = parse_prom_metric(text, "libredev_pubsub_publish_total").expect("found");
        assert!((metric.total - 50.0).abs() < f64::EPSILON);
        assert_eq!(metric.values.len(), 3);
        assert!(parse_prom_metric(text, "absent_metric").is_none());
    }

    #[test]
    fn sse_frames_split_on_blank_lines_and_keep_partial_tail() {
        let mut buf =
            String::from("id: 8\ndata: {\"a\":1}\n\n: heartbeat\n\nevent: resync\ndata: x\n\nda");
        let frames = take_sse_frames(&mut buf);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id.as_deref(), Some("8"));
        assert_eq!(frames[0].data, "{\"a\":1}");
        assert_eq!(frames[1].event.as_deref(), Some("resync"));
        assert_eq!(buf, "da");
    }

    #[test]
    fn sse_multiline_data_joins_with_newline() {
        let frame = parse_sse_frame("data: one\ndata: two");
        assert_eq!(frame.data, "one\ntwo");
    }

    #[test]
    fn emitted_at_prefers_rfc3339_fields() {
        assert!(frame_emitted_at("{\"updated_at\":\"2026-12-20T00:00:00Z\"}").is_some());
        assert!(frame_emitted_at("{\"nope\":1}").is_none());
        assert!(frame_emitted_at("not json").is_none());
    }

    #[tokio::test]
    async fn fake_stream_resumes_from_last_event_id_byte_exact() {
        let driver = FakeDriver::default();
        let mut stream = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect("open");
        let mut seen: Vec<(u64, usize)> = Vec::new();
        for _ in 0..4 {
            let event = tokio::time::timeout(Duration::from_secs(2), stream.rx.recv())
                .await
                .expect("event")
                .expect("ok")
                .expect("stream");
            seen.push((
                event.id.expect("id").parse().expect("numeric"),
                event.payload.len(),
            ));
        }
        let last_id = seen.last().expect("seen").0.to_string();
        drop(stream);
        let mut resumed = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", Some(&last_id))
            .await
            .expect("resume");
        let event = tokio::time::timeout(Duration::from_secs(2), resumed.rx.recv())
            .await
            .expect("event")
            .expect("ok")
            .expect("stream");
        let next_id: u64 = event.id.expect("id").parse().expect("numeric");
        let (prev_id, prev_len) = *seen.last().expect("seen");
        // Byte-exact resume: the next offset is exactly the previous
        // offset plus the previous payload length.
        assert_eq!(next_id, prev_id + prev_len as u64);
    }
}
