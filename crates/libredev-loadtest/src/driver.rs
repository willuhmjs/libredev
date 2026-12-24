//! Driver abstraction over the deployment under test.
//!
//! Two traits isolate the endpoint shapes that are still landing with the
//! R5.3 realtime lane from the scenario logic:
//!
//! - [`LoadDriver`] covers the stable surface: health, workspace lifecycle,
//!   SSE streams over the router-mounted paths (see
//!   `reports/loadtest-log-follower-contract.md`), Prometheus telemetry, and
//!   chaos hooks.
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
use std::collections::{HashMap, VecDeque};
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
    /// Id of the build the create response carried, when it carried one.
    /// Build-log followers must key on this: the mounted log route is
    /// `/builds/{buildId}/logs` and the server resolves the build's job
    /// itself — job ids are not a route input.
    pub build_id: Option<String>,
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

/// Which SSE stream to follow. Paths are the router-mounted shapes pinned
/// by `reports/loadtest-log-follower-contract.md`; the fake driver,
/// `RestDriver`, and the contract tests must all agree on them. The legacy
/// spec-21 guesses `/jobs/{id}/logs` and `/agents/{id}/logs` are NOT
/// mounted and must never be requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// `/api/v1/builds/{buildId}/logs` (SSE by default; `Last-Event-ID`
    /// resumes strictly after the row id). `resource_id` is a build id —
    /// the route resolves the build's provisioner job server-side.
    BuildLogs,
    /// `/api/v1/agents/{agentId}/startup-logs?follow=true` (`Last-Event-ID`
    /// resumes strictly after the row id). `resource_id` is an agent id.
    AgentLogs,
    /// `/api/v1/workspaces/{id}/events` (resume by cursor).
    WorkspaceEvents,
    /// `/api/v1/admin/fleet-build-updates` (LibreDev fleet lane; resume
    /// by the delivered build id, replays strictly after it). No
    /// resource id: the stream is deployment-wide, `resource_id` is
    /// ignored. Requires site-scope workspace read; a deployment-read
    /// credential must be configured or `open_stream` fails with the
    /// 403 — an honest subscription refusal, never a fake follower.
    FleetBuildUpdates,
    /// `/api/v1/notifications/stream` (deferred product; unsupported).
    Notifications,
}

impl StreamKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BuildLogs => "build_logs",
            Self::AgentLogs => "agent_logs",
            Self::WorkspaceEvents => "workspace_events",
            Self::FleetBuildUpdates => "fleet_build_updates",
            Self::Notifications => "notifications",
        }
    }

    /// Path (relative to `/api/v1`) this kind follows, or `None` for the
    /// deferred notification product. This is the single source of truth for
    /// request construction; contract tests pin it against the server
    /// router's mounted surface.
    #[must_use]
    pub fn request_path(self, resource_id: &str) -> Option<String> {
        match self {
            Self::BuildLogs => Some(format!("/builds/{resource_id}/logs")),
            Self::AgentLogs => Some(format!("/agents/{resource_id}/startup-logs?follow=true")),
            Self::WorkspaceEvents => Some(format!("/workspaces/{resource_id}/events")),
            Self::FleetBuildUpdates => Some("/admin/fleet-build-updates".to_owned()),
            Self::Notifications => None,
        }
    }
}

/// One SSE event delivered by a followed stream.
#[derive(Debug, Clone)]
pub struct StreamEvent {
    /// SSE `id:` field. On the log routes this is the database row id: a
    /// monotonically increasing resume cursor, deliberately NOT a byte
    /// offset (ids skip whenever any other row in the shared table commits).
    pub id: Option<String>,
    /// SSE `event:` field; `Some("resync")` marks a server Dropped signal.
    pub event: Option<String>,
    pub payload: Vec<u8>,
    /// Server emit timestamp (unix seconds) when the payload carries one.
    pub emitted_at: Option<f64>,
    /// Per-source payload sequence when the route's payload exposes one.
    /// Row ids resume; only a per-source sequence (or a known fixture) can
    /// prove payload completeness independently of id arithmetic.
    pub seq: Option<u64>,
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
    /// (the routes' `Last-Event-ID` row-id cursor).
    ///
    /// Contract: `Ok` is returned only after the target's response head
    /// arrived and validated as `2xx` + `text/event-stream`. A driver that
    /// answers `Ok` before validating the response lets scenarios count a
    /// rejected request (a 404 on an unmounted path, a 401, even a JSON
    /// page answered where SSE was required) as a connected follower.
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

/// Extract the per-source payload sequence (`seq`) from an event payload
/// when the stream exposes one. This is what payload-completeness checks
/// consume; row-id cursors say nothing about lost payloads.
fn frame_seq(data: &str) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_str(data).ok()?;
    value.get("seq").and_then(serde_json::Value::as_u64)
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
    /// Payload loss: the row that would carry per-source sequence `4` is
    /// never committed on any log source, so payload continuity breaks
    /// while row-id cursor continuity stays clean (row ids skip anyway).
    pub emit_gap: bool,
    /// At-least-once duplication: a stream opened with a resume cursor
    /// re-delivers the row AT the cursor once, which every cursor check
    /// (resume, monotonicity, duplicates) must catch.
    pub emit_duplicate: bool,
    /// Unmounted-route simulation: every `open_stream` fails with an
    /// HTTP 404 before a handle exists, so no follower may count as
    /// connected.
    pub stream_http_fail: bool,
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
            emit_duplicate: false,
            stream_http_fail: false,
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
    /// In-memory analogues of the server log tables, keyed
    /// `"<kind>:<resource_id>"`; streams opened against one resource share
    /// the same rows, so followers cannot pass by reading private streams.
    sources: std::sync::Mutex<HashMap<String, Arc<FakeLogSource>>>,
}

impl FakeState {
    fn log_source(&self, key: &str) -> Arc<FakeLogSource> {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = sources.get(key) {
            return Arc::clone(existing);
        }
        let source = Arc::new(FakeLogSource::default());
        sources.insert(key.to_owned(), Arc::clone(&source));
        source
    }
}

/// One committed row of a [`FakeLogSource`]: a database row id (resume
/// cursor only), the per-source payload sequence the completeness checks
/// consume, and the JSON payload itself.
#[derive(Debug, Clone)]
struct FakeRow {
    id: u64,
    seq: u64,
    created_at: f64,
    payload: Vec<u8>,
}

/// Shared row stream for one `(kind, resource_id)` pair. Row ids mimic a
/// real table sequence: they only ever increase and are never consecutive
/// for a single source, because other sources' inserts consume ids
/// (`fake_row_step`), exactly like `workspace_agent_logs` and
/// `provisioner_job_logs` on the server.
#[derive(Debug)]
struct FakeLogSource {
    state: std::sync::Mutex<FakeLogSourceState>,
    /// Bumped once per committed row; followers park on it (a `watch`
    /// keeps the newest value, so a wake can never be lost).
    version: tokio::sync::watch::Sender<u64>,
    producer_running: AtomicU64,
}

impl Default for FakeLogSource {
    fn default() -> Self {
        let (version, _) = tokio::sync::watch::channel(0_u64);
        Self {
            state: std::sync::Mutex::new(FakeLogSourceState::default()),
            version,
            producer_running: AtomicU64::new(0),
        }
    }
}

#[derive(Debug)]
struct FakeLogSourceState {
    rows: VecDeque<FakeRow>,
    /// Next id the sequence hands out. Starts well off zero and only ever
    /// advances by [`fake_row_step`].
    next_row_id: u64,
    next_seq: u64,
    /// Live followers; the producer commits rows while at least one stream
    /// watches this source.
    followers: usize,
}

impl Default for FakeLogSourceState {
    fn default() -> Self {
        Self {
            rows: VecDeque::new(),
            next_row_id: 1_000,
            next_seq: 1,
            followers: 0,
        }
    }
}

/// Id step for one committed row: 3..=13, deterministic (no RNG), and
/// never 1 — a real per-table sequence hands out ids to every writer, so
/// consecutive per-source ids are the anomaly, not the rule.
const fn fake_row_step(seq: u64) -> u64 {
    3 + (seq % 11)
}

/// Cap on retained fake rows so long dry-runs stay bounded; resume from a
/// pruned cursor just replays from the oldest live row.
const FAKE_LOG_RETENTION: usize = 100_000;

/// Kind-appropriate JSON payload: mirrors the product wire shapes
/// (`AgentLog`, `JobLog`, workspace event frames) plus the fake's exposed
/// per-source `seq` that payload-continuity checks consume.
fn fake_row_payload(kind: StreamKind, resource_id: &str, row_id: u64, seq: u64) -> Vec<u8> {
    let created_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let payload = match kind {
        StreamKind::AgentLogs => serde_json::json!({
            "id": row_id,
            "created_at": created_at,
            "level": "info",
            "output": format!("startup line {seq} for {resource_id}"),
            "source_id": "00000000-0000-0000-0000-000000000000",
            "seq": seq,
        }),
        StreamKind::BuildLogs => serde_json::json!({
            "id": row_id,
            "created_at": created_at,
            "source": "provisioner",
            "level": "info",
            "stage": "apply",
            "output": format!("build step {seq} for {resource_id}"),
            "seq": seq,
        }),
        StreamKind::WorkspaceEvents => serde_json::json!({
            "id": row_id,
            "created_at": created_at,
            "kind": "workspace_updated",
            "workspace_id": resource_id,
            "seq": seq,
        }),
        // The fleet lane's fake double mirrors the real frame shape
        // (build-view facts + per-source `seq`), so the consumer's field
        // validation is exercised against the same contract.
        StreamKind::FleetBuildUpdates => {
            let next_row = row_id + 1;
            serde_json::json!({
                "id": format!("00000000-0000-7000-8000-{row_id:012x}"),
                "workspace_id": format!("00000000-0000-7000-8000-{seq:012x}"),
                "workspace_name": format!("ws-{resource_id}"),
                "build_number": seq,
                "transition": "start",
                "reason": "initiator",
                "job": {
                    "id": format!("00000000-0000-7000-8000-{next_row:012x}"),
                    "status": "running",
                    "created_at": created_at.as_str(),
                },
                "status": "running",
                "created_at": created_at.as_str(),
                "updated_at": created_at.as_str(),
                "seq": seq,
            })
        }
        StreamKind::Notifications => serde_json::json!({
            "id": row_id,
            "created_at": created_at,
            "seq": seq,
        }),
    };
    payload.to_string().into_bytes()
}

/// Drops one follower registration when its pump task ends.
struct FollowGuard {
    source: Arc<FakeLogSource>,
}

impl Drop for FollowGuard {
    fn drop(&mut self) {
        self.source
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .followers -= 1;
    }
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
                sources: HashMap::new(),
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
            // The create response carries the initial build; log followers
            // key the mounted `/builds/{buildId}/logs` route on it.
            build_id: Some(format!("fake-ws-{seq}-build")),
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
        let path = kind.request_path(resource_id).ok_or_else(|| {
            DriverError::Unsupported("notification stream product is deferred (C14)".to_owned())
        })?;
        if self.opts.stream_http_fail {
            // Unmounted-route simulation: the response head answers 404
            // before any stream exists, so `open_stream` fails and no
            // caller may count a connected follower.
            return Err(DriverError::Api(format!("stream {path}: HTTP 404 Not Found")));
        }
        let source = self.state.log_source(&format!("{}:{resource_id}", kind.as_str()));
        let cursor = resume
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        // Subscribe before registering the follower; the watch keeps the
        // newest version, so no committed row can slip between the two.
        let mut version_rx = source.version.subscribe();
        source
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .followers += 1;
        let (tx, rx) = mpsc::unbounded_channel();
        let state = Arc::clone(&self.state);
        let gap = self.opts.emit_gap;
        let resync = self.opts.emit_resync;
        let duplicate_on_resume = self.opts.emit_duplicate && resume.is_some();
        // Streams carry the kill generation they were opened under; a
        // later chaos kill drops them (reopened streams resume exactly).
        let opened_generation = self.state.kill_generation.load(Ordering::SeqCst);

        // One producer per source commits rows while any follower watches.
        if source
            .producer_running
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let producer = Arc::clone(&source);
            let producer_resource = resource_id.to_owned();
            tokio::spawn(async move {
                loop {
                    let idle = {
                        let mut log = producer
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if log.followers == 0 {
                            true
                        } else {
                            let mut seq = log.next_seq;
                            // Payload loss simulation: the row that would
                            // carry sequence 4 never commits. Row ids still
                            // advance (the sequence is burned), exactly like
                            // a rolled-back insert on the real table.
                            if gap && seq == 4 {
                                seq += 1;
                            }
                            log.next_seq = seq + 1;
                            log.next_row_id += fake_row_step(seq);
                            let row_id = log.next_row_id;
                            let created_at =
                                chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
                            let payload =
                                fake_row_payload(kind, &producer_resource, row_id, seq);
                            log.rows.push_back(FakeRow {
                                id: row_id,
                                seq,
                                created_at,
                                payload,
                            });
                            if log.rows.len() > FAKE_LOG_RETENTION {
                                log.rows.pop_front();
                            }
                            let _ = producer.version.send(seq);
                            false
                        }
                    };
                    if idle {
                        producer.producer_running.store(0, Ordering::SeqCst);
                        // A follower may have registered while the flag
                        // cleared; re-check and re-claim if so.
                        let still_idle = producer
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .followers
                            == 0;
                        if still_idle {
                            return;
                        }
                        if producer
                            .producer_running
                            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_err()
                        {
                            return;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            });
        }

        tokio::spawn(async move {
            // Unregisters this follower when the pump ends on any path.
            let _guard = FollowGuard {
                source: Arc::clone(&source),
            };
            let mut row_cursor = cursor;
            let mut delivered = 0u64;
            // At-least-once simulation: after a resume, re-deliver the row
            // AT the cursor once before continuing past it. Every cursor
            // check (resume strictly-after, monotonicity, duplicates) has
            // to flag this; byte arithmetic could not even see it.
            if duplicate_on_resume {
                let replay = source
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rows
                    .iter()
                    .rev()
                    .find(|row| row.id == cursor)
                    .cloned();
                if let Some(row) = replay
                    && tx
                        .send(Ok(StreamEvent {
                            id: Some(row.id.to_string()),
                            event: None,
                            payload: row.payload,
                            emitted_at: Some(row.created_at),
                            seq: Some(row.seq),
                        }))
                        .is_err()
                {
                    return;
                }
            }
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
                let batch: Vec<FakeRow> = {
                    let log = source
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    log.rows.iter().filter(|row| row.id > row_cursor).cloned().collect()
                };
                for row in batch {
                    if resync && delivered == 1 {
                        // A Dropped signal carries no row id: it is a
                        // control frame, never continuity evidence.
                        if tx
                            .send(Ok(StreamEvent {
                                id: None,
                                event: Some("resync".to_owned()),
                                payload: br#"{"reason":"backend"}"#.to_vec(),
                                emitted_at: None,
                                seq: None,
                            }))
                            .is_err()
                        {
                            return;
                        }
                    }
                    row_cursor = row.id;
                    delivered += 1;
                    let event = StreamEvent {
                        id: Some(row.id.to_string()),
                        event: None,
                        payload: row.payload,
                        emitted_at: Some(row.created_at),
                        seq: Some(row.seq),
                    };
                    if tx.send(Ok(event)).is_err() {
                        return;
                    }
                }
                if version_rx.changed().await.is_err() {
                    return;
                }
            }
        });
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
                variable_values: None,
                autostart_schedule: None,
                ttl_ms: None,
                secrets: Vec::new(),
            })
            .await
            .map_err(|err| DriverError::Api(err.to_string()))?;
        Ok(WorkspaceHandle {
            id: workspace.id.to_string(),
            name: workspace.name,
            // Keep the build id: the mounted log route is
            // `/builds/{buildId}/logs`, and job ids are never a route input.
            build_id: workspace
                .latest_build
                .as_ref()
                .map(|build| build.id.to_string()),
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
            let latest = workspace.latest_build.as_ref();
            let agents: Vec<AgentHandle> = latest
                .into_iter()
                .flat_map(|build| build.resources.iter())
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
            let status = latest.map(|build| build.status);
            if matches!(
                status,
                Some(
                    libredev_client::types::WorkspaceStatus::Failed
                        | libredev_client::types::WorkspaceStatus::Canceled
                )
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
        let path = kind.request_path(resource_id).ok_or_else(|| {
            DriverError::Unsupported(
                "notification stream is a deferred product area (C14)".to_owned(),
            )
        })?;
        let url = format!("{}{}{path}", self.base_url(), libredev_client::API_PREFIX);
        let mut request = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(id) = resume {
            request = request.header("Last-Event-ID", id);
        }
        // Await and validate the response head BEFORE handing out a
        // handle: an unmounted path, an auth rejection, or a JSON page
        // answered where SSE is required must fail `open_stream` itself,
        // never surface later as a "connected" follower with no events.
        let response = request
            .send()
            .await
            .map_err(|err| DriverError::Transport(format!("stream {path}: {err}")))?;
        let status = response.status();
        if !status.is_success() {
            return Err(DriverError::Api(format!("stream {path}: HTTP {status}")));
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        if !content_type.starts_with("text/event-stream") {
            return Err(DriverError::Api(format!(
                "stream {path}: expected text/event-stream, got `{content_type}`"
            )));
        }
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut stream = response.bytes_stream();
            let mut buf = String::new();
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(bytes) => {
                        buf.push_str(&String::from_utf8_lossy(&bytes));
                        for frame in take_sse_frames(&mut buf) {
                            let emitted_at = frame_emitted_at(&frame.data);
                            let seq = frame_seq(&frame.data);
                            let event = StreamEvent {
                                id: frame.id,
                                event: frame.event,
                                payload: frame.data.into_bytes(),
                                emitted_at,
                                seq,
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
    async fn fake_streams_carry_realistic_row_ids_and_json_payloads() {
        let driver = FakeDriver::default();
        let mut stream = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect("open");
        let frames = collect_frames(&mut stream, 6).await;
        for index in 1..frames.len() {
            let (prev, _, _) = frames[index - 1];
            let (next, len, _) = frames[index];
            assert!(next > prev, "row ids must increase: {prev} -> {next}");
            assert!(
                next - prev >= 2,
                "shared-table sequences skip ids; {prev} -> {next} is consecutive"
            );
            assert_ne!(
                next - prev,
                u64::try_from(len).expect("len fits u64"),
                "row-id steps are not payload byte offsets"
            );
        }
        let seqs: Vec<u64> = frames
            .iter()
            .map(|(_, _, seq)| seq.expect("fake payloads expose a per-source sequence"))
            .collect();
        assert_eq!(seqs, (1..=6).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn fake_build_log_stream_emits_job_log_shaped_payloads() {
        let driver = FakeDriver::default();
        let mut stream = driver
            .open_stream(StreamKind::BuildLogs, "build-9", None)
            .await
            .expect("open");
        for _ in 0..3 {
            let event = tokio::time::timeout(Duration::from_secs(2), stream.rx.recv())
                .await
                .expect("event")
                .expect("open")
                .expect("stream");
            let value: serde_json::Value = serde_json::from_slice(&event.payload).expect("json");
            assert_eq!(value["stage"], "apply");
            assert_eq!(value["source"], "provisioner");
            assert!(value["id"].is_i64(), "row id rides the payload too");
            assert!(event.seq.is_some(), "per-source seq rides the event");
        }
    }

    #[tokio::test]
    async fn fake_stream_resumes_strictly_after_the_row_id_cursor() {
        let driver = FakeDriver::default();
        let mut stream = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect("open");
        let seen = collect_frames(&mut stream, 4).await;
        let (last_id, last_len, _) = *seen.last().expect("seen");
        drop(stream);
        let mut resumed = driver
            .open_stream(
                StreamKind::AgentLogs,
                "agent-1",
                Some(&last_id.to_string()),
            )
            .await
            .expect("resume");
        let (next_id, next_len, next_seq) = collect_frames(&mut resumed, 1).await[0];
        // Row ids are resume cursors, not byte offsets: resume must land
        // strictly after the cursor, and the step has no relationship to
        // any payload length.
        assert!(next_id > last_id, "resume must skip the cursor row");
        assert_ne!(next_id, last_id + last_len as u64);
        let _ = next_len;
        assert!(next_seq.is_some());
    }

    #[tokio::test]
    async fn fake_resume_replays_the_cursor_row_once_when_armed() {
        let options = FakeOptions {
            emit_duplicate: true,
            ..FakeOptions::default()
        };
        let driver = FakeDriver::new(options);
        let mut stream = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect("open");
        let seen = collect_frames(&mut stream, 3).await;
        let (last_id, _, _) = *seen.last().expect("seen");
        drop(stream);
        let mut resumed = driver
            .open_stream(
                StreamKind::AgentLogs,
                "agent-1",
                Some(&last_id.to_string()),
            )
            .await
            .expect("resume");
        let (first, _, seq) = collect_frames(&mut resumed, 1).await[0];
        // The armed duplicate: the row AT the cursor rides again. Cursor
        // continuity analysis must flag it; byte arithmetic could not.
        assert_eq!(first, last_id);
        assert!(seq.is_some());
    }

    #[tokio::test]
    async fn fake_http_failure_before_open_yields_no_handle() {
        let options = FakeOptions {
            stream_http_fail: true,
            ..FakeOptions::default()
        };
        let driver = FakeDriver::new(options);
        let error = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect_err("unmounted route must fail before any handle");
        assert!(
            matches!(&error, DriverError::Api(detail) if detail.contains("404")),
            "{error}"
        );
    }

    #[tokio::test]
    async fn fake_gap_knob_breaks_payload_sequences_not_row_monotonicity() {
        let options = FakeOptions {
            emit_gap: true,
            ..FakeOptions::default()
        };
        let driver = FakeDriver::new(options);
        let mut stream = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect("open");
        let frames = collect_frames(&mut stream, 6).await;
        let seqs: Vec<u64> = frames.iter().map(|(_, _, seq)| seq.expect("seq")).collect();
        // Sequence 4 never commits; row ids keep climbing regardless.
        assert!(!seqs.contains(&4), "payload loss expected, got {seqs:?}");
        for index in 1..frames.len() {
            assert!(frames[index].0 > frames[index - 1].0);
        }
    }

    async fn collect_frames(
        stream: &mut StreamHandle,
        count: usize,
    ) -> Vec<(u64, usize, Option<u64>)> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            let event = tokio::time::timeout(Duration::from_secs(2), stream.rx.recv())
                .await
                .expect("event")
                .expect("open")
                .expect("stream");
            out.push((
                event
                    .id
                    .as_deref()
                    .and_then(|id| id.parse::<u64>().ok())
                    .expect("row id"),
                event.payload.len(),
                event.seq,
            ));
        }
        out
    }

    #[test]
    fn stream_paths_are_the_mounted_routes() {
        assert_eq!(
            StreamKind::BuildLogs.request_path("build-9").as_deref(),
            Some("/builds/build-9/logs")
        );
        assert_eq!(
            StreamKind::AgentLogs.request_path("agent-1").as_deref(),
            Some("/agents/agent-1/startup-logs?follow=true")
        );
        assert_eq!(
            StreamKind::WorkspaceEvents.request_path("ws-1").as_deref(),
            Some("/workspaces/ws-1/events")
        );
        assert_eq!(StreamKind::Notifications.request_path("n"), None);
        // The old guesses were never mounted; they must not come back.
        for kind in [
            StreamKind::BuildLogs,
            StreamKind::AgentLogs,
            StreamKind::WorkspaceEvents,
        ] {
            let path = kind.request_path("x").expect("mounted");
            assert!(!path.contains("/jobs/"), "{path} requests an unmounted route");
            assert_ne!(path, "/agents/x/logs", "unmounted legacy agent log path");
        }
    }

    // -- RestDriver request/response contract against a wire-level double --

    /// Accept one HTTP request, capture its head, and answer with
    /// `response`; returns the base URL and the captured request head.
    async fn spawn_http_once(response: &'static [u8]) -> (String, Arc<std::sync::Mutex<String>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let sink = Arc::clone(&captured);
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut byte)).await {
                    Ok(Ok(1)) => head.push(byte[0]),
                    _ => break,
                }
            }
            *sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                String::from_utf8_lossy(&head).into_owned();
            let _ = socket.write_all(response).await;
            // Hold the connection so a streaming client can read the body
            // before the socket closes.
            tokio::time::sleep(Duration::from_secs(2)).await;
            let _ = socket.shutdown().await;
        });
        (format!("http://{addr}"), captured)
    }

    fn rest_driver(base_url: &str) -> RestDriver {
        RestDriver::new(
            base_url,
            None,
            crate::config::TargetConfig::default(),
            crate::config::ChaosConfig::default(),
        )
    }

    fn captured_request(captured: &Arc<std::sync::Mutex<String>>) -> String {
        captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[tokio::test]
    async fn rest_driver_follows_mounted_agent_startup_logs_path() {
        let (base_url, captured) = spawn_http_once(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\nid: 7004\ndata: {\"id\":7004,\"seq\":2,\"output\":\"line\"}\n\n",
        )
        .await;
        let driver = rest_driver(&base_url);
        let mut stream = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect("validated 2xx event-stream opens");
        let head = captured_request(&captured).to_ascii_lowercase();
        assert!(
            head.contains("get /api/v1/agents/agent-1/startup-logs?follow=true"),
            "mounted startup-logs path expected, got: {head}"
        );
        assert!(head.contains("accept: text/event-stream"));
        let event = tokio::time::timeout(Duration::from_secs(2), stream.rx.recv())
            .await
            .expect("event")
            .expect("open")
            .expect("stream");
        assert_eq!(event.id.as_deref(), Some("7004"));
        assert_eq!(event.seq, Some(2));
    }

    #[tokio::test]
    async fn rest_driver_follows_build_logs_by_build_id_with_resume_cursor() {
        let (base_url, captured) = spawn_http_once(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n: ping\n\n",
        )
        .await;
        let driver = rest_driver(&base_url);
        let _stream = driver
            .open_stream(StreamKind::BuildLogs, "build-9", Some("7004"))
            .await
            .expect("validated open");
        let head = captured_request(&captured).to_ascii_lowercase();
        assert!(
            head.contains("get /api/v1/builds/build-9/logs"),
            "build id (never a job id) keys the route, got: {head}"
        );
        assert!(
            !head.contains("/jobs/"),
            "the unmounted /jobs/{id}/logs path must never be requested: {head}"
        );
        assert!(head.contains("last-event-id: 7004"));
    }

    #[tokio::test]
    async fn rest_driver_fails_before_open_on_error_status() {
        let (base_url, _captured) = spawn_http_once(
            b"HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\ncontent-length: 0\r\n\r\n",
        )
        .await;
        let driver = rest_driver(&base_url);
        let error = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect_err("a 404 must fail open_stream, not a later event");
        assert!(matches!(&error, DriverError::Api(detail) if detail.contains("404")), "{error}");
    }

    #[tokio::test]
    async fn rest_driver_fails_before_open_on_json_page_response() {
        // The startup-logs route's default JSON page: a follower that asked
        // for SSE must reject it instead of parsing JSON as frames.
        let (base_url, _captured) = spawn_http_once(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n[]",
        )
        .await;
        let driver = rest_driver(&base_url);
        let error = driver
            .open_stream(StreamKind::AgentLogs, "agent-1", None)
            .await
            .expect_err("a JSON page is not an SSE stream");
        assert!(
            matches!(&error, DriverError::Api(detail) if detail.contains("text/event-stream")),
            "{error}"
        );
    }

    #[test]
    fn frame_seq_reads_the_per_source_sequence() {
        assert_eq!(frame_seq(r#"{"seq":7}"#), Some(7));
        assert_eq!(frame_seq(r#"{"id":7004,"output":"x"}"#), None);
        assert_eq!(frame_seq("not json"), None);
    }
}
