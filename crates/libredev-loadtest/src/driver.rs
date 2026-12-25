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
//!   transition driver. [`RestDriver`] implements it over the mounted
//!   product surface: the harness obtains an agent credential through
//!   `GET /workspaces/{id}/external-agent/{name}/credentials` (the only
//!   route that hands out the build-scoped token), drives the real
//!   hello/heartbeat/close epoch protocol, and reads connectivity and
//!   metadata back through `GET /agents/{id}` and the real
//!   `/agents/{id}/metadata/watch` projection — never from sleeps. The fake's
//!   capability knob can still return `None`; scenarios then report those
//!   checks `BLOCKED` instead of inventing behavior. When a live
//!   dependency is genuinely missing (no readable agent credential, no
//!   telemetry endpoint), the driver answers `DriverError::Unsupported`
//!   with the reason and the scenario blocks that check honestly.
//!
//! [`FakeDriver`] is an in-memory double used by the unit tests and for
//! harness dry-runs; it never touches the network.

use crate::config::{ChaosConfig, TargetConfig};
use crate::setup::ResourceRef;
use async_trait::async_trait;
use futures_util::StreamExt as _;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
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

fn error_with_context(err: DriverError, context: &str) -> DriverError {
    match err {
        DriverError::Api(reason) => DriverError::Api(format!("{context}: {reason}")),
        DriverError::Transport(reason) => {
            DriverError::Transport(format!("{context}: {reason}"))
        }
        DriverError::Unsupported(reason) => {
            DriverError::Unsupported(format!("{context}: {reason}"))
        }
        DriverError::Chaos(reason) => DriverError::Chaos(format!("{context}: {reason}")),
    }
}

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
    /// Harness session generation: bumped every time a connect or a
    /// reconnect registers a new epoch for the same agent.
    /// [`AgentControl::kill_connection`] only severs the session whose
    /// generation matches the handle, so a stale handle can never tear
    /// down a newer, live connection.
    pub generation: u64,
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
    /// `/api/v1/agents/{agentId}/metadata/watch` — the wake-driven
    /// metadata projection the UI consumes (`agent_metadata` pubsub topic,
    /// refetch-on-wake; the full set replays, so no resume input). Used by
    /// the synthetic fanout flow as the real subscriber side; `resource_id`
    /// is an agent id.
    MetadataWatch,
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
            Self::MetadataWatch => "metadata_watch",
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
            Self::MetadataWatch => Some(format!("/agents/{resource_id}/metadata/watch")),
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

/// Live SSE follower; dropping the handle aborts the follow task and closes
/// its response socket. The bounded channel applies backpressure instead of
/// allowing a fast endpoint to grow harness memory without limit.
#[derive(Debug)]
pub struct StreamHandle {
    pub rx: mpsc::Receiver<DriverResult<StreamEvent>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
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

    /// Release every harness-held agent control session (graceful close,
    /// heartbeat tasks torn down). The fake has no sessions; the live
    /// driver drains its registry. [`crate::run::run`] calls this on the
    /// unconditional teardown path so no session, task, or socket
    /// outlives the run on the success, error, or time-budget paths.
    async fn release_agent_sessions(&self) -> DriverResult<()> {
        Ok(())
    }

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

/// F1 agent control plane and transition driving. The fake returns its
/// knobs; [`RestDriver`] drives the mounted product surface with an
/// explicit, harness-owned connection/kill lifecycle (see the
/// `RestDriver` section and `reports/loadtest-live-agent-control.md`).
/// Every observation must come from real product state; a missing
/// dependency is an `Unsupported` error carrying the reason, never a
/// fabricated measurement.
#[async_trait]
pub trait AgentControl: Send + Sync {
    /// Establish the agent's control connection (REST/SSE heartbeat per
    /// spec 07; F1 dropped the yamux/WS RPC framing). The implementation
    /// must hold the session open (lease renewal) until it is killed or
    /// the driver is released, and must not leak the session, its tasks,
    /// or its sockets on any path.
    async fn connect_agent(&self, agent: &AgentHandle) -> DriverResult<ConnectionHandle>;

    /// Sever one harness-held connection (simulates an agent process kill
    /// from the client side; replica kills use the chaos hook). The kill
    /// is abrupt on purpose: no graceful close, so the deployment must
    /// detect the disconnect from its own liveness state.
    async fn kill_connection(&self, conn: &ConnectionHandle) -> DriverResult<()>;

    /// Seconds until the deployment marks the agent disconnected. The
    /// wait must observe the deployment's actual connection state (the
    /// derived agent row status or the agent-events watch), not a sleep.
    async fn wait_disconnect_detected(
        &self,
        agent: &AgentHandle,
        timeout: Duration,
    ) -> DriverResult<f64>;

    /// Reconnect the agent (a fresh hello epoch plus held lease) and
    /// return the seconds until the deployment shows it connected and its
    /// shard rehomed, together with the handle of the NEW session so the
    /// caller can churn it again without racing a stale generation.
    async fn wait_reconnect_rehome(
        &self,
        agent: &AgentHandle,
        timeout: Duration,
    ) -> DriverResult<(f64, ConnectionHandle)>;

    /// Rows still marked connected past their disconnect timeout.
    async fn ghost_agent_rows(&self) -> DriverResult<u64>;

    /// Put one agent metadata entry through the product API
    /// (`POST /api/v1/agent/metadata`, agent-token authenticated).
    async fn write_agent_metadata(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
    ) -> DriverResult<()>;

    /// Seconds until a written metadata value is visible through the
    /// watch/refetch path the UI consumes. The wait must observe the
    /// product's metadata projection, not a sleep.
    async fn watch_metadata_visible(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
        timeout: Duration,
    ) -> DriverResult<f64>;

    /// Drive real build transitions at `rate_per_s` across `workspaces` for
    /// `duration`; returns the number actually accepted. Participant count,
    /// duration, in-flight requests, total messages, and drain time are capped;
    /// any failed request makes the call fail instead of hiding partial loss.
    async fn drive_transitions(
        &self,
        workspaces: &[WorkspaceHandle],
        rate_per_s: u32,
        duration: Duration,
    ) -> DriverResult<u64>;

    /// Publish synthetic pubsub load through the REAL publish path: each
    /// message is one `POST /api/v1/agent/metadata` report through the
    /// agent's own credential, which commits and wakes the product
    /// pubsub (`agent_metadata` topic) exactly like any collector report.
    /// The content is synthetic — explicitly not a product notification
    /// path (C14) — so every result using it must be labeled synthetic.
    /// Returns the number of messages actually published; `count` is
    /// clamped to [`MAX_SYNTHETIC_MESSAGES`]. Each complete value, including
    /// its message suffix, fits [`MAX_SYNTHETIC_PAYLOAD_BYTES`], and the call
    /// has a hard overall deadline. Subscribers measure actual watch frames;
    /// publish success alone is not fanout evidence.
    async fn publish_synthetic(
        &self,
        agent: &AgentHandle,
        count: u32,
        payload: &[u8],
    ) -> DriverResult<u64>;
}

/// Poll cadence for every live wait (bounded; waits also carry caller
/// deadlines so no poll loop can hang a scenario).
pub const AGENT_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Hard bound for one finite agent-API exchange, including its response body.
pub const AGENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound applied even when a caller supplies an excessive wait budget.
pub const MAX_AGENT_WAIT: Duration = Duration::from_secs(120);
/// Upper participant bound shared by live waits and scenario fan-out.
pub const MAX_SCENARIO_PARTICIPANTS: u32 = 1_000;
/// Maximum simultaneously registered harness-owned agent epochs.
pub const MAX_HARNESS_AGENT_SESSIONS: usize = MAX_SCENARIO_PARTICIPANTS as usize;
/// Outer bound for unconditional session teardown in the run pipeline.
pub const AGENT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded read cap for one agent-API JSON response or SSE event buffer.
const AGENT_RESPONSE_CAP: usize = 1024 * 1024;
const STREAM_BUFFER_CAP: usize = 2 * AGENT_RESPONSE_CAP;
const STREAM_CHANNEL_CAPACITY: usize = 64;
/// Maximum frames one metadata-visibility wait will inspect.
const MAX_METADATA_WATCH_EVENTS: usize = 128;
/// Storage-comfortable bound for one synthetic metadata value, including its
/// harness suffix. The suffix is never allowed to push the value over cap.
pub const MAX_SYNTHETIC_PAYLOAD_BYTES: usize = 1024;
/// Hard cap on synthetic messages one publish may drive.
pub const MAX_SYNTHETIC_MESSAGES: u32 = 2_000;
/// Hard cap on concurrent synthetic fanout subscribers the harness opens.
pub const MAX_SYNTHETIC_WATCHERS: usize = 8;
/// Overall bound for one synthetic publish call.
const SYNTHETIC_PUBLISH_TIMEOUT: Duration = Duration::from_secs(60);
/// Participant and message bounds for the live transition pump.
pub const MAX_TRANSITION_PARTICIPANTS: usize = 256;
pub const MAX_TRANSITION_MESSAGES: u64 = 10_000;
/// In-flight build-transition requests the live driver keeps outstanding.
const MAX_TRANSITION_INFLIGHT: usize = 32;
/// Minimum pacing tick for `drive_transitions` (guards absurd rates).
const MIN_TRANSITION_TICK: Duration = Duration::from_millis(5);
/// Bound for draining already-issued transition requests after the pump stops.
const TRANSITION_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// External chaos commands are killed and reaped if they exceed this bound.
const CHAOS_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum metadata entries accepted in one watch frame.
const MAX_METADATA_ENTRIES: usize = 256;
/// Harness request bounds for one real metadata report.
const MAX_METADATA_KEY_BYTES: usize = 128;
const MAX_METADATA_VALUE_BYTES: usize = 4 * 1024;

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

/// Byte-buffer counterpart used by the live socket task. Partial UTF-8
/// codepoints remain buffered until a complete frame arrives; malformed
/// complete frames are honest protocol errors rather than lossy replacements.
fn take_sse_byte_frames(buf: &mut Vec<u8>) -> DriverResult<Vec<SseFrame>> {
    let mut frames = Vec::new();
    while let Some(pos) = buf.windows(2).position(|window| window == b"\n\n") {
        let frame: Vec<u8> = buf.drain(..pos + 2).collect();
        let frame = std::str::from_utf8(&frame)
            .map_err(|err| DriverError::Api(format!("SSE frame was not UTF-8: {err}")))?;
        let body = frame.trim_matches('\n');
        if body.trim().is_empty() {
            continue;
        }
        let frame = parse_sse_frame(body);
        if frame.id.is_some() || frame.event.is_some() || !frame.data.is_empty() {
            frames.push(frame);
        }
    }
    Ok(frames)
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
    /// Deliver payloads WITHOUT a per-source `seq` (the real product's
    /// `AgentLog`/`JobLog` shape). Payload-completeness checks must go
    /// BLOCKED with the sequence reason on this knob — proving the
    /// harness never substitutes row-id arithmetic for a real sequence.
    pub omit_payload_seq: bool,
    /// The agent control plane answers `Unsupported` with a reason
    /// (simulates a deployment whose agent credential/epoch path the
    /// harness cannot drive): dependent checks must block honestly
    /// instead of measuring fabricated behavior.
    pub agent_unavailable: bool,
    /// Test-only unwind injection on the run's direct target-check path.
    pub panic_in_ensure_target: bool,
    pub disconnect_detection_s: f64,
    pub rehome_s: f64,
    /// Legacy fake knob retained for source compatibility. Metadata watch
    /// visibility is now measured from the fake's actual projection and this
    /// value is deliberately ignored rather than presented as a measurement.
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
            omit_payload_seq: false,
            agent_unavailable: false,
            panic_in_ensure_target: false,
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
    agent_connections: AtomicU64,
    connection_generations: std::sync::Mutex<HashMap<String, u64>>,
    release_calls: AtomicU64,
    rollup_started: std::time::Instant,
    /// In-memory analogues of the server log tables, keyed
    /// `"<kind>:<resource_id>"`; streams opened against one resource share
    /// the same rows, so followers cannot pass by reading private streams.
    sources: std::sync::Mutex<HashMap<String, Arc<FakeLogSource>>>,
    /// Latest-wins agent metadata reports and their wake generation. The
    /// fake's metadata watch refetches this state just like the product.
    metadata: std::sync::Mutex<HashMap<String, Arc<FakeMetadataState>>>,
}

#[derive(Debug, Clone)]
struct FakeMetadataEntry {
    key: String,
    value: String,
}

#[derive(Debug)]
struct FakeMetadataState {
    entries: std::sync::Mutex<Vec<FakeMetadataEntry>>,
    version: tokio::sync::watch::Sender<u64>,
}

impl FakeMetadataState {
    fn new() -> Self {
        let (version, _) = tokio::sync::watch::channel(0_u64);
        Self {
            entries: std::sync::Mutex::new(Vec::new()),
            version,
        }
    }

    fn write(&self, key: &str, value: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = entries.iter_mut().find(|entry| entry.key == key) {
            existing.value = value.to_owned();
        } else {
            entries.push(FakeMetadataEntry {
                key: key.to_owned(),
                value: value.to_owned(),
            });
        }
        drop(entries);
        self.version.send_modify(|version| *version += 1);
    }

    fn snapshot(&self) -> Vec<FakeMetadataEntry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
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

    fn metadata_state(&self, agent_id: &str) -> Arc<FakeMetadataState> {
        let mut metadata = self
            .metadata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            metadata
                .entry(agent_id.to_owned())
                .or_insert_with(|| Arc::new(FakeMetadataState::new())),
        )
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
/// per-source `seq` that payload-continuity checks consume. With
/// `omit_seq` the `seq` field is left out entirely — the real product's
/// `AgentLog`/`JobLog` shape — so the harness's payload-completeness
/// BLOCKED path can be proven against the same wire the product ships.
#[allow(clippy::needless_pass_by_value)]
fn fake_row_payload(
    kind: StreamKind,
    resource_id: &str,
    row_id: u64,
    seq: u64,
    omit_seq: bool,
) -> Vec<u8> {
    let created_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut payload = match kind {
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
        StreamKind::MetadataWatch => serde_json::json!([{
            "key": SYNTHETIC_METADATA_KEY,
            "display_name": SYNTHETIC_METADATA_KEY,
            "value": format!("synthetic wake #{seq}"),
            "error": "",
            "age_seconds": 0,
            "collected_at": created_at,
        }]),
        StreamKind::Notifications => serde_json::json!({
            "id": row_id,
            "created_at": created_at,
            "seq": seq,
        }),
    };
    if omit_seq {
        if let Some(map) = payload.as_object_mut() {
            map.remove("seq");
        }
    }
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
                agent_connections: AtomicU64::new(0),
                rollup_started: std::time::Instant::now(),
                sources: HashMap::new(),
            }),
        }
    }
}

#[async_trait]
impl LoadDriver for FakeDriver {
    async fn ensure_target(&self) -> DriverResult<()> {
        if self.opts.panic_in_ensure_target {
            panic!("fake ensure_target unwind injection");
        }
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
        if kind == StreamKind::MetadataWatch {
            return self.open_fake_metadata_watch(resource_id);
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
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let state = Arc::clone(&self.state);
        let gap = self.opts.emit_gap;
        let resync = self.opts.emit_resync;
        let omit_seq = self.opts.omit_payload_seq;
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
                                fake_row_payload(kind, &producer_resource, row_id, seq, omit_seq);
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

        let task = tokio::spawn(async move {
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
                            seq: (!omit_seq).then_some(row.seq),
                        }))
                        .await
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
                    let _ = tx
                        .send(Err(DriverError::Transport(
                            "fake replica killed mid-stream".to_owned(),
                        )))
                        .await;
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
                            .await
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
                        // With `omit_seq` the frame carries no per-source
                        // sequence anywhere (payload or id), matching the
                        // real log routes.
                        seq: (!omit_seq).then_some(row.seq),
                    };
                    if tx.send(Ok(event)).await.is_err() {
                        return;
                    }
                }
                if version_rx.changed().await.is_err() {
                    return;
                }
            }
        });
        Ok(StreamHandle { rx, task })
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
            let calls = self.state.publish_calls.load(Ordering::SeqCst);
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

    async fn release_agent_sessions(&self) -> DriverResult<()> {
        self.state.release_calls.fetch_add(1, Ordering::SeqCst);
        self.state
            .connection_generations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        Ok(())
    }

    fn as_agent_control(&self) -> Option<&dyn AgentControl> {
        self.opts.agent_control.then_some(self as &dyn AgentControl)
    }
}

#[async_trait]
impl AgentControl for FakeDriver {
    async fn connect_agent(&self, agent: &AgentHandle) -> DriverResult<ConnectionHandle> {
        self.fake_agent_gate()?;
        Ok(self.fake_register_session(&agent.id))
    }

    async fn kill_connection(&self, conn: &ConnectionHandle) -> DriverResult<()> {
        self.fake_agent_gate()?;
        // Mirrors the live driver's per-agent stale-generation refusal.
        if conn.generation == 0 {
            return Err(DriverError::Api("invalid zero connection generation".to_owned()));
        }
        let mut sessions = self
            .state
            .connection_generations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match sessions.get(&conn.agent_id).copied() {
            Some(current) if current == conn.generation => {
                sessions.remove(&conn.agent_id);
                Ok(())
            }
            Some(current) => Err(DriverError::Api(format!(
                "stale connection handle {}#{} (current generation is {current})",
                conn.agent_id, conn.generation
            ))),
            None => Ok(()),
        }
    }

    async fn wait_disconnect_detected(
        &self,
        _agent: &AgentHandle,
        _timeout: Duration,
    ) -> DriverResult<f64> {
        self.fake_agent_gate()?;
        Ok(self.opts.disconnect_detection_s)
    }

    async fn wait_reconnect_rehome(
        &self,
        agent: &AgentHandle,
        _timeout: Duration,
    ) -> DriverResult<(f64, ConnectionHandle)> {
        self.fake_agent_gate()?;
        Ok((self.opts.rehome_s, self.fake_register_session(&agent.id)))
    }

    async fn ghost_agent_rows(&self) -> DriverResult<u64> {
        self.fake_agent_gate()?;
        Ok(self.opts.ghost_rows)
    }

    async fn write_agent_metadata(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
    ) -> DriverResult<()> {
        self.fake_agent_gate()?;
        self.state.metadata_state(&agent.id).write(key, value);
        self.state.publish_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn watch_metadata_visible(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
        timeout: Duration,
    ) -> DriverResult<f64> {
        self.fake_agent_gate()?;
        let started = tokio::time::Instant::now();
        let deadline = started + timeout;
        let mut stream = self.open_fake_metadata_watch(&agent.id)?;
        for _ in 0..MAX_METADATA_WATCH_EVENTS {
            let event = tokio::time::timeout_at(deadline, stream.rx.recv())
                .await
                .map_err(|_| {
                    DriverError::Api(format!(
                        "metadata {key}={value} for agent {} never became visible within {timeout:?}",
                        agent.id
                    ))
                })?
                .ok_or_else(|| {
                    DriverError::Transport("fake metadata watch ended".to_owned())
                })??;
            if metadata_event_value(&event, key)?.as_deref() == Some(value) {
                return Ok(started.elapsed().as_secs_f64());
            }
        }
        Err(DriverError::Api(format!(
            "fake metadata watch exceeded {MAX_METADATA_WATCH_EVENTS} frames before {key}={value} became visible"
        )))
    }

    async fn drive_transitions(
        &self,
        _workspaces: &[WorkspaceHandle],
        rate_per_s: u32,
        duration: Duration,
    ) -> DriverResult<u64> {
        self.fake_agent_gate()?;
        Ok(u64::from(rate_per_s) * duration.as_secs().max(1))
    }

    async fn publish_synthetic(
        &self,
        agent: &AgentHandle,
        count: u32,
        payload: &[u8],
    ) -> DriverResult<u64> {
        self.fake_agent_gate()?;
        let count = count.min(MAX_SYNTHETIC_MESSAGES);
        let metadata = self.state.metadata_state(&agent.id);
        for seq in 0..u64::from(count) {
            metadata.write(
                SYNTHETIC_METADATA_KEY,
                &synthetic_metadata_value(payload, seq),
            );
        }
        self.state
            .publish_calls
            .fetch_add(u64::from(count), Ordering::SeqCst);
        Ok(u64::from(count))
    }
}

impl FakeDriver {
    #[cfg(test)]
    pub(crate) fn release_calls(&self) -> u64 {
        self.state.release_calls.load(Ordering::SeqCst)
    }

    /// In-memory latest-state metadata watch. Reports reset the same watch
    /// generation that this follower waits on; no timer manufactures events.
    fn open_fake_metadata_watch(&self, agent_id: &str) -> DriverResult<StreamHandle> {
        let state = self.state.metadata_state(agent_id);
        let mut version = state.version.subscribe();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let task = tokio::spawn(async move {
            loop {
                let entries = state.snapshot();
                let cursor = *version.borrow();
                let payload = entries
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "key": entry.key.as_str(),
                            "display_name": entry.key.as_str(),
                            "value": entry.value.as_str(),
                            "error": "",
                            "age_seconds": 0,
                            "collected_at": chrono::Utc::now(),
                        })
                    })
                    .collect::<Vec<_>>();
                let payload = match serde_json::to_vec(&payload) {
                    Ok(payload) => payload,
                    Err(err) => {
                        let _ = tx
                            .send(Err(DriverError::Api(format!(
                                "encode fake metadata watch: {err}"
                            ))))
                            .await;
                        return;
                    }
                };
                if tx
                    .send(Ok(StreamEvent {
                        id: Some(cursor.to_string()),
                        event: Some("agent-metadata".to_owned()),
                        payload,
                        emitted_at: None,
                        seq: None,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                if version.changed().await.is_err() {
                    return;
                }
            }
        });
        Ok(StreamHandle { rx, task })
    }

    /// Honest-dependency knob: with `agent_unavailable` every control
    /// call answers `Unsupported` (what a deployment without a drivable
    /// agent credential path looks like), so scenarios must block.
    fn fake_agent_gate(&self) -> DriverResult<()> {
        if self.opts.agent_unavailable {
            return Err(DriverError::Unsupported(
                "fake knob agent_unavailable: the agent control plane is not drivable \
                 (no build-scoped credential)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Register a fake session under a fresh generation, mirroring the
    /// live driver's monotonic epoch handling.
    fn fake_register_session(&self, agent_id: &str) -> ConnectionHandle {
        let generation = self.state.agent_connections.fetch_add(1, Ordering::SeqCst) + 1;
        self.state
            .connection_generations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(agent_id.to_owned(), generation);
        ConnectionHandle {
            agent_id: agent_id.to_owned(),
            generation,
        }
    }
}

// ---------------------------------------------------------------------------
// Live agent API wire layer (spec 07 `/api/v1/agent/*`)
// ---------------------------------------------------------------------------
//
// DTOs mirrored from `libredev-agent-api` (its request/response shapes use
// `deny_unknown_fields`, so bodies are hand-built with exactly the fields
// the server accepts; `serde_json` skips `None` options on serialization).
// The loadtest crate deliberately does not depend on `libredev-agent-api`:
// the harness is a plain wire client and keeping the DTOs local preserves
// its dependency budget (the report documents the trade-off; the
// mock-server tests pin the exact shapes against the product routes).

/// Agent-token prefix on this deployment (spec 07; mirrors
/// `libredev_agent_token::TOKEN_PREFIX`).
const AGENT_TOKEN_PREFIX: &str = "ldv_ag_";

/// Harness `boot_id` reported at hello: a stable identity for this
/// process run (the product agent reports its machine boot id; the
/// harness has none, and the server only journals the string).
fn harness_boot_id() -> String {
    format!("loadtest-{}", std::process::id())
}

/// What the hello response said about the session. The epoch is mandatory
/// on every later agent-API call; stale epochs are rejected server-side.
#[derive(Debug, Clone)]
struct AgentHello {
    epoch: u64,
    heartbeat_interval_ms: i64,
}

impl AgentHello {
    /// Lease-renewal cadence, clamped to the product's heartbeat floor
    /// (the server's own clamp) and a sane ceiling so a nonsense answer
    /// cannot spin or stall the pump.
    fn heartbeat_interval(&self) -> Duration {
        let ms = u64::try_from(self.heartbeat_interval_ms).unwrap_or(10_000);
        Duration::from_millis(ms.clamp(1_000, 600_000))
    }
}

/// Body of `POST /api/v1/agent/hello` (`HelloRequest`; every field the
/// server requires is present, `resume` stays null — the harness never
/// resumes an epoch, each connect is a fresh hello).
fn hello_body(agent: &AgentHandle) -> serde_json::Value {
    serde_json::json!({
        "agent_version": format!("{}-loadtest", env!("CARGO_PKG_VERSION")),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "pid": std::process::id(),
        "boot_id": harness_boot_id(),
        "hostname": format!("loadtest-{}", &agent.id),
        "capabilities": ["metadata"],
        "resume": null,
    })
}

/// Body of `POST /api/v1/agent/startup` (`StartupRequest`). The harness
/// implements no agent subsystems and owns no agent workspace directory, so
/// it claims neither; an empty directory leaves the product's prior value
/// unchanged under the mounted handler's contract.
fn startup_body(epoch: u64) -> serde_json::Value {
    serde_json::json!({
        "epoch": epoch,
        "version": format!("{}-loadtest", env!("CARGO_PKG_VERSION")),
        "expanded_directory": "",
        "subsystems": [],
    })
}

/// Body of `POST /api/v1/agent/heartbeat` (`HeartbeatRequest`; `seq` is
/// this session's heartbeat counter and `uptime_ms` the session age —
/// note this is the HEARTBEAT sequence, unrelated to the log-payload
/// `seq` the payload-continuity checks require from the product).
fn heartbeat_body(epoch: u64, seq: u64, uptime_ms: i64) -> serde_json::Value {
    serde_json::json!({
        "epoch": epoch,
        "seq": seq,
        "uptime_ms": uptime_ms.max(0),
    })
}

/// Body of `POST /api/v1/agent/close` (`CloseRequest`) — graceful release
/// only. A kill never sends this, so the deployment must detect the
/// disconnect from its own lease/liveness state.
fn close_body(epoch: u64) -> serde_json::Value {
    serde_json::json!({
        "epoch": epoch,
        "exit_code": 0,
        "reason": "loadtest session released",
    })
}

/// Body of `POST /api/v1/agent/metadata` (`MetadataRequest` with one
/// `MetadataReport`; `value` is the collector's string result — the
/// server persists latest-wins per key and wakes the `agent_metadata`
/// pubsub topic).
fn metadata_body(key: &str, value: &str) -> serde_json::Value {
    serde_json::json!({
        "metadata": [{
            "key": key,
            "collected_at": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "age_ms": 0,
            "value": value,
        }],
    })
}

/// One entry of an `agent-metadata` watch frame
/// (`libredev_types::AgentMetadataEntry`; only the fields the harness
/// compares are decoded).
#[derive(Debug, Deserialize)]
struct AgentMetadataEntryView {
    key: String,
    #[serde(default)]
    value: String,
}

/// Read one key from a real `agent-metadata` watch frame. Non-metadata
/// frames return `Ok(None)`; malformed or over-cap metadata frames are
/// errors rather than silently treated as "not visible yet".
pub fn metadata_event_value(event: &StreamEvent, key: &str) -> DriverResult<Option<String>> {
    if event.event.as_deref() != Some("agent-metadata") {
        return Ok(None);
    }
    let entries: Vec<AgentMetadataEntryView> = serde_json::from_slice(&event.payload)
        .map_err(|err| DriverError::Api(format!("decode metadata watch frame: {err}")))?;
    if entries.len() > MAX_METADATA_ENTRIES {
        return Err(DriverError::Api(format!(
            "metadata watch frame carried {} entries, over the {MAX_METADATA_ENTRIES}-entry cap",
            entries.len()
        )));
    }
    Ok(entries
        .iter()
        .rev()
        .find(|entry| entry.key == key)
        .map(|entry| entry.value.clone()))
}

/// The agent detail projection the harness polls (`GET /agents/{id}`) for
/// the server-derived `AgentConnectionStatus` wire value. Metadata visibility
/// is measured separately through the real watch route, not this detail read.
#[derive(Debug, Deserialize)]
struct AgentDetailView {
    status: String,
}

impl AgentDetailView {
    fn connected(&self) -> bool {
        self.status == "connected"
    }

    /// The lease state that proves the deployment noticed a disconnect:
    /// `disconnected` (was connected, lease expired or closed) and
    /// `timeout` (never completed hello inside the connection timeout)
    /// both mean "the deployment no longer sees this agent connected".
    fn disconnected(&self) -> bool {
        self.status == "disconnected" || self.status == "timeout"
    }
}

/// One workspace agent-events SSE frame
/// (`types::AgentConnectionEvent`; only the fields a harness consumer
/// keys on — `cause`, `lifecycle_state`, and the timestamps stay on the
/// wire unread). Exposed for consumers following
/// `StreamKind::WorkspaceEvents`-style agent watches in tests.
#[derive(Debug, Deserialize)]
pub struct AgentConnectionEventView {
    pub agent_id: String,
    pub status: String,
}

/// Decode one agent-events frame (the workspace agent-events stream
/// carries these; the live waits poll the derived agent row, but the
/// watch is the same predicate pushed — contract tests pin the shape).
pub fn parse_agent_event(event: &StreamEvent) -> Option<AgentConnectionEventView> {
    serde_json::from_slice(&event.payload).ok()
}

/// Parse the hello response; a 2xx without an epoch is a protocol error.
fn parse_hello(value: &serde_json::Value) -> Option<AgentHello> {
    Some(AgentHello {
        epoch: value.get("epoch")?.as_u64()?,
        heartbeat_interval_ms: value
            .get("heartbeat_interval_ms")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(10_000),
    })
}

/// Read a response body with a hard byte cap: a wedged or hostile
/// endpoint must never grow harness memory without bound.
async fn read_capped(response: reqwest::Response, cap: usize) -> DriverResult<String> {
    let mut stream = response.bytes_stream();
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| DriverError::Transport(err.to_string()))?;
        if bytes.len().saturating_add(chunk.len()) > cap {
            return Err(DriverError::Api(format!(
                "response exceeded {cap}-byte harness cap"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes)
        .map_err(|err| DriverError::Api(format!("response was not UTF-8: {err}")))
}

/// The live agent control plane as a wire client. The credential is the
/// one the product itself hands out; the harness never mints tokens.
/// An empty `token` means "use the client's default Authorization header"
/// (the run's user credential) — that is how the user-auth credential and
/// agent-detail reads authenticate.
#[derive(Clone)]
struct AgentApi {
    http: reqwest::Client,
    base: String,
}

impl AgentApi {
    fn new(http: reqwest::Client, base_url: &str) -> Self {
        Self {
            http,
            base: format!("{base_url}{}", libredev_client::API_PREFIX),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn send_json(
        &self,
        get: bool,
        token: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> DriverResult<(reqwest::StatusCode, String)> {
        let mut request = if get {
            self.http.get(self.url(path))
        } else {
            let mut request = self.http.post(self.url(path));
            if let Some(body) = body {
                request = request.json(body);
            }
            request
        };
        if !token.is_empty() {
            // Per-request header wins over the client's default header.
            request = request.bearer_auth(token);
        }
        let exchange = async {
            let response = request
                .send()
                .await
                .map_err(|err| DriverError::Transport(format!("agent api {path}: {err}")))?;
            let status = response.status();
            let text = read_capped(response, AGENT_RESPONSE_CAP).await?;
            Ok((status, text))
        };
        tokio::time::timeout(AGENT_REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                DriverError::Transport(format!(
                    "agent api {path}: exchange exceeded {AGENT_REQUEST_TIMEOUT:?}"
                ))
            })?
    }

    fn decode_error(path: &str, status: reqwest::StatusCode, text: &str) -> DriverError {
        let reason: Option<String> = serde_json::from_str::<serde_json::Value>(text)
            .ok()
            .and_then(|value| {
                value
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
        DriverError::Api(format!(
            "agent api {path} failed: HTTP {}{}",
            status.as_u16(),
            reason
                .map(|reason| format!(" ({reason})"))
                .unwrap_or_default()
        ))
    }

    async fn get_value(&self, token: &str, path: &str) -> DriverResult<serde_json::Value> {
        let (status, text) = self.send_json(true, token, path, None).await?;
        if !status.is_success() {
            return Err(Self::decode_error(path, status, &text));
        }
        serde_json::from_str(&text)
            .map_err(|err| DriverError::Api(format!("decode agent api {path}: {err}")))
    }

    async fn post_unit(
        &self,
        token: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> DriverResult<()> {
        let (status, text) = self.send_json(false, token, path, Some(body)).await?;
        if !status.is_success() {
            return Err(Self::decode_error(path, status, &text));
        }
        Ok(())
    }

    /// Fetch the agent's build-scoped token through the product route.
    /// The route answers only for token-auth external agents; every
    /// failure here means the harness cannot drive this agent's control
    /// plane, which is an honest `Unsupported`, never a fake connect.
    async fn credential(&self, workspace_id: &str, agent_name: &str) -> DriverResult<String> {
        let path = format!("/workspaces/{workspace_id}/external-agent/{agent_name}/credentials");
        let value = match self.get_value("", &path).await {
            Ok(value) => value,
            Err(err) => {
                let credential_refused = matches!(
                    &err,
                    DriverError::Api(reason)
                        if ["HTTP 401", "HTTP 403", "HTTP 404"]
                            .iter()
                            .any(|status| reason.contains(status))
                );
                if credential_refused {
                    return Err(unsupported_credential(
                        workspace_id,
                        agent_name,
                        &err.to_string(),
                    ));
                }
                return Err(error_with_context(err, "agent credential request failed"));
            }
        };
        value
            .get("agent_token")
            .and_then(serde_json::Value::as_str)
            .filter(|token| token.starts_with(AGENT_TOKEN_PREFIX))
            .map(str::to_owned)
            .ok_or_else(|| {
                unsupported_credential(
                    workspace_id,
                    agent_name,
                    "the credentials response carried no build-scoped agent token",
                )
            })
    }

    async fn hello(&self, token: &str, agent: &AgentHandle) -> DriverResult<AgentHello> {
        let (status, text) = self
            .send_json(false, token, "/agent/hello", Some(&hello_body(agent)))
            .await?;
        if !status.is_success() {
            return Err(Self::decode_error("/agent/hello", status, &text));
        }
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|err| DriverError::Api(format!("decode hello: {err}")))?;
        parse_hello(&value)
            .ok_or_else(|| DriverError::Api("hello response carried no epoch".to_owned()))
    }

    async fn startup(&self, token: &str, epoch: u64) -> DriverResult<()> {
        self.post_unit(token, "/agent/startup", &startup_body(epoch))
            .await
    }

    async fn heartbeat(&self, token: &str, epoch: u64, seq: u64, uptime_ms: i64) -> DriverResult<()> {
        self.post_unit(
            token,
            "/agent/heartbeat",
            &heartbeat_body(epoch, seq, uptime_ms),
        )
        .await
    }

    async fn close_result(&self, token: &str, epoch: u64) -> DriverResult<()> {
        self.post_unit(token, "/agent/close", &close_body(epoch)).await
    }

    /// Best-effort close for error/unwind paths where the original outcome
    /// must be preserved. Explicit release uses `close_result` and reports
    /// failure instead of hiding it.
    async fn close(&self, token: &str, epoch: u64) {
        let _ = self.close_result(token, epoch).await;
    }

    async fn report_metadata(&self, token: &str, key: &str, value: &str) -> DriverResult<()> {
        self.post_unit(token, "/agent/metadata", &metadata_body(key, value))
            .await
    }

    async fn agent_detail(&self, token: &str, agent_id: &str) -> DriverResult<AgentDetailView> {
        let path = format!("/agents/{agent_id}");
        let value = self.get_value(token, &path).await?;
        serde_json::from_value(value)
            .map_err(|err| DriverError::Api(format!("decode agent detail: {err}")))
    }
}

fn agent_wait_deadline(started: tokio::time::Instant, timeout: Duration) -> tokio::time::Instant {
    started + timeout.min(MAX_AGENT_WAIT)
}

async fn agent_detail_before(
    api: &AgentApi,
    agent: &AgentHandle,
    deadline: tokio::time::Instant,
) -> DriverResult<AgentDetailView> {
    tokio::time::timeout_at(deadline, api.agent_detail("", &agent.id))
        .await
        .map_err(|_| {
            DriverError::Api(format!(
                "agent {} observation deadline elapsed before product state arrived",
                agent.id
            ))
        })?
}

async fn agent_poll_pause(deadline: tokio::time::Instant) {
    let next = (tokio::time::Instant::now() + AGENT_POLL_INTERVAL).min(deadline);
    tokio::time::sleep_until(next).await;
}

fn unsupported_credential(workspace_id: &str, agent_name: &str, reason: &str) -> DriverError {
    DriverError::Unsupported(format!(
        "no harness-drivable credential for agent {agent_name} in workspace {workspace_id}: the \
         product hands out build-scoped agent tokens only for token-auth external agents, via \
         GET /workspaces/{{id}}/external-agent/{{name}}/credentials ({reason})"
    ))
}

// ---------------------------------------------------------------------------
// RestDriver: live adapter (stable admin surface + SSE per spec 21 s.2.2)
// ---------------------------------------------------------------------------

/// Live driver over the spec 02 admin API plus spec 21 s.2.2 SSE paths.
/// `AgentControl` is implemented over the mounted spec 07 surface with a
/// harness-owned connect/kill lifecycle (`reports/loadtest-live-agent-control.md`):
/// every session is registered in `agent_sessions` with a heartbeat lease
/// task, torn down on kill, release, and drop — never leaked.
pub struct RestDriver {
    client: libredev_client::Client,
    http: reqwest::Client,
    target: TargetConfig,
    chaos: ChaosConfig,
    agent_api: AgentApi,
    agent_sessions: Mutex<HashMap<String, AgentSession>>,
    /// Cached agent credentials for control writes without a held
    /// session (metadata storms write through the product route, they do
    /// not need a live lease).
    agent_token_cache: Mutex<HashMap<String, String>>,
    agent_generation: AtomicU64,
    /// Serializes connect/kill/release so a drain cannot race a new epoch.
    agent_lifecycle: tokio::sync::Mutex<()>,
}

/// One harness-held agent control session: the product-side effect is a
/// live epoch lease kept by `heartbeat`; the harness-side effect is the
/// task, which every teardown path aborts.
struct AgentSession {
    generation: u64,
    token: String,
    epoch: u64,
    heartbeat: tokio::task::JoinHandle<()>,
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
        Self::with_client(client, token, target, chaos)
    }

    /// Construct a driver around an existing gate-117 typed client.
    ///
    /// `client` must already be bound to the intended base URL and `token`
    /// must be that client's bearer credential (or `None` for an anonymous
    /// client). The typed client retains its reviewed TLS policy, including
    /// the existing WebSocket connector seam. The independent raw reqwest
    /// transport used for SSE, agent API, and metrics receives a cloned
    /// `rustls::ClientConfig` with the same policy contents and replacement
    /// roots, because reqwest's preconfigured-backend API requires a config
    /// value rather than the retained `Arc`. This is policy equivalence, not
    /// a claim that reqwest and the typed/WebSocket transports share one
    /// allocation.
    #[must_use]
    pub fn with_client(
        client: libredev_client::Client,
        token: Option<&str>,
        target: TargetConfig,
        chaos: ChaosConfig,
    ) -> Self {
        let base_url = client.base_url().to_owned();
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(token) = token
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
        {
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
        let mut builder = reqwest::Client::builder().default_headers(headers);
        if let Some(config) = client.tls_policy() {
            builder = builder.tls_backend_preconfigured(config.as_ref().clone());
        }
        let http = builder.build().expect(
            "reqwest client with default builder settings and the typed client's reviewed trust policy",
        );
        let agent_api = AgentApi::new(http.clone(), &base_url);
        Self {
            client,
            http,
            target,
            chaos,
            agent_api,
            agent_sessions: Mutex::new(HashMap::new()),
            agent_token_cache: Mutex::new(HashMap::new()),
            agent_generation: AtomicU64::new(0),
            agent_lifecycle: tokio::sync::Mutex::new(()),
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
        let mut command = tokio::process::Command::new(program);
        command.args(args).kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|err| DriverError::Chaos(format!("{program}: {err}")))?;
        match tokio::time::timeout(CHAOS_COMMAND_TIMEOUT, child.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(Ok(status)) => Err(DriverError::Chaos(format!(
                "{program} exited with {status}"
            ))),
            Ok(Err(err)) => Err(DriverError::Chaos(format!("{program}: {err}"))),
            Err(_) => {
                // kill_on_drop is the unwinding backstop; explicitly kill and
                // reap on the ordinary timeout path before returning.
                let _ = tokio::time::timeout(AGENT_REQUEST_TIMEOUT, async {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                })
                .await;
                Err(DriverError::Chaos(format!(
                    "{program} exceeded {CHAOS_COMMAND_TIMEOUT:?} and was killed"
                )))
            }
        }
    }
}

#[async_trait]
impl LoadDriver for RestDriver {
    async fn ensure_target(&self) -> DriverResult<()> {
        tokio::time::timeout(AGENT_REQUEST_TIMEOUT, self.client.health_report())
            .await
            .map_err(|_| {
                DriverError::Transport(format!(
                    "target health check exceeded {AGENT_REQUEST_TIMEOUT:?}"
                ))
            })?
            .map(|_| ())
            .map_err(|err| DriverError::Transport(err.to_string()))
    }

    async fn create_workspace(&self, name: &str) -> DriverResult<WorkspaceHandle> {
        let template_id = self.template_id()?;
        let request = libredev_client::types::CreateWorkspaceRequest {
            name: name.to_owned(),
            template_id,
            template_version_id: None,
            preset_id: None,
            parameters: Vec::new(),
            variable_values: None,
            autostart_schedule: None,
            ttl_ms: None,
            secrets: Vec::new(),
        };
        let workspace = tokio::time::timeout(
            AGENT_REQUEST_TIMEOUT,
            self.client.create_workspace(&request),
        )
        .await
        .map_err(|_| {
            DriverError::Transport(format!(
                "create workspace exceeded {AGENT_REQUEST_TIMEOUT:?}"
            ))
        })?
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
        tokio::time::timeout(AGENT_REQUEST_TIMEOUT, self.client.delete_workspace(id))
            .await
            .map_err(|_| {
                DriverError::Transport(format!(
                    "delete workspace {id} exceeded {AGENT_REQUEST_TIMEOUT:?}"
                ))
            })?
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
        if count > MAX_SCENARIO_PARTICIPANTS {
            return Err(DriverError::Unsupported(format!(
                "agent participant cap is {MAX_SCENARIO_PARTICIPANTS}, got {count}"
            )));
        }
        let started = tokio::time::Instant::now();
        let budget = timeout.min(MAX_AGENT_WAIT);
        let deadline = agent_wait_deadline(started, budget);
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(DriverError::Api(format!(
                    "workspace {workspace_id} agent observation exceeded {budget:?}"
                )));
            }
            let workspace = tokio::time::timeout_at(deadline, self.client.workspace(id))
                .await
                .map_err(|_| {
                    DriverError::Transport(format!(
                        "workspace {workspace_id} read exceeded its {budget:?} deadline"
                    ))
                })?
                .map_err(|err| DriverError::Api(err.to_string()))?;
            let latest = workspace.latest_build.as_ref();
            let agents: Vec<AgentHandle> = latest
                .into_iter()
                .flat_map(|build| build.resources.iter())
                .flat_map(|resource| resource.agents.iter())
                .take(MAX_SCENARIO_PARTICIPANTS as usize)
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
            agent_poll_pause(deadline).await;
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
        let response = tokio::time::timeout(AGENT_REQUEST_TIMEOUT, request.send())
            .await
            .map_err(|_| {
                DriverError::Transport(format!(
                    "stream {path}: response head exceeded {AGENT_REQUEST_TIMEOUT:?}"
                ))
            })?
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
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let task = tokio::spawn(async move {
            let mut stream = response.bytes_stream();
            let mut buf = Vec::new();
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(bytes) => {
                        if buf.len().saturating_add(bytes.len()) > STREAM_BUFFER_CAP {
                            let _ = tx
                                .send(Err(DriverError::Api(format!(
                                    "stream exceeded {STREAM_BUFFER_CAP}-byte harness buffer cap"
                                ))))
                                .await;
                            return;
                        }
                        buf.extend_from_slice(&bytes);
                        let frames = match take_sse_byte_frames(&mut buf) {
                            Ok(frames) => frames,
                            Err(err) => {
                                let _ = tx.send(Err(err)).await;
                                return;
                            }
                        };
                        for frame in frames {
                            if frame.data.len() > AGENT_RESPONSE_CAP {
                                let _ = tx
                                    .send(Err(DriverError::Api(format!(
                                        "stream event exceeded {AGENT_RESPONSE_CAP}-byte harness cap"
                                    ))))
                                    .await;
                                return;
                            }
                            let emitted_at = frame_emitted_at(&frame.data);
                            // This reads a sequence only when the product
                            // payload actually exposes one. AgentLog/JobLog
                            // do not, so their payload check remains BLOCKED.
                            let seq = frame_seq(&frame.data);
                            let event = StreamEvent {
                                id: frame.id,
                                event: frame.event,
                                payload: frame.data.into_bytes(),
                                emitted_at,
                                seq,
                            };
                            if tx.send(Ok(event)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(DriverError::Transport(err.to_string())))
                            .await;
                        return;
                    }
                }
            }
            let _ = tx
                .send(Err(DriverError::Transport(
                    "stream ended by server".to_owned(),
                )))
                .await;
        });
        Ok(StreamHandle { rx, task })
    }

    async fn metric(&self, name: &str) -> DriverResult<PromMetric> {
        let url = self.target.metrics_url.as_deref().ok_or_else(|| {
            DriverError::Unsupported("target.metrics_url is not configured".to_owned())
        })?;
        let exchange = async {
            let response = self
                .http
                .get(url)
                .send()
                .await
                .map_err(|err| DriverError::Transport(err.to_string()))?
                .error_for_status()
                .map_err(|err| DriverError::Api(err.to_string()))?;
            read_capped(response, AGENT_RESPONSE_CAP).await
        };
        let text = tokio::time::timeout(AGENT_REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                DriverError::Transport(format!(
                    "metric `{name}` exceeded {AGENT_REQUEST_TIMEOUT:?}"
                ))
            })??;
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

    async fn release_agent_sessions(&self) -> DriverResult<()> {
        let _lifecycle = self.lock_agent_lifecycle().await?;
        let closes = self.take_sessions();
        self.agent_token_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        close_agent_sessions(self.agent_api.clone(), closes).await
    }

    fn as_agent_control(&self) -> Option<&dyn AgentControl> {
        Some(self)
    }
}

impl RestDriver {
    async fn lock_agent_lifecycle(
        &self,
    ) -> DriverResult<tokio::sync::MutexGuard<'_, ()>> {
        tokio::time::timeout(MAX_AGENT_WAIT, self.agent_lifecycle.lock())
            .await
            .map_err(|_| {
                DriverError::Transport(format!(
                    "agent lifecycle lock exceeded {MAX_AGENT_WAIT:?}"
                ))
            })
    }

    /// Abort and drain every heartbeat registration. The registry ends empty,
    /// so no session can be torn down twice; the returned sessions retain the
    /// token/epoch and task handle needed for bounded graceful close.
    fn take_sessions(&self) -> Vec<AgentSession> {
        let mut sessions = self
            .agent_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .drain()
            .map(|(_, session)| {
                // Abort before dropping the driver even when no runtime is
                // available for the asynchronous graceful-close pass.
                session.heartbeat.abort();
                session
            })
            .collect()
    }

    /// Current token for the agent: the live session's, the cached one,
    /// or a fresh fetch through the product credentials route (which
    /// answers `Unsupported` honestly when nothing is drivable).
    async fn agent_token(&self, agent: &AgentHandle) -> DriverResult<String> {
        let _lifecycle = self.lock_agent_lifecycle().await?;
        if let Some(session) =
            self.agent_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&agent.id)
        {
            return Ok(session.token.clone());
        }
        if let Some(token) = self
            .agent_token_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&agent.id)
        {
            return Ok(token.clone());
        }
        let cache_len = self
            .agent_token_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        if cache_len >= MAX_HARNESS_AGENT_SESSIONS {
            return Err(DriverError::Unsupported(format!(
                "harness agent-credential cache cap is {MAX_HARNESS_AGENT_SESSIONS}"
            )));
        }
        let token = self
            .agent_api
            .credential(&agent.workspace_id, &agent.name)
            .await?;
        self.agent_token_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(agent.id.clone(), token.clone());
        Ok(token)
    }

    /// Register a live session: hello + startup, then a background
    /// lease-renewal pump. A previous session for the same agent is
    /// aborted first, so churn can never leave two pumps racing.
    async fn register_session(
        &self,
        agent: &AgentHandle,
        token: String,
    ) -> DriverResult<ConnectionHandle> {
        let hello = self.agent_api.hello(&token, agent).await?;
        if let Err(err) = self.agent_api.startup(&token, hello.epoch).await {
            // Hello already opened a product epoch. Do not leave it behind
            // when the rest of connection establishment fails.
            self.agent_api.close(&token, hello.epoch).await;
            return Err(err);
        }
        let interval = hello.heartbeat_interval();
        let api = self.agent_api.clone();
        let pump_token = token.clone();
        let epoch = hello.epoch;
        let heartbeat = tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let mut seq = 0u64;
            // Transient failures are not themselves a disconnect measurement.
            // After three, stop claiming a held harness lease; the product's
            // own derived state remains authoritative for every wait verdict.
            let mut misses = 0u8;
            loop {
                tokio::time::sleep(interval).await;
                seq += 1;
                let uptime_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
                match api.heartbeat(&pump_token, epoch, seq, uptime_ms).await {
                    Ok(()) => misses = 0,
                    Err(_) => {
                        misses += 1;
                        if misses >= 3 {
                            return;
                        }
                    }
                }
            }
        });
        let generation = self.agent_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let previous = self
            .agent_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                agent.id.clone(),
                AgentSession {
                    generation,
                    token,
                    epoch,
                    heartbeat,
                },
            );
        if let Some(previous) = previous {
            // The new hello has already retired the old product epoch. Join
            // the old pump so no harness task outlives the replacement.
            previous.heartbeat.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), previous.heartbeat).await;
        }
        Ok(ConnectionHandle {
            agent_id: agent.id.clone(),
            generation,
        })
    }
}

fn record_cleanup_error(errors: &Mutex<Vec<String>>, error: String) {
    let mut errors = errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if errors.len() < 16 {
        errors.push(error);
    }
}

/// Gracefully close drained sessions, bounded: every heartbeat is aborted
/// and joined before its close request, and the whole drain has a hard
/// deadline. All closes are attempted; any failure is returned honestly.
/// Server-side lease expiry remains the backstop for a dead target.
async fn close_agent_sessions(api: AgentApi, sessions: Vec<AgentSession>) -> DriverResult<()> {
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut joins = tokio::task::JoinSet::new();
    for session in sessions {
        let api = api.clone();
        let errors = Arc::clone(&errors);
        joins.spawn(async move {
            let AgentSession {
                generation,
                token,
                epoch,
                heartbeat,
            } = session;
            match tokio::time::timeout(Duration::from_secs(1), heartbeat).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) if err.is_cancelled() => {}
                Ok(Err(err)) => record_cleanup_error(
                    &errors,
                    format!("heartbeat {generation} join failed: {err}"),
                ),
                Err(_) => record_cleanup_error(
                    &errors,
                    format!("heartbeat {generation} did not stop within 1s"),
                ),
            }
            match tokio::time::timeout(
                AGENT_REQUEST_TIMEOUT,
                api.close_result(&token, epoch),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => record_cleanup_error(&errors, err.to_string()),
                Err(_) => record_cleanup_error(
                    &errors,
                    format!("close epoch {epoch} exceeded {AGENT_REQUEST_TIMEOUT:?}"),
                ),
            }
        });
    }
    let drained = tokio::time::timeout(AGENT_CLEANUP_TIMEOUT, async {
        while joins.join_next().await.is_some() {}
    })
    .await;
    joins.abort_all();
    if drained.is_err() {
        return Err(DriverError::Transport(format!(
            "agent session close drain exceeded {AGENT_CLEANUP_TIMEOUT:?}; lease expiry is the backstop"
        )));
    }
    let failures = errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(DriverError::Api(format!(
            "agent session cleanup failed (lease expiry is the backstop): {}",
            failures.join("; ")
        )))
    }
}

impl Drop for RestDriver {
    fn drop(&mut self) {
        // Every path — success, error, panic unwind, time-budget
        // timeout: heartbeat tasks die with the driver, unconditionally.
        let closes = self.take_sessions();
        if closes.is_empty() {
            return;
        }
        // Best-effort graceful close: inside a runtime, hand it to a
        // bounded background task; Drop must never block or panic.
        // Without a runtime (aborted late), the reqwest client and its
        // pooled sockets die here, and the server sees hello-lease
        // expiry — the same path a killed agent process takes.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // A runtime already shutting down must not turn unwinding into a
            // double panic. The aborted pumps and dropped client remain the
            // no-leak backstop when the close task cannot be spawned.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(handle.spawn(close_agent_sessions(self.agent_api.clone(), closes)));
            }));
        }
    }
}

/// Key under which synthetic fanout load is published. Distinct from any
/// collector key so wake traffic is attributable to the harness only.
pub const SYNTHETIC_METADATA_KEY: &str = "loadtest-synthetic-fanout";

/// Build one bounded synthetic metadata value. The message suffix is part of
/// the byte budget; truncation always lands on a UTF-8 boundary.
#[must_use]
pub fn synthetic_metadata_value(payload: &[u8], seq: u64) -> String {
    let suffix = format!("#{seq}");
    let text_cap = MAX_SYNTHETIC_PAYLOAD_BYTES.saturating_sub(suffix.len());
    // Cap before lossy decoding as invalid UTF-8 can expand during decode.
    let text = String::from_utf8_lossy(&payload[..payload.len().min(text_cap)]);
    let mut end = text.len().min(text_cap);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &text[..end])
}

#[async_trait]
impl AgentControl for RestDriver {
    async fn connect_agent(&self, agent: &AgentHandle) -> DriverResult<ConnectionHandle> {
        let _lifecycle = self.lock_agent_lifecycle().await?;
        let session_count = {
            let sessions = self
                .agent_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (sessions.len(), sessions.contains_key(&agent.id))
        };
        if !session_count.1 && session_count.0 >= MAX_HARNESS_AGENT_SESSIONS {
            return Err(DriverError::Unsupported(format!(
                "harness agent-session cap is {MAX_HARNESS_AGENT_SESSIONS}"
            )));
        }
        // The credential comes from the product route; a non-external
        // (instance-identity) agent has no readable token and the fetch
        // answers `Unsupported` — never a fake connect.
        let token = self
            .agent_api
            .credential(&agent.workspace_id, &agent.name)
            .await?;
        self.register_session(agent, token).await
    }

    async fn kill_connection(&self, conn: &ConnectionHandle) -> DriverResult<()> {
        let _lifecycle = self.lock_agent_lifecycle().await?;
        if conn.generation == 0 {
            return Err(DriverError::Api("invalid zero connection generation".to_owned()));
        }
        let outcome = {
            let mut sessions = self
                .agent_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match sessions.get(&conn.agent_id).map(|session| session.generation) {
                Some(generation) if generation == conn.generation => {
                    Ok(sessions.remove(&conn.agent_id))
                }
                Some(generation) => Err(DriverError::Api(format!(
                    "stale connection handle {}#{} (current generation is {generation}); refusing to kill a newer session",
                    conn.agent_id, conn.generation
                ))),
                // Already gone (killed or released): the kill is idempotent.
                None => Ok(None),
            }
        };
        match outcome? {
            Some(session) => {
                // Abrupt on purpose: NO close request. The lease simply stops
                // renewing, and the deployment must observe that real state.
                session.heartbeat.abort();
                match tokio::time::timeout(Duration::from_secs(1), session.heartbeat).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(err)) if err.is_cancelled() => Ok(()), // expected abort
                    Ok(Err(err)) => Err(DriverError::Transport(format!(
                        "heartbeat task join failed: {err}"
                    ))),
                    Err(_) => Err(DriverError::Transport(format!(
                        "heartbeat task for {}#{} did not stop within 1s",
                        conn.agent_id, conn.generation
                    ))),
                }
            }
            None => Ok(()),
        }
    }

    async fn wait_disconnect_detected(
        &self,
        agent: &AgentHandle,
        timeout: Duration,
    ) -> DriverResult<f64> {
        // The deployment's own derived row status (`AGENT_STATUS_SQL`
        // predicate, same source the UI and the agent-events watch use)
        // — never a sleep, never an assumed lease window.
        let started = tokio::time::Instant::now();
        let budget = timeout.min(MAX_AGENT_WAIT);
        let deadline = agent_wait_deadline(started, budget);
        let mut last_status = "unknown".to_owned();
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(DriverError::Api(format!(
                    "agent {} still reported `{last_status}` after {budget:?}: disconnect was never detected",
                    agent.id
                )));
            }
            let detail = agent_detail_before(&self.agent_api, agent, deadline).await?;
            last_status.clone_from(&detail.status);
            if detail.disconnected() {
                return Ok(started.elapsed().as_secs_f64());
            }
            agent_poll_pause(deadline).await;
        }
    }

    async fn wait_reconnect_rehome(
        &self,
        agent: &AgentHandle,
        timeout: Duration,
    ) -> DriverResult<(f64, ConnectionHandle)> {
        // Reconnect through a fresh credential, hello epoch, and held lease;
        // only the product's derived `connected` state completes the wait.
        let started = tokio::time::Instant::now();
        let budget = timeout.min(MAX_AGENT_WAIT);
        let deadline = agent_wait_deadline(started, budget);
        let conn = self.connect_agent(agent).await?;
        let mut last_status = "unknown".to_owned();
        loop {
            if tokio::time::Instant::now() >= deadline {
                let _ = self.kill_connection(&conn).await;
                return Err(DriverError::Api(format!(
                    "agent {} last reported `{last_status}` and did not return `connected` within {budget:?}",
                    agent.id
                )));
            }
            let detail = match agent_detail_before(&self.agent_api, agent, deadline).await {
                Ok(detail) => detail,
                Err(err) => {
                    let _ = self.kill_connection(&conn).await;
                    return Err(err);
                }
            };
            last_status.clone_from(&detail.status);
            if detail.connected() {
                let lease_held = self
                    .agent_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&agent.id)
                    .is_some_and(|session| {
                        session.generation == conn.generation && !session.heartbeat.is_finished()
                    });
                if lease_held {
                    return Ok((started.elapsed().as_secs_f64(), conn));
                }
                let _ = self.kill_connection(&conn).await;
                return Err(DriverError::Transport(format!(
                    "agent {} showed connected but its harness heartbeat lease had stopped",
                    agent.id
                )));
            }
            agent_poll_pause(deadline).await;
        }
    }

    async fn ghost_agent_rows(&self) -> DriverResult<u64> {
        // Deployment-wide ghost rows have no per-agent control-surface
        // read; the Prometheus gauge is the honest source, and an absent
        // metrics endpoint is an honest `Unsupported`.
        let metric_name = &self.target.metrics.ghost_agent_rows;
        let metric = self.metric(metric_name).await?;
        if !metric.total.is_finite() || metric.total < 0.0 {
            return Err(DriverError::Api(format!(
                "metric `{metric_name}` returned invalid ghost-row value {}",
                metric.total
            )));
        }
        Ok(metric.total.round() as u64)
    }

    async fn write_agent_metadata(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
    ) -> DriverResult<()> {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_BYTES {
            return Err(DriverError::Api(format!(
                "metadata key must contain 1..={MAX_METADATA_KEY_BYTES} bytes"
            )));
        }
        if value.len() > MAX_METADATA_VALUE_BYTES {
            return Err(DriverError::Api(format!(
                "metadata value exceeded {MAX_METADATA_VALUE_BYTES}-byte harness cap"
            )));
        }
        let token = self.agent_token(agent).await?;
        self.agent_api.report_metadata(&token, key, value).await
    }

    async fn watch_metadata_visible(
        &self,
        agent: &AgentHandle,
        key: &str,
        value: &str,
        timeout: Duration,
    ) -> DriverResult<f64> {
        // Subscribe through the same wake-driven, full-projection SSE route
        // as the UI. A detail-row poll is not a substitute for this flow.
        let started = tokio::time::Instant::now();
        let budget = timeout.min(MAX_AGENT_WAIT);
        if budget.is_zero() {
            return Err(DriverError::Api(
                "metadata visibility wait requires a non-zero deadline".to_owned(),
            ));
        }
        let deadline = agent_wait_deadline(started, budget);
        let mut stream = self
            .open_stream(StreamKind::MetadataWatch, &agent.id, None)
            .await?;
        for _ in 0..MAX_METADATA_WATCH_EVENTS {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let next = tokio::time::timeout_at(deadline, stream.rx.recv())
                .await
                .map_err(|_| {
                    DriverError::Api(format!(
                        "metadata {key}={value} for agent {} never became visible within {budget:?}",
                        agent.id
                    ))
                })?;
            match next {
                Some(Ok(event)) => {
                    if event.event.as_deref() == Some("resync") {
                        return Err(DriverError::Transport(
                            "metadata watch resynced before the value became visible".to_owned(),
                        ));
                    }
                    if metadata_event_value(&event, key)?.as_deref() == Some(value) {
                        return Ok(started.elapsed().as_secs_f64());
                    }
                }
                Some(Err(err)) => return Err(err),
                None => {
                    return Err(DriverError::Transport(
                        "metadata watch ended before the value became visible".to_owned(),
                    ));
                }
            }
        }
        Err(DriverError::Api(format!(
            "metadata {key}={value} for agent {} was not visible within {budget:?} or {MAX_METADATA_WATCH_EVENTS} frames",
            agent.id
        )))
    }

    async fn drive_transitions(
        &self,
        workspaces: &[WorkspaceHandle],
        rate_per_s: u32,
        duration: Duration,
    ) -> DriverResult<u64> {
        if workspaces.is_empty() || rate_per_s == 0 || duration.is_zero() {
            return Ok(0);
        }
        if workspaces.len() > MAX_TRANSITION_PARTICIPANTS {
            return Err(DriverError::Unsupported(format!(
                "transition participant cap is {MAX_TRANSITION_PARTICIPANTS}, got {}",
                workspaces.len()
            )));
        }
        if duration > MAX_AGENT_WAIT {
            return Err(DriverError::Unsupported(format!(
                "transition duration {duration:?} exceeds the {MAX_AGENT_WAIT:?} harness cap"
            )));
        }
        let ids = workspaces
            .iter()
            .map(|workspace| {
                uuid::Uuid::parse_str(&workspace.id).map_err(|_| {
                    DriverError::Api(format!("bad workspace id {}", workspace.id))
                })
            })
            .collect::<DriverResult<Vec<_>>>()?;
        let tick = (Duration::from_secs(1) / rate_per_s).max(MIN_TRANSITION_TICK);
        let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_TRANSITION_INFLIGHT));
        let succeeded = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let first_error = Arc::new(Mutex::new(None::<String>));
        // One async lock per workspace serializes its stop/start cycle; the
        // global semaphore independently bounds all outstanding requests.
        let transition_states = (0..ids.len())
            .map(|_| Arc::new(tokio::sync::Mutex::new(true)))
            .collect::<Vec<_>>();
        let mut tasks = tokio::task::JoinSet::new();
        let started = tokio::time::Instant::now();
        let deadline = started + duration;
        let mut next = started;
        let mut index = 0usize;
        let mut pump_error = None;
        while tokio::time::Instant::now() < deadline {
            if index as u64 >= MAX_TRANSITION_MESSAGES {
                pump_error = Some(DriverError::Api(format!(
                    "transition message cap {MAX_TRANSITION_MESSAGES} reached before {duration:?} elapsed"
                )));
                break;
            }
            let workspace_index = index % ids.len();
            let permit = match tokio::time::timeout_at(
                deadline,
                Arc::clone(&inflight).acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    pump_error = Some(DriverError::Api("transition pump closed".to_owned()));
                    break;
                }
                Err(_) => {
                    pump_error = Some(DriverError::Api(format!(
                        "transition pump reached its {duration:?} deadline with requests still in flight"
                    )));
                    break;
                }
            };
            let client = self.client.clone();
            let counter = Arc::clone(&succeeded);
            let failures = Arc::clone(&failed);
            let error_slot = Arc::clone(&first_error);
            let state = Arc::clone(&transition_states[workspace_index]);
            let id = ids[workspace_index];
            tasks.spawn(async move {
                let _permit = permit;
                let mut stop_next = state.lock().await;
                let transition = if *stop_next {
                    libredev_client::types::Transition::Stop
                } else {
                    libredev_client::types::Transition::Start
                };
                let request = libredev_client::types::CreateBuildRequest {
                    transition,
                    template_version_id: None,
                    rich_parameter_values: Vec::new(),
                    variable_values: None,
                    preset_id: None,
                    dry_run: false,
                    state: None,
                    orphan: false,
                    secrets: Vec::new(),
                };
                let outcome = tokio::time::timeout(
                    AGENT_REQUEST_TIMEOUT,
                    client.create_build(id, &request),
                )
                .await;
                match outcome {
                    Ok(Ok(_)) => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        *stop_next = !*stop_next;
                    }
                    Ok(Err(err)) => {
                        failures.fetch_add(1, Ordering::SeqCst);
                        let mut slot = error_slot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if slot.is_none() {
                            *slot = Some(format!("workspace {id}: {err}"));
                        }
                    }
                    Err(_) => {
                        failures.fetch_add(1, Ordering::SeqCst);
                        let mut slot = error_slot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if slot.is_none() {
                            *slot = Some(format!(
                                "workspace {id}: request exceeded {AGENT_REQUEST_TIMEOUT:?}"
                            ));
                        }
                    }
                }
            });
            index += 1;
            next += tick;
            tokio::time::sleep_until(next.min(deadline)).await;
        }
        let drained = tokio::time::timeout(TRANSITION_DRAIN_TIMEOUT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
        if drained.is_err() {
            return Err(DriverError::Api(format!(
                "transition drain exceeded {TRANSITION_DRAIN_TIMEOUT:?}; {} requests completed",
                succeeded.load(Ordering::SeqCst)
            )));
        }
        if let Some(err) = pump_error {
            return Err(err);
        }
        let failures = failed.load(Ordering::SeqCst);
        if failures > 0 {
            let detail = first_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .unwrap_or_else(|| "unknown transition error".to_owned());
            return Err(DriverError::Api(format!(
                "{failures} transition requests failed after {} successes: {detail}",
                succeeded.load(Ordering::SeqCst)
            )));
        }
        Ok(succeeded.load(Ordering::SeqCst))
    }

    async fn publish_synthetic(
        &self,
        agent: &AgentHandle,
        count: u32,
        payload: &[u8],
    ) -> DriverResult<u64> {
        // Real publish path: each message is one product metadata report
        // under the agent's own credential — commit plus `agent_metadata`
        // wake, exactly the collector flow. The CONTENT is synthetic
        // (never a product notification, C14 label preserved upstream).
        let count = count.min(MAX_SYNTHETIC_MESSAGES);
        if count == 0 {
            return Ok(0);
        }
        let token = self.agent_token(agent).await?;
        let started = tokio::time::Instant::now();
        let deadline = started + SYNTHETIC_PUBLISH_TIMEOUT;
        let mut published = 0u64;
        for seq in 0..u64::from(count) {
            let value = synthetic_metadata_value(payload, seq);
            let report = self
                .agent_api
                .report_metadata(&token, SYNTHETIC_METADATA_KEY, &value);
            match tokio::time::timeout_at(deadline, report).await {
                Ok(Ok(())) => published += 1,
                Ok(Err(err)) => {
                    return Err(error_with_context(
                        err,
                        &format!("synthetic publish failed after {published} real reports"),
                    ));
                }
                Err(_) => {
                    return Err(DriverError::Api(format!(
                        "synthetic publish exceeded {SYNTHETIC_PUBLISH_TIMEOUT:?} after {published} real reports"
                    )));
                }
            }
        }
        Ok(published)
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
    fn byte_sse_frames_keep_split_utf8_until_the_frame_is_complete() {
        let mut buf = b"data: {\"value\":\"\xE2\x82".to_vec();
        assert!(take_sse_byte_frames(&mut buf).expect("partial frame").is_empty());
        buf.extend_from_slice(b"\xAC\"}\n\n");
        let frames = take_sse_byte_frames(&mut buf).expect("complete UTF-8 frame");
        assert_eq!(frames.len(), 1);
        assert!(frames[0].data.contains('€'));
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
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\nid: 7004\ndata: {\"id\":7004,\"output\":\"line\"}\n\n",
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
        assert_eq!(event.seq, None, "real AgentLog payloads have no payload seq");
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
