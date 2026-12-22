//! Wire DTOs for the agent-facing control-plane API (`/api/v1/agent/*`).
//!
//! Plain serde types only, no server or HTTP dependencies (spec 07 "Agent-facing
//! API surface", decision F1: REST/SSE, not mesh frames). Bodies are JSON,
//! `snake_case`, RFC 3339 UTC timestamps; unknown fields are rejected so DTO
//! drift fails loudly. Durations are i64 milliseconds with an `_ms` suffix
//! (spec 16 section 2.1).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `POST /hello`: open an epoch and receive tuning parameters.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HelloRequest {
    pub agent_version: String,
    pub os: String,
    pub arch: String,
    pub pid: u32,
    pub boot_id: String,
    pub hostname: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub resume: Option<ResumeClaim>,
}

/// Optional mesh resume claim carried by `hello`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResumeClaim {
    pub epoch: u64,
    pub token: String,
}

impl std::fmt::Debug for ResumeClaim {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResumeClaim")
            .field("epoch", &self.epoch)
            .field("token", &"[redacted]")
            .finish()
    }
}

/// `POST /hello` response.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HelloResponse {
    pub epoch: u64,
    pub session_id: String,
    pub server_time: DateTime<Utc>,
    pub heartbeat_interval_ms: i64,
    pub stats_interval_ms: i64,
    pub log_limits: LogLimits,
    #[serde(default)]
    pub features: Vec<String>,
    /// Mesh bootstrap material (spec 08); opaque to this crate.
    #[serde(default)]
    pub mesh: Option<Value>,
    /// Replacement token to persist and use from the next request on.
    #[serde(default)]
    pub rotated_token: Option<String>,
}

impl std::fmt::Debug for HelloResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HelloResponse")
            .field("epoch", &self.epoch)
            .field("session_id", &self.session_id)
            .field("server_time", &self.server_time)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("stats_interval_ms", &self.stats_interval_ms)
            .field("log_limits", &self.log_limits)
            .field("features", &self.features)
            .field("mesh", &self.mesh)
            .field(
                "rotated_token",
                &self.rotated_token.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Per-agent log volume limits negotiated at `hello`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogLimits {
    pub max_batch_bytes: u64,
    pub max_line_bytes: u64,
    pub max_total_bytes: u64,
    pub max_agent_logs: u64,
}

/// Default limits from spec 07 (1 MiB batch, 1 MiB line, 1 MiB queue).
impl Default for LogLimits {
    fn default() -> Self {
        Self {
            max_batch_bytes: 1 << 20,
            max_line_bytes: 1 << 20,
            max_total_bytes: 1 << 20,
            max_agent_logs: 10_000_000,
        }
    }
}

/// `GET /manifest`: everything the agent learns about itself.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Manifest {
    pub agent_id: String,
    pub agent_name: String,
    pub owner_username: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub workspace_build_id: String,
    pub template_id: String,
    pub template_name: String,
    /// Set for devcontainer children; the primary agent leaves it empty.
    pub parent_id: String,
    pub environment_variables: std::collections::BTreeMap<String, String>,
    pub directory: String,
    pub motd_file: String,
    pub connection_timeout_seconds: i64,
    pub disable_direct_connections: bool,
    pub apps: Vec<AppSpec>,
    pub scripts: Vec<ScriptSpec>,
    pub metadata: Vec<MetadataCollector>,
    pub secrets: Vec<SecretSpec>,
}

/// `GET /manifest` apps entry.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AppSpec {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub external: bool,
    pub subdomain: bool,
    /// Command apps open a terminal instead of proxying HTTP. The command is
    /// trusted template configuration, never a client-supplied shell string.
    #[serde(default)]
    pub command: String,
    pub healthcheck: Option<AppHealthcheck>,
}

/// HTTP healthcheck definition for an app.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AppHealthcheck {
    pub url: String,
    pub interval_ms: i64,
    pub failure_threshold: u32,
}

/// `GET /manifest` scripts entry.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct ScriptSpec {
    pub id: String,
    pub log_source_id: String,
    pub log_path: String,
    pub script: String,
    pub cron: String,
    pub run_on_start: bool,
    pub run_on_stop: bool,
    pub start_blocks_login: bool,
    pub timeout_ms: i64,
    pub display_name: String,
    pub resource_address: String,
    pub dependencies: Vec<ScriptDependency>,
}

/// Prerequisite edge between two scripts.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScriptDependency {
    pub resource_address: String,
    pub requirement: ScriptDependencyRequirement,
}

/// `GET /manifest` metadata collector entry.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct MetadataCollector {
    pub display_name: String,
    pub key: String,
    pub script: String,
    pub interval_ms: i64,
    pub timeout_ms: i64,
}

/// `GET /manifest` secret entry: env value and/or file contents.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SecretSpec {
    pub name: String,
    pub value: String,
    pub file_path: String,
}

impl std::fmt::Debug for SecretSpec {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretSpec")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .field("file_path", &self.file_path)
            .finish()
    }
}

/// `POST /startup`: version, expanded directory, active subsystems.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StartupRequest {
    pub epoch: u64,
    pub version: String,
    pub expanded_directory: String,
    #[serde(default)]
    pub subsystems: Vec<AgentSubsystem>,
}

/// Script prerequisite requirement (spec 16 section 3.3).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScriptDependencyRequirement {
    Success,
    Completion,
}

/// Agent subsystems reported at `POST /startup`; unknown values are tolerated
/// (spec 16 section 3.3).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentSubsystem {
    Envbox,
    Envbuilder,
    Exectrace,
    #[serde(other)]
    Unknown,
}

/// `POST /heartbeat`: lease renewal plus control channel.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub epoch: u64,
    pub seq: u64,
    pub uptime_ms: i64,
    #[serde(default)]
    pub last_control_ack: Option<String>,
}

/// `POST /heartbeat` response.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatResponse {
    pub next_interval_ms: i64,
    pub control: HeartbeatControl,
    #[serde(default)]
    pub control_payload: Option<Value>,
}

/// Server-pushed instruction carried by the heartbeat response. Unknown
/// future values degrade to [`HeartbeatControl::Unknown`] (spec 16 section 2.1).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatControl {
    None,
    FlushLogs,
    ManifestChanged,
    MeshRefresh,
    Reconnect,
    Shutdown,
    #[serde(other)]
    Unknown,
}

/// Lifecycle states in monotone order (spec 16 section 3.3).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AgentLifecycle {
    Created,
    Starting,
    StartTimeout,
    StartError,
    Ready,
    ShuttingDown,
    ShutdownTimeout,
    ShutdownError,
    Off,
}

impl AgentLifecycle {
    /// Position in the allowed transition order
    /// (`created -> starting -> (start_timeout | start_error | ready)
    /// -> shutting_down -> (shutdown_timeout | shutdown_error | off)`).
    /// Terminal branches share a rank so siblings are interchangeable but no
    /// state may move to a lower rank.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Created => 0,
            Self::Starting => 1,
            Self::StartTimeout | Self::StartError | Self::Ready => 2,
            Self::ShuttingDown => 3,
            Self::ShutdownTimeout | Self::ShutdownError | Self::Off => 4,
        }
    }
}

/// `POST /lifecycle` request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LifecycleRequest {
    pub state: AgentLifecycle,
    pub changed_at: DateTime<Utc>,
    pub idempotency_key: String,
}

/// `POST /lifecycle` response.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LifecycleResponse {
    pub ok: bool,
    pub applied_state: AgentLifecycle,
}

/// A known log source.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogSource {
    pub id: String,
    pub display_name: String,
    pub icon: String,
}

/// `GET /log-sources` response.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogSourcesResponse {
    pub sources: Vec<LogSource>,
}

/// `POST /logs/{source_id}` request: an idempotent append by `seq_from`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LogBatchRequest {
    pub seq_from: u64,
    pub seq_len: u64,
    pub logs: Vec<LogEntry>,
}

/// One log line in a batch.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub created_at: DateTime<Utc>,
    pub level: LogLevel,
    pub output: String,
}

/// Log line severity (stdout as `info`, stderr as `error`, spec 07).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

/// `POST /logs/{source_id}` response.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogBatchResponse {
    pub accepted: u64,
    pub next_seq: u64,
    pub logs_length: i64,
    /// Server-side per-agent log cap tripped; the agent stops enqueueing.
    pub logs_overflowed: bool,
}

/// `POST /script-timings` request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScriptTimingsRequest {
    pub timings: Vec<ScriptTiming>,
}

/// One finished script run, idempotent by `script_id` + `start`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScriptTiming {
    pub script_id: String,
    pub stage: ScriptStage,
    pub status: ScriptStatus,
    pub exit_code: Option<i32>,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

/// Which lifecycle phase ran a script.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScriptStage {
    Start,
    Stop,
    Cron,
}

/// Outcome of a script run (spec 07 execution rules).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScriptStatus {
    Ok,
    ExitFailure,
    TimedOut,
    PipesLeftOpen,
    Skipped,
    Canceled,
}

/// `POST /metadata` request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetadataRequest {
    pub metadata: Vec<MetadataReport>,
}

/// One collector result; latest write wins per key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetadataReport {
    pub key: String,
    pub collected_at: DateTime<Utc>,
    pub age_ms: i64,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// `POST /app-health` request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppHealthRequest {
    pub healths: Vec<AppHealthReport>,
}

/// One app's health.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppHealthReport {
    pub app_id: String,
    pub health: AppHealth,
    #[serde(default)]
    pub reason: Option<String>,
}

/// App health values (spec 16 section 3.3).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppHealth {
    Disabled,
    Initializing,
    Healthy,
    Unhealthy,
}

/// `POST /stats` request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StatsRequest {
    pub epoch: u64,
    pub stats: StatsReport,
    #[serde(default)]
    pub metrics: Vec<MetricSample>,
}

/// Session and resource counters for one interval.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StatsReport {
    pub session_count: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub connections_by_protocol: std::collections::BTreeMap<String, u64>,
    pub cpu_percent: f64,
    pub memory_bytes: u64,
}

/// One named metric sample.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetricSample {
    pub name: String,
    pub value: f64,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

/// `POST /stats` response: server-negotiated report cadence.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatsResponse {
    pub report_interval_ms: i64,
}

/// `POST /connections` request: connection audit events.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionEventsRequest {
    pub events: Vec<ConnectionEvent>,
}

/// One connection audit event, idempotent by `id`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionEvent {
    pub id: String,
    pub action: String,
    pub method: String,
    pub app_name: String,
    pub ip: String,
    pub status_code: u16,
    #[serde(default)]
    pub reason: Option<String>,
    pub client_session_id: String,
    #[serde(default)]
    pub rx_bytes: Option<u64>,
    #[serde(default)]
    pub tx_bytes: Option<u64>,
    pub timestamp: DateTime<Utc>,
}

/// `POST /secrets/ack`: report which secrets were applied.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretsAckRequest {
    pub wrote_files: Vec<String>,
    pub env_names: Vec<String>,
    pub failed: Vec<String>,
}

/// `POST /close`: announce intentional exit (spec 07 shutdown step ordering).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CloseRequest {
    pub epoch: u64,
    pub exit_code: i32,
    pub reason: String,
}

/// Shared `{ok}` envelope for mutating calls without a richer response.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub ok: bool,
}

impl Ack {
    #[must_use]
    pub fn ok() -> Self {
        Self { ok: true }
    }
}

/// Payload shape of the `GET /stream` SSE channel (server-initiated work).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StreamEvent {
    pub event: StreamEventKind,
    #[serde(default)]
    pub payload: Option<Value>,
}

/// Server-pushed stream event kinds. Unknown future kinds survive decoding.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamEventKind {
    Shutdown,
    Reinit,
    FlushLogs,
    PortShare,
    MeshRoster,
    #[serde(other)]
    Unknown,
}

/// Initialization sent before a terminal byte stream starts. The frame is a
/// little-endian `u16` length followed by this JSON document.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TerminalInit {
    pub session: uuid::Uuid,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub shell: Option<String>,
    /// A template-defined command app slug. Arbitrary commands are deliberately
    /// not part of this client-controlled structure.
    #[serde(default)]
    pub app: Option<String>,
    /// `container_user` (spec 38 section 10): the Unix account the child agent
    /// switches to before spawning the shell. The server resolves the value
    /// and validates the `[a-z0-9._-]{1,32}` pattern; the agent re-validates
    /// and refuses the attach with `user-switch-unavailable` unless it runs as
    /// uid 0. Absent means "run as the agent's own user".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

impl TerminalInit {
    #[must_use]
    pub const fn new(session: uuid::Uuid, cols: u16, rows: u16) -> Self {
        Self {
            session,
            cols,
            rows,
            shell: None,
            app: None,
            user: None,
        }
    }
}

/// Text control frames carried alongside raw binary terminal bytes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalControl {
    Ready {
        session: uuid::Uuid,
    },
    Resize {
        cols: u16,
        rows: u16,
    },
    Exit {
        #[serde(default)]
        code: Option<i32>,
    },
}

/// Largest accepted initialization document. This leaves ample room for shell
/// and app selectors while keeping the length prefix bounded.
pub const TERMINAL_INIT_MAX_BYTES: usize = 16 * 1024;

/// Encode the length-prefixed terminal initialization handshake.
///
/// # Errors
///
/// Returns an error when JSON serialization fails or the document exceeds the
/// `u16` length prefix.
pub fn encode_terminal_init(init: &TerminalInit) -> Result<Vec<u8>, TerminalInitFrameError> {
    let json = serde_json::to_vec(init)?;
    let length = u16::try_from(json.len()).map_err(|_| TerminalInitFrameError::TooLarge)?;
    if json.len() > TERMINAL_INIT_MAX_BYTES {
        return Err(TerminalInitFrameError::TooLarge);
    }
    let mut framed = Vec::with_capacity(json.len() + 2);
    framed.extend_from_slice(&length.to_le_bytes());
    framed.extend_from_slice(&json);
    Ok(framed)
}

/// Decode one complete length-prefixed terminal initialization handshake.
///
/// # Errors
///
/// Returns an error for truncation, trailing bytes, oversize documents, or
/// invalid JSON.
pub fn decode_terminal_init(frame: &[u8]) -> Result<TerminalInit, TerminalInitFrameError> {
    if frame.len() < 2 {
        return Err(TerminalInitFrameError::Truncated);
    }
    let length = usize::from(u16::from_le_bytes([frame[0], frame[1]]));
    if length > TERMINAL_INIT_MAX_BYTES {
        return Err(TerminalInitFrameError::TooLarge);
    }
    if frame.len() != length + 2 {
        return Err(TerminalInitFrameError::LengthMismatch);
    }
    Ok(serde_json::from_slice(&frame[2..])?)
}

/// Terminal initialization framing or JSON failure.
#[derive(Debug)]
pub enum TerminalInitFrameError {
    Json(serde_json::Error),
    TooLarge,
    Truncated,
    LengthMismatch,
}

impl std::fmt::Display for TerminalInitFrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(formatter, "invalid terminal init JSON: {error}"),
            Self::TooLarge => formatter.write_str("terminal init frame is too large"),
            Self::Truncated => formatter.write_str("terminal init frame is truncated"),
            Self::LengthMismatch => formatter.write_str("terminal init frame length mismatch"),
        }
    }
}

impl std::error::Error for TerminalInitFrameError {}

impl From<serde_json::Error> for TerminalInitFrameError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_wire_values_are_snake_case() {
        let cases = [
            (AgentLifecycle::Created, "\"created\""),
            (AgentLifecycle::Starting, "\"starting\""),
            (AgentLifecycle::StartTimeout, "\"start_timeout\""),
            (AgentLifecycle::StartError, "\"start_error\""),
            (AgentLifecycle::Ready, "\"ready\""),
            (AgentLifecycle::ShuttingDown, "\"shutting_down\""),
            (AgentLifecycle::ShutdownTimeout, "\"shutdown_timeout\""),
            (AgentLifecycle::ShutdownError, "\"shutdown_error\""),
            (AgentLifecycle::Off, "\"off\""),
        ];
        for (state, want) in cases {
            assert_eq!(serde_json::to_string(&state).unwrap(), want);
            let back: AgentLifecycle = serde_json::from_str(want).unwrap();
            assert_eq!(back, state);
        }
    }

    #[test]
    fn lifecycle_rank_order() {
        assert!(AgentLifecycle::Created.rank() < AgentLifecycle::Starting.rank());
        assert!(AgentLifecycle::Starting.rank() < AgentLifecycle::Ready.rank());
        assert_eq!(
            AgentLifecycle::Ready.rank(),
            AgentLifecycle::StartError.rank()
        );
        assert!(AgentLifecycle::Ready.rank() < AgentLifecycle::ShuttingDown.rank());
        assert!(AgentLifecycle::ShuttingDown.rank() < AgentLifecycle::Off.rank());
    }

    #[test]
    fn script_status_wire_values() {
        let cases = [
            (ScriptStatus::Ok, "\"ok\""),
            (ScriptStatus::ExitFailure, "\"exit_failure\""),
            (ScriptStatus::TimedOut, "\"timed_out\""),
            (ScriptStatus::PipesLeftOpen, "\"pipes_left_open\""),
            (ScriptStatus::Skipped, "\"skipped\""),
            (ScriptStatus::Canceled, "\"canceled\""),
        ];
        for (status, want) in cases {
            assert_eq!(serde_json::to_string(&status).unwrap(), want);
        }
    }

    #[test]
    fn unknown_control_falls_back() {
        let json = r#"{"next_interval_ms":20000,"control":"warp_drive","control_payload":null}"#;
        let resp: HeartbeatResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.control, HeartbeatControl::Unknown);
    }

    #[test]
    fn unknown_fields_rejected() {
        let json = r#"{"epoch":1,"seq":0,"uptime_ms":0,"last_control_ack":null,"extra":true}"#;
        assert!(serde_json::from_str::<HeartbeatRequest>(json).is_err());
    }

    #[test]
    fn log_batch_roundtrip() {
        let req = LogBatchRequest {
            seq_from: 0,
            seq_len: 1,
            logs: vec![LogEntry {
                created_at: "2026-12-19T00:00:00Z".parse().unwrap(),
                level: LogLevel::Info,
                output: "hello".to_owned(),
            }],
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"created_at\":\"2026-12-19T00:00:00Z\""));
        let back: LogBatchRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn terminal_init_frame_uses_little_endian_length_and_roundtrips() {
        let init = TerminalInit {
            shell: Some("/bin/sh".to_owned()),
            ..TerminalInit::new(
                uuid::Uuid::parse_str("123e4567-e89b-42d3-a456-426614174000").unwrap(),
                80,
                24,
            )
        };
        let json = serde_json::to_vec(&init).unwrap();
        let frame = encode_terminal_init(&init).unwrap();
        assert_eq!(
            &frame[..2],
            &u16::try_from(json.len()).unwrap().to_le_bytes()
        );
        assert_eq!(&frame[2..], json.as_slice());
        assert_eq!(decode_terminal_init(&frame).unwrap(), init);
    }

    #[test]
    fn terminal_init_user_is_absent_when_unset_and_roundtrips_when_set() {
        // Wire compatibility: an init without `user` must serialize exactly as
        // before the spec 38 field existed, and an older document without the
        // field must decode.
        let legacy = br#"{"session":"123e4567-e89b-42d3-a456-426614174000","cols":80,"rows":24}"#;
        let decoded: TerminalInit = serde_json::from_slice(legacy).unwrap();
        assert_eq!(decoded.user, None);
        let json = serde_json::to_string(&decoded).unwrap();
        assert!(!json.contains("user"), "{json}");

        let with_user = TerminalInit {
            user: Some("dev".to_owned()),
            ..decode_terminal_init(&encode_terminal_init(&decoded).unwrap()).unwrap()
        };
        let frame = encode_terminal_init(&with_user).unwrap();
        assert_eq!(decode_terminal_init(&frame).unwrap(), with_user);
    }

    #[test]
    fn terminal_init_frame_enforces_size_and_exact_length() {
        let init = TerminalInit::new(uuid::Uuid::nil(), 80, 24);
        let oversize = TerminalInit {
            shell: Some("x".repeat(TERMINAL_INIT_MAX_BYTES)),
            ..init.clone()
        };
        assert!(matches!(
            encode_terminal_init(&oversize),
            Err(TerminalInitFrameError::TooLarge)
        ));
        assert!(matches!(
            decode_terminal_init(&[]),
            Err(TerminalInitFrameError::Truncated)
        ));
        assert!(matches!(
            decode_terminal_init(&[0x01, 0x40]),
            Err(TerminalInitFrameError::TooLarge)
        ));

        let frame = encode_terminal_init(&init).unwrap();
        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(matches!(
            decode_terminal_init(&trailing),
            Err(TerminalInitFrameError::LengthMismatch)
        ));
        let mut truncated = frame;
        truncated.pop();
        assert!(matches!(
            decode_terminal_init(&truncated),
            Err(TerminalInitFrameError::LengthMismatch)
        ));
        assert!(matches!(
            decode_terminal_init(&[0x01]),
            Err(TerminalInitFrameError::Truncated)
        ));
    }

    #[test]
    fn credential_bearing_debug_output_is_redacted() {
        let secret = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
        let resume = ResumeClaim {
            epoch: 7,
            token: secret.to_owned(),
        };
        let hello = HelloResponse {
            epoch: 7,
            session_id: "session".to_owned(),
            server_time: Utc::now(),
            heartbeat_interval_ms: 20_000,
            stats_interval_ms: 60_000,
            log_limits: LogLimits::default(),
            features: Vec::new(),
            mesh: None,
            rotated_token: Some(secret.to_owned()),
        };
        let manifest = Manifest {
            secrets: vec![SecretSpec {
                name: "TOKEN".to_owned(),
                value: secret.to_owned(),
                file_path: String::new(),
            }],
            ..Manifest::default()
        };

        for rendered in [
            format!("{resume:?}"),
            format!("{hello:?}"),
            format!("{manifest:?}"),
        ] {
            assert!(!rendered.contains(secret), "{rendered}");
            assert!(!rendered.contains("bbbbbbbb"), "{rendered}");
            assert!(rendered.contains("[redacted]"), "{rendered}");
        }
    }
}
