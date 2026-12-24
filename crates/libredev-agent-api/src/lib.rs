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
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AppHealthcheck {
    pub url: String,
    pub interval_ms: i64,
    pub failure_threshold: u32,
    /// Headers the agent adds to every probe GET. Health endpoints behind
    /// auth (basic/bearer) are common, so the declaration carries them.
    /// Values are credentials: [`Self`]'s `Debug` redacts them, the probe's
    /// failure reasons never quote them, and no dashboard projection echoes
    /// them. Wire compatibility: the field is omitted from serialized
    /// manifests while empty, so manifests for apps that declare no probe
    /// headers stay byte-identical for older agents (these structs reject
    /// unknown fields); only templates that declare probe headers require
    /// an agent new enough to send them.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub headers: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for AppHealthcheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Names are not secret; values are.
        let redacted: std::collections::BTreeMap<&str, &str> = self
            .headers
            .keys()
            .map(|name| (name.as_str(), "[redacted]"))
            .collect();
        formatter
            .debug_struct("AppHealthcheck")
            .field("url", &self.url)
            .field("interval_ms", &self.interval_ms)
            .field("failure_threshold", &self.failure_threshold)
            .field("headers", &redacted)
            .finish()
    }
}

/// Maximum probe headers delivered to one app, matching the provider-side
/// declaration discipline; templates declaring more get the first
/// [`Self`]-sorted names after clamping.
pub const MAX_HEALTHCHECK_HEADERS: usize = 16;
/// Upper bound on a probe header name in bytes.
pub const MAX_HEALTHCHECK_HEADER_NAME_BYTES: usize = 128;
/// Upper bound on a probe header value in bytes.
pub const MAX_HEALTHCHECK_HEADER_VALUE_BYTES: usize = 512;

/// True when `name` is a usable HTTP field name: non-empty, within the
/// bound, and printable ASCII without spaces (the token grammar the wire
/// requires, so no CRLF/whitespace injection reaches the prober).
fn healthcheck_header_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEALTHCHECK_HEADER_NAME_BYTES
        && name.bytes().all(|byte| byte.is_ascii_graphic())
}

/// True when `value` fits the bound and holds only field-content bytes:
/// printable ASCII, spaces, and tabs (no CR/LF, no control characters).
fn healthcheck_header_value_ok(value: &str) -> bool {
    value.len() <= MAX_HEALTHCHECK_HEADER_VALUE_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ' || byte == b'\t')
}

/// Clamp a declared probe-header map (from template state or the stored
/// jsonb column) into the wire bounds: pairs whose name or value is missing,
/// malformed, or oversized are dropped, and the sorted result is truncated
/// to [`MAX_HEALTHCHECK_HEADERS`]. Used by the server when building the
/// manifest; the prober additionally rejects anything its HTTP library
/// refuses, so a compromised or buggy declaration cannot bloat the manifest
/// or inject extra requests.
#[must_use]
pub fn clamp_healthcheck_headers<'a>(
    declared: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> std::collections::BTreeMap<String, String> {
    let mut clamped = std::collections::BTreeMap::new();
    for (name, value) in declared {
        let Some(value) = value else { continue };
        if healthcheck_header_name_ok(name) && healthcheck_header_value_ok(value) {
            clamped.insert(name.to_owned(), value.to_owned());
        }
    }
    if clamped.len() > MAX_HEALTHCHECK_HEADERS {
        let keep = MAX_HEALTHCHECK_HEADERS;
        let overflow: Vec<String> = clamped.keys().skip(keep).cloned().collect();
        for name in overflow {
            clamped.remove(&name);
        }
    }
    clamped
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

/// `POST /app-status` request: one app status transition of an app owned by
/// the reporting agent (spec 16 `AppStatus`). This is the producer side of
/// the statuses channel and stays independent of [`AppHealthRequest`]:
/// health is the agent's own probe verdict, a status transition is the app's
/// self-reported lifecycle step. The agent resolves the app identity itself
/// (its manifest maps the in-workspace slug to the app UUID), so the local
/// producer never handles a UUID, and this document carries the resolved
/// UUID to the server, which independently re-checks agent ownership.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppStatusRequest {
    /// UUID text of an app of the reporting agent (server-validated).
    pub app_id: String,
    pub state: AppStatusState,
    /// Omitted while empty: the server defaults an absent message to the
    /// empty string, so a minimal transition stays minimal on the wire.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// Omitted while `None`; when present the server retains it only if it
    /// parses as an `http`, `https`, or `file` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
}

/// One app status transition state (spec 16 `AppStatus.state`). The wire and
/// stored spelling is the snake_case name itself.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppStatusState {
    Working,
    Idle,
    Complete,
    Failure,
}

impl AppStatusState {
    /// Lowercase wire spelling (the stored value).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::Idle => "idle",
            Self::Complete => "complete",
            Self::Failure => "failure",
        }
    }

    /// Parse the server's exact vocabulary. Deliberately no unknown-value
    /// fallback (unlike server-pushed enums such as [`HeartbeatControl`]):
    /// a status transition is producer-authored data, and coercing an
    /// unrecognized state would falsify the reported lifecycle.
    #[must_use]
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "working" => Some(Self::Working),
            "idle" => Some(Self::Idle),
            "complete" => Some(Self::Complete),
            "failure" => Some(Self::Failure),
            _ => None,
        }
    }
}

/// Upper bound on an app-status transition message in bytes. Mirrors the
/// server's post-normalization stored cap, so a transition the agent
/// forwards is never silently truncated at insertion: an over-long message
/// is refused at the local intake instead.
pub const MAX_APP_STATUS_MESSAGE_BYTES: usize = 160;
/// Upper bound on an app-status uri in bytes. The server re-validates the
/// URI independently; the agent refuses oversized ones at intake so a
/// workspace app gets an honest error at the socket.
pub const MAX_APP_STATUS_URI_BYTES: usize = 2_048;

#[cfg(test)]
mod app_status_dto_tests {
    use super::*;

    const APP_ID: &str = "0a9ebe6a-466d-4d6e-a9f8-3f0f2a6d1f2a";

    #[test]
    fn state_wire_values_are_snake_case_and_roundtrip() {
        let cases = [
            (AppStatusState::Working, "\"working\""),
            (AppStatusState::Idle, "\"idle\""),
            (AppStatusState::Complete, "\"complete\""),
            (AppStatusState::Failure, "\"failure\""),
        ];
        for (state, want) in cases {
            assert_eq!(serde_json::to_string(&state).unwrap(), want);
            assert_eq!(serde_json::from_str::<AppStatusState>(want).unwrap(), state);
            assert_eq!(AppStatusState::from_wire(state.as_str()), Some(state));
        }
        // Unknown state spellings never decode (server vocabulary is exact).
        assert!(serde_json::from_str::<AppStatusState>("\"running\"").is_err());
        assert_eq!(AppStatusState::from_wire("Running"), None);
        assert_eq!(AppStatusState::from_wire(""), None);
    }

    #[test]
    fn minimal_request_carries_only_app_id_and_state() {
        let req = AppStatusRequest {
            app_id: APP_ID.to_owned(),
            state: AppStatusState::Working,
            message: String::new(),
            uri: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(
            json,
            format!(r#"{{"app_id":"{APP_ID}","state":"working"}}"#)
        );
        let back: AppStatusRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn full_request_uses_the_servers_field_names_and_roundtrips() {
        let req = AppStatusRequest {
            app_id: APP_ID.to_owned(),
            state: AppStatusState::Failure,
            message: "indexer crashed".to_owned(),
            uri: Some("https://build.example/step/7".to_owned()),
        };
        let json = serde_json::to_string(&req).unwrap();
        for fragment in [
            "\"app_id\":",
            "\"state\":\"failure\"",
            "\"message\":\"indexer crashed\"",
            "\"uri\":\"https://build.example/step/7\"",
        ] {
            assert!(json.contains(fragment), "{fragment} missing from {json}");
        }
        let back: AppStatusRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn request_rejects_unknown_fields_and_missing_required_state() {
        assert!(
            serde_json::from_str::<AppStatusRequest>(r#"{"app_id":"a","state":"idle","epoch":4}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<AppStatusRequest>(r#"{"app_id":"a"}"#).is_err());
    }
}

/// `POST /agent/listening-ports` request: the agent's current snapshot of
/// TCP ports LISTENing on its own loopback (or unspecified) addresses, as
/// scanned from the host's own socket tables. Only what the scanner really
/// observed travels: an empty `ports` list is the honest "nothing is
/// listening" report, never a placeholder. Server-side reads surface
/// freshness separately so a stopped redial loop can never masquerade as a
/// live empty scan.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListeningPortsRequest {
    /// Deduplicated, sorted TCP listener ports (9..=65535; 1..=8 are the
    /// reserved agent service ports and never appear).
    pub ports: Vec<u16>,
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

/// Session and resource counters for one interval. Packet counters and the
/// connection-latency median are first-class fields (mirroring the reference
/// agent's stats report): the server persists them instead of dropping
/// anything the agent actually measured. `apps_session_count` carries the
/// agent-side live-session gauge per app label.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StatsReport {
    pub session_count: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Cumulative packets received from peers (agent-side ingress counting).
    pub rx_packets: u64,
    /// Cumulative packets transmitted to peers.
    pub tx_packets: u64,
    /// Median loopback/dial connect latency in milliseconds over recent
    /// samples; `0.0` means "never measured", matching the reference
    /// protocol where non-positive latency is filtered as unknown.
    pub connection_median_latency_ms: f64,
    pub connections_by_protocol: std::collections::BTreeMap<String, u64>,
    /// Live proxied session count per app label (`{host}:{port}` of the
    /// authorized loopback service); absent apps have no sessions.
    pub apps_session_count: std::collections::BTreeMap<String, u64>,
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

/// `POST /connections` request: connection audit events. The server ingests
/// the batch idempotently, one row per `id`; nothing on this wire carries
/// end-user identity, and the server never infers one from it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionEventsRequest {
    pub events: Vec<ConnectionEvent>,
}

/// One connection audit event, idempotent by `id`.
///
/// `id` names one connection for its whole lifecycle: the reporting host
/// (reconnecting PTY, local-API tcp forward) allocates it once per
/// connection and reuses the exact value for the `connect` event and the
/// single `disconnect` close, so a batch replay cannot duplicate a row and
/// a close always lands on its own row. `disconnect` carries the close
/// `reason` and final `status_code` plus the `rx_bytes`/`tx_bytes` totals.
/// `app_name` is the reported destination (app slug or `host:port`) —
/// audit content only; the server projects it but never authorizes from
/// it. `method` stays inside the server-side vocabulary (`terminal`,
/// `port_forwarding`, `workspace_app`, `tunnel`, `ssh`).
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

// ---------------------------------------------------------------------------
// Agent firewall (spec 15 governed design): policy pull + decision reporting.
// ---------------------------------------------------------------------------

/// Upper bound on `logs` entries in one `POST /firewall/logs` request,
/// mirroring the reference batch cap so one oversized batch cannot pin the
/// ingestion path (the reference rejects rather than truncates).
pub const MAX_FIREWALL_LOGS_PER_BATCH: usize = 1_000;

/// Allow/deny verdict shared by rules and reported decisions.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallAction {
    #[serde(rename = "allow")]
    Allow,
    #[serde(rename = "deny")]
    Deny,
}

impl FirewallAction {
    /// Lowercase stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

impl std::fmt::Display for FirewallAction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Traffic direction a rule matches or a decision was taken on.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallDirection {
    #[serde(rename = "inbound")]
    Inbound,
    #[serde(rename = "outbound")]
    Outbound,
    #[serde(rename = "any")]
    Any,
}

impl FirewallDirection {
    /// Lowercase stored spelling; `any` never appears on a reported decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Any => "any",
        }
    }
}

/// Transport protocol a rule matches or a decision was taken on.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallProtocol {
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "udp")]
    Udp,
    #[serde(rename = "any")]
    Any,
}

impl FirewallProtocol {
    /// Lowercase stored spelling; `any` never appears on a reported decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Any => "any",
        }
    }
}

/// One firewall rule as the agent evaluates it. Rules are matched in
/// ascending `priority` (ties keep the published order) and the first match
/// decides; the response-level `default_action` applies when none match.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    /// Stable rule identity (server-minted uuid text) echoed into the
    /// `matched_rule` field of reported decisions.
    pub id: String,
    /// Lower numbers match first.
    pub priority: i32,
    pub action: FirewallAction,
    pub direction: FirewallDirection,
    pub protocol: FirewallProtocol,
    /// Destination CIDR (v4 or v6), `None` matching every address.
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub port_min: Option<u16>,
    #[serde(default)]
    pub port_max: Option<u16>,
}

/// `GET /firewall/rules` response: the organization's current policy. An
/// organization without a policy (or with `enabled == false`) still answers
/// with `version: 0` and an empty list: the agent keeps enforcement off
/// without special-casing a missing row.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallRulesResponse {
    pub enabled: bool,
    pub default_action: FirewallAction,
    /// Published policy version; `0` means "no policy has ever been
    /// published", which the agent treats exactly like disabled.
    pub version: i64,
    pub rules: Vec<FirewallRule>,
}

impl Default for FirewallRulesResponse {
    fn default() -> Self {
        Self {
            enabled: false,
            default_action: FirewallAction::Deny,
            version: 0,
            rules: Vec::new(),
        }
    }
}

/// `POST /firewall/logs` request: one batch of decisions from one session.
/// Empty batches are accepted and skipped (the reference behavior), batches
/// over [`MAX_FIREWALL_LOGS_PER_BATCH`] are rejected with 400.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FirewallLogsRequest {
    /// Session id minted by the agent; the first batch carrying it lazily
    /// creates the session row.
    pub session_id: String,
    /// Process the agent confines; recorded on the lazily created session.
    #[serde(default)]
    pub confined_process_name: String,
    pub logs: Vec<FirewallDecisionLog>,
}

/// One reported decision. `sequence_number` is the agent's per-session
/// monotone counter: replays after a reconnect dedup against it, and the
/// server's own arrival cursor (not this field) is the read cursor.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FirewallDecisionLog {
    pub sequence_number: i64,
    pub captured_at: DateTime<Utc>,
    pub action: FirewallAction,
    pub protocol: FirewallProtocol,
    pub direction: FirewallDirection,
    /// Destination as observed: `host:port`, `ip:port`, or a URL. The agent
    /// must strip URL credentials before reporting; the server strips them
    /// again as defense in depth.
    pub destination: String,
    #[serde(default)]
    pub port: Option<u16>,
    /// Rule identity that allowed the traffic; ignored (dropped) for denies.
    #[serde(default)]
    pub matched_rule: Option<String>,
}

// ---------------------------------------------------------------------------
// CLI dotfiles lifecycle projection (`POST /agent/dotfiles-state`).
// ---------------------------------------------------------------------------

/// Upper bound the server places on one `POST /agent/dotfiles-state` body.
/// Comfortably above the largest payload the per-field bounds below can
/// produce (64 conflicts x 3 x 1 KiB paths + 32 instructions + the error),
/// while refusing anything bulkier before parsing amplifies it.
pub const MAX_DOTFILES_STATE_BODY_BYTES: usize = 512 * 1024;
/// Upper bound on projected `.bak` conflict rows in one report. The CLI
/// records at most one row per dotfile replaced; a larger collection is a
/// forged or runaway state file, and the server refuses rather than
/// truncating a review surface.
pub const DOTFILES_MAX_CONFLICTS: usize = 64;
/// Upper bound on each `source`/`destination`/`backup` path in a conflict
/// row. Paths are projected verbatim for the owner's review, so an
/// oversized one is refused, never truncated into a misleading location.
pub const DOTFILES_MAX_CONFLICT_FIELD_CHARS: usize = 1_024;
/// Upper bound on projected instruction lines in one report.
pub const DOTFILES_MAX_INSTRUCTIONS: usize = 32;
/// Per-instruction length bound after sanitization (longer lines are
/// truncated with a visible ellipsis, keeping every line single-line).
pub const DOTFILES_MAX_INSTRUCTION_CHARS: usize = 512;
/// Bound on the projected `last_error` after sanitization.
pub const DOTFILES_MAX_ERROR_CHARS: usize = 2_048;

/// Status vocabulary accepted by the ingestion surface: only completed CLI
/// runs. Deliberately no `never` and no unknown-value fallback (same rule
/// as [`AppStatusState`]): `never` is the *absence* of a run, which is
/// honestly expressed by the absence of a report — a producer-authored
/// `never` would let a replayed or forged report erase real history, and
/// coercing an unrecognized status would falsify the lifecycle.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DotfilesLifecycleStatus {
    Success,
    Failure,
}

impl DotfilesLifecycleStatus {
    /// Lowercase stored spelling (`user_dotfiles.status`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

/// One symlink conflict from the CLI state file. `backup` is the
/// non-overwriting `.bak` path the CLI preserved; the server projects the
/// row and never deletes or touches the file.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DotfilesConflictReport {
    pub source: String,
    pub destination: String,
    pub backup: String,
}

/// `POST /agent/dotfiles-state`: the CLI's `.libredev-dotfiles.json` state
/// file, field-for-field, reported by the trusted in-workspace agent.
///
/// Ownership is structural: the server binds the projection to the owner
/// of the *authenticated agent's* workspace/build chain, so the document
/// carries no user id — and `deny_unknown_fields` refuses any attempt to
/// smuggle one (`user_id`, `workspace_id`, `agent_id` are unknown here,
/// same posture as [`crate::MetadataRequest`] carrying no agent id). The
/// server validates the repository/branch binding, the timestamp
/// ordering, the recognized install-script allowlist, and the size of
/// every collection, and it never clones, symlinks, or executes anything
/// this document mentions.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DotfilesStateRequest {
    pub repository: String,
    #[serde(default)]
    pub branch: Option<String>,
    pub status: DotfilesLifecycleStatus,
    #[serde(default)]
    pub last_success_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_failure_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub conflicts: Vec<DotfilesConflictReport>,
    #[serde(default)]
    pub install_script: Option<String>,
    #[serde(default)]
    pub instructions: Vec<String>,
}

impl std::fmt::Debug for DotfilesStateRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `repository` can carry embedded URL credentials (a token-pinned
        // clone URL) and `last_error` quotes Git output verbatim; neither
        // belongs in diagnostics. The rest is local paths and counters.
        formatter
            .debug_struct("DotfilesStateRequest")
            .field("repository", &"[redacted]")
            .field("branch", &self.branch)
            .field("status", &self.status)
            .field("last_success_at", &self.last_success_at)
            .field("last_failure_at", &self.last_failure_at)
            .field("last_error", &self.last_error.as_ref().map(|_| "[redacted]"))
            .field("conflicts", &self.conflicts)
            .field("install_script", &self.install_script)
            .field("instructions", &"[redacted; see last_error rules]")
            .finish()
    }
}

/// Why an accepted-and-valid report was not applied to the owner's row.
/// Stable machine-readable codes; neither is an error condition (the
/// report stays acknowledged so the agent can stop resending it).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DotfilesIngestReason {
    /// The state file names a different repository/branch than the owner's
    /// stored configuration: a stale file from before a configuration edit
    /// (or a forged report), never a projection for the new configuration.
    ConfigMismatch,
    /// A newer projection already landed: an older or replayed report must
    /// not move the projection backwards.
    Stale,
}

/// `POST /agent/dotfiles-state` response. `applied: false` with a reason
/// is an honest acknowledgement, not a failure: the server kept the newer
/// or configuration-bound state it already had.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DotfilesStateResponse {
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<DotfilesIngestReason>,
}

#[cfg(test)]
mod dotfiles_state_dto_tests {
    use super::*;
    use serde_json::json;

    fn full_request() -> DotfilesStateRequest {
        DotfilesStateRequest {
            repository: "https://example.invalid/dotfiles.git".to_owned(),
            branch: Some("main".to_owned()),
            status: DotfilesLifecycleStatus::Success,
            last_success_at: Some("2026-12-23T10:00:00Z".parse().expect("rfc3339")),
            last_failure_at: Some("2026-12-22T09:00:00Z".parse().expect("rfc3339")),
            last_error: Some("git clone failed (exit 128)".to_owned()),
            conflicts: vec![DotfilesConflictReport {
                source: "/home/coder/.dotfiles/.vimrc".to_owned(),
                destination: "/home/coder/.vimrc".to_owned(),
                backup: "/home/coder/.vimrc.bak.1".to_owned(),
            }],
            install_script: Some("/home/coder/.dotfiles/install.sh".to_owned()),
            instructions: vec!["Review the conflict at /home/coder/.vimrc.".to_owned()],
        }
    }

    #[test]
    fn lifecycle_status_vocabulary_is_completed_runs_only() {
        assert_eq!(serde_json::to_value(DotfilesLifecycleStatus::Success).unwrap(), json!("success"));
        assert_eq!(serde_json::to_value(DotfilesLifecycleStatus::Failure).unwrap(), json!("failure"));
        assert_eq!(DotfilesLifecycleStatus::Success.as_str(), "success");
        assert_eq!(DotfilesLifecycleStatus::Failure.as_str(), "failure");
        // `never` means "no run has happened": honestly reported by the
        // absence of a report, never by one. Unknown/future statuses never
        // decode either — producer-authored lifecycle data is never coerced.
        for rejected in ["never", "reconciling", "Success", ""] {
            let payload = format!("\"{rejected}\"");
            assert!(
                serde_json::from_str::<DotfilesLifecycleStatus>(&payload).is_err(),
                "{rejected:?} must not decode"
            );
        }
    }

    #[test]
    fn request_carries_exactly_the_cli_state_file_fields() {
        // The CLI `DotfilesState` struct
        // (crates/libredev-cli/src/dotfiles.rs) is the producer: the agent
        // parses its file into this DTO field-for-field.
        let cli_shaped = json!({
            "repository": "https://example.invalid/dotfiles.git",
            "branch": null,
            "status": "success",
            "last_success_at": "2026-12-23T10:00:00+00:00",
            "last_failure_at": null,
            "last_error": null,
            "conflicts": [],
            "install_script": null,
            "instructions": ["installed"]
        });
        let parsed: DotfilesStateRequest =
            serde_json::from_value(cli_shaped.clone()).expect("CLI state shape");
        assert_eq!(parsed.status, DotfilesLifecycleStatus::Success);
        assert!(parsed.last_success_at.is_some());
        assert_eq!(parsed.instructions, ["installed"]);

        let serialized = serde_json::to_value(&full_request()).expect("serialize");
        let mut keys: Vec<&str> = serialized.as_object().expect("object").keys().map(String::as_str).collect();
        let mut expected: Vec<&str> = cli_shaped.as_object().expect("object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        expected.sort_unstable();
        assert_eq!(keys, expected, "the report wire is the CLI state file wire");
    }

    #[test]
    fn ownership_fields_and_smuggled_keys_are_refused() {
        // The server derives the owner from the authenticated agent's
        // workspace chain; any identity in the body is an unknown field.
        for smuggled in [
            json!({"repository": "r", "status": "success", "user_id": "u"}),
            json!({"repository": "r", "status": "success", "owner_id": "u"}),
            json!({"repository": "r", "status": "success", "workspace_id": "w"}),
            json!({"repository": "r", "status": "success", "agent_id": "a"}),
            json!({"repository": "r", "status": "success", "confirm": true}),
            json!({"status": "success"}),
        ] {
            assert!(
                serde_json::from_value::<DotfilesStateRequest>(smuggled.clone()).is_err(),
                "body {smuggled} must fail closed"
            );
        }
        // Conflicts are a closed shape too.
        assert!(serde_json::from_value::<DotfilesConflictReport>(json!({
            "source": "s", "destination": "d", "backup": "b", "delete": true
        }))
        .is_err());
    }

    #[test]
    fn response_minimizes_and_roundtrips() {
        let ack = DotfilesStateResponse { applied: true, reason: None };
        assert_eq!(serde_json::to_value(&ack).unwrap(), json!({"applied": true}));
        let refused = DotfilesStateResponse {
            applied: false,
            reason: Some(DotfilesIngestReason::ConfigMismatch),
        };
        let back: DotfilesStateResponse =
            serde_json::from_value(serde_json::to_value(&refused).unwrap()).expect("roundtrip");
        assert_eq!(back, refused);
        assert!(serde_json::from_value::<DotfilesStateResponse>(json!({"applied": true, "extra": 1})).is_err());
    }

    #[test]
    fn debug_never_prints_the_repository_or_error_text() {
        let request = full_request();
        let rendered = format!("{request:?}");
        assert!(!rendered.contains("example.invalid"), "{rendered}");
        assert!(!rendered.contains("git clone failed"), "{rendered}");
        assert!(rendered.contains("[redacted]"));
    }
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

// ---------------------------------------------------------------------------
// Pure firewall evaluation (std only, no HTTP/server dependencies).
// ---------------------------------------------------------------------------

/// A parsed CIDR block used for rule destination matching. Parsing is strict:
/// literal `ip/prefix` with a prefix the family can actually hold, so a rule
/// that validates here matches identically on server and agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    /// Network address normalized to 16 bytes (v4 embedded in v4-mapped
    /// form is *not* used: families never match across each other).
    address: [u8; 16],
    /// Whether the block is IPv6 (`false` = IPv4).
    v6: bool,
    /// Prefix length in bits, already range-checked against the family.
    prefix: u8,
}

impl Cidr {
    /// Parse `addr/prefix` (v4 or v6). The address must be the network
    /// address or any host bits inside the prefix are masked off, matching
    /// how Postgres `cidr`/`inet` normalizes.
    ///
    /// # Errors
    ///
    /// Returns the input back in the error when the address, separator, or
    /// prefix is malformed for its family.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (raw_addr, raw_prefix) = text
            .split_once('/')
            .ok_or_else(|| format!("`{text}` is missing a /prefix"))?;
        let address: std::net::IpAddr = raw_addr
            .parse()
            .map_err(|_| format!("`{raw_addr}` is not an IP address"))?;
        let prefix: u8 = raw_prefix
            .parse()
            .map_err(|_| format!("`{raw_prefix}` is not a prefix length"))?;
        let (bytes, v6, max) = match address {
            std::net::IpAddr::V4(v4) => {
                let mut bytes = [0_u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                (bytes, false, 32)
            }
            std::net::IpAddr::V6(v6) => (v6.octets(), true, 128),
        };
        if prefix > max {
            return Err(format!("prefix /{prefix} exceeds /{max} for its family"));
        }
        Ok(Self {
            address: mask(&bytes, prefix),
            v6,
            prefix,
        })
    }

    /// Whether `probe` (any family) falls inside this block. Cross-family
    /// probes never match: an IPv4 rule does not silently cover `::ffff:`
    /// representations of the same address.
    #[must_use]
    pub fn contains(&self, probe: std::net::IpAddr) -> bool {
        let (bytes, v6) = match probe {
            std::net::IpAddr::V4(v4) => {
                let mut bytes = [0_u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                (bytes, false)
            }
            std::net::IpAddr::V6(v6) => (v6.octets(), true),
        };
        v6 == self.v6 && mask(&bytes, self.prefix) == self.address
    }
}

/// Zero every bit after `prefix` in a 16-byte big-endian address.
fn mask(bytes: &[u8; 16], prefix: u8) -> [u8; 16] {
    let mut out = *bytes;
    for (index, byte) in out.iter_mut().enumerate() {
        let start = index as u16 * 8;
        let end = std::cmp::min(start + 8, u16::from(prefix));
        let kept = end.saturating_sub(start);
        *byte = if kept == 0 {
            0
        } else {
            *byte & (0xFF << (8 - kept))
        };
    }
    out
}

/// One candidate flow as the enforcement point sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionAttempt {
    /// Flow direction relative to the workspace.
    pub direction: FirewallDirection,
    pub protocol: FirewallProtocol,
    /// Destination address, when the flow resolved to one.
    pub address: Option<std::net::IpAddr>,
    /// Destination port, when the flow carries one.
    pub port: Option<u16>,
}

/// Verdict of evaluating a flow against a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallVerdict {
    pub action: FirewallAction,
    /// Identity of the rule that decided; `None` when the default action
    /// applied.
    pub matched_rule: Option<String>,
}

/// First match wins in ascending `priority` order, with ties resolved by
/// published order (stable sort). A rule matches when direction, protocol,
/// CIDR, and port bounds all cover the flow; a rule whose `network` is set
/// never matches a flow without a resolved address (fail closed).
#[must_use]
pub fn evaluate_firewall(
    rules: &[FirewallRule],
    default_action: FirewallAction,
    flow: &ConnectionAttempt,
) -> FirewallVerdict {
    for rule in stable_priority_order(rules) {
        if rule_matches(rule, flow) {
            return FirewallVerdict {
                action: rule.action,
                matched_rule: Some(rule.id.clone()),
            };
        }
    }
    FirewallVerdict {
        action: default_action,
        matched_rule: None,
    }
}

/// Rules sorted by `priority`, ties keeping input order.
fn stable_priority_order(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    let mut ordered: Vec<&FirewallRule> = rules.iter().collect();
    ordered.sort_by_key(|rule| rule.priority);
    ordered
}

/// Whether one rule covers `flow` on every configured dimension.
#[must_use]
pub fn rule_matches(rule: &FirewallRule, flow: &ConnectionAttempt) -> bool {
    if rule.direction != FirewallDirection::Any && rule.direction != flow.direction {
        return false;
    }
    if rule.protocol != FirewallProtocol::Any && rule.protocol != flow.protocol {
        return false;
    }
    if let Some(cidr) = &rule.network {
        // Unparseable stored networks never match: enforcement must not
        // invent coverage the validation pass would have rejected.
        let Ok(parsed) = Cidr::parse(cidr) else {
            return false;
        };
        let Some(address) = flow.address else {
            return false;
        };
        if !parsed.contains(address) {
            return false;
        }
    }
    if rule.port_min.is_some() || rule.port_max.is_some() {
        let Some(port) = flow.port else {
            return false;
        };
        if rule.port_min.is_some_and(|min| port < min)
            || rule.port_max.is_some_and(|max| port > max)
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod firewall_tests {
    use super::*;

    #[test]
    fn cidr_parses_masks_and_matches_within_the_family() {
        let net = Cidr::parse("10.0.0.7/24").expect("parses");
        assert!(net.contains("10.0.0.200".parse().unwrap()));
        assert!(!net.contains("10.0.1.1".parse().unwrap()));
        assert!(!net.contains("::ffff:10.0.0.1".parse().unwrap()));
        let v6 = Cidr::parse("fd00::/8").expect("parses v6");
        assert!(v6.contains("fd12::3".parse().unwrap()));
        assert!(!v6.contains("fe80::1".parse().unwrap()));
        assert!(!v6.contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0").is_err());
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("fd00::/129").is_err());
        assert!(Cidr::parse("not-an-ip/8").is_err());
    }

    #[test]
    fn firewall_first_match_wins_by_priority_then_publication_order() {
        let rules = vec![
            FirewallRule {
                id: "deny-mail".to_owned(),
                priority: 50,
                action: FirewallAction::Deny,
                direction: FirewallDirection::Outbound,
                protocol: FirewallProtocol::Tcp,
                network: None,
                port_min: Some(25),
                port_max: Some(25),
            },
            FirewallRule {
                id: "allow-net".to_owned(),
                priority: 100,
                action: FirewallAction::Allow,
                direction: FirewallDirection::Any,
                protocol: FirewallProtocol::Any,
                network: Some("0.0.0.0/0".to_owned()),
                port_min: None,
                port_max: None,
            },
        ];
        let mail = ConnectionAttempt {
            direction: FirewallDirection::Outbound,
            protocol: FirewallProtocol::Tcp,
            address: Some("93.184.216.34".parse().unwrap()),
            port: Some(25),
        };
        let web = ConnectionAttempt {
            port: Some(443),
            ..mail
        };
        let verdict = evaluate_firewall(&rules, FirewallAction::Deny, &mail);
        assert_eq!(verdict.action, FirewallAction::Deny);
        assert_eq!(verdict.matched_rule.as_deref(), Some("deny-mail"));
        let verdict = evaluate_firewall(&rules, FirewallAction::Deny, &web);
        assert_eq!(verdict.action, FirewallAction::Allow);
        assert_eq!(verdict.matched_rule.as_deref(), Some("allow-net"));
        // No match falls to the default with no rule attribution.
        let outside = ConnectionAttempt {
            address: Some("::1".parse().unwrap()),
            ..web
        };
        let verdict = evaluate_firewall(&rules, FirewallAction::Deny, &outside);
        assert_eq!(
            verdict,
            FirewallVerdict {
                action: FirewallAction::Deny,
                matched_rule: None
            }
        );
    }

    #[test]
    fn network_rules_never_match_unresolved_addresses() {
        let rules = vec![FirewallRule {
            id: "only-net".to_owned(),
            priority: 10,
            action: FirewallAction::Allow,
            direction: FirewallDirection::Any,
            protocol: FirewallProtocol::Any,
            network: Some("10.0.0.0/8".to_owned()),
            port_min: None,
            port_max: None,
        }];
        let unresolved = ConnectionAttempt {
            direction: FirewallDirection::Outbound,
            protocol: FirewallProtocol::Tcp,
            address: None,
            port: Some(443),
        };
        let verdict = evaluate_firewall(&rules, FirewallAction::Deny, &unresolved);
        assert_eq!(verdict.action, FirewallAction::Deny);
        assert_eq!(verdict.matched_rule, None);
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
    fn stats_report_preserves_packet_latency_and_app_session_fields() {
        let report = StatsReport {
            session_count: 3,
            rx_bytes: 120,
            tx_bytes: 340,
            rx_packets: 11,
            tx_packets: 22,
            connection_median_latency_ms: 4.5,
            connections_by_protocol: std::collections::BTreeMap::from([(
                "tailscale".to_owned(),
                2,
            )]),
            apps_session_count: std::collections::BTreeMap::from([
                ("localhost:9000".to_owned(), 2),
                ("127.0.0.1:8080".to_owned(), 1),
            ]),
            cpu_percent: 12.5,
            memory_bytes: 4_096,
        };
        let json = serde_json::to_string(&report).unwrap();
        for fragment in [
            "\"rx_packets\":11",
            "\"tx_packets\":22",
            "\"connection_median_latency_ms\":4.5",
            "\"apps_session_count\"",
        ] {
            assert!(json.contains(fragment), "{fragment} missing from {json}");
        }
        let back: StatsReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, report);
    }

    #[test]
    fn legacy_stats_report_decodes_with_zeroed_telemetry() {
        // An agent predating the extended fields must keep interoperating:
        // the packet/latency/app counters default to "never measured".
        let legacy = r#"{"session_count":1,"rx_bytes":2,"tx_bytes":3,
            "connections_by_protocol":{},"cpu_percent":0.0,"memory_bytes":0}"#;
        let report: StatsReport = serde_json::from_str(legacy).unwrap();
        assert_eq!(report.rx_packets, 0);
        assert_eq!(report.tx_packets, 0);
        assert_eq!(report.connection_median_latency_ms, 0.0);
        assert!(report.apps_session_count.is_empty());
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
            apps: vec![AppSpec {
                id: "app-1".to_owned(),
                slug: "code".to_owned(),
                healthcheck: Some(AppHealthcheck {
                    url: "http://127.0.0.1:19999/healthz".to_owned(),
                    interval_ms: 30_000,
                    failure_threshold: 3,
                    headers: std::collections::BTreeMap::from([(
                        "Authorization".to_owned(),
                        format!("Basic {secret}"),
                    )]),
                }),
                ..AppSpec::default()
            }],
            ..Manifest::default()
        };

        for rendered in [
            format!("{resume:?}"),
            format!("{hello:?}"),
            format!("{manifest:?}"),
            format!(
                "{:?}",
                manifest.apps[0].healthcheck.as_ref().expect("check")
            ),
        ] {
            assert!(!rendered.contains(secret), "{rendered}");
            assert!(!rendered.contains("bbbbbbbb"), "{rendered}");
            assert!(rendered.contains("[redacted]"), "{rendered}");
        }
    }

    fn healthcheck_with(headers: &[(&str, &str)]) -> AppHealthcheck {
        AppHealthcheck {
            url: "http://127.0.0.1:4000/-/healthz".to_owned(),
            interval_ms: 10_000,
            failure_threshold: 2,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn healthcheck_headers_round_trip_through_the_wire_dto() {
        let original = healthcheck_with(&[
            ("Authorization", "Basic dXNlcjpwYXNz"),
            ("X-Health", "probe"),
        ]);
        let encoded = serde_json::to_string(&original).expect("encode");
        let decoded: AppHealthcheck = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, original);
        assert_eq!(decoded.headers["X-Health"], "probe");
    }

    #[test]
    fn old_manifest_payloads_stay_parseable_and_empty_headers_stay_off_the_wire() {
        // Old server payloads (no `headers` key) decode to the empty map.
        let old = r#"{"url":"http://h/healthz","interval_ms":5000,"failure_threshold":1}"#;
        let decoded: AppHealthcheck = serde_json::from_str(old).expect("old payload");
        assert!(decoded.headers.is_empty());
        // And the new DTO omits the key while empty, so an older agent (whose
        // structs deny unknown fields) sees byte-identical manifests.
        let encoded = serde_json::to_string(&decoded).expect("encode");
        assert!(
            !encoded.contains("headers"),
            "empty headers must not reach the wire: {encoded}"
        );
    }

    #[test]
    fn clamp_healthcheck_headers_bounds_shape_count_and_stops_injection() {
        let oversized_value = "v".repeat(MAX_HEALTHCHECK_HEADER_VALUE_BYTES + 1);
        let oversized_name = "n".repeat(MAX_HEALTHCHECK_HEADER_NAME_BYTES + 1);
        let mut declared: Vec<(String, Option<String>)> = (0..20)
            .map(|i| (format!("X-H{i:02}"), Some("ok".to_owned())))
            .collect();
        declared.extend([
            ("X-Oversized".to_owned(), Some(oversized_value)),
            (
                "Authorization".to_owned(),
                Some("Basic dXNlcjpwYXNz".to_owned()),
            ),
            (String::new(), Some("no-name".to_owned())),
            ("bad name".to_owned(), Some("nope".to_owned())),
            (
                "X-CRLF".to_owned(),
                Some("evil\r\nX-Injected: yes".to_owned()),
            ),
            (oversized_name.clone(), Some("nope".to_owned())),
            ("X-Null".to_owned(), None),
        ]);
        let clamped = clamp_healthcheck_headers(
            declared
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_deref())),
        );
        assert_eq!(
            clamped.len(),
            MAX_HEALTHCHECK_HEADERS,
            "count is truncated: {clamped:?}"
        );
        assert!(clamped.contains_key("Authorization"), "valid pairs survive");
        // Sorted keeps start at `Authorization`, then `X-H00`…; the tail past
        // the 16th sorted name is what the truncation drops.
        for index in 15..20 {
            let name = format!("X-H{index:02}");
            assert!(!clamped.contains_key(&name), "{name} must be truncated");
        }
        for name in [
            "",
            "bad name",
            "X-CRLF",
            oversized_name.as_str(),
            "X-Null",
            "X-Oversized",
        ] {
            assert!(!clamped.contains_key(name), "{name:?} must be dropped");
        }
        for (name, value) in &clamped {
            assert!(name.len() <= MAX_HEALTHCHECK_HEADER_NAME_BYTES);
            assert!(value.len() <= MAX_HEALTHCHECK_HEADER_VALUE_BYTES);
            assert!(!value.contains(['\r', '\n']), "no line breaks: {value:?}");
        }
    }
}
