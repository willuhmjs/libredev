//! Versioned scenario configuration (TOML) for the load-test harness.
//!
//! Schema version 1 covers the eight spec 21 section 3 scenarios. GA-scale
//! defaults are encoded here; reduced PR-scale configs live in
//! `e2e/load/*.toml` and are marked `PR-SCALE` in-file. A config this
//! harness cannot fully validate is rejected, never partially accepted:
//! an unknown `schema_version`, an unknown scenario, or an unknown field
//! is a hard parse error.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use thiserror::Error;

/// Config schema versions this harness understands (spec 21 section 3).
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Everything that can go wrong loading or validating a config.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// TOML syntax or deserialization failure.
    #[error("configuration parse error: {0}")]
    Parse(String),
    /// Filesystem failure.
    #[error("configuration io error: {0}")]
    Io(#[from] std::io::Error),
    /// The config declares a schema version this harness cannot validate.
    #[error("unsupported schema_version {found}; this harness understands version {supported}")]
    UnsupportedSchemaVersion {
        /// Version found in the file.
        found: u64,
        /// Version this harness implements.
        supported: u32,
    },
    /// A required field is absent.
    #[error("missing required field `{0}`")]
    Missing(&'static str),
    /// A key exists in the file but not in the version-1 schema.
    #[error("unknown configuration field `{0}`")]
    UnknownField(String),
    /// Values parsed but are not executable (zero counts, bad percentages).
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// Serialization failure while hashing.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// One of the eight spec 21 section 3 scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioId {
    ConnectStorm,
    ReconnectChurn,
    StreamFanout,
    LogStream,
    NotifyBurst,
    RollupUnderLoad,
    ReplicaFailure,
    MetadataBatch,
}

impl ScenarioId {
    /// All scenarios, in spec 21 section 3 numbering.
    pub const ALL: [Self; 8] = [
        Self::ConnectStorm,
        Self::ReconnectChurn,
        Self::StreamFanout,
        Self::LogStream,
        Self::NotifyBurst,
        Self::RollupUnderLoad,
        Self::ReplicaFailure,
        Self::MetadataBatch,
    ];

    /// Stable `snake_case` name (also the CLI subcommand token).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConnectStorm => "connect_storm",
            Self::ReconnectChurn => "reconnect_churn",
            Self::StreamFanout => "stream_fanout",
            Self::LogStream => "log_stream",
            Self::NotifyBurst => "notify_burst",
            Self::RollupUnderLoad => "rollup_under_load",
            Self::ReplicaFailure => "replica_failure",
            Self::MetadataBatch => "metadata_batch",
        }
    }
}

impl std::fmt::Display for ScenarioId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ScenarioId {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|scenario| scenario.as_str() == value)
            .ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "unknown scenario `{value}` (expected one of: {})",
                    Self::ALL
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })
    }
}

fn default_scale() -> String {
    "ga".to_owned()
}

/// `connect_storm`: 1000 workspaces in parallel, 1000 agents connecting
/// within the window while rollup, purge, and watch run (spec 21 s.3 #1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectStormParams {
    #[serde(default = "default_workspaces")]
    pub workspaces: u32,
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    #[serde(default = "default_connect_window_secs")]
    pub connect_window_secs: u64,
    /// Time to hold connections open while sampling pubsub RTT telemetry.
    #[serde(default = "default_hold_secs")]
    pub hold_secs: u64,
    /// Sub-target p99 publish-to-local-delivery latency in ms (spec 21 s.3).
    #[serde(default = "default_pubsub_rtt_limit_ms")]
    pub pubsub_rtt_p99_limit_ms: f64,
}

impl Default for ConnectStormParams {
    fn default() -> Self {
        Self {
            workspaces: default_workspaces(),
            parallelism: default_parallelism(),
            connect_window_secs: default_connect_window_secs(),
            hold_secs: default_hold_secs(),
            pubsub_rtt_p99_limit_ms: default_pubsub_rtt_limit_ms(),
        }
    }
}

/// `reconnect_churn`: kill a fraction of agents on an interval and prove
/// disconnect detection, rehome, and absence of ghost rows (spec 21 s.3 #2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconnectChurnParams {
    #[serde(default = "default_workspaces")]
    pub agents: u32,
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    #[serde(default = "default_churn_percent")]
    pub churn_percent: u32,
    #[serde(default = "default_churn_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_cycles")]
    pub cycles: u32,
    /// 2 x 15 s ping cadence (spec 21 s.1.7/s.3).
    #[serde(default = "default_detection_limit_secs")]
    pub detection_limit_secs: f64,
}

impl Default for ReconnectChurnParams {
    fn default() -> Self {
        Self {
            agents: default_workspaces(),
            parallelism: default_parallelism(),
            churn_percent: default_churn_percent(),
            interval_secs: default_churn_interval_secs(),
            cycles: default_cycles(),
            detection_limit_secs: default_detection_limit_secs(),
        }
    }
}

/// `stream_fanout`: watchers spread across replicas while build transitions
/// are driven (spec 21 s.3 #3). Notification-stream coverage stays blocked
// under C14 and is reported as NOT RUN, never as a silent pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamFanoutParams {
    #[serde(default = "default_watchers")]
    pub watchers: u32,
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    /// Workspaces the watchers attach to (round-robin assignment).
    #[serde(default = "default_fanout_workspaces")]
    pub workspaces: u32,
    #[serde(default = "default_transitions_per_s")]
    pub transitions_per_s: u32,
    #[serde(default = "default_duration_secs")]
    pub duration_secs: u64,
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
}

impl Default for StreamFanoutParams {
    fn default() -> Self {
        Self {
            watchers: default_watchers(),
            replicas: default_replicas(),
            workspaces: default_fanout_workspaces(),
            transitions_per_s: default_transitions_per_s(),
            duration_secs: default_duration_secs(),
            parallelism: default_parallelism(),
        }
    }
}

/// `log_stream`: job-log SSE followers with `Last-Event-ID` resume across a
/// rolling restart, asserting byte-exact continuity (spec 21 s.3 #4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogStreamParams {
    #[serde(default = "default_followers")]
    pub followers: u32,
    #[serde(default = "default_duration_secs")]
    pub duration_secs: u64,
    /// When to trigger the rolling restart. Requires `[chaos]
    /// rolling_restart_command`; the restart checks report BLOCKED without
    /// it, never green.
    #[serde(default = "default_restart_at_secs")]
    pub restart_at_secs: u64,
}

impl Default for LogStreamParams {
    fn default() -> Self {
        Self {
            followers: default_followers(),
            duration_secs: default_duration_secs(),
            restart_at_secs: default_restart_at_secs(),
        }
    }
}

/// `notify_burst`: blocked end-to-end under C14 (no notification product);
/// the synthetic pubsub-only variant measures fanout without pretending to
/// exercise product notification dispatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyBurstParams {
    #[serde(default = "default_notifications_per_min")]
    pub notifications_per_min: u32,
    #[serde(default = "default_users")]
    pub users: u32,
    #[serde(default = "default_duration_secs")]
    pub duration_secs: u64,
    /// Run the clearly-labeled synthetic pubsub-only variant.
    #[serde(default)]
    pub synthetic_pubsub_only: bool,
}

impl Default for NotifyBurstParams {
    fn default() -> Self {
        Self {
            notifications_per_min: default_notifications_per_min(),
            users: default_users(),
            duration_secs: default_duration_secs(),
            synthetic_pubsub_only: false,
        }
    }
}

/// `rollup_under_load`: force a 30 s rollup interval during a connect storm
/// and prove exactly-one-runner election (spec 21 s.3 #6). The insights p99
/// assertion is NOT RUN under C14 (unsupported product dependency).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupUnderLoadParams {
    #[serde(default = "default_rollup_interval_secs")]
    pub rollup_interval_secs: u64,
    /// Reduced storm the rollup loop must survive.
    #[serde(default)]
    pub storm: ConnectStormParams,
    /// Telemetry sampling window; 0 means `2 x rollup_interval_secs`.
    #[serde(default)]
    pub sample_window_secs: u64,
}

impl Default for RollupUnderLoadParams {
    fn default() -> Self {
        Self {
            rollup_interval_secs: default_rollup_interval_secs(),
            storm: ConnectStormParams::default(),
            sample_window_secs: 0,
        }
    }
}

/// `replica_failure`: SIGKILL a replica mid-storm and prove rehome below
/// 20 s plus Dropped-driven refetch (spec 21 s.3 #7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaFailureParams {
    #[serde(default = "default_replica_failure_workspaces")]
    pub workspaces: u32,
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    #[serde(default = "default_kill_after_secs")]
    pub kill_after_secs: u64,
    /// Spec 21 s.3 target: shard rehome below 20 s.
    #[serde(default = "default_rehome_limit_secs")]
    pub rehome_limit_secs: f64,
    /// How long clients keep observing after the kill; 0 means
    /// `2 x rehome_limit_secs + 30`.
    #[serde(default)]
    pub observe_window_secs: u64,
}

impl Default for ReplicaFailureParams {
    fn default() -> Self {
        Self {
            workspaces: default_replica_failure_workspaces(),
            parallelism: default_parallelism(),
            kill_after_secs: default_kill_after_secs(),
            rehome_limit_secs: default_rehome_limit_secs(),
            observe_window_secs: 0,
        }
    }
}

/// `metadata_batch`: 10 keys x 1000 agents changing every 10 s; the batcher
/// must cap NOTIFY volume at 100/s and UI visibility p99 below 6 s
/// (spec 21 s.2.4/s.3 #8).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataBatchParams {
    #[serde(default = "default_workspaces")]
    pub agents: u32,
    #[serde(default = "default_parallelism")]
    pub parallelism: u32,
    #[serde(default = "default_keys_per_agent")]
    pub keys_per_agent: u32,
    #[serde(default = "default_change_interval_secs")]
    pub change_interval_secs: u64,
    #[serde(default = "default_duration_secs")]
    pub duration_secs: u64,
    /// Spec 21 s.3 ceiling for batched metadata fanout.
    #[serde(default = "default_notify_ceiling_per_s")]
    pub notify_ceiling_per_s: f64,
    /// Spec 21 s.3 target for UI metadata visibility latency.
    #[serde(default = "default_metadata_p99_limit_secs")]
    pub metadata_p99_limit_secs: f64,
}

impl Default for MetadataBatchParams {
    fn default() -> Self {
        Self {
            agents: default_workspaces(),
            parallelism: default_parallelism(),
            keys_per_agent: default_keys_per_agent(),
            change_interval_secs: default_change_interval_secs(),
            duration_secs: default_duration_secs(),
            notify_ceiling_per_s: default_notify_ceiling_per_s(),
            metadata_p99_limit_secs: default_metadata_p99_limit_secs(),
        }
    }
}

/// Scenario parameter set, internally tagged by `scenario` in TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "scenario", rename_all = "snake_case")]
pub enum ScenarioParams {
    ConnectStorm(ConnectStormParams),
    ReconnectChurn(ReconnectChurnParams),
    StreamFanout(StreamFanoutParams),
    LogStream(LogStreamParams),
    NotifyBurst(NotifyBurstParams),
    RollupUnderLoad(RollupUnderLoadParams),
    ReplicaFailure(ReplicaFailureParams),
    MetadataBatch(MetadataBatchParams),
}

impl ScenarioParams {
    /// GA-scale defaults for a scenario (spec 21 section 3 parameters).
    #[must_use]
    pub fn default_for(scenario: ScenarioId) -> Self {
        match scenario {
            ScenarioId::ConnectStorm => Self::ConnectStorm(ConnectStormParams::default()),
            ScenarioId::ReconnectChurn => Self::ReconnectChurn(ReconnectChurnParams::default()),
            ScenarioId::StreamFanout => Self::StreamFanout(StreamFanoutParams::default()),
            ScenarioId::LogStream => Self::LogStream(LogStreamParams::default()),
            ScenarioId::NotifyBurst => Self::NotifyBurst(NotifyBurstParams::default()),
            ScenarioId::RollupUnderLoad => Self::RollupUnderLoad(RollupUnderLoadParams::default()),
            ScenarioId::ReplicaFailure => Self::ReplicaFailure(ReplicaFailureParams::default()),
            ScenarioId::MetadataBatch => Self::MetadataBatch(MetadataBatchParams::default()),
        }
    }

    #[must_use]
    pub fn scenario(&self) -> ScenarioId {
        match self {
            Self::ConnectStorm(_) => ScenarioId::ConnectStorm,
            Self::ReconnectChurn(_) => ScenarioId::ReconnectChurn,
            Self::StreamFanout(_) => ScenarioId::StreamFanout,
            Self::LogStream(_) => ScenarioId::LogStream,
            Self::NotifyBurst(_) => ScenarioId::NotifyBurst,
            Self::RollupUnderLoad(_) => ScenarioId::RollupUnderLoad,
            Self::ReplicaFailure(_) => ScenarioId::ReplicaFailure,
            Self::MetadataBatch(_) => ScenarioId::MetadataBatch,
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let nonzero = |name: &str, value: u64| {
            if value == 0 {
                Err(ConfigError::Invalid(format!(
                    "{name} must be greater than zero"
                )))
            } else {
                Ok(())
            }
        };
        match self {
            Self::ConnectStorm(p) => {
                nonzero("workspaces", u64::from(p.workspaces))?;
                nonzero("parallelism", u64::from(p.parallelism))?;
                nonzero("connect_window_secs", p.connect_window_secs)?;
            }
            Self::ReconnectChurn(p) => {
                nonzero("agents", u64::from(p.agents))?;
                nonzero("parallelism", u64::from(p.parallelism))?;
                if p.churn_percent == 0 || p.churn_percent > 100 {
                    return Err(ConfigError::Invalid(
                        "churn_percent must be between 1 and 100".to_owned(),
                    ));
                }
                nonzero("cycles", u64::from(p.cycles))?;
                nonzero("interval_secs", p.interval_secs)?;
            }
            Self::StreamFanout(p) => {
                nonzero("watchers", u64::from(p.watchers))?;
                nonzero("replicas", u64::from(p.replicas))?;
                nonzero("workspaces", u64::from(p.workspaces))?;
                nonzero("transitions_per_s", u64::from(p.transitions_per_s))?;
                nonzero("duration_secs", p.duration_secs)?;
            }
            Self::LogStream(p) => {
                nonzero("followers", u64::from(p.followers))?;
                nonzero("duration_secs", p.duration_secs)?;
                if p.restart_at_secs >= p.duration_secs {
                    return Err(ConfigError::Invalid(
                        "restart_at_secs must be earlier than duration_secs".to_owned(),
                    ));
                }
            }
            Self::NotifyBurst(p) => {
                nonzero("notifications_per_min", u64::from(p.notifications_per_min))?;
                nonzero("users", u64::from(p.users))?;
                nonzero("duration_secs", p.duration_secs)?;
            }
            Self::RollupUnderLoad(p) => {
                nonzero("rollup_interval_secs", p.rollup_interval_secs)?;
                nonzero("workspaces (storm)", u64::from(p.storm.workspaces))?;
            }
            Self::ReplicaFailure(p) => {
                nonzero("workspaces", u64::from(p.workspaces))?;
                nonzero("parallelism", u64::from(p.parallelism))?;
                if p.rehome_limit_secs <= 0.0 {
                    return Err(ConfigError::Invalid(
                        "rehome_limit_secs must be greater than zero".to_owned(),
                    ));
                }
            }
            Self::MetadataBatch(p) => {
                nonzero("agents", u64::from(p.agents))?;
                nonzero("keys_per_agent", u64::from(p.keys_per_agent))?;
                nonzero("change_interval_secs", p.change_interval_secs)?;
                nonzero("duration_secs", p.duration_secs)?;
            }
        }
        Ok(())
    }
}

/// Prometheus metric names the harness reads for telemetry-backed checks.
/// Names are knobs because operational counters land with the R5.3 realtime
/// lane; a name that is not exposed makes its checks BLOCKED, never green.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricNames {
    /// Cumulative pubsub publish count (NOTIFY rate ceiling).
    pub publish_total: String,
    /// Cumulative subscriber Dropped-signal count.
    pub dropped_total: String,
    /// Self-RTT probe gauge in milliseconds (spec 21 s.2.1 item 5).
    pub pubsub_rtt_ms: String,
    /// Cumulative rollup runs across all replicas.
    pub rollup_runs_total: String,
    /// Histogram/summary of rollup durations in seconds.
    pub rollup_duration_seconds: String,
    /// Shard rehome observations in seconds (spec 21 s.2.6).
    pub shard_rehome_seconds: String,
    /// Gauge of agents marked connected past their disconnect timeout.
    pub ghost_agent_rows: String,
}

impl Default for MetricNames {
    fn default() -> Self {
        Self {
            publish_total: "libredev_pubsub_publish_total".to_owned(),
            dropped_total: "libredev_pubsub_dropped_total".to_owned(),
            pubsub_rtt_ms: "libredev_pubsub_probe_rtt_ms".to_owned(),
            rollup_runs_total: "libredev_rollup_runs_total".to_owned(),
            rollup_duration_seconds: "libredev_rollup_duration_seconds".to_owned(),
            shard_rehome_seconds: "libredev_shard_rehome_seconds".to_owned(),
            ghost_agent_rows: "libredev_agent_ghost_rows".to_owned(),
        }
    }
}

/// What the harness drives and how to reach its telemetry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetConfig {
    /// Control-plane base URL, e.g. `http://127.0.0.1:3001`.
    pub base_url: Option<String>,
    /// Prometheus scrape endpoint, e.g. `http://127.0.0.1:9121/metrics`.
    pub metrics_url: Option<String>,
    /// Template every workload workspace is created from (must pre-exist).
    pub template_id: Option<String>,
    pub metrics: MetricNames,
}

/// Out-of-band chaos controls. Both checks that need them report BLOCKED
/// when the command is not configured; the harness never fakes a kill.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ChaosConfig {
    /// Command that SIGKILLs one replica, e.g.
    /// `["docker", "kill", "-s", "KILL", "load-replica-2"]`.
    pub kill_replica_command: Option<Vec<String>>,
    /// Command that rolls the replica set, e.g.
    /// `["docker", "compose", "restart", "server"]`.
    pub rolling_restart_command: Option<Vec<String>>,
}

/// One versioned load-test run definition (`e2e/load/*.toml`). Unknown
/// keys at any depth are rejected by [`reject_unknown_keys`], which gives
/// a single consistent error type across the whole document (serde's
/// `deny_unknown_fields` cannot cover the internally tagged `params`
/// enum).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Must equal [`CONFIG_SCHEMA_VERSION`]; anything else is rejected.
    pub schema_version: u32,
    /// `pr` or `ga` (free-form label allowed for tracked experiments).
    /// PR-scale results are never reported as GA-scale evidence.
    #[serde(default = "default_scale")]
    pub scale: String,
    #[serde(default)]
    pub target: TargetConfig,
    #[serde(default)]
    pub chaos: ChaosConfig,
    pub params: ScenarioParams,
}

impl Config {
    /// Parse and validate version-1 TOML.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let doc: toml::Value =
            toml::from_str(raw).map_err(|err| ConfigError::Parse(err.to_string()))?;
        let version = doc
            .get("schema_version")
            .and_then(toml::Value::as_integer)
            .ok_or(ConfigError::Missing("schema_version"))?;
        if version != i64::from(CONFIG_SCHEMA_VERSION) {
            let version = u64::try_from(version).unwrap_or(u64::MAX);
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: version,
                supported: CONFIG_SCHEMA_VERSION,
            });
        }
        let config: Self =
            toml::from_str(raw).map_err(|err| ConfigError::Parse(err.to_string()))?;
        reject_unknown_keys(&doc, &config)?;
        config.validate()?;
        Ok(config)
    }

    /// Read a versioned config file.
    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    #[must_use]
    pub fn scenario(&self) -> ScenarioId {
        self.params.scenario()
    }

    /// Deterministic sha256 over the canonical JSON encoding of the parsed
    /// config, recorded in result metadata so a report can be tied to the
    /// exact parameter set that produced it.
    pub fn config_hash(&self) -> Result<String, ConfigError> {
        let canonical = serde_json::to_vec(self)?;
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                found: u64::from(self.schema_version),
                supported: CONFIG_SCHEMA_VERSION,
            });
        }
        self.params.validate()
    }
}

/// The internally tagged `params` enum cannot carry `deny_unknown_fields`,
/// so unknown keys are caught by comparing the raw TOML key tree against
/// the canonical serialization of the parsed config.
fn reject_unknown_keys(doc: &toml::Value, config: &Config) -> Result<(), ConfigError> {
    let parsed = serde_json::to_value(config)?;
    match (doc.as_table(), parsed.as_object()) {
        (Some(raw), Some(parsed_map)) => check_table(raw, parsed_map, ""),
        _ => Err(ConfigError::Parse("top level must be a table".to_owned())),
    }
}

fn check_table(
    raw: &toml::Table,
    parsed: &serde_json::Map<String, serde_json::Value>,
    path: &str,
) -> Result<(), ConfigError> {
    for (key, value) in raw {
        let Some(parsed_value) = parsed.get(key) else {
            return Err(ConfigError::UnknownField(format!("{path}{key}")));
        };
        if let (Some(sub), Some(sub_parsed)) = (value.as_table(), parsed_value.as_object()) {
            check_table(sub, sub_parsed, &format!("{path}{key}."))?;
        }
    }
    Ok(())
}

// GA-scale defaults from spec 21 section 3. Keeping them in functions lets
// serde fill partial tables while `Default::default()` stays a one-liner.
fn default_workspaces() -> u32 {
    1000
}
fn default_parallelism() -> u32 {
    64
}
fn default_connect_window_secs() -> u64 {
    60
}
fn default_hold_secs() -> u64 {
    120
}
fn default_pubsub_rtt_limit_ms() -> f64 {
    150.0
}
fn default_churn_percent() -> u32 {
    20
}
fn default_churn_interval_secs() -> u64 {
    60
}
fn default_cycles() -> u32 {
    3
}
fn default_detection_limit_secs() -> f64 {
    30.0
}
fn default_watchers() -> u32 {
    5000
}
fn default_replicas() -> u32 {
    10
}
fn default_fanout_workspaces() -> u32 {
    500
}
fn default_transitions_per_s() -> u32 {
    100
}
fn default_duration_secs() -> u64 {
    120
}
fn default_followers() -> u32 {
    200
}
fn default_restart_at_secs() -> u64 {
    60
}
fn default_notifications_per_min() -> u32 {
    5000
}
fn default_users() -> u32 {
    1000
}
fn default_rollup_interval_secs() -> u64 {
    30
}
fn default_replica_failure_workspaces() -> u32 {
    100
}
fn default_kill_after_secs() -> u64 {
    30
}
fn default_rehome_limit_secs() -> f64 {
    20.0
}
fn default_keys_per_agent() -> u32 {
    10
}
fn default_change_interval_secs() -> u64 {
    10
}
fn default_notify_ceiling_per_s() -> f64 {
    100.0
}
fn default_metadata_p99_limit_secs() -> f64 {
    6.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
schema_version = 1

[params]
scenario = "connect_storm"
"#;

    #[test]
    fn minimal_config_uses_ga_defaults() {
        let config = Config::from_toml_str(MINIMAL).expect("minimal config");
        assert_eq!(config.scenario(), ScenarioId::ConnectStorm);
        assert_eq!(config.scale, "ga");
        let ScenarioParams::ConnectStorm(params) = &config.params else {
            panic!("scenario mismatch");
        };
        // Spec 21 section 3 GA bar: 1000 workspaces, 60 s connect window.
        assert_eq!(params.workspaces, 1000);
        assert_eq!(params.connect_window_secs, 60);
        assert!((params.pubsub_rtt_p99_limit_ms - 150.0).abs() < f64::EPSILON);
    }

    #[test]
    fn newer_schema_version_is_rejected_not_assumed() {
        let raw = MINIMAL.replace("schema_version = 1", "schema_version = 2");
        let error = Config::from_toml_str(&raw).expect_err("version 2 must fail");
        assert!(
            matches!(
                error,
                ConfigError::UnsupportedSchemaVersion { found: 2, .. }
            ),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn missing_schema_version_is_rejected() {
        let raw = MINIMAL.replace("schema_version = 1", "");
        let error = Config::from_toml_str(&raw).expect_err("missing version must fail");
        assert!(matches!(error, ConfigError::Missing("schema_version")));
    }

    #[test]
    fn unknown_scenario_is_rejected() {
        let raw = MINIMAL.replace("connect_storm", "wild_guess");
        assert!(Config::from_toml_str(&raw).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_depth() {
        let raw = MINIMAL.replace("scenario =", "typo = 1\nscenario =");
        let error = Config::from_toml_str(&raw).expect_err("unknown key must fail");
        assert!(
            matches!(&error, ConfigError::UnknownField(field) if field.as_str() == "params.typo"),
            "{error}"
        );

        let raw = MINIMAL.replace("[params]", "[target]\nnope = 1\n\n[params]");
        let error = Config::from_toml_str(&raw).expect_err("unknown target key must fail");
        assert!(
            matches!(&error, ConfigError::UnknownField(field) if field.as_str() == "target.nope"),
            "{error}"
        );
    }

    #[test]
    fn invalid_values_are_rejected() {
        let raw = MINIMAL.replace("scenario =", "workspaces = 0\nscenario =");
        let error = Config::from_toml_str(&raw).expect_err("zero workspaces must fail");
        assert!(matches!(error, ConfigError::Invalid(_)), "{error}");
    }

    #[test]
    fn all_eight_scenarios_roundtrip() {
        for scenario in ScenarioId::ALL {
            let params = ScenarioParams::default_for(scenario);
            let mut doc = toml::Table::new();
            doc.insert("schema_version".to_owned(), toml::Value::Integer(1));
            doc.insert(
                "params".to_owned(),
                toml::Value::try_from(&params).expect("params serialize to TOML"),
            );
            let raw = toml::to_string(&doc).expect("config document serializes");
            let config = Config::from_toml_str(&raw).unwrap_or_else(|err| {
                panic!("scenario {scenario} failed to roundtrip: {err}");
            });
            assert_eq!(config.scenario(), scenario);
        }
    }

    #[test]
    fn config_hash_is_deterministic_and_sensitive_to_changes() {
        let base = Config::from_toml_str(MINIMAL).expect("base");
        let reparsed = Config::from_toml_str(MINIMAL).expect("reparsed");
        assert_eq!(
            base.config_hash().expect("hash"),
            reparsed.config_hash().expect("hash")
        );

        let changed_raw = MINIMAL.replace("[params]", "[params]\nworkspaces = 10");
        let changed = Config::from_toml_str(&changed_raw).expect("changed");
        assert_ne!(
            base.config_hash().expect("hash"),
            changed.config_hash().expect("hash")
        );
    }

    #[test]
    fn pr_scale_configs_parse_and_are_reduced() {
        for file in ["connect_storm.toml", "stream_fanout.toml"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../e2e/load")
                .join(file);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("missing committed config {}: {err}", path.display()));
            assert!(raw.contains("PR-SCALE"), "{file} must be marked PR-SCALE");
            let config = Config::from_toml_str(&raw)
                .unwrap_or_else(|err| panic!("{file} must parse: {err}"));
            assert_eq!(config.scale, "pr");
            let workloads = match &config.params {
                ScenarioParams::ConnectStorm(p) => u64::from(p.workspaces),
                ScenarioParams::StreamFanout(p) => u64::from(p.watchers),
                other => panic!("unexpected scenario {}", other.scenario()),
            };
            assert!(workloads < 1000, "{file} must stay below GA scale");
        }
    }
}
