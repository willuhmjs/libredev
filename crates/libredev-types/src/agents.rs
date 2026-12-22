//! Workspace agent payloads (spec 16 3.3).

use crate::apps::App;
use crate::jobs::LogLevel;
use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Agent connection state (Coder `WorkspaceAgentStatus`).
    AgentConnectionStatus { Connecting, Connected, Disconnected, Timeout }
}

wire_enum! {
    /// Agent lifecycle state, independent of connection.
    AgentLifecycle {
        Created, Starting, StartTimeout, StartError, Ready,
        ShuttingDown, ShutdownTimeout, ShutdownError, Off,
    }
}

wire_enum! {
    /// Optional agent subsystems; unknown values tolerated in the vec.
    AgentSubsystem { Envbox, Envbuilder, Exectrace }
}

wire_enum! {
    /// Built-in apps the agent can surface in the UI.
    DisplayApp {
        Vscode, VscodeInsiders, WebTerminal, PortForwardingHelper, SshHelper,
    }
}

wire_enum! {
    /// Script execution outcome.
    ScriptStatus { Ok, ExitFailure, TimedOut, PipesLeftOpen, Skipped, Canceled }
}

wire_enum! {
    /// What a dependent script waits for.
    ScriptDependencyRequirement { Success, Completion }
}

/// Agent health rollup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentHealth {
    pub healthy: bool,
    pub reason: String,
}

/// Workspace agent (spec 16 catalog; DERP latency map and deprecated
/// startup-script behavior dropped).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Agent {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub parent_id: Option<uuid::Uuid>,
    pub name: String,
    pub resource_id: uuid::Uuid,
    pub instance_id: String,
    pub architecture: String,
    pub operating_system: String,
    pub directory: String,
    pub expanded_directory: String,
    pub version: String,
    pub connection_timeout_seconds: i32,
    #[serde(default)]
    pub first_connected_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub last_connected_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub disconnected_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub ready_at: Option<chrono::DateTime<chrono::Utc>>,
    pub status: AgentConnectionStatus,
    pub lifecycle_state: AgentLifecycle,
    pub health: AgentHealth,
    pub environment_variables: std::collections::BTreeMap<String, String>,
    pub apps: Vec<App>,
    pub log_sources: Vec<LogSource>,
    pub scripts: Vec<Script>,
    pub metadata: Vec<AgentMetadataEntry>,
    pub subsystems: Vec<AgentSubsystem>,
    pub display_apps: Vec<DisplayApp>,
    pub troubleshooting_url: String,
    pub logs_length: i32,
    pub logs_overflowed: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Flattened metadata row (Coder's result/description nesting collapses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentMetadataEntry {
    #[serde(default)]
    pub collected_at: Option<chrono::DateTime<chrono::Utc>>,
    pub age_seconds: i64,
    pub key: String,
    pub display_name: String,
    pub value: String,
    pub error: String,
}

/// Dependency edge between two agent scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ScriptDependency {
    pub script_id: uuid::Uuid,
    pub requirement: ScriptDependencyRequirement,
}

/// Agent script definition and last-run state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Script {
    pub id: uuid::Uuid,
    pub log_source_id: uuid::Uuid,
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
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub status: Option<ScriptStatus>,
}

/// Declared log stream for an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LogSource {
    pub id: uuid::Uuid,
    pub workspace_agent_id: uuid::Uuid,
    pub display_name: String,
    pub icon: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// One agent log line (`id` is an int64 sequence, not a uuid).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentLog {
    pub id: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub output: String,
    pub level: LogLevel,
    pub source_id: uuid::Uuid,
}

wire_enum! {
    /// Devcontainer container lifecycle state (spec 38 section 1; the
    /// spec-16 section 4 `DevcontainerStatus` vocabulary, pulled back into
    /// scope unchanged at R6). Tracks the container, never the child agent's
    /// connection state: running-plus-agent-disconnected is representable
    /// (spec 38 section 12).
    DevcontainerStatus { Starting, Running, Stopping, Stopped, Deleting, Error }
}

/// One devcontainer child: the server-side container handle
/// (`workspace_devcontainers` row) on the spec-38 section 18 wire shape.
/// Bootstrap hashes/expiry, config hash, and gpu ids stay server-side;
/// `error` carries the LDC-code tail for terminal states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Devcontainer {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub parent_agent_id: uuid::Uuid,
    pub agent_id: uuid::Uuid,
    pub name: String,
    pub workspace_folder: String,
    pub config_path: String,
    pub image: String,
    #[serde(default)]
    pub image_digest: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    pub status: DevcontainerStatus,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub dirty: bool,
    /// `forwardPorts` from the config: advertised candidates, never a grant
    /// (spec 38 section 11).
    #[serde(default)]
    pub forward_ports: Vec<i32>,
    #[serde(default)]
    pub cpu_limit_milli: Option<i32>,
    #[serde(default)]
    pub memory_limit_mb: Option<i32>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Response envelope for `GET /agents/{agent}/devcontainers` (spec 38
/// section 18: `{devcontainers: [Devcontainer]}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DevcontainerList {
    pub devcontainers: Vec<Devcontainer>,
}
