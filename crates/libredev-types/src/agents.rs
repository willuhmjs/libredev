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
    /// Tenant-scoped CPU/memory projection (current + bounded recent
    /// history) from `agent_resource_samples` (0056). Populated only by
    /// the authorized agent-detail read (`GET /agents/{agent_id}`); every
    /// other surface (the build-resources fan-out, lists) leaves it `None`
    /// and the key is omitted from the payload entirely, so consumers must
    /// treat absence as "not projected here", never as "no samples".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_stats: Option<AgentResourceStats>,
    pub subsystems: Vec<AgentSubsystem>,
    pub display_apps: Vec<DisplayApp>,
    pub troubleshooting_url: String,
    pub logs_length: i32,
    pub logs_overflowed: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Flattened metadata row (Coder's result/description nesting collapses).
/// `error` is the sanitized one-line message from the latest collection
/// of this key — an empty string means the latest collection succeeded.
/// A failed collection keeps the agent's last good `value`, so a failure
/// never renders as an empty success-looking row.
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

/// One persisted CPU/memory resource sample (`agent_resource_samples`,
/// 0056). Identity and collection time live on the row server-side; the
/// wire carries only what a reader renders — values plus sample time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentResourceSample {
    /// Server clock of the stats report that carried the sample.
    pub collected_at: chrono::DateTime<chrono::Utc>,
    /// Agent-measured global CPU utilization, percent (0..=100 in
    /// practice; the value is what was measured, not a promise).
    pub cpu_percent: f64,
    /// Agent-measured used memory in bytes.
    pub memory_bytes: i64,
}

/// The newest sample with its age — the "current usage" reading. Age is
/// server-clock derived so readers can tell a live sample from one the
/// retention window still covers but the agent stopped refreshing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentResourceUsage {
    pub cpu_percent: f64,
    pub memory_bytes: i64,
    pub collected_at: chrono::DateTime<chrono::Utc>,
    pub age_seconds: i64,
}

/// Read envelope embedded in [`Agent::resource_stats`] by the authorized
/// agent-detail projection. `current` is `None` when no sample exists
/// inside the retention window — an honest "no data", never zeros.
/// `recent` is the bounded recent-history view, newest first, capped
/// server-side; it is a view bound, not the retention horizon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentResourceStats {
    pub current: Option<AgentResourceUsage>,
    pub recent: Vec<AgentResourceSample>,
    /// The table's declared retention window in seconds, projected so
    /// readers render the horizon explicitly instead of assuming one
    /// (the open `agent_stats` OQ2 policy is deliberately not inherited).
    pub retention_secs: i64,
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

wire_enum! {
    /// What moved on an agent's connection/lifecycle row to produce an
    /// [`AgentConnectionEvent`] on `GET /workspaces/{id}/agent-events`.
    /// LibreDev-owned vocabulary (not a copied Coder wire contract): the
    /// server derives the cause by diffing the agent's liveness row between
    /// two passes, so every value is a fact about the row, never a trusted
    /// wake payload.
    AgentEventCause {
        // First observation of this agent on this stream: the event
        // carries its current state (initial replay and resume).
        Baseline,
        // The row moved from not-connected to connected: the agent's
        // `POST /hello` stamped liveness (fresh epoch or reconnect).
        Hello,
        // Already connected and `last_connected_at` advanced: a lease-
        // renewing `POST /heartbeat` landed.
        Heartbeat,
        // Connected turned to disconnected: the agent called `POST /close`
        // or a membership reap closed a ghost row (the row itself cannot
        // distinguish the two; both are "the connection closed").
        Close,
        // Never connected and `connection_timeout_s` elapsed: the row's
        // derived status moved connecting → timeout (the lease window
        // expired without a first hello).
        LeaseExpiry,
        // Connected stayed connected but a lifecycle fact moved (e.g.
        // `lifecycle_state` reached ready) without a heartbeat stamp.
        Lifecycle,
    }
}

/// One event on `GET /workspaces/{id}/agent-events` (SSE) and its
/// `agent-events-ws` twin: the connection/lifecycle facts a client watches
/// per agent, projected from the same liveness stamps `builds::store`
/// reads for build fan-out (`first_connected_at`, `last_connected_at`,
/// `disconnected_at`, derived connection status, `lifecycle_state`).
///
/// The SSE `id:` cursor is a server-minted observation id (UUIDv7,
/// time-ordered): the agent row has no per-event sequence, so the resume
/// contract is "any reconnect replays every watched agent's *current*
/// state, cause `baseline`" — at-least-once under client-side replace-by-
/// `agent_id`, never a skipped transition the client's cache would keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentConnectionEvent {
    pub workspace_id: uuid::Uuid,
    pub agent_id: uuid::Uuid,
    pub agent_name: String,
    /// Derived connection state (same predicate as the build fan-out's
    /// `AGENT_STATUS_SQL`: connected / disconnected / timeout / connecting).
    pub status: AgentConnectionStatus,
    pub lifecycle_state: AgentLifecycle,
    /// Convenience for watchers that only track connectivity: status is
    /// `connected`.
    pub connected: bool,
    /// Which row fact moved; `baseline` on initial replay.
    pub cause: AgentEventCause,
    #[serde(default)]
    pub first_connected_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub last_connected_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub disconnected_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Server clock of the pass that observed the change.
    pub observed_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_event_cause_wire_values_are_snake_case() {
        for (value, wire) in [
            (AgentEventCause::Baseline, "baseline"),
            (AgentEventCause::Hello, "hello"),
            (AgentEventCause::Heartbeat, "heartbeat"),
            (AgentEventCause::Close, "close"),
            (AgentEventCause::LeaseExpiry, "lease_expiry"),
            (AgentEventCause::Lifecycle, "lifecycle"),
        ] {
            assert_eq!(
                serde_json::to_value(value).expect("serialize"),
                serde_json::json!(wire)
            );
            let parsed: AgentEventCause =
                serde_json::from_str(&format!("\"{wire}\"")).expect("deserialize");
            assert_eq!(parsed, value);
        }
    }

    #[test]
    fn agent_event_cause_tolerates_newer_server_values() {
        let parsed: AgentEventCause =
            serde_json::from_str("\"provisioner_restarted\"").expect("unknown fallback");
        assert_eq!(parsed, AgentEventCause::Unknown);
    }

    #[test]
    fn agent_connection_event_roundtrips_the_watch_projection() {
        let now = chrono::Utc::now();
        let event = AgentConnectionEvent {
            workspace_id: uuid::Uuid::now_v7(),
            agent_id: uuid::Uuid::now_v7(),
            agent_name: "dev".to_owned(),
            status: AgentConnectionStatus::Connected,
            lifecycle_state: AgentLifecycle::Ready,
            connected: true,
            cause: AgentEventCause::Hello,
            first_connected_at: Some(now),
            last_connected_at: Some(now),
            disconnected_at: None,
            observed_at: now,
        };
        let encoded = serde_json::to_value(&event).expect("serialize");
        assert_eq!(encoded["cause"], serde_json::json!("hello"));
        assert_eq!(encoded["status"], serde_json::json!("connected"));
        assert_eq!(encoded["connected"], serde_json::json!(true));
        assert!(encoded.get("disconnected_at").is_some(), "nulls are explicit");
        let parsed: AgentConnectionEvent =
            serde_json::from_value(encoded).expect("deserialize back");
        assert_eq!(parsed, event);
    }

    #[test]
    fn resource_stats_roundtrip_carries_current_recent_and_retention() {
        let now = chrono::Utc::now();
        let stats = AgentResourceStats {
            current: Some(AgentResourceUsage {
                cpu_percent: 12.5,
                memory_bytes: 1_073_741_824,
                collected_at: now,
                age_seconds: 7,
            }),
            recent: vec![
                AgentResourceSample {
                    collected_at: now,
                    cpu_percent: 12.5,
                    memory_bytes: 1_073_741_824,
                },
                AgentResourceSample {
                    collected_at: now - chrono::Duration::minutes(1),
                    cpu_percent: 30.0,
                    memory_bytes: 1_082_130_432,
                },
            ],
            retention_secs: 86_400,
        };
        let encoded = serde_json::to_value(&stats).expect("serialize");
        assert_eq!(encoded["current"]["age_seconds"], serde_json::json!(7));
        assert_eq!(encoded["recent"].as_array().expect("recent").len(), 2);
        assert_eq!(encoded["retention_secs"], serde_json::json!(86_400));
        let parsed: AgentResourceStats =
            serde_json::from_value(encoded).expect("deserialize back");
        assert_eq!(parsed, stats);
    }

    #[test]
    fn agent_resource_stats_is_absent_when_not_projected() {
        // The build fan-out never populates the field: `None` must omit
        // the key entirely (additive surface), and an older payload without
        // the key must decode as `None` (never a fabricated empty stats).
        let mut value = serde_json::json!({
            "id": uuid::Uuid::now_v7().to_string(),
            "parent_id": null,
            "name": "dev",
            "resource_id": uuid::Uuid::now_v7().to_string(),
            "instance_id": "",
            "architecture": "amd64",
            "operating_system": "linux",
            "directory": "/home/dev",
            "expanded_directory": "/home/dev",
            "version": "v1",
            "connection_timeout_seconds": 120,
            "status": "connecting",
            "lifecycle_state": "created",
            "health": { "healthy": false, "reason": "" },
            "environment_variables": {},
            "apps": [],
            "log_sources": [],
            "scripts": [],
            "metadata": [],
            "subsystems": [],
            "display_apps": [],
            "troubleshooting_url": "",
            "logs_length": 0,
            "logs_overflowed": false,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        });
        let agent: Agent = serde_json::from_value(value.clone()).expect("older payload decodes");
        assert!(agent.resource_stats.is_none());
        value["resource_stats"] = serde_json::json!({
            "current": null,
            "recent": [],
            "retention_secs": 86_400,
        });
        let agent: Agent = serde_json::from_value(value).expect("projected payload decodes");
        let stats = agent.resource_stats.as_ref().expect("projection present");
        assert!(stats.current.is_none(), "no sample is no-data, not zero");
        let reencoded = serde_json::to_value(&agent).expect("serialize");
        assert!(
            reencoded
                .as_object()
                .expect("object")
                .contains_key("resource_stats"),
            "a projected (even no-data) stats block stays visible"
        );
        let mut unprojected = agent;
        unprojected.resource_stats = None;
        let reencoded = serde_json::to_value(&unprojected).expect("serialize");
        assert!(
            !reencoded
                .as_object()
                .expect("object")
                .contains_key("resource_stats"),
            "an unprojected agent omits the key entirely"
        );
    }
}
