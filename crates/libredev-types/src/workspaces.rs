//! Workspace payloads (spec 16 catalog).

use crate::apps::AppStatus;
use crate::builds::Build;
use crate::common::UserRef;
use crate::templates::BuildParameter;
use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Automatic-update policy for a workspace.
    AutomaticUpdates { Always, Never }
}

/// Derived workspace health from the latest build's agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceHealth {
    pub healthy: bool,
    pub failing_agent_ids: Vec<uuid::Uuid>,
}

/// Workspace row with display denormalizations and latest build embedded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Workspace {
    pub id: uuid::Uuid,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub owner_id: uuid::Uuid,
    pub owner_name: String,
    pub owner_avatar_url: String,
    pub organization_id: uuid::Uuid,
    pub organization_name: String,
    pub template_id: uuid::Uuid,
    pub template_name: String,
    pub template_display_name: String,
    pub template_icon: String,
    pub latest_build: Build,
    #[serde(default)]
    pub latest_app_status: Option<AppStatus>,
    pub outdated: bool,
    pub name: String,
    #[serde(default)]
    pub autostart_schedule: Option<String>,
    #[serde(default)]
    pub next_start_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub ttl_ms: Option<i64>,
    pub last_used_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub dormant_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub deleting_at: Option<chrono::DateTime<chrono::Utc>>,
    pub health: WorkspaceHealth,
    pub automatic_updates: AutomaticUpdates,
    pub allow_renames: bool,
    pub favorite: bool,
    /// True while this workspace is an unclaimed prebuild pool member
    /// (decision C05 / R4.1). The served view serializes this field.
    #[serde(default)]
    pub is_prebuild: bool,
    pub shared_with: Vec<UserRef>,
}

/// `POST /workspaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateWorkspaceRequest {
    pub name: String,
    pub template_id: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_version_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub parameters: Vec<BuildParameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
}

/// `PATCH /workspaces/{id}` merge document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateWorkspaceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_updates: Option<AutomaticUpdates>,
}

/// `GET/PUT /workspaces/{id}/scheduling` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceScheduling {
    #[serde(default)]
    pub autostart_schedule: Option<String>,
    #[serde(default)]
    pub ttl_ms: Option<i64>,
    pub automatic_updates: AutomaticUpdates,
    #[serde(default)]
    pub next_start_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `PUT /workspaces/{id}/scheduling` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateSchedulingRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_updates: Option<AutomaticUpdates>,
}

/// `POST /workspaces/{id}/extend` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExtendWorkspaceRequest {
    pub duration_ms: i64,
}

/// `POST /workspaces/claim-prebuild` (decision F4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClaimPrebuildRequest {
    pub template_id: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<uuid::Uuid>,
    pub name: String,
    /// Parameter values used to match a preset (largest exact subset).
    #[serde(default)]
    pub parameters: Vec<BuildParameter>,
}

/// One event on `GET /workspaces/{id}/events` (SSE) and its `events-ws`
/// twin (spec 21 section 2.2). The SSE `id:` carries the build id (UUIDv7,
/// time-sortable): resume replays from the cursor build inclusive so a
/// reconnect never skips a build and always re-sees the cursor build's
/// current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceEvent {
    pub workspace_id: uuid::Uuid,
    pub build_id: uuid::Uuid,
    pub build_number: i32,
    pub transition: crate::builds::Transition,
    pub reason: crate::builds::BuildReason,
    pub status: crate::builds::WorkspaceStatus,
    pub job_id: uuid::Uuid,
    pub job_status: crate::jobs::JobStatus,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl WorkspaceEvent {
    /// The stream cursor this event carries (`SSE id:`, WS frame `id`).
    #[must_use]
    pub fn cursor(&self) -> String {
        self.build_id.to_string()
    }
}
