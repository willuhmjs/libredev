//! Workspace build payloads and build-state enums (spec 16 3.1-3.2).

use crate::common::UserRef;
use crate::jobs::{Job, MatchedProvisioners};
use crate::resources::Resource;
use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// One wire enum for workspace status; `Pending` carries Coder's
    /// "Queued" meaning. American `canceled` spelling for parity.
    WorkspaceStatus {
        Pending, Starting, Running, Stopping, Stopped,
        Deleting, Deleted, Failed, Canceling, Canceled,
    }
}

wire_enum! {
    /// What a build does to the workspace.
    Transition { Start, Stop, Delete }
}

wire_enum! {
    /// Canonical build-reason wire list (spec 26 P4).
    BuildReason {
        Initiator, Autostart, Autostop, Dormancy, FailedStop, Autodelete,
        Dashboard, Cli, SshConnection, AppConnection,
    }
}

/// Workspace build (Coder `WorkspaceBuild`; initiator collapses to a
/// [`UserRef`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Build {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub workspace_name: String,
    pub workspace_owner: UserRef,
    pub template_version_id: uuid::Uuid,
    pub template_version_name: String,
    pub build_number: i32,
    pub transition: Transition,
    pub initiator: UserRef,
    pub job: Job,
    pub reason: BuildReason,
    pub resources: Vec<Resource>,
    #[serde(default)]
    pub deadline: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub max_deadline: Option<chrono::DateTime<chrono::Utc>>,
    pub status: WorkspaceStatus,
    /// Uptime-millisecond cost booked by this build (C04 unit contract;
    /// `workspace_builds.daily_cost_ms`).
    pub daily_cost_ms: i64,
    #[serde(default)]
    pub matched_provisioners: Option<MatchedProvisioners>,
    pub has_external_agent: bool,
    #[serde(default)]
    pub preset_id: Option<uuid::Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /workspaces/{id}/builds` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateBuildRequest {
    pub transition: Transition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_version_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub rich_parameter_values: Vec<crate::templates::BuildParameter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub dry_run: bool,
    /// Custom prior provisioner state, encoded with standard base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(format = Byte))]
    pub state: Option<String>,
    /// Delete the workspace without provisioning or destroying its resources.
    #[serde(default)]
    pub orphan: bool,
}
