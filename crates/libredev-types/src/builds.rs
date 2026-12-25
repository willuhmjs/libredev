//! Workspace build payloads and build-state enums (spec 16 3.1-3.2).

use crate::jobs::{JobStatus, MatchedProvisioners};
use crate::resources::BuildResource;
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

/// Provisioner job summary embedded in a build wire view (the server's
/// `builds::store::JobView` shape). Display-only queue facts (position,
/// matched workers) live on the provisioner-job reads, not here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildJob {
    pub id: uuid::Uuid,
    pub status: JobStatus,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub canceled_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Workspace build exactly as the server mounts it (Coder
/// `WorkspaceBuild`; the initiator is the flat `initiator_id` like Coder,
/// and the embedded job is the [`BuildJob`] summary). `resources` rides
/// every workspace view (list and detail) so agent facts need no
/// follow-up; unprojected builds answer an empty list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Build {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub workspace_name: String,
    pub template_version_id: uuid::Uuid,
    pub template_version_name: String,
    pub build_number: i32,
    pub transition: Transition,
    /// User id that started the build.
    pub initiator_id: uuid::Uuid,
    pub job: BuildJob,
    pub reason: BuildReason,
    #[serde(default)]
    pub resources: Vec<BuildResource>,
    #[serde(default)]
    pub deadline: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub max_deadline: Option<chrono::DateTime<chrono::Utc>>,
    pub status: WorkspaceStatus,
    /// Declared generic whole credits/day. `None` means unknown or legacy;
    /// zero is a known zero-cost build (`workspace_builds.daily_cost_credits`).
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub daily_cost_credits: Option<i64>,
    /// Deprecated quota-v1 uptime-millisecond cost. Existing values are
    /// preserved; new credit-only rows are null, never credit numbers relabeled.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub daily_cost_ms: Option<i64>,
    /// Matched-provisioner summary; served by a dedicated read and absent
    /// on the build views, so it decodes as optional.
    #[serde(default)]
    pub matched_provisioners: Option<MatchedProvisioners>,
    pub has_external_agent: bool,
    #[serde(default)]
    pub preset_id: Option<uuid::Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// One workspace or build secret input on a create/build request (Coder
/// `WorkspaceSecretInput`). Values are write-only: they ride into the build
/// transaction, are sealed, and never come back through any read path.
///
/// Non-ephemeral inputs carry forward to later builds until a request
/// replaces them by name, removes them with a null value, or sets another
/// secret on their `env_name` or `file_path`. A secret applies as a whole,
/// so taking over either of its targets drops it entirely. Ephemeral inputs
/// are delivered to that build only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceSecretInput {
    pub name: String,
    /// The plaintext secret. A null value removes the secret; an empty
    /// string sets an empty secret.
    pub value: Option<String>,
    /// The environment variable to inject the secret as. Empty means no env
    /// injection; at least one of `env_name` and `file_path` must be set on
    /// a non-removal input.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub env_name: String,
    /// The path to write the secret to inside the workspace. Empty means no
    /// file is written. Deployments may disable file-path delivery.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file_path: String,
    /// When true, the secret is delivered to this build only and is not
    /// carried forward to the next build.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl WorkspaceSecretInput {
    /// Whether this input removes the secret instead of setting it. An
    /// omitted value also decodes as null, so a "set" that forgot its value
    /// reads as a removal and the request validators reject it when it
    /// carries set-only fields.
    #[must_use]
    pub const fn is_removal(&self) -> bool {
        self.value.is_none()
    }
}

impl std::fmt::Debug for WorkspaceSecretInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkspaceSecretInput")
            .field("name", &self.name)
            .field("value", &self.value.as_ref().map(|_| "<redacted>"))
            .field("env_name", &self.env_name)
            .field("file_path", &self.file_path)
            .field("ephemeral", &self.ephemeral)
            .finish()
    }
}

/// One value-free metadata row from `GET /builds/{buildId}/secrets`.
///
/// This is the shared server/client wire DTO. It deliberately has no value,
/// plaintext, ciphertext, encrypted-value, stored-blob, or key-version field;
/// secret values remain write-only and are available only to the sanctioned
/// build-injection and agent-manifest delivery paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceBuildSecretView {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub workspace_build_id: uuid::Uuid,
    pub name: String,
    pub env_name: String,
    pub file_path: String,
    pub ephemeral: bool,
    /// `request` or `carry_forward`; cleared rows remain as build history.
    pub source: String,
    /// True after a later build superseded this row and its value was dropped.
    pub cleared: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// `POST /workspaces/{id}/builds` body.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateBuildRequest {
    pub transition: Transition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_version_id: Option<uuid::Uuid>,
    /// Explicit rich-parameter overrides. Omitted and empty collections both
    /// mean "inherit the previous effective values" on follow-up builds;
    /// individual entries (including empty strings) always win.
    #[serde(default)]
    pub rich_parameter_values: Vec<crate::templates::BuildParameter>,
    /// Optional classic-variable overrides. This additive field keeps older
    /// clients compatible; omitted/empty maps inherit and individual entries
    /// override the target version's effective values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable_values: Option<std::collections::BTreeMap<String, String>>,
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
    /// Sets or removes workspace secrets for this build. Previous secrets
    /// that are not listed carry forward unless they were ephemeral or a
    /// listed secret uses their env_name/file_path. Values never come back:
    /// see the read path `GET /builds/{id}/secrets` for metadata only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<WorkspaceSecretInput>,
}

impl std::fmt::Debug for CreateBuildRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreateBuildRequest")
            .field("transition", &self.transition)
            .field("template_version_id", &self.template_version_id)
            .field("rich_parameter_values", &self.rich_parameter_values)
            .field(
                "variable_values",
                &self.variable_values.as_ref().map(|values| {
                    values
                        .keys()
                        .map(|name| (name, "<redacted>"))
                        .collect::<std::collections::BTreeMap<_, _>>()
                }),
            )
            .field("preset_id", &self.preset_id)
            .field("dry_run", &self.dry_run)
            .field("state", &self.state.as_ref().map(|_| "<redacted>"))
            .field("orphan", &self.orphan)
            .field(
                "secrets",
                &self
                    .secrets
                    .iter()
                    .map(|secret| (&secret.name, secret.value.as_ref().map(|_| "<redacted>")))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}
