//! Workspace payloads (spec 16 catalog).

use crate::builds::{Build, WorkspaceStatus};
use crate::common::UserRef;
use crate::templates::BuildParameter;
use crate::wire_enum;
use serde::{Deserialize, Serialize};

/// Serde's nested `Option` normally collapses both a missing field and an
/// explicit null to `None`. Merge documents need the distinction, so present
/// fields always wrap the deserialized value in the outer `Some`.
#[allow(clippy::option_option)] // Missing, null, and value are distinct merge operations.
fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

wire_enum! {
    /// Automatic-update policy for a workspace.
    AutomaticUpdates { Always, Never }
}

/// Derived workspace health from the latest build's agents (Coder
/// `WorkspaceHealth`): sub-agents (devcontainer children) never fail the
/// workspace; their parent agent carries their state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceHealth {
    pub healthy: bool,
    /// Ids of the top-level agents reporting unhealthy right now.
    pub failing_agents: Vec<uuid::Uuid>,
}

wire_enum! {
    /// Principal kind on the sharing surface.
    SharedActorType { User, Group }
}

/// One principal the workspace is shared with, resolved from the row's
/// user/group ACL columns (Coder `SharedWorkspaceActor`). `roles` carries
/// the stored ACL action strings (`read`, `update`, ...) granted to the
/// principal through `PUT/DELETE /workspaces/{id}/permissions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SharedWorkspaceActor {
    pub id: uuid::Uuid,
    pub actor_type: SharedActorType,
    /// Username or group name; a `deleted-<id-prefix>` placeholder when the
    /// principal row is gone so a stale entry stays visible.
    pub name: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Workspace row exactly as the server mounts it (workspace fact plus the
/// latest build, derived status, caller-specific update permission, the
/// latest-build agent health rollup, and the sharing ACL principals).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Workspace {
    pub id: uuid::Uuid,
    pub name: String,
    pub organization_id: uuid::Uuid,
    /// Compact owner display join.
    pub owner: UserRef,
    pub template_id: uuid::Uuid,
    pub template_name: String,
    #[serde(default)]
    pub autostart_schedule: Option<String>,
    #[serde(default)]
    pub ttl_ms: Option<i64>,
    pub last_used_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub next_start_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub dormant_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub deleting_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// True while this workspace is an unclaimed prebuild pool member
    /// (decision C05 / R4.1). The served view serializes this field.
    #[serde(default)]
    pub is_prebuild: bool,
    pub favorite: bool,
    pub automatic_updates: AutomaticUpdates,
    /// True when updates (manual pins or automatic upgrades) are locked.
    pub lock_updates: bool,
    /// Caller-specific Update grant on read projections; absent on
    /// mutation replies where the caller already proved the write.
    #[serde(default)]
    pub can_update: Option<bool>,
    pub outdated: bool,
    /// The template's current active version, the target an authorized
    /// update rides; absent when the template has no active version.
    #[serde(default)]
    pub template_active_version_id: Option<uuid::Uuid>,
    pub status: WorkspaceStatus,
    /// Latest build with its resources/agents fan-out attached. Absent
    /// only for a workspace whose first build has not been recorded.
    #[serde(default)]
    pub latest_build: Option<Build>,
    /// Rollup of the latest build's top-level agents.
    pub health: WorkspaceHealth,
    /// User/group ACL principals the workspace is shared with (the owner
    /// is never listed: ownership is implicit).
    #[serde(default)]
    pub shared_with: Vec<SharedWorkspaceActor>,
}

/// `POST /workspaces`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Optional classic-variable overrides for the first build. Omitted/empty
    /// maps use the target version's values; individual entries win.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable_values: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_schedule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    /// Sets workspace secrets for the first build. Same write-only contract
    /// as `CreateBuildRequest::secrets`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<crate::builds::WorkspaceSecretInput>,
}

impl std::fmt::Debug for CreateWorkspaceRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreateWorkspaceRequest")
            .field("name", &self.name)
            .field("template_id", &self.template_id)
            .field("template_version_id", &self.template_version_id)
            .field("preset_id", &self.preset_id)
            .field("parameters", &self.parameters)
            .field(
                "variable_values",
                &self.variable_values.as_ref().map(|values| {
                    values
                        .keys()
                        .map(|name| (name, "<redacted>"))
                        .collect::<std::collections::BTreeMap<_, _>>()
                }),
            )
            .field("autostart_schedule", &self.autostart_schedule)
            .field("ttl_ms", &self.ttl_ms)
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

/// Response of `GET /templates/{template}/available-owners`: the active
/// users the caller may hand a new workspace of this template to. The
/// listing never marks the caller specially: the browser labels "yourself"
/// client-side by comparing against the session user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AvailableWorkspaceOwners {
    pub owners: Vec<UserRef>,
}

/// `PATCH /workspaces/{id}` merge document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[allow(clippy::option_option)] // Outer None = unchanged; inner None = explicit clear/disable.
pub struct UpdateWorkspaceRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Outer `None` leaves the schedule unchanged; `Some(None)` clears it.
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub autostart_schedule: Option<Option<String>>,
    /// Outer `None` leaves the TTL unchanged; `Some(None)` disables autostop.
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_ms: Option<Option<i64>>,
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
#[allow(clippy::option_option)] // Outer None = unchanged; inner None = explicit clear/disable.
pub struct UpdateSchedulingRequest {
    /// Outer `None` leaves the schedule unchanged; `Some(None)` clears it.
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub autostart_schedule: Option<Option<String>>,
    /// Outer `None` leaves the TTL unchanged; `Some(None)` disables autostop.
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_ms: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic_updates: Option<AutomaticUpdates>,
}

/// One parameter refusal the autostart preflight predicted for the next
/// automatic start. Mirrors the enqueue-time enforcement's validation shape:
/// the field (parameter name) and a human-readable message — never a
/// parameter value, sensitive or otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AutostartPreflightDiagnostic {
    pub field: String,
    pub message: String,
}

/// Response of `GET /workspaces/{id}/autostart-preflight`: a read-only
/// prediction of the next autostart's version selection and parameter
/// enforcement, evaluated with the same version policy and parameter
/// evaluator the build enqueue applies.
///
/// The preflight is defined only for the implemented `automatic_updates =
/// always` path: when that policy is set (and updates are not locked), an
/// autostart rides the template's ready active version and carries the
/// previous build's durable parameters, and the evaluator answers whether
/// that carried set satisfies the target version's schema today. Any other
/// policy autostarts on the workspace's pinned version, so `applicable` is
/// `false` and the evaluation fields stay at their empty defaults — no
/// mode beyond `always` is inferred, and none (e.g. a
/// `require_active_version` mode) is implemented on this surface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[allow(clippy::struct_excessive_bools)] // Independent honest status flags for the warning UI.
pub struct AutostartPreflight {
    pub workspace_id: uuid::Uuid,
    /// The workspace's automatic-updates policy, echoed from the view so the
    /// caller can explain the warning without a second read.
    pub automatic_updates: AutomaticUpdates,
    /// True while updates are locked: an `always` autostart then stays on
    /// the pinned version, so no upgrade (and no upgrade mismatch) is due.
    pub lock_updates: bool,
    /// True when the preflight evaluated the automatic-update start path
    /// (`automatic_updates = always`). For any other policy this is `false`
    /// and the fields below keep their defaults.
    pub applicable: bool,
    /// Latest build row the carried parameters and the pin read from;
    /// absent when the workspace has no build yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_build_id: Option<uuid::Uuid>,
    /// Version of the latest build (the pin an autostart would start from).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version_id: Option<uuid::Uuid>,
    /// The version the next autostart resolves to through the shared
    /// version-selection policy; absent when no version can be resolved
    /// (see `blocked_reason`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version_id: Option<uuid::Uuid>,
    /// The template's current active version, the manual-update target the
    /// UI's update action pins; absent when the template has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_active_version_id: Option<uuid::Uuid>,
    /// True when the resolved target differs from the latest build's
    /// version: the next autostart would upgrade the workspace.
    pub outdated: bool,
    /// True when the parameters the next autostart carries would fail the
    /// target version's evaluated schema — the same enforcement the enqueue
    /// applies, which is why repeated autostarts keep failing until a manual
    /// update re-collects the values.
    pub parameter_mismatch: bool,
    /// When no target version could be resolved (no pinned version and no
    /// active version, or an automatic policy whose active version's import
    /// has not finished and no pin remains), the server's own refusal
    /// message; otherwise absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    /// Parameter names the target version requires that the carried set
    /// cannot satisfy (no value, no default). Sorted, and always a subset of
    /// `diagnostics`' fields.
    #[serde(default)]
    pub missing_parameters: Vec<String>,
    /// Every error-severity diagnostic the evaluation produced, in
    /// evaluator order (the enqueue's refusal set). Empty when there is no
    /// mismatch.
    #[serde(default)]
    pub diagnostics: Vec<AutostartPreflightDiagnostic>,
}

/// Resolved quiet-hours schedule returned by `GET`/`PUT
/// /users/{user}/quiet-hours`. `raw_schedule` retains the server's normalized
/// `CRON_TZ` input; `timezone` and `next` describe its evaluated occurrence.
/// A missing schedule has an empty raw/time string, UTC timezone, and `next:
/// null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct QuietHoursView {
    pub raw_schedule: String,
    pub user_set: bool,
    pub user_can_set: bool,
    pub time: String,
    pub timezone: String,
    pub next: Option<chrono::DateTime<chrono::Utc>>,
}

/// Quiet-hours replacement body. The string is deliberately not parsed or
/// normalized by the SDK: the server owns daily-cron validation, IANA timezone
/// handling, and DST gap/overlap behavior. An empty string clears the custom
/// schedule and inherits the deployment default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateQuietHoursRequest {
    pub schedule: String,
}

/// Complete default workspace schedule stored for one user (`GET` response and
/// legacy complete PUT document for `/users/{user}/workspace-schedule`). Use
/// [`UpdateUserDefaultScheduleRequest`] for sparse merge updates. The empty
/// autostart string means no default; `ttl_ms: 0` means autostop disabled, while
/// `None` inherits the template TTL.
///
/// When `apply_to_existing_workspaces` is true, the server applies the complete
/// document to every owned, live, non-prebuild workspace except the explicit
/// `excluded_workspace_ids`. The default write and all included workspace
/// updates commit in one transaction: any authorization, policy, or database
/// error rolls back the default and every earlier workspace update.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserDefaultSchedule {
    #[serde(default)]
    pub autostart_schedule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub apply_to_existing_workspaces: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_workspace_ids: Vec<uuid::Uuid>,
}

/// Read deserializer for a sparse merge field whose JSON `null` is invalid.
/// The field-level `#[serde(default)]` handles absence; when the field is
/// present, deserialize the inner value and wrap it in `Some`. In particular,
/// this does not use `Option<T>` here, which would collapse null into absence.
fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Sparse `PUT /users/{user}/workspace-schedule` merge document.
///
/// Outer `None` means the field was absent and the server preserves its stored
/// value. A present value replaces that field: `Some(false)` explicitly opts
/// out of bulk application, `Some(vec![])` clears exclusions, and
/// `Some(String::new())` clears the autostart schedule. `ttl_ms` is nested so
/// `Some(None)` sends the one meaningful JSON null (template TTL inheritance),
/// while `None` omits the field and preserves the stored TTL. JSON null on the
/// string, boolean, or list fields is rejected during deserialization, matching
/// the server's body-error contract.
///
/// This is deliberately separate from [`UserDefaultSchedule`], which remains
/// the complete GET/PUT response document. Keeping the response fields concrete
/// avoids changing existing readers; keeping this request sparse avoids
/// serializing default false/empty values during unrelated updates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[allow(clippy::option_option)] // Outer None = absent; inner None = explicit TTL clear.
pub struct UpdateUserDefaultScheduleRequest {
    /// Absent preserves the stored cron; present replaces it, including `""`.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub autostart_schedule: Option<String>,
    /// Absent preserves the stored TTL; `Some(None)` sends `null` to clear it.
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_ms: Option<Option<i64>>,
    /// Absent preserves the bulk scope; `Some(false)` is an explicit opt-out.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub apply_to_existing_workspaces: Option<bool>,
    /// Absent preserves exclusions; `Some(vec![])` explicitly clears them.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub excluded_workspace_ids: Option<Vec<uuid::Uuid>>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Deployment-wide quiet-hours policy (`GET`/`PUT /deployment/quiet-hours`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeploymentQuietHoursView {
    pub raw_schedule: String,
    pub allow_custom: bool,
}

/// Complete deployment quiet-hours replacement. Both fields are required;
/// an empty schedule clears the deployment default and `allow_custom`
/// controls whether users may set their own schedules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateDeploymentQuietHoursRequest {
    pub schedule: String,
    pub allow_custom: bool,
}

/// `POST /workspaces/{id}/extend` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExtendWorkspaceRequest {
    pub duration_ms: i64,
}

/// `POST /workspaces/claim-prebuild` (decision F4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Optional classic-variable overrides, applied to a claimed or cold build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variable_values: Option<std::collections::BTreeMap<String, String>>,
}

impl std::fmt::Debug for ClaimPrebuildRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClaimPrebuildRequest")
            .field("template_id", &self.template_id)
            .field("preset_id", &self.preset_id)
            .field("pool_id", &self.pool_id)
            .field("name", &self.name)
            .field("parameters", &self.parameters)
            .field(
                "variable_values",
                &self.variable_values.as_ref().map(|values| {
                    values
                        .keys()
                        .map(|name| (name, "<redacted>"))
                        .collect::<std::collections::BTreeMap<_, _>>()
                }),
            )
            .finish()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduling_merge_distinguishes_missing_null_and_value() {
        let missing: UpdateSchedulingRequest = serde_json::from_str("{}").expect("missing");
        assert_eq!(missing.autostart_schedule, None);
        assert_eq!(missing.ttl_ms, None);

        let null: UpdateSchedulingRequest =
            serde_json::from_str(r#"{"autostart_schedule":null,"ttl_ms":null}"#).expect("null");
        assert_eq!(null.autostart_schedule, Some(None));
        assert_eq!(null.ttl_ms, Some(None));

        let value: UpdateSchedulingRequest =
            serde_json::from_str(r#"{"autostart_schedule":"0 9 * * *","ttl_ms":60000}"#)
                .expect("value");
        assert_eq!(value.autostart_schedule, Some(Some("0 9 * * *".to_owned())));
        assert_eq!(value.ttl_ms, Some(Some(60_000)));
        assert_eq!(
            serde_json::to_value(null).expect("serialize null"),
            serde_json::json!({"autostart_schedule": null, "ttl_ms": null})
        );
    }

    #[test]
    fn default_schedule_update_presence_and_legacy_wire_shape() {
        let absent: UpdateUserDefaultScheduleRequest =
            serde_json::from_str("{}").expect("empty merge document");
        assert_eq!(absent, UpdateUserDefaultScheduleRequest::default());
        assert_eq!(
            serde_json::to_value(&absent).expect("serialize absent"),
            serde_json::json!({})
        );

        // This is the exact body emitted by older two-field clients. Both
        // bulk fields remain absent, so the server must preserve them.
        let legacy: UpdateUserDefaultScheduleRequest = serde_json::from_str(
            r#"{"autostart_schedule":"0 10 * * *","ttl_ms":3600000}"#,
        )
        .expect("legacy two-field body");
        assert_eq!(legacy.autostart_schedule.as_deref(), Some("0 10 * * *"));
        assert_eq!(legacy.ttl_ms, Some(Some(3_600_000)));
        assert_eq!(legacy.apply_to_existing_workspaces, None);
        assert_eq!(legacy.excluded_workspace_ids, None);
        assert_eq!(
            serde_json::to_value(&legacy).expect("serialize legacy"),
            serde_json::json!({
                "autostart_schedule": "0 10 * * *",
                "ttl_ms": 3_600_000
            })
        );

        let id = uuid::Uuid::nil();
        let values = UpdateUserDefaultScheduleRequest {
            autostart_schedule: Some("CRON_TZ=UTC 30 9 * * 1-5".to_owned()),
            ttl_ms: Some(Some(60_000)),
            apply_to_existing_workspaces: Some(true),
            excluded_workspace_ids: Some(vec![id]),
        };
        assert_eq!(
            serde_json::to_value(&values).expect("serialize values"),
            serde_json::json!({
                "autostart_schedule": "CRON_TZ=UTC 30 9 * * 1-5",
                "ttl_ms": 60_000,
                "apply_to_existing_workspaces": true,
                "excluded_workspace_ids": [id.to_string()]
            })
        );
        let round_trip: UpdateUserDefaultScheduleRequest =
            serde_json::from_value(serde_json::to_value(&values).expect("values"))
                .expect("round trip");
        assert_eq!(round_trip, values);
    }

    #[test]
    fn default_schedule_update_explicit_clears_and_null_contract() {
        let cleared = UpdateUserDefaultScheduleRequest {
            autostart_schedule: Some(String::new()),
            ttl_ms: Some(None),
            apply_to_existing_workspaces: Some(false),
            excluded_workspace_ids: Some(Vec::new()),
        };
        assert_eq!(
            serde_json::to_value(&cleared).expect("serialize clears"),
            serde_json::json!({
                "autostart_schedule": "",
                "ttl_ms": null,
                "apply_to_existing_workspaces": false,
                "excluded_workspace_ids": []
            })
        );
        let decoded: UpdateUserDefaultScheduleRequest =
            serde_json::from_value(serde_json::to_value(&cleared).expect("clears"))
                .expect("decode clears");
        assert_eq!(decoded, cleared);
        assert_eq!(decoded.ttl_ms, Some(None));
        assert_eq!(decoded.apply_to_existing_workspaces, Some(false));
        assert_eq!(
            decoded.excluded_workspace_ids,
            Some(Vec::<uuid::Uuid>::new())
        );

        // Null is meaningful only for TTL. The other fields must not collapse
        // null into absence, because that would turn a bad body into a preserve.
        for invalid in [
            r#"{"autostart_schedule":null}"#,
            r#"{"apply_to_existing_workspaces":null}"#,
            r#"{"excluded_workspace_ids":null}"#,
            r#"{"ttl_ms":"1h"}"#,
        ] {
            assert!(
                serde_json::from_str::<UpdateUserDefaultScheduleRequest>(invalid).is_err(),
                "{invalid}"
            );
        }

        let ttl_only = UpdateUserDefaultScheduleRequest {
            ttl_ms: Some(None),
            ..UpdateUserDefaultScheduleRequest::default()
        };
        assert_eq!(
            serde_json::to_value(&ttl_only).expect("serialize TTL clear"),
            serde_json::json!({"ttl_ms": null})
        );
    }

    #[test]
    fn autostart_preflight_round_trips_and_defaults_when_unevaluated() {
        let preflight = AutostartPreflight {
            workspace_id: uuid::Uuid::nil(),
            automatic_updates: AutomaticUpdates::Always,
            lock_updates: false,
            applicable: true,
            latest_build_id: Some(uuid::Uuid::nil()),
            latest_version_id: Some(uuid::Uuid::nil()),
            target_version_id: Some(uuid::Uuid::nil()),
            template_active_version_id: Some(uuid::Uuid::nil()),
            outdated: true,
            parameter_mismatch: true,
            blocked_reason: None,
            missing_parameters: vec!["subnet".to_owned()],
            diagnostics: vec![AutostartPreflightDiagnostic {
                field: "subnet".to_owned(),
                message: "is required with the current values".to_owned(),
            }],
        };
        let encoded = serde_json::to_value(&preflight).expect("serialize");
        assert_eq!(encoded["automatic_updates"], serde_json::json!("always"));
        assert_eq!(encoded["missing_parameters"][0], serde_json::json!("subnet"));
        let decoded: AutostartPreflight = serde_json::from_value(encoded).expect("round-trip");
        assert_eq!(decoded, preflight);

        // An unevaluated (non-`always`) answer only needs the identity and
        // policy fields; every evaluation field defaults to empty/false.
        let idle: AutostartPreflight = serde_json::from_value(serde_json::json!({
            "workspace_id": "00000000-0000-0000-0000-000000000000",
            "automatic_updates": "never",
            "lock_updates": false,
            "applicable": false,
            "outdated": false,
            "parameter_mismatch": false,
        }))
        .expect("defaults decode");
        assert!(!idle.applicable);
        assert_eq!(idle.target_version_id, None);
        assert_eq!(idle.blocked_reason, None);
        assert!(idle.missing_parameters.is_empty() && idle.diagnostics.is_empty());
    }
}
