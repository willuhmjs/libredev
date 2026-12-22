//! Template, template version, preset, and prebuild payloads.

use crate::common::{DayWindow, UserRef};
use crate::jobs::{Job, MatchedProvisioners};
use crate::provisioners::ProvisionerType;
use crate::wire_enum;
use serde::{Deserialize, Serialize};
use serde_json::Value;

wire_enum! {
    /// Prebuild instance lifecycle (decision F4).
    PrebuildInstanceState { Building, Ready, Claimed, Discarded }
}

/// Import-time warnings attached to a template version. SCREAMING_SNAKE wire
/// values, matching Coder (spec 16 section 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemplateVersionWarning {
    /// Workspaces exist on a version being archived/replaced in a way the
    /// operator must acknowledge.
    UnsupportedWorkspaces,
    /// Fallback for newer warning codes.
    #[serde(other)]
    Unknown,
}

/// Template row (spec 16 catalog; premium-only flags dropped).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Template {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub icon: String,
    pub provisioner: ProvisionerType,
    pub active_version_id: uuid::Uuid,
    #[serde(default)]
    pub deprecated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub deprecation_message: String,
    pub created_by: UserRef,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub default_ttl_ms: i64,
    pub activity_bump_ms: i64,
    pub failure_ttl_ms: i64,
    pub dormant_after_ms: i64,
    pub auto_delete_after_ms: i64,
    #[serde(default)]
    pub autostart_requirement: Option<DayWindow>,
    #[serde(default)]
    pub autostop_requirement: Option<DayWindow>,
    pub allow_user_autostart: bool,
    pub allow_user_autostop: bool,
    pub allow_user_cancel_jobs: bool,
    pub require_active_version: bool,
    pub allow_renames: bool,
    pub max_port_share_level: crate::apps::PortShareLevel,
}

/// `POST /templates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTemplateRequest {
    pub organization_id: uuid::Uuid,
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub default_ttl_ms: i64,
}

/// `PATCH /templates/{id}` merge document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateTemplateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ttl_ms: Option<i64>,
    /// Non-empty message marks the template deprecated; empty clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecation_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_active_version: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_renames: Option<bool>,
}

/// Template version (import job embedded).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersion {
    pub id: uuid::Uuid,
    #[serde(default)]
    pub template_id: Option<uuid::Uuid>,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub message: String,
    pub job: Job,
    pub readme: String,
    pub created_by: UserRef,
    #[serde(default)]
    pub archived_at: Option<chrono::DateTime<chrono::Utc>>,
    pub warnings: Vec<TemplateVersionWarning>,
    #[serde(default)]
    pub matched_provisioners: Option<MatchedProvisioners>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Version parameter: the public shape is JSON Schema only (spec 26 P6);
/// display metadata (widget, options, icons, validation) lives under
/// `schema["x-libredev"]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateVersionParameter {
    pub name: String,
    pub schema: Value,
}

/// Effective name/value pair for one build parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildParameter {
    pub name: String,
    pub value: String,
}

/// External-auth requirement surfaced by a template version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExternalAuth {
    pub id: uuid::Uuid,
    pub kind: String,
    pub display_name: String,
    pub display_icon: String,
    pub authenticate_url: String,
    pub authenticated: bool,
    pub optional: bool,
}

/// Parameter preset for a version (decision F4). `default_values` maps the
/// `template_preset_parameters` rows directly: the table stores only
/// `name`/`value`, so every `BuildParameter` field is backed by a column.
/// `updated_at` mirrors `created_at`: baseline DDL gives `template_presets`
/// a `created_at` only, and preset rows are created immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplatePreset {
    pub id: uuid::Uuid,
    pub template_version_id: uuid::Uuid,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub is_default: bool,
    pub default_values: Vec<BuildParameter>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `POST /templates/{id}/versions`: create from an uploaded file id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateTemplateVersionRequest {
    pub name: String,
    pub message: String,
    pub file_id: uuid::Uuid,
}

/// Prebuild pool config for one preset (decision F4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildPool {
    pub id: uuid::Uuid,
    pub template_id: uuid::Uuid,
    pub preset_id: uuid::Uuid,
    pub min_ready: i32,
    pub max_ready: i32,
    #[serde(default)]
    pub schedule_cron: Option<String>,
    /// IANA zone the schedule is evaluated in (UTC today; stored for the
    /// day a timezone database joins the tree).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_timezone: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `PUT /templates/{id}/prebuild-pools` body (upsert per preset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpsertPrebuildPool {
    pub preset_id: uuid::Uuid,
    pub min_ready: i32,
    pub max_ready: i32,
    #[serde(default)]
    pub schedule_cron: Option<String>,
    /// Optional IANA zone for `schedule_cron` (defaults to UTC server-side).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_timezone: Option<String>,
}

/// Reconciler health view of one pool (`GET /templates/{id}/prebuild-pools/status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildPoolStatus {
    pub pool_id: uuid::Uuid,
    pub preset_id: uuid::Uuid,
    pub preset_name: String,
    /// `healthy | backoff | hard_limited | validation_failed`.
    pub status: String,
    pub failure_count: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Constant the server enforces before freezing the pool.
    pub hard_failure_limit: i32,
    pub desired_instances: i32,
    /// Whether the schedule window currently covers the request time.
    pub in_window: bool,
    pub ready_count: i64,
    pub building_count: i64,
    pub claimed_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// One prebuilt workspace instance in a pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PrebuildInstance {
    pub id: uuid::Uuid,
    pub pool_id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub state: PrebuildInstanceState,
    #[serde(default)]
    pub claimed_by: Option<UserRef>,
    #[serde(default)]
    pub claimed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}
