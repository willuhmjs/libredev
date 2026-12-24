//! Provisioned workspace resources.

use crate::agents::Agent;

use serde::{Deserialize, Serialize};

/// One provisioned resource. `kind` is an open string (`docker_container`,
/// `kubernetes_pod`, ...), renamed from Coder's `type`; `hidden` from `hide`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Resource {
    pub id: uuid::Uuid,
    pub job_id: uuid::Uuid,
    pub transition: crate::builds::Transition,
    pub kind: String,
    pub name: String,
    pub hidden: bool,
    pub icon: String,
    pub agents: Vec<Agent>,
    pub metadata: Vec<ResourceMetadata>,
    /// Declared generic whole credits/day; `None` means unknown or legacy.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub daily_cost_credits: Option<i64>,
    /// Deprecated quota-v1 daily cost in uptime milliseconds. New credit-only
    /// rows are null rather than credit numbers relabeled as milliseconds.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub daily_cost_ms: Option<i64>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// One provisioned resource in the build fan-out
/// (`GET /builds/{buildId}` `resources` / `GET /builds/{buildId}/resources`).
/// The [`Resource`] catalog payload plus the workspace/build coordinates the
/// fan-out always knows (a build row already pins both); `agents` carry live
/// connection, lifecycle, and app state read at request time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildResource {
    pub id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    pub workspace_build_id: uuid::Uuid,
    pub job_id: uuid::Uuid,
    pub transition: crate::builds::Transition,
    pub kind: String,
    pub name: String,
    pub hidden: bool,
    pub icon: String,
    pub agents: Vec<Agent>,
    pub metadata: Vec<ResourceMetadata>,
    /// Declared generic whole credits/day; `None` means unknown or legacy.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub daily_cost_credits: Option<i64>,
    /// Deprecated quota-v1 daily cost in uptime milliseconds. New credit-only
    /// rows are null rather than credit numbers relabeled as milliseconds.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub daily_cost_ms: Option<i64>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Per-resource metadata row; sensitive values are masked server-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ResourceMetadata {
    pub key: String,
    pub value: String,
    pub sensitive: bool,
}
