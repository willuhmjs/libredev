//! Quota policies, usage pings, and rollups (decision F5; C04 unit
//! contract).
//!
//! Quota has exactly one unit: uptime milliseconds. Every quota value here is
//! an `*_ms` duration; there is no credit-flavored field anywhere in this
//! module (the retired credit DTO fields are mapped in
//! `docs/src/content/docs/admin/quotas.mdx`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Quota policy row (`quota_policies`): one budget per owner and organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct QuotaPolicy {
    /// Owner the budget belongs to (`quota_policies.owner_id`); a user id.
    pub owner_id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    /// Budget in uptime milliseconds.
    pub allowance_ms: i64,
    /// Consumption in uptime milliseconds.
    pub consumed_ms: i64,
    /// Optimistic-concurrency token for build-time checks.
    pub fence_version: i64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `PUT /organizations/{id}/quotas` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateQuotaPolicy {
    /// Owner whose budget this upserts (`quota_policies.owner_id`).
    pub owner_id: uuid::Uuid,
    /// Replacement budget in uptime milliseconds.
    pub allowance_ms: i64,
}

/// `POST /workspaces/{id}/usage` body (feeds activity + insights).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UsagePing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub meta: Value,
}

/// Daily usage rollup (quota consumption + insights input).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UsageRollup {
    pub workspace_id: uuid::Uuid,
    pub day: chrono::NaiveDate,
    /// Active uptime for the day, in milliseconds.
    pub active_ms: i64,
    pub ping_count: i64,
}

/// Per-workspace uptime consumption against the governing budget, both in
/// uptime milliseconds (C04: user-level allowance, workspace-level
/// allowance/consumed view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceQuota {
    pub workspace_id: uuid::Uuid,
    /// Governing budget in uptime milliseconds.
    pub allowance_ms: i64,
    /// Consumed uptime in milliseconds.
    pub consumed_ms: i64,
}
