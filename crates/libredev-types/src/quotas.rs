//! Quota policies, usage pings, and rollups.
//!
//! Quota schema v2 uses generic whole **credits/day**. The `*_ms` fields are
//! deprecated quota-schema-v1 compatibility fields: they remain uptime
//! milliseconds and are never converted to, or interpreted as, credits.
//! `UsageRollup::active_ms` is separate activity telemetry, not quota spend.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Quota policy row (`quota_policies`): one policy per owner and organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct QuotaPolicy {
    /// Owner the budget belongs to (`quota_policies.owner_id`); a user id.
    pub owner_id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    /// Effective generic credit allowance per day. This is the explicit
    /// per-user credit override when set, otherwise the sum of group credits.
    pub allowance_credits: i64,
    /// Current generic credits/day consumed by latest builds of live workspaces.
    pub consumed_credits: i64,
    /// Deprecated quota-v1 budget in uptime milliseconds; never a credit value.
    pub allowance_ms: i64,
    /// Deprecated quota-v1 consumption in uptime milliseconds.
    pub consumed_ms: i64,
    /// Optimistic-concurrency token for policy changes and credit admission.
    pub fence_version: i64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// `PUT /organizations/{id}/quotas` body.
///
/// Exactly one unit family must be supplied. The millisecond form only updates
/// the deprecated legacy columns; it does not configure credit enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateQuotaPolicy {
    /// Owner whose budget this upserts (`quota_policies.owner_id`).
    pub owner_id: uuid::Uuid,
    /// Replacement explicit per-user override in generic whole credits/day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_credits: Option<i64>,
    /// Deprecated replacement legacy budget in uptime milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_ms: Option<i64>,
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

/// Daily activity rollup (insights input, not credit consumption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UsageRollup {
    pub workspace_id: uuid::Uuid,
    pub day: chrono::NaiveDate,
    /// Active uptime for the day, in milliseconds. Activity telemetry only.
    pub active_ms: i64,
    pub ping_count: i64,
}

/// Per-workspace credit consumption against the governing budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceQuota {
    pub workspace_id: uuid::Uuid,
    /// Effective generic credit allowance per day.
    pub allowance_credits: i64,
    /// This workspace's latest-build contribution in generic credits/day.
    pub consumed_credits: i64,
    /// False when the latest relevant start has an unknown/legacy cost. Unknown
    /// contributes zero pending completion but is not a verified zero cost.
    pub cost_known: bool,
    /// Deprecated quota-v1 governing budget in uptime milliseconds.
    pub allowance_ms: i64,
    /// Deprecated quota-v1 declared daily cost in uptime milliseconds. This is
    /// legacy telemetry, not measured credit consumption or wall-clock uptime;
    /// new credit-only builds are null rather than relabeled credit values.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub consumed_ms: Option<i64>,
}
