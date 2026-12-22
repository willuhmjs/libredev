//! Group payloads.

use crate::common::UserRef;
use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Where a group came from.
    GroupSource { User, Oidc }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Group {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub avatar_url: String,
    pub source: GroupSource,
    pub members: Vec<UserRef>,
    pub total_member_count: i32,
    /// Group quota allowance in uptime milliseconds (C04 unit contract;
    /// `groups.quota_allowance_ms`).
    pub quota_allowance_ms: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateGroupRequest {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub avatar_url: String,
    /// Initial allowance in uptime milliseconds.
    #[serde(default)]
    pub quota_allowance_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateGroupRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// Replacement allowance in uptime milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_allowance_ms: Option<i64>,
}

/// `PUT /groups/{id}/members`: replace full membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GroupMembersRequest {
    pub user_ids: Vec<uuid::Uuid>,
}
