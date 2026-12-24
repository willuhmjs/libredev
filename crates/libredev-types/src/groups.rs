//! Group payloads.

use crate::wire_enum;
use serde::{Deserialize, Serialize};

/// Preserve the difference between an omitted PATCH field and an explicit
/// JSON `null`, which clears the configured credit allowance.
#[allow(clippy::option_option)]
fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

wire_enum! {
    /// Where a group came from. The wire carries open strings (`oidc`,
    /// `github`, ...); unknown sources decode as `Unknown`.
    GroupSource { User, Oidc, Github }
}

/// Group row exactly as the server mounts it (Coder `Group`). Members are
/// a separate read (`GET /groups/{id}/members` answers the full user
/// payloads); the row itself only carries the live member count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Group {
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub avatar_url: String,
    pub source: GroupSource,
    /// Live member count.
    pub members_count: i64,
    /// Generic whole credits/day allowed to each member. Group allowances sum.
    /// `None` means no credit allowance was configured; it is not converted
    /// from the deprecated millisecond field.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub quota_allowance_credits: Option<i64>,
    /// Deprecated quota-v1 allowance in uptime milliseconds.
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
    /// Initial generic whole-credit/day allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_allowance_credits: Option<i64>,
    /// Deprecated initial legacy allowance in uptime milliseconds. This does
    /// not configure credit enforcement and is never converted to credits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_allowance_ms: Option<i64>,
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
    /// Outer `None` preserves the allowance; `Some(None)` clears it and
    /// `Some(Some(value))` replaces it, including with an explicit zero.
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    #[allow(clippy::option_option)]
    pub quota_allowance_credits: Option<Option<i64>>,
    /// Deprecated replacement legacy allowance in uptime milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_allowance_ms: Option<i64>,
}

/// `PUT /groups/{id}/members`: replace full membership. The mounted server
/// body names the list `users`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GroupMembersRequest {
    pub users: Vec<uuid::Uuid>,
}
