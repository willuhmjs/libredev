//! Users, status, and role assignment payloads.

use crate::auth::LoginType;
use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Account status.
    UserStatus { Active, Dormant, Suspended }
}

wire_enum! {
    /// Deployment-wide role returned by the session bootstrap endpoint.
    UserRole { Member, Owner }
}

/// User shape returned with a newly established bootstrap session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserView {
    pub id: uuid::Uuid,
    pub email: String,
    pub username: String,
    pub role: UserRole,
    pub status: UserStatus,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Full user object (spec 16 catalog; Coder's `User`/`ReducedUser`/
/// `MinimalUser` collapse to [`UserRef`] + this).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct User {
    pub id: uuid::Uuid,
    pub username: String,
    /// Full display name.
    pub name: String,
    pub avatar_url: String,
    pub email: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// Always serialized; `null` means the user has never been observed.
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    pub status: UserStatus,
    pub login_type: LoginType,
    pub is_service_account: bool,
    pub organization_ids: Vec<uuid::Uuid>,
    pub roles: Vec<crate::auth::SlimRole>,
}

/// Admin create-user request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateUserRequest {
    pub email: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_type: Option<String>,
    pub organization_id: uuid::Uuid,
    /// Create a non-interactive machine principal instead of a human user.
    #[serde(default, skip_serializing_if = "is_false")]
    pub service_account: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// `PATCH /users/{id}` merge document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateUserRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

/// `PUT /users/{id}/roles` document: role names per organization scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserRoleAssignment {
    pub roles: Vec<String>,
    /// `None` = site-wide roles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<uuid::Uuid>,
}

/// `PUT /organizations/{organization}/members/{user}/roles` body. The list is
/// the complete organization-scoped role set, not a patch: an omitted list and
/// an explicit empty list both clear the member's roles in that organization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateMemberRolesRequest {
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Result of replacing one organization member's role set. The server returns
/// the resolved ids and the requested role names; authorization and delegation
/// are rechecked on every write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateMemberRolesResponse {
    pub user_id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub roles: Vec<String>,
}
