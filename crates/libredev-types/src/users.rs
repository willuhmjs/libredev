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
    pub organization_id: uuid::Uuid,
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
