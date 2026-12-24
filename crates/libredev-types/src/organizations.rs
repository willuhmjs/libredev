//! Organizations and membership payloads.

use serde::{Deserialize, Serialize};

/// Compact organization display object (audit logs embed this).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationRef {
    pub id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Organization {
    pub id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub icon: String,
    pub description: String,
    pub is_default: bool,
    /// Organization-scope roles assigned automatically to new members.
    pub default_member_roles: Vec<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// One row of `GET /organizations/{organization}/members` (Coder
/// `OrganizationMember`): the joined-at fact, the member's org-scope role
/// names, and the full user payload. The row id lives on the embedded
/// `user.id`; organization scoping is implicit in the route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationMember {
    /// `organization_members.created_at` (when the user joined this org).
    pub joined_at: chrono::DateTime<chrono::Utc>,
    /// Org-scope role names assigned inside this organization.
    pub roles: Vec<String>,
    /// The member's full user payload.
    pub user: crate::users::User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateOrganizationRequest {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateOrganizationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Replace the roles automatically assigned to every new member. `None`
    /// (omitted or JSON `null`) preserves the set; `Some([])` clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_member_roles: Option<Vec<String>>,
}

/// `POST /organizations/{id}/members` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AddOrganizationMember {
    pub user_id: uuid::Uuid,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// One grant returned by the organization-role catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RoleGrant {
    pub level: String,
    pub effect: String,
    pub resource_type: String,
    pub action: String,
}

/// One organization grant supplied to create/update. The server adds the
/// `org` level; callers must not be able to delegate a broader scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RoleGrantInput {
    pub effect: String,
    pub resource_type: String,
    pub action: String,
}

/// `POST /organizations/{organization}/members/roles` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateOrganizationRoleRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, alias = "organization_permissions", alias = "permissions")]
    pub grants: Vec<RoleGrantInput>,
}

/// `PUT /organizations/{organization}/members/roles` body. `name` selects the
/// role and cannot be changed by this replacement operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateOrganizationRoleRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, alias = "organization_permissions", alias = "permissions")]
    pub grants: Vec<RoleGrantInput>,
}

/// A built-in or custom organization role and the caller-specific assignment
/// hint. Mutations still re-check both `user:manage` and delegation authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationRoleResponse {
    pub id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    pub organization_id: Option<uuid::Uuid>,
    pub is_system: bool,
    pub grants: Vec<RoleGrant>,
    pub assignable: bool,
    pub built_in: bool,
}

/// One resource/action pair in the catalog's permission vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PermissionOption {
    pub resource_type: String,
    pub actions: Vec<String>,
}

/// `GET /organizations/{organization}/members/roles` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationRoleCatalog {
    pub roles: Vec<OrganizationRoleResponse>,
    pub permission_catalog: Vec<PermissionOption>,
}
