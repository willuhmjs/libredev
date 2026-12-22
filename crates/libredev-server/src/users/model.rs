//! Wire DTOs for the users, organizations, and groups surfaces.
//!
//! Response shapes reuse `crate::backfill::users::User` for user payloads so
//! every user-shaped response in the API matches the frontend `User` type.
//! Request bodies are strict (`deny_unknown_fields`), mirroring
//! `PATCH /users/me`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `POST /users` body. `password` is optional: a user created without one
/// stores `users.hashed_password IS NULL` and cannot sign in by password
/// until one is set. `login_type` is accepted for spec-02 body parity but
/// only `"password"` (or omitted) is supported today.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    /// Login handle; unique among live users.
    pub username: String,
    /// Contact email; unique among live users when non-empty.
    pub email: String,
    /// Full/display name (`users.name`); defaults to the username.
    #[serde(default)]
    pub name: Option<String>,
    /// Plaintext password, policy-checked then hashed. Absent or empty
    /// leaves the account without a password credential.
    #[serde(default)]
    pub password: Option<String>,
    /// Login method; only `"password"` is implemented.
    #[serde(default)]
    pub login_type: Option<String>,
    /// Organizations the user joins. Defaults to the default
    /// organization when omitted.
    #[serde(default)]
    pub organization_ids: Option<Vec<Uuid>>,
    /// Initial status: `"dormant"` (default) or `"active"`.
    #[serde(default)]
    pub status: Option<String>,
}

/// `PATCH /users/{user}` body (admin path; the self-service surface is
/// `PATCH /users/me`). Every field replaces its column when present.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// Replace the username.
    #[serde(default)]
    pub username: Option<String>,
    /// Replace the email.
    #[serde(default)]
    pub email: Option<String>,
    /// Replace the full/display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Replace the avatar URL; empty string clears it.
    #[serde(default)]
    pub avatar_url: Option<String>,
}

/// `PUT /users/{user}/profile` body: the spec-02 owner-facing profile
/// surface (full name and avatar).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    /// Replace the full/display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Replace the avatar URL; empty string clears it.
    #[serde(default)]
    pub avatar_url: Option<String>,
}

/// `PUT /users/{user}/password` body. Self-service changes must prove
/// knowledge of the current password through `old_password`; the admin
/// reset path omits it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatePasswordRequest {
    /// Current password; required when changing your own account.
    #[serde(default)]
    pub old_password: Option<String>,
    /// Replacement password, policy-checked.
    pub password: String,
}

/// `PUT /users/{user}/roles` body: the site-scope role set, replaced whole.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSiteRolesRequest {
    /// Site role names (`roles.organization_id IS NULL`).
    #[serde(default)]
    pub roles: Vec<String>,
}

/// One row of `GET /users/roles`: a live role plus its grant statements.
#[derive(Debug, Serialize)]
pub struct RoleResponse {
    /// `roles.id`.
    pub id: Uuid,
    /// `roles.name`.
    pub name: String,
    /// `roles.display_name`.
    pub display_name: String,
    /// Owning organization; `null` for site-scope roles.
    pub organization_id: Option<Uuid>,
    /// `roles.is_system`.
    pub is_system: bool,
    /// Grant statements from `role_grants` (the authoritative permission
    /// source; the vestigial `roles.*_permissions` columns are not read).
    pub grants: Vec<RoleGrantResponse>,
}

/// One `role_grants` row as returned by the role catalog.
#[derive(Debug, Serialize)]
pub struct RoleGrantResponse {
    /// `site`, `org`, `org_member`, or `user`.
    pub level: String,
    /// `allow` or `deny`.
    pub effect: String,
    /// Resource type pattern; `*` is the wildcard.
    pub resource_type: String,
    /// Action pattern; `*` is the wildcard.
    pub action: String,
}

/// `POST /organizations` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOrganizationRequest {
    /// Unique slug (`organizations.name`).
    pub name: String,
    /// Human label; defaults to the name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Free-form description.
    #[serde(default)]
    pub description: Option<String>,
    /// Icon URL.
    #[serde(default)]
    pub icon: Option<String>,
}

/// `PATCH /organizations/{organization}` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrganizationRequest {
    /// Replace the slug.
    #[serde(default)]
    pub name: Option<String>,
    /// Replace the human label.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Replace the description.
    #[serde(default)]
    pub description: Option<String>,
    /// Replace the icon URL.
    #[serde(default)]
    pub icon: Option<String>,
}

/// Organization response for the CRUD surface.
#[derive(Debug, Serialize)]
pub struct OrganizationResponse {
    /// `organizations.id`.
    pub id: Uuid,
    /// `organizations.name`.
    pub name: String,
    /// `organizations.display_name`.
    pub display_name: String,
    /// `organizations.description`.
    pub description: String,
    /// `organizations.icon`.
    pub icon: String,
    /// `organizations.is_default`.
    pub is_default: bool,
    /// `organizations.default_member_roles`.
    pub default_member_roles: Vec<String>,
    /// `organizations.created_at`.
    pub created_at: DateTime<Utc>,
    /// `organizations.updated_at`.
    pub updated_at: DateTime<Utc>,
}

/// `POST /organizations/{organization}/members` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddOrganizationMemberRequest {
    /// The live user to add to the organization.
    pub user_id: Uuid,
    /// Org-scope role names to assign alongside the membership.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// One row of `GET /organizations/{organization}/members`.
#[derive(Debug, Serialize)]
pub struct OrganizationMemberResponse {
    /// `organization_members.created_at` (when the user joined this org).
    pub joined_at: DateTime<Utc>,
    /// Org-scope roles assigned to this user inside this organization.
    pub roles: Vec<String>,
    /// Full user payload.
    pub user: serde_json::Value,
}

/// `PUT /organizations/{organization}/members/{user}/roles` body: the
/// organization's role set for that member, replaced whole.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateMemberRolesRequest {
    /// Org-scope role names (`roles.organization_id = {organization}`).
    #[serde(default)]
    pub roles: Vec<String>,
}

/// `POST /organizations/{organization}/groups` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupRequest {
    /// Group slug, unique per live organization.
    pub name: String,
    /// Human label; defaults to the name.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Avatar URL.
    #[serde(default)]
    pub avatar_url: Option<String>,
    /// Per-member auto-stop allowance in milliseconds.
    #[serde(default)]
    pub quota_allowance_ms: Option<i64>,
}

/// `PATCH /groups/{group}` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupRequest {
    /// Replace the slug.
    #[serde(default)]
    pub name: Option<String>,
    /// Replace the human label.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Replace the avatar URL.
    #[serde(default)]
    pub avatar_url: Option<String>,
    /// Replace the auto-stop allowance.
    #[serde(default)]
    pub quota_allowance_ms: Option<i64>,
}

/// Group response for the CRUD and membership surfaces.
#[derive(Debug, Serialize)]
pub struct GroupResponse {
    /// `groups.id`.
    pub id: Uuid,
    /// `groups.name`.
    pub name: String,
    /// `groups.display_name`.
    pub display_name: String,
    /// `groups.avatar_url`.
    pub avatar_url: String,
    /// `groups.organization_id`.
    pub organization_id: Uuid,
    /// `groups.source` (`user`, `oidc`, `github`, ...).
    pub source: String,
    /// `groups.quota_allowance_ms`.
    pub quota_allowance_ms: i64,
    /// Live member count.
    pub members_count: i64,
    /// `groups.created_at`.
    pub created_at: DateTime<Utc>,
    /// `groups.updated_at`.
    pub updated_at: DateTime<Utc>,
}

/// `PUT /groups/{group}/members` body: the full member set, replaced whole.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGroupMembersRequest {
    /// Live user ids that will form the group's membership.
    #[serde(default)]
    pub users: Vec<Uuid>,
}
