//! Wire DTOs for the users, organizations, and groups surfaces.
//!
//! Response shapes reuse `crate::backfill::users::User` for user payloads so
//! every user-shaped response in the API matches the frontend `User` type.
//! Request bodies are strict (`deny_unknown_fields`), mirroring
//! `PATCH /users/me`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `POST /users` body. `password` is optional for human users: a user created
/// without one stores `users.hashed_password IS NULL` and cannot sign in by
/// password until one is set. A service account is an admin-managed machine
/// principal with no email or password and `login_type=none`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    /// Login handle; unique among live users.
    pub username: String,
    /// Contact email for a human user. Empty for a service account. The
    /// default keeps the JSON shape compatible with machine-only creates.
    #[serde(default)]
    pub email: String,
    /// Full/display name (`users.name`); defaults to the username.
    #[serde(default)]
    pub name: Option<String>,
    /// Plaintext password, policy-checked then hashed. Absent or empty
    /// leaves a human account without a password credential. Service
    /// accounts must leave this unset.
    #[serde(default)]
    pub password: Option<String>,
    /// Login method. Humans use `"password"`; service accounts use `"none"`.
    #[serde(default)]
    pub login_type: Option<String>,
    /// Organizations the user joins. Defaults to the default
    /// organization when omitted.
    #[serde(default)]
    pub organization_ids: Option<Vec<Uuid>>,
    /// Single-organization compatibility field used by older CLI clients.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
    /// Initial status: `"dormant"` for humans (default), or `"active"`.
    /// Service accounts default to active and cannot be dormant.
    #[serde(default)]
    pub status: Option<String>,
    /// Create a non-interactive machine principal. The persisted projection
    /// is `is_service_account=true` with `login_type=none`.
    #[serde(default, alias = "is_service_account")]
    pub service_account: bool,
}

/// `PATCH /users/{user}` body (admin path; the self-service surface is
/// `PATCH /users/me`). Every field replaces its column when present.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// Replace the username.
    #[serde(default)]
    pub username: Option<String>,
    /// Legacy wire field, rejected by the handler, including explicit null.
    /// Use the verified email-change workflow rather than ordinary mutation.
    #[serde(default, deserialize_with = "deserialize_present_email")]
    pub email: Option<Option<String>>,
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
    /// Replace the organization roles every new member automatically
    /// receives (`organizations.default_member_roles`). An omitted (or
    /// JSON-`null`) field preserves the stored set; a present list replaces
    /// it whole, so `[]` clears it. Entries are matched case-insensitively
    /// against live org-scope roles of this organization (built-in names
    /// like `organization-member` included); unknown names, in-list
    /// duplicates, and site-scope role names are rejected with 400.
    #[serde(default)]
    pub default_member_roles: Option<Vec<String>>,
}

/// Upper bound on one organization's default-member-role set. Resolution
/// joins every entry against `roles` per member, so the knob stays a short
/// curated list rather than an unbounded array.
pub const MAX_DEFAULT_MEMBER_ROLES: usize = 32;

/// Normalize and grammar-validate a PATCH `default_member_roles` list:
/// entries are trimmed and lowercased (the shape `store` matches and the
/// resolver joins on), empties and embedded whitespace/control characters
/// are rejected, case-insensitive duplicates are refused, and the set is
/// capped at [`MAX_DEFAULT_MEMBER_ROLES`]. Existence against the live role
/// catalog is a separate store check because it needs the organization.
///
/// # Errors
///
/// Returns a spec-17 validation envelope naming `default_member_roles`.
pub fn normalize_default_member_roles(names: &[String]) -> Result<Vec<String>, crate::ApiError> {
    if names.len() > MAX_DEFAULT_MEMBER_ROLES {
        return Err(super::validation(
            "default_member_roles",
            format!("must contain at most {MAX_DEFAULT_MEMBER_ROLES} role names"),
        ));
    }
    let mut normalized: Vec<String> = Vec::with_capacity(names.len());
    for raw in names {
        let name = raw.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err(super::validation(
                "default_member_roles",
                "role names must not be empty",
            ));
        }
        if name.len() > 64 || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(super::validation(
                "default_member_roles",
                "role names must be 1-64 characters without whitespace or control characters",
            ));
        }
        if normalized.contains(&name) {
            return Err(super::validation(
                "default_member_roles",
                format!("duplicate role name {name:?}"),
            ));
        }
        normalized.push(name);
    }
    Ok(normalized)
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

/// Preserve whether the legacy email member was present, including JSON null,
/// so the profile handler can reject every attempted address mutation.
fn deserialize_present_email<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

/// Deserialize a present PATCH field while retaining the distinction between
/// JSON `null` and a non-null value. `#[serde(default)]` handles an omitted
/// field as the outer `None`.
fn deserialize_present_credit_allowance<'de, D>(
    deserializer: D,
) -> Result<Option<Option<i64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<i64>::deserialize(deserializer)?))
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
    /// Generic whole credits/day allowed to each member. Omitted and explicit
    /// `null` both leave a new group's credit allowance unconfigured; zero is
    /// an explicit zero-credit allowance.
    #[serde(default)]
    pub quota_allowance_credits: Option<i64>,
    /// Deprecated legacy uptime-millisecond allowance; never converted.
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
    /// Replace the generic whole-credit/day allowance. Outer `None` means the
    /// field was omitted and preserves the stored value; `Some(None)` is an
    /// explicit JSON `null` and clears it; `Some(Some(value))` sets a value,
    /// including zero.
    #[serde(default, deserialize_with = "deserialize_present_credit_allowance")]
    #[allow(clippy::option_option)]
    pub quota_allowance_credits: Option<Option<i64>>,
    /// Replace the deprecated legacy uptime-millisecond allowance.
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
    /// `groups.quota_allowance_credits`; NULL means unconfigured legacy data.
    pub quota_allowance_credits: Option<i64>,
    /// Deprecated `groups.quota_allowance_ms` uptime milliseconds.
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

#[cfg(test)]
mod tests {
    use super::{
        CreateGroupRequest, MAX_DEFAULT_MEMBER_ROLES, UpdateGroupRequest,
        UpdateOrganizationRequest, normalize_default_member_roles,
    };
    use serde_json::json;

    #[test]
    fn organization_patch_distinguishes_omitted_and_present_default_roles() {
        let omitted: UpdateOrganizationRequest =
            serde_json::from_value(json!({})).expect("omitted default roles stay None");
        assert_eq!(omitted.default_member_roles, None);

        // JSON null rides the same preserve path as omission: clearing is
        // spelled with the explicit empty array, mirroring how `[]` is the
        // array-shaped "none" everywhere else on this surface.
        let null: UpdateOrganizationRequest =
            serde_json::from_value(json!({ "default_member_roles": null }))
                .expect("null default roles stay None");
        assert_eq!(null.default_member_roles, None);

        let empty: UpdateOrganizationRequest =
            serde_json::from_value(json!({ "default_member_roles": [] }))
                .expect("empty default roles are a real value");
        assert_eq!(empty.default_member_roles, Some(vec![]));

        let list: UpdateOrganizationRequest =
            serde_json::from_value(json!({ "default_member_roles": ["member", "dev"] }))
                .expect("present default roles deserialize");
        assert_eq!(
            list.default_member_roles,
            Some(vec!["member".to_owned(), "dev".to_owned()])
        );

        // The request stays strict like the rest of the PATCH surface.
        assert!(
            serde_json::from_value::<UpdateOrganizationRequest>(json!({ "roles": [] })).is_err(),
            "unknown fields keep being rejected"
        );
    }

    #[test]
    fn default_member_roles_normalize_and_reject_bad_sets() {
        let normalized = normalize_default_member_roles(&[
            " Member ".to_owned(),
            "organization-admin".to_owned(),
        ])
        .expect("valid names normalize to lowercase");
        assert_eq!(normalized, vec!["member", "organization-admin"]);

        // Built-in names of every length pass the grammar; existence is a
        // separate store check so the grammar must not reject them.
        assert!(
            normalize_default_member_roles(&["organization-workspace-creation-ban".to_owned()])
                .is_ok()
        );

        let duplicate =
            normalize_default_member_roles(&["member".to_owned(), " Member".to_owned()])
                .expect_err("case-insensitive duplicates are refused");
        let validations = duplicate.error.validations();
        assert_eq!(validations.len(), 1);
        assert_eq!(validations[0].field, "default_member_roles");

        for bad in ["", "   ", "two words", "line\nbreak"] {
            assert!(
                normalize_default_member_roles(&[bad.to_owned()]).is_err(),
                "name {bad:?} must be refused"
            );
        }
        assert!(normalize_default_member_roles(&["x".repeat(65)]).is_err());

        let too_many: Vec<String> = (0..=MAX_DEFAULT_MEMBER_ROLES)
            .map(|index| format!("role-{index}"))
            .collect();
        assert!(normalize_default_member_roles(&too_many).is_err());
        let at_limit: Vec<String> = (0..MAX_DEFAULT_MEMBER_ROLES)
            .map(|index| format!("role-{index}"))
            .collect();
        assert_eq!(
            normalize_default_member_roles(&at_limit)
                .expect("at the cap")
                .len(),
            MAX_DEFAULT_MEMBER_ROLES
        );
    }

    #[test]
    fn group_credit_patch_distinguishes_omitted_null_and_zero() {
        let omitted: UpdateGroupRequest =
            serde_json::from_value(json!({})).expect("omitted credit allowance");
        assert_eq!(omitted.quota_allowance_credits, None);

        let explicit_null: UpdateGroupRequest = serde_json::from_value(json!({
            "quota_allowance_credits": null
        }))
        .expect("explicit null credit allowance");
        assert_eq!(explicit_null.quota_allowance_credits, Some(None));

        let zero: UpdateGroupRequest = serde_json::from_value(json!({
            "quota_allowance_credits": 0
        }))
        .expect("zero credit allowance");
        assert_eq!(zero.quota_allowance_credits, Some(Some(0)));

        let value: UpdateGroupRequest = serde_json::from_value(json!({
            "quota_allowance_credits": 4
        }))
        .expect("positive credit allowance");
        assert_eq!(value.quota_allowance_credits, Some(Some(4)));
    }

    #[test]
    fn legacy_group_json_keeps_credit_and_millisecond_units_independent() {
        let create: CreateGroupRequest = serde_json::from_value(json!({
            "name": "legacy",
            "quota_allowance_ms": 3_600_000
        }))
        .expect("legacy create JSON");
        assert_eq!(create.quota_allowance_credits, None);
        assert_eq!(create.quota_allowance_ms, Some(3_600_000));

        let create_null: CreateGroupRequest = serde_json::from_value(json!({
            "name": "explicit-null",
            "quota_allowance_credits": null,
            "quota_allowance_ms": 7_200_000
        }))
        .expect("explicit null create JSON");
        assert_eq!(create_null.quota_allowance_credits, None);
        assert_eq!(create_null.quota_allowance_ms, Some(7_200_000));

        let update: UpdateGroupRequest = serde_json::from_value(json!({
            "quota_allowance_ms": 9_000_000
        }))
        .expect("legacy update JSON");
        assert_eq!(update.quota_allowance_credits, None);
        assert_eq!(update.quota_allowance_ms, Some(9_000_000));
    }
}
