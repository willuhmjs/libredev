//! Wire and validation types for organization-scoped custom roles.
//!
//! Custom roles deliberately have a smaller wire surface than the role
//! engine. A caller supplies organization grants only; the server adds the
//! `org` level when it writes `role_grants`. This makes it impossible to
//! accidentally create a site, user, or organization-member grant through
//! the custom-role API.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::authorization::model::{Action, Effect, Level};

use super::super::validation;

/// Maximum role-name length, matching the role-name grammar used by the
/// organization role surface.
pub const MAX_ROLE_NAME_LEN: usize = 32;
/// Maximum display-name length.
pub const MAX_DISPLAY_NAME_LEN: usize = 100;

/// One resource and the actions which may be granted on it by a custom
/// organization role. The catalog is intentionally limited to resources whose
/// handlers carry an organization in their authorization resource. In
/// particular, site-role assignment, API tokens, and raw workspace build state
/// are not grantable here.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct PermissionOption {
    pub resource_type: &'static str,
    pub actions: &'static [&'static str],
}

/// The permission vocabulary offered by the Roles UI and enforced by the
/// create/update validators.
pub const PERMISSION_CATALOG: &[PermissionOption] = &[
    PermissionOption {
        resource_type: crate::authorization::resources::WORKSPACE,
        actions: &[
            "read", "create", "update", "delete", "stop", "start", "connect", "share",
        ],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::TEMPLATE,
        actions: &["read", "create", "update", "delete", "share"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::TEMPLATE_VERSION,
        actions: &["read", "create", "update", "delete"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::ORGANIZATION,
        actions: &["read", "update", "delete"],
    },
    PermissionOption {
        resource_type: super::super::ORGANIZATION_MEMBER,
        actions: &["read", "create", "update", "delete"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::GROUP,
        actions: &["read", "create", "update", "delete"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::ASSIGN_ORG_ROLE,
        actions: &["read", "create", "update", "delete", "assign", "unassign"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::IDPSYNC_SETTINGS,
        actions: &["read", "update"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::AUDIT_LOG,
        actions: &["read"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::PROVISIONER_JOB,
        actions: &["read", "create", "update", "delete"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::PROVISIONER_KEY,
        actions: &["read", "create", "update", "delete"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::MESH_INSTANCE,
        actions: &["read", "create", "update", "delete", "connect"],
    },
    PermissionOption {
        resource_type: crate::authorization::resources::AGENT_FIREWALL,
        actions: &["read", "update"],
    },
];

/// Built-in names are reserved even on installations where bootstrap has not
/// yet materialized every built-in row. Existing rows are checked separately
/// in the store as well.
pub const RESERVED_ROLE_NAMES: &[&str] = &[
    "owner",
    "member",
    "auditor",
    "template-admin",
    "user-admin",
    "organization-admin",
    "organization-member",
    "organization-service-account",
    "organization-auditor",
    "organization-user-admin",
    "organization-template-admin",
    "organization-workspace-creation-ban",
    "organization-workspace-access",
    "agents-access",
    "custom-site-role",
    "custom-organization-role",
];

/// A grant as stored and returned by the role catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleGrant {
    pub level: String,
    pub effect: String,
    pub resource_type: String,
    pub action: String,
}

/// A grant supplied by a create/update request. There is intentionally no
/// `level` field: unknown fields are rejected by Serde, and valid grants are
/// always written at the organization level.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleGrantInput {
    pub effect: String,
    pub resource_type: String,
    pub action: String,
}

/// Create a custom organization role. `organization_permissions` is accepted
/// as an alias for clients mirroring the Enterprise wire terminology.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOrganizationRoleRequest {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, alias = "organization_permissions", alias = "permissions")]
    pub grants: Vec<RoleGrantInput>,
}

/// Replace the display name and grants of an existing custom role. The name
/// selects the role and cannot be changed by this endpoint.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrganizationRoleRequest {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default, alias = "organization_permissions", alias = "permissions")]
    pub grants: Vec<RoleGrantInput>,
}

/// A validated role ready for the store and the authority check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRole {
    pub name: String,
    pub display_name: String,
    pub grants: Vec<RoleGrant>,
}

/// A role row plus the caller-specific assignment metadata.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OrganizationRoleResponse {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub organization_id: Option<Uuid>,
    pub is_system: bool,
    pub grants: Vec<RoleGrant>,
    pub assignable: bool,
    pub built_in: bool,
}

/// The durable role shape used by the custom-role store and authority policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRole {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub organization_id: Option<Uuid>,
    pub is_system: bool,
    pub grants: Vec<RoleGrant>,
}

impl StoredRole {
    #[must_use]
    pub fn into_response(self, assignable: bool) -> OrganizationRoleResponse {
        OrganizationRoleResponse {
            id: self.id,
            name: self.name,
            display_name: self.display_name,
            organization_id: self.organization_id,
            is_system: self.is_system,
            grants: self.grants,
            assignable,
            built_in: self.is_system,
        }
    }
}

/// The scope against which an existing role's grants are evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleScope {
    Organization(Uuid),
    Site,
}

/// Validate the role-name grammar. Names are stored lowercase; uppercase
/// input is accepted and normalized, while underscores, whitespace, repeated
/// hyphens, and route-like names are rejected.
pub fn validate_role_name(raw: &str) -> Result<String, crate::ApiError> {
    if raw.is_empty() || raw.len() > MAX_ROLE_NAME_LEN || raw.trim() != raw {
        return Err(validation(
            "name",
            format!("must be 1-{MAX_ROLE_NAME_LEN} alphanumeric characters with single hyphens"),
        ));
    }
    if matches!(raw.to_ascii_lowercase().as_str(), "new" | "create") {
        return Err(validation("name", "this name is reserved for a route"));
    }
    let mut previous_hyphen = true;
    for character in raw.chars() {
        if character == '-' {
            if previous_hyphen {
                return Err(validation(
                    "name",
                    "must contain alphanumeric segments separated by single hyphens",
                ));
            }
            previous_hyphen = true;
        } else if character.is_ascii_alphanumeric() {
            previous_hyphen = false;
        } else {
            return Err(validation(
                "name",
                "must contain only letters, digits, and single hyphens",
            ));
        }
    }
    if previous_hyphen {
        return Err(validation("name", "must not end with a hyphen"));
    }
    Ok(raw.to_ascii_lowercase())
}

/// Validate a display name without changing its human-readable spelling.
pub fn validate_display_name(raw: Option<&str>) -> Result<String, crate::ApiError> {
    let value = raw.unwrap_or_default();
    if value.chars().count() > MAX_DISPLAY_NAME_LEN {
        return Err(validation(
            "display_name",
            format!("must be at most {MAX_DISPLAY_NAME_LEN} characters"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(validation(
            "display_name",
            "must not contain control characters",
        ));
    }
    Ok(value.to_owned())
}

/// Whether a name is reserved independently of the current database rows.
#[must_use]
pub fn is_reserved_role_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    RESERVED_ROLE_NAMES.contains(&name.as_str())
}

/// Validate and normalize a create/update document. The returned grants all
/// carry `level = "org"` and are deduplicated in their input order.
pub fn validate_role(
    name: &str,
    display_name: Option<&str>,
    grants: Vec<RoleGrantInput>,
) -> Result<ValidatedRole, crate::ApiError> {
    let name = validate_role_name(name)?;
    let display_name = validate_display_name(display_name)?;
    let mut validated: Vec<RoleGrant> = Vec::new();
    for grant in grants {
        let effect_name = grant.effect.trim().to_ascii_lowercase();
        effect_name
            .parse::<Effect>()
            .map_err(|_| validation("grants.effect", "expected \"allow\" or \"deny\""))?;
        let resource_type = grant.resource_type.trim().to_ascii_lowercase();
        if resource_type.is_empty() {
            return Err(validation("grants.resource_type", "must not be empty"));
        }
        let action = grant.action.trim().to_ascii_lowercase();
        if action.is_empty() {
            return Err(validation("grants.action", "must not be empty"));
        }
        validate_permission(&resource_type, &action)?;
        let grant = RoleGrant {
            level: Level::Org.as_str().to_owned(),
            effect: effect_name,
            resource_type,
            action,
        };
        if !validated.contains(&grant) {
            validated.push(grant);
        }
    }
    Ok(ValidatedRole {
        name,
        display_name,
        grants: validated,
    })
}

/// Validate one resource/action pair, including the two wildcard dimensions.
fn validate_permission(resource_type: &str, action: &str) -> Result<(), crate::ApiError> {
    if resource_type != "*"
        && !PERMISSION_CATALOG
            .iter()
            .any(|option| option.resource_type == resource_type)
    {
        return Err(validation(
            "grants.resource_type",
            format!("unknown or non-organization resource \"{resource_type}\""),
        ));
    }
    if action != "*" {
        let parsed_action = action
            .parse::<Action>()
            .map_err(|_| validation("grants.action", format!("unknown action \"{action}\"")))?;
        let valid = if resource_type == "*" {
            PERMISSION_CATALOG
                .iter()
                .any(|option| option.actions.contains(&parsed_action.as_str()))
        } else {
            PERMISSION_CATALOG
                .iter()
                .find(|option| option.resource_type == resource_type)
                .is_some_and(|option| option.actions.contains(&parsed_action.as_str()))
        };
        if !valid {
            return Err(validation(
                "grants.action",
                format!("action \"{action}\" is not valid for \"{resource_type}\""),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn input(effect: &str, resource: &str, action: &str) -> RoleGrantInput {
        RoleGrantInput {
            effect: effect.to_owned(),
            resource_type: resource.to_owned(),
            action: action.to_owned(),
        }
    }

    #[test]
    fn role_documents_are_strict_and_normalize_names() {
        let request: CreateOrganizationRoleRequest = serde_json::from_value(json!({
            "name": "Template-Reader",
            "display_name": "Template reader",
            "organization_permissions": [{"effect": "allow", "resource_type": "template", "action": "read"}]
        }))
        .expect("alias and valid document");
        let role = validate_role(
            &request.name,
            request.display_name.as_deref(),
            request.grants,
        )
        .expect("valid role");
        assert_eq!(role.name, "template-reader");
        assert_eq!(role.grants[0].level, "org");
        assert!(
            serde_json::from_value::<CreateOrganizationRoleRequest>(json!({
                "name": "bad",
                "site_permissions": []
            }))
            .is_err()
        );
    }

    #[test]
    fn names_and_permission_pairs_are_validated() {
        assert!(validate_role_name("Bad_Name").is_err());
        assert!(validate_role_name("bad--name").is_err());
        assert!(validate_role_name("new").is_err());
        assert_eq!(validate_role_name("Good-Name").expect("name"), "good-name");
        assert!(validate_role("reader", None, vec![input("allow", "template", "assign")]).is_err());
        assert!(validate_role("reader", None, vec![input("allow", "user", "read")]).is_err());
        assert!(
            validate_role("reader", None, vec![input("allow", "template", "teleport")]).is_err()
        );
        assert!(
            validate_role(
                "reader",
                None,
                vec![input("allow", "*", "read"), input("deny", "workspace", "*")]
            )
            .is_ok()
        );
    }

    #[test]
    fn idpsync_settings_delegation_is_narrow_and_separate_from_role_assignment() {
        for action in ["read", "update"] {
            let role = validate_role(
                "idpsync-settings",
                None,
                vec![input("allow", "idpsync_settings", action)],
            )
            .expect("catalog accepts the planned IdP-sync grant");
            assert_eq!(role.grants.len(), 1);
            assert_eq!(role.grants[0].level, "org");
            assert_eq!(role.grants[0].resource_type, "idpsync_settings");
            assert_eq!(role.grants[0].action, action);
            assert!(
                role.grants
                    .iter()
                    .all(|grant| grant.resource_type != "assign_org_role"),
                "idpsync_settings delegation must not implicitly grant role assignment"
            );
        }

        for action in ["create", "delete", "assign", "unassign"] {
            assert!(
                validate_role(
                    "idpsync-settings",
                    None,
                    vec![input("allow", "idpsync_settings", action)],
                )
                .is_err(),
                "unexpected IdP-sync custom-role action: {action}"
            );
        }

        // Assignment authority remains its own explicitly delegated grant.
        assert!(
            validate_role(
                "idpsync-role-delegate",
                None,
                vec![input("allow", "assign_org_role", "update")],
            )
            .is_ok()
        );
    }

    #[test]
    fn empty_roles_are_valid_but_duplicates_are_collapsed() {
        let empty = validate_role("empty", None, vec![]).expect("empty role");
        assert!(empty.grants.is_empty());
        let role = validate_role(
            "reader",
            None,
            vec![
                input("allow", "template", "read"),
                input("allow", "template", "read"),
            ],
        )
        .expect("valid role");
        assert_eq!(role.grants.len(), 1);
    }
}
