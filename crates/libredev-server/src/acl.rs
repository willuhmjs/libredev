//! Row-level ACL sharing helpers for the workspace and template permission
//! routes (`{GET,PUT,DELETE} /workspaces/{id}/permissions` and the template
//! twin). The stored shape is the DDL's `user_acl` / `group_acl` jsonb
//! columns: `{ "<principal-uuid>": ["<action>", ...] }`, the exact shape
//! [`crate::authorization::model::Acl`] evaluates.
//!
//! This module is the shared vocabulary for both sharing lanes: the
//! grantable action sets, the wire documents, the jsonb merge/removal
//! semantics, and the principal lookup that enforces the organization
//! boundary on new grants. It deliberately contains no route handlers and
//! no engine changes: authorization decisions stay with the existing
//! `role_grants` evaluator plus the per-lane owner floors, and a grant
//! written here only takes effect through the engine's normal ACL rule
//! (an OrgMember-level Allow that never fires across organizations).
//!
//! Escalation rule shared by both lanes: a caller may only hand out
//! actions they themselves hold on the same resource (the PUT handler
//! re-evaluates each requested action before writing). `share` itself is
//! outside every grantable set, so sharing authority is never transitive:
//! it comes only from the owner floor, an explicit role grant, or the
//! deployment-owner site wildcard.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::ApiError;
use crate::authorization::model::{Acl, Action};

/// Stored aliases that stand for "every action" (the DDL's owner semantics,
/// see `Acl`'s `permits_action`). They are readable and removable through
/// these routes but never writable: the wire vocabulary is the concrete
/// action names only.
const ALL_ACTIONS_ALIASES: [&str; 2] = ["*", "owner"];

/// Actions a workspace grant may carry. `create` is meaningless on a row
/// (there is nothing to create *in* a workspace) and `share` is excluded by
/// design: sharing authority must come from roles or ownership, never from
/// a peer-to-peer ACL edit.
pub const WORKSPACE_SHARE_ACTIONS: &[Action] = &[
    Action::Read,
    Action::Connect,
    Action::Start,
    Action::Stop,
    Action::Update,
    Action::Delete,
];

/// Actions a template grant may carry. Template `read` is the engine's
/// visibility gate (a member can only pick a readable template), `update`
/// covers metadata/version management, `delete` the template removal.
pub const TEMPLATE_SHARE_ACTIONS: &[Action] = &[Action::Read, Action::Update, Action::Delete];

/// Wire vocabulary for a grantable action set, e.g. for the UI's action
/// choices.
#[must_use]
pub fn action_names(actions: &'static [Action]) -> Vec<&'static str> {
    actions.iter().map(|action| action.as_str()).collect()
}

/// Principal kind discriminator (`"user"` / `"group"`, the stored column
/// the grant lands in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKind {
    /// `user_acl` entry.
    User,
    /// `group_acl` entry (fires for every current member).
    Group,
}

impl PrincipalKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "user" => Some(Self::User),
            "group" => Some(Self::Group),
            _ => None,
        }
    }
}

/// Request body for `PUT`/`DELETE .../permissions`. PUT requires a
/// non-empty `actions` list (the full replacement set for the principal);
/// DELETE treats an absent list as "remove every grant to the principal"
/// and a list as "remove exactly these actions".
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionMutation {
    /// `"user"` or `"group"`.
    pub principal_type: String,
    /// Principal row id.
    pub principal_id: String,
    /// Action spellings; validated against the lane's grantable set.
    #[serde(default)]
    pub actions: Option<Vec<String>>,
}

/// Validated mutation, ready to apply to the jsonb columns.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedMutation {
    /// Which column the entry lives in.
    pub kind: PrincipalKind,
    /// Principal row id.
    pub principal: Uuid,
    /// `Some` for PUT (full set) and for a targeted DELETE; `None` for a
    /// whole-principal DELETE.
    pub actions: Option<Vec<String>>,
}

fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid sharing request.")
            .with_validation(field, detail),
    )
}

impl PermissionMutation {
    /// Validates the document against `grantable`: known principal type,
    /// UUID principal id, and a unique non-empty action list drawn from the
    /// lane's vocabulary when required.
    ///
    /// # Errors
    ///
    /// Returns the spec-17 validation envelope naming the first offending
    /// field.
    pub fn parse(
        self,
        grantable: &[Action],
        require_actions: bool,
    ) -> Result<ParsedMutation, ApiError> {
        let kind = PrincipalKind::parse(self.principal_type.trim())
            .ok_or_else(|| validation("principal_type", "expected \"user\" or \"group\""))?;
        let principal = Uuid::parse_str(self.principal_id.trim())
            .map_err(|_| validation("principal_id", "expected a UUID"))?;
        let actions = match self.actions {
            None => {
                if require_actions {
                    return Err(validation(
                        "actions",
                        "expected a non-empty list of actions to grant",
                    ));
                }
                None
            }
            Some(raw) => {
                let mut seen: Vec<String> = Vec::new();
                for action in raw {
                    let parsed = action.parse::<Action>().map_err(|_| {
                        validation("actions", format!("unknown action \"{action}\""))
                    })?;
                    if !grantable.contains(&parsed) {
                        return Err(validation(
                            "actions",
                            format!("\"{}\" cannot be granted on this resource", parsed.as_str()),
                        ));
                    }
                    if !seen.contains(&parsed.as_str().to_owned()) {
                        seen.push(parsed.as_str().to_owned());
                    }
                }
                if seen.is_empty() {
                    return Err(validation("actions", "expected at least one action"));
                }
                Some(seen)
            }
        };
        Ok(ParsedMutation {
            kind,
            principal,
            actions,
        })
    }
}

/// One ACL row resolved to display data. Unknown principals (deleted users
/// or groups) stay listed with their id so a stale entry is always
/// removable from the UI.
#[derive(Debug, Clone, Serialize)]
pub struct PermissionGrant {
    /// `"user"` or `"group"`.
    pub principal_type: &'static str,
    pub principal_id: Uuid,
    /// Username or group name; the truncated id when the row is gone.
    pub principal_name: String,
    /// Full name or group display name; empty when the row is gone.
    pub principal_display_name: String,
    /// Stored action strings, verbatim (may include a legacy `owner`/`*`).
    pub actions: Vec<String>,
}

/// `GET .../permissions` body: every grant plus the caller-specific
/// management flag and the action vocabulary the UI may offer.
#[derive(Debug, Clone, Serialize)]
pub struct PermissionsView {
    pub grants: Vec<PermissionGrant>,
    /// Whether the caller may PUT/DELETE right now (Share grant, held
    /// actions, and token scope combined).
    pub can_manage: bool,
    /// Grantable action spellings for this resource type.
    pub available_actions: Vec<&'static str>,
}

/// Raw `(kind, principal, actions)` rows in stable order (users first,
/// then groups; both by principal id through the engine's parsed [`Acl`]).
#[must_use]
pub fn grants_from_columns(
    user_acl: &Value,
    group_acl: &Value,
) -> Vec<(PrincipalKind, Uuid, Vec<String>)> {
    let acl = Acl::from_columns(user_acl, group_acl);
    let mut rows = acl
        .users
        .iter()
        .map(|(id, actions)| (PrincipalKind::User, *id, actions.clone()))
        .collect::<Vec<_>>();
    rows.extend(
        acl.groups
            .iter()
            .map(|(id, actions)| (PrincipalKind::Group, *id, actions.clone())),
    );
    rows
}

/// Display rows for `grants`, resolving names in two batch queries.
///
/// # Errors
///
/// Propagates storage failures as 500 envelopes.
pub async fn render_grants(
    pool: &PgPool,
    grants: &[(PrincipalKind, Uuid, Vec<String>)],
) -> Result<Vec<PermissionGrant>, ApiError> {
    let users = ids_of(grants, PrincipalKind::User);
    let groups = ids_of(grants, PrincipalKind::Group);
    let names = principal_names(pool, &users, &groups).await?;
    Ok(grants
        .iter()
        .map(|(kind, id, actions)| {
            let (name, display) = names
                .get(id)
                .cloned()
                .unwrap_or_else(|| (format!("deleted-{}", &id.to_string()[..8]), String::new()));
            PermissionGrant {
                principal_type: kind.as_str(),
                principal_id: *id,
                principal_name: name,
                principal_display_name: display,
                actions: actions.clone(),
            }
        })
        .collect())
}

fn ids_of(grants: &[(PrincipalKind, Uuid, Vec<String>)], kind: PrincipalKind) -> Vec<Uuid> {
    grants
        .iter()
        .filter(|(grant_kind, ..)| *grant_kind == kind)
        .map(|(_, id, _)| *id)
        .collect()
}

/// Batch `(username|name, display)` lookup for both principal tables.
///
/// # Errors
///
/// Propagates storage failures as 500 envelopes.
pub async fn principal_names(
    pool: &PgPool,
    users: &[Uuid],
    groups: &[Uuid],
) -> Result<HashMap<Uuid, (String, String)>, ApiError> {
    let mut names = HashMap::new();
    if !users.is_empty() {
        let rows = sqlx::query("SELECT id, username, name FROM users WHERE id = ANY($1)")
            .bind(users)
            .fetch_all(pool)
            .await
            .map_err(internal)?;
        for row in rows {
            let id: Uuid = column(&row, "id")?;
            let username: String = column(&row, "username")?;
            let full: String = column(&row, "name")?;
            names.insert(id, (username, full));
        }
    }
    if !groups.is_empty() {
        let rows = sqlx::query("SELECT id, name, display_name FROM groups WHERE id = ANY($1)")
            .bind(groups)
            .fetch_all(pool)
            .await
            .map_err(internal)?;
        for row in rows {
            let id: Uuid = column(&row, "id")?;
            let name: String = column(&row, "name")?;
            let display: String = column(&row, "display_name")?;
            names.insert(id, (name, display));
        }
    }
    Ok(names)
}

/// Whether `principal` may be granted access to a resource in
/// `organization`: users must be live, active, and hold a membership row;
/// groups must be live rows of the same organization. Unknown, soft
/// deleted, suspended, and cross-organization principals all fail the same
/// check, so the caller answers one non-leaking validation error.
///
/// # Errors
///
/// Propagates storage failures as 500 envelopes.
pub async fn principal_is_eligible(
    pool: &PgPool,
    kind: PrincipalKind,
    principal: Uuid,
    organization: Uuid,
) -> Result<bool, ApiError> {
    let row = match kind {
        PrincipalKind::User => sqlx::query(
            "SELECT EXISTS (
                 SELECT 1 FROM users u
                 JOIN organization_members om ON om.user_id = u.id
                 WHERE u.id = $1 AND u.deleted_at IS NULL
                   AND u.status = 'active' AND om.organization_id = $2
             ) AS eligible",
        ),
        PrincipalKind::Group => sqlx::query(
            "SELECT EXISTS (
                 SELECT 1 FROM groups g
                 WHERE g.id = $1 AND g.deleted_at IS NULL AND g.organization_id = $2
             ) AS eligible",
        ),
    };
    let row = row
        .bind(principal)
        .bind(organization)
        .fetch_one(pool)
        .await
        .map_err(internal)?;
    column(&row, "eligible")
}

/// Upsert `principal` to `actions` in one column, returning the new jsonb
/// document. Entries holding a legacy all-actions alias are replaced
/// verbatim by the caller's explicit list (the write only ever narrows
/// such an entry, never widens an explicit one).
#[must_use]
pub fn acl_set_entry(column: &Value, principal: Uuid, actions: &[String]) -> Value {
    let mut map = object_map(column);
    map.insert(
        principal.to_string(),
        Value::Array(
            actions
                .iter()
                .map(|action| Value::String(action.clone()))
                .collect(),
        ),
    );
    Value::Object(map)
}

/// Remove actions from `principal` in one column, returning the new jsonb
/// document. `actions == None` removes the whole entry; `Some(list)`
/// expands a stored all-actions alias to `vocabulary` first, then removes
/// the listed actions and drops the entry when nothing remains.
#[must_use]
pub fn acl_remove_entry(
    column: &Value,
    principal: Uuid,
    actions: Option<&[String]>,
    vocabulary: &[Action],
) -> Value {
    let mut map = object_map(column);
    let key = principal.to_string();
    if !map.contains_key(&key) {
        return Value::Object(map);
    }
    match actions {
        None => {
            map.remove(&key);
        }
        Some(removal) => {
            let stored: Vec<String> = map
                .remove(&key)
                .and_then(|entry| entry.as_array().cloned())
                .map_or_else(Vec::new, |entries| {
                    let has_alias = entries
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|entry| ALL_ACTIONS_ALIASES.contains(&entry));
                    if has_alias {
                        vocabulary
                            .iter()
                            .map(|action| action.as_str().to_owned())
                            .collect()
                    } else {
                        entries
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    }
                });
            let kept: Vec<Value> = stored
                .into_iter()
                .filter(|action| !removal.iter().any(|remove| remove == action))
                .map(Value::String)
                .collect();
            if kept.is_empty() {
                map.remove(&key);
            } else {
                map.insert(key, Value::Array(kept));
            }
        }
    }
    Value::Object(map)
}

fn object_map(column: &Value) -> Map<String, Value> {
    column.as_object().cloned().unwrap_or_default()
}

/// The lane-consistent internal envelope for a storage failure.
pub(crate) fn internal(error: sqlx::Error) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(error.to_string()),
    )
}

/// `row.try_get` mapped through the shared internal envelope.
fn column<T>(row: &sqlx::postgres::PgRow, name: &str) -> Result<T, ApiError>
where
    T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(name)
        .map_err(|error| internal(sqlx::Error::Decode(Box::new(error))))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn mutation(kind: &str, id: Uuid, actions: Option<Vec<&str>>) -> PermissionMutation {
        PermissionMutation {
            principal_type: kind.to_owned(),
            principal_id: id.to_string(),
            actions: actions.map(|list| list.into_iter().map(str::to_owned).collect()),
        }
    }

    #[test]
    fn mutation_parses_the_wire_vocabulary() {
        let id = Uuid::now_v7();
        let parsed = mutation("user", id, Some(vec!["read", "stop", "read"]))
            .parse(WORKSPACE_SHARE_ACTIONS, true)
            .expect("valid mutation");
        assert_eq!(parsed.kind, PrincipalKind::User);
        assert_eq!(parsed.principal, id);
        assert_eq!(
            parsed.actions,
            Some(vec!["read".to_owned(), "stop".to_owned()])
        );
    }

    #[test]
    fn mutation_rejects_unknown_principal_actions_and_shapes() {
        let id = Uuid::now_v7();
        assert!(
            mutation("everyone", id, Some(vec!["read"]))
                .parse(WORKSPACE_SHARE_ACTIONS, true)
                .is_err()
        );
        assert!(
            mutation("user", Uuid::now_v7(), Some(vec!["read"]))
                .parse(WORKSPACE_SHARE_ACTIONS, true)
                .is_ok()
        );
        assert!(
            PermissionMutation {
                principal_type: "user".to_owned(),
                principal_id: "not-a-uuid".to_owned(),
                actions: Some(vec!["read".to_owned()]),
            }
            .parse(WORKSPACE_SHARE_ACTIONS, true)
            .is_err()
        );
        assert!(
            mutation("user", id, Some(vec!["teleport"]))
                .parse(WORKSPACE_SHARE_ACTIONS, true)
                .is_err()
        );
        assert!(
            mutation("user", id, Some(vec![]))
                .parse(WORKSPACE_SHARE_ACTIONS, true)
                .is_err()
        );
        assert!(
            mutation("user", id, None)
                .parse(WORKSPACE_SHARE_ACTIONS, true)
                .is_err()
        );
        // Delete without an action list means "remove the whole entry".
        let whole = mutation("user", id, None)
            .parse(WORKSPACE_SHARE_ACTIONS, false)
            .expect("whole-principal delete");
        assert_eq!(whole.actions, None);
        // A workspace `create` is not grantable; template `read` is.
        assert!(
            mutation("user", id, Some(vec!["create"]))
                .parse(WORKSPACE_SHARE_ACTIONS, true)
                .is_err()
        );
        assert!(
            mutation("group", id, Some(vec!["read"]))
                .parse(TEMPLATE_SHARE_ACTIONS, true)
                .is_ok()
        );
    }

    #[test]
    fn set_entry_upserts_by_principal() {
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        let column = json!({ first.to_string(): ["read"] });
        let updated = acl_set_entry(&column, first, &["read".to_owned(), "stop".to_owned()]);
        assert_eq!(updated[first.to_string()], json!(["read", "stop"]));
        let widened = acl_set_entry(&updated, second, &["connect".to_owned()]);
        assert_eq!(widened[second.to_string()], json!(["connect"]));
        // A legacy owner alias is replaced verbatim (never widened back).
        let aliased = acl_set_entry(
            &json!({ first.to_string(): ["owner"] }),
            first,
            &["read".to_owned()],
        );
        assert_eq!(aliased[first.to_string()], json!(["read"]));
        // A garbage column starts from an empty object.
        assert_eq!(
            acl_set_entry(&json!(null), first, &["read".to_owned()]),
            json!({ first.to_string(): ["read"] })
        );
    }

    #[test]
    fn remove_entry_expands_aliases_and_drops_empty_rows() {
        let id = Uuid::now_v7();
        let key = id.to_string();
        let whole = acl_remove_entry(
            &json!({ &key: ["read", "stop"] }),
            id,
            None,
            WORKSPACE_SHARE_ACTIONS,
        );
        assert_eq!(whole, json!({}));

        let targeted = acl_remove_entry(
            &json!({ &key: ["read", "stop"] }),
            id,
            Some(&["read".to_owned()]),
            WORKSPACE_SHARE_ACTIONS,
        );
        assert_eq!(targeted, json!({ &key: ["stop"] }));

        // Removing one action from an alias expands the alias to the lane
        // vocabulary first, so the removal is exact, not all-or-nothing.
        let expanded = acl_remove_entry(
            &json!({ &key: ["owner"] }),
            id,
            Some(&["delete".to_owned()]),
            WORKSPACE_SHARE_ACTIONS,
        );
        assert_eq!(
            expanded,
            json!({ &key: ["read", "connect", "start", "stop", "update"] })
        );

        // Removing actions the principal never held leaves the entry intact;
        // removing from a missing principal is a no-op.
        let untouched = acl_remove_entry(
            &json!({ &key: ["read"] }),
            id,
            Some(&["delete".to_owned()]),
            WORKSPACE_SHARE_ACTIONS,
        );
        assert_eq!(untouched, json!({ &key: ["read"] }));
        assert_eq!(
            acl_remove_entry(
                &json!({}),
                id,
                Some(&["read".to_owned()]),
                WORKSPACE_SHARE_ACTIONS
            ),
            json!({})
        );
    }

    #[test]
    fn grants_from_columns_are_stably_ordered_and_garbage_tolerant() {
        let user = Uuid::now_v7();
        let group = Uuid::now_v7();
        let rows = grants_from_columns(
            &json!({ user.to_string(): ["read"] }),
            &json!({ group.to_string(): ["owner"], "not-a-uuid": ["read"] }),
        );
        assert_eq!(
            rows,
            vec![
                (PrincipalKind::User, user, vec!["read".to_owned()]),
                (PrincipalKind::Group, group, vec!["owner".to_owned()]),
            ]
        );
    }
}
