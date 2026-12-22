//! Field-level audit diffs with explicit tracking and redaction rules.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::event::AuditResourceType;

/// One changed field. Secret and hashed fields retain only the fact that a
/// change occurred; their old and new values are never populated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditDiffField {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
    pub secret: bool,
}

/// Handling applied to one serializable field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFieldRule {
    Tracked,
    Ignored,
    Secret,
    Hashed,
}

/// Field rule used by [`Audit`] implementations and resource snapshot diffs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedField {
    pub name: &'static str,
    pub rule: AuditFieldRule,
}

impl TrackedField {
    #[must_use]
    pub const fn track(name: &'static str) -> Self {
        Self {
            name,
            rule: AuditFieldRule::Tracked,
        }
    }

    #[must_use]
    pub const fn ignore(name: &'static str) -> Self {
        Self {
            name,
            rule: AuditFieldRule::Ignored,
        }
    }

    #[must_use]
    pub const fn secret(name: &'static str) -> Self {
        Self {
            name,
            rule: AuditFieldRule::Secret,
        }
    }

    #[must_use]
    pub const fn hashed(name: &'static str) -> Self {
        Self {
            name,
            rule: AuditFieldRule::Hashed,
        }
    }
}

/// Errors produced while converting audited values to JSON.
#[derive(Debug, thiserror::Error)]
pub enum AuditDiffError {
    #[error("could not serialize audited value: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Trait-based alternative to a derive macro. Implementations declare every
/// field rule and inherit serde-based comparison and zero-row semantics.
pub trait Audit: Serialize + Sized {
    /// Field rules in declaration order.
    fn audit_fields() -> &'static [TrackedField];

    /// Compare two values. `None` represents the zero row for creates and
    /// deletes.
    ///
    /// # Errors
    ///
    /// Returns an error when either present value cannot be serialized.
    fn diff(
        before: Option<&Self>,
        after: Option<&Self>,
    ) -> Result<BTreeMap<String, AuditDiffField>, AuditDiffError> {
        let before = match before {
            Some(value) => serde_json::to_value(value)?,
            None => Value::Object(Map::new()),
        };
        let after = match after {
            Some(value) => serde_json::to_value(value)?,
            None => Value::Object(Map::new()),
        };
        Ok(diff_fields(Self::audit_fields(), &before, &after))
    }
}

/// Implement [`Audit`] with field rules without adding a proc-macro crate.
///
/// ```ignore
/// impl_audit!(MyRow, {
///     "name" => track,
///     "updated_at" => ignore,
///     "token" => secret,
///     "password_hash" => hashed,
/// });
/// ```
#[macro_export]
macro_rules! impl_audit {
    ($type:ty, { $($field:literal => $rule:ident),* $(,)? }) => {
        impl $crate::audit::Audit for $type {
            fn audit_fields() -> &'static [$crate::audit::TrackedField] {
                const FIELDS: &[$crate::audit::TrackedField] = &[
                    $($crate::audit::TrackedField::$rule($field)),*
                ];
                FIELDS
            }
        }
    };
}

static USER_FIELDS: &[TrackedField] = &[
    TrackedField::track("username"),
    TrackedField::track("email"),
    TrackedField::track("status"),
    TrackedField::track("login_type"),
    TrackedField::ignore("created_at"),
    TrackedField::ignore("updated_at"),
    TrackedField::secret("otp_secret"),
    TrackedField::hashed("hashed_password"),
];
static ORGANIZATION_FIELDS: &[TrackedField] = &[
    TrackedField::track("name"),
    TrackedField::track("display_name"),
    TrackedField::track("description"),
    TrackedField::ignore("created_at"),
    TrackedField::ignore("updated_at"),
];
static GROUP_FIELDS: &[TrackedField] = &[
    TrackedField::track("name"),
    TrackedField::track("display_name"),
];
static TEMPLATE_FIELDS: &[TrackedField] = &[
    TrackedField::track("name"),
    TrackedField::track("display_name"),
    TrackedField::track("description"),
];
static WORKSPACE_FIELDS: &[TrackedField] = &[
    TrackedField::track("name"),
    TrackedField::track("template_id"),
    TrackedField::track("autostart_schedule"),
    TrackedField::track("ttl_ms"),
];
static API_KEY_FIELDS: &[TrackedField] = &[
    TrackedField::track("name"),
    TrackedField::track("lifetime_secs"),
    TrackedField::hashed("hashed_secret"),
];
static WORKSPACE_AGENT_FIELDS: &[TrackedField] = &[
    TrackedField::track("name"),
    TrackedField::hashed("auth_token_hash"),
];
static WORKSPACE_APP_FIELDS: &[TrackedField] =
    &[TrackedField::track("name"), TrackedField::track("icon")];
static VAULT_SECRET_FIELDS: &[TrackedField] =
    &[TrackedField::track("name"), TrackedField::secret("value")];

/// Return the declared snapshot rules for a built-in resource type.
#[must_use]
pub fn tracked_fields(resource: &AuditResourceType) -> &'static [TrackedField] {
    match resource {
        AuditResourceType::User => USER_FIELDS,
        AuditResourceType::Organization | AuditResourceType::OrganizationMember => {
            ORGANIZATION_FIELDS
        }
        AuditResourceType::Group => GROUP_FIELDS,
        AuditResourceType::Template | AuditResourceType::TemplateVersion => TEMPLATE_FIELDS,
        AuditResourceType::Workspace | AuditResourceType::WorkspaceBuild => WORKSPACE_FIELDS,
        AuditResourceType::ApiKey | AuditResourceType::ProvisionerKey => API_KEY_FIELDS,
        AuditResourceType::WorkspaceAgent => WORKSPACE_AGENT_FIELDS,
        AuditResourceType::WorkspaceApp => WORKSPACE_APP_FIELDS,
        AuditResourceType::VaultSecret => VAULT_SECRET_FIELDS,
        _ => &[],
    }
}

/// Diff two object snapshots using the built-in resource rules.
#[must_use]
pub fn diff(
    resource: &AuditResourceType,
    before: &Value,
    after: &Value,
) -> BTreeMap<String, AuditDiffField> {
    diff_fields(tracked_fields(resource), before, after)
}

/// Diff optional snapshots using built-in resource rules and zero-row
/// create/delete semantics.
#[must_use]
pub fn diff_optional(
    resource: &AuditResourceType,
    before: Option<&Value>,
    after: Option<&Value>,
) -> BTreeMap<String, AuditDiffField> {
    let empty = Value::Object(Map::new());
    diff_fields(
        tracked_fields(resource),
        before.unwrap_or(&empty),
        after.unwrap_or(&empty),
    )
}

fn diff_fields(
    fields: &[TrackedField],
    before: &Value,
    after: &Value,
) -> BTreeMap<String, AuditDiffField> {
    let mut output = BTreeMap::new();
    let (Value::Object(old), Value::Object(new)) = (before, after) else {
        return output;
    };
    for field in fields {
        if field.rule == AuditFieldRule::Ignored {
            continue;
        }
        let old_value = old.get(field.name);
        let new_value = new.get(field.name);
        if old_value == new_value {
            continue;
        }
        let entry = match field.rule {
            AuditFieldRule::Secret | AuditFieldRule::Hashed => AuditDiffField {
                old: None,
                new: None,
                secret: true,
            },
            AuditFieldRule::Tracked => AuditDiffField {
                old: old_value.cloned(),
                new: new_value.cloned(),
                secret: false,
            },
            AuditFieldRule::Ignored => continue,
        };
        output.insert(field.name.to_owned(), entry);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Serialize)]
    struct Row {
        name: String,
        updated_at: String,
        token: String,
        password_hash: String,
    }

    crate::impl_audit!(Row, {
        "name" => track,
        "updated_at" => ignore,
        "token" => secret,
        "password_hash" => hashed,
    });

    fn row(name: &str, token: &str, hash: &str) -> Row {
        Row {
            name: name.to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            token: token.to_owned(),
            password_hash: hash.to_owned(),
        }
    }

    #[test]
    fn typed_diff_honors_ignore_secret_and_hashed_rules() {
        let changes = Row::diff(
            Some(&row("before", "old-token", "old-hash")),
            Some(&row("after", "new-token", "new-hash")),
        )
        .expect("diff");
        assert_eq!(changes["name"].old, Some(json!("before")));
        assert_eq!(changes["name"].new, Some(json!("after")));
        assert!(!changes.contains_key("updated_at"));
        for field in ["token", "password_hash"] {
            assert!(changes[field].secret);
            assert!(changes[field].old.is_none());
            assert!(changes[field].new.is_none());
        }
        let rendered = serde_json::to_string(&changes).expect("serialize");
        assert!(!rendered.contains("old-token"));
        assert!(!rendered.contains("new-token"));
        assert!(!rendered.contains("old-hash"));
        assert!(!rendered.contains("new-hash"));
        assert!(!rendered.contains("\"old\":null"));
    }

    #[test]
    fn create_and_delete_use_the_zero_row() {
        let value = row("demo", "token", "hash");
        let create = Row::diff(None, Some(&value)).expect("create");
        assert_eq!(create["name"].old, None);
        assert_eq!(create["name"].new, Some(json!("demo")));
        let delete = Row::diff(Some(&value), None).expect("delete");
        assert_eq!(delete["name"].old, Some(json!("demo")));
        assert_eq!(delete["name"].new, None);
        assert!(
            Row::diff(Some(&value), Some(&row("demo", "token", "hash")))
                .expect("unchanged")
                .is_empty()
        );
    }

    #[test]
    fn snapshot_diff_never_leaks_untracked_values() {
        let changes = diff(
            &AuditResourceType::User,
            &json!({"email": "old@example.com", "untracked": "old"}),
            &json!({"email": "new@example.com", "untracked": "new"}),
        );
        assert_eq!(changes.len(), 1);
        assert_eq!(changes["email"].new, Some(json!("new@example.com")));
    }
}
