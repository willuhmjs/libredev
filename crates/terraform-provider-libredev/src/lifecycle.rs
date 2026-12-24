//! Offline `libredev_script` and `libredev_env` declaration resources.
//!
//! These resources deliberately do not contact the control plane. Planning and
//! apply persist the declaration and a stable `UUIDv7` id; the provisioner reads
//! the resulting plan/state through `libredev_provisioner_terraform::extract`.
//! That keeps script execution, environment merging, and script-order edges in
//! the existing projection path instead of creating a second lifecycle here.

use crate::msgpack::Value;
use crate::proto as pb;
use crate::schemas;
use crate::{attribute_diagnostic, error_diagnostic};

/// Which offline declaration resource a request addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Script,
    Env,
}

/// Implemented declaration resource types.
pub const TYPES: &[&str] = &[schemas::SCRIPT_TYPE, schemas::ENV_TYPE];

impl Kind {
    /// Resolve a request `type_name`; `None` for every other type.
    #[must_use]
    pub fn from_type(type_name: &str) -> Option<Self> {
        match type_name {
            schemas::SCRIPT_TYPE => Some(Self::Script),
            schemas::ENV_TYPE => Some(Self::Env),
            _ => None,
        }
    }

    /// Canonical Terraform type name for this kind.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::Script => schemas::SCRIPT_TYPE,
            Self::Env => schemas::ENV_TYPE,
        }
    }

    /// Canonical state attribute order for this kind.
    #[must_use]
    pub const fn attributes(self) -> &'static [&'static str] {
        match self {
            Self::Script => schemas::SCRIPT_ATTRIBUTES,
            Self::Env => schemas::ENV_ATTRIBUTES,
        }
    }
}

fn attr<'a>(object: &'a Value, name: &str) -> &'a Value {
    object.get(name).unwrap_or(&Value::Null)
}

fn require_string(
    config: &Value,
    name: &'static str,
    diagnostics: &mut Vec<pb::Diagnostic>,
) -> Option<String> {
    match attr(config, name) {
        Value::Unknown => None,
        Value::Str(value) if value.is_empty() => {
            diagnostics.push(attribute_diagnostic(
                format!("Invalid `{name}` value"),
                format!("`{name}` must not be empty."),
                name,
            ));
            None
        }
        Value::Str(value) => Some(value.clone()),
        other => {
            diagnostics.push(attribute_diagnostic(
                format!("Invalid `{name}` value"),
                format!("`{name}` is required and must be a non-empty string, got {other:?}."),
                name,
            ));
            None
        }
    }
}

/// Validate a fully decoded declaration config. Unknown values are deferred to
/// planning, when Terraform has resolved resource references.
#[must_use]
pub fn validate(kind: Kind, config: &Value) -> Vec<pb::Diagnostic> {
    let mut diagnostics = Vec::new();
    require_string(config, "agent_id", &mut diagnostics);
    match kind {
        Kind::Script => {
            require_string(config, "display_name", &mut diagnostics);
            require_string(config, "script", &mut diagnostics);
            if !matches!(attr(config, "timeout"), Value::Null | Value::Unknown)
                && attr(config, "timeout").as_i64().is_none()
            {
                diagnostics.push(attribute_diagnostic(
                    "Invalid `timeout` value".to_owned(),
                    "`timeout` must be a whole number of seconds.".to_owned(),
                    "timeout",
                ));
            } else if attr(config, "timeout")
                .as_i64()
                .is_some_and(|seconds| seconds < 0)
            {
                diagnostics.push(attribute_diagnostic(
                    "Invalid `timeout` value".to_owned(),
                    "`timeout` must not be negative.".to_owned(),
                    "timeout",
                ));
            }
        }
        Kind::Env => {
            require_string(config, "name", &mut diagnostics);
            if let Value::Str(strategy) = attr(config, "merge_strategy")
                && !strategy.is_empty()
                && !["replace", "append", "prepend", "error"].contains(&strategy.as_str())
            {
                diagnostics.push(attribute_diagnostic(
                    "Invalid `merge_strategy` value".to_owned(),
                    format!("{strategy:?} is not one of: replace, append, prepend, error."),
                    "merge_strategy",
                ));
            }
        }
    }
    diagnostics
}

/// Outcome of planning one declaration instance.
#[derive(Debug)]
pub struct PlanResult {
    pub planned: Value,
    pub requires_replace: Vec<&'static str>,
}

fn default_value(kind: Kind, name: &str, value: &Value) -> Value {
    if !value.is_null() {
        return value.clone();
    }
    match (kind, name) {
        (Kind::Script, "run_on_start" | "run_on_stop" | "start_blocks_login") => Value::Bool(false),
        (Kind::Script, "timeout") => Value::Int(0),
        (Kind::Env, "value") => Value::Str(String::new()),
        (Kind::Env, "merge_strategy") => Value::Str("replace".to_owned()),
        _ => Value::Null,
    }
}

/// Plan a create, update, or destroy. Declaration ids survive ordinary updates
/// and become unknown only when a new resource is created.
#[must_use]
pub fn plan(kind: Kind, prior: &Value, proposed: &Value) -> PlanResult {
    if proposed.is_null() {
        return PlanResult {
            planned: Value::Null,
            requires_replace: Vec::new(),
        };
    }
    let planned = Value::object(kind.attributes().iter().map(|name| {
        let value = if *name == "id" {
            match attr(prior, "id") {
                Value::Str(existing) => Value::Str(existing.clone()),
                _ => Value::Unknown,
            }
        } else {
            default_value(kind, name, attr(proposed, name))
        };
        (*name, value)
    }));
    PlanResult {
        planned,
        requires_replace: Vec::new(),
    }
}

/// Apply a declaration. Creates mint `UUIDv7` ids, updates preserve them, and
/// destroys return null. Unknown non-id values become null, as required for an
/// apply response.
#[must_use]
pub fn apply(kind: Kind, prior: &Value, planned: &Value) -> Value {
    if planned.is_null() {
        return Value::Null;
    }
    Value::object(kind.attributes().iter().map(|name| {
        let planned_value = attr(planned, name);
        let value = if *name == "id" {
            match planned_value {
                Value::Str(existing) => Value::Str(existing.clone()),
                _ => match attr(prior, "id") {
                    Value::Str(existing) => Value::Str(existing.clone()),
                    _ => Value::Str(uuid::Uuid::now_v7().to_string()),
                },
            }
        } else if matches!(planned_value, Value::Unknown) {
            Value::Null
        } else {
            default_value(kind, name, planned_value)
        };
        (*name, value)
    }))
}

/// Rebuild stored state with every declared attribute in canonical order.
#[must_use]
pub fn normalize(kind: Kind, state: &Value) -> Value {
    if state.is_null() {
        return Value::Null;
    }
    Value::object(
        kind.attributes()
            .iter()
            .map(|name| (*name, attr(state, name).clone())),
    )
}

/// The import refusal shared by all offline declaration resources.
#[must_use]
pub fn import_diagnostic(kind: Kind) -> pb::Diagnostic {
    error_diagnostic(
        format!("Importing `{}` is not supported", kind.type_name()),
        "The declaration id is minted at apply time and cannot be reconstructed from an import id; recreate the build instead.".to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::{Kind, apply, normalize, plan, validate};
    use crate::msgpack::Value;
    use crate::proto as pb;
    use crate::schemas;

    fn string(value: &str) -> Value {
        Value::Str(value.to_owned())
    }

    #[test]
    fn script_lifecycle_preserves_identity_and_defaults() {
        let config = Value::object([
            ("agent_id", string("agent-1")),
            ("display_name", string("Clone")),
            ("script", string("git clone example")),
            ("run_on_start", Value::Bool(true)),
        ]);
        assert_eq!(validate(Kind::Script, &config), [] as [pb::Diagnostic; 0]);
        let planned = plan(Kind::Script, &Value::Null, &config).planned;
        assert!(matches!(planned.get("id"), Some(Value::Unknown)));
        assert_eq!(planned.get("run_on_stop"), Some(&Value::Bool(false)));
        assert_eq!(planned.get("timeout"), Some(&Value::Int(0)));
        let state = apply(Kind::Script, &Value::Null, &planned);
        let id = state.get("id").and_then(Value::as_str).expect("id");
        assert_eq!(
            uuid::Uuid::parse_str(id).expect("uuid").get_version(),
            Some(uuid::Version::SortRand)
        );
        let updated = apply(Kind::Script, &state, &state);
        assert_eq!(updated.get("id"), state.get("id"));
        assert!(apply(Kind::Script, &state, &Value::Null).is_null());
        assert_eq!(
            normalize(Kind::Script, &state).get("script"),
            state.get("script")
        );
    }

    #[test]
    fn env_validates_merge_strategy_and_defaults_to_replace() {
        let config = Value::object([
            ("agent_id", string("agent-1")),
            ("name", string("PATH")),
            ("value", string("/opt/bin")),
        ]);
        assert_eq!(validate(Kind::Env, &config), [] as [pb::Diagnostic; 0]);
        let state = apply(
            Kind::Env,
            &Value::Null,
            &plan(Kind::Env, &Value::Null, &config).planned,
        );
        assert_eq!(
            state.get("merge_strategy").and_then(Value::as_str),
            Some("replace")
        );

        let bad = Value::object([
            ("agent_id", string("agent-1")),
            ("name", string("PATH")),
            ("merge_strategy", string("concat")),
        ]);
        let diagnostics = validate(Kind::Env, &bad);
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].summary.contains("merge_strategy"));
        assert!(schemas::ENV_ATTRIBUTES.contains(&"merge_strategy"));
    }
}
