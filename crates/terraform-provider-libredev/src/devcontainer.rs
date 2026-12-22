//! `libredev_devcontainer` resource logic (spec 38 section 2).
//!
//! Like [`crate::agent`] and [`crate::attachments`] the resource is fully
//! offline: nothing here contacts the control plane, and there is
//! deliberately no token attribute. Child credentials are minted at runtime
//! by the server's devcontainer controller as single-use bootstrap
//! credentials (spec 38 section 4), so templates never see child secrets and
//! the reference pattern of a plaintext sub-agent token in state is rejected
//! outright.
//!
//! Identity: `id` and `subagent_id` mint `UUIDv7` values at apply and stay
//! stable across plan/apply through prior state, the same idempotency idiom
//! as every other provider id; the control plane projects the child agent
//! row under `subagent_id` at build apply (spec 38 section 5). Changing
//! `agent_id` or `workspace_folder` replaces the resource: the child belongs
//! to one parent folder, mirroring the `UNIQUE (parent_agent_id,
//! workspace_folder)` handle constraint (spec 38 section 5).
//!
//! `subagent_name` is the effective child name: the explicit `name`, or the
//! sanitized `workspace_folder` basename (lowercase alphanumerics and
//! hyphens, spec 38 section 2 / appendix R8). Workspace-wide collision
//! suffixes (`-2`, `-3`, ...) are applied server-side at projection, where
//! sibling names are visible.

use crate::agent::attr;
use crate::attribute_diagnostic;
use crate::msgpack::Value;
use crate::proto as pb;
use crate::schemas;

/// Resource types served by this module.
pub const TYPES: &[&str] = &[schemas::DEVCONTAINER_TYPE];

/// An object with every devcontainer attribute present and null.
#[must_use]
pub fn null_object() -> Value {
    Value::object(
        schemas::DEVCONTAINER_ATTRIBUTES
            .iter()
            .map(|name| (*name, Value::Null)),
    )
}

/// Rebuild a state object with complete attributes in canonical order.
#[must_use]
pub fn normalize(state: &Value) -> Value {
    if state.is_null() {
        return Value::Null;
    }
    Value::object(schemas::DEVCONTAINER_ATTRIBUTES.iter().map(|name| {
        let value = match state.get(name) {
            Some(value) => value.clone(),
            None => Value::Null,
        };
        // Unknowns cannot exist in stored state; treat them as unset.
        (
            *name,
            if matches!(value, Value::Unknown) {
                Value::Null
            } else {
                value
            },
        )
    }))
}

/// Derive a child agent name from a `workspace_folder` path: basename,
/// lowercased, every run of characters outside the agent-name rule collapsed
/// to a single hyphen and trimmed; empty results fall back to
/// `devcontainer`. Mirrors the reference naming behavior adopted by spec 38
/// section 2 (appendix R8).
#[must_use]
pub fn sanitize_child_name(folder: &str) -> String {
    // Agent names cap at 64 characters (the provisioner's validation rule);
    // trim a long basename first, then fall back on the default name.
    const MAX_NAME_LEN: usize = 64;
    let trimmed = folder.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let mut name = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            name.push(ch.to_ascii_lowercase());
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name = name.trim_matches('-').to_owned();
    if name.len() > MAX_NAME_LEN {
        let cut = name[..MAX_NAME_LEN].trim_end_matches('-').to_owned();
        if !cut.is_empty() {
            return cut;
        }
    }
    if name.is_empty() {
        return "devcontainer".to_owned();
    }
    name
}

/// True when `name` satisfies the agent-name rule spec 38 section 2 imposes
/// on child names: lowercase alphanumerics and hyphens, starting and ending
/// with an alphanumeric.
#[must_use]
pub fn is_agent_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && name.starts_with(|ch: char| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        && name.ends_with(|ch: char| ch.is_ascii_lowercase() || ch.is_ascii_digit())
}

/// Numeric value of a cty `number` attribute.
// cty numbers are IEEE doubles on the wire anyway: values beyond 2^53
// cannot have crossed the protocol as exact integers in the first place.
#[allow(clippy::cast_precision_loss)]
fn attr_number(value: &Value) -> Option<f64> {
    match value {
        Value::Int(number) => Some(*number as f64),
        Value::Uint(number) => Some(*number as f64),
        Value::F64(number) => Some(*number),
        _ => None,
    }
}

/// Required non-empty string check (attachments' helper, kept local so both
/// modules stay independently readable).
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

/// Validate a fully decoded `libredev_devcontainer` config.
#[must_use]
pub fn validate(config: &Value) -> Vec<pb::Diagnostic> {
    let mut diagnostics = Vec::new();
    require_string(config, "agent_id", &mut diagnostics);
    if let Some(folder) = require_string(config, "workspace_folder", &mut diagnostics)
        && !folder.starts_with('/')
    {
        diagnostics.push(attribute_diagnostic(
            "Invalid `workspace_folder` value",
            format!(
                "{folder:?} must be an absolute path inside the parent container (spec 38 section 2)."
            ),
            "workspace_folder",
        ));
    }
    if let Some(path) = require_string(config, "config_path", &mut diagnostics)
        && !path.starts_with('/')
    {
        diagnostics.push(attribute_diagnostic(
            "Invalid `config_path` value",
            format!(
                "{path:?} must be an absolute path inside the parent container (spec 38 section 2)."
            ),
            "config_path",
        ));
    }
    if let Value::Str(name) = attr(config, "name")
        && !name.is_empty()
        && !is_agent_name(name)
    {
        diagnostics.push(attribute_diagnostic(
            "Invalid `name` value",
            format!(
                "{name:?} must use only lowercase letters, digits, and hyphens, starting and ending with a letter or digit (spec 38 section 2)."
            ),
            "name",
        ));
    }
    for name in ["cpu_limit_milli", "memory_limit_mb"] {
        if let Some(number) = attr_number(attr(config, name))
            && !(number.is_finite() && number > 0.0)
        {
            diagnostics.push(attribute_diagnostic(
                format!("Invalid `{name}` value"),
                format!("`{name}` must be a positive number, got {number}."),
                name,
            ));
        }
    }
    if let Value::Array(items) = attr(config, "gpu_ids") {
        for (index, item) in items.iter().enumerate() {
            match item {
                Value::Str(value) if value.is_empty() => {
                    diagnostics.push(attribute_diagnostic(
                        "Invalid `gpu_ids` entry".to_owned(),
                        format!("gpu_ids entry {index} must not be empty."),
                        "gpu_ids",
                    ));
                }
                Value::Str(_) | Value::Unknown => {}
                other => diagnostics.push(attribute_diagnostic(
                    "Invalid `gpu_ids` entry".to_owned(),
                    format!("gpu_ids entry {index} must be a string, got {other:?}."),
                    "gpu_ids",
                )),
            }
        }
    }
    diagnostics
}

/// Resolve the effective child name (spec 38 section 2): explicit `name`,
/// then the sanitized `workspace_folder` basename, then the prior value.
/// Unknown inputs stay unknown so plan can defer.
/// Prefer a msgpack attribute when present; a null (unset) value falls back.
/// `Unknown` propagates so plans can defer.
fn attr_pick<'a>(primary: &'a Value, fallback: &'a Value) -> &'a Value {
    match primary {
        Value::Null => fallback,
        other => other,
    }
}

fn resolve_subagent_name(prior: &Value, proposed: &Value, config: &Value) -> Value {
    let name = attr_pick(attr(proposed, "name"), attr(config, "name"));
    if matches!(name, Value::Unknown) {
        return Value::Unknown;
    }
    if let Some(explicit) = name.as_str().filter(|value| !value.is_empty()) {
        return Value::Str(explicit.to_owned());
    }
    let folder = attr_pick(
        attr(proposed, "workspace_folder"),
        attr(config, "workspace_folder"),
    );
    if matches!(folder, Value::Unknown) {
        return Value::Unknown;
    }
    if let Some(folder) = folder.as_str().filter(|value| !value.is_empty()) {
        return Value::Str(sanitize_child_name(folder));
    }
    match attr(prior, "subagent_name") {
        Value::Str(existing) => Value::Str(existing.clone()),
        _ => Value::Unknown,
    }
}

/// Outcome of planning one devcontainer instance.
#[derive(Debug)]
pub struct PlanResult {
    /// Planned state (null for destroy).
    pub planned: Value,
    /// Attributes whose change forces replacement.
    pub requires_replace: Vec<&'static str>,
}

/// Plan a create/update/destroy transition (spec 20 protocol 6
/// `PlanResourceChange`).
#[must_use]
pub fn plan(prior: &Value, proposed: &Value, config: &Value) -> PlanResult {
    if proposed.is_null() {
        // Destroy: nothing to compute; apply returns the null state.
        return PlanResult {
            planned: Value::Null,
            requires_replace: Vec::new(),
        };
    }
    // The child belongs to exactly one parent folder: the handle row is
    // unique on (parent, folder), so moving it replaces the resource and
    // apply mints fresh identity (spec 38 section 5).
    let mut requires_replace = Vec::new();
    for name in ["agent_id", "workspace_folder"] {
        let (prior_value, proposed_value) = (attr(prior, name), attr(proposed, name));
        // Unknowns count as changed (see the matching note in
        // `attachments::plan`: OpenTofu re-plans during apply and rejects a
        // decision that flips between the two plan passes).
        let changed = match (prior_value, proposed_value) {
            (Value::Str(_), Value::Str(_) | Value::Unknown) => prior_value != proposed_value,
            _ => false,
        };
        if changed {
            requires_replace.push(name);
        }
    }
    let planned = Value::object(schemas::DEVCONTAINER_ATTRIBUTES.iter().map(|name| {
        let value = match *name {
            "id" | "subagent_id" => {
                if requires_replace.is_empty() {
                    if let Value::Str(existing) = attr(prior, name) {
                        Value::Str(existing.clone())
                    } else if let Value::Str(existing) = attr(proposed, name) {
                        Value::Str(existing.clone())
                    } else {
                        Value::Unknown
                    }
                } else {
                    Value::Unknown
                }
            }
            "subagent_name" => resolve_subagent_name(prior, proposed, config),
            other => attr(proposed, other).clone(),
        };
        (*name, value)
    }));
    PlanResult {
        planned,
        requires_replace,
    }
}

/// Apply a create/update/destroy transition. Creates (and replacements,
/// where the planned `id`/`subagent_id` are unknown) mint fresh identity
/// material; destroys return null (offline resources have nothing to tear
/// down).
#[must_use]
pub fn apply(prior: &Value, planned: &Value) -> Value {
    if planned.is_null() {
        return Value::Null;
    }
    let state = Value::object(schemas::DEVCONTAINER_ATTRIBUTES.iter().map(|name| {
        let planned_value = attr(planned, name);
        let value = match *name {
            "id" | "subagent_id" => match planned_value {
                Value::Str(existing) => Value::Str(existing.clone()),
                _ => match attr(prior, name) {
                    Value::Str(existing) => Value::Str(existing.clone()),
                    _ => Value::Str(uuid::Uuid::now_v7().to_string()),
                },
            },
            "subagent_name" if !matches!(planned_value, Value::Str(_)) => {
                match resolve_subagent_name(prior, planned, planned) {
                    Value::Str(name) => Value::Str(name),
                    _ => Value::Str(sanitize_child_name("")),
                }
            }
            // An unknown non-identity attribute means the config was unknown
            // at apply time; emit it as unset (apply results must not carry
            // unknowns).
            _ if matches!(planned_value, Value::Unknown) => Value::Null,
            _ => planned_value.clone(),
        };
        (*name, value)
    }));
    normalize(&state)
}

#[cfg(test)]
mod tests {
    use super::{
        apply, is_agent_name, normalize, null_object, plan, sanitize_child_name, validate,
    };
    use crate::msgpack::Value;
    use crate::schemas;

    fn str(value: &str) -> Value {
        Value::Str(value.to_owned())
    }

    fn config() -> Value {
        Value::object([
            ("agent_id", str("11111111-1111-4111-8111-111111111111")),
            ("workspace_folder", str("/home/libredev/my-app")),
            ("config_path", str("/home/libredev/my-app/.devcontainer")),
        ])
    }

    #[test]
    fn sanitize_child_name_follows_the_agent_name_rule() {
        assert_eq!(sanitize_child_name("/home/libredev/my-app"), "my-app");
        assert_eq!(sanitize_child_name("/home/libredev/my_app/"), "my-app");
        assert_eq!(sanitize_child_name("/home/libredev/My App"), "my-app");
        assert_eq!(sanitize_child_name("/"), "devcontainer");
        assert_eq!(sanitize_child_name(""), "devcontainer");
        assert_eq!(sanitize_child_name("///"), "devcontainer");
    }

    #[test]
    fn is_agent_name_accepts_only_lowercase_hyphenated_names() {
        for ok in ["my-app", "a", "app2", "devcontainer-2"] {
            assert!(is_agent_name(ok), "{ok}");
        }
        for bad in ["", "-app", "app-", "My-app", "my_app", "my app", "app."] {
            assert!(!is_agent_name(bad), "{bad}");
        }
    }

    #[test]
    fn validate_requires_absolute_paths_and_clean_names() {
        assert_eq!(validate(&config()), [] as [crate::proto::Diagnostic; 0]);

        let relative = Value::object([
            ("agent_id", str("a")),
            ("workspace_folder", str("relative/path")),
            ("config_path", str("devcontainer.json")),
        ]);
        let diagnostics = validate(&relative);
        assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
        assert!(
            diagnostics
                .iter()
                .all(|d| d.detail.contains("absolute path"))
        );

        let bad_name = Value::object([
            ("agent_id", str("a")),
            ("workspace_folder", str("/w")),
            ("config_path", str("/w/.devcontainer")),
            ("name", str("Bad Name")),
            ("cpu_limit_milli", Value::Int(0)),
        ]);
        let diagnostics = validate(&bad_name);
        assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
        assert!(diagnostics[0].summary.contains("name"));
        assert!(diagnostics[1].summary.contains("cpu_limit_milli"));

        // Unknowns defer; they fail at plan/apply, not validate. Required
        // attributes are still present so only the unknown is exercised.
        let unknown = Value::object([
            ("agent_id", Value::Unknown),
            ("workspace_folder", str("/home/dev/app")),
            ("config_path", str("/home/dev/app/.devcontainer")),
        ]);
        assert_eq!(validate(&unknown), [] as [crate::proto::Diagnostic; 0]);
    }

    #[test]
    fn create_plan_marks_identity_unknown_and_derives_the_name() {
        let config = config();
        let result = plan(&Value::Null, &config, &config);
        assert_eq!(result.requires_replace, [] as [&str; 0]);
        let planned = &result.planned;
        assert!(matches!(planned.get("id"), Some(Value::Unknown)));
        assert!(matches!(planned.get("subagent_id"), Some(Value::Unknown)));
        assert_eq!(
            planned.get("subagent_name").and_then(Value::as_str),
            Some("my-app")
        );
    }

    #[test]
    fn explicit_name_wins_over_the_folder_basename() {
        let config = Value::object([
            ("agent_id", str("p")),
            ("name", str("api")),
            ("workspace_folder", str("/home/libredev/my-app")),
            ("config_path", str("/home/libredev/my-app/.devcontainer")),
        ]);
        let result = plan(&Value::Null, &config, &config);
        assert_eq!(
            result.planned.get("subagent_name").and_then(Value::as_str),
            Some("api")
        );
    }

    #[test]
    fn update_preserves_identity_and_folder_move_replaces() {
        let prior = Value::object([
            ("agent_id", str("parent-1")),
            ("workspace_folder", str("/w/a")),
            ("config_path", str("/w/a/.devcontainer")),
            ("id", str("res-1")),
            ("subagent_id", str("child-1")),
            ("subagent_name", str("a")),
        ]);
        let same = plan(&prior, &prior, &prior);
        assert_eq!(same.requires_replace, [] as [&str; 0]);
        assert_eq!(
            same.planned.get("subagent_id").and_then(Value::as_str),
            Some("child-1")
        );

        let mut moved = prior.clone();
        if let Value::Map(fields) = &mut moved {
            for (key, value) in fields.iter_mut() {
                if key == "workspace_folder" {
                    *value = str("/w/b");
                }
            }
        }
        let replacement = plan(&prior, &moved, &moved);
        assert_eq!(replacement.requires_replace, vec!["workspace_folder"]);
        assert!(matches!(
            replacement.planned.get("subagent_id"),
            Some(Value::Unknown)
        ));
    }

    #[test]
    fn unknown_agent_id_plans_replacement_with_unknown_identity() {
        // `agent_id` may reference a parent that is being re-created, so it
        // plans as unknown and resolves only on OpenTofu's apply-time
        // re-plan; the decision must be stable across both passes (see the
        // note in `attachments::plan`).
        let prior = Value::object([
            ("agent_id", str("parent-1")),
            ("workspace_folder", str("/w/a")),
            ("config_path", str("/w/a/.devcontainer")),
            ("id", str("res-1")),
            ("subagent_id", str("child-1")),
            ("subagent_name", str("a")),
        ]);
        let mut pending = prior.clone();
        if let Value::Map(fields) = &mut pending {
            for (key, value) in fields.iter_mut() {
                if key == "agent_id" {
                    *value = Value::Unknown;
                }
            }
        }
        let result = plan(&prior, &pending, &pending);
        assert_eq!(result.requires_replace, vec!["agent_id"]);
        assert!(matches!(result.planned.get("id"), Some(Value::Unknown)));
        assert!(matches!(
            result.planned.get("subagent_id"),
            Some(Value::Unknown)
        ));
    }

    #[test]
    fn apply_mints_identity_and_never_carries_unknowns_or_tokens() {
        let config = Value::object([
            ("agent_id", str("parent-1")),
            ("workspace_folder", str("/home/libredev/devcontainer")),
            (
                "config_path",
                str("/home/libredev/devcontainer/devcontainer.json"),
            ),
            ("id", Value::Unknown),
            ("subagent_id", Value::Unknown),
            ("subagent_name", Value::Unknown),
            ("cpu_limit_milli", Value::Unknown),
            ("gpu_ids", Value::Unknown),
        ]);
        let state = apply(&Value::Null, &config);
        let id = state.get("id").and_then(Value::as_str).expect("id");
        assert_eq!(
            uuid::Uuid::parse_str(id).expect("uuidv7 id").get_version(),
            Some(uuid::Version::SortRand)
        );
        let subagent_id = state
            .get("subagent_id")
            .and_then(Value::as_str)
            .expect("subagent id")
            .to_owned();
        assert_eq!(
            uuid::Uuid::parse_str(&subagent_id)
                .expect("uuidv7 subagent id")
                .get_version(),
            Some(uuid::Version::SortRand)
        );
        assert_eq!(
            state.get("subagent_name").and_then(Value::as_str),
            Some("devcontainer")
        );
        assert_eq!(state.get("cpu_limit_milli"), Some(&Value::Null));
        assert_eq!(state.get("gpu_ids"), Some(&Value::Null));
        assert!(
            matches!(state.get("token"), None | Some(Value::Null)),
            "spec 38 section 2: no child credentials in state"
        );
        let names: Vec<String> = match &state {
            Value::Map(fields) => fields.iter().map(|(name, _)| name.clone()).collect(),
            other => panic!("state is a map, got {other:?}"),
        };
        assert_eq!(
            names,
            schemas::DEVCONTAINER_ATTRIBUTES
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn apply_update_reuses_identity_and_destroy_is_null() {
        let prior = Value::object([
            ("id", str("res-1")),
            ("subagent_id", str("child-1")),
            ("subagent_name", str("a")),
        ]);
        let planned = Value::object([
            ("id", str("res-1")),
            ("subagent_id", str("child-1")),
            ("subagent_name", str("a")),
            ("workspace_folder", str("/w/a")),
        ]);
        let state = apply(&prior, &planned);
        assert_eq!(state.get("id").and_then(Value::as_str), Some("res-1"));
        assert_eq!(
            state.get("subagent_id").and_then(Value::as_str),
            Some("child-1")
        );
        assert!(apply(&Value::Null, &Value::Null).is_null());
    }

    #[test]
    fn normalize_completes_every_attribute_in_order() {
        let state = normalize(&Value::object([("agent_id", str("p"))]));
        let names: Vec<String> = match &state {
            Value::Map(fields) => fields.iter().map(|(name, _)| name.clone()).collect(),
            other => panic!("normalized state is a map, got {other:?}"),
        };
        assert_eq!(
            names,
            schemas::DEVCONTAINER_ATTRIBUTES
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        );
        assert_eq!(normalize(&Value::Null), Value::Null);
        assert_eq!(null_object().get("subagent_id"), Some(&Value::Null));
    }
}
