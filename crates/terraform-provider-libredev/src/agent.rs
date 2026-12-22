//! `libredev_agent` resource logic: validation, plan, apply, and state
//! normalization.
//!
//! Everything is computed offline (spec 20 section 3.1): the provider never
//! contacts the control plane. Apply mints a `UUIDv7` `id` and a
//! `libredev-agent-token` plaintext token (`ldv_ag_<id12>_<secret43>`); the
//! token goes into state verbatim because the bridge injects it into the
//! workspace container (spec 18 section 1.15 tradeoff, spec 20 section 5.5).
//! Hashing for `workspace_agents.auth_token_hash` happens control-plane side
//! at projection time, so no root key ever reaches this process.
//!
//! Plan semantics: `id` and `token` are `ForceNew` (spec 20 section 3.2 keeps
//! Coder's `coder_agent_instance` replacement idiom); a change to either is
//! reported through `requires_replace` and planned as unknown so apply mints
//! fresh values. `url` and `init_script` resolve from the environment the
//! bridge injects (`LIBREDEV_AGENT_URL`, `LIBREDEV_AGENT_SCRIPT_<OS>_<ARCH>`
//! with `${ACCESS_URL}`/`${AUTH_TYPE}` substitution).

use libredev_agent_token::AgentToken;

use crate::msgpack::Value;
use crate::proto as pb;
use crate::schemas;
use crate::{attribute_diagnostic, error_diagnostic};

/// Environment read hook so tests can run without touching the process
/// environment (`std::env::var` in production).
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Accepted `os` values (spec 20 section 3.2).
pub const OS_VALUES: &[&str] = &["linux", "windows", "macos", "freebsd", "openbsd"];
/// Accepted `arch` values (spec 20 section 3.2).
pub const ARCH_VALUES: &[&str] = &["amd64", "armv7", "arm64"];
/// Accepted built-in display app wire values.
pub const DISPLAY_APP_VALUES: &[&str] = &[
    "vscode",
    "vscode_insiders",
    "web_terminal",
    "port_forwarding_helper",
    "ssh_helper",
];

/// Read one object attribute; missing keys read as null.
#[must_use]
pub fn attr<'a>(object: &'a Value, name: &str) -> &'a Value {
    object.get(name).unwrap_or(&Value::Null)
}

/// An object with every agent attribute present and null.
#[must_use]
pub fn null_object() -> Value {
    Value::object(
        schemas::AGENT_ATTRIBUTES
            .iter()
            .map(|name| (*name, Value::Null)),
    )
}

/// Rebuild an agent object with complete attributes in canonical order,
/// normalizing `metadata` block elements the same way.
#[must_use]
pub fn reorder(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    let provided: Vec<(&'static str, Value)> = fields.into_iter().collect();
    let get = |name: &str| {
        provided
            .iter()
            .find(|(field, _)| *field == name)
            .map_or(Value::Null, |(_, value)| value.clone())
    };
    Value::object(
        schemas::AGENT_ATTRIBUTES
            .iter()
            .map(|name| (*name, normalize_attr(name, get(name)))),
    )
}

/// Normalize a decoded state/config value to the resource schema shape.
#[must_use]
pub fn normalize(state: &Value) -> Value {
    reorder(
        schemas::AGENT_ATTRIBUTES
            .iter()
            .map(|name| (*name, state.get(name).cloned().unwrap_or(Value::Null))),
    )
}

fn normalize_attr(name: &str, value: Value) -> Value {
    if name != "metadata" {
        return value;
    }
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| {
                    if matches!(item, Value::Map(_)) {
                        Value::object(
                            schemas::AGENT_METADATA_ATTRIBUTES
                                .iter()
                                .map(|key| (*key, item.get(key).cloned().unwrap_or(Value::Null))),
                        )
                    } else {
                        item.clone()
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

/// Resolve the agent `url`: explicit attribute, then the injected
/// `LIBREDEV_AGENT_URL`/`LIBREDEV_URL`, then the provider block value, then
/// prior state, then null.
#[must_use]
pub fn resolve_url(
    explicit: Option<&str>,
    provider_url: Option<&str>,
    prior: &Value,
    env: EnvLookup<'_>,
) -> Option<String> {
    explicit
        .map(str::to_owned)
        .or_else(|| env("LIBREDEV_AGENT_URL"))
        .or_else(|| env("LIBREDEV_URL"))
        .or_else(|| provider_url.map(str::to_owned))
        .or_else(|| attr(prior, "url").as_str().map(str::to_owned))
}

/// Render `init_script` from `LIBREDEV_AGENT_SCRIPT_<OS>_<ARCH>` with
/// `${ACCESS_URL}` and `${AUTH_TYPE}` substitution (spec 20 section 5.5).
#[must_use]
pub fn init_script(env: EnvLookup<'_>, os: &str, arch: &str, access_url: Option<&str>) -> Value {
    let key = format!(
        "LIBREDEV_AGENT_SCRIPT_{}_{}",
        os.to_uppercase(),
        arch.to_uppercase()
    );
    match env(&key) {
        Some(script) => Value::Str(
            script
                .replace("${ACCESS_URL}", access_url.unwrap_or_default())
                .replace("${AUTH_TYPE}", "token"),
        ),
        None => Value::Str(String::new()),
    }
}

/// Validate a fully decoded `libredev_agent` config value.
#[must_use]
pub fn validate(config: &Value) -> Vec<pb::Diagnostic> {
    let mut diagnostics = Vec::new();
    for (name, allowed) in [("os", OS_VALUES), ("arch", ARCH_VALUES)] {
        match attr(config, name) {
            Value::Null => {
                diagnostics.push(error_diagnostic(
                    format!("Missing required attribute `{name}`"),
                    format!("`{}` must be one of: {}.", name, allowed.join(", ")),
                ));
            }
            Value::Str(value) if !allowed.contains(&value.as_str()) => {
                diagnostics.push(attribute_diagnostic(
                    format!("Invalid `{name}` value"),
                    format!("{value:?} is not one of: {}.", allowed.join(", ")),
                    name,
                ));
            }
            Value::Unknown | Value::Str(_) => {}
            _ => diagnostics.push(attribute_diagnostic(
                format!("Invalid `{name}` type"),
                format!("`{name}` must be a string."),
                name,
            )),
        }
    }
    if let Value::Str(raw) = attr(config, "url")
        && url::Url::parse(raw).is_err()
    {
        diagnostics.push(attribute_diagnostic(
            "Invalid `url` value",
            format!("{raw:?} is not a valid URL."),
            "url",
        ));
    }
    if let Value::Map(entries) = attr(config, "env")
        && let Some((_, _)) = entries.iter().find(|(key, _)| key.is_empty())
    {
        diagnostics.push(attribute_diagnostic(
            "Invalid `env` entry",
            "Environment variable names must not be empty.",
            "env",
        ));
    }
    match attr(config, "display_apps") {
        Value::Null | Value::Unknown => {}
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                match item {
                    Value::Str(value) if !DISPLAY_APP_VALUES.contains(&value.as_str()) => {
                        diagnostics.push(attribute_diagnostic(
                            "Invalid `display_apps` entry",
                            format!(
                                "display_apps entry {index} is {value:?}; expected one of: {}.",
                                DISPLAY_APP_VALUES.join(", ")
                            ),
                            "display_apps",
                        ));
                    }
                    Value::Str(_) | Value::Unknown => {}
                    other => diagnostics.push(attribute_diagnostic(
                        "Invalid `display_apps` entry",
                        format!("display_apps entry {index} must be a string, got {other:?}."),
                        "display_apps",
                    )),
                }
            }
        }
        other => diagnostics.push(attribute_diagnostic(
            "Invalid `display_apps` type",
            format!("`display_apps` must be a list of strings, got {other:?}."),
            "display_apps",
        )),
    }
    if let Value::Array(items) = attr(config, "metadata") {
        for (index, item) in items.iter().enumerate() {
            for required in ["key", "script"] {
                if matches!(attr(item, required), Value::Null) {
                    diagnostics.push(error_diagnostic(
                        format!("Missing required attribute `{required}`"),
                        format!("metadata block {index} must set `{required}`."),
                    ));
                }
            }
            for numeric in ["timeout", "interval", "order"] {
                if let Some(seconds) = attr(item, numeric).as_i64()
                    && seconds < 0
                {
                    diagnostics.push(error_diagnostic(
                        format!("Invalid metadata `{numeric}`"),
                        format!("metadata block {index} sets {numeric} to {seconds}."),
                    ));
                }
            }
        }
    }
    diagnostics
}

/// Outcome of planning one agent instance.
#[derive(Debug)]
pub struct PlanResult {
    /// Planned state (null for destroy).
    pub planned: Value,
    /// Agent attributes whose change forces replacement.
    pub requires_replace: Vec<&'static str>,
}

/// Plan a create/update/destroy transition (spec 20 protocol 6
/// `PlanResourceChange`).
#[must_use]
pub fn plan(
    prior: &Value,
    proposed: &Value,
    config: &Value,
    provider_url: Option<&str>,
    env: EnvLookup<'_>,
) -> PlanResult {
    if proposed.is_null() {
        // Destroy: nothing to compute; apply returns the null state.
        return PlanResult {
            planned: Value::Null,
            requires_replace: Vec::new(),
        };
    }
    let url_value = match attr(config, "url") {
        Value::Unknown => Value::Unknown,
        explicit => {
            resolve_url(explicit.as_str(), provider_url, prior, env).map_or(Value::Null, Value::Str)
        }
    };
    let mut requires_replace = Vec::new();
    let mut fields: Vec<(&'static str, Value)> =
        Vec::with_capacity(schemas::AGENT_ATTRIBUTES.len());
    for &name in schemas::AGENT_ATTRIBUTES {
        let planned = match name {
            "url" => url_value.clone(),
            "id" | "token" => {
                let prior_value = attr(prior, name);
                let proposed_value = attr(proposed, name);
                if let Value::Str(prior_known) = prior_value {
                    // Unknown proposed values count as changed (see the
                    // note in `attachments::plan` about OpenTofu's
                    // apply-time re-plan rejecting flipped decisions).
                    let changed = match proposed_value {
                        Value::Str(_) | Value::Unknown => proposed_value != prior_value,
                        _ => false,
                    };
                    if changed {
                        requires_replace.push(name);
                        Value::Unknown
                    } else {
                        Value::Str(prior_known.clone())
                    }
                } else if matches!(proposed_value, Value::Str(_)) {
                    proposed_value.clone()
                } else {
                    Value::Unknown
                }
            }
            "init_script" => match (attr(proposed, "os"), attr(proposed, "arch")) {
                (Value::Str(os), Value::Str(arch)) => init_script(
                    env,
                    os,
                    arch,
                    match &url_value {
                        Value::Str(url) => Some(url.as_str()),
                        _ => None,
                    },
                ),
                _ => Value::Unknown,
            },
            _ => attr(proposed, name).clone(),
        };
        fields.push((name, planned));
    }
    PlanResult {
        planned: reorder(fields),
        requires_replace,
    }
}

/// Apply a create/update/destroy transition. Creates (and replacements, where
/// the planned `id`/`token` are unknown) mint fresh identity material.
///
/// # Errors
///
/// Returns an error diagnostic when `os`/`arch` are not known or the token
/// generator fails.
pub fn apply(
    prior: &Value,
    planned: &Value,
    provider_url: Option<&str>,
    env: EnvLookup<'_>,
) -> Result<Value, pb::Diagnostic> {
    if planned.is_null() {
        // Delete: agents are offline resources with nothing to tear down.
        return Ok(Value::Null);
    }
    for name in ["os", "arch"] {
        match attr(planned, name) {
            Value::Str(_) => {}
            _ => {
                return Err(attribute_diagnostic(
                    format!("`{name}` must be known during apply"),
                    "The libredev provider computes agents offline and requires a known value."
                        .to_owned(),
                    name,
                ));
            }
        }
    }
    let planned_url = attr(planned, "url");
    let url_value = match planned_url {
        Value::Null | Value::Unknown => resolve_url(planned_url.as_str(), provider_url, prior, env)
            .map_or(Value::Null, Value::Str),
        other => other.clone(),
    };
    let access_url = match &url_value {
        Value::Str(url) => Some(url.as_str()),
        _ => None,
    };
    let mut fields: Vec<(&'static str, Value)> =
        Vec::with_capacity(schemas::AGENT_ATTRIBUTES.len());
    for name in schemas::AGENT_ATTRIBUTES {
        let planned_value = attr(planned, name);
        let value = match *name {
            "url" => url_value.clone(),
            "id" => match planned_value {
                Value::Str(existing) => Value::Str(existing.clone()),
                Value::Unknown => Value::Str(uuid::Uuid::now_v7().to_string()),
                _ => match attr(prior, "id") {
                    Value::Str(existing) => Value::Str(existing.clone()),
                    _ => Value::Str(uuid::Uuid::now_v7().to_string()),
                },
            },
            "token" => {
                if let Value::Str(existing) = planned_value {
                    Value::Str(existing.clone())
                } else {
                    let minted = AgentToken::generate().map_err(|error| {
                        error_diagnostic(
                            "Failed to mint agent token".to_owned(),
                            format!("Operating-system entropy failed: {error}."),
                        )
                    })?;
                    Value::Str(minted.as_str())
                }
            }
            "init_script" if matches!(planned_value, Value::Unknown | Value::Null) => {
                match (attr(planned, "os"), attr(planned, "arch")) {
                    (Value::Str(os), Value::Str(arch)) => init_script(env, os, arch, access_url),
                    _ => Value::Str(String::new()),
                }
            }
            _ => planned_value.clone(),
        };
        fields.push((*name, value));
    }
    Ok(reorder(fields))
}

#[cfg(test)]
mod tests {
    use super::{
        DISPLAY_APP_VALUES, EnvLookup, apply, init_script, null_object, plan, resolve_url, validate,
    };
    use crate::msgpack::Value;

    fn string_list(values: &[&str]) -> Value {
        Value::Array(
            values
                .iter()
                .map(|value| Value::Str((*value).to_owned()))
                .collect(),
        )
    }

    fn fake_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name: &str| {
            owned
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn create_plan_marks_minted_attributes_unknown() {
        let env: EnvLookup = &|_name| None;
        let proposed = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
        ]);
        let result = plan(&Value::Null, &proposed, &proposed, None, &env);
        assert_eq!(result.requires_replace.len(), 0);
        assert!(matches!(result.planned.get("id"), Some(Value::Unknown)));
        assert!(matches!(result.planned.get("token"), Some(Value::Unknown)));
    }

    #[test]
    fn apply_mints_uuidv7_id_and_ldv_token_and_renders_init_script() {
        let env_lookup = fake_env(&[(
            "LIBREDEV_AGENT_SCRIPT_LINUX_AMD64",
            "curl -fsSL ${ACCESS_URL}/agent.sh | sh -s -- ${AUTH_TYPE}",
        )]);
        let env: EnvLookup = &env_lookup;
        let planned = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
            ("url", Value::Str("http://127.0.0.1:3001".into())),
        ]);
        let state = apply(&Value::Null, &planned, None, &env).expect("apply");
        let id = state.get("id").and_then(Value::as_str).expect("id");
        assert_eq!(
            uuid::Uuid::parse_str(id).expect("uuidv7 id").get_version(),
            Some(uuid::Version::SortRand)
        );
        let token = state.get("token").and_then(Value::as_str).expect("token");
        assert!(token.starts_with("ldv_ag_"), "token {token}");
        assert!(libredev_agent_token::AgentToken::parse(token).is_ok());
        assert_eq!(
            state.get("init_script").and_then(Value::as_str),
            Some("curl -fsSL http://127.0.0.1:3001/agent.sh | sh -s -- token")
        );
    }

    #[test]
    fn apply_is_the_source_of_truth_for_env_defaults() {
        let env_lookup = fake_env(&[("LIBREDEV_AGENT_URL", "http://localhost:3001")]);
        let env: EnvLookup = &env_lookup;
        let planned = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
        ]);
        let state = apply(&Value::Null, &planned, None, &env).expect("apply");
        assert_eq!(
            state.get("url").and_then(Value::as_str),
            Some("http://localhost:3001")
        );
    }

    #[test]
    fn apply_update_reuses_prior_identity() {
        let env: EnvLookup = &|_name| None;
        let prior = Value::object([
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
        ]);
        let planned = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
        ]);
        let state = apply(&prior, &planned, None, &env).expect("update apply");
        assert_eq!(state.get("id").and_then(Value::as_str), Some("prior-id"));
        assert_eq!(
            state.get("token").and_then(Value::as_str),
            Some("ldv_ag_prior")
        );
    }

    #[test]
    fn plan_replaces_on_known_or_unknown_identity_change() {
        // The two plan passes OpenTofu performs (plan, then apply-time
        // re-plan with learned values) must reach the same replacement
        // decision: an unknown proposed id/token already forces
        // replacement, matching the concrete-different case.
        let env: EnvLookup = &|_name| None;
        let prior = Value::object([
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
        ]);
        for replacement in [Value::Unknown, Value::Str("other-id".into())] {
            let mut fields = Vec::new();
            for (name, value) in [
                ("os", Value::Str("linux".into())),
                ("arch", Value::Str("amd64".into())),
                ("id", replacement.clone()),
                ("token", replacement.clone()),
            ] {
                fields.push((name, value));
            }
            let proposed = Value::object(fields);
            let result = plan(&prior, &proposed, &proposed, None, &env);
            assert!(
                result.requires_replace.contains(&"id")
                    && result.requires_replace.contains(&"token"),
                "{replacement:?} must plan as replacement"
            );
            assert!(matches!(result.planned.get("id"), Some(Value::Unknown)));
        }
    }

    #[test]
    fn destroy_apply_returns_null() {
        let env: EnvLookup = &|_name| None;
        assert_eq!(
            apply(&Value::Null, &Value::Null, None, &env),
            Ok(Value::Null)
        );
    }

    #[test]
    fn display_apps_validate_and_survive_plan_apply() {
        let display_apps = string_list(DISPLAY_APP_VALUES);
        let proposed = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
            ("display_apps", display_apps.clone()),
        ]);
        assert_eq!(validate(&proposed), [] as [crate::proto::Diagnostic; 0]);

        let env: EnvLookup = &|_name| None;
        let planned = plan(&Value::Null, &proposed, &proposed, None, &env).planned;
        assert_eq!(planned.get("display_apps"), Some(&display_apps));
        let state = apply(&Value::Null, &planned, None, &env).expect("apply");
        assert_eq!(state.get("display_apps"), Some(&display_apps));

        for empty in [Value::Null, string_list(&[])] {
            let config = Value::object([
                ("os", Value::Str("linux".into())),
                ("arch", Value::Str("amd64".into())),
                ("display_apps", empty),
            ]);
            assert_eq!(validate(&config), [] as [crate::proto::Diagnostic; 0]);
        }

        let omitted = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
        ]);
        let planned = plan(&Value::Null, &omitted, &omitted, None, &env).planned;
        assert_eq!(planned.get("display_apps"), Some(&Value::Null));
    }

    #[test]
    fn display_apps_reject_unknown_values_and_non_string_entries() {
        let config = Value::object([
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
            (
                "display_apps",
                Value::Array(vec![
                    Value::Str("vscode".into()),
                    Value::Str("cursor".into()),
                    Value::Int(7),
                ]),
            ),
        ]);
        let diagnostics = validate(&config);
        assert_eq!(diagnostics.len(), 2);
        assert!(diagnostics[0].detail.contains("entry 1"));
        assert!(diagnostics[0].detail.contains("cursor"));
        assert!(diagnostics[0].detail.contains("vscode_insiders"));
        assert!(diagnostics[0].detail.contains("ssh_helper"));
        assert!(diagnostics[1].detail.contains("entry 2"));
        assert!(diagnostics[1].detail.contains("must be a string"));
    }

    #[test]
    fn validate_flags_bad_enums_and_urls() {
        let config = Value::object([
            ("os", Value::Str("plan9".into())),
            ("arch", Value::Str("sparc".into())),
            ("url", Value::Str("not a url".into())),
        ]);
        let diagnostics = validate(&config);
        assert_eq!(diagnostics.len(), 3);
        assert!(
            diagnostics
                .iter()
                .all(|d| d.severity == crate::proto::diagnostic::Severity::Error as i32)
        );
    }

    #[test]
    fn plan_url_resolution_order() {
        let env_lookup = fake_env(&[("LIBREDEV_AGENT_URL", "http://from-env")]);
        let env: EnvLookup = &env_lookup;
        let prior = Value::object([("url", Value::Str("http://from-prior".into()))]);
        assert_eq!(
            resolve_url(
                Some("http://explicit"),
                Some("http://provider"),
                &prior,
                &env
            )
            .as_deref(),
            Some("http://explicit")
        );
        assert_eq!(
            resolve_url(None, Some("http://provider"), &prior, &env).as_deref(),
            Some("http://from-env")
        );
        let no_env: EnvLookup = &|_name| None;
        assert_eq!(
            resolve_url(None, Some("http://provider"), &prior, &no_env).as_deref(),
            Some("http://provider")
        );
        assert_eq!(
            resolve_url(None, None, &prior, &no_env).as_deref(),
            Some("http://from-prior")
        );
    }

    #[test]
    fn null_object_is_complete() {
        assert_eq!(
            null_object(),
            Value::object(
                crate::schemas::AGENT_ATTRIBUTES
                    .iter()
                    .map(|name| (*name, Value::Null))
            )
        );
    }

    #[test]
    fn init_script_defaults_to_empty() {
        let env: EnvLookup = &|_name| None;
        assert_eq!(
            init_script(&env, "linux", "amd64", None),
            Value::Str(String::new())
        );
    }
}
