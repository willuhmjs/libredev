//! Data source reads for `libredev_workspace`, `libredev_workspace_owner`,
//! `libredev_provisioner`, `libredev_parameter`, `libredev_workspace_preset`,
//! `libredev_workspace_tags`, and `libredev_script_order` (spec 20 sections
//! 3.3, 5.5, and 5.6). Tags and ordering rules are offline declaration echoes;
//! external authentication remains deferred and fail-closed.
//!
//! Like the agent resource, every data source is offline: values resolve
//! from the environment the bridge injects into the `OpenTofu` child process
//! (spec 20 section 2.5 renamed to `LIBREDEV_*` per section 5.10 and spec 22
//! section 3.4). The concrete injection site is
//! `libredev_provisioner_terraform::env::JobContext::job_env`, which this
//! module matches byte for byte. The provider never contacts the control
//! plane. Environment variables consumed, each cited to the injector:
//!
//! - `LIBREDEV_WORKSPACE_TRANSITION`, `LIBREDEV_WORKSPACE_NAME`,
//!   `LIBREDEV_WORKSPACE_ID`, `LIBREDEV_WORKSPACE_TEMPLATE_ID`,
//!   `LIBREDEV_WORKSPACE_TEMPLATE_NAME`, `LIBREDEV_WORKSPACE_TEMPLATE_VERSION`,
//!   `LIBREDEV_WORKSPACE_IS_PREBUILD`, `LIBREDEV_WORKSPACE_IS_PREBUILD_CLAIM`
//!   (workspace; empty or absent reads as unset).
//! - `LIBREDEV_WORKSPACE_OWNER`, `..._OWNER_ID`, `..._OWNER_NAME`,
//!   `..._OWNER_EMAIL`, `..._OWNER_GROUPS` (JSON array),
//!   `..._OWNER_LOGIN_TYPE`, `..._OWNER_SSH_PUBLIC_KEY`,
//!   `..._OWNER_SSH_PRIVATE_KEY`, `..._OWNER_SESSION_TOKEN`,
//!   `..._OWNER_OIDC_ACCESS_TOKEN`, `..._OWNER_RBAC_ROLES` (JSON array of
//!   `{name, org_id}`) (owner).
//! - `LIBREDEV_AGENT_URL` / `LIBREDEV_URL` and the provider block `url`
//!   (workspace `access_url`/`access_port`).
//! - `LIBREDEV_PARAMETER_<sha256hex(name)>` and
//!   `LIBREDEV_PARAMETER_PREVIOUS_<sha256hex(name)>` (parameter value and
//!   monotonic baseline; names are hashed because parameter names may be
//!   illegal in env vars, spec 20 sections 2.5 and 5.6).
//!
//! `LIBREDEV_WORKSPACE_PREBUILD_COUNT` is deliberately *not* consumed: the
//! bridge injects the preset's pool size there, while `prebuild_count` has
//! the per-workspace 0/1 semantics of spec 20 section 3.3, derived from the
//! two boolean flags exactly like the reference provider.

use crate::agent::EnvLookup;
use crate::msgpack::Value;
use crate::proto as pb;
use crate::schemas;
use crate::{attribute_diagnostic, error_diagnostic};

/// Data source types with a working read in this build.
pub const IMPLEMENTED_TYPES: &[&str] = &[
    schemas::WORKSPACE_TYPE,
    schemas::WORKSPACE_OWNER_TYPE,
    schemas::PROVISIONER_TYPE,
    schemas::PARAMETER_TYPE,
    schemas::WORKSPACE_PRESET_TYPE,
    schemas::WORKSPACE_TAGS_TYPE,
    schemas::SCRIPT_ORDER_TYPE,
];

/// Lowercase hex SHA-256, matching `JobContext::sha256_hex` in the bridge.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    use std::fmt::Write as _;
    let digest = <sha2::Sha256 as sha2::Digest>::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// `LIBREDEV_PARAMETER_<sha256hex(name)>` for a parameter name.
#[must_use]
pub fn parameter_env_name(name: &str) -> String {
    format!("LIBREDEV_PARAMETER_{}", sha256_hex(name))
}

/// `LIBREDEV_PARAMETER_PREVIOUS_<sha256hex(name)>` for monotonic checks.
#[must_use]
pub fn parameter_env_name_previous(name: &str) -> String {
    format!("LIBREDEV_PARAMETER_PREVIOUS_{}", sha256_hex(name))
}

/// Read `name`, treating the empty string as unset (the bridge injects some
/// job fields as empty strings during template import).
fn env_or(env: EnvLookup<'_>, name: &str, default: &str) -> String {
    env(name)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn truthy(value: Option<String>) -> bool {
    value.is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

fn uuid() -> Value {
    Value::Str(uuid::Uuid::new_v4().to_string())
}

/// Decode a JSON environment payload (`[...groups]`, `[{...roles}]`).
/// Unset or empty reads as an empty array; malformed JSON is a diagnostic.
fn json_env(
    env: EnvLookup<'_>,
    name: &str,
    attribute: &str,
    diagnostics: &mut Vec<pb::Diagnostic>,
) -> Option<Value> {
    let raw = env(name).filter(|value| !value.is_empty())?;
    match serde_json::from_str::<serde_json::Value>(&raw) {
        Ok(parsed) => Some(crate::msgpack::from_json(&parsed)),
        Err(error) => {
            diagnostics.push(error_diagnostic(
                format!("Invalid `{attribute}` environment value"),
                format!("{name} is not valid JSON: {error}."),
            ));
            None
        }
    }
}

/// Normalize one decoded RBAC role object to the canonical `{name, org_id}`
/// block shape.
fn rbac_role_object(entry: &Value) -> Value {
    let field = |key: &str| match entry.get(key) {
        Some(Value::Str(value)) => Value::Str(value.clone()),
        Some(value) if !value.is_null() => Value::Str(coerce_string(value)),
        _ => Value::Str(String::new()),
    };
    Value::object([("name", field("name")), ("org_id", field("org_id"))])
}

/// Best-effort cty-string coercion for values arriving in non-string types
/// (numbers and booleans round-trip; everything else uses its debug shape).
#[must_use]
pub fn coerce_string(value: &Value) -> String {
    match value {
        Value::Str(value) => value.clone(),
        Value::Bool(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::Uint(value) => value.to_string(),
        Value::F64(value) if value.fract() == 0.0 => {
            #[allow(clippy::cast_possible_truncation)]
            // fract()==0 keeps the cast exact for state-scale numbers
            let integral = *value as i128;
            integral.to_string()
        }
        Value::F64(value) => value.to_string(),
        other => format!("{other:?}"),
    }
}

/// Map the Rust platform constants to the libredev agent enums of spec 20
/// section 3.2 (`GOOS`/`GOARCH` in the reference provider; Rust already
/// reports `macos`, and `x86_64/aarch64/arm` normalize to amd64/arm64/armv7,
/// the same 32-bit-ARM correction the reference applies).
#[must_use]
pub fn provisioner_platform(os: &str, arch: &str) -> (String, String) {
    let mapped_arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "armv7",
        other => other,
    };
    (os.to_owned(), mapped_arch.to_owned())
}

/// The diagnostic for a data source type that is not implemented: the
/// honest one for the deferred spec types, a plain unknown-type one for
/// everything else.
fn unsupported_data_source_diagnostic(type_name: &str) -> pb::Diagnostic {
    if crate::unsupported::UNSUPPORTED_DATA_SOURCES.contains(&type_name) {
        return crate::unsupported::data_source_diagnostic(type_name);
    }
    error_diagnostic(
        format!("Unsupported data source type `{type_name}`"),
        format!(
            "the libredev provider implements the data sources {}; `{type_name}` is not a \
             libredev data source type",
            IMPLEMENTED_TYPES.join(", ")
        ),
    )
}

/// Read one implemented data source into its canonical state object.
///
/// # Errors
///
/// Returns error diagnostics when a config or injected environment value is
/// unusable (unknown inputs, malformed JSON, failed parameter validation).
pub fn read(
    type_name: &str,
    config: &Value,
    provider_url: Option<&str>,
    env: EnvLookup<'_>,
    platform: (&str, &str),
) -> Result<Value, Vec<pb::Diagnostic>> {
    match type_name {
        schemas::WORKSPACE_TYPE => Ok(read_workspace(provider_url, env)),
        schemas::WORKSPACE_OWNER_TYPE => read_workspace_owner(env),
        schemas::PROVISIONER_TYPE => Ok(read_provisioner(platform)),
        schemas::PARAMETER_TYPE => read_parameter(config, env),
        schemas::WORKSPACE_PRESET_TYPE => read_preset(config),
        schemas::WORKSPACE_TAGS_TYPE => read_workspace_tags(config),
        schemas::SCRIPT_ORDER_TYPE => read_script_order(config),
        other => Err(vec![unsupported_data_source_diagnostic(other)]),
    }
}

fn parse_workspace_tags(config: &Value) -> Result<Value, Vec<pb::Diagnostic>> {
    let mut diagnostics = Vec::new();
    let mut tags: Vec<(String, Value)> = match config.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Map(entries)) => entries
            .iter()
            .map(|(key, value)| {
                if matches!(value, Value::Unknown) {
                    invalid(
                        &mut diagnostics,
                        "tags",
                        format!("Unknown workspace tag {key:?}"),
                        "workspace tag values must be known at data source read time.".to_owned(),
                    );
                    (key.clone(), Value::Null)
                } else if matches!(value, Value::Null) {
                    (key.clone(), Value::Str(String::new()))
                } else {
                    (key.clone(), Value::Str(coerce_string(value)))
                }
            })
            .collect(),
        Some(other) => {
            invalid(
                &mut diagnostics,
                "tags",
                "Invalid `tags` value".to_owned(),
                format!("`tags` must be a map of strings, got {other:?}."),
            );
            Vec::new()
        }
    };
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    tags.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(Value::Map(tags))
}

/// Echo workspace tags into canonical data-source state.
///
/// # Errors
///
/// Returns an attribute diagnostic for a non-map or unknown tag value.
pub fn read_workspace_tags(config: &Value) -> Result<Value, Vec<pb::Diagnostic>> {
    let tags = parse_workspace_tags(config)?;
    Ok(Value::object([("id", uuid()), ("tags", tags)]))
}

fn script_order_string_list(
    block: &Value,
    key: &'static str,
    index: usize,
    diagnostics: &mut Vec<pb::Diagnostic>,
) -> Vec<String> {
    match block.get(key) {
        Some(Value::Array(items)) => {
            let mut values = Vec::with_capacity(items.len());
            for (item_index, item) in items.iter().enumerate() {
                match item {
                    Value::Str(value) if !value.is_empty() => values.push(value.clone()),
                    Value::Unknown => invalid(
                        diagnostics,
                        key,
                        format!("Unknown `{key}` selector"),
                        format!("rule {index} selector {item_index} must be known at read time."),
                    ),
                    other => invalid(
                        diagnostics,
                        key,
                        format!("Invalid `{key}` selector"),
                        format!(
                            "rule {index} selector {item_index} must be a non-empty string, got {other:?}."
                        ),
                    ),
                }
            }
            if values.is_empty() {
                invalid(
                    diagnostics,
                    key,
                    format!("Missing `{key}` selectors"),
                    format!("rule {index} must select at least one script."),
                );
            }
            values
        }
        Some(Value::Unknown) => {
            invalid(
                diagnostics,
                key,
                format!("Unknown `{key}` value"),
                format!("rule {index} selectors must be known at read time."),
            );
            Vec::new()
        }
        other => {
            invalid(
                diagnostics,
                key,
                format!("Missing or invalid `{key}` value"),
                format!("rule {index} requires a list of script selectors, got {other:?}."),
            );
            Vec::new()
        }
    }
}

fn parse_script_order_rules(config: &Value) -> Result<Vec<Value>, Vec<pb::Diagnostic>> {
    let mut diagnostics = Vec::new();
    let rules = match config.get("rule") {
        Some(Value::Array(rules)) => rules.clone(),
        Some(Value::Unknown) => {
            return Err(vec![error_diagnostic(
                "Unknown `rule` value".to_owned(),
                "script-order rules must be known at data source read time.".to_owned(),
            )]);
        }
        other => {
            return Err(vec![error_diagnostic(
                "Missing or invalid `rule` blocks".to_owned(),
                format!("expected a list of rule blocks, got {other:?}."),
            )]);
        }
    };
    if rules.is_empty() {
        return Err(vec![error_diagnostic(
            "Missing `rule` blocks".to_owned(),
            "declare at least one script-order rule.".to_owned(),
        )]);
    }
    let mut echoed = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        if !matches!(rule, Value::Map(_)) {
            invalid(
                &mut diagnostics,
                "rule",
                "Invalid `rule` block".to_owned(),
                format!("rule {index} must be an object, got {rule:?}."),
            );
            continue;
        }
        let run = script_order_string_list(rule, "run", index, &mut diagnostics);
        let after = script_order_string_list(rule, "after", index, &mut diagnostics);
        let requires = match rule.get("requires") {
            None | Some(Value::Null) => "success".to_owned(),
            Some(Value::Str(value)) if value.is_empty() || value == "success" => {
                "success".to_owned()
            }
            Some(Value::Str(value)) if value == "completion" => value.clone(),
            Some(other) => {
                invalid(
                    &mut diagnostics,
                    "requires",
                    "Invalid `requires` value".to_owned(),
                    format!("rule {index} requires `success` or `completion`, got {other:?}."),
                );
                "success".to_owned()
            }
        };
        let phase = match rule.get("phase") {
            None | Some(Value::Null) => String::new(),
            Some(Value::Str(value))
                if value.is_empty() || matches!(value.as_str(), "start" | "stop") =>
            {
                value.clone()
            }
            Some(other) => {
                invalid(
                    &mut diagnostics,
                    "phase",
                    "Invalid `phase` value".to_owned(),
                    format!("rule {index} phase must be `start` or `stop`, got {other:?}."),
                );
                String::new()
            }
        };
        echoed.push(Value::object(
            schemas::SCRIPT_ORDER_RULE_ATTRIBUTES.iter().map(|key| {
                let value = match *key {
                    "run" => Value::Array(run.iter().cloned().map(Value::Str).collect()),
                    "after" => Value::Array(after.iter().cloned().map(Value::Str).collect()),
                    "requires" => Value::Str(requires.clone()),
                    "phase" => Value::Str(phase.clone()),
                    other => unreachable!("undeclared script-order attribute {other}"),
                };
                (*key, value)
            }),
        ));
    }
    if diagnostics.is_empty() {
        Ok(echoed)
    } else {
        Err(diagnostics)
    }
}

/// Echo script-order rules without sorting or dropping selectors. The bridge's
/// extractor resolves them into dependency edges and validates cross-agent or
/// conflicting rules.
///
/// # Errors
///
/// Returns diagnostics for missing rules, invalid selectors, phases, or
/// prerequisite requirements.
pub fn read_script_order(config: &Value) -> Result<Value, Vec<pb::Diagnostic>> {
    let rules = parse_script_order_rules(config)?;
    Ok(Value::object([
        ("id", uuid()),
        ("rule", Value::Array(rules)),
    ]))
}

/// `libredev_workspace`: everything comes from `LIBREDEV_WORKSPACE_*` plus
/// the configured access URL. Template id/name/version are lenient (empty
/// when uninjected): during template import the reference errors only when
/// a build id proves this is a real build, and the daemon metadata today
/// carries no version *name* at all, so a hard requirement would fail every
/// build on a wiring gap the provider cannot see past.
#[must_use]
pub fn read_workspace(provider_url: Option<&str>, env: EnvLookup<'_>) -> Value {
    let transition = env_or(env, "LIBREDEV_WORKSPACE_TRANSITION", "start");
    let start_count = i64::from(transition == "start");
    let access_url = provider_url
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| env("LIBREDEV_AGENT_URL").filter(|value| !value.is_empty()))
        .or_else(|| env("LIBREDEV_URL").filter(|value| !value.is_empty()))
        .unwrap_or_default();
    let access_port = match url::Url::parse(&access_url) {
        Ok(parsed) => i64::from(parsed.port_or_known_default().unwrap_or(0)),
        Err(_) => 0,
    };
    let is_prebuild_claim = truthy(env("LIBREDEV_WORKSPACE_IS_PREBUILD_CLAIM"));
    // A claim implies the prebuild completed: the flags and the count stay
    // mutually consistent exactly like the reference read.
    let is_prebuild = truthy(env("LIBREDEV_WORKSPACE_IS_PREBUILD")) && !is_prebuild_claim;
    Value::object(schemas::WORKSPACE_ATTRIBUTES.iter().map(|name| {
        let value = match *name {
            "id" => Value::Str(env_or(
                env,
                "LIBREDEV_WORKSPACE_ID",
                &uuid::Uuid::new_v4().to_string(),
            )),
            "name" => Value::Str(env_or(env, "LIBREDEV_WORKSPACE_NAME", "default")),
            "transition" => Value::Str(transition.clone()),
            "start_count" => Value::Int(start_count),
            "access_url" => Value::Str(access_url.clone()),
            "access_port" => Value::Int(access_port),
            "template_id" => Value::Str(env_or(env, "LIBREDEV_WORKSPACE_TEMPLATE_ID", "")),
            "template_name" => Value::Str(env_or(env, "LIBREDEV_WORKSPACE_TEMPLATE_NAME", "")),
            "template_version" => {
                Value::Str(env_or(env, "LIBREDEV_WORKSPACE_TEMPLATE_VERSION", ""))
            }
            "is_prebuild" => Value::Bool(is_prebuild),
            "is_prebuild_claim" => Value::Bool(is_prebuild_claim),
            "prebuild_count" => Value::Int(i64::from(is_prebuild)),
            other => unreachable!("undeclared workspace attribute {other}"),
        };
        (*name, value)
    }))
}

/// `libredev_workspace_owner`: `LIBREDEV_WORKSPACE_OWNER_*` with the
/// reference's placeholder defaults for the identity triple.
///
/// # Errors
///
/// Returns a diagnostic when the injected groups or RBAC-role JSON is
/// malformed.
pub fn read_workspace_owner(env: EnvLookup<'_>) -> Result<Value, Vec<pb::Diagnostic>> {
    let mut diagnostics = Vec::new();
    let groups = json_env(
        env,
        "LIBREDEV_WORKSPACE_OWNER_GROUPS",
        "groups",
        &mut diagnostics,
    )
    .unwrap_or_else(|| Value::Array(Vec::new()));
    let roles = json_env(
        env,
        "LIBREDEV_WORKSPACE_OWNER_RBAC_ROLES",
        "rbac_roles",
        &mut diagnostics,
    );
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    let rbac_roles = match roles {
        Some(Value::Array(entries)) => {
            Value::Array(entries.iter().map(rbac_role_object).collect::<Vec<_>>())
        }
        Some(Value::Null) | None => Value::Array(Vec::new()),
        Some(other) => {
            return Err(vec![error_diagnostic(
                "Invalid `rbac_roles` environment value".to_owned(),
                format!("LIBREDEV_WORKSPACE_OWNER_RBAC_ROLES must be a JSON array, got {other:?}."),
            )]);
        }
    };
    let mut state: Vec<(String, Value)> = schemas::WORKSPACE_OWNER_ATTRIBUTES
        .iter()
        .map(|name| {
            let value = match *name {
                "id" => Value::Str(env_or(
                    env,
                    "LIBREDEV_WORKSPACE_OWNER_ID",
                    &uuid::Uuid::new_v4().to_string(),
                )),
                "name" => Value::Str(env_or(env, "LIBREDEV_WORKSPACE_OWNER", "default")),
                "full_name" => Value::Str(env_or(env, "LIBREDEV_WORKSPACE_OWNER_NAME", "default")),
                "email" => Value::Str(env_or(
                    env,
                    "LIBREDEV_WORKSPACE_OWNER_EMAIL",
                    "default@example.com",
                )),
                "login_type" => Value::Str(env_or(env, "LIBREDEV_WORKSPACE_OWNER_LOGIN_TYPE", "")),
                "ssh_public_key" => {
                    Value::Str(env_or(env, "LIBREDEV_WORKSPACE_OWNER_SSH_PUBLIC_KEY", ""))
                }
                "ssh_private_key" => {
                    Value::Str(env_or(env, "LIBREDEV_WORKSPACE_OWNER_SSH_PRIVATE_KEY", ""))
                }
                "session_token" => {
                    Value::Str(env_or(env, "LIBREDEV_WORKSPACE_OWNER_SESSION_TOKEN", ""))
                }
                "oidc_access_token" => Value::Str(env_or(
                    env,
                    "LIBREDEV_WORKSPACE_OWNER_OIDC_ACCESS_TOKEN",
                    "",
                )),
                "groups" => groups.clone(),
                other => unreachable!("undeclared owner attribute {other}"),
            };
            ((*name).to_owned(), value)
        })
        .collect();
    state.push(("rbac_roles".to_owned(), rbac_roles));
    Ok(Value::Map(state))
}

/// `libredev_provisioner`: the host platform, from the provider process
/// constants (the plugin runs where the daemon runs).
#[must_use]
pub fn read_provisioner(platform: (&str, &str)) -> Value {
    let (os, arch) = provisioner_platform(platform.0, platform.1);
    Value::object(schemas::PROVISIONER_ATTRIBUTES.iter().map(|name| {
        let value = match *name {
            "id" => uuid(),
            "os" => Value::Str(os.clone()),
            "arch" => Value::Str(arch.clone()),
            other => unreachable!("undeclared provisioner attribute {other}"),
        };
        (*name, value)
    }))
}

/// Accepted parameter `type` values (spec 20 sections 3.3 and 5.6).
pub const PARAMETER_TYPES: &[&str] = &["string", "number", "bool", "list(string)"];

/// Accepted `form_type` values. These are the bridge's names
/// (`libredev_provisioner_terraform::params::FORM_TYPES`), which rename the
/// reference provider's `tag-select`/`multi-select` to `tagselect` and
/// `multiselect`; the resolved value lands in the stored JSON Schema, so
/// both sides must speak the same spelling.
pub const FORM_TYPES: &[&str] = &[
    "radio",
    "dropdown",
    "input",
    "textarea",
    "slider",
    "checkbox",
    "switch",
    "tagselect",
    "multiselect",
];

const MONOTONIC_INCREASING: &str = "increasing";
const MONOTONIC_DECREASING: &str = "decreasing";

/// The reference `formTypeTruthTable` with libredev form names: for each
/// (`type`, options present), the allowed form types, first entry default.
fn allowed_forms(type_str: &str, has_options: bool) -> &'static [&'static str] {
    match (type_str, has_options) {
        ("string" | "number" | "bool", true) => &["radio", "dropdown"],
        ("string", false) => &["input", "textarea"],
        ("number", false) => &["input", "slider"],
        ("bool", false) => &["checkbox", "switch"],
        ("list(string)", true) => &["radio", "multiselect"],
        ("list(string)", false) => &["tagselect"],
        _ => &[],
    }
}

/// Resolve the truth table exactly like the reference `ValidateFormType`:
/// unset resolves to the type's default widget, anything outside the
/// allowed set fails, and `multiselect` validates option values as plain
/// strings while the parameter value stays `list(string)`.
fn resolve_form_type<'a>(
    type_str: &'a str,
    option_count: usize,
    specified: &str,
) -> Result<(&'a str, String), String> {
    let allowed = allowed_forms(type_str, option_count > 0);
    if allowed.is_empty() {
        return Err(format!(
            "\"type\" attribute={type_str:?} is not supported, choose one of {}",
            PARAMETER_TYPES.join(", ")
        ));
    }
    let resolved = if specified.is_empty() {
        allowed[0]
    } else {
        specified
    };
    if !allowed.contains(&resolved) {
        return Err(format!(
            "\"form_type\" attribute={resolved:?} is not supported for \"type\"={type_str:?}, \
             choose one of {}",
            allowed.join(", ")
        ));
    }
    if type_str == "list(string)" && resolved == "multiselect" {
        return Ok(("string", resolved.to_owned()));
    }
    Ok((type_str, resolved.to_owned()))
}

/// Go `strconv.ParseBool` accepts these spellings; the reference coerces
/// `bool` parameter values with it, so mirror the acceptance set.
fn parse_bool_loose(value: &str) -> bool {
    matches!(
        value,
        "1" | "t" | "T" | "TRUE" | "true" | "True" | "0" | "f" | "F" | "FALSE" | "false" | "False"
    )
}

fn parse_string_list(value: &str) -> Result<Vec<String>, String> {
    serde_json::from_str::<Vec<String>>(value)
        .map_err(|_| format!("value {value:?} is not a valid list of strings"))
}

/// Type conformance of a resolved value (reference `valueIsType`).
fn value_is_type(type_str: &str, value: &str) -> Result<(), String> {
    match type_str {
        "number" => value
            .parse::<f64>()
            .map(|_| ())
            .map_err(|_| format!("{value:?} is not a number")),
        "bool" => {
            if parse_bool_loose(value) {
                Ok(())
            } else {
                Err(format!("{value:?} is not a bool"))
            }
        }
        "list(string)" => parse_string_list(value).map(|_| ()),
        "string" => Ok(()),
        other => Err(format!("invalid type {other:?}")),
    }
}

fn render_error(template: &str, min: i64, max: i64, value: &str) -> String {
    template
        .replace("{min}", &min.to_string())
        .replace("{max}", &max.to_string())
        .replace("{value}", value)
}

/// One parsed `validation` block (reference `Validation`).
#[derive(Clone)]
struct ValidationSpec {
    min: i64,
    min_disabled: bool,
    max: i64,
    max_disabled: bool,
    monotonic: String,
    regex: String,
    error: String,
}

impl ValidationSpec {
    /// Enforce the block against a value (reference `Validation.Valid`).
    fn valid(&self, value: &str, previous: Option<&String>) -> Result<(), String> {
        match self.monotonic.as_str() {
            "" | MONOTONIC_INCREASING | MONOTONIC_DECREASING => {}
            other => {
                return Err(format!(
                    "number monotonicity can be either {MONOTONIC_INCREASING:?} or \
                     {MONOTONIC_DECREASING:?}, got {other:?}"
                ));
            }
        }
        match self.number(value) {
            Order::NotANumber => {
                return Err(self.rendered_or(value, format!("value {value:?} is not a number")));
            }
            Order::Below => {
                let number = value.parse::<i64>().unwrap_or_default();
                return Err(self.rendered_or(
                    value,
                    format!("value {number} is less than the minimum {}", self.min),
                ));
            }
            Order::Above => {
                let number = value.parse::<i64>().unwrap_or_default();
                return Err(self.rendered_or(
                    value,
                    format!("value {number} is more than the maximum {}", self.max),
                ));
            }
            Order::Within => {}
        }
        // A non-numeric previous value is tolerated (the reference refuses
        // to make the state unrepairable over it).
        if let Some(previous_num) = previous.and_then(|value| value.parse::<i64>().ok()) {
            let number = value.parse::<i64>().unwrap_or_default();
            if self.monotonic == MONOTONIC_INCREASING && number < previous_num {
                return Err(format!(
                    "parameter value '{number}' must be equal or greater than previous value: \
                     {previous_num}"
                ));
            }
            if self.monotonic == MONOTONIC_DECREASING && number > previous_num {
                return Err(format!(
                    "parameter value '{number}' must be equal or lower than previous value: \
                     {previous_num}"
                ));
            }
        }
        Ok(())
    }

    /// Enforce the cross-type guards (min/max/monotonic only on numbers,
    /// regex only on strings) for every type, plus the value rules of
    /// non-number types. The number range and monotonicity checks live in
    /// [`ValidationSpec::valid`], which the caller runs for number
    /// parameters.
    fn valid_other(&self, type_str: &str, value: &str) -> Result<(), String> {
        if type_str != "number" {
            if !self.min_disabled {
                return Err(format!("a min cannot be specified for a {type_str} type"));
            }
            if !self.max_disabled {
                return Err(format!("a max cannot be specified for a {type_str} type"));
            }
            if !self.monotonic.is_empty() {
                return Err(format!(
                    "monotonic validation can only be specified for number types, not \
                     {type_str} types"
                ));
            }
        }
        if type_str != "string" && !self.regex.is_empty() {
            return Err(format!("a regex cannot be specified for a {type_str} type"));
        }
        match type_str {
            "bool" => {
                if value == "true" || value == "false" {
                    Ok(())
                } else {
                    Err("boolean value can be either \"true\" or \"false\"".to_owned())
                }
            }
            "string" => {
                if self.regex.is_empty() {
                    return Ok(());
                }
                let pattern = regex::Regex::new(&self.regex)
                    .map_err(|error| format!("compile regex {:?}: {error}", self.regex))?;
                if self.error.is_empty() {
                    return Err("an error must be specified with a regex validation".to_owned());
                }
                if pattern.is_match(value) {
                    Ok(())
                } else {
                    Err(format!(
                        "{} (value {value:?} does not match {:?})",
                        self.error, self.regex
                    ))
                }
            }
            "number" => Ok(()),
            "list(string)" => parse_string_list(value).map(|_| ()),
            other => Err(format!("invalid type {other:?}")),
        }
    }

    fn number(&self, value: &str) -> Order {
        let Ok(number) = value.parse::<i64>() else {
            return Order::NotANumber;
        };
        if !self.min_disabled && number < self.min {
            return Order::Below;
        }
        if !self.max_disabled && number > self.max {
            return Order::Above;
        }
        Order::Within
    }

    fn rendered_or(&self, value: &str, fallback: String) -> String {
        if self.error.is_empty() {
            fallback
        } else {
            render_error(&self.error, self.min, self.max, value)
        }
    }
}

enum Order {
    NotANumber,
    Below,
    Above,
    Within,
}

/// Decoded pieces of a `libredev_parameter` config that the read needs.
struct ParameterConfig {
    name: String,
    display_name: Value,
    description: Value,
    icon: Value,
    styling: String,
    order: Value,
    type_str: String,
    form_type: String,
    mutable: bool,
    sensitive: bool,
    ephemeral: bool,
    default: Option<String>,
    options: Vec<Value>,
    validation: Option<ValidationSpec>,
    validation_echo: Value,
    option_echo: Value,
}

fn echo_option(option: &Value) -> Value {
    Value::object(schemas::PARAMETER_OPTION_ATTRIBUTES.iter().map(|key| {
        let value = option.get(key).cloned().unwrap_or(Value::Null);
        (*key, value)
    }))
}

/// Echo one `validation` block, filling the computed `min_disabled` and
/// `max_disabled` helpers from raw-config nullness (reference
/// `fixValidationResourceData`).
fn echo_validation(block: &Value) -> (ValidationSpec, Value) {
    let present = |key: &str| matches!(block.get(key), Some(value) if !value.is_null());
    let text = |key: &str| match block.get(key) {
        Some(Value::Str(value)) => value.clone(),
        Some(value) if !value.is_null() => coerce_string(value),
        _ => String::new(),
    };
    let spec = ValidationSpec {
        min: block.get("min").and_then(Value::as_i64).unwrap_or(0),
        min_disabled: !present("min"),
        max: block.get("max").and_then(Value::as_i64).unwrap_or(0),
        max_disabled: !present("max"),
        monotonic: text("monotonic"),
        regex: text("regex"),
        error: text("error"),
    };
    let echo = Value::object(schemas::PARAMETER_VALIDATION_ATTRIBUTES.iter().map(|key| {
        let value = match *key {
            "min_disabled" => Value::Bool(!present("min")),
            "max_disabled" => Value::Bool(!present("max")),
            other => block.get(other).cloned().unwrap_or(Value::Null),
        };
        (*key, value)
    }));
    (spec, echo)
}

/// Push an attribute-scoped config diagnostic.
fn invalid(
    diagnostics: &mut Vec<pb::Diagnostic>,
    attribute: &str,
    summary: String,
    detail: String,
) {
    diagnostics.push(attribute_diagnostic(summary, detail, attribute));
}

/// Decode a `libredev_parameter` config; every unusable attribute yields an
/// attribute-scoped diagnostic.
#[allow(clippy::too_many_lines)] // one attribute-per-match block mirrors the schema's field list
fn parse_parameter_config(config: &Value) -> Result<ParameterConfig, Vec<pb::Diagnostic>> {
    let mut diagnostics = Vec::new();
    let name = match config.get("name") {
        Some(Value::Str(name)) if !name.is_empty() => name.clone(),
        Some(Value::Unknown | Value::Null) | None => {
            invalid(
                &mut diagnostics,
                "name",
                "Missing required attribute `name`".to_owned(),
                "`name` must be a known, non-empty string.".to_owned(),
            );
            String::new()
        }
        Some(other) => {
            invalid(
                &mut diagnostics,
                "name",
                "Invalid `name` value".to_owned(),
                format!("`name` must be a string, got {other:?}."),
            );
            String::new()
        }
    };
    let mut type_str = "string".to_owned();
    match config.get("type") {
        None | Some(Value::Null) => {}
        Some(Value::Str(value)) if PARAMETER_TYPES.contains(&value.as_str()) => {
            type_str.clone_from(value);
        }
        Some(Value::Str(value)) => invalid(
            &mut diagnostics,
            "type",
            "Invalid `type` value".to_owned(),
            format!("{value:?} is not one of: {}.", PARAMETER_TYPES.join(", ")),
        ),
        Some(other) => invalid(
            &mut diagnostics,
            "type",
            "Invalid `type` value".to_owned(),
            format!("`type` must be a string, got {other:?}."),
        ),
    }
    let mut form_type = String::new();
    match config.get("form_type") {
        None | Some(Value::Null) => {}
        Some(Value::Str(value)) if value.is_empty() || FORM_TYPES.contains(&value.as_str()) => {
            form_type.clone_from(value);
        }
        Some(Value::Str(value)) => invalid(
            &mut diagnostics,
            "form_type",
            "Invalid `form_type` value".to_owned(),
            format!("{value:?} is not one of: {}.", FORM_TYPES.join(", ")),
        ),
        Some(other) => invalid(
            &mut diagnostics,
            "form_type",
            "Invalid `form_type` value".to_owned(),
            format!("`form_type` must be a string, got {other:?}."),
        ),
    }
    let mut boolean = |key: &str, default: bool| match config.get(key) {
        None | Some(Value::Null) => default,
        Some(Value::Bool(value)) => *value,
        Some(other) => {
            invalid(
                &mut diagnostics,
                key,
                format!("Invalid `{key}` value"),
                format!("`{key}` must be a boolean, got {other:?}."),
            );
            default
        }
    };
    // `mutable` defaults to true per spec 20 section 3.3, which also matches
    // the bridge's own default when the attribute is absent from state.
    let mutable = boolean("mutable", true);
    let sensitive = boolean("sensitive", false);
    let ephemeral = boolean("ephemeral", false);
    let default = match config.get("default") {
        None | Some(Value::Null) => None,
        Some(Value::Str(value)) => Some(value.clone()),
        Some(Value::Unknown) => {
            invalid(
                &mut diagnostics,
                "default",
                "Unknown `default` value".to_owned(),
                "`default` must be known at data source read time.".to_owned(),
            );
            None
        }
        Some(other) => Some(coerce_string(other)),
    };
    let options: Vec<Value> = match config.get("option") {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    for (index, option) in options.iter().enumerate() {
        for key in ["name", "value"] {
            if !matches!(option.get(key), Some(Value::Str(_))) {
                diagnostics.push(error_diagnostic(
                    format!("Missing required attribute `{key}`"),
                    format!("option block {index} must set `{key}`."),
                ));
            }
        }
    }
    let (validation, validation_echo) = match config.get("validation") {
        None | Some(Value::Null | Value::Array(_)) => {
            let items = match config.get("validation") {
                Some(Value::Array(items)) => items.as_slice(),
                _ => &[],
            };
            if items.len() > 1 {
                invalid(
                    &mut diagnostics,
                    "validation",
                    "Too many `validation` blocks".to_owned(),
                    "at most one `validation` block is allowed.".to_owned(),
                );
                (None, Value::Array(Vec::new()))
            } else {
                items.first().map(echo_validation).map_or(
                    (None, Value::Array(Vec::new())),
                    |(spec, echo)| {
                        // Nested blocks are lists in cty, so the echo of
                        // one block is a one-element array.
                        (Some(spec), Value::Array(vec![echo]))
                    },
                )
            }
        }
        Some(other) => {
            invalid(
                &mut diagnostics,
                "validation",
                "Invalid `validation` block".to_owned(),
                format!("`validation` must be a list of at most one block, got {other:?}."),
            );
            (None, Value::Array(Vec::new()))
        }
    };
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(ParameterConfig {
        name,
        display_name: config.get("display_name").cloned().unwrap_or(Value::Null),
        description: config.get("description").cloned().unwrap_or(Value::Null),
        icon: config.get("icon").cloned().unwrap_or(Value::Null),
        styling: match config.get("styling") {
            Some(Value::Str(value)) if !value.is_empty() => value.clone(),
            _ => "{}".to_owned(),
        },
        order: config.get("order").cloned().unwrap_or(Value::Null),
        type_str,
        form_type,
        mutable,
        sensitive,
        ephemeral,
        default,
        option_echo: Value::Array(options.iter().map(echo_option).collect()),
        options,
        validation,
        validation_echo,
    })
}

fn diagnostic_pack(
    mut diagnostics: Vec<pb::Diagnostic>,
    summary: String,
    detail: String,
    attribute: Option<&str>,
) -> Vec<pb::Diagnostic> {
    diagnostics.push(match attribute {
        Some(attribute) => attribute_diagnostic(summary, detail, attribute),
        None => error_diagnostic(summary, detail),
    });
    diagnostics
}

/// `libredev_parameter`: resolve the value from
/// `LIBREDEV_PARAMETER_<sha256hex(name)>` (else the declared default), then
/// run option membership, the `validation` block, monotonicity against
/// `LIBREDEV_PARAMETER_PREVIOUS_<sha256hex(name)>`, and the final type
/// check, in the reference read's order (spec 20 section 5.6).
///
/// # Errors
///
/// Returns the attribute-scoped diagnostics collected during parsing, or a
/// single diagnostic when the resolved value violates the validation block.
#[allow(clippy::too_many_lines)]
pub fn read_parameter(config: &Value, env: EnvLookup<'_>) -> Result<Value, Vec<pb::Diagnostic>> {
    let parameter = parse_parameter_config(config)?;
    let diagnostics: Vec<pb::Diagnostic> = Vec::new();
    if !parameter.mutable && parameter.ephemeral {
        return Err(diagnostic_pack(
            diagnostics,
            "Invalid `libredev_parameter` configuration".to_owned(),
            format!(
                "parameter {:?} can't be immutable and ephemeral",
                parameter.name
            ),
            None,
        ));
    }
    if parameter.default.is_none() && parameter.ephemeral {
        return Err(diagnostic_pack(
            diagnostics,
            "Invalid `libredev_parameter` configuration".to_owned(),
            format!(
                "ephemeral parameter {:?} requires the default property",
                parameter.name
            ),
            None,
        ));
    }
    let (option_type, form_type) = match resolve_form_type(
        &parameter.type_str,
        parameter.options.len(),
        &parameter.form_type,
    ) {
        Ok(resolved) => resolved,
        Err(detail) => {
            return Err(diagnostic_pack(
                diagnostics,
                "Invalid form_type for parameter".to_owned(),
                detail,
                Some("form_type"),
            ));
        }
    };

    // Option uniqueness and option value types (reference `ValidOptions`).
    let mut option_values: Vec<String> = Vec::new();
    let mut option_names: Vec<String> = Vec::new();
    for option in &parameter.options {
        let name = option
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let value = option
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if option_names.iter().any(|seen| seen == name) {
            return Err(diagnostic_pack(
                diagnostics,
                "Option names must be unique.".to_owned(),
                format!("multiple options found with the same name {name:?}"),
                None,
            ));
        }
        if option_values.iter().any(|seen| seen == value) {
            return Err(diagnostic_pack(
                diagnostics,
                "Option values must be unique.".to_owned(),
                format!("multiple options found with the same value {value:?}"),
                None,
            ));
        }
        if let Err(error) = value_is_type(option_type, value) {
            return Err(diagnostic_pack(
                diagnostics,
                format!("Option {name:?} with value={value:?} is not of type {option_type:?}"),
                error,
                None,
            ));
        }
        option_names.push(name.to_owned());
        option_values.push(value.to_owned());
    }

    // Value resolution: the injected env value beats the declared default
    // (spec 20 section 5.6). An env value *counts when empty*; only a
    // missing variable falls through to the default.
    let input = env(&parameter_env_name(&parameter.name));
    let previous = env(&parameter_env_name_previous(&parameter.name));
    let mut from_default = false;
    let resolved_value = match (input, &parameter.default) {
        (Some(input), _) => input,
        (None, Some(default)) => {
            from_default = true;
            default.clone()
        }
        // Reference parity: an unset value with no validation block reads
        // as the empty string and skips every check (the form still marks
        // the parameter required, because `optional` is false).
        (None, None) if parameter.validation.is_none() && option_values.is_empty() => String::new(),
        (None, None) => String::new(),
    };

    if parameter.validation.is_some()
        || !option_values.is_empty()
        || parameter.default.is_some()
        || env(&parameter_env_name(&parameter.name)).is_some()
    {
        if !option_values.is_empty() {
            let membership = if parameter.type_str == "list(string)" && option_type == "string" {
                match parse_string_list(&resolved_value) {
                    Ok(list) => {
                        let missing: Vec<String> = list
                            .into_iter()
                            .filter(|item| !option_values.iter().any(|known| known == item))
                            .collect();
                        if missing.is_empty() {
                            Ok(())
                        } else {
                            Err(format!(
                                "value {resolved_value:?} is not a valid option, values {:?} are \
                                 missing from the options",
                                missing.join(", ")
                            ))
                        }
                    }
                    Err(error) => Err(format!(
                        "when using list(string) type, value must be a json encoded list of \
                         strings: {error}"
                    )),
                }
            } else if option_values.iter().any(|known| known == &resolved_value) {
                Ok(())
            } else {
                let extra = if resolved_value.is_empty() {
                    ". The value is empty, did you forget to set it with a default or from user \
                     input?"
                } else {
                    ""
                };
                Err(format!(
                    "the value {resolved_value:?} must be defined as one of options{extra}"
                ))
            };
            if let Err(detail) = membership {
                let summary = format!(
                    "{} must be a valid option",
                    if from_default {
                        "Default value"
                    } else {
                        "Value"
                    }
                );
                return Err(diagnostic_pack(
                    diagnostics,
                    summary,
                    detail,
                    from_default.then_some("default"),
                ));
            }
        }
        if let Some(validation) = &parameter.validation {
            // Reference parity with `Validation.Valid` as one pass: the
            // cross-type guards (no min/max/monotonic outside numbers, no
            // regex outside strings) run for every type, then the type's own
            // value rules.
            let checked = validation
                .valid_other(&parameter.type_str, &resolved_value)
                .and_then(|()| {
                    if parameter.type_str == "number" {
                        validation.valid(&resolved_value, previous.as_ref())
                    } else {
                        value_is_type(&parameter.type_str, &resolved_value)
                            .map_err(|error| validation.rendered_or(&resolved_value, error))
                    }
                });
            if let Err(detail) = checked {
                let summary = format!(
                    "Invalid parameter {} according to 'validation' block",
                    if from_default {
                        "default value"
                    } else {
                        "value"
                    }
                );
                return Err(diagnostic_pack(
                    diagnostics,
                    summary,
                    detail,
                    from_default.then_some("default"),
                ));
            }
        }
        if let Err(error) = value_is_type(&parameter.type_str, &resolved_value) {
            return Err(diagnostic_pack(
                diagnostics,
                format!("Parameter value is not of type {:?}", parameter.type_str),
                error,
                None,
            ));
        }
    }

    let optional = parameter.default.is_some();
    let mut state: Vec<(String, Value)> = schemas::PARAMETER_ATTRIBUTES
        .iter()
        .map(|key| {
            let value = match *key {
                "id" => uuid(),
                "name" => Value::Str(parameter.name.clone()),
                "display_name" => parameter.display_name.clone(),
                "description" => parameter.description.clone(),
                "type" => Value::Str(parameter.type_str.clone()),
                "form_type" => Value::Str(form_type.clone()),
                "styling" => Value::Str(parameter.styling.clone()),
                "mutable" => Value::Bool(parameter.mutable),
                "default" => parameter
                    .default
                    .as_ref()
                    .map_or(Value::Null, |value| Value::Str(value.clone())),
                "icon" => parameter.icon.clone(),
                "sensitive" => Value::Bool(parameter.sensitive),
                "order" => parameter.order.clone(),
                "ephemeral" => Value::Bool(parameter.ephemeral),
                "optional" => Value::Bool(optional),
                "value" => Value::Str(resolved_value.clone()),
                other => unreachable!("undeclared parameter attribute {other}"),
            };
            ((*key).to_owned(), value)
        })
        .collect();
    state.push(("option".to_owned(), parameter.option_echo));
    state.push(("validation".to_owned(), parameter.validation_echo));
    Ok(Value::Map(state))
}

/// One parsed `prebuild` nested block of a preset (spec 20 section 5.5).
#[derive(Clone, Default)]
struct PrebuildConfig {
    instances: i64,
    expiration_policy: String,
    scheduling: String,
}

/// Decoded `libredev_workspace_preset` config. The read is a pure echo: a
/// preset is a declaration the bridge's import graph extraction reads back
/// out of the plan (spec 22 preset import), so the state must be the config
/// itself plus the honest-empty `last_run_at` (runtime state deferred).
struct PresetConfig {
    name: String,
    description: String,
    icon: String,
    preset_default: bool,
    parameters: Vec<(String, String)>,
    prebuild: Option<PrebuildConfig>,
}

/// Read an optional string attribute; unknown values fail because a preset
/// must be fully known for the import graph to extract it.
fn preset_string(config: &Value, key: &str, diagnostics: &mut Vec<pb::Diagnostic>) -> String {
    match config.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::Str(value)) => value.clone(),
        Some(Value::Unknown) => {
            invalid(
                diagnostics,
                key,
                format!("Unknown `{key}` value"),
                format!("`{key}` must be known at preset read time (no resource references)."),
            );
            String::new()
        }
        Some(other) => coerce_string(other),
    }
}

/// Decode a `libredev_workspace_preset` config; every unusable attribute
/// yields an attribute-scoped diagnostic.
fn parse_preset_config(config: &Value) -> Result<PresetConfig, Vec<pb::Diagnostic>> {
    let mut diagnostics = Vec::new();
    let name = match config.get("name") {
        Some(Value::Str(name)) if !name.is_empty() => name.clone(),
        Some(Value::Unknown | Value::Null) | None => {
            invalid(
                &mut diagnostics,
                "name",
                "Missing required attribute `name`".to_owned(),
                "`name` must be a known, non-empty string.".to_owned(),
            );
            String::new()
        }
        Some(Value::Str(_)) => {
            invalid(
                &mut diagnostics,
                "name",
                "Missing required attribute `name`".to_owned(),
                "`name` must not be empty.".to_owned(),
            );
            String::new()
        }
        Some(other) => {
            invalid(
                &mut diagnostics,
                "name",
                "Invalid `name` value".to_owned(),
                format!("`name` must be a string, got {other:?}."),
            );
            String::new()
        }
    };
    let description = preset_string(config, "description", &mut diagnostics);
    let icon = preset_string(config, "icon", &mut diagnostics);
    let preset_default = match config.get("default") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(other) => {
            invalid(
                &mut diagnostics,
                "default",
                "Invalid `default` value".to_owned(),
                format!("`default` must be a boolean, got {other:?}."),
            );
            false
        }
    };
    let parameters = match config.get("parameters") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Map(entries)) => {
            let mut pairs = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                match value {
                    Value::Str(value) => pairs.push((key.clone(), value.clone())),
                    Value::Unknown => invalid(
                        &mut diagnostics,
                        "parameters",
                        format!("Unknown value for preset parameter {key:?}"),
                        "preset parameter values must be known at read time.".to_owned(),
                    ),
                    other => pairs.push((key.clone(), coerce_string(other))),
                }
            }
            pairs.sort();
            pairs
        }
        Some(other) => {
            invalid(
                &mut diagnostics,
                "parameters",
                "Invalid `parameters` value".to_owned(),
                format!("`parameters` must be a map of strings, got {other:?}."),
            );
            Vec::new()
        }
    };
    let prebuild = match config.get("prebuild") {
        None | Some(Value::Null) => None,
        // Nested blocks decode as cty lists; `max_items = 1` bounds them.
        Some(Value::Array(items)) if items.len() > 1 => {
            invalid(
                &mut diagnostics,
                "prebuild",
                "Too many `prebuild` blocks".to_owned(),
                "at most one `prebuild` block is allowed.".to_owned(),
            );
            None
        }
        Some(Value::Array(items)) => items
            .first()
            .and_then(|item| parse_prebuild(item, &mut diagnostics)),
        Some(other @ Value::Map(_)) => parse_prebuild(other, &mut diagnostics),
        Some(other) => {
            invalid(
                &mut diagnostics,
                "prebuild",
                "Invalid `prebuild` block".to_owned(),
                format!("`prebuild` must be a block, got {other:?}."),
            );
            None
        }
    };
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    Ok(PresetConfig {
        name,
        description,
        icon,
        preset_default,
        parameters,
        prebuild,
    })
}

fn parse_prebuild(block: &Value, diagnostics: &mut Vec<pb::Diagnostic>) -> Option<PrebuildConfig> {
    let instances = match block.get("instances") {
        None | Some(Value::Null) => 0,
        Some(value) => match value.as_i64() {
            Some(instances) if instances >= 0 => instances,
            Some(instances) => {
                invalid(
                    diagnostics,
                    "instances",
                    "Invalid `instances` value".to_owned(),
                    format!("`instances` must not be negative, got {instances}."),
                );
                0
            }
            None => {
                invalid(
                    diagnostics,
                    "instances",
                    "Invalid `instances` value".to_owned(),
                    format!("`instances` must be a whole number, got {value:?}."),
                );
                0
            }
        },
    };
    Some(PrebuildConfig {
        instances,
        expiration_policy: preset_string(block, "expiration_policy", diagnostics),
        scheduling: preset_string(block, "scheduling", diagnostics),
    })
}

/// `libredev_workspace_preset`: echo the declaration into canonical state.
/// Parameter-name membership against `libredev_parameter` blocks is enforced
/// by the bridge's import extraction (it sees the whole plan; a single data
/// source read cannot).
///
/// # Errors
///
/// Returns the attribute-scoped diagnostics collected during parsing.
pub fn read_preset(config: &Value) -> Result<Value, Vec<pb::Diagnostic>> {
    let preset = parse_preset_config(config)?;
    let prebuild_echo = preset.prebuild.as_ref().map_or_else(
        || Value::Array(Vec::new()),
        |prebuild| {
            Value::Array(vec![Value::object(
                schemas::PRESET_PREBUILD_ATTRIBUTES.iter().map(|key| {
                    let value = match *key {
                        "instances" => Value::Int(prebuild.instances),
                        "expiration_policy" => Value::Str(prebuild.expiration_policy.clone()),
                        "scheduling" => Value::Str(prebuild.scheduling.clone()),
                        other => unreachable!("undeclared prebuild attribute {other}"),
                    };
                    (*key, value)
                }),
            )])
        },
    );
    let mut state: Vec<(String, Value)> = schemas::PRESET_ATTRIBUTES
        .iter()
        .map(|key| {
            let value = match *key {
                "id" => uuid(),
                "name" => Value::Str(preset.name.clone()),
                "description" => Value::Str(preset.description.clone()),
                "icon" => Value::Str(preset.icon.clone()),
                "default" => Value::Bool(preset.preset_default),
                "parameters" => Value::Map(
                    preset
                        .parameters
                        .iter()
                        .map(|(name, value)| (name.clone(), Value::Str(value.clone())))
                        .collect(),
                ),
                "last_run_at" => Value::Map(Vec::new()),
                other => unreachable!("undeclared preset attribute {other}"),
            };
            ((*key).to_owned(), value)
        })
        .collect();
    state.push(("prebuild".to_owned(), prebuild_echo));
    Ok(Value::Map(state))
}

/// Static checks for `ValidateDataResourceConfig`. Implemented data sources
/// get their config checks; deferred and unknown types get the honest
/// unsupported-type diagnostic (runtime checks live in [`read`]).
#[must_use]
pub fn validate(type_name: &str, config: &Value) -> Vec<pb::Diagnostic> {
    if type_name == schemas::PARAMETER_TYPE {
        return parse_parameter_config(config).err().unwrap_or_default();
    }
    if type_name == schemas::WORKSPACE_PRESET_TYPE {
        return parse_preset_config(config).err().unwrap_or_default();
    }
    if type_name == schemas::WORKSPACE_TAGS_TYPE {
        return parse_workspace_tags(config).err().unwrap_or_default();
    }
    if type_name == schemas::SCRIPT_ORDER_TYPE {
        return parse_script_order_rules(config).err().unwrap_or_default();
    }
    if IMPLEMENTED_TYPES.contains(&type_name) {
        return Vec::new();
    }
    vec![unsupported_data_source_diagnostic(type_name)]
}

#[cfg(test)]
mod tests {
    use super::{
        FORM_TYPES, PARAMETER_TYPES, coerce_string, parameter_env_name,
        parameter_env_name_previous, provisioner_platform, read_parameter, read_preset,
        read_provisioner, read_script_order, read_workspace, read_workspace_owner,
        read_workspace_tags, resolve_form_type, sha256_hex, validate,
    };
    use crate::msgpack::Value;
    use crate::schemas;

    pub(super) fn fake_env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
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
    fn workspace_tags_and_script_order_reads_preserve_declarations() {
        let tags = Value::object([(
            "tags",
            Value::Map(vec![
                ("region".to_owned(), Value::Str("eu".to_owned())),
                ("debug".to_owned(), Value::Bool(true)),
            ]),
        )]);
        let state = read_workspace_tags(&tags).expect("tags read");
        assert_eq!(
            state
                .get("tags")
                .and_then(|tags| tags.get("debug"))
                .and_then(Value::as_str),
            Some("true")
        );
        assert!(state.get("id").and_then(Value::as_str).is_some());

        let config = Value::object([(
            "rule",
            Value::Array(vec![Value::object([
                (
                    "run",
                    Value::Array(vec![Value::Str("libredev_script.build".to_owned())]),
                ),
                (
                    "after",
                    Value::Array(vec![Value::Str("libredev_script.clone".to_owned())]),
                ),
                ("requires", Value::Str("completion".to_owned())),
                ("phase", Value::Str("start".to_owned())),
            ])]),
        )]);
        assert_eq!(validate(schemas::SCRIPT_ORDER_TYPE, &config).len(), 0);
        let state = read_script_order(&config).expect("script order read");
        let rules = match state.get("rule") {
            Some(Value::Array(rules)) => rules,
            other => panic!("rules must be a list, got {other:?}"),
        };
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].get("requires").and_then(Value::as_str),
            Some("completion")
        );
        let run = match rules[0].get("run") {
            Some(Value::Array(items)) => &items[0],
            other => panic!("run must be a list, got {other:?}"),
        };
        assert_eq!(run.as_str(), Some("libredev_script.build"));

        let invalid = Value::object([(
            "rule",
            Value::Array(vec![Value::object([
                ("run", Value::Array(Vec::new())),
                ("after", Value::Array(vec![Value::Str("x".to_owned())])),
                ("requires", Value::Str("sometimes".to_owned())),
            ])]),
        )]);
        assert_ne!(validate(schemas::SCRIPT_ORDER_TYPE, &invalid).len(), 0);
    }

    #[test]
    fn parameter_env_names_match_the_bridge_hashes() {
        // Hashes produced by `JobContext::parameter_env_name` in the bridge
        // (crates/libredev-provisioner-terraform/tests/bridge_tests.rs).
        assert_eq!(
            parameter_env_name("cpus"),
            format!("LIBREDEV_PARAMETER_{}", sha256_hex("cpus"))
        );
        // sha256("") and sha256("a") are well-known vectors.
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("a"),
            "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
        );
        assert!(parameter_env_name_previous("image").starts_with("LIBREDEV_PARAMETER_PREVIOUS_"));
    }

    #[test]
    fn workspace_read_resolves_injected_environment() {
        let lookup = fake_env(&[
            ("LIBREDEV_WORKSPACE_TRANSITION", "start"),
            ("LIBREDEV_WORKSPACE_NAME", "dev"),
            (
                "LIBREDEV_WORKSPACE_ID",
                "0196e2c0-0000-7000-8000-000000000001",
            ),
            ("LIBREDEV_WORKSPACE_TEMPLATE_ID", "tpl-1"),
            ("LIBREDEV_WORKSPACE_TEMPLATE_NAME", "docker-local"),
            ("LIBREDEV_WORKSPACE_TEMPLATE_VERSION", "3"),
            ("LIBREDEV_AGENT_URL", "https://libredev.example.com:8443"),
        ]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace(None, env);
        assert_eq!(
            state.get("id").and_then(Value::as_str).unwrap(),
            "0196e2c0-0000-7000-8000-000000000001"
        );
        assert_eq!(state.get("name").and_then(Value::as_str), Some("dev"));
        assert_eq!(state.get("start_count"), Some(&Value::Int(1)));
        assert_eq!(
            state.get("access_url").and_then(Value::as_str),
            Some("https://libredev.example.com:8443")
        );
        assert_eq!(state.get("access_port"), Some(&Value::Int(8443)));
        assert_eq!(
            state.get("template_version").and_then(Value::as_str),
            Some("3")
        );
        assert_eq!(state.get("is_prebuild"), Some(&Value::Bool(false)));
        assert_eq!(state.get("prebuild_count"), Some(&Value::Int(0)));
    }

    #[test]
    fn workspace_read_defaults_like_the_reference() {
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace(None, env);
        assert_eq!(
            state.get("transition").and_then(Value::as_str),
            Some("start")
        );
        assert_eq!(state.get("name").and_then(Value::as_str), Some("default"));
        let id = state.get("id").and_then(Value::as_str).expect("id");
        uuid::Uuid::parse_str(id).expect("minted id is a uuid");
        assert_eq!(state.get("access_url").and_then(Value::as_str), Some(""));
        assert_eq!(state.get("access_port"), Some(&Value::Int(0)));
    }

    #[test]
    fn workspace_stop_and_prebuild_flags_follow_injected_truth() {
        let lookup = fake_env(&[
            ("LIBREDEV_WORKSPACE_TRANSITION", "stop"),
            ("LIBREDEV_URL", "http://127.0.0.1:3001"),
        ]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace(None, env);
        assert_eq!(state.get("start_count"), Some(&Value::Int(0)));
        assert_eq!(state.get("access_port"), Some(&Value::Int(3001)));

        let lookup = fake_env(&[("LIBREDEV_WORKSPACE_IS_PREBUILD", "true")]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace(None, env);
        assert_eq!(state.get("is_prebuild"), Some(&Value::Bool(true)));
        assert_eq!(state.get("prebuild_count"), Some(&Value::Int(1)));

        // A claim forces is_prebuild false and the count to zero.
        let lookup = fake_env(&[
            ("LIBREDEV_WORKSPACE_IS_PREBUILD", "true"),
            ("LIBREDEV_WORKSPACE_IS_PREBUILD_CLAIM", "true"),
        ]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace(None, env);
        assert_eq!(state.get("is_prebuild"), Some(&Value::Bool(false)));
        assert_eq!(state.get("is_prebuild_claim"), Some(&Value::Bool(true)));
        assert_eq!(state.get("prebuild_count"), Some(&Value::Int(0)));
    }

    #[test]
    fn owner_read_resolves_identity_and_json_lists() {
        let lookup = fake_env(&[
            ("LIBREDEV_WORKSPACE_OWNER", "alice"),
            (
                "LIBREDEV_WORKSPACE_OWNER_ID",
                "0196e2c0-0000-7000-8000-000000000002",
            ),
            ("LIBREDEV_WORKSPACE_OWNER_NAME", "Alice Example"),
            ("LIBREDEV_WORKSPACE_OWNER_EMAIL", "alice@example.com"),
            ("LIBREDEV_WORKSPACE_OWNER_LOGIN_TYPE", "password"),
            ("LIBREDEV_WORKSPACE_OWNER_GROUPS", r#"["Everyone","dev"]"#),
            (
                "LIBREDEV_WORKSPACE_OWNER_RBAC_ROLES",
                r#"[{"name":"template-admin","org_id":"org-1"}]"#,
            ),
            (
                "LIBREDEV_WORKSPACE_OWNER_SESSION_TOKEN",
                "ldv_session_token",
            ),
        ]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace_owner(env).expect("owner read");
        assert_eq!(state.get("name").and_then(Value::as_str), Some("alice"));
        assert_eq!(
            state.get("email").and_then(Value::as_str),
            Some("alice@example.com")
        );
        assert_eq!(
            state.get("login_type").and_then(Value::as_str),
            Some("password")
        );
        assert_eq!(
            state.get("groups"),
            Some(&Value::Array(vec![
                Value::Str("Everyone".into()),
                Value::Str("dev".into())
            ]))
        );
        let roles = state.get("rbac_roles").expect("rbac_roles");
        assert_eq!(
            roles,
            &Value::Array(vec![Value::object([
                ("name", Value::Str("template-admin".into())),
                ("org_id", Value::Str("org-1".into())),
            ])])
        );
    }

    #[test]
    fn owner_read_defaults_and_rejects_malformed_groups() {
        let lookup = fake_env(&[("LIBREDEV_WORKSPACE_OWNER_GROUPS", "")]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_workspace_owner(env).expect("owner read");
        assert_eq!(state.get("name").and_then(Value::as_str), Some("default"));
        assert_eq!(
            state.get("email").and_then(Value::as_str),
            Some("default@example.com")
        );
        assert_eq!(state.get("groups"), Some(&Value::Array(Vec::new())));

        let lookup = fake_env(&[("LIBREDEV_WORKSPACE_OWNER_GROUPS", "{not json")]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let diagnostics = read_workspace_owner(env).expect_err("malformed groups fail");
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].summary.contains("groups"));
    }

    #[test]
    fn provisioner_platform_normalizes_to_agent_enums() {
        assert_eq!(
            provisioner_platform("linux", "x86_64"),
            ("linux".to_owned(), "amd64".to_owned())
        );
        assert_eq!(
            provisioner_platform("macos", "aarch64"),
            ("macos".to_owned(), "arm64".to_owned())
        );
        assert_eq!(
            provisioner_platform("linux", "arm"),
            ("linux".to_owned(), "armv7".to_owned())
        );
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let _ = env;
        let state = read_provisioner(("windows", "x86_64"));
        assert_eq!(state.get("os").and_then(Value::as_str), Some("windows"));
        assert_eq!(state.get("arch").and_then(Value::as_str), Some("amd64"));
        uuid::Uuid::parse_str(state.get("id").and_then(Value::as_str).unwrap())
            .expect("provisioner id is a uuid");
    }

    #[test]
    fn coerce_string_covers_cty_primitives() {
        assert_eq!(coerce_string(&Value::Int(2)), "2");
        assert_eq!(coerce_string(&Value::F64(2.0)), "2");
        assert_eq!(coerce_string(&Value::Bool(true)), "true");
    }

    /// Config with just a `name`; every parameter test layers more on.
    fn parameter_config(name: &str) -> Value {
        Value::object([("name", Value::Str(name.to_owned()))])
    }

    fn env_backed(name: &str, value: &str) -> Vec<(String, String)> {
        vec![(parameter_env_name(name), value.to_owned())]
    }

    #[test]
    fn parameter_read_prefers_environment_over_default() {
        let pairs = env_backed("region", "berlin");
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let mut config = parameter_config("region");
        if let Value::Map(fields) = &mut config {
            fields.push(("default".to_owned(), Value::Str("dev".to_owned())));
        }
        let state = read_parameter(&config, env).expect("read");
        assert_eq!(state.get("value").and_then(Value::as_str), Some("berlin"));
        assert_eq!(state.get("default").and_then(Value::as_str), Some("dev"));
        assert_eq!(state.get("optional"), Some(&Value::Bool(true)));
        assert_eq!(
            state.get("mutable"),
            Some(&Value::Bool(true)),
            "mutable defaults to true (spec 20 section 3.3)"
        );
        assert_eq!(state.get("sensitive"), Some(&Value::Bool(false)));
        assert_eq!(state.get("ephemeral"), Some(&Value::Bool(false)));
        assert_eq!(state.get("styling").and_then(Value::as_str), Some("{}"));
        assert_eq!(
            state.get("form_type").and_then(Value::as_str),
            Some("input")
        );

        // State keys follow the canonical attribute order, plus the two
        // nested blocks at the end.
        let keys: Vec<&str> = match &state {
            Value::Map(fields) => fields.iter().map(|(k, _)| k.as_str()).collect(),
            other => panic!("parameter state must be an object, got {other:?}"),
        };
        let mut expected: Vec<&str> = schemas::PARAMETER_ATTRIBUTES.to_vec();
        expected.extend(["option", "validation"]);
        assert_eq!(keys, expected);
    }

    #[test]
    fn parameter_read_without_any_value_reads_empty_and_unchecked() {
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_parameter(&parameter_config("region"), env).expect("read");
        assert_eq!(state.get("value").and_then(Value::as_str), Some(""));
        assert_eq!(state.get("optional"), Some(&Value::Bool(false)));
        assert_eq!(state.get("default"), Some(&Value::Null));
        uuid::Uuid::parse_str(state.get("id").and_then(Value::as_str).unwrap())
            .expect("parameter id is a uuid");
    }

    #[test]
    fn parameter_empty_environment_value_beats_the_default() {
        // Reference parity: the env variable counts when *set*, even to the
        // empty string; only a missing variable falls through to `default`.
        let pairs = env_backed("region", "");
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let mut config = parameter_config("region");
        if let Value::Map(fields) = &mut config {
            fields.push(("default".to_owned(), Value::Str("dev".to_owned())));
        }
        let state = read_parameter(&config, env).expect("read");
        assert_eq!(state.get("value").and_then(Value::as_str), Some(""));
        assert_eq!(state.get("default").and_then(Value::as_str), Some("dev"));
    }

    fn with_field<'a>(config: &'a mut Value, key: &str, value: Value) -> &'a mut Value {
        if let Value::Map(fields) = config {
            fields.push((key.to_owned(), value));
        }
        config
    }

    fn validation_block(fields: Vec<(&str, Value)>) -> Value {
        Value::Array(vec![Value::Map(
            fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        )])
    }

    #[test]
    fn parameter_number_validation_enforces_min_max_and_monotonic() {
        // max exceeded by the injected env value.
        let pairs = env_backed("cpus", "42");
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let mut config = parameter_config("cpus");
        with_field(&mut config, "type", Value::Str("number".to_owned()));
        with_field(
            &mut config,
            "validation",
            validation_block(vec![("min", Value::Int(1)), ("max", Value::Int(10))]),
        );
        let diagnostics = read_parameter(&config, env).expect_err("42 > max 10 fails");
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0]
                .summary
                .contains("Invalid parameter value according to 'validation' block"),
            "{:?}",
            diagnostics[0]
        );
        assert!(diagnostics[0].detail.contains("more than the maximum 10"));

        // The same number arriving via `default` blames the default attribute.
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        with_field(&mut config, "default", Value::Str("42".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("default 42 > max fails");
        assert!(
            diagnostics[0]
                .summary
                .contains("Invalid parameter default value according to")
        );
        let path = diagnostics[0].attribute.as_ref().expect("attribute path");
        assert_eq!(path.steps.len(), 1);

        // In range passes, and the validation echo fills the computed
        // min_disabled/max_disabled helpers.
        let pairs = env_backed("cpus", "8");
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let state = read_parameter(&config, env).expect("8 is within [1,10]");
        let echo = match state.get("validation") {
            Some(Value::Array(items)) => items.first().expect("one block").clone(),
            other => panic!("validation echo missing: {other:?}"),
        };
        assert_eq!(echo.get("min_disabled"), Some(&Value::Bool(false)));
        assert_eq!(echo.get("max_disabled"), Some(&Value::Bool(false)));

        // Monotonicity compares against the injected previous value.
        let mut config = parameter_config("cpus");
        with_field(&mut config, "type", Value::Str("number".to_owned()));
        with_field(
            &mut config,
            "validation",
            validation_block(vec![("monotonic", Value::Str("increasing".to_owned()))]),
        );
        let pairs: Vec<(String, String)> = env_backed("cpus", "3")
            .into_iter()
            .chain(std::iter::once((
                parameter_env_name_previous("cpus"),
                "5".to_owned(),
            )))
            .collect();
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let diagnostics = read_parameter(&config, env).expect_err("3 < previous 5 fails");
        assert!(diagnostics[0].detail.contains("must be equal or greater"));

        // A non-numeric previous value is tolerated (reference parity).
        let pairs: Vec<(String, String)> = env_backed("cpus", "3")
            .into_iter()
            .chain(std::iter::once((
                parameter_env_name_previous("cpus"),
                "not-a-number".to_owned(),
            )))
            .collect();
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        read_parameter(&config, env).expect("non-numeric previous is tolerated");
    }

    #[test]
    fn parameter_string_regex_validation() {
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "validation",
            validation_block(vec![
                ("regex", Value::Str("^a".to_owned())),
                ("error", Value::Str("must start with a".to_owned())),
            ]),
        );
        let pairs = env_backed("region", "bee");
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let diagnostics = read_parameter(&config, env).expect_err("bee does not match ^a");
        assert!(diagnostics[0].detail.contains("must start with a"));

        // A regex without `error` is itself a configuration error.
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "validation",
            validation_block(vec![("regex", Value::Str("^a".to_owned()))]),
        );
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let diagnostics = read_parameter(&config, env).expect_err("regex needs error");
        assert!(
            diagnostics[0]
                .detail
                .contains("an error must be specified with a regex validation")
        );

        // A regex that cannot compile fails with a compile diagnostic.
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "validation",
            validation_block(vec![
                ("regex", Value::Str("[unclosed".to_owned())),
                ("error", Value::Str("nope".to_owned())),
            ]),
        );
        let pairs = env_backed("region", "x");
        let owned: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let lookup = fake_env(&owned);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let diagnostics = read_parameter(&config, env).expect_err("broken regex fails");
        assert!(diagnostics[0].detail.contains("compile regex"));
    }

    #[test]
    fn parameter_validation_block_type_rules() {
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;

        // min on a string parameter.
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "validation",
            validation_block(vec![("min", Value::Int(1))]),
        );
        with_field(&mut config, "default", Value::Str("x".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("min on string fails");
        assert!(
            diagnostics[0]
                .detail
                .contains("a min cannot be specified for a string type")
        );

        // monotonic on a bool parameter.
        let mut config = parameter_config("flag");
        with_field(&mut config, "type", Value::Str("bool".to_owned()));
        with_field(
            &mut config,
            "validation",
            validation_block(vec![("monotonic", Value::Str("increasing".to_owned()))]),
        );
        with_field(&mut config, "default", Value::Str("true".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("monotonic on bool fails");
        assert!(
            diagnostics[0]
                .detail
                .contains("monotonic validation can only be specified for number types")
        );

        // regex on a number parameter.
        let mut config = parameter_config("count");
        with_field(&mut config, "type", Value::Str("number".to_owned()));
        with_field(
            &mut config,
            "validation",
            validation_block(vec![
                ("regex", Value::Str("^1".to_owned())),
                ("error", Value::Str("nope".to_owned())),
            ]),
        );
        with_field(&mut config, "default", Value::Str("1".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("regex on number fails");
        assert!(
            diagnostics[0]
                .detail
                .contains("a regex cannot be specified for a number type")
        );

        // bool default that is not true/false.
        let mut config = parameter_config("flag");
        with_field(&mut config, "type", Value::Str("bool".to_owned()));
        with_field(&mut config, "default", Value::Str("maybe".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("bad bool default");
        assert!(diagnostics[0].summary.contains("not of type"));
    }

    fn option(name: &str, value: &str) -> Value {
        Value::object([
            ("name", Value::Str(name.to_owned())),
            ("value", Value::Str(value.to_owned())),
        ])
    }

    #[test]
    fn parameter_option_membership_and_uniqueness() {
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;

        // Default inside the option set passes and echoes the block.
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "option",
            Value::Array(vec![option("Berlin", "berlin"), option("Madrid", "madrid")]),
        );
        with_field(&mut config, "default", Value::Str("berlin".to_owned()));
        let state = read_parameter(&config, env).expect("berlin is an option");
        assert_eq!(
            state.get("form_type").and_then(Value::as_str),
            Some("radio")
        );
        match state.get("option") {
            Some(Value::Array(items)) => assert_eq!(items.len(), 2),
            other => panic!("option echo missing: {other:?}"),
        }

        // Default outside the set fails and blames `default`.
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "option",
            Value::Array(vec![option("Berlin", "berlin")]),
        );
        with_field(&mut config, "default", Value::Str("vienna".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("vienna is not an option");
        assert!(
            diagnostics[0]
                .summary
                .contains("Default value must be a valid option")
        );
        let path = diagnostics[0].attribute.as_ref().expect("attribute path");
        assert_eq!(path.steps.len(), 1);

        // Duplicate option values are rejected.
        let mut config = parameter_config("region");
        with_field(
            &mut config,
            "option",
            Value::Array(vec![
                option("Berlin", "berlin"),
                option("Berlin2", "berlin"),
            ]),
        );
        let diagnostics = read_parameter(&config, env).expect_err("duplicate values fail");
        assert!(
            diagnostics[0]
                .summary
                .contains("Option values must be unique")
        );

        // multiselect checks every JSON-list element against the options.
        let mut config = parameter_config("regions");
        with_field(&mut config, "type", Value::Str("list(string)".to_owned()));
        with_field(
            &mut config,
            "form_type",
            Value::Str("multiselect".to_owned()),
        );
        with_field(
            &mut config,
            "option",
            Value::Array(vec![option("Berlin", "berlin"), option("Madrid", "madrid")]),
        );
        with_field(
            &mut config,
            "default",
            Value::Str(r#"["berlin","madrid"]"#.to_owned()),
        );
        read_parameter(&config, env).expect("both selections are options");
        let mut bad = parameter_config("regions");
        with_field(&mut bad, "type", Value::Str("list(string)".to_owned()));
        with_field(&mut bad, "form_type", Value::Str("multiselect".to_owned()));
        with_field(
            &mut bad,
            "option",
            Value::Array(vec![option("Berlin", "berlin"), option("Madrid", "madrid")]),
        );
        with_field(&mut bad, "default", Value::Str(r#"["vienna"]"#.to_owned()));
        let diagnostics = read_parameter(&bad, env).expect_err("vienna is not an option");
        assert!(diagnostics[0].detail.contains("missing from the options"));
    }

    #[test]
    fn parameter_form_type_truth_table() {
        assert_eq!(
            resolve_form_type("string", 0, ""),
            Ok(("string", "input".to_owned()))
        );
        assert_eq!(
            resolve_form_type("bool", 0, ""),
            Ok(("bool", "checkbox".to_owned()))
        );
        assert_eq!(
            resolve_form_type("string", 1, ""),
            Ok(("string", "radio".to_owned()))
        );
        // multiselect keeps list(string) membership checks but validates
        // option values as plain strings.
        assert_eq!(
            resolve_form_type("list(string)", 1, "multiselect"),
            Ok(("string", "multiselect".to_owned()))
        );
        assert!(resolve_form_type("string", 0, "radio").is_err());
        assert!(resolve_form_type("string", 0, "nosuchwidget").is_err());
        assert!(resolve_form_type("list(string)", 0, "input").is_err());

        // The accepted spellings are the bridge's, not the reference's.
        assert!(FORM_TYPES.contains(&"tagselect"));
        assert!(FORM_TYPES.contains(&"multiselect"));
        assert!(!FORM_TYPES.contains(&"tag-select"));
        assert_eq!(
            PARAMETER_TYPES,
            &["string", "number", "bool", "list(string)"]
        );

        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;
        let mut config = parameter_config("region");
        with_field(&mut config, "form_type", Value::Str("radio".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("radio without options fails");
        assert!(
            diagnostics[0]
                .detail
                .contains("\"form_type\" attribute=\"radio\" is not supported")
        );
    }

    #[test]
    fn parameter_rejects_unusable_configuration() {
        let lookup = fake_env(&[]);
        let env = &lookup as &dyn Fn(&str) -> Option<String>;

        // Missing name.
        let diagnostics = read_parameter(&Value::Null, env).expect_err("name is required");
        assert!(
            diagnostics[0]
                .summary
                .contains("Missing required attribute")
        );

        // Unknown type value.
        let mut config = parameter_config("region");
        with_field(&mut config, "type", Value::Str("url".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("type url fails");
        assert!(diagnostics[0].summary.contains("Invalid `type` value"));

        // mutable is a bool attribute; a string is rejected, and the spec-20
        // default (true) is not silently applied over the mistake.
        let mut config = parameter_config("region");
        with_field(&mut config, "mutable", Value::Str("true".to_owned()));
        let diagnostics = read_parameter(&config, env).expect_err("mutable string fails");
        assert!(diagnostics[0].summary.contains("Invalid `mutable` value"));

        // ephemeral without default, and immutable+ephemeral.
        let mut config = parameter_config("token");
        with_field(&mut config, "ephemeral", Value::Bool(true));
        let diagnostics = read_parameter(&config, env).expect_err("ephemeral needs default");
        assert!(
            diagnostics[0]
                .detail
                .contains("requires the default property")
        );
        with_field(&mut config, "default", Value::Str("x".to_owned()));
        with_field(&mut config, "mutable", Value::Bool(false));
        let diagnostics = read_parameter(&config, env).expect_err("immutable+ephemeral fails");
        assert!(
            diagnostics[0]
                .detail
                .contains("can't be immutable and ephemeral")
        );
    }

    #[test]
    fn validate_only_checks_parameter_configs() {
        let null = Value::Null;
        let diagnostics = validate(schemas::PARAMETER_TYPE, &null);
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0]
                .summary
                .contains("Missing required attribute")
        );

        // Static complaints reach ValidateDataResourceConfig, not just Read.
        let mut config = parameter_config("region");
        with_field(&mut config, "type", Value::Str("url".to_owned()));
        let diagnostics = validate(schemas::PARAMETER_TYPE, &config);
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].summary.contains("Invalid `type` value"));

        // Other implemented data sources take no config arguments.
        assert_eq!(validate(schemas::WORKSPACE_TYPE, &null).len(), 0);
    }

    fn preset_config(fields: &[(&str, Value)]) -> Value {
        Value::Map(
            fields
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone()))
                .collect(),
        )
    }

    #[test]
    fn preset_read_echoes_the_declaration() {
        let config = preset_config(&[
            ("name", Value::Str("small".to_owned())),
            ("description", Value::Str("Two cores".to_owned())),
            ("icon", Value::Str("/icon.svg".to_owned())),
            ("default", Value::Bool(true)),
            (
                "parameters",
                Value::Map(vec![
                    ("memory".to_owned(), Value::Str("4GiB".to_owned())),
                    ("cpus".to_owned(), Value::Str("2".to_owned())),
                ]),
            ),
            (
                "prebuild",
                Value::Array(vec![preset_config(&[
                    ("instances", Value::Int(3)),
                    ("expiration_policy", Value::Str("30m".to_owned())),
                    ("scheduling", Value::Str("@daily".to_owned())),
                ])]),
            ),
        ]);
        let state = read_preset(&config).expect("preset read");
        assert_eq!(state.get("name").and_then(Value::as_str), Some("small"));
        assert_eq!(
            state.get("description").and_then(Value::as_str),
            Some("Two cores")
        );
        assert_eq!(state.get("icon").and_then(Value::as_str), Some("/icon.svg"));
        assert_eq!(state.get("default"), Some(&Value::Bool(true)));
        // Parameter pins echo sorted by name; numbers coerce to strings.
        assert_eq!(
            state.get("parameters"),
            Some(&Value::Map(vec![
                ("cpus".to_owned(), Value::Str("2".to_owned())),
                ("memory".to_owned(), Value::Str("4GiB".to_owned())),
            ]))
        );
        assert_eq!(state.get("last_run_at"), Some(&Value::Map(Vec::new())));
        let id = state.get("id").and_then(Value::as_str).expect("id");
        uuid::Uuid::parse_str(id).expect("minted id is a uuid");
        let Value::Array(prebuild) = state.get("prebuild").expect("prebuild") else {
            panic!("prebuild must decode as a cty list");
        };
        assert_eq!(prebuild.len(), 1);
        assert_eq!(
            prebuild[0].get("instances").and_then(Value::as_i64),
            Some(3)
        );
        assert_eq!(
            prebuild[0].get("expiration_policy").and_then(Value::as_str),
            Some("30m")
        );
    }

    #[test]
    fn preset_read_defaults_are_honest() {
        let config = preset_config(&[("name", Value::Str("dev".to_owned()))]);
        let state = read_preset(&config).expect("preset read");
        assert_eq!(state.get("description").and_then(Value::as_str), Some(""));
        assert_eq!(state.get("icon").and_then(Value::as_str), Some(""));
        assert_eq!(state.get("default"), Some(&Value::Bool(false)));
        assert_eq!(state.get("parameters"), Some(&Value::Map(Vec::new())));
        assert_eq!(state.get("last_run_at"), Some(&Value::Map(Vec::new())));
        assert_eq!(state.get("prebuild"), Some(&Value::Array(Vec::new())));
    }

    #[test]
    fn preset_read_coerces_number_parameter_values() {
        let config = preset_config(&[
            ("name", Value::Str("numeric".to_owned())),
            (
                "parameters",
                Value::Map(vec![("count".to_owned(), Value::Int(3))]),
            ),
        ]);
        let state = read_preset(&config).expect("coercion is lenient");
        assert_eq!(
            state.get("parameters"),
            Some(&Value::Map(vec![(
                "count".to_owned(),
                Value::Str("3".to_owned())
            )]))
        );
    }

    #[test]
    fn preset_read_rejects_unusable_declarations() {
        let missing = preset_config(&[("name", Value::Unknown)]);
        let diagnostics = read_preset(&missing).expect_err("name must be known");
        assert!(
            diagnostics[0]
                .summary
                .contains("Missing required attribute")
        );

        let empty = preset_config(&[("name", Value::Str(String::new()))]);
        assert!(read_preset(&empty).is_err(), "empty name fails");

        let bad_parameters = preset_config(&[
            ("name", Value::Str("p".to_owned())),
            ("parameters", Value::Str("cpus=2".to_owned())),
        ]);
        let diagnostics = read_preset(&bad_parameters).expect_err("map required");
        assert!(
            diagnostics
                .iter()
                .any(|d| d.summary.contains("Invalid `parameters` value"))
        );

        let bad_prebuild = preset_config(&[
            ("name", Value::Str("p".to_owned())),
            (
                "prebuild",
                Value::Array(vec![
                    preset_config(&[("instances", Value::Int(1))]),
                    preset_config(&[("instances", Value::Int(2))]),
                ]),
            ),
        ]);
        let diagnostics = read_preset(&bad_prebuild).expect_err("max one block");
        assert!(
            diagnostics[0]
                .summary
                .contains("Too many `prebuild` blocks")
        );

        let negative = preset_config(&[
            ("name", Value::Str("p".to_owned())),
            (
                "prebuild",
                Value::Array(vec![preset_config(&[("instances", Value::Int(-1))])]),
            ),
        ]);
        let diagnostics = read_preset(&negative).expect_err("negative instances fail");
        assert!(diagnostics[0].summary.contains("Invalid `instances` value"));
    }

    #[test]
    fn preset_validate_reports_config_errors_without_reading() {
        let null = Value::Null;
        let diagnostics = validate(schemas::WORKSPACE_PRESET_TYPE, &null);
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0]
                .summary
                .contains("Missing required attribute")
        );

        let unknown_pin = preset_config(&[
            ("name", Value::Str("p".to_owned())),
            (
                "parameters",
                Value::Map(vec![("region".to_owned(), Value::Unknown)]),
            ),
        ]);
        let diagnostics = validate(schemas::WORKSPACE_PRESET_TYPE, &unknown_pin);
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0]
                .summary
                .contains("Unknown value for preset parameter")
        );

        let good = preset_config(&[("name", Value::Str("p".to_owned()))]);
        assert!(validate(schemas::WORKSPACE_PRESET_TYPE, &good).is_empty());
    }
}
