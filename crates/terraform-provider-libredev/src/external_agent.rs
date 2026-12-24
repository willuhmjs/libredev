//! `libredev_external_agent` resource logic: validation, plan, apply, and
//! state normalization for agents that run on machines the template does not
//! create (physical hosts and pre-existing VMs).
//!
//! The resource mirrors [`crate::agent`] offline semantics: everything is
//! computed without contacting the control plane, `id` and `token` are minted
//! at apply, and the bridge reads the attributes back out of state through
//! `libredev_provisioner_terraform::extract`. Two surfaces differ from the
//! regular agent resource, mirroring the reference external-agent design:
//!
//! * `auth` selects the credential mechanism — `"token"` (default) mints the
//!   `ldv_ag_` token exactly like [`crate::agent`]; `"instance-id"` mints no
//!   token at all (`token` stays empty), because an instance-identity agent
//!   authenticates with its platform identity document, never a bearer
//!   token. The control plane therefore never holds a token to hand out for
//!   such an agent, and the credentials endpoint refuses them by rule.
//! * There is no startup/shutdown script or env surface: the install command
//!   the operator copies from the dashboard is the entire lifecycle, and the
//!   machine itself lives outside the build.
//!
//! Plan semantics: `id`, `token`, `auth`, and `identity_provider` are
//! `ForceNew` (changing the credential mechanism or proof provider is a new
//! agent identity); `url` and `init_script`
//! resolve from the same injected environment as [`crate::agent`].

use libredev_agent_token::AgentToken;

use crate::agent::{ARCH_VALUES, EnvLookup, OS_VALUES, attr, resolve_url};
use crate::msgpack::Value;
use crate::proto as pb;
use crate::schemas;
use crate::{attribute_diagnostic, error_diagnostic};

/// Accepted `auth` values. `token` mints a bearer agent token. The three
/// provider spellings are accepted as user-friendly aliases for
/// `instance-id`; state always stores the compatibility marker `instance-id`
/// plus the exact provider in `identity_provider`.
pub const AUTH_VALUES: &[&str] = &[
    "token",
    "instance-id",
    "aws-instance-identity",
    "azure-instance-identity",
    "google-instance-identity",
];

/// Provider selectors preserved in state and install configuration.
pub const IDENTITY_PROVIDER_VALUES: &[&str] = &[
    "aws-instance-identity",
    "azure-instance-identity",
    "google-instance-identity",
];

/// The `auth` value applied when the template leaves it unset.
pub const DEFAULT_AUTH: &str = "token";

/// True when a decoded `auth` value (attribute or state) selects
/// instance-identity authentication. Missing/empty reads as the default.
#[must_use]
pub fn is_instance_id_auth(object: &Value) -> bool {
    match attr(object, "auth") {
        Value::Str(value) => {
            value == "instance-id" || IDENTITY_PROVIDER_VALUES.contains(&value.as_str())
        }
        _ => false,
    }
}

/// Return the provider selector for an auth alias, if this is one.
#[must_use]
pub fn identity_provider_from_auth(auth: &str) -> Option<&str> {
    IDENTITY_PROVIDER_VALUES
        .iter()
        .copied()
        .find(|provider| *provider == auth)
}

/// Normalize provider-specific auth aliases into the server-compatible
/// `auth = "instance-id"` plus `identity_provider` state representation.
/// Other values are returned unchanged so validation can diagnose them.
fn normalize_auth_aliases(object: &Value) -> Value {
    let Value::Str(auth) = attr(object, "auth") else {
        return object.clone();
    };
    let Some(provider) = identity_provider_from_auth(auth) else {
        return object.clone();
    };
    let Value::Map(mut fields) = object.clone() else {
        return object.clone();
    };
    let set = |fields: &mut Vec<(String, Value)>, name: &str, value: Value| {
        if let Some((_, current)) = fields.iter_mut().find(|(key, _)| key == name) {
            *current = value;
        } else {
            fields.push((name.to_owned(), value));
        }
    };
    set(&mut fields, "auth", Value::Str("instance-id".to_owned()));
    set(
        &mut fields,
        "identity_provider",
        Value::Str(provider.to_owned()),
    );
    Value::Map(fields)
}

/// Render `init_script` from `LIBREDEV_AGENT_SCRIPT_<OS>_<ARCH>` with
/// `${ACCESS_URL}` and `${AUTH_TYPE}` substitution. Same contract as
/// [`crate::agent::init_script`], except `${AUTH_TYPE}` carries the
/// declared mechanism so instance-id templates render install material
/// that never claims a token.
#[must_use]
pub fn init_script(
    env: EnvLookup<'_>,
    os: &str,
    arch: &str,
    access_url: Option<&str>,
    auth: &str,
) -> Value {
    init_script_with_provider(
        env,
        os,
        arch,
        access_url,
        auth,
        identity_provider_from_auth(auth),
    )
}

/// Render install material with an explicit provider selector. The prefix is
/// intentional: a template may use `${AUTH_TYPE}` as an argument, but the
/// environment variable is also set so the shipped agent does not depend on a
/// particular positional-argument convention.
#[must_use]
fn init_script_with_provider(
    env: EnvLookup<'_>,
    os: &str,
    arch: &str,
    access_url: Option<&str>,
    auth: &str,
    provider: Option<&str>,
) -> Value {
    let key = format!(
        "LIBREDEV_AGENT_SCRIPT_{}_{}",
        os.to_uppercase(),
        arch.to_uppercase()
    );
    let Some(script) = env(&key) else {
        return Value::Str(String::new());
    };
    let install_auth = provider.unwrap_or(auth);
    let rendered = script
        .replace("${ACCESS_URL}", access_url.unwrap_or_default())
        .replace("${AUTH_TYPE}", install_auth);
    if rendered.is_empty() {
        return Value::Str(rendered);
    }
    let Some(provider) = provider else {
        return Value::Str(rendered);
    };
    let prefix = if os == "windows" {
        format!("$env:LIBREDEV_AGENT_AUTH = '{provider}'\n")
    } else {
        format!("LIBREDEV_AGENT_AUTH='{provider}'; export LIBREDEV_AGENT_AUTH\n")
    };
    Value::Str(prefix + &rendered)
}

/// An object with every external-agent attribute present and null.
#[must_use]
pub fn null_object() -> Value {
    Value::object(
        schemas::EXTERNAL_AGENT_ATTRIBUTES
            .iter()
            .map(|name| (*name, Value::Null)),
    )
}

/// Rebuild an external-agent object with complete attributes in canonical
/// order.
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
        schemas::EXTERNAL_AGENT_ATTRIBUTES
            .iter()
            .map(|name| (*name, get(name))),
    )
}

/// Normalize a decoded state/config value to the resource schema shape.
#[must_use]
pub fn normalize(state: &Value) -> Value {
    let normalized = normalize_auth_aliases(state);
    reorder(
        schemas::EXTERNAL_AGENT_ATTRIBUTES
            .iter()
            .map(|name| (*name, normalized.get(name).cloned().unwrap_or(Value::Null))),
    )
}

/// Validate a fully decoded `libredev_external_agent` config value.
#[must_use]
pub fn validate(config: &Value) -> Vec<pb::Diagnostic> {
    let mut diagnostics = Vec::new();
    for (name, allowed) in [
        ("os", OS_VALUES),
        ("arch", ARCH_VALUES),
        ("auth", AUTH_VALUES),
    ] {
        match attr(config, name) {
            Value::Null if name == "auth" => {}
            Value::Null => {
                diagnostics.push(error_diagnostic(
                    format!("Missing required attribute `{name}`"),
                    format!("`{name}` must be one of: {}.", allowed.join(", ")),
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
    match attr(config, "identity_provider") {
        Value::Str(value) if !IDENTITY_PROVIDER_VALUES.contains(&value.as_str()) => {
            diagnostics.push(attribute_diagnostic(
                "Invalid `identity_provider` value".to_owned(),
                format!(
                    "{value:?} is not one of: {}.",
                    IDENTITY_PROVIDER_VALUES.join(", ")
                ),
                "identity_provider",
            ));
        }
        Value::Null | Value::Unknown | Value::Str(_) => {}
        _ => diagnostics.push(attribute_diagnostic(
            "Invalid `identity_provider` type".to_owned(),
            "`identity_provider` must be a string.".to_owned(),
            "identity_provider",
        )),
    }
    let auth = attr(config, "auth");
    let provider = attr(config, "identity_provider");
    match auth {
        Value::Str(value) if value == "instance-id" && matches!(provider, Value::Null) => {
            diagnostics.push(attribute_diagnostic(
                "Missing `identity_provider` value".to_owned(),
                "Instance-identity authentication requires one of: ".to_owned()
                    + &IDENTITY_PROVIDER_VALUES.join(", ")
                    + ".",
                "identity_provider",
            ));
        }
        Value::Str(value)
            if identity_provider_from_auth(value).is_some()
                && matches!(provider, Value::Str(selected) if selected != value) =>
        {
            diagnostics.push(attribute_diagnostic(
                "Conflicting instance-identity provider".to_owned(),
                "`auth` and `identity_provider` select different providers.".to_owned(),
                "identity_provider",
            ));
        }
        Value::Str(value)
            if value == "token"
                && matches!(provider, Value::Str(selected) if !selected.is_empty()) =>
        {
            diagnostics.push(attribute_diagnostic(
                "`identity_provider` requires instance-identity auth".to_owned(),
                "Remove `identity_provider` when `auth = \"token\"`.".to_owned(),
                "identity_provider",
            ));
        }
        Value::Null if matches!(provider, Value::Str(selected) if !selected.is_empty()) => {
            diagnostics.push(attribute_diagnostic(
                "`identity_provider` requires instance-identity auth".to_owned(),
                "Set `auth = \"instance-id\"` or a provider-specific `auth` alias.".to_owned(),
                "identity_provider",
            ));
        }
        _ => {}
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
    diagnostics
}

/// Outcome of planning one external-agent instance.
#[derive(Debug)]
pub struct PlanResult {
    /// Planned state (null for destroy).
    pub planned: Value,
    /// Attributes whose change forces replacement.
    pub requires_replace: Vec<&'static str>,
}

/// Plan a create/update/destroy transition (`PlanResourceChange`).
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
    let normalized_proposed = normalize_auth_aliases(proposed);
    let normalized_config = normalize_auth_aliases(config);
    let proposed = &normalized_proposed;
    let config = &normalized_config;
    let url_value = match attr(config, "url") {
        Value::Unknown => Value::Unknown,
        explicit => {
            resolve_url(explicit.as_str(), provider_url, prior, env).map_or(Value::Null, Value::Str)
        }
    };
    let mut requires_replace = Vec::new();
    let mut fields: Vec<(&'static str, Value)> =
        Vec::with_capacity(schemas::EXTERNAL_AGENT_ATTRIBUTES.len());
    for &name in schemas::EXTERNAL_AGENT_ATTRIBUTES {
        let planned = match name {
            "url" => url_value.clone(),
            "id" | "token" | "auth" | "identity_provider" => {
                let prior_value = attr(prior, name);
                let proposed_value = attr(proposed, name);
                if name == "identity_provider"
                    && !prior.is_null()
                    && matches!(prior_value, Value::Null)
                    && matches!(proposed_value, Value::Str(_))
                {
                    // Older state used the generic instance-id marker. Adding
                    // a concrete provider changes the proof contract and must
                    // not be treated as an in-place metadata update.
                    requires_replace.push(name);
                    Value::Unknown
                } else if let Value::Str(prior_known) = prior_value {
                    // Unknown proposed values count as changed (the same
                    // apply-time re-plan discipline documented in `agent`).
                    let changed = match proposed_value {
                        Value::Str(_) | Value::Unknown => proposed_value != prior_value,
                        Value::Null if name == "identity_provider" => true,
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
                } else if name == "identity_provider" {
                    if matches!(proposed_value, Value::Unknown) {
                        Value::Unknown
                    } else {
                        Value::Null
                    }
                } else if name == "auth" {
                    // No prior: the default auth is a known plan value, so a
                    // plain create does not carry unknowns that would force
                    // an apply-time re-plan decision.
                    Value::Str(DEFAULT_AUTH.to_owned())
                } else {
                    Value::Unknown
                }
            }
            "init_script" => match (attr(proposed, "os"), attr(proposed, "arch")) {
                (Value::Str(os), Value::Str(arch)) => {
                    let auth = match attr(proposed, "auth") {
                        Value::Str(auth) => auth.as_str(),
                        _ => DEFAULT_AUTH,
                    };
                    let provider = match attr(proposed, "identity_provider") {
                        Value::Str(provider) => Some(provider.as_str()),
                        _ => identity_provider_from_auth(auth),
                    };
                    init_script_with_provider(
                        env,
                        os,
                        arch,
                        match &url_value {
                            Value::Str(url) => Some(url.as_str()),
                            _ => None,
                        },
                        auth,
                        provider,
                    )
                }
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

/// Apply a create/update/destroy transition. Token-auth creates (and
/// replacements, where the planned `id`/`token` are unknown) mint fresh
/// identity material; instance-id creates mint no token.
///
/// # Errors
///
/// Returns an error diagnostic when `os`/`arch`/`auth` are not known or the
/// token generator fails.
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
    let normalized_planned = normalize_auth_aliases(planned);
    let planned = &normalized_planned;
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
    let auth = match attr(planned, "auth") {
        Value::Str(value) => value.clone(),
        Value::Null | Value::Unknown => DEFAULT_AUTH.to_owned(),
        _ => {
            return Err(attribute_diagnostic(
                "`auth` must be known during apply".to_owned(),
                "The libredev provider computes agents offline and requires a known value."
                    .to_owned(),
                "auth",
            ));
        }
    };
    let instance_identity = is_instance_id_auth(planned);
    let provider_is_valid = matches!(
        attr(planned, "identity_provider"),
        Value::Str(provider) if IDENTITY_PROVIDER_VALUES.contains(&provider.as_str())
    );
    if instance_identity && !provider_is_valid {
        return Err(attribute_diagnostic(
            "`identity_provider` must be known during apply".to_owned(),
            "Instance-identity authentication requires a known cloud provider.".to_owned(),
            "identity_provider",
        ));
    }
    if !instance_identity
        && matches!(attr(planned, "identity_provider"), Value::Str(provider) if !provider.is_empty())
    {
        return Err(attribute_diagnostic(
            "`identity_provider` requires instance-identity auth".to_owned(),
            "Remove `identity_provider` when `auth = \"token\"`.".to_owned(),
            "identity_provider",
        ));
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
        Vec::with_capacity(schemas::EXTERNAL_AGENT_ATTRIBUTES.len());
    for name in schemas::EXTERNAL_AGENT_ATTRIBUTES {
        let planned_value = attr(planned, name);
        let value = match *name {
            "url" => url_value.clone(),
            "auth" => Value::Str(auth.clone()),
            "id" => match planned_value {
                Value::Str(existing) => Value::Str(existing.clone()),
                Value::Unknown => Value::Str(uuid::Uuid::now_v7().to_string()),
                _ => match attr(prior, "id") {
                    Value::Str(existing) => Value::Str(existing.clone()),
                    _ => Value::Str(uuid::Uuid::now_v7().to_string()),
                },
            },
            "token" => {
                if instance_identity {
                    // The rule that keeps external instance-identity agents
                    // token-free: nothing is minted, so the control plane
                    // never holds a token to hand out for this agent.
                    Value::Str(String::new())
                } else if let Value::Str(existing) = planned_value {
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
            "identity_provider" if !instance_identity => Value::Null,
            "init_script" if matches!(planned_value, Value::Unknown | Value::Null) => {
                match (attr(planned, "os"), attr(planned, "arch")) {
                    (Value::Str(os), Value::Str(arch)) => {
                        let provider = match attr(planned, "identity_provider") {
                            Value::Str(provider) => Some(provider.as_str()),
                            _ => identity_provider_from_auth(&auth),
                        };
                        init_script_with_provider(env, os, arch, access_url, &auth, provider)
                    }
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
        AUTH_VALUES, DEFAULT_AUTH, apply, init_script, is_instance_id_auth, normalize, null_object,
        plan, validate,
    };
    use crate::msgpack::Value;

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

    fn create_config(extra: Vec<(&'static str, Value)>) -> Value {
        let mut fields = vec![
            ("os", Value::Str("linux".into())),
            ("arch", Value::Str("amd64".into())),
        ];
        fields.extend(extra);
        Value::object(fields)
    }

    #[test]
    fn create_plan_marks_minted_attributes_unknown_and_defaults_auth() {
        let env: crate::agent::EnvLookup = &|_name| None;
        let proposed = create_config(Vec::new());
        let result = plan(&Value::Null, &proposed, &proposed, None, &env);
        assert_eq!(result.requires_replace, [] as [&str; 0]);
        let planned = &result.planned;
        assert!(matches!(planned.get("id"), Some(Value::Unknown)));
        assert!(matches!(planned.get("token"), Some(Value::Unknown)));
        assert_eq!(
            planned.get("auth"),
            Some(&Value::Str(DEFAULT_AUTH.into())),
            "auth defaults to the token mechanism at plan"
        );
    }

    #[test]
    fn apply_mints_uuidv7_id_and_ldv_token() {
        let env_lookup = fake_env(&[(
            "LIBREDEV_AGENT_SCRIPT_LINUX_AMD64",
            "curl -fsSL ${ACCESS_URL}/agent.sh | sh -s -- ${AUTH_TYPE}",
        )]);
        let env: crate::agent::EnvLookup = &env_lookup;
        let planned = create_config(vec![("url", Value::Str("http://127.0.0.1:3001".into()))]);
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
        assert_eq!(state.get("auth").and_then(Value::as_str), Some("token"));
    }

    #[test]
    fn instance_id_apply_mints_no_token() {
        let env: crate::agent::EnvLookup = &|_name| None;
        let planned = create_config(vec![
            ("auth", Value::Str("instance-id".into())),
            (
                "identity_provider",
                Value::Str("aws-instance-identity".into()),
            ),
        ]);
        let state = apply(&Value::Null, &planned, None, &env).expect("apply");
        assert_eq!(
            state.get("auth").and_then(Value::as_str),
            Some("instance-id")
        );
        assert_eq!(state.get("token").and_then(Value::as_str), Some(""));
        let id = state.get("id").and_then(Value::as_str).expect("id");
        assert!(uuid::Uuid::parse_str(id).is_ok());
        assert!(is_instance_id_auth(&state));
        assert_eq!(
            state.get("identity_provider").and_then(Value::as_str),
            Some("aws-instance-identity")
        );
    }

    #[test]
    fn provider_auth_alias_preserves_provider_in_state_and_install_script() {
        let env_lookup = fake_env(&[(
            "LIBREDEV_AGENT_SCRIPT_LINUX_AMD64",
            "curl -fsSL ${ACCESS_URL}/agent.sh | sh -s -- ${AUTH_TYPE}",
        )]);
        let env: crate::agent::EnvLookup = &env_lookup;
        let planned = create_config(vec![
            ("url", Value::Str("https://cp.example".into())),
            ("auth", Value::Str("google-instance-identity".into())),
        ]);
        let state = apply(&Value::Null, &planned, None, &env).expect("apply");
        assert_eq!(
            state.get("auth").and_then(Value::as_str),
            Some("instance-id")
        );
        assert_eq!(
            state.get("identity_provider").and_then(Value::as_str),
            Some("google-instance-identity")
        );
        assert_eq!(state.get("token").and_then(Value::as_str), Some(""));
        assert_eq!(
            state.get("init_script").and_then(Value::as_str),
            Some(
                "LIBREDEV_AGENT_AUTH='google-instance-identity'; export LIBREDEV_AGENT_AUTH\ncurl -fsSL https://cp.example/agent.sh | sh -s -- google-instance-identity"
            )
        );
    }

    #[test]
    fn provider_alias_plan_preserves_selector_and_legacy_provider_addition_replaces() {
        let env: crate::agent::EnvLookup = &|_name| None;
        let proposed = create_config(vec![("auth", Value::Str("azure-instance-identity".into()))]);
        let created = plan(&Value::Null, &proposed, &proposed, None, &env);
        assert_eq!(
            created.planned.get("auth"),
            Some(&Value::Str("instance-id".into()))
        );
        assert_eq!(
            created.planned.get("identity_provider"),
            Some(&Value::Str("azure-instance-identity".into()))
        );

        let prior = Value::object([
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str(String::new())),
            ("auth", Value::Str("instance-id".into())),
        ]);
        let updated = plan(&prior, &proposed, &proposed, None, &env);
        assert!(updated.requires_replace.contains(&"identity_provider"));

        let unknown_provider = create_config(vec![
            ("auth", Value::Str("instance-id".into())),
            ("identity_provider", Value::Unknown),
        ]);
        let planned_unknown = plan(
            &Value::Null,
            &unknown_provider,
            &unknown_provider,
            None,
            &env,
        );
        assert!(matches!(
            planned_unknown.planned.get("identity_provider"),
            Some(Value::Unknown)
        ));

        let prior_with_provider = Value::object([
            ("auth", Value::Str("instance-id".into())),
            (
                "identity_provider",
                Value::Str("aws-instance-identity".into()),
            ),
        ]);
        let removed = create_config(vec![("auth", Value::Str("instance-id".into()))]);
        let planned_removal = plan(&prior_with_provider, &removed, &removed, None, &env);
        assert!(
            planned_removal
                .requires_replace
                .contains(&"identity_provider")
        );
    }

    #[test]
    fn windows_identity_install_script_exports_provider() {
        let env_lookup = fake_env(&[(
            "LIBREDEV_AGENT_SCRIPT_WINDOWS_AMD64",
            "iwr -useb ${ACCESS_URL}/agent.ps1 | iex",
        )]);
        let env: crate::agent::EnvLookup = &env_lookup;
        let script = init_script(
            env,
            "windows",
            "amd64",
            Some("https://cp.example"),
            "azure-instance-identity",
        );
        assert_eq!(
            script.as_str(),
            Some(
                "$env:LIBREDEV_AGENT_AUTH = 'azure-instance-identity'\niwr -useb https://cp.example/agent.ps1 | iex"
            )
        );
    }

    #[test]
    fn plan_replaces_on_auth_flip() {
        let env: crate::agent::EnvLookup = &|_name| None;
        let prior = Value::object([
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
            ("auth", Value::Str("token".into())),
        ]);
        let proposed = create_config(vec![("auth", Value::Str("instance-id".into()))]);
        let result = plan(&prior, &proposed, &proposed, None, &env);
        assert!(
            result.requires_replace.contains(&"auth"),
            "flipping auth must plan as replacement"
        );
    }

    #[test]
    fn plan_preserves_unchanged_identity() {
        let env: crate::agent::EnvLookup = &|_name| None;
        let prior = Value::object([
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
            ("auth", Value::Str("token".into())),
        ]);
        let proposed = create_config(vec![
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
            ("auth", Value::Str("token".into())),
        ]);
        let result = plan(&prior, &proposed, &proposed, None, &env);
        assert_eq!(result.requires_replace, [] as [&str; 0]);
        assert_eq!(
            result.planned.get("id"),
            Some(&Value::Str("prior-id".into()))
        );
        assert_eq!(
            result.planned.get("token"),
            Some(&Value::Str("ldv_ag_prior".into()))
        );
    }

    #[test]
    fn update_apply_reuses_prior_identity() {
        let env: crate::agent::EnvLookup = &|_name| None;
        let prior = Value::object([
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
            ("auth", Value::Str("token".into())),
        ]);
        let planned = create_config(vec![
            ("id", Value::Str("prior-id".into())),
            ("token", Value::Str("ldv_ag_prior".into())),
            ("auth", Value::Str("token".into())),
        ]);
        let state = apply(&prior, &planned, None, &env).expect("update apply");
        assert_eq!(state.get("id").and_then(Value::as_str), Some("prior-id"));
        assert_eq!(
            state.get("token").and_then(Value::as_str),
            Some("ldv_ag_prior")
        );
    }

    #[test]
    fn destroy_apply_returns_null() {
        let env: crate::agent::EnvLookup = &|_name| None;
        assert_eq!(
            apply(&Value::Null, &Value::Null, None, &env),
            Ok(Value::Null)
        );
    }

    #[test]
    fn validate_flags_bad_enums_and_urls() {
        let config = Value::object([
            ("os", Value::Str("plan9".into())),
            ("arch", Value::Str("sparc".into())),
            ("auth", Value::Str("password".into())),
            ("url", Value::Str("not a url".into())),
        ]);
        let diagnostics = validate(&config);
        assert_eq!(diagnostics.len(), 4);
        assert!(
            diagnostics
                .iter()
                .all(|d| d.severity == crate::proto::diagnostic::Severity::Error as i32)
        );
    }

    #[test]
    fn validate_allows_missing_auth_default() {
        let config = create_config(Vec::new());
        assert_eq!(validate(&config), [] as [crate::proto::Diagnostic; 0]);
        for auth in AUTH_VALUES {
            let mut fields = vec![("auth", Value::Str((*auth).into()))];
            if *auth == "instance-id" {
                fields.push((
                    "identity_provider",
                    Value::Str("aws-instance-identity".into()),
                ));
            }
            let config = create_config(fields);
            assert_eq!(validate(&config), [] as [crate::proto::Diagnostic; 0]);
        }
    }

    #[test]
    fn instance_identity_requires_one_consistent_provider() {
        let missing = create_config(vec![("auth", Value::Str("instance-id".into()))]);
        assert_ne!(validate(&missing), [] as [crate::proto::Diagnostic; 0]);

        let conflict = create_config(vec![
            ("auth", Value::Str("aws-instance-identity".into())),
            (
                "identity_provider",
                Value::Str("azure-instance-identity".into()),
            ),
        ]);
        assert_ne!(validate(&conflict), [] as [crate::proto::Diagnostic; 0]);

        let token_with_provider = create_config(vec![
            ("auth", Value::Str("token".into())),
            (
                "identity_provider",
                Value::Str("aws-instance-identity".into()),
            ),
        ]);
        assert_ne!(
            validate(&token_with_provider),
            [] as [crate::proto::Diagnostic; 0]
        );
    }

    #[test]
    fn normalize_is_complete_and_canonical() {
        let partial = Value::object([("os", Value::Str("linux".into()))]);
        let normalized = normalize(&partial);
        let keys: Vec<&String> = match &normalized {
            Value::Map(fields) => fields.iter().map(|(key, _)| key).collect(),
            other => panic!("expected a map, got {other:?}"),
        };
        assert_eq!(keys.len(), crate::schemas::EXTERNAL_AGENT_ATTRIBUTES.len());
        for name in crate::schemas::EXTERNAL_AGENT_ATTRIBUTES {
            assert!(keys.iter().any(|key| key == name), "{name} missing");
        }
        assert_eq!(null_object().get("id"), Some(&Value::Null));
    }
}
