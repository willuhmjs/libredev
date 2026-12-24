//! Offline attachment resources: `libredev_agent_instance`, `libredev_app`,
//! and `libredev_metadata` (spec 20 section 5.5).
//!
//! Like [`crate::agent`], every lifecycle step is offline: nothing here
//! contacts the control plane. The provider only mints a `UUIDv7` `id` at
//! apply and otherwise echoes its configuration; the control plane reads the
//! results back from plan/state JSON through
//! `libredev_provisioner_terraform::extract`, which keys on `agent_id`
//! (agent id or token), `instance_id`, and `resource_id`. Keeping these
//! resources offline is what lets `templates/docker-local` plan with no
//! server on the other end (spec 23's golden path).
//!
//! Plan semantics: `id` is unknown on create and preserved across updates;
//! for `libredev_agent_instance` both `agent_id` and `instance_id` force
//! replacement (the reference's `ForceNew` pair). `libredev_app` fills the
//! two optional+computed attributes (`display_name` defaults to the slug,
//! `share` to `owner`) so apply and refresh stay consistent.

use crate::msgpack::Value;
use crate::proto as pb;
use crate::schemas;
use crate::{attribute_diagnostic, error_diagnostic};

/// Which attachment resource a request addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `libredev_agent_instance`
    AgentInstance,
    /// `libredev_app`
    App,
    /// `libredev_metadata`
    Metadata,
}

/// Attachment types implemented by this module.
pub const TYPES: &[&str] = &[
    schemas::AGENT_INSTANCE_TYPE,
    schemas::APP_TYPE,
    schemas::METADATA_TYPE,
];

impl Kind {
    /// Resolve a request `type_name`; `None` for every other type.
    #[must_use]
    pub fn from_type(type_name: &str) -> Option<Self> {
        match type_name {
            schemas::AGENT_INSTANCE_TYPE => Some(Self::AgentInstance),
            schemas::APP_TYPE => Some(Self::App),
            schemas::METADATA_TYPE => Some(Self::Metadata),
            _ => None,
        }
    }

    /// Canonical Terraform type name for this kind.
    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::AgentInstance => schemas::AGENT_INSTANCE_TYPE,
            Self::App => schemas::APP_TYPE,
            Self::Metadata => schemas::METADATA_TYPE,
        }
    }

    /// Canonical state attribute order for this kind.
    #[must_use]
    pub const fn attributes(self) -> &'static [&'static str] {
        match self {
            Self::AgentInstance => schemas::AGENT_INSTANCE_ATTRIBUTES,
            Self::App => schemas::APP_ATTRIBUTES,
            Self::Metadata => schemas::METADATA_ATTRIBUTES,
        }
    }
}

/// Resource schemas for the attachment types, keyed by type name (mirrors
/// [`crate::unsupported::resource_schemas_by_type`]).
#[must_use]
pub fn resource_schemas_by_type() -> Vec<(String, pb::Schema)> {
    vec![
        (
            schemas::AGENT_INSTANCE_TYPE.to_owned(),
            schemas::agent_instance_schema(),
        ),
        (schemas::APP_TYPE.to_owned(), schemas::app_schema()),
        (
            schemas::METADATA_TYPE.to_owned(),
            schemas::metadata_schema(),
        ),
    ]
}

/// Read one object attribute; missing keys read as null.
fn attr<'a>(object: &'a Value, name: &str) -> &'a Value {
    object.get(name).unwrap_or(&Value::Null)
}

/// Normalize one `item` block element to the canonical shape.
fn normalize_item(item: &Value) -> Value {
    if !matches!(item, Value::Map(_)) {
        return item.clone();
    }
    Value::object(
        schemas::METADATA_ITEM_ATTRIBUTES
            .iter()
            .map(|key| (*key, item.get(key).cloned().unwrap_or(Value::Null))),
    )
}

/// Normalize one `healthcheck` block element to the canonical shape
/// (complete attributes in canonical order; values themselves are echoed).
fn normalize_healthcheck(item: &Value) -> Value {
    if !matches!(item, Value::Map(_)) {
        return item.clone();
    }
    Value::object(
        schemas::APP_HEALTHCHECK_ATTRIBUTES
            .iter()
            .map(|key| (*key, item.get(key).cloned().unwrap_or(Value::Null))),
    )
}

fn normalize_attr(name: &str, value: Value) -> Value {
    match name {
        "item" => match value {
            Value::Array(items) => {
                Value::Array(items.iter().map(normalize_item).collect::<Vec<_>>())
            }
            other => other,
        },
        "healthcheck" => match value {
            Value::Array(checks) => {
                Value::Array(checks.iter().map(normalize_healthcheck).collect::<Vec<_>>())
            }
            other => other,
        },
        _ => value,
    }
}

/// Rebuild a state object with complete attributes in canonical order.
#[must_use]
pub fn normalize(kind: Kind, state: &Value) -> Value {
    if state.is_null() {
        return Value::Null;
    }
    Value::object(kind.attributes().iter().map(|name| {
        let value = state.get(name).cloned().unwrap_or(Value::Null);
        (*name, normalize_attr(name, value))
    }))
}

/// True when a required string is known-but-missing-or-wrong (unknowns are
/// deferred to plan/apply, like the reference provider).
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

/// Validate a fully decoded attachment config.
#[must_use]
pub fn validate(kind: Kind, config: &Value) -> Vec<pb::Diagnostic> {
    let mut diagnostics = Vec::new();
    match kind {
        Kind::AgentInstance => {
            require_string(config, "agent_id", &mut diagnostics);
            require_string(config, "instance_id", &mut diagnostics);
        }
        Kind::App => {
            require_string(config, "agent_id", &mut diagnostics);
            if let Some(slug) = require_string(config, "slug", &mut diagnostics)
                && !slug
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                diagnostics.push(attribute_diagnostic(
                    "Invalid `slug` value".to_owned(),
                    format!("{slug:?} must use only letters, digits, hyphens, and underscores."),
                    "slug",
                ));
            }
            if let Value::Str(share) = attr(config, "share")
                && !share.is_empty()
                && !schemas::APP_SHARE_LEVELS.contains(&share.as_str())
            {
                diagnostics.push(attribute_diagnostic(
                    "Invalid `share` value".to_owned(),
                    format!(
                        "{share:?} is not one of: {}.",
                        schemas::APP_SHARE_LEVELS.join(", ")
                    ),
                    "share",
                ));
            }
            let has_url = matches!(attr(config, "url"), Value::Str(url) if !url.is_empty());
            let has_command =
                matches!(attr(config, "command"), Value::Array(items) if !items.is_empty());
            if has_url && has_command {
                diagnostics.push(error_diagnostic(
                    "App has both `url` and `command`".to_owned(),
                    "an app either proxies a URL or opens a terminal command, not both.".to_owned(),
                ));
            }
            if let Value::Str(open_in) = attr(config, "open_in")
                && !open_in.is_empty()
                && !schemas::APP_OPEN_IN_VALUES.contains(&open_in.as_str())
            {
                diagnostics.push(attribute_diagnostic(
                    "Invalid `open_in` value".to_owned(),
                    format!(
                        "{open_in:?} is not one of: {}.",
                        schemas::APP_OPEN_IN_VALUES.join(", ")
                    ),
                    "open_in",
                ));
            }
            if let Value::Array(checks) = attr(config, "healthcheck") {
                for check in checks {
                    match attr(check, "http_headers") {
                        Value::Null | Value::Unknown | Value::Map(_) => {}
                        other => diagnostics.push(attribute_diagnostic(
                            "Invalid `http_headers` value".to_owned(),
                            format!(
                                "healthcheck http_headers must be a string map, got {other:?}."
                            ),
                            "http_headers",
                        )),
                    }
                    let threshold_ok = match attr(check, "threshold") {
                        Value::Null | Value::Unknown => true,
                        Value::Int(v) => *v >= 1,
                        Value::Uint(v) => *v >= 1,
                        Value::F64(v) => *v >= 1.0 && v.fract() == 0.0,
                        other => {
                            diagnostics.push(attribute_diagnostic(
                                "Invalid `threshold` value".to_owned(),
                                format!(
                                    "healthcheck threshold must be a whole number, got {other:?}."
                                ),
                                "threshold",
                            ));
                            true
                        }
                    };
                    if !threshold_ok {
                        diagnostics.push(attribute_diagnostic(
                            "Invalid `threshold` value".to_owned(),
                            "healthcheck threshold must be a whole number of at least 1."
                                .to_owned(),
                            "threshold",
                        ));
                    }
                }
            }
        }
        Kind::Metadata => {
            require_string(config, "resource_id", &mut diagnostics);
            if let Value::Array(items) = attr(config, "item") {
                for (index, item) in items.iter().enumerate() {
                    if matches!(attr(item, "key"), Value::Null) {
                        diagnostics.push(error_diagnostic(
                            "Missing required attribute `key`".to_owned(),
                            format!("item block {index} must set `key`."),
                        ));
                    }
                }
            }
        }
    }
    diagnostics
}

/// Outcome of planning one attachment instance.
#[derive(Debug)]
pub struct PlanResult {
    /// Planned state (null for destroy).
    pub planned: Value,
    /// Attributes whose change forces replacement.
    pub requires_replace: Vec<&'static str>,
}

/// First known string among the candidates, if any.
fn first_known(candidates: &[&Value]) -> Option<String> {
    candidates
        .iter()
        .find_map(|value| value.as_str().map(str::to_owned))
}

/// Plan a create/update/destroy transition (spec 20 protocol 6
/// `PlanResourceChange`).
#[must_use]
pub fn plan(kind: Kind, prior: &Value, proposed: &Value, config: &Value) -> PlanResult {
    if proposed.is_null() {
        // Destroy: nothing to compute; apply returns the null state.
        return PlanResult {
            planned: Value::Null,
            requires_replace: Vec::new(),
        };
    }
    let mut requires_replace = Vec::new();
    if kind == Kind::AgentInstance {
        // A replacement decision must survive OpenTofu's apply-time re-plan:
        // `checkPlannedChange` runs `PlanResourceChange` a second time once
        // dependencies have applied, and aborts apply if the two plans
        // disagree ("was known, but now unknown"). An attribute that is
        // unknown at plan time is concrete on that re-plan, so an unknown
        // change here must already be planned as a replacement (identity
        // re-minted at apply) - planning it as an update would promise an
        // id the re-plan then revokes.
        for name in ["agent_id", "instance_id"] {
            let (prior_value, proposed_value) = (attr(prior, name), attr(proposed, name));
            let changed = match (prior_value, proposed_value) {
                (Value::Str(_), Value::Str(_) | Value::Unknown) => prior_value != proposed_value,
                _ => false,
            };
            if changed {
                requires_replace.push(name);
            }
        }
    }
    let planned = Value::object(kind.attributes().iter().map(|name| {
        let value = match *name {
            "id" => {
                if requires_replace.is_empty()
                    && let Value::Str(existing) = attr(prior, "id")
                {
                    Value::Str(existing.clone())
                } else {
                    Value::Unknown
                }
            }
            "display_name" => match attr(proposed, "display_name") {
                Value::Null => first_known(&[
                    attr(config, "display_name"),
                    attr(prior, "display_name"),
                    attr(config, "slug"),
                    attr(proposed, "slug"),
                ])
                .map_or(Value::Null, Value::Str),
                other => other.clone(),
            },
            "share" => match attr(proposed, "share") {
                Value::Null => Value::Str(
                    first_known(&[attr(config, "share"), attr(prior, "share")])
                        .filter(|share| !share.is_empty())
                        .unwrap_or_else(|| "owner".to_owned()),
                ),
                other => other.clone(),
            },
            other => normalize_attr(other, attr(proposed, other).clone()),
        };
        (*name, value)
    }));
    PlanResult {
        planned,
        requires_replace,
    }
}

/// Apply a create/update/destroy transition. Creates mint a fresh `UUIDv7`
/// `id`; destroys return null (offline resources have nothing to tear down).
#[must_use]
pub fn apply(kind: Kind, prior: &Value, planned: &Value) -> Value {
    if planned.is_null() {
        return Value::Null;
    }
    let state = Value::object(kind.attributes().iter().map(|name| {
        let planned_value = attr(planned, name);
        let value = match *name {
            "id" => match planned_value {
                Value::Str(existing) => Value::Str(existing.clone()),
                _ => match attr(prior, "id") {
                    Value::Str(existing) => Value::Str(existing.clone()),
                    _ => Value::Str(uuid::Uuid::now_v7().to_string()),
                },
            },
            "display_name" if planned_value.is_null() => {
                first_known(&[attr(planned, "slug"), attr(prior, "display_name")])
                    .map_or(Value::Null, Value::Str)
            }
            "share" if planned_value.is_null() => Value::Str(
                first_known(&[attr(prior, "share")])
                    .filter(|share| !share.is_empty())
                    .unwrap_or_else(|| "owner".to_owned()),
            ),
            // An unknown non-`id` attribute means the config was unknown at
            // apply time; the concrete config value already arrived in
            // `planned`, so any remaining unknown is emitted as null
            // (apply results must not carry unknowns).
            _ if matches!(planned_value, Value::Unknown) => Value::Null,
            other_attr => normalize_attr(other_attr, planned_value.clone()),
        };
        (*name, value)
    }));
    normalize(kind, &state)
}

#[cfg(test)]
mod tests {
    use super::{Kind, apply, normalize, plan, validate};
    use crate::msgpack::Value;
    use crate::proto as pb;
    use crate::schemas;

    fn str(value: &str) -> Value {
        Value::Str(value.to_owned())
    }

    #[test]
    fn kinds_resolve_from_type_names_only() {
        for type_name in super::TYPES {
            assert!(Kind::from_type(type_name).is_some(), "{type_name}");
        }
        assert_eq!(Kind::from_type(schemas::AGENT_TYPE), None);
        assert_eq!(Kind::from_type("libredev_nonsense"), None);
    }

    #[test]
    fn validate_checks_open_in_and_healthcheck_fields() {
        let bad_open_in = Value::object([
            ("agent_id", str("a")),
            ("slug", str("code")),
            ("open_in", str("popup")),
        ]);
        let diagnostics = validate(Kind::App, &bad_open_in);
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert!(diagnostics[0].summary.contains("open_in"));

        // Both canonical and historical spellings of the default mode pass.
        for open_in in ["tab", "window", "slim_window", "slim-window"] {
            let ok = Value::object([
                ("agent_id", str("a")),
                ("slug", str("code")),
                ("open_in", str(open_in)),
            ]);
            assert_eq!(validate(Kind::App, &ok), [] as [pb::Diagnostic; 0]);
        }

        let healthcheck = |threshold: Value, headers: Value| {
            Value::object([
                ("agent_id", str("a")),
                ("slug", str("code")),
                (
                    "healthcheck",
                    Value::Array(vec![Value::object([
                        ("interval", str("30s")),
                        ("threshold", threshold),
                        ("path", str("/healthz")),
                        ("http_headers", headers),
                    ])]),
                ),
            ])
        };
        let headers = Value::Map(vec![("Authorization".to_owned(), str("Basic x"))]);
        assert_eq!(
            validate(Kind::App, &healthcheck(Value::Int(3), headers.clone())),
            [] as [pb::Diagnostic; 0]
        );
        // Threshold must be a whole number >= 1.
        let diagnostics = validate(Kind::App, &healthcheck(Value::Int(0), headers.clone()));
        assert!(
            diagnostics.iter().any(|d| d.summary.contains("threshold")),
            "{diagnostics:?}"
        );
        // http_headers must be a string map.
        let diagnostics = validate(Kind::App, &healthcheck(Value::Int(1), str("nope")));
        assert!(
            diagnostics
                .iter()
                .any(|d| d.summary.contains("http_headers")),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn apply_normalizes_healthcheck_to_complete_canonical_keys() {
        let config = Value::object([
            ("agent_id", str("ldv_ag_x")),
            ("slug", str("code")),
            ("url", str("http://127.0.0.1:4000")),
            (
                "healthcheck",
                Value::Array(vec![Value::object([("path", str("/healthz"))])]),
            ),
        ]);
        let state = apply(Kind::App, &Value::Null, &config);
        let Value::Array(checks) = state.get("healthcheck").expect("healthcheck") else {
            panic!("healthcheck must stay a list");
        };
        let Value::Map(fields) = &checks[0] else {
            panic!("healthcheck element must be a map");
        };
        let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, schemas::APP_HEALTHCHECK_ATTRIBUTES);
        assert_eq!(
            checks[0].get("path"),
            Some(&str("/healthz")),
            "declared values echo"
        );
        assert_eq!(
            checks[0].get("interval"),
            Some(&Value::Null),
            "absent keys complete"
        );
    }

    #[test]
    fn validate_requires_identity_strings_and_share_levels() {
        let empty = Value::Null;
        assert_ne!(
            validate(Kind::AgentInstance, &empty),
            [] as [pb::Diagnostic; 0]
        );

        let ok = Value::object([("agent_id", str("ldv_ag_x")), ("instance_id", str("cid-1"))]);
        assert_eq!(
            validate(Kind::AgentInstance, &ok),
            [] as [pb::Diagnostic; 0]
        );

        let bad_share = Value::object([
            ("agent_id", str("a")),
            ("slug", str("code-server")),
            ("share", str("world")),
        ]);
        let diagnostics = validate(Kind::App, &bad_share);
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert!(diagnostics[0].summary.contains("share"));

        let bad_slug = Value::object([("agent_id", str("a")), ("slug", str("not ok!"))]);
        assert!(
            validate(Kind::App, &bad_slug)
                .iter()
                .any(|d| d.summary.contains("slug"))
        );

        // Unknowns defer; they fail at plan/apply, not validate.
        let unknown = Value::object([("agent_id", Value::Unknown), ("slug", Value::Unknown)]);
        assert_eq!(validate(Kind::App, &unknown), [] as [pb::Diagnostic; 0]);

        let both = Value::object([
            ("agent_id", str("a")),
            ("slug", str("ok")),
            ("url", str("http://127.0.0.1:8080")),
            ("command", Value::Array(vec![Value::Str("sh".to_owned())])),
        ]);
        assert!(
            validate(Kind::App, &both)
                .iter()
                .any(|d| d.summary.contains("both"))
        );

        let metadata = Value::object([
            ("resource_id", str("docker_container.workspace[0]")),
            ("daily_cost", Value::Int(0)),
            (
                "item",
                Value::Array(vec![Value::object([
                    ("key", str("image")),
                    ("value", str("img")),
                ])]),
            ),
        ]);
        assert_eq!(
            validate(Kind::Metadata, &metadata),
            [] as [pb::Diagnostic; 0]
        );
    }

    #[test]
    fn create_plan_mints_unknown_id_and_defaults_share() {
        let proposed = Value::object([("agent_id", str("ldv_ag_x")), ("slug", str("ide"))]);
        let result = plan(Kind::App, &Value::Null, &proposed, &proposed);
        assert_eq!(result.requires_replace, [] as [&str; 0]);
        let planned = &result.planned;
        assert!(matches!(planned.get("id"), Some(Value::Unknown)));
        assert_eq!(planned.get("share").and_then(Value::as_str), Some("owner"));
        assert_eq!(
            planned.get("display_name").and_then(Value::as_str),
            Some("ide")
        );
    }

    #[test]
    fn update_plan_reuses_id_and_agent_instance_forces_replace() {
        let prior = Value::object([
            ("id", str("id-1")),
            ("agent_id", str("a1")),
            ("instance_id", str("i1")),
        ]);
        let mut fields = Vec::new();
        for (name, value) in [
            ("id", str("id-1")),
            ("agent_id", str("a2")),
            ("instance_id", str("i1")),
        ] {
            fields.push((name, value));
        }
        let proposed = Value::Map(
            fields
                .into_iter()
                .map(|(n, v): (&str, Value)| (n.to_owned(), v))
                .collect(),
        );
        let result = plan(Kind::AgentInstance, &prior, &proposed, &proposed);
        assert_eq!(result.requires_replace, vec!["agent_id"]);
        assert!(matches!(result.planned.get("id"), Some(Value::Unknown)));

        let same = plan(Kind::AgentInstance, &prior, &prior, &prior);
        assert_eq!(same.requires_replace, [] as [&str; 0]);
        assert_eq!(same.planned.get("id").and_then(Value::as_str), Some("id-1"));
    }

    #[test]
    fn unknown_force_replace_change_replaces_so_the_id_never_flips() {
        // The live-lane reproduction: `instance_id` references a resource
        // that is being re-created, so it plans as unknown and only resolves
        // to a fresh id on OpenTofu's apply-time re-plan. Both plan passes
        // must agree; promising a preserved id to the first pass and
        // revoking it in the second is what aborted apply.
        let prior = Value::object([
            ("id", str("id-1")),
            ("agent_id", str("a1")),
            ("instance_id", str("i1")),
        ]);
        let pending = Value::object([("agent_id", str("a1")), ("instance_id", Value::Unknown)]);
        let result = plan(Kind::AgentInstance, &prior, &pending, &pending);
        assert_eq!(result.requires_replace, vec!["instance_id"]);
        assert!(matches!(result.planned.get("id"), Some(Value::Unknown)));

        // The re-plan sees the resolved id. A different container keeps the
        // replacement decision; an identical binding honestly plans as an
        // update (unknowns resolve to anything, so both stay compatible).
        let settled = Value::object([("agent_id", str("a1")), ("instance_id", str("i2"))]);
        let result = plan(Kind::AgentInstance, &prior, &settled, &settled);
        assert_eq!(result.requires_replace, vec!["instance_id"]);
        assert!(matches!(result.planned.get("id"), Some(Value::Unknown)));

        let settled = Value::object([("agent_id", str("a1")), ("instance_id", str("i1"))]);
        let result = plan(Kind::AgentInstance, &prior, &settled, &settled);
        assert_eq!(result.requires_replace, [] as [&str; 0]);
        assert_eq!(
            result.planned.get("id").and_then(Value::as_str),
            Some("id-1")
        );
    }

    #[test]
    fn apply_mints_uuidv7_and_normalizes_item_blocks() {
        let planned = Value::object([
            ("id", Value::Unknown),
            ("resource_id", str("docker_container.workspace[0]")),
            ("daily_cost", Value::Int(0)),
            (
                "item",
                Value::Array(vec![Value::object([("key", str("image"))])]),
            ),
        ]);
        let state = apply(Kind::Metadata, &Value::Null, &planned);
        let id = state.get("id").and_then(Value::as_str).expect("id");
        assert_eq!(
            uuid::Uuid::parse_str(id).expect("uuidv7").get_version(),
            Some(uuid::Version::SortRand)
        );
        let item = state
            .get("item")
            .and_then(|item| item.get("0").or(Some(item)))
            .expect("item list");
        let item = match item {
            Value::Array(items) => &items[0],
            other => panic!("items must stay a list, got {other:?}"),
        };
        let names: Vec<&str> = match item {
            Value::Map(fields) => fields.iter().map(|(name, _)| name.as_str()).collect(),
            other => panic!("item must normalize to a map, got {other:?}"),
        };
        assert_eq!(names, schemas::METADATA_ITEM_ATTRIBUTES);

        assert!(apply(Kind::App, &Value::Null, &Value::Null).is_null());
        let destroyed = plan(Kind::App, &Value::Null, &Value::Null, &Value::Null);
        assert!(destroyed.planned.is_null());
    }

    #[test]
    fn normalize_completes_every_attribute_in_order() {
        let state = normalize(Kind::AgentInstance, &Value::object([("id", str("x"))]));
        let names: Vec<String> = match &state {
            Value::Map(fields) => fields.iter().map(|(name, _)| name.clone()).collect(),
            other => panic!("normalized state is a map, got {other:?}"),
        };
        assert_eq!(
            names,
            schemas::AGENT_INSTANCE_ATTRIBUTES
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        );
        assert!(normalize(Kind::App, &Value::Null).is_null());
    }
}
