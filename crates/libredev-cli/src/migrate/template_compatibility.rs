//! Reviewed Coder-template compatibility transformation.
//!
//! The bundled provider intentionally serves only `libredev/libredev` and only
//! `libredev_*` schemas. This module is the importer's explicit boundary: it
//! rewrites the reviewed Coder provider declarations and references into that
//! contract, validates static incompatible constructs, and rebuilds a
//! deterministic uncompressed tar. It never edits the captured bundle.
//!
//! Not every Coder schema is compatible. In particular, external auth,
//! Coder-only agent/app shapes, and metadata `daily_cost` (whose units changed)
//! refuse before upload rather than being silently approximated.

#![allow(clippy::case_sensitive_file_extension_comparisons)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Cursor;

use anyhow::{Context as _, Result, bail};
use serde_json::Value;
use sha2::Digest as _;

const META_ATTRIBUTES: &[&str] = &["count", "for_each", "depends_on", "provider", "lifecycle"];

const TYPE_MAP: &[(&str, &str)] = &[
    ("coder_agent", "libredev_agent"),
    ("coder_agent_instance", "libredev_agent_instance"),
    ("coder_app", "libredev_app"),
    ("coder_metadata", "libredev_metadata"),
    ("coder_devcontainer", "libredev_devcontainer"),
    ("coder_script", "libredev_script"),
    ("coder_env", "libredev_env"),
    ("coder_workspace", "libredev_workspace"),
    ("coder_workspace_owner", "libredev_workspace_owner"),
    ("coder_provisioner", "libredev_provisioner"),
    ("coder_parameter", "libredev_parameter"),
    ("coder_workspace_tags", "libredev_workspace_tags"),
    ("coder_script_order", "libredev_script_order"),
];

#[derive(Clone, Copy)]
struct Spec {
    attributes: &'static [&'static str],
    blocks: &'static [&'static str],
}

const AGENT_ATTRS: &[&str] = &[
    "url",
    "instance_id",
    "instance_type",
    "os",
    "arch",
    "env",
    "display_apps",
    "startup_script",
    "startup_script_timeout",
    "shutdown_script",
    "shutdown_timeout",
];
const AGENT_INSTANCE_ATTRS: &[&str] = &["agent_id", "instance_id"];
const APP_ATTRS: &[&str] = &[
    "agent_id",
    "display_name",
    "slug",
    "icon",
    "url",
    "share",
    "subdomain",
    "external",
    "order",
    "group",
    "tooltip",
    "hidden",
    "open_in",
];
const METADATA_ATTRS: &[&str] = &["resource_id", "icon", "hide"];
const DEVCONTAINER_ATTRS: &[&str] = &[
    "agent_id",
    "name",
    "workspace_folder",
    "config_path",
    "cpu_limit_milli",
    "memory_limit_mb",
    "gpu_ids",
];
const EXTERNAL_AGENT_ATTRS: &[&str] = &[
    "url",
    "os",
    "arch",
    "auth",
    "identity_provider",
    "instance_id",
];
const SCRIPT_ATTRS: &[&str] = &[
    "agent_id",
    "display_name",
    "icon",
    "script",
    "run_on_start",
    "run_on_stop",
    "start_blocks_login",
    "log_path",
    "run_as",
    "timeout",
    "cron",
];
const ENV_ATTRS: &[&str] = &["agent_id", "name", "value", "merge_strategy"];
const PARAMETER_ATTRS: &[&str] = &[
    "name",
    "display_name",
    "description",
    "type",
    "form_type",
    "styling",
    "mutable",
    "default",
    "icon",
    "sensitive",
    "order",
    "ephemeral",
];
const PRESET_ATTRS: &[&str] = &["name", "description", "icon", "default", "parameters"];
const TAGS_ATTRS: &[&str] = &["tags"];
const NO_ATTRS: &[&str] = &[];
const NO_BLOCKS: &[&str] = &[];
const METADATA_BLOCKS: &[&str] = &["metadata"];
const ITEM_BLOCKS: &[&str] = &["item"];
const PARAMETER_BLOCKS: &[&str] = &["option", "validation"];
const PRESET_BLOCKS: &[&str] = &["prebuild"];
const ORDER_BLOCKS: &[&str] = &["rule"];

fn spec(type_name: &str) -> Option<Spec> {
    let spec = match type_name {
        "libredev_agent" => Spec {
            attributes: AGENT_ATTRS,
            blocks: METADATA_BLOCKS,
        },
        "libredev_agent_instance" => Spec {
            attributes: AGENT_INSTANCE_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_app" => Spec {
            attributes: APP_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_metadata" => Spec {
            attributes: METADATA_ATTRS,
            blocks: ITEM_BLOCKS,
        },
        "libredev_devcontainer" => Spec {
            attributes: DEVCONTAINER_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_external_agent" => Spec {
            attributes: EXTERNAL_AGENT_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_script" => Spec {
            attributes: SCRIPT_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_env" => Spec {
            attributes: ENV_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_workspace" | "libredev_workspace_owner" | "libredev_provisioner" => Spec {
            attributes: NO_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_parameter" => Spec {
            attributes: PARAMETER_ATTRS,
            blocks: PARAMETER_BLOCKS,
        },
        "libredev_workspace_preset" => Spec {
            attributes: PRESET_ATTRS,
            blocks: PRESET_BLOCKS,
        },
        "libredev_workspace_tags" => Spec {
            attributes: TAGS_ATTRS,
            blocks: NO_BLOCKS,
        },
        "libredev_script_order" => Spec {
            attributes: NO_ATTRS,
            blocks: ORDER_BLOCKS,
        },
        _ => return None,
    };
    Some(spec)
}

fn nested_spec(parent: &str, block: &str) -> Option<Spec> {
    match (parent, block) {
        ("libredev_agent", "metadata") => Some(Spec {
            attributes: &[
                "key",
                "display_name",
                "script",
                "timeout",
                "interval",
                "order",
            ],
            blocks: NO_BLOCKS,
        }),
        ("libredev_metadata", "item") => Some(Spec {
            attributes: &["key", "display_name", "value", "sensitive", "order"],
            blocks: NO_BLOCKS,
        }),
        ("libredev_parameter", "option") => Some(Spec {
            attributes: &["name", "description", "value", "icon"],
            blocks: NO_BLOCKS,
        }),
        ("libredev_parameter", "validation") => Some(Spec {
            attributes: &["min", "max", "monotonic", "regex", "error"],
            blocks: NO_BLOCKS,
        }),
        ("libredev_workspace_preset", "prebuild") => Some(Spec {
            attributes: &["instances", "expiration_policy", "scheduling"],
            blocks: NO_BLOCKS,
        }),
        ("libredev_script_order", "rule") => Some(Spec {
            attributes: &["run", "after", "requires", "phase"],
            blocks: NO_BLOCKS,
        }),
        _ => None,
    }
}

fn mapped_type(source: &str) -> Option<&'static str> {
    TYPE_MAP
        .iter()
        .find_map(|(coder, libredev)| (*coder == source).then_some(*libredev))
}

fn canonical_type(source: &str, path: &str) -> Result<Option<String>> {
    if let Some(mapped) = mapped_type(source) {
        return Ok(Some(mapped.to_owned()));
    }
    if source == "coder_external_auth" || source == "libredev_external_auth" {
        bail!(
            "{path}: {source} is unsupported: external authentication is deferred and must not be imported or have its credentials read"
        );
    }
    if source.starts_with("coder_") {
        bail!(
            "{path}: unsupported Coder provider type {source:?}; no reviewed transformation exists"
        );
    }
    if source.starts_with("libredev_") && spec(source).is_none() {
        bail!("{path}: unsupported libredev provider type {source:?}");
    }
    Ok(None)
}

fn validate_names(
    attributes: impl IntoIterator<Item = String>,
    blocks: impl IntoIterator<Item = String>,
    spec: Spec,
    parent: &str,
    path: &str,
) -> Result<()> {
    for attribute in attributes {
        if !META_ATTRIBUTES.contains(&attribute.as_str())
            && !spec.attributes.contains(&attribute.as_str())
        {
            bail!(
                "{path}: unsupported attribute {parent}.{attribute}; refusing upload instead of dropping it"
            );
        }
    }
    for block in blocks {
        if block == "lifecycle" {
            continue;
        }
        if !spec.blocks.contains(&block.as_str()) || nested_spec(parent, &block).is_none() {
            bail!("{path}: unsupported or incompatible block {parent}.{block}; refusing upload");
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum LiteralContext {
    Agent,
    App,
    Parameter,
    ParameterOption,
    Env,
    Script,
    ScriptOrderRule,
}

fn literal_context(parent: &str, block: Option<&str>) -> Option<LiteralContext> {
    match (parent, block) {
        ("libredev_agent", _) => Some(LiteralContext::Agent),
        ("libredev_app", _) => Some(LiteralContext::App),
        ("libredev_parameter", None) => Some(LiteralContext::Parameter),
        ("libredev_parameter", Some("option")) => Some(LiteralContext::ParameterOption),
        ("libredev_env", _) => Some(LiteralContext::Env),
        ("libredev_script", _) => Some(LiteralContext::Script),
        ("libredev_script_order", Some("rule")) => Some(LiteralContext::ScriptOrderRule),
        _ => None,
    }
}

fn string_encoded(value: &Value) -> Option<String> {
    match value {
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::Array(_) | Value::Object(_) => Some(value.to_string()),
        _ => None,
    }
}

fn transform_literal(context: LiteralContext, attribute: &str, value: &Value) -> Result<Value> {
    let mut output = value.clone();
    match context {
        LiteralContext::Agent => match attribute {
            "os" => {
                if value.as_str() == Some("darwin") {
                    output = Value::String("macos".to_owned());
                }
                if let Some(os) = output.as_str()
                    && !["linux", "windows", "macos", "freebsd", "openbsd"].contains(&os)
                {
                    bail!(
                        "unsupported agent os {os:?}; expected linux, windows, macos, freebsd, or openbsd"
                    );
                }
            }
            "arch" => {
                if let Some(arch) = output.as_str()
                    && !["amd64", "armv7", "arm64"].contains(&arch)
                {
                    bail!("unsupported agent arch {arch:?}");
                }
            }
            "startup_script_timeout" | "shutdown_timeout" => {
                if let Some(seconds) = value.as_i64() {
                    if seconds < 0 {
                        bail!("agent script timeout must not be negative");
                    }
                    output = Value::String(format!("{seconds}s"));
                }
            }
            _ => {}
        },
        LiteralContext::App => match attribute {
            "share" => {
                if let Some(share) = output.as_str()
                    && !["owner", "authenticated", "public"].contains(&share)
                {
                    bail!("unsupported app share {share:?}");
                }
            }
            "open_in" => {
                if let Some(mode) = output.as_str()
                    && !["tab", "window", "slim_window", "slim-window"].contains(&mode)
                {
                    bail!("unsupported app open_in {mode:?}");
                }
            }
            _ => {}
        },
        LiteralContext::Parameter => match attribute {
            "type" => {
                if let Some(kind) = output.as_str()
                    && !["string", "number", "bool", "list(string)"].contains(&kind)
                {
                    bail!("unsupported parameter type {kind:?}");
                }
            }
            "form_type" => {
                if let Some(form) = output.as_str() {
                    output = Value::String(
                        match form {
                            "tag-select" | "tag_select" => "tagselect",
                            "multi-select" | "multi_select" => "multiselect",
                            other => other,
                        }
                        .to_owned(),
                    );
                }
                if let Some(form) = output.as_str()
                    && ![
                        "radio",
                        "dropdown",
                        "input",
                        "textarea",
                        "slider",
                        "checkbox",
                        "switch",
                        "tagselect",
                        "multiselect",
                    ]
                    .contains(&form)
                {
                    bail!("unsupported parameter form_type {form:?}; refusing upload");
                }
            }
            "default" => {
                if let Some(string) = string_encoded(value) {
                    output = Value::String(string);
                }
            }
            _ => {}
        },
        LiteralContext::ParameterOption if attribute == "value" => {
            if let Some(string) = string_encoded(value) {
                output = Value::String(string);
            }
        }
        LiteralContext::Env if attribute == "merge_strategy" => {
            if let Some(strategy) = output.as_str()
                && !["replace", "append", "prepend", "error"].contains(&strategy)
            {
                bail!("unsupported env merge_strategy {strategy:?}");
            }
        }
        LiteralContext::Script => match attribute {
            "timeout" => {
                if let Some(seconds) = output.as_i64()
                    && seconds < 0
                {
                    bail!("script timeout must not be negative");
                }
                if !output.is_number() && !output.is_null() {
                    bail!("script timeout must be a whole number of seconds");
                }
            }
            "run_on_start" | "run_on_stop" | "start_blocks_login"
                if !output.is_boolean() && !output.is_null() =>
            {
                bail!("script {attribute} must be a boolean");
            }
            "run_on_start" | "run_on_stop" | "start_blocks_login" => {}
            _ => {}
        },
        LiteralContext::ScriptOrderRule => match attribute {
            "requires" => {
                if let Some(requirement) = output.as_str()
                    && !["", "success", "completion"].contains(&requirement)
                {
                    bail!("unsupported script-order requires {requirement:?}");
                }
            }
            "phase" => {
                if let Some(phase) = output.as_str()
                    && !["", "start", "stop"].contains(&phase)
                {
                    bail!("unsupported script-order phase {phase:?}");
                }
            }
            _ => {}
        },
        _ => {}
    }
    Ok(output)
}

fn validate_parameter_form(type_name: &str, form: &str, options: usize, path: &str) -> Result<()> {
    let allowed: &[&str] = match (type_name, options > 0) {
        ("string" | "number" | "bool", true) => &["radio", "dropdown"],
        ("string", false) => &["input", "textarea"],
        ("number", false) => &["input", "slider"],
        ("bool", false) => &["checkbox", "switch"],
        ("list(string)", true) => &["radio", "multiselect"],
        ("list(string)", false) => &["tagselect"],
        _ => &[],
    };
    if !allowed.contains(&form) {
        bail!(
            "{path}: parameter form_type {form:?} is incompatible with type {type_name:?} and {options} options"
        );
    }
    Ok(())
}

fn rewrite_reference_tokens(input: &str) -> Result<String> {
    let mut output = input.to_owned();
    for (coder, libredev) in TYPE_MAP {
        let needle = format!("{coder}.");
        let replacement = format!("{libredev}.");
        let mut replaced = String::with_capacity(output.len());
        let mut rest = output.as_str();
        while let Some(index) = rest.find(&needle) {
            let before = rest.as_bytes()[..index].last().copied();
            if before
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                replaced.push_str(&rest[..index + needle.len()]);
            } else {
                replaced.push_str(&rest[..index]);
                replaced.push_str(&replacement);
            }
            rest = &rest[index + needle.len()..];
        }
        replaced.push_str(rest);
        output = replaced;
    }

    // A remaining Coder type followed by a traversal dot is an unsupported
    // reference, not something OpenTofu should discover after upload.
    let bytes = output.as_bytes();
    let mut index = 0;
    while index + 6 < bytes.len() {
        if &bytes[index..index + 6] != b"coder_" {
            index += 1;
            continue;
        }
        let before = index.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        if before.is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')) {
            index += 6;
            continue;
        }
        let mut end = index + 6;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end < bytes.len() && bytes[end] == b'.' {
            bail!(
                "unsupported Coder reference {:?} in {input:?}; no reviewed transformation exists",
                &output[index..=end]
            );
        }
        index = end.max(index + 6);
    }
    Ok(output)
}

fn rewrite_selector_expression(expression: &mut hcl::edit::expr::Expression) -> Result<()> {
    use hcl::edit::expr::Expression;
    match expression {
        Expression::String(value) => {
            *value.value_mut() = rewrite_reference_tokens(value.value())?;
        }
        Expression::Array(items) => {
            for item in items {
                rewrite_selector_expression(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn set_label(label: &mut hcl::edit::structure::BlockLabel, value: &str) {
    use hcl::edit::structure::BlockLabel;
    match label {
        BlockLabel::String(string) => value.clone_into(string.value_mut()),
        BlockLabel::Ident(ident) => *ident.value_mut() = hcl::edit::Ident::new(value),
    }
}

fn literal_json(expression: &hcl::edit::expr::Expression) -> Option<Value> {
    use hcl::edit::expr::Expression;
    match expression {
        Expression::Null(_) => Some(Value::Null),
        Expression::Bool(value) => Some(Value::Bool(*value.value())),
        Expression::Number(value) => value
            .to_string()
            .parse::<Value>()
            .ok()
            .or_else(|| Some(Value::String(value.to_string()))),
        Expression::String(value) => Some(Value::String(value.value().clone())),
        Expression::Array(items) => items
            .iter()
            .map(literal_json)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Expression::Object(entries) => {
            let mut object = serde_json::Map::new();
            for (key, value) in entries {
                let key = key
                    .as_ident()
                    .map(|key| key.as_str().to_owned())
                    .or_else(|| {
                        key.as_expr().and_then(|expression| match expression {
                            Expression::String(value) => Some(value.value().clone()),
                            _ => None,
                        })
                    })?;
                object.insert(key, literal_json(value.expr())?);
            }
            Some(Value::Object(object))
        }
        _ => None,
    }
}

fn set_literal(expression: &mut hcl::edit::expr::Expression, value: &Value) -> Result<()> {
    *expression = value
        .to_string()
        .parse::<hcl::edit::expr::Expression>()
        .map_err(|error| anyhow::anyhow!("cannot render transformed literal: {error}"))?;
    Ok(())
}

fn transform_hcl_literals(
    body: &mut hcl::edit::structure::Body,
    parent: &str,
    block_name: Option<&str>,
    path: &str,
) -> Result<()> {
    let parameter_type = (parent == "libredev_parameter" && block_name.is_none()).then(|| {
        body.get_attribute("type")
            .and_then(|attribute| literal_json(&attribute.value))
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_else(|| "string".to_owned())
    });
    let option_count = body.get_blocks("option").count();
    if let Some(context) = literal_context(parent, block_name) {
        for mut attribute in body.attributes_mut() {
            let name = attribute.key.as_str().to_owned();
            if let Some(literal) = literal_json(attribute.value_mut()) {
                let transformed = transform_literal(context, &name, &literal)
                    .with_context(|| format!("{path}: {parent}.{name}"))?;
                if parent == "libredev_parameter"
                    && name == "form_type"
                    && let (Some(type_name), Some(form)) =
                        (parameter_type.as_deref(), transformed.as_str())
                {
                    validate_parameter_form(type_name, form, option_count, path)?;
                }
                if transformed != literal {
                    set_literal(attribute.value_mut(), &transformed)?;
                }
            }
            if parent == "libredev_script_order" && matches!(name.as_str(), "run" | "after") {
                rewrite_selector_expression(attribute.value_mut())
                    .with_context(|| format!("{path}: {parent}.{name}"))?;
            }
        }
    }
    for nested in body.blocks_mut() {
        let name = nested.ident.as_str();
        transform_hcl_literals(&mut nested.body, parent, Some(name), path)?;
    }
    Ok(())
}

fn validate_hcl_nested(
    body: &hcl::edit::structure::Body,
    parent: &str,
    block: &str,
    path: &str,
) -> Result<()> {
    let Some(spec) = nested_spec(parent, block) else {
        return Ok(());
    };
    validate_names(
        body.attributes()
            .map(|attribute| attribute.key.as_str().to_owned()),
        body.blocks().map(|nested| nested.ident.as_str().to_owned()),
        spec,
        block,
        path,
    )?;
    for nested_block in body.blocks() {
        if nested_block.ident.as_str() != "lifecycle" {
            bail!(
                "{path}: unsupported nested block {block}.{}",
                nested_block.ident.as_str()
            );
        }
    }
    Ok(())
}

fn validate_hcl_shapes(body: &hcl::edit::structure::Body, parent: &str, path: &str) -> Result<()> {
    if parent != "libredev_agent" {
        return Ok(());
    }
    for (name, collection) in [("display_apps", "array"), ("env", "object")] {
        let Some(attribute) = body.get_attribute(name) else {
            continue;
        };
        if let Some(value) = literal_json(&attribute.value) {
            let valid = match collection {
                "array" => value.is_array(),
                "object" => value.is_object(),
                _ => unreachable!(),
            };
            if !valid && !value.is_null() {
                bail!(
                    "{path}: agent {name} must be a literal {collection} or a dynamic expression"
                );
            }
        }
    }
    Ok(())
}

fn validate_hcl_declaration(
    body: &hcl::edit::structure::Body,
    parent: &str,
    path: &str,
) -> Result<()> {
    let Some(spec) = spec(parent) else {
        return Ok(());
    };
    validate_names(
        body.attributes()
            .map(|attribute| attribute.key.as_str().to_owned()),
        body.blocks().map(|block| block.ident.as_str().to_owned()),
        spec,
        parent,
        path,
    )?;
    validate_hcl_shapes(body, parent, path)?;
    for block in body.blocks() {
        let name = block.ident.as_str();
        if name == "lifecycle" {
            continue;
        }
        validate_hcl_nested(&block.body, parent, name, path)?;
        if parent == "libredev_script_order" && name == "rule" {
            transform_order_rule_shape(&block.body).with_context(|| path.to_owned())?;
        }
    }
    if parent == "libredev_script_order" && !body.has_blocks("rule") {
        bail!("{path}: libredev_script_order requires at least one rule block");
    }
    Ok(())
}

fn transform_order_rule_shape(body: &hcl::edit::structure::Body) -> Result<()> {
    for name in ["run", "after"] {
        let Some(attribute) = body.get_attribute(name) else {
            bail!("script-order rule requires {name}");
        };
        match &attribute.value {
            hcl::edit::expr::Expression::Array(items) if !items.is_empty() => {}
            hcl::edit::expr::Expression::Array(_) => {
                bail!("script-order rule {name} must select at least one script");
            }
            _ => bail!("script-order rule {name} must be a list of selectors"),
        }
    }
    Ok(())
}

fn process_required_providers(block: &mut hcl::edit::structure::Block) -> Result<()> {
    let old = std::mem::take(&mut block.body);
    let mut structures: Vec<hcl::edit::structure::Structure> = old.into_iter().collect();
    for structure in &mut structures {
        let hcl::edit::structure::Structure::Attribute(attribute) = structure else {
            continue;
        };
        if attribute.key.as_str() == "coder" {
            attribute
                .key
                .value_mut()
                .clone_from(&hcl::edit::Ident::new("libredev"));
        }
        transform_provider_source(&mut attribute.value)?;
    }
    block.body = structures.into_iter().collect();
    Ok(())
}

fn transform_provider_source(expression: &mut hcl::edit::expr::Expression) -> Result<()> {
    use hcl::edit::expr::Expression;
    match expression {
        Expression::String(value) if value.value() == "coder/coder" => {
            "libredev/libredev".clone_into(value.value_mut());
        }
        Expression::String(value) if value.value().starts_with("coder/") => {
            bail!(
                "unsupported Coder provider source {:?}; only coder/coder has a reviewed mapping",
                value.value()
            );
        }
        Expression::Object(object) => {
            for (key, item) in object {
                if key.as_ident().is_some_and(|key| key.as_str() == "source") {
                    transform_provider_source(item.expr_mut())?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn process_terraform(block: &mut hcl::edit::structure::Block) -> Result<()> {
    for nested in block.body.blocks_mut() {
        if nested.ident.as_str() == "required_providers" {
            process_required_providers(nested)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct ReferenceRewriter {
    errors: Vec<String>,
}

impl hcl::edit::visit_mut::VisitMut for ReferenceRewriter {
    fn visit_traversal_mut(&mut self, traversal: &mut hcl::edit::expr::Traversal) {
        use hcl::edit::expr::{Expression, TraversalOperator};
        let mut root_data = false;
        let mut root_replacement = None;
        if let Expression::Variable(variable) = &traversal.expr {
            let name = variable.as_str();
            if name == "data" {
                root_data = true;
            } else if name.starts_with("coder_") {
                if let Some(mapped) = mapped_type(name) {
                    root_replacement = Some(mapped);
                } else {
                    self.errors
                        .push(format!("unsupported Coder reference {name}"));
                }
            }
        }
        if root_data
            && let Some(TraversalOperator::GetAttr(identifier)) =
                traversal.operators.first().map(hcl::edit::Decorated::value)
        {
            let name = identifier.as_str();
            if name.starts_with("coder_") {
                if let Some(mapped) = mapped_type(name) {
                    if let Some(TraversalOperator::GetAttr(identifier)) = traversal
                        .operators
                        .first_mut()
                        .map(hcl::edit::Decorated::value_mut)
                    {
                        *identifier.value_mut() = hcl::edit::Ident::new(mapped);
                    }
                } else {
                    self.errors
                        .push(format!("unsupported Coder data reference {name}"));
                }
            }
        }
        if let Some(mapped) = root_replacement
            && let Expression::Variable(variable) = &mut traversal.expr
        {
            *variable.value_mut() = hcl::edit::Ident::new(mapped);
        }
        hcl::edit::visit_mut::visit_traversal_mut(self, traversal);
    }
}

fn transform_hcl(source: &str, path: &str) -> Result<String> {
    let mut body = source
        .parse::<hcl::edit::structure::Body>()
        .with_context(|| format!("{path}: invalid HCL"))?;
    for block in body.blocks_mut() {
        match block.ident.as_str() {
            "resource" | "data" => {
                if block.labels.len() != 2 {
                    bail!(
                        "{path}: {} block requires type and name labels",
                        block.ident.as_str()
                    );
                }
                let source_type = block.labels[0].as_str().to_owned();
                let Some(target) = canonical_type(&source_type, path)? else {
                    continue;
                };
                validate_hcl_declaration(&block.body, &target, path)?;
                transform_hcl_literals(&mut block.body, &target, None, path)?;
                set_label(&mut block.labels[0], &target);
            }
            "provider" => {
                if block.labels.len() == 1 && block.labels[0].as_str() == "coder" {
                    set_label(&mut block.labels[0], "libredev");
                }
            }
            "terraform" => process_terraform(block)?,
            _ => {}
        }
    }
    let mut rewriter = ReferenceRewriter::default();
    hcl::edit::visit_mut::VisitMut::visit_body_mut(&mut rewriter, &mut body);
    if !rewriter.errors.is_empty() {
        bail!("{path}: {}", rewriter.errors.join("; "));
    }
    Ok(body.to_string())
}

fn rename_json_key(object: &mut serde_json::Map<String, Value>, old: &str, new: &str) {
    if !object.contains_key(old) {
        return;
    }
    let old_value = object.remove(old);
    object.insert(new.to_owned(), old_value.expect("checked key"));
}

fn validate_json_names(
    object: &serde_json::Map<String, Value>,
    spec: Spec,
    parent: &str,
    path: &str,
) -> Result<()> {
    validate_names(
        object
            .keys()
            .filter(|key| !spec.blocks.contains(&key.as_str()))
            .cloned(),
        object
            .iter()
            .filter(|(key, value)| {
                spec.blocks.contains(&key.as_str())
                    || (value.is_object() && nested_spec(parent, key).is_some())
            })
            .map(|(key, _)| key.clone()),
        spec,
        parent,
        path,
    )
}

fn transform_json_literals(
    object: &mut serde_json::Map<String, Value>,
    parent: &str,
    block: Option<&str>,
    path: &str,
) -> Result<()> {
    let parameter_type = (parent == "libredev_parameter" && block.is_none()).then(|| {
        object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("string")
            .to_owned()
    });
    let option_count = match object.get("option") {
        Some(Value::Array(options)) => options.len(),
        Some(Value::Object(_)) => 1,
        _ => 0,
    };
    if let Some(context) = literal_context(parent, block) {
        for (name, value) in object.iter_mut() {
            let dynamic = value.as_str().is_some_and(|text| text.contains("${"));
            if !dynamic {
                let transformed = transform_literal(context, name, value)
                    .with_context(|| format!("{path}: {parent}.{name}"))?;
                if parent == "libredev_parameter"
                    && name == "form_type"
                    && let (Some(type_name), Some(form)) =
                        (parameter_type.as_deref(), transformed.as_str())
                {
                    validate_parameter_form(type_name, form, option_count, path)?;
                }
                *value = transformed;
            }
            if parent == "libredev_script_order"
                && matches!(name.as_str(), "run" | "after")
                && let Value::Array(items) = value
            {
                for item in items {
                    if let Value::String(selector) = item {
                        *selector = rewrite_reference_tokens(selector)?;
                    }
                }
            }
        }
    }
    for (name, value) in object {
        if let Some(nested) = nested_spec(parent, name) {
            let _ = nested;
            match value {
                Value::Object(nested_object) => {
                    validate_json_nested(nested_object, parent, name, path)?;
                    transform_json_literals(nested_object, parent, Some(name), path)?;
                }
                Value::Array(entries) => {
                    for entry in entries {
                        if let Value::Object(nested_object) = entry {
                            validate_json_nested(nested_object, parent, name, path)?;
                            transform_json_literals(nested_object, parent, Some(name), path)?;
                        }
                    }
                }
                _ => bail!("{path}: {parent}.{name} must be an object or list of objects"),
            }
        }
    }
    Ok(())
}

fn validate_json_nested(
    object: &serde_json::Map<String, Value>,
    parent: &str,
    block: &str,
    path: &str,
) -> Result<()> {
    let Some(spec) = nested_spec(parent, block) else {
        return Ok(());
    };
    validate_names(
        object.keys().cloned(),
        std::iter::empty(),
        spec,
        block,
        path,
    )?;
    if parent == "libredev_script_order" && block == "rule" {
        for name in ["run", "after"] {
            match object.get(name) {
                Some(Value::Array(selectors)) if !selectors.is_empty() => {}
                Some(Value::Array(_)) => {
                    bail!("{path}: script-order rule {name} must select at least one script");
                }
                _ => bail!("{path}: script-order rule requires a {name} selector list"),
            }
        }
    }
    for (name, value) in object {
        if nested_spec(block, name).is_some() {
            bail!("{path}: unsupported nested block {block}.{name}");
        }
        let _ = value;
    }
    Ok(())
}

fn validate_json_shapes(
    object: &serde_json::Map<String, Value>,
    parent: &str,
    path: &str,
) -> Result<()> {
    if parent != "libredev_agent" {
        return Ok(());
    }
    for (name, collection) in [("display_apps", "array"), ("env", "object")] {
        let Some(value) = object.get(name) else {
            continue;
        };
        if value.is_null() || value.as_str().is_some_and(|text| text.contains("${")) {
            continue;
        }
        let valid = match collection {
            "array" => value.is_array(),
            "object" => value.is_object(),
            _ => unreachable!(),
        };
        if !valid {
            bail!("{path}: agent {name} must be a {collection} or a dynamic expression");
        }
    }
    Ok(())
}

fn validate_json_declaration(
    object: &serde_json::Map<String, Value>,
    parent: &str,
    path: &str,
) -> Result<()> {
    let Some(spec) = spec(parent) else {
        return Ok(());
    };
    validate_json_names(object, spec, parent, path)?;
    validate_json_shapes(object, parent, path)?;
    for (name, value) in object {
        if nested_spec(parent, name).is_some() {
            match value {
                Value::Object(nested) => validate_json_nested(nested, parent, name, path)?,
                Value::Array(entries) => {
                    for entry in entries {
                        if let Value::Object(nested) = entry {
                            validate_json_nested(nested, parent, name, path)?;
                        }
                    }
                }
                _ => bail!("{path}: {parent}.{name} must be an object or list of objects"),
            }
        }
    }
    if parent == "libredev_script_order" && !object.contains_key("rule") {
        bail!("{path}: libredev_script_order requires at least one rule");
    }
    Ok(())
}

fn transform_json_declaration(
    object: &mut serde_json::Map<String, Value>,
    parent: &str,
    path: &str,
) -> Result<()> {
    validate_json_declaration(object, parent, path)?;
    transform_json_literals(object, parent, None, path)
}

fn interpolation_end(text: &str, start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (offset, character) in text[start..].char_indices() {
        if quoted {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                quoted = false;
            }
            continue;
        }
        match character {
            '"' => quoted = true,
            '{' => depth += 1,
            '}' if depth == 0 => return Some(start + offset),
            '}' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn rewrite_json_interpolations(value: &mut Value) -> Result<()> {
    match value {
        Value::String(text) => {
            let mut output = String::with_capacity(text.len());
            let mut rest = text.as_str();
            while let Some(start) = rest.find("${") {
                let escaped = start > 0 && rest.as_bytes()[start - 1] == b'$';
                output.push_str(&rest[..start]);
                if escaped {
                    output.push_str("${");
                    rest = &rest[start + 2..];
                    continue;
                }
                let Some(end) = interpolation_end(rest, start + 2) else {
                    bail!("unterminated Terraform interpolation in {text:?}");
                };
                output.push_str("${");
                output.push_str(&rewrite_reference_tokens(&rest[start + 2..end])?);
                output.push('}');
                rest = &rest[end + 1..];
            }
            output.push_str(rest);
            *text = output;
        }
        Value::Array(items) => {
            for item in items {
                rewrite_json_interpolations(item)?;
            }
        }
        Value::Object(object) => {
            for value in object.values_mut() {
                rewrite_json_interpolations(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn transform_json(mut document: Value, path: &str) -> Result<Value> {
    let Some(root) = document.as_object_mut() else {
        bail!("{path}: Terraform JSON root must be an object");
    };
    for mode in ["resource", "data"] {
        let Some(types) = root.get_mut(mode).and_then(Value::as_object_mut) else {
            continue;
        };
        let old = std::mem::take(types);
        for (source_type, mut named) in old {
            let Some(target) = canonical_type(&source_type, path)? else {
                types.insert(source_type, named);
                continue;
            };
            let Some(instances) = named.as_object_mut() else {
                bail!("{path}: {mode} {source_type} must contain named instances");
            };
            for (name, config) in instances {
                let Some(config) = config.as_object_mut() else {
                    bail!("{path}: {mode}.{source_type}.{name} must be an object");
                };
                transform_json_declaration(config, &target, path)?;
            }
            types.insert(target, named);
        }
    }
    if let Some(providers) = root.get_mut("provider").and_then(Value::as_object_mut) {
        rename_json_key(providers, "coder", "libredev");
    }
    if let Some(required) = root
        .get_mut("terraform")
        .and_then(Value::as_object_mut)
        .and_then(|terraform| terraform.get_mut("required_providers"))
        .and_then(Value::as_object_mut)
    {
        rename_json_key(required, "coder", "libredev");
        for (name, config) in required {
            if name != "libredev" && name != "coder" {
                continue;
            }
            match config {
                Value::String(source) if source == "coder/coder" => {
                    "libredev/libredev".clone_into(source);
                }
                Value::String(source) if source.starts_with("coder/") => {
                    bail!("{path}: unsupported Coder provider source {source:?}");
                }
                Value::Object(config) => {
                    if let Some(Value::String(source)) = config.get_mut("source") {
                        if source == "coder/coder" {
                            "libredev/libredev".clone_into(source);
                        } else if source.starts_with("coder/") {
                            bail!("{path}: unsupported Coder provider source {source:?}");
                        }
                    }
                }
                _ => {}
            }
        }
    }
    rewrite_json_interpolations(&mut document)
        .with_context(|| format!("{path}: invalid Terraform expression"))?;
    Ok(document)
}

/// One deterministic transformed archive and its content identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformedArchive {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub provider_rewrite: bool,
    pub source_files: usize,
}

struct OutputFile {
    path: String,
    data: Vec<u8>,
    mode: u32,
}

fn ignored(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    super::SOURCE_IGNORED_NAMES.contains(&base)
        || super::SOURCE_IGNORED_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
        || base.ends_with(".tfstate")
}

fn transform_source(path: &str, data: &[u8]) -> Result<Option<Vec<u8>>> {
    if path.ends_with(".tf.json") {
        let document: Value = serde_json::from_slice(data)
            .with_context(|| format!("{path}: invalid Terraform JSON"))?;
        let transformed = transform_json(document, path)?;
        return Ok(Some(
            serde_json::to_vec_pretty(&transformed)
                .context("cannot serialize transformed Terraform JSON")?,
        ));
    }
    if path.ends_with(".tf") {
        let source =
            std::str::from_utf8(data).with_context(|| format!("{path}: source is not UTF-8"))?;
        return Ok(Some(transform_hcl(source, path)?.into_bytes()));
    }
    Ok(None)
}

/// Transform one captured uncompressed tar in memory. The input bundle is
/// never modified. Entries are path-sorted and timestamps/owners are normalized
/// so transforming the result again is byte-for-byte idempotent.
///
/// # Errors
///
/// Returns an error for malformed archives, unsafe/non-regular entries,
/// duplicate paths, invalid source syntax, unsupported provider constructs, or
/// static schema incompatibilities. No bytes are returned on error.
pub fn transform_archive(bytes: &[u8]) -> Result<TransformedArchive> {
    if bytes.len() < 263 || &bytes[257..262] != b"ustar" {
        bail!("source is not an uncompressed tar archive");
    }
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let entries = archive.entries().context("cannot read tar entries")?;
    let mut files = Vec::new();
    let mut paths = BTreeSet::new();
    let mut provider_rewrite = false;
    for entry in entries {
        let mut entry = entry.context("cannot read tar entry")?;
        let mode = entry.header().mode().unwrap_or(0o644);
        if entry.header().entry_type().is_dir() {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            let path = entry.path().map_or_else(
                |_| "<unknown>".to_owned(),
                |path| path.to_string_lossy().into_owned(),
            );
            bail!("{path}: symlinks and other non-regular tar entries are unsupported");
        }
        let path = entry
            .path()
            .context("cannot read tar entry path")?
            .to_string_lossy()
            .trim_start_matches("./")
            .to_owned();
        if path.is_empty() || path.starts_with('/') || path.split('/').any(|part| part == "..") {
            bail!("{path}: unsafe archive path");
        }
        if ignored(&path) {
            continue;
        }
        if !super::SOURCE_ALLOWLIST
            .iter()
            .any(|extension| path.ends_with(extension))
        {
            bail!("{path}: extension is not accepted by the target template validator");
        }
        if !paths.insert(path.clone()) {
            bail!("{path}: duplicate archive path");
        }
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut data)
            .with_context(|| format!("cannot read archive entry {path}"))?;
        if let Some(transformed) = transform_source(&path, &data)? {
            provider_rewrite |=
                transformed != data && (path.ends_with(".tf") || path.ends_with(".tf.json"));
            files.push(OutputFile {
                path,
                data: transformed,
                mode,
            });
            continue;
        }
        files.push(OutputFile { path, data, mode });
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let mut builder = tar::Builder::new(Vec::new());
    for file in &files {
        let mut header = tar::Header::new_gnu();
        header.set_path(&file.path)?;
        header.set_size(file.data.len() as u64);
        header.set_mode(file.mode);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_username("")?;
        header.set_groupname("")?;
        header.set_cksum();
        builder.append(&header, file.data.as_slice())?;
    }
    let bytes = builder
        .into_inner()
        .context("cannot finish transformed tar")?;
    let digest = sha2::Sha256::digest(&bytes);
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut sha256, "{byte:02x}");
    }
    Ok(TransformedArchive {
        bytes,
        sha256,
        provider_rewrite,
        source_files: files.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::transform_archive;
    use serde_json::json;

    const HCL: &str = r#"
terraform {
  required_providers {
    coder = { source = "coder/coder" }
  }
}
provider "coder" {}
resource "coder_agent" "main" {
  os                      = "darwin"
  arch                    = "amd64"
  startup_script_timeout = 180
}
resource "coder_script" "clone" {
  agent_id     = coder_agent.main.id
  display_name = "Clone"
  script       = "echo coder_agent.main.id"
  run_on_start = true
}
resource "coder_script" "build" {
  agent_id     = coder_agent.main.id
  display_name = "Build"
  script       = "make"
  run_on_start = true
}
resource "coder_env" "path" {
  agent_id       = coder_agent.main.id
  name           = "PATH"
  value          = "/opt/bin"
  merge_strategy = "append"
}
data "coder_parameter" "region" {
  name      = "region"
  type      = "list(string)"
  form_type = "tag-select"
  default   = "[\"3\"]"
}
data "coder_workspace_tags" "tags" {
  tags = { region = data.coder_parameter.region.value }
}
data "coder_script_order" "order" {
  rule {
    run      = ["coder_script.build"]
    after    = ["coder_script.clone"]
    requires = "completion"
  }
}
"#;

    #[test]
    fn hcl_transformation_rewrites_only_reviewed_references() {
        let archive = tar_with("main.tf", HCL.as_bytes());
        let transformed = transform_archive(&archive).expect("transform");
        let mut input = tar::Archive::new(std::io::Cursor::new(transformed.bytes.clone()));
        let mut main = String::new();
        for entry in input.entries().unwrap() {
            let mut entry = entry.unwrap();
            if entry.path().unwrap().to_string_lossy() == "main.tf" {
                std::io::Read::read_to_string(&mut entry, &mut main).unwrap();
            }
        }
        assert!(main.contains("source = \"libredev/libredev\""), "{main}");
        assert!(main.contains("provider \"libredev\""), "{main}");
        assert!(main.contains("resource \"libredev_agent\""), "{main}");
        assert!(main.contains("\"macos\""), "{main}");
        assert!(main.contains("\"180s\""), "{main}");
        assert!(
            main.contains("agent_id     = libredev_agent.main.id"),
            "{main}"
        );
        assert!(
            main.contains("data.libredev_parameter.region.value"),
            "{main}"
        );
        assert!(main.contains("[\"libredev_script.build\"]"), "{main}");
        assert!(main.contains("tagselect"), "{main}");
        assert!(main.contains("[\\\"3\\\"]"), "{main}");
        assert!(
            main.contains("echo coder_agent.main.id"),
            "script text must remain byte-for-byte"
        );
        assert!(!main.contains("provider \"coder\""));

        let again = transform_archive(&transformed.bytes).expect("second transform");
        assert_eq!(
            again.bytes, transformed.bytes,
            "archive transformation is idempotent"
        );
        assert_eq!(again.sha256, transformed.sha256);
    }

    #[test]
    fn json_transformation_handles_types_references_and_selectors() {
        let document = json!({
            "terraform": {"required_providers": {"coder": {"source": "coder/coder"}}},
            "provider": {"coder": {}},
            "output": {"example": {"value": "${merge({agent=coder_agent.main.id},{other=1})}"}},
            "resource": {"coder_agent": {"main": {"os": "darwin", "arch": "amd64"}}},
            "data": {
                "coder_workspace_tags": {"tags": {"tags": {"region": "${data.coder_parameter.region.value}"}}},
                "coder_parameter": {"region": {"name": "region", "default": 3}},
                "coder_script_order": {"order": {"rule": [{
                    "run": ["coder_script.build"],
                    "after": ["coder_script.clone"]
                }]}}
            }
        });
        let archive = tar_with(
            "main.tf.json",
            serde_json::to_vec(&document).unwrap().as_slice(),
        );
        let transformed = transform_archive(&archive).expect("transform JSON");
        let mut input = tar::Archive::new(std::io::Cursor::new(transformed.bytes));
        let mut output = Vec::new();
        for entry in input.entries().unwrap() {
            std::io::Read::read_to_end(&mut entry.unwrap(), &mut output).unwrap();
        }
        let document: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            document["terraform"]["required_providers"]["libredev"]["source"],
            "libredev/libredev"
        );
        assert_eq!(
            document["resource"]["libredev_agent"]["main"]["os"],
            "macos"
        );
        assert_eq!(
            document["data"]["libredev_workspace_tags"]["tags"]["tags"]["region"],
            "${data.libredev_parameter.region.value}"
        );
        assert_eq!(
            document["data"]["libredev_script_order"]["order"]["rule"][0]["run"][0],
            "libredev_script.build"
        );
        assert_eq!(
            document["data"]["libredev_parameter"]["region"]["default"],
            "3"
        );
        assert_eq!(
            document["output"]["example"]["value"],
            "${merge({agent=libredev_agent.main.id},{other=1})}"
        );
    }

    #[test]
    fn unsupported_constructs_refuse_before_bytes_are_returned() {
        for source in [
            "data \"coder_external_auth\" \"github\" { id = \"github\" }",
            "resource \"coder_agent\" \"main\" { dir = \"/workspace\" }",
            "resource \"coder_agent\" \"main\" { display_apps = \"vscode\" }",
            "resource \"coder_agent\" \"main\" { env = \"not-a-map\" }",
            "resource \"coder_metadata\" \"cost\" { resource_id = \"x\" daily_cost = 200 }",
            "resource \"coder_unknown\" \"x\" {}",
        ] {
            let error = transform_archive(&tar_with("main.tf", source.as_bytes()))
                .expect_err("unsupported construct must refuse");
            assert_ne!(error.to_string(), "");
        }
        let error = transform_archive(&tar_with("evil.exe", b"not terraform"))
            .expect_err("archive allowlist is enforced inside the transformer");
        assert!(error.to_string().contains("extension"));
    }

    fn tar_with(path: &str, data: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, data).unwrap();
        builder.into_inner().unwrap()
    }
}
