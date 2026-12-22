//! Parameter schema generation (spec 20 section 5.6, spec 04 "Parameter
//! schema shape").
//!
//! Plain `variable` blocks become plain template variables passed back as
//! `-var name=value`. Rich parameters come from **evaluated**
//! `data.libredev_parameter` objects in plan JSON. Both render to one JSON
//! Schema document per parameter with an `x-libredev` extension object.

use std::collections::BTreeMap;

use hcl::Expression;
use hcl::eval::{Context, Evaluate as _};
use libredev_proto::provisioner::v1 as pb;
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::tfjson::{Values, flatten_modules};

/// Accepted `form_type` values; anything else is a hard import error.
pub const FORM_TYPES: &[&str] = &[
    "default",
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

/// One plain terraform `variable` block.
#[derive(Debug, Clone, PartialEq)]
pub struct TemplateVariable {
    /// Variable name.
    pub name: String,
    /// Doc string from the block.
    pub description: Option<String>,
    /// Raw HCL type expression text (`string`, `list(string)`, ...).
    pub hcl_type: String,
    /// Mapped JSON Schema type (`string`, `number`, `boolean`, `array`).
    pub json_type: String,
    /// Statically-evaluable default; `None` when absent or computed.
    pub default: Option<Value>,
    /// True when no default is present.
    pub required: bool,
    /// `sensitive = true` meta.
    pub sensitive: bool,
}

/// Inputs referenced by `data.libredev_workspace_tags` expressions (static
/// analysis stub of the reference `tfparse.WorkspaceTags`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TagInputs {
    /// `var.<name>` references.
    pub variables: Vec<String>,
    /// `data.libredev_parameter.<name>` references.
    pub parameters: Vec<String>,
}

/// Statically evaluated workspace tags and the inputs that still require a
/// plan when their expressions are dynamic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TagAnalysis {
    /// Tag values that can be resolved from literals and declared defaults.
    pub values: BTreeMap<String, String>,
    /// Variable and parameter references found in tag expressions.
    pub inputs: TagInputs,
}

/// Parse plain `variable` blocks from one HCL source file.
///
/// # Errors
///
/// Returns an error for invalid HCL or an unsupported variable type.
pub fn parse_variables(source: &str) -> Result<Vec<TemplateVariable>> {
    let body: hcl::Body = source.parse()?;
    let mut out = Vec::new();
    for block in body.blocks() {
        if block.identifier.as_str() != "variable" {
            continue;
        }
        let Some(name) = block.labels.first().map(hcl::BlockLabel::as_str) else {
            continue;
        };
        let vb = &block.body;
        let description = attr(vb, "description").map(describe);
        let hcl_type =
            attr(vb, "type").map_or_else(|| "string".to_owned(), |a| a.expr().to_string());
        let json_type = json_type_for(&hcl_type)?;
        let default_attr = attr(vb, "default");
        let default = default_attr.and_then(|a| expr_to_json(a.expr()));
        let sensitive =
            attr(vb, "sensitive").is_some_and(|a| matches!(a.expr(), Expression::Bool(true)));
        out.push(TemplateVariable {
            name: name.to_string(),
            description,
            json_type: json_type.to_owned(),
            hcl_type,
            required: default_attr.is_none(),
            default,
            sensitive,
        });
    }
    Ok(out)
}

/// Render one plain variable as its JSON Schema + `x-libredev` document.
#[must_use]
pub fn variable_schema(var: &TemplateVariable) -> Value {
    let mut doc = serde_json::Map::new();
    doc.insert("type".into(), json!(var.json_type));
    if var.json_type == "array" {
        doc.insert("items".into(), json!({"type": "string"}));
    }
    if let Some(desc) = &var.description {
        doc.insert("description".into(), json!(desc));
    }
    if let Some(def) = &var.default {
        doc.insert("default".into(), def.clone());
    }
    doc.insert(
        "x-libredev".into(),
        json!({"required": var.required, "sensitive": var.sensitive}),
    );
    Value::Object(doc)
}

/// Map an HCL type expression to the JSON Schema type (spec 04 allows
/// `string|number|boolean|array<string>`).
fn json_type_for(hcl_type: &str) -> Result<&'static str> {
    let t = hcl_type.replace(' ', "");
    Ok(match t.as_str() {
        "string" => "string",
        "number" => "number",
        "bool" | "boolean" => "boolean",
        "array" | "array<string>" | "list(string)" => "array",
        other => {
            return Err(Error::Config(format!(
                "unsupported variable type {other:?}, expected string, number, bool or list(string)"
            )));
        }
    })
}

/// Convert a literal expression to JSON; references, interpolations and
/// operations are not statically evaluable and yield `None`.
fn expr_to_json(expr: &Expression) -> Option<Value> {
    serde_json::to_value(literal_hcl_value(expr)?).ok()
}

fn literal_hcl_value(expr: &Expression) -> Option<hcl::Value> {
    match expr {
        Expression::Null
        | Expression::Bool(_)
        | Expression::Number(_)
        | Expression::String(_)
        | Expression::Array(_)
        | Expression::Object(_) => Some(hcl::Value::from(expr.clone())),
        Expression::Parenthesis(inner) => literal_hcl_value(inner),
        _ => None,
    }
}

fn attr<'a>(body: &'a hcl::Body, key: &str) -> Option<&'a hcl::Attribute> {
    body.attributes().find(|a| a.key.as_str() == key)
}

/// Reject backend configuration that could move state outside the job directory.
pub(crate) fn validate_local_backend(source: &str) -> Result<()> {
    let body: hcl::Body = source.parse()?;
    for terraform in body
        .blocks()
        .filter(|block| block.identifier.as_str() == "terraform")
    {
        for block in terraform.body.blocks() {
            match block.identifier.as_str() {
                "backend" => {
                    let kind = block.labels.first().map_or("", hcl::BlockLabel::as_str);
                    if kind != "local" {
                        return Err(Error::Validation(format!(
                            "non-local backend {kind:?} is not supported"
                        )));
                    }
                    if attr(&block.body, "path").is_some_and(|attribute| {
                        !matches!(attribute.expr(), Expression::String(path) if path == "terraform.tfstate")
                    }) {
                        return Err(Error::Validation(
                            "local backend path must be \"terraform.tfstate\"".into(),
                        ));
                    }
                }
                "cloud" => {
                    return Err(Error::Validation(
                        "non-local backend \"cloud\" is not supported".into(),
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// JSON-syntax equivalent of [`validate_local_backend`].
pub(crate) fn validate_local_backend_json(source: &str) -> Result<()> {
    let document: Value = serde_json::from_str(source)?;
    let Some(terraform) = document.get("terraform").and_then(Value::as_object) else {
        return Ok(());
    };
    if terraform.contains_key("cloud") {
        return Err(Error::Validation(
            "non-local backend \"cloud\" is not supported".into(),
        ));
    }
    if let Some(backends) = terraform.get("backend").and_then(Value::as_object) {
        for (kind, config) in backends {
            if kind != "local" {
                return Err(Error::Validation(format!(
                    "non-local backend {kind:?} is not supported"
                )));
            }
            validate_local_backend_path(config.get("path"))?;
        }
    }
    Ok(())
}

fn validate_local_backend_path(path: Option<&Value>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if path.as_str() == Some("terraform.tfstate") {
        return Ok(());
    }
    Err(Error::Validation(
        "local backend path must be \"terraform.tfstate\"".into(),
    ))
}

fn describe(attribute: &hcl::Attribute) -> String {
    match attribute.expr() {
        Expression::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Collect evaluated `data.libredev_parameter` attribute maps from a plan or
/// state values tree.
#[must_use]
pub fn find_evaluated_parameters(values: &Values) -> Vec<BTreeMap<String, Value>> {
    flatten_modules(values)
        .into_iter()
        .filter(|f| f.resource.mode == "data" && f.resource.resource_type == "libredev_parameter")
        .map(|f| f.resource.values.clone())
        .collect()
}

/// Build the JSON Schema + `x-libredev` document for one evaluated
/// `data.libredev_parameter` object (spec 04 mapping rules).
///
/// # Errors
///
/// Returns an error for unsupported types, forms, or validation values.
#[allow(clippy::too_many_lines)]
pub fn parameter_schema(values: &BTreeMap<String, Value>) -> Result<Value> {
    let get = |key: &str| values.get(key).filter(|v| !v.is_null());
    let type_str = match get("type") {
        Some(value) => value
            .as_str()
            .ok_or_else(|| Error::Config("parameter type must be a string".to_string()))?,
        None => "string",
    };
    let json_type = json_type_for(type_str)?;

    let mut doc = serde_json::Map::new();
    doc.insert("type".into(), json!(json_type));
    if json_type == "array" {
        doc.insert("items".into(), json!({"type": "string"}));
    }
    if let Some(title) = get("display_name") {
        doc.insert("title".into(), title.clone());
    }
    if let Some(desc) = get("description") {
        doc.insert("description".into(), desc.clone());
    }
    if let Some(def) = get("value").or_else(|| get("default")) {
        doc.insert("default".into(), def.clone());
    }

    let mut ext = serde_json::Map::new();

    // validation: provider evaluates the block as a single-element list or a
    // bare object depending on SDK version; accept both.
    if let Some(validation) = get("validation") {
        let v = match validation {
            Value::Array(items) => items.first().cloned(),
            Value::Object(_) => Some(validation.clone()),
            _ => None,
        };
        if let Some(v) = v {
            if !v
                .get("min_disabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && let Some(min) = v.get("min").filter(|m| m.is_number())
            {
                doc.insert("minimum".into(), min.clone());
            }
            if !v
                .get("max_disabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && let Some(max) = v.get("max").filter(|m| m.is_number())
            {
                doc.insert("maximum".into(), max.clone());
            }
            if let Some(regex) = v.get("regex").and_then(Value::as_str)
                && !regex.is_empty()
            {
                doc.insert("pattern".into(), json!(regex));
            }
            if let Some(err) = v.get("error").and_then(Value::as_str)
                && !err.is_empty()
            {
                doc.insert("patternErrorMessage".into(), json!(err));
            }
            if let Some(mono) = v.get("monotonic").and_then(Value::as_str)
                && !mono.is_empty()
            {
                if !matches!(mono, "increasing" | "decreasing") {
                    return Err(Error::Config(format!(
                        "unknown parameter monotonic ordering {mono:?}"
                    )));
                }
                ext.insert("monotonic".into(), json!(mono));
            }
        }
    }

    // options: enum values in the schema, labels in x-libredev.
    if let Some(Value::Array(options)) = get("options").or_else(|| get("option"))
        && !options.is_empty()
    {
        let mut enums = Vec::new();
        let mut labels = Vec::new();
        for option in options {
            let value = option.get("value").cloned().unwrap_or(Value::Null);
            enums.push(coerce_option_value(&value, json_type)?);
            let mut entry = serde_json::Map::new();
            entry.insert("value".into(), value);
            for key in ["name", "description", "icon"] {
                if let Some(v) = option.get(key).filter(|v| !v.is_null()) {
                    entry.insert(key.to_string(), v.clone());
                }
            }
            labels.push(Value::Object(entry));
        }
        doc.insert("enum".into(), Value::Array(enums));
        ext.insert("options".into(), Value::Array(labels));
    }

    if let Some(value) = get("form_type") {
        let form = value
            .as_str()
            .ok_or_else(|| Error::Config("parameter form_type must be a string".to_string()))?;
        if !FORM_TYPES.contains(&form) {
            return Err(Error::Config(format!(
                "unknown parameter form_type {form:?}"
            )));
        }
        ext.insert("form".into(), json!(form));
    }
    for key in ["mutable", "ephemeral", "sensitive"] {
        let default = key == "mutable";
        let value = get(key).cloned().unwrap_or(json!(default));
        if !value.is_boolean() {
            return Err(Error::Config(format!("parameter {key} must be a boolean")));
        }
        ext.insert(key.to_string(), value);
    }
    if let Some(icon) = get("icon") {
        ext.insert("icon".into(), icon.clone());
    }
    if let Some(order) = get("order") {
        ext.insert("order".into(), order.clone());
    }
    if let Some(styling) = get("styling").filter(|value| value.as_str() != Some("")) {
        let parsed = match styling {
            Value::String(raw) => serde_json::from_str::<Value>(raw).map_err(|error| {
                Error::Config(format!("parameter styling must be valid JSON: {error}"))
            })?,
            value @ Value::Object(_) => value.clone(),
            _ => {
                return Err(Error::Config(
                    "parameter styling must be a JSON object".into(),
                ));
            }
        };
        if !parsed.is_object() {
            return Err(Error::Config(
                "parameter styling must be a JSON object".into(),
            ));
        }
        ext.insert("styling".into(), parsed);
    }
    let required = get("required")
        .and_then(Value::as_bool)
        .or_else(|| {
            get("optional")
                .and_then(Value::as_bool)
                .map(|optional| !optional)
        })
        .unwrap_or_else(|| get("default").is_none());
    ext.insert("required".into(), json!(required));

    doc.insert("x-libredev".into(), Value::Object(ext));
    Ok(Value::Object(doc))
}

fn coerce_option_value(value: &Value, json_type: &str) -> Result<Value> {
    if json_type != "number" {
        return Ok(value.clone());
    }
    match value {
        Value::Number(_) => Ok(value.clone()),
        Value::String(raw) => match serde_json::from_str::<Value>(raw) {
            Ok(value @ Value::Number(_)) => Ok(value),
            _ => Err(Error::Config(format!(
                "numeric parameter option {raw:?} is not a number"
            ))),
        },
        _ => Err(Error::Config(
            "numeric parameter option values must be numbers or numeric strings".into(),
        )),
    }
}

/// Convert an evaluated parameter to the checkpointed protobuf surface after
/// validating its JSON Schema representation.
///
/// # Errors
///
/// Returns an error when the parameter schema or name is invalid.
pub fn rich_parameter(values: &BTreeMap<String, Value>) -> Result<pb::RichParameter> {
    let schema = parameter_schema(values)?;
    let get = |key: &str| values.get(key).filter(|value| !value.is_null());
    let name = get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Error::Validation("parameter name cannot be empty".into()))?;
    let type_name = get("type").and_then(Value::as_str).unwrap_or("string");
    let type_name = match type_name {
        "array" => "list(string)",
        "boolean" => "bool",
        other => other,
    };
    let validation = get("validation").and_then(|value| match value {
        Value::Array(entries) => entries.first(),
        Value::Object(_) => Some(value),
        _ => None,
    });
    let options = get("options")
        .or_else(|| get("option"))
        .and_then(Value::as_array)
        .map_or_default(|entries| {
            entries
                .iter()
                .map(|entry| pb::TemplateVariableOption {
                    name: entry
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    value: entry.get("value").map_or_default(value_string),
                    description: entry
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    icon: entry
                        .get("icon")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                })
                .collect()
        });
    let required = schema
        .get("x-libredev")
        .and_then(|extension| extension.get("required"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(pb::RichParameter {
        name: name.to_string(),
        description: get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        r#type: type_name.to_string(),
        default_value: get("value")
            .or_else(|| get("default"))
            .map_or_default(value_string),
        required,
        sensitive: get("sensitive").and_then(Value::as_bool).unwrap_or(false),
        ephemeral: get("ephemeral").and_then(Value::as_bool).unwrap_or(false),
        validations: Some(pb::Validation {
            required,
            min: schema.get("minimum").and_then(Value::as_i64),
            max: schema.get("maximum").and_then(Value::as_i64),
            value_monotonic: validation
                .and_then(|value| value.get("monotonic"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            value_regex: validation
                .and_then(|value| value.get("regex"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            error: validation
                .and_then(|value| value.get("error"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            r#type: type_name.to_string(),
        }),
        options,
        form_type: get("form_type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        icon: get("icon")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

fn value_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

/// Evaluate workspace tags from literals and declared variable/parameter
/// defaults. Dynamic entries are omitted from `values` while their references
/// remain available in `inputs` for prebuild matching.
///
/// # Errors
///
/// Returns an error when a source is invalid HCL.
pub fn analyze_workspace_tags<'a>(
    sources: impl IntoIterator<Item = &'a str>,
) -> Result<TagAnalysis> {
    let bodies = sources
        .into_iter()
        .map(str::parse::<hcl::Body>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut variable_defaults = BTreeMap::new();
    let mut parameter_defaults = BTreeMap::new();
    for body in &bodies {
        for block in body.blocks() {
            match block.identifier.as_str() {
                "variable" => {
                    let Some(name) = block.labels.first().map(hcl::BlockLabel::as_str) else {
                        continue;
                    };
                    if let Some(default) = attr(&block.body, "default")
                        .and_then(|attribute| literal_hcl_value(attribute.expr()))
                    {
                        variable_defaults.insert(name.to_string(), default);
                    }
                }
                "data"
                    if block.labels.first().map(hcl::BlockLabel::as_str)
                        == Some("libredev_parameter") =>
                {
                    // Expressions such as `data.libredev_parameter.foo.value`
                    // traverse by the HCL block label, never by the `name`
                    // argument, so the label is the evaluation fallback key.
                    let Some(label) = block.labels.get(1).map(hcl::BlockLabel::as_str) else {
                        continue;
                    };
                    let mut fields = BTreeMap::new();
                    if let Some(name) = attr(&block.body, "name")
                        .and_then(|attribute| literal_hcl_value(attribute.expr()))
                        .and_then(|value| value.as_str().map(str::to_string))
                    {
                        fields.insert("name".to_string(), hcl::Value::String(name));
                    }
                    if let Some(default) = attr(&block.body, "default")
                        .and_then(|attribute| literal_hcl_value(attribute.expr()))
                    {
                        fields.insert("default".to_string(), default.clone());
                        fields.insert("value".to_string(), default);
                    }
                    if !fields.is_empty() {
                        parameter_defaults.insert(label.to_string(), fields);
                    }
                }
                _ => {}
            }
        }
    }

    let mut context = Context::new();
    context.declare_var("var", hcl::to_value(variable_defaults)?);
    context.declare_var(
        "data",
        hcl::to_value(BTreeMap::from([("libredev_parameter", parameter_defaults)]))?,
    );
    let mut analysis = TagAnalysis::default();
    for body in &bodies {
        for block in body.blocks().filter(|block| {
            block.identifier.as_str() == "data"
                && block.labels.first().map(hcl::BlockLabel::as_str)
                    == Some("libredev_workspace_tags")
        }) {
            for attribute in block
                .body
                .attributes()
                .filter(|attribute| attribute.key.as_str() == "tags")
            {
                let text = attribute.expr().to_string();
                scan_refs(&text, "var.", &mut analysis.inputs.variables);
                scan_refs(
                    &text,
                    "data.libredev_parameter.",
                    &mut analysis.inputs.parameters,
                );
                collect_static_tags(attribute.expr(), &context, &mut analysis.values);
            }
        }
    }
    analysis.inputs.variables.sort();
    analysis.inputs.variables.dedup();
    analysis.inputs.parameters.sort();
    analysis.inputs.parameters.dedup();
    Ok(analysis)
}

fn collect_static_tags(
    expr: &Expression,
    context: &Context,
    output: &mut BTreeMap<String, String>,
) {
    match expr {
        Expression::Parenthesis(inner) => collect_static_tags(inner, context, output),
        Expression::Object(entries) => {
            for (key, value) in entries {
                let Some(key) = evaluate_object_key(key, context) else {
                    continue;
                };
                let Ok(value) = value.evaluate(context) else {
                    continue;
                };
                insert_static_tag(output, key, &value);
            }
        }
        _ => {
            if let Ok(hcl::Value::Object(entries)) = expr.evaluate(context) {
                for (key, value) in entries {
                    insert_static_tag(output, key, &value);
                }
            }
        }
    }
}

fn evaluate_object_key(key: &hcl::expr::ObjectKey, context: &Context) -> Option<String> {
    match key {
        hcl::expr::ObjectKey::Identifier(identifier) => Some(identifier.to_string()),
        hcl::expr::ObjectKey::Expression(expr) => match expr.evaluate(context).ok()? {
            hcl::Value::String(value) => Some(value),
            hcl::Value::Number(value) => Some(value.to_string()),
            hcl::Value::Bool(value) => Some(value.to_string()),
            _ => None,
        },
        _ => None,
    }
}

fn insert_static_tag(output: &mut BTreeMap<String, String>, key: String, value: &hcl::Value) {
    let value = match value {
        hcl::Value::String(value) => value.clone(),
        hcl::Value::Number(value) => value.to_string(),
        hcl::Value::Bool(value) => value.to_string(),
        hcl::Value::Null | hcl::Value::Array(_) | hcl::Value::Object(_) => return,
    };
    output.insert(key, value);
}

/// Collect referenced inputs from one source without discarding dynamic tags.
///
/// # Errors
///
/// Returns an error when the source is invalid HCL.
pub fn tag_referenced_inputs(source: &str) -> Result<TagInputs> {
    Ok(analyze_workspace_tags([source])?.inputs)
}

fn scan_refs(text: &str, marker: &str, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(idx) = rest.find(marker) {
        let tail = &rest[idx + marker.len()..];
        let name: String = tail
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if !name.is_empty() {
            out.push(name);
        }
        rest = tail;
    }
}
