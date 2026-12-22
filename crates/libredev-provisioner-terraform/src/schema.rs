//! Parameter-schema generation from HCL (spec 20 section 5.6, spec 04
//! "Parameter schema shape").
//!
//! `variable` blocks become plain variables (`{name, description, type,
//! default_value, required, sensitive}`, `required = default absent`).
//! `data "libredev_parameter"` blocks become rich parameters whose
//! declaration is translated into the JSON Schema + `x-libredev` document.

use std::collections::BTreeSet;
use std::path::Path;

use hcl::eval::{Context, Evaluate};
use hcl::expr::{Traversal, TraversalOperator};
use hcl::{Block, Body, Expression, Value};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A plain `variable` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlainVariable {
    /// Variable name.
    pub name: String,
    /// Human-facing description.
    pub description: String,
    /// HCL type rendered canonically (`string`, `number`, `bool`,
    /// `list(string)`, ...).
    pub type_name: String,
    /// Literal default when the expression evaluates statically.
    pub default_value: Option<serde_json::Value>,
    /// `sensitive = true` or `ephemeral = true` metadata.
    pub sensitive: bool,
    /// True when the block declares no default.
    pub required: bool,
}

/// One `option` block of a `libredev_parameter`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParameterOption {
    /// Display name (defaults to the value).
    pub name: String,
    /// Underlying value.
    pub value: serde_json::Value,
    /// Option description.
    pub description: String,
    /// Option icon.
    pub icon: String,
}

/// A `validation` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Validation {
    /// Failure message.
    pub error: String,
    /// Numeric lower bound when literal.
    pub min: Option<f64>,
    /// Numeric upper bound when literal.
    pub max: Option<f64>,
    /// `increasing` or `decreasing` when literal.
    pub monotonic: Option<String>,
    /// Regex the value must match when literal.
    pub regex: Option<String>,
}

/// A rich `data.libredev_parameter` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RichParameter {
    /// Machine name.
    pub name: String,
    /// Human-facing title.
    pub display_name: String,
    /// Description.
    pub description: String,
    /// Logical type (`string`, `number`, `bool`, `list(string)`, ...).
    pub type_name: String,
    /// Literal default when static.
    pub default_value: Option<serde_json::Value>,
    /// Mutable after first set.
    pub mutable: bool,
    /// Re-asked every build, never copied forward.
    pub ephemeral: bool,
    /// Form control hint.
    pub form: Option<String>,
    /// Icon path.
    pub icon: String,
    /// Enumeration of allowed values.
    pub options: Vec<ParameterOption>,
    /// Validation blocks in declaration order.
    pub validation: Vec<Validation>,
    /// True when no default is declared.
    pub required: bool,
    /// Form ordering index.
    pub order: Option<i64>,
}

/// Static analysis result for a template directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateAnalysis {
    /// `variable` blocks.
    pub variables: Vec<PlainVariable>,
    /// `data.libredev_parameter` blocks.
    pub parameters: Vec<RichParameter>,
    /// `var.*` and `data.libredev_parameter.*` inputs referenced by
    /// `data.libredev_workspace_tags` (spec 20 5.6 static-analysis stub).
    pub workspace_tag_inputs: Vec<String>,
}

/// Analyze one HCL source.
pub fn analyze_source(name: &str, source: &str) -> Result<TemplateAnalysis> {
    let body: Body = hcl::parse(source)?;
    let mut out = TemplateAnalysis {
        variables: Vec::new(),
        parameters: Vec::new(),
        workspace_tag_inputs: Vec::new(),
    };
    for block in body.blocks() {
        match block.identifier() {
            "variable" => out.variables.push(parse_variable(block)?),
            "data" => match block.labels().first().map(|l| l.as_str()) {
                Some("libredev_parameter") => out.parameters.push(parse_parameter(block)?),
                Some("libredev_workspace_tags") => {
                    out.workspace_tag_inputs.extend(collect_refs(block.body()));
                }
                _ => {}
            },
            _ => {}
        }
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for p in &out.parameters {
        if !seen.insert(p.name.as_str()) {
            return Err(Error::Validation(format!(
                "{name}: duplicate parameter name {:?}",
                p.name
            )));
        }
    }
    out.workspace_tag_inputs.sort();
    out.workspace_tag_inputs.dedup();
    Ok(out)
}

/// Analyze every `.tf` file in `dir`, sorted by file name.
pub fn analyze_dir(dir: &Path) -> Result<TemplateAnalysis> {
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "tf"))
        .collect();
    files.sort();
    let mut merged = TemplateAnalysis {
        variables: Vec::new(),
        parameters: Vec::new(),
        workspace_tag_inputs: Vec::new(),
    };
    for file in files {
        let source = std::fs::read_to_string(&file)?;
        let one = analyze_source(&file.display().to_string(), &source)?;
        merged.variables.extend(one.variables);
        merged.parameters.extend(one.parameters);
        merged.workspace_tag_inputs.extend(one.workspace_tag_inputs);
    }
    merged.workspace_tag_inputs.sort();
    merged.workspace_tag_inputs.dedup();
    Ok(merged)
}

fn label(block: &Block, idx: usize) -> Result<String> {
    block
        .labels()
        .get(idx)
        .map(|l| l.as_str().to_string())
        .ok_or_else(|| Error::Config(format!("block {:?} missing label", block.identifier())))
}

fn parse_variable(block: &Block) -> Result<PlainVariable> {
    let name = label(block, 0)?;
    let body = block.body();
    let description = body
        .get_attribute("description")
        .and_then(|a| eval_string(a.expr()).ok())
        .unwrap_or_default();
    let type_name = body
        .get_attribute("type")
        .map(|a| a.expr().to_string())
        .unwrap_or_else(|| "string".to_string());
    let default = body
        .get_attribute("default")
        .and_then(|a| eval_json(a.expr()).ok());
    let sensitive = body
        .get_attribute("sensitive")
        .and_then(|a| eval_bool(a.expr()).ok())
        .unwrap_or(false)
        || body
            .get_attribute("ephemeral")
            .and_then(|a| eval_bool(a.expr()).ok())
            .unwrap_or(false);
    Ok(PlainVariable {
        required: default.is_none(),
        name,
        description,
        type_name,
        default_value: default,
        sensitive,
    })
}

fn parse_parameter(block: &Block) -> Result<RichParameter> {
    let fallback_name = label(block, 1)?;
    let body = block.body();
    let attr = |key: &str| body.get_attribute(key).map(|a| a.expr().clone());
    let text = |key: &str| attr(key).and_then(|v| eval_string(&v).ok()).unwrap_or_default();
    let flag = |key: &str| attr(key).and_then(|v| eval_bool(&v).ok());
    let default_value = attr("default").and_then(|v| eval_json(&v).ok());
    let type_name = attr("type")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "string".to_string());
    let form = attr("form").and_then(|v| eval_string(&v).ok());
    if let Some(f) = &form {
        const FORMS: [&str; 13] = [
            "input",
            "textarea",
            "slider",
            "dropdown",
            "checkbox",
            "switch",
            "multi-select",
            "radio",
            "password",
            "url",
            "email",
            "code-editor",
            "upload",
        ];
        if !FORMS.contains(&f.as_str()) {
            return Err(Error::Config(format!(
                "parameter {fallback_name}: unknown form_type {f:?}"
            )));
        }
    }
    let options = body
        .get_blocks("option")
        .map(|b| {
            let value = b
                .body()
                .get_attribute("value")
                .and_then(|a| eval_json(a.expr()).ok())
                .unwrap_or(serde_json::Value::Null);
            ParameterOption {
                name: b
                    .body()
                    .get_attribute("name")
                    .and_then(|a| eval_string(a.expr()).ok())
                    .unwrap_or_else(|| strip_quotes(&value.to_string())),
                value,
                description: b
                    .body()
                    .get_attribute("description")
                    .and_then(|a| eval_string(a.expr()).ok())
                    .unwrap_or_default(),
                icon: b
                    .body()
                    .get_attribute("icon")
                    .and_then(|a| eval_string(a.expr()).ok())
                    .unwrap_or_default(),
            }
        })
        .collect();
    let validation = body
        .get_blocks("validation")
        .map(|b| {
            let num = |key: &str| {
                b.body()
                    .get_attribute(key)
                    .and_then(|a| eval_json(a.expr()).ok())
                    .and_then(|v| v.as_f64())
            };
            Validation {
                error: b
                    .body()
                    .get_attribute("error")
                    .and_then(|a| eval_string(a.expr()).ok())
                    .unwrap_or_default(),
                min: num("min"),
                max: num("max"),
                monotonic: b
                    .body()
                    .get_attribute("monotonic")
                    .and_then(|a| eval_string(a.expr()).ok()),
                regex: b
                    .body()
                    .get_attribute("regex")
                    .and_then(|a| eval_string(a.expr()).ok()),
            }
        })
        .collect();
    Ok(RichParameter {
        required: default_value.is_none(),
        name: text("name").or_else(|| Some(fallback_name)).unwrap_or_default(),
        display_name: text("display_name"),
        description: text("description"),
        type_name,
        default_value,
        mutable: flag("mutable").unwrap_or(false),
        ephemeral: flag("ephemeral").unwrap_or(false),
        form,
        icon: text("icon"),
        options,
        validation,
        order: attr("order")
            .and_then(|v| eval_json(&v).ok())
            .and_then(|v| v.as_i64()),
    })
}

fn strip_quotes(s: &str) -> String {
    s.trim_matches('"').to_string()
}

/// Translate a rich parameter into the spec-04 JSON Schema + `x-libredev`
/// document.
pub fn parameter_json_schema(p: &RichParameter) -> Result<serde_json::Value> {
    let mut doc = serde_json::Map::new();
    match p.type_name.as_str() {
        "number" | "num" => doc.insert("type".into(), serde_json::json!("number")),
        "bool" | "boolean" => doc.insert("type".into(), serde_json::json!("boolean")),
        "list(string)" => doc.insert(
            "type".into(),
            serde_json::json!({"type": "array", "items": {"type": "string"}}),
        ),
        _ => doc.insert("type".into(), serde_json::json!("string")),
    };
    if !p.display_name.is_empty() {
        doc.insert("title".into(), serde_json::json!(p.display_name));
    }
    if !p.description.is_empty() {
        doc.insert("description".into(), serde_json::json!(p.description));
    }
    if let Some(d) = &p.default_value {
        doc.insert("default".into(), d.clone());
    }
    let mut min = None;
    let mut max = None;
    let mut pattern = None;
    let mut pattern_error = None;
    let mut monotonic = serde_json::Value::Null;
    for v in &p.validation {
        min = min.or(v.min);
        max = max.or(v.max);
        if let Some(r) = &v.regex {
            pattern = Some(r.clone());
            pattern_error = Some(v.error.clone());
        }
        if let Some(m) = &v.monotonic {
            monotonic = serde_json::json!(m);
        }
    }
    if let Some(min) = min {
        doc.insert("minimum".into(), serde_json::json!(min));
    }
    if let Some(max) = max {
        doc.insert("maximum".into(), serde_json::json!(max));
    }
    if let Some(pattern) = pattern {
        doc.insert("pattern".into(), serde_json::json!(pattern));
        if let Some(e) = pattern_error {
            doc.insert("patternErrorMessage".into(), serde_json::json!(e));
        }
    }
    if !p.options.is_empty() {
        let values: Vec<serde_json::Value> = p.options.iter().map(|o| o.value.clone()).collect();
        doc.insert("enum".into(), serde_json::Value::Array(values));
    }
    let options: Vec<serde_json::Value> = p
        .options
        .iter()
        .map(|o| {
            serde_json::json!({
                "value": o.value,
                "name": o.name,
                "description": o.description,
                "icon": o.icon,
            })
        })
        .collect();
    let mut x = serde_json::Map::new();
    if let Some(form) = &p.form {
        x.insert("form".into(), serde_json::json!(form));
    }
    if !p.icon.is_empty() {
        x.insert("icon".into(), serde_json::json!(p.icon));
    }
    x.insert("mutable".into(), serde_json::json!(p.mutable));
    x.insert("ephemeral".into(), serde_json::json!(p.ephemeral));
    x.insert(
        "sensitive".into(),
        serde_json::json!(p.form.as_deref() == Some("password")),
    );
    x.insert("required".into(), serde_json::json!(p.required));
    x.insert("options".into(), serde_json::Value::Array(options));
    x.insert("monotonic".into(), monotonic);
    if let Some(order) = p.order {
        x.insert("order".into(), serde_json::json!(order));
    }
    doc.insert("x-libredev".into(), serde_json::Value::Object(x));
    Ok(serde_json::Value::Object(doc))
}

fn eval_ctx(expr: &Expression) -> std::result::Result<Value, hcl::Error> {
    let ctx = Context::new();
    expr.evaluate(&[ctx])
}

fn eval_string(expr: &Expression) -> Result<String> {
    match eval_ctx(expr).map_err(|e| Error::Config(e.to_string()))? {
        Value::String(s) => Ok(s),
        Value::Null => Ok(String::new()),
        other => Ok(strip_quotes(&other.to_string())),
    }
}

fn eval_bool(expr: &Expression) -> Result<bool> {
    match eval_ctx(expr).map_err(|e| Error::Config(e.to_string()))? {
        Value::Bool(b) => Ok(b),
        _ => Err(Error::Config("expected bool".into())),
    }
}

fn to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::json!(b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => serde_json::json!(i),
            None => serde_json::json!(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => serde_json::json!(s),
        Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(to_json).collect())
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), to_json(v));
            }
            serde_json::Value::Object(out)
        }
    }
}

fn eval_json(expr: &Expression) -> Result<serde_json::Value> {
    let value = eval_ctx(expr).map_err(|e| Error::Config(e.to_string()))?;
    Ok(to_json(&value))
}

/// Collect `var.<name>` and `data.libredev_parameter.<name>` references in
/// a workspace-tags body (static analysis, no evaluation).
fn collect_refs(body: &Body) -> Vec<String> {
    let mut refs = Vec::new();
    for attr in body.attributes() {
        walk_expr(attr.expr(), &mut refs);
    }
    refs
}

fn walk_expr(expr: &Expression, refs: &mut Vec<String>) {
    match expr {
        Expression::Traversal(t) => {
            refs.extend(traversal_ref(t));
            walk_expr(&t.expr, refs);
            for op in &t.operators {
                if let TraversalOperator::Index(inner) = op {
                    walk_expr(inner, refs);
                }
            }
        }
        Expression::FuncCall(f) => {
            for a in &f.args {
                walk_expr(a, refs);
            }
        }
        Expression::Array(items) => {
            for i in items {
                walk_expr(i, refs);
            }
        }
        Expression::Object(obj) => {
            for (_, v) in obj.iter() {
                walk_expr(v, refs);
            }
        }
        Expression::Parenthesis(inner) => walk_expr(inner, refs),
        _ => {}
    }
}

/// `var.foo` and `data.libredev_parameter.foo` reduce to the leading
/// reference; unrelated traversals yield `None`.
fn traversal_ref(t: &Traversal) -> Option<String> {
    let Expression::Variable(root) = &t.expr else {
        return None;
    };
    let mut parts: Vec<String> = vec![root.as_str().to_string()];
    for op in &t.operators {
        match op {
            TraversalOperator::GetAttr(name) => parts.push(name.to_string()),
            _ => break,
        }
    }
    if parts[0] == "var" && parts.len() >= 2 {
        Some(format!("var.{}", parts[1]))
    } else if parts.len() >= 3 && parts[0] == "data" && parts[1] == "libredev_parameter" {
        Some(format!("data.libredev_parameter.{}", parts[2]))
    } else {
        None
    }
}
