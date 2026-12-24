//! Dynamic parameter evaluation and build-time parameter validation.
//!
//! Coder evaluates rich parameters by re-planning terraform with the current
//! form values (`coderd/dynamicparameters`). LibreDev has the same shape of
//! problem — conditional defaults, conditional options, and owner-dependent
//! values must be recomputed every time a creation form input changes, and
//! the exact same result must gate the enqueue — but a provisioner plan per
//! keystroke is too expensive for a form. This module is the deterministic,
//! server-side evaluator for the declarative part of that contract:
//!
//! - Sources: the cached import plan (`template_version_parameters` schema
//!   rows; versions imported before those rows existed fall back to the
//!   import job's terminal `CompletedTemplateImport.rich_parameters` payload,
//!   projected here) merged with the version's retained source HCL, where a
//!   `libredev_parameter` data source's `styling = jsonencode({ … })` object
//!   carries the `x-libredev` conditional extension (the provisioner proto
//!   cannot carry it, so the archived HCL is the lossless declaration).
//! - Conditional defaults (`x-libredev.defaults_when`) and visibility
//!   (`x-libredev.visible_when`, plus per-option `visible_when`) evaluate
//!   against the currently effective values of other parameters.
//! - Owner-dependent values interpolate `${owner.id|username|email|
//!   full_name}`; cross-parameter references interpolate `${parameter.<name>}`.
//!   `$${` is the literal escape (mirroring the builder's HCL escaping).
//! - Validation runs against the *evaluated* option set and computed
//!   defaults, so a value that was legal under yesterday's conditions is
//!   refused today with a field-scoped diagnostic.
//!
//! The same [`evaluate`] core backs `POST …/parameters/evaluate` (one-shot),
//! the guarded `…/parameters/evaluate-ws` socket, and the pre-enqueue refusal
//! in [`crate::builds::enqueue`], so UI feedback and enforcement can never
//! disagree. Static JSON-schema checks are the first increment inside
//! [`validate_declaration`] (upload/publish time), not a substitute for the
//! conditional evaluation above.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use libredev_proto::provisioner::v1 as pb;
use libredev_types::templates::BuildParameter;
use prost::Message as _;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::authn::AuthContext;
use crate::authn::store::UserRecord;
use crate::templates::archive::ArchiveFile;
use crate::templates::handlers::{resolve_store, visible_template};
use crate::templates::store::{SqlTemplateStore, TemplateStoreHandle};
use crate::{ApiError, ApiResult, AppState};

/// Mounts the evaluation routes. Paths are relative to `/api/v1`; merged
/// into [`super::handlers::templates_routes`].
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/templates/{template_id}/versions/{version_id}/parameters/evaluate",
            post(evaluate_parameters_handler),
        )
        .route(
            "/templates/{template_id}/versions/{version_id}/parameters/evaluate-ws",
            get(evaluate_parameters_ws),
        )
}

// ---------------------------------------------------------------------------
// Owner context and interpolation
// ---------------------------------------------------------------------------

/// Owner-dependent context available to interpolation and conditions. The
/// provisioner metadata calls the full name `workspace_owner_name`; the
/// interpolation keeps the more obvious `${owner.full_name}` spelling.
#[derive(Debug, Clone)]
pub(crate) struct OwnerContext {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub full_name: String,
}

impl OwnerContext {
    fn field(&self, name: &str) -> Option<String> {
        match name {
            "id" => Some(self.id.to_string()),
            "username" => Some(self.username.clone()),
            "email" => Some(self.email.clone()),
            "full_name" | "name" => Some(self.full_name.clone()),
            _ => None,
        }
    }
}

/// Interpolate `${owner.…}` and `${parameter.<name>}` inside one declared
/// string. `$${` is the literal escape. Unresolved references stay verbatim
/// and are reported once per reference so the caller can surface a warning
/// instead of silently shipping a broken default.
pub(crate) fn interpolate(
    text: &str,
    owner: &OwnerContext,
    values: &BTreeMap<String, String>,
) -> (String, Vec<String>) {
    let mut out = String::with_capacity(text.len());
    let mut unresolved = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        if start > 0 && rest.as_bytes()[start - 1] == b'$' {
            // `$${` — an escaped literal `${`: emit the brace pair and
            // consume the extra `$`.
            out.push_str(&rest[..start]);
            out.push('{');
            rest = &rest[start + 2..];
            continue;
        }
        out.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        let Some(end) = rest.find('}') else {
            out.push_str("${");
            continue;
        };
        let reference = &rest[..end];
        rest = &rest[end + 1..];
        let resolved = if let Some(field) = reference.strip_prefix("owner.") {
            owner.field(field)
        } else if let Some(name) = reference.strip_prefix("parameter.") {
            values.get(name).cloned()
        } else {
            None
        };
        match resolved {
            Some(value) => out.push_str(&value),
            None => {
                out.push_str(&format!("${{{reference}}}"));
                if !unresolved.iter().any(|seen| seen == reference) {
                    unresolved.push(reference.to_owned());
                }
            }
        }
    }
    out.push_str(rest);
    (out, unresolved)
}

/// Parameter names referenced through `${parameter.<name>}` in a string.
pub(crate) fn parameter_references(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("${parameter.") {
        rest = &rest[start + "${parameter.".len()..];
        let Some(end) = rest.find('}') else { break };
        let name = &rest[..end];
        if !name.is_empty() && !names.iter().any(|seen| seen == name) {
            names.push(name.to_owned());
        }
        rest = &rest[end + 1..];
    }
    names
}

// ---------------------------------------------------------------------------
// Conditions
// ---------------------------------------------------------------------------

/// Operand of a condition: strings compare textually, numbers numerically,
/// bools against their `true`/`false` spelling.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Operand {
    Bool(bool),
    Number(f64),
    Text(String),
}

fn parse_operand(value: &Value) -> Result<Operand, String> {
    match value {
        Value::Bool(flag) => Ok(Operand::Bool(*flag)),
        Value::Number(number) => number
            .as_f64()
            .map(Operand::Number)
            .ok_or_else(|| "condition numbers must be finite".to_owned()),
        Value::String(text) => Ok(Operand::Text(text.clone())),
        _ => Err("a condition operand must be a string, number, or boolean".to_owned()),
    }
}

impl Operand {
    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Text(expected) => expected == value,
            Self::Number(expected) => value.parse::<f64>().is_ok_and(|v| v == *expected),
            Self::Bool(expected) => value == expected.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Predicate {
    Equals(Operand),
    NotEquals(Operand),
    OneOf(Vec<Operand>),
    Present(bool),
    GreaterThan(f64),
    GreaterOrEqual(f64),
    LessThan(f64),
    LessOrEqual(f64),
    Matches(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Condition {
    Predicate { parameter: String, op: Predicate },
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
}

const OPERATOR_KEYS: &[&str] = &[
    "equals",
    "not_equals",
    "one_of",
    "present",
    "greater_than",
    "greater_or_equal",
    "less_than",
    "less_or_equal",
    "matches",
];

/// Parse one condition object. Strict: unknown keys and multiple operators
/// are declaration errors, because a silently-ignored condition would flip
/// a form's semantics open.
pub(crate) fn parse_condition(value: &Value) -> Result<Condition, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "a condition must be a JSON object".to_owned())?;
    if object.contains_key("all") {
        reject_keys(object, &["all"])?;
        return Ok(Condition::All(parse_conditions(
            object.get("all").expect("checked"),
        )?));
    }
    if object.contains_key("any") {
        reject_keys(object, &["any"])?;
        return Ok(Condition::Any(parse_conditions(
            object.get("any").expect("checked"),
        )?));
    }
    if object.contains_key("not") {
        reject_keys(object, &["not"])?;
        return Ok(Condition::Not(Box::new(parse_condition(
            object.get("not").expect("checked"),
        )?)));
    }
    let parameter = object
        .get("parameter")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "a condition needs a non-empty `parameter` name".to_owned())?;
    let operators: Vec<&String> = object
        .keys()
        .filter(|key| key.as_str() != "parameter")
        .collect();
    if operators.len() != 1 {
        return Err(format!(
            "condition on `{parameter}` needs exactly one operator key of [{}]",
            OPERATOR_KEYS.join(", ")
        ));
    }
    let key = operators[0].as_str();
    let raw = &object[key];
    let op = match key {
        "equals" => Predicate::Equals(parse_operand(raw)?),
        "not_equals" => Predicate::NotEquals(parse_operand(raw)?),
        "one_of" => {
            let entries = raw
                .as_array()
                .ok_or_else(|| "`one_of` needs an array of operands".to_owned())?;
            let mut operands = Vec::with_capacity(entries.len());
            for entry in entries {
                operands.push(parse_operand(entry)?);
            }
            if operands.is_empty() {
                return Err("`one_of` needs at least one operand".to_owned());
            }
            Predicate::OneOf(operands)
        }
        "present" => Predicate::Present(
            raw.as_bool()
                .ok_or_else(|| "`present` needs a boolean".to_owned())?,
        ),
        "greater_than" => Predicate::GreaterThan(parse_number(raw, key)?),
        "greater_or_equal" => Predicate::GreaterOrEqual(parse_number(raw, key)?),
        "less_than" => Predicate::LessThan(parse_number(raw, key)?),
        "less_or_equal" => Predicate::LessOrEqual(parse_number(raw, key)?),
        "matches" => {
            let pattern = raw
                .as_str()
                .ok_or_else(|| "`matches` needs a regular expression string".to_owned())?;
            Regex::new(pattern).map_err(|error| format!("`matches` regex is invalid: {error}"))?;
            Predicate::Matches(pattern.to_owned())
        }
        other => return Err(format!("unknown condition operator `{other}`")),
    };
    Ok(Condition::Predicate {
        parameter: parameter.to_owned(),
        op,
    })
}

fn parse_conditions(value: &Value) -> Result<Vec<Condition>, String> {
    let entries = value
        .as_array()
        .ok_or_else(|| "`all`/`any` need an array of conditions".to_owned())?;
    if entries.is_empty() {
        return Err("`all`/`any` need at least one condition".to_owned());
    }
    entries.iter().map(parse_condition).collect()
}

fn reject_keys(object: &serde_json::Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unexpected key `{key}` in condition object"));
    }
    Ok(())
}

fn parse_number(value: &Value, key: &str) -> Result<f64, String> {
    value
        .as_f64()
        .ok_or_else(|| format!("`{key}` needs a number"))
}

impl Condition {
    /// Evaluate against currently effective values. A missing (unset or
    /// hidden) parameter compares false for every predicate except the
    /// inverse forms (`present: false` and `not`), matching the form's
    /// "nothing selected yet" state.
    pub(crate) fn evaluate(
        &self,
        values: &BTreeMap<String, String>,
        owner: &OwnerContext,
    ) -> Result<bool, String> {
        match self {
            Self::All(conditions) => conditions
                .iter()
                .map(|condition| condition.evaluate(values, owner))
                .collect::<Result<Vec<_>, _>>()
                .map(|results| results.into_iter().all(std::convert::identity)),
            Self::Any(conditions) => conditions
                .iter()
                .map(|condition| condition.evaluate(values, owner))
                .collect::<Result<Vec<_>, _>>()
                .map(|results| results.into_iter().any(std::convert::identity)),
            Self::Not(inner) => Ok(!inner.evaluate(values, owner)?),
            Self::Predicate { parameter, op } => {
                let (raw, present) = match values.get(parameter) {
                    Some(value) => {
                        let (interpolated, _) = interpolate(value, owner, values);
                        (interpolated, !value.is_empty())
                    }
                    None => (String::new(), false),
                };
                let number = raw.parse::<f64>().ok();
                Ok(match op {
                    Predicate::Equals(operand) => present && operand.matches(&raw),
                    Predicate::NotEquals(operand) => present && !operand.matches(&raw),
                    Predicate::OneOf(operands) => {
                        present && operands.iter().any(|operand| operand.matches(&raw))
                    }
                    Predicate::Present(expected) => present == *expected,
                    Predicate::GreaterThan(bound) => number.is_some_and(|value| value > *bound),
                    Predicate::GreaterOrEqual(bound) => number.is_some_and(|value| value >= *bound),
                    Predicate::LessThan(bound) => number.is_some_and(|value| value < *bound),
                    Predicate::LessOrEqual(bound) => number.is_some_and(|value| value <= *bound),
                    Predicate::Matches(pattern) => {
                        if !present {
                            false
                        } else {
                            Regex::new(pattern)
                                .map(|regex| regex.is_match(&raw))
                                .map_err(|error| {
                                    format!("condition regex `{pattern}` is invalid: {error}")
                                })?
                        }
                    }
                })
            }
        }
    }

    /// Parameter names a condition depends on (statically declared only;
    /// interpolation inside operands is owner-only by contract).
    pub(crate) fn dependencies(&self, out: &mut Vec<String>) {
        match self {
            Self::Predicate { parameter, .. } => {
                if !out.iter().any(|seen| seen == parameter) {
                    out.push(parameter.clone());
                }
            }
            Self::All(conditions) | Self::Any(conditions) => {
                for condition in conditions {
                    condition.dependencies(out);
                }
            }
            Self::Not(inner) => inner.dependencies(out),
        }
    }

    /// Regex literals the condition needs at evaluation time (for static
    /// validation).
    fn compile_check(&self) -> Result<(), String> {
        match self {
            Self::Predicate { op, .. } => match op {
                Predicate::Matches(pattern) => Regex::new(pattern)
                    .map(|_| ())
                    .map_err(|error| error.to_string()),
                _ => Ok(()),
            },
            Self::All(conditions) | Self::Any(conditions) => {
                conditions.iter().try_for_each(Condition::compile_check)
            }
            Self::Not(inner) => inner.compile_check(),
        }
    }
}

// ---------------------------------------------------------------------------
// Parameter schema documents
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    String,
    Number,
    Bool,
    List,
}

#[derive(Debug, Clone)]
pub(crate) struct OptionSpec {
    pub value: String,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub visible_when: Option<Condition>,
    /// Raw JSON of the declared option, rebuilt for the evaluated response.
    raw: Value,
}

#[derive(Debug, Clone)]
pub(crate) struct ParameterSpec {
    pub name: String,
    pub title: String,
    pub description: String,
    pub kind: Kind,
    pub default: Option<String>,
    pub defaults_when: Vec<(Condition, String)>,
    pub visible_when: Option<Condition>,
    pub required: bool,
    pub sensitive: bool,
    #[allow(dead_code, reason = "mutability is enforced by the input resolver")]
    pub mutable: bool,
    pub ephemeral: bool,
    pub monotonic: Option<String>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub pattern: Option<String>,
    pub pattern_message: Option<String>,
    pub options: Vec<OptionSpec>,
    /// The original stored document, cloned into the evaluated response.
    schema: Value,
}

fn extension_of(schema: &Value) -> Option<&serde_json::Map<String, Value>> {
    schema
        .get("x-libredev")
        .and_then(|extension| extension.as_object())
}

fn flag_of(schema: &Value, name: &str, default: bool) -> bool {
    extension_of(schema)
        .and_then(|extension| extension.get(name))
        .and_then(Value::as_bool)
        .or_else(|| schema.get(name).and_then(Value::as_bool))
        .unwrap_or(default)
}

fn string_of(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        _ => String::new(),
    }
}

fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// Render a schema `default` or option `value` as the string form
/// `BuildParameter` carries (same contract as
/// `builds::parameters::schema_default`).
fn render_scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

impl ParameterSpec {
    /// Parse one stored `{ name, schema }` document. Errors are
    /// declaration-level problems surfaced as `schema_invalid` diagnostics.
    pub(crate) fn parse(name: &str, schema: &Value) -> Result<Self, Vec<String>> {
        let mut errors = Vec::new();
        let extension = extension_of(schema).cloned().unwrap_or_default();
        let kind = match schema.get("type") {
            Some(Value::String(text)) => match text.as_str() {
                "number" | "integer" => Kind::Number,
                "boolean" => Kind::Bool,
                _ => Kind::String,
            },
            Some(Value::Object(object))
                if object.get("type").and_then(Value::as_str) == Some("array") =>
            {
                Kind::List
            }
            Some(other) => {
                errors.push(format!(
                    "`type` must be a string or array schema, found {other}"
                ));
                Kind::String
            }
            None => Kind::String,
        };
        let options_from_extension = extension.get("options").and_then(Value::as_array).is_some();
        let option_entries = extension
            .get("options")
            .and_then(Value::as_array)
            .or_else(|| schema.get("options").and_then(Value::as_array))
            .cloned()
            .unwrap_or_default();
        let mut options = Vec::new();
        for entry in option_entries {
            let Some(object) = entry.as_object() else {
                errors.push("every option must be a JSON object".to_owned());
                continue;
            };
            let Some(raw_value) = object.get("value") else {
                errors.push("every option needs a `value`".to_owned());
                continue;
            };
            let visible_when = match object.get("visible_when") {
                Some(raw) => match parse_condition(raw) {
                    Ok(condition) => Some(condition),
                    Err(error) => {
                        errors.push(format!("option `visible_when` is invalid: {error}"));
                        None
                    }
                },
                None => None,
            };
            options.push(OptionSpec {
                value: render_scalar(raw_value),
                name: string_of(object.get("name")),
                description: string_of(object.get("description")),
                icon: string_of(object.get("icon")),
                visible_when,
                raw: entry.clone(),
            });
        }
        let _ = options_from_extension;
        let mut defaults_when = Vec::new();
        if let Some(entries) = extension.get("defaults_when") {
            match entries.as_array() {
                Some(entries) => {
                    for entry in entries {
                        let Some(object) = entry.as_object() else {
                            errors.push(
                                "every `defaults_when` entry needs `when` and `value`".to_owned(),
                            );
                            continue;
                        };
                        if let Some(unknown) = object
                            .keys()
                            .find(|key| !["when", "value"].contains(&key.as_str()))
                        {
                            errors.push(format!(
                                "unexpected key `{unknown}` in `defaults_when` entry"
                            ));
                            continue;
                        }
                        let condition = match object.get("when").map(parse_condition) {
                            Some(Ok(condition)) => condition,
                            Some(Err(error)) => {
                                errors.push(format!("`defaults_when.when` is invalid: {error}"));
                                continue;
                            }
                            None => {
                                errors.push(
                                    "`defaults_when` entry needs a `when` condition".to_owned(),
                                );
                                continue;
                            }
                        };
                        let Some(raw_value) = object.get("value").and_then(Value::as_str) else {
                            errors.push("`defaults_when` entry needs a string `value`".to_owned());
                            continue;
                        };
                        defaults_when.push((condition, raw_value.to_owned()));
                    }
                }
                None => errors.push("`defaults_when` must be an array".to_owned()),
            }
        }
        let visible_when = match extension.get("visible_when") {
            Some(raw) => match parse_condition(raw) {
                Ok(condition) => Some(condition),
                Err(error) => {
                    errors.push(format!("`visible_when` is invalid: {error}"));
                    None
                }
            },
            None => None,
        };
        let monotonic = extension
            .get("monotonic")
            .and_then(Value::as_str)
            .or_else(|| schema.get("monotonic").and_then(Value::as_str))
            .map(str::to_owned)
            .and_then(non_empty);
        if let Some(value) = &monotonic
            && !matches!(value.as_str(), "increasing" | "decreasing")
        {
            errors.push(format!(
                "`monotonic` must be `increasing` or `decreasing`, found `{value}`"
            ));
        }
        let minimum = schema.get("minimum").and_then(Value::as_f64);
        let maximum = schema.get("maximum").and_then(Value::as_f64);
        if let (Some(minimum), Some(maximum)) = (minimum, maximum)
            && minimum > maximum
        {
            errors.push("`minimum` is greater than `maximum`".to_owned());
        }
        let pattern = schema
            .get("pattern")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .and_then(non_empty);
        if let Some(pattern) = &pattern
            && let Err(error) = Regex::new(pattern)
        {
            errors.push(format!(
                "`pattern` is not a valid regular expression: {error}"
            ));
        }
        let default = schema.get("default").map(render_scalar);
        if errors.is_empty() {
            Ok(Self {
                name: name.to_owned(),
                title: non_empty(string_of(schema.get("title"))).unwrap_or_else(|| name.to_owned()),
                description: string_of(schema.get("description")),
                kind,
                default,
                defaults_when,
                visible_when,
                required: flag_of(schema, "required", false),
                sensitive: flag_of(schema, "sensitive", false),
                mutable: flag_of(schema, "mutable", true),
                ephemeral: flag_of(schema, "ephemeral", false),
                monotonic,
                minimum,
                maximum,
                pattern,
                pattern_message: non_empty(string_of(schema.get("patternErrorMessage"))),
                options,
                schema: schema.clone(),
            })
        } else {
            Err(errors)
        }
    }

    /// Parameter names this declaration depends on through conditions and
    /// string interpolations.
    fn dependencies(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(condition) = &self.visible_when {
            condition.dependencies(&mut names);
        }
        for (condition, value) in &self.defaults_when {
            condition.dependencies(&mut names);
            for reference in parameter_references(value) {
                if !names.contains(&reference) {
                    names.push(reference);
                }
            }
        }
        if let Some(default) = &self.default {
            for reference in parameter_references(default) {
                if !names.contains(&reference) {
                    names.push(reference);
                }
            }
        }
        for option in &self.options {
            if let Some(condition) = &option.visible_when {
                condition.dependencies(&mut names);
            }
            for text in [&option.name, &option.description, &option.value] {
                for reference in parameter_references(text) {
                    if !names.contains(&reference) {
                        names.push(reference);
                    }
                }
            }
        }
        names
    }

    fn compile_check(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for condition in self
            .visible_when
            .iter()
            .chain(self.defaults_when.iter().map(|(condition, _)| condition))
            .chain(
                self.options
                    .iter()
                    .filter_map(|option| option.visible_when.as_ref()),
            )
        {
            if let Err(error) = condition.compile_check() {
                errors.push(error);
            }
        }
        errors
    }
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ParameterDiagnostic {
    /// `"error"` or `"warning"`.
    pub severity: &'static str,
    /// Parameter name the diagnostic belongs to (the form's field key).
    pub field: String,
    pub code: &'static str,
    pub message: String,
}

impl ParameterDiagnostic {
    fn error(field: &str, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: "error",
            field: field.to_owned(),
            code,
            message: message.into(),
        }
    }

    fn warning(field: &str, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: "warning",
            field: field.to_owned(),
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct EvaluatedParameter {
    pub name: String,
    /// The declared schema with evaluated decorations: interpolated
    /// title/description/default and the visible option subset.
    pub schema: Value,
    /// Effective value. Sensitive values are never echoed: the form already
    /// holds what the user typed, and server-resolved secret defaults stay
    /// on the server.
    pub value: String,
}

#[derive(Debug, Default)]
pub(crate) struct EvaluationOutput {
    pub parameters: Vec<EvaluatedParameter>,
    /// Effective values of visible parameters (including sensitive ones;
    /// this map is server-side only, never serialized).
    pub values: BTreeMap<String, String>,
    pub diagnostics: Vec<ParameterDiagnostic>,
}

#[must_use]
pub(crate) fn has_errors(output: &EvaluationOutput) -> bool {
    output
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == "error")
}

/// Cross-parameter static checks over a full version schema set.
pub(crate) fn validate_specs(specs: &[ParameterSpec]) -> Vec<ParameterDiagnostic> {
    let mut diagnostics = Vec::new();
    let names: BTreeSet<&str> = specs.iter().map(|spec| spec.name.as_str()).collect();
    let mut seen = BTreeSet::new();
    for spec in specs {
        if !seen.insert(spec.name.as_str()) {
            diagnostics.push(ParameterDiagnostic::error(
                &spec.name,
                "duplicate_name",
                "the parameter name is declared more than once",
            ));
        }
        if spec.ephemeral && !spec.mutable {
            diagnostics.push(ParameterDiagnostic::error(
                &spec.name,
                "schema_invalid",
                "a parameter cannot be both immutable and ephemeral",
            ));
        }
        if spec.ephemeral && spec.default.is_none() && spec.defaults_when.is_empty() {
            diagnostics.push(ParameterDiagnostic::error(
                &spec.name,
                "schema_invalid",
                "an ephemeral parameter needs a default (static or conditional)",
            ));
        }
        for error in spec.compile_check() {
            diagnostics.push(ParameterDiagnostic::error(
                &spec.name,
                "schema_invalid",
                error,
            ));
        }
        for dependency in spec.dependencies() {
            if dependency == spec.name {
                diagnostics.push(ParameterDiagnostic::error(
                    &spec.name,
                    "dependency_cycle",
                    "a condition or default references its own parameter",
                ));
            } else if !names.contains(dependency.as_str()) {
                diagnostics.push(ParameterDiagnostic::error(
                    &spec.name,
                    "unknown_parameter_reference",
                    format!("references unknown parameter `{dependency}`"),
                ));
            }
        }
    }
    // Cross-parameter dependency cycles: classic tri-color DFS over the
    // dependency graph, reporting every member once so the form can point
    // at each broken field.
    let index: BTreeMap<&str, usize> = specs
        .iter()
        .enumerate()
        .map(|(position, spec)| (spec.name.as_str(), position))
        .collect();
    let graph: Vec<Vec<usize>> = specs
        .iter()
        .enumerate()
        .map(|(node, spec)| {
            spec.dependencies()
                .into_iter()
                .filter_map(|dependency| index.get(dependency.as_str()).copied())
                // Self-edges are already reported by the per-spec check
                // above; keeping them out stops a double diagnostic.
                .filter(|next| *next != node)
                .collect()
        })
        .collect();
    let mut colors = vec![0_u8; specs.len()]; // 0 new, 1 open, 2 done
    let mut stack: Vec<usize> = Vec::new();
    let mut reported = vec![false; specs.len()];
    for root in 0..specs.len() {
        if colors[root] != 0 {
            continue;
        }
        let mut visit = vec![(root, 0_usize)];
        while let Some((node, edge)) = visit.last_mut().cloned() {
            if colors[node] == 0 {
                colors[node] = 1;
                stack.push(node);
            }
            if edge < graph[node].len() {
                visit.last_mut().expect("frame").1 += 1;
                let next = graph[node][edge];
                if colors[next] == 1 {
                    // Everything from `next` up the stack is in the cycle.
                    if let Some(start) = stack.iter().position(|entry| *entry == next) {
                        for member in &stack[start..] {
                            if !reported[*member] {
                                reported[*member] = true;
                                diagnostics.push(ParameterDiagnostic::error(
                                    &specs[*member].name,
                                    "dependency_cycle",
                                    "conditional defaults/visibility form a cycle",
                                ));
                            }
                        }
                    }
                } else if colors[next] == 0 {
                    visit.push((next, 0));
                }
                continue;
            }
            visit.pop();
            colors[node] = 2;
            stack.pop();
        }
    }
    diagnostics
}

/// Evaluate one version's parameter set against requested values.
///
/// - `request`: values the caller supplied (create form, dry run, enqueue
///   override). An empty-string entry is an explicit clear.
/// - `previous`: the preceding build's effective durable values (empty for
///   first creation). Ephemeral declarations never read from it.
pub(crate) fn evaluate(
    specs: &[ParameterSpec],
    request: &BTreeMap<String, String>,
    previous: &BTreeMap<String, String>,
    owner: &OwnerContext,
) -> EvaluationOutput {
    let mut output = EvaluationOutput::default();
    output.diagnostics.extend(validate_specs(specs));
    if has_errors(&output) {
        return output;
    }
    for name in request.keys() {
        if !specs.iter().any(|spec| spec.name == *name) {
            output.diagnostics.push(ParameterDiagnostic::error(
                name,
                "unknown_parameter",
                "is not present in the target version schema",
            ));
        }
    }
    if has_errors(&output) {
        return output;
    }

    let mut resolved: BTreeMap<String, String> = BTreeMap::new();
    let mut visible: BTreeMap<&str, bool> = BTreeMap::new();
    // Pass 1: visibility and effective values in display order. Forward
    // references read as unset; cycles are refused by validation above.
    for spec in specs {
        let is_visible = match &spec.visible_when {
            None => true,
            Some(condition) => match condition.evaluate(&resolved, owner) {
                Ok(value) => value,
                Err(error) => {
                    output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "schema_invalid",
                        error,
                    ));
                    true
                }
            },
        };
        if !is_visible {
            if request.contains_key(&spec.name) {
                output.diagnostics.push(ParameterDiagnostic::error(
                    &spec.name,
                    "not_applicable",
                    "a value was provided but the parameter is hidden under the current values",
                ));
            }
            visible.insert(&spec.name, false);
            continue;
        }
        visible.insert(&spec.name, true);
        let (value, from_input) = if let Some(value) = request.get(&spec.name) {
            (value.clone(), true)
        } else if let Some(value) = previous
            .get(&spec.name)
            .filter(|_| !spec.ephemeral)
            .cloned()
        {
            (value, true)
        } else {
            let mut selected: Option<String> = None;
            for (condition, value) in &spec.defaults_when {
                match condition.evaluate(&resolved, owner) {
                    Ok(true) => {
                        selected = Some(value.clone());
                        break;
                    }
                    Ok(false) => {}
                    Err(error) => output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "schema_invalid",
                        error,
                    )),
                }
            }
            (
                selected
                    .or_else(|| spec.default.clone())
                    .unwrap_or_default(),
                false,
            )
        };
        // Declared strings interpolate; user input never does.
        let (value, unresolved) = if from_input {
            (value, Vec::new())
        } else {
            interpolate(&value, owner, &resolved)
        };
        for reference in unresolved {
            output.diagnostics.push(ParameterDiagnostic::warning(
                &spec.name,
                "unresolved_reference",
                format!("default references unknown `{reference}`"),
            ));
        }
        resolved.insert(spec.name.clone(), value);
    }

    // Pass 2: validate each visible parameter against the evaluated state.
    for spec in specs {
        if !visible.get(spec.name.as_str()).copied().unwrap_or(false) {
            continue;
        }
        let value = resolved.get(&spec.name).cloned().unwrap_or_default();
        let mut option_values_visible: Vec<&str> = Vec::new();
        let mut option_values_all: Vec<&str> = Vec::new();
        for option in &spec.options {
            option_values_all.push(option.value.as_str());
            let shown = match &option.visible_when {
                None => true,
                Some(condition) => match condition.evaluate(&resolved, owner) {
                    Ok(value) => value,
                    Err(error) => {
                        output.diagnostics.push(ParameterDiagnostic::error(
                            &spec.name,
                            "schema_invalid",
                            error,
                        ));
                        true
                    }
                },
            };
            if shown {
                option_values_visible.push(option.value.as_str());
            }
        }
        if spec.required && value.is_empty() {
            output.diagnostics.push(ParameterDiagnostic::error(
                &spec.name,
                "required",
                "is required with the current values",
            ));
        }
        if value.is_empty() {
            continue;
        }
        match spec.kind {
            Kind::Number => {
                let Ok(parsed) = value.parse::<f64>() else {
                    output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "invalid_number",
                        "must be a number",
                    ));
                    continue;
                };
                if let Some(minimum) = spec.minimum
                    && parsed < minimum
                {
                    output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "below_minimum",
                        format!("must be at least {}", trim_number(minimum)),
                    ));
                }
                if let Some(maximum) = spec.maximum
                    && parsed > maximum
                {
                    output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "above_maximum",
                        format!("must be at most {}", trim_number(maximum)),
                    ));
                }
                if let Some(monotonic) = &spec.monotonic
                    && let Some(previous_value) = previous.get(&spec.name)
                    && let Ok(previous_number) = previous_value.parse::<f64>()
                {
                    let increasing = monotonic == "increasing";
                    let ok = if increasing {
                        parsed >= previous_number
                    } else {
                        parsed <= previous_number
                    };
                    if !ok {
                        output.diagnostics.push(ParameterDiagnostic::error(
                            &spec.name,
                            "monotonic",
                            format!(
                                "must be {} every build",
                                if increasing {
                                    "at least the previous value"
                                } else {
                                    "at most the previous value"
                                }
                            ),
                        ));
                    }
                }
            }
            Kind::Bool => {
                if value != "true" && value != "false" {
                    output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "invalid_bool",
                        "must be `true` or `false`",
                    ));
                }
            }
            Kind::List => {
                if value.starts_with('[') && serde_json::from_str::<Vec<Value>>(&value).is_err() {
                    output.diagnostics.push(ParameterDiagnostic::error(
                        &spec.name,
                        "invalid_list",
                        "must be a JSON array or a comma-separated list",
                    ));
                }
            }
            Kind::String => {}
        }
        if let Some(pattern) = &spec.pattern {
            let matches = Regex::new(pattern)
                .map(|regex| regex.is_match(&value))
                .unwrap_or(false);
            if !matches {
                output.diagnostics.push(ParameterDiagnostic::error(
                    &spec.name,
                    "pattern",
                    spec.pattern_message
                        .clone()
                        .unwrap_or_else(|| format!("must match {pattern}")),
                ));
            }
        }
        if !spec.options.is_empty()
            && !option_values_visible
                .iter()
                .any(|option| *option == value.as_str())
        {
            if option_values_all.contains(&value.as_str()) {
                output.diagnostics.push(ParameterDiagnostic::error(
                    &spec.name,
                    "option_unavailable",
                    format!("`{value}` is no longer available under the current values"),
                ));
            } else {
                output.diagnostics.push(ParameterDiagnostic::error(
                    &spec.name,
                    "option_invalid",
                    format!("must be one of: {}", option_values_visible.join(", ")),
                ));
            }
        }
    }

    // Build the evaluated views. Hidden parameters are omitted entirely —
    // the form removes them, and a submitted value for one was refused
    // above.
    for spec in specs {
        if !visible.get(spec.name.as_str()).copied().unwrap_or(false) {
            continue;
        }
        let value = resolved.get(&spec.name).cloned().unwrap_or_default();
        output.values.insert(spec.name.clone(), value.clone());
        let mut schema = spec.schema.clone();
        let (title, _) = interpolate(&spec.title, owner, &resolved);
        let (description, _) = interpolate(&spec.description, owner, &resolved);
        let option_visible = |option: &OptionSpec| {
            option.visible_when.as_ref().map_or(true, |condition| {
                condition.evaluate(&resolved, owner).unwrap_or(true)
            })
        };
        let options: Vec<Value> = spec
            .options
            .iter()
            .filter(|option| option_visible(option))
            .map(|option| {
                let mut entry = option.raw.clone();
                if let Some(object) = entry.as_object_mut() {
                    let (name, _) = interpolate(&option.name, owner, &resolved);
                    let (description, _) = interpolate(&option.description, owner, &resolved);
                    let (icon, _) = interpolate(&option.icon, owner, &resolved);
                    let (value, _) = interpolate(&option.value, owner, &resolved);
                    if !option.name.is_empty() {
                        object.insert("name".to_owned(), json!(name));
                    }
                    if !option.description.is_empty() {
                        object.insert("description".to_owned(), json!(description));
                    }
                    if !option.icon.is_empty() {
                        object.insert("icon".to_owned(), json!(icon));
                    }
                    object.insert("value".to_owned(), json!(value));
                    object.remove("visible_when");
                }
                entry
            })
            .collect();
        if !spec.options.is_empty() {
            if extension_of(&schema).is_some_and(|extension| extension.contains_key("options")) {
                schema["x-libredev"]["options"] = json!(options);
            } else if schema.get("options").is_some() {
                schema["options"] = json!(options);
            } else if let Some(extension) = schema.as_object_mut().and_then(|object| {
                object
                    .entry("x-libredev")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
            }) {
                extension.insert("options".to_owned(), json!(options));
            }
        }
        if let Some(object) = schema.as_object_mut() {
            if !title.is_empty() {
                object.insert("title".to_owned(), json!(title));
            }
            if !description.is_empty() {
                object.insert("description".to_owned(), json!(description));
            }
            let conditional_default = spec
                .defaults_when
                .iter()
                .find(|(condition, _)| condition.evaluate(&resolved, owner).unwrap_or(false))
                .map(|(_, value)| {
                    let (value, _) = interpolate(value, owner, &resolved);
                    value
                });
            if spec.sensitive {
                // Never leak a declared or conditional secret default.
                object.remove("default");
                if let Some(extension) = object.get_mut("x-libredev").and_then(Value::as_object_mut)
                {
                    extension.remove("defaults_when");
                }
            } else {
                let (static_default, _) = interpolate(
                    spec.default.as_deref().unwrap_or_default(),
                    owner,
                    &resolved,
                );
                match conditional_default.or(non_empty(static_default)) {
                    Some(default) => {
                        object.insert("default".to_owned(), json!(default));
                    }
                    None => {
                        object.remove("default");
                    }
                }
            }
        }
        output.parameters.push(EvaluatedParameter {
            name: spec.name.clone(),
            schema,
            value: if spec.sensitive { String::new() } else { value },
        });
    }
    output
}

fn trim_number(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{}", value as i64)
    } else {
        value.to_string()
    }
}

/// Parse stored schema rows into specs, keeping parse failures as
/// diagnostics instead of dropping the parameter.
pub(crate) fn parse_specs(
    schemas: &[(String, Value)],
) -> (Vec<ParameterSpec>, Vec<ParameterDiagnostic>) {
    let mut specs = Vec::with_capacity(schemas.len());
    let mut diagnostics = Vec::new();
    for (name, schema) in schemas {
        match ParameterSpec::parse(name, schema) {
            Ok(spec) => specs.push(spec),
            Err(errors) => {
                for error in errors {
                    diagnostics.push(ParameterDiagnostic::error(name, "schema_invalid", error));
                }
            }
        }
    }
    (specs, diagnostics)
}

// ---------------------------------------------------------------------------
// Cached plan projection and `styling` merge
// ---------------------------------------------------------------------------

/// Project one cached `RichParameter` (import job terminal payload) into the
/// stored JSON Schema document shape. This is the fallback source for
/// versions imported before `template_version_parameters` had rows.
pub(crate) fn rich_parameter_schema(parameter: &pb::RichParameter) -> Value {
    let ty = match parameter.r#type.as_str() {
        "number" | "int" | "integer" => "number",
        "bool" | "boolean" => "boolean",
        _ => "string",
    };
    let mut schema = json!({
        "type": if parameter.r#type == "list(string)" {
            json!({"type": "array", "items": {"type": "string"}})
        } else {
            json!(ty)
        },
        "description": parameter.description,
    });
    if !parameter.default_value.is_empty() {
        schema["default"] = json!(&parameter.default_value);
    }
    let validations = parameter.validations.clone().unwrap_or_default();
    if let Some(minimum) = validations.min {
        schema["minimum"] = json!(minimum);
    }
    if let Some(maximum) = validations.max {
        schema["maximum"] = json!(maximum);
    }
    if !validations.value_regex.is_empty() {
        schema["pattern"] = json!(&validations.value_regex);
    }
    if !validations.error.is_empty() {
        schema["patternErrorMessage"] = json!(&validations.error);
    }
    let mut extension = json!({
        "required": validations.required || parameter.required,
        "sensitive": parameter.sensitive,
        "ephemeral": parameter.ephemeral,
    });
    if !validations.value_monotonic.is_empty() {
        extension["monotonic"] = json!(&validations.value_monotonic);
    }
    if !parameter.form_type.is_empty() {
        extension["form"] = json!(&parameter.form_type);
    }
    if !parameter.icon.is_empty() {
        extension["icon"] = json!(&parameter.icon);
    }
    let options: Vec<Value> = parameter
        .options
        .iter()
        .map(|option| {
            json!({
                "value": option.value,
                "name": option.name,
                "description": option.description,
                "icon": option.icon,
            })
        })
        .collect();
    if !options.is_empty() {
        extension["options"] = json!(options);
    }
    schema["x-libredev"] = extension;
    schema
}

/// Either a pool or a connection taken from the enqueue transaction: the
/// evaluation loader runs on request paths (pool) and inside the enqueue
/// transaction (connection).
pub(crate) enum PgConnectionLike<'a> {
    Pool(&'a PgPool),
    Tx(&'a mut sqlx::PgConnection),
}

/// Decode the version's import job terminal payload into projected schema
/// documents (empty when the job is missing, unfinished, or declared no
/// rich parameters).
async fn projected_schemas_from_job(
    executor: &mut PgConnectionLike<'_>,
    version_id: Uuid,
) -> Result<Vec<(String, Value)>, libredev_common::Error> {
    const SQL: &str = "SELECT j.terminal_payload FROM template_versions v
         JOIN provisioner_jobs j ON j.id = v.import_job_id
         WHERE v.id = $1 AND j.job_type = 'template_version_import'
           AND j.status = 'succeeded'";
    let row = match executor {
        PgConnectionLike::Pool(pool) => {
            sqlx::query(SQL)
                .bind(version_id)
                .fetch_optional(*pool)
                .await
        }
        PgConnectionLike::Tx(conn) => {
            sqlx::query(SQL)
                .bind(version_id)
                .fetch_optional(&mut **conn)
                .await
        }
    }
    .map_err(|error| {
        libredev_common::Error::from_source("load import terminal payload", Box::new(error))
    })?;
    let Some(row) = row else {
        return Ok(Vec::new());
    };
    let payload: Vec<u8> = row.try_get("terminal_payload").map_err(|error| {
        libredev_common::Error::from_source("decode import terminal payload", Box::new(error))
    })?;
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let completed = pb::CompletedJob::decode(payload.as_slice()).map_err(|error| {
        libredev_common::Error::from_source("decode import completion", Box::new(error))
    })?;
    let Some(pb::completed_job::Type::TemplateImport(import)) = completed.r#type else {
        return Ok(Vec::new());
    };
    Ok(import
        .rich_parameters
        .iter()
        .map(|parameter| (parameter.name.clone(), rich_parameter_schema(parameter)))
        .collect())
}

/// Load the effective stored schema documents for one version: projected
/// rows first (they may carry rows an import wrote by hand), then the
/// cached import plan. The declaration order of the projection is preserved.
pub(crate) async fn version_parameter_schemas(
    executor: &mut PgConnectionLike<'_>,
    version_id: Uuid,
) -> Result<Vec<(String, Value)>, libredev_common::Error> {
    const SQL: &str = "SELECT name, schema FROM template_version_parameters
         WHERE template_version_id = $1 ORDER BY display_order, name";
    let rows = match executor {
        PgConnectionLike::Pool(pool) => sqlx::query(SQL).bind(version_id).fetch_all(*pool).await,
        PgConnectionLike::Tx(tx) => sqlx::query(SQL).bind(version_id).fetch_all(&mut **tx).await,
    }
    .map_err(|error| {
        libredev_common::Error::from_source("load rich parameter schema rows", Box::new(error))
    })?;
    if !rows.is_empty() {
        return rows
            .into_iter()
            .map(|row| {
                let name: String = row.try_get("name").map_err(|error| {
                    libredev_common::Error::from_source("decode parameter name", Box::new(error))
                })?;
                let schema: Value = row.try_get("schema").map_err(|error| {
                    libredev_common::Error::from_source("decode parameter schema", Box::new(error))
                })?;
                Ok((name, schema))
            })
            .collect();
    }
    projected_schemas_from_job(executor, version_id).await
}

/// Read one version's source archive files (retained at upload time).
async fn version_source_files(
    executor: &mut PgConnectionLike<'_>,
    version_id: Uuid,
) -> Result<Vec<ArchiveFile>, libredev_common::Error> {
    const SQL: &str = "SELECT f.data FROM files f
         JOIN template_versions tv ON tv.source_file_id = f.id
         WHERE tv.id = $1";
    let data: Option<Vec<u8>> = match executor {
        PgConnectionLike::Pool(pool) => {
            sqlx::query_scalar(SQL)
                .bind(version_id)
                .fetch_optional(*pool)
                .await
        }
        PgConnectionLike::Tx(tx) => {
            sqlx::query_scalar(SQL)
                .bind(version_id)
                .fetch_optional(&mut **tx)
                .await
        }
    }
    .map_err(|error| {
        libredev_common::Error::from_source("load version source archive", Box::new(error))
    })?;
    let Some(data) = data else {
        return Ok(Vec::new());
    };
    Ok(super::archive::validate_archive(&data)
        .map(|validated| validated.files)
        .unwrap_or_default())
}

/// Load schemas and merge the HCL `styling` extension in one step — the
/// canonical loader for evaluation surfaces.
pub(crate) async fn evaluated_schemas_for_version(
    executor: &mut PgConnectionLike<'_>,
    version_id: Uuid,
) -> Result<Vec<(String, Value)>, libredev_common::Error> {
    let mut schemas = version_parameter_schemas(executor, version_id).await?;
    if !schemas.is_empty() {
        let files = version_source_files(executor, version_id).await?;
        let styling = styling_extensions(&files);
        apply_styling(&mut schemas, &styling);
    }
    Ok(schemas)
}

/// Strip server-side secret defaults from a read projection (same rule as
/// the version parameters GET, extended to conditional defaults).
pub(crate) fn redact_sensitive_defaults(schemas: &mut [(String, Value)]) {
    for (_, schema) in schemas {
        if !flag_of(schema, "sensitive", false) {
            continue;
        }
        if let Some(object) = schema.as_object_mut() {
            object.remove("default");
            if let Some(extension) = object.get_mut("x-libredev").and_then(Value::as_object_mut) {
                extension.remove("defaults_when");
            }
        }
    }
}

fn merge_extension(
    target: &mut serde_json::Map<String, Value>,
    source: &serde_json::Map<String, Value>,
) {
    for (key, value) in source {
        match (target.get_mut(key), value.as_object()) {
            (Some(Value::Object(existing)), Some(nested)) => merge_extension(existing, nested),
            _ => {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}

/// Deep-merge each parameter's HCL `styling` object into the stored
/// document's `x-libredev` extension (`styling.x-libredev` wins over bare
/// styling keys, which map into the extension directly).
pub(crate) fn apply_styling(schemas: &mut [(String, Value)], styling: &BTreeMap<String, Value>) {
    for (name, schema) in schemas {
        let Some(source) = styling.get(name).and_then(Value::as_object) else {
            continue;
        };
        let Some(object) = schema.as_object_mut() else {
            continue;
        };
        let extension = object
            .entry("x-libredev".to_owned())
            .or_insert_with(|| json!({}));
        if !extension.is_object() {
            *extension = json!({});
        }
        let Some(target) = extension.as_object_mut() else {
            continue;
        };
        for (key, value) in source {
            if key == "x-libredev"
                && let Some(nested) = value.as_object()
            {
                merge_extension(target, nested);
                continue;
            }
            match (target.get_mut(key), value.as_object()) {
                (Some(Value::Object(existing)), Some(nested)) => merge_extension(existing, nested),
                _ => {
                    target.insert(key.clone(), value.clone());
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HCL declaration reading and build-time validation
// ---------------------------------------------------------------------------

/// Attributes the shipped `libredev_parameter` data source accepts. Anything
/// else in a parameter block is a declaration error the import would also
/// refuse, caught here before the version exists.
const PARAMETER_ATTRIBUTES: &[&str] = &[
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

fn hcl_string(body: &hcl::Body, key: &str) -> Option<String> {
    body.attributes()
        .find(|attribute| attribute.key.as_str() == key)
        .map(hcl::Attribute::expr)
        .and_then(unwrap_parenthesis)
        .and_then(|expression| match expression {
            hcl::Expression::String(value) => Some(value.clone()),
            _ => None,
        })
}

fn hcl_bool(body: &hcl::Body, key: &str) -> Option<bool> {
    body.attributes()
        .find(|attribute| attribute.key.as_str() == key)
        .map(hcl::Attribute::expr)
        .and_then(unwrap_parenthesis)
        .and_then(|expression| match expression {
            hcl::Expression::Bool(value) => Some(*value),
            _ => None,
        })
}

fn unwrap_parenthesis(expression: &hcl::Expression) -> Option<&hcl::Expression> {
    match expression {
        hcl::Expression::Parenthesis(inner) => unwrap_parenthesis(inner),
        other => Some(other),
    }
}

fn hcl_literal(body: &hcl::Body, key: &str) -> Option<Value> {
    let expression = body
        .attributes()
        .find(|attribute| attribute.key.as_str() == key)
        .map(hcl::Attribute::expr)?;
    hcl_literal_expr(expression)
}

/// Converts a literal expression, unwrapping a literal `jsonencode(…)` call
/// (the documented spelling for structured attributes such as `styling`) so
/// its literal argument is converted instead. Any other function call,
/// traversal, or template expression is dynamic and yields `None`.
fn hcl_literal_expr(expression: &hcl::Expression) -> Option<Value> {
    match unwrap_parenthesis(expression)? {
        hcl::Expression::FuncCall(call)
            if call.name.namespace.is_empty() && call.name.name.as_str() == "jsonencode" =>
        {
            let argument = call.args.first()?;
            let value = hcl_literal_expr(argument)?;
            match &value {
                Value::String(text) => serde_json::from_str(text).ok().or(Some(value)),
                _ => Some(value),
            }
        }
        hcl::Expression::Null
        | hcl::Expression::Bool(_)
        | hcl::Expression::Number(_)
        | hcl::Expression::String(_)
        | hcl::Expression::Array(_)
        | hcl::Expression::Object(_) => {
            serde_json::to_value(hcl::Value::from(expression.clone())).ok()
        }
        _ => None,
    }
}

fn hcl_source(file: &ArchiveFile) -> Option<&str> {
    if !file.path.ends_with(".tf") {
        return None;
    }
    std::str::from_utf8(&file.data).ok()
}

fn parameter_blocks(body: &hcl::Body) -> Vec<&hcl::Block> {
    body.blocks()
        .filter(|block| {
            block.identifier.as_str() == "data"
                && block
                    .labels
                    .first()
                    .map(hcl::BlockLabel::as_str)
                    .is_some_and(|kind| kind == "libredev_parameter")
        })
        .collect()
}

/// Literal `styling = jsonencode({ … })`-shaped objects per parameter
/// (anything dynamic is skipped: it cannot be verified or merged without a
/// plan, and the conditional contract requires literals).
pub(crate) fn styling_extensions(files: &[ArchiveFile]) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for file in files {
        let Some(source) = hcl_source(file) else {
            continue;
        };
        let Ok(body) = source.parse::<hcl::Body>() else {
            continue;
        };
        for block in parameter_blocks(&body) {
            let Some(label) = block.labels.get(1).map(hcl::BlockLabel::as_str) else {
                continue;
            };
            if let Some(styling) = hcl_literal(&block.body, "styling")
                && styling.is_object()
            {
                out.insert(label.to_owned(), styling);
            }
        }
    }
    out
}

/// Build stored-shape schema documents from `data "libredev_parameter"`
/// blocks plus their literal `styling` objects. Dynamic (non-literal)
/// attribute expressions yield the same absence as "not declared": they
/// cannot be statically evaluated here, only at plan time, so validation
/// stays silent on them rather than refusing legitimate templates.
fn schemas_from_hcl(
    files: &[ArchiveFile],
) -> (
    Vec<(String, Value)>,
    BTreeMap<String, Value>,
    Vec<(String, String)>,
) {
    let mut schemas = Vec::new();
    let mut styling = BTreeMap::new();
    let mut errors: Vec<(String, String)> = Vec::new();
    for file in files {
        let Some(source) = hcl_source(file) else {
            continue;
        };
        let Ok(body) = source.parse::<hcl::Body>() else {
            errors.push((
                format!("parameters.{}", file.path),
                format!(
                    "`{}` is not valid Terraform: the file does not parse",
                    file.path
                ),
            ));
            continue;
        };
        for block in parameter_blocks(&body) {
            let Some(label) = block.labels.get(1).map(hcl::BlockLabel::as_str) else {
                errors.push((
                    format!("parameters.{}", file.path),
                    format!(
                        "`{}` declares a `data \"libredev_parameter\"` block without a name label",
                        file.path
                    ),
                ));
                continue;
            };
            let field = format!("parameters.{label}");
            let inner = &block.body;
            for attribute in inner.attributes() {
                let key = attribute.key.as_str();
                if !PARAMETER_ATTRIBUTES.contains(&key) {
                    errors.push((
                        field.clone(),
                        format!("`{key}` is not an attribute of `libredev_parameter`"),
                    ));
                }
            }
            let type_text = hcl_string(inner, "type").unwrap_or_default();
            let kind = match type_text.as_str() {
                "" | "string" => json!("string"),
                "number" => json!("number"),
                "bool" | "boolean" => json!("boolean"),
                "list(string)" => json!({"type": "array", "items": {"type": "string"}}),
                other => {
                    errors.push((
                        field.clone(),
                        format!("unsupported parameter type `{other}`"),
                    ));
                    json!("string")
                }
            };
            let mut schema = json!({ "type": kind });
            if let Some(description) = hcl_string(inner, "description") {
                schema["description"] = json!(description);
            }
            if let Some(title) = hcl_string(inner, "display_name") {
                schema["title"] = json!(title);
            }
            if let Some(default) = hcl_literal(inner, "default") {
                schema["default"] = json!(render_scalar(&default));
            }
            let mut extension = serde_json::Map::new();
            if let Some(sensitive) = hcl_bool(inner, "sensitive") {
                extension.insert("sensitive".to_owned(), json!(sensitive));
            }
            if let Some(mutable) = hcl_bool(inner, "mutable") {
                extension.insert("mutable".to_owned(), json!(mutable));
            }
            if let Some(ephemeral) = hcl_bool(inner, "ephemeral") {
                extension.insert("ephemeral".to_owned(), json!(ephemeral));
            }
            if let Some(form) = hcl_string(inner, "form_type") {
                extension.insert("form".to_owned(), json!(form));
            }
            if let Some(icon) = hcl_string(inner, "icon") {
                extension.insert("icon".to_owned(), json!(icon));
            }
            if let Some(order) = hcl_literal(inner, "order").and_then(|value| value.as_i64()) {
                extension.insert("order".to_owned(), json!(order));
            }
            let declared_styling = body_declared_attribute(inner, "styling");
            if declared_styling {
                match hcl_literal(inner, "styling") {
                    Some(value) if value.is_object() => {
                        styling.insert(label.to_owned(), value);
                    }
                    // Dynamic expressions (e.g. `jsonencode(local.x)`) are
                    // legitimate HCL; they simply contribute no static
                    // extension until a future plan-time evaluator reads
                    // them, so validation stays silent.
                    _ => {}
                }
            }
            let options: Vec<Value> = inner
                .blocks()
                .filter(|nested| nested.identifier.as_str() == "option")
                .map(|nested| {
                    json!({
                        "value": hcl_literal(&nested.body, "value")
                            .map(|value| render_scalar(&value))
                            .unwrap_or_default(),
                        "name": hcl_string(&nested.body, "name").unwrap_or_default(),
                        "description": hcl_string(&nested.body, "description").unwrap_or_default(),
                        "icon": hcl_string(&nested.body, "icon").unwrap_or_default(),
                    })
                })
                .collect();
            if !options.is_empty() {
                extension.insert("options".to_owned(), json!(options));
            }
            for nested in inner.blocks() {
                if nested.identifier.as_str() != "validation" {
                    continue;
                }
                const ALLOWED: &[&str] = &["min", "max", "monotonic", "regex", "error"];
                for attribute in nested.body.attributes() {
                    if !ALLOWED.contains(&attribute.key.as_str()) {
                        errors.push((
                            field.clone(),
                            format!("`{}` is not an attribute of `validation`", attribute.key),
                        ));
                    }
                }
                if let Some(minimum) = hcl_literal(&nested.body, "min").and_then(|v| v.as_f64()) {
                    schema["minimum"] = json!(minimum);
                }
                if let Some(maximum) = hcl_literal(&nested.body, "max").and_then(|v| v.as_f64()) {
                    schema["maximum"] = json!(maximum);
                }
                if let Some(regex) = hcl_string(&nested.body, "regex") {
                    schema["pattern"] = json!(regex);
                }
                if let Some(message) = hcl_string(&nested.body, "error") {
                    schema["patternErrorMessage"] = json!(message);
                }
                if let Some(monotonic) = hcl_string(&nested.body, "monotonic") {
                    extension.insert("monotonic".to_owned(), json!(monotonic));
                }
            }
            // The provider computes `optional` from a declared default;
            // a dynamic default expression counts as declared.
            extension.insert(
                "required".to_owned(),
                json!(!body_declared_attribute(inner, "default")),
            );
            schema["x-libredev"] = Value::Object(extension);
            schemas.push((label.to_owned(), schema));
        }
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (name, _) in &schemas {
        if !seen.insert(name.clone()) {
            errors.push((
                format!("parameters.{name}"),
                "the parameter is declared by more than one `libredev_parameter` block".to_owned(),
            ));
        }
    }
    (schemas, styling, errors)
}

fn body_declared_attribute(body: &hcl::Body, key: &str) -> bool {
    body.attributes()
        .any(|attribute| attribute.key.as_str() == key)
}

/// Build-time (upload/publish) validation of every `libredev_parameter`
/// declaration in an archive: attribute shape, option/validation blocks,
/// regexes, and the `styling` conditional extension (references, cycles,
/// condition shape). Returns `(field, message)` pairs for 400 responses.
pub(crate) fn validate_declaration(files: &[ArchiveFile]) -> Result<(), Vec<(String, String)>> {
    let (mut schemas, styling, mut errors) = schemas_from_hcl(files);
    apply_styling(&mut schemas, &styling);
    let (specs, parse_diagnostics) = parse_specs(&schemas);
    // The upload 400 contract keys every complaint at `parameters.<name>`;
    // `schemas_from_hcl` errors arrive pre-prefixed, spec diagnostics use
    // the raw form-field key and are normalized here.
    errors.extend(parse_diagnostics.into_iter().map(|diagnostic| {
        (
            format!("parameters.{}", diagnostic.field),
            diagnostic.message,
        )
    }));
    errors.extend(validate_specs(&specs).into_iter().map(|diagnostic| {
        (
            format!("parameters.{}", diagnostic.field),
            diagnostic.message,
        )
    }));
    // Two archive entries can sanitize to the same normalized path
    // (`main.tf` and `./main.tf`), so an identical complaint arrives once
    // per entry. The 400 contract wants one validation per distinct
    // field-and-detail pair; distinct complaints on the same field all
    // survive.
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    errors.retain(|problem| seen.insert(problem.clone()));
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

// ---------------------------------------------------------------------------
// One-shot evaluation route
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct EvaluateParametersBody {
    #[serde(default)]
    pub parameters: Vec<BuildParameter>,
    #[serde(default)]
    pub previous: Vec<BuildParameter>,
}

impl std::fmt::Debug for EvaluateParametersBody {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvaluateParametersBody")
            .field("parameters", &"<redacted>")
            .field("previous", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct EvaluationResponse {
    pub parameters: Vec<EvaluatedParameter>,
    pub diagnostics: Vec<ParameterDiagnostic>,
}

fn parameter_map(parameters: &[BuildParameter]) -> Result<BTreeMap<String, String>, ApiError> {
    let mut map = BTreeMap::new();
    for parameter in parameters {
        if map
            .insert(parameter.name.clone(), parameter.value.clone())
            .is_some()
        {
            return Err(ApiError::from(
                libredev_common::Error::validation("Invalid request.")
                    .with_validation(&parameter.name, "duplicate parameter entry"),
            ));
        }
    }
    Ok(map)
}

async fn owner_context_for(pool: &PgPool, user: &UserRecord) -> OwnerContext {
    let full_name: Option<String> = sqlx::query_scalar("SELECT name FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    OwnerContext {
        id: user.id,
        username: user.username.clone(),
        email: user.email.clone(),
        full_name: full_name.unwrap_or_default(),
    }
}

async fn evaluate_parameters_inner(
    state: &AppState,
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    template_id: Uuid,
    version_id: Uuid,
    body: &EvaluateParametersBody,
) -> ApiResult<EvaluationResponse> {
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Parameter evaluation requires a database connection.",
        ))
    })?;
    let template = visible_template(store, auth, template_id).await?;
    let version = store
        .version(template.id, version_id)
        .await?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    if !matches!(
        version.job_status.as_str(),
        "succeeded" | "failed" | "canceled"
    ) {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The template version import has not finished.",
        )));
    }
    let request = parameter_map(&body.parameters)?;
    let previous = parameter_map(&body.previous)?;
    let mut executor = PgConnectionLike::Pool(&pool);
    let schemas = evaluated_schemas_for_version(&mut executor, version.id).await?;
    if !schemas.is_empty() {
        let unknown: Vec<&String> = request
            .keys()
            .filter(|name| !schemas.iter().any(|(known, _)| known == *name))
            .collect();
        if !unknown.is_empty() {
            // Match the enqueue contract: unknown rich overrides are a 400,
            // not a silently-dropped form field.
            let mut error = libredev_common::Error::validation("Invalid request.");
            for name in unknown {
                error = error.with_validation(name, "is not present in the version schema");
            }
            return Err(ApiError::from(error));
        }
    }
    let (specs, parse_diagnostics) = parse_specs(&schemas);
    let owner = owner_context_for(&pool, &auth.user).await;
    let mut output = evaluate(&specs, &request, &previous, &owner);
    output.diagnostics.extend(parse_diagnostics);
    Ok(EvaluationResponse {
        parameters: output.parameters,
        diagnostics: output.diagnostics,
    })
}

async fn evaluate_parameters_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<TemplateStoreHandle>>,
    Path((template_id, version_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<EvaluateParametersBody>,
) -> ApiResult<Json<EvaluationResponse>> {
    let store = resolve_store(&state, extension).await?;
    Ok(Json(
        evaluate_parameters_inner(&state, &store, &auth, template_id, version_id, &body).await?,
    ))
}

// ---------------------------------------------------------------------------
// WebSocket evaluation route
// ---------------------------------------------------------------------------

/// Hard caps for one evaluation socket. This is a request/response helper
/// socket for one authenticated form, not a fan-out stream: it therefore
/// stays outside the realtime registry (which models pump lifetimes) but
/// bounds every client-controlled resource.
const WS_MAX_MESSAGE_BYTES: usize = 64 * 1024;
const WS_MAX_REQUESTS: u32 = 2048;
const WS_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Debug, Deserialize)]
struct EvaluateRequest {
    /// Echoed on the matching response so the client can drop stale frames.
    id: String,
    #[serde(default)]
    parameters: Vec<BuildParameter>,
    #[serde(default)]
    previous: Vec<BuildParameter>,
}

async fn authorized_evaluation_version(
    store: &TemplateStoreHandle,
    auth: &AuthContext,
    template_id: Uuid,
    version_id: Uuid,
) -> Result<(), Response> {
    let template = visible_template(store, auth, template_id)
        .await
        .map_err(ApiError::into_response)?;
    let version = store
        .version(template.id, version_id)
        .await
        .map_err(|error| ApiError::from(error).into_response())?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()).into_response())?;
    if !matches!(
        version.job_status.as_str(),
        "succeeded" | "failed" | "canceled"
    ) {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The template version import has not finished.",
        ))
        .into_response());
    }
    Ok(())
}

async fn evaluate_parameters_ws(
    State(state): State<AppState>,
    Path((template_id, version_id)): Path<(Uuid, Uuid)>,
    request: Request,
) -> Response {
    let (mut parts, _) = request.into_parts();
    // Every guard answers with plain HTTP before any 101 (spec 21 §2.3).
    if state.drain.is_draining() {
        return crate::realtime::ws::capacity_response("parameter evaluation sockets");
    }
    if !crate::terminal::origin_allowed(&parts.headers, &state.config) {
        return ApiError::from(libredev_common::Error::forbidden(
            "WebSocket origin is not allowed.",
        ))
        .into_response();
    }
    let auth = match AuthContext::from_request_parts(&mut parts, &state).await {
        Ok(auth) => auth,
        Err(error) => return error.into_response(),
    };
    let Some(pool) = state.db.clone() else {
        return crate::realtime::ws::no_pool_response();
    };
    let store: TemplateStoreHandle = std::sync::Arc::new(SqlTemplateStore::new(pool.clone()));
    if let Err(response) =
        authorized_evaluation_version(&store, &auth, template_id, version_id).await
    {
        return response;
    }
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(upgrade) => upgrade,
        Err(error) => return error.into_response(),
    };
    upgrade
        .max_message_size(WS_MAX_MESSAGE_BYTES)
        .max_frame_size(WS_MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| {
            run_evaluation_socket(socket, state, store, auth, template_id, version_id)
        })
}

fn close_frame(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

async fn run_evaluation_socket(
    mut socket: WebSocket,
    state: AppState,
    store: TemplateStoreHandle,
    auth: AuthContext,
    template_id: Uuid,
    version_id: Uuid,
) {
    let mut requests = 0_u32;
    loop {
        let received = tokio::time::timeout(WS_IDLE_TIMEOUT, socket.recv()).await;
        let Ok(Some(message)) = received else { break };
        let text = match message {
            Ok(Message::Text(text)) => text.to_string(),
            Ok(Message::Ping(payload)) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
                continue;
            }
            Ok(Message::Pong(_)) => continue,
            Ok(Message::Binary(_)) => {
                let _ = socket
                    .send(close_frame(1003, "binary frames are not accepted"))
                    .await;
                break;
            }
            Ok(Message::Close(_)) | Err(_) => break,
        };
        if text.is_empty() {
            continue;
        }
        requests += 1;
        if requests > WS_MAX_REQUESTS {
            let _ = socket
                .send(close_frame(1009, "request budget exhausted"))
                .await;
            break;
        }
        let reply: String = match serde_json::from_str::<EvaluateRequest>(&text) {
            Ok(request) => {
                let body = EvaluateParametersBody {
                    parameters: request.parameters,
                    previous: request.previous,
                };
                match evaluate_parameters_inner(
                    &state,
                    &store,
                    &auth,
                    template_id,
                    version_id,
                    &body,
                )
                .await
                {
                    Ok(response) => {
                        let payload = serde_json::to_value(&response).unwrap_or(json!({}));
                        let mut reply = match payload {
                            Value::Object(object) => object,
                            _ => serde_json::Map::new(),
                        };
                        reply.insert("id".to_owned(), json!(request.id));
                        reply.insert("ok".to_owned(), json!(true));
                        serde_json::to_string(&Value::Object(reply)).unwrap_or_default()
                    }
                    Err(error) => {
                        let envelope: Value = serde_json::from_str(&error.envelope_json(""))
                            .unwrap_or(json!({
                                "message": "parameter evaluation failed",
                                "code": error.code(),
                            }));
                        json!({ "id": request.id, "ok": false, "error": envelope }).to_string()
                    }
                }
            }
            Err(error) => json!({
                "error": format!("malformed evaluation request: {error}"),
            })
            .to_string(),
        };
        if socket.send(Message::Text(reply.into())).await.is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Pre-enqueue enforcement (provisioning refusal)
// ---------------------------------------------------------------------------

/// Refuse a Start build whose rich parameters fail the evaluated schema —
/// the enqueue-time twin of the evaluation routes, so a value the creation
/// form accepted is exactly the value the build ships with.
///
/// `request` holds the values the caller explicitly submitted (form
/// overrides plus preset pins); `previous` is the preceding build's durable
/// set. Errors become one `VALIDATION_FAILED` carrying one `validations`
/// entry per parameter field.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` (or a storage error) when the build must not
/// enqueue.
pub(crate) async fn enforce_build_parameters_tx(
    tx: &mut Transaction<'_, Postgres>,
    version_id: Uuid,
    owner_id: Uuid,
    request: &BTreeMap<String, String>,
    previous: &BTreeMap<String, String>,
) -> Result<(), libredev_common::Error> {
    let mut executor = PgConnectionLike::Tx(&mut **tx);
    let schemas = evaluated_schemas_for_version(&mut executor, version_id).await?;
    if schemas.is_empty() {
        return Ok(());
    }
    let owner = owner_context_tx(&mut executor, owner_id).await?;
    let (specs, parse_diagnostics) = parse_specs(&schemas);
    let mut output = evaluate(&specs, request, previous, &owner);
    output.diagnostics.extend(parse_diagnostics);
    if !has_errors(&output) {
        return Ok(());
    }
    let mut error = libredev_common::Error::validation(
        "The workspace cannot start: parameter values are not valid for the target template version.",
    );
    for diagnostic in output
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == "error")
    {
        error = error.with_validation(&diagnostic.field, &diagnostic.message);
    }
    Err(error)
}

/// Read-only preflight twin of [`enforce_build_parameters_tx`]: the same
/// evaluator over the same version schemas, run on the request pool instead
/// of the enqueue transaction, answering with the error diagnostics the
/// enforcement would refuse with rather than building a refusal.
///
/// `previous` is the effective durable set the next build carries under the
/// enforcement's continuity rule — empty whenever the target version differs
/// from the version that produced those values (a version change
/// re-collects parameters). Warnings stay on the cutting-room floor: only
/// what could fail the autostart is predicted. Values never leave through
/// this surface — diagnostics carry field names and messages.
///
/// # Errors
///
/// Propagates storage failures; answers an empty set (never an error) when
/// the version resolves no parameters.
pub(crate) async fn preflight_build_parameters_pool(
    pool: &PgPool,
    version_id: Uuid,
    owner_id: Uuid,
    previous: &BTreeMap<String, String>,
) -> Result<Vec<ParameterDiagnostic>, libredev_common::Error> {
    let mut executor = PgConnectionLike::Pool(pool);
    let schemas = evaluated_schemas_for_version(&mut executor, version_id).await?;
    if schemas.is_empty() {
        return Ok(Vec::new());
    }
    let owner = owner_context_tx(&mut executor, owner_id).await?;
    let (specs, parse_diagnostics) = parse_specs(&schemas);
    let mut output = evaluate(&specs, &BTreeMap::new(), previous, &owner);
    output.diagnostics.extend(parse_diagnostics);
    Ok(output
        .diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == "error")
        .collect())
}

async fn owner_context_tx(
    executor: &mut PgConnectionLike<'_>,
    owner_id: Uuid,
) -> Result<OwnerContext, libredev_common::Error> {
    const SQL: &str = "SELECT username, email, name FROM users WHERE id = $1";
    let row = match executor {
        PgConnectionLike::Pool(pool) => sqlx::query(SQL).bind(owner_id).fetch_optional(*pool).await,
        PgConnectionLike::Tx(tx) => {
            sqlx::query(SQL)
                .bind(owner_id)
                .fetch_optional(&mut **tx)
                .await
        }
    }
    .map_err(|error| {
        libredev_common::Error::from_source("load workspace owner context", Box::new(error))
    })?
    .ok_or_else(libredev_common::Error::not_found)?;
    Ok(OwnerContext {
        id: owner_id,
        username: row.try_get("username").map_err(|error| {
            libredev_common::Error::from_source("decode owner username", Box::new(error))
        })?,
        email: row.try_get("email").map_err(|error| {
            libredev_common::Error::from_source("decode owner email", Box::new(error))
        })?,
        full_name: row.try_get("name").map_err(|error| {
            libredev_common::Error::from_source("decode owner name", Box::new(error))
        })?,
    })
}

/// Names the caller explicitly submitted for a build (duplicate names are
/// already refused upstream by the input resolver).
#[must_use]
pub(crate) fn build_parameter_map(parameters: &[BuildParameter]) -> BTreeMap<String, String> {
    parameters
        .iter()
        .map(|parameter| (parameter.name.clone(), parameter.value.clone()))
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> OwnerContext {
        OwnerContext {
            id: Uuid::nil(),
            username: "ada".to_owned(),
            email: "ada@example.com".to_owned(),
            full_name: "Ada Lovelace".to_owned(),
        }
    }

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn specs_of(entries: &[(&str, Value)]) -> Vec<ParameterSpec> {
        let owned: Vec<(String, Value)> = entries
            .iter()
            .map(|(name, schema)| ((*name).to_owned(), schema.clone()))
            .collect();
        let (specs, diagnostics) = parse_specs(&owned);
        assert!(
            diagnostics.is_empty(),
            "unexpected declaration errors: {diagnostics:?}"
        );
        specs
    }

    fn evaluate_json(
        entries: &[(&str, Value)],
        request: &[(&str, &str)],
        previous: &[(&str, &str)],
    ) -> EvaluationOutput {
        let specs = specs_of(entries);
        evaluate(&specs, &map(request), &map(previous), &owner())
    }

    fn error_codes(output: &EvaluationOutput) -> Vec<(&str, &str)> {
        output
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == "error")
            .map(|diagnostic| (diagnostic.field.as_str(), diagnostic.code))
            .collect()
    }

    fn value_of<'a>(output: &'a EvaluationOutput, name: &str) -> Option<&'a str> {
        output
            .parameters
            .iter()
            .find(|parameter| parameter.name == name)
            .map(|parameter| parameter.value.as_str())
    }

    #[test]
    fn interpolates_owner_and_parameter_references() {
        let values = map(&[("project", "orbit")]);
        let (text, unresolved) = interpolate(
            "ws-${owner.username}-${parameter.project}@${owner.email}",
            &owner(),
            &values,
        );
        assert_eq!(text, "ws-ada-orbit@ada@example.com");
        assert!(unresolved.is_empty());
    }

    #[test]
    fn interpolation_escapes_and_reports_unresolved() {
        let values = map(&[]);
        let (text, unresolved) = interpolate(
            "$${literal} ${owner.nope} ${parameter.gone} x",
            &owner(),
            &values,
        );
        assert_eq!(text, "${literal} ${owner.nope} ${parameter.gone} x");
        assert_eq!(unresolved, vec!["owner.nope", "parameter.gone"]);
    }

    #[test]
    fn user_input_never_interpolates() {
        let entries = [(
            "name",
            json!({"type": "string", "x-libredev": {"required": true}}),
        )];
        let output = evaluate_json(&entries, &[("name", "${owner.email}")], &[]);
        assert_eq!(value_of(&output, "name"), Some("${owner.email}"));
    }

    #[test]
    fn conditions_cover_operators_and_combinators() {
        let cases: Vec<(&str, bool)> = vec![
            (r#"{"parameter":"tier","equals":"gpu"}"#, true),
            (r#"{"parameter":"tier","not_equals":"gpu"}"#, false),
            (r#"{"parameter":"tier","one_of":["gpu","tpu"]}"#, true),
            (r#"{"parameter":"tier","present":true}"#, true),
            (r#"{"parameter":"other","present":false}"#, true),
            (r#"{"parameter":"count","greater_than":1}"#, true),
            (r#"{"parameter":"count","less_or_equal":2}"#, true),
            (r#"{"parameter":"tier","matches":"^g.+"}"#, true),
            (r#"{"not":{"parameter":"tier","equals":"gpu"}}"#, false),
            (
                r#"{"all":[{"parameter":"tier","equals":"gpu"},{"parameter":"count","greater_than":0}]}"#,
                true,
            ),
            (
                r#"{"any":[{"parameter":"tier","equals":"cpu"},{"parameter":"count","equals":2}]}"#,
                true,
            ),
        ];
        let values = map(&[("tier", "gpu"), ("count", "2")]);
        for (raw, expected) in cases {
            let condition = parse_condition(&serde_json::from_str::<Value>(raw).expect("json"))
                .unwrap_or_else(|error| panic!("{raw}: {error}"));
            assert_eq!(
                condition.evaluate(&values, &owner()).expect("evaluates"),
                expected,
                "{raw}"
            );
        }
    }

    #[test]
    fn missing_parameter_compares_false_except_inverse() {
        let values = map(&[]);
        let equals = parse_condition(&json!({"parameter": "gone", "equals": ""})).expect("parses");
        assert!(!equals.evaluate(&values, &owner()).expect("evaluates"));
        let absent =
            parse_condition(&json!({"parameter": "gone", "present": false})).expect("parses");
        assert!(absent.evaluate(&values, &owner()).expect("evaluates"));
    }

    #[test]
    fn condition_parsing_is_strict() {
        assert!(parse_condition(&json!({"parameter": "a", "equals": 1, "matches": "x"})).is_err());
        assert!(parse_condition(&json!({"parameter": "a", "weird": 1})).is_err());
        assert!(parse_condition(&json!({"all": []})).is_err());
        assert!(parse_condition(&json!({"parameter": "a", "matches": "("})).is_err());
        assert!(parse_condition(&json!("scalar")).is_err());
    }

    #[test]
    fn conditional_default_chain_first_match_wins_then_static() {
        let entries = [(
            "gpu_type",
            json!({
                "type": "string",
                "default": "none",
                "x-libredev": {
                    "defaults_when": [
                        {"when": {"parameter": "tier", "equals": "gpu"}, "value": "a100"},
                        {"when": {"parameter": "tier", "equals": "cpu"}, "value": "disabled"}
                    ]
                }
            }),
        )];
        let output = evaluate_json(&entries, &[("tier", "string-ignored")], &[]);
        // `tier` is not declared: unknown reference is a static error.
        assert!(error_codes(&output).contains(&("gpu_type", "unknown_parameter_reference")));

        let mut entries = vec![("tier", json!({"type": "string"}))];
        entries.push((
            "gpu_type",
            json!({
                "type": "string",
                "default": "none",
                "x-libredev": {
                    "defaults_when": [
                        {"when": {"parameter": "tier", "equals": "gpu"}, "value": "a100"},
                        {"when": {"parameter": "tier", "equals": "cpu"}, "value": "disabled"}
                    ]
                }
            }),
        ));
        let entries: Vec<(&str, Value)> = entries;
        let output = evaluate_json(&entries, &[], &[]);
        assert_eq!(value_of(&output, "gpu_type"), Some("none"));
        let output = evaluate_json(&entries, &[("tier", "gpu")], &[]);
        assert_eq!(value_of(&output, "gpu_type"), Some("a100"));
        let output = evaluate_json(&entries, &[("tier", "cpu")], &[]);
        assert_eq!(value_of(&output, "gpu_type"), Some("disabled"));
    }

    #[test]
    fn owner_dependent_default_interpolates_with_visible_parameters() {
        let entries: Vec<(&str, Value)> = vec![
            ("project", json!({"type": "string", "default": "core"})),
            (
                "namespace",
                json!({
                    "type": "string",
                    "default": "ws-${owner.username}-${parameter.project}",
                    "x-libredev": {"required": true}
                }),
            ),
        ];
        let output = evaluate_json(&entries, &[("project", "orbit")], &[]);
        assert_eq!(
            value_of(&output, "namespace"),
            Some("ws-ada-orbit"),
            "diagnostics: {:?}",
            output.diagnostics
        );
    }

    #[test]
    fn visibility_hides_parameters_and_refuses_hidden_values() {
        let entries: Vec<(&str, Value)> = vec![
            ("tier", json!({"type": "string"})),
            (
                "gpu_count",
                json!({
                    "type": "number",
                    "x-libredev": {"visible_when": {"parameter": "tier", "equals": "gpu"}}
                }),
            ),
        ];
        let output = evaluate_json(&entries, &[("tier", "cpu")], &[]);
        assert!(value_of(&output, "gpu_count").is_none());
        assert!(!has_errors(&output));
        let output = evaluate_json(&entries, &[("tier", "cpu"), ("gpu_count", "4")], &[]);
        assert_eq!(error_codes(&output), vec![("gpu_count", "not_applicable")]);
        let output = evaluate_json(&entries, &[("tier", "gpu"), ("gpu_count", "4")], &[]);
        assert_eq!(value_of(&output, "gpu_count"), Some("4"));
        assert!(!has_errors(&output));
    }

    #[test]
    fn conditional_options_gate_values() {
        let entries: Vec<(&str, Value)> = vec![
            ("region", json!({"type": "string"})),
            (
                "size",
                json!({
                    "type": "string",
                    "x-libredev": {
                        "options": [
                            {"value": "small", "name": "Small"},
                            {"value": "jumbo", "name": "Jumbo", "visible_when": {"parameter": "region", "equals": "us-east"}}
                        ]
                    }
                }),
            ),
        ];
        let output = evaluate_json(&entries, &[("region", "eu-west"), ("size", "jumbo")], &[]);
        assert_eq!(error_codes(&output), vec![("size", "option_unavailable")]);
        let output = evaluate_json(&entries, &[("region", "us-east"), ("size", "jumbo")], &[]);
        assert!(!has_errors(&output));
        let output = evaluate_json(&entries, &[("region", "eu-west"), ("size", "huge")], &[]);
        assert_eq!(error_codes(&output), vec![("size", "option_invalid")]);
    }

    #[test]
    fn validates_required_range_pattern_and_type() {
        let entries: Vec<(&str, Value)> = vec![(
            "count",
            json!({
                "type": "number",
                "minimum": 1.0,
                "maximum": 8.0,
                "x-libredev": {"required": true}
            }),
        )];
        let output = evaluate_json(&entries, &[("count", "")], &[]);
        assert_eq!(error_codes(&output), vec![("count", "required")]);
        let output = evaluate_json(&entries, &[("count", "0")], &[]);
        assert_eq!(error_codes(&output), vec![("count", "below_minimum")]);
        let output = evaluate_json(&entries, &[("count", "9")], &[]);
        assert_eq!(error_codes(&output), vec![("count", "above_maximum")]);
        let output = evaluate_json(&entries, &[("count", "lots")], &[]);
        assert_eq!(error_codes(&output), vec![("count", "invalid_number")]);

        let named: Vec<(&str, Value)> = vec![(
            "name",
            json!({"type": "string", "pattern": "^[a-z]+$", "patternErrorMessage": "lowercase only"}),
        )];
        let output = evaluate_json(&named, &[("name", "ABC")], &[]);
        assert_eq!(error_codes(&output), vec![("name", "pattern")]);
        assert_eq!(
            output.diagnostics[0].message, "lowercase only",
            "custom message wins"
        );
    }

    #[test]
    fn monotonic_checks_against_previous_build() {
        let entries: Vec<(&str, Value)> = vec![(
            "disk",
            json!({"type": "number", "x-libredev": {"monotonic": "increasing"}}),
        )];
        let output = evaluate_json(&entries, &[("disk", "20")], &[("disk", "40")]);
        assert_eq!(error_codes(&output), vec![("disk", "monotonic")]);
        let output = evaluate_json(&entries, &[("disk", "80")], &[("disk", "40")]);
        assert!(!has_errors(&output));
    }

    #[test]
    fn static_checks_catch_cycles_self_reference_and_duplicates() {
        let entries: Vec<(&str, Value)> = vec![
            (
                "a",
                json!({"x-libredev": {
                    "defaults_when": [{"when": {"parameter": "b", "present": true}, "value": "1"}]
                }}),
            ),
            (
                "b",
                json!({"x-libredev": {
                    "defaults_when": [{"when": {"parameter": "a", "present": true}, "value": "1"}]
                }}),
            ),
        ];
        let output = evaluate_json(&entries, &[], &[]);
        assert!(error_codes(&output).contains(&("a", "dependency_cycle")));
        assert!(error_codes(&output).contains(&("b", "dependency_cycle")));

        let entries: Vec<(&str, Value)> = vec![(
            "self",
            json!({"x-libredev": {"visible_when": {"parameter": "self", "present": true}}}),
        )];
        let output = evaluate_json(&entries, &[], &[]);
        assert_eq!(error_codes(&output), vec![("self", "dependency_cycle")]);
    }

    #[test]
    fn unknown_request_parameter_is_refused() {
        let entries: Vec<(&str, Value)> = vec![("known", json!({"type": "string"}))];
        let output = evaluate_json(&entries, &[("ghost", "x")], &[]);
        assert_eq!(error_codes(&output), vec![("ghost", "unknown_parameter")]);
    }

    #[test]
    fn sensitive_parameters_never_echo_values_or_defaults() {
        let entries: Vec<(&str, Value)> = vec![(
            "token",
            json!({"type": "string", "default": "s3cret", "x-libredev": {"sensitive": true}}),
        )];
        let output = evaluate_json(&entries, &[("token", "typed")], &[]);
        let parameter = &output.parameters[0];
        assert_eq!(parameter.value, "");
        assert_eq!(parameter.schema.get("default"), None);
        // The server-side value map keeps the real value for validation.
        assert_eq!(
            output.values.get("token").map(String::as_str),
            Some("typed")
        );
    }

    #[test]
    fn rich_parameter_projection_maps_proto_fields() {
        let projected = rich_parameter_schema(&pb::RichParameter {
            name: "tier".to_owned(),
            description: "Compute tier".to_owned(),
            r#type: "string".to_owned(),
            default_value: "cpu".to_owned(),
            required: true,
            sensitive: false,
            ephemeral: false,
            validations: Some(pb::Validation {
                required: true,
                min: Some(1),
                max: Some(4),
                value_monotonic: "increasing".to_owned(),
                value_regex: "^[a-z]+$".to_owned(),
                error: "lowercase".to_owned(),
                r#type: "string".to_owned(),
            }),
            options: vec![pb::TemplateVariableOption {
                name: "GPU".to_owned(),
                description: "Graphics".to_owned(),
                icon: "/icon/gpu.svg".to_owned(),
                value: "gpu".to_owned(),
            }],
            form_type: "radio".to_owned(),
            icon: "/icon/tier.svg".to_owned(),
        });
        assert_eq!(projected["type"], json!("string"));
        assert_eq!(projected["default"], json!("cpu"));
        assert_eq!(projected["minimum"], json!(1));
        assert_eq!(projected["pattern"], json!("^[a-z]+$"));
        assert_eq!(projected["x-libredev"]["required"], json!(true));
        assert_eq!(projected["x-libredev"]["monotonic"], json!("increasing"));
        assert_eq!(projected["x-libredev"]["options"][0]["value"], json!("gpu"));
    }

    #[test]
    fn styling_deep_merges_into_extension() {
        let mut schemas = vec![(
            "tier".to_owned(),
            json!({"type": "string", "x-libredev": {"required": true, "icon": "/a.svg"}}),
        )];
        let styling = BTreeMap::from([(
            "tier".to_owned(),
            json!({
                "icon": "/b.svg",
                "visible_when": {"parameter": "other", "present": true},
                "x-libredev": {"defaults_when": [{"when": {"parameter": "other", "present": true}, "value": "gpu"}]}
            }),
        )]);
        apply_styling(&mut schemas, &styling);
        let extension = &schemas[0].1["x-libredev"];
        assert_eq!(extension["icon"], json!("/b.svg"));
        assert_eq!(extension["required"], json!(true));
        assert!(extension["visible_when"].is_object());
        assert!(extension["defaults_when"].is_array());
    }

    #[test]
    fn declaration_validation_accepts_valid_and_flags_broken_blocks() {
        let good = ArchiveFile {
            path: "main.tf".to_owned(),
            data: br#"
data "libredev_parameter" "tier" {
  name         = "tier"
  display_name = "Tier"
  type         = "string"
  default      = "cpu"
  styling      = jsonencode({ x-libredev = { defaults_when = [ { when = { parameter = "gpu_ok", equals = true }, value = "gpu" } ] } })
  option {
    name  = "CPU"
    value = "cpu"
  }
  option {
    name  = "GPU"
    value = "gpu"
  }
  validation {
    regex = "^(cpu|gpu)$"
    error = "cpu or gpu"
  }
}

data "libredev_parameter" "gpu_ok" {
  name    = "gpu_ok"
  type    = "bool"
  default = false
}
"#
            .to_vec(),
        };
        super::validate_declaration(std::slice::from_ref(&good)).expect("valid declaration passes");

        let broken = ArchiveFile {
            path: "main.tf".to_owned(),
            data: br#"
data "libredev_parameter" "size" {
  name     = "size"
  bogus    = true
  type     = "map(string)"
  validation {
    nope = 1
  }
}
"#
            .to_vec(),
        };
        let errors = super::validate_declaration(std::slice::from_ref(&broken))
            .expect_err("broken declaration fails");
        let fields: Vec<&str> = errors.iter().map(|(field, _)| field.as_str()).collect();
        assert!(fields.contains(&"parameters.size"), "{errors:?}");
        let messages = errors
            .iter()
            .map(|(_, message)| message.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(messages.contains("bogus"), "{messages}");
        assert!(messages.contains("map(string)"), "{messages}");
        assert!(messages.contains("nope"), "{messages}");
    }

    #[test]
    fn declaration_validation_refuses_conditional_references_to_unknown_parameters() {
        let file = ArchiveFile {
            path: "main.tf".to_owned(),
            data: br#"
data "libredev_parameter" "gpu_count" {
  name    = "gpu_count"
  type    = "number"
  default = 1
  styling = jsonencode({ x-libredev = { visible_when = { parameter = "ghost", equals = "gpu" } } })
}
"#
            .to_vec(),
        };
        let errors = super::validate_declaration(std::slice::from_ref(&file))
            .expect_err("unknown reference fails");
        assert!(
            errors.iter().any(
                |(field, message)| field == "parameters.gpu_count" && message.contains("ghost")
            ),
            "{errors:?}"
        );
    }

    #[test]
    fn duplicate_normalized_paths_validate_each_invalid_path_once() {
        // `main.tf` and `./main.tf` sanitize to the same normalized path and
        // the archive layer keeps both entries visible, so the same broken
        // file is scanned twice: the 400 contract still carries exactly one
        // `parameters.main.tf` validation, while a second broken path keeps
        // its own error.
        let broken = br#"data "libredev_parameter" "x" { "#.to_vec();
        let archive = crate::templates::archive::build_archive(&[
            ArchiveFile {
                path: "main.tf".to_owned(),
                data: broken.clone(),
            },
            ArchiveFile {
                path: "./main.tf".to_owned(),
                data: broken.clone(),
            },
            ArchiveFile {
                path: "sub/other.tf".to_owned(),
                data: broken,
            },
        ]);
        let validated = crate::templates::archive::validate_archive(&archive)
            .expect("duplicate regular entries remain visible to the editing layer");
        let errors = super::validate_declaration(&validated.files)
            .expect_err("unparseable declarations fail");
        let fields: Vec<&str> = errors.iter().map(|(field, _)| field.as_str()).collect();
        assert_eq!(
            fields,
            vec!["parameters.main.tf", "parameters.sub/other.tf"],
            "{errors:?}"
        );
    }

    #[test]
    fn styling_extensions_skips_dynamic_and_non_hcl() {
        let files = vec![
            ArchiveFile {
                path: "notes.md".to_owned(),
                data: b"# not hcl".to_vec(),
            },
            ArchiveFile {
                path: "main.tf".to_owned(),
                data: br#"
data "libredev_parameter" "a" {
  name    = "a"
  styling = jsonencode({ x-libredev = { visible_when = { parameter = "b", present": false } } })
}
"#
                .to_vec(),
            },
            ArchiveFile {
                path: "dyn.tf".to_owned(),
                data: br#"
data "libredev_parameter" "b" {
  name    = "b"
  styling = jsonencode(local.dynamic)
}
"#
                .to_vec(),
            },
        ];
        // `a` is syntactically invalid HCL (stray quote) — skipped silently
        // here; archive validation owns parse errors. `b`'s dynamic styling
        // contributes no static extension.
        assert!(styling_extensions(&files).is_empty());
    }
}
