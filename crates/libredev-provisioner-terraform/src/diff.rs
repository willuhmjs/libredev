//! Plan-diff rendering (spec 20 section 5.7): structured per-resource change
//! summaries plus a human-readable renderer used for logs.
//!
//! Rendering is sensitive-aware before any Debug or JSON encoding: provider
//! sensitivity trees (`before_sensitive`/`after_sensitive`) replace marked
//! subtrees with [`crate::runner::REDACTED`], and job secrets are replaced in
//! raw string content before re-encoding, so quote, backslash, and newline
//! escaping cannot split a secret around a substring redaction.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::runner::{REDACTED, redact};
use crate::tfjson::{Change, Plan};

/// Mapped change action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    /// New resource.
    Create,
    /// In-place update.
    Update,
    /// Resource removal.
    Delete,
    /// Delete and recreate.
    Replace,
    /// No change.
    NoOp,
    /// Data-source read.
    Read,
}

impl ChangeAction {
    /// Wire word.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeAction::Create => "create",
            ChangeAction::Update => "update",
            ChangeAction::Delete => "delete",
            ChangeAction::Replace => "replace",
            ChangeAction::NoOp => "no_op",
            ChangeAction::Read => "read",
        }
    }
}

/// One summarized resource change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDiff {
    /// Module-qualified resource address.
    pub address: String,
    /// Mapped action.
    pub action: ChangeAction,
    /// Rendered attribute paths that force replacement, if any.
    pub replace_paths: Vec<String>,
}

fn actions_to_action(actions: &[String]) -> ChangeAction {
    match actions {
        [a] if a == "create" => ChangeAction::Create,
        [a] if a == "delete" => ChangeAction::Delete,
        [a] if a == "update" => ChangeAction::Update,
        [a] if a == "replace" => ChangeAction::Replace,
        [a] if a == "no-op" => ChangeAction::NoOp,
        [a] if a == "read" => ChangeAction::Read,
        [first, second]
            if (first == "create" && second == "delete")
                || (first == "delete" && second == "create") =>
        {
            ChangeAction::Replace
        }
        _ => ChangeAction::Update,
    }
}

/// Summarize every `resource_changes` entry, sorted by address.
#[must_use]
pub fn summarize(plan: &Plan) -> Vec<ResourceDiff> {
    let mut diffs: Vec<ResourceDiff> = plan
        .resource_changes
        .iter()
        .filter(|rc| rc.mode == "managed")
        .map(|rc| {
            let action = actions_to_action(&rc.change.actions);
            ResourceDiff {
                address: rc.address.clone(),
                action,
                replace_paths: if action == ChangeAction::Replace {
                    replacement_paths(&rc.change)
                } else {
                    Vec::new()
                },
            }
        })
        .collect();
    diffs.sort_by(|a, b| a.address.cmp(&b.address));
    diffs
}

/// Addresses whose resource will be replaced (`logDrift`/prebuild-invalidation
/// signal).
#[must_use]
pub fn replacements(plan: &Plan) -> Vec<String> {
    summarize(plan)
        .into_iter()
        .filter(|d| d.action == ChangeAction::Replace)
        .map(|d| d.address)
        .collect()
}

/// Render the plan diff in human-readable form; no-op changes are omitted.
///
/// Provider sensitivity trees and `secrets` are honored while the value
/// leaves are still raw, so the returned string never contains a marked or
/// secret substring in escapable form.
#[must_use]
pub fn render(plan: &Plan, secrets: &[String]) -> String {
    let changes = &plan.resource_changes;
    let mut ordered: Vec<&crate::tfjson::ResourceChange> =
        changes.iter().filter(|rc| rc.mode == "managed").collect();
    ordered.sort_by(|a, b| a.address.cmp(&b.address));

    let mut lines: Vec<String> = Vec::new();
    for rc in ordered {
        let action = actions_to_action(&rc.change.actions);
        match action {
            ChangeAction::NoOp => {}
            ChangeAction::Create => lines.push(format!("+ {}", rc.address)),
            ChangeAction::Delete => lines.push(format!("- {}", rc.address)),
            ChangeAction::Read => lines.push(format!("? {}", rc.address)),
            ChangeAction::Replace => {
                lines.push(format!("+- {}", rc.address));
                for path in replacement_paths(&rc.change) {
                    lines.push(format!("  # {path} forces replacement"));
                }
            }
            ChangeAction::Update => {
                lines.push(format!("~ {}", rc.address));
                lines.extend(attribute_diff_lines(rc, secrets));
            }
        }
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn attribute_diff_lines(rc: &crate::tfjson::ResourceChange, secrets: &[String]) -> Vec<String> {
    let before = rc
        .change
        .before
        .as_ref()
        .and_then(serde_json::Value::as_object);
    let after = rc
        .change
        .after
        .as_ref()
        .and_then(serde_json::Value::as_object);
    let (Some(before), Some(after)) = (before, after) else {
        return Vec::new();
    };
    let before_sensitive = rc.change.before_sensitive.as_ref();
    let after_sensitive = rc.change.after_sensitive.as_ref();
    let mut lines = Vec::new();
    let mut keys: Vec<&String> = after.keys().collect();
    keys.sort();
    for key in keys {
        let a = &after[key];
        match before.get(key) {
            Some(b) if b == a => {}
            Some(b) => lines.push(format!(
                "  {key}: {} -> {}",
                compact(
                    b,
                    child_sensitive(before_sensitive, KeyOrIndex::Key(key)),
                    secrets
                ),
                compact(
                    a,
                    child_sensitive(after_sensitive, KeyOrIndex::Key(key)),
                    secrets
                ),
            )),
            None => {
                let unknown = rc
                    .change
                    .after_unknown
                    .as_ref()
                    .and_then(|u| u.get(key))
                    .is_some_and(|v| v.as_bool() == Some(true));
                let sensitive =
                    provider_marked(a, child_sensitive(after_sensitive, KeyOrIndex::Key(key)));
                if unknown && !sensitive {
                    lines.push(format!("  {key}: (known after apply)"));
                } else if unknown {
                    lines.push(format!("  {key}: (new) {REDACTED}"));
                } else {
                    lines.push(format!(
                        "  {key}: (new) {}",
                        compact(
                            a,
                            child_sensitive(after_sensitive, KeyOrIndex::Key(key)),
                            secrets
                        ),
                    ));
                }
            }
        }
    }
    lines
}

/// Whether the provider marked this value sensitive, failing closed on
/// unknown or malformed sensitivity metadata.
fn provider_marked(value: &Value, sensitive: Option<&Value>) -> bool {
    match sensitive {
        None | Some(Value::Null | Value::Bool(false)) => false,
        // A container marker whose value has a different shape contradicts
        // the value tree; the marking cannot be trusted, so redact.
        Some(Value::Object(_)) if value.is_object() => false,
        Some(Value::Array(_)) if value.is_array() => false,
        _ => true,
    }
}

enum KeyOrIndex<'a> {
    Key(&'a str),
    Index(usize),
}

/// Child node of a sensitivity tree; containers were validated by
/// [`provider_marked`] before recursing.
fn child_sensitive<'a>(node: Option<&'a Value>, child: KeyOrIndex<'_>) -> Option<&'a Value> {
    match (node?, child) {
        (Value::Object(map), KeyOrIndex::Key(key)) => map.get(key),
        (Value::Array(items), KeyOrIndex::Index(index)) => items.get(index),
        _ => None,
    }
}

/// Replace marked subtrees and secret substrings in raw leaves so the
/// encoded result cannot contain a secret, even one containing quotes,
/// backslashes, or newlines.
fn scrub(value: &Value, sensitive: Option<&Value>, secrets: &[String]) -> Value {
    if provider_marked(value, sensitive) {
        return Value::String(REDACTED.to_string());
    }
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, child)| {
                    (
                        redact(key, secrets),
                        scrub(
                            child,
                            child_sensitive(sensitive, KeyOrIndex::Key(key)),
                            secrets,
                        ),
                    )
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .enumerate()
                .map(|(index, child)| {
                    scrub(
                        child,
                        child_sensitive(sensitive, KeyOrIndex::Index(index)),
                        secrets,
                    )
                })
                .collect(),
        ),
        Value::String(text) => Value::String(redact(text, secrets)),
        other => {
            let text = other.to_string();
            let safe = redact(&text, secrets);
            if safe == text {
                other.clone()
            } else {
                Value::String(safe)
            }
        }
    }
}

/// Render one before/after value with sensitivity and secret awareness.
fn compact(value: &Value, sensitive: Option<&Value>, secrets: &[String]) -> String {
    if provider_marked(value, sensitive) {
        return REDACTED.to_string();
    }
    match value {
        Value::String(s) => format!("{:?}", redact(s, secrets)),
        other => scrub(other, sensitive, secrets).to_string(),
    }
}

fn replacement_paths(change: &Change) -> Vec<String> {
    let explicit: Vec<String> = change
        .replace_paths
        .iter()
        .map(render_replace_path)
        .filter(|path| !path.is_empty())
        .collect();
    if !explicit.is_empty() {
        return explicit;
    }
    let mut paths = Vec::new();
    diff_paths(
        change.before.as_ref(),
        change.after.as_ref(),
        String::new(),
        &mut paths,
    );
    paths.sort();
    paths.dedup();
    paths
}

fn diff_paths(
    before: Option<&serde_json::Value>,
    after: Option<&serde_json::Value>,
    path: String,
    out: &mut Vec<String>,
) {
    match (before, after) {
        (Some(Value::Object(before)), Some(Value::Object(after))) => {
            let keys: std::collections::BTreeSet<&String> =
                before.keys().chain(after.keys()).collect();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                diff_paths(before.get(key), after.get(key), child_path, out);
            }
        }
        (Some(Value::Array(before)), Some(Value::Array(after))) => {
            for index in 0..before.len().max(after.len()) {
                diff_paths(
                    before.get(index),
                    after.get(index),
                    format!("{path}[{index}]"),
                    out,
                );
            }
        }
        (Some(before), Some(after)) if before == after => {}
        _ => {
            if !path.is_empty() {
                out.push(path);
            }
        }
    }
}

/// Render one `replace_paths` entry: a JSON array of path steps, or a bare
/// dotted string.
fn render_replace_path(path: &serde_json::Value) -> String {
    match path {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(steps) => {
            let mut out = String::new();
            for step in steps {
                match step {
                    serde_json::Value::String(s) => {
                        if !out.is_empty() {
                            out.push('.');
                        }
                        out.push_str(s);
                    }
                    serde_json::Value::Object(map) => {
                        if let Some(name) = map.get("name").and_then(serde_json::Value::as_str) {
                            if !out.is_empty() {
                                out.push('.');
                            }
                            out.push_str(name);
                        } else if let Some(index) =
                            map.get("index").and_then(serde_json::Value::as_u64)
                        {
                            write!(out, "[{index}]").expect("write to string");
                        }
                    }
                    _ => {}
                }
            }
            out
        }
        _ => String::new(),
    }
}
