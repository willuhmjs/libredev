//! Configuration-gated template builder (the Coder `templatebuilder` lane,
//! implemented independently against the delivered file/validate/import
//! surfaces).
//!
//! The builder assembles a template archive from an embedded *base* (a
//! builder variant of a shipped starter, carrying extension points) and a
//! catalog of *modules* that contribute Terraform fragments. Everything
//! composes into the same import path as an upload: the composed bytes are
//! tarred with [`build_archive`], pushed through [`validate_archive`], and
//! the wizard publishes the result through the existing `POST /files` +
//! `POST /templates/{id}/versions` endpoints. Nothing here bypasses the
//! archive policy.
//!
//! Surfaces (all relative to `/api/v1`, all answering the existence-hiding
//! 404 while `template_builder_enabled` is off — the posture Coder takes
//! with `--disable-template-builder`):
//!
//! - `GET /templates/builder/bases`: base catalog with OS, agents,
//!   prerequisites, included modules, and the variables parsed from the
//!   base's Terraform.
//! - `GET /templates/builder/modules[?base=<id>]`: module catalog. With
//!   `base`, entries are filtered by the compatibility metadata (OS and
//!   supported bases) and base-included modules drop out; unknown bases are
//!   a 400 so the wizard can surface its own message.
//! - `POST /templates/builder/compose`: validate the selection and every
//!   variable value, render the archive, and return the file preview plus
//!   the base64 tar and its sha256. Requires the `template:manage` scope;
//!   organization membership is enforced where the archive is published.
//!
//! Module contributions are plain Terraform: each snippet defines uniquely
//! named `locals` (`module_<id>_mounts|env|setup`) and compose merges them
//! into the `builder_*` extension points the base references. Every
//! composed archive is valid HCL and imports through the ordinary path
//! with no builder-specific provisioner support.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use hcl::Expression;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::authn::middleware::AuthContext;
use crate::{ApiError, ApiResult, AppState};

use super::archive::{ArchiveFile, build_archive, validate_archive};
use super::examples;
use super::handlers::{SCOPE_TEMPLATE_MANAGE, parse_json, validation_field};

/// The three extension-point locals every generated `modules.tf` defines;
/// the builder base templates reference exactly these plus their joins.
const BUILDER_LOCALS: &[(&str, &str)] = &[
    ("builder_mounts", "mounts"),
    ("builder_env", "env"),
    ("builder_setup_commands", "setup"),
];

static EMPTY_VARIABLES: BTreeMap<String, serde_json::Value> = BTreeMap::new();

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// One `option` choice declared by a parameter block.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CatalogVariableOption {
    pub name: String,
    pub value: serde_json::Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// One user-settable variable parsed from a base or module snippet. This is
/// the wizard-facing projection of a `data "libredev_parameter"` block.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CatalogVariable {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub description: String,
    /// `string`, `number`, or `bool` (the spec-04 parameter types).
    #[serde(rename = "type")]
    pub variable_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    /// True when the parameter declares no default: compose refuses an
    /// archive with the value missing so the result is always publishable.
    pub required: bool,
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<CatalogVariableOption>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub regex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Catalog entry (base id or module id) that declares this variable.
    pub source: String,
}

/// One prerequisite a base expects on the provisioner host.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogPrerequisite {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

/// One workspace agent a base declares; agent-attaching modules reference
/// these by name.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogBaseAgent {
    pub name: &'static str,
    pub os: &'static str,
    pub description: &'static str,
}

/// One builder base (id, name, description, icon, os, variables,
/// prerequisites, agents, included modules — Coder parity).
#[derive(Debug, Clone, Serialize)]
pub struct CatalogBase {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub icon: &'static str,
    pub os: &'static str,
    pub provisioner: &'static str,
    /// Starter template id (`/templates/examples/{id}`) this base is the
    /// builder variant of, so the wizard can cross-link the starter flow.
    pub starter_id: &'static str,
    pub prerequisites: Vec<CatalogPrerequisite>,
    pub agents: Vec<CatalogBaseAgent>,
    /// Module ids the base already ships; the catalog hides them and
    /// compose refuses to add them a second time.
    pub included_modules: Vec<&'static str>,
    pub variables: Vec<CatalogVariable>,
}

/// One builder module with its compatibility metadata. `compatible_os` and
/// `compatible_bases` gate the `?base=` filter; `requires`/`conflicts`
/// constrain the selection inside compose; `included_by` hides the module
/// for bases that already ship it.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogModule {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub icon: &'static str,
    pub category: &'static str,
    pub version: &'static str,
    /// OS names the snippet can render on (matched against the base's os).
    pub compatible_os: Vec<&'static str>,
    /// Base ids this snippet was written against; empty means any base.
    pub compatible_bases: Vec<&'static str>,
    /// Modules that must be selected alongside this one.
    pub requires: Vec<&'static str>,
    /// Modules that cannot be selected alongside this one.
    pub conflicts: Vec<&'static str>,
    /// Bases that already ship this module.
    pub included_by: Vec<&'static str>,
    /// Whether the snippet references a base agent resource; the wizard may
    /// pin it with `agent_name`.
    pub attaches_to_agent: bool,
    pub variables: Vec<CatalogVariable>,
}

const DOCKER_LOCAL_MAIN_TF: &str = include_str!("builder/assets/bases/docker-local/main.tf");
const MODULE_PERSISTENT_HOME_VOLUME: &str =
    include_str!("builder/assets/modules/persistent-home-volume.tf");
const MODULE_GIT_CONFIG: &str = include_str!("builder/assets/modules/git-config.tf");
const MODULE_WORKSPACE_TAG: &str = include_str!("builder/assets/modules/workspace-tag.tf");
const MODULE_DOTFILES: &str = include_str!("builder/assets/modules/dotfiles.tf");
const MODULE_CODE_SERVER: &str = include_str!("builder/assets/modules/code-server.tf");

struct BaseDefinition {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    icon: &'static str,
    os: &'static str,
    provisioner: &'static str,
    starter_id: &'static str,
    prerequisites: &'static [CatalogPrerequisite],
    agents: &'static [CatalogBaseAgent],
    /// Module ids the base template already ships.
    included_modules: &'static [&'static str],
    source: &'static str,
}

const DOCKER_LOCAL_PREREQUISITES: &[CatalogPrerequisite] = &[CatalogPrerequisite {
    id: "docker",
    name: "Docker daemon",
    description: "A Docker daemon reachable from a provisioner on this host.",
}];

const DOCKER_LOCAL_AGENTS: &[CatalogBaseAgent] = &[CatalogBaseAgent {
    name: "main",
    os: "linux",
    description: "The workspace container's agent; code-server runs inside it.",
}];

const BASES: &[BaseDefinition] = &[BaseDefinition {
    id: "docker-local",
    name: "Docker (local)",
    description: "A local Docker container workspace with one agent and code-server.",
    icon: "/icon/docker.svg",
    os: "linux",
    provisioner: "terraform",
    starter_id: examples::DOCKER_LOCAL_ID,
    prerequisites: DOCKER_LOCAL_PREREQUISITES,
    agents: DOCKER_LOCAL_AGENTS,
    // The docker-local base template ships code-server itself.
    included_modules: &["code-server"],
    source: DOCKER_LOCAL_MAIN_TF,
}];

struct ModuleDefinition {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    icon: &'static str,
    category: &'static str,
    version: &'static str,
    compatible_os: &'static [&'static str],
    compatible_bases: &'static [&'static str],
    requires: &'static [&'static str],
    conflicts: &'static [&'static str],
    attaches_to_agent: bool,
    source: &'static str,
}

const MODULES: &[ModuleDefinition] = &[
    ModuleDefinition {
        id: "persistent-home-volume",
        name: "Persistent home volume",
        description: "Mounts a durable Docker volume over the workspace home so files survive container replacement.",
        icon: "/icon/database.svg",
        category: "storage",
        version: "1.0.0",
        compatible_os: &["linux"],
        compatible_bases: &["docker-local"],
        requires: &[],
        conflicts: &[],
        attaches_to_agent: false,
        source: MODULE_PERSISTENT_HOME_VOLUME,
    },
    ModuleDefinition {
        id: "git-config",
        name: "Git identity",
        description: "Seeds Git author and committer identity into the workspace environment.",
        icon: "/icon/git.svg",
        category: "git",
        version: "1.0.0",
        compatible_os: &["linux"],
        compatible_bases: &[],
        requires: &[],
        conflicts: &[],
        attaches_to_agent: false,
        source: MODULE_GIT_CONFIG,
    },
    ModuleDefinition {
        id: "workspace-tag",
        name: "Environment tag",
        description: "Tags workspaces with an `environment` label for cost and fleet filtering.",
        icon: "/icon/tag.svg",
        category: "governance",
        version: "1.0.0",
        compatible_os: &["linux"],
        compatible_bases: &[],
        requires: &[],
        conflicts: &[],
        attaches_to_agent: false,
        source: MODULE_WORKSPACE_TAG,
    },
    ModuleDefinition {
        id: "dotfiles",
        name: "Dotfiles",
        description: "Clones or fast-forwards dotfiles on every start, preserves URL-change and symlink .bak backups, and supports explicitly confirmed install scripts.",
        icon: "/icon/dotfiles.svg",
        category: "git",
        version: "1.0.0",
        compatible_os: &["linux"],
        compatible_bases: &["docker-local"],
        requires: &["persistent-home-volume"],
        conflicts: &[],
        attaches_to_agent: false,
        source: MODULE_DOTFILES,
    },
    ModuleDefinition {
        id: "code-server",
        name: "code-server",
        description: "Adds the code-server browser IDE for bases that do not ship it.",
        icon: "/icon/code.svg",
        category: "ide",
        version: "1.0.0",
        compatible_os: &["linux"],
        compatible_bases: &["docker-local"],
        requires: &[],
        conflicts: &[],
        attaches_to_agent: true,
        source: MODULE_CODE_SERVER,
    },
];

/// Builder base ids, in catalog order.
pub fn base_ids() -> impl Iterator<Item = &'static str> {
    BASES.iter().map(|definition| definition.id)
}

fn base_definition(id: &str) -> Option<&'static BaseDefinition> {
    BASES.iter().find(|definition| definition.id == id)
}

fn module_definition(id: &str) -> Option<&'static ModuleDefinition> {
    MODULES.iter().find(|module| module.id == id)
}

fn module_included_by(id: &str) -> Vec<&'static str> {
    BASES
        .iter()
        .filter(|definition| definition.included_modules.contains(&id))
        .map(|definition| definition.id)
        .collect()
}

/// The full base catalog, variables parsed from the embedded sources.
///
/// # Errors
///
/// Returns the parse message if an embedded asset stops matching the
/// expected shape (a build-time regression, not user input).
pub fn bases() -> Result<Vec<CatalogBase>, String> {
    BASES.iter().map(base_entry).collect()
}

fn base_entry(definition: &'static BaseDefinition) -> Result<CatalogBase, String> {
    Ok(CatalogBase {
        id: definition.id,
        name: definition.name,
        description: definition.description,
        icon: definition.icon,
        os: definition.os,
        provisioner: definition.provisioner,
        starter_id: definition.starter_id,
        prerequisites: definition.prerequisites.to_vec(),
        agents: definition.agents.to_vec(),
        included_modules: definition.included_modules.to_vec(),
        variables: extract_variables(definition.source, definition.id)?,
    })
}

/// One base by id; `None` when unknown.
///
/// # Errors
///
/// Returns the parse message if the embedded asset is malformed.
pub fn base(id: &str) -> Option<Result<CatalogBase, String>> {
    base_definition(id).map(base_entry)
}

/// One module entry by id; `None` when unknown.
///
/// # Errors
///
/// Returns the parse message if the embedded snippet is malformed.
pub fn module(id: &str) -> Option<Result<CatalogModule, String>> {
    module_definition(id).map(module_entry)
}

fn module_entry(definition: &'static ModuleDefinition) -> Result<CatalogModule, String> {
    Ok(CatalogModule {
        id: definition.id,
        name: definition.name,
        description: definition.description,
        icon: definition.icon,
        category: definition.category,
        version: definition.version,
        compatible_os: definition.compatible_os.to_vec(),
        compatible_bases: definition.compatible_bases.to_vec(),
        requires: definition.requires.to_vec(),
        conflicts: definition.conflicts.to_vec(),
        included_by: module_included_by(definition.id),
        attaches_to_agent: definition.attaches_to_agent,
        variables: extract_variables(definition.source, definition.id)?,
    })
}

/// The module catalog in stable order. With `Some(base_id)` entries are
/// filtered by the compatibility metadata and the base's included modules
/// drop out.
///
/// # Errors
///
/// Returns `Err("unknown base …")` for an unrecognized `base_id`, or the
/// parse message if an embedded snippet is malformed.
pub fn modules(base_id: Option<&str>) -> Result<Vec<CatalogModule>, String> {
    let selected_base = match base_id {
        Some(id) => Some(base_definition(id).ok_or_else(|| {
            format!("unknown base `{id}`; choose one from /templates/builder/bases")
        })?),
        None => None,
    };
    MODULES
        .iter()
        .filter(|definition| match selected_base {
            None => true,
            Some(base) => {
                definition.compatible_os.contains(&base.os)
                    && (definition.compatible_bases.is_empty()
                        || definition.compatible_bases.contains(&base.id))
                    && !base.included_modules.contains(&definition.id)
            }
        })
        .map(module_entry)
        .collect()
}

// ---------------------------------------------------------------------------
// HCL parameter extraction and rewriting
// ---------------------------------------------------------------------------

fn string_attribute(body: &hcl::Body, key: &str) -> String {
    body.attributes()
        .find(|attribute| attribute.key.as_str() == key)
        .map(hcl::Attribute::expr)
        .and_then(unwrap_parenthesis)
        .map_or(String::new(), |expression| match expression {
            Expression::String(value) => value.clone(),
            _ => String::new(),
        })
}

fn literal_attribute(body: &hcl::Body, key: &str) -> Option<serde_json::Value> {
    body.attributes()
        .find(|attribute| attribute.key.as_str() == key)
        .and_then(|attribute| literal_json(attribute.expr()))
}

fn unwrap_parenthesis(expression: &Expression) -> Option<&Expression> {
    match expression {
        Expression::Parenthesis(inner) => unwrap_parenthesis(inner),
        other => Some(other),
    }
}

/// Parse the `data "libredev_parameter"` blocks of one HCL source into
/// wizard-facing variable metadata. Blocks are keyed by their traversal
/// label — that is the name the composed archive references.
pub fn extract_variables(source: &str, source_id: &str) -> Result<Vec<CatalogVariable>, String> {
    let body: hcl::Body = source
        .parse()
        .map_err(|error| format!("`{source_id}` is not valid HCL: {error}"))?;
    let mut out = Vec::new();
    for block in body.blocks().filter(|block| {
        block.identifier.as_str() == "data"
            && block.labels.first().map(hcl::BlockLabel::as_str) == Some("libredev_parameter")
    }) {
        let Some(label) = block.labels.get(1).map(hcl::BlockLabel::as_str) else {
            return Err(format!(
                "`{source_id}` has a `data \"libredev_parameter\"` block without a name"
            ));
        };
        let inner = &block.body;
        let type_text = string_attribute(inner, "type");
        let variable_type = match type_text.as_str() {
            "" => "string",
            "bool" | "boolean" => "bool",
            "string" | "number" => type_text.as_str(),
            other => {
                return Err(format!(
                    "parameter `{label}` in `{source_id}` has unsupported type `{other}`"
                ));
            }
        }
        .to_owned();
        let default = literal_attribute(inner, "default");
        let sensitive = inner
            .attributes()
            .find(|attribute| attribute.key.as_str() == "sensitive")
            .map(hcl::Attribute::expr)
            .and_then(unwrap_parenthesis)
            .is_some_and(|expression| matches!(expression, Expression::Bool(true)));
        let options = inner
            .blocks()
            .filter(|nested| nested.identifier.as_str() == "option")
            .map(|nested| {
                let value =
                    literal_attribute(&nested.body, "value").unwrap_or(serde_json::Value::Null);
                let name = {
                    let name = string_attribute(&nested.body, "name");
                    if name.is_empty() {
                        value.to_string()
                    } else {
                        name
                    }
                };
                CatalogVariableOption {
                    name,
                    value,
                    description: string_attribute(&nested.body, "description"),
                }
            })
            .collect();
        let validation = inner
            .blocks()
            .find(|nested| nested.identifier.as_str() == "validation")
            .map(|nested| &nested.body);
        let number_attribute = |key: &str| {
            validation
                .and_then(|body| literal_attribute(body, key))
                .and_then(|value| value.as_f64())
        };
        out.push(CatalogVariable {
            name: label.to_owned(),
            display_name: string_attribute(inner, "display_name"),
            description: string_attribute(inner, "description"),
            variable_type,
            required: default.is_none(),
            sensitive,
            options,
            minimum: number_attribute("min"),
            maximum: number_attribute("max"),
            regex: validation.map_or(String::new(), |body| string_attribute(body, "regex")),
            error: validation.map_or(String::new(), |body| string_attribute(body, "error")),
            default,
            source: source_id.to_owned(),
        });
    }
    Ok(out)
}

/// Convert a literal expression (no references, interpolations, or ops) to
/// JSON; anything dynamic yields `None`.
fn literal_json(expression: &Expression) -> Option<serde_json::Value> {
    let value = match unwrap_parenthesis(expression)? {
        Expression::Null
        | Expression::Bool(_)
        | Expression::Number(_)
        | Expression::String(_)
        | Expression::Array(_)
        | Expression::Object(_) => hcl::Value::from(expression.clone()),
        _ => return None,
    };
    serde_json::to_value(value).ok()
}

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Render one JSON scalar as the HCL literal text of a `default` value.
/// Interpolation sequences in strings are escaped (`$${`), so a value can
/// never inject HCL expressions into the archive.
fn hcl_default_literal(value: &serde_json::Value) -> Result<String, String> {
    Ok(match value {
        serde_json::Value::String(text) => format!(
            "\"{}\"",
            text.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace("${", "$${")
        ),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        other => {
            return Err(format!(
                "expected a string, number, or bool value, found {}",
                json_kind(other)
            ));
        }
    })
}

/// Replace (or insert) the single-line `default` literal of the named
/// `libredev_parameter` block. The rewritten source is re-parsed to
/// guarantee the edit kept the file valid HCL. Multi-line defaults are
/// refused — the shipped catalog keeps defaults on one line.
///
/// # Errors
///
/// Returns a message naming the parameter when the block is missing,
/// unbalanced, multi-line, or when the value is not a scalar literal.
pub fn set_parameter_default(
    source: &str,
    name: &str,
    value: &serde_json::Value,
) -> Result<String, String> {
    let literal = hcl_default_literal(value)?;
    let header = format!("data \"libredev_parameter\" \"{name}\" {{");
    let lines: Vec<&str> = source.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.trim_start().starts_with(&header))
        .ok_or_else(|| format!("parameter block `{name}` was not found"))?;
    // Find the block end by brace depth so nested blocks are skipped.
    let mut depth = 0i32;
    let mut end = None;
    for (index, line) in lines.iter().enumerate().skip(start) {
        for character in line.chars() {
            match character {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
        }
        if depth == 0 {
            end = Some(index);
            break;
        }
    }
    let end = end.ok_or_else(|| format!("parameter block `{name}` is not balanced"))?;
    let mut target: Option<usize> = None;
    for (index, line) in lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .take(end.saturating_sub(start + 1))
    {
        let trimmed = line.trim_start();
        let Some(rest) = trimmed
            .strip_prefix("default")
            .and_then(|rest| rest.trim_start().strip_prefix('='))
        else {
            continue;
        };
        if trimmed.starts_with("default ") || trimmed.starts_with("default=") {
            let value_text = rest.trim();
            if value_text.is_empty()
                || value_text.ends_with('{')
                || value_text.ends_with('[')
                || !count_unescaped(value_text, '"').is_multiple_of(2)
            {
                return Err(format!(
                    "parameter `{name}` has a multi-line default; the builder cannot rewrite it"
                ));
            }
            target = Some(index);
            break;
        }
    }
    let indent = |index: usize| {
        lines[index]
            .find(|character: char| !character.is_whitespace())
            .unwrap_or(2)
    };
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);
    out.extend(lines[..=start].iter().map(|line| (*line).to_owned()));
    if let Some(index) = target {
        out.extend(
            lines[start + 1..index]
                .iter()
                .map(|line| (*line).to_owned()),
        );
        out.push(format!("{}default = {literal}", " ".repeat(indent(index))));
        out.extend(lines[index + 1..].iter().map(|line| (*line).to_owned()));
    } else {
        // Required parameter without a default: insert one directly
        // after the block header, matching the block's indentation.
        out.push(format!(
            "{}default = {literal}",
            " ".repeat(indent(start + 1))
        ));
        out.extend(lines[start + 1..].iter().map(|line| (*line).to_owned()));
    }
    let rewritten = format!("{}\n", out.join("\n"));
    rewritten
        .parse::<hcl::Body>()
        .map_err(|error| format!("rewriting parameter `{name}` produced invalid HCL: {error}"))?;
    Ok(rewritten)
}

fn count_unescaped(text: &str, needle: char) -> usize {
    let mut count = 0;
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == needle {
            count += 1;
        }
    }
    count
}

// ---------------------------------------------------------------------------
// Compose
// ---------------------------------------------------------------------------

/// One selected module and its variable values.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeModuleRequest {
    pub id: String,
    /// Base agent the module attaches to. Must name one of the base's
    /// agents when present; single-agent bases may omit it.
    #[serde(default)]
    pub agent_name: Option<String>,
    #[serde(default)]
    pub variables: BTreeMap<String, serde_json::Value>,
}

/// `POST /templates/builder/compose` request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRequest {
    pub base_id: String,
    #[serde(default)]
    pub base_variables: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub modules: Vec<ComposeModuleRequest>,
}

/// One rendered archive file in the compose preview.
#[derive(Debug, Serialize)]
pub struct ComposeFile {
    pub path: String,
    pub content: String,
}

/// `POST /templates/builder/compose` reply: the preview plus the exact
/// archive bytes the existing import path will store.
#[derive(Debug, Serialize)]
pub struct ComposeResponse {
    pub base_id: String,
    /// Selected module ids in render (catalog) order.
    pub module_ids: Vec<String>,
    pub files: Vec<ComposeFile>,
    pub readme: String,
    /// sha256 hex of `archive`; the wizard can pin it when publishing.
    pub hash: String,
    /// base64 standard encoding of the validated tar archive.
    pub archive: String,
    /// Non-fatal advisories (e.g. sensitive values embedded in the archive).
    pub warnings: Vec<String>,
}

/// Field-scoped validation failure for compose inputs.
#[derive(Debug)]
pub struct ComposeError {
    /// Envelope validation field, e.g. `modules`, `variables.image`.
    pub field: String,
    pub detail: String,
}

impl ComposeError {
    #[must_use]
    pub fn new(field: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            detail: detail.into(),
        }
    }
}

/// Render the composed template: validate the selection and every variable
/// value, rewrite the declared defaults, and tar the result through
/// [`validate_archive`] so a successful compose is by construction an
/// importable archive.
///
/// # Errors
///
/// Every refusal names the offending request field so the wizard can pin
/// the error to its form control.
pub fn compose(request: &ComposeRequest) -> Result<ComposeResponse, ComposeError> {
    let base = base_definition(&request.base_id)
        .ok_or_else(|| ComposeError::new("base_id", "unknown base template"))?;

    // Resolve the selection, then enforce the compatibility rules.
    let mut selected: Vec<&'static ModuleDefinition> = Vec::with_capacity(request.modules.len());
    let mut selected_ids: BTreeSet<&str> = BTreeSet::new();
    for module in &request.modules {
        let definition = module_definition(&module.id).ok_or_else(|| {
            ComposeError::new("modules", format!("unknown module `{}`", module.id))
        })?;
        if !selected_ids.insert(definition.id) {
            return Err(ComposeError::new(
                "modules",
                format!("module `{}` is selected more than once", definition.id),
            ));
        }
        if base.included_modules.contains(&definition.id) {
            return Err(ComposeError::new(
                "modules",
                format!("base `{}` already includes `{}`", base.id, definition.id),
            ));
        }
        if !definition.compatible_os.contains(&base.os) {
            return Err(ComposeError::new(
                "modules",
                format!(
                    "module `{}` does not support base OS `{}`",
                    definition.id, base.os
                ),
            ));
        }
        if !definition.compatible_bases.is_empty()
            && !definition.compatible_bases.contains(&base.id)
        {
            return Err(ComposeError::new(
                "modules",
                format!(
                    "module `{}` does not support base `{}`",
                    definition.id, base.id
                ),
            ));
        }
        if let Some(agent_name) = &module.agent_name
            && !base.agents.iter().any(|agent| agent.name == *agent_name)
        {
            let known: Vec<&str> = base.agents.iter().map(|agent| agent.name).collect();
            return Err(ComposeError::new(
                format!("modules.{}.agent_name", definition.id),
                format!(
                    "unknown base agent `{agent_name}`; choose one of {}",
                    known.join(", ")
                ),
            ));
        }
        selected.push(definition);
    }
    for definition in &selected {
        for required in definition.requires {
            if !selected_ids.contains(required) {
                return Err(ComposeError::new(
                    "modules",
                    format!(
                        "module `{}` requires `{}`; add it to the selection",
                        definition.id, required
                    ),
                ));
            }
        }
        for conflict in definition.conflicts {
            if selected_ids.contains(conflict) {
                return Err(ComposeError::new(
                    "modules",
                    format!(
                        "module `{}` conflicts with `{}`; select one of them",
                        definition.id, conflict
                    ),
                ));
            }
        }
    }
    // Deterministic render order regardless of the client's selection order.
    selected.sort_by_key(|definition| {
        MODULES
            .iter()
            .position(|entry| entry.id == definition.id)
            .unwrap_or(usize::MAX)
    });

    // Variables: collect every declaration (base first, then catalog
    // order), reject duplicates, then validate each provided value.
    let mut variables: Vec<CatalogVariable> = extract_variables(base.source, base.id)
        .map_err(|error| ComposeError::new("base_id", error))?;
    for definition in &selected {
        for variable in extract_variables(definition.source, definition.id)
            .map_err(|error| ComposeError::new("modules", error))?
        {
            if variables
                .iter()
                .any(|existing| existing.name == variable.name)
            {
                return Err(ComposeError::new(
                    format!("variables.{}", variable.name),
                    format!(
                        "variable `{}` is declared by more than one selection",
                        variable.name
                    ),
                ));
            }
            variables.push(variable);
        }
    }
    let values_for = |source: &str| -> &BTreeMap<String, serde_json::Value> {
        if source == base.id {
            &request.base_variables
        } else {
            request
                .modules
                .iter()
                .find(|module| module.id == source)
                .map_or(&EMPTY_VARIABLES, |module| &module.variables)
        }
    };
    for module in &request.modules {
        reject_unknown_values(&module.variables, &variables, &module.id)?;
    }
    reject_unknown_values(&request.base_variables, &variables, base.id)?;

    let mut warnings = Vec::new();
    let mut main_text = base.source.to_owned();
    let mut module_texts: BTreeMap<&str, String> = BTreeMap::new();
    for variable in &variables {
        let provided = values_for(&variable.source).get(&variable.name);
        let Some(value) = provided else {
            if variable.required {
                return Err(ComposeError::new(
                    format!("variables.{}", variable.name),
                    format!(
                        "`{}` is required: `{}` declares no default",
                        variable.name, variable.source
                    ),
                ));
            }
            continue;
        };
        validate_value(variable, value)
            .map_err(|detail| ComposeError::new(format!("variables.{}", variable.name), detail))?;
        if variable.sensitive {
            warnings.push(format!(
                "`{}` is sensitive and its value is embedded in the composed archive",
                variable.name
            ));
        }
        if variable.source == base.id {
            main_text =
                set_parameter_default(&main_text, &variable.name, value).map_err(|error| {
                    ComposeError::new(format!("variables.{}", variable.name), error)
                })?;
        } else {
            let entry = module_texts
                .entry(variable.source.as_str())
                .or_insert_with(|| {
                    module_definition(&variable.source)
                        .map_or(String::new(), |definition| definition.source.to_owned())
                });
            *entry = set_parameter_default(entry, &variable.name, value).map_err(|error| {
                ComposeError::new(format!("variables.{}", variable.name), error)
            })?;
        }
    }

    // Render modules.tf: per-module sources plus the merged extension
    // points. The file is always emitted so the base's references resolve
    // whether or not modules were selected.
    let mut modules_tf = String::from("// Composed by the template builder.\n");
    for definition in &selected {
        let _ = write!(modules_tf, "\n// ---- module {} ----\n", definition.id);
        let text = module_texts
            .get(definition.id)
            .cloned()
            .unwrap_or_else(|| definition.source.to_owned());
        modules_tf.push_str(&text);
    }
    modules_tf.push_str(&merge_locals(&selected));

    let readme = compose_readme(base, &selected);
    let manifest = examples::manifest(base.starter_id).ok_or_else(|| {
        ComposeError::new(
            "base_id",
            format!("base `{}` has no shipped starter manifest", base.id),
        )
    })?;
    let files = vec![
        ArchiveFile {
            path: "libredev.yaml".to_owned(),
            data: manifest.as_bytes().to_vec(),
        },
        ArchiveFile {
            path: "main.tf".to_owned(),
            data: main_text.into_bytes(),
        },
        ArchiveFile {
            path: "modules.tf".to_owned(),
            data: modules_tf.into_bytes(),
        },
        ArchiveFile {
            path: "README.md".to_owned(),
            data: readme.clone().into_bytes(),
        },
    ];
    let archive = build_archive(&files);
    // Import-path parity: the bytes a client publishes must survive the
    // very validator `POST /templates/{id}/versions` applies to uploads.
    validate_archive(&archive).map_err(|error| {
        ComposeError::new("archive", format!("composed archive is invalid: {error}"))
    })?;
    Ok(ComposeResponse {
        base_id: base.id.to_owned(),
        module_ids: selected
            .iter()
            .map(|definition| definition.id.to_owned())
            .collect(),
        files: files
            .iter()
            .map(|file| ComposeFile {
                path: file.path.clone(),
                content: String::from_utf8_lossy(&file.data).into_owned(),
            })
            .collect(),
        readme,
        hash: hex::encode(Sha256::digest(&archive)),
        archive: base64::engine::general_purpose::STANDARD.encode(&archive),
        warnings,
    })
}

fn reject_unknown_values(
    values: &BTreeMap<String, serde_json::Value>,
    variables: &[CatalogVariable],
    source: &str,
) -> Result<(), ComposeError> {
    for name in values.keys() {
        if !variables
            .iter()
            .any(|variable| variable.name == *name && variable.source == source)
        {
            return Err(ComposeError::new(
                format!("variables.{name}"),
                format!("`{source}` does not declare a variable named `{name}`"),
            ));
        }
    }
    Ok(())
}

/// Validate one provided value against its declared parameter metadata.
fn validate_value(variable: &CatalogVariable, value: &serde_json::Value) -> Result<(), String> {
    match variable.variable_type.as_str() {
        "string" if !value.is_string() => {
            return Err(format!(
                "`{}` expects a string, found {}",
                variable.name,
                json_kind(value)
            ));
        }
        "number" if !value.is_number() => {
            return Err(format!(
                "`{}` expects a number, found {}",
                variable.name,
                json_kind(value)
            ));
        }
        "bool" if !value.is_boolean() => {
            return Err(format!(
                "`{}` expects a bool, found {}",
                variable.name,
                json_kind(value)
            ));
        }
        _ => {}
    }
    if !variable.options.is_empty() && !variable.options.iter().any(|option| option.value == *value)
    {
        let known: Vec<String> = variable
            .options
            .iter()
            .map(|option| option.value.to_string())
            .collect();
        return Err(format!(
            "`{}` must be one of {}",
            variable.name,
            known.join(", ")
        ));
    }
    if let Some(number) = value.as_f64() {
        if let Some(minimum) = variable.minimum
            && number < minimum
        {
            return Err(format!("`{}` must be at least {}", variable.name, minimum));
        }
        if let Some(maximum) = variable.maximum
            && number > maximum
        {
            return Err(format!("`{}` must be at most {}", variable.name, maximum));
        }
    }
    if !variable.regex.is_empty()
        && let Some(text) = value.as_str()
    {
        let pattern = regex::Regex::new(&variable.regex).map_err(|error| {
            format!(
                "`{}` declares an invalid catalog regex: {error}",
                variable.name
            )
        })?;
        if !pattern.is_match(text) {
            let message = if variable.error.is_empty() {
                format!("`{}` does not match the required pattern", variable.name)
            } else {
                format!("`{}`: {}", variable.name, variable.error)
            };
            return Err(message);
        }
    }
    Ok(())
}

/// The merged `builder_*` locals the base references. Each contribution
/// kind concatenates the selected modules' uniquely named locals in render
/// (catalog) order, or collapses to an empty list.
fn merge_locals(selected: &[&'static ModuleDefinition]) -> String {
    let mut out = String::from("\n\nlocals {\n");
    for (name, suffix) in BUILDER_LOCALS {
        let value = if selected.is_empty() {
            "[]".to_owned()
        } else {
            let parts: Vec<String> = selected
                .iter()
                .map(|definition| format!("local.{}", local_name(definition.id, suffix)))
                .collect();
            format!("concat({})", parts.join(", "))
        };
        let _ = writeln!(out, "  {name} = {value}");
    }
    out.push_str("  builder_setup = join(\"\\n\", local.builder_setup_commands)\n}\n");
    out
}

/// The `locals` name one module defines for one contribution kind
/// (`mounts`, `env`, `setup`).
#[must_use]
pub fn local_name(module_id: &str, suffix: &str) -> String {
    format!("module_{}_{}", module_id.replace('-', "_"), suffix)
}

fn compose_readme(base: &BaseDefinition, selected: &[&'static ModuleDefinition]) -> String {
    let mut out = format!(
        "# Composed template\n\nBuilt from the **{}** base by the template builder.\n",
        base.name
    );
    if selected.is_empty() {
        out.push_str("\nNo modules were selected.\n");
    } else {
        out.push_str("\nModules:\n");
        for definition in selected {
            let _ = writeln!(out, "- **{}** (`{}`)", definition.name, definition.id);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/// Mount the builder routes; merged by `templates_routes()` so the builder
/// shares the templates auth and store-extension wiring.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/templates/builder/bases", get(list_bases))
        .route("/templates/builder/modules", get(list_modules))
        .route("/templates/builder/compose", post(compose_handler))
}

/// Existence-hiding gate: while the builder is disabled these routes answer
/// the same 404 envelope as unknown paths (spec 17).
fn require_enabled(state: &AppState) -> ApiResult<()> {
    if state.config.template_builder_enabled {
        Ok(())
    } else {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

#[derive(Debug, Deserialize)]
struct ModulesQuery {
    base: Option<String>,
}

async fn list_bases(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> ApiResult<Json<serde_json::Value>> {
    require_enabled(&state)?;
    let bases = bases().map_err(|error| ApiError::from(libredev_common::Error::internal(error)))?;
    let total = bases.len();
    Ok(Json(serde_json::json!({ "bases": bases, "total": total })))
}

async fn list_modules(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(query): Query<ModulesQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    require_enabled(&state)?;
    let modules =
        modules(query.base.as_deref()).map_err(|error| validation_field("base", error))?;
    let total = modules.len();
    Ok(Json(
        serde_json::json!({ "modules": modules, "total": total }),
    ))
}

async fn compose_handler(
    State(state): State<AppState>,
    auth: AuthContext,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    require_enabled(&state)?;
    auth.require_scope(SCOPE_TEMPLATE_MANAGE)?;
    let request: ComposeRequest = parse_json(body)?;
    let response =
        compose(&request).map_err(|error| validation_field(&error.field, error.detail))?;
    Ok(Json(response).into_response())
}

#[cfg(test)]
mod tests;
