//! Values-tree to resources/agents/apps conversion (the `ConvertState`
//! port, spec 20 section 5.8).
//!
//! Resources are grouped by type with `libredev_agent` first; scripts,
//! envs, apps and instances attach by `agent_id` (the agent token),
//! metadata attaches by `resource_id` address. Host compute (docker,
//! kubernetes, aws, gcp, azure) is inferred and, when a plan DOT graph is
//! available, attached to the agent that transitively depends on it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::graph::DotGraph;
use crate::tfjson::{FlatResource, StateResource, Values, flatten_modules};

/// Key/value metadata item (`libredev_metadata.items`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataItem {
    /// Item key.
    pub key: String,
    /// Item value as authored.
    pub value: String,
    /// Sensitive items are masked in the UI.
    pub sensitive: bool,
    /// Display label.
    pub label: String,
    /// Terraform null metadata is omitted by the control-plane projection.
    pub is_null: bool,
}

/// A metadata collector declared in an agent's nested `metadata` blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMetadata {
    pub key: String,
    pub display_name: String,
    pub script: String,
    pub interval_seconds: i64,
    pub timeout_seconds: i64,
    pub order: i64,
}

/// An environment entry attached through `coder_env`/`libredev_env`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Env {
    pub name: String,
    pub value: String,
    pub merge_strategy: String,
}

/// The required outcome for a script prerequisite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptDependencyRequirement {
    Success,
    Completion,
}

/// A direct prerequisite edge from a script-order rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptDependency {
    pub prerequisite_resource_address: String,
    pub requirement: ScriptDependencyRequirement,
}

/// A `libredev_app` attached to an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct App {
    /// Provider-computed app id.
    pub id: String,
    /// Human-facing display name.
    pub display_name: String,
    /// URL path slug.
    pub slug: String,
    /// Upstream URL inside the workspace.
    pub url: String,
    /// Optional command used to launch the app.
    pub command: String,
    /// True when the app uses a workspace subdomain.
    pub subdomain: bool,
    /// True when the app opens outside the dashboard.
    pub external: bool,
    /// Sharing level (`owner`, `authenticated`, `public`).
    pub share_level: String,
    /// Icon path.
    pub icon: String,
    /// Resolved healthcheck URL (empty when the app declares no
    /// healthcheck). The `healthcheck` block's `path` replaces the app
    /// URL's path; an empty path probes the app URL itself.
    #[serde(default)]
    pub healthcheck_url: String,
    /// Probe interval in milliseconds (declared as a duration string;
    /// default one minute when a healthcheck exists).
    #[serde(default)]
    pub healthcheck_interval_ms: i64,
    /// Consecutive failures before the probe flips the app unhealthy.
    #[serde(default)]
    pub healthcheck_threshold: i32,
    /// Extra headers the probe sends.
    #[serde(default)]
    pub healthcheck_headers: BTreeMap<String, String>,
    /// Tile group label.
    #[serde(default)]
    pub group: String,
    /// Display order, lowest first.
    #[serde(default)]
    pub order: i64,
    /// Open mode in spec 16 snake_case (`tab`, `window`, `slim_window`);
    /// empty leaves the schema default.
    #[serde(default)]
    pub open_in: String,
    /// Tile is registered but hidden from the dashboard.
    #[serde(default)]
    pub hidden: bool,
    /// Hover tooltip.
    #[serde(default)]
    pub tooltip: String,
}

/// A `libredev_script` attached to an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Script {
    /// Provider-computed script id.
    pub id: String,
    /// Human-facing display name.
    pub display_name: String,
    /// Icon path.
    pub icon: String,
    /// Script body.
    pub script: String,
    /// Run when the workspace starts.
    pub run_on_start: bool,
    /// Run when the workspace stops.
    pub run_on_stop: bool,
    /// Delay login until this script finishes.
    pub start_blocks_login: bool,
    /// Log file path.
    pub log_file_path: String,
    /// Operating-system user used to run the script.
    pub run_as: String,
    /// Timeout as authored (duration string).
    pub timeout: String,
    /// Cron expression; empty means no cron schedule.
    pub cron: String,
    /// Full Terraform address, empty for legacy agent scripts.
    pub resource_address: String,
    /// Direct prerequisites resolved from script-order data sources.
    pub dependencies: Vec<ScriptDependency>,
}

/// A `libredev_agent` with everything attached to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Agent {
    /// Agent resource address.
    pub address: String,
    /// Agent id (token); children reference it as `agent_id`.
    pub id: String,
    /// Agent name (lowercase, no underscores).
    pub name: String,
    /// Compute instance identifier.
    pub instance_id: Option<String>,
    /// Compute instance type when declared directly on the agent.
    pub instance_type: Option<String>,
    /// Agent CPU architecture.
    pub arch: String,
    /// Agent operating system.
    pub operating_system: String,
    /// Effective environment map retained for existing extractor callers.
    pub env: BTreeMap<String, String>,
    /// Environment map declared directly on the agent resource. Protobuf uses
    /// this separately from `extra_envs` so merge strategies survive.
    pub direct_env: BTreeMap<String, String>,
    /// Environment resources attached to this agent, in declaration order.
    pub extra_envs: Vec<Env>,
    /// Metadata collector blocks nested in the agent resource.
    pub metadata_collectors: Vec<AgentMetadata>,
    /// Whether legacy startup_script blocks login until it finishes.
    pub startup_script_start_blocks_login: bool,
    /// Built-in display apps in declaration order.
    pub display_apps: Vec<String>,
    /// Start script body.
    pub startup_script: String,
    /// Start script timeout.
    pub startup_script_timeout: String,
    /// Stop script body.
    pub shutdown_script: String,
    /// Stop script timeout.
    pub shutdown_timeout: String,
    /// Apps in declaration order.
    pub apps: Vec<App>,
    /// Scripts in declaration order.
    pub scripts: Vec<Script>,
    /// Metadata targeting the agent address.
    pub metadata: Vec<MetadataItem>,
    /// Summed `daily_cost` from metadata targeting this agent.
    pub daily_cost: f64,
    /// Host compute resources attached via the plan graph.
    pub resources: Vec<Resource>,
    /// True for `libredev_external_agent` resources: agents on physical
    /// machines or VMs the template does not create. They carry no host, and
    /// the bridge emits them as a standalone resource of the external-agent
    /// type so the control plane can offer install credentials.
    #[serde(default)]
    pub external: bool,
}

/// One extracted (top-level) resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    /// Full Terraform address.
    pub address: String,
    /// Local name (last address segment, index stripped).
    pub name: String,
    /// Terraform resource type.
    pub resource_type: String,
    /// `module.a.module.b` prefix, empty at root.
    pub module_path: String,
    /// Inferred instance type family for common compute types.
    pub instance_type: Option<String>,
    /// Resource CPU architecture when supplied by the provider.
    pub arch: String,
    /// Hidden from the resource list.
    pub hide: bool,
    /// Icon path.
    pub icon: String,
    /// Summed `daily_cost` from metadata targeting this address.
    pub daily_cost: f64,
    /// Metadata items.
    pub metadata: Vec<MetadataItem>,
}

/// Whole-tree conversion result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Extracted {
    /// Top-level resources; agent hosts nest inside `agents`.
    pub resources: Vec<Resource>,
    /// All agents, hosts attached.
    pub agents: Vec<Agent>,
    /// Evaluated workspace presets and their prebuild declarations.
    pub presets: Vec<Preset>,
    /// True when the tree contains `libredev_external_agent` resources.
    pub has_external_agents: bool,
}

/// One evaluated `libredev_workspace_preset` data source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preset {
    /// Preset name.
    pub name: String,
    /// Human-facing description.
    pub description: String,
    /// Icon path.
    pub icon: String,
    /// Whether this is the default preset.
    pub default: bool,
    /// Parameter values keyed by parameter name.
    pub parameters: BTreeMap<String, String>,
    /// Optional prebuild declaration.
    pub prebuild: Option<Prebuild>,
}

/// Prebuild settings declared by a workspace preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prebuild {
    /// Requested ready-instance count.
    pub instances: u32,
    /// Ready-instance expiration policy.
    pub expiration_policy: String,
    /// Scheduling expression.
    pub scheduling: String,
}

/// Total `daily_cost` over resources and agents (spec 20 5.7).
#[must_use]
pub fn total_daily_cost(extracted: &Extracted) -> f64 {
    let mut by_address: BTreeMap<String, f64> = BTreeMap::new();
    for resource in extracted.resources.iter().chain(
        extracted
            .agents
            .iter()
            .flat_map(|agent| agent.resources.iter()),
    ) {
        by_address
            .entry(resource.address.clone())
            .and_modify(|cost| *cost = cost.max(resource.daily_cost))
            .or_insert(resource.daily_cost);
    }
    for agent in &extracted.agents {
        by_address
            .entry(agent.address.clone())
            .and_modify(|cost| *cost += agent.daily_cost)
            .or_insert(agent.daily_cost);
    }
    by_address.into_values().sum()
}

/// Validate one Terraform `daily_cost` as generic whole credits/day. This is
/// intentionally stricter than a float-to-int cast: fractions, negative
/// values, NaN, and infinities fail instead of being rounded or clamped.
pub fn validate_daily_cost(value: f64, context: &str) -> Result<()> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > f64::from(i32::MAX) {
        return Err(Error::Validation(format!(
            "{context} must be a finite whole number from 0 through {} generic credits/day; \
             fractional, negative, and non-finite daily_cost values are not accepted (got {value})",
            i32::MAX
        )));
    }
    Ok(())
}

/// Validate every contribution and their total before a plan can be applied.
pub fn validated_total_daily_cost(extracted: &Extracted) -> Result<f64> {
    for resource in extracted.resources.iter().chain(
        extracted
            .agents
            .iter()
            .flat_map(|agent| agent.resources.iter()),
    ) {
        validate_daily_cost(
            resource.daily_cost,
            &format!("resource {} daily_cost", resource.address),
        )?;
    }
    for agent in &extracted.agents {
        validate_daily_cost(
            agent.daily_cost,
            &format!("agent {} daily_cost", agent.address),
        )?;
    }
    let total = total_daily_cost(extracted);
    validate_daily_cost(total, "workspace build daily_cost")?;
    Ok(total)
}

fn get_str(resource: &StateResource, key: &str) -> Option<String> {
    resource
        .values
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn get_duration(resource: &StateResource, key: &str) -> Option<String> {
    match resource.values.get(key) {
        Some(serde_json::Value::String(value)) => Some(value.clone()),
        Some(serde_json::Value::Number(value)) => Some(value.to_string()),
        _ => None,
    }
}

/// Decode the provider's numeric-seconds or duration-string representations.
pub(crate) fn duration_seconds(raw: &str) -> i64 {
    if raw.is_empty() {
        return 0;
    }
    if let Ok(seconds) = raw.parse::<i64>() {
        return seconds;
    }
    for (suffix, multiplier) in [("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)] {
        if let Some(value) = raw.strip_suffix(suffix)
            && let Ok(value) = value.parse::<f64>()
        {
            return std::time::Duration::try_from_secs_f64(value * multiplier)
                .map_or(0, |duration| {
                    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
                });
        }
    }
    0
}

fn json_duration_seconds(value: Option<&serde_json::Value>) -> i64 {
    match value {
        Some(serde_json::Value::Number(value)) => value.as_i64().unwrap_or_default(),
        Some(serde_json::Value::String(value)) => duration_seconds(value),
        _ => 0,
    }
}

fn get_bool(resource: &StateResource, key: &str) -> bool {
    resource
        .values
        .get(key)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn get_typed<T: serde::de::DeserializeOwned>(resource: &StateResource, key: &str) -> Option<T> {
    resource
        .values
        .get(key)
        .and_then(|v| T::deserialize(v.clone()).ok())
}

/// The spec 16 canonical spelling of an `open_in` value. The historical
/// kebab-case spelling is accepted; anything else passes through and is
/// degraded to the schema default by the control-plane projection.
fn normalize_open_in(raw: Option<&str>) -> String {
    match raw.unwrap_or("") {
        "slim-window" => "slim_window".to_owned(),
        other => other.to_owned(),
    }
}

/// Replace `app_url`'s path with `path` (same origin). An empty path (or a
/// URL that cannot be split) falls back to probing `app_url` itself, which
/// is what an omitted `path` means in the provider block.
fn join_healthcheck_url(app_url: &str, path: &str) -> String {
    if path.is_empty() {
        return app_url.to_owned();
    }
    let Some(scheme_end) = app_url.find("://") else {
        return app_url.to_owned();
    };
    let authority_end = app_url[scheme_end + 3..]
        .find('/')
        .map_or(app_url.len(), |i| scheme_end + 3 + i);
    let path = if path.starts_with('/') {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(format!("/{path}"))
    };
    format!("{}{}", &app_url[..authority_end], path)
}

/// Decode the `healthcheck` nested block (at most one element in the
/// provider schema; the first element wins if a hand-built state carries
/// more). Returns `(url, interval_ms, threshold, headers)`; the url is
/// empty when the app declares no healthcheck or no proxy URL to probe.
fn parse_app_healthcheck(
    resource: &StateResource,
    app_url: &str,
) -> (String, i64, i32, BTreeMap<String, String>) {
    let Some(serde_json::Value::Array(checks)) = resource.values.get("healthcheck") else {
        return (String::new(), 0, 0, BTreeMap::new());
    };
    let Some(check) = checks.first() else {
        return (String::new(), 0, 0, BTreeMap::new());
    };
    let path = check
        .get("path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let url = join_healthcheck_url(app_url, path);
    if url.is_empty() {
        // A healthcheck without a URL to probe cannot run; the app simply
        // reports no healthcheck (command apps have none by definition).
        return (String::new(), 0, 0, BTreeMap::new());
    }
    let interval_seconds = check
        .get("interval")
        .map_or(60, |value| json_duration_seconds(Some(value)));
    let interval_ms = interval_seconds.max(0).saturating_mul(1000);
    let threshold = i32::try_from(
        check
            .get("threshold")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(1)
            .max(1),
    )
    .unwrap_or(i32::MAX);
    let headers = check
        .get("http_headers")
        .and_then(|value| serde_json::from_value::<BTreeMap<String, String>>(value.clone()).ok())
        .unwrap_or_default();
    (url, interval_ms, threshold, headers)
}

fn is_agent(resource: &StateResource) -> bool {
    matches!(
        resource.resource_type.as_str(),
        "libredev_agent" | "coder_agent"
    )
}

/// External agents ride the same attachment machinery (apps, metadata) but
/// never a host resource: the machine exists outside the template.
fn is_external_agent(resource: &StateResource) -> bool {
    matches!(
        resource.resource_type.as_str(),
        "libredev_external_agent" | "coder_external_agent"
    )
}

fn is_script(resource: &StateResource) -> bool {
    matches!(
        resource.resource_type.as_str(),
        "libredev_script" | "coder_script"
    )
}

fn is_env(resource: &StateResource) -> bool {
    matches!(
        resource.resource_type.as_str(),
        "libredev_env" | "coder_env"
    )
}

fn is_metadata(resource: &StateResource) -> bool {
    matches!(
        resource.resource_type.as_str(),
        "libredev_metadata" | "coder_metadata"
    )
}

fn is_devcontainer(resource: &StateResource) -> bool {
    matches!(
        resource.resource_type.as_str(),
        "libredev_devcontainer" | "coder_devcontainer"
    )
}

fn decode_agent_metadata(resource: &StateResource) -> Vec<AgentMetadata> {
    get_typed::<Vec<serde_json::Value>>(resource, "metadata")
        .unwrap_or_default()
        .iter()
        .map(|item| AgentMetadata {
            key: item
                .get("key")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string(),
            display_name: item
                .get("display_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string(),
            script: item
                .get("script")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string(),
            interval_seconds: json_duration_seconds(item.get("interval")),
            timeout_seconds: json_duration_seconds(item.get("timeout")),
            order: item
                .get("order")
                .and_then(serde_json::Value::as_i64)
                .or_else(|| {
                    item.get("order")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|value| value.parse().ok())
                })
                .unwrap_or_default(),
        })
        .collect()
}

fn startup_blocks_login(resource: &StateResource) -> bool {
    if let Some(behavior) = get_str(resource, "startup_script_behavior") {
        return behavior == "blocking";
    }
    resource
        .values
        .get("login_before_ready")
        .and_then(serde_json::Value::as_bool)
        .is_some_and(|login_before_ready| !login_before_ready)
}

/// Agent names: lowercase letters, digits and hyphens; no underscores.
fn validate_agent_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name != "init"
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(Error::Validation(format!(
            "invalid agent name {name:?}: use lowercase letters, digits and hyphens"
        )))
    }
}

/// Infer an instance-type family for common compute providers.
fn infer_instance_type(resource: &StateResource) -> Option<String> {
    match resource.resource_type.as_str() {
        "docker_container" => {
            Some(get_str(resource, "image").unwrap_or_else(|| "docker_container".to_string()))
        }
        "aws_instance" => get_str(resource, "instance_type"),
        "google_compute_instance" => get_str(resource, "machine_type"),
        "azurerm_linux_virtual_machine" | "azurerm_windows_virtual_machine" => {
            get_str(resource, "size")
        }
        other if other.starts_with("kubernetes_") => Some("kubernetes".to_string()),
        _ => get_str(resource, "instance_type"),
    }
}

fn infer_instance_id(resource: &StateResource) -> Option<String> {
    if let Some(id) = get_str(resource, "id") {
        return Some(id);
    }
    match resource.resource_type.as_str() {
        other if other.starts_with("kubernetes_") => resource
            .values
            .get("metadata")
            .and_then(|metadata| metadata.get("uid"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        _ => None,
    }
}

fn base_name(segment: &str) -> &str {
    segment.split(['[', '"']).next().unwrap_or(segment)
}

/// Decode one `libredev_metadata` resource into (items, `daily_cost`).
fn decode_metadata(resource: &StateResource) -> (Vec<MetadataItem>, f64) {
    let mut cost = resource
        .values
        .get("daily_cost")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    let items = resource
        .values
        .get("items")
        .or_else(|| resource.values.get("item"))
        .and_then(|value| Vec::<serde_json::Value>::deserialize(value.clone()).ok())
        .unwrap_or_default();
    let items = items
        .iter()
        .map(|item| {
            let key = item
                .get("key")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let is_null = item
                .get("is_null")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || matches!(item.get("value"), Some(serde_json::Value::Null));
            let value = match item.get("value") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(other) if !other.is_null() => other.to_string(),
                _ => String::new(),
            };
            if key == "daily_cost" {
                cost += value.parse::<f64>().unwrap_or(0.0);
            }
            MetadataItem {
                is_null,
                label: item
                    .get("display_name")
                    .or_else(|| item.get("label"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                sensitive: item
                    .get("sensitive")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                key,
                value,
            }
        })
        .collect();
    (items, cost)
}

/// Convert a plan/state values tree into the libredev resource tree.
///
/// `graph` is the parsed `tofu graph -type=plan` DOT output; when given,
/// resources without a direct `agent_id` link attach to the agent that
/// transitively depends on them (`dependsOnAgent` port).
///
/// # Errors
///
/// Returns an error for invalid names, duplicate IDs, or invalid presets.
#[allow(clippy::too_many_lines)]
pub fn convert(values: &Values, graph: Option<&DotGraph>) -> Result<Extracted> {
    let flat: Vec<FlatResource<'_>> = flatten_modules(values);
    let parameter_names = validate_parameter_names(&flat)?;
    let presets = extract_presets(&flat, &parameter_names)?;
    let managed: Vec<FlatResource<'_>> = flat
        .iter()
        .copied()
        .filter(|f| f.resource.mode == "managed")
        .collect();

    let mut has_external_agents = false;

    // Child-agent ids surfaced by `libredev_devcontainer` resources. The
    // devcontainer resource itself is skipped in pass 2 and children never
    // join the proto agent tree, so child-targeted app/script/env attachments
    // stay in the raw state for projection (spec 38, section 2) and must not
    // trip the unknown-agent_id checks. The exemption is scoped to ids a
    // devcontainer actually minted (`subagent_id`): references to ids no
    // devcontainer and no top-level agent claims are genuine orphans and
    // still fail.
    let devcontainer_child_ids: BTreeSet<String> = managed
        .iter()
        .filter(|f| is_devcontainer(f.resource))
        .filter_map(|f| get_str(f.resource, "subagent_id"))
        .collect();

    // Pass 1: agents, keyed by every id children may reference and address.
    let mut agents: Vec<Agent> = Vec::new();
    let mut agent_by_child_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut agent_by_address: BTreeMap<String, usize> = BTreeMap::new();
    for f in managed
        .iter()
        .filter(|f| is_agent(f.resource) || is_external_agent(f.resource))
    {
        let r = f.resource;
        let name = r.name.clone();
        validate_agent_name(&name)?;
        if agents.iter().any(|a| a.name.eq_ignore_ascii_case(&name)) {
            return Err(Error::Validation(format!(
                "duplicate agent name {name:?} (case-insensitive)"
            )));
        }
        let token = get_str(r, "token").unwrap_or_default();
        let id = get_str(r, "id").unwrap_or_default();
        for child_id in [id.clone(), token] {
            if child_id.is_empty() {
                continue;
            }
            if agent_by_child_id.contains_key(&child_id) {
                return Err(Error::Validation(format!(
                    "duplicate agent id or token on {name:?}"
                )));
            }
            agent_by_child_id.insert(child_id, agents.len());
        }
        agent_by_address.insert(r.address.clone(), agents.len());
        let env = get_typed::<BTreeMap<String, String>>(r, "env").unwrap_or_default();
        agents.push(Agent {
            address: r.address.clone(),
            instance_id: get_str(r, "instance_id"),
            instance_type: get_str(r, "instance_type"),
            arch: get_str(r, "arch").unwrap_or_default(),
            operating_system: get_str(r, "os").unwrap_or_default(),
            shutdown_timeout: get_duration(r, "shutdown_timeout")
                .or_else(|| get_duration(r, "shutdown_script_timeout"))
                .unwrap_or_default(),
            id,
            name,
            env: env.clone(),
            direct_env: env,
            extra_envs: Vec::new(),
            metadata_collectors: decode_agent_metadata(r),
            startup_script_start_blocks_login: startup_blocks_login(r),
            display_apps: get_typed::<Vec<String>>(r, "display_apps").unwrap_or_default(),
            startup_script: get_str(r, "startup_script").unwrap_or_default(),
            startup_script_timeout: get_duration(r, "startup_script_timeout").unwrap_or_default(),
            shutdown_script: get_str(r, "shutdown_script").unwrap_or_default(),
            apps: Vec::new(),
            scripts: Vec::new(),
            metadata: Vec::new(),
            daily_cost: 0.0,
            resources: Vec::new(),
            external: is_external_agent(r),
        });
    }

    // Pass 2: plain compute resources.
    let mut resources: Vec<Resource> = Vec::new();
    for f in &managed {
        let r = f.resource;
        let skip = is_agent(r)
            || is_script(r)
            || is_env(r)
            || is_metadata(r)
            || matches!(
                r.resource_type.as_str(),
                "libredev_external_agent"
                    | "coder_external_agent"
                    | "libredev_agent_instance"
                    | "coder_agent_instance"
                    | "libredev_app"
                    | "coder_app"
                    | "libredev_devcontainer"
                    | "coder_devcontainer"
            );
        if skip {
            if matches!(
                r.resource_type.as_str(),
                "libredev_external_agent" | "coder_external_agent"
            ) {
                has_external_agents = true;
            }
            continue;
        }
        let address = r.address.clone();
        let name = base_name(r.address.rsplit('.').next().unwrap_or(&r.address)).to_string();
        resources.push(Resource {
            instance_type: infer_instance_type(r),
            arch: get_str(r, "arch").unwrap_or_default(),
            daily_cost: 0.0,
            icon: get_str(r, "icon").unwrap_or_default(),
            address,
            name,
            resource_type: r.resource_type.clone(),
            module_path: f.module_path.unwrap_or_default().to_string(),
            hide: get_bool(r, "hide"),
            metadata: Vec::new(),
        });
    }

    // Pass 3: agent children by agent_id, instances, metadata by
    // resource_id. Attachment order is address-sorted for deterministic
    // env merge strategies and script ordering; host inference below keeps
    // the original graph/resource order.
    let mut attachments: Vec<FlatResource<'_>> = managed.iter().copied().collect();
    attachments.sort_by(|left, right| left.resource.address.cmp(&right.resource.address));
    for f in &attachments {
        let r = f.resource;
        let agent_id = get_str(r, "agent_id");
        let agent_idx = agent_id
            .as_deref()
            .and_then(|id| agent_by_child_id.get(id).copied());
        if (matches!(
            r.resource_type.as_str(),
            "libredev_agent_instance"
                | "coder_agent_instance"
                | "libredev_app"
                | "coder_app"
                | "libredev_devcontainer"
                | "coder_devcontainer"
        ) || is_script(r)
            || is_env(r))
            && let Some(id) = agent_id.as_deref().filter(|id| !id.is_empty())
            && agent_idx.is_none()
            // Child-targeted attachments are legal: the child id is known
            // from the devcontainer resource even though the child never
            // joins the proto agent tree (spec 38, section 2).
            && !devcontainer_child_ids.contains(id)
        {
            return Err(Error::Validation(format!(
                "{} references unknown agent_id {id:?}",
                r.address
            )));
        }
        match r.resource_type.as_str() {
            "libredev_agent_instance" | "coder_agent_instance" => {
                let instance_id = get_str(r, "instance_id").or_else(|| get_str(r, "id"));
                if let (Some(id), Some(idx)) = (instance_id, agent_idx) {
                    let agent = &mut agents[idx];
                    if agent.instance_id.is_none() {
                        agent.instance_id = Some(id);
                    }
                }
            }
            "libredev_app" | "coder_app" => {
                if let Some(idx) = agent_idx {
                    let slug = get_str(r, "slug").unwrap_or_else(|| r.name.clone());
                    let url = get_str(r, "url").unwrap_or_default();
                    let (
                        healthcheck_url,
                        healthcheck_interval_ms,
                        healthcheck_threshold,
                        healthcheck_headers,
                    ) = parse_app_healthcheck(r, &url);
                    agents[idx].apps.push(App {
                        id: get_str(r, "id").unwrap_or_default(),
                        external: get_bool(r, "external"),
                        subdomain: get_bool(r, "subdomain"),
                        command: get_str(r, "command").unwrap_or_default(),
                        share_level: get_str(r, "share").unwrap_or_else(|| "owner".to_string()),
                        display_name: get_str(r, "display_name")
                            .or_else(|| get_str(r, "name"))
                            .unwrap_or_else(|| slug.clone()),
                        slug,
                        url,
                        icon: get_str(r, "icon").unwrap_or_default(),
                        healthcheck_url,
                        healthcheck_interval_ms,
                        healthcheck_threshold,
                        healthcheck_headers,
                        group: get_str(r, "group").unwrap_or_default(),
                        order: get_typed::<i64>(r, "order").unwrap_or_default(),
                        open_in: normalize_open_in(get_str(r, "open_in").as_deref()),
                        hidden: get_bool(r, "hidden"),
                        tooltip: get_str(r, "tooltip").unwrap_or_default(),
                    });
                }
            }
            "libredev_script" | "coder_script" => {
                if let Some(idx) = agent_idx {
                    agents[idx].scripts.push(Script {
                        id: get_str(r, "id").unwrap_or_default(),
                        run_on_stop: get_bool(r, "run_on_stop"),
                        start_blocks_login: get_bool(r, "start_blocks_login"),
                        log_file_path: get_str(r, "log_path").unwrap_or_default(),
                        run_as: get_str(r, "run_as").unwrap_or_default(),
                        icon: get_str(r, "icon").unwrap_or_default(),
                        timeout: get_duration(r, "timeout").unwrap_or_default(),
                        display_name: get_str(r, "display_name")
                            .or_else(|| get_str(r, "display_source"))
                            .unwrap_or_else(|| r.name.clone()),
                        script: get_str(r, "script").unwrap_or_default(),
                        run_on_start: get_bool(r, "run_on_start"),
                        cron: get_str(r, "cron").unwrap_or_default(),
                        resource_address: r.address.clone(),
                        dependencies: Vec::new(),
                    });
                }
            }
            "libredev_env" | "coder_env" => {
                if let Some(idx) = agent_idx {
                    let name = get_str(r, "name").unwrap_or_default();
                    let value = get_str(r, "value").unwrap_or_default();
                    agents[idx].env.insert(name.clone(), value.clone());
                    agents[idx].extra_envs.push(Env {
                        name,
                        value,
                        merge_strategy: get_str(r, "merge_strategy").unwrap_or_default(),
                    });
                }
            }
            "libredev_metadata" | "coder_metadata" => {
                let target = get_str(r, "resource_id").unwrap_or_default();
                let (items, cost) = decode_metadata(r);
                if let Some(idx) = agent_by_address.get(&target).copied() {
                    agents[idx].metadata.extend(items);
                    agents[idx].daily_cost += cost;
                } else if let Some(res) = resources.iter_mut().find(|res| res.address == target) {
                    res.metadata.extend(items);
                    res.daily_cost += cost;
                    res.hide |= get_bool(r, "hide");
                    if let Some(icon) = get_str(r, "icon").filter(|icon| !icon.is_empty()) {
                        res.icon = icon;
                    }
                } else if !target.is_empty() {
                    return Err(Error::Validation(format!(
                        "{} references unknown metadata target {target:?}",
                        r.address
                    )));
                }
            }
            _ => {}
        }
    }

    // Pass 4: attach host compute by direct agent_id references and DOT
    // reachability. Both edge directions occur in plan and state graphs.
    let mut top_level = Vec::new();
    for resource in resources.drain(..) {
        let state_resource = managed
            .iter()
            .find(|f| f.resource.address == resource.address)
            .map(|f| f.resource);
        let mut targets = BTreeSet::new();
        if let Some(id) = state_resource
            .and_then(|resource| get_str(resource, "agent_id"))
            .filter(|id| !id.is_empty())
        {
            if let Some(idx) = agent_by_child_id.get(&id).copied() {
                targets.insert(idx);
            } else if !devcontainer_child_ids.contains(&id) {
                return Err(Error::Validation(format!(
                    "{} references unknown agent_id {id:?}",
                    resource.address
                )));
            }
        }
        if let Some(graph) = graph {
            for (idx, agent) in agents.iter().enumerate() {
                if graph
                    .reachable_from(&resource.address)
                    .contains(&agent.address)
                    || graph
                        .reachable_from(&agent.address)
                        .contains(&resource.address)
                {
                    targets.insert(idx);
                }
            }
        }
        if targets.is_empty() {
            top_level.push(resource);
            continue;
        }
        for idx in targets {
            let agent = &mut agents[idx];
            if agent.instance_id.is_none() {
                agent.instance_id = state_resource.and_then(infer_instance_id);
            }
            if agent.instance_type.is_none() {
                agent.instance_type.clone_from(&resource.instance_type);
            }
            agent.resources.push(resource.clone());
        }
    }
    resources = top_level;

    let known_script_addresses: BTreeSet<String> = managed
        .iter()
        .filter(|resource| is_script(resource.resource))
        .map(|resource| resource.resource.address.clone())
        .collect();
    attach_script_order_dependencies(&flat, &mut agents, &known_script_addresses)?;
    sort_all(&mut resources, &mut agents);
    Ok(Extracted {
        resources,
        agents,
        presets,
        has_external_agents,
    })
}

/// Resolve the direct script-order rules into dependencies on the attached
/// scripts. Selectors are relative to the declaring module, just as they are
/// in Terraform. Both concrete resource addresses and unindexed resource or
/// module selectors are accepted; instance addresses remain intact in the
/// resulting dependency edges.
fn attach_script_order_dependencies(
    flat: &[FlatResource<'_>],
    agents: &mut [Agent],
    known_script_addresses: &BTreeSet<String>,
) -> Result<()> {
    let known_locations: BTreeMap<String, (usize, usize)> = known_script_addresses
        .iter()
        .map(|address| (address.clone(), (0, 0)))
        .collect();
    let locations: BTreeMap<String, (usize, usize)> = agents
        .iter()
        .enumerate()
        .flat_map(|(agent_index, agent)| {
            agent
                .scripts
                .iter()
                .enumerate()
                .map(move |(script_index, script)| {
                    (script.resource_address.clone(), (agent_index, script_index))
                })
        })
        .collect();
    let mut additions: BTreeMap<(usize, usize), BTreeMap<String, ScriptDependencyRequirement>> =
        BTreeMap::new();

    for source in flat.iter().filter(|source| {
        source.resource.mode == "data"
            && matches!(
                source.resource.resource_type.as_str(),
                "coder_script_order" | "libredev_script_order"
            )
    }) {
        let rules = source
            .resource
            .values
            .get("rule")
            .or_else(|| source.resource.values.get("rules"))
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for (rule_index, rule) in rules.iter().enumerate() {
            let requirement = match rule
                .get("requires")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("success")
            {
                "" | "success" => ScriptDependencyRequirement::Success,
                "completion" => ScriptDependencyRequirement::Completion,
                other => {
                    return Err(Error::Validation(format!(
                        "{} rule {rule_index} has invalid requires value {other:?}",
                        source.resource.address
                    )));
                }
            };
            let phase = rule
                .get("phase")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if !matches!(phase, "" | "start" | "stop") {
                return Err(Error::Validation(format!(
                    "{} rule {rule_index} has invalid phase {phase:?}",
                    source.resource.address
                )));
            }
            let module_path = source.module_path.unwrap_or_default();
            let run_selectors = string_list(rule.get("run"));
            let after_selectors = string_list(rule.get("after"));
            if run_selectors.is_empty() || after_selectors.is_empty() {
                return Err(Error::Validation(format!(
                    "{} rule {rule_index} must select at least one script in run and after",
                    source.resource.address
                )));
            }
            for selector in run_selectors.iter().chain(&after_selectors) {
                if resolve_script_selectors(vec![selector.clone()], module_path, &locations)
                    .is_empty()
                    && resolve_script_selectors(
                        vec![selector.clone()],
                        module_path,
                        &known_locations,
                    )
                    .is_empty()
                {
                    return Err(Error::Validation(format!(
                        "{} rule {rule_index} selector {selector:?} resolved to no scripts",
                        source.resource.address
                    )));
                }
            }
            let run = resolve_script_selectors(run_selectors, module_path, &locations);
            let after = resolve_script_selectors(after_selectors, module_path, &locations);
            for dependent in run {
                let Some((dependent_agent, dependent_script)) = locations.get(&dependent).copied()
                else {
                    continue;
                };
                if !script_matches_phase(agents, dependent_agent, dependent_script, phase) {
                    continue;
                }
                for prerequisite in &after {
                    if dependent == *prerequisite {
                        return Err(Error::Validation(format!(
                            "{} rule {rule_index} makes script {dependent:?} depend on itself",
                            source.resource.address
                        )));
                    }
                    let Some((prerequisite_agent, prerequisite_script)) =
                        locations.get(prerequisite).copied()
                    else {
                        continue;
                    };
                    if dependent_agent != prerequisite_agent {
                        return Err(Error::Validation(format!(
                            "{} rule {rule_index} crosses agent runtimes: {dependent:?} depends on {prerequisite:?}",
                            source.resource.address
                        )));
                    }
                    if !script_matches_phase(agents, prerequisite_agent, prerequisite_script, phase)
                    {
                        continue;
                    }
                    let dependencies = additions
                        .entry((dependent_agent, dependent_script))
                        .or_default();
                    if let Some(existing) = dependencies.get(prerequisite)
                        && *existing != requirement
                    {
                        return Err(Error::Validation(format!(
                            "{} rule {rule_index} gives {dependent:?} conflicting requirements for {prerequisite:?}",
                            source.resource.address
                        )));
                    }
                    dependencies.insert(prerequisite.clone(), requirement);
                }
            }
        }
    }

    for ((agent_index, script_index), dependencies) in additions {
        agents[agent_index].scripts[script_index].dependencies = dependencies
            .into_iter()
            .map(
                |(prerequisite_resource_address, requirement)| ScriptDependency {
                    prerequisite_resource_address,
                    requirement,
                },
            )
            .collect();
    }
    Ok(())
}

fn string_list(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_script_selectors(
    selectors: Vec<String>,
    module_path: &str,
    locations: &BTreeMap<String, (usize, usize)>,
) -> Vec<String> {
    let mut resolved = BTreeSet::new();
    for selector in selectors {
        let qualified = if module_path.is_empty() {
            selector
        } else {
            format!("{module_path}.{selector}")
        };
        let module_selector = qualified.starts_with("module.")
            && !qualified.contains(".coder_script.")
            && !qualified.contains(".libredev_script.");
        for address in locations.keys() {
            let matches = address == &qualified
                || address.starts_with(&format!("{qualified}["))
                || (module_selector && address.starts_with(&format!("{qualified}.")));
            if matches {
                resolved.insert(address.clone());
            }
        }
    }
    resolved.into_iter().collect()
}

fn script_matches_phase(
    agents: &[Agent],
    agent_index: usize,
    script_index: usize,
    phase: &str,
) -> bool {
    if phase.is_empty() {
        return true;
    }
    let script = &agents[agent_index].scripts[script_index];
    match phase {
        "start" => script.run_on_start,
        "stop" => script.run_on_stop,
        _ => false,
    }
}

fn validate_parameter_names(flat: &[FlatResource<'_>]) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for resource in flat
        .iter()
        .filter(|f| f.resource.mode == "data" && f.resource.resource_type == "libredev_parameter")
    {
        let name =
            get_str(resource.resource, "name").unwrap_or_else(|| resource.resource.name.clone());
        if name.is_empty() {
            return Err(Error::Validation("parameter name cannot be empty".into()));
        }
        if !names.insert(name.clone()) {
            return Err(Error::Validation(format!(
                "duplicate parameter name {name:?}"
            )));
        }
    }
    Ok(names)
}

fn extract_presets(
    flat: &[FlatResource<'_>],
    parameter_names: &BTreeSet<String>,
) -> Result<Vec<Preset>> {
    let mut presets = Vec::new();
    let mut names = BTreeSet::new();
    let mut default_taken = false;
    for resource in flat.iter().filter(|f| {
        f.resource.mode == "data" && f.resource.resource_type == "libredev_workspace_preset"
    }) {
        let values = &resource.resource.values;
        let name =
            get_str(resource.resource, "name").unwrap_or_else(|| resource.resource.name.clone());
        if name.is_empty() || !names.insert(name.clone()) {
            return Err(Error::Validation(format!(
                "duplicate or empty preset name {name:?}"
            )));
        }
        let mut parameters = BTreeMap::new();
        match values.get("parameters") {
            Some(serde_json::Value::Array(entries)) => {
                for entry in entries {
                    let key = entry
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            Error::Validation(format!("preset {name:?} has an unnamed parameter"))
                        })?;
                    let value = entry.get("value").map_or_default(json_string);
                    if parameters.insert(key.to_string(), value).is_some() {
                        return Err(Error::Validation(format!(
                            "preset {name:?} repeats parameter {key:?}"
                        )));
                    }
                }
            }
            Some(serde_json::Value::Object(entries)) => {
                for (key, value) in entries {
                    parameters.insert(key.clone(), json_string(value));
                }
            }
            None | Some(serde_json::Value::Null) => {}
            Some(_) => {
                return Err(Error::Validation(format!(
                    "preset {name:?} parameters must be a list or map"
                )));
            }
        }
        for parameter in parameters.keys() {
            if !parameter_names.contains(parameter) {
                return Err(Error::Validation(format!(
                    "preset {name:?} references undefined parameter {parameter:?}"
                )));
            }
        }
        let preset_default = get_bool(resource.resource, "default");
        let prebuild = match values.get("prebuilds").or_else(|| values.get("prebuild")) {
            None | Some(serde_json::Value::Null) => None,
            // A data source with a max-one `prebuild` block still decodes an
            // omitted block as an empty cty list in the state; that means
            // "no pool" (reference parity), not a shape error.
            Some(serde_json::Value::Array(entries)) if entries.is_empty() => None,
            Some(serde_json::Value::Array(entries)) if entries.len() == 1 => {
                Some(decode_prebuild(&entries[0], &name)?)
            }
            Some(value @ serde_json::Value::Object(_)) => Some(decode_prebuild(value, &name)?),
            Some(_) => {
                return Err(Error::Validation(format!(
                    "preset {name:?} must declare at most one prebuild block"
                )));
            }
        };
        if preset_default {
            if default_taken {
                return Err(Error::Validation(format!(
                    "only one preset may declare default; {name:?} repeats the flag"
                )));
            }
            default_taken = true;
        }
        presets.push(Preset {
            name,
            description: get_str(resource.resource, "description").unwrap_or_default(),
            icon: get_str(resource.resource, "icon").unwrap_or_default(),
            default: preset_default,
            parameters,
            prebuild,
        });
    }
    Ok(presets)
}

fn decode_prebuild(value: &serde_json::Value, preset: &str) -> Result<Prebuild> {
    let instances = value
        .get("instances")
        .or_else(|| value.get("prebuild_count"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let instances = u32::try_from(instances).map_err(|_| {
        Error::Validation(format!(
            "preset {preset:?} prebuild instance count is too large"
        ))
    })?;
    Ok(Prebuild {
        instances,
        expiration_policy: value
            .get("expiration_policy")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
        scheduling: value
            .get("scheduling")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
    })
}

fn json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

fn sort_all(resources: &mut [Resource], agents: &mut [Agent]) {
    resources.sort_by(|a, b| a.address.cmp(&b.address));
    agents.sort_by(|a, b| a.name.cmp(&b.name));
    for agent in agents {
        agent.resources.sort_by(|a, b| a.address.cmp(&b.address));
    }
}

#[cfg(test)]
mod tests {
    use super::{convert, join_healthcheck_url, normalize_open_in, parse_app_healthcheck};
    use crate::tfjson::{StateResource, Values};
    use serde_json::json;

    fn app_resource(values: serde_json::Value) -> StateResource {
        serde_json::from_value::<StateResource>(json!({
            "address": "libredev_app.code",
            "mode": "managed",
            "type": "libredev_app",
            "name": "code",
            "values": values,
        }))
        .expect("state resource")
    }

    #[test]
    fn open_in_normalizes_the_kebab_spelling_only() {
        assert_eq!(normalize_open_in(Some("slim-window")), "slim_window");
        for passthrough in ["tab", "window", "slim_window", "", "popup"] {
            assert_eq!(normalize_open_in(Some(passthrough)), passthrough);
        }
        assert_eq!(normalize_open_in(None), "");
    }

    #[test]
    fn healthcheck_path_replaces_only_the_app_url_origin_path() {
        assert_eq!(
            join_healthcheck_url("http://127.0.0.1:19999/?folder=/home", "/healthz"),
            "http://127.0.0.1:19999/healthz"
        );
        // Missing leading slash is added; query strings ride the path.
        assert_eq!(
            join_healthcheck_url("http://host:8080/base", "ping"),
            "http://host:8080/ping"
        );
        // No path component at all: authority boundary stays intact.
        assert_eq!(
            join_healthcheck_url("http://host:8080", "/ready"),
            "http://host:8080/ready"
        );
        // Empty path (and unparseable URLs) probe the app URL itself.
        assert_eq!(
            join_healthcheck_url("http://host:8080/base?x=1", ""),
            "http://host:8080/base?x=1"
        );
        assert_eq!(join_healthcheck_url("not a url", "/x"), "not a url");
    }

    #[test]
    fn healthcheck_block_defaults_and_canonicalizes() {
        let resource = app_resource(json!({
            "slug": "code",
            "url": "http://127.0.0.1:19999",
            "healthcheck": [{ "path": "/healthz", "http_headers": { "X-Health": "probe" } }],
        }));
        let (url, interval_ms, threshold, headers) =
            parse_app_healthcheck(&resource, "http://127.0.0.1:19999");
        assert_eq!(url, "http://127.0.0.1:19999/healthz");
        assert_eq!(interval_ms, 60_000, "absent interval defaults to 60s");
        assert_eq!(threshold, 1);
        assert_eq!(headers["X-Health"], "probe");
    }

    #[test]
    fn healthcheck_interval_and_threshold_are_clamped() {
        let resource = app_resource(json!({
            "slug": "code",
            "healthcheck": [{ "path": "/healthz", "interval": "30s", "threshold": 0 }],
        }));
        let (url, interval_ms, threshold, headers) =
            parse_app_healthcheck(&resource, "http://host:1/ignored");
        assert_eq!(url, "http://host:1/healthz", "path replaces the app path");
        assert_eq!(interval_ms, 30_000);
        assert_eq!(threshold, 1, "threshold floors at one failure");
        assert!(headers.is_empty());
    }

    #[test]
    fn healthcheck_without_a_url_to_probe_is_no_healthcheck() {
        // Command apps: no url, so even a declared block cannot produce a
        // probe target.
        let resource = app_resource(json!({ "slug": "top", "healthcheck": [{ "path": "/x" }] }));
        let (url, interval_ms, threshold, headers) = parse_app_healthcheck(&resource, "");
        assert_eq!(url, "");
        assert_eq!((interval_ms, threshold), (0, 0));
        assert!(headers.is_empty());
    }

    #[test]
    fn missing_healthcheck_block_stays_empty() {
        let resource = app_resource(json!({ "slug": "code", "url": "http://host" }));
        let (url, interval_ms, threshold, headers) =
            parse_app_healthcheck(&resource, "http://host");
        assert_eq!(url, "");
        assert_eq!((interval_ms, threshold), (0, 0));
        assert!(headers.is_empty());
    }

    #[test]
    fn script_order_resolves_dependencies_and_rejects_unknown_selectors() {
        let values: Values = serde_json::from_value(json!({
            "root_module": {
                "resources": [
                    {
                        "address": "libredev_agent.main",
                        "mode": "managed",
                        "type": "libredev_agent",
                        "name": "main",
                        "values": {"id": "agent-1", "token": "token-1", "os": "linux", "arch": "amd64"}
                    },
                    {
                        "address": "libredev_script.clone",
                        "mode": "managed",
                        "type": "libredev_script",
                        "name": "clone",
                        "values": {"agent_id": "agent-1", "display_name": "Clone", "script": "clone", "run_on_start": true}
                    },
                    {
                        "address": "libredev_script.build",
                        "mode": "managed",
                        "type": "libredev_script",
                        "name": "build",
                        "values": {"agent_id": "agent-1", "display_name": "Build", "script": "build", "run_on_start": true}
                    },
                    {
                        "address": "data.libredev_script_order.order",
                        "mode": "data",
                        "type": "libredev_script_order",
                        "name": "order",
                        "values": {"rule": [{
                            "run": ["libredev_script.build"],
                            "after": ["libredev_script.clone"],
                            "requires": "completion",
                            "phase": "start"
                        }]}
                    }
                ]
            }
        }))
        .expect("values");
        let extracted = convert(&values, None).expect("valid script order");
        let scripts = &extracted.agents[0].scripts;
        let build = scripts
            .iter()
            .find(|script| script.resource_address == "libredev_script.build")
            .expect("build script");
        assert_eq!(build.dependencies.len(), 1);
        assert_eq!(
            build.dependencies[0].prerequisite_resource_address,
            "libredev_script.clone"
        );

        let mut unknown = values.clone();
        unknown.root_module.resources[3]
            .values
            .get_mut("rule")
            .expect("rule")[0]["after"] = json!(["libredev_script.missing"]);
        let error = convert(&unknown, None).expect_err("unknown selector must fail");
        assert!(
            error.to_string().contains("libredev_script.missing"),
            "{error}"
        );

        let mut child = values;
        child.root_module.resources.push(
            serde_json::from_value(json!({
                "address": "libredev_devcontainer.child",
                "mode": "managed",
                "type": "libredev_devcontainer",
                "name": "child",
                "values": {"agent_id": "agent-1", "subagent_id": "child-agent"}
            }))
            .expect("devcontainer"),
        );
        child.root_module.resources.push(
            serde_json::from_value(json!({
                "address": "libredev_script.child",
                "mode": "managed",
                "type": "libredev_script",
                "name": "child",
                "values": {"agent_id": "child-agent", "display_name": "Child", "script": "true", "run_on_start": true}
            }))
            .expect("child script"),
        );
        child.root_module.resources[3]
            .values
            .get_mut("rule")
            .expect("rule")[0]["run"] = json!(["libredev_script.child"]);
        convert(&child, None).expect("known child selectors stay in the raw projection path");
    }
}
