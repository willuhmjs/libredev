//! Values-tree to resources/agents/apps conversion (the `ConvertState`
//! port, spec 20 section 5.8).
//!
//! Resources are grouped by type with `libredev_agent` first; scripts,
//! envs, apps and instances attach by `agent_id` (the agent token),
//! metadata attaches by `resource_id` address. Host compute (docker,
//! kubernetes, aws, gcp, azure) is inferred and, when a plan DOT graph is
//! available, attached to the agent that transitively depends on it.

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
    /// `libredev_env` entries by name.
    pub env: BTreeMap<String, String>,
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
            let value = match item.get("value") {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            if key == "daily_cost" {
                cost += value.parse::<f64>().unwrap_or(0.0);
            }
            MetadataItem {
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
        .filter(|f| f.resource.resource_type == "libredev_devcontainer")
        .filter_map(|f| get_str(f.resource, "subagent_id"))
        .collect();

    // Pass 1: agents, keyed by every id children may reference and address.
    let mut agents: Vec<Agent> = Vec::new();
    let mut agent_by_child_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut agent_by_address: BTreeMap<String, usize> = BTreeMap::new();
    for f in managed
        .iter()
        .filter(|f| f.resource.resource_type == "libredev_agent")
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
        agents.push(Agent {
            address: r.address.clone(),
            instance_id: get_str(r, "instance_id"),
            instance_type: get_str(r, "instance_type"),
            arch: get_str(r, "arch").unwrap_or_default(),
            operating_system: get_str(r, "os").unwrap_or_default(),
            shutdown_timeout: get_duration(r, "shutdown_timeout").unwrap_or_default(),
            id,
            name,
            env: get_typed::<BTreeMap<String, String>>(r, "env").unwrap_or_default(),
            display_apps: get_typed::<Vec<String>>(r, "display_apps").unwrap_or_default(),
            startup_script: get_str(r, "startup_script").unwrap_or_default(),
            startup_script_timeout: get_duration(r, "startup_script_timeout").unwrap_or_default(),
            shutdown_script: get_str(r, "shutdown_script").unwrap_or_default(),
            apps: Vec::new(),
            scripts: Vec::new(),
            metadata: Vec::new(),
            daily_cost: 0.0,
            resources: Vec::new(),
        });
    }

    // Pass 2: plain compute resources.
    let mut resources: Vec<Resource> = Vec::new();
    for f in &managed {
        let r = f.resource;
        let skip = matches!(
            r.resource_type.as_str(),
            "libredev_agent"
                | "libredev_external_agent"
                | "libredev_agent_instance"
                | "libredev_app"
                | "libredev_script"
                | "libredev_env"
                | "libredev_metadata"
                | "libredev_devcontainer"
        );
        if skip {
            if r.resource_type == "libredev_external_agent" {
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
    // resource_id.
    for f in &managed {
        let r = f.resource;
        let agent_id = get_str(r, "agent_id");
        let agent_idx = agent_id
            .as_deref()
            .and_then(|id| agent_by_child_id.get(id).copied());
        if matches!(
            r.resource_type.as_str(),
            "libredev_agent_instance"
                | "libredev_app"
                | "libredev_script"
                | "libredev_env"
                | "libredev_devcontainer"
        ) && let Some(id) = agent_id.as_deref().filter(|id| !id.is_empty())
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
            "libredev_agent_instance" => {
                let instance_id = get_str(r, "instance_id").or_else(|| get_str(r, "id"));
                if let (Some(id), Some(idx)) = (instance_id, agent_idx) {
                    let agent = &mut agents[idx];
                    if agent.instance_id.is_none() {
                        agent.instance_id = Some(id);
                    }
                }
            }
            "libredev_app" => {
                if let Some(idx) = agent_idx {
                    let slug = get_str(r, "slug").unwrap_or_else(|| r.name.clone());
                    agents[idx].apps.push(App {
                        id: get_str(r, "id").unwrap_or_default(),
                        external: get_bool(r, "external"),
                        subdomain: get_bool(r, "subdomain"),
                        command: get_str(r, "command").unwrap_or_default(),
                        share_level: get_str(r, "share").unwrap_or_else(|| "owner".to_string()),
                        display_name: get_str(r, "display_name").unwrap_or_else(|| slug.clone()),
                        slug,
                        url: get_str(r, "url").unwrap_or_default(),
                        icon: get_str(r, "icon").unwrap_or_default(),
                    });
                }
            }
            "libredev_script" => {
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
                    });
                }
            }
            "libredev_env" => {
                if let Some(idx) = agent_idx {
                    let name = get_str(r, "name").unwrap_or_default();
                    let value = get_str(r, "value").unwrap_or_default();
                    agents[idx].env.insert(name, value);
                }
            }
            "libredev_metadata" => {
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

    sort_all(&mut resources, &mut agents);
    Ok(Extracted {
        resources,
        agents,
        presets,
        has_external_agents,
    })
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
        let prebuild = match values.get("prebuilds").or_else(|| values.get("prebuild")) {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Array(entries)) if entries.len() == 1 => {
                Some(decode_prebuild(&entries[0], &name)?)
            }
            Some(value @ serde_json::Value::Object(_)) => Some(decode_prebuild(value, &name)?),
            Some(_) => {
                return Err(Error::Validation(format!(
                    "preset {name:?} must declare exactly one prebuild block"
                )));
            }
        };
        presets.push(Preset {
            name,
            description: get_str(resource.resource, "description").unwrap_or_default(),
            icon: get_str(resource.resource, "icon").unwrap_or_default(),
            default: get_bool(resource.resource, "default"),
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
