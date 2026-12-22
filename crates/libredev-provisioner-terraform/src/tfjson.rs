//! Minimal serde models for plan JSON `format_version` 1.2 and state v4
//! (spec 20 section 5.3). Unknown fields are ignored; attribute values stay
//! `serde_json::Value` and are decoded per resource type in [`crate::extract`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Plan JSON `format_version` the bridge targets (`OpenTofu` >= 1.6 / TF >= 1.3).
pub const PLAN_FORMAT_VERSION: &str = "1.2";

/// `show -json <planfile>` output.
#[derive(Clone, Deserialize, Serialize)]
pub struct Plan {
    /// Plan JSON format version, expected [`PLAN_FORMAT_VERSION`].
    #[serde(default)]
    pub format_version: String,
    /// CLI version that produced the plan.
    #[serde(default)]
    pub terraform_version: String,
    /// Planned (post-change) values tree.
    #[serde(default)]
    pub planned_values: Option<Values>,
    /// State before the plan, if any.
    #[serde(default)]
    pub prior_state: Option<Values>,
    /// Raw plan configuration; kept opaque, only its presence matters here.
    #[serde(default)]
    pub configuration: Option<serde_json::Value>,
    /// Per-resource change list.
    #[serde(default)]
    pub resource_changes: Vec<ResourceChange>,
    /// Evaluated input variable values.
    #[serde(default)]
    pub variable_values: Option<BTreeMap<String, serde_json::Value>>,
    /// CLI diagnostics.
    #[serde(default)]
    pub diagnostics: Vec<serde_json::Value>,
}

impl Plan {
    /// Whether this plan uses a supported `format_version`.
    #[must_use]
    pub fn format_supported(&self) -> bool {
        crate::version::CliVersion::parse(&self.format_version)
            .is_some_and(|version| version.at_least(1, 2))
    }
}

/// Terraform JSON state document (v4).
#[derive(Clone, Deserialize, Serialize)]
pub struct State {
    /// State format version; v4 is required.
    #[serde(default)]
    pub version: u64,
    /// CLI version that wrote the state.
    #[serde(default)]
    pub terraform_version: String,
    /// Monotonic state serial.
    #[serde(default)]
    pub serial: u64,
    /// State lineage uuid.
    #[serde(default)]
    pub lineage: Option<String>,
    /// State JSON format version.
    #[serde(default)]
    pub format_version: Option<String>,
    /// Values tree; absent for an empty state.
    #[serde(default)]
    pub values: Option<Values>,
}

/// The `values` root shared by plan and state.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Values {
    /// Values format version.
    #[serde(default)]
    pub format_version: Option<String>,
    /// Root module.
    #[serde(default)]
    pub root_module: Module,
}

/// One module node in the values tree.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Module {
    /// Module source address; absent on the root module.
    #[serde(default)]
    pub address: Option<String>,
    /// Resources declared in this module.
    #[serde(default)]
    pub resources: Vec<StateResource>,
    /// Nested modules.
    #[serde(default)]
    pub child_modules: Vec<Module>,
}

/// One managed or data resource inside a module.
#[derive(Clone, Deserialize, Serialize)]
pub struct StateResource {
    /// Full (module-qualified) address.
    #[serde(default)]
    pub address: String,
    /// `"managed"` or `"data"`.
    #[serde(default)]
    pub mode: String,
    /// Resource type, e.g. `libredev_agent`.
    #[serde(rename = "type", default)]
    pub resource_type: String,
    /// HCL resource name.
    #[serde(default)]
    pub name: String,
    /// Provider source address.
    #[serde(default)]
    pub provider_name: Option<String>,
    /// Attribute map. `show -json` state uses `attribute_values` in some
    /// documents; plan `planned_values` uses `values`.
    #[serde(default, alias = "attribute_values")]
    pub values: BTreeMap<String, serde_json::Value>,
}

/// One entry of `resource_changes`.
#[derive(Clone, Deserialize, Serialize)]
pub struct ResourceChange {
    /// Full (module-qualified) address.
    #[serde(default)]
    pub address: String,
    /// Module address; absent at the root.
    #[serde(default)]
    pub module_address: Option<String>,
    /// `"managed"` or `"data"`.
    #[serde(default)]
    pub mode: String,
    /// Resource type.
    #[serde(rename = "type", default)]
    pub resource_type: String,
    /// HCL resource name.
    #[serde(default)]
    pub name: String,
    /// Provider source address.
    #[serde(default)]
    pub provider_name: Option<String>,
    /// The change itself.
    #[serde(default)]
    pub change: Change,
}

/// A single resource change with action pair and before/after values.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Change {
    /// Action pair, e.g. `["create","delete"]` for a replacement.
    #[serde(default)]
    pub actions: Vec<String>,
    /// Values before the change.
    #[serde(default)]
    pub before: Option<serde_json::Value>,
    /// Values after the change.
    #[serde(default)]
    pub after: Option<serde_json::Value>,
    /// Tree of attributes whose post-apply value is unknown.
    #[serde(default)]
    pub after_unknown: Option<serde_json::Value>,
    /// Provider-marked sensitive subtree mirroring `before`; a `true` leaf
    /// redacts that attribute, nested objects/arrays mirror container shape.
    #[serde(default)]
    pub before_sensitive: Option<serde_json::Value>,
    /// Provider-marked sensitive subtree mirroring `after`.
    #[serde(default)]
    pub after_sensitive: Option<serde_json::Value>,
    /// Attribute paths that force a replacement.
    #[serde(default)]
    pub replace_paths: Vec<serde_json::Value>,
}

/// A resource with its module path resolved.
#[derive(Clone, Copy)]
pub struct FlatResource<'a> {
    /// Module address; `None` at the root.
    pub module_path: Option<&'a str>,
    /// The resource itself.
    pub resource: &'a StateResource,
}

/// Recursively flatten a values tree into module-qualified resources.
#[must_use]
pub fn flatten_modules(values: &Values) -> Vec<FlatResource<'_>> {
    let mut out = Vec::new();
    flatten_module(None, &values.root_module, &mut out);
    out
}

fn flatten_module<'a>(path: Option<&'a str>, module: &'a Module, out: &mut Vec<FlatResource<'a>>) {
    let path = module.address.as_deref().or(path);
    for resource in &module.resources {
        out.push(FlatResource {
            module_path: path,
            resource,
        });
    }
    for child in &module.child_modules {
        flatten_module(path, child, out);
    }
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("format_version", &self.format_version)
            .field("terraform_version", &self.terraform_version)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("version", &self.version)
            .field("terraform_version", &self.terraform_version)
            .field("serial", &self.serial)
            .field("format_version", &self.format_version)
            .finish_non_exhaustive()
    }
}

macro_rules! impl_opaque_debug {
    ($type:ty, $name:literal) => {
        impl std::fmt::Debug for $type {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct($name).finish_non_exhaustive()
            }
        }
    };
}

// Raw JSON remains available through the fields, but is never recursively
// printed by Debug, including values nested inside otherwise opaque parents.
impl_opaque_debug!(Values, "Values");
impl_opaque_debug!(Module, "Module");
impl_opaque_debug!(StateResource, "StateResource");
impl_opaque_debug!(ResourceChange, "ResourceChange");
impl_opaque_debug!(Change, "Change");
impl_opaque_debug!(FlatResource<'_>, "FlatResource");
