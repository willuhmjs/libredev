//! OpenTofu-backed implementation of the checkpointed provisioner session
//! contract (spec 20 section 5 and spec 06 "Internal provisioner service").
//!
//! The bridge drives `init -> parse -> plan -> show -> apply -> graph` in an
//! isolated job directory. Commands use `current_dir(job_dir)` behind a
//! per-job-dir mutex, support SIGINT-then-SIGKILL cancellation, and stream
//! redacted protocol logs. Plan and state JSON are parsed into serde models;
//! HCL variables and evaluated parameters produce JSON Schema documents with
//! `x-libredev` extensions.

mod archive;
mod bridge;
mod diff;
mod env;
mod error;
mod extract;
mod graph;
mod params;
mod provider;
mod runner;
mod tfjson;
mod version;

pub use libredev_proto as proto;
pub use libredev_provisionerd::{
    LogSink, Provisioner, ProvisionerError, ProvisionerResult, ProvisionerSession,
};

pub use archive::{ModuleArchive, create_module_archive};
pub use bridge::{ProviderBundle, TerraformBridge, TerraformSession};
pub use diff::{ChangeAction, ResourceDiff, render, replacements, summarize};
pub use env::{
    JobContext, ParameterValue, Transition, build_env, parameter_env_name,
    parameter_env_name_previous, running_agent_token_env_name, safe_base_env, sha256_hex,
};
pub use error::{Error, Result};
pub use extract::{
    Agent, AgentMetadata, App, Env, Extracted, MetadataItem, Prebuild, Preset, Resource, Script,
    ScriptDependency, ScriptDependencyRequirement, convert, total_daily_cost, validate_daily_cost,
    validated_total_daily_cost,
};
pub use graph::DotGraph;
pub use params::{
    FORM_TYPES, TagAnalysis, TagInputs, TemplateVariable, analyze_workspace_tags,
    find_evaluated_parameters, parameter_schema, parse_variables, rich_parameter,
    tag_referenced_inputs, variable_schema,
};
pub use provider::{
    cli_config_contents, is_valid_version, materialize, preseed_lockfile, provider_binary_path,
};
pub use runner::{
    CANCEL_GRACE, CancelToken, PLAN_FILENAME, REDACTED, RunOpts, RunOutput, Runner, STATE_FILENAME,
    argv_apply, argv_graph_plan, argv_graph_state, argv_init, argv_init_for, argv_plan,
    argv_plan_for, argv_show, argv_show_state, argv_version, redact,
};
pub use tfjson::{
    Change, FlatResource, Module, PLAN_FORMAT_VERSION, Plan, ResourceChange, State, StateResource,
    Values, flatten_modules,
};
pub use version::{
    CliVersion, Product, ResolvedBinary, check_floor, detect_text, discover, discover_from_env,
    floor_for, parse_version_json, probe,
};
