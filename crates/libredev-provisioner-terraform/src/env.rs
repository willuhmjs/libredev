//! Child-environment injection (spec 20 section 2.5, renamed to the
//! `LIBREDEV_*` contract of spec 22 section 3.4).
//!
//! The child environment is the parent environment minus every `LIBREDEV_*`
//! variable and minus a fixed blocklist of `TF_*` controls, plus the explicit
//! job variables below. Parameter names are hashed because they may contain
//! characters that are illegal in environment variable names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use sha2::Digest as _;

/// Workspace build transition for the job.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Transition {
    /// Start or update the workspace.
    #[default]
    Start,
    /// Stop the workspace.
    Stop,
    /// Destroy the workspace.
    Destroy,
}

impl Transition {
    /// Wire word used in `LIBREDEV_WORKSPACE_TRANSITION`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Transition::Start => "start",
            Transition::Stop => "stop",
            Transition::Destroy => "destroy",
        }
    }
}

/// One `libredev_parameter` value for this build.
#[derive(Clone)]
pub struct ParameterValue {
    /// Parameter name as declared in `data.libredev_parameter`.
    pub name: String,
    /// Resolved value (env value beats default).
    pub value: String,
    /// Value from the previous successful build, for monotonic checks.
    pub previous: Option<String>,
    /// Sensitive parameters have their values redacted from streamed logs.
    pub sensitive: bool,
}

impl std::fmt::Debug for ParameterValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParameterValue")
            .field("name", &self.name)
            .field("sensitive", &self.sensitive)
            .field("has_previous", &self.previous.is_some())
            .finish_non_exhaustive()
    }
}

/// Everything the bridge injects into the `OpenTofu` child process.
#[derive(Clone, Default)]
pub struct JobContext {
    /// Deployment access URL (`LIBREDEV_URL` and `LIBREDEV_AGENT_URL`).
    pub url: String,
    /// Organization id used by scoped provider data sources.
    pub organization_id: String,
    /// Organization name used by scoped provider data sources.
    pub organization_name: String,
    /// Build transition.
    pub transition: Transition,
    /// Workspace name.
    pub workspace_name: String,
    /// Workspace id.
    pub workspace_id: String,
    /// Workspace build id.
    pub workspace_build_id: String,
    /// Workspace owner username.
    pub owner: String,
    /// Owner email.
    pub owner_email: String,
    /// Owner id.
    pub owner_id: String,
    /// Owner friendly name.
    pub owner_name: String,
    /// Owner group names (JSON array).
    pub owner_groups: Vec<String>,
    /// Owner login type.
    pub login_type: Option<String>,
    /// Owner SSH public key.
    pub ssh_public_key: Option<String>,
    /// Owner session token used by provider data sources.
    pub owner_session_token: Option<String>,
    /// Template id.
    pub template_id: Option<String>,
    /// Template name.
    pub template_name: Option<String>,
    /// Template version name.
    pub template_version: Option<String>,
    /// Template version id.
    pub template_version_id: Option<String>,
    /// Workspace tags supplied by the control plane.
    pub workspace_tags: BTreeMap<String, String>,
    /// Workspace is a prebuild instance (F4).
    pub is_prebuild: bool,
    /// Workspace is a claimed prebuild instance (F4).
    pub is_prebuild_claim: bool,
    /// Number of prebuild instances requested by the workspace preset.
    pub prebuild_count: u32,
    /// Plain terraform variables passed via `-var`, not env.
    pub variables: BTreeMap<String, String>,
    /// Names of plain variables whose values must be redacted.
    pub sensitive_variables: BTreeSet<String>,
    /// Rich `libredev_parameter` values, injected via hashed env names.
    pub parameters: Vec<ParameterValue>,
    /// Running agent tokens for prebuild-claim reuse: `(agent_id, token)`.
    pub running_agent_tokens: Vec<(String, String)>,
    /// CLI config file materialized by [`crate::provider`], sets
    /// `TF_CLI_CONFIG_FILE`.
    pub tf_cli_config_file: Option<PathBuf>,
    /// Emit `TF_LOG=JSON` structured logs.
    pub verbose: bool,
}

impl std::fmt::Debug for JobContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobContext")
            .field("transition", &self.transition)
            .field("workspace_id", &self.workspace_id)
            .field("template_id", &self.template_id)
            .field("parameters_len", &self.parameters.len())
            .field("verbose", &self.verbose)
            .finish_non_exhaustive()
    }
}

/// Parent-environment variables that must never leak into the child.
pub const BLOCKED_TF_ENV: &[&str] = &[
    "TF_LOG",
    "TF_LOG_PATH",
    "TF_INPUT",
    "TF_DATA_DIR",
    "TF_WORKSPACE",
    "TF_IN_AUTOMATION",
    "TF_REGISTRY_DISCOVERY_RETRY",
    "TF_REGISTRY_CLIENT_TIMEOUT",
    "TF_CLI_CONFIG_FILE",
    "TF_PLUGIN_CACHE_DIR",
    "TF_APPEND_USER_AGENT",
    "TF_REATTACH_PROVIDERS",
    "TF_PLUGIN_MAGIC_COOKIE",
    "CHECKPOINT_DISABLE",
];

/// Lowercase hex SHA-256 of `input`, the hash form used in env names.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    hex::encode(sha2::Sha256::digest(input.as_bytes()))
}

/// `LIBREDEV_PARAMETER_<sha256hex(name)>` for a parameter name.
#[must_use]
pub fn parameter_env_name(name: &str) -> String {
    format!("LIBREDEV_PARAMETER_{}", sha256_hex(name))
}

/// `LIBREDEV_PARAMETER_PREVIOUS_<sha256hex(name)>` for monotonic checks.
#[must_use]
pub fn parameter_env_name_previous(name: &str) -> String {
    format!("LIBREDEV_PARAMETER_PREVIOUS_{}", sha256_hex(name))
}

/// `LIBREDEV_RUNNING_WORKSPACE_AGENT_TOKEN_<sha256hex(agent_id)>`.
#[must_use]
pub fn running_agent_token_env_name(agent_id: &str) -> String {
    format!(
        "LIBREDEV_RUNNING_WORKSPACE_AGENT_TOKEN_{}",
        sha256_hex(agent_id)
    )
}

/// Parent environment minus `LIBREDEV_*` and blocked `TF_*` variables.
/// `LIBREDEV_AGENT_SCRIPT_*` is the one allowlisted prefix: the provider
/// renders `libredev_agent.init_script` from it (spec 20 section 5.5) and
/// nothing else consumes it, so a trusted daemon host supplying it is the
/// intended injection path.
///
/// The blanket `LIBREDEV_*` strip is also the credential boundary for
/// devcontainer children (spec 38 section 4): a `LIBREDEV_AGENT_TOKEN` or
/// `LIBREDEV_WORKSPACE_AGENT_NAME` inherited from the daemon host process
/// never reaches the terraform child or the container's exec environment.
/// Child credentials are minted by the controller per start and travel only
/// through the injection exec, never through this environment.
#[must_use]
pub fn safe_base_env(parent: &[(String, String)]) -> Vec<(String, String)> {
    parent
        .iter()
        .filter(|(k, _)| k.starts_with("LIBREDEV_AGENT_SCRIPT_") || !k.starts_with("LIBREDEV_"))
        .filter(|(k, _)| !BLOCKED_TF_ENV.contains(&k.as_str()))
        .cloned()
        .collect()
}

impl JobContext {
    /// Full child environment, sorted by key for determinism.
    #[must_use]
    pub fn build_env(&self) -> Vec<(String, String)> {
        let mut env = safe_base_env(&std::env::vars().collect::<Vec<(String, String)>>());
        env.extend(self.job_env());
        env.sort();
        env
    }

    /// The explicit job variables only (testable without process env).
    #[must_use]
    pub fn job_env(&self) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = Vec::new();
        env.push(("TF_IN_AUTOMATION".into(), "1".into()));
        env.push(("TF_INPUT".into(), "0".into()));
        if self.verbose {
            env.push(("TF_LOG".into(), "JSON".into()));
        }
        if let Some(cfg) = &self.tf_cli_config_file {
            env.push(("TF_CLI_CONFIG_FILE".into(), cfg.display().to_string()));
        }
        env.push(("LIBREDEV_URL".into(), self.url.clone()));
        env.push(("LIBREDEV_AGENT_URL".into(), self.url.clone()));
        env.push((
            "LIBREDEV_ORGANIZATION_ID".into(),
            self.organization_id.clone(),
        ));
        env.push((
            "LIBREDEV_ORGANIZATION_NAME".into(),
            self.organization_name.clone(),
        ));
        env.push((
            "LIBREDEV_WORKSPACE_TRANSITION".into(),
            self.transition.as_str().into(),
        ));
        env.push((
            "LIBREDEV_WORKSPACE_NAME".into(),
            self.workspace_name.clone(),
        ));
        env.push(("LIBREDEV_WORKSPACE_ID".into(), self.workspace_id.clone()));
        env.push((
            "LIBREDEV_WORKSPACE_BUILD_ID".into(),
            self.workspace_build_id.clone(),
        ));
        env.push(("LIBREDEV_WORKSPACE_OWNER".into(), self.owner.clone()));
        env.push((
            "LIBREDEV_WORKSPACE_OWNER_EMAIL".into(),
            self.owner_email.clone(),
        ));
        env.push(("LIBREDEV_WORKSPACE_OWNER_ID".into(), self.owner_id.clone()));
        env.push((
            "LIBREDEV_WORKSPACE_OWNER_NAME".into(),
            self.owner_name.clone(),
        ));
        env.push((
            "LIBREDEV_WORKSPACE_OWNER_GROUPS".into(),
            serde_json_to_string(&self.owner_groups),
        ));
        if let Some(v) = &self.login_type {
            env.push(("LIBREDEV_WORKSPACE_OWNER_LOGIN_TYPE".into(), v.clone()));
        }
        if let Some(v) = &self.ssh_public_key {
            env.push(("LIBREDEV_WORKSPACE_OWNER_SSH_PUBLIC_KEY".into(), v.clone()));
        }
        if let Some(v) = &self.owner_session_token {
            env.push(("LIBREDEV_WORKSPACE_OWNER_SESSION_TOKEN".into(), v.clone()));
        }
        if let Some(v) = &self.template_id {
            env.push(("LIBREDEV_WORKSPACE_TEMPLATE_ID".into(), v.clone()));
        }
        if let Some(v) = &self.template_name {
            env.push(("LIBREDEV_WORKSPACE_TEMPLATE_NAME".into(), v.clone()));
        }
        if let Some(v) = &self.template_version {
            env.push(("LIBREDEV_WORKSPACE_TEMPLATE_VERSION".into(), v.clone()));
        }
        if let Some(v) = &self.template_version_id {
            env.push(("LIBREDEV_WORKSPACE_TEMPLATE_VERSION_ID".into(), v.clone()));
        }
        env.push((
            "LIBREDEV_WORKSPACE_TAGS".into(),
            serde_json_to_string(&self.workspace_tags),
        ));
        if self.is_prebuild {
            env.push(("LIBREDEV_WORKSPACE_IS_PREBUILD".into(), "true".into()));
        }
        if self.is_prebuild_claim {
            env.push(("LIBREDEV_WORKSPACE_IS_PREBUILD_CLAIM".into(), "true".into()));
        }
        env.push((
            "LIBREDEV_WORKSPACE_PREBUILD_COUNT".into(),
            self.prebuild_count.to_string(),
        ));
        for (agent_id, token) in &self.running_agent_tokens {
            env.push((running_agent_token_env_name(agent_id), token.clone()));
        }
        for p in &self.parameters {
            env.push((parameter_env_name(&p.name), p.value.clone()));
            if let Some(prev) = &p.previous {
                env.push((parameter_env_name_previous(&p.name), prev.clone()));
            }
        }
        env
    }

    /// Values that must never appear in streamed logs.
    #[must_use]
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets: Vec<String> = self
            .parameters
            .iter()
            .filter(|p| p.sensitive)
            .map(|p| p.value.clone())
            .chain(self.owner_session_token.clone())
            .chain(self.ssh_public_key.clone())
            .chain(
                self.variables
                    .iter()
                    .filter(|(name, _)| self.sensitive_variables.contains(*name))
                    .map(|(_, value)| value.clone()),
            )
            .chain(
                self.running_agent_tokens
                    .iter()
                    .map(|(_, token)| token.clone()),
            )
            .collect();
        secrets.extend(
            self.parameters
                .iter()
                .filter(|p| p.sensitive)
                .filter_map(|p| p.previous.clone()),
        );
        secrets
    }

    /// Child environment from a caller-supplied parent environment (used in
    /// tests and by the bridge).
    #[must_use]
    pub fn build_env_from(&self, parent: &[(String, String)]) -> Vec<(String, String)> {
        let mut env = safe_base_env(parent);
        env.extend(self.job_env());
        env.sort();
        env
    }
}

fn serde_json_to_string<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "[]".to_string())
}

/// Free-function alias of [`JobContext::build_env`] for symmetry with
/// [`safe_base_env`].
#[must_use]
pub fn build_env(ctx: &JobContext, parent: &[(String, String)]) -> Vec<(String, String)> {
    ctx.build_env_from(parent)
}
