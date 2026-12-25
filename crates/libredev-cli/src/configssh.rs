//! `config-ssh` managed-block writer (spec 13 section (a)).
//!
//! Emits exactly one managed block delimited by the `START-LIBREDEV` /
//! `END-LIBREDEV` sentinels, split-replaced in place in the SSH config file.
//! The block records its own options as `# :key=value` lines so a later run
//! can replay them (`--use-previous-options`).

use std::ops::Range;

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use libredev_server::meta::{
    SshConfigResponse, filter_ssh_config_options, validate_hostname_prefix,
    validate_hostname_suffix, validate_ssh_config,
};
use libredev_ssh::{SSH_PORT, SSH_USER};
use serde_json::Value;

use crate::client::{ControlPlane, remote};
use crate::{Context, workspace_owner_name};

/// First line of the managed block.
pub const START_SENTINEL: &str = "# ------------START-LIBREDEV-----------";
/// Last line of the managed block.
pub const END_SENTINEL: &str = "# ------------END-LIBREDEV-----------";

/// Wait policy for the `ProxyCommand`, mirroring `--wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Default)]
pub enum WaitPolicy {
    /// Wait for the agent to become ready, autostarting when required.
    #[default]
    Auto,
    /// Always wait.
    Yes,
    /// Never wait.
    No,
}

impl WaitPolicy {
    /// Wire value used in `:wait=` replay lines and `--wait=` flags.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Yes => "yes",
            Self::No => "no",
        }
    }
}

/// Everything that shapes the emitted block.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one bool per config-ssh rendering option"
)]
#[derive(Debug, Clone)]
pub struct BlockOptions {
    /// Absolute path embedded in `ProxyCommand` and `Match exec`.
    pub binary_path: std::path::PathBuf,
    /// Session/config directory passed through to the subprocess.
    pub global_config: std::path::PathBuf,
    /// Extra `--header` values replayed into the `ProxyCommand`.
    pub headers: Vec<String>,
    /// Optional `--header-command`.
    pub header_command: Option<String>,
    /// Prefix for name-based hosts (default `libredev-`).
    pub ssh_host_prefix: String,
    /// DNS suffix for mesh-based hosts (default `libredev.internal`).
    pub hostname_suffix: String,
    /// Wait policy; non-`auto` values join the `ProxyCommand`.
    pub wait: WaitPolicy,
    /// `--disable-autostart`.
    pub disable_autostart: bool,
    /// `--skip-proxy-command`: omit `ProxyCommand`/`Match exec` lines.
    pub skip_proxy_command: bool,
    /// User `-o/--ssh-option` pairs, written ahead of built-in defaults.
    pub user_options: Vec<(String, String)>,
    /// `--no-wildcard`: emit these concrete host stanzas instead of the
    /// wildcard blocks.
    pub no_wildcard: bool,
    /// Force Unix path quoting on platforms where it is not the default.
    pub force_unix_filepaths: bool,
    /// Host names (without prefix) for `--no-wildcard` stanzas.
    pub hosts: Vec<String>,
}

impl BlockOptions {
    /// Effective option replay lines: `wait`, non-default block options, then
    /// `ssh-option` per option. `ForwardAgent=no` is recorded as the implicit default even
    /// when not passed explicitly (agent forwarding is default-off; `OpenSSH`
    /// needs no line for it).
    #[must_use]
    pub fn replay_options(&self) -> Vec<(String, String)> {
        let mut pairs = vec![("wait".to_owned(), self.wait.as_str().to_owned())];
        if self.ssh_host_prefix != "libredev-" {
            pairs.push(("ssh-host-prefix".to_owned(), self.ssh_host_prefix.clone()));
        }
        if self.hostname_suffix != "libredev.internal" {
            pairs.push(("hostname-suffix".to_owned(), self.hostname_suffix.clone()));
        }
        if self.disable_autostart {
            pairs.push(("disable-autostart".to_owned(), "true".to_owned()));
        }
        if self.no_wildcard {
            pairs.push(("no-wildcard".to_owned(), "true".to_owned()));
        }
        if self.force_unix_filepaths {
            pairs.push(("force-unix-filepaths".to_owned(), "true".to_owned()));
        }
        if self.skip_proxy_command {
            pairs.push(("skip-proxy-command".to_owned(), "true".to_owned()));
        }
        for header in &self.headers {
            pairs.push(("header".to_owned(), header.clone()));
        }
        if let Some(command) = &self.header_command {
            pairs.push(("header-command".to_owned(), command.clone()));
        }
        let mut options = self.user_options.clone();
        if !options
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("ForwardAgent"))
        {
            options.push(("ForwardAgent".to_owned(), "no".to_owned()));
        }
        pairs.extend(
            options
                .into_iter()
                .map(|(k, v)| ("ssh-option".to_owned(), format!("{k}={v}"))),
        );
        pairs
    }
}

/// Where `--no-wildcard` host names come from. Implementations: the control
/// plane API, or a fixed list in tests.
#[async_trait]
pub trait HostSource: Send + Sync {
    /// Host names (workspace, and `agent.workspace.owner` for root and child
    /// agents) without the prefix.
    ///
    /// # Errors
    ///
    /// Propagates control-plane errors when the list or a required previous-start
    /// fallback cannot be fetched, and malformed list responses.
    async fn hosts(&self, ctx: &Context) -> Result<Vec<String>>;
}

/// Wildcard mode: no per-host stanzas needed.
pub struct NoHosts;

#[async_trait]
impl HostSource for NoHosts {
    async fn hosts(&self, _ctx: &Context) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// The agent roster carried by start resources. `agent_count` describes the
/// wire roster (including devcontainer children and names that cannot safely
/// be rendered); `names` contains the sorted, SSH-safe names used for stanzas.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct AgentRoster {
    names: Vec<String>,
    agent_count: usize,
}

/// A workspace/owner/agent component is deliberately narrower than a general
/// DNS name. In particular, dots are not accepted here: the SSH target grammar
/// uses them as delimiters between agent, workspace, and owner.
fn valid_host_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Devcontainer labels can contain underscores and uppercase letters. Keep
/// those valid names, but reject SSH syntax and ambiguous repeated dashes.
fn valid_agent_name(value: &str) -> bool {
    valid_host_component(value) && !value.contains("--")
}

fn valid_workspace_hostname(value: &str) -> bool {
    valid_host_component(value) && validate_hostname_suffix(value).is_ok()
}

fn agent_hostname(agent: &str, workspace: &str, owner: &str) -> Option<String> {
    if !valid_agent_name(agent)
        || !valid_host_component(workspace)
        || !valid_host_component(owner)
    {
        return None;
    }
    let hostname = format!("{agent}.{workspace}.{owner}");
    if hostname.len() > 255 || validate_hostname_suffix(&hostname).is_err() {
        return None;
    }
    Some(hostname)
}

/// Extract agents from start resources in the mounted `BuildView` shape.
/// Missing resource transitions are accepted for older projections, but an
/// explicit stop/delete transition is never treated as a start roster.
fn start_agent_roster(resources: Option<&Value>) -> AgentRoster {
    let resources = resources.and_then(|resources| {
        resources
            .as_array()
            .or_else(|| resources.get("resources").and_then(Value::as_array))
            .or_else(|| resources.get("items").and_then(Value::as_array))
    });
    let Some(resources) = resources else {
        return AgentRoster::default();
    };
    let mut roster = AgentRoster::default();
    for resource in resources {
        if resource
            .get("transition")
            .is_some_and(|transition| transition.as_str() != Some("start"))
        {
            continue;
        }
        let Some(agents) = resource.get("agents").and_then(Value::as_array) else {
            continue;
        };
        for agent in agents {
            roster.agent_count += 1;
            if let Some(name) = agent
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| valid_agent_name(name))
            {
                roster.names.push(name.to_owned());
            }
        }
    }
    roster.names.sort();
    roster
}

/// Read the latest build's roster. Stop/delete builds deliberately have no
/// start roster, even if a projection happens to include their resources.
fn build_agent_roster(build: Option<&Value>) -> AgentRoster {
    let Some(build) = build.filter(|build| build.is_object()) else {
        return AgentRoster::default();
    };
    if matches!(
        build.get("transition").and_then(Value::as_str),
        Some("stop") | Some("delete")
    ) {
        return AgentRoster::default();
    }
    start_agent_roster(build.get("resources"))
}

fn workspace_rows(body: &Value) -> Result<Vec<Value>> {
    if let Some(rows) = body
        .as_array()
        .or_else(|| body.get("workspaces").and_then(Value::as_array))
        .or_else(|| body.get("items").and_then(Value::as_array))
    {
        return Ok(rows.clone());
    }
    bail!("malformed workspaces response: expected an array, workspaces, or items")
}

fn build_rows(body: &Value) -> Result<&[Value]> {
    if let Some(rows) = body.as_array() {
        return Ok(rows);
    }
    for key in ["items", "builds"] {
        if let Some(rows) = body.get(key).and_then(Value::as_array) {
            return Ok(rows);
        }
    }
    bail!("malformed workspace build history response: expected an array or items")
}

fn encode_component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Maximum history pages consulted for one agentless workspace. The mounted
/// route normally needs one request; the cap covers compatible paged APIs.
const MAX_BUILD_HISTORY_PAGES: usize = 4;

/// Find the most recent successful start at or before the workspace snapshot.
/// The mounted build-list route is newest-first and returns a bare array. A
/// page envelope is also accepted for compatible control planes, but cursor
/// traversal is capped so a malformed server cannot cause an unbounded loop.
async fn previous_start_agents(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &Value,
) -> Result<AgentRoster> {
    let Some(workspace_id) = workspace
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
    else {
        return Ok(AgentRoster::default());
    };
    let Some(latest_build) = workspace
        .get("latest_build")
        .filter(|build| build.is_object())
    else {
        return Ok(AgentRoster::default());
    };
    let latest_number = latest_build.get("build_number").and_then(Value::as_i64);
    let latest_version = latest_build
        .get("template_version_id")
        .and_then(Value::as_str);
    let base_path = format!(
        "/api/v1/workspaces/{}/builds",
        encode_component(workspace_id)
    );
    let mut path = base_path.clone();
    let mut seen_cursors = std::collections::BTreeSet::new();

    for page_index in 0..MAX_BUILD_HISTORY_PAGES {
        let body = remote(cp, ctx, "GET", &path, None)
            .await
            .with_context(|| {
                format!("could not fetch build history for workspace {workspace_id}")
            })?;
        let rows = build_rows(&body)?;
        let candidate = rows
            .iter()
            .filter(|build| {
                if build.get("transition").and_then(Value::as_str) != Some("start")
                    || build
                        .get("job")
                        .and_then(|job| job.get("status"))
                        .and_then(Value::as_str)
                        != Some("succeeded")
                {
                    return false;
                }
                match (
                    latest_number,
                    build.get("build_number").and_then(Value::as_i64),
                ) {
                    (Some(latest), Some(candidate)) => candidate <= latest,
                    // Without a candidate number we cannot prove that it is not
                    // newer than the workspace snapshot.
                    (Some(_), None) => false,
                    _ => true,
                }
            })
            .max_by_key(|build| {
                build
                    .get("build_number")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MIN)
            });
        let Some(build) = candidate.cloned() else {
            let Some(cursor) = body
                .get("next_cursor")
                .and_then(Value::as_str)
                .filter(|cursor| !cursor.is_empty())
            else {
                return Ok(AgentRoster::default());
            };
            if page_index + 1 == MAX_BUILD_HISTORY_PAGES {
                bail!("workspace build history exceeded the bounded page limit");
            }
            if !seen_cursors.insert(cursor.to_owned()) {
                bail!("workspace build history returned a repeated pagination cursor");
            }
            path = format!("{base_path}?after={}", encode_component(cursor));
            continue;
        };

        // Resources from a different template version cannot reliably describe
        // the agents that will exist when this workspace starts again.
        if let Some(latest_version) = latest_version
            && build.get("template_version_id").and_then(Value::as_str)
                != Some(latest_version)
        {
            return Ok(AgentRoster::default());
        }

        let embedded = match build.get("resources") {
            Some(resources) if resources.is_array() => Some(resources.clone()),
            Some(Value::Null) | None => None,
            Some(_) => bail!("workspace build history returned malformed resources"),
        };
        if let Some(resources) = &embedded {
            let roster = start_agent_roster(Some(resources));
            if roster.agent_count > 0 {
                return Ok(roster);
            }
        }

        // List projections may omit resources, or include an explicit empty
        // array. In either case the selected build's resources endpoint is the
        // authoritative fan-out for this fallback.
        let build_id = build
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| anyhow!("successful start build carries no id"))?;
        let resources = remote(
            cp,
            ctx,
            "GET",
            &format!("/api/v1/builds/{}/resources", encode_component(build_id)),
            None,
        )
        .await
        .with_context(|| {
            format!("could not fetch resources for start build {build_id}")
        })?;
        return Ok(start_agent_roster(Some(&resources)));
    }
    Ok(AgentRoster::default())
}

/// Build the stanzas for one workspace without ever interpolating an unsafe
/// server-supplied name. The bare workspace remains available for compatibility;
/// agent-qualified stanzas make multiple root agents and child agents explicit.
fn workspace_hosts(row: &Value, agents: AgentRoster) -> Vec<String> {
    let Some(name) = row.get("name").and_then(Value::as_str) else {
        return Vec::new();
    };
    if !valid_workspace_hostname(name) {
        return Vec::new();
    }
    let mut hosts = vec![name.to_owned()];
    if agents.agent_count == 0 {
        return hosts;
    }
    let Some(owner) = workspace_owner_name(row)
        .filter(|owner| valid_host_component(owner))
    else {
        return hosts;
    };
    for agent in agents.names {
        if let Some(hostname) = agent_hostname(&agent, name, owner) {
            hosts.push(hostname);
        }
    }
    hosts
}

/// Fetches workspace/agent host names from the control plane.
pub struct ApiHosts<'a> {
    /// Client used for the workspace list and previous-start fallback.
    pub cp: &'a dyn ControlPlane,
}

#[async_trait]
impl HostSource for ApiHosts<'_> {
    async fn hosts(&self, ctx: &Context) -> Result<Vec<String>> {
        let body = remote(self.cp, ctx, "GET", "/api/v1/workspaces", None).await?;
        let rows = workspace_rows(&body)?;
        let mut hosts = Vec::new();
        for row in rows {
            let Some(name) = row.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !valid_workspace_hostname(name) {
                continue;
            }
            let latest = build_agent_roster(row.get("latest_build"));
            let has_agent_owner = workspace_owner_name(&row)
                .is_some_and(|owner| valid_host_component(owner));
            let agents = if latest.agent_count == 0 && has_agent_owner {
                previous_start_agents(self.cp, ctx, &row)
                    .await
                    .with_context(|| {
                        format!("could not resolve previous start agents for {name}")
                    })?
            } else {
                latest
            };
            // `workspace_hosts` uses the actual nested roster count. It
            // includes children, so a root plus a devcontainer child is not
            // mistaken for a single-agent workspace.
            hosts.extend(workspace_hosts(&row, agents));
        }
        Ok(hosts)
    }
}

/// Fetch and validate deployment SSH settings before they can influence a
/// local configuration. The request is read-only; no option is applied here.
///
/// # Errors
/// Propagates transport/API errors and rejects malformed or unsafe responses.
pub async fn fetch_deployment_ssh(
    cp: &dyn ControlPlane,
    ctx: &Context,
) -> Result<SshConfigResponse> {
    let body = remote(cp, ctx, "GET", "/api/v1/deployment/ssh", None).await?;
    let response: SshConfigResponse = serde_json::from_value(body)
        .map_err(|error| anyhow!("invalid deployment SSH response: {error}"))?;
    validate_ssh_config(&response)
        .map_err(|error| anyhow!("invalid deployment SSH response: {error}"))?;
    Ok(response)
}

/// Merge deployment SSH settings into an existing block without implicitly
/// granting agent forwarding. `ssh_host_prefix_explicit` and
/// `hostname_suffix_explicit` distinguish a user flag/replay value from an
/// unset value. A `ForwardAgent=yes` already present in `user_options` is an
/// explicit user/previous-run choice and therefore wins without another
/// consent check; otherwise deployment `ForwardAgent=yes` requires
/// `forward_agent_consent`.
///
/// # Errors
/// Returns an error for unsafe hostnames/options or malformed user options.
/// The returned dropped keys are warning metadata, never rendered values.
pub fn merge_block_options(
    options: &BlockOptions,
    deployment: &SshConfigResponse,
    ssh_host_prefix_explicit: bool,
    hostname_suffix_explicit: bool,
    forward_agent_consent: bool,
) -> Result<(BlockOptions, Vec<String>)> {
    validate_block_options(options)?;
    validate_ssh_config(deployment)
        .map_err(|error| anyhow!("invalid deployment SSH response: {error}"))?;

    let hostname_prefix = if ssh_host_prefix_explicit {
        options.ssh_host_prefix.clone()
    } else {
        deployment.hostname_prefix.clone()
    };
    let hostname_suffix = if hostname_suffix_explicit {
        options.hostname_suffix.clone()
    } else {
        deployment.hostname_suffix.clone()
    };
    validate_hostname_prefix(&hostname_prefix).map_err(|error| anyhow!(error))?;
    validate_hostname_suffix(&hostname_suffix).map_err(|error| anyhow!(error))?;

    for (key, value) in &options.user_options {
        validate_user_option(key, value)?;
    }
    let (deployment_options, mut dropped) =
        filter_ssh_config_options(&deployment.ssh_config_options)
            .map_err(|error| anyhow!("invalid deployment SSH response: {error}"))?;
    let mut user_options = options.user_options.clone();
    for (key, value) in deployment_options {
        if user_options
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(&key))
        {
            continue;
        }
        if key.eq_ignore_ascii_case("ForwardAgent")
            && value.eq_ignore_ascii_case("yes")
            && !forward_agent_consent
        {
            dropped.push(key);
            continue;
        }
        user_options.push((key, value));
    }
    dropped.sort();
    let mut merged = options.clone();
    merged.ssh_host_prefix = hostname_prefix;
    merged.hostname_suffix = hostname_suffix;
    merged.user_options = user_options;
    validate_block_options(&merged)?;
    Ok((merged, dropped))
}

fn validate_user_option(key: &str, value: &str) -> Result<()> {
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        bail!("invalid SSH option name {key:?}");
    }
    if value.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
        bail!("SSH option {key:?} must not contain newline or NUL characters");
    }
    Ok(())
}

/// Validate all values that would be rendered into the managed block.
///
/// # Errors
/// Returns an error instead of allowing SSH config or shell syntax injection.
pub fn validate_block_options(options: &BlockOptions) -> Result<()> {
    validate_hostname_prefix(&options.ssh_host_prefix).map_err(|error| anyhow!(error))?;
    validate_hostname_suffix(&options.hostname_suffix).map_err(|error| anyhow!(error))?;
    for (key, value) in &options.user_options {
        validate_user_option(key, value)?;
    }
    for host in &options.hosts {
        if host.is_empty() {
            bail!("workspace hostname must not be empty");
        }
        validate_hostname_suffix(host)
            .map_err(|error| anyhow!("invalid workspace hostname {host:?}: {error}"))?;
    }
    for value in options.headers.iter().chain(options.header_command.iter()) {
        if value.chars().any(|ch| matches!(ch, '\0' | '\r' | '\n')) {
            bail!(
                "--header and --header-command values must not contain NUL or newline characters in SSH config"
            );
        }
    }
    Ok(())
}

/// Render only after validating the complete block. Existing callers with
/// trusted legacy values can continue using [`render_block`]; new config-ssh
/// integration should use this fallible form before writing a file.
///
/// # Errors
/// Returns a validation error without producing a block.
pub fn try_render_block(options: &BlockOptions) -> Result<String> {
    validate_block_options(options)?;
    Ok(render_block(options))
}

/// Render the complete managed block, terminated with a newline. The output
/// is golden-tested against spec 13 section (a).
#[must_use]
pub fn render_block(options: &BlockOptions) -> String {
    let binary = quote(&options.binary_path.display().to_string());
    let config = quote(&options.global_config.display().to_string());
    let prefix = &options.ssh_host_prefix;
    let suffix = &options.hostname_suffix;

    let mut lines: Vec<String> = vec![
        START_SENTINEL.to_owned(),
        "# This section is managed by libredev. DO NOT EDIT.".to_owned(),
        "#".to_owned(),
        "# You should not hand-edit this section unless you are removing it, all".to_owned(),
        "# changes will be lost when running \"libredev config-ssh\".".to_owned(),
        "#".to_owned(),
        "# Last config-ssh options:".to_owned(),
    ];
    for (key, value) in options.replay_options() {
        lines.push(format!("# :{key}={value}"));
    }
    lines.push("#".to_owned());

    let mut root_options: Vec<String> = Vec::new();
    for (key, value) in &options.user_options {
        root_options.push(format!("\t{key}={value}"));
    }
    root_options.extend(
        [
            "ConnectTimeout=0".to_owned(),
            "StrictHostKeyChecking=no".to_owned(),
            "UserKnownHostsFile=/dev/null".to_owned(),
            "LogLevel ERROR".to_owned(),
            format!("User={SSH_USER}"),
            format!("Port={SSH_PORT}"),
        ]
        .map(|o| format!("\t{o}")),
    );

    let proxy_flags = proxy_flags(options);
    let proxy_command = |target: &str| {
        format!("\tProxyCommand {binary} --global-config {config} {proxy_flags} {target}")
    };

    if options.no_wildcard {
        for host in &options.hosts {
            let hostname = if !prefix.is_empty() {
                format!("{prefix}{host}")
            } else if !suffix.is_empty() {
                format!("{host}.{suffix}")
            } else {
                host.clone()
            };
            lines.push(format!("Host {hostname}"));
            lines.extend(root_options.iter().cloned());
            if !options.skip_proxy_command {
                let flags = if prefix.is_empty() && !suffix.is_empty() {
                    proxy_flags_suffix(options)
                } else {
                    proxy_flags.clone()
                };
                lines.push(format!(
                    "\tProxyCommand {binary} --global-config {config} {flags} %h"
                ));
            }
            lines.push(String::new());
        }
    } else {
        if !prefix.is_empty() {
            lines.push(format!("Host {prefix}*"));
            lines.extend(root_options.iter().cloned());
            if !options.skip_proxy_command {
                lines.push(proxy_command("%h"));
            }
            lines.push(String::new());
        }
        if !suffix.is_empty() {
            lines.push(format!("Host *.{suffix}"));
            // Deployment/user options apply to suffix hosts too. OpenSSH uses
            // the first obtained value, so user options precede built-ins.
            lines.extend(root_options.iter().cloned());
            if !options.skip_proxy_command {
                // Keep the authorized control-plane tunnel as the portable fallback
                // on every OpenSSH version. A negated Match !exec stanza is rejected
                // by some clients and is only an optional direct-mesh optimization.
                let suffix_flags = proxy_flags_suffix(options);
                lines.push(format!(
                    "\tProxyCommand {binary} --global-config {config} {suffix_flags} %h"
                ));
            }
        }
    }
    lines.push(END_SENTINEL.to_owned());
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn proxy_flags(options: &BlockOptions) -> String {
    build_proxy_flags(options, |options| {
        format!("--ssh-host-prefix {}", options.ssh_host_prefix)
    })
}

fn proxy_flags_suffix(options: &BlockOptions) -> String {
    build_proxy_flags(options, |options| {
        format!("--hostname-suffix {}", options.hostname_suffix)
    })
}

fn build_proxy_flags(
    options: &BlockOptions,
    target_flag: impl Fn(&BlockOptions) -> String,
) -> String {
    let mut flags = vec!["ssh".to_owned(), "--stdio".to_owned(), target_flag(options)];
    for header in &options.headers {
        flags.push(format!("--header {}", quote(header)));
    }
    if let Some(command) = &options.header_command {
        flags.push(format!("--header-command {}", quote(command)));
    }
    if options.wait != WaitPolicy::Auto {
        flags.push(format!("--wait={}", options.wait.as_str()));
    }
    if options.disable_autostart {
        flags.push("--disable-autostart=true".to_owned());
    }
    flags.join(" ")
}

/// Quote one argument for embedding in `ProxyCommand`/`Match exec`: always
/// double-quoted, with every character special to the executing shell escaped
/// (spec 13 path escaping). OpenSSH percent tokens are doubled so a command or
/// path containing `%` reaches the CLI literally instead of being expanded by
/// ssh. Ordinary paths retain their existing golden form.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '`' => out.push_str("\\`"),
            '%' => out.push_str("%%"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Split-replace the managed block inside `existing` ssh config text. One
/// block only; content outside the sentinels is preserved byte-for-byte.
///
/// # Errors
///
/// When sentinels are unbalanced, reversed, or define duplicate blocks.
pub fn replace_block(existing: &str, block: &str) -> Result<String> {
    let Some(range) = managed_block_range(existing)? else {
        if existing.is_empty() {
            return Ok(block.to_owned());
        }
        let mut out = existing.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(block);
        return Ok(out);
    };

    let mut out = String::with_capacity(existing.len() + block.len());
    out.push_str(&existing[..range.start]);
    out.push_str(block);
    if !block.ends_with('\n') && range.end < existing.len() {
        out.push('\n');
    }
    out.push_str(&existing[range.end..]);
    Ok(out)
}

fn managed_block_range(text: &str) -> Result<Option<Range<usize>>> {
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let line_end = offset + line.len();
        match line.trim_end() {
            START_SENTINEL => starts.push(offset),
            END_SENTINEL => ends.push((offset, line_end)),
            _ => {}
        }
        offset = line_end;
    }

    if starts.len() > 1 || ends.len() > 1 {
        bail!("ssh config has duplicate libredev managed blocks; remove the duplicates manually");
    }
    match (starts.first(), ends.first()) {
        (None, None) => Ok(None),
        (Some(start), Some((end_start, end))) if start < end_start => Ok(Some(*start..*end)),
        (Some(_), Some(_)) => {
            bail!(
                "ssh config has END-LIBREDEV before START-LIBREDEV; repair the managed block manually"
            )
        }
        _ => bail!("ssh config has an unbalanced libredev managed block; repair it manually"),
    }
}

/// Parse `# :key=value` replay lines out of one existing managed block
/// (`--use-previous-options`).
///
/// # Errors
///
/// When the managed block is unbalanced, reversed, or duplicated.
pub fn parse_previous_options(text: &str) -> Result<Vec<(String, String)>> {
    let Some(range) = managed_block_range(text)? else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::new();
    for line in text[range].lines() {
        if let Some(rest) = line.trim_start().strip_prefix("# :")
            && let Some((key, value)) = rest.split_once('=')
        {
            pairs.push((key.to_owned(), value.to_owned()));
        }
    }
    Ok(pairs)
}

pub(crate) fn has_rendered_option(text: &str, key: &str, value: &str) -> Result<bool> {
    let Some(range) = managed_block_range(text)? else {
        return Ok(false);
    };
    let expected = format!("{key}={value}");
    Ok(text[range]
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(&expected)))
}

/// `Include <path>` line handling: ensure exactly one include line for
/// `path` at the top of `existing`, returning the updated text.
#[must_use]
pub fn ensure_include(existing: &str, path: &str) -> String {
    let needle = format!("Include {path}");
    if existing.lines().any(|line| {
        let line = line.trim();
        line.find(char::is_whitespace).is_some_and(|index| {
            line[..index].eq_ignore_ascii_case("include") && line[index..].trim() == path
        })
    }) {
        return existing.to_owned();
    }
    if existing.is_empty() {
        return format!("{needle}\n");
    }
    let mut out = format!("{needle}\n\n");
    out.push_str(existing);
    out
}

/// Resolve the `--no-wildcard` host list; wildcard mode needs none.
///
/// # Errors
///
/// Propagates host-lookup failures, and errors when `--no-wildcard` is set
/// but the deployment lists no workspaces.
pub async fn resolve_hosts(
    source: &dyn HostSource,
    ctx: &Context,
    no_wildcard: bool,
) -> Result<Vec<String>> {
    if no_wildcard {
        let hosts = source.hosts(ctx).await?;
        if hosts.is_empty() {
            bail!("--no-wildcard was set but the deployment lists no workspaces");
        }
        return Ok(hosts);
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use serde_json::{Value, json};

    #[derive(Default)]
    struct FakeControlPlane {
        responses: std::collections::BTreeMap<String, Value>,
        requests: std::sync::Mutex<Vec<String>>,
    }

    impl FakeControlPlane {
        fn new(responses: impl IntoIterator<Item = (String, Value)>) -> Self {
            Self {
                responses: responses.into_iter().collect(),
                requests: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().expect("request log").clone()
        }
    }

    #[async_trait::async_trait]
    impl ControlPlane for FakeControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            method: &str,
            path: &str,
            _body: Option<Value>,
        ) -> std::result::Result<Value, crate::client::ClientError> {
            self.requests
                .lock()
                .expect("request log")
                .push(format!("{method} {path}"));
            self.responses.get(path).cloned().ok_or_else(|| {
                crate::client::ClientError::Api {
                    status: 404,
                    message: format!("no fake response mounted for {path}"),
                }
            })
        }
    }

    fn host_context() -> Context {
        let dir = PathBuf::from("/tmp/opencode/configssh-hosts-test");
        Context {
            url: Some(url::Url::parse("https://example.invalid").expect("test URL")),
            token: None,
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: None,
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.clone(),
            store: crate::session::SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        }
    }

    fn options() -> BlockOptions {
        BlockOptions {
            binary_path: PathBuf::from("/usr/local/bin/libredev"),
            global_config: PathBuf::from("/Users/me/.libredev"),
            headers: Vec::new(),
            header_command: None,
            ssh_host_prefix: "libredev-".to_owned(),
            hostname_suffix: "libredev.internal".to_owned(),
            wait: WaitPolicy::Auto,
            disable_autostart: false,
            skip_proxy_command: false,
            user_options: Vec::new(),
            no_wildcard: false,
            force_unix_filepaths: false,
            hosts: Vec::new(),
        }
    }

    #[test]
    fn block_matches_spec_sentinels_and_shape() {
        let block = render_block(&options());
        assert!(block.starts_with(START_SENTINEL));
        assert!(block.ends_with(&format!("{END_SENTINEL}\n")));
        assert!(
            block
            .contains("Host libredev-*\n\tConnectTimeout=0\n\tStrictHostKeyChecking=no\n\tUserKnownHostsFile=/dev/null\n\tLogLevel ERROR\n\tUser=coder\n\tPort=2222\n\tProxyCommand \"/usr/local/bin/libredev\" --global-config \"/Users/me/.libredev\" ssh --stdio --ssh-host-prefix libredev- %h\n"),
            "block: {block}"
        );
        assert!(block.contains("Host *.libredev.internal\n"));
        assert!(block.contains("Host *.libredev.internal\n\tConnectTimeout=0\n\tStrictHostKeyChecking=no\n\tUserKnownHostsFile=/dev/null\n\tLogLevel ERROR\n\tUser=coder\n\tPort=2222\n\tProxyCommand \"/usr/local/bin/libredev\" --global-config \"/Users/me/.libredev\" ssh --stdio --hostname-suffix libredev.internal %h\n"));
        assert!(!block.contains("Match host"));
        assert!(block.contains("# :wait=auto\n# :ssh-option=ForwardAgent=no\n#\n"));
        assert_eq!(block.matches("\tUser=coder\n").count(), 2);
        assert_eq!(block.matches("\tPort=2222\n").count(), 2);
        assert!(!block.contains("IdentityFile"));
        assert!(!block.contains("IdentitiesOnly"));
    }

    #[test]
    fn replace_block_preserves_surroundings_and_replaces_in_place() {
        let block = render_block(&options());
        let merged = replace_block("Host keep-me\n  User dev\n", &block).unwrap();
        let merged = replace_block(&merged, &block).unwrap();
        let occurrences = merged.matches(START_SENTINEL).count();
        assert_eq!(occurrences, 1);
        assert!(merged.starts_with("Host keep-me\n  User dev\n\n"));
        assert!(merged.ends_with(&format!("{END_SENTINEL}\n")));

        let edited = replace_block(
            &format!("before\n{block}\nafter\n"),
            &render_block(&{
                let mut o = options();
                o.ssh_host_prefix = "ld-".to_owned();
                o
            }),
        )
        .unwrap();
        assert!(edited.contains("before\n"));
        assert!(edited.ends_with("after\n"));
        assert!(edited.contains("Host ld-*"));
        assert!(!edited.contains("Host libredev-*"));
    }

    #[test]
    fn replace_block_rejects_unbalanced_and_duplicate_sentinels() {
        assert!(replace_block(&format!("x\n{START_SENTINEL}\ny\n"), "block").is_err());
        assert!(replace_block(&format!("x\n{END_SENTINEL}\ny\n"), "block").is_err());
        let block = render_block(&options());
        let duplicate = format!("{block}{block}");
        assert!(
            replace_block(&duplicate, &block)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
        assert!(parse_previous_options(&duplicate).is_err());
    }

    #[test]
    fn replace_block_preserves_bytes_outside_managed_block() {
        let old_block = render_block(&options()).replace('\n', "\r\n");
        let prefix = "Host before\r\n\tUser me\r\n";
        let suffix = "Host after\r\n\tUser you";
        let existing = format!("{prefix}{old_block}{suffix}");
        let new_block = render_block(&{
            let mut options = options();
            options.ssh_host_prefix = "ld-".to_owned();
            options
        });
        assert_eq!(
            replace_block(&existing, &new_block).unwrap(),
            format!("{prefix}{new_block}{suffix}")
        );
    }

    #[test]
    fn previous_options_round_trip() {
        let block = render_block(&options());
        assert_eq!(
            parse_previous_options(&block).unwrap(),
            vec![
                ("wait".to_owned(), "auto".to_owned()),
                ("ssh-option".to_owned(), "ForwardAgent=no".to_owned())
            ]
        );

        let mut custom = options();
        custom.ssh_host_prefix = "ld-".to_owned();
        custom.hostname_suffix = "example.internal".to_owned();
        custom.disable_autostart = true;
        custom.force_unix_filepaths = true;
        custom.headers = vec!["x-api-key=secret".to_owned()];
        let replay = parse_previous_options(&render_block(&custom)).unwrap();
        assert!(replay.contains(&("ssh-host-prefix".to_owned(), "ld-".to_owned())));
        assert!(replay.contains(&("hostname-suffix".to_owned(), "example.internal".to_owned())));
        assert!(replay.contains(&("disable-autostart".to_owned(), "true".to_owned())));
        assert!(replay.contains(&("force-unix-filepaths".to_owned(), "true".to_owned())));
        assert!(replay.contains(&("header".to_owned(), "x-api-key=secret".to_owned())));
    }

    #[test]
    fn include_line_is_idempotent() {
        let once = ensure_include("Host a\n", "/Users/me/.ssh/libredev_config");
        assert!(once.starts_with("Include /Users/me/.ssh/libredev_config\n\nHost a\n"));
        assert_eq!(
            ensure_include(&once, "/Users/me/.ssh/libredev_config"),
            once
        );
        let existing = "  include   /Users/me/.ssh/libredev_config  \nHost a\n";
        assert_eq!(
            ensure_include(existing, "/Users/me/.ssh/libredev_config"),
            existing
        );
    }

    #[test]
    fn proxy_quoting_escapes_shell_substitutions() {
        assert_eq!(quote(r#"a$b`c\d"e"#), "\"a\\$b\\`c\\\\d\\\"e\"");
        assert_eq!(quote("printf '100%'"), "\"printf '100%%'\"");
    }

    #[test]
    fn non_auto_wait_and_headers_join_proxy_command() {
        let mut o = options();
        o.wait = WaitPolicy::Yes;
        o.disable_autostart = true;
        o.headers = vec!["x-api-key=a b".to_owned()];
        o.header_command = Some("echo tok".to_owned());
        o.user_options = vec![("ForwardAgent".to_owned(), "yes".to_owned())];
        let block = render_block(&o);
        assert!(block.contains("--header \"x-api-key=a b\" --header-command \"echo tok\" --wait=yes --disable-autostart=true %h"));
        assert!(block.contains("\tForwardAgent=yes\n\tConnectTimeout=0"));
        assert!(block.contains("# :ssh-option=ForwardAgent=yes\n"));
        assert!(!block.contains("ForwardAgent=no"));
    }

    fn deployment() -> SshConfigResponse {
        SshConfigResponse {
            hostname_prefix: "server-".to_owned(),
            hostname_suffix: "workspaces.example".to_owned(),
            ssh_config_options: std::collections::BTreeMap::from([
                ("ConnectTimeout".to_owned(), "5".to_owned()),
                ("ForwardAgent".to_owned(), "yes".to_owned()),
                ("IdentityFile".to_owned(), "/tmp/private-key".to_owned()),
            ]),
        }
    }

    #[test]
    fn deployment_options_require_forward_agent_consent() {
        let (merged, dropped) = merge_block_options(&options(), &deployment(), false, false, false)
            .expect("safe merge without consent");
        assert_eq!(merged.ssh_host_prefix, "server-");
        assert_eq!(merged.hostname_suffix, "workspaces.example");
        assert!(
            merged
                .user_options
                .contains(&("ConnectTimeout".to_owned(), "5".to_owned()))
        );
        assert!(
            !merged
                .user_options
                .iter()
                .any(|(key, _)| key == "ForwardAgent")
        );
        assert!(
            !merged
                .user_options
                .iter()
                .any(|(key, _)| key == "IdentityFile")
        );
        assert!(dropped.contains(&"ForwardAgent".to_owned()));
        assert!(dropped.contains(&"IdentityFile".to_owned()));

        let (merged, _) = merge_block_options(&options(), &deployment(), false, false, true)
            .expect("explicit consent");
        assert!(
            merged
                .user_options
                .contains(&("ForwardAgent".to_owned(), "yes".to_owned()))
        );
        let block = try_render_block(&merged).expect("render merged block");
        assert!(block.contains("Host *.workspaces.example"));
        assert!(block.contains("\tForwardAgent=yes\n"));
        assert!(block.contains("\tConnectTimeout=5\n"));
        assert!(!block.contains("IdentityFile"));
    }

    #[test]
    fn explicit_user_forward_agent_and_hostname_flags_win() {
        let mut custom = options();
        custom.ssh_host_prefix = "user-".to_owned();
        custom.hostname_suffix = "user.example".to_owned();
        custom.user_options = vec![("ForwardAgent".to_owned(), "yes".to_owned())];
        let (merged, _) = merge_block_options(&custom, &deployment(), true, true, false)
            .expect("user choices are explicit consent");
        assert_eq!(merged.ssh_host_prefix, "user-");
        assert_eq!(merged.hostname_suffix, "user.example");
        assert!(
            merged
                .user_options
                .contains(&("ForwardAgent".to_owned(), "yes".to_owned()))
        );
    }

    #[test]
    fn unsafe_deployment_values_fail_before_rendering() {
        let mut unsafe_deployment = deployment();
        unsafe_deployment.hostname_suffix = "*.example".to_owned();
        assert!(merge_block_options(&options(), &unsafe_deployment, false, false, false).is_err());
        unsafe_deployment = deployment();
        unsafe_deployment
            .ssh_config_options
            .insert("ProxyCommand".to_owned(), "id".to_owned());
        assert!(merge_block_options(&options(), &unsafe_deployment, false, false, false).is_err());

        let mut invalid = options();
        invalid.hostname_suffix = "bad\nsuffix".to_owned();
        assert!(try_render_block(&invalid).is_err());
    }

    #[test]
    fn empty_hostname_blocks_are_not_rendered_as_host_star() {
        let mut custom = options();
        custom.ssh_host_prefix.clear();
        custom.hostname_suffix.clear();
        let block = try_render_block(&custom).expect("empty blocks are valid");
        assert!(!block.contains("Host *"));
        assert!(!block.contains("Host *."));
    }

    #[tokio::test]
    async fn mounted_workspace_payload_emits_root_and_devcontainer_child() {
        let body: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/configssh_workspace_shape.json"
        ))
        .expect("mounted WorkspaceView fixture");
        let row = &body["items"][0];
        assert!(row.get("agents").is_none(), "agents are nested, not top-level");

        let roster = build_agent_roster(row.get("latest_build"));
        assert_eq!(roster.agent_count, 2, "root plus child must both count");
        let expected = vec![
            "dev".to_owned(),
            "devcontainer.dev.alice".to_owned(),
            "main.dev.alice".to_owned(),
        ];
        assert_eq!(workspace_hosts(row, roster), expected);

        let cp = FakeControlPlane::new([("/api/v1/workspaces".to_owned(), body)]);
        let hosts = ApiHosts { cp: &cp }
            .hosts(&host_context())
            .await
            .expect("mounted workspace payload");
        assert_eq!(hosts, expected);
        assert_eq!(cp.requests(), vec!["GET /api/v1/workspaces".to_owned()]);
    }

    #[tokio::test]
    async fn agentless_latest_build_uses_most_recent_successful_start() {
        let workspace = json!({
            "id": "workspace-1",
            "name": "stopped",
            "owner": { "username": "alice" },
            "latest_build": {
                "id": "stop-5",
                "build_number": 5,
                "transition": "stop",
                "template_version_id": "version-1",
                "job": { "status": "succeeded" },
                "resources": [{
                    "transition": "stop",
                    "agents": [{ "name": "ignored-stop-agent" }]
                }]
            }
        });
        let history = json!([
            {
                "id": "future-start",
                "build_number": 6,
                "transition": "start",
                "template_version_id": "version-1",
                "job": { "status": "succeeded" },
                "resources": [{ "transition": "start", "agents": [{ "name": "future" }] }]
            },
            {
                "id": "stop-5",
                "build_number": 5,
                "transition": "stop",
                "template_version_id": "version-1",
                "job": { "status": "succeeded" }
            },
            {
                "id": "failed-start",
                "build_number": 4,
                "transition": "start",
                "template_version_id": "version-1",
                "job": { "status": "failed" }
            },
            {
                "id": "previous-start",
                "build_number": 3,
                "transition": "start",
                "template_version_id": "version-1",
                "job": { "status": "succeeded" }
            },
            {
                "id": "older-start",
                "build_number": 2,
                "transition": "start",
                "template_version_id": "version-1",
                "job": { "status": "succeeded" },
                "resources": [{ "transition": "start", "agents": [{ "name": "older" }] }]
            }
        ]);
        let cp = FakeControlPlane::new([
            (
                "/api/v1/workspaces".to_owned(),
                json!({ "items": [workspace], "next_cursor": null }),
            ),
            (
                "/api/v1/workspaces/workspace-1/builds".to_owned(),
                history,
            ),
            (
                "/api/v1/builds/previous-start/resources".to_owned(),
                json!([{
                    "transition": "start",
                    "agents": [
                        { "name": "main", "parent_id": null },
                        { "name": "child", "parent_id": "root-agent" }
                    ]
                }]),
            ),
        ]);

        let hosts = ApiHosts { cp: &cp }
            .hosts(&host_context())
            .await
            .expect("previous start resources");
        assert_eq!(
            hosts,
            vec![
                "stopped".to_owned(),
                "child.stopped.alice".to_owned(),
                "main.stopped.alice".to_owned(),
            ]
        );
        assert_eq!(
            cp.requests(),
            vec![
                "GET /api/v1/workspaces".to_owned(),
                "GET /api/v1/workspaces/workspace-1/builds".to_owned(),
                "GET /api/v1/builds/previous-start/resources".to_owned(),
            ],
            "only the selected start may trigger a resource fetch"
        );
    }

    #[tokio::test]
    async fn no_successful_start_and_empty_workspace_page_are_honest() {
        let workspace = json!({
            "id": "workspace-empty",
            "name": "stopped",
            "owner": { "username": "alice" },
            "latest_build": {
                "id": "stop-2",
                "build_number": 2,
                "transition": "stop",
                "job": { "status": "succeeded" },
                "resources": []
            }
        });
        let cp = FakeControlPlane::new([
            (
                "/api/v1/workspaces".to_owned(),
                json!({ "items": [workspace] }),
            ),
            (
                "/api/v1/workspaces/workspace-empty/builds".to_owned(),
                json!([
                    { "id": "stop-2", "build_number": 2, "transition": "stop", "job": { "status": "succeeded" } },
                    { "id": "failed-1", "build_number": 1, "transition": "start", "job": { "status": "failed" } }
                ]),
            ),
        ]);
        let hosts = ApiHosts { cp: &cp }
            .hosts(&host_context())
            .await
            .expect("a workspace without agents still has its bare host");
        assert_eq!(hosts, vec!["stopped".to_owned()]);
        assert_eq!(cp.requests().len(), 2, "no resources request without a start");

        let empty = FakeControlPlane::new([(
            "/api/v1/workspaces".to_owned(),
            json!({ "items": [], "next_cursor": null }),
        )]);
        let source = ApiHosts { cp: &empty };
        let error = resolve_hosts(&source, &host_context(), true)
            .await
            .expect_err("an empty workspace page must not produce a wildcard-less empty config");
        assert!(error.to_string().contains("no workspaces"), "{error}");
    }

    #[test]
    fn unsafe_agent_names_are_skipped_and_root_agents_remain_disambiguated() {
        let row = json!({
            "name": "dev",
            "owner": { "username": "alice" },
            "latest_build": {
                "transition": "start",
                "resources": [{
                    "transition": "start",
                    "agents": [
                        { "name": "main", "parent_id": null },
                        { "name": "worker", "parent_id": null },
                        { "name": "good_agent", "parent_id": "root-agent" },
                        { "name": "bad name" },
                        { "name": "bad\nname" },
                        { "name": "bad*" },
                        { "name": "bad.name" },
                        { "name": "-bad" },
                        { "name": "bad--name" }
                    ]
                }]
            }
        });
        let roster = build_agent_roster(row.get("latest_build"));
        assert_eq!(roster.agent_count, 9);
        let hosts = workspace_hosts(&row, roster);
        assert!(hosts.contains(&"dev".to_owned()));
        assert!(hosts.contains(&"main.dev.alice".to_owned()));
        assert!(hosts.contains(&"worker.dev.alice".to_owned()));
        assert!(hosts.contains(&"good_agent.dev.alice".to_owned()));
        assert!(!hosts.iter().any(|host| host.contains("bad")));
        assert!(agent_hostname("bad\nname", "dev", "alice").is_none());
        assert!(agent_hostname("bad.name", "dev", "alice").is_none());

        let mut invalid = options();
        invalid.hosts = vec!["bad\nhost".to_owned()];
        assert!(try_render_block(&invalid).is_err());
    }

    #[tokio::test]
    async fn existing_ssh_root_ambiguity_is_preserved() {
        let cp = FakeControlPlane::new([
            (
                "/api/v1/workspaces?owner=me&name=dev&limit=2".to_owned(),
                json!({ "items": [{
                    "id": "workspace-1",
                    "name": "dev",
                    "owner_name": "alice",
                    "owner": { "id": "user-1", "username": "alice" }
                }] }),
            ),
            (
                "/api/v1/users/me".to_owned(),
                json!({ "id": "user-1", "username": "alice" }),
            ),
            (
                "/api/v1/workspaces/workspace-1".to_owned(),
                json!({
                    "id": "workspace-1",
                    "name": "dev",
                    "owner": { "id": "user-1", "username": "alice" },
                    "latest_build": { "id": "build-1" }
                }),
            ),
            (
                "/api/v1/builds/build-1/resources".to_owned(),
                json!([{ "agents": [
                    { "id": "agent-main", "name": "main", "parent_id": null },
                    { "id": "agent-worker", "name": "worker", "parent_id": null }
                ] }]),
            ),
        ]);
        let args = crate::cli::SshArgs {
            workspace: Some("dev".to_owned()),
            command: Vec::new(),
            stdio: false,
            ssh_host_prefix: None,
            hostname_suffix: None,
            wait: WaitPolicy::Auto,
            disable_autostart: false,
            tty: false,
            forward_agent: false,
            remote_forward: Vec::new(),
            env: Vec::new(),
        };
        let error = crate::ssh::run(&args, &cp, &host_context())
            .await
            .expect_err("multiple roots must remain ambiguous for a bare target");
        assert_eq!(
            cp.requests(),
            vec![
                "GET /api/v1/workspaces?owner=me&name=dev&limit=2".to_owned(),
                "GET /api/v1/users/me".to_owned(),
                "GET /api/v1/workspaces/workspace-1".to_owned(),
                "GET /api/v1/builds/build-1/resources".to_owned(),
            ],
            "the bare target must reach agent selection after bounded self resolution"
        );
        assert!(
            error.to_string().contains("multiple root agents"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn wildcard_mode_does_not_fetch_workspace_hosts() {
        let cp = FakeControlPlane::default();
        let source = ApiHosts { cp: &cp };
        let hosts = resolve_hosts(&source, &host_context(), false)
            .await
            .expect("wildcard mode needs no host lookup");
        assert!(hosts.is_empty());
        assert!(cp.requests().is_empty());
    }

    #[tokio::test]
    async fn malformed_workspace_and_bounded_history_errors_are_not_hidden() {
        let malformed = FakeControlPlane::new([(
            "/api/v1/workspaces".to_owned(),
            json!({ "message": "not a workspace page" }),
        )]);
        let error = ApiHosts { cp: &malformed }
            .hosts(&host_context())
            .await
            .expect_err("malformed workspace payloads must be errors");
        assert!(error.to_string().contains("malformed workspaces"), "{error}");

        let workspace = json!({
            "id": "workspace-paged",
            "latest_build": { "build_number": 1, "transition": "stop" }
        });
        let base = "/api/v1/workspaces/workspace-paged/builds".to_owned();
        let mut responses = vec![(
            base.clone(),
            json!({ "items": [], "next_cursor": "cursor-1" }),
        )];
        for page in 1..MAX_BUILD_HISTORY_PAGES {
            responses.push((
                format!("{base}?after=cursor-{page}"),
                json!({ "items": [], "next_cursor": format!("cursor-{}", page + 1) }),
            ));
        }
        let paged = FakeControlPlane::new(responses);
        let error = previous_start_agents(&paged, &host_context(), &workspace)
            .await
            .expect_err("a cursor chain beyond the bound must stop honestly");
        assert!(error.to_string().contains("bounded page limit"), "{error}");
        assert_eq!(paged.requests().len(), MAX_BUILD_HISTORY_PAGES);
    }
}
