//! `config-ssh` managed-block writer (spec 13 section (a)).
//!
//! Emits exactly one managed block delimited by the `START-LIBREDEV` /
//! `END-LIBREDEV` sentinels, split-replaced in place in the SSH config file.
//! The block records its own options as `# :key=value` lines so a later run
//! can replay them (`--use-previous-options`).

use std::ops::Range;

use anyhow::{Result, bail};
use async_trait::async_trait;
use libredev_ssh::{SSH_PORT, SSH_USER};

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
    /// Host names (workspace, and `agent.workspace.owner` for ambiguous
    /// agents) without the prefix.
    ///
    /// # Errors
    ///
    /// Propagates control-plane errors when the list cannot be fetched.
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

/// Fetches workspace/agent host names from the control plane.
pub struct ApiHosts<'a> {
    /// Client used for the workspace list.
    pub cp: &'a dyn ControlPlane,
}

#[async_trait]
impl HostSource for ApiHosts<'_> {
    async fn hosts(&self, ctx: &Context) -> Result<Vec<String>> {
        let body = remote(self.cp, ctx, "GET", "/api/v1/workspaces", None).await?;
        let rows = body
            .as_array()
            .or(body.get("workspaces").and_then(serde_json::Value::as_array))
            .or(body.get("items").and_then(serde_json::Value::as_array))
            .cloned()
            .unwrap_or_default();
        let mut hosts = Vec::new();
        for row in rows {
            let name = row.get("name").and_then(serde_json::Value::as_str);
            let owner = workspace_owner_name(&row);
            let Some(name) = name else { continue };
            hosts.push(name.to_owned());
            let agent_count = row
                .get("agents")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            if agent_count > 1
                && let (Some(owner), Some(agents)) = (
                    owner,
                    row.get("agents").and_then(serde_json::Value::as_array),
                )
            {
                for agent in agents {
                    if let Some(agent) = agent.get("name").and_then(serde_json::Value::as_str) {
                        hosts.push(format!("{agent}.{name}.{owner}"));
                    }
                }
            }
        }
        Ok(hosts)
    }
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
            lines.push(format!("Host {prefix}{host}"));
            lines.extend(root_options.iter().cloned());
            if !options.skip_proxy_command {
                lines.push(proxy_command("%h"));
            }
            lines.push(String::new());
        }
    } else {
        lines.push(format!("Host {prefix}*"));
        lines.extend(root_options.iter().cloned());
        if !options.skip_proxy_command {
            lines.push(proxy_command("%h"));
        }
        lines.push(String::new());
        lines.push(format!("Host *.{suffix}"));
        lines.extend(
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
/// (spec 13 path escaping). Ordinary paths retain their existing golden form.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '`' => out.push_str("\\`"),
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
}
