//! Deployment statistics and client-side SSH configuration payloads.
//!
//! These are deliberately aggregate/read-only DTOs.  In particular, the stats
//! projection never contains workspace names, user names, connection logs, or
//! credentials.  Nullable telemetry means "not observed", not zero.

use std::collections::BTreeMap;

use crate::wire_enum;
use serde::{Deserialize, Serialize};

/// A point-in-time deployment statistics response (`GET /deployment/stats`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeploymentStats {
    /// Start of the telemetry window. Current workspace state is not windowed.
    pub aggregated_from: chrono::DateTime<chrono::Utc>,
    /// Time at which this on-demand projection was collected.
    pub collected_at: chrono::DateTime<chrono::Utc>,
    /// There is no background cache in this implementation; the next read is
    /// the next update, so this equals `collected_at`.
    pub next_update_at: chrono::DateTime<chrono::Utc>,
    pub workspaces: WorkspaceDeploymentStats,
    pub session_count: SessionCountDeploymentStats,
    /// True when at least one source was present but incomplete or malformed.
    #[serde(default)]
    pub degraded: bool,
    /// Stable, non-sensitive degradation identifiers.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Workspace lifecycle rollup and the telemetry that is actually recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceDeploymentStats {
    /// Compatibility rollup: no latest build or a pending latest job.
    pub pending: i64,
    /// Compatibility rollup: starting, stopping, deleting, or canceling.
    pub building: i64,
    pub running: i64,
    pub failed: i64,
    pub stopped: i64,
    /// Counts for every derived workspace status, including statuses not in
    /// the compatibility rollup above. Keys use the workspace wire enum.
    #[serde(default)]
    pub status_counts: BTreeMap<String, i64>,
    /// Percentiles of positive agent-reported median latency samples. Null
    /// when no such sample exists; zero is never invented.
    pub connection_latency_ms: WorkspaceConnectionLatencyMs,
    /// Sum of recorded connection-log receive bytes. Null when no sample has
    /// a receive-byte value. Agent lifetime counters are not summed because
    /// they are not interval deltas.
    #[serde(default)]
    pub rx_bytes: Option<i64>,
    /// Sum of recorded connection-log transmit bytes. Null when no sample has
    /// a transmit-byte value.
    #[serde(default)]
    pub tx_bytes: Option<i64>,
    /// True when some connection rows lack either traffic counter. The sums
    /// then describe only the available samples and must not be read as a
    /// deployment-wide total.
    #[serde(default)]
    pub traffic_partial: bool,
}

/// Connection latency percentiles, with an explicit unknown value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspaceConnectionLatencyMs {
    #[serde(default)]
    pub p50: Option<f64>,
    #[serde(default)]
    pub p95: Option<f64>,
}

/// Session facts from connection logs and the latest agent app-session gauges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SessionCountDeploymentStats {
    /// Current app-session gauges from the latest recent report per agent.
    /// Keys are validated `host:port` labels, never arbitrary agent text.
    #[serde(default)]
    pub apps: BTreeMap<String, SessionCountApp>,
    /// Connection-log events in the aggregation window by transport method.
    #[serde(default)]
    pub ssh: i64,
    #[serde(default)]
    pub reconnecting_pty: i64,
    #[serde(default)]
    pub workspace_app: i64,
    #[serde(default)]
    pub port_forwarding: i64,
    #[serde(default)]
    pub tunnel: i64,
    /// Total connection-log events in the window (not a live gauge).
    #[serde(default)]
    pub total: i64,
}

/// One safe app-session gauge. `family` and `icon` are null because the
/// agent's host:port label does not establish an application family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SessionCountApp {
    pub count: i64,
    pub display_name: String,
    #[serde(default)]
    pub family: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
}

/// Server-driven SSH settings (`GET /deployment/ssh`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SshConfigResponse {
    /// Deprecated compatibility prefix. New clients should prefer the suffix.
    pub hostname_prefix: String,
    /// Literal suffix used in `Host *.suffix` and ProxyCommand hostname
    /// parsing. Empty disables suffix stanzas.
    pub hostname_suffix: String,
    /// Deployment options. Clients must still apply their strict allowlist;
    /// receiving this map is not consent to write every option.
    #[serde(default)]
    pub ssh_config_options: BTreeMap<String, String>,
}

wire_enum! {
    /// Browser-safe health for one region. `unknown` means the deployment did
    /// not invent a probe result for a remote region.
    RegionHealthStatus { Ok, Warning, Error }
}

/// Secret-free health projection for one region. Warning entries are stable
/// codes, not arbitrary probe detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegionHealth {
    pub status: RegionHealthStatus,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub connected_peers: Option<u64>,
    #[serde(default)]
    pub expected_peers: Option<u64>,
}

/// One browser-safe relay region and its public app coordinates. Empty URL
/// strings and a null `subdomain_app_url` mean that form is unavailable; the
/// server withholds credential-bearing URLs rather than sanitizing them into
/// a different value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Region {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub icon_url: String,
    pub healthy: bool,
    pub path_app_url: String,
    pub wildcard_hostname: String,
    pub subdomain_app_url: Option<String>,
    /// Custom token handlers available only for the embedded region.
    #[serde(default)]
    pub token_handler_allowlist: Vec<String>,
    pub code: String,
    pub health: RegionHealth,
}

/// `GET /regions` response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegionsResponse {
    pub regions: Vec<Region>,
}

wire_enum! {
    /// Connection state of one node in the live mesh coordinator.
    CoordinatorNodeStatus { Live, Lost }
}

/// One node in the read-only coordinator debug snapshot. The closed DTO
/// deliberately has no protobuf node fields: public keys, sequence numbers,
/// relay tokens, and session proof material never cross this boundary.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CoordinatorDebugNode {
    pub node_id: uuid::Uuid,
    pub status: CoordinatorNodeStatus,
    /// Endpoint presentation only. The server removes userinfo, query,
    /// fragment, and path data and replaces values it cannot prove safe.
    pub endpoints: Vec<String>,
}

impl std::fmt::Debug for CoordinatorDebugNode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Endpoint strings are operationally sensitive and a client must not
        // become a logging side channel even for a malformed upstream payload.
        formatter
            .debug_struct("CoordinatorDebugNode")
            .field("node_id", &self.node_id)
            .field("status", &self.status)
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

/// One authorized source/destination pair currently tracked by the
/// coordinator. These are authorization facts, not an active data-flow gauge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CoordinatorDebugTunnel {
    pub source_node_id: uuid::Uuid,
    pub destination_node_id: uuid::Uuid,
}

/// Secret-free coordinator topology returned by `GET /debug/coordinator`.
/// An available empty mesh is `nodes: []` and `tunnels: []`; disabled or
/// unwired coordinators answer `503 UNAVAILABLE` instead of this DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CoordinatorDebugSnapshot {
    pub nodes: Vec<CoordinatorDebugNode>,
    pub tunnels: Vec<CoordinatorDebugTunnel>,
}

/// One explicitly allow-listed deployment option. A redacted option always
/// has a null value on the wire, regardless of whether a secret was configured.
/// This DTO is a projection, not a serialized server configuration object.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeploymentOption {
    pub name: String,
    #[serde(rename = "type")]
    pub value_type: String,
    pub value: serde_json::Value,
    pub description: String,
    pub redacted: bool,
}

impl std::fmt::Debug for DeploymentOption {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Configuration values are not generally safe to log, even when a
        // particular option is currently non-sensitive. Keep Debug useful
        // without making a logging call a second secret-exposure channel.
        formatter
            .debug_struct("DeploymentOption")
            .field("name", &self.name)
            .field("value_type", &self.value_type)
            .field("value", &"<redacted>")
            .field("description", &self.description)
            .field("redacted", &self.redacted)
            .finish()
    }
}

/// Read-only, secret-safe deployment configuration view (`GET
/// /deployment/config`). `config` and `options` contain only the server's
/// explicit allow-list; sensitive entries have null values and `redacted:
/// true`. No full deployment configuration is serialized by this type.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeploymentConfig {
    pub read_only: bool,
    pub config: BTreeMap<String, serde_json::Value>,
    pub options: Vec<DeploymentOption>,
}

impl std::fmt::Debug for DeploymentConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // As with DeploymentOption, never let Debug become a side channel for
        // configuration values. The structured fields remain available to
        // callers that need the safe projection.
        let config = self
            .config
            .keys()
            .map(|name| (name, "<redacted>"))
            .collect::<BTreeMap<_, _>>();
        formatter
            .debug_struct("DeploymentConfig")
            .field("read_only", &self.read_only)
            .field("config", &config)
            .field("options", &self.options)
            .finish()
    }
}

impl DeploymentConfig {
    /// Read one projected boolean option, treating absence (a server older
    /// than the option) as `false` — every projected boolean here has a
    /// `false` default that keeps pre-option behavior. Malformed values
    /// (null, strings, numbers, containers) also read as `false`: only an
    /// actual JSON `true` enables a policy, so a bad projection fails closed.
    fn boolean_option(&self, name: &str) -> bool {
        self.config
            .get(name)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    }

    /// Whether the deployment refuses non-browser workspace connections
    /// (raw SSH tunnel, TCP port forward, non-session terminal tickets,
    /// desktop SSH transports). Absent means an older server: false.
    #[must_use]
    pub fn browser_only(&self) -> bool {
        self.boolean_option("browser_only")
    }

    /// Whether the owner role's site-wide workspace `connect` privilege is
    /// removed. Workspace owners and explicitly granted roles keep their own
    /// access regardless. Absent means an older server: false.
    #[must_use]
    pub fn disable_owner_role_workspace_execution(&self) -> bool {
        self.boolean_option("disable_owner_role_workspace_execution")
    }
}

/// Validate a deployment hostname prefix before it is rendered into an SSH
/// config. Empty is allowed (it disables the prefix block).
///
/// # Errors
/// Returns a non-sensitive validation message for unsafe or non-ASCII input.
pub fn validate_hostname_prefix(prefix: &str) -> Result<(), String> {
    validate_hostname_characters(prefix, "prefix")
}

/// Validate a deployment hostname suffix before it is rendered into an SSH
/// config. Empty is allowed (it disables the suffix block).
///
/// # Errors
/// Returns a non-sensitive validation message for unsafe or non-ASCII input.
pub fn validate_hostname_suffix(suffix: &str) -> Result<(), String> {
    if suffix.starts_with('.') {
        return Err("workspace hostname suffix must not start with a leading dot".to_owned());
    }
    validate_hostname_characters(suffix, "suffix")
}

fn validate_hostname_characters(value: &str, kind: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    let mut chars = value.chars();
    if chars.next().is_some_and(|first| first == '-') {
        return Err(format!("workspace hostname {kind} must not start with '-'"));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "workspace hostname {kind} must contain only ASCII letters, digits, '.', '-' and '_'"
        ));
    }
    Ok(())
}

/// Options which can execute commands, load libraries, escape the managed
/// block, or override its ProxyCommand.
const REJECTED_SSH_CONFIG_OPTIONS: &[&str] = &[
    "host",
    "match",
    "include",
    "proxycommand",
    "localcommand",
    "permitlocalcommand",
    "remotecommand",
    "knownhostscommand",
    "pkcs11provider",
    "securitykeyprovider",
    "smartcarddevice",
    "xauthlocation",
    "proxyjump",
];

/// Strict connection-option allowlist used by config-ssh. Values are compared
/// case-insensitively, as OpenSSH option names are.
pub const ALLOWED_SSH_CONFIG_OPTIONS: &[&str] = &[
    "addressfamily",
    "batchmode",
    "bindaddress",
    "bindinterface",
    "casignaturealgorithms",
    "challengeresponseauthentication",
    "channeltimeout",
    "checkhostip",
    "ciphers",
    "clearallforwardings",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "controlmaster",
    "controlpersist",
    "escapechar",
    "exitonforwardfailure",
    "fingerprinthash",
    "hashknownhosts",
    "hostbasedacceptedalgorithms",
    "hostkeyalgorithms",
    "identitiesonly",
    "ipqos",
    "kbdinteractiveauthentication",
    "kbdinteractivedevices",
    "kexalgorithms",
    "loglevel",
    "logverbose",
    "macs",
    "nohostauthenticationforlocalhost",
    "numberofpasswordprompts",
    "obscurekeystroketiming",
    "passwordauthentication",
    "port",
    "preferredauthentications",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "pubkeyauthentication",
    "rekeylimit",
    "requesttty",
    "requiredrsasize",
    "serveralivecountmax",
    "serveraliveinterval",
    "syslogfacility",
    "tcpkeepalive",
    "verifyhostkeydns",
    "visualhostkey",
];

/// Validate one deployment-provided option's syntax and dangerous directives.
/// This does not grant permission to write it; call
/// [`filter_ssh_config_options`] as well.
///
/// # Errors
/// Returns a validation message without echoing a secret-bearing value.
pub fn validate_ssh_config_option(key: &str, value: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("ssh config option key must not be empty".to_owned());
    }
    if !key.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err("ssh config option key contains invalid characters".to_owned());
    }
    if REJECTED_SSH_CONFIG_OPTIONS
        .iter()
        .any(|rejected| key.eq_ignore_ascii_case(rejected))
    {
        return Err(format!(
            "ssh config option {key:?} can execute code, load libraries, or override managed SSH settings"
        ));
    }
    if value.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
        return Err(format!(
            "ssh config option {key:?} must not contain newline or NUL characters"
        ));
    }
    Ok(())
}

/// Validate the complete SSH response before a client uses it.
///
/// # Errors
/// Returns the first deterministic validation error.
pub fn validate_ssh_config(response: &SshConfigResponse) -> Result<(), String> {
    validate_hostname_prefix(&response.hostname_prefix)?;
    validate_hostname_suffix(&response.hostname_suffix)?;
    for (key, value) in &response.ssh_config_options {
        validate_ssh_config_option(key, value)?;
    }
    Ok(())
}

fn accepted_checked_option(key: &str, value: &str) -> bool {
    if key.eq_ignore_ascii_case("forwardagent") {
        return value.eq_ignore_ascii_case("yes") || value.eq_ignore_ascii_case("no");
    }
    if key.eq_ignore_ascii_case("setenv") {
        return value.split(' ').all(|pair| {
            pair.find('=').is_some_and(|index| index > 0)
                && !pair
                    .chars()
                    .any(|ch| matches!(ch, '"' | '\'' | '\\' | '#' | '$' | '%') || ch.is_control())
        });
    }
    false
}

/// Split deployment options into the strict config-ssh allowlist and a sorted
/// list of dropped keys. Unsafe syntax/directives are errors rather than
/// silently ignored. Case-variant duplicates are all dropped.
///
/// # Errors
/// Returns an error when any option fails [`validate_ssh_config_option`].
pub fn filter_ssh_config_options(
    options: &BTreeMap<String, String>,
) -> Result<(BTreeMap<String, String>, Vec<String>), String> {
    let mut lowercase_counts = BTreeMap::<String, usize>::new();
    for key in options.keys() {
        validate_ssh_config_option(key, &options[key])?;
        *lowercase_counts
            .entry(key.to_ascii_lowercase())
            .or_default() += 1;
    }
    let mut allowed = BTreeMap::new();
    let mut dropped = Vec::new();
    for (key, value) in options {
        let lowercase = key.to_ascii_lowercase();
        let accepted = ALLOWED_SSH_CONFIG_OPTIONS
            .iter()
            .any(|candidate| lowercase == *candidate)
            || accepted_checked_option(&lowercase, value);
        if !accepted || lowercase_counts.get(&lowercase).copied().unwrap_or(0) > 1 {
            dropped.push(key.clone());
        } else {
            allowed.insert(key.clone(), value.clone());
        }
    }
    dropped.sort();
    Ok((allowed, dropped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostnames_reject_shell_and_glob_injection() {
        for value in ["*", "?.example", "bad suffix", "bad\nsuffix", "-bad", "éx"] {
            assert!(validate_hostname_suffix(value).is_err(), "{value:?}");
            assert!(validate_hostname_prefix(value).is_err(), "{value:?}");
        }
        assert!(validate_hostname_suffix(".example").is_err());
        assert!(validate_hostname_suffix("workspaces.example").is_ok());
        assert!(validate_hostname_prefix("libredev-").is_ok());
        assert!(validate_hostname_suffix("").is_ok());
    }

    #[test]
    fn deployment_options_are_filtered_and_dangerous_options_fail() {
        let options = BTreeMap::from([
            ("ConnectTimeout".to_owned(), "5".to_owned()),
            ("ForwardAgent".to_owned(), "yes".to_owned()),
            ("SetEnv".to_owned(), "FOO=bar BAZ=qux".to_owned()),
            ("IdentityFile".to_owned(), "/tmp/key".to_owned()),
        ]);
        let (allowed, dropped) = filter_ssh_config_options(&options).expect("valid options");
        assert!(allowed.contains_key("ConnectTimeout"));
        assert!(allowed.contains_key("ForwardAgent"));
        assert!(allowed.contains_key("SetEnv"));
        assert_eq!(dropped, vec!["IdentityFile"]);

        let dangerous = BTreeMap::from([("ProxyCommand".to_owned(), "id".to_owned())]);
        assert!(filter_ssh_config_options(&dangerous).is_err());
        let multiline = BTreeMap::from([("LogLevel".to_owned(), "ERROR\nHost *".to_owned())]);
        assert!(filter_ssh_config_options(&multiline).is_err());
    }

    #[test]
    fn case_variant_duplicates_are_dropped() {
        let options = BTreeMap::from([
            ("LogLevel".to_owned(), "ERROR".to_owned()),
            ("loglevel".to_owned(), "DEBUG".to_owned()),
        ]);
        let (allowed, dropped) = filter_ssh_config_options(&options).expect("valid options");
        assert!(allowed.is_empty());
        assert_eq!(dropped.len(), 2);
    }

    fn config_with(name: &str, value: serde_json::Value) -> DeploymentConfig {
        DeploymentConfig {
            read_only: false,
            config: BTreeMap::from([(name.to_owned(), value)]),
            options: Vec::new(),
        }
    }

    #[test]
    fn boolean_option_only_true_enables_and_every_other_value_fails_closed() {
        assert!(config_with("opt", serde_json::json!(true)).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::json!(false)).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::Value::Null).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::json!("true")).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::json!(1)).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::json!(0)).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::json!([true])).boolean_option("opt"));
        assert!(!config_with("opt", serde_json::json!({ "v": true })).boolean_option("opt"));
        // Absence (older server predating the option) means false.
        let empty = DeploymentConfig {
            read_only: false,
            config: BTreeMap::new(),
            options: Vec::new(),
        };
        assert!(!empty.boolean_option("opt"));
    }

    #[test]
    fn public_boolean_readers_follow_the_option_values() {
        let enabled = config_with(
            "browser_only",
            serde_json::json!(true),
        );
        assert!(enabled.browser_only());
        assert!(!enabled.disable_owner_role_workspace_execution());

        let enabled_other = config_with(
            "disable_owner_role_workspace_execution",
            serde_json::json!(true),
        );
        assert!(enabled_other.disable_owner_role_workspace_execution());
        assert!(!enabled_other.browser_only());

        for malformed in [
            serde_json::json!(false),
            serde_json::Value::Null,
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            let shown = format!("{malformed:?}");
            let reader_only = config_with("browser_only", malformed.clone()).browser_only();
            let owner_execution = config_with(
                "disable_owner_role_workspace_execution",
                malformed,
            )
            .disable_owner_role_workspace_execution();
            assert!(!reader_only, "{shown} must not enable browser_only");
            assert!(
                !owner_execution,
                "{shown} must not disable owner role workspace execution"
            );
        }
    }
}
