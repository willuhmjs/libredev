//! Hand-rolled Docker Engine control client per DECISION-B-DOCKER-2026-12-20:
//! HTTP/1.1 over the unix socket only, pinned `/v1.44` path prefix, no
//! version negotiation, no new dependencies (raw `tokio` unix streams speak
//! the request bytes directly).
//!
//! This is the server-side home of the control plane: spec 38 section 14
//! assigns the only Docker client in the system to the server process, and
//! this module is the ported mechanism the devcontainer controller drives.
//! The agent crate keeps only the child-side bootstrap contract.
//!
//! The surface is deliberately an allow-list ([`endpoint_allowed`]): ping,
//! build-time pull-by-reference, container create/start/stop/delete/inspect/
//! wait/logs, the label-filtered container list the reconcile sweep needs,
//! archive upload and download, exec create/start/inspect. The daemon host
//! is resolved `configured override` -> `DOCKER_HOST` ->
//! `/var/run/docker.sock` (DECISION-B; unix endpoints only).
//!
//! [`DockerTransport`] is the test seam: unit tests drive [`DockerClient`]
//! with an in-memory fake, and one end-to-end test drives [`UnixTransport`]
//! against an in-process `UnixListener` answering fixed JSON (the DECISION-B
//! fake-daemon pattern). Nothing here needs a live daemon; a real-daemon
//! check, if ever added, must stay `#[ignore]`d.
//!
//! Error mapping for the controller: [`DockerError::Unreachable`] is the
//! `LDC01` class (daemon socket down or missing); any [`DockerError::Api`]
//! is the `LDC02` class holding the daemon message tail. Registry policy
//! (`LDC03`) is the controller's job in front of [`DockerClient::pull_image`],
//! because the allow-list is deployment configuration.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::mux::{MuxDecoder, MuxStream};

/// Pinned Engine API prefix (DECISION-B: matches the compose fixture engine;
/// older engines are a recorded limitation).
pub const API_PREFIX: &str = "/v1.44";
/// Fallback socket path when neither `devcontainers_docker_host` nor
/// `DOCKER_HOST` is set.
pub const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";
/// Environment variable consulted when no explicit socket is configured.
pub const DOCKER_HOST_ENV: &str = "DOCKER_HOST";
/// Default stop grace in seconds (spec 38 section 3 deletion ordering).
pub const DEFAULT_STOP_GRACE_SECONDS: u32 = 10;

/// In-container agent binary path the controller uploads and execs
/// (spec 38 section 3 steps 5 and 7). Mirrors the agent crate's
/// `devcontainer::bootstrap::AGENT_BINARY_PATH`; the two copies are the
/// same contract and must stay in lock step.
pub const AGENT_BINARY_PATH: &str = "/usr/local/lib/libredev/libredev_agent";
/// Control plane URL environment input (spec 38 section 4). Mirrors the
/// agent crate's bootstrap contract.
pub const ENV_URL: &str = "LIBREDEV_AGENT_URL";
/// Bootstrap (or build-scoped) token environment input (spec 38 section 4).
pub const ENV_TOKEN: &str = "LIBREDEV_AGENT_TOKEN";
/// Transport-posture input the agent requires when the deployment endpoint
/// is plain http (spec 38 section 4; mirrors `config.rs` in the agent crate).
pub const ENV_ALLOW_INSECURE: &str = "LIBREDEV_AGENT_ALLOW_INSECURE";

/// Failure classes. `message` strings are actionable: the socket path names
/// `LDC01`, the daemon message tail names `LDC02` (spec 38 section 16).
#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    /// The daemon socket is absent or refuses connections (`LDC01` class).
    #[error(
        "docker daemon is not reachable at {socket} ({message}); mount the socket or set devcontainers_docker_host"
    )]
    Unreachable { socket: String, message: String },
    /// A non-unix daemon endpoint (DECISION-B: out of scope; ops can expose a
    /// local socket proxy).
    #[error("unsupported DOCKER_HOST {0}: only unix sockets are supported")]
    UnsupportedHost(String),
    /// The daemon answered with a non-success status, or the pull stream
    /// carried an error object (`LDC02`/`LDC03` class).
    #[error("docker api {status} for {path}: {message}")]
    Api {
        status: u16,
        path: String,
        message: String,
    },
    /// The request is outside the pinned endpoint allow-list (programming
    /// error, never operator state).
    #[error("docker client policy: {0}")]
    Policy(&'static str),
    /// The response bytes violated HTTP framing or the expected JSON shape.
    #[error("docker response could not be parsed: {0}")]
    Invalid(String),
    /// Socket-level transport failure after connect.
    #[error("docker transport: {0}")]
    Transport(String),
}

impl DockerError {
    /// `LDC01` class: the health report and management freeze key on this.
    #[must_use]
    pub fn is_daemon_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable { .. })
    }

    /// The HTTP status when the failure came from a daemon answer.
    #[must_use]
    pub fn api_status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// Resolve the daemon socket: explicit configured value wins, then
/// `DOCKER_HOST`, then the default (DECISION-B and spec 38 section 6).
///
/// # Errors
///
/// Returns [`DockerError::UnsupportedHost`] for non-unix endpoints.
pub fn resolve_socket_path(
    configured: Option<&str>,
    docker_host: Option<&str>,
) -> Result<PathBuf, DockerError> {
    let candidate = configured
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| docker_host.map(str::trim).filter(|value| !value.is_empty()));
    match candidate {
        None => Ok(PathBuf::from(DEFAULT_DOCKER_SOCKET)),
        Some(raw) => parse_docker_host(raw),
    }
}

/// Parse one `DOCKER_HOST`-style value: `unix:///path`, a bare path, and
/// nothing else.
///
/// # Errors
///
/// Returns [`DockerError::UnsupportedHost`] for `tcp://`, `ssh://`, `fd://`,
/// or any other scheme.
pub fn parse_docker_host(raw: &str) -> Result<PathBuf, DockerError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("unix://") {
        if rest.is_empty() {
            return Err(DockerError::UnsupportedHost(trimmed.to_owned()));
        }
        return Ok(PathBuf::from(rest));
    }
    if trimmed.contains("://") || trimmed.is_empty() {
        return Err(DockerError::UnsupportedHost(trimmed.to_owned()));
    }
    Ok(PathBuf::from(trimmed))
}

/// Endpoint allow-list (spec 38 section 14: "everything the controller can do
/// is visible in the client module's diff"). `path` must carry the pinned
/// `/v1.44` prefix; query strings are ignored for matching.
///
/// The recorded extension over the frozen agent-side mechanism is
/// `GET /containers/json`: the reconcile sweep (spec 38 section 3, orphan
/// reaping) and the parent-container lookup are impossible without a
/// listing. It is read-only and the client only calls it with a label
/// filter, so the delegated surface stays "containers the server owns".
#[must_use]
pub fn endpoint_allowed(method: &str, path: &str) -> bool {
    let Some(stripped) = path.strip_prefix(API_PREFIX) else {
        return false;
    };
    let route = stripped.split_once('?').map_or(stripped, |(head, _)| head);
    let segments: Vec<&str> = route
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let method = method.to_ascii_uppercase();
    match segments.as_slice() {
        ["_ping"] => matches!(method.as_str(), "GET" | "HEAD"),
        ["containers" | "images", "create"] => method == "POST",
        ["containers", "json"] => method == "GET",
        ["containers", id, action] => {
            !id.is_empty()
                && match *action {
                    "start" | "stop" | "wait" | "exec" => method == "POST",
                    "json" => method == "GET",
                    "logs" => matches!(method.as_str(), "GET" | "HEAD"),
                    "archive" => matches!(method.as_str(), "GET" | "HEAD" | "PUT"),
                    _ => false,
                }
        }
        // Remove is `DELETE /containers/{id}` (no `/delete` suffix - see
        // `remove_container`). `"json"` stays excluded: the listing route
        // above is GET-only.
        ["containers", id] => *id != "json" && method == "DELETE",
        ["exec", id, action] => {
            !id.is_empty()
                && match *action {
                    "start" => method == "POST",
                    "json" => method == "GET",
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Percent-encode one path or query value, keeping the Docker-safe subset
/// (`A-Za-z0-9-._~/:@`).
#[must_use]
pub fn encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'/'
            | b':'
            | b'@' => out.push(byte as char),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Registry host of an image reference for allow/deny policy matching
/// (spec 38 section 6). References without an explicit host are Docker Hub.
#[must_use]
pub fn registry_host(reference: &str) -> &str {
    // Docker's rule: a leading path segment is a registry host only when it
    // contains a dot or a colon AND is followed by a slash. Without a slash
    // the token is `image:tag`, not `host:port`.
    match reference.split_once('/') {
        Some((first, _rest)) if first.contains('.') || first.contains(':') => first,
        _ => "docker.io",
    }
}

/// Normalize one configured registry entry (lowercase, no scheme, no
/// trailing slash, Docker Hub aliases folded) so config spellings match
/// [`registry_host`] output.
#[must_use]
pub fn normalize_registry(entry: &str) -> String {
    let trimmed = entry
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    match trimmed.as_str() {
        "registry-1.docker.io" | "index.docker.io" => "docker.io".to_owned(),
        other => other.to_owned(),
    }
}

/// Registry policy check for one image reference: the denylist wins, and an
/// empty allowlist denies everything (spec 38 section 6, fail-closed).
///
/// # Errors
///
/// Returns [`RegistryViolation`] naming the reference when policy refuses it;
/// the controller maps that to `LDC03` and the `pull_denied` audit row.
pub fn registry_policy(
    reference: &str,
    allowlist: &[String],
    denylist: &[String],
) -> Result<(), RegistryViolation> {
    let host = normalize_registry(registry_host(reference));
    let denied = denylist
        .iter()
        .map(|entry| normalize_registry(entry))
        .any(|entry| !entry.is_empty() && entry == host);
    if denied {
        return Err(RegistryViolation {
            reference: reference.to_owned(),
            registry: host,
        });
    }
    let allowed = allowlist
        .iter()
        .map(|entry| normalize_registry(entry))
        .any(|entry| !entry.is_empty() && entry == host);
    if allowed {
        Ok(())
    } else {
        Err(RegistryViolation {
            reference: reference.to_owned(),
            registry: host,
        })
    }
}

/// A pull refused by registry policy; the daemon was never contacted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("registry {registry} is not permitted for image {reference}")]
pub struct RegistryViolation {
    pub reference: String,
    pub registry: String,
}

/// What pins an image reference: a mutable tag or an immutable digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImageSelector {
    Tag(String),
    Digest(String),
}

/// Split an image reference into (repository, selector). A reference with no
/// tag or digest has `None` here; pull requests default it to `latest`.
#[must_use]
pub fn split_image_reference(reference: &str) -> (String, Option<ImageSelector>) {
    if let Some((repository, digest)) = reference.split_once('@') {
        return (
            repository.to_owned(),
            Some(ImageSelector::Digest(digest.to_owned())),
        );
    }
    let last_slash = reference.rfind('/');
    if let Some(colon) = reference.rfind(':')
        && last_slash.is_none_or(|slash| colon > slash)
    {
        let tag = &reference[colon + 1..];
        if !tag.is_empty() {
            return (
                reference[..colon].to_owned(),
                Some(ImageSelector::Tag(tag.to_owned())),
            );
        }
    }
    (reference.to_owned(), None)
}

/// Build the child agent exec environment exactly as spec 38 sections 4 and 9
/// define it: the config's `containerEnv` minus scrubbed names, plus the
/// bootstrap variables. `containerEnv` may not override the two bootstrap
/// variables, and nothing from the parent process is carried. A plain-http
/// endpoint additionally rides `LIBREDEV_AGENT_ALLOW_INSECURE=1`: the env is
/// built from scratch, so the transport posture the endpoint itself declares
/// (issuing an http access URL is an explicit deployment choice) must be
/// re-asserted or the agent's https default (LDC10) refuses the dial the
/// parent already made (observed live: exit 2 on every injection).
///
/// This is the controller-side mirror of the agent crate's
/// `devcontainer::bootstrap::exec_bootstrap_env`; the two copies are the same
/// contract and must stay in lock step.
///
/// The returned `KEY=VALUE` strings are sorted by name for stable audits and
/// tests.
#[must_use]
pub fn exec_bootstrap_env(
    container_env: &[(String, String)],
    url: &str,
    token: &str,
) -> Vec<String> {
    let mut env: BTreeMap<String, String> = container_env
        .iter()
        .filter(|(name, _)| {
            !is_container_bound_scrubbed(name) && name != ENV_URL && name != ENV_TOKEN
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    env.insert(ENV_URL.to_owned(), url.to_owned());
    env.insert(ENV_TOKEN.to_owned(), token.to_owned());
    if url.starts_with("http://") {
        env.insert(ENV_ALLOW_INSECURE.to_owned(), "1".to_owned());
    }
    env.into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect()
}

/// Mesh wiring for a child agent exec (spec 08 membership, spec 37 dial).
/// The port matches the deployment's agent mesh listen convention; the
/// server reaches the child over the shared workspace network, which is
/// why the endpoint is the child's own network address rather than a
/// container name.
pub const CHILD_MESH_LISTEN: &str = "0.0.0.0:9090";
const CHILD_MESH_PORT: u16 = 9090;

/// Append the child's mesh membership variables to an exec env. The
/// advertised endpoint is the child's address on the shared workspace
/// network (preferred) or any attached network carrying one; with no
/// routable address the child stays off the mesh and terminal dials keep
/// answering the honest 503.
#[must_use]
pub fn with_child_mesh_env(mut env: Vec<String>, inspect: &ContainerInspect) -> Vec<String> {
    let Some(ip) = inspect
        .network_settings
        .networks
        .get("libredev-workspaces")
        .or_else(|| {
            inspect
                .network_settings
                .networks
                .values()
                .find(|attachment| !attachment.ip_address.is_empty())
        })
        .map(|attachment| attachment.ip_address.as_str())
        .filter(|ip| !ip.is_empty())
    else {
        return env;
    };
    env.push("LIBREDEV_AGENT_MESH=1".to_owned());
    env.push(format!("LIBREDEV_AGENT_MESH_LISTEN={CHILD_MESH_LISTEN}"));
    env.push(format!(
        "LIBREDEV_AGENT_MESH_ENDPOINTS={ip}:{CHILD_MESH_PORT}"
    ));
    env
}

/// Names the controller must remove from any config-provided environment
/// before it reaches a container (spec 38 section 4): `DOCKER_*`,
/// `LIBREDEV_AGENT_TOKEN`, `LIBREDEV_WORKSPACE_AGENT_NAME`, and
/// `LIBREDEV_AGENT_*_ENABLE`-class inputs.
#[must_use]
pub fn is_container_bound_scrubbed(name: &str) -> bool {
    const PREFIX: &str = "LIBREDEV_AGENT_";
    const SUFFIX: &str = "_ENABLE";
    name.starts_with("DOCKER_")
        || matches!(name, ENV_TOKEN | "LIBREDEV_WORKSPACE_AGENT_NAME")
        || (name.len() > PREFIX.len() + SUFFIX.len()
            && name.starts_with(PREFIX)
            && name.ends_with(SUFFIX))
}

/// GPU device reservation (`HostConfig.DeviceRequests` entry).
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DeviceRequest {
    #[serde(rename = "Driver")]
    pub driver: String,
    #[serde(rename = "Count")]
    pub count: i32,
    #[serde(rename = "DeviceIDs")]
    pub device_ids: Vec<String>,
    #[serde(rename = "Capabilities")]
    pub capabilities: Vec<Vec<String>>,
}

impl DeviceRequest {
    /// Reserve the named GPU device ids (spec 38 section 7).
    #[must_use]
    pub fn gpus(device_ids: &[String]) -> Self {
        Self {
            driver: String::new(),
            count: -1,
            device_ids: device_ids.to_vec(),
            capabilities: vec![vec!["gpu".to_owned()]],
        }
    }
}

/// `HostConfig` subset the controller sends at create (spec 38 section 7: the
/// create call is the only enforcement point, never re-applied live).
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HostConfig {
    #[serde(rename = "Memory", skip_serializing_if = "Option::is_none")]
    pub memory: Option<i64>,
    #[serde(rename = "NanoCpus", skip_serializing_if = "Option::is_none")]
    pub nano_cpus: Option<u64>,
    #[serde(rename = "NetworkMode", skip_serializing_if = "Option::is_none")]
    pub network_mode: Option<String>,
    /// Re-sent parent host mappings: `/etc/hosts` is per-container even when
    /// the child joins the parent's network namespace, so the template's
    /// `host.docker.internal` -> host-gateway entry must be re-added or the
    /// child cannot resolve the dial URL the parent already uses.
    #[serde(rename = "ExtraHosts", skip_serializing_if = "Option::is_none")]
    pub extra_hosts: Option<Vec<String>>,
    #[serde(rename = "DeviceRequests", skip_serializing_if = "Vec::is_empty")]
    pub device_requests: Vec<DeviceRequest>,
}

/// Translate declared limits to the single `HostConfig` enforcement point:
/// `NanoCpus = cpu_limit_milli * 1_000_000`, `Memory = memory_limit_mb *
/// 1_048_576` (spec 38 section 7). `None` means "unset, inherit the sandbox".
#[must_use]
pub fn host_config_limits(
    cpu_limit_milli: Option<u64>,
    memory_limit_mb: Option<i64>,
    gpu_ids: &[String],
) -> HostConfig {
    HostConfig {
        memory: memory_limit_mb.map(|mb| mb.saturating_mul(1_048_576)),
        nano_cpus: cpu_limit_milli.map(|milli| milli.saturating_mul(1_000_000)),
        network_mode: None,
        extra_hosts: None,
        device_requests: if gpu_ids.is_empty() {
            Vec::new()
        } else {
            vec![DeviceRequest::gpus(gpu_ids)]
        },
    }
}

/// Container configuration for `POST /containers/create` (spec 38 section 3
/// step 3: image, labels, parsed `containerEnv`, `remoteUser`, limits, and
/// the parent's network as a sibling container).
#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerSpec {
    #[serde(rename = "Image")]
    pub image: String,
    /// Kept alive by the controller's command override: children run
    /// `sleep infinity`, the devcontainer CLI's `overrideCommand` default.
    /// An image CMD like a bare non-interactive shell exits at once and
    /// the child dies before its first lifecycle exec (observed live).
    #[serde(rename = "Cmd", skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    #[serde(rename = "Env", skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(rename = "Labels", skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(rename = "User", skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(rename = "HostConfig")]
    pub host_config: HostConfig,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct CreateContainerReply {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "Warnings", default)]
    pub warnings: Vec<String>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct ContainerInspect {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "State", default)]
    pub state: ContainerState,
    #[serde(rename = "Config", default)]
    pub config: ContainerConfig,
    #[serde(rename = "HostConfig", default)]
    pub host_config: HostHostConfig,
    #[serde(rename = "NetworkSettings", default)]
    pub network_settings: NetworkSettings,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct NetworkSettings {
    #[serde(rename = "Networks", default)]
    pub networks: BTreeMap<String, NetworkAttachment>,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct NetworkAttachment {
    #[serde(rename = "IPAddress", default)]
    pub ip_address: String,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct ContainerState {
    #[serde(rename = "Running", default)]
    pub running: bool,
    #[serde(rename = "Status", default)]
    pub status: String,
    #[serde(rename = "ExitCode", default)]
    pub exit_code: i64,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct ContainerConfig {
    #[serde(rename = "Image", default)]
    pub image: String,
    #[serde(rename = "Tty", default)]
    pub tty: bool,
    /// The container's own environment. The controller reads the parent's
    /// `LIBREDEV_AGENT_URL` from here: it is the only control-plane address
    /// proven reachable from the parent's network namespace, which is the
    /// namespace children join.
    #[serde(rename = "Env", default)]
    pub env: Vec<String>,
    #[serde(rename = "Labels", default)]
    pub labels: BTreeMap<String, String>,
}

/// The `HostConfig` half of an inspect answer; the controller reads only the
/// network the parent runs on so children join the same network
/// (spec 38 section 3 step 3).
#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct HostHostConfig {
    #[serde(rename = "NetworkMode", default)]
    pub network_mode: String,
    #[serde(rename = "ExtraHosts", default)]
    pub extra_hosts: Vec<String>,
}

/// One entry of `GET /containers/json` (reconcile sweep input).
#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct ContainerListing {
    #[serde(rename = "Id", default)]
    pub id: String,
    #[serde(rename = "Names", default)]
    pub names: Vec<String>,
    #[serde(rename = "Image", default)]
    pub image: String,
    #[serde(rename = "State", default)]
    pub state: String,
    #[serde(rename = "Labels", default)]
    pub labels: BTreeMap<String, String>,
}

impl ContainerListing {
    /// Listing names carry a leading slash (`/libredev-dc-...`).
    #[must_use]
    pub fn primary_name(&self) -> &str {
        self.names
            .first()
            .map_or("", |name| name.trim_start_matches('/'))
    }

    /// Whether the container's primary process is running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state == "running"
    }
}

/// `POST /exec` request body.
// The four attach/tty flags are the Docker API's own wire shape (each maps
// to one documented field); collapsing them would fight the protocol.
#[allow(clippy::struct_excessive_bools)]
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct ExecCreateRequest {
    #[serde(rename = "Container")]
    pub container: String,
    #[serde(rename = "AttachStdin", default)]
    pub attach_stdin: bool,
    #[serde(rename = "AttachStdout")]
    pub attach_stdout: bool,
    #[serde(rename = "AttachStderr")]
    pub attach_stderr: bool,
    #[serde(rename = "Tty", default)]
    pub tty: bool,
    #[serde(rename = "Cmd")]
    pub cmd: Vec<String>,
    #[serde(rename = "Env", skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(rename = "User", skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

impl ExecCreateRequest {
    /// The section 3 step 7 injection: run the uploaded agent binary with
    /// exactly the two bootstrap variables and nothing else from the parent.
    #[must_use]
    pub fn for_child_agent(container: &str, url: &str, bootstrap_token: &str) -> Self {
        Self {
            container: container.to_owned(),
            attach_stdin: false,
            attach_stdout: true,
            attach_stderr: true,
            tty: false,
            cmd: vec![AGENT_BINARY_PATH.to_owned(), "agent".to_owned()],
            env: exec_bootstrap_env(&[], url, bootstrap_token),
            user: None,
        }
    }
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct ExecCreateReply {
    #[serde(rename = "Id", default)]
    pub id: String,
}

#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct ExecInspect {
    #[serde(rename = "Running", default)]
    pub running: bool,
    #[serde(rename = "ExitCode", default)]
    pub exit_code: i64,
}

/// One complete non-streaming daemon answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Transport seam between the client and the socket (or a fake daemon).
#[async_trait]
pub trait DockerTransport: Send + Sync {
    /// One request/response exchange with a fully buffered body.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> Result<DockerResponse, DockerError>;

    /// One request whose answer is a raw byte stream (exec start attach, or a
    /// pull progress body the caller demuxes itself).
    async fn stream(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, DockerError>;
}

/// Demultiplexed stdout/stderr halves of a container log body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DemuxedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl DemuxedOutput {
    /// stdout then stderr, for appending to a single log source.
    #[must_use]
    pub fn into_lines(self) -> Vec<u8> {
        let mut out = self.stdout;
        out.extend(self.stderr);
        out
    }
}

/// Decode a Docker log/exec body. Non-TTY bodies carry the 8-byte mux
/// framing; a TTY body is raw console bytes, and `tty` selects the
/// interpretation.
#[must_use]
pub fn demux_stream(bytes: &[u8], tty: bool) -> DemuxedOutput {
    if tty {
        return DemuxedOutput {
            stdout: bytes.to_vec(),
            stderr: Vec::new(),
        };
    }
    let mut decoder = MuxDecoder::new();
    let mut out = DemuxedOutput::default();
    match decoder.push(bytes) {
        Ok(frames) if !frames.is_empty() => {
            for frame in frames {
                match frame.stream {
                    MuxStream::Stderr => out.stderr.extend(frame.payload),
                    _ => out.stdout.extend(frame.payload),
                }
            }
            out
        }
        _ => DemuxedOutput {
            stdout: bytes.to_vec(),
            stderr: Vec::new(),
        },
    }
}

/// Pull progress bodies are newline JSON objects; a failure is an object
/// carrying `error` (the daemon answers `200` before failing the stream).
#[must_use]
pub fn pull_stream_error(body: &[u8]) -> Option<String> {
    for line in body.split(|byte| *byte == b'\n') {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if let Some(message) = value.get("error").and_then(Value::as_str) {
            return Some(message.to_owned());
        }
    }
    None
}

/// Extract the resolved manifest digest from a pull progress body. The
/// daemon emits a final `{"status":"Digest: sha256:...", "ID":...}` line on
/// a real download; an "up to date" answer carries none, and callers keep
/// the previously recorded digest in that case (never fabricated).
#[must_use]
pub fn pull_stream_digest(body: &[u8]) -> Option<String> {
    let mut digest = None;
    for line in body.split(|byte| *byte == b'\n') {
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if let Some(status) = value.get("status").and_then(Value::as_str)
            && let Some(rest) = status.strip_prefix("Digest: ")
        {
            digest = Some(rest.to_owned());
        }
    }
    digest
}

fn daemon_message(body: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<Value>(body)
        && let Some(message) = value
            .get("message")
            .or(value.get("error"))
            .and_then(Value::as_str)
    {
        return message.to_owned();
    }
    let text = String::from_utf8_lossy(body).trim().to_owned();
    if text.is_empty() {
        "no daemon message".to_owned()
    } else {
        text
    }
}

fn ensure_success(
    status: u16,
    body: &[u8],
    path: &str,
    extra_ok: &[u16],
) -> Result<(), DockerError> {
    if (200..300).contains(&status) || extra_ok.contains(&status) {
        return Ok(());
    }
    Err(DockerError::Api {
        status,
        path: path.to_owned(),
        message: daemon_message(body),
    })
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8], path: &str) -> Result<T, DockerError> {
    serde_json::from_slice(body).map_err(|error| DockerError::Invalid(format!("{path}: {error}")))
}

/// Typed client over the allow-listed Engine surface. Every request goes
/// through [`endpoint_allowed`] before touching the transport.
pub struct DockerClient {
    transport: Arc<dyn DockerTransport>,
}

impl DockerClient {
    #[must_use]
    pub fn new(transport: Arc<dyn DockerTransport>) -> Self {
        Self { transport }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> Result<DockerResponse, DockerError> {
        if !endpoint_allowed(method, path) {
            return Err(DockerError::Policy(
                "endpoint is outside the pinned docker control allow-list",
            ));
        }
        self.transport
            .request(method, path, body, content_type)
            .await
    }

    async fn stream(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, DockerError> {
        if !endpoint_allowed(method, path) {
            return Err(DockerError::Policy(
                "endpoint is outside the pinned docker control allow-list",
            ));
        }
        self.transport.stream(method, path, body, None).await
    }

    /// `GET /_ping` health probe (spec 38 section 12 daemon-loss detection).
    pub async fn ping(&self) -> Result<bool, DockerError> {
        let response = self
            .request("GET", &format!("{API_PREFIX}/_ping"), None, None)
            .await?;
        Ok(response.status == 200)
    }

    /// Build-time pull by reference (spec 38 section 3 step 2). Digest pins
    /// pull deterministically (`fromImage=name@digest`); tags resolve once
    /// and the caller records the resolved digest from the progress stream
    /// via the returned value. The tag rides in the `tag` parameter: the
    /// Engine API has no `fromTag`, and an absent tag makes the daemon
    /// resolve every tag in the repository (observed: legacy tags without
    /// an arm64 manifest failed an otherwise-valid pull).
    ///
    /// Registry policy is the caller's gate in front of this method
    /// ([`registry_policy`]); the client enforces only the endpoint surface.
    ///
    /// Returns the resolved manifest digest when the daemon reported one
    /// (`None` when the image was already current).
    pub async fn pull_image(&self, reference: &str) -> Result<Option<String>, DockerError> {
        let (repository, selector) = split_image_reference(reference);
        let path = match &selector {
            Some(ImageSelector::Digest(digest)) => format!(
                "{API_PREFIX}/images/create?fromImage={}",
                encode_query_value(&format!("{repository}@{digest}"))
            ),
            Some(ImageSelector::Tag(tag)) => format!(
                "{API_PREFIX}/images/create?fromImage={}&tag={}",
                encode_query_value(&repository),
                encode_query_value(tag)
            ),
            None => format!(
                "{API_PREFIX}/images/create?fromImage={}&tag=latest",
                encode_query_value(&repository)
            ),
        };
        let response = self.request("POST", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        if let Some(message) = pull_stream_error(&response.body) {
            return Err(DockerError::Api {
                status: response.status,
                path,
                message,
            });
        }
        Ok(pull_stream_digest(&response.body))
    }

    /// Create the named sibling container (spec 38 section 3 step 3).
    pub async fn create_container(
        &self,
        name: &str,
        spec: &ContainerSpec,
    ) -> Result<String, DockerError> {
        let path = format!(
            "{API_PREFIX}/containers/create?name={}",
            encode_query_value(name)
        );
        let body = serde_json::to_vec(spec)
            .map_err(|error| DockerError::Invalid(format!("encode create body: {error}")))?;
        let response = self
            .request("POST", &path, Some(&body), Some("application/json"))
            .await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        let reply: CreateContainerReply = parse_json(&response.body, &path)?;
        Ok(reply.id)
    }

    pub async fn start_container(&self, id: &str) -> Result<(), DockerError> {
        let path = format!("{API_PREFIX}/containers/{}/start", encode_query_value(id));
        let response = self.request("POST", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[304])
    }

    /// `POST .../stop` with the grace window; a container already stopped
    /// (`304`) is success.
    pub async fn stop_container(
        &self,
        id: &str,
        grace: std::time::Duration,
    ) -> Result<(), DockerError> {
        let seconds = u32::try_from(grace.as_secs()).unwrap_or(DEFAULT_STOP_GRACE_SECONDS);
        let path = format!(
            "{API_PREFIX}/containers/{}/stop?t={seconds}",
            encode_query_value(id)
        );
        let response = self.request("POST", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[304])
    }

    /// SIGKILL the container without waiting: the escalation step of a
    /// stop ladder whose grace expired. Pair with an inspect-verified
    /// stop confirmation - never remove on this call's answer alone.
    pub async fn kill_container(&self, id: &str) -> Result<(), DockerError> {
        let path = format!(
            "{API_PREFIX}/containers/{}/kill?signal=SIGKILL",
            encode_query_value(id)
        );
        let response = self.request("POST", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[304])
    }

    /// Remove the container; anonymous volumes go with it so a delete build
    /// leaves no volume residue (spec 38 section 3 deletion ordering).
    pub async fn remove_container(
        &self,
        id: &str,
        volumes: bool,
        force: bool,
        ignore_missing: bool,
    ) -> Result<(), DockerError> {
        // The Engine API remove endpoint is `DELETE /containers/{id}`
        // itself: there is NO `/delete` suffix. The daemon's permissive
        // name routes absorb a trailing `/delete` segment into the
        // container-name lookup and answer 404 "No such container:
        // <id>/delete" (observed live on Engine 29.10.2), which
        // ignore_missing callers cannot distinguish from "already gone"
        // - every remove silently becomes a no-op and deterministic
        // container names never release.
        let path = format!(
            "{API_PREFIX}/containers/{}?v={}&force={}",
            encode_query_value(id),
            i64::from(volumes),
            i64::from(force)
        );
        let response = self.request("DELETE", &path, None, None).await?;
        if ignore_missing && response.status == 404 {
            return Ok(());
        }
        ensure_success(response.status, &response.body, &path, &[])
    }

    pub async fn inspect_container(&self, id: &str) -> Result<ContainerInspect, DockerError> {
        let path = format!("{API_PREFIX}/containers/{}/json", encode_query_value(id));
        let response = self.request("GET", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        parse_json(&response.body, &path)
    }

    /// The label-filtered container list (`GET /containers/json`), used by
    /// the reconcile sweep for orphan reaping and the parent lookup. Each
    /// filter entry is `key` or `key=value`; the controller always filters
    /// on `io.libredev.*` or `libredev.*` ownership labels.
    pub async fn list_containers(
        &self,
        label_filters: &[String],
    ) -> Result<Vec<ContainerListing>, DockerError> {
        let filters = json!({ "label": label_filters });
        let path = format!(
            "{API_PREFIX}/containers/json?all=1&filters={}",
            encode_query_value(&filters.to_string())
        );
        let response = self.request("GET", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        parse_json(&response.body, &path)
    }

    /// Buffered container logs, demuxed unless the container is a TTY.
    pub async fn container_logs(
        &self,
        id: &str,
        tail: Option<u32>,
        tty: bool,
    ) -> Result<DemuxedOutput, DockerError> {
        let mut path = format!(
            "{API_PREFIX}/containers/{}/logs?stdout=1&stderr=1",
            encode_query_value(id)
        );
        if let Some(lines) = tail {
            let _ = write!(path, "&tail={lines}");
        }
        let response = self.request("GET", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        Ok(demux_stream(&response.body, tty))
    }

    /// Block until the container exits; returns its exit code.
    pub async fn wait_container(&self, id: &str) -> Result<i64, DockerError> {
        let path = format!("{API_PREFIX}/containers/{}/wait", encode_query_value(id));
        let response = self.request("POST", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        let value = parse_json::<Value>(&response.body, &path)?;
        if let Some(error) = value.get("Error") {
            return Err(DockerError::Api {
                status: response.status,
                path,
                message: error.as_str().unwrap_or("wait failed").to_owned(),
            });
        }
        Ok(value
            .get("StatusCode")
            .and_then(Value::as_i64)
            .unwrap_or(-1))
    }

    /// Upload a tar stream into the container (spec 38 section 3 step 5: the
    /// release agent binary lands at [`AGENT_BINARY_PATH`]).
    pub async fn upload_archive(
        &self,
        id: &str,
        path_in_container: &str,
        tar: &[u8],
    ) -> Result<(), DockerError> {
        let path = format!(
            "{API_PREFIX}/containers/{}/archive?path={}",
            encode_query_value(id),
            encode_query_value(path_in_container)
        );
        let response = self
            .request("PUT", &path, Some(tar), Some("application/x-tar"))
            .await?;
        ensure_success(response.status, &response.body, &path, &[])
    }

    /// Download a tar stream from the container (spec 38 section 3 step 1:
    /// the `devcontainer.json` archive read).
    pub async fn download_archive(
        &self,
        id: &str,
        path_in_container: &str,
    ) -> Result<Vec<u8>, DockerError> {
        let path = format!(
            "{API_PREFIX}/containers/{}/archive?path={}",
            encode_query_value(id),
            encode_query_value(path_in_container)
        );
        let response = self.request("GET", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        Ok(response.body)
    }

    pub async fn exec_create(&self, request: &ExecCreateRequest) -> Result<String, DockerError> {
        // Engine API: POST /containers/{id}/exec (the bare /exec is only the
        // start/json/delete surface; a bare POST answers 404 page-not-found).
        let path = format!(
            "{API_PREFIX}/containers/{}/exec",
            encode_query_value(&request.container)
        );
        let body = serde_json::to_vec(request)
            .map_err(|error| DockerError::Invalid(format!("encode exec create body: {error}")))?;
        let response = self
            .request("POST", &path, Some(&body), Some("application/json"))
            .await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        let reply: ExecCreateReply = parse_json(&response.body, &path)?;
        Ok(reply.id)
    }

    pub async fn exec_inspect(&self, exec_id: &str) -> Result<ExecInspect, DockerError> {
        let path = format!("{API_PREFIX}/exec/{}/json", encode_query_value(exec_id));
        let response = self.request("GET", &path, None, None).await?;
        ensure_success(response.status, &response.body, &path, &[])?;
        parse_json(&response.body, &path)
    }

    /// Start an exec and return its multiplexed output stream: the child
    /// agent's stdout/stderr are captured here and appended to the reserved
    /// `devcontainer` log source by the controller (spec 38 section 9).
    pub async fn exec_start_stream(
        &self,
        exec_id: &str,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, DockerError> {
        let path = format!("{API_PREFIX}/exec/{}/start", encode_query_value(exec_id));
        let body = br#"{"Detach":false,"Tty":false}"#;
        self.stream("POST", &path, Some(body)).await
    }
}

#[cfg(unix)]
mod unix_transport {
    //! HTTP/1.1 over `tokio::net::UnixStream`. `Connection: close` per
    //! request keeps the framing simple and stateless; streams (exec attach)
    //! read the head, then hand the caller the raw remaining socket.

    use std::fmt::Write as _;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf,
    };
    use tokio::net::UnixStream;

    use super::{
        DOCKER_HOST_ENV, DockerClient, DockerError, DockerResponse, DockerTransport,
        resolve_socket_path,
    };

    /// Socket connect budget (management plane, local).
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
    /// Upper bound for one response head.
    const HEAD_MAX_BYTES: usize = 64 * 1024;
    /// Upper bound for a buffered response body (pull progress, archives).
    const MAX_BODY_BYTES: u64 = 512 * 1024 * 1024;

    /// Transport over a daemon unix socket.
    pub struct UnixTransport {
        socket: PathBuf,
    }

    impl UnixTransport {
        #[must_use]
        pub fn new(socket: PathBuf) -> Self {
            Self { socket }
        }

        /// `configured` (`devcontainers_docker_host`, empty = unset) wins over
        /// `DOCKER_HOST`, which wins over the default socket (DECISION-B).
        ///
        /// # Errors
        ///
        /// Returns [`DockerError::UnsupportedHost`] for non-unix endpoints.
        pub fn from_environment(configured: Option<&str>) -> Result<Self, DockerError> {
            let docker_host = std::env::var(DOCKER_HOST_ENV).ok();
            Ok(Self::new(resolve_socket_path(
                configured,
                docker_host.as_deref(),
            )?))
        }

        /// Convenience constructor: socket resolution plus a typed client.
        ///
        /// # Errors
        ///
        /// See [`Self::from_environment`].
        pub fn client_from_environment(
            configured: Option<&str>,
        ) -> Result<DockerClient, DockerError> {
            Ok(DockerClient::new(std::sync::Arc::new(
                Self::from_environment(configured)?,
            )))
        }

        fn unreachable(&self, message: impl Into<String>) -> DockerError {
            DockerError::Unreachable {
                socket: self.socket.display().to_string(),
                message: message.into(),
            }
        }

        async fn connect(&self) -> Result<UnixStream, DockerError> {
            tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.socket))
                .await
                .map_err(|error| self.unreachable(format!("connect timed out: {error}")))?
                .map_err(|error| self.unreachable(error.to_string()))
        }

        async fn exchange(
            &self,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            content_type: Option<&str>,
        ) -> Result<BufReader<UnixStream>, DockerError> {
            let mut stream = self.connect().await?;
            write_head(&mut stream, method, path, body, content_type)
                .await
                .map_err(|error| self.unreachable(error.to_string()))?;
            if let Some(payload) = body {
                stream
                    .write_all(payload)
                    .await
                    .map_err(|error| DockerError::Transport(error.to_string()))?;
            }
            stream
                .flush()
                .await
                .map_err(|error| DockerError::Transport(error.to_string()))?;
            Ok(BufReader::new(stream))
        }
    }

    async fn write_head(
        stream: &mut UnixStream,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        content_type: Option<&str>,
    ) -> std::io::Result<()> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: docker\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(payload) = body {
            let _ = write!(
                head,
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                content_type.unwrap_or("application/json"),
                payload.len()
            );
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await
    }

    struct ResponseHead {
        status: u16,
        content_length: Option<u64>,
        chunked: bool,
    }

    impl ResponseHead {
        fn bodyless(status: u16) -> bool {
            matches!(status, 101 | 204 | 304)
        }
    }

    async fn read_head(reader: &mut BufReader<UnixStream>) -> Result<ResponseHead, DockerError> {
        let mut status: Option<u16> = None;
        let mut content_length = None;
        let mut chunked = false;
        let mut total = 0usize;
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = reader
                .read_until(b'\n', &mut line)
                .await
                .map_err(|error| DockerError::Transport(error.to_string()))?;
            total += read;
            if total > HEAD_MAX_BYTES {
                return Err(DockerError::Invalid(
                    "response head exceeds the size bound".to_owned(),
                ));
            }
            if read == 0 {
                return Err(DockerError::Invalid(
                    "daemon closed the connection before completing the response head".to_owned(),
                ));
            }
            let text = String::from_utf8_lossy(&line)
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            if text.is_empty() {
                let status = status.ok_or_else(|| {
                    DockerError::Invalid("response head carried no status line".to_owned())
                })?;
                return Ok(ResponseHead {
                    status,
                    content_length,
                    chunked,
                });
            }
            if let Some(rest) = text
                .strip_prefix("HTTP/1.1 ")
                .or_else(|| text.strip_prefix("HTTP/1.0 "))
            {
                let code: u16 = rest
                    .split_whitespace()
                    .next()
                    .and_then(|code| code.parse().ok())
                    .ok_or_else(|| DockerError::Invalid("malformed HTTP status line".to_owned()))?;
                if (100..200).contains(&code) && code != 101 {
                    // Interim response: restart header accumulation.
                    status = None;
                    content_length = None;
                    chunked = false;
                    continue;
                }
                status = Some(code);
                continue;
            }
            if let Some((name, value)) = text.split_once(':') {
                match name.trim().to_ascii_lowercase().as_str() {
                    "content-length" => content_length = value.trim().parse().ok(),
                    "transfer-encoding" => {
                        chunked |= value.to_ascii_lowercase().contains("chunked");
                    }
                    _ => {}
                }
            }
        }
    }

    async fn read_body(
        reader: &mut BufReader<UnixStream>,
        head: &ResponseHead,
    ) -> Result<Vec<u8>, DockerError> {
        if ResponseHead::bodyless(head.status) {
            return Ok(Vec::new());
        }
        if head.chunked {
            let mut body = Vec::new();
            loop {
                let mut line = Vec::new();
                let read = reader
                    .read_until(b'\n', &mut line)
                    .await
                    .map_err(|error| DockerError::Transport(error.to_string()))?;
                if read == 0 {
                    return Err(DockerError::Invalid(
                        "chunk stream ended mid-framing".to_owned(),
                    ));
                }
                let size_text = String::from_utf8_lossy(&line);
                let size_head = size_text
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let size = u64::from_str_radix(&size_head, 16)
                    .map_err(|_| DockerError::Invalid(format!("bad chunk size {size_head:?}")))?;
                if u64::try_from(body.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(size)
                    > MAX_BODY_BYTES
                {
                    return Err(DockerError::Invalid(
                        "response body exceeds the size bound".to_owned(),
                    ));
                }
                if size == 0 {
                    // Drain trailers up to the terminating empty line.
                    loop {
                        let mut trailer = Vec::new();
                        let read = reader
                            .read_until(b'\n', &mut trailer)
                            .await
                            .map_err(|error| DockerError::Transport(error.to_string()))?;
                        if read == 0
                            || String::from_utf8_lossy(&trailer)
                                .trim_end_matches(['\r', '\n'])
                                .is_empty()
                        {
                            break;
                        }
                    }
                    return Ok(body);
                }
                let mut chunk = vec![0_u8; usize::try_from(size).unwrap_or(usize::MAX)];
                reader
                    .read_exact(&mut chunk)
                    .await
                    .map_err(|error| DockerError::Transport(error.to_string()))?;
                let mut crlf = [0_u8; 2];
                reader
                    .read_exact(&mut crlf)
                    .await
                    .map_err(|error| DockerError::Transport(error.to_string()))?;
                body.extend_from_slice(&chunk);
            }
        }
        if let Some(length) = head.content_length {
            if length > MAX_BODY_BYTES {
                return Err(DockerError::Invalid(
                    "response body exceeds the size bound".to_owned(),
                ));
            }
            let mut body = vec![0_u8; usize::try_from(length).unwrap_or(usize::MAX)];
            if length > 0 {
                reader
                    .read_exact(&mut body)
                    .await
                    .map_err(|error| DockerError::Transport(error.to_string()))?;
            }
            return Ok(body);
        }
        let mut body = Vec::new();
        let read = reader
            .read_to_end(&mut body)
            .await
            .map_err(|error| DockerError::Transport(error.to_string()))?;
        if read as u64 > MAX_BODY_BYTES {
            return Err(DockerError::Invalid(
                "response body exceeds the size bound".to_owned(),
            ));
        }
        Ok(body)
    }

    /// Bytes already buffered past the response head, then the raw socket.
    struct PrefixedReader {
        prefix: Vec<u8>,
        offset: usize,
        inner: UnixStream,
    }

    impl AsyncRead for PrefixedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let me = self.get_mut();
            if me.offset < me.prefix.len() {
                let take = std::cmp::min(buf.remaining(), me.prefix.len() - me.offset);
                buf.initialize_unfilled_to(take)
                    .copy_from_slice(&me.prefix[me.offset..me.offset + take]);
                buf.advance(take);
                me.offset += take;
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut me.inner).poll_read(cx, buf)
        }
    }

    /// Incremental `Transfer-Encoding: chunked` decoder for streamed bodies.
    /// The daemon frames long-lived exec/log streams with chunk headers;
    /// handing those bytes to the mux demuxer made the hex size line parse
    /// as a frame header (observed live: "unknown docker stream type byte
    /// 56" from a `8\r\n` size line). Buffered bodies already dechunk in
    /// [`read_body`]; this covers the streaming path.
    struct DechunkedReader {
        buf: BufReader<PrefixedReader>,
        state: ChunkState,
        /// Payload bytes left in the current chunk.
        remaining: u64,
        /// Size-line bytes accumulated across polls (a line may split).
        line: Vec<u8>,
    }

    #[derive(PartialEq)]
    enum ChunkState {
        Size,
        Data,
        Crlf,
        Done,
    }

    impl DechunkedReader {
        fn new(inner: PrefixedReader) -> Self {
            Self {
                buf: BufReader::new(inner),
                state: ChunkState::Size,
                remaining: 0,
                line: Vec::new(),
            }
        }
    }

    impl AsyncRead for DechunkedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let me = self.get_mut();
            loop {
                match me.state {
                    ChunkState::Done => return Poll::Ready(Ok(())),
                    ChunkState::Size => {
                        let filled = match Pin::new(&mut me.buf).poll_fill_buf(cx) {
                            Poll::Ready(Ok(filled)) => filled,
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(error));
                            }
                            Poll::Pending => return Poll::Pending,
                        };
                        if filled.is_empty() {
                            // Socket closed without the terminating chunk;
                            // surface EOF (the demuxer reports short frames).
                            me.state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        if let Some(index) = filled.iter().position(|byte| *byte == b'\n') {
                            me.line.extend_from_slice(&filled[..=index]);
                            Pin::new(&mut me.buf).consume(index + 1);
                            let size_text = String::from_utf8_lossy(&me.line)
                                .trim()
                                .split(';')
                                .next()
                                .unwrap_or_default()
                                .to_owned();
                            me.line.clear();
                            let Ok(size) = u64::from_str_radix(&size_text, 16) else {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    format!("bad chunk size {size_text:?}"),
                                )));
                            };
                            me.remaining = size;
                            // size 0 is the terminating chunk; trailing
                            // trailers are not read (the socket is
                            // dropped, the request is Connection: close).
                            me.state = if size == 0 {
                                ChunkState::Done
                            } else {
                                ChunkState::Data
                            };
                        } else {
                            let taken = filled.len();
                            me.line.extend_from_slice(filled);
                            Pin::new(&mut me.buf).consume(taken);
                        }
                    }
                    ChunkState::Data => {
                        if buf.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        let filled = match Pin::new(&mut me.buf).poll_fill_buf(cx) {
                            Poll::Ready(Ok(filled)) => filled,
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(error));
                            }
                            Poll::Pending => return Poll::Pending,
                        };
                        if filled.is_empty() {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "chunk stream ended mid-chunk",
                            )));
                        }
                        let take = std::cmp::min(
                            std::cmp::min(filled.len(), buf.remaining()),
                            usize::try_from(me.remaining).unwrap_or(usize::MAX),
                        );
                        buf.initialize_unfilled_to(take)
                            .copy_from_slice(&filled[..take]);
                        buf.advance(take);
                        Pin::new(&mut me.buf).consume(take);
                        me.remaining -= take as u64;
                        if me.remaining == 0 {
                            me.state = ChunkState::Crlf;
                        }
                        if buf.remaining() == 0 {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    ChunkState::Crlf => {
                        // Consume the CRLF closing the chunk (leniently any
                        // two bytes, matching the buffered path's posture).
                        let filled = match Pin::new(&mut me.buf).poll_fill_buf(cx) {
                            Poll::Ready(Ok(filled)) => filled,
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(error));
                            }
                            Poll::Pending => return Poll::Pending,
                        };
                        if filled.is_empty() {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "chunk stream ended mid-CRLF",
                            )));
                        }
                        let take = std::cmp::min(filled.len(), 2);
                        Pin::new(&mut me.buf).consume(take);
                        if take == 2 {
                            me.state = ChunkState::Size;
                        }
                    }
                }
            }
        }
    }

    #[async_trait]
    impl DockerTransport for UnixTransport {
        async fn request(
            &self,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            content_type: Option<&str>,
        ) -> Result<DockerResponse, DockerError> {
            let mut reader = self.exchange(method, path, body, content_type).await?;
            let head = read_head(&mut reader).await?;
            let response_body = read_body(&mut reader, &head).await?;
            Ok(DockerResponse {
                status: head.status,
                body: response_body,
            })
        }

        async fn stream(
            &self,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            content_type: Option<&str>,
        ) -> Result<Box<dyn AsyncRead + Send + Unpin>, DockerError> {
            let mut reader = self.exchange(method, path, body, content_type).await?;
            let head = read_head(&mut reader).await?;
            if !(200..300).contains(&head.status) && head.status != 101 {
                let response_body = read_body(&mut reader, &head).await.unwrap_or_default();
                return Err(DockerError::Api {
                    status: head.status,
                    path: path.to_owned(),
                    message: super::daemon_message(&response_body),
                });
            }
            let prefix = reader.buffer().to_vec();
            let inner = reader.into_inner();
            let raw = PrefixedReader {
                prefix,
                offset: 0,
                inner,
            };
            if head.chunked {
                Ok(Box::new(DechunkedReader::new(raw)))
            } else {
                Ok(Box::new(raw))
            }
        }
    }
}

#[cfg(unix)]
pub use unix_transport::UnixTransport;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devcontainers::labels::{child_container_name, devcontainer_labels};
    use crate::devcontainers::mux::encode_frame;
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;
    use uuid::Uuid;

    /// In-memory daemon fake: canned answers keyed by the request the client
    /// actually sent (DECISION-B test pattern, no daemon required).
    type Responder =
        Box<dyn FnMut(&str, String, Option<Vec<u8>>) -> DockerResponse + Send + 'static>;

    struct FakeTransport {
        responder: Mutex<Responder>,
        stream_body: Vec<u8>,
        calls: Mutex<Vec<(String, String)>>,
    }

    /// Owned in-memory body serving tokio's `AsyncRead` for stream fakes.
    struct SliceBody {
        bytes: Vec<u8>,
        offset: usize,
    }

    impl tokio::io::AsyncRead for SliceBody {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            let remaining = &self.bytes[self.offset.min(self.bytes.len())..];
            let taken = buf.remaining().min(remaining.len());
            buf.put_slice(&remaining[..taken]);
            self.offset += taken;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl FakeTransport {
        fn new(
            responder: impl FnMut(&str, String, Option<Vec<u8>>) -> DockerResponse + Send + 'static,
        ) -> Self {
            Self {
                responder: Mutex::new(Box::new(responder)),
                stream_body: Vec::new(),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn with_stream(mut self, body: Vec<u8>) -> Self {
            self.stream_body = body;
            self
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().expect("fake lock poisoned").clone()
        }
    }

    #[async_trait]
    impl DockerTransport for FakeTransport {
        async fn request(
            &self,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            _content_type: Option<&str>,
        ) -> Result<DockerResponse, DockerError> {
            self.calls
                .lock()
                .expect("fake lock poisoned")
                .push((method.to_owned(), path.to_owned()));
            let mut responder = self.responder.lock().expect("fake lock poisoned");
            Ok(responder(method, path.to_owned(), body.map(<[u8]>::to_vec)))
        }

        async fn stream(
            &self,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            _content_type: Option<&str>,
        ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, DockerError> {
            self.calls
                .lock()
                .expect("fake lock poisoned")
                .push((method.to_owned(), path.to_owned()));
            let mut responder = self.responder.lock().expect("fake lock poisoned");
            let response = responder(method, path.to_owned(), body.map(<[u8]>::to_vec));
            if response.status != 200 {
                return Err(DockerError::Api {
                    status: response.status,
                    path: path.to_owned(),
                    message: "stream refused".to_owned(),
                });
            }
            Ok(Box::new(SliceBody {
                bytes: self.stream_body.clone(),
                offset: 0,
            }))
        }
    }

    fn json(status: u16, body: &str) -> DockerResponse {
        DockerResponse {
            status,
            body: body.as_bytes().to_vec(),
        }
    }

    fn client(
        responder: impl FnMut(&str, String, Option<Vec<u8>>) -> DockerResponse + Send + 'static,
    ) -> DockerClient {
        DockerClient::new(Arc::new(FakeTransport::new(responder)))
    }

    #[test]
    fn allow_list_matrix() {
        let allowed = [
            ("GET", "/v1.44/_ping"),
            ("POST", "/v1.44/containers/create?name=libredev-dc-x"),
            ("POST", "/v1.44/containers/abc/start"),
            ("POST", "/v1.44/containers/abc/stop?t=10"),
            ("DELETE", "/v1.44/containers/abc?v=1&force=0"),
            ("GET", "/v1.44/containers/abc/json"),
            // The reconcile-sweep listing (see the endpoint_allowed docs).
            ("GET", "/v1.44/containers/json?all=1&filters=%7B%7D"),
            ("GET", "/v1.44/containers/abc/logs?stdout=1&stderr=1"),
            ("POST", "/v1.44/containers/abc/wait"),
            ("PUT", "/v1.44/containers/abc/archive?path=%2Fusr%2Flocal"),
            ("GET", "/v1.44/containers/abc/archive?path=%2Fhome"),
            ("POST", "/v1.44/containers/abc/exec"),
            ("POST", "/v1.44/exec/e1/start"),
            ("GET", "/v1.44/exec/e1/json"),
            ("POST", "/v1.44/images/create?fromImage=alpine&tag=3.19"),
        ];
        for (method, path) in allowed {
            assert!(
                endpoint_allowed(method, path),
                "{method} {path} must be allowed"
            );
        }
        let denied = [
            // Wrong or missing API version pin.
            ("GET", "/_ping"),
            ("GET", "/v1.24/_ping"),
            ("GET", "/v1.43/containers/abc/json"),
            // Listing, pruning, networks, volumes, build, and swarm are out
            // of the controller's delegated surface (only the label-filtered
            // read of `containers/json` is in).
            ("POST", "/v1.44/containers/json"),
            ("POST", "/v1.44/containers/prune"),
            ("POST", "/v1.44/networks/create"),
            ("POST", "/v1.44/build?t=tag"),
            ("GET", "/v1.44/volumes"),
            ("DELETE", "/v1.44/exec/e1/json"),
            ("PUT", "/v1.44/containers/abc/start"),
            // A `/delete` suffix is not an Engine API route: the daemon
            // answers 404 with the suffix folded into the container name.
            ("DELETE", "/v1.44/containers/abc/delete?v=1&force=0"),
        ];
        for (method, path) in denied {
            assert!(
                !endpoint_allowed(method, path),
                "{method} {path} must be denied"
            );
        }
    }

    #[test]
    fn socket_resolution_follows_decision_b() {
        assert_eq!(
            resolve_socket_path(None, None).unwrap(),
            PathBuf::from(DEFAULT_DOCKER_SOCKET)
        );
        assert_eq!(
            resolve_socket_path(Some("  "), Some("unix:///tmp/docker.sock")).unwrap(),
            PathBuf::from("/tmp/docker.sock")
        );
        assert_eq!(
            resolve_socket_path(
                Some("/override/docker.sock"),
                Some("unix:///tmp/docker.sock")
            )
            .unwrap(),
            PathBuf::from("/override/docker.sock")
        );
        assert_eq!(
            parse_docker_host("unix:///run/docker.sock").unwrap(),
            PathBuf::from("/run/docker.sock")
        );
        assert!(matches!(
            parse_docker_host("tcp://127.0.0.1:2375"),
            Err(DockerError::UnsupportedHost(_))
        ));
        assert!(matches!(
            parse_docker_host("ssh://host"),
            Err(DockerError::UnsupportedHost(_))
        ));
        assert!(matches!(
            parse_docker_host("unix://"),
            Err(DockerError::UnsupportedHost(_))
        ));
    }

    #[test]
    fn reference_splitting_and_registry_policy_inputs() {
        assert_eq!(
            split_image_reference("alpine:3.19"),
            (
                "alpine".to_owned(),
                Some(ImageSelector::Tag("3.19".to_owned()))
            )
        );
        assert_eq!(split_image_reference("alpine"), ("alpine".to_owned(), None));
        assert_eq!(
            split_image_reference("registry:5000/team/app@sha256:aaaa"),
            (
                "registry:5000/team/app".to_owned(),
                Some(ImageSelector::Digest("sha256:aaaa".to_owned()))
            )
        );
        assert_eq!(
            split_image_reference("localhost:5000/tool:dev"),
            (
                "localhost:5000/tool".to_owned(),
                Some(ImageSelector::Tag("dev".to_owned()))
            )
        );
        // A port is not a tag: registry:5000/image has no tag.
        assert_eq!(
            split_image_reference("localhost:5000/image"),
            ("localhost:5000/image".to_owned(), None)
        );
        assert_eq!(registry_host("alpine"), "docker.io");
        assert_eq!(registry_host("library/alpine"), "docker.io");
        assert_eq!(registry_host("ghcr.io/libredev/tool:1"), "ghcr.io");
        assert_eq!(registry_host("localhost:5000/tool"), "localhost:5000");
    }

    #[test]
    fn registry_policy_denies_empty_and_honor_denylist() {
        // Empty allow-list denies everything (fail closed).
        assert!(registry_policy("alpine:3.19", &[], &[]).is_err());
        let allow = ["docker.io".to_owned(), "ghcr.io".to_owned()];
        assert!(registry_policy("alpine:3.19", &allow, &[]).is_ok());
        assert!(
            registry_policy("mcr.microsoft.com/devcontainers/base:debian", &allow, &[]).is_err()
        );
        // Denylist wins over the allowlist.
        let deny = ["docker.io".to_owned()];
        assert!(registry_policy("alpine:3.19", &allow, &deny).is_err());
        // Config spellings normalize to the same host.
        let configured = ["https://registry-1.docker.io/".to_owned()];
        assert!(registry_policy("library/alpine", &configured, &[]).is_ok());
    }

    #[test]
    fn child_exec_env_is_exactly_the_two_variables() {
        let env = exec_bootstrap_env(&[], "https://cp.example", "ldv_ag_x_y");
        assert_eq!(
            env,
            vec![
                "LIBREDEV_AGENT_TOKEN=ldv_ag_x_y".to_owned(),
                "LIBREDEV_AGENT_URL=https://cp.example".to_owned(),
            ]
        );
    }

    #[test]
    fn child_mesh_env_prefers_the_shared_network_and_degrades_without_an_ip() {
        let base = exec_bootstrap_env(&[], "https://cp.example", "ldv_ag_x_y");
        let mut inspect = ContainerInspect::default();
        inspect.network_settings.networks.insert(
            "private-net".to_owned(),
            NetworkAttachment {
                ip_address: "172.20.0.5".to_owned(),
            },
        );
        inspect.network_settings.networks.insert(
            "libredev-workspaces".to_owned(),
            NetworkAttachment {
                ip_address: "172.21.0.7".to_owned(),
            },
        );
        let meshed = with_child_mesh_env(base.clone(), &inspect);
        assert!(meshed.contains(&"LIBREDEV_AGENT_MESH=1".to_owned()));
        assert!(meshed.contains(&"LIBREDEV_AGENT_MESH_LISTEN=0.0.0.0:9090".to_owned()));
        assert!(meshed.contains(&"LIBREDEV_AGENT_MESH_ENDPOINTS=172.21.0.7:9090".to_owned()));

        let mut dark = ContainerInspect::default();
        dark.network_settings
            .networks
            .insert("private-net".to_owned(), NetworkAttachment::default());
        assert_eq!(with_child_mesh_env(base.clone(), &dark), base);
        assert_eq!(
            with_child_mesh_env(base.clone(), &ContainerInspect::default()),
            base
        );
    }

    #[test]
    fn child_exec_env_scrubs_container_bound_inputs() {
        let container_env = vec![
            ("DOCKER_HOST".to_owned(), "unix:///x".to_owned()),
            ("LIBREDEV_AGENT_TOKEN".to_owned(), "stolen".to_owned()),
            ("LIBREDEV_AGENT_URL".to_owned(), "https://evil".to_owned()),
            (
                "LIBREDEV_WORKSPACE_AGENT_NAME".to_owned(),
                "parent".to_owned(),
            ),
            (
                "LIBREDEV_AGENT_DEVCONTAINERS_ENABLE".to_owned(),
                "1".to_owned(),
            ),
            ("KEEP_ME".to_owned(), "yes".to_owned()),
        ];
        let env = exec_bootstrap_env(&container_env, "https://cp.example", "bootstrap");
        assert_eq!(
            env,
            vec![
                "KEEP_ME=yes".to_owned(),
                "LIBREDEV_AGENT_TOKEN=bootstrap".to_owned(),
                "LIBREDEV_AGENT_URL=https://cp.example".to_owned(),
            ]
        );
    }

    #[test]
    fn limits_map_to_the_single_host_config_enforcement_point() {
        let limits = host_config_limits(Some(1500), Some(2048), &["GPU-0".to_owned()]);
        assert_eq!(limits.nano_cpus, Some(1_500_000_000));
        assert_eq!(limits.memory, Some(2_147_483_648));
        assert_eq!(limits.device_requests.len(), 1);
        assert_eq!(limits.device_requests[0].count, -1);
        assert_eq!(
            limits.device_requests[0].device_ids,
            vec!["GPU-0".to_owned()]
        );

        let unset = host_config_limits(None, None, &[]);
        assert_eq!(unset.nano_cpus, None);
        assert_eq!(unset.memory, None);
        assert_eq!(unset.device_requests, Vec::<DeviceRequest>::new());
    }

    #[test]
    fn query_values_are_percent_encoded_safely() {
        assert_eq!(
            encode_query_value("/home/a/.devcontainer"),
            "/home/a/.devcontainer"
        );
        assert_eq!(encode_query_value("a b&c"), "a%20b%26c");
        assert_eq!(encode_query_value("sha256:ab@cd"), "sha256:ab@cd");
    }

    #[test]
    fn demux_respects_tty_flag_and_frame_order() {
        let mut wire = Vec::new();
        wire.extend(encode_frame(MuxStream::Stdout, b"out-1"));
        wire.extend(encode_frame(MuxStream::Stderr, b"err"));
        wire.extend(encode_frame(MuxStream::Stdout, b"-out-2"));
        let demuxed = demux_stream(&wire, false);
        assert_eq!(demuxed.stdout, b"out-1-out-2");
        assert_eq!(demuxed.stderr, b"err");
        assert_eq!(demuxed.clone().into_lines(), b"out-1-out-2err");

        let raw = demux_stream(b"console bytes", true);
        assert_eq!(raw.stdout, b"console bytes");
        assert_eq!(raw.stderr, Vec::<u8>::new());

        // Unframed bytes (a TTY body mislabeled) fall back to stdout whole.
        let fallback = demux_stream(b"\x01not framing at all", false);
        assert_eq!(fallback.stdout, b"\x01not framing at all");
    }

    #[test]
    fn pull_stream_errors_are_extracted() {
        let body = b"{\"status\":\"Pulling fs layer\"}\n{\"errorDetail\":{\"message\":\"manifest unknown\"},\"error\":\"manifest unknown\"}\n";
        assert_eq!(pull_stream_error(body).as_deref(), Some("manifest unknown"));
        assert_eq!(pull_stream_error(b"{\"status\":\"Downloaded\"}\n"), None);
    }

    #[test]
    fn pull_stream_digest_is_the_final_digest_line() {
        let body = br#"{"status":"Pulling from library/alpine","ID":"3.19"}
{"status":"Downloaded","progressDetail":{},"ID":"abc"}
{"status":"Digest: sha256:aaaa"}
{"status":"Status: Downloaded newer image for alpine:3.19"}
"#;
        assert_eq!(pull_stream_digest(body).as_deref(), Some("sha256:aaaa"));
        // "up to date" answers carry no digest; callers keep the recorded one.
        assert_eq!(
            pull_stream_digest(br#"{"status":"Image is up to date"}"#),
            None
        );
    }

    #[tokio::test]
    async fn pull_reports_the_resolved_digest() {
        let client = client(|_method, path, _body| match path.as_str() {
            "/v1.44/images/create?fromImage=alpine&tag=3.19" => {
                json(200, "{\"status\":\"Digest: sha256:beef\"}\n")
            }
            _ => json(500, "boom"),
        });
        let digest = client.pull_image("alpine:3.19").await.unwrap();
        assert_eq!(digest.as_deref(), Some("sha256:beef"));
    }

    #[tokio::test]
    async fn list_containers_filters_by_labels() {
        let transport = Arc::new(FakeTransport::new(|method, path, _body| {
            assert_eq!(method, "GET");
            assert!(path.starts_with("/v1.44/containers/json?all=1&filters="));
            assert!(
                path.contains("io.libredev.devcontainer"),
                "filters carry the label"
            );
            json(
                200,
                r#"[{"Id":"abc","Names":["/libredev-dc-child"],"Image":"alpine","State":"running","Labels":{"io.libredev.devcontainer":"1"}}]"#,
            )
        }));
        let client = DockerClient::new(transport.clone());
        let listed = client
            .list_containers(&["io.libredev.devcontainer=1".to_owned()])
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].primary_name(), "libredev-dc-child");
        assert!(listed[0].is_running());
    }

    fn fake_child() -> (Uuid, Uuid, Uuid) {
        (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4())
    }

    #[tokio::test]
    async fn create_start_stop_remove_drive_the_allow_listed_paths() {
        let (workspace, parent, child) = fake_child();
        let spec = ContainerSpec {
            image: "alpine:3.19".to_owned(),
            cmd: vec!["sleep".to_owned(), "infinity".to_owned()],
            env: vec!["NODE_ENV=development".to_owned()],
            labels: devcontainer_labels(workspace, parent, child),
            user: Some("vscode".to_owned()),
            host_config: {
                let mut config = host_config_limits(Some(2000), Some(1024), &[]);
                config.network_mode = Some("parent-net".to_owned());
                config
            },
        };
        let expected_name = child_container_name(child);
        let transport =
            FakeTransport::new(move |method, path, body| match (method, path.as_str()) {
                ("POST", path) if path.starts_with("/v1.44/containers/create") => {
                    let sent: Value = serde_json::from_slice(&body.expect("create body")).unwrap();
                    assert_eq!(sent["Image"], "alpine:3.19");
                    assert_eq!(sent["Cmd"][0], "sleep");
                    assert_eq!(sent["Cmd"][1], "infinity");
                    assert_eq!(sent["Env"][0], "NODE_ENV=development");
                    assert_eq!(sent["User"], "vscode");
                    assert_eq!(
                        sent["Labels"]["io.libredev.child-agent"],
                        child.to_string().as_str()
                    );
                    assert_eq!(sent["Labels"]["io.libredev.devcontainer"], "1");
                    assert_eq!(sent["HostConfig"]["NanoCpus"], 2_000_000_000_u64);
                    assert_eq!(sent["HostConfig"]["Memory"], 1_073_741_824_i64);
                    assert_eq!(sent["HostConfig"]["NetworkMode"], "parent-net");
                    json(201, r#"{"Id":"cafebabe","Warnings":[]}"#)
                }
                ("POST", "/v1.44/containers/cafebabe/start")
                | ("DELETE", "/v1.44/containers/cafebabe?v=1&force=0") => json(204, ""),
                ("POST", path) if path.starts_with("/v1.44/containers/cafebabe/stop?t=10") => {
                    json(304, "")
                }
                _ => json(500, r#"{"message":"unexpected"}"#),
            });
        let expected_name_for_assert = expected_name.clone();
        let transport = Arc::new(transport);
        let client = DockerClient::new(transport.clone());

        let id = client
            .create_container(&expected_name, &spec)
            .await
            .unwrap();
        assert_eq!(id, "cafebabe");
        client.start_container("cafebabe").await.unwrap();
        client
            .stop_container("cafebabe", std::time::Duration::from_secs(10))
            .await
            .unwrap();
        client
            .remove_container("cafebabe", true, false, false)
            .await
            .unwrap();
        let calls = transport.calls();
        assert_eq!(
            calls[0],
            (
                "POST".to_owned(),
                format!("/v1.44/containers/create?name={expected_name_for_assert}")
            )
        );
    }

    #[tokio::test]
    async fn daemon_errors_map_to_the_ldc02_class() {
        let client = client(|_method, path, _body| match path.as_str() {
            "/v1.44/containers/gone/json" => json(404, r#"{"message":"No such container: gone"}"#),
            "/v1.44/images/create?fromImage=nope&tag=latest" => {
                json(200, r#"{"error":"pull access denied for nope"}"#)
            }
            _ => json(500, "boom"),
        });
        let error = client.inspect_container("gone").await.unwrap_err();
        assert_eq!(error.api_status(), Some(404));
        assert!(!error.is_daemon_unreachable());
        let pull = client.pull_image("nope").await.unwrap_err();
        assert!(
            matches!(&pull, DockerError::Api { message, .. } if message == "pull access denied for nope")
        );
    }

    #[tokio::test]
    async fn remove_honors_ignore_missing_and_start_maps_304() {
        let client = client(|_method, path, _body| match path.as_str() {
            "/v1.44/containers/gone?v=1&force=0" => json(404, r#"{"message":"No such container"}"#),
            "/v1.44/containers/already/start" => json(304, ""),
            _ => json(404, "{}"),
        });
        assert!(
            client
                .remove_container("gone", true, false, true)
                .await
                .is_ok()
        );
        assert!(
            client
                .remove_container("gone", true, false, false)
                .await
                .is_err()
        );
        assert!(client.start_container("already").await.is_ok());
    }

    #[tokio::test]
    async fn exec_lifecycle_uses_create_stream_and_inspect() {
        let stream_wire = {
            let mut wire = Vec::new();
            wire.extend(encode_frame(MuxStream::Stdout, b"agent stdout"));
            wire.extend(encode_frame(MuxStream::Stderr, b"agent stderr"));
            wire
        };
        let transport = Arc::new(
            FakeTransport::new(|method, path, body| match (method, path.as_str()) {
                ("POST", "/v1.44/containers/libredev-dc-child/exec") => {
                    let sent: Value = serde_json::from_slice(&body.expect("exec body")).unwrap();
                    assert_eq!(sent["AttachStdout"], true);
                    assert_eq!(sent["Tty"], false);
                    json(201, r#"{"Id":"exec99"}"#)
                }
                ("POST", "/v1.44/exec/exec99/start") => json(200, ""),
                ("GET", "/v1.44/exec/exec99/json") => {
                    json(200, r#"{"Running":false,"ExitCode":2}"#)
                }
                _ => json(500, "{}"),
            })
            .with_stream(stream_wire),
        );
        let client = DockerClient::new(transport);
        let request = ExecCreateRequest::for_child_agent(
            "libredev-dc-child",
            "https://cp.example",
            "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s",
        );
        let exec_id = client.exec_create(&request).await.unwrap();
        assert_eq!(exec_id, "exec99");
        let mut reader = client.exec_start_stream(&exec_id).await.unwrap();
        let mut captured = Vec::new();
        reader.read_to_end(&mut captured).await.unwrap();
        let demuxed = demux_stream(&captured, false);
        assert_eq!(demuxed.stdout, b"agent stdout");
        assert_eq!(demuxed.stderr, b"agent stderr");
        let state = client.exec_inspect(&exec_id).await.unwrap();
        assert!(!state.running);
        assert_eq!(state.exit_code, 2);
    }

    #[tokio::test]
    async fn policy_blocks_out_of_scope_endpoints_before_the_socket() {
        let transport = Arc::new(FakeTransport::new(|_method, _path, _body| json(200, "{}")));
        let client = DockerClient::new(transport.clone());
        let error = client
            .request("POST", "/v1.44/containers/prune", None, None)
            .await
            .unwrap_err();
        assert!(matches!(error, DockerError::Policy(_)));
        assert!(
            transport.calls().is_empty(),
            "the transport must not be touched"
        );
    }

    #[tokio::test]
    async fn archive_upload_and_download_use_the_encoded_path() {
        let client = client(|method, path, body| match (method, path.as_str()) {
            ("PUT", "/v1.44/containers/abc/archive?path=/usr/local/lib/libredev") => {
                assert_eq!(body.as_deref(), Some(b"tarbytes".as_slice()));
                json(200, "")
            }
            ("GET", "/v1.44/containers/abc/archive?path=/home/a/my%20app/.devcontainer") => {
                json(200, "tart bytes")
            }
            _ => json(500, "{}"),
        });
        client
            .upload_archive("abc", "/usr/local/lib/libredev", b"tarbytes")
            .await
            .unwrap();
        let tar = client
            .download_archive("abc", "/home/a/my app/.devcontainer")
            .await
            .unwrap();
        assert_eq!(tar, b"tart bytes");
    }

    #[tokio::test]
    async fn wait_returns_the_exit_code() {
        let client = client(|_method, path, _body| {
            assert_eq!(path, "/v1.44/containers/abc/wait");
            json(200, r#"{"StatusCode":7}"#)
        });
        assert_eq!(client.wait_container("abc").await.unwrap(), 7);
    }

    /// DECISION-B fake daemon: a real unix listener answering fixed HTTP,
    /// driving the real `UnixTransport` end to end (content-length, chunked,
    /// and a 101 hijack stream), with no live Docker anywhere.
    #[tokio::test]
    #[cfg(unix)]
    async fn unix_transport_roundtrips_against_a_fake_daemon_socket() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let socket = std::env::temp_dir().join(format!("ldk{}.sock", Uuid::new_v4().simple()));
        let listener = UnixListener::bind(&socket).expect("bind fake daemon");
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = Vec::new();
                reader
                    .read_until(b'\n', &mut request_line)
                    .await
                    .expect("request line");
                let request_line = String::from_utf8_lossy(&request_line).into_owned();
                loop {
                    let mut line = Vec::new();
                    let read = reader.read_until(b'\n', &mut line).await.expect("head");
                    if read == 0 || String::from_utf8_lossy(&line).trim_end().is_empty() {
                        break;
                    }
                }
                drop(reader);
                let response = if request_line.contains("/json") {
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"Id\":\"ok1\"}"
                } else if request_line.contains("/exec/e1/start") {
                    "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n"
                } else if request_line.contains("/exec") {
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"Id\":\"e1\"}"
                } else {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                };
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("respond");
                if request_line.contains("/exec/e1/start") {
                    stream
                        .write_all(&encode_frame(MuxStream::Stdout, b"hijacked bytes"))
                        .await
                        .expect("respond stream");
                }
                drop(stream);
            }
        });

        let client = DockerClient::new(Arc::new(UnixTransport::new(socket.clone())));

        // Buffered response with Content-Length.
        let inspect = client.inspect_container("abc").await.unwrap();
        assert_eq!(inspect.id, "ok1");

        // Buffered response with chunked framing.
        let response = client
            .request(
                "GET",
                "/v1.44/containers/abc/logs?stdout=1&stderr=1",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello world");

        // Hijacked exec stream: exec create, then raw frames off the socket.
        let exec_id = client
            .exec_create(&ExecCreateRequest::for_child_agent(
                "abc",
                "https://cp.example",
                "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s",
            ))
            .await
            .unwrap();
        assert_eq!(exec_id, "e1");
        let mut reader = client.exec_start_stream(&exec_id).await.unwrap();
        let mut captured = Vec::new();
        reader.read_to_end(&mut captured).await.unwrap();
        assert_eq!(demux_stream(&captured, false).stdout, b"hijacked bytes");

        let _ = server.await;
        let _ = std::fs::remove_file(socket);
    }

    /// A missing socket is an `LDC01`-class unreachable error naming the
    /// socket path (fail-closed, actionable).
    #[tokio::test]
    #[cfg(unix)]
    async fn missing_socket_is_actionable_unreachable() {
        let socket =
            std::env::temp_dir().join(format!("ldk-missing-{}.sock", Uuid::new_v4().simple()));
        let client = DockerClient::new(Arc::new(UnixTransport::new(socket.clone())));
        let error = client.ping().await.unwrap_err();
        assert!(error.is_daemon_unreachable());
        assert!(
            error.to_string().contains(&socket.display().to_string()),
            "the message must name the socket path: {error}"
        );
    }

    /// The streaming path must strip `Transfer-Encoding: chunked` framing:
    /// the daemon proxies exec streams chunked, and the raw hex size lines
    /// were fed to the mux demuxer as frame headers (live: "unknown docker
    /// stream type byte 56" from an `8\r\n` size line).
    #[tokio::test]
    #[cfg(unix)]
    async fn streamed_bodies_are_dechunked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let socket =
            std::env::temp_dir().join(format!("ldk-dechunk-{}.sock", Uuid::new_v4().simple()));
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut probe = [0_u8; 512];
            let _ = stream.read(&mut probe).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                      8\r\nnode v22\r\n6\r\nOK\r\n.!\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            // Close the write half so the client reaches EOF (a live
            // daemon ends the response the same way).
            let _ = stream.shutdown().await;
        });
        let transport = UnixTransport::new(socket.clone());
        let mut body = transport
            .stream("POST", "/v1.44/exec/e1/start", Some(b"{}"), None)
            .await
            .unwrap();
        let mut out = Vec::new();
        body.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"node v22OK\r\n.!");
        drop(server);
        let _ = std::fs::remove_file(&socket);
    }
}
