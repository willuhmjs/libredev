//! Startup configuration from the environment (spec 07 "Configuration via
//! environment", spec 22 section 3.4 contract).
//!
//! Token authentication uses `LIBREDEV_AGENT_URL` plus
//! `LIBREDEV_AGENT_TOKEN` (or its file fallback). Cloud instance-identity
//! authentication instead selects `LIBREDEV_AGENT_AUTH` and exchanges a fresh
//! platform proof before the authenticated API is constructed. Everything else
//! the agent needs to know about itself arrives over the wire from
//! `GET /manifest`. The devcontainer child form may pass the URL/token inputs
//! as flags; `--auth` and `--agent-name` select identity disambiguation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use libredev_agent_api::Manifest;

use crate::devcontainer::bootstrap::{BootstrapOverrides, is_container_bound_scrubbed};
use crate::identity::{IdentityConfig, InstanceIdentityProvider};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("LIBREDEV_AGENT_URL is required and must be an absolute http(s) URL")]
    MissingUrl,
    #[error(
        "LIBREDEV_AGENT_URL must use https (set LIBREDEV_AGENT_ALLOW_INSECURE=1 to allow http)"
    )]
    InsecureUrl,
    #[error("LIBREDEV_AGENT_URL must not carry userinfo")]
    UrlUserinfo,
    #[error(
        "LIBREDEV_AGENT_TOKEN or LIBREDEV_AGENT_TOKEN_FILE is required for token authentication"
    )]
    MissingToken,
    #[error(
        "LIBREDEV_AGENT_AUTH must be token, aws-instance-identity, azure-instance-identity, or google-instance-identity (got {0:?})"
    )]
    InvalidAuth(String),
    #[error("instance-identity configuration is invalid: {0}")]
    InvalidIdentity(String),
    #[error(
        "agent token is malformed: expected `ldv_ag_<id12>_<secret43>` (base62 id, base64url secret)"
    )]
    InvalidToken,
    #[error("LIBREDEV_AGENT_TOKEN_FILE could not be read: {0}")]
    TokenFile(#[source] std::io::Error),
    #[error("LIBREDEV_AGENT_LOG_SPOOL_BYTES is not a valid integer")]
    BadSpoolBytes,
}

impl ConfigError {
    /// Stable bootstrap validation code for the fatal exit-2 message
    /// (spec 38 section 4): `LDC10` URL problems, `LDC11` a token that does
    /// not resolve non-empty, `LDC12` a token failing the `ldv_ag_` grammar.
    /// `LDC13` (server-side rejection) surfaces at hello, not here. Errors
    /// outside the bootstrap taxonomy have no code.
    #[must_use]
    pub const fn code(&self) -> Option<&'static str> {
        match self {
            Self::MissingUrl | Self::InsecureUrl | Self::UrlUserinfo => Some("LDC10"),
            Self::MissingToken | Self::TokenFile(_) => Some("LDC11"),
            Self::InvalidToken => Some("LDC12"),
            Self::InvalidAuth(_) | Self::InvalidIdentity(_) | Self::BadSpoolBytes => None,
        }
    }
}

/// Fully resolved agent configuration.
#[derive(Clone)]
pub struct AgentConfig {
    /// Control plane base URL (`LIBREDEV_AGENT_URL`).
    pub url: String,
    /// Build-scoped `ldv_ag_` token. Never logged; `Debug` is redacted. This
    /// is empty only before an instance-identity exchange has supplied a
    /// credential.
    pub token: String,
    /// Cloud identity bootstrap configuration. `None` selects fixed-token
    /// authentication. An explicitly supplied token takes precedence over a
    /// provider selection, which lets child processes reuse the current
    /// credential without contacting IMDS again.
    pub identity: Option<IdentityConfig>,
    /// Durable state dir: log spool, per-script data dirs, startup markers.
    pub state_dir: PathBuf,
    /// Script and agent log dir; defaults to `<state_dir>/logs`.
    pub log_dir: PathBuf,
    /// On-disk log spool cap (`LIBREDEV_AGENT_LOG_SPOOL_BYTES`, default 8 MiB).
    pub spool_bytes: u64,
    /// Allow plain http for the control plane.
    pub allow_insecure: bool,
    /// Exit non-zero when a start script fails (default false: the agent
    /// reports `start_error` and keeps serving).
    pub exit_on_start_error: bool,
    /// Mesh attach opt-in (`LIBREDEV_AGENT_MESH`). Off unless explicitly set
    /// (spec 08 keeps mesh membership default-off; the manifest is not a
    /// substitute for the operator flag).
    pub mesh_enabled: bool,
    /// Mesh node key file override (`LIBREDEV_AGENT_MESH_KEY_FILE`). Absent
    /// means `<state_dir>/mesh/node.key`. The mesh identity loader enforces
    /// 0600 on the file.
    pub mesh_key_file: Option<PathBuf>,
    /// Mesh dial listener bind address (`LIBREDEV_AGENT_MESH_LISTEN`,
    /// e.g. `0.0.0.0:443`). Defaults to `0.0.0.0:443`.
    pub mesh_listen: String,
    /// Publicly dialable endpoints advertised to the coordinator
    /// (`LIBREDEV_AGENT_MESH_ENDPOINTS`, comma-separated `host:port`).
    /// Empty means relay-only reachability.
    pub mesh_endpoints: Vec<String>,
}

impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("url", &self.url)
            .field("token", &"[redacted]")
            .field(
                "identity",
                &self.identity.as_ref().map(|identity| identity.provider),
            )
            .field("state_dir", &self.state_dir)
            .field("log_dir", &self.log_dir)
            .field("spool_bytes", &self.spool_bytes)
            .field("allow_insecure", &self.allow_insecure)
            .field("exit_on_start_error", &self.exit_on_start_error)
            .field("mesh_enabled", &self.mesh_enabled)
            .field("mesh_key_file", &self.mesh_key_file)
            .field("mesh_listen", &self.mesh_listen)
            .field("mesh_endpoints", &self.mesh_endpoints)
            .finish()
    }
}

impl AgentConfig {
    /// Read and validate the environment contract.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] for any violation of the required contract;
    /// the binary maps these to exit code 2.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_env_with_overrides(BootstrapOverrides::default())
    }

    /// [`Self::from_env`] with the child form's flag overrides applied on top
    /// of the environment (spec 38 section 4: flag beats env).
    ///
    /// # Errors
    ///
    /// See [`Self::from_env`].
    pub fn from_env_with_overrides(overrides: BootstrapOverrides) -> Result<Self, ConfigError> {
        Self::from_lookup_with_overrides(|key| std::env::var(key).ok(), overrides)
    }

    /// Environment-independent core of [`Self::from_env`]; `lookup` supplies
    /// raw variable values (the binary passes `std::env::var`).
    ///
    /// # Errors
    ///
    /// See [`Self::from_env`].
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        Self::from_lookup_with_overrides(lookup, BootstrapOverrides::default())
    }

    /// [`Self::from_lookup`] with flag overrides; a present override value
    /// replaces its environment equivalent before validation.
    ///
    /// # Errors
    ///
    /// See [`Self::from_env`].
    #[allow(clippy::too_many_lines)]
    pub fn from_lookup_with_overrides(
        lookup: impl Fn(&str) -> Option<String>,
        overrides: BootstrapOverrides,
    ) -> Result<Self, ConfigError> {
        let present = |k: &str| lookup(k).filter(|v| !v.trim().is_empty());
        let flag = |k: &str| present(k).is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        let override_value = |v: Option<String>| v.filter(|v| !v.trim().is_empty());

        let url = override_value(overrides.url)
            .or_else(|| present("LIBREDEV_AGENT_URL"))
            .ok_or(ConfigError::MissingUrl)?;
        let parsed = url::Url::parse(&url).map_err(|_| ConfigError::MissingUrl)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ConfigError::UrlUserinfo);
        }
        let allow_insecure = flag("LIBREDEV_AGENT_ALLOW_INSECURE");
        match parsed.scheme() {
            "https" => {}
            "http" if allow_insecure => {}
            "http" => return Err(ConfigError::InsecureUrl),
            _ => return Err(ConfigError::MissingUrl),
        }

        let auth = override_value(overrides.auth)
            .or_else(|| present("LIBREDEV_AGENT_AUTH"))
            .unwrap_or_else(|| "token".to_owned());
        let provider = InstanceIdentityProvider::parse(&auth);
        if auth != "token" && provider.is_none() {
            return Err(ConfigError::InvalidAuth(auth));
        }
        let token = match (
            override_value(overrides.token),
            override_value(overrides.token_file),
            present("LIBREDEV_AGENT_TOKEN"),
            present("LIBREDEV_AGENT_TOKEN_FILE"),
        ) {
            // Precedence: override token, then any token file (override
            // before env), then the env token, then missing.
            (Some(token), _, _, _) | (None, None, Some(token), _) => Some(token),
            (None, Some(path), _, _) | (None, None, None, Some(path)) => {
                let raw = std::fs::read_to_string(path).map_err(ConfigError::TokenFile)?;
                Some(raw.trim().to_owned())
            }
            (None, None, None, None) => None,
        };
        if let Some(token) = &token
            && (token.trim().is_empty() || !canonical_agent_token(token))
        {
            return Err(if token.trim().is_empty() {
                ConfigError::MissingToken
            } else {
                ConfigError::InvalidToken
            });
        }
        // A real token is an explicit fixed-credential choice. This is also
        // what lets a child process reuse the parent's exchanged credential
        // instead of fetching another proof. With the advertised identity
        // default there is no token, so provider authentication is used.
        let identity = if token.is_none() {
            provider
                .map(|provider| {
                    let agent_name = override_value(overrides.agent_name)
                        .or_else(|| present("LIBREDEV_AGENT_NAME"));
                    let google_service_account = present("LIBREDEV_AGENT_GOOGLE_SERVICE_ACCOUNT")
                        .unwrap_or_else(|| "default".to_owned());
                    if google_service_account.trim().is_empty() {
                        return Err(ConfigError::InvalidIdentity(
                            "LIBREDEV_AGENT_GOOGLE_SERVICE_ACCOUNT must not be empty".to_owned(),
                        ));
                    }
                    let metadata_base_url = present("LIBREDEV_AGENT_METADATA_URL");
                    if let Some(base) = &metadata_base_url {
                        crate::identity::validate_metadata_base(base)
                            .map_err(ConfigError::InvalidIdentity)?;
                    }
                    Ok(IdentityConfig {
                        provider,
                        agent_name,
                        google_service_account,
                        metadata_base_url,
                    })
                })
                .transpose()?
        } else {
            None
        };
        let token = token.unwrap_or_default();
        if provider.is_none() && token.is_empty() {
            return Err(ConfigError::MissingToken);
        }

        // Workspace containers typically run the agent unprivileged, and an
        // unprivileged user cannot create `/var/lib/...`. HOME-based state
        // matches the workspace-user runtime; the absolute fallback keeps
        // HOME-less environments working for root agents.
        let state_dir = present("LIBREDEV_AGENT_STATE_DIR")
            .map(PathBuf::from)
            .or_else(|| present("HOME").map(|home| PathBuf::from(home).join(".libredev-agent")))
            .unwrap_or_else(|| PathBuf::from("/var/lib/libredev-agent"));
        let log_dir = present("LIBREDEV_AGENT_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("logs"));
        let spool_bytes = match present("LIBREDEV_AGENT_LOG_SPOOL_BYTES") {
            Some(v) => v.parse().map_err(|_| ConfigError::BadSpoolBytes)?,
            None => 8 << 20,
        };

        Ok(Self {
            url,
            token,
            identity,
            state_dir,
            log_dir,
            spool_bytes,
            allow_insecure,
            exit_on_start_error: flag("LIBREDEV_AGENT_EXIT_ON_START_ERROR"),
            mesh_enabled: flag("LIBREDEV_AGENT_MESH"),
            mesh_key_file: present("LIBREDEV_AGENT_MESH_KEY_FILE").map(PathBuf::from),
            mesh_listen: present("LIBREDEV_AGENT_MESH_LISTEN")
                .unwrap_or_else(|| "0.0.0.0:443".to_owned()),
            mesh_endpoints: present("LIBREDEV_AGENT_MESH_ENDPOINTS")
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|endpoint| !endpoint.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

/// Credential and connection-security variables that manifest entries and
/// secret values must not replace.
pub const RESERVED_CREDENTIAL_ENV_VARS: &[&str] = &[
    "LIBREDEV_AGENT_TOKEN",
    "LIBREDEV_AGENT_TOKEN_FILE",
    "LIBREDEV_AGENT_AUTH",
    "LIBREDEV_AGENT_NAME",
    "LIBREDEV_AGENT_GOOGLE_SERVICE_ACCOUNT",
    "LIBREDEV_AGENT_METADATA_URL",
    "LIBREDEV_AGENT_URL",
    "LIBREDEV_AGENT_ALLOW_INSECURE",
    "LIBREDEV_AGENT_MESH_KEY_FILE",
];

/// Whether a variable is reserved for agent bootstrap and connection security.
#[must_use]
pub fn is_reserved_credential_env(name: &str) -> bool {
    RESERVED_CREDENTIAL_ENV_VARS.contains(&name)
}

/// Directory containing binaries supplied to workspace scripts.
#[must_use]
pub fn script_bin_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("script-bin")
}

/// Build the environment shared by login shells and script processes.
///
/// Precedence is identity, inherited environment, expanded manifest values,
/// raw secret values, then agent credential overrides. The script bin directory
/// is always prepended to `PATH` last.
///
/// The inherited environment is scrubbed of the container-bound classes
/// (spec 38 section 4: `DOCKER_*`, `LIBREDEV_AGENT_TOKEN`,
/// `LIBREDEV_WORKSPACE_AGENT_NAME`, `LIBREDEV_AGENT_*_ENABLE`); the agent's
/// own credential is injected from the validated config afterwards, so the
/// scrub removes only what leaked in from the parent process.
#[must_use]
pub fn command_environment<S: std::hash::BuildHasher>(
    cfg: &AgentConfig,
    manifest: &Manifest,
    inherited: &HashMap<String, String, S>,
) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("LIBREDEV".to_owned(), "true".to_owned());
    env.insert(
        "LIBREDEV_WORKSPACE_NAME".to_owned(),
        manifest.workspace_name.clone(),
    );
    env.insert(
        "LIBREDEV_AGENT_NAME".to_owned(),
        manifest.agent_name.clone(),
    );
    env.insert(
        "LIBREDEV_WORKSPACE_OWNER_NAME".to_owned(),
        manifest.owner_username.clone(),
    );
    env.insert(
        "LIBREDEV_WORKSPACE_ID".to_owned(),
        manifest.workspace_id.clone(),
    );
    env.insert(
        "LIBREDEV_WORKSPACE_BUILD_ID".to_owned(),
        manifest.workspace_build_id.clone(),
    );
    env.insert(
        "LIBREDEV_WORKSPACE_TEMPLATE_ID".to_owned(),
        manifest.template_id.clone(),
    );
    env.insert(
        "LIBREDEV_WORKSPACE_TEMPLATE_NAME".to_owned(),
        manifest.template_name.clone(),
    );
    env.extend(
        inherited
            .iter()
            .filter(|(key, _)| !is_container_bound_scrubbed(key))
            .map(|(key, value)| (key.clone(), value.clone())),
    );

    for (key, value) in &manifest.environment_variables {
        if is_reserved_credential_env(key) {
            continue;
        }
        let expanded = expand_env(value, &env);
        env.insert(key.clone(), expanded);
    }
    for secret in &manifest.secrets {
        if !secret.name.is_empty()
            && secret.file_path.is_empty()
            && !is_reserved_credential_env(&secret.name)
        {
            env.insert(secret.name.clone(), secret.value.clone());
        }
    }

    if !cfg.token.is_empty() {
        env.insert("LIBREDEV_AGENT_TOKEN".to_owned(), cfg.token.clone());
    }
    env.insert(
        "LIBREDEV_AGENT_AUTH".to_owned(),
        cfg.identity
            .as_ref()
            .map_or("token", |identity| identity.provider.as_str())
            .to_owned(),
    );
    env.insert("LIBREDEV_AGENT_URL".to_owned(), cfg.url.clone());
    env.insert(
        "LIBREDEV_AGENT_ALLOW_INSECURE".to_owned(),
        cfg.allow_insecure.to_string(),
    );

    let bin_dir = script_bin_dir(&cfg.state_dir);
    let path = match env.get("PATH") {
        Some(path) if !path.is_empty() => {
            let separator = if cfg!(windows) { ";" } else { ":" };
            format!("{}{separator}{path}", bin_dir.display())
        }
        _ => bin_dir.display().to_string(),
    };
    env.insert("PATH".to_owned(), path);
    env
}

/// `LIBREDEV_SSH_SESSION_TYPE` marks interactive terminal streams so
/// in-workspace tooling can tell it runs inside an SSH/PTY session
/// (spec 22 §3.4; Coder parity: `CODER_SSH_SESSION_TYPE`).
pub const SSH_SESSION_TYPE_ENV: &str = "LIBREDEV_SSH_SESSION_TYPE";
/// Value of [`SSH_SESSION_TYPE_ENV`] for the terminal (tty) path.
pub const SSH_SESSION_TYPE_TTY: &str = "tty";

/// Environment for interactive terminal streams: the shared command
/// environment plus the SSH session marker. Script processes never see it.
#[must_use]
pub fn terminal_environment<S: std::hash::BuildHasher>(
    base: &HashMap<String, String, S>,
) -> std::collections::BTreeMap<String, String> {
    let mut env = base
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    env.insert(
        SSH_SESSION_TYPE_ENV.to_owned(),
        SSH_SESSION_TYPE_TTY.to_owned(),
    );
    env
}

/// Whether `raw` is a canonical `ldv_ag_<id12>_<secret43>` agent token,
/// mirroring the server's `authn::tokens::parse` rules exactly (base62 id,
/// base64url secret decoding to 32 bytes) so the agent never keeps a
/// credential the server would refuse.
#[must_use]
pub fn canonical_agent_token(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("ldv_ag_") else {
        return false;
    };
    let Some((id, secret)) = rest.split_once('_') else {
        return false;
    };
    id.len() == 12
        && id.bytes().all(|b| b.is_ascii_alphanumeric())
        && secret.len() == 43
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && URL_SAFE_NO_PAD
            .decode(secret)
            .is_ok_and(|decoded| decoded.len() == 32)
}

/// Location of the current credential persisted after a server rotation.
#[must_use]
pub fn persisted_token_path(state_dir: &Path) -> PathBuf {
    state_dir.join("token")
}

/// Load the current credential left by an earlier process.
///
/// A missing file preserves the bootstrap environment credential. A present
/// file must contain one canonical token; malformed state is never silently
/// replaced with a stale bootstrap credential.
///
/// # Errors
///
/// Returns [`ConfigError::TokenFile`] for read failures and
/// [`ConfigError::InvalidToken`] for malformed persisted contents.
pub fn load_persisted_token(state_dir: &Path) -> Result<Option<String>, ConfigError> {
    let path = persisted_token_path(state_dir);
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(ConfigError::TokenFile(error)),
    };
    let token = raw.trim();
    if token.is_empty() {
        return Err(ConfigError::MissingToken);
    }
    if !canonical_agent_token(token) {
        return Err(ConfigError::InvalidToken);
    }
    Ok(Some(token.to_owned()))
}

/// Publish a complete file by atomic replacement, with owner-only permissions
/// on Unix. The temporary file lives beside the destination so rename cannot
/// cross filesystems.
pub(crate) fn atomic_write_owner_only(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "credential path has no parent",
        )
    })?;
    std::fs::create_dir_all(parent)?;
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "credential path has no file name",
        )
    })?;
    let mut temporary_name = name.to_os_string();
    temporary_name.push(format!(".{}.tmp", uuid::Uuid::new_v4()));
    let temporary = path.with_file_name(temporary_name);

    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)?;
        sync_parent(path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

fn expand_env(value: &str, base: &HashMap<String, String>) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'{') {
            chars.next();
            let mut name = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                if next == '}' {
                    closed = true;
                    break;
                }
                name.push(next);
            }
            if closed {
                out.push_str(base.get(&name).map(String::as_str).unwrap_or(""));
            } else {
                out.push_str("${");
                out.push_str(&name);
            }
            continue;
        }
        let mut name = String::new();
        while chars
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            name.push(chars.next().expect("peeked"));
        }
        if name.is_empty() {
            out.push('$');
        } else {
            out.push_str(base.get(&name).map(String::as_str).unwrap_or(""));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

    #[test]
    fn debug_redacts_token() {
        let cfg = AgentConfig {
            url: "https://cp.example".to_owned(),
            token: VALID_TOKEN.to_owned(),
            identity: None,
            state_dir: PathBuf::from("/state"),
            log_dir: PathBuf::from("/state/logs"),
            spool_bytes: 1 << 20,
            allow_insecure: false,
            exit_on_start_error: false,
            mesh_enabled: false,
            mesh_key_file: None,
            mesh_listen: "0.0.0.0:443".to_owned(),
            mesh_endpoints: Vec::new(),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("bbbbbbbb"));
        assert!(rendered.contains("[redacted]"));
    }

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k: &str| {
            owned
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn two_var_bootstrap_contract() {
        let cfg = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://cp.example"),
            ("LIBREDEV_AGENT_TOKEN", VALID_TOKEN),
        ]))
        .expect("two-var contract must load");
        assert_eq!(cfg.state_dir, PathBuf::from("/var/lib/libredev-agent"));
        assert_eq!(cfg.log_dir, PathBuf::from("/var/lib/libredev-agent/logs"));
        assert_eq!(cfg.spool_bytes, 8 << 20);
    }

    #[test]
    fn instance_identity_provider_selection_needs_no_bootstrap_token() {
        for (raw, expected) in [
            ("aws-instance-identity", InstanceIdentityProvider::Aws),
            ("azure-instance-identity", InstanceIdentityProvider::Azure),
            ("google-instance-identity", InstanceIdentityProvider::Google),
        ] {
            let cfg = AgentConfig::from_lookup(vars(&[
                ("LIBREDEV_AGENT_URL", "https://cp.example"),
                ("LIBREDEV_AGENT_AUTH", raw),
                ("LIBREDEV_AGENT_NAME", "agent-a"),
                ("LIBREDEV_AGENT_METADATA_URL", "http://127.0.0.1:8080"),
            ]))
            .unwrap_or_else(|error| panic!("{raw} must not require a token: {error}"));
            assert_eq!(cfg.token, "");
            let identity = cfg.identity.expect("identity config");
            assert_eq!(identity.provider, expected);
            assert_eq!(identity.agent_name.as_deref(), Some("agent-a"));
            assert_eq!(
                identity.metadata_base_url.as_deref(),
                Some("http://127.0.0.1:8080")
            );
        }
    }

    #[test]
    fn metadata_override_rejects_non_imds_origins_at_config_time() {
        let error = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://cp.example"),
            ("LIBREDEV_AGENT_AUTH", "aws-instance-identity"),
            ("LIBREDEV_AGENT_METADATA_URL", "http://example.com"),
        ]))
        .expect_err("metadata override must be restricted");
        assert!(matches!(error, ConfigError::InvalidIdentity(_)));
    }

    #[test]
    fn explicit_token_reuses_credential_instead_of_reentering_identity() {
        let cfg = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://cp.example"),
            ("LIBREDEV_AGENT_AUTH", "aws-instance-identity"),
            ("LIBREDEV_AGENT_TOKEN", VALID_TOKEN),
        ]))
        .expect("explicit token takes precedence");
        assert!(cfg.identity.is_none());
        assert_eq!(cfg.token, VALID_TOKEN);
    }

    #[test]
    fn auth_flag_and_agent_name_override_environment() {
        let cfg = AgentConfig::from_lookup_with_overrides(
            vars(&[
                ("LIBREDEV_AGENT_URL", "https://cp.example"),
                ("LIBREDEV_AGENT_AUTH", "token"),
                ("LIBREDEV_AGENT_NAME", "env-agent"),
            ]),
            BootstrapOverrides {
                auth: Some("azure-instance-identity".to_owned()),
                agent_name: Some("flag-agent".to_owned()),
                ..BootstrapOverrides::default()
            },
        )
        .expect("identity flags");
        let identity = cfg.identity.expect("identity config");
        assert_eq!(identity.provider, InstanceIdentityProvider::Azure);
        assert_eq!(identity.agent_name.as_deref(), Some("flag-agent"));
    }

    #[test]
    fn invalid_auth_is_a_configuration_error_not_a_missing_token_error() {
        let error = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://cp.example"),
            ("LIBREDEV_AGENT_AUTH", "instance-id"),
        ]))
        .expect_err("generic instance-id cannot select a proof");
        assert!(matches!(error, ConfigError::InvalidAuth(_)));
    }

    #[test]
    fn state_dir_defaults_under_home_for_unprivileged_agents() {
        let cfg = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://cp.example"),
            ("LIBREDEV_AGENT_TOKEN", VALID_TOKEN),
            ("HOME", "/home/coder"),
        ]))
        .expect("HOME-based state default must load");
        assert_eq!(cfg.state_dir, PathBuf::from("/home/coder/.libredev-agent"));
        assert_eq!(
            cfg.log_dir,
            PathBuf::from("/home/coder/.libredev-agent/logs")
        );
    }

    #[test]
    fn validation_failures_map_to_exit_two() {
        let token = ("LIBREDEV_AGENT_TOKEN", VALID_TOKEN);
        assert!(matches!(
            AgentConfig::from_lookup(vars(&[])),
            Err(ConfigError::MissingUrl)
        ));
        assert!(matches!(
            AgentConfig::from_lookup(vars(&[("LIBREDEV_AGENT_URL", "https://cp.example")])),
            Err(ConfigError::MissingToken)
        ));
        assert!(matches!(
            AgentConfig::from_lookup(vars(&[("LIBREDEV_AGENT_URL", "http://cp.example"), token,])),
            Err(ConfigError::InsecureUrl)
        ));
        assert!(
            AgentConfig::from_lookup(vars(&[
                ("LIBREDEV_AGENT_URL", "http://cp.example"),
                ("LIBREDEV_AGENT_ALLOW_INSECURE", "1"),
                token,
            ]))
            .is_ok()
        );
        assert!(matches!(
            AgentConfig::from_lookup(vars(&[
                ("LIBREDEV_AGENT_URL", "https://cp.example"),
                token,
                ("LIBREDEV_AGENT_LOG_SPOOL_BYTES", "lots"),
            ])),
            Err(ConfigError::BadSpoolBytes)
        ));
    }

    #[test]
    fn token_file_is_trimmed_once() {
        let path =
            std::env::temp_dir().join(format!("libredev-agent-tokenfile-{}", uuid::Uuid::new_v4()));
        std::fs::write(
            &path,
            "  ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s\n",
        )
        .unwrap();
        let cfg = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://cp.example"),
            (
                "LIBREDEV_AGENT_TOKEN_FILE",
                path.to_str().expect("utf-8 temp path"),
            ),
        ]))
        .unwrap();
        assert_eq!(
            cfg.token,
            "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn persisted_current_token_is_reloaded_and_validated() {
        let dir = std::env::temp_dir().join(format!(
            "libredev-agent-persisted-token-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_persisted_token(&dir).unwrap(), None);

        let rotated = "ldv_ag_cccccccccccc_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";
        std::fs::write(persisted_token_path(&dir), format!("{rotated}\n")).unwrap();
        assert_eq!(
            load_persisted_token(&dir).unwrap().as_deref(),
            Some(rotated)
        );

        std::fs::write(persisted_token_path(&dir), "not-a-token").unwrap();
        assert!(matches!(
            load_persisted_token(&dir),
            Err(ConfigError::InvalidToken)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn credential_replacement_enforces_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "libredev-agent-credential-mode-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = persisted_token_path(&dir);
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write_owner_only(&path, b"new-credential").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new-credential");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let entries = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(entries, 1, "temporary credential files must be cleaned up");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn terminal_environment_marks_sessions_and_keeps_base() {
        assert_eq!(SSH_SESSION_TYPE_ENV, "LIBREDEV_SSH_SESSION_TYPE");
        assert_eq!(SSH_SESSION_TYPE_TTY, "tty");
        let mut base = HashMap::new();
        base.insert("LIBREDEV_WORKSPACE_NAME".to_owned(), "dev".to_owned());
        let terminal = terminal_environment(&base);
        assert_eq!(
            terminal.get(SSH_SESSION_TYPE_ENV).map(String::as_str),
            Some(SSH_SESSION_TYPE_TTY)
        );
        assert_eq!(
            terminal.get("LIBREDEV_WORKSPACE_NAME").map(String::as_str),
            Some("dev")
        );
    }

    #[test]
    fn bootstrap_validation_codes_match_spec_38() {
        assert_eq!(ConfigError::MissingUrl.code(), Some("LDC10"));
        assert_eq!(ConfigError::InsecureUrl.code(), Some("LDC10"));
        assert_eq!(ConfigError::UrlUserinfo.code(), Some("LDC10"));
        assert_eq!(ConfigError::MissingToken.code(), Some("LDC11"));
        assert_eq!(ConfigError::InvalidToken.code(), Some("LDC12"));
        assert_eq!(ConfigError::BadSpoolBytes.code(), None);
    }

    #[test]
    fn url_with_userinfo_is_ldc10() {
        let err = AgentConfig::from_lookup(vars(&[
            ("LIBREDEV_AGENT_URL", "https://admin:pass@cp.example"),
            ("LIBREDEV_AGENT_TOKEN", VALID_TOKEN),
        ]))
        .expect_err("userinfo URLs are rejected");
        assert!(matches!(err, ConfigError::UrlUserinfo));
        assert_eq!(err.code(), Some("LDC10"));
    }

    #[test]
    fn flags_beat_environment_for_both_bootstrap_inputs() {
        let cfg = AgentConfig::from_lookup_with_overrides(
            vars(&[
                ("LIBREDEV_AGENT_URL", "https://env.example"),
                (
                    "LIBREDEV_AGENT_TOKEN",
                    "ldv_ag_bbbbbbbbbbb_aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                ),
            ]),
            BootstrapOverrides {
                url: Some("https://flag.example".to_owned()),
                token: Some(VALID_TOKEN.to_owned()),
                ..BootstrapOverrides::default()
            },
        )
        .expect("flag overrides load");
        assert_eq!(cfg.url, "https://flag.example");
        assert_eq!(cfg.token, VALID_TOKEN);
    }

    #[test]
    fn empty_flag_values_fall_back_to_environment() {
        let cfg = AgentConfig::from_lookup_with_overrides(
            vars(&[
                ("LIBREDEV_AGENT_URL", "https://env.example"),
                ("LIBREDEV_AGENT_TOKEN", VALID_TOKEN),
            ]),
            BootstrapOverrides {
                url: Some("   ".to_owned()),
                token_file: Some(String::new()),
                ..BootstrapOverrides::default()
            },
        )
        .expect("blank flags do not shadow the environment");
        assert_eq!(cfg.url, "https://env.example");
    }

    #[test]
    fn command_environment_scrubs_container_bound_inheritance() {
        let cfg = AgentConfig {
            url: "https://cp.example".to_owned(),
            token: VALID_TOKEN.to_owned(),
            identity: None,
            state_dir: PathBuf::from("/state"),
            log_dir: PathBuf::from("/state/logs"),
            spool_bytes: 1 << 20,
            allow_insecure: false,
            exit_on_start_error: false,
            mesh_enabled: false,
            mesh_key_file: None,
            mesh_listen: "0.0.0.0:443".to_owned(),
            mesh_endpoints: Vec::new(),
        };
        let inherited = HashMap::from([
            (
                "DOCKER_HOST".to_owned(),
                "unix:///run/docker.sock".to_owned(),
            ),
            ("DOCKER_CONTEXT".to_owned(), "default".to_owned()),
            (
                "LIBREDEV_WORKSPACE_AGENT_NAME".to_owned(),
                "main".to_owned(),
            ),
            (
                "LIBREDEV_AGENT_DEVCONTAINERS_ENABLE".to_owned(),
                "1".to_owned(),
            ),
            ("SHELL".to_owned(), "/bin/bash".to_owned()),
        ]);
        let env = command_environment(&cfg, &Manifest::default(), &inherited);
        assert!(!env.contains_key("DOCKER_HOST"));
        assert!(!env.contains_key("DOCKER_CONTEXT"));
        assert!(!env.contains_key("LIBREDEV_WORKSPACE_AGENT_NAME"));
        assert!(!env.contains_key("LIBREDEV_AGENT_DEVCONTAINERS_ENABLE"));
        // The agent's own credential and unrelated inherited vars survive.
        assert_eq!(
            env.get("LIBREDEV_AGENT_TOKEN").map(String::as_str),
            Some(VALID_TOKEN)
        );
        assert_eq!(env.get("SHELL").map(String::as_str), Some("/bin/bash"));
    }
}
