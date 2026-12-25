//! Typed deployment configuration with flag > env > TOML > default precedence.
//!
//! Canonical environment names are derived from kebab-case flags by replacing
//! dashes with underscores, uppercasing, and adding `LIBREDEV_`. The override
//! table is the single inventory used by loading, provenance, and name listings.
//! Approved legacy aliases still load; each use yields a [`ConfigWarning`] on
//! [`ResolvedConfig::warnings`] naming the canonical replacement so the caller
//! (server boot, CLI) can log it once through its own subscriber. Unknown keys
//! in config files are rejected with the offending keys listed, and unknown
//! `LIBREDEV_*` variables owned by no process surface are rejected. Supported
//! variables owned by other process surfaces are passed through. Control-plane
//! listeners are separate per spec 31 F7: health on `127.0.0.1:9120`, metrics
//! on `127.0.0.1:9121`, never sharing the API listener or each other.

#[cfg(feature = "cli")]
pub mod cli;
pub mod secret;
mod serde_str;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

pub use crate::secret::{
    EnvelopeKeyringConfig, EnvelopeKeyringError, SecretKey, SecretKeyError, VersionedSecretKey,
};
use crate::serde_str::parse_list;

/// Anything that can go wrong while loading or validating a [`ServerConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The config or secret file could not be read.
    #[error("failed to read file {}: {source}", path.display())]
    Io {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying IO error.
        source: std::io::Error,
    },
    /// The config file is not valid TOML or does not match the schema.
    #[error("invalid TOML in config file {}: {source}", .path.as_deref().map_or_else(|| "<string>".to_owned(), |p| p.display().to_string()))]
    Toml {
        /// File the parse came from, when known.
        path: Option<PathBuf>,
        /// TOML or serde error.
        source: toml::de::Error,
    },
    /// The config file contains keys the schema does not know. Every
    /// offending dotted key is listed so one run names all mistakes.
    #[error("unknown keys in configuration {}: {} (remove them or use the canonical names)", .path.as_deref().map_or_else(|| "<string>".to_owned(), |p| p.display().to_string()), .keys.join(", "))]
    UnknownTomlKeys {
        /// File the keys came from, when known.
        path: Option<PathBuf>,
        /// Offending dotted keys, sorted, outermost first.
        keys: Vec<String>,
    },
    /// The current configuration could not be serialized back to TOML.
    #[error("failed to serialize configuration to TOML: {0}")]
    Serialize(String),
    /// An env var or flag value could not be parsed for its target field.
    #[error("invalid value for {key:?}: {value:?} ({message})")]
    InvalidValue {
        /// Env var or flag name that carried the value.
        key: String,
        /// Rejected value.
        value: String,
        /// Why it was rejected.
        message: String,
    },
    /// A `LIBREDEV_*` env var is not supported by any process surface.
    #[error("unknown environment variable {0} (check spelling; see supported_env_var_names())")]
    UnknownEnvVar(String),
    /// A flag name passed to the merge helper is not known.
    #[error("unknown flag --{0} (check spelling; see flag_names())")]
    UnknownFlag(String),
    /// The assembled configuration failed validation.
    #[error("configuration is invalid:\n  - {}", .problems.join("\n  - "))]
    Validation {
        /// Individual problems, in struct order.
        problems: Vec<String>,
    },
}

/// A secret value: redacted in `Debug` and on serialization.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Masked", try_from = "String")]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a secret value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The plaintext secret. Call sites must not log the result.
    #[must_use]
    pub fn reveal(&self) -> &str {
        &self.0
    }

    /// Whether the secret carries no value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(\"***\")")
    }
}

#[derive(Serialize)]
struct Masked(&'static str);

impl From<SecretString> for Masked {
    fn from(_: SecretString) -> Self {
        Self("***")
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// A validated, credential-free list of external token-handler URLs.
///
/// Entries are normalized to `scheme://host[:port][/path]`. Only custom
/// protocols are accepted: HTTP(S), userinfo, query strings, fragments,
/// encoded paths, and ambiguous hosts are rejected. The inner list is private
/// so an invalid value cannot be constructed and later rendered accidentally.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TokenHandlerAllowlist(Vec<String>);

impl TokenHandlerAllowlist {
    /// Validate and normalize entries, removing duplicates while preserving
    /// their first-seen order. Errors identify only the entry index, never the
    /// supplied value (which may contain credentials).
    ///
    /// # Errors
    /// Returns an index-only error when an entry is not a valid custom handler URL.
    pub fn new<I, S>(entries: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut normalized = Vec::new();
        for (index, entry) in entries.into_iter().enumerate() {
            let canonical = normalize_token_handler(entry.as_ref())
                .map_err(|()| format!("token handler allowlist entry {index} is invalid"))?;
            if !normalized.contains(&canonical) {
                normalized.push(canonical);
            }
        }
        Ok(Self(normalized))
    }

    /// The normalized entries, safe to project to an authenticated client.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    /// Whether no external handler is allowed to receive a token.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Re-check the invariant at the configuration validation boundary.
    ///
    /// # Errors
    /// Returns an index-only error when an entry is invalid or not normalized.
    pub fn validate(&self) -> Result<(), String> {
        for (index, entry) in self.0.iter().enumerate() {
            let canonical = normalize_token_handler(entry)
                .map_err(|()| format!("token handler allowlist entry {index} is invalid"))?;
            if canonical != *entry {
                return Err(format!(
                    "token handler allowlist entry {index} is not normalized"
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for TokenHandlerAllowlist {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("TokenHandlerAllowlist")
            .field(&self.0)
            .finish()
    }
}

impl Serialize for TokenHandlerAllowlist {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TokenHandlerAllowlist {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let entries = Vec::<String>::deserialize(deserializer)?;
        Self::new(entries).map_err(|_| serde::de::Error::custom("invalid token handler allowlist"))
    }
}

fn normalize_token_handler(raw: &str) -> Result<String, ()> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(());
    }
    let authority = raw.split_once("://").map_or("", |(_, rest)| {
        rest.split(['/', '?', '#']).next().unwrap_or(rest)
    });
    if authority.contains('@') || authority.contains('%') {
        return Err(());
    }
    let url = Url::parse(raw).map_err(|_| ())?;
    if matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(());
    }
    let host = url.host_str().ok_or(())?;
    if host.is_empty() || !host.is_ascii() || url.path().contains('%') {
        return Err(());
    }
    if url
        .path()
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(());
    }
    let scheme = url.scheme().to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let authority = url
        .port()
        .map_or(host.clone(), |port| format!("{host}:{port}"));
    let path = if url.path() == "/" { "" } else { url.path() };
    Ok(format!("{scheme}://{authority}{path}"))
}

/// Log output encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable output.
    Human,
    /// Structured JSON output.
    Json,
}

/// Minimum TLS protocol version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsMinVersion {
    /// TLS 1.2.
    #[default]
    #[serde(rename = "tls12")]
    Tls12,
    /// TLS 1.3.
    #[serde(rename = "tls13")]
    Tls13,
}

/// TLS client certificate authentication policy (`tls.client_auth`,
/// canonical env `LIBREDEV_TLS_CLIENT_AUTH`, flag `--tls-client-auth`).
///
/// Governs what the HTTPS listener demands of connecting clients. Values
/// outside this set are rejected at parse time (config file, env, and flag).
///
/// | value | no certificate | certificate chaining to `tls.client_ca_file` | other certificate |
/// |---|---|---|---|
/// | `none` (default) | accepted | accepted | accepted |
/// | `request` | accepted | accepted | accepted (content not verified) |
/// | `require-any` | rejected | accepted | accepted (content not verified) |
/// | `verify-if-given` | accepted | accepted | rejected |
/// | `require-and-verify` | rejected | accepted | rejected |
///
/// `verify-if-given` and `require-and-verify` verify presented certificates
/// against `tls.client_ca_file`, so that file is required with them; omitting
/// it fails config validation. `request` and `require-any` accept any
/// certificate the client presents without chain verification (the handshake
/// signature binding is still checked); they exist for operator flexibility,
/// and deployment policy should prefer `require-and-verify` on internal
/// listeners. Per decision C19, client certificates that libredev mints for
/// both-endpoints-mine hops are ECDSA P-384; the sole carve-out that keeps
/// certificates verified-if-present rather than required is the external
/// go-plugin host hop, which is not served by this listener.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsClientAuth {
    /// Do not request a client certificate.
    #[default]
    None,
    /// Ask for a certificate without requiring it; presented certificates
    /// are accepted without chain verification.
    Request,
    /// Require a certificate without verifying its issuer.
    RequireAny,
    /// Verify a certificate when the client provides one, against
    /// `tls.client_ca_file`; absence is accepted.
    VerifyIfGiven,
    /// Require a certificate that verifies against `tls.client_ca_file`;
    /// absence or a non-chaining certificate aborts the handshake.
    RequireAndVerify,
}

impl TlsClientAuth {
    /// Kebab-case config value, matching the `Deserialize` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Request => "request",
            Self::RequireAny => "require-any",
            Self::VerifyIfGiven => "verify-if-given",
            Self::RequireAndVerify => "require-and-verify",
        }
    }

    /// Whether this policy verifies presented certificates against a CA
    /// bundle, and therefore requires `tls.client_ca_file`.
    #[must_use]
    pub const fn requires_client_ca(self) -> bool {
        matches!(self, Self::VerifyIfGiven | Self::RequireAndVerify)
    }
}

/// Deployment-wide second-factor requirement (`mfa.require_mfa`, canonical
/// env `LIBREDEV_REQUIRE_MFA`, flag `--require-mfa`). The value spellings
/// match the `RequiredFactor` wire names the server enforces
/// (`libredev-server/src/mfa/mod.rs`); spec 15 section 12 authors the policy
/// itself ("admin policy require MFA", free and built-in, never a license
/// gate). Values outside this set are rejected at parse time (config file,
/// env, and flag).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequireMfa {
    /// No deployment-wide second-factor requirement (the default).
    #[default]
    Off,
    /// The identity provider is the second factor; password primaries are
    /// refused.
    Oidc,
    /// A discoverable passkey must complete the sign-in.
    Passkey,
    /// A TOTP or recovery code must complete the sign-in.
    Totp,
}

impl RequireMfa {
    /// Lowercase config value, matching the `Deserialize` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Oidc => "oidc",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
        }
    }
}

/// The closed, LibreDev-owned static experiment catalog.
///
/// This is deliberately not a user-scoped experiment system and does not
/// include Coder Agents experiments or runtime CEL rules. Each variant has a
/// stable wire name and a default that preserves the behavior of a deployment
/// which predates the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Experiment {
    /// Publish fleet-wide workspace build updates on the global realtime topic.
    FleetBuildUpdates,
    /// Enqueue and dispatch fleet notifications.
    FleetNotifications,
}

impl Experiment {
    /// Stable LibreDev TOML/JSON name for this experiment.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FleetBuildUpdates => "fleet_build_updates",
            Self::FleetNotifications => "fleet_notifications",
        }
    }

    /// Whether this experiment preserves current behavior when unset.
    #[must_use]
    #[allow(clippy::match_same_arms)]
    pub const fn default_enabled(self) -> bool {
        match self {
            Self::FleetBuildUpdates | Self::FleetNotifications => true,
        }
    }

    /// Read this experiment's effective value from a configuration snapshot.
    #[must_use]
    pub const fn enabled(self, config: &ExperimentsConfig) -> bool {
        match self {
            Self::FleetBuildUpdates => config.fleet_build_updates,
            Self::FleetNotifications => config.fleet_notifications,
        }
    }

    /// Set only this experiment, leaving every other flag independent.
    pub fn set(self, config: &mut ExperimentsConfig, enabled: bool) {
        match self {
            Self::FleetBuildUpdates => config.fleet_build_updates = enabled,
            Self::FleetNotifications => config.fleet_notifications = enabled,
        }
    }
}

/// The complete static catalog. Adding a flag requires adding an explicit
/// variant here; unknown names are never accepted as a dynamic extension.
pub const EXPERIMENT_CATALOG: &[Experiment] = &[
    Experiment::FleetBuildUpdates,
    Experiment::FleetNotifications,
];

/// LibreDev-owned static experiment switches.
///
/// Both switches default to `true`, which is the behavior before the catalog
/// existed. The struct is closed to unknown fields so a typo or a Coder-only
/// experiment cannot silently become a no-op configuration key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExperimentsConfig {
    /// Whether fleet build updates are published and dispatched.
    pub fleet_build_updates: bool,
    /// Whether fleet notifications are enqueued and dispatched.
    pub fleet_notifications: bool,
}

impl Default for ExperimentsConfig {
    fn default() -> Self {
        Self {
            fleet_build_updates: Experiment::FleetBuildUpdates.default_enabled(),
            fleet_notifications: Experiment::FleetNotifications.default_enabled(),
        }
    }
}

impl ExperimentsConfig {
    /// Read one member of the closed catalog.
    #[must_use]
    pub const fn get(&self, experiment: Experiment) -> bool {
        experiment.enabled(self)
    }

    /// Change one member of the closed catalog without coupling the others.
    pub fn set(&mut self, experiment: Experiment, enabled: bool) {
        experiment.set(self, enabled);
    }
}

/// Everything the control plane needs to boot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
// Flat TOML/env mirror of the server surface; see the sibling config structs.
#[allow(clippy::struct_excessive_bools)]
pub struct ServerConfig {
    /// Address for the API, web UI, mesh coordination, and relay WebSocket.
    #[serde(with = "serde_str::addr")]
    pub http_address: SocketAddr,
    /// Redirect requests whose host does not match `access_url`.
    pub redirect_to_access_url: bool,
    /// Public URL users and workspaces dial.
    #[serde(with = "serde_str::url_opt")]
    pub access_url: Option<Url>,
    /// Public wildcard URL used for workspace app hostnames.
    #[serde(with = "serde_str::wildcard_url_opt", alias = "wildcard_domain")]
    pub wildcard_access_url: Option<Url>,
    /// Bare wildcard base domain derived from `wildcard_access_url`.
    #[serde(skip)]
    pub wildcard_domain: Option<String>,
    /// HTTP server timeouts. `None` leaves the server implementation default.
    pub http: HttpConfig,
    /// Control-plane health listener and report settings.
    pub health: HealthConfig,
    /// Prometheus metrics settings.
    pub metrics: MetricsConfig,
    /// Previous metrics address field, synchronized from `metrics.address`.
    /// Kept as an approved compatibility path (decision C16); its TOML key
    /// warns with the canonical name and it is never rendered.
    #[serde(skip_serializing)]
    pub prometheus_address: SocketAddr,
    /// Profiling listener settings.
    pub pprof: PprofConfig,
    /// Postgres connection settings.
    pub postgres: PostgresConfig,
    /// Mesh coordinator settings.
    pub mesh: MeshConfig,
    /// Relay settings.
    pub relay: RelayConfig,
    /// Standalone provisioner settings.
    pub provisioner: ProvisionerConfig,
    /// Edge settings.
    pub edge: EdgeConfig,
    /// OIDC single sign-on. Absent means password login only.
    pub oidc: Option<OidcConfig>,
    /// SCIM 2.0 user provisioning. Absent (or without an `api_key`)
    /// disables the `/scim/v2` surface, which then answers a
    /// SCIM-shaped 404.
    pub scim: Option<ScimConfig>,
    /// GitHub relying-party sign-in (`/api/v1/auth/github/*`). Absent (or
    /// misconfigured) means no GitHub sign-in; distinct from the
    /// `external_auth` repository-linking providers below.
    pub github_signin: Option<GithubSigninConfig>,
    /// External Git OAuth providers used for per-user repository access.
    /// Client secrets are redacted whenever this configuration is rendered.
    pub external_auth: Vec<ExternalAuthConfig>,
    /// Outbound email settings.
    pub smtp: Option<SmtpConfig>,
    /// Outbound webhook settings. The endpoint is secret-aware because URLs
    /// can contain userinfo credentials.
    pub webhook: Option<WebhookConfig>,
    /// Web Push VAPID identity. When absent, the server can generate and
    /// encrypt a durable keypair in the database during boot.
    pub webpush: Option<WebpushConfig>,
    /// Operator-owned OTLP tracing settings.
    #[serde(rename = "trace", alias = "tracing")]
    pub tracing: TracingConfig,
    /// Logging settings.
    pub log: LogConfig,
    /// TLS material and hardening. Absent means plain HTTP.
    pub tls: Option<TlsConfig>,
    /// CIDRs whose forwarding headers are trusted.
    #[serde(with = "serde_str::ip_net_vec", alias = "proxy_trusted_origins")]
    pub trusted_proxies: Vec<IpNet>,
    /// Forwarding headers accepted from trusted origins.
    pub proxy_trusted_headers: Vec<String>,
    /// Browser session lifetime knobs.
    pub session: SessionConfig,
    /// API token lifetime knobs.
    pub token: TokenConfig,
    /// Workspace connection and token lifetime knobs.
    pub agent: AgentConfig,
    /// Database log-retention windows. Zero keeps the corresponding log type
    /// indefinitely.
    pub retention: RetentionConfig,
    /// Account-activity (dormancy) sweeper knobs. Inactive-account marking
    /// is off until an operator sets a non-zero `inactive_after` threshold.
    pub activity: ActivityConfig,
    /// Audit export sinks. Events are always written to the database trail;
    /// stdout JSON lines are on unless disabled, and `[audit.webhook]` adds
    /// a second signed-HTTP sink delivered through the durable outbox.
    pub audit: AuditConfig,
    /// Deployment-wide MFA policy. Defaults enforce no policy.
    pub mfa: MfaConfig,
    /// First-run behavior.
    pub initial_setup: InitialSetupConfig,
    /// Devcontainer master switch (spec 38 section 6). Fail-closed: with it
    /// off a build containing `libredev_devcontainer` resources still
    /// succeeds, but children park `error` with `LDC01` wording.
    pub devcontainers_enabled: bool,
    /// Docker socket override. Empty means: honor `DOCKER_HOST`, then
    /// `/var/run/docker.sock`; a value overrides both (spec 38 section 6,
    /// DECISION-B). Unix sockets only.
    pub devcontainers_docker_host: String,
    /// Registries the controller may pull from, matched on the image
    /// reference's registry host. The non-empty default is the fail-closed
    /// posture; an empty list denies everything (never "allow everything").
    pub devcontainers_registry_allowlist: Vec<String>,
    /// Registries the controller never pulls from; wins over the allowlist.
    pub devcontainers_registry_denylist: Vec<String>,
    /// Hard cap of child containers per workspace, enforced at create;
    /// over-cap starts fail `LDC06`.
    pub devcontainers_max_containers_per_workspace: i32,
    /// When false, a child resource with non-empty `gpu_ids` fails `LDC06`.
    pub devcontainers_gpu_enabled: bool,
    /// CPU limit (milli-cores) for children that declare none; 0 = unset.
    pub devcontainers_child_cpu_default_milli: i32,
    /// CPU cap for any child; over-cap requests fail `LDC06`; 0 = unlimited.
    pub devcontainers_child_cpu_max_milli: i32,
    /// Memory limit (whole megabytes) for children that declare none;
    /// 0 = unset.
    pub devcontainers_child_memory_default_mb: i32,
    /// Memory cap for any child; over-cap requests fail `LDC06`;
    /// 0 = unlimited.
    pub devcontainers_child_memory_max_mb: i32,
    /// Server-filesystem path to the packaged `libredev_agent` binary the
    /// controller installs into each child container (spec 38 section 3).
    /// Unset means child creation fails with `LDC02` wording; the runtime
    /// image ships the agent at `/usr/local/bin/libredev_agent`.
    pub devcontainers_agent_binary: Option<String>,
    /// Server-filesystem directory holding agent binaries this deployment
    /// serves to external (physical-machine / VM) agents. The
    /// `/init-script/{os}/{arch}` surface renders an install script that
    /// downloads `<dir>/libredev-agent-<os>-<arch>[.exe]`, and
    /// `/init-script/{os}/{arch}/binary` streams that file. Unset (or a file
    /// that does not exist) makes both routes answer an honest 404 pointing
    /// the operator at this key; the credentials endpoint still issues the
    /// token either way.
    pub external_agent_binary_dir: Option<String>,
    /// Template builder master switch. Off by default: while it is off the
    /// `/templates/builder/*` catalog and compose routes answer the
    /// existence-hiding 404 and the web wizard reports the builder as
    /// unavailable.
    pub template_builder_enabled: bool,
    /// Deployment root key the token-hash ring derives from (spec 35
    /// section 2). Supplied only by `--secret-key-file`,
    /// `LIBREDEV_SECRET_KEY`, or `LIBREDEV_SECRET_KEY_FILE`; a flag beats any
    /// env var and the file env var beats the direct one. Deliberately absent
    /// from TOML and rendered output. The value zeroizes on drop and redacts
    /// itself in `Debug`.
    #[serde(skip)]
    pub secret_key: Option<SecretKey>,
    /// Explicit active/retained keys for the shared secrets and OIDC envelope
    /// ring. Supplied as JSON through `--envelope-keyring`,
    /// `LIBREDEV_ENVELOPE_KEYRING`, or their `_FILE` forms. The legacy root
    /// above remains required for the other credential surfaces and is not
    /// silently inserted into this ring. Empty selects honest single-version
    /// v1 behavior from `secret_key`; explicit values never infer rotation.
    /// Deliberately absent from TOML and rendered output; keys zeroize on drop
    /// and redact in `Debug`.
    #[serde(skip)]
    pub envelope_keyring: EnvelopeKeyringConfig,
    /// Discard state when the server exits.
    pub ephemeral: bool,
    /// Disable API rate limiting.
    pub dangerous_disable_rate_limits: bool,
    /// Permit the in-memory auth store in a database-backed assembly (spec
    /// 35 section 5.3). Boot code owns the refusal; this only carries intent.
    pub dangerous_ephemeral_auth: bool,
    /// Skip startup migrations (spec 19 packaging: with the Helm migrations
    /// hook Job, the server container runs `--migrate-never` and the schema
    /// changes land in the pre-upgrade Job instead). Disabling the Job
    /// clears this flag and re-enables startup migration.
    pub migrate_never: bool,
    /// Serve dashboard-hosted path-form app traffic, decision-F6 grammar
    /// `/@{owner}/{workspace}[.{agent}]/apps/{slug}` (spec 09: off by
    /// default; enabling forces path opens to the workspace owner).
    pub path_apps: bool,
    /// Deployment-wide password sign-in kill switch (the Coder
    /// `DisablePasswordAuth` counterpart). Off by default. The flag carries
    /// intent only; the authentication lane refuses password sign-ins at
    /// runtime. It is fully independent of every other switch and never
    /// changes first-run bootstrap policy: `initial_setup.password_enabled`
    /// keeps its own binding and the setup flow is unaffected by this flag.
    pub disable_password_auth: bool,
    /// Deployment-wide user-secret file-path delivery kill switch (the Coder
    /// `DisableUserSecretFilePath` counterpart). Off by default, which keeps
    /// file-path delivery allowed. Blocking suppresses `file_path` targets
    /// at delivery time only: env targets still deliver, stored file paths
    /// are never rewritten, and returning the flag to its default re-enables
    /// delivery for the same stored paths. Boot maps this onto the secrets
    /// service's file-path policy.
    pub disable_user_secret_file_path: bool,
    /// Deployment-wide browser-only connection policy (the Coder
    /// `BrowserOnly` counterpart). Off by default, which keeps every
    /// connection path available. When set, the server refuses non-browser
    /// connections to workspaces — the raw SSH tunnel (`/agents/{id}/ssh`),
    /// TCP port forwarding (`/agents/{id}/listen`), terminal tickets minted
    /// with a non-session credential, and the desktop SSH flows that ride
    /// those transports. Browser dashboard traffic (cookie-session app dials,
    /// the dashboard terminal) is unaffected, and the template-level
    /// `browser_only` flag stacks onto this one: either one refusing is
    /// enough. Enforcement lives in `libredev-server/src/connection_policy.rs`
    /// and the agent-side relay posture is projected through the manifest's
    /// `disable_direct_connections`.
    pub browser_only: bool,
    /// Deployment-wide owner-role workspace-execution removal (the Coder
    /// `DisableOwnerRoleWorkspaceAccess` counterpart). Off by default, which
    /// keeps the coarse owner role's legacy site-wide `connect` reach. When
    /// set, the deployment-owner site grant no longer covers
    /// `(workspace, connect)`: owner-role users keep every other deployment
    /// privilege, keep connecting to workspaces they personally own, and keep
    /// connecting to foreign workspaces only when a real role grant gives
    /// them `connect` (delegated administrators are unaffected). Engine
    /// semantics, explicit-deny precedence, and every other role's grants
    /// are untouched. Enforcement lives in
    /// `libredev-server/src/authorization/resolve.rs` with the matching
    /// bypass removals in the terminal authorizer and the dial minter.
    pub disable_owner_role_workspace_execution: bool,
    /// Custom-protocol external app handlers allowed to receive a click-time
    /// session token. Empty by default; entries must be absolute non-HTTP(S)
    /// URLs without credentials, query strings, or fragments.
    pub token_handler_allowlist: TokenHandlerAllowlist,
    /// Closed LibreDev-owned static experiment switches. Both default to the
    /// pre-catalog behavior (enabled).
    pub experiments: ExperimentsConfig,
}

/// Backwards-compatible name for [`ServerConfig`].
pub type Deployment = ServerConfig;
/// Short name for [`TracingConfig`].
pub type TraceConfig = TracingConfig;

/// HTTP timeout settings, stored as integer seconds in TOML.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HttpConfig {
    /// Maximum time to read a request.
    #[serde(with = "serde_str::duration_secs_opt")]
    pub read_timeout: Option<Duration>,
    /// Maximum time to write a response.
    #[serde(with = "serde_str::duration_secs_opt")]
    pub write_timeout: Option<Duration>,
    /// Maximum idle connection time.
    #[serde(with = "serde_str::duration_secs_opt")]
    pub idle_timeout: Option<Duration>,
    /// Additional Content-Security-Policy origins, one directive per entry
    /// (`script-src https://scripts.example.com`). Empty by default, which
    /// keeps the emitted header byte-identical to the fixed baseline. The
    /// additive grammar can only widen `script-src`, `frame-src`, `img-src`,
    /// and `connect-src`; parsing and baseline composition are validated once
    /// at boot (`reports/additive-csp-policy-configuration.md`), never per
    /// request, and an unparseable list refuses the boot rather than being
    /// logged and skipped.
    pub additional_csp_policy: Vec<String>,
}

/// Health listener and report settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HealthConfig {
    /// Health listener address on its own port (spec 31 F7: control-plane
    /// health is 9120, separate from metrics on 9121 and the API listener).
    #[serde(with = "serde_str::addr")]
    pub address: SocketAddr,
    /// Full health report cache lifetime.
    #[serde(with = "serde_str::duration_secs")]
    pub check_refresh: Duration,
    /// Database latency threshold.
    #[serde(with = "serde_str::duration_millis")]
    pub check_threshold_database: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            address: SocketAddr::from(([127, 0, 0, 1], 9120)),
            check_refresh: Duration::from_secs(600),
            check_threshold_database: Duration::from_millis(15),
        }
    }
}

/// Prometheus metrics settings.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    /// Whether the dedicated metrics listener is enabled.
    pub enable: bool,
    /// Metrics listener address on its own port, separate from the health
    /// listener (spec 31 F7: control-plane metrics is 9121).
    #[serde(with = "serde_str::addr")]
    pub address: SocketAddr,
    /// Collect per-query database metrics.
    pub collect_db_queries: bool,
    /// Collect agent connection, latency, and app-session statistics.
    pub collect_agent_stats: bool,
    /// Collect high-cardinality workspace statistics.
    pub collect_workspace_stats: bool,
    /// Database-derived gauge refresh interval.
    #[serde(with = "serde_str::duration_secs")]
    pub refresh_interval: Duration,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            address: SocketAddr::from(([127, 0, 0, 1], 9121)),
            collect_db_queries: false,
            collect_agent_stats: false,
            collect_workspace_stats: false,
            refresh_interval: Duration::from_secs(60),
        }
    }
}

/// Profiling listener settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PprofConfig {
    /// Whether the profiling listener is enabled.
    pub enable: bool,
    /// Profiling listener address.
    #[serde(with = "serde_str::addr")]
    pub address: SocketAddr,
}

impl Default for PprofConfig {
    fn default() -> Self {
        Self {
            enable: false,
            address: SocketAddr::from(([127, 0, 0, 1], 6060)),
        }
    }
}

/// Postgres connection settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PostgresConfig {
    /// Connection URL, containing credentials.
    pub url: Option<SecretString>,
    /// Maximum pooled open connections.
    pub max_open_conns: u32,
    /// Maximum pooled idle connections.
    pub max_idle_conns: u32,
    /// Authentication mode: the exact strings `password` (default when
    /// absent) or `awsiamrds` (AWS RDS IAM token per connection). Boot maps
    /// the validated value through `libredev_db::PostgresAuthMode::from_str`
    /// so no config/db dependency cycle exists. Runtime tokens are never
    /// configuration: an RDS IAM token never enters `url` or any rendered
    /// config representation (`reports/aws-rds-iam-postgresql-authentication.md`).
    pub authentication_mode: Option<String>,
    /// AWS region for the RDS IAM token signer. Required in `awsiamrds`
    /// mode; ignored in `password` mode. Not a secret.
    pub aws_region: Option<String>,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            url: None,
            max_open_conns: 25,
            max_idle_conns: 5,
            authentication_mode: None,
            aws_region: None,
        }
    }
}

/// Mesh coordinator settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MeshConfig {
    /// Whether the mesh coordinator runs.
    pub enable: bool,
    /// UDP port advertised for direct `WireGuard` connections.
    pub wireguard_port: u16,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enable: true,
            wireguard_port: 51820,
        }
    }
}

/// Relay settings. Version 1 data traffic uses the control-plane WebSocket.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RelayConfig {
    /// Whether the relay server runs.
    #[serde(alias = "embedded")]
    pub enable: bool,
    /// Previous embedded-mode field, synchronized from `enable`.
    #[serde(skip)]
    pub embedded: bool,
    /// Require WebSocket transport for version 1 relay sessions.
    pub force_websockets: bool,
    /// Whether endpoints may use STUN discovery.
    pub stun_enabled: bool,
    /// Region identifier.
    pub region_id: Option<String>,
    /// Region code.
    pub region_code: Option<String>,
    /// Advertised relay URL.
    #[serde(with = "serde_str::url_opt")]
    pub url: Option<Url>,
    /// Optional relay configuration URL.
    #[serde(with = "serde_str::url_opt")]
    pub config_url: Option<Url>,
    /// Reserved QUIC/UDP listener address; no version 1 listener uses it.
    #[serde(with = "serde_str::addr")]
    pub quic_address: SocketAddr,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enable: true,
            embedded: true,
            force_websockets: true,
            stun_enabled: true,
            region_id: None,
            region_code: None,
            url: None,
            config_url: None,
            quic_address: SocketAddr::from(([127, 0, 0, 1], 3340)),
        }
    }
}

/// Standalone provisioner settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProvisionerConfig {
    /// Provisioner health listener address.
    #[serde(with = "serde_str::addr")]
    pub healthcheck_address: SocketAddr,
    /// gRPC listener for the embedded daemon plane (`provisionerd_host`).
    #[serde(with = "serde_str::addr")]
    pub daemon_address: SocketAddr,
    /// Bootstrap or CI pre-shared key.
    pub psk: Option<SecretString>,
    /// Hung-job timeout threshold (the provisioner-job timeout reaper). A
    /// started job fails once this much time has passed since its last
    /// daemon progress (lease renewal / `UpdateJob`); daemon liveness is
    /// not progress. The default (30 minutes) is conservative relative to
    /// the 90 s lease TTL plus reconnect backoff, so a transport blip can
    /// never terminalize a live apply; shorter values are operator-chosen.
    /// Zero disables this arm only.
    #[serde(with = "serde_str::duration_secs")]
    pub hung_after: Duration,
    /// Daemonless-pending timeout threshold. A queued job fails once it is
    /// at least this old *and* no online daemon able to claim it has been
    /// seen within this window (default 10 minutes). A busy-but-online
    /// fleet never loses queued work this way. Zero disables this arm only.
    #[serde(with = "serde_str::duration_secs")]
    pub pending_after: Duration,
    /// Upper bound on jobs the timeout detector terminalizes per pass
    /// (shared by both arms; default 64). Zero disables the whole detector;
    /// negatives are rejected as typos (validation).
    pub batch_limit: i64,
}

impl Default for ProvisionerConfig {
    fn default() -> Self {
        Self {
            healthcheck_address: SocketAddr::from(([127, 0, 0, 1], 9122)),
            daemon_address: SocketAddr::from(([127, 0, 0, 1], 9123)),
            psk: None,
            // Byte-identical to the detector's built-in conservative
            // defaults (reports/provisioner-job-timeout-reaper.md): an
            // unconfigured deployment boots exactly the built-in behavior.
            hung_after: Duration::from_secs(30 * 60),
            pending_after: Duration::from_secs(10 * 60),
            batch_limit: 64,
        }
    }
}

/// Edge settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EdgeConfig {
    /// Edge health and metrics listener address: edges are separate
    /// processes, so 9121 carries the edge's own probes (spec 31 F7, spec 22
    /// section 3.9). On the control plane, 9121 is the metrics listener.
    #[serde(with = "serde_str::addr")]
    pub healthcheck_address: SocketAddr,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            healthcheck_address: SocketAddr::from(([127, 0, 0, 1], 9121)),
        }
    }
}

/// When the OIDC flow calls the provider's `userinfo` endpoint in addition
/// to validating the ID token (spec 10 "OIDC claims": scopes and claims not
/// guaranteed to be in the ID token land here).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OidcUserinfoMode {
    /// Trust the ID token only; never call `userinfo`.
    Never,
    /// Call `userinfo` when the scopes asked for claims the ID token lacks
    /// (the default).
    #[default]
    Auto,
    /// Always call `userinfo` after a successful code exchange.
    Always,
}

/// Claim-to-identity reconciliation for returning OIDC users (spec 10 group
/// sync, modeled on the Coder Enterprise IdP-sync behavior but implemented
/// independently). Login applies the plan to `organization_members`,
/// `groups`/`group_members`, and `role_assignments` rows tagged
/// `source = 'oidc'` (migration 0043); manually granted rows are never
/// touched by revocation.
///
/// Mapping strings are parsed by the server lane (`oidc::reconcile`) and
/// fail closed at boot on malformed entries, mirroring
/// `oidc.group_mapping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OidcGroupSyncConfig {
    /// Master toggle. Disabled by default so existing deployments keep the
    /// gate-only (`oidc.allowed_groups`) and provisioning-only
    /// (`oidc.group_mapping`) behavior until an operator opts in.
    pub enabled: bool,
    /// Comma/space-separated `CLAIM_GROUP=ORG:GROUP` bindings: a presented
    /// claim group grants membership in the named organization group.
    pub group_mapping: Option<String>,
    /// Comma/space-separated `CLAIM_GROUP=ORG:ROLE[+ROLE]` bindings: a
    /// presented claim group grants the named organization-scope roles
    /// (builtin or custom, resolved by name at login).
    pub role_mapping: Option<String>,
    /// Claim field carrying organization keys for direct membership (dot
    /// path, array or scalar).
    pub organization_field: Option<String>,
    /// Comma/space-separated `CLAIM_ORG=ORGANIZATION` bindings for
    /// `organization_field` values. Unset passes values through as
    /// organization names. Values naming no live organization are ignored.
    pub organization_mapping: Option<String>,
    /// Organization new OIDC-provisioned accounts join by default. Unset
    /// uses the deployment default organization.
    pub default_organization: Option<String>,
    /// Create missing destination groups (tagged `source = 'oidc'`) instead
    /// of logging and skipping the binding.
    pub auto_create_groups: bool,
    /// Suspend (deprovision) a returning user whose claims no longer match
    /// any binding while previously synced grants exist. Never suspends a
    /// site owner.
    pub suspend_unassigned: bool,
}

impl Default for OidcGroupSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            group_mapping: None,
            role_mapping: None,
            organization_field: None,
            organization_mapping: None,
            default_organization: None,
            auto_create_groups: true,
            suspend_unassigned: false,
        }
    }
}

/// OIDC single sign-on settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OidcConfig {
    /// Identity provider issuer URL.
    pub issuer: String,
    /// `OAuth2` client id.
    pub client_id: String,
    /// `OAuth2` client secret.
    pub client_secret: SecretString,
    /// Registered redirect URL.
    pub redirect_url: Option<String>,
    /// Allowed email domains.
    pub allowed_email_domains: Vec<String>,
    /// Requested `OAuth2` scopes.
    pub scopes: Vec<String>,
    /// Whether OIDC users may sign up.
    pub allow_signups: bool,
    /// Claim used for the username.
    pub username_field: Option<String>,
    /// Claim used for the email address.
    pub email_field: Option<String>,
    /// Claim used for groups.
    pub group_field: Option<String>,
    /// Group mapping expression.
    pub group_mapping: Option<String>,
    /// Groups allowed to sign in.
    pub allowed_groups: Vec<String>,
    /// Claim used for the user role.
    pub user_role_field: Option<String>,
    /// User role mapping expression.
    pub user_role_mapping: Option<String>,
    /// Claim carrying the display name; falls back to the provider's
    /// standard `name` claim when unset.
    pub name_field: Option<String>,
    /// Accept OIDC identities whose email the provider did not mark as
    /// verified (spec 10: default refuses them).
    pub ignore_email_verified: bool,
    /// When to call the provider's `userinfo` endpoint.
    pub use_userinfo: OidcUserinfoMode,
    /// `prompt` parameter sent to the authorization endpoint (for example
    /// `login` or `consent`); unset omits it.
    pub prompt: Option<String>,
    /// Request the `offline_access` scope so the provider issues refresh
    /// tokens alongside the session.
    pub offline_access: bool,
    /// Cookie-signing key for the OIDC flow state. Unset derives a key from
    /// the client secret, which invalidates in-flight flows whenever the
    /// secret rotates. Assertion mode (`client_key_file`) has no secret to
    /// derive from, so this key is required there.
    pub flow_cookie_key: Option<SecretString>,
    /// PEM RSA private key file for `private_key_jwt` (RFC 7523). Mutually
    /// exclusive with `client_secret`. Kept as a path, never inline PEM, so
    /// private material never enters TOML/env/Debug surfaces: private-key
    /// content must never reach config `Debug`, TOML/JSON rendering, audit,
    /// or support bundles (`reports/oidc-pki-jwt-client-assertions.md`).
    pub client_key_file: Option<PathBuf>,
    /// PEM client certificate chain file enrolled with the provider
    /// (optional; required only for `assertion_x5t` thumbprints). A path,
    /// never inline PEM, for the same redaction reason as `client_key_file`.
    pub client_cert_file: Option<PathBuf>,
    /// Assertion `sub` override (default: the client id).
    pub assertion_subject: Option<String>,
    /// Assertion `kid` header (default: none).
    pub assertion_kid: Option<String>,
    /// `none` | `sha1` | `sha256` certificate thumbprint header (default `none`).
    pub assertion_x5t: Option<String>,
    /// Assertion lifetime seconds, 1..=300 (default 120; bounded by
    /// `pki::AssertionParams::validate` at the boot resolution too).
    pub assertion_lifetime_secs: Option<i64>,
    /// Returning-user claim reconciliation (groups, organization
    /// memberships, roles, suspension). Disabled by default.
    pub group_sync: OidcGroupSyncConfig,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            client_id: String::new(),
            client_secret: SecretString::default(),
            redirect_url: None,
            allowed_email_domains: Vec::new(),
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
            ],
            allow_signups: true,
            username_field: Some("preferred_username".to_owned()),
            email_field: Some("email".to_owned()),
            group_field: None,
            group_mapping: None,
            allowed_groups: Vec::new(),
            user_role_field: None,
            user_role_mapping: None,
            name_field: None,
            ignore_email_verified: false,
            use_userinfo: OidcUserinfoMode::default(),
            prompt: None,
            offline_access: false,
            flow_cookie_key: None,
            client_key_file: None,
            client_cert_file: None,
            assertion_subject: None,
            assertion_kid: None,
            assertion_x5t: None,
            assertion_lifetime_secs: None,
            group_sync: OidcGroupSyncConfig::default(),
        }
    }
}

fn default_pkce_methods() -> Vec<String> {
    vec!["S256".to_owned()]
}

/// SCIM 2.0 user-provisioning settings (RFC 7644 surface at
/// `/api/v1/scim/v2`). The surface is header-authenticated: it activates
/// only when `api_key` carries a token, mirroring the rule that an
/// unconfigured deployment answers a helpful SCIM-shaped 404 instead of
/// mounting a keyless directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScimConfig {
    /// Shared token the identity provider presents in `auth_header`.
    /// Secret material: masked in debug output and rendered config.
    pub api_key: SecretString,
    /// Header carrying the shared token. The default `Authorization`
    /// accepts the `Bearer <api-key>` scheme (and the bare token); any
    /// other header name must carry the bare token exactly.
    pub auth_header: String,
    /// Organization the SCIM directory scopes to, by name or id. Unset
    /// uses the deployment's default organization.
    pub organization: Option<String>,
    /// SCIM attribute path the username is derived from on create
    /// (default `userName`). Supported: `userName`, `externalId`,
    /// `name.formatted`, `name.givenName`, `name.familyName`,
    /// `emails.value`.
    pub username_attribute: Option<String>,
}

impl Default for ScimConfig {
    fn default() -> Self {
        Self {
            api_key: SecretString::default(),
            auth_header: "Authorization".to_owned(),
            organization: None,
            username_attribute: None,
        }
    }
}

/// Header rule for `scim.auth_header`: a non-empty HTTP field name of
/// RFC 9110 token characters, bounded to keep the matcher table sane.
#[must_use]
pub fn is_valid_scim_auth_header(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Attribute-path rule for `scim.username_attribute`: the closed set of
/// supported SCIM attribute paths. A typo fails at boot, not at the
/// first create request.
#[must_use]
pub fn is_supported_scim_username_attribute(path: &str) -> bool {
    matches!(
        path,
        "userName"
            | "externalId"
            | "name.formatted"
            | "name.givenName"
            | "name.familyName"
            | "emails.value"
    )
}

/// GitHub relying-party sign-in (`/api/v1/auth/github/*`). Distinct from
/// `[external_auth]` repository linking: this section lets users *sign in*
/// with a GitHub OAuth app. Absent means no GitHub sign-in.
///
/// Access control mirrors Coder's GitHub provider: sign-in is refused
/// unless exactly one posture is declared — `allow_everyone = true`, a
/// non-empty `allowed_organizations`, or a non-empty `allowed_teams` —
/// and the server lane refuses to mount the routes otherwise (fail
/// closed). The server must be able to dial the API base (github.com or
/// the `enterprise_base_url` host); the base URL is operator-configured,
/// never derived from request input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GithubSigninConfig {
    /// OAuth app client id.
    pub client_id: String,
    /// OAuth app client secret. Secret material: masked everywhere.
    pub client_secret: SecretString,
    /// GitHub Enterprise Server base URL (e.g. `https://ghe.example.com`).
    /// Unset targets github.com.
    pub enterprise_base_url: Option<String>,
    /// Registered callback URL. Unset derives `access_url` +
    /// `/api/v1/auth/github/callback`.
    pub redirect_url: Option<String>,
    /// Allow unknown identities to create accounts on first login.
    pub allow_signups: bool,
    /// Admit every GitHub account that passes the email policy. Must be
    /// explicitly set; combined with the allowlists it is the fallback.
    pub allow_everyone: bool,
    /// Organization logins whose active members may sign in.
    pub allowed_organizations: Vec<String>,
    /// Teams allowed to sign in, as `org/team-slug` entries. Consulted
    /// only when the user already passed the organization gate.
    pub allowed_teams: Vec<String>,
    /// Offer GitHub's RFC 8628 device authorization for headless
    /// clients (`/auth/github/device`). Off by default: it enlarges the
    /// unauthenticated surface for deployments whose users only sign in
    /// from a browser.
    pub device_authorization: bool,
    /// Cookie/MAC key for the sign-in flow state. Unset derives a key
    /// from the client secret, which invalidates in-flight flows when
    /// the secret rotates.
    pub flow_cookie_key: Option<SecretString>,
}

impl Default for GithubSigninConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            client_secret: SecretString::default(),
            enterprise_base_url: None,
            redirect_url: None,
            allow_signups: true,
            allow_everyone: false,
            allowed_organizations: Vec::new(),
            allowed_teams: Vec::new(),
            device_authorization: false,
            flow_cookie_key: None,
        }
    }
}

/// One administrator-configured external Git OAuth provider.
///
/// The JSON shape is modeled on Coder's `external-auth-providers` setting,
/// but reuse is deliberately **not** drop-in: LibreDev names the REST base
/// `api_base_url` (Coder: `api_url`) and the callback override
/// `redirect_url` (Coder: `oauth_callback`), and adds its own optional
/// keys (`app_install_url`, `app_installations_url`) and `type` values
/// (`bitbucket-cloud`, `bitbucket-server`, `azure-devops`,
/// `azure-devops-entra`). `deny_unknown_fields` is kept on purpose, so a
/// Coder document containing only its own aliases fails at boot naming the
/// key instead of being half-imported; migrating automation renames those
/// keys once. `client_secret` uses [`SecretString`] and is always masked in
/// debug and rendered config. Prefer
/// `LIBREDEV_EXTERNAL_AUTH_PROVIDERS_FILE` with mode 0600 for secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExternalAuthConfig {
    /// Stable provider identifier used by templates and CLI commands.
    pub id: String,
    /// Provider implementation: `github`, `gitlab`, `gitea`, `bitbucket-cloud`,
    /// `bitbucket-server`, `azure-devops`, or `azure-devops-entra`.
    #[serde(rename = "type")]
    pub provider_type: String,
    /// OAuth client identifier.
    pub client_id: String,
    /// OAuth client secret. Public PKCE-only clients may leave this empty.
    pub client_secret: SecretString,
    /// OAuth authorization endpoint. Provider-specific defaults apply when empty.
    pub auth_url: String,
    /// OAuth token endpoint. Provider-specific defaults apply when empty.
    pub token_url: String,
    /// Authenticated-user/token validation endpoint.
    pub validate_url: String,
    /// Optional token revocation endpoint.
    pub revoke_url: String,
    /// Provider REST API base URL. App-installable provider types derive
    /// their installation-discovery endpoint from this base when
    /// `app_installations_url` is unset.
    pub api_base_url: String,
    /// Optional callback origin override. It must be same-origin with `access_url`.
    pub redirect_url: Option<String>,
    /// Optional additional restriction matched against normalized Git URLs.
    pub regex: String,
    /// Requested OAuth scopes. Provider-specific defaults apply when empty.
    pub scopes: Vec<String>,
    /// Human-readable provider name.
    pub display_name: String,
    /// Optional icon URL/path.
    pub display_icon: String,
    /// Disable refresh-token use and require interactive reauthentication at expiry.
    pub no_refresh: bool,
    /// Accepted PKCE methods. `S256` is preferred; an empty list disables PKCE.
    pub code_challenge_methods_supported: Vec<String>,
    /// Allow linking this provider through RFC 8628 device authorization
    /// (useful on headless or browser-restricted setups). Requires
    /// `device_code_url`, because the endpoint is provider-specific.
    pub device_flow: bool,
    /// Provider device-authorization endpoint, e.g.
    /// `https://github.com/login/device/code`. Only used when `device_flow`
    /// is enabled, where it is required.
    pub device_code_url: String,
    /// Installation-landing page for app-style provider installs (GitHub
    /// Apps), e.g. `https://github.com/settings/installations`. Empty uses
    /// the provider type's safe host default. Only app-installable provider
    /// types (`github`) accept this key; setting it on any other type is a
    /// startup configuration error, never a silent ignore. Validated through
    /// the same HTTPS/userinfo/fragment host policy as the OAuth endpoints.
    pub app_install_url: String,
    /// Provider REST endpoint that lists the app installations reachable
    /// with a linked user token, e.g.
    /// `https://api.github.com/user/installations`. Empty derives
    /// `<api_base_url>/user/installations` for app-installable provider
    /// types. Like `app_install_url`, only app-installable types accept
    /// this key and it follows the same endpoint host policy.
    pub app_installations_url: String,
    /// Allow loopback/RFC1918 provider endpoints and plain HTTP for self-managed
    /// installations. Always-blocked addresses remain prohibited. Default false.
    pub allow_private_networks: bool,
}

impl Default for ExternalAuthConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            provider_type: String::new(),
            client_id: String::new(),
            client_secret: SecretString::default(),
            auth_url: String::new(),
            token_url: String::new(),
            validate_url: String::new(),
            revoke_url: String::new(),
            api_base_url: String::new(),
            redirect_url: None,
            regex: String::new(),
            scopes: Vec::new(),
            display_name: String::new(),
            display_icon: String::new(),
            no_refresh: false,
            code_challenge_methods_supported: default_pkce_methods(),
            device_flow: false,
            device_code_url: String::new(),
            app_install_url: String::new(),
            app_installations_url: String::new(),
            allow_private_networks: false,
        }
    }
}

/// Outbound email via SMTP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SmtpConfig {
    /// SMTP host.
    pub host: String,
    /// SMTP port.
    pub port: u16,
    /// Login user.
    pub username: Option<String>,
    /// Login password.
    pub password: Option<SecretString>,
    /// From address.
    pub from: Option<String>,
    /// Require STARTTLS before authentication or message transmission.
    /// When true, a server without STARTTLS is an error, never a plaintext
    /// fallback.
    pub start_tls: bool,
    /// Optional TLS hostname override. Defaults to `host`.
    pub tls_server_name: Option<String>,
    /// Optional additional CA bundle for STARTTLS certificate verification.
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate chain file presented during STARTTLS
    /// (`reports/smtp-client-certificate-authentication.md`). Must be paired
    /// with `client_key_file`. A path only: the private key's PEM content
    /// must never enter config `Debug`, TOML/JSON rendering, audit, or
    /// support output.
    pub client_cert_file: Option<PathBuf>,
    /// PEM private key file for `client_cert_file`. Both halves of the pair
    /// are required together; a half-configured pair is a validation error
    /// rather than a silent drop of client authentication.
    pub client_key_file: Option<PathBuf>,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 587,
            username: None,
            password: None,
            from: None,
            start_tls: false,
            tls_server_name: None,
            ca_file: None,
            client_cert_file: None,
            client_key_file: None,
        }
    }
}

/// Outbound notification webhook. `SecretString` keeps endpoint userinfo out
/// of debug and serialized configuration output.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WebhookConfig {
    /// HTTP(S) endpoint receiving notification JSON POSTs.
    pub endpoint: SecretString,
}

/// Web Push voluntary application server identification (VAPID).
///
/// The private key is secret and is masked by [`SecretString`]. Operators can
/// supply a stable keypair here; otherwise the server generates one and stores
/// only its encrypted private half in the database.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WebpushConfig {
    /// Base64url-encoded uncompressed P-256 public key.
    pub vapid_public_key: String,
    /// Base64url-encoded 32-byte P-256 private scalar.
    pub vapid_private_key: SecretString,
    /// Optional contact URI (`mailto:` or `https:`) for the VAPID `sub` claim.
    pub vapid_subject: Option<String>,
}

/// Operator-owned tracing settings. Exporter endpoint, TLS, authentication,
/// and head sampling are controlled only by standard `OTEL_*` variables.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TracingConfig {
    /// Whether trace export is enabled.
    pub enable: bool,
    /// Whether log records are attached as span events.
    pub log_events: bool,
}

/// Logging settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// Output encoding. `None` selects human on a TTY and JSON otherwise.
    pub format: Option<LogFormat>,
    /// Optional output file. `None` writes to stderr.
    pub file: Option<PathBuf>,
    /// Optional tracing subscriber filter directives.
    pub filter: Option<String>,
}

/// TLS material and serving hardening.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    /// PEM certificate chain.
    pub cert_file: PathBuf,
    /// PEM private key.
    pub key_file: PathBuf,
    /// Optional separate HTTPS listener.
    #[serde(with = "serde_str::addr_opt")]
    pub address: Option<SocketAddr>,
    /// Minimum protocol version.
    pub min_version: TlsMinVersion,
    /// PEM bundle of client CA certificates used by [`TlsClientAuth`]
    /// verification. Required when `client_auth` is `verify-if-given` or
    /// `require-and-verify`; inert when `client_auth` is `none`.
    pub client_ca_file: Option<PathBuf>,
    /// Client certificate authentication policy for the HTTPS listener;
    /// see [`TlsClientAuth`] for per-value semantics (default `none`).
    pub client_auth: TlsClientAuth,
    /// Redirect plain HTTP to HTTPS.
    pub redirect_http_to_https: bool,
    /// Strict-Transport-Security lifetime.
    #[serde(with = "serde_str::duration_secs")]
    pub strict_transport_security: Duration,
    /// Strict-Transport-Security options.
    pub strict_transport_security_options: Vec<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_file: PathBuf::new(),
            key_file: PathBuf::new(),
            address: None,
            min_version: TlsMinVersion::default(),
            client_ca_file: None,
            client_auth: TlsClientAuth::default(),
            redirect_http_to_https: true,
            strict_transport_security: Duration::ZERO,
            strict_transport_security_options: Vec::new(),
        }
    }
}

/// Browser session lifetime knobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SessionConfig {
    /// Idle lifetime of a session token.
    #[serde(with = "serde_str::duration_secs")]
    pub token_ttl: Duration,
    /// Hard cap on session age regardless of activity.
    #[serde(with = "serde_str::duration_secs")]
    pub absolute_ttl: Duration,
}

impl Default for SessionConfig {
    #[allow(clippy::duration_suboptimal_units)]
    fn default() -> Self {
        Self {
            token_ttl: Duration::from_secs(24 * 60 * 60),
            absolute_ttl: Duration::from_secs(30 * 24 * 60 * 60),
        }
    }
}

/// API token lifetime knobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TokenConfig {
    /// Maximum lifetime a user can assign to a new API token.
    #[serde(with = "serde_str::duration_secs")]
    pub max_ttl: Duration,
}

impl Default for TokenConfig {
    #[allow(clippy::duration_suboptimal_units)]
    fn default() -> Self {
        Self {
            // An effectively unbounded ceiling: 100 years plus 25 leap days.
            max_ttl: Duration::from_secs(36_525 * 24 * 60 * 60),
        }
    }
}

/// Workspace connection and token lifetime knobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentConfig {
    /// Disconnect grace period.
    #[serde(with = "serde_str::duration_secs")]
    pub disconnect_grace: Duration,
    /// Workspace token lifetime.
    #[serde(with = "serde_str::duration_secs")]
    pub token_ttl: Duration,
}

impl Default for AgentConfig {
    #[allow(clippy::duration_suboptimal_units)]
    fn default() -> Self {
        Self {
            disconnect_grace: Duration::from_secs(60),
            token_ttl: Duration::from_secs(30 * 24 * 60 * 60),
        }
    }
}

/// Default audit-log retention window, in days.
pub const DEFAULT_AUDIT_LOG_RETENTION_DAYS: u64 = 90;

/// Default inactive-account sweeper cadence, in hours. Only used once an
/// operator enables dormancy marking with a non-zero `activity.inactive_after`.
pub const DEFAULT_INACTIVITY_SWEEP_INTERVAL_HOURS: u64 = 6;

/// Smallest safe inactivity threshold. Sub-day thresholds would mark
/// legitimate daily users dormant after a single missed day, so values
/// below one full day are refused at validation (the zero value stays
/// legal and means "disabled").
pub const MIN_INACTIVITY_THRESHOLD_SECS: u64 = 24 * 60 * 60;

/// Smallest safe sweeper cadence. A tick faster than one minute would turn
/// the deployment-wide dormancy sweep into a scan loop.
pub const MIN_INACTIVITY_SWEEP_INTERVAL_SECS: u64 = 60;

/// Smallest safe grace window after an API key's expiry before the purge
/// sweep may hard-delete it. The expired-credential window is operationally
/// useful (owners recognize and clean up their own stale tokens), so a
/// purge that deletes the moment `expires_at` passes is refused; the zero
/// value stays legal and means "disabled".
pub const MIN_EXPIRED_API_KEY_GRACE_SECS: u64 = 60 * 60;

/// Smallest safe `workspace_usage_pings` retention window. The rollup folds
/// at most one catch-up window (3600 s) per tick, so a purge bound behind a
/// shorter window could outrun an outage-delayed fold's forensic trail; one
/// hour keeps at least a full catch-up step of raw pings on disk alongside
/// the durable watermark clamp. Zero stays legal and means "disabled".
pub const MIN_USAGE_PING_RETENTION_SECS: u64 = 60 * 60;

/// Smallest safe historical agent-log retention window. Superseded-build
/// agent logs are troubleshooting material, so even opted-in fleet cleanup
/// keeps at least a full day of them; zero stays legal and means "disabled".
pub const MIN_AGENT_LOG_RETENTION_SECS: u64 = 24 * 60 * 60;

/// Database log-retention windows. A zero duration disables purging for that
/// log type and keeps its rows indefinitely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetentionConfig {
    /// Maximum age of rows in `audit_logs`.
    #[serde(with = "serde_str::duration_secs")]
    pub audit_logs: Duration,
    /// Maximum age of rows in `connection_logs`. Disabled by default so
    /// enabling audit retention does not introduce connection-log deletion.
    #[serde(with = "serde_str::duration_secs")]
    pub connection_logs: Duration,
    /// Grace kept on an API key after its `expires_at` before the bounded
    /// purge sweep hard-deletes the row. Zero (the default) disables expired
    /// key purging entirely and keeps expired rows indefinitely; revoked
    /// rows are never in this sweep's scope (they are the revoke audit
    /// trail and stay unusable in place).
    #[serde(with = "serde_str::duration_secs")]
    pub expired_api_keys_grace: Duration,
    /// Maximum age of rolled-up rows in `workspace_usage_pings`. Zero (the
    /// default) keeps pings forever; when set, the bounded HA sweep deletes
    /// only rows both older than this window *and* durably covered by the
    /// usage-rollup watermark (unrolled rows can never be deleted, and one
    /// attribution predecessor per workspace survives at the deletion
    /// boundary). Never implied by audit-log retention.
    #[serde(with = "serde_str::duration_secs")]
    pub usage_pings: Duration,
    /// Maximum age of historical rows in `workspace_agent_logs` belonging to
    /// disconnected agents on superseded builds. Zero (the default) keeps
    /// agent logs forever; when set, the bounded HA sweep deletes only rows
    /// past this window from agents whose workspace already has a newer
    /// build — the latest build's logs and every live agent's logs always
    /// stay. Never implied by any other retention window, and never coupled
    /// to the per-agent `logs_overflowed` byte cap.
    #[serde(with = "serde_str::duration_secs")]
    pub agent_logs: Duration,
}

impl Default for RetentionConfig {
    #[allow(clippy::duration_suboptimal_units)]
    fn default() -> Self {
        Self {
            audit_logs: Duration::from_secs(DEFAULT_AUDIT_LOG_RETENTION_DAYS * 24 * 60 * 60),
            connection_logs: Duration::ZERO,
            expired_api_keys_grace: Duration::ZERO,
            usage_pings: Duration::ZERO,
            agent_logs: Duration::ZERO,
        }
    }
}

impl RetentionConfig {
    /// Whether at least one audit/connection log type has an enabled
    /// retention window. The usage-ping and agent-log windows are tracked
    /// apart from this because each deletion surface is its own explicit
    /// opt-in (the sweeps never bundle).
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.audit_logs.is_zero() || !self.connection_logs.is_zero()
    }

    /// Whether the expired-API-key purge sweep is enabled. Tracked apart
    /// from [`Self::enabled`] because credential retention is an explicit
    /// opt-in beside (never bundled with) log retention.
    #[must_use]
    pub fn expired_api_keys_enabled(&self) -> bool {
        !self.expired_api_keys_grace.is_zero()
    }

    /// Whether the bounded usage-ping purge sweep is enabled. Its own
    /// opt-in: no other retention window implies ping deletion.
    #[must_use]
    pub const fn usage_pings_enabled(&self) -> bool {
        !self.usage_pings.is_zero()
    }

    /// Whether the bounded historical agent-log retention sweep is enabled.
    /// Its own opt-in: neither log retention nor the per-agent overflow cap
    /// implies agent-log deletion.
    #[must_use]
    pub const fn agent_logs_enabled(&self) -> bool {
        !self.agent_logs.is_zero()
    }
}

/// Account-activity (dormancy) sweep knobs. The inactive-account sweeper
/// marks an active human account `dormant` once its real activity timestamp
/// (`users.last_seen_at`, advanced by session issuance and the hourly
/// authenticated credential touch) falls older than `inactive_after`.
/// System actors, service accounts, and suspended accounts are never
/// touched, and a dormancy transition never revokes sessions; a later
/// sign-in reactivates the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ActivityConfig {
    /// How long without observed activity marks an active human account
    /// dormant. Zero (the default) disables the sweeper; when set it must
    /// be at least [`MIN_INACTIVITY_THRESHOLD_SECS`].
    #[serde(with = "serde_str::duration_secs")]
    pub inactive_after: Duration,
    /// Sweep cadence of the HA-coordinated dormancy worker. Only read when
    /// the sweeper is enabled; validated against
    /// [`MIN_INACTIVITY_SWEEP_INTERVAL_SECS`].
    #[serde(with = "serde_str::duration_secs")]
    pub sweep_interval: Duration,
}

impl Default for ActivityConfig {
    #[allow(clippy::duration_suboptimal_units)]
    fn default() -> Self {
        Self {
            inactive_after: Duration::ZERO,
            sweep_interval: Duration::from_secs(DEFAULT_INACTIVITY_SWEEP_INTERVAL_HOURS * 60 * 60),
        }
    }
}

impl ActivityConfig {
    /// Whether inactive-account dormancy marking is enabled.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.inactive_after.is_zero()
    }
}

/// Audit export sink configuration.
///
/// Stdout behavior: every recorder assembly registers a JSON-lines stdout
/// exporter by default, so an unconfigured deployment appends each audit
/// event to the process stdout (one JSON object per line) in addition to
/// persisting it in `audit_logs`. Setting `disable_stdout = true` removes
/// that sink; the database trail is never affected. Use it when a log
/// collector would otherwise double-record the stream.
///
/// Webhook behavior: `[audit.webhook]` adds a second sink, it never
/// replaces stdout. Events are `POST`ed as `{"events":[...]}` JSON signed
/// with `x-libredev-signature: sha256=<HMAC-SHA256>` over
/// `"<timestamp>.<body>"`. In durable assemblies the export rides the
/// transactional outbox: the dispatcher retries failed deliveries with
/// exponential backoff (at-least-once, in order), so a webhook outage
/// delays delivery without losing events; stdout failures never block the
/// audit trail either way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditConfig {
    /// Suppress the JSON-lines stdout exporter. The database trail and any
    /// webhook export keep working.
    pub disable_stdout: bool,
    /// Configured signed webhook delivery. Absent means no HTTP delivery.
    pub webhook: Option<AuditWebhookConfig>,
}

/// Signed webhook delivery of audit events, mirroring the server-side
/// `WebhookAuditor` defaults: batched JSON POSTs, HMAC-SHA256 signatures,
/// and exponential-backoff retries per batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditWebhookConfig {
    /// HTTP(S) endpoint receiving signed event batches. Secret because
    /// endpoints commonly embed access tokens.
    pub endpoint: SecretString,
    /// HMAC-SHA256 signing key; required whenever `[audit.webhook]` is set.
    pub signing_key: SecretString,
    /// Maximum events per HTTP request.
    pub batch_size: usize,
    /// Maximum attempts per batch, including the first request; subsequent
    /// delays double.
    pub max_attempts: u32,
    /// Delay before the first retry, in milliseconds.
    #[serde(with = "serde_str::duration_millis")]
    pub initial_backoff: Duration,
    /// Allow loopback, private, and carrier-grade NAT destinations. Link-local
    /// and metadata addresses remain blocked, and plain HTTP is accepted only
    /// in this explicit mode.
    pub allow_private_networks: bool,
}

impl Default for AuditWebhookConfig {
    fn default() -> Self {
        Self {
            endpoint: SecretString::default(),
            signing_key: SecretString::default(),
            batch_size: 100,
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
            allow_private_networks: false,
        }
    }
}

/// First-run behavior before any administrator exists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct InitialSetupConfig {
    /// Whether the first-account password form is served.
    pub password_enabled: bool,
    /// Optional fixed first-run setup token.
    pub setup_token: Option<SecretString>,
}

impl Default for InitialSetupConfig {
    fn default() -> Self {
        Self {
            password_enabled: true,
            setup_token: None,
        }
    }
}

/// Deployment-wide MFA policy (spec 15 section 12). Free-standing
/// configuration; the server's login-time hooks in
/// `libredev-server/src/mfa/mod.rs` enforce it for every user.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MfaConfig {
    /// Which second factor a sign-in must complete. `off` (the default)
    /// imposes no policy. See [`RequireMfa`] for per-value semantics.
    pub require_mfa: RequireMfa,
    /// Once a user enrolls a discoverable passkey, refuse that account's
    /// password sign-in (`--passkey-only-when-enrolled`, default false).
    pub passkey_only_when_enrolled: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let metrics = MetricsConfig::default();
        let relay = RelayConfig::default();
        Self {
            http_address: SocketAddr::from(([127, 0, 0, 1], 3001)),
            redirect_to_access_url: false,
            access_url: None,
            wildcard_access_url: None,
            wildcard_domain: None,
            http: HttpConfig::default(),
            health: HealthConfig::default(),
            prometheus_address: metrics.address,
            metrics,
            pprof: PprofConfig::default(),
            postgres: PostgresConfig::default(),
            mesh: MeshConfig::default(),
            relay,
            provisioner: ProvisionerConfig::default(),
            edge: EdgeConfig::default(),
            oidc: None,
            scim: None,
            github_signin: None,
            external_auth: Vec::new(),
            smtp: None,
            webhook: None,
            webpush: None,
            tracing: TracingConfig::default(),
            log: LogConfig::default(),
            tls: None,
            trusted_proxies: Vec::new(),
            proxy_trusted_headers: Vec::new(),
            session: SessionConfig::default(),
            token: TokenConfig::default(),
            agent: AgentConfig::default(),
            retention: RetentionConfig::default(),
            activity: ActivityConfig::default(),
            audit: AuditConfig::default(),
            mfa: MfaConfig::default(),
            initial_setup: InitialSetupConfig::default(),
            devcontainers_enabled: false,
            devcontainers_docker_host: String::new(),
            devcontainers_registry_allowlist: vec![
                "docker.io".to_owned(),
                "ghcr.io".to_owned(),
                "mcr.microsoft.com".to_owned(),
            ],
            devcontainers_registry_denylist: Vec::new(),
            devcontainers_max_containers_per_workspace: 8,
            devcontainers_gpu_enabled: false,
            devcontainers_child_cpu_default_milli: 0,
            devcontainers_child_cpu_max_milli: 0,
            devcontainers_child_memory_default_mb: 0,
            devcontainers_child_memory_max_mb: 0,
            devcontainers_agent_binary: None,
            external_agent_binary_dir: None,
            template_builder_enabled: false,
            secret_key: None,
            envelope_keyring: EnvelopeKeyringConfig::default(),
            ephemeral: false,
            dangerous_disable_rate_limits: false,
            dangerous_ephemeral_auth: false,
            migrate_never: false,
            path_apps: false,
            disable_password_auth: false,
            disable_user_secret_file_path: false,
            browser_only: false,
            disable_owner_role_workspace_execution: false,
            token_handler_allowlist: TokenHandlerAllowlist::default(),
            experiments: ExperimentsConfig::default(),
        }
    }
}

/// Source of one resolved option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueSource {
    /// Built-in default.
    Default,
    /// TOML file.
    File,
    /// Environment variable, including a `_FILE` variable.
    Env,
    /// Command-line flag.
    Flag,
}

impl ValueSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::File => "file",
            Self::Env => "env",
            Self::Flag => "flag",
        }
    }
}

/// Provenance for one canonical option. Origins name inputs, never values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionProvenance {
    /// Winning layer.
    pub source: ValueSource,
    /// Winning env var, flag, or file path when applicable.
    pub origin: Option<String>,
}

/// A non-fatal compatibility notice produced while resolving configuration.
///
/// The engine itself is log-free: warnings travel on [`ResolvedConfig`] and
/// the process surface that owns the subscriber (server boot, CLI) records
/// them once at startup. A warning names the supplied legacy key and its
/// canonical replacement, never the value (spec 17 section 2.5 field rules;
/// decision C16 keeps aliases as reviewed compatibility paths only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigWarning {
    /// Legacy name as supplied (env var, `--flag`, or TOML key path).
    pub supplied: String,
    /// Canonical name to use instead.
    pub canonical: String,
    /// Layer the legacy name was supplied in.
    pub source: ValueSource,
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}) is an approved compatibility alias; the canonical name is {}",
            self.supplied,
            self.source.as_str(),
            self.canonical
        )
    }
}

/// A resolved configuration and its per-option source table.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedConfig {
    /// Resolved typed configuration.
    pub config: ServerConfig,
    /// Provenance keyed by canonical flag name.
    pub options: BTreeMap<String, OptionProvenance>,
    /// Compatibility notices for approved legacy names that were used
    /// (environment aliases, flag aliases, and legacy TOML keys). Callers
    /// log these; the engine stays silent.
    pub warnings: Vec<ConfigWarning>,
}

impl ResolvedConfig {
    /// Render the hidden `--debug-options` source table without option values.
    #[must_use]
    pub fn debug_options(&self) -> String {
        let mut out = String::from("FLAG\tENV\tSOURCE\tORIGIN\n");
        for (flag, provenance) in &self.options {
            let env = if flag == "config" {
                CONFIG_ENV
            } else {
                OVERRIDES
                    .iter()
                    .find(|binding| binding.flag == flag)
                    .map_or("", |binding| binding.env)
            };
            let origin = provenance.origin.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "{flag}\t{env}\t{}\t{origin}",
                provenance.source.as_str()
            );
        }
        out
    }
}

/// Classification of a `LIBREDEV_*` variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvVarKind {
    /// A canonical server option or a recognized compatibility alias.
    Override,
    /// The TOML config path selector.
    ConfigPath,
    /// A supported variable owned by another process surface.
    PassThrough,
    /// A misspelled or unsupported variable.
    Unknown,
}

struct Override {
    flag: &'static str,
    env: &'static str,
    toml: &'static str,
    flag_aliases: &'static [&'static str],
    env_aliases: &'static [&'static str],
    read_file: bool,
    /// The value names a file holding the option's value. The engine checks
    /// secret-file permissions, reads, and trims before calling `set`, and
    /// the option is offered as a CLI flag (unlike `_FILE` env-only bindings).
    flag_file: bool,
    /// The direct value is secret material: it is masked in error output.
    secret: bool,
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
}

const fn binding(
    flag: &'static str,
    env: &'static str,
    toml: &'static str,
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml,
        flag_aliases: &[],
        env_aliases: &[],
        read_file: false,
        flag_file: false,
        secret: false,
        set,
    }
}

const fn aliased(
    flag: &'static str,
    env: &'static str,
    toml: &'static str,
    flag_aliases: &'static [&'static str],
    env_aliases: &'static [&'static str],
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml,
        flag_aliases,
        env_aliases,
        read_file: false,
        flag_file: false,
        secret: false,
        set,
    }
}

const fn file_binding(
    flag: &'static str,
    env: &'static str,
    flag_aliases: &'static [&'static str],
    env_aliases: &'static [&'static str],
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml: "",
        flag_aliases,
        env_aliases,
        read_file: true,
        flag_file: false,
        secret: false,
        set,
    }
}

/// Direct secret material: masked in errors, no TOML key.
const fn secret_binding(
    flag: &'static str,
    env: &'static str,
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml: "",
        flag_aliases: &[],
        env_aliases: &[],
        read_file: false,
        flag_file: false,
        secret: true,
        set,
    }
}

/// A structured option whose contents can include credentials. Parse failures
/// redact the complete input rather than risking a reflected client secret.
const fn secret_config_binding(
    flag: &'static str,
    env: &'static str,
    toml: &'static str,
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml,
        flag_aliases: &[],
        env_aliases: &[],
        read_file: false,
        flag_file: false,
        secret: true,
        set,
    }
}

/// An environment-only structured-secret file. Direct environment values win
/// over the file, and the file must not be group/other accessible.
const fn secret_file_binding(
    flag: &'static str,
    env: &'static str,
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml: "",
        flag_aliases: &[],
        env_aliases: &[],
        read_file: true,
        flag_file: false,
        secret: true,
        set,
    }
}

/// A flag/env whose value is a path; the engine enforces secret-file
/// permissions, reads, and trims before calling `set`.
const fn flag_file_binding(
    flag: &'static str,
    env: &'static str,
    set: fn(&mut ServerConfig, &str) -> Result<(), String>,
) -> Override {
    Override {
        flag,
        env,
        toml: "",
        flag_aliases: &[],
        env_aliases: &[],
        read_file: false,
        flag_file: true,
        secret: false,
        set,
    }
}

fn oidc_mut(config: &mut ServerConfig) -> &mut OidcConfig {
    config.oidc.get_or_insert_with(OidcConfig::default)
}

fn scim_mut(config: &mut ServerConfig) -> &mut ScimConfig {
    config.scim.get_or_insert_with(ScimConfig::default)
}

fn tls_mut(config: &mut ServerConfig) -> &mut TlsConfig {
    config.tls.get_or_insert_with(TlsConfig::default)
}

fn smtp_mut(config: &mut ServerConfig) -> &mut SmtpConfig {
    config.smtp.get_or_insert_with(SmtpConfig::default)
}

fn webhook_mut(config: &mut ServerConfig) -> &mut WebhookConfig {
    config.webhook.get_or_insert_with(WebhookConfig::default)
}

fn webpush_mut(config: &mut ServerConfig) -> &mut WebpushConfig {
    config.webpush.get_or_insert_with(WebpushConfig::default)
}

fn audit_webhook_mut(config: &mut ServerConfig) -> &mut AuditWebhookConfig {
    config
        .audit
        .webhook
        .get_or_insert_with(AuditWebhookConfig::default)
}

#[allow(clippy::unnecessary_wraps)]
fn set_audit_webhook_endpoint(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    audit_webhook_mut(config).endpoint = SecretString::new(value);
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_audit_webhook_signing_key(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    audit_webhook_mut(config).signing_key = SecretString::new(value);
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_pg_url(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.postgres.url = Some(SecretString::new(value));
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_oidc_secret(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    oidc_mut(config).client_secret = SecretString::new(value);
    Ok(())
}

fn github_signin_mut(config: &mut ServerConfig) -> &mut GithubSigninConfig {
    config
        .github_signin
        .get_or_insert_with(GithubSigninConfig::default)
}

#[allow(clippy::unnecessary_wraps)]
fn set_github_signin_secret(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    github_signin_mut(config).client_secret = SecretString::new(value);
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_github_signin_flow_key(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    github_signin_mut(config).flow_cookie_key = Some(SecretString::new(value));
    Ok(())
}

fn set_external_auth_providers(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.external_auth = serde_json::from_str(value)
        .map_err(|_| "expected a JSON array of external auth provider objects".to_owned())?;
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_setup_token(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.initial_setup.setup_token = Some(SecretString::new(value));
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_provisioner_psk(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.provisioner.psk = Some(SecretString::new(value));
    Ok(())
}

/// Errors name shapes and lengths only; the rejected value is never echoed,
/// and `apply_binding` additionally masks the value for secret bindings.
fn set_secret_key(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.secret_key = Some(SecretKey::parse(value).map_err(|error| error.to_string())?);
    Ok(())
}

/// Parse the complete ring atomically so partially supplied active/retained
/// sets cannot survive a failed override. The binding masks direct secret
/// input; parser errors themselves contain versions and shapes only.
fn set_envelope_keyring(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.envelope_keyring =
        EnvelopeKeyringConfig::parse(value).map_err(|error| error.to_string())?;
    Ok(())
}

fn set_token_handler_allowlist(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.token_handler_allowlist =
        TokenHandlerAllowlist::new(parse_strings(value)).map_err(|_| {
            "token handler allowlist must contain absolute custom-protocol URLs without credentials"
                .to_owned()
        })?;
    Ok(())
}

fn set_wildcard_url(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    let raw = value.trim();
    let candidate = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let url: Url = parse_value(&candidate)?;
    config.wildcard_domain = wildcard_domain(&url);
    config.wildcard_access_url = Some(url);
    Ok(())
}

fn wildcard_domain(url: &Url) -> Option<String> {
    url.host_str().map(|host| {
        host.strip_prefix("*.")
            .unwrap_or(host)
            .trim_end_matches('.')
            .to_owned()
    })
}

fn set_http_address(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.http_address = parse_value(value)?;
    Ok(())
}

fn set_tls_enable(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    if parse_value(value)? {
        tls_mut(config);
    } else {
        config.tls = None;
    }
    Ok(())
}

fn set_log_format(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.log.format = Some(match value.trim() {
        "human" => LogFormat::Human,
        "json" => LogFormat::Json,
        other => return Err(format!("expected human or json, got {other:?}")),
    });
    Ok(())
}

fn set_oidc_use_userinfo(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    oidc_mut(config).use_userinfo = match value.trim() {
        "never" => OidcUserinfoMode::Never,
        "auto" => OidcUserinfoMode::Auto,
        "always" => OidcUserinfoMode::Always,
        other => return Err(format!("expected never, auto, or always, got {other:?}")),
    };
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
fn set_oidc_flow_cookie_key(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    oidc_mut(config).flow_cookie_key = Some(SecretString::new(value));
    Ok(())
}

fn set_tls_min_version(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    tls_mut(config).min_version = match value.trim() {
        "tls12" => TlsMinVersion::Tls12,
        "tls13" => TlsMinVersion::Tls13,
        other => return Err(format!("expected tls12 or tls13, got {other:?}")),
    };
    Ok(())
}

fn set_mfa_require(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    config.mfa.require_mfa = match value.trim() {
        "off" => RequireMfa::Off,
        "oidc" => RequireMfa::Oidc,
        "passkey" => RequireMfa::Passkey,
        "totp" => RequireMfa::Totp,
        other => {
            return Err(format!(
                "expected off, oidc, passkey, or totp, got {other:?}"
            ));
        }
    };
    Ok(())
}

fn set_tls_client_auth(config: &mut ServerConfig, value: &str) -> Result<(), String> {
    tls_mut(config).client_auth = match value.trim() {
        "none" => TlsClientAuth::None,
        "request" => TlsClientAuth::Request,
        "require-any" => TlsClientAuth::RequireAny,
        "verify-if-given" => TlsClientAuth::VerifyIfGiven,
        "require-and-verify" => TlsClientAuth::RequireAndVerify,
        other => {
            return Err(format!(
                "expected none, request, require-any, verify-if-given, or require-and-verify, got {other:?}"
            ));
        }
    };
    Ok(())
}

fn set_duration_secs(target: &mut Duration, value: &str) -> Result<(), String> {
    *target = parse_whole_seconds(value)?;
    Ok(())
}

fn set_optional_duration_secs(target: &mut Option<Duration>, value: &str) -> Result<(), String> {
    *target = Some(parse_whole_seconds(value)?);
    Ok(())
}

fn set_duration(target: &mut Duration, value: &str) -> Result<(), String> {
    *target = parse_duration(value)?;
    Ok(())
}

fn parse_whole_seconds(value: &str) -> Result<Duration, String> {
    let duration = parse_duration(value)?;
    if duration.subsec_nanos() != 0 {
        return Err("duration must resolve to a whole number of seconds".to_owned());
    }
    Ok(duration)
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    let raw = value.trim();
    if let Some(number) = raw.strip_suffix("ms") {
        return Ok(Duration::from_millis(parse_value(number)?));
    }
    if let Some(number) = raw.strip_suffix('s') {
        return Ok(Duration::from_secs(parse_value(number)?));
    }
    if let Some(number) = raw.strip_suffix('m') {
        return scaled_seconds(number, 60);
    }
    if let Some(number) = raw.strip_suffix('h') {
        return scaled_seconds(number, 60 * 60);
    }
    if let Some(number) = raw.strip_suffix('d') {
        return scaled_seconds(number, 24 * 60 * 60);
    }
    Ok(Duration::from_secs(parse_value(raw)?))
}

fn scaled_seconds(value: &str, scale: u64) -> Result<Duration, String> {
    let seconds = parse_value::<u64>(value)?
        .checked_mul(scale)
        .ok_or_else(|| "duration is too large".to_owned())?;
    Ok(Duration::from_secs(seconds))
}

const OVERRIDES: &[Override] = &[
    binding("address", "LIBREDEV_ADDRESS", "", set_http_address),
    binding(
        "http-address",
        "LIBREDEV_HTTP_ADDRESS",
        "http_address",
        set_http_address,
    ),
    binding(
        "redirect-to-access-url",
        "LIBREDEV_REDIRECT_TO_ACCESS_URL",
        "redirect_to_access_url",
        |c, v| {
            c.redirect_to_access_url = parse_value(v)?;
            Ok(())
        },
    ),
    binding("access-url", "LIBREDEV_ACCESS_URL", "access_url", |c, v| {
        c.access_url = Some(parse_value(v)?);
        Ok(())
    }),
    secret_config_binding(
        "token-handler-allowlist",
        "LIBREDEV_TOKEN_HANDLER_ALLOWLIST",
        "token_handler_allowlist",
        set_token_handler_allowlist,
    ),
    aliased(
        "wildcard-access-url",
        "LIBREDEV_WILDCARD_ACCESS_URL",
        "wildcard_access_url",
        &["wildcard-domain"],
        &["LIBREDEV_WILDCARD_DOMAIN"],
        set_wildcard_url,
    ),
    binding(
        "http-read-timeout",
        "LIBREDEV_HTTP_READ_TIMEOUT",
        "http.read_timeout",
        |c, v| set_optional_duration_secs(&mut c.http.read_timeout, v),
    ),
    binding(
        "http-write-timeout",
        "LIBREDEV_HTTP_WRITE_TIMEOUT",
        "http.write_timeout",
        |c, v| set_optional_duration_secs(&mut c.http.write_timeout, v),
    ),
    binding(
        "http-idle-timeout",
        "LIBREDEV_HTTP_IDLE_TIMEOUT",
        "http.idle_timeout",
        |c, v| set_optional_duration_secs(&mut c.http.idle_timeout, v),
    ),
    binding(
        "http-additional-csp-policy",
        "LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY",
        "http.additional_csp_policy",
        |c, v| {
            c.http.additional_csp_policy = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "healthcheck-address",
        "LIBREDEV_HEALTHCHECK_ADDRESS",
        "health.address",
        |c, v| {
            c.health.address = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "health-check-refresh",
        "LIBREDEV_HEALTH_CHECK_REFRESH",
        "health.check_refresh",
        |c, v| set_duration_secs(&mut c.health.check_refresh, v),
    ),
    binding(
        "health-check-threshold-database",
        "LIBREDEV_HEALTH_CHECK_THRESHOLD_DATABASE",
        "health.check_threshold_database",
        |c, v| set_duration(&mut c.health.check_threshold_database, v),
    ),
    aliased(
        "metrics-enable",
        "LIBREDEV_METRICS_ENABLE",
        "metrics.enable",
        &["prometheus-enable"],
        &["LIBREDEV_PROMETHEUS_ENABLE"],
        |c, v| {
            c.metrics.enable = parse_value(v)?;
            Ok(())
        },
    ),
    aliased(
        "metrics-address",
        "LIBREDEV_METRICS_ADDRESS",
        "metrics.address",
        &["prometheus-address"],
        &["LIBREDEV_PROMETHEUS_ADDRESS"],
        |c, v| {
            c.metrics.address = parse_value(v)?;
            c.prometheus_address = c.metrics.address;
            Ok(())
        },
    ),
    binding(
        "metrics-collect-db-queries",
        "LIBREDEV_METRICS_COLLECT_DB_QUERIES",
        "metrics.collect_db_queries",
        |c, v| {
            c.metrics.collect_db_queries = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "metrics-collect-agent-stats",
        "LIBREDEV_METRICS_COLLECT_AGENT_STATS",
        "metrics.collect_agent_stats",
        |c, v| {
            c.metrics.collect_agent_stats = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "metrics-collect-workspace-stats",
        "LIBREDEV_METRICS_COLLECT_WORKSPACE_STATS",
        "metrics.collect_workspace_stats",
        |c, v| {
            c.metrics.collect_workspace_stats = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "metrics-refresh-interval",
        "LIBREDEV_METRICS_REFRESH_INTERVAL",
        "metrics.refresh_interval",
        |c, v| set_duration_secs(&mut c.metrics.refresh_interval, v),
    ),
    binding(
        "pprof-enable",
        "LIBREDEV_PPROF_ENABLE",
        "pprof.enable",
        |c, v| {
            c.pprof.enable = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "pprof-address",
        "LIBREDEV_PPROF_ADDRESS",
        "pprof.address",
        |c, v| {
            c.pprof.address = parse_value(v)?;
            Ok(())
        },
    ),
    aliased(
        "pg-connection-url",
        "LIBREDEV_PG_CONNECTION_URL",
        "postgres.url",
        &["postgres-url"],
        &["LIBREDEV_POSTGRES_URL"],
        set_pg_url,
    ),
    file_binding(
        "pg-connection-url-file",
        "LIBREDEV_PG_CONNECTION_URL_FILE",
        &["postgres-url-file"],
        &["LIBREDEV_POSTGRES_URL_FILE"],
        set_pg_url,
    ),
    aliased(
        "postgres-conn-max-open",
        "LIBREDEV_POSTGRES_CONN_MAX_OPEN",
        "postgres.max_open_conns",
        &["postgres-max-open-conns"],
        &["LIBREDEV_POSTGRES_MAX_OPEN_CONNS"],
        |c, v| {
            c.postgres.max_open_conns = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "postgres-max-idle-conns",
        "LIBREDEV_POSTGRES_MAX_IDLE_CONNS",
        "postgres.max_idle_conns",
        |c, v| {
            c.postgres.max_idle_conns = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "postgres-authentication-mode",
        "LIBREDEV_POSTGRES_AUTHENTICATION_MODE",
        "postgres.authentication_mode",
        |c, v| {
            // Closed set at the binding boundary too: the mode selects the
            // authentication path, so a typo must refuse immediately rather
            // than reach the pool. Cross-field rules (AWS mode needs a
            // region and a credential-free URL) live in `validate`.
            match v.trim() {
                "password" | "awsiamrds" => {
                    c.postgres.authentication_mode = Some(v.trim().to_owned());
                    Ok(())
                }
                other => Err(format!(
                    "expected password or awsiamrds, got {other:?}"
                )),
            }
        },
    ),
    binding(
        "postgres-aws-region",
        "LIBREDEV_POSTGRES_AWS_REGION",
        "postgres.aws_region",
        |c, v| {
            c.postgres.aws_region = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "mesh-enable",
        "LIBREDEV_MESH_ENABLE",
        "mesh.enable",
        |c, v| {
            c.mesh.enable = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "mesh-wireguard-port",
        "LIBREDEV_MESH_WIREGUARD_PORT",
        "mesh.wireguard_port",
        |c, v| {
            c.mesh.wireguard_port = parse_value(v)?;
            Ok(())
        },
    ),
    aliased(
        "relay-server-enable",
        "LIBREDEV_RELAY_SERVER_ENABLE",
        "relay.enable",
        &["relay-embedded"],
        &["LIBREDEV_RELAY_EMBEDDED"],
        |c, v| {
            c.relay.enable = parse_value(v)?;
            c.relay.embedded = c.relay.enable;
            Ok(())
        },
    ),
    aliased(
        "relay-server-region-id",
        "LIBREDEV_RELAY_SERVER_REGION_ID",
        "relay.region_id",
        &["relay-region-id"],
        &["LIBREDEV_RELAY_REGION_ID"],
        |c, v| {
            c.relay.region_id = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "relay-server-region-code",
        "LIBREDEV_RELAY_SERVER_REGION_CODE",
        "relay.region_code",
        |c, v| {
            c.relay.region_code = Some(v.to_owned());
            Ok(())
        },
    ),
    aliased(
        "relay-url",
        "LIBREDEV_RELAY_URL",
        "relay.url",
        &["relay-server-relay-url"],
        &["LIBREDEV_RELAY_SERVER_RELAY_URL"],
        |c, v| {
            c.relay.url = Some(parse_value(v)?);
            Ok(())
        },
    ),
    binding(
        "relay-force-websockets",
        "LIBREDEV_RELAY_FORCE_WEBSOCKETS",
        "relay.force_websockets",
        |c, v| {
            c.relay.force_websockets = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "relay-config-url",
        "LIBREDEV_RELAY_CONFIG_URL",
        "relay.config_url",
        |c, v| {
            c.relay.config_url = Some(parse_value(v)?);
            Ok(())
        },
    ),
    binding(
        "relay-quic-address",
        "LIBREDEV_RELAY_QUIC_ADDRESS",
        "relay.quic_address",
        |c, v| {
            c.relay.quic_address = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "relay-stun",
        "LIBREDEV_RELAY_STUN",
        "relay.stun_enabled",
        |c, v| {
            c.relay.stun_enabled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "provisioner-healthcheck-address",
        "LIBREDEV_PROVISIONER_HEALTHCHECK_ADDRESS",
        "provisioner.healthcheck_address",
        |c, v| {
            c.provisioner.healthcheck_address = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "provisioner-daemon-address",
        "LIBREDEV_PROVISIONER_DAEMON_ADDRESS",
        "provisioner.daemon_address",
        |c, v| {
            c.provisioner.daemon_address = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "provisioner-psk",
        "LIBREDEV_PROVISIONER_PSK",
        "provisioner.psk",
        set_provisioner_psk,
    ),
    file_binding(
        "provisioner-psk-file",
        "LIBREDEV_PROVISIONER_PSK_FILE",
        &[],
        &[],
        set_provisioner_psk,
    ),
    binding(
        "provisioner-hung-after",
        "LIBREDEV_PROVISIONER_HUNG_AFTER",
        "provisioner.hung_after",
        |c, v| set_duration_secs(&mut c.provisioner.hung_after, v),
    ),
    binding(
        "provisioner-pending-after",
        "LIBREDEV_PROVISIONER_PENDING_AFTER",
        "provisioner.pending_after",
        |c, v| set_duration_secs(&mut c.provisioner.pending_after, v),
    ),
    binding(
        "provisioner-timeout-batch-limit",
        "LIBREDEV_PROVISIONER_TIMEOUT_BATCH_LIMIT",
        "provisioner.batch_limit",
        |c, v| {
            c.provisioner.batch_limit = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "edge-healthcheck-address",
        "LIBREDEV_EDGE_HEALTHCHECK_ADDRESS",
        "edge.healthcheck_address",
        |c, v| {
            c.edge.healthcheck_address = parse_value(v)?;
            Ok(())
        },
    ),
    aliased(
        "oidc-issuer-url",
        "LIBREDEV_OIDC_ISSUER_URL",
        "oidc.issuer",
        &["oidc-issuer"],
        &["LIBREDEV_OIDC_ISSUER"],
        |c, v| {
            v.clone_into(&mut oidc_mut(c).issuer);
            Ok(())
        },
    ),
    binding(
        "oidc-client-id",
        "LIBREDEV_OIDC_CLIENT_ID",
        "oidc.client_id",
        |c, v| {
            v.clone_into(&mut oidc_mut(c).client_id);
            Ok(())
        },
    ),
    binding(
        "oidc-client-secret",
        "LIBREDEV_OIDC_CLIENT_SECRET",
        "oidc.client_secret",
        set_oidc_secret,
    ),
    file_binding(
        "oidc-client-secret-file",
        "LIBREDEV_OIDC_CLIENT_SECRET_FILE",
        &[],
        &[],
        set_oidc_secret,
    ),
    secret_config_binding(
        "scim-api-key",
        "LIBREDEV_SCIM_API_KEY",
        "scim.api_key",
        |c, v| {
            scim_mut(c).api_key = SecretString::new(v);
            Ok(())
        },
    ),
    secret_file_binding("scim-api-key-file", "LIBREDEV_SCIM_API_KEY_FILE", |c, v| {
        scim_mut(c).api_key = SecretString::new(v);
        Ok(())
    }),
    binding(
        "scim-auth-header",
        "LIBREDEV_SCIM_AUTH_HEADER",
        "scim.auth_header",
        |c, v| {
            v.clone_into(&mut scim_mut(c).auth_header);
            Ok(())
        },
    ),
    binding(
        "scim-organization",
        "LIBREDEV_SCIM_ORGANIZATION",
        "scim.organization",
        |c, v| {
            scim_mut(c).organization = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "scim-username-attribute",
        "LIBREDEV_SCIM_USERNAME_ATTRIBUTE",
        "scim.username_attribute",
        |c, v| {
            scim_mut(c).username_attribute = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "github-signin-client-id",
        "LIBREDEV_GITHUB_SIGNIN_CLIENT_ID",
        "github_signin.client_id",
        |c, v| {
            v.clone_into(&mut github_signin_mut(c).client_id);
            Ok(())
        },
    ),
    secret_binding(
        "github-signin-client-secret",
        "LIBREDEV_GITHUB_SIGNIN_CLIENT_SECRET",
        set_github_signin_secret,
    ),
    secret_file_binding(
        "github-signin-client-secret-file",
        "LIBREDEV_GITHUB_SIGNIN_CLIENT_SECRET_FILE",
        set_github_signin_secret,
    ),
    binding(
        "github-signin-enterprise-base-url",
        "LIBREDEV_GITHUB_SIGNIN_ENTERPRISE_BASE_URL",
        "github_signin.enterprise_base_url",
        |c, v| {
            github_signin_mut(c).enterprise_base_url = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "github-signin-redirect-url",
        "LIBREDEV_GITHUB_SIGNIN_REDIRECT_URL",
        "github_signin.redirect_url",
        |c, v| {
            github_signin_mut(c).redirect_url = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "github-signin-allow-signups",
        "LIBREDEV_GITHUB_SIGNIN_ALLOW_SIGNUPS",
        "github_signin.allow_signups",
        |c, v| {
            github_signin_mut(c).allow_signups = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "github-signin-allow-everyone",
        "LIBREDEV_GITHUB_SIGNIN_ALLOW_EVERYONE",
        "github_signin.allow_everyone",
        |c, v| {
            github_signin_mut(c).allow_everyone = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "github-signin-allowed-organizations",
        "LIBREDEV_GITHUB_SIGNIN_ALLOWED_ORGANIZATIONS",
        "github_signin.allowed_organizations",
        |c, v| {
            github_signin_mut(c).allowed_organizations = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "github-signin-allowed-teams",
        "LIBREDEV_GITHUB_SIGNIN_ALLOWED_TEAMS",
        "github_signin.allowed_teams",
        |c, v| {
            github_signin_mut(c).allowed_teams = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "github-signin-device-authorization",
        "LIBREDEV_GITHUB_SIGNIN_DEVICE_AUTHORIZATION",
        "github_signin.device_authorization",
        |c, v| {
            github_signin_mut(c).device_authorization = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "github-signin-flow-cookie-key",
        "LIBREDEV_GITHUB_SIGNIN_FLOW_COOKIE_KEY",
        "github_signin.flow_cookie_key",
        set_github_signin_flow_key,
    ),
    flag_file_binding(
        "github-signin-flow-cookie-key-file",
        "LIBREDEV_GITHUB_SIGNIN_FLOW_COOKIE_KEY_FILE",
        set_github_signin_flow_key,
    ),
    binding(
        "oidc-redirect-url",
        "LIBREDEV_OIDC_REDIRECT_URL",
        "oidc.redirect_url",
        |c, v| {
            oidc_mut(c).redirect_url = Some(v.to_owned());
            Ok(())
        },
    ),
    aliased(
        "oidc-email-domain",
        "LIBREDEV_OIDC_EMAIL_DOMAIN",
        "oidc.allowed_email_domains",
        &["oidc-allowed-email-domains"],
        &["LIBREDEV_OIDC_ALLOWED_EMAIL_DOMAINS"],
        |c, v| {
            oidc_mut(c).allowed_email_domains = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "oidc-scopes",
        "LIBREDEV_OIDC_SCOPES",
        "oidc.scopes",
        |c, v| {
            oidc_mut(c).scopes = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "oidc-allow-signups",
        "LIBREDEV_OIDC_ALLOW_SIGNUPS",
        "oidc.allow_signups",
        |c, v| {
            oidc_mut(c).allow_signups = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "oidc-username-field",
        "LIBREDEV_OIDC_USERNAME_FIELD",
        "oidc.username_field",
        |c, v| {
            oidc_mut(c).username_field = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-email-field",
        "LIBREDEV_OIDC_EMAIL_FIELD",
        "oidc.email_field",
        |c, v| {
            oidc_mut(c).email_field = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-group-field",
        "LIBREDEV_OIDC_GROUP_FIELD",
        "oidc.group_field",
        |c, v| {
            oidc_mut(c).group_field = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-group-mapping",
        "LIBREDEV_OIDC_GROUP_MAPPING",
        "oidc.group_mapping",
        |c, v| {
            oidc_mut(c).group_mapping = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-allowed-groups",
        "LIBREDEV_OIDC_ALLOWED_GROUPS",
        "oidc.allowed_groups",
        |c, v| {
            oidc_mut(c).allowed_groups = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "oidc-user-role-field",
        "LIBREDEV_OIDC_USER_ROLE_FIELD",
        "oidc.user_role_field",
        |c, v| {
            oidc_mut(c).user_role_field = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-user-role-mapping",
        "LIBREDEV_OIDC_USER_ROLE_MAPPING",
        "oidc.user_role_mapping",
        |c, v| {
            oidc_mut(c).user_role_mapping = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-name-field",
        "LIBREDEV_OIDC_NAME_FIELD",
        "oidc.name_field",
        |c, v| {
            oidc_mut(c).name_field = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-ignore-email-verified",
        "LIBREDEV_OIDC_IGNORE_EMAIL_VERIFIED",
        "oidc.ignore_email_verified",
        |c, v| {
            oidc_mut(c).ignore_email_verified = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "oidc-use-userinfo",
        "LIBREDEV_OIDC_USE_USERINFO",
        "oidc.use_userinfo",
        set_oidc_use_userinfo,
    ),
    binding(
        "oidc-prompt",
        "LIBREDEV_OIDC_PROMPT",
        "oidc.prompt",
        |c, v| {
            oidc_mut(c).prompt = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-offline-access",
        "LIBREDEV_OIDC_OFFLINE_ACCESS",
        "oidc.offline_access",
        |c, v| {
            oidc_mut(c).offline_access = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "oidc-flow-cookie-key",
        "LIBREDEV_OIDC_FLOW_COOKIE_KEY",
        "oidc.flow_cookie_key",
        set_oidc_flow_cookie_key,
    ),
    flag_file_binding(
        "oidc-flow-cookie-key-file",
        "LIBREDEV_OIDC_FLOW_COOKIE_KEY_FILE",
        set_oidc_flow_cookie_key,
    ),
    // PKI client authentication (RFC 7523 `private_key_jwt`): paths only.
    // The engine reads PEM bytes at boot resolution; neither file's contents
    // ever enter TOML/env provenance/`Debug` output.
    binding(
        "oidc-client-key-file",
        "LIBREDEV_OIDC_CLIENT_KEY_FILE",
        "oidc.client_key_file",
        |c, v| {
            oidc_mut(c).client_key_file = Some(PathBuf::from(v));
            Ok(())
        },
    ),
    binding(
        "oidc-client-cert-file",
        "LIBREDEV_OIDC_CLIENT_CERT_FILE",
        "oidc.client_cert_file",
        |c, v| {
            oidc_mut(c).client_cert_file = Some(PathBuf::from(v));
            Ok(())
        },
    ),
    binding(
        "oidc-assertion-subject",
        "LIBREDEV_OIDC_ASSERTION_SUBJECT",
        "oidc.assertion_subject",
        |c, v| {
            oidc_mut(c).assertion_subject = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-assertion-kid",
        "LIBREDEV_OIDC_ASSERTION_KID",
        "oidc.assertion_kid",
        |c, v| {
            oidc_mut(c).assertion_kid = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-assertion-x5t",
        "LIBREDEV_OIDC_ASSERTION_X5T",
        "oidc.assertion_x5t",
        |c, v| {
            oidc_mut(c).assertion_x5t = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-assertion-lifetime-secs",
        "LIBREDEV_OIDC_ASSERTION_LIFETIME_SECS",
        "oidc.assertion_lifetime_secs",
        |c, v| {
            oidc_mut(c).assertion_lifetime_secs = Some(parse_value(v)?);
            Ok(())
        },
    ),
    binding(
        "oidc-group-sync",
        "LIBREDEV_OIDC_GROUP_SYNC",
        "oidc.group_sync.enabled",
        |c, v| {
            oidc_mut(c).group_sync.enabled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "oidc-group-sync-group-mapping",
        "LIBREDEV_OIDC_GROUP_SYNC_GROUP_MAPPING",
        "oidc.group_sync.group_mapping",
        |c, v| {
            oidc_mut(c).group_sync.group_mapping = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-group-sync-role-mapping",
        "LIBREDEV_OIDC_GROUP_SYNC_ROLE_MAPPING",
        "oidc.group_sync.role_mapping",
        |c, v| {
            oidc_mut(c).group_sync.role_mapping = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-organization-field",
        "LIBREDEV_OIDC_ORGANIZATION_FIELD",
        "oidc.group_sync.organization_field",
        |c, v| {
            oidc_mut(c).group_sync.organization_field = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-organization-mapping",
        "LIBREDEV_OIDC_ORGANIZATION_MAPPING",
        "oidc.group_sync.organization_mapping",
        |c, v| {
            oidc_mut(c).group_sync.organization_mapping = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-default-organization",
        "LIBREDEV_OIDC_DEFAULT_ORGANIZATION",
        "oidc.group_sync.default_organization",
        |c, v| {
            oidc_mut(c).group_sync.default_organization = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "oidc-group-sync-auto-create-groups",
        "LIBREDEV_OIDC_GROUP_SYNC_AUTO_CREATE_GROUPS",
        "oidc.group_sync.auto_create_groups",
        |c, v| {
            oidc_mut(c).group_sync.auto_create_groups = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "oidc-group-sync-suspend-unassigned",
        "LIBREDEV_OIDC_GROUP_SYNC_SUSPEND_UNASSIGNED",
        "oidc.group_sync.suspend_unassigned",
        |c, v| {
            oidc_mut(c).group_sync.suspend_unassigned = parse_value(v)?;
            Ok(())
        },
    ),
    secret_config_binding(
        "external-auth-providers",
        "LIBREDEV_EXTERNAL_AUTH_PROVIDERS",
        "external_auth",
        set_external_auth_providers,
    ),
    secret_file_binding(
        "external-auth-providers-file",
        "LIBREDEV_EXTERNAL_AUTH_PROVIDERS_FILE",
        set_external_auth_providers,
    ),
    binding("smtp-host", "LIBREDEV_SMTP_HOST", "smtp.host", |c, v| {
        v.clone_into(&mut smtp_mut(c).host);
        Ok(())
    }),
    binding("smtp-port", "LIBREDEV_SMTP_PORT", "smtp.port", |c, v| {
        smtp_mut(c).port = parse_value(v)?;
        Ok(())
    }),
    binding(
        "smtp-username",
        "LIBREDEV_SMTP_USERNAME",
        "smtp.username",
        |c, v| {
            smtp_mut(c).username = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "smtp-password",
        "LIBREDEV_SMTP_PASSWORD",
        "smtp.password",
        |c, v| {
            smtp_mut(c).password = Some(SecretString::new(v));
            Ok(())
        },
    ),
    file_binding(
        "smtp-password-file",
        "LIBREDEV_SMTP_PASSWORD_FILE",
        &[],
        &[],
        |c, v| {
            smtp_mut(c).password = Some(SecretString::new(v));
            Ok(())
        },
    ),
    binding("smtp-from", "LIBREDEV_SMTP_FROM", "smtp.from", |c, v| {
        smtp_mut(c).from = Some(v.to_owned());
        Ok(())
    }),
    binding(
        "smtp-start-tls",
        "LIBREDEV_SMTP_START_TLS",
        "smtp.start_tls",
        |c, v| {
            smtp_mut(c).start_tls = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "smtp-tls-server-name",
        "LIBREDEV_SMTP_TLS_SERVER_NAME",
        "smtp.tls_server_name",
        |c, v| {
            smtp_mut(c).tls_server_name = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "smtp-ca-file",
        "LIBREDEV_SMTP_CA_FILE",
        "smtp.ca_file",
        |c, v| {
            smtp_mut(c).ca_file = Some(PathBuf::from(v));
            Ok(())
        },
    ),
    // STARTTLS client-certificate pair: paths only; the private key's PEM
    // content never enters config surfaces.
    binding(
        "smtp-client-cert-file",
        "LIBREDEV_SMTP_CLIENT_CERT_FILE",
        "smtp.client_cert_file",
        |c, v| {
            smtp_mut(c).client_cert_file = Some(PathBuf::from(v));
            Ok(())
        },
    ),
    binding(
        "smtp-client-key-file",
        "LIBREDEV_SMTP_CLIENT_KEY_FILE",
        "smtp.client_key_file",
        |c, v| {
            smtp_mut(c).client_key_file = Some(PathBuf::from(v));
            Ok(())
        },
    ),
    secret_config_binding(
        "webhook-endpoint",
        "LIBREDEV_WEBHOOK_ENDPOINT",
        "webhook.endpoint",
        |c, v| {
            webhook_mut(c).endpoint = SecretString::new(v);
            Ok(())
        },
    ),
    binding(
        "webpush-vapid-public-key",
        "LIBREDEV_WEBPUSH_VAPID_PUBLIC_KEY",
        "webpush.vapid_public_key",
        |c, v| {
            v.clone_into(&mut webpush_mut(c).vapid_public_key);
            Ok(())
        },
    ),
    secret_config_binding(
        "webpush-vapid-private-key",
        "LIBREDEV_WEBPUSH_VAPID_PRIVATE_KEY",
        "webpush.vapid_private_key",
        |c, v| {
            webpush_mut(c).vapid_private_key = SecretString::new(v);
            Ok(())
        },
    ),
    secret_file_binding(
        "webpush-vapid-private-key-file",
        "LIBREDEV_WEBPUSH_VAPID_PRIVATE_KEY_FILE",
        |c, v| {
            webpush_mut(c).vapid_private_key = SecretString::new(v);
            Ok(())
        },
    ),
    binding(
        "webpush-vapid-subject",
        "LIBREDEV_WEBPUSH_VAPID_SUBJECT",
        "webpush.vapid_subject",
        |c, v| {
            webpush_mut(c).vapid_subject = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "trace-enable",
        "LIBREDEV_TRACE_ENABLE",
        "trace.enable",
        |c, v| {
            c.tracing.enable = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "trace-log-events",
        "LIBREDEV_TRACE_LOG_EVENTS",
        "trace.log_events",
        |c, v| {
            c.tracing.log_events = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "log-format",
        "LIBREDEV_LOG_FORMAT",
        "log.format",
        set_log_format,
    ),
    binding("log-file", "LIBREDEV_LOG_FILE", "log.file", |c, v| {
        c.log.file = Some(PathBuf::from(v));
        Ok(())
    }),
    binding("log-filter", "LIBREDEV_LOG_FILTER", "log.filter", |c, v| {
        c.log.filter = Some(v.to_owned());
        Ok(())
    }),
    binding("tls-enable", "LIBREDEV_TLS_ENABLE", "tls", set_tls_enable),
    binding(
        "tls-cert-file",
        "LIBREDEV_TLS_CERT_FILE",
        "tls.cert_file",
        |c, v| {
            tls_mut(c).cert_file = PathBuf::from(v);
            Ok(())
        },
    ),
    binding(
        "tls-key-file",
        "LIBREDEV_TLS_KEY_FILE",
        "tls.key_file",
        |c, v| {
            tls_mut(c).key_file = PathBuf::from(v);
            Ok(())
        },
    ),
    binding(
        "tls-address",
        "LIBREDEV_TLS_ADDRESS",
        "tls.address",
        |c, v| {
            tls_mut(c).address = Some(parse_value(v)?);
            Ok(())
        },
    ),
    binding(
        "tls-min-version",
        "LIBREDEV_TLS_MIN_VERSION",
        "tls.min_version",
        set_tls_min_version,
    ),
    binding(
        "tls-client-ca-file",
        "LIBREDEV_TLS_CLIENT_CA_FILE",
        "tls.client_ca_file",
        |c, v| {
            tls_mut(c).client_ca_file = Some(PathBuf::from(v));
            Ok(())
        },
    ),
    binding(
        "tls-client-auth",
        "LIBREDEV_TLS_CLIENT_AUTH",
        "tls.client_auth",
        set_tls_client_auth,
    ),
    binding(
        "tls-redirect-http-to-https",
        "LIBREDEV_TLS_REDIRECT_HTTP_TO_HTTPS",
        "tls.redirect_http_to_https",
        |c, v| {
            tls_mut(c).redirect_http_to_https = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "strict-transport-security",
        "LIBREDEV_STRICT_TRANSPORT_SECURITY",
        "tls.strict_transport_security",
        |c, v| set_duration_secs(&mut tls_mut(c).strict_transport_security, v),
    ),
    binding(
        "strict-transport-security-options",
        "LIBREDEV_STRICT_TRANSPORT_SECURITY_OPTIONS",
        "tls.strict_transport_security_options",
        |c, v| {
            tls_mut(c).strict_transport_security_options = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "proxy-trusted-headers",
        "LIBREDEV_PROXY_TRUSTED_HEADERS",
        "proxy_trusted_headers",
        |c, v| {
            c.proxy_trusted_headers = parse_strings(v);
            Ok(())
        },
    ),
    aliased(
        "proxy-trusted-origins",
        "LIBREDEV_PROXY_TRUSTED_ORIGINS",
        "trusted_proxies",
        &["trusted-proxies"],
        &["LIBREDEV_TRUSTED_PROXIES"],
        |c, v| {
            c.trusted_proxies = parse_list::<IpNet>(v).map_err(|e| e.to_string())?;
            Ok(())
        },
    ),
    aliased(
        "session-duration",
        "LIBREDEV_SESSION_DURATION",
        "session.token_ttl",
        &["session-token-ttl"],
        &["LIBREDEV_SESSION_TOKEN_TTL"],
        |c, v| set_duration_secs(&mut c.session.token_ttl, v),
    ),
    aliased(
        "session-absolute-max",
        "LIBREDEV_SESSION_ABSOLUTE_MAX",
        "session.absolute_ttl",
        &["session-absolute-ttl"],
        &["LIBREDEV_SESSION_ABSOLUTE_TTL"],
        |c, v| set_duration_secs(&mut c.session.absolute_ttl, v),
    ),
    binding(
        "max-token-lifetime",
        "LIBREDEV_MAX_TOKEN_LIFETIME",
        "token.max_ttl",
        |c, v| set_duration_secs(&mut c.token.max_ttl, v),
    ),
    binding(
        "agent-disconnect-grace",
        "LIBREDEV_AGENT_DISCONNECT_GRACE",
        "agent.disconnect_grace",
        |c, v| set_duration_secs(&mut c.agent.disconnect_grace, v),
    ),
    binding(
        "agent-token-ttl",
        "LIBREDEV_AGENT_TOKEN_TTL",
        "agent.token_ttl",
        |c, v| set_duration_secs(&mut c.agent.token_ttl, v),
    ),
    binding(
        "audit-logs-retention",
        "LIBREDEV_AUDIT_LOGS_RETENTION",
        "retention.audit_logs",
        |c, v| set_duration_secs(&mut c.retention.audit_logs, v),
    ),
    binding(
        "audit-disable-stdout",
        "LIBREDEV_AUDIT_DISABLE_STDOUT",
        "audit.disable_stdout",
        |c, v| {
            c.audit.disable_stdout = parse_value(v)?;
            Ok(())
        },
    ),
    secret_config_binding(
        "audit-webhook-endpoint",
        "LIBREDEV_AUDIT_WEBHOOK_ENDPOINT",
        "audit.webhook.endpoint",
        set_audit_webhook_endpoint,
    ),
    secret_file_binding(
        "audit-webhook-endpoint-file",
        "LIBREDEV_AUDIT_WEBHOOK_ENDPOINT_FILE",
        set_audit_webhook_endpoint,
    ),
    secret_config_binding(
        "audit-webhook-signing-key",
        "LIBREDEV_AUDIT_WEBHOOK_SIGNING_KEY",
        "audit.webhook.signing_key",
        set_audit_webhook_signing_key,
    ),
    secret_file_binding(
        "audit-webhook-signing-key-file",
        "LIBREDEV_AUDIT_WEBHOOK_SIGNING_KEY_FILE",
        set_audit_webhook_signing_key,
    ),
    binding(
        "audit-webhook-batch-size",
        "LIBREDEV_AUDIT_WEBHOOK_BATCH_SIZE",
        "audit.webhook.batch_size",
        |c, v| {
            audit_webhook_mut(c).batch_size = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "audit-webhook-max-attempts",
        "LIBREDEV_AUDIT_WEBHOOK_MAX_ATTEMPTS",
        "audit.webhook.max_attempts",
        |c, v| {
            audit_webhook_mut(c).max_attempts = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "audit-webhook-initial-backoff",
        "LIBREDEV_AUDIT_WEBHOOK_INITIAL_BACKOFF",
        "audit.webhook.initial_backoff",
        |c, v| set_duration(&mut audit_webhook_mut(c).initial_backoff, v),
    ),
    binding(
        "audit-webhook-allow-private-networks",
        "LIBREDEV_AUDIT_WEBHOOK_ALLOW_PRIVATE_NETWORKS",
        "audit.webhook.allow_private_networks",
        |c, v| {
            audit_webhook_mut(c).allow_private_networks = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "connection-logs-retention",
        "LIBREDEV_CONNECTION_LOGS_RETENTION",
        "retention.connection_logs",
        |c, v| set_duration_secs(&mut c.retention.connection_logs, v),
    ),
    binding(
        "expired-api-keys-grace",
        "LIBREDEV_EXPIRED_API_KEYS_GRACE",
        "retention.expired_api_keys_grace",
        |c, v| set_duration_secs(&mut c.retention.expired_api_keys_grace, v),
    ),
    binding(
        "usage-pings-retention",
        "LIBREDEV_USAGE_PINGS_RETENTION",
        "retention.usage_pings",
        |c, v| set_duration_secs(&mut c.retention.usage_pings, v),
    ),
    binding(
        "agent-logs-retention",
        "LIBREDEV_AGENT_LOGS_RETENTION",
        "retention.agent_logs",
        |c, v| set_duration_secs(&mut c.retention.agent_logs, v),
    ),
    binding(
        "user-inactivity-threshold",
        "LIBREDEV_USER_INACTIVITY_THRESHOLD",
        "activity.inactive_after",
        |c, v| set_duration_secs(&mut c.activity.inactive_after, v),
    ),
    binding(
        "user-inactivity-sweep-interval",
        "LIBREDEV_USER_INACTIVITY_SWEEP_INTERVAL",
        "activity.sweep_interval",
        |c, v| set_duration_secs(&mut c.activity.sweep_interval, v),
    ),
    binding(
        "devcontainers-enabled",
        "LIBREDEV_DEVCONTAINERS_ENABLED",
        "devcontainers_enabled",
        |c, v| {
            c.devcontainers_enabled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-docker-host",
        "LIBREDEV_DEVCONTAINERS_DOCKER_HOST",
        "devcontainers_docker_host",
        |c, v| {
            v.trim().clone_into(&mut c.devcontainers_docker_host);
            Ok(())
        },
    ),
    binding(
        "devcontainers-registry-allowlist",
        "LIBREDEV_DEVCONTAINERS_REGISTRY_ALLOWLIST",
        "devcontainers_registry_allowlist",
        |c, v| {
            c.devcontainers_registry_allowlist = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "devcontainers-registry-denylist",
        "LIBREDEV_DEVCONTAINERS_REGISTRY_DENYLIST",
        "devcontainers_registry_denylist",
        |c, v| {
            c.devcontainers_registry_denylist = parse_strings(v);
            Ok(())
        },
    ),
    binding(
        "devcontainers-max-containers-per-workspace",
        "LIBREDEV_DEVCONTAINERS_MAX_CONTAINERS_PER_WORKSPACE",
        "devcontainers_max_containers_per_workspace",
        |c, v| {
            c.devcontainers_max_containers_per_workspace = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-gpu-enabled",
        "LIBREDEV_DEVCONTAINERS_GPU_ENABLED",
        "devcontainers_gpu_enabled",
        |c, v| {
            c.devcontainers_gpu_enabled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-child-cpu-default-milli",
        "LIBREDEV_DEVCONTAINERS_CHILD_CPU_DEFAULT_MILLI",
        "devcontainers_child_cpu_default_milli",
        |c, v| {
            c.devcontainers_child_cpu_default_milli = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-child-cpu-max-milli",
        "LIBREDEV_DEVCONTAINERS_CHILD_CPU_MAX_MILLI",
        "devcontainers_child_cpu_max_milli",
        |c, v| {
            c.devcontainers_child_cpu_max_milli = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-child-memory-default-mb",
        "LIBREDEV_DEVCONTAINERS_CHILD_MEMORY_DEFAULT_MB",
        "devcontainers_child_memory_default_mb",
        |c, v| {
            c.devcontainers_child_memory_default_mb = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-child-memory-max-mb",
        "LIBREDEV_DEVCONTAINERS_CHILD_MEMORY_MAX_MB",
        "devcontainers_child_memory_max_mb",
        |c, v| {
            c.devcontainers_child_memory_max_mb = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "devcontainers-agent-binary",
        "LIBREDEV_DEVCONTAINERS_AGENT_BINARY",
        "devcontainers_agent_binary",
        |c, v| {
            c.devcontainers_agent_binary = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "external-agent-binary-dir",
        "LIBREDEV_EXTERNAL_AGENT_BINARY_DIR",
        "external_agent_binary_dir",
        |c, v| {
            c.external_agent_binary_dir = Some(v.to_owned());
            Ok(())
        },
    ),
    binding(
        "template-builder-enabled",
        "LIBREDEV_TEMPLATE_BUILDER_ENABLED",
        "template_builder_enabled",
        |c, v| {
            c.template_builder_enabled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "require-mfa",
        "LIBREDEV_REQUIRE_MFA",
        "mfa.require_mfa",
        set_mfa_require,
    ),
    binding(
        "passkey-only-when-enrolled",
        "LIBREDEV_PASSKEY_ONLY_WHEN_ENROLLED",
        "mfa.passkey_only_when_enrolled",
        |c, v| {
            c.mfa.passkey_only_when_enrolled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "initial-setup-password-enabled",
        "LIBREDEV_INITIAL_SETUP_PASSWORD_ENABLED",
        "initial_setup.password_enabled",
        |c, v| {
            c.initial_setup.password_enabled = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "setup-token",
        "LIBREDEV_SETUP_TOKEN",
        "initial_setup.setup_token",
        set_setup_token,
    ),
    file_binding(
        "setup-token-file",
        "LIBREDEV_SETUP_TOKEN_FILE",
        &[],
        &[],
        set_setup_token,
    ),
    secret_binding(
        "envelope-keyring",
        "LIBREDEV_ENVELOPE_KEYRING",
        set_envelope_keyring,
    ),
    flag_file_binding(
        "envelope-keyring-file",
        "LIBREDEV_ENVELOPE_KEYRING_FILE",
        set_envelope_keyring,
    ),
    secret_binding("secret-key", "LIBREDEV_SECRET_KEY", set_secret_key),
    flag_file_binding(
        "secret-key-file",
        "LIBREDEV_SECRET_KEY_FILE",
        set_secret_key,
    ),
    binding("ephemeral", "LIBREDEV_EPHEMERAL", "ephemeral", |c, v| {
        c.ephemeral = parse_value(v)?;
        Ok(())
    }),
    binding(
        "dangerous-disable-rate-limits",
        "LIBREDEV_DANGEROUS_DISABLE_RATE_LIMITS",
        "dangerous_disable_rate_limits",
        |c, v| {
            c.dangerous_disable_rate_limits = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "dangerous-ephemeral-auth",
        "LIBREDEV_DANGEROUS_EPHEMERAL_AUTH",
        "dangerous_ephemeral_auth",
        |c, v| {
            c.dangerous_ephemeral_auth = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "migrate-never",
        "LIBREDEV_MIGRATE_NEVER",
        "migrate_never",
        |c, v| {
            c.migrate_never = parse_value(v)?;
            Ok(())
        },
    ),
    binding("path-apps", "LIBREDEV_PATH_APPS", "path_apps", |c, v| {
        c.path_apps = parse_value(v)?;
        Ok(())
    }),
    binding(
        "disable-password-auth",
        "LIBREDEV_DISABLE_PASSWORD_AUTH",
        "disable_password_auth",
        |c, v| {
            c.disable_password_auth = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "disable-user-secret-file-path",
        "LIBREDEV_DISABLE_USER_SECRET_FILE_PATH",
        "disable_user_secret_file_path",
        |c, v| {
            c.disable_user_secret_file_path = parse_value(v)?;
            Ok(())
        },
    ),
    binding("browser-only", "LIBREDEV_BROWSER_ONLY", "browser_only", |c, v| {
        c.browser_only = parse_value(v)?;
        Ok(())
    }),
    binding(
        "disable-owner-role-workspace-execution",
        "LIBREDEV_DISABLE_OWNER_ROLE_WORKSPACE_EXECUTION",
        "disable_owner_role_workspace_execution",
        |c, v| {
            c.disable_owner_role_workspace_execution = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "fleet-build-updates",
        "LIBREDEV_FLEET_BUILD_UPDATES",
        "experiments.fleet_build_updates",
        |c, v| {
            c.experiments.fleet_build_updates = parse_value(v)?;
            Ok(())
        },
    ),
    binding(
        "fleet-notifications",
        "LIBREDEV_FLEET_NOTIFICATIONS",
        "experiments.fleet_notifications",
        |c, v| {
            c.experiments.fleet_notifications = parse_value(v)?;
            Ok(())
        },
    ),
];

const CONFIG_ENV: &str = "LIBREDEV_CONFIG";

/// Variables owned by CLI, workspace, packaging, or provisioning surfaces.
/// The server loader accepts but does not interpret them.
const PASS_THROUGH_ENV_VARS: &[&str] = &[
    "LIBREDEV_AGENT_ALLOW_INSECURE",
    "LIBREDEV_AGENT_BLOCK_FILE_TRANSFER",
    "LIBREDEV_AGENT_BLOCK_LOCAL_PORT_FORWARDING",
    "LIBREDEV_AGENT_BLOCK_REVERSE_PORT_FORWARDING",
    "LIBREDEV_AGENT_DEBUG_ADDR",
    "LIBREDEV_AGENT_EXIT_ON_START_ERROR",
    "LIBREDEV_AGENT_EXTRA_HEADERS_CMD",
    "LIBREDEV_AGENT_LISTEN_PORT",
    "LIBREDEV_AGENT_LOG_DIR",
    "LIBREDEV_AGENT_LOG_FILE",
    "LIBREDEV_AGENT_LOG_JSON",
    "LIBREDEV_AGENT_LOG_SPOOL_BYTES",
    "LIBREDEV_AGENT_LOG_TEXT",
    "LIBREDEV_AGENT_MANIFEST_FILE",
    "LIBREDEV_AGENT_MESH_DOMAIN",
    "LIBREDEV_AGENT_MESH_KEY_FILE",
    "LIBREDEV_AGENT_MESH_RELAY_URL",
    "LIBREDEV_AGENT_METRICS_ADDR",
    "LIBREDEV_AGENT_NAME",
    "LIBREDEV_AGENT_NICE",
    "LIBREDEV_AGENT_OOM_SCORE",
    "LIBREDEV_AGENT_PROC_PRIO_MGMT",
    "LIBREDEV_AGENT_STATE_DIR",
    "LIBREDEV_AGENT_SUBSYSTEM",
    "LIBREDEV_AGENT_TOKEN",
    "LIBREDEV_AGENT_TOKEN_FILE",
    "LIBREDEV_AGENT_URL",
    "LIBREDEV_AGENT_WORKSPACE_DIR",
    "LIBREDEV_CLIENT_TLS_CA_FILE",
    "LIBREDEV_CONFIG_DIR",
    "LIBREDEV_DATA_DIRECTORY",
    "LIBREDEV_DEMO_PASSWORD",
    "LIBREDEV_DISABLE_DIRECT_CONNECTIONS",
    "LIBREDEV_FORCE_TTY",
    "LIBREDEV_HEADER",
    "LIBREDEV_HEADER_COMMAND",
    "LIBREDEV_IMAGE",
    "LIBREDEV_MESH_ADVERTISE_ADDR",
    "LIBREDEV_MIGRATIONS_DIR",
    "LIBREDEV_NO_OPEN",
    "LIBREDEV_NO_VERSION_WARNING",
    "LIBREDEV_ORGANIZATION",
    "LIBREDEV_ORGANIZATION_ID",
    "LIBREDEV_ORGANIZATION_NAME",
    "LIBREDEV_SCRIPT_BIN_DIR",
    "LIBREDEV_SCRIPT_DATA_DIR",
    "LIBREDEV_SESSION_TOKEN",
    "LIBREDEV_SITE_OUT",
    "LIBREDEV_SOURCE_TOKEN",
    "LIBREDEV_SSH_CONFIG_FILE",
    "LIBREDEV_SSH_SESSION_TYPE",
    "LIBREDEV_TEST_PG",
    "LIBREDEV_TOFU_BIN",
    "LIBREDEV_TRACE_SESSION_ID",
    "LIBREDEV_URL",
    "LIBREDEV_USE_KEYRING",
    "LIBREDEV_VERBOSE",
    "LIBREDEV_VERSION",
    "LIBREDEV_WORKSPACE_AGENT_NAME",
    "LIBREDEV_WORKSPACE_BUILD_ID",
    "LIBREDEV_WORKSPACE_ID",
    "LIBREDEV_WORKSPACE_IS_PREBUILD",
    "LIBREDEV_WORKSPACE_IS_PREBUILD_CLAIM",
    "LIBREDEV_WORKSPACE_NAME",
    "LIBREDEV_WORKSPACE_OWNER",
    "LIBREDEV_WORKSPACE_OWNER_EMAIL",
    "LIBREDEV_WORKSPACE_OWNER_GROUPS",
    "LIBREDEV_WORKSPACE_OWNER_ID",
    "LIBREDEV_WORKSPACE_OWNER_LOGIN_TYPE",
    "LIBREDEV_WORKSPACE_OWNER_NAME",
    "LIBREDEV_WORKSPACE_OWNER_SESSION_TOKEN",
    "LIBREDEV_WORKSPACE_OWNER_SSH_PUBLIC_KEY",
    "LIBREDEV_WORKSPACE_PREBUILD_COUNT",
    "LIBREDEV_WORKSPACE_TAGS",
    "LIBREDEV_WORKSPACE_TEMPLATE_ID",
    "LIBREDEV_WORKSPACE_TEMPLATE_NAME",
    "LIBREDEV_WORKSPACE_TEMPLATE_VERSION",
    "LIBREDEV_WORKSPACE_TEMPLATE_VERSION_ID",
    "LIBREDEV_WORKSPACE_TRANSITION",
];

/// Canonical option environment names, plus `LIBREDEV_CONFIG`, sorted.
#[must_use]
pub fn env_var_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = OVERRIDES
        .iter()
        .map(|binding| binding.env)
        .chain(std::iter::once(CONFIG_ENV))
        .collect();
    names.sort_unstable();
    names
}

/// Canonical long flag names accepted by [`ConfigLoader::flag`], sorted.
/// Secret `_FILE` variants are environment-only.
#[must_use]
pub fn flag_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = OVERRIDES
        .iter()
        .filter(|binding| !binding.read_file)
        .map(|binding| binding.flag)
        .collect();
    names.sort_unstable();
    names
}

/// Statically named pass-through variables, sorted.
/// Generated hash-suffixed forms are recognized by [`classify_env_var`].
#[must_use]
pub fn pass_through_env_var_names() -> Vec<&'static str> {
    let mut names = PASS_THROUGH_ENV_VARS.to_vec();
    names.sort_unstable();
    names
}

/// Every statically named recognized variable, including aliases, sorted.
#[must_use]
pub fn supported_env_var_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = OVERRIDES
        .iter()
        .flat_map(|binding| std::iter::once(binding.env).chain(binding.env_aliases.iter().copied()))
        .chain(PASS_THROUGH_ENV_VARS.iter().copied())
        .chain(std::iter::once(CONFIG_ENV))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Classify a variable without reading its value.
#[must_use]
pub fn classify_env_var(name: &str) -> EnvVarKind {
    if name == CONFIG_ENV {
        return EnvVarKind::ConfigPath;
    }
    if find_env_binding(name).is_some() {
        return EnvVarKind::Override;
    }
    if PASS_THROUGH_ENV_VARS.contains(&name)
        || (name.starts_with("LIBREDEV_INTERNAL_") && name.len() > "LIBREDEV_INTERNAL_".len())
        || has_hash_suffix(name)
    {
        return EnvVarKind::PassThrough;
    }
    EnvVarKind::Unknown
}

fn has_hash_suffix(name: &str) -> bool {
    [
        "LIBREDEV_PARAMETER_PREVIOUS_",
        "LIBREDEV_PARAMETER_",
        "LIBREDEV_RUNNING_WORKSPACE_AGENT_TOKEN_",
    ]
    .iter()
    .any(|prefix| {
        name.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.len() == 64 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    })
}

fn find_env_binding(name: &str) -> Option<&'static Override> {
    OVERRIDES
        .iter()
        .find(|binding| binding.env == name || binding.env_aliases.contains(&name))
}

fn find_flag_binding(name: &str) -> Option<&'static Override> {
    OVERRIDES.iter().find(|binding| {
        !binding.read_file && (binding.flag == name || binding.flag_aliases.contains(&name))
    })
}

fn parse_value<T: std::str::FromStr>(raw: &str) -> Result<T, String>
where
    T::Err: fmt::Display,
{
    raw.trim()
        .parse::<T>()
        .map_err(|error| format!("cannot parse {:?}: {error}", raw.trim()))
}

fn parse_strings(raw: &str) -> Vec<String> {
    parse_list::<String>(raw).unwrap_or_else(|error| match error {})
}

/// Loads a [`ServerConfig`] with flag > env > TOML > default precedence.
#[derive(Debug, Clone, Default)]
pub struct ConfigLoader {
    config_path: Option<PathBuf>,
    env: BTreeMap<String, String>,
    flags: Vec<(String, String)>,
}

impl ConfigLoader {
    /// A loader with no environment or file input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A loader seeded with the current process environment.
    #[must_use]
    pub fn from_process_env() -> Self {
        Self {
            env: std::env::vars().collect(),
            ..Self::default()
        }
    }

    /// Set the config path from the `--config` flag.
    #[must_use]
    pub fn config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Merge one environment pair into the env layer.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Replace the env layer wholesale.
    #[must_use]
    pub fn with_env<I, K, V>(mut self, env: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.env = env
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        self
    }

    /// Record one flag override by long name.
    #[must_use]
    pub fn flag(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.flags.push((name.into(), value.into()));
        self
    }

    /// Record flag overrides from parsed command-line values.
    #[must_use]
    pub fn flags<I, S>(mut self, flags: I) -> Self
    where
        I: IntoIterator<Item = (S, S)>,
        S: Into<String>,
    {
        self.flags.extend(
            flags
                .into_iter()
                .map(|(key, value)| (key.into(), value.into())),
        );
        self
    }

    /// Assemble configuration and per-option provenance.
    ///
    /// # Errors
    ///
    /// Returns an error for unreadable files, malformed values or TOML,
    /// unknown flags, and unsupported `LIBREDEV_*` variables.
    pub fn resolve(&self) -> Result<ResolvedConfig, ConfigError> {
        let (config_path, config_provenance) = self.selected_config_path();
        let mut options = default_provenance();
        options.insert("config".to_owned(), config_provenance);

        let (mut config, file_keys, mut warnings) = load_file_layer(config_path.as_deref())?;
        for binding in OVERRIDES.iter().filter(|binding| !binding.read_file) {
            if !binding.toml.is_empty() && file_keys.contains(binding.toml) {
                options.insert(
                    binding.flag.to_owned(),
                    OptionProvenance {
                        source: ValueSource::File,
                        origin: config_path.as_ref().map(|path| path.display().to_string()),
                    },
                );
            }
        }

        let env_address = self.apply_env(&mut config, &mut options, &mut warnings)?;
        let flag_address = self.apply_flags(&mut config, &mut options, &mut warnings)?;
        apply_legacy_address(&mut config, &mut options, env_address, flag_address);
        config.synchronize_legacy_fields();
        Ok(ResolvedConfig {
            config,
            options,
            warnings,
        })
    }

    fn selected_config_path(&self) -> (Option<PathBuf>, OptionProvenance) {
        let flag_config = self
            .flags
            .iter()
            .rev()
            .find(|(name, _)| name == "config")
            .map(|(_, value)| PathBuf::from(value));
        let config_from_flag = self.config_path.is_some() || flag_config.is_some();
        let config_path = flag_config
            .or_else(|| self.config_path.clone())
            .or_else(|| self.env.get(CONFIG_ENV).map(PathBuf::from));
        let provenance = if config_from_flag {
            OptionProvenance {
                source: ValueSource::Flag,
                origin: Some("--config".to_owned()),
            }
        } else if config_path.is_some() {
            OptionProvenance {
                source: ValueSource::Env,
                origin: Some(CONFIG_ENV.to_owned()),
            }
        } else {
            OptionProvenance {
                source: ValueSource::Default,
                origin: None,
            }
        };
        (config_path, provenance)
    }

    fn apply_env(
        &self,
        config: &mut ServerConfig,
        options: &mut BTreeMap<String, OptionProvenance>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Option<LegacyAddress>, ConfigError> {
        for key in self.env.keys() {
            if !key.starts_with("LIBREDEV_") || key == CONFIG_ENV {
                continue;
            }
            if find_env_binding(key).is_none() && classify_env_var(key) != EnvVarKind::PassThrough {
                return Err(ConfigError::UnknownEnvVar(key.clone()));
            }
        }

        let mut legacy_address = None;
        for (key, value) in &self.env {
            if find_env_binding(key).is_some_and(|binding| binding.flag == "address") {
                legacy_address = Some(parse_legacy_address(key, value, ValueSource::Env)?);
                record_provenance(options, "address", ValueSource::Env, key);
            }
        }

        let direct_options: BTreeSet<&'static str> = self
            .env
            .keys()
            .filter_map(|key| find_env_binding(key))
            .filter(|binding| !binding.read_file)
            .map(provenance_flag)
            .collect();
        for read_file in [false, true] {
            for pass in 0..3 {
                for (key, value) in &self.env {
                    let Some(binding) = find_env_binding(key) else {
                        continue;
                    };
                    if binding.flag == "address"
                        || binding.read_file != read_file
                        || (read_file && direct_options.contains(provenance_flag(binding)))
                        || binding_pass(binding, key == binding.env) != pass
                    {
                        continue;
                    }
                    apply_binding(config, options, binding, key, value, ValueSource::Env)?;
                    if key != binding.env {
                        warnings.push(ConfigWarning {
                            supplied: key.clone(),
                            canonical: binding.env.to_owned(),
                            source: ValueSource::Env,
                        });
                    }
                }
            }
        }
        Ok(legacy_address)
    }

    fn apply_flags(
        &self,
        config: &mut ServerConfig,
        options: &mut BTreeMap<String, OptionProvenance>,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<Option<LegacyAddress>, ConfigError> {
        let mut legacy_address = None;
        for (name, value) in &self.flags {
            if name == "config" {
                continue;
            }
            let binding =
                find_flag_binding(name).ok_or_else(|| ConfigError::UnknownFlag(name.clone()))?;
            if binding.flag == "address" {
                let key = format!("--{name}");
                legacy_address = Some(parse_legacy_address(&key, value, ValueSource::Flag)?);
                record_provenance(options, "address", ValueSource::Flag, &key);
            }
        }

        for pass in 0..3 {
            for (name, value) in &self.flags {
                if name == "config" {
                    continue;
                }
                let Some(binding) = find_flag_binding(name) else {
                    continue;
                };
                if binding.flag == "address" || binding_pass(binding, name == binding.flag) != pass
                {
                    continue;
                }
                let key = format!("--{name}");
                apply_binding(config, options, binding, &key, value, ValueSource::Flag)?;
                if name != binding.flag {
                    warnings.push(ConfigWarning {
                        supplied: key.clone(),
                        canonical: format!("--{}", binding.flag),
                        source: ValueSource::Flag,
                    });
                }
            }
        }
        Ok(legacy_address)
    }

    /// Assemble only the typed configuration.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve`].
    pub fn load(&self) -> Result<ServerConfig, ConfigError> {
        Ok(self.resolve()?.config)
    }

    /// Assemble and validate configuration and provenance.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve`], plus cross-field validation errors.
    pub fn resolve_validated(&self) -> Result<ResolvedConfig, ConfigError> {
        let resolved = self.resolve()?;
        resolved.config.validate()?;
        Ok(resolved)
    }

    /// Assemble and validate only the typed configuration.
    ///
    /// # Errors
    ///
    /// As [`Self::resolve_validated`].
    pub fn load_validated(&self) -> Result<ServerConfig, ConfigError> {
        Ok(self.resolve_validated()?.config)
    }
}

fn load_file_layer(
    path: Option<&Path>,
) -> Result<(ServerConfig, BTreeSet<String>, Vec<ConfigWarning>), ConfigError> {
    match path {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            ServerConfig::from_toml_document(&text, Some(path))
        }
        None => Ok((ServerConfig::default(), BTreeSet::new(), Vec::new())),
    }
}

struct LegacyAddress {
    address: SocketAddr,
    source: ValueSource,
    origin: String,
}

// Aliases apply before canonical names, and explicit TLS enablement applies last.
fn binding_pass(binding: &Override, canonical: bool) -> u8 {
    if binding.flag == "tls-enable" {
        2
    } else {
        u8::from(canonical)
    }
}

fn parse_legacy_address(
    key: &str,
    value: &str,
    source: ValueSource,
) -> Result<LegacyAddress, ConfigError> {
    let address = parse_value(value).map_err(|message| ConfigError::InvalidValue {
        key: key.to_owned(),
        value: value.to_owned(),
        message,
    })?;
    Ok(LegacyAddress {
        address,
        source,
        origin: key.to_owned(),
    })
}

fn source_priority(source: ValueSource) -> u8 {
    match source {
        ValueSource::Default => 0,
        ValueSource::File => 1,
        ValueSource::Env => 2,
        ValueSource::Flag => 3,
    }
}

// The final TLS state selects the target; a specific address at the same or
// higher layer wins over this compatibility option.
fn apply_legacy_address(
    config: &mut ServerConfig,
    options: &mut BTreeMap<String, OptionProvenance>,
    env_address: Option<LegacyAddress>,
    flag_address: Option<LegacyAddress>,
) {
    let Some(legacy) = flag_address.or(env_address) else {
        return;
    };
    let target = if config.tls.is_some() {
        "tls-address"
    } else {
        "http-address"
    };
    let target_source = options
        .get(target)
        .map_or(ValueSource::Default, |provenance| provenance.source);
    if source_priority(legacy.source) <= source_priority(target_source) {
        return;
    }

    if let Some(tls) = &mut config.tls {
        tls.address = Some(legacy.address);
    } else {
        config.http_address = legacy.address;
    }
    record_provenance(options, target, legacy.source, &legacy.origin);
}

fn record_provenance(
    options: &mut BTreeMap<String, OptionProvenance>,
    flag: &str,
    source: ValueSource,
    origin: &str,
) {
    options.insert(
        flag.to_owned(),
        OptionProvenance {
            source,
            origin: Some(origin.to_owned()),
        },
    );
}

fn default_provenance() -> BTreeMap<String, OptionProvenance> {
    OVERRIDES
        .iter()
        .filter(|binding| !binding.read_file)
        .map(|binding| {
            (
                binding.flag.to_owned(),
                OptionProvenance {
                    source: ValueSource::Default,
                    origin: None,
                },
            )
        })
        .collect()
}

fn provenance_flag(binding: &Override) -> &'static str {
    if binding.read_file {
        binding.flag.strip_suffix("-file").unwrap_or(binding.flag)
    } else {
        binding.flag
    }
}

fn apply_binding(
    config: &mut ServerConfig,
    options: &mut BTreeMap<String, OptionProvenance>,
    binding: &Override,
    key: &str,
    value: &str,
    source: ValueSource,
) -> Result<(), ConfigError> {
    let file_value;
    let raw = if binding.read_file {
        let path = PathBuf::from(value);
        if binding.secret {
            check_secret_file_mode(&path, key)?;
        }
        file_value = std::fs::read_to_string(&path)
            .map_err(|source| ConfigError::Io { path, source })?
            .trim()
            .to_owned();
        file_value.as_str()
    } else if binding.flag_file {
        let path = PathBuf::from(value);
        check_secret_file_mode(&path, key)?;
        file_value = std::fs::read_to_string(&path)
            .map_err(|source| ConfigError::Io { path, source })?
            .trim()
            .to_owned();
        file_value.as_str()
    } else {
        value
    };
    let tls_was_present = config.tls.is_some();
    if let Err(message) = (binding.set)(config, raw) {
        let shown = if binding.secret {
            "<redacted>".to_owned()
        } else {
            value.to_owned()
        };
        return Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            value: shown,
            message,
        });
    }
    record_provenance(options, provenance_flag(binding), source, key);
    if implies_tls(binding) && !tls_was_present && config.tls.is_some() {
        record_provenance(options, "tls-enable", source, key);
    }
    Ok(())
}

/// The root key file must not grant access beyond its owner (spec 35
/// section 2: file mode 0600). A missing or unreadable file surfaces as
/// [`ConfigError::Io`] from the caller.
fn check_secret_file_mode(path: &Path, key: &str) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(ConfigError::InvalidValue {
                key: key.to_owned(),
                value: path.display().to_string(),
                message: "secret key file must not grant group or other access (chmod 0600)"
                    .to_owned(),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = (path, key);
    Ok(())
}

fn implies_tls(binding: &Override) -> bool {
    binding.toml.starts_with("tls.")
}

/// Load from the process environment and optional `LIBREDEV_CONFIG` file.
///
/// # Errors
///
/// As [`ConfigLoader::load`].
pub fn load() -> Result<ServerConfig, ConfigError> {
    ConfigLoader::from_process_env().load()
}

impl ServerConfig {
    /// Parse the file layer from TOML text.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::UnknownTomlKeys`] when the file carries keys the
    /// schema does not know (every offender is named), and
    /// [`ConfigError::Toml`] for malformed TOML or mistyped values.
    pub fn from_toml_str(text: &str, path: Option<&Path>) -> Result<Self, ConfigError> {
        Self::from_toml_document(text, path).map(|(config, _, _)| config)
    }

    fn from_toml_document(
        text: &str,
        path: Option<&Path>,
    ) -> Result<(Self, BTreeSet<String>, Vec<ConfigWarning>), ConfigError> {
        let value: toml::Value = toml::from_str(text).map_err(|source| ConfigError::Toml {
            path: path.map(Path::to_path_buf),
            source,
        })?;
        let keys = toml_keys(&value);
        let offenders = unknown_toml_keys(&keys);
        if !offenders.is_empty() {
            return Err(ConfigError::UnknownTomlKeys {
                path: path.map(Path::to_path_buf),
                keys: offenders,
            });
        }
        let warnings = legacy_toml_warnings(&keys);
        let mut config: Self = value.try_into().map_err(|source| ConfigError::Toml {
            path: path.map(Path::to_path_buf),
            source,
        })?;
        if keys.contains("metrics.address") {
            config.prometheus_address = config.metrics.address;
        }
        config.synchronize_legacy_fields();
        let keys = keys
            .into_iter()
            .map(|key| {
                match key.as_str() {
                    "wildcard_domain" => "wildcard_access_url",
                    "prometheus_address" => "metrics.address",
                    "proxy_trusted_origins" => "trusted_proxies",
                    "relay.embedded" => "relay.enable",
                    "tracing.enable" => "trace.enable",
                    "tracing.log_events" => "trace.log_events",
                    _ => &key,
                }
                .to_owned()
            })
            .collect();
        Ok((config, keys, warnings))
    }

    /// Read the file layer from a TOML file.
    ///
    /// # Errors
    ///
    /// As [`Self::from_toml_str`], plus file IO errors.
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&text, Some(path))
    }

    /// Render resolved canonical TOML. Secrets are masked as `"***"`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Serialize`] if rendering fails.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        let mut normalized = self.clone();
        normalized.synchronize_legacy_fields();
        toml::to_string_pretty(&normalized)
            .map_err(|source| ConfigError::Serialize(source.to_string()))
    }

    /// Render the default configuration as TOML.
    ///
    /// # Panics
    ///
    /// Panics if the built-in configuration cannot be serialized.
    #[must_use]
    pub fn default_toml() -> String {
        Self::default()
            .to_toml_string()
            .expect("default config renders to TOML")
    }

    fn synchronize_legacy_fields(&mut self) {
        if self.wildcard_access_url.is_none()
            && let Some(domain) = self.wildcard_domain.clone()
        {
            self.wildcard_access_url = Url::parse(&format!("https://{domain}")).ok();
        }
        self.wildcard_domain = self.wildcard_access_url.as_ref().and_then(wildcard_domain);

        let default_metrics_address = MetricsConfig::default().address;
        if self.metrics.address == default_metrics_address
            && self.prometheus_address != default_metrics_address
        {
            self.metrics.address = self.prometheus_address;
        }
        self.prometheus_address = self.metrics.address;

        if self.relay.enable && !self.relay.embedded {
            self.relay.enable = false;
        }
        self.relay.embedded = self.relay.enable;
    }

    /// Validate the assembled configuration, reporting all problems together.
    ///
    /// The deployment policy switches `disable_password_auth` and
    /// `disable_user_secret_file_path` are validated at parse time in every
    /// layer (strict bool parsing for flags and env vars, the TOML schema
    /// for files) and deliberately have no cross-field rules here: each
    /// stands alone, neither implies the other, and neither may change the
    /// `initial_setup` bootstrap policy, so every combination validates.
    /// Enforcement lanes own runtime behavior behind each flag. The two static
    /// experiment switches likewise have no cross-field rules: every boolean
    /// combination is valid and independently effective.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] when values are inconsistent.
    #[expect(
        clippy::too_many_lines,
        reason = "every cross-field rule lives together so one call reports all problems"
    )]
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems = Vec::new();
        if let Err(error) = self.envelope_keyring.validate() {
            problems.push(error.to_string());
        }
        if self.envelope_keyring.is_configured() && self.secret_key.is_none() {
            problems.push(
                "secret_key is required with an explicit envelope_keyring: keep the legacy \
                 deployment root for the other credential surfaces and list every required \
                 decryption key explicitly in envelope_keyring.retained"
                    .to_owned(),
            );
        }
        validate_url(self.access_url.as_ref(), "access_url", &mut problems);
        validate_url(
            self.wildcard_access_url.as_ref(),
            "wildcard_access_url",
            &mut problems,
        );
        if self.token_handler_allowlist.validate().is_err() {
            problems.push("token_handler_allowlist contains an invalid entry".to_owned());
        }
        if let Some(url) = &self.wildcard_access_url
            && url.host_str().is_none()
        {
            problems.push("wildcard_access_url must include a host".to_owned());
        }
        if let Some(domain) = &self.wildcard_domain
            && (domain.contains("://") || domain.contains('/') || domain.contains('@'))
        {
            problems.push(format!("wildcard domain {domain:?} must be a bare domain"));
        }

        match &self.postgres.url {
            None => problems.push("postgres.url is required".to_owned()),
            Some(url) => match Url::parse(url.reveal()) {
                Ok(parsed) if matches!(parsed.scheme(), "postgres" | "postgresql") => {}
                Ok(parsed) => problems.push(format!(
                    "postgres.url scheme {:?} must be postgres or postgresql",
                    parsed.scheme()
                )),
                Err(error) => problems.push(format!("postgres.url is not a valid URL: {error}")),
            },
        }

        // Postgres authentication mode (reports/aws-rds-iam-postgresql-
        // authentication.md): closed set of exact strings; absent is the
        // existing password behavior. Boot maps the validated value through
        // `libredev_db::PostgresAuthMode::from_str`.
        let aws_iam_mode = match self.postgres.authentication_mode.as_deref() {
            None | Some("password") => false,
            Some("awsiamrds") => true,
            // The rejected value is deliberately not echoed: configuration
            // values can themselves contain credentials, and error output
            // must not copy them (mirrors `AuthModeParseError`).
            Some(_) => {
                problems.push(
                    "postgres.authentication_mode must be the exact string \"password\" or \
                     \"awsiamrds\""
                        .to_owned(),
                );
                false
            }
        };
        if aws_iam_mode {
            if self
                .postgres
                .aws_region
                .as_deref()
                .is_none_or(|region| region.trim().is_empty())
            {
                problems.push(
                    "postgres.aws_region is required when postgres.authentication_mode is \
                     \"awsiamrds\" (password mode ignores it)"
                        .to_owned(),
                );
            }
            // AWS mode derives hostname, port, and the IAM database username
            // from a credential-free URL: an RDS token is a runtime
            // credential and never travels through `postgres.url`, so a
            // URL-embedded password here would only ever be a silent
            // fallback path. The checks above already refused a malformed or
            // wrong-scheme URL; only the credential-free rules are added.
            if let Some(url) = &self.postgres.url
                && let Ok(parsed) = Url::parse(url.reveal())
            {
                if parsed.password().is_some() {
                    problems.push(
                        "postgres.url must not carry a password when postgres.authentication_mode \
                         is \"awsiamrds\" (the IAM token never enters configuration)"
                            .to_owned(),
                    );
                }
                if parsed.username().is_empty() {
                    problems.push(
                        "postgres.url must include the IAM database username when \
                         postgres.authentication_mode is \"awsiamrds\""
                            .to_owned(),
                    );
                }
            }
        }

        // Additional CSP entries (reports/additive-csp-policy-configuration.
        // md): the config layer only refuses structurally empty entries; the
        // full additive grammar is parsed once at boot through
        // `AdditiveCspPolicy::new`, which refuses the boot on anything the
        // additive grammar rejects (never a logged-and-continued warning).
        for entry in &self.http.additional_csp_policy {
            if entry.trim().is_empty() {
                problems.push("http.additional_csp_policy entries must not be empty".to_owned());
            }
        }

        if self.mesh.enable && self.mesh.wireguard_port == 0 {
            problems.push("mesh.wireguard_port must not be 0 while mesh.enable is true".to_owned());
        }
        // Job timeout reaper knobs (reports/provisioner-job-timeout-reaper.md):
        // zero is the documented disable for each arm, so 0 always
        // validates; a negative batch limit is a typo, not an intent to
        // disable (0 does that). The duration arms cannot go negative —
        // every layer parses unsigned whole seconds.
        if self.provisioner.batch_limit < 0 {
            problems.push(
                "provisioner.batch_limit must not be negative (0 disables the job timeout detector)"
                    .to_owned(),
            );
        }
        if self.health.check_threshold_database.is_zero() {
            problems.push("health.check_threshold_database must not be zero".to_owned());
        }

        // Identity-lifecycle sweeps: the zero value on each window means
        // "disabled" and always validates; an enabled window must clear its
        // safety floor so a typo cannot sweep accounts dormant or delete
        // freshly expired credentials on the next tick.
        if self.activity.enabled() {
            let floor = std::time::Duration::from_secs(MIN_INACTIVITY_THRESHOLD_SECS);
            if self.activity.inactive_after < floor {
                problems.push(format!(
                    "activity.inactive_after must be zero (disabled) or at least {floor:?} \
                     (MIN_INACTIVITY_THRESHOLD_SECS) so sub-day thresholds cannot mark daily \
                     users dormant"
                ));
            }
            let cadence_floor = std::time::Duration::from_secs(MIN_INACTIVITY_SWEEP_INTERVAL_SECS);
            if self.activity.sweep_interval < cadence_floor {
                problems.push(format!(
                    "activity.sweep_interval must be at least {cadence_floor:?} \
                     (MIN_INACTIVITY_SWEEP_INTERVAL_SECS) while dormancy marking is enabled"
                ));
            }
        }
        if self.retention.expired_api_keys_enabled() {
            let grace_floor = std::time::Duration::from_secs(MIN_EXPIRED_API_KEY_GRACE_SECS);
            if self.retention.expired_api_keys_grace < grace_floor {
                problems.push(format!(
                    "retention.expired_api_keys_grace must be zero (disabled) or at least \
                     {grace_floor:?} (MIN_EXPIRED_API_KEY_GRACE_SECS) so the helpful \
                     expired-credential window is preserved before any purge"
                ));
            }
        }
        // Usage/agent-log retention sweeps (usage-agent-log retention lane):
        // each window is its own explicit opt-in — zero always validates and
        // disables — and an enabled window must clear its safety floor so a
        // typo cannot purge freshly rolled pings or same-day agent
        // troubleshooting history on the first tick.
        if self.retention.usage_pings_enabled() {
            let floor = std::time::Duration::from_secs(MIN_USAGE_PING_RETENTION_SECS);
            if self.retention.usage_pings < floor {
                problems.push(format!(
                    "retention.usage_pings must be zero (disabled) or at least {floor:?} \
                     (MIN_USAGE_PING_RETENTION_SECS) so a full rollup catch-up step of raw \
                     pings always stays on disk"
                ));
            }
        }
        if self.retention.agent_logs_enabled() {
            let floor = std::time::Duration::from_secs(MIN_AGENT_LOG_RETENTION_SECS);
            if self.retention.agent_logs < floor {
                problems.push(format!(
                    "retention.agent_logs must be zero (disabled) or at least {floor:?} \
                     (MIN_AGENT_LOG_RETENTION_SECS) so a day of agent troubleshooting \
                     logs is preserved before any fleet cleanup"
                ));
            }
        }

        if !self.devcontainers_docker_host.is_empty()
            && self.devcontainers_docker_host.contains("://")
            && !self.devcontainers_docker_host.starts_with("unix://")
        {
            problems.push(
                "devcontainers_docker_host must be a unix socket (a bare path or unix:// URL); \
                 remote endpoints are refused by the docker-socket boundary"
                    .to_owned(),
            );
        }
        if self.devcontainers_max_containers_per_workspace < 0 {
            problems
                .push("devcontainers_max_containers_per_workspace must not be negative".to_owned());
        }
        for (name, value) in [
            (
                "devcontainers_child_cpu_default_milli",
                self.devcontainers_child_cpu_default_milli,
            ),
            (
                "devcontainers_child_cpu_max_milli",
                self.devcontainers_child_cpu_max_milli,
            ),
            (
                "devcontainers_child_memory_default_mb",
                self.devcontainers_child_memory_default_mb,
            ),
            (
                "devcontainers_child_memory_max_mb",
                self.devcontainers_child_memory_max_mb,
            ),
        ] {
            if value < 0 {
                problems.push(format!(
                    "{name} must not be negative (0 means unset/unlimited)"
                ));
            }
        }
        if self.devcontainers_child_cpu_default_milli > 0
            && self.devcontainers_child_cpu_max_milli > 0
            && self.devcontainers_child_cpu_default_milli > self.devcontainers_child_cpu_max_milli
        {
            problems.push(
                "devcontainers_child_cpu_default_milli exceeds devcontainers_child_cpu_max_milli; \
                 the default could never satisfy its own cap"
                    .to_owned(),
            );
        }
        if self.devcontainers_child_memory_default_mb > 0
            && self.devcontainers_child_memory_max_mb > 0
            && self.devcontainers_child_memory_default_mb > self.devcontainers_child_memory_max_mb
        {
            problems.push(
                "devcontainers_child_memory_default_mb exceeds devcontainers_child_memory_max_mb; \
                 the default could never satisfy its own cap"
                    .to_owned(),
            );
        }

        if let Some(oidc) = &self.oidc {
            if oidc.issuer.is_empty() {
                problems.push("oidc.issuer is required when the [oidc] section is set".to_owned());
            } else if let Err(error) = Url::parse(&oidc.issuer) {
                problems.push(format!("oidc.issuer is not a valid URL: {error}"));
            }
            if oidc.client_id.is_empty() {
                problems
                    .push("oidc.client_id is required when the [oidc] section is set".to_owned());
            }
            // Client credential matrix (`reports/oidc-pki-jwt-client-assertions.md`):
            // `client_secret` (Basic/post flow) and `client_key_file`
            // (RFC 7523 `private_key_jwt`) are mutually exclusive, and one
            // of them is required. An empty secret alone used to be the
            // classic refusal; it is now acceptable only with a configured
            // assertion key file, and the boot resolution re-checks the full
            // matrix through `pki::resolve_client_credential`.
            let has_secret = !oidc.client_secret.reveal().trim().is_empty();
            let has_key_file = oidc.client_key_file.is_some();
            match (has_secret, has_key_file) {
                (false, false) => problems.push(
                    "oidc.client_secret is required when the [oidc] section is set (or \
                     configure oidc.client_key_file for private_key_jwt client authentication)"
                        .to_owned(),
                ),
                (true, true) => problems.push(
                    "oidc.client_secret and oidc.client_key_file are mutually exclusive: unset \
                     oidc.client_secret when oidc.client_key_file is configured"
                        .to_owned(),
                ),
                (true, false) | (false, true) => {}
            }
            if let Some(path) = &oidc.client_key_file
                && path.as_os_str().is_empty()
            {
                problems.push("oidc.client_key_file must not be empty".to_owned());
            }
            if let Some(path) = &oidc.client_cert_file
                && path.as_os_str().is_empty()
            {
                problems.push("oidc.client_cert_file must not be empty".to_owned());
            }
            if oidc.client_cert_file.is_some() && !has_key_file {
                problems.push(
                    "oidc.client_cert_file is only meaningful with oidc.client_key_file \
                     (a certificate without its private key cannot sign assertions)"
                        .to_owned(),
                );
            }
            if has_key_file
                && oidc
                    .flow_cookie_key
                    .as_ref()
                    .is_none_or(|key| key.reveal().is_empty())
            {
                // Assertion mode has no client secret, and `flow::derive_flow_key`
                // falls back to an ephemeral random key for an empty secret —
                // flow cookies would break across restarts and never validate
                // across replicas. Refuse the mode instead (the OIDC route
                // registration repeats this guard at construction).
                problems.push(
                    "oidc.flow_cookie_key is required when oidc.client_key_file is configured: \
                     assertion mode has no client secret to derive the flow cookie key from, \
                     and an ephemeral key would break in-flight flows across restarts and replicas"
                        .to_owned(),
                );
            }
            if oidc
                .assertion_lifetime_secs
                .is_some_and(|secs| secs < 1 || secs > 300)
            {
                problems.push(
                    "oidc.assertion_lifetime_secs must be between 1 and 300 seconds \
                     (default 120; pki::AssertionParams refuses anything else at boot)"
                        .to_owned(),
                );
            }
            let x5t_mode = match oidc.assertion_x5t.as_deref() {
                None | Some("") | Some("none") => "none",
                Some("sha1") => "sha1",
                Some("sha256") => "sha256",
                // Honest refusal naming the value: the x5t knob is a closed
                // enum in `pki::X5tMode` and is never secret material.
                Some(other) => {
                    problems.push(format!(
                        "oidc.assertion_x5t must be one of \"none\", \"sha1\", or \"sha256\", \
                         got {other:?}"
                    ));
                    "none"
                }
            };
            if x5t_mode != "none" && oidc.client_cert_file.is_none() {
                problems.push(
                    "oidc.client_cert_file is required when oidc.assertion_x5t selects a \
                     certificate thumbprint"
                        .to_owned(),
                );
            }
            for (name, value) in [
                ("oidc.assertion_subject", oidc.assertion_subject.as_deref()),
                ("oidc.assertion_kid", oidc.assertion_kid.as_deref()),
            ] {
                if value.is_some_and(|value| value.trim().is_empty()) {
                    problems.push(format!("{name} must not be empty when set"));
                }
            }
            if let Some(redirect) = &oidc.redirect_url
                && let Err(error) = Url::parse(redirect)
            {
                problems.push(format!("oidc.redirect_url is not a valid URL: {error}"));
            }
        }

        if self.mfa.require_mfa == RequireMfa::Oidc && self.oidc.is_none() {
            problems.push(
                "mfa.require_mfa = \"oidc\" requires the [oidc] section: the identity provider is the required second factor, so without one no sign-in could satisfy the policy"
                    .to_owned(),
            );
        }

        if let Some(scim) = &self.scim {
            if scim.api_key.is_empty() {
                problems.push(
                    "scim.api_key is required when the [scim] section is set: the SCIM surface stays disabled without a shared token"
                        .to_owned(),
                );
            }
            if !is_valid_scim_auth_header(&scim.auth_header) {
                problems.push(
                    "scim.auth_header must be a non-empty HTTP header name (token characters only)"
                        .to_owned(),
                );
            }
            if scim
                .organization
                .as_deref()
                .is_some_and(|org| org.trim().is_empty())
            {
                problems.push("scim.organization must not be empty when set".to_owned());
            }
            if scim
                .username_attribute
                .as_deref()
                .is_some_and(|path| !is_supported_scim_username_attribute(path))
            {
                problems.push(
                    "scim.username_attribute must name a supported attribute path (userName, externalId, name.formatted, name.givenName, name.familyName, or emails.value)"
                        .to_owned(),
                );
            }
        }

        if let Some(smtp) = &self.smtp {
            if smtp.host.trim().is_empty() {
                problems.push("smtp.host is required when the [smtp] section is set".to_owned());
            }
            if smtp.port == 0 {
                problems.push("smtp.port must not be 0".to_owned());
            }
            if smtp
                .tls_server_name
                .as_deref()
                .is_some_and(|name| name.trim().is_empty())
            {
                problems.push("smtp.tls_server_name must not be empty".to_owned());
            }
            if smtp
                .ca_file
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
            {
                problems.push("smtp.ca_file must not be empty".to_owned());
            }
            // STARTTLS client-certificate pair (reports/smtp-client-
            // certificate-authentication.md): both halves required together.
            // A half-configured pair must refuse at validation rather than
            // silently drop client authentication at delivery time; the
            // boot call sites reuse the same pairing rule through
            // `SmtpClientCertificatePair` + `validate`.
            if smtp.client_cert_file.is_some() != smtp.client_key_file.is_some() {
                problems.push(
                    "smtp.client_cert_file and smtp.client_key_file must be configured together \
                     (a half-configured client-certificate pair would silently disable SMTP \
                     client authentication)"
                        .to_owned(),
                );
            }
            for (name, path) in [
                ("smtp.client_cert_file", smtp.client_cert_file.as_ref()),
                ("smtp.client_key_file", smtp.client_key_file.as_ref()),
            ] {
                if path.is_some_and(|path| path.as_os_str().is_empty()) {
                    problems.push(format!("{name} must not be empty"));
                }
            }
        }
        if let Some(webhook) = &self.webhook {
            match Url::parse(webhook.endpoint.reveal()) {
                Ok(url) if matches!(url.scheme(), "http" | "https") => {
                    if !url.username().is_empty() || url.password().is_some() {
                        problems.push(
                            "webhook.endpoint must not contain userinfo credentials".to_owned(),
                        );
                    }
                }
                _ => problems.push("webhook.endpoint must be a valid HTTP(S) URL".to_owned()),
            }
        }
        if let Some(webpush) = &self.webpush {
            if webpush.vapid_public_key.trim().is_empty() {
                problems
                    .push("webpush.vapid_public_key is required when [webpush] is set".to_owned());
            }
            if webpush.vapid_private_key.is_empty() {
                problems
                    .push("webpush.vapid_private_key is required when [webpush] is set".to_owned());
            }
            if let Some(subject) = &webpush.vapid_subject {
                let valid = subject.strip_prefix("mailto:").is_some_and(|address| {
                    address.contains('@') && !address.contains(char::is_whitespace)
                }) || Url::parse(subject)
                    .is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some());
                if !valid {
                    problems.push(
                        "webpush.vapid_subject must be a mailto: or https: contact URI".to_owned(),
                    );
                }
            }
        }
        if let Some(webhook) = &self.audit.webhook {
            match Url::parse(webhook.endpoint.reveal()) {
                Ok(url) if matches!(url.scheme(), "http" | "https") => {
                    if !url.username().is_empty() || url.password().is_some() {
                        problems.push(
                            "audit.webhook.endpoint must not contain userinfo credentials"
                                .to_owned(),
                        );
                    }
                }
                _ => problems.push("audit.webhook.endpoint must be a valid HTTP(S) URL".to_owned()),
            }
            if webhook.signing_key.reveal().trim().is_empty() {
                problems.push(
                    "audit.webhook.signing_key is required when [audit.webhook] is set".to_owned(),
                );
            }
            if webhook.batch_size == 0 {
                problems.push("audit.webhook.batch_size must be greater than 0".to_owned());
            }
            if webhook.max_attempts == 0 {
                problems.push("audit.webhook.max_attempts must be greater than 0".to_owned());
            }
        }
        if let Some(tls) = &self.tls {
            if tls.cert_file.as_os_str().is_empty() || tls.key_file.as_os_str().is_empty() {
                problems.push("tls.cert_file and tls.key_file must both be set".to_owned());
            }
            if tls.client_auth.requires_client_ca() && tls.client_ca_file.is_none() {
                problems.push(format!(
                    "tls.client_ca_file is required when tls.client_auth is {}",
                    tls.client_auth.as_str()
                ));
            }
        }
        if self.session.token_ttl > self.session.absolute_ttl {
            problems.push(format!(
                "session.token_ttl ({:?}) must not exceed session.absolute_ttl ({:?})",
                self.session.token_ttl, self.session.absolute_ttl
            ));
        }

        validate_listener_ports(self, &mut problems);

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation { problems })
        }
    }
}

fn validate_listener_ports(config: &ServerConfig, problems: &mut Vec<String>) {
    let mut listeners = vec![
        ("http_address", config.http_address.port()),
        ("health.address", config.health.address.port()),
    ];
    if config.metrics.enable {
        listeners.push(("metrics.address", config.metrics.address.port()));
    }
    if config.pprof.enable {
        listeners.push(("pprof.address", config.pprof.address.port()));
    }
    if config.mesh.enable {
        listeners.push(("mesh.wireguard_port", config.mesh.wireguard_port));
    }
    if let Some(tls) = &config.tls
        && let Some(address) = tls.address
    {
        listeners.push(("tls.address", address.port()));
    }
    for (index, (name_a, port_a)) in listeners.iter().enumerate() {
        for (name_b, port_b) in &listeners[index + 1..] {
            if port_a == port_b {
                problems.push(format!(
                    "port conflict: {name_a} and {name_b} both use {port_a}"
                ));
            }
        }
    }
}

fn validate_url(value: Option<&Url>, name: &str, problems: &mut Vec<String>) {
    if let Some(url) = value
        && !matches!(url.scheme(), "http" | "https")
    {
        problems.push(format!(
            "{name} scheme {:?} must be http or https",
            url.scheme()
        ));
    }
}

fn toml_keys(value: &toml::Value) -> BTreeSet<String> {
    fn walk(value: &toml::Value, prefix: &str, keys: &mut BTreeSet<String>) {
        if let toml::Value::Table(table) = value {
            if !prefix.is_empty() {
                keys.insert(prefix.to_owned());
            }
            for (key, value) in table {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                walk(value, &path, keys);
            }
        } else if !prefix.is_empty() {
            keys.insert(prefix.to_owned());
        }
    }
    let mut keys = BTreeSet::new();
    walk(value, "", &mut keys);
    keys
}

/// TOML keys the schema accepts only as approved compatibility paths
/// (decision C16): they load, warn, and never appear in rendered output.
/// The `[tracing]` section alias is handled by [`normalize_toml_path`].
const LEGACY_TOML_KEYS: &[&str] = &[
    "prometheus_address",
    "wildcard_domain",
    "proxy_trusted_origins",
    "relay.embedded",
];

/// Canonical TOML leaf paths (from the override table) plus legacy
/// compatibility keys and every section ancestor. Single source of truth:
/// adding a binding with a TOML path extends the schema automatically.
fn toml_schema_paths() -> &'static BTreeSet<&'static str> {
    static SCHEMA: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let mut nodes: BTreeSet<&'static str> = OVERRIDES
            .iter()
            .filter(|binding| !binding.toml.is_empty())
            .map(|binding| binding.toml)
            .chain(LEGACY_TOML_KEYS.iter().copied())
            .collect();
        let leaves: Vec<&'static str> = nodes.iter().copied().collect();
        for leaf in leaves {
            let mut end = leaf.len();
            while let Some(dot) = leaf[..end].rfind('.') {
                end = dot;
                nodes.insert(&leaf[..end]);
            }
        }
        nodes
    })
}

/// The `[tracing]` section is an alias for `[trace]`; normalize for
/// membership checks without rewriting the reported (offending) key.
fn normalize_toml_path(path: &str) -> Cow<'_, str> {
    if path == "tracing" {
        Cow::Borrowed("trace")
    } else if let Some(rest) = path.strip_prefix("tracing.") {
        Cow::Owned(format!("trace.{rest}"))
    } else {
        Cow::Borrowed(path)
    }
}

/// Every key path in the file that the schema does not know, sorted,
/// outermost first (children of an unknown section are not repeated).
fn unknown_toml_keys(keys: &BTreeSet<String>) -> Vec<String> {
    let schema = toml_schema_paths();
    let offenders: Vec<String> = keys
        .iter()
        .filter(|path| !schema.contains(normalize_toml_path(path).as_ref()))
        .cloned()
        .collect();
    offenders
        .iter()
        .filter(|path| {
            !offenders
                .iter()
                .any(|other| other != *path && path.starts_with(&format!("{other}.")))
        })
        .cloned()
        .collect()
}

/// Warnings for legacy TOML keys, in sorted key order: the file still
/// loads, but each legacy key names its canonical replacement (C16).
fn legacy_toml_warnings(keys: &BTreeSet<String>) -> Vec<ConfigWarning> {
    const LEGACY_CANONICAL: &[(&str, &str)] = &[
        ("prometheus_address", "metrics.address"),
        ("wildcard_domain", "wildcard_access_url"),
        ("proxy_trusted_origins", "trusted_proxies"),
        ("relay.embedded", "relay.enable"),
    ];
    let mut warnings = Vec::new();
    let mut tracing_warned = false;
    for key in keys {
        if key == "tracing" || key.starts_with("tracing.") {
            if !tracing_warned {
                tracing_warned = true;
                warnings.push(ConfigWarning {
                    supplied: "tracing".to_owned(),
                    canonical: "trace".to_owned(),
                    source: ValueSource::File,
                });
            }
            continue;
        }
        if let Some((_, canonical)) = LEGACY_CANONICAL
            .iter()
            .find(|(legacy, _)| *legacy == key.as_str())
        {
            warnings.push(ConfigWarning {
                supplied: key.clone(),
                canonical: (*canonical).to_owned(),
                source: ValueSource::File,
            });
        }
    }
    warnings
}

#[cfg(test)]
mod tests;
