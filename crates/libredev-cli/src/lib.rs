//! The libredev command-line interface.
//!
//! The binary is a thin wrapper over [`execute`], which drives the full clap
//! tree (spec 11) against an injectable environment and output streams so
//! tests can assert exit codes, precedence, and output shapes without
//! spawning processes or touching the real `$HOME`.

mod agentresolve;
pub mod cli;
pub mod client;
pub mod configssh;
pub mod diagnostics;
mod edge;
pub mod dotfiles;
pub mod experiments;
pub mod external_workspaces;
pub mod migrate;
pub mod migration_preflight;
pub mod oidc_migration;
pub mod operations;
pub mod portforward;
pub mod prebuilds;
mod publickey;
mod resolution;
pub mod session;
mod sharing;
pub mod stat;
pub mod ssh;
mod state;
pub mod support_bundle;
mod template;
mod user_oidc_claims;
pub mod vapid_rotation;
mod workspace_recovery;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal as _, Read as _, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use clap::Parser as _;
use libredev_config::{ConfigLoader, Deployment};
use libredev_db::{MigrateDirection, MigrateOutcome, bundled_migrations, single_connection_pool};
use libredev_provisioner_terraform::{
    CancelToken, ProviderBundle, Provisioner as ProvisionerBackend, TerraformBridge,
    is_valid_version,
};
use libredev_provisionerd::DaemonConfig;
use libredev_provisionerd::auth::TOKEN_PREFIX;
use libredev_provisionerd::run_daemon;
use libredev_provisionerd::tags::parse_tags;
use libredev_server::ServerOptions;
use libredev_server::{
    ServeOutcome,
    boot::{BootDecision, BootError, decide_boot},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::cli::{
    Cli, Command, ConfigSshArgs, DoctorArgs, LoginArgs, MigrateCommand, MigrateDbArgs,
    OutputFormat, ServerArgs, ServerCommand, TableArgs, TemplatesCommand, VersionsCommand,
    WorkspaceCommand,
};
use crate::client::{ControlPlane, HttpClient};
use crate::configssh::{BlockOptions, HostSource, NoHosts, WaitPolicy};
use crate::session::{SessionStore, validate_url};

/// Success.
pub const EXIT_OK: i32 = 0;
/// Handled error (message on stderr).
pub const EXIT_ERROR: i32 = 1;
/// Clap usage error.
pub const EXIT_USAGE: i32 = 2;
/// SIGINT cancellation.
pub const EXIT_CANCELLED: i32 = 130;
/// Unexpected end of an `ssh`/tunnel session.
pub const EXIT_TUNNEL: i32 = 255;

/// Client-facing `LIBREDEV_*` variables that this crate resolves directly.
/// Each has a deprecated `CODER_*` alias (spec 22 §3.4 renamed the prefix
/// one-for-one); aliases are honored only while the canonical name is unset
/// and every use prints a deprecation notice.
const CLIENT_ENV_NAMES: &[&str] = &[
    "LIBREDEV_URL",
    "LIBREDEV_SESSION_TOKEN",
    "LIBREDEV_CONFIG_DIR",
    "LIBREDEV_CONFIG",
    "LIBREDEV_ORGANIZATION",
    "LIBREDEV_ORGANIZATION_ID",
    "LIBREDEV_HEADER",
    "LIBREDEV_HEADER_COMMAND",
    "LIBREDEV_FORCE_TTY",
    "LIBREDEV_VERBOSE",
    "LIBREDEV_CLIENT_TLS_CA_FILE",
];

/// True when `name` is a canonical server config environment name
/// (`LIBREDEV_PG_CONNECTION_URL`, `LIBREDEV_HTTP_ADDRESS`, ..., spec 11/22).
fn is_config_env_name(name: &str) -> bool {
    libredev_config::env_var_names().contains(&name)
}

/// Canonical `LIBREDEV_*` name for a legacy `CODER_*` alias, when this build
/// honors that variable at all.
fn canonical_for_legacy(legacy: &str) -> Option<String> {
    let suffix = legacy.strip_prefix("CODER_")?;
    if suffix.is_empty() {
        return None;
    }
    let canonical = format!("LIBREDEV_{suffix}");
    if CLIENT_ENV_NAMES.contains(&canonical.as_str()) || is_config_env_name(&canonical) {
        Some(canonical)
    } else {
        None
    }
}

/// Injectable environment for precedence resolution and output policy.
/// Production builds it from the process; tests build it from a map.
#[derive(Debug, Clone, Default)]
pub struct Env(BTreeMap<String, String>);

impl Env {
    /// Snapshot of the current process environment.
    #[must_use]
    pub fn from_process() -> Self {
        Self(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
        )
    }

    /// Add or replace one variable (builder style).
    #[must_use]
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.0.insert(key.into(), value.into());
        self
    }

    /// Lookup by name.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// Canonical-first lookup: `LIBREDEV_*`, then the deprecated `CODER_*`
    /// alias for the same variable. Callers that use this must surface
    /// [`Env::deprecation_notices`] so the fallback is never silent.
    #[must_use]
    pub fn lookup(&self, canonical: &str) -> Option<&str> {
        if let Some(value) = self.get(canonical) {
            return Some(value);
        }
        let legacy = format!("CODER_{}", canonical.strip_prefix("LIBREDEV_")?);
        if canonical_for_legacy(&legacy).as_deref() == Some(canonical) {
            self.get(&legacy)
        } else {
            None
        }
    }

    /// One notice per honored legacy `CODER_*` variable that is set while its
    /// canonical `LIBREDEV_*` name is unset (so the alias is what takes
    /// effect). Sorted and deduplicated for one-time stderr rendering.
    #[must_use]
    pub fn deprecation_notices(&self) -> Vec<String> {
        let mut notices = Vec::new();
        for key in self.0.keys() {
            let Some(canonical) = canonical_for_legacy(key) else {
                continue;
            };
            if self.0.contains_key(&canonical) {
                continue;
            }
            notices.push(format!(
                "{key} is deprecated; set {canonical} instead (support for {key} will be removed \
                 in a future release)"
            ));
        }
        notices.sort();
        notices
    }

    /// All `LIBREDEV_*` variables, ready for `ConfigLoader::with_env`.
    /// The loader owns classification so supported client variables pass
    /// through and misspelled or unsupported names are rejected. Honored
    /// legacy `CODER_*` aliases are included under their canonical name when
    /// the canonical variable itself is unset (paired with
    /// [`Env::deprecation_notices`]).
    #[must_use]
    pub fn config_vars(&self) -> Vec<(String, String)> {
        let mut vars: Vec<(String, String)> = self
            .0
            .iter()
            .filter(|(key, _)| key.starts_with("LIBREDEV_"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, value) in &self.0 {
            let Some(canonical) = canonical_for_legacy(key) else {
                continue;
            };
            if !is_config_env_name(&canonical) || self.0.contains_key(&canonical) {
                continue;
            }
            vars.push((canonical, value.clone()));
        }
        vars
    }
}

/// Session context resolved for one invocation (spec 11 precedence:
/// flag > env > session file > nothing).
#[derive(Debug, Clone)]
pub struct Context {
    /// Deployment URL, if any layer provided one.
    pub url: Option<Url>,
    /// Session token.
    pub token: Option<String>,
    /// Whether `token` came from the on-disk session store rather than an
    /// explicit flag or environment variable.
    pub token_from_store: bool,
    /// Deployment URL recorded alongside a stored token.
    pub stored_token_url: Option<Url>,
    /// Explanation when a STORED token was refused for the resolved URL
    /// (credential isolation: a session token is only ever sent to the
    /// deployment that issued it, never to a `--url`/`LIBREDEV_URL` override
    /// without explicit reauthentication).
    pub refused_stored_token: Option<String>,
    /// Default organization.
    pub organization: Option<String>,
    /// Parsed extra headers.
    pub headers: Vec<(String, String)>,
    /// Raw `--header KEY=VALUE` values, replayed into `ProxyCommand`.
    pub proxy_headers: Vec<String>,
    /// `--header-command` value, replayed into `ProxyCommand`.
    pub header_command: Option<String>,
    /// Resolved session/config directory.
    pub global_config_dir: PathBuf,
    /// Store backed by [`Context::global_config_dir`].
    pub store: SessionStore,
    /// `-v` repetition count.
    pub verbose: u8,
    /// `--no-open`.
    pub no_open: bool,
    /// `--force-tty`.
    pub force_tty: bool,
    /// `--client-tls-ca-file` (or its environment layer) parsed at resolve
    /// time: when set, this rustls config replaces the default trust roots
    /// on both the HTTP and WebSocket control-plane transports. An
    /// unreadable or malformed bundle fails resolution locally, before any
    /// network call.
    pub client_tls: Option<std::sync::Arc<rustls::ClientConfig>>,
}

impl Context {
    /// Resolve flags, environment, and session files into one context.
    ///
    /// # Errors
    ///
    /// Session-store IO failures and malformed stored URLs surface here;
    /// invalid `--header` values error rather than being silently dropped.
    pub fn resolve(global: &cli::GlobalArgs, env: &Env) -> Result<Self> {
        let dir = global
            .global_config
            .clone()
            .or_else(|| env.lookup("LIBREDEV_CONFIG_DIR").map(PathBuf::from))
            .unwrap_or_else(SessionStore::default_dir);
        let store = SessionStore::new(&dir);
        let stored = store.load()?;

        let url = global
            .url
            .as_deref()
            .or_else(|| env.lookup("LIBREDEV_URL"))
            .map(validate_url)
            .transpose()?
            .or(stored.url.clone());
        // Credential isolation: a token from the session store belongs to the
        // stored URL only. When a flag/env URL override points somewhere else
        // (or the store holds a token with no URL to check), the stored token
        // is dropped and the refusal is recorded so `require_token` explains
        // it. Explicit tokens (`--token`, `LIBREDEV_SESSION_TOKEN`) are the
        // user's own statement of scope and always apply.
        let explicit_token = global
            .token
            .clone()
            .or_else(|| env.lookup("LIBREDEV_SESSION_TOKEN").map(str::to_owned));
        let token_from_store = explicit_token.is_none() && stored.token.is_some();
        let stored_token_url = stored.url.clone();
        let mut refused_stored_token = None;
        let token = match explicit_token {
            Some(token) => Some(token),
            None => match (stored.token.clone(), url.as_ref(), stored.url.as_ref()) {
                (Some(_), Some(url), Some(stored_url)) if url != stored_url => {
                    refused_stored_token = Some(format!(
                        "the stored session token belongs to {stored_url} and was not sent to \
                         {url}: pass --token, set LIBREDEV_SESSION_TOKEN, or run `libredev login \
                         {url}` to authenticate explicitly"
                    ));
                    None
                }
                (Some(_), Some(url), None) => {
                    refused_stored_token = Some(format!(
                        "the stored session token has no recorded deployment URL to match \
                         {url} against: pass --token, set LIBREDEV_SESSION_TOKEN, or run \
                         `libredev login {url}` to authenticate explicitly"
                    ));
                    None
                }
                (token, _, _) => token,
            },
        };
        let mut headers = Vec::new();
        for header in &global.header {
            headers.push(parse_header(header)?);
        }
        let mut proxy_headers = global.header.clone();
        if let Some(header) = env.lookup("LIBREDEV_HEADER") {
            headers.push(parse_header(header)?);
            proxy_headers.push(header.to_owned());
        }
        // Global transport flags resolve flag > env (spec 11 precedence).
        // `--verbose` repeats, so the environment layer provides a count too
        // (`LIBREDEV_VERBOSE=2` behaves like `-vv`).
        let verbose = if global.verbose > 0 {
            global.verbose
        } else {
            env.lookup("LIBREDEV_VERBOSE")
                .map(|value| parse_env_count("LIBREDEV_VERBOSE", value))
                .transpose()?
                .unwrap_or(0)
        };
        let force_tty = global.force_tty
            || env
                .lookup("LIBREDEV_FORCE_TTY")
                .map(|value| parse_env_bool("LIBREDEV_FORCE_TTY", value))
                .transpose()?
                .unwrap_or(false);
        // Parsing the CA bundle here (not lazily at first request) makes an
        // unreadable or malformed file a local failure for every command,
        // with a credential-safe message and zero wire traffic.
        let client_tls = global
            .client_tls_ca_file
            .clone()
            .or_else(|| env.lookup("LIBREDEV_CLIENT_TLS_CA_FILE").map(PathBuf::from))
            .as_deref()
            .map(client::client_tls_config)
            .transpose()?;
        Ok(Self {
            url,
            token,
            token_from_store,
            stored_token_url,
            refused_stored_token,
            organization: env
                .lookup("LIBREDEV_ORGANIZATION")
                .or_else(|| env.lookup("LIBREDEV_ORGANIZATION_ID"))
                .map(str::to_owned)
                .or(stored.organization),
            headers,
            proxy_headers,
            header_command: global
                .header_command
                .clone()
                .or_else(|| env.lookup("LIBREDEV_HEADER_COMMAND").map(str::to_owned)),
            global_config_dir: dir,
            store,
            verbose,
            no_open: global.no_open,
            force_tty,
            client_tls,
        })
    }

    /// Deployment URL or a message naming every way to set one.
    ///
    /// # Errors
    ///
    /// [`anyhow`] when no layer (flag, env, session file) provided a URL.
    pub fn require_url(&self) -> Result<&Url> {
        self.url.as_ref().ok_or_else(|| {
            anyhow!("no deployment URL: pass --url, set LIBREDEV_URL, or run `libredev login`")
        })
    }

    /// Session token or a message naming every way to set one. A stored
    /// token refused by credential isolation reports the URL mismatch
    /// instead of pretending no token exists.
    ///
    /// # Errors
    ///
    /// [`anyhow`] when no layer (flag, env, session file) provided a token,
    /// or when the stored token was refused for the resolved URL.
    pub fn require_token(&self) -> Result<&str> {
        if self.token.is_some() && self.token_from_store {
            let matches = match (self.url.as_ref(), self.stored_token_url.as_ref()) {
                (Some(url), Some(stored_url)) => url == stored_url,
                _ => false,
            };
            if !matches {
                let stored = self
                    .stored_token_url
                    .as_ref()
                    .map(Url::to_string)
                    .unwrap_or_else(|| "an unknown deployment".to_owned());
                let destination = self
                    .url
                    .as_ref()
                    .map(Url::to_string)
                    .unwrap_or_else(|| "no deployment URL".to_owned());
                return Err(anyhow!(
                    "the stored session token belongs to {stored} and was not sent to \
                     {destination}: authenticate explicitly for this URL"
                ));
            }
        }
        self.token.as_deref().ok_or_else(|| match &self.refused_stored_token {
            Some(refusal) => anyhow!("{refusal}"),
            None => anyhow!("no session token: pass --token, set LIBREDEV_SESSION_TOKEN, or run `libredev login`"),
        })
    }
}

fn parse_header(raw: &str) -> Result<(String, String)> {
    let (name, value) = raw
        .split_once('=')
        .ok_or_else(|| anyhow!("invalid --header {raw:?}: expected KEY=VALUE"))?;
    if name.trim().is_empty() {
        bail!("invalid --header {raw:?}: empty header name");
    }
    Ok((name.trim().to_owned(), value.trim().to_owned()))
}

/// Color policy: `NO_COLOR` (any value) wins, then TTY detection, then
/// `--force-tty` (spec 11 output modes).
#[must_use]
pub fn color_enabled(env: &Env, stdout_is_terminal: bool, force_tty: bool) -> bool {
    if env.get("NO_COLOR").is_some() {
        return false;
    }
    stdout_is_terminal || force_tty
}

/// Parse a boolean global-flag environment layer
/// (`LIBREDEV_FORCE_TTY`-style). An unusable value is an error, never a
/// silently ignored input.
fn parse_env_bool(name: &str, value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("invalid {name}={value:?}: expected a boolean (true or false)"),
    }
}

/// Parse the `LIBREDEV_VERBOSE` layer: either a repeat count (`2` behaves
/// like `-vv`) or a boolean (`true` behaves like `-v`).
fn parse_env_count(name: &str, value: &str) -> Result<u8> {
    let trimmed = value.trim();
    if let Ok(count) = trimmed.parse::<u8>() {
        return Ok(count);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Ok(1),
        "false" | "no" | "off" => Ok(0),
        _ => bail!("invalid {name}={value:?}: expected a count (0-255) or a boolean"),
    }
}

/// Redact credential material from a diagnostic string before it reaches
/// stderr under `--verbose`: bearer values, `Authorization` headers, URL
/// userinfo passwords, and query parameters whose names name credentials.
/// Non-secret text passes through unchanged.
pub(crate) fn redact_secrets(text: &str) -> String {
    let mut redacted = text.to_owned();
    for secret_param in [
        "token",
        "session_token",
        "access_token",
        "refresh_token",
        "password",
        "secret",
        "api_key",
    ] {
        for separator in ['=', ':'] {
            let prefix = format!("{secret_param}{separator}");
            let mut from = 0;
            let mut replacements = Vec::new();
            while let Some(found) = redacted[from..].find(prefix.as_str()) {
                let start = from + found + prefix.len();
                let end = redacted[start..]
                    .find(['&', ' ', ',', ';'])
                    .map_or(redacted.len(), |offset| start + offset);
                replacements.push((start, end));
                from = end;
            }
            for (start, end) in replacements.into_iter().rev() {
                redacted.replace_range(start..end, "[redacted]");
            }
        }
    }
    for separator in ["bearer ", "Bearer "] {
        let mut from = 0;
        let mut replacements = Vec::new();
        while let Some(found) = redacted[from..].find(separator) {
            let start = from + found + separator.len();
            let end = redacted[start..]
                .find([' ', ',', ';'])
                .map_or(redacted.len(), |offset| start + offset);
            if start < end {
                replacements.push((start, end));
            }
            from = end.max(start);
        }
        for (start, end) in replacements.into_iter().rev() {
            redacted.replace_range(start..end, "[redacted]");
        }
    }
    if let Some(authority_end) = redacted.find("://").map(|at| at + 3)
        && let Some(authority_end) = redacted[authority_end..]
            .find(['/', '?', '#'])
            .map_or(Some(redacted.len()), |offset| Some(authority_end + offset))
        && let Some(at) = redacted[authority_end..]
            .rfind('@')
            .map(|offset| authority_end + offset)
        && let Some(colon) = redacted[authority_end..at].find(':')
        .map(|offset| authority_end + offset)
        && colon + 1 < at
    {
        redacted.replace_range(colon + 1..at, "[redacted]");
    }
    redacted
}

/// `--verbose`/`-v` diagnostics, written to the caller's stderr stream so
/// embedders capture them like every other CLI message. Secrets never
/// appear: the token layer is reported by source, header values are
/// omitted, and free text goes through [`redact_secrets`]. `input_is_terminal`
/// is the raw detected state; the reported policy applies `--force-tty` on
/// top of it exactly as dispatch does.
fn verbose_diagnostics(
    ctx: &Context,
    env: &Env,
    input_is_terminal: bool,
    err: &mut dyn Write,
) -> Result<()> {
    let token_source = if ctx.token.is_some() && ctx.token_from_store {
        "session store"
    } else if env.get("LIBREDEV_SESSION_TOKEN").is_some()
        || env.get("CODER_SESSION_TOKEN").is_some()
    {
        "environment"
    } else if ctx.token.is_some() {
        "explicit flag"
    } else {
        "none"
    };
    let version = VersionJson::current();
    writeln!(err, "debug: {}", verbose_identity_line(&version))?;
    match &ctx.url {
        Some(url) => writeln!(err, "debug: deployment: {}", redact_secrets(url.as_str()))?,
        None => writeln!(err, "debug: deployment: unresolved")?,
    }
    writeln!(err, "debug: session token source: {token_source} (value not shown)")?;
    if ctx.headers.is_empty() {
        writeln!(err, "debug: extra headers: none")?;
    } else {
        let names: Vec<&str> = ctx.headers.iter().map(|(name, _)| name.as_str()).collect();
        writeln!(err, "debug: extra headers: {} (names only)", names.join(", "))?;
    }
    if ctx.client_tls.is_some() {
        writeln!(
            err,
            "debug: client tls: custom CA bundle (default roots replaced) on HTTP and WebSocket transports"
        )?;
    } else {
        writeln!(err, "debug: client tls: system trust roots")?;
    }
    let tty = match (input_is_terminal, ctx.force_tty) {
        (true, _) => "terminal",
        (false, true) => "not a terminal, forced",
        (false, false) => "not a terminal",
    };
    // The color half of `--force-tty` is the `color_enabled` policy; this
    // build renders no ANSI, and dispatch never observes the stdout
    // terminal, so the diagnostics honestly report the policy inputs rather
    // than a rendering decision they cannot make.
    let color_policy = if env.get("NO_COLOR").is_some() {
        "disabled by NO_COLOR"
    } else {
        "follows the stdout terminal at render time"
    };
    writeln!(
        err,
        "debug: verbosity: {}; input: {tty}; color: {color_policy}",
        ctx.verbose
    )?;
    Ok(())
}

/// Run the CLI end-to-end with injected environment and streams. Returns the
/// process exit code (0/1/2, 130/255 reserved for signals and tunnels).
pub async fn execute<I, S>(argv: I, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    // Backwards-compatible non-interactive entry point for embedders and
    // tests. Secret values can be supplied through `execute_with_input`.
    execute_with_input(argv, env, &mut std::io::empty(), false, out, err).await
}

/// Run the CLI with injectable stdin. Secret values never appear in argv:
/// non-interactive calls read stdin, while terminal calls use a no-echo
/// prompt unless `--value-stdin` explicitly selects the input stream.
///
/// Gate 118: an injected-stream run also captures the per-request
/// `--verbose` transport lines (gate 112 emitted those to the process
/// stderr, because `client::remote()` has no stream in its signature).
/// A buffering [`client::VerboseSink`] is installed for the whole dispatch,
/// and its bytes are drained into the caller's `err` when the run ends, so
/// embedders see the request lines in the same buffer as the `debug:`
/// block, the initial diagnostics, and handled errors. Ordering caveat:
/// drained lines follow whatever the command itself wrote to `err` (deep
/// call sites cannot interleave into a borrow they do not hold); the
/// binary's live streaming UX is preserved by `main()`, which installs a
/// direct stderr sink instead of the buffer.
pub async fn execute_with_input<I, S>(
    argv: I,
    env: &Env,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    let (sink, buffer) = client::buffering_verbose_sink();
    let code = client::with_verbose_sink(
        sink,
        execute_streams(
            argv,
            env,
            input,
            input_is_terminal,
            out,
            err,
        ),
    )
    .await;
    let pending = std::mem::take(
        &mut *buffer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if !pending.is_empty() {
        let _ = err.write_all(&pending);
    }
    code
}

/// The parse-and-dispatch core shared by the injected-stream entry point
/// and the binary. Kept private: every public path decides its own verbose
/// transport sink first, so `client::remote()` lines can never be
/// double-delivered (sink or process-stderr fallback, never both).
async fn execute_streams<I, S>(
    argv: I,
    env: &Env,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(parse_error) => {
            let rendered = parse_error.render().to_string();
            if parse_error.use_stderr() {
                let _ = write!(err, "{rendered}");
            } else {
                let _ = write!(out, "{rendered}");
            }
            return parse_error.exit_code();
        }
    };
    match Box::pin(dispatch(cli, env, input, input_is_terminal, out, err)).await {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(err, "error: {error:#}");
            EXIT_ERROR
        }
    }
}

/// Binary entry point used by `main.rs`.
///
/// # Panics
///
/// When the tokio runtime cannot start (resource exhaustion at process
/// launch).
pub fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to start the tokio runtime");
    let env = Env::from_process();
    // Do not hold the standard-stream locks across dispatch: `ssh --stdio`
    // needs Tokio's asynchronous stdin/stdout for the OpenSSH byte tunnel.
    let mut input = std::io::stdin();
    let input_is_terminal = input.is_terminal();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    // Real-binary verbose transport lines stream live to the process stderr
    // through a direct sink (no buffering): `client::remote()` writes each
    // line through the shared stderr handle as its request starts, exactly
    // the gate-112 user experience, while the sink installation also makes
    // the "one destination per line" rule uniform across entry points.
    let transport_sink: client::VerboseSink =
        std::sync::Arc::new(std::sync::Mutex::new(std::io::stderr()));
    let code = runtime.block_on(client::with_verbose_sink(
        transport_sink,
        execute_streams(
            std::env::args_os(),
            &env,
            &mut input,
            input_is_terminal,
            &mut out,
            &mut err,
        ),
    ));
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[derive(Debug, Serialize)]
struct VersionJson {
    version: String,
    commit: Option<String>,
    os: String,
    arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    installation: Option<CliInstallMetadata>,
}

/// The public, credential-free projection returned by gate 114's
/// `/api/v1/cli-install` route. Unknown response members are deliberately not
/// retained: a hostile deployment cannot make credentials or private paths
/// part of this CLI's output.
#[derive(Debug, Deserialize, Serialize)]
struct CliInstallMetadata {
    origin: Option<String>,
    version: String,
    commit: Option<String>,
    available: bool,
    reason: Option<String>,
    #[serde(default)]
    artifacts: Vec<CliInstallArtifact>,
}

#[derive(Debug, Deserialize, Serialize)]
struct CliInstallArtifact {
    platform: String,
    os: String,
    arch: String,
    url: String,
    sha256: String,
}

impl VersionJson {
    fn current() -> Self {
        let build = libredev_common::buildinfo::BuildInfo::current();
        Self {
            version: build.version,
            commit: build.commit,
            os: build.target_os,
            arch: build.target_arch,
            installation: None,
        }
    }
}

fn local_version_line(version: &VersionJson) -> String {
    let mut line = format!("libredev v{}", version.version);
    if let Some(commit) = version.commit.as_deref() {
        line.push_str(" (");
        line.push_str(commit);
        line.push(')');
    }
    line
}

/// Verbose diagnostics retain their target labels while embedding the exact
/// version/commit identity rendered by `libredev version`.
fn verbose_identity_line(version: &VersionJson) -> String {
    format!("{} ({} {})", local_version_line(version), version.os, version.arch)
}

fn invalid_cli_install_metadata() -> anyhow::Error {
    anyhow!(
        "deployment returned invalid CLI installation metadata; no installation instructions are shown"
    )
}

/// Accept only an HTTP(S) origin with no userinfo, path, query, or fragment.
/// In particular, never turn a request Host/Forwarded value into an origin.
fn public_install_origin(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    if origin == "null" {
        None
    } else {
        Some(origin.trim_end_matches('/').to_owned())
    }
}

fn safe_release_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && !value.contains("..")
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
        })
}

fn valid_install_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Normalize the same closed OS/architecture vocabulary as the install page.
/// The returned platform key is canonical; aliases cannot produce a different
/// artifact path or bypass the manifest grammar.
fn normalize_install_platform(os: &str, arch: &str) -> Option<(String, String, String)> {
    let os = match os {
        "linux" => "linux",
        "macos" | "darwin" => "macos",
        "windows" | "win32" => "windows",
        _ => return None,
    };
    let arch = match arch {
        "x86_64" | "amd64" | "x64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        _ => return None,
    };
    Some((
        os.to_owned(),
        arch.to_owned(),
        format!("{os}-{arch}"),
    ))
}

/// Validate the complete public projection before rendering any URL or
/// instruction. Available metadata must describe a complete, approved release;
/// unavailable metadata must not smuggle artifact URLs or private details.
fn validate_cli_install_metadata(
    mut metadata: CliInstallMetadata,
) -> Result<CliInstallMetadata> {
    if !safe_release_component(&metadata.version) {
        return Err(invalid_cli_install_metadata());
    }
    if metadata
        .commit
        .as_deref()
        .is_some_and(|commit| !safe_release_component(commit))
    {
        return Err(invalid_cli_install_metadata());
    }
    if let Some(origin) = metadata.origin.clone() {
        metadata.origin = Some(
            public_install_origin(&origin).ok_or_else(invalid_cli_install_metadata)?,
        );
    }
    if metadata.reason.as_deref().is_some_and(|reason| {
        !matches!(
            reason,
            "origin-unavailable"
                | "artifacts-unavailable"
                | "invalid-artifact-metadata"
                | "version-mismatch"
                | "checksum-mismatch"
        )
    }) {
        return Err(invalid_cli_install_metadata());
    }
    if metadata.available {
        if metadata.reason.is_some()
            || metadata.origin.is_none()
            || metadata.commit.is_none()
            || metadata.artifacts.is_empty()
        {
            return Err(invalid_cli_install_metadata());
        }
    } else if metadata.reason.is_none() || !metadata.artifacts.is_empty() {
        return Err(invalid_cli_install_metadata());
    }

    let version = metadata.version.clone();
    let commit = metadata.commit.clone();
    let mut platforms = BTreeSet::new();
    for artifact in &mut metadata.artifacts {
        let (os, arch, platform) =
            normalize_install_platform(&artifact.os, &artifact.arch)
                .ok_or_else(invalid_cli_install_metadata)?;
        if artifact.platform != platform || !platforms.insert(platform.clone()) {
            return Err(invalid_cli_install_metadata());
        }
        let filename = if os == "windows" {
            "libredev.exe"
        } else {
            "libredev"
        };
        artifact.os = os;
        artifact.arch = arch;
        artifact.platform = platform.clone();
        let Some(commit) = commit.as_deref() else {
            return Err(invalid_cli_install_metadata());
        };
        let expected_url = format!("/cli/{version}/{commit}/{platform}/{filename}");
        if artifact.url != expected_url || !valid_install_sha256(&artifact.sha256) {
            return Err(invalid_cli_install_metadata());
        }
        artifact.sha256.make_ascii_lowercase();
    }
    Ok(metadata)
}

/// The installation metadata route is public. Do not forward a session token,
/// extra headers, header-command output, or a stored-token refusal to it.
fn public_install_context(ctx: &Context) -> Context {
    let mut public = ctx.clone();
    public.token = None;
    public.token_from_store = false;
    public.stored_token_url = None;
    public.refused_stored_token = None;
    public.headers.clear();
    public.proxy_headers.clear();
    public.header_command = None;
    public
}

fn write_install_instructions(
    out: &mut dyn Write,
    local: &VersionJson,
    metadata: &CliInstallMetadata,
) -> Result<()> {
    let origin = metadata
        .origin
        .as_deref()
        .ok_or_else(invalid_cli_install_metadata)?;
    let commit = metadata
        .commit
        .as_deref()
        .ok_or_else(invalid_cli_install_metadata)?;
    writeln!(out, "deployment-local CLI installation:")?;
    writeln!(out, "  installation page: {origin}/install")?;
    writeln!(out, "  canonical origin: {origin}")?;
    writeln!(out, "  artifact version: {}", metadata.version)?;
    writeln!(out, "  artifact commit: {commit}")?;
    if local.version != metadata.version || local.commit != metadata.commit {
        writeln!(
            out,
            "  version skew: local CLI and deployment artifact identities differ; verify the downloaded artifact before installation"
        )?;
    }
    for artifact in &metadata.artifacts {
        let download = format!("{origin}{}", artifact.url);
        writeln!(
            out,
            "  artifact: {} ({})", artifact.platform, artifact.url
        )?;
        writeln!(out, "  download: {download}")?;
        writeln!(out, "  checksum: {download}.sha256")?;
        writeln!(out, "  sha256: {}", artifact.sha256)?;
    }
    writeln!(out, "Verification (before any downloaded executable runs):")?;
    writeln!(
        out,
        "  1. Download the artifact and its .sha256 sidecar separately; do not pipe or execute install.sh."
    )?;
    writeln!(
        out,
        "  2. Verify SHA-256 against both the sidecar and manifest value before execution; refuse on any mismatch."
    )?;
    writeln!(
        out,
        "  3. Only after checksum verification, run the downloaded binary with `libredev version`; refuse installation on a version/commit mismatch."
    )?;
    writeln!(
        out,
        "  4. Use the checked platform instructions at {origin}/install; no unverified script execution is part of this guidance."
    )?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct TokenListRow {
    id: String,
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    expires_at: String,
    #[serde(default)]
    last_used_at: Option<String>,
    #[serde(default)]
    allowed_resources: Vec<String>,
    #[serde(default)]
    username: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenMetadata {
    id: String,
    name: String,
    scopes: Vec<String>,
    expires_at: String,
    last_used_at: Option<String>,
    /// Resource ids the token may reach; omitted when unrestricted so the
    /// default JSON shape stays stable.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allowed_resources: Vec<String>,
    /// Owner name; present only on `--all` (fleet) listings.
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
}

impl From<TokenListRow> for TokenMetadata {
    fn from(row: TokenListRow) -> Self {
        Self {
            id: row.id.chars().take(5).collect(),
            name: row.name,
            scopes: row.scopes,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            allowed_resources: row.allowed_resources,
            username: row.username.filter(|username| !username.is_empty()),
        }
    }
}

fn reject_unsupported_global_flags(global: &cli::GlobalArgs) -> Result<()> {
    // `--force-tty`, `--verbose`, and `--client-tls-ca-file` are implemented
    // (input/output policy, stderr diagnostics, and a custom rustls trust
    // bundle shared by the HTTP and WebSocket transports). The three below
    // would change behavior this build does not have, so they stay loud
    // refusals rather than silently accepted inputs (spec 11 honesty).
    let unsupported = [
        (global.no_version_warning, "--no-version-warning"),
        (
            global.disable_direct_connections,
            "--disable-direct-connections",
        ),
        (global.use_keyring, "--use-keyring"),
    ];
    if let Some((_, flag)) = unsupported
        .into_iter()
        .find(|(unsupported, _)| *unsupported)
    {
        bail!("{flag} is not implemented in this build");
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one exhaustive dispatch table per spec 22 group"
)]
async fn dispatch(
    cli: Cli,
    env: &Env,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    reject_unsupported_global_flags(&cli.global)?;
    for notice in env.deprecation_notices() {
        writeln!(err, "warning: {notice}")?;
    }
    let ctx = Context::resolve(&cli.global, env)?;
    if ctx.verbose > 0 {
        verbose_diagnostics(&ctx, env, input_is_terminal, err)?;
    }
    // `--force-tty` promises TTY prompt behavior: honor it for every
    // interactive path by treating this invocation's input as a terminal.
    // The color half of the policy is `color_enabled`, which honors the
    // same flag from a single source of truth.
    let input_is_terminal = input_is_terminal || ctx.force_tty;
    let cp = HttpClient::for_context(&ctx);
    match cli.command {
        Command::Server(args) => server(*args, env, &cp, &ctx, out, err).await,
        Command::Login(args) => login(args, &cp, &ctx, out).await,
        Command::Logout => {
            // Logout revokes the server-side session whenever the context can
            // speak to the deployment that issued the token (`DELETE
            // /auth/session` revokes the presented token server-side). Local
            // deletion happens either way so the user is never stuck logged
            // in; revocation failures degrade to a warning on stderr.
            if ctx.url.is_some() && (ctx.token.is_some() || ctx.refused_stored_token.is_some()) {
                if let Err(error) =
                    client::remote(&cp, &ctx, "DELETE", "/api/v1/auth/session", None).await
                {
                    let _ = writeln!(err, "warning: server session was not revoked: {error}");
                }
            }
            ctx.store.delete_token()?;
            writeln!(out, "Logged out")?;
            Ok(EXIT_OK)
        }
        Command::Whoami => {
            let me = client::whoami(&cp, &ctx).await?;
            writeln!(out, "username: {}", me.username)?;
            writeln!(out, "url: {}", ctx.require_url()?)?;
            let organization = me
                .organization
                .as_deref()
                .or(ctx.organization.as_deref())
                .unwrap_or("unknown");
            writeln!(out, "organization: {organization}")?;
            if let Some(id) = &me.id {
                writeln!(out, "id: {id}")?;
            }
            Ok(EXIT_OK)
        }
        Command::Publickey { reset, confirm } => {
            if confirm.is_some() && !reset {
                bail!("--confirm is only valid with --reset");
            }
            // Gate 118 rewiring (gate-117 table): the typed client carries
            // the ONE resolved `--client-tls-ca-file` policy, never the
            // default-roots `Client::new`.
            let client = client::typed_client(&ctx)?;
            publickey::run(
                reset,
                confirm.as_deref(),
                &client,
                input,
                input_is_terminal,
                out,
                err,
            )
            .await
        }
        Command::Workspace(args) => {
            workspace(args.action, &cp, &ctx, input, input_is_terminal, out, err).await
        }
        Command::Sharing(args) => sharing::run(args.action, &cp, &ctx, out).await,
        Command::State(args) => {
            state::run(args.action, &cp, &ctx, input, input_is_terminal, out, err).await
        }
        Command::Stat(args) => stat::run(args, out),
        Command::Dotfiles(args) => {
            dotfiles::run(args, env, input, input_is_terminal, out, err)
        }
        Command::Templates(args) => {
            templates(args.action, &cp, &ctx, input, input_is_terminal, out, err).await
        }
        Command::Ports(ports) => match ports.action {
            cli::PortsCommand::List { workspace, output } => {
                portforward::list(&workspace, output, &cp, &ctx, out).await
            }
            cli::PortsCommand::Forward(args) => portforward::run(&args, &cp, &ctx, out).await,
        },
        Command::PortForward(args) => portforward::run(&args, &cp, &ctx, out).await,
        Command::ConfigSsh(args) => config_ssh(&args, &cp, &ctx, out, err).await,
        Command::Ssh(args) => Box::pin(ssh::run(&args, &cp, &ctx)).await,
        Command::Netcheck(args) => diagnostics::netcheck(args, &cp, &ctx, out).await,
        Command::Ping(args) => diagnostics::ping(args, &cp, &ctx, out).await,
        Command::Speedtest(args) => diagnostics::speedtest(args, &cp, &ctx, out).await,
        Command::Loadtest(args) => {
            // Scenario names are a usage contract, not an operational failure.
            // Validate through the harness parser before delegating so an
            // unknown name exits 2 without starting a run. Valid result codes
            // (0 PASS, 1 FAIL, 2 BLOCKED) pass through unchanged; configuration,
            // missing-input, and output I/O errors use the root handled-error
            // path (exit 1).
            if let Err(error) = args
                .scenario
                .parse::<libredev_loadtest::ScenarioId>()
            {
                writeln!(err, "error: {error}")?;
                return Ok(EXIT_USAGE);
            }

            // Clap intentionally has no `env` attributes on LoadtestArgs:
            // those would read the process environment before this injected
            // Env could participate. Map only the loadtest-specific values;
            // standard URL/session-token and their CODER_* aliases were
            // resolved once by Context::resolve above (and their notices were
            // already emitted by the common dispatch path).
            let mut loadtest_env = libredev_loadtest::cli::LoadtestEnv::default();
            for key in [
                "LIBREDEV_TOKEN",
                "CODER_TOKEN",
                "LIBREDEV_LOADTEST_METRICS_URL",
                "CODER_LOADTEST_METRICS_URL",
                "LIBREDEV_LOADTEST_BUILD_DIGEST",
                "CODER_LOADTEST_BUILD_DIGEST",
            ] {
                if let Some(value) = env.get(key) {
                    loadtest_env = loadtest_env.with(key, value);
                }
            }
            let token_env = loadtest_env.resolve("LIBREDEV_TOKEN");
            let metrics_env = loadtest_env.resolve("LIBREDEV_LOADTEST_METRICS_URL");
            let digest_env = loadtest_env.resolve("LIBREDEV_LOADTEST_BUILD_DIGEST");
            let canonical_token = env
                .get("LIBREDEV_TOKEN")
                .or_else(|| env.get("LIBREDEV_SESSION_TOKEN"))
                .map(str::to_owned);
            // Prefer the standard session alias when both legacy names are
            // present: its notice is already emitted by the common path.
            let alias_token = env
                .get("CODER_SESSION_TOKEN")
                .or_else(|| env.get("CODER_TOKEN"))
                .map(str::to_owned);
            let mut deprecation_notices = Vec::new();
            if args.token.is_none()
                && cli.global.token.is_none()
                && canonical_token.is_none()
                && env.get("CODER_SESSION_TOKEN").is_none()
            {
                deprecation_notices.extend(token_env.deprecation_notice.clone());
            }
            if args.metrics_url.is_none() {
                deprecation_notices.extend(metrics_env.deprecation_notice.clone());
            }
            if args.digest.is_none() {
                deprecation_notices.extend(digest_env.deprecation_notice.clone());
            }

            // Construct the typed client only after the loadtest runner has
            // resolved file config and flags. Client::with_tls retains the
            // exact Context policy Arc for the typed/WebSocket seam;
            // RestDriver::with_client clones only the ClientConfig value that
            // reqwest requires for its independent raw HTTP/SSE transport.
            let driver_factory = |
                base_url: &str,
                token: Option<&str>,
                target: libredev_loadtest::config::TargetConfig,
                chaos: libredev_loadtest::config::ChaosConfig,
            | {
                let client = match token {
                    Some(token) => libredev_client::Client::with_tls(
                        base_url,
                        token,
                        ctx.client_tls.clone(),
                    ),
                    None => libredev_client::Client::anonymous_with_tls(
                        base_url,
                        ctx.client_tls.clone(),
                    ),
                };
                std::sync::Arc::new(libredev_loadtest::driver::RestDriver::with_client(
                    client, token, target, chaos,
                )) as std::sync::Arc<dyn libredev_loadtest::driver::LoadDriver>
            };
            let context = libredev_loadtest::cli::LoadtestCliContext {
                url: ctx.url.as_ref().map(|url| {
                    url.as_str().trim_end_matches('/').to_owned()
                }),
                token: if cli.global.token.is_some() {
                    ctx.token.clone()
                } else {
                    canonical_token.or(alias_token).or_else(|| {
                        // Explicit environment credentials may intentionally
                        // scope themselves to the final target. Stored
                        // credentials travel in the separate scope-checked
                        // field below instead.
                        ctx.token.clone().filter(|_| !ctx.token_from_store)
                    })
                },
                stored_token: if ctx.token_from_store {
                    ctx.token.clone().map(|token| {
                        libredev_loadtest::cli::StoredLoadtestToken {
                            token,
                            url: ctx
                                .stored_token_url
                                .as_ref()
                                .map(|url| url.as_str().to_owned()),
                        }
                    })
                } else {
                    None
                },
                metrics_url: metrics_env.value,
                build_digest: digest_env.value,
                deprecation_notices,
                driver_factory: Some(&driver_factory),
                out,
                err,
            };
            libredev_loadtest::cli::run_cli_with_context(*args, context)
                .await
                .map_err(anyhow::Error::new)
        }
        Command::Debug(args) => debug_command(args, &ctx, out, err).await,
        Command::Tokens(tokens) => match tokens.action {
            cli::TokensCommand::List {
                all,
                kind,
                hide_expired,
                hide_revoked,
                output,
                json: json_output,
                column,
            } => {
                let mut query = Vec::new();
                if all {
                    query.push("include_all=true".to_owned());
                }
                if let Some(kind) = kind {
                    query.push(format!("kind={kind}"));
                }
                if hide_expired {
                    query.push("include_expired=false".to_owned());
                }
                if hide_revoked {
                    query.push("include_revoked=false".to_owned());
                }
                let path = if query.is_empty() {
                    "/api/v1/users/me/tokens".to_owned()
                } else {
                    format!("/api/v1/users/me/tokens?{}", query.join("&"))
                };
                token_list(
                    &cp,
                    &ctx,
                    &path,
                    if json_output {
                        OutputFormat::Json
                    } else {
                        output
                    },
                    &column,
                    out,
                )
                .await
            }
            cli::TokensCommand::Scopes { output, json } => {
                // Stable table: NAME/DESCRIPTION in server catalog order;
                // `--json` prints the server projection byte-for-byte.
                get_json_columns(
                    &cp,
                    &ctx,
                    "/api/v1/auth/scopes",
                    if json { OutputFormat::Json } else { output },
                    &["name".to_owned(), "description".to_owned()],
                    out,
                )
                .await
            }
            cli::TokensCommand::Create {
                name,
                lifetime,
                scope,
                allowed_resource,
                user,
            } => {
                let lifetime_ms = lifetime.as_deref().map(parse_duration_ms).transpose()?;
                let scopes = scope.into_iter().collect::<Vec<_>>();
                let mut body = json!({ "scopes": scopes });
                if let Some(name) = name {
                    body["name"] = Value::String(name);
                }
                if let Some(lifetime_ms) = lifetime_ms {
                    body["lifetime_ms"] = Value::from(lifetime_ms);
                }
                if !allowed_resource.is_empty() {
                    body["allowed_resources"] =
                        Value::Array(allowed_resource.into_iter().map(Value::String).collect());
                }
                let path = match user.as_deref() {
                    Some(user) => format!("/api/v1/users/{user}/tokens"),
                    None => "/api/v1/users/me/tokens".to_owned(),
                };
                mutate_with_body(&cp, &ctx, "POST", &path, body, out).await
            }
            cli::TokensCommand::View { token } => {
                let token = resolve_token_id(&cp, &ctx, &token).await?;
                get_json(
                    &cp,
                    &ctx,
                    &format!("/api/v1/tokens/{token}"),
                    OutputFormat::Json,
                    out,
                )
                .await
            }
            cli::TokensCommand::Revoke { token, user, all } => {
                if all {
                    // `--all` is the admin offboarding sweep; clap requires
                    // `--user` so the target is never inferred.
                    let user = user.unwrap_or_else(|| unreachable!("clap requires --user"));
                    return mutate(
                        &cp,
                        &ctx,
                        "DELETE",
                        &format!("/api/v1/users/{user}/tokens"),
                        out,
                    )
                    .await;
                }
                let reference = token.ok_or_else(|| {
                    anyhow!("a token name or ID is required (or pass --all --user)")
                })?;
                let path = match user.as_deref() {
                    Some(user) => {
                        let token = resolve_user_token_id(&cp, &ctx, user, &reference).await?;
                        format!("/api/v1/users/{user}/tokens/{token}")
                    }
                    None => {
                        let token = resolve_token_id(&cp, &ctx, &reference).await?;
                        format!("/api/v1/tokens/{token}")
                    }
                };
                mutate(&cp, &ctx, "DELETE", &path, out).await
            }
        },
        Command::Users(users) => match users.action {
            cli::UsersCommand::List {
                table,
                service_account,
            } => {
                let path = if service_account {
                    "/api/v1/users?service_account=true"
                } else {
                    "/api/v1/users"
                };
                user_list(&cp, &ctx, path, table, out).await
            }
            cli::UsersCommand::Create {
                username,
                email,
                password,
                service_account,
            } => {
                let organization_id = resolve_organization_id(&cp, &ctx).await?;
                if service_account {
                    let body = json!({
                        "username": username,
                        "organization_ids": [organization_id],
                        "service_account": true,
                        "login_type": "none",
                        "status": "active",
                    });
                    return mutate_with_body(&cp, &ctx, "POST", "/api/v1/users", body, out).await;
                }
                let email = email.ok_or_else(|| {
                    anyhow!("users create requires --email when no interactive prompt is available")
                })?;
                let mut body = json!({
                    "username": username,
                    "email": email,
                    "organization_id": organization_id,
                });
                if let Some(password) = password {
                    body["password"] = Value::String(password);
                }
                mutate_with_body(&cp, &ctx, "POST", "/api/v1/users", body, out).await
            }
            cli::UsersCommand::Show { user } => {
                let user = user.unwrap_or_else(|| "me".to_owned());
                let user_id = if user == "me" {
                    user
                } else {
                    resolve_api_id(&cp, &ctx, "users", &user).await?
                };
                get_json(
                    &cp,
                    &ctx,
                    &format!("/api/v1/users/{user_id}"),
                    OutputFormat::Json,
                    out,
                )
                .await
            }
            cli::UsersCommand::OidcClaims { output } => {
                // SELF-service route only: the typed client sends this
                // session's own credential to `/users/me/oidc-claims`, and
                // the server answers with its own redacted claims object.
                // Rewired to the seam so the dial honors the resolved TLS
                // policy (gate-117 table).
                let client = client::typed_client(&ctx)?;
                user_oidc_claims::run(output, &client, out).await
            }
            cli::UsersCommand::Edit { username, role } => {
                if role.is_empty() {
                    return Err(no_changes("users edit", &username));
                }
                let user_id = resolve_api_id(&cp, &ctx, "users", &username).await?;
                mutate_with_body(
                    &cp,
                    &ctx,
                    "PUT",
                    &format!("/api/v1/users/{user_id}/roles"),
                    json!({ "roles": role }),
                    out,
                )
                .await
            }
            cli::UsersCommand::Passwd { username } => {
                // The only reset path this build's API exposes is the
                // one-time-passcode flow: request a passcode for the user's
                // email, delivered via the deployment's notification methods.
                let user_id = resolve_api_id(&cp, &ctx, "users", &username).await?;
                let user =
                    client::remote(&cp, &ctx, "GET", &format!("/api/v1/users/{user_id}"), None)
                        .await?;
                if user.get("is_service_account").and_then(Value::as_bool) == Some(true) {
                    bail!(
                        "service accounts cannot use password reset; issue a scoped API token instead"
                    );
                }
                let email = user
                    .get("email")
                    .and_then(Value::as_str)
                    .filter(|email| !email.is_empty())
                    .ok_or_else(|| {
                        anyhow!("users passwd needs an email for {username:?}; the deployment has none on record")
                    })?;
                client::remote(
                    &cp,
                    &ctx,
                    "POST",
                    "/api/v1/auth/otp/request",
                    Some(json!({ "email": email })),
                )
                .await?;
                writeln!(
                    out,
                    "Requested a password-reset one-time passcode for {username} (delivered via the deployment's notification methods)"
                )?;
                Ok(EXIT_OK)
            }
            cli::UsersCommand::Delete { username } => {
                let user_id = resolve_api_id(&cp, &ctx, "users", &username).await?;
                mutate(
                    &cp,
                    &ctx,
                    "DELETE",
                    &format!("/api/v1/users/{user_id}"),
                    out,
                )
                .await
            }
            cli::UsersCommand::Activate { username } => {
                set_user_status(&cp, &ctx, &username, "activate", out).await
            }
            cli::UsersCommand::Suspend { username } => {
                set_user_status(&cp, &ctx, &username, "suspend", out).await
            }
        },
        Command::Groups(groups) => match groups.action {
            cli::GroupsCommand::List(table) => {
                let organization_id = resolve_organization_id(&cp, &ctx).await?;
                table_get(
                    &cp,
                    &ctx,
                    &format!("/api/v1/organizations/{organization_id}/groups"),
                    table,
                    out,
                )
                .await
            }
            cli::GroupsCommand::Show { group } => {
                let group_id = resolve_group_id(&cp, &ctx, &group).await?;
                get_json(
                    &cp,
                    &ctx,
                    &format!("/api/v1/groups/{group_id}"),
                    OutputFormat::Json,
                    out,
                )
                .await
            }
            cli::GroupsCommand::Create {
                name,
                display_name,
                avatar_url,
                quota_allowance_credits,
                quota_allowance_ms,
            } => {
                let organization_id = resolve_organization_id(&cp, &ctx).await?;
                let mut body = json!({
                    "name": name,
                    "display_name": display_name.unwrap_or_default(),
                    "avatar_url": avatar_url.unwrap_or_default(),
                    "quota_allowance_credits": quota_allowance_credits.unwrap_or(0),
                });
                if let Some(quota_allowance_ms) = quota_allowance_ms {
                    body["quota_allowance_ms"] = json!(quota_allowance_ms);
                }
                mutate_with_body(
                    &cp,
                    &ctx,
                    "POST",
                    &format!("/api/v1/organizations/{organization_id}/groups"),
                    body,
                    out,
                )
                .await
            }
            cli::GroupsCommand::Update {
                name,
                new_name,
                display_name,
                avatar_url,
                quota_allowance_credits,
                clear_quota_allowance_credits,
                quota_allowance_ms,
            } => {
                let mut body = json!({});
                if let Some(new_name) = new_name {
                    body["name"] = json!(new_name);
                }
                if let Some(display_name) = display_name {
                    body["display_name"] = json!(display_name);
                }
                if let Some(avatar_url) = avatar_url {
                    body["avatar_url"] = json!(avatar_url);
                }
                if let Some(quota_allowance_credits) = quota_allowance_credits {
                    body["quota_allowance_credits"] = json!(quota_allowance_credits);
                } else if clear_quota_allowance_credits {
                    body["quota_allowance_credits"] = Value::Null;
                }
                if let Some(quota_allowance_ms) = quota_allowance_ms {
                    body["quota_allowance_ms"] = json!(quota_allowance_ms);
                }
                if body.as_object().is_none_or(|fields| fields.is_empty()) {
                    return Err(no_changes("groups update", &name));
                }
                let group_id = resolve_group_id(&cp, &ctx, &name).await?;
                mutate_with_body(
                    &cp,
                    &ctx,
                    "PATCH",
                    &format!("/api/v1/groups/{group_id}"),
                    body,
                    out,
                )
                .await
            }
            cli::GroupsCommand::Delete { name } => {
                let group_id = resolve_group_id(&cp, &ctx, &name).await?;
                mutate(
                    &cp,
                    &ctx,
                    "DELETE",
                    &format!("/api/v1/groups/{group_id}"),
                    out,
                )
                .await
            }
            cli::GroupsCommand::Members { action } => group_members(action, &cp, &ctx, out).await,
        },
        Command::Organizations(orgs) => match orgs.action {
            cli::OrganizationsCommand::List(table) => {
                table_get(&cp, &ctx, "/api/v1/organizations", table, out).await
            }
            cli::OrganizationsCommand::Show { organization } => {
                let organization = organization.unwrap_or_else(|| "default".to_owned());
                let organization_id =
                    resolve_api_id(&cp, &ctx, "organizations", &organization).await?;
                get_json(
                    &cp,
                    &ctx,
                    &format!("/api/v1/organizations/{organization_id}"),
                    OutputFormat::Json,
                    out,
                )
                .await
            }
            cli::OrganizationsCommand::Create { name } => {
                mutate_with_body(
                    &cp,
                    &ctx,
                    "POST",
                    "/api/v1/organizations",
                    json!({
                        "name": name,
                        "display_name": "",
                        "icon": "",
                        "description": "",
                    }),
                    out,
                )
                .await
            }
            cli::OrganizationsCommand::Update { name } => {
                Err(no_changes("organizations update", &name))
            }
            cli::OrganizationsCommand::Delete { name } => {
                let organization_id = resolve_api_id(&cp, &ctx, "organizations", &name).await?;
                mutate(
                    &cp,
                    &ctx,
                    "DELETE",
                    &format!("/api/v1/organizations/{organization_id}"),
                    out,
                )
                .await
            }
            cli::OrganizationsCommand::Members { action } => {
                organization_members(action, &cp, &ctx, out).await
            }
        },
        Command::Roles(roles) => {
            organization_roles(roles.action, roles.organization, &cp, &ctx, out).await
        }
        Command::Policies(policies) => match policies.action {
            cli::PoliciesCommand::List(_) => Err(unavailable("policies list")),
            cli::PoliciesCommand::Create { name, action } => Err(unavailable(&format!(
                "policies create for {name} (actions: {})",
                action.join(",")
            ))),
            cli::PoliciesCommand::Update { name } => Err(no_changes("policies update", &name)),
            cli::PoliciesCommand::Delete { name } => {
                Err(unavailable(&format!("policies delete for {name}")))
            }
        },
        Command::Permissions(perms) => match perms.action {
            cli::PermissionsCommand::Check { action, resource } => {
                // The authorization engine answers `{ "allow", "reason" }`;
                // denials are 200 answers, so the outcome is reported
                // honestly and drives the exit code.
                let response = client::remote(
                    &cp,
                    &ctx,
                    "POST",
                    "/api/v1/authorization/check",
                    Some(json!({ "action": action, "resource_type": resource })),
                )
                .await?;
                let allowed = response
                    .get("allow")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| {
                        anyhow!("malformed /authorization/check response: {response}")
                    })?;
                let reason = response
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("no reason given");
                if allowed {
                    writeln!(out, "allow: {action} on {resource} ({reason})")?;
                    Ok(EXIT_OK)
                } else {
                    writeln!(out, "deny: {action} on {resource} ({reason})")?;
                    Ok(EXIT_ERROR)
                }
            }
        },
        Command::Secrets(secrets) => {
            secrets_command(
                secrets.action,
                &cp,
                &ctx,
                input,
                input_is_terminal,
                out,
                err,
            )
            .await
        }
        Command::Notifications(notifications) => {
            let (path, body, success) = match notifications.action {
                cli::NotificationsCommand::Pause => (
                    "/api/v1/notifications/settings",
                    json!({ "notifier_paused": true }),
                    "Notifications are now paused.",
                ),
                cli::NotificationsCommand::Resume => (
                    "/api/v1/notifications/settings",
                    json!({ "notifier_paused": false }),
                    "Notifications are now resumed.",
                ),
                cli::NotificationsCommand::Test { method } => (
                    "/api/v1/notifications/test",
                    method.map_or_else(|| json!({}), |method| json!({ "method": method })),
                    "Test notification queued for delivery.",
                ),
                cli::NotificationsCommand::Custom { title, message } => (
                    "/api/v1/notifications/custom",
                    json!({ "content": { "title": title, "message": message } }),
                    "Custom notification queued for delivery.",
                ),
            };
            let method = if path.ends_with("settings") {
                "PUT"
            } else {
                "POST"
            };
            client::remote(&cp, &ctx, method, path, Some(body)).await?;
            writeln!(out, "{success}")?;
            Ok(EXIT_OK)
        }
        Command::Audit(audit) => match audit.action {
            cli::AuditCommand::List(table) => {
                table_get(&cp, &ctx, "/api/v1/audit/logs", table, out).await
            }
        },
        Command::Insights(insights) => match insights.action {
            cli::InsightsCommand::List(table) => {
                table_get(&cp, &ctx, "/api/v1/insights/usage", table, out).await
            }
        },
        Command::Experiments(args) => {
            experiments_command(&args, &cp, &ctx, input, out).await
        }
        Command::ExternalWorkspaces(args) => {
            external_workspaces::run(args.action, &cp, &ctx, out, err).await
        }
        Command::Prebuilds(args) => {
            let client = client::typed_client(&ctx)?;
            Ok(prebuilds::execute(args, &client, out, err).await)
        }
        Command::Doctor(DoctorArgs { output }) => operations::doctor(&cp, &ctx, output, out).await,
        Command::Support(args) => {
            if support_bundle::wants_archive(&args) {
                support_bundle::run(&cp, &ctx, &args, args.output, out).await
            } else {
                operations::support(&cp, &ctx, &args, args.output, out).await
            }
        }
        Command::Edge(edge) => match edge.action {
            cli::EdgeCommand::Run {
                listen_address,
                advertise_host,
                advertise_wss_path,
                stun_port,
                stun_listen,
                ops_address,
                token_trust_file,
                token_stdin,
                version,
            } => {
                // Same posture as the provisioner daemon: the global
                // `--token` is a session credential and belongs nowhere on
                // this command line, so an explicit one is a usage error.
                if cli.global.token.is_some() {
                    let _ = writeln!(
                        err,
                        "error: unexpected argument '--token' found: the workspace proxy reads its registration token from stdin (--token-stdin) or LIBREDEV_WORKSPACE_PROXY_TOKEN"
                    );
                    return Ok(EXIT_USAGE);
                }
                edge::run(
                    env,
                    &cp,
                    &ctx,
                    edge::EdgeRunFlags {
                        listen_address,
                        advertise_host,
                        advertise_wss_path,
                        stun_port,
                        stun_listen,
                        ops_address,
                        token_trust_file,
                        token_stdin,
                        version,
                    },
                    err,
                )
                .await
            }
        },
        Command::Provisioner(provisioner) => match provisioner.action {
            cli::ProvisionerCommand::Run { .. } => Err(blocked(
                "provisioner run",
                "the provisioner daemon runtime lives in the `provisioner daemon` verb",
            )),
            cli::ProvisionerCommand::Daemon {
                server_url,
                token_stdin,
                name,
                provisioner,
                organization,
                tags,
                health_address,
            } => {
                // The global `--token` parses on every subcommand but is
                // never honored here: a provisioner token on argv is visible
                // to every local process, so an explicit one is a usage
                // error, not a silent drop.
                if cli.global.token.is_some() {
                    let _ = writeln!(
                        err,
                        "error: unexpected argument '--token' found: the provisioner daemon reads its token from stdin (--token-stdin) or LIBREDEV_PROVISIONER_PSK"
                    );
                    return Ok(EXIT_USAGE);
                }
                provisioner_daemon(
                    env,
                    DaemonFlags {
                        server_url,
                        token_stdin,
                        name,
                        provisioners: provisioner,
                        organization,
                        tags,
                        health_address,
                    },
                    err,
                )
                .await
            }
            cli::ProvisionerCommand::List {
                table,
                organization,
                status,
                q,
                limit,
            } => {
                let organization_id =
                    provisioner_organization(&cp, &ctx, organization.as_deref()).await?;
                let mut filters: Vec<(&str, String)> = Vec::new();
                if let Some(organization_id) = organization_id {
                    filters.push(("organization_id", organization_id));
                }
                if let Some(status) = status {
                    filters.push(("status", status));
                }
                if let Some(q) = q {
                    filters.push(("q", q));
                }
                if let Some(limit) = limit {
                    filters.push(("limit", limit.to_string()));
                }
                let path = provisioner_query_path("/api/v1/provisioners", &filters);
                table_get(&cp, &ctx, &path, table, out).await
            }
            cli::ProvisionerCommand::Jobs {
                table,
                kind,
                status,
                organization,
                limit,
                after,
            } => {
                let organization_id =
                    provisioner_organization(&cp, &ctx, organization.as_deref()).await?;
                let mut filters: Vec<(&str, String)> = Vec::new();
                if let Some(kind) = kind {
                    filters.push(("kind", kind));
                }
                if let Some(status) = status {
                    filters.push(("status", status));
                }
                if let Some(organization_id) = organization_id {
                    filters.push(("organization_id", organization_id));
                }
                if let Some(limit) = limit {
                    filters.push(("limit", limit.to_string()));
                }
                if let Some(after) = after {
                    filters.push(("after", after));
                }
                let path = provisioner_query_path("/api/v1/provisioner-jobs", &filters);
                table_get(&cp, &ctx, &path, table, out).await
            }
            cli::ProvisionerCommand::Cancel { job_id } => {
                mutate(
                    &cp,
                    &ctx,
                    "POST",
                    &format!("/api/v1/provisioner-jobs/{job_id}/cancel"),
                    out,
                )
                .await
            }
            cli::ProvisionerCommand::Key { action } => match action {
                cli::ProvisionerKeyCommand::List {
                    table,
                    organization,
                    limit,
                } => {
                    let organization_id =
                        provisioner_organization(&cp, &ctx, organization.as_deref()).await?;
                    let mut filters: Vec<(&str, String)> = Vec::new();
                    if let Some(organization_id) = organization_id {
                        filters.push(("organization_id", organization_id));
                    }
                    if let Some(limit) = limit {
                        filters.push(("limit", limit.to_string()));
                    }
                    let path = provisioner_query_path("/api/v1/provisioners/keys", &filters);
                    table_get(&cp, &ctx, &path, table, out).await
                }
                cli::ProvisionerKeyCommand::Create {
                    organization,
                    name,
                    tags,
                } => {
                    // The key row has no other organization source, and
                    // guessing one from the caller's membership would
                    // silently place a credential — require it explicitly.
                    let organization_id =
                        provisioner_organization(&cp, &ctx, organization.as_deref())
                            .await?
                            .ok_or_else(|| {
                                anyhow!("an organization is required: pass --organization")
                            })?;
                    let tags = match tags.as_deref() {
                        None => json!({}),
                        Some(raw) => serde_json::to_value(
                            parse_tags(raw)
                                .map_err(|error| anyhow!("invalid --tags {raw:?}: {error}"))?,
                        )?,
                    };
                    let created = mutate_with_body(
                        &cp,
                        &ctx,
                        "POST",
                        &format!("/api/v1/provisioners/keys?organization_id={organization_id}"),
                        json!({ "name": name, "tags": tags }),
                        out,
                    )
                    .await?;
                    let _ = writeln!(
                        err,
                        "note: the token above is shown once and cannot be recovered; store it now"
                    );
                    Ok(created)
                }
                cli::ProvisionerKeyCommand::Delete { key_id } => {
                    mutate(
                        &cp,
                        &ctx,
                        "DELETE",
                        &format!("/api/v1/provisioners/keys/{key_id}"),
                        out,
                    )
                    .await
                }
            },
        },
        Command::WorkspaceProxies(group) => match group.action {
            cli::WorkspaceProxiesCommand::List { table } => {
                table_get(&cp, &ctx, "/api/v1/workspaceproxies", table, out).await
            }
            cli::WorkspaceProxiesCommand::Show { proxy } => {
                get_json(
                    &cp,
                    &ctx,
                    &format!("/api/v1/workspaceproxies/{}", encode_path_segment(&proxy)),
                    OutputFormat::Json,
                    out,
                )
                .await
            }
            cli::WorkspaceProxiesCommand::Create {
                name,
                display_name,
                icon,
                wildcard_hostname,
                region_id,
                heartbeat_ttl,
            } => {
                let mut body = json!({ "name": name });
                if let Some(display_name) = display_name {
                    body["display_name"] = json!(display_name);
                }
                if let Some(icon) = icon {
                    body["icon"] = json!(icon);
                }
                if let Some(wildcard_hostname) = wildcard_hostname {
                    body["wildcard_hostname"] = json!(wildcard_hostname);
                }
                if let Some(region_id) = region_id {
                    body["region_id"] = json!(region_id);
                }
                if let Some(heartbeat_ttl) = heartbeat_ttl {
                    body["heartbeat_ttl_seconds"] = json!(heartbeat_ttl);
                }
                let created =
                    mutate_with_body(&cp, &ctx, "POST", "/api/v1/workspaceproxies", body, out)
                        .await?;
                let _ = writeln!(
                    err,
                    "note: the token above is shown once and cannot be recovered; store it now"
                );
                Ok(created)
            }
            cli::WorkspaceProxiesCommand::Update {
                proxy,
                display_name,
                icon,
                wildcard_hostname,
                heartbeat_ttl,
                region_id,
                rotate_token,
            } => {
                let mut body = json!({});
                if let Some(display_name) = display_name {
                    body["display_name"] = json!(display_name);
                }
                if let Some(icon) = icon {
                    body["icon"] = json!(icon);
                }
                if let Some(wildcard_hostname) = wildcard_hostname {
                    body["wildcard_hostname"] = json!(wildcard_hostname);
                }
                if let Some(heartbeat_ttl) = heartbeat_ttl {
                    body["heartbeat_ttl_seconds"] = json!(heartbeat_ttl);
                }
                if let Some(region_id) = region_id {
                    body["region_id"] = json!(region_id);
                }
                if rotate_token {
                    body["rotate_token"] = json!(true);
                } else if body.as_object().is_none_or(|fields| fields.is_empty()) {
                    return Err(no_changes("workspace-proxies update", &proxy));
                }
                workspace_proxy_update(&proxy, body, rotate_token, &cp, &ctx, out, err).await
            }
            cli::WorkspaceProxiesCommand::RotateToken { proxy } => {
                workspace_proxy_update(
                    &proxy,
                    json!({ "rotate_token": true }),
                    true,
                    &cp,
                    &ctx,
                    out,
                    err,
                )
                .await
            }
            cli::WorkspaceProxiesCommand::Delete { proxy } => {
                mutate(
                    &cp,
                    &ctx,
                    "DELETE",
                    &format!("/api/v1/workspaceproxies/{}", encode_path_segment(&proxy)),
                    out,
                )
                .await
            }
        },
        Command::Migrate(group) => match group.action {
            MigrateCommand::Up(args) => db_migrate(MigrateDirection::Up, &args, env, out).await,
            MigrateCommand::Down(args) => {
                db_migrate(MigrateDirection::DownToZero, &args, env, out).await
            }
            MigrateCommand::FromCoder(args) => migrate::from_coder(&args, &cp, &ctx, out).await,
        },
        Command::Update => {
            let version = VersionJson::current();
            writeln!(out, "{}", local_version_line(&version))?;
            Err(blocked(
                "update",
                "no signed self-update channel exists; use the deployment's `/install` page \
                 for checked installation instructions",
            ))
        }
        Command::Version(args) => {
            let mut version = VersionJson::current();
            if args.install {
                let public_ctx = public_install_context(&ctx);
                let body = client::remote(
                    &cp,
                    &public_ctx,
                    "GET",
                    "/api/v1/cli-install",
                    None,
                )
                .await
                .map_err(|_| {
                    anyhow!(
                        "deployment-local CLI installation metadata is unavailable; no download URL or install command is shown"
                    )
                })?;
                let metadata: CliInstallMetadata = serde_json::from_value(body)
                    .map_err(|_| invalid_cli_install_metadata())?;
                let metadata = validate_cli_install_metadata(metadata)?;
                if !metadata.available {
                    let reason = metadata.reason.as_deref().unwrap_or("artifacts-unavailable");
                    bail!(
                        "deployment-local CLI installation is unavailable ({reason}); no download URL or install command is shown"
                    );
                }
                version.installation = Some(metadata);
            }
            match args.output {
                OutputFormat::Json => {
                    writeln!(out, "{}", serde_json::to_string_pretty(&version)?)?;
                }
                OutputFormat::Table => {
                    writeln!(out, "{}", local_version_line(&version))?;
                    if let Some(metadata) = version.installation.as_ref() {
                        write_install_instructions(out, &version, metadata)?;
                    }
                }
            }
            Ok(EXIT_OK)
        }
        Command::Completion(args) => {
            let mut command = Cli::command_tree();
            clap_complete::generate(args.shell, &mut command, "libredev", out);
            Ok(EXIT_OK)
        }
    }
}

#[expect(clippy::too_many_lines, reason = "one arm per secret lifecycle verb")]
async fn secrets_command(
    action: cli::SecretsCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    const COLLECTION: &str = "/api/v1/users/me/secrets";
    match action {
        cli::SecretsCommand::List {
            table,
            organization,
        } => {
            let path = secret_path(ctx, organization.as_deref(), COLLECTION);
            table_get(cp, ctx, &path, table, out).await
        }
        cli::SecretsCommand::Show { name, organization } => {
            let path = secret_item_path(ctx, organization.as_deref(), &name);
            mutate(cp, ctx, "GET", &path, out).await
        }
        cli::SecretsCommand::Create {
            name,
            description,
            env_name,
            file_path,
            disabled,
            value_stdin,
            organization,
        } => {
            let enabled = !disabled;
            let file_path = file_path.unwrap_or_default();
            let env_name = env_name.unwrap_or_else(|| {
                if enabled && file_path.is_empty() {
                    name.clone()
                } else {
                    String::new()
                }
            });
            let value = read_secret_value(
                input,
                input_is_terminal,
                value_stdin,
                "Secret value (input is not echoed): ",
            )?;
            let path = secret_path(ctx, organization.as_deref(), COLLECTION);
            mutate_with_body(
                cp,
                ctx,
                "POST",
                &path,
                json!({
                    "name": name,
                    "description": description.unwrap_or_default(),
                    "value": value,
                    "env_name": env_name,
                    "file_path": file_path,
                    "enabled": enabled,
                }),
                out,
            )
            .await
        }
        cli::SecretsCommand::Update {
            name,
            description,
            env_name,
            file_path,
            enable,
            disable,
            value_stdin,
            organization,
        } => {
            if enable && disable {
                bail!("--enable and --disable are mutually exclusive");
            }
            let mut body = json!({});
            if let Some(description) = description {
                body["description"] = Value::String(description);
            }
            if let Some(env_name) = env_name {
                body["env_name"] = Value::String(env_name);
            }
            if let Some(file_path) = file_path {
                body["file_path"] = Value::String(file_path);
            }
            if enable {
                body["enabled"] = Value::Bool(true);
            } else if disable {
                body["enabled"] = Value::Bool(false);
            }
            if value_stdin {
                body["value"] = Value::String(read_secret_value(
                    input,
                    input_is_terminal,
                    true,
                    "New secret value (input is not echoed): ",
                )?);
            }
            if body.as_object().is_none_or(serde_json::Map::is_empty) {
                bail!(
                    "secrets update requires a metadata, target, enabled, or --value-stdin change"
                );
            }
            let path = secret_item_path(ctx, organization.as_deref(), &name);
            mutate_with_body(cp, ctx, "PATCH", &path, body, out).await
        }
        cli::SecretsCommand::Delete { name, organization } => {
            let path = secret_item_path(ctx, organization.as_deref(), &name);
            mutate(cp, ctx, "DELETE", &path, out).await
        }
        cli::SecretsCommand::Import {
            file,
            input_format,
            organization,
        } => {
            let format = secret_import_format(&file, input_format)?;
            let content = if file == Path::new("-") {
                read_secret_import(input)?
            } else {
                let mut input_file = std::fs::File::open(&file).with_context(|| {
                    format!("cannot open secrets import file {}", file.display())
                })?;
                read_secret_import(&mut input_file)?
            };
            let request = libredev_client::types::BatchImportVaultSecretsRequest {
                format: match format {
                    cli::SecretsImportFormat::Env => {
                        libredev_client::types::VaultSecretsFileFormat::Env
                    }
                    cli::SecretsImportFormat::Json => {
                        libredev_client::types::VaultSecretsFileFormat::Json
                    }
                    cli::SecretsImportFormat::Yaml => {
                        libredev_client::types::VaultSecretsFileFormat::Yaml
                    }
                },
                content,
            };
            // Use the existing typed client rather than maintaining a second
            // env/JSON/YAML parser or a second batch-write implementation.
            // Rewired to the seam so the batch write honors the resolved TLS
            // policy (gate-117 table).
            let client = client::typed_client(&ctx)?;
            let organization = organization.as_deref().or(ctx.organization.as_deref());
            let created = client
                .batch_import_vault_secrets(organization, &request)
                .await
                .map_err(secret_import_client_error)?;
            writeln!(
                out,
                "Created {} secret{}.",
                created.len(),
                if created.len() == 1 { "" } else { "s" }
            )?;
            for secret in created.iter().filter(|secret| secret.env_name.is_empty()) {
                writeln!(
                    err,
                    "warning: {} has no environment variable target; it was imported without workspace environment delivery",
                    secret.name
                )?;
            }
            Ok(EXIT_OK)
        }
    }
}

/// Infer the import format without interpreting any secret content.
fn secret_import_format(
    file: &Path,
    explicit: Option<cli::SecretsImportFormat>,
) -> Result<cli::SecretsImportFormat> {
    if let Some(format) = explicit {
        return Ok(format);
    }
    if file == Path::new("-") {
        bail!("--input-format is required when reading secrets from stdin");
    }
    let extension = file
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            file.file_name()
                .and_then(|name| name.to_str())
                .filter(|name| name.eq_ignore_ascii_case(".env"))
                .map(|_| "env".to_owned())
        });
    match extension.as_deref() {
        Some("env") => Ok(cli::SecretsImportFormat::Env),
        Some("json") => Ok(cli::SecretsImportFormat::Json),
        Some("yaml" | "yml") => Ok(cli::SecretsImportFormat::Yaml),
        _ => bail!(
            "cannot infer the secrets import format from {}; pass --input-format env, json, or yaml",
            file.display()
        ),
    }
}

/// Read at most 1 MiB + 1 byte, then validate UTF-8 without including any
/// input bytes in an error. The server remains the sole document parser.
fn read_secret_import(input: &mut dyn std::io::Read) -> Result<String> {
    const MAX_BYTES: usize = 1 << 20;
    let mut bytes = Vec::new();
    input
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("cannot read secrets import input"))?;
    if bytes.len() > MAX_BYTES {
        bail!("secrets import input exceeds the 1 MiB (1048576 byte) limit");
    }
    String::from_utf8(bytes).map_err(|_| anyhow!("secrets import input is not valid UTF-8"))
}

/// Keep transport/status failures useful without ever formatting a raw error
/// response body, which could otherwise reflect submitted plaintext.
fn secret_import_client_error(error: libredev_client::Error) -> anyhow::Error {
    match error {
        libredev_client::Error::Api { status, error } => anyhow!(
            "secrets import failed: HTTP {status} ({})",
            error.code.as_str()
        ),
        libredev_client::Error::Status { status, .. } => {
            anyhow!("secrets import failed: HTTP {status}")
        }
        other => anyhow!("secrets import failed: {other}"),
    }
}

fn secret_item_path(ctx: &Context, organization: Option<&str>, name: &str) -> String {
    let encoded = url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>();
    secret_path(
        ctx,
        organization,
        &format!("/api/v1/users/me/secrets/{encoded}"),
    )
}

fn secret_path(ctx: &Context, organization: Option<&str>, path: &str) -> String {
    let organization = organization.or(ctx.organization.as_deref());
    organization.map_or_else(
        || path.to_owned(),
        |organization| {
            let encoded =
                url::form_urlencoded::byte_serialize(organization.as_bytes()).collect::<String>();
            format!("{path}?organization={encoded}")
        },
    )
}

/// Read a secret without putting it in argv or echoing it on a terminal.
/// Non-interactive stdin preserves every byte except one trailing CRLF/LF,
/// which is the line delimiter rather than part of the secret.
fn read_secret_value(
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    explicit_stdin: bool,
    prompt: &str,
) -> Result<String> {
    let mut value = if input_is_terminal {
        if explicit_stdin {
            rpassword::read_password().context("cannot read the secret value from stdin")?
        } else {
            rpassword::prompt_password(prompt).context("cannot read the secret value")?
        }
    } else {
        let mut value = String::new();
        input
            .read_to_string(&mut value)
            .context("cannot read the secret value from stdin")?;
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
        value
    };
    if value.is_empty() {
        bail!("secret value is required");
    }
    if value.contains('\0') {
        bail!("secret value must not contain NUL");
    }
    Ok(value)
}

async fn workspace(
    action: WorkspaceCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    match action {
        WorkspaceCommand::List { table, favorites } => {
            let path = if favorites {
                "/api/v1/workspaces?favorites=true"
            } else {
                "/api/v1/workspaces"
            };
            table_get(cp, ctx, path, table, out).await
        }
        WorkspaceCommand::Create {
            name,
            template,
            var,
            no_wait,
        } => {
            let name = name.ok_or_else(|| {
                anyhow!("workspace create requires a name when no interactive prompt is available")
            })?;
            let template = template.ok_or_else(|| {
                anyhow!(
                    "workspace create requires --template when no interactive prompt is available"
                )
            })?;
            let template_id = resolve_template_id(cp, ctx, &template).await?;
            let path = "/api/v1/workspaces";
            let response = client::remote(
                cp,
                ctx,
                "POST",
                path,
                Some(json!({
                    "name": name,
                    "template_id": template_id,
                    "parameters": parse_parameters(&var)?,
                })),
            )
            .await?;
            render_mutation_response(&response, "POST", path, out)?;
            if no_wait {
                return Ok(EXIT_OK);
            }
            let build_id = response
                .get("latest_build")
                .and_then(|build| build.get("id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    anyhow!(
                        "workspace create response carries no latest build id; refusing to guess"
                    )
                })?;
            let (status, error) = wait_for_build_with_logs(cp, ctx, build_id, out).await?;
            ensure_build_succeeded("workspace create build", status, error)?;
            Ok(EXIT_OK)
        }
        WorkspaceCommand::Start {
            workspace,
            var,
            no_wait,
        } => create_build(cp, ctx, &workspace, "start", false, &var, no_wait, out).await,
        WorkspaceCommand::Stop { workspace, no_wait } => {
            create_build(cp, ctx, &workspace, "stop", false, &[], no_wait, out).await
        }
        WorkspaceCommand::Restart {
            workspace,
            var,
            no_wait,
        } => {
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            let current = client::remote(
                cp,
                ctx,
                "GET",
                &format!("/api/v1/workspaces/{workspace_id}"),
                None,
            )
            .await?;
            recreate_workspace(
                cp,
                ctx,
                &workspace_id,
                &current,
                None,
                &var,
                "restarted",
                no_wait,
                out,
            )
            .await
        }
        WorkspaceCommand::Delete {
            workspace,
            orphan,
            yes,
        } => {
            if !yes {
                bail!("workspace delete requires --yes when no interactive prompt is available");
            }
            if orphan {
                // Orphan deletion remains an enqueue-only operation.
                create_build(cp, ctx, &workspace, "delete", true, &[], true, out).await
            } else {
                let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
                mutate(
                    cp,
                    ctx,
                    "DELETE",
                    &format!("/api/v1/workspaces/{workspace_id}"),
                    out,
                )
                .await
            }
        }
        WorkspaceCommand::Update {
            workspace,
            var,
            no_wait,
        } => workspace_update(cp, ctx, &workspace, &var, no_wait, out).await,
        WorkspaceCommand::Watch {
            workspace,
            interval,
        } => {
            if interval == 0 {
                bail!("workspace watch requires --interval of at least 1 second");
            }
            watch_workspace(cp, ctx, &workspace, Duration::from_secs(interval), out).await
        }
        WorkspaceCommand::Autoupdate {
            workspace,
            policy,
            always,
            never,
        } => {
            let policy = match (policy, always, never) {
                (Some(cli::WorkspaceAutoupdatePolicy::Always), false, false)
                | (None, true, false) => "always",
                (Some(cli::WorkspaceAutoupdatePolicy::Never), false, false)
                | (None, false, true) => "never",
                _ => bail!("workspace autoupdate requires POLICY, --always, or --never"),
            };
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            mutate_with_body(
                cp,
                ctx,
                "PATCH",
                &format!("/api/v1/workspaces/{workspace_id}"),
                json!({ "automatic_updates": policy }),
                out,
            )
            .await
        }
        WorkspaceCommand::Rename {
            workspace,
            new_name,
        } => {
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            mutate_with_body(
                cp,
                ctx,
                "PATCH",
                &format!("/api/v1/workspaces/{workspace_id}"),
                json!({ "name": new_name }),
                out,
            )
            .await
        }
        WorkspaceCommand::Open { workspace, editor } => {
            open_workspace(cp, ctx, &workspace, editor.as_deref(), out).await
        }
        WorkspaceCommand::Logs {
            workspace,
            follow,
            after,
        } => {
            let build_id = resolve_build_id(cp, ctx, &workspace, None).await?;
            print_job_logs(
                cp,
                ctx,
                &format!("/api/v1/builds/{build_id}/logs"),
                &format!("/api/v1/builds/{build_id}"),
                follow,
                after,
                out,
            )
            .await
        }
        WorkspaceCommand::Cancel {
            workspace,
            build,
            expect_status,
        } => {
            if let Some(status) = expect_status.as_deref()
                && !matches!(status, "pending" | "running")
            {
                bail!("--expect-status must be pending or running");
            }
            let build_id = resolve_build_id(cp, ctx, &workspace, build.as_deref()).await?;
            let query =
                expect_status.map_or_else(String::new, |status| format!("?expect_status={status}"));
            mutate(
                cp,
                ctx,
                "POST",
                &format!("/api/v1/builds/{build_id}/cancel{query}"),
                out,
            )
            .await
        }
        WorkspaceCommand::Show { workspace, output } => {
            let Some(workspace) = workspace else {
                bail!("`ws show` requires a workspace name when none is given");
            };
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            get_json(
                cp,
                ctx,
                &format!("/api/v1/workspaces/{workspace_id}"),
                output,
                out,
            )
            .await
        }
        WorkspaceCommand::State {
            workspace,
            action,
            file,
            build,
            no_build,
            confirm,
            reason,
        } => {
            state::run_legacy(
                &workspace,
                action,
                file,
                build,
                no_build,
                confirm,
                reason,
                cp,
                ctx,
                input,
                input_is_terminal,
                out,
                err,
            )
            .await
        }
        WorkspaceCommand::Schedule {
            workspace,
            hours,
            extend,
        } => {
            // Local input is validated before any wire traffic: the shared
            // resolver now performs a real id read, so a rejected duration
            // must not cost a workspace request.
            let duration_ms = match (hours, extend.as_deref()) {
                (None, None) => None,
                (Some(_), Some(_)) => {
                    bail!("`ws schedule` takes either --hours or --extend, not both");
                }
                (Some(hours), None) => Some(
                    i64::from(hours)
                        .checked_mul(60 * 60 * 1000)
                        .ok_or_else(|| anyhow!("schedule duration is too large"))?,
                ),
                (None, Some(raw)) => Some(parse_duration_ms(raw)?),
            };
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            let Some(duration_ms) = duration_ms else {
                return get_json(
                    cp,
                    ctx,
                    &ws_path(&workspace_id, "scheduling"),
                    OutputFormat::Table,
                    out,
                )
                .await;
            };
            mutate_with_body(
                cp,
                ctx,
                "POST",
                &ws_path(&workspace_id, "extend"),
                json!({ "duration_ms": duration_ms }),
                out,
            )
            .await
        }
        WorkspaceCommand::Favorite { workspace } => {
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            mutate(cp, ctx, "PUT", &ws_path(&workspace_id, "favorite"), out).await
        }
        WorkspaceCommand::Unfavorite { workspace } => {
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            mutate(cp, ctx, "DELETE", &ws_path(&workspace_id, "favorite"), out).await
        }
        WorkspaceCommand::Sharing(args) => sharing::run(args.action, cp, ctx, out).await,
        WorkspaceCommand::Share {
            workspace,
            user,
            group,
            action,
            remove,
            table,
        } => {
            sharing::run_legacy(
                &workspace, &user, &group, &action, remove, table, cp, ctx, out,
            )
            .await
        }
    }
}

fn ws_path(workspace: &str, verb: &str) -> String {
    format!("/api/v1/workspaces/{workspace}/{verb}")
}

fn build_request_body(transition: &str, orphan: bool, var: &[String]) -> Result<Value> {
    let parameters = parse_parameters(var)?;
    let mut body = json!({
        "transition": transition,
        "dry_run": false,
        "orphan": orphan,
    });
    // Omission is intentional: older servers accept it, and updated servers
    // distinguish no overrides from an explicit KEY=VALUE entry.  In
    // particular, plain restart/update must not submit an empty array that an
    // older/newer client could interpret as clearing effective values.
    if !parameters.is_empty() {
        body["rich_parameter_values"] = Value::Array(parameters);
    }
    Ok(body)
}

/// Enqueue a workspace build. Unless `no_wait` is set, follow the returned
/// build, drain its logs, and propagate a failed or canceled terminal job.
async fn create_build(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    transition: &str,
    orphan: bool,
    var: &[String],
    no_wait: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    let path = ws_path(&workspace_id, "builds");
    let response = client::remote(
        cp,
        ctx,
        "POST",
        &path,
        Some(build_request_body(transition, orphan, var)?),
    )
    .await?;
    render_mutation_response(&response, "POST", &path, out)?;
    if no_wait {
        return Ok(EXIT_OK);
    }
    let build_id = response
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("build enqueue response carries no id; refusing to guess"))?;
    let (status, error) = wait_for_build_with_logs(cp, ctx, build_id, out).await?;
    ensure_build_succeeded("workspace build", status, error)?;
    Ok(EXIT_OK)
}

/// How often build-following commands re-read build status.
const BUILD_POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Log polling uses the non-following JSON form of the same job-log routes.
const LOG_POLL_INTERVAL: Duration = Duration::from_millis(500);

fn job_status(body: &Value) -> Option<&str> {
    body.get("job")
        .and_then(|job| job.get("status"))
        .and_then(Value::as_str)
        .or_else(|| body.get("status").and_then(Value::as_str))
        .or_else(|| body.get("job_status").and_then(Value::as_str))
}

/// Print one resumable log page, optionally polling until the job settles.
/// Every retry uses the last delivered id, so a later invocation with
/// `--after` can resume without repeating output.
async fn print_job_logs(
    cp: &dyn ControlPlane,
    ctx: &Context,
    logs_path: &str,
    status_path: &str,
    follow: bool,
    mut after: i64,
    out: &mut dyn Write,
) -> Result<i32> {
    if after < 0 {
        bail!("--after must be a non-negative log id");
    }
    loop {
        let separator = if logs_path.contains('?') { '&' } else { '?' };
        let page = client::remote(
            cp,
            ctx,
            "GET",
            &format!("{logs_path}{separator}follow=false&after={after}"),
            None,
        )
        .await?;
        let logs = page
            .as_array()
            .ok_or_else(|| anyhow!("log endpoint returned a non-array response"))?;
        let page_len = logs.len();
        for log in logs {
            let id = log
                .get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow!("log response carries no numeric id"))?;
            if id <= after {
                continue;
            }
            if let Some(output) = log.get("output").and_then(Value::as_str) {
                writeln!(out, "{output}")?;
            }
            after = id;
        }
        if !follow {
            return Ok(EXIT_OK);
        }
        let status_body = client::remote(cp, ctx, "GET", status_path, None).await?;
        let status = job_status(&status_body)
            .ok_or_else(|| anyhow!("job status endpoint returned no status"))?;
        if matches!(status, "succeeded" | "failed" | "canceled") {
            // The store returns at most 500 rows per page. A terminal status
            // must not truncate a longer history; drain the next cursor page.
            if page_len < 500 {
                return Ok(EXIT_OK);
            }
            continue;
        }
        tokio::time::sleep(LOG_POLL_INTERVAL).await;
    }
}

async fn resolve_build_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    selected: Option<&str>,
) -> Result<String> {
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    let builds = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}/builds"),
        None,
    )
    .await?;
    let builds = builds
        .as_array()
        .ok_or_else(|| anyhow!("workspace builds endpoint returned a non-array response"))?;
    let build = match selected {
        None => builds.first(),
        Some(selected) => builds.iter().find(|build| {
            build.get("id").and_then(Value::as_str) == Some(selected)
                || build
                    .get("build_number")
                    .and_then(Value::as_i64)
                    .is_some_and(|number| number.to_string() == selected)
        }),
    }
    .ok_or_else(|| anyhow!("workspace {workspace} has no matching build"))?;
    build
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("workspace build response carries no id"))
}

/// Poll one build until its provisioner job settles and return the terminal
/// job status with its error detail when the server provided one.
async fn wait_for_build(
    cp: &dyn ControlPlane,
    ctx: &Context,
    build_id: &str,
    interval: Duration,
) -> Result<(String, Option<String>)> {
    loop {
        let build =
            client::remote(cp, ctx, "GET", &format!("/api/v1/builds/{build_id}"), None).await?;
        let job = build
            .get("job")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("build {build_id} response carries no job"))?;
        let status = job
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("build {build_id} job carries no status"))?;
        if matches!(status, "succeeded" | "failed" | "canceled") {
            return Ok((
                status.to_owned(),
                job.get("error").and_then(Value::as_str).map(str::to_owned),
            ));
        }
        tokio::time::sleep(interval).await;
    }
}

/// Wait for a lifecycle build, then drain its complete log history. The log
/// follower uses the same cursor and terminal-page handling as `ws logs`.
async fn wait_for_build_with_logs(
    cp: &dyn ControlPlane,
    ctx: &Context,
    build_id: &str,
    out: &mut dyn Write,
) -> Result<(String, Option<String>)> {
    let result = wait_for_build(cp, ctx, build_id, BUILD_POLL_INTERVAL).await?;
    print_job_logs(
        cp,
        ctx,
        &format!("/api/v1/builds/{build_id}/logs"),
        &format!("/api/v1/builds/{build_id}"),
        true,
        0,
        out,
    )
    .await?;
    Ok(result)
}

fn ensure_build_succeeded(description: &str, status: String, error: Option<String>) -> Result<()> {
    if status == "succeeded" {
        return Ok(());
    }
    let detail = error.map_or_else(String::new, |error| format!(": {error}"));
    bail!("{description} ended {status}{detail}");
}

/// Recreate a workspace: stop it when the latest build left it running, wait
/// for the stop build to succeed, then submit a start build. The API gates
/// starts on a completed stop (spec 05), so the CLI enforces the order.
/// By default both phases are followed and their logs drained. `no_wait`
/// preserves the old return-after-start-enqueue behavior, including the
/// mandatory stop wait. `template_version_id` pins the start (`ws update`).
async fn recreate_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace_id: &str,
    current: &Value,
    template_version_id: Option<&str>,
    var: &[String],
    purpose: &str,
    no_wait: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let name = current
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(workspace_id);
    let transition = current
        .get("latest_build")
        .and_then(|build| build.get("transition"))
        .and_then(Value::as_str)
        .unwrap_or("stop");
    if transition != "stop" {
        let stop = client::remote(
            cp,
            ctx,
            "POST",
            &ws_path(workspace_id, "builds"),
            Some(build_request_body("stop", false, &[])?),
        )
        .await?;
        writeln!(out, "Stopping workspace {name}")?;
        let stop_id = stop.get("id").and_then(Value::as_str).ok_or_else(|| {
            anyhow!("stop build for workspace {name} returned no id; refusing to guess")
        })?;
        // A start cannot be authorized until the stop has completed. No-wait
        // therefore skips only the start-phase wait, not this ordering wait.
        let (status, error) = if no_wait {
            wait_for_build(cp, ctx, stop_id, BUILD_POLL_INTERVAL).await?
        } else {
            wait_for_build_with_logs(cp, ctx, stop_id, out).await?
        };
        if status != "succeeded" {
            let detail = error.map_or_else(String::new, |error| format!(": {error}"));
            bail!("workspace {name} was not {purpose}: its stop build ended {status}{detail}");
        }
        writeln!(out, "Stopped workspace {name}")?;
    }
    writeln!(out, "Starting workspace {name}")?;
    let mut body = build_request_body("start", false, var)?;
    if let Some(version) = template_version_id {
        body["template_version_id"] = Value::String(version.to_owned());
    }
    let path = ws_path(workspace_id, "builds");
    let start = client::remote(cp, ctx, "POST", &path, Some(body)).await?;
    render_mutation_response(&start, "POST", &path, out)?;
    if no_wait {
        return Ok(EXIT_OK);
    }
    let start_id = start.get("id").and_then(Value::as_str).ok_or_else(|| {
        anyhow!("start build for workspace {name} returned no id; refusing to guess")
    })?;
    let (status, error) = wait_for_build_with_logs(cp, ctx, start_id, out).await?;
    if status != "succeeded" {
        let detail = error.map_or_else(String::new, |error| format!(": {error}"));
        bail!("workspace {name} was not {purpose}: its start build ended {status}{detail}");
    }
    Ok(EXIT_OK)
}

/// `ws update`: recreate the workspace on its template's active version, or
/// report that it already runs that version.
async fn workspace_update(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    var: &[String],
    no_wait: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    let current = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}"),
        None,
    )
    .await?;
    // The workspace view carries the honest update story: the template's
    // active version is the update target, `outdated` compares it against
    // the latest build, and `lock_updates` freezes the workspace. Reading
    // the update plan from the view (rather than re-fetching the template)
    // keeps the CLI on exactly the facts the UI banner acts on.
    if current
        .get("lock_updates")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        bail!(
            "workspace updates are locked; clear the lock before updating \
             (the server refuses version-changing builds with 409 while it is set)"
        );
    }
    let active_version = current
        .get("template_active_version_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "the workspace's template has no active version to update to \
                 (the server served no `template_active_version_id`)"
            )
        })?;
    let latest = current.get("latest_build");
    if latest
        .and_then(|build| build.get("template_version_id"))
        .and_then(Value::as_str)
        == Some(active_version)
    {
        let version = latest
            .and_then(|build| build.get("template_version_name"))
            .and_then(Value::as_str)
            .unwrap_or(active_version);
        writeln!(out, "Workspace is already using template version {version}")?;
        return Ok(EXIT_OK);
    }
    recreate_workspace(
        cp,
        ctx,
        &workspace_id,
        &current,
        Some(active_version),
        var,
        "updated",
        no_wait,
        out,
    )
    .await
}

/// `ws watch`: print the latest build's status until its provisioner job
/// settles. Exits non-zero when the build failed or was canceled.
async fn watch_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    interval: Duration,
    out: &mut dyn Write,
) -> Result<i32> {
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    let mut printed: Option<String> = None;
    loop {
        let body = client::remote(
            cp,
            ctx,
            "GET",
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await?;
        let name = body
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(workspace_id.as_str());
        let build = body
            .get("latest_build")
            .filter(|build| build.is_object())
            .ok_or_else(|| anyhow!("workspace {name} has no latest build to watch"))?;
        let status = build
            .get("job")
            .and_then(|job| job.get("status"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("latest build of workspace {name} carries no job status"))?;
        let transition = build
            .get("transition")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let number = build
            .get("build_number")
            .and_then(Value::as_i64)
            .map_or_else(|| "?".to_owned(), |number| format!("#{number}"));
        let line = format!("build {number} {transition}: {status}");
        if printed.as_deref() != Some(line.as_str()) {
            writeln!(out, "{line}")?;
            printed = Some(line);
        }
        match status {
            "succeeded" => return Ok(EXIT_OK),
            "failed" | "canceled" => {
                if let Some(error) = build
                    .get("job")
                    .and_then(|job| job.get("error"))
                    .and_then(Value::as_str)
                {
                    writeln!(out, "- {error}")?;
                }
                return Ok(EXIT_ERROR);
            }
            _ => {}
        }
        tokio::time::sleep(interval).await;
    }
}

/// `ws open`: resolve the workspace and print the URL that opens it (the
/// console page, or an app/terminal URL per decision F6). This build never
/// launches a browser, so the URL is the whole operation.
async fn open_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    editor: Option<&str>,
    out: &mut dyn Write,
) -> Result<i32> {
    let base = ctx.require_url()?.as_str().trim_end_matches('/').to_owned();
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    let body = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}"),
        None,
    )
    .await?;
    let owner = workspace_owner_name(&body)
        .ok_or_else(|| anyhow!("workspace lookup returned no owner name"))?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("workspace lookup returned no name"))?;
    let Some(editor) = editor else {
        writeln!(out, "{base}/@{owner}/{name}")?;
        return Ok(EXIT_OK);
    };
    let build_id = body
        .get("latest_build")
        .and_then(|build| build.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("workspace {name} has no latest build to resolve apps from"))?;
    let resources = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/builds/{build_id}/resources"),
        None,
    )
    .await?;
    let rows = resources
        .as_array()
        .ok_or_else(|| anyhow!("malformed build resources response: expected an array"))?;
    let agents: Vec<&Value> = rows
        .iter()
        .flat_map(|resource| {
            resource
                .get("agents")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .collect();
    if editor == "terminal" {
        let agent = agents
            .iter()
            .find_map(|agent| agent.get("name").and_then(Value::as_str))
            .ok_or_else(|| {
                anyhow!(
                    "workspace {name} has no agent in its latest build to open a terminal against"
                )
            })?;
        writeln!(out, "{base}/@{owner}/{name}.{agent}/terminal")?;
        return Ok(EXIT_OK);
    }
    let mut available: Vec<&str> = Vec::new();
    if let Some(url) = app_open_url(&agents, editor, &base, owner, name, &mut available) {
        writeln!(out, "{url}")?;
        return Ok(EXIT_OK);
    }
    if editor == "vscode"
        && let Some(url) = vscode_display_app_url(&agents, owner, name)
    {
        writeln!(out, "{url}")?;
        return Ok(EXIT_OK);
    }
    bail!(
        "no app {editor:?} in the latest build of {owner}/{name} (available: {})",
        if available.is_empty() {
            "none".to_owned()
        } else {
            available.join(", ")
        }
    );
}

/// Resolve Coder's built-in VS Code display app through the libredev SSH
/// config and VS Code's Remote SSH URI handler.
fn vscode_display_app_url(agents: &[&Value], owner: &str, name: &str) -> Option<String> {
    let is_root = |agent: &&Value| agent.get("parent_id").and_then(Value::as_str).is_none();
    let root_count = agents.iter().filter(|agent| is_root(agent)).count();
    let agent = agents.iter().find(|agent| {
        is_root(agent)
            && agent
                .get("display_apps")
                .and_then(Value::as_array)
                .is_some_and(|apps| apps.iter().any(|app| app.as_str() == Some("vscode")))
    })?;
    let target = if root_count > 1 {
        format!("{}.{}.{}", agent.get("name")?.as_str()?, name, owner)
    } else {
        name.to_owned()
    };
    Some(format!(
        "vscode-remote://ssh-remote+libredev-{target}/home/coder/workspace"
    ))
}

/// Resolve the URL that opens the app `slug` in an agent of the latest
/// build, collecting every slug seen for error messages. External apps
/// print their configured URL verbatim; built-in apps get the console
/// deep link (decision F6).
fn app_open_url<'a>(
    agents: &[&'a Value],
    slug: &str,
    base: &str,
    owner: &str,
    name: &str,
    available: &mut Vec<&'a str>,
) -> Option<String> {
    for agent in agents {
        let Some(apps) = agent.get("apps").and_then(Value::as_array) else {
            continue;
        };
        for app in apps {
            let Some(app_slug) = app.get("slug").and_then(Value::as_str) else {
                continue;
            };
            available.push(app_slug);
            if app_slug != slug {
                continue;
            }
            if app
                .get("external")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && let Some(url) = app
                    .get("url")
                    .and_then(Value::as_str)
                    .filter(|url| !url.is_empty())
            {
                return Some(url.to_owned());
            }
            let agent_name = agent.get("name").and_then(Value::as_str)?;
            return Some(format!(
                "{base}/@{owner}/{name}.{agent_name}/apps/{app_slug}"
            ));
        }
    }
    None
}

/// Shared resolvers (reports/cli-organization-safe-resolution.md). These
/// live in [`resolution`] so commands, support bundles, and tests all target
/// the same organization-scoped template lookup and bounded workspace
/// lookup; the re-export keeps the historic `crate::` call sites intact.
pub(crate) use crate::resolution::{
    find_template_id, find_template_row, resolve_template_id, resolve_workspace_id,
};

async fn resolve_api_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    collection: &str,
    reference: &str,
) -> Result<String> {
    if is_uuid(reference) {
        return Ok(reference.to_owned());
    }
    match collection {
        "users" => {
            resolve_listed_id(cp, ctx, collection, "/api/v1/users", reference, |row| {
                row.get("username").and_then(Value::as_str) == Some(reference)
            })
            .await
        }
        "organizations" => {
            let path = format!("/api/v1/{collection}");
            resolve_listed_id(cp, ctx, collection, &path, reference, |row| {
                row.get("name").and_then(Value::as_str) == Some(reference)
            })
            .await
        }
        // Template names are only unique per organization (the live
        // uniqueness index is `(organization_id, lower(name))`), so name
        // lookups must be organization-scoped; the shared resolver never
        // scans other organizations.
        "templates" => resolution::resolve_template_id(cp, ctx, reference).await,
        "workspaces" => resolve_workspace_id(cp, ctx, reference).await,
        _ => bail!("cannot resolve {collection} reference {reference:?}"),
    }
}

/// Return the owner's login from either the flat or nested workspace shape.
/// Older API projections used `owner_name`; current ones nest the user and may
/// leave its display-name field empty.
pub(crate) fn workspace_owner_name(workspace: &Value) -> Option<&str> {
    fn nonempty<'a>(row: Option<&'a Value>, key: &str) -> Option<&'a str> {
        row.and_then(|row| row.get(key))
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
    }
    nonempty(Some(workspace), "owner_name")
        .or_else(|| nonempty(workspace.get("owner"), "username"))
        .or_else(|| nonempty(workspace.get("owner"), "name"))
}

async fn resolve_group_id(cp: &dyn ControlPlane, ctx: &Context, reference: &str) -> Result<String> {
    if is_uuid(reference) {
        return Ok(reference.to_owned());
    }
    let organization_id = resolve_organization_id(cp, ctx).await?;
    let path = format!("/api/v1/organizations/{organization_id}/groups");
    resolve_listed_id(cp, ctx, "groups", &path, reference, |row| {
        row.get("name").and_then(Value::as_str) == Some(reference)
    })
    .await
}

/// Extract the row array from a list response. The API returns either bare
/// arrays, `Page` envelopes (`{"items": [...], "next_cursor": ...}`), or
/// domain envelopes keyed by the collection itself (`{"organizations": [...]}`,
/// `{"groups": [...]}`, `{"roles": [...]}`, `{"users": [...]}`). An object
/// with exactly one array-valued field is also accepted so new domain
/// envelopes keep resolving; ambiguous shapes are rejected, not guessed.
pub(crate) fn list_rows<'a>(body: &'a Value, collection: &str) -> Result<&'a [Value]> {
    if let Some(rows) = body.as_array() {
        return Ok(rows);
    }
    let object = body
        .as_object()
        .ok_or_else(|| anyhow!("malformed {collection} list response: expected items"))?;
    for key in ["items", collection] {
        if let Some(rows) = object.get(key).and_then(Value::as_array) {
            return Ok(rows);
        }
    }
    let mut arrays = object.values().filter_map(Value::as_array);
    let first = arrays.next();
    let second = arrays.next();
    let rows = first
        .filter(|_| second.is_none())
        .map(Vec::as_slice)
        .ok_or_else(|| anyhow!("malformed {collection} list response: expected items"))?;
    Ok(rows)
}

async fn resolve_listed_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    collection: &str,
    path: &str,
    reference: &str,
    matches: impl Fn(&Value) -> bool,
) -> Result<String> {
    let mut after: Option<String> = None;
    let mut found = BTreeSet::new();
    let mut seen_cursors = BTreeSet::new();
    loop {
        let request_path = after.as_deref().map_or_else(
            || path.to_owned(),
            |cursor| {
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("after", cursor)
                    .finish();
                format!("{path}?{query}")
            },
        );
        let body = client::remote(cp, ctx, "GET", &request_path, None).await?;
        let rows = list_rows(&body, collection)?;
        for row in rows.iter().filter(|row| matches(row)) {
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("{collection} lookup for {reference:?} returned no id"))?;
            found.insert(id.to_owned());
        }
        if found.len() > 1 {
            bail!("multiple {collection} records match {reference:?}; use an id instead");
        }
        let next = body
            .get("next_cursor")
            .and_then(Value::as_str)
            .filter(|cursor| !cursor.is_empty())
            .map(str::to_owned);
        let Some(next) = next else {
            break;
        };
        if !seen_cursors.insert(next.clone()) {
            bail!("malformed {collection} list response: repeated pagination cursor");
        }
        after = Some(next);
    }
    found
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no {collection} record matches {reference:?}"))
}

async fn set_user_status(
    cp: &dyn ControlPlane,
    ctx: &Context,
    username: &str,
    status: &str,
    out: &mut dyn Write,
) -> Result<i32> {
    let user_id = resolve_api_id(cp, ctx, "users", username).await?;
    mutate(
        cp,
        ctx,
        "PUT",
        &format!("/api/v1/users/{user_id}/status/{status}"),
        out,
    )
    .await
}

async fn resolve_version_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template: &str,
    version: &str,
) -> Result<String> {
    let template_id = resolve_template_id(cp, ctx, template).await?;
    let body = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/templates/{template_id}/versions"),
        None,
    )
    .await?;
    let versions = body
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("template versions endpoint returned no items"))?;
    versions
        .iter()
        .find(|candidate| {
            candidate.get("id").and_then(Value::as_str) == Some(version)
                || candidate.get("name").and_then(Value::as_str) == Some(version)
        })
        .and_then(|candidate| candidate.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("template {template} has no version named {version}"))
}

pub(crate) async fn resolve_organization_id(cp: &dyn ControlPlane, ctx: &Context) -> Result<String> {
    resolve_api_id(
        cp,
        ctx,
        "organizations",
        ctx.organization.as_deref().unwrap_or("default"),
    )
    .await
}

pub(crate) fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

async fn templates(
    action: TemplatesCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn std::io::Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    match action {
        TemplatesCommand::Init { directory } => {
            let directory = directory.unwrap_or_else(|| PathBuf::from("."));
            template_init(&directory, out)
        }
        TemplatesCommand::Create {
            name,
            directory,
            directory_flag,
        } => {
            template_push(
                cp,
                ctx,
                &name,
                Vec::new(),
                directory.or(directory_flag),
                out,
            )
            .await
        }
        TemplatesCommand::Push {
            name,
            directory,
            var,
            directory_flag,
        } => {
            let variables = parse_kvs(&var, "--var")?;
            template_push(cp, ctx, &name, variables, directory.or(directory_flag), out).await
        }
        TemplatesCommand::List(table) => table_get(cp, ctx, "/api/v1/templates", table, out).await,
        TemplatesCommand::Plan {
            directory,
            template,
            var,
        } => {
            let variables = parse_kvs(&var, "--var")?
                .into_iter()
                .map(|(key, value)| (key, Value::String(value)))
                .collect();
            template::plan(
                cp,
                ctx,
                &directory,
                template.as_deref(),
                variables,
                out,
                err,
            )
            .await
        }
        TemplatesCommand::Pull {
            name,
            destination,
            version,
            tar,
            yes,
        } => {
            template::pull(
                cp,
                ctx,
                &name,
                destination,
                &version,
                tar,
                yes,
                input,
                input_is_terminal,
                out,
                err,
            )
            .await
        }
        TemplatesCommand::Delete { name, yes, force } => {
            if !yes {
                if !input_is_terminal {
                    bail!(
                        "templates delete requires --yes when no interactive prompt is available"
                    );
                }
                write!(
                    out,
                    "Delete template {name}? Live workspaces must be deleted first. \
                     Type the template name to confirm: "
                )?;
                out.flush()?;
                let answer = read_line(input)?;
                if answer.trim() != name {
                    bail!("confirmation did not match; template {name} not deleted");
                }
            }
            let template_id = resolve_template_id(cp, ctx, &name).await?;
            let path = format!("/api/v1/templates/{template_id}");
            let path = if force {
                format!("{path}?force=true")
            } else {
                path
            };
            match cp.send(ctx, "DELETE", &path, None).await {
                Ok(response) => {
                    if response.is_null() {
                        writeln!(out, "ok: DELETE {path}")?;
                    } else {
                        write_response(&response, OutputFormat::Json, &[], out)?;
                    }
                    Ok(EXIT_OK)
                }
                Err(client::ClientError::Api {
                    status: 409,
                    message,
                }) => Err(anyhow!(message)).with_context(|| format!("templates delete {name}")),
                Err(error) => Err(error.into()),
            }
        }
        TemplatesCommand::Modify {
            name,
            description,
            rename,
            display_name,
            icon,
            deprecate,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(rename) = rename {
                body.insert("name".to_owned(), Value::String(rename));
            }
            if let Some(display_name) = display_name {
                body.insert("display_name".to_owned(), Value::String(display_name));
            }
            if let Some(description) = description {
                body.insert("description".to_owned(), Value::String(description));
            }
            if let Some(icon) = icon {
                body.insert("icon".to_owned(), Value::String(icon));
            }
            if let Some(deprecate) = deprecate {
                body.insert("deprecation_message".to_owned(), Value::String(deprecate));
            }
            if body.is_empty() {
                return Err(no_changes("templates modify", &name));
            }
            let template_id = resolve_template_id(cp, ctx, &name).await?;
            mutate_with_body(
                cp,
                ctx,
                "PATCH",
                &format!("/api/v1/templates/{template_id}"),
                Value::Object(body),
                out,
            )
            .await
        }
        TemplatesCommand::Presets {
            template,
            template_version,
        } => {
            let template_id = resolve_template_id(cp, ctx, &template).await?;
            // `--template-version` walks the version-scoped route (the
            // creation-form parity: presets of the version a pinned create
            // actually builds); without it the active-version compatibility
            // route stays the default.
            let path = match template_version {
                Some(version) => {
                    let version_id = resolve_version_id(cp, ctx, &template, &version).await?;
                    format!("/api/v1/templates/{template_id}/versions/{version_id}/presets")
                }
                None => format!("/api/v1/templates/{template_id}/presets"),
            };
            get_json(cp, ctx, &path, OutputFormat::Table, out).await
        }
        TemplatesCommand::Versions { action } => match action {
            VersionsCommand::List { template } => {
                let template_id = resolve_template_id(cp, ctx, &template).await?;
                get_json(
                    cp,
                    ctx,
                    &format!("/api/v1/templates/{template_id}/versions"),
                    OutputFormat::Table,
                    out,
                )
                .await
            }
            VersionsCommand::Logs {
                template,
                version,
                follow,
                after,
            } => {
                let version_id = resolve_version_id(cp, ctx, &template, &version).await?;
                print_job_logs(
                    cp,
                    ctx,
                    &format!("/api/v1/versions/{version_id}/logs"),
                    &format!("/api/v1/versions/{version_id}"),
                    follow,
                    after,
                    out,
                )
                .await
            }
            VersionsCommand::Cancel { template, version } => {
                let version_id = resolve_version_id(cp, ctx, &template, &version).await?;
                mutate(
                    cp,
                    ctx,
                    "POST",
                    &format!("/api/v1/versions/{version_id}/cancel"),
                    out,
                )
                .await
            }
            VersionsCommand::DryRun {
                template,
                version,
                workspace_name,
                var,
                follow,
            } => {
                let version_id = resolve_version_id(cp, ctx, &template, &version).await?;
                let variables: serde_json::Map<String, Value> = parse_kvs(&var, "--var")?
                    .into_iter()
                    .map(|(key, value)| (key, Value::String(value)))
                    .collect();
                template::dry_run(
                    cp,
                    ctx,
                    &version_id,
                    &workspace_name,
                    variables,
                    follow,
                    out,
                    err,
                )
                .await
            }
            VersionsCommand::Promote { template, version } => {
                let version_id = resolve_version_id(cp, ctx, &template, &version).await?;
                let template_id = resolve_template_id(cp, ctx, &template).await?;
                mutate_with_body(
                    cp,
                    ctx,
                    "PUT",
                    &format!("/api/v1/templates/{template_id}/versions/active"),
                    json!({ "version_id": version_id }),
                    out,
                )
                .await
            }
            VersionsCommand::Archive { template, version } => {
                set_version_archived(cp, ctx, &template, &version, true, out).await
            }
            VersionsCommand::Unarchive { template, version } => {
                set_version_archived(cp, ctx, &template, &version, false, out).await
            }
        },
    }
}

/// Archive or unarchive one template version (spec 04 "Version lifecycle").
async fn set_version_archived(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template: &str,
    version: &str,
    archived: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let template_id = resolve_template_id(cp, ctx, template).await?;
    let version_id = resolve_version_id(cp, ctx, template, version).await?;
    match cp
        .send(
            ctx,
            "PATCH",
            &format!("/api/v1/templates/{template_id}/versions/{version_id}"),
            Some(json!({ "archived": archived })),
        )
        .await
    {
        Ok(response) => {
            if response.is_null() {
                writeln!(out, "ok: version {version} archived={archived}")?;
            } else {
                write_response(&response, OutputFormat::Json, &[], out)?;
            }
            Ok(EXIT_OK)
        }
        Err(client::ClientError::Api {
            status: 409,
            message,
        }) => Err(anyhow!(message)).with_context(|| {
            format!(
                "templates versions {} {template}/{version}",
                if archived { "archive" } else { "unarchive" }
            )
        }),
        Err(error) => Err(error.into()),
    }
}

fn template_init(directory: &Path, out: &mut dyn Write) -> Result<i32> {
    std::fs::create_dir_all(directory)
        .with_context(|| format!("failed to create {}", directory.display()))?;
    let main_tf = directory.join("main.tf");
    if main_tf.exists() {
        bail!("refusing to overwrite {}", main_tf.display());
    }
    std::fs::write(
        &main_tf,
        "# libredev template scaffold.\n# Replace with provisioner resources (spec 20).\n",
    )
    .with_context(|| format!("failed to write {}", main_tf.display()))?;
    writeln!(out, "Initialized template in {}", directory.display())?;
    Ok(EXIT_OK)
}

#[expect(clippy::too_many_lines, reason = "flag translation plus write policy")]
async fn config_ssh(
    args: &ConfigSshArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let ssh_path = match &args.ssh_config_file {
        Some(path) => path.clone(),
        None => dirs::home_dir()
            .map(|home| home.join(".ssh").join("config"))
            .ok_or_else(|| anyhow!("cannot find a home directory; pass --ssh-config-file"))?,
    };
    let existing = read_to_string_or_empty(&ssh_path)?;
    let existing_include = args
        .include
        .as_deref()
        .map(read_to_string_or_empty)
        .transpose()?;
    let previous_source = existing_include.as_deref().unwrap_or(&existing);

    let previous = if args.use_previous_options {
        configssh::parse_previous_options(previous_source)?
    } else {
        Vec::new()
    };

    for (key, _) in &previous {
        if ![
            "wait",
            "ssh-option",
            "ssh-host-prefix",
            "hostname-suffix",
            "disable-autostart",
            "no-wildcard",
            "force-unix-filepaths",
            "skip-proxy-command",
            "header",
            "header-command",
        ]
        .contains(&key.as_str())
        {
            bail!("cannot replay unknown config-ssh option {key:?}");
        }
    }

    let mut user_options = Vec::new();
    for option in &args.ssh_option {
        user_options.push(parse_ssh_option(option)?);
    }
    if args.use_previous_options {
        for (_, value) in previous.iter().filter(|(key, _)| key == "ssh-option") {
            let (key, value) = parse_ssh_option(value)?;
            if key.eq_ignore_ascii_case("ForwardAgent")
                && value.eq_ignore_ascii_case("no")
                && !configssh::has_rendered_option(previous_source, &key, &value)?
            {
                continue;
            }
            if !user_options
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(&key))
            {
                user_options.push((key, value));
            }
        }
    }

    let wait = match args.wait {
        Some(wait) => wait,
        None => {
            previous_value(&previous, "wait").map_or(Ok(WaitPolicy::Auto), parse_wait_policy)?
        }
    };
    let no_wildcard = args.no_wildcard || previous_flag(&previous, "no-wildcard")?;
    let hosts: Vec<String> = if no_wildcard {
        let source = configssh::ApiHosts { cp };
        configssh::resolve_hosts(&source, ctx, true).await?
    } else {
        NoHosts.hosts(ctx).await?
    };
    let headers = if ctx.proxy_headers.is_empty() {
        previous
            .iter()
            .filter(|(key, _)| key == "header")
            .map(|(_, value)| value.clone())
            .collect()
    } else {
        ctx.proxy_headers.clone()
    };

    let block_options = BlockOptions {
        binary_path: match &args.libredev_binary_path {
            Some(path) => path.clone(),
            None => std::env::current_exe()?,
        },
        global_config: ctx.global_config_dir.clone(),
        headers,
        header_command: ctx
            .header_command
            .clone()
            .or_else(|| previous_value(&previous, "header-command").map(str::to_owned)),
        ssh_host_prefix: args
            .ssh_host_prefix
            .clone()
            .or_else(|| previous_value(&previous, "ssh-host-prefix").map(str::to_owned))
            .unwrap_or_else(|| "libredev-".to_owned()),
        hostname_suffix: args
            .hostname_suffix
            .clone()
            .or_else(|| previous_value(&previous, "hostname-suffix").map(str::to_owned))
            .unwrap_or_else(|| "libredev.internal".to_owned()),
        wait,
        disable_autostart: args.disable_autostart || previous_flag(&previous, "disable-autostart")?,
        skip_proxy_command: args.skip_proxy_command
            || previous_flag(&previous, "skip-proxy-command")?,
        user_options,
        no_wildcard,
        force_unix_filepaths: args.force_unix_filepaths
            || previous_flag(&previous, "force-unix-filepaths")?,
        hosts,
    };
    // OpenSSH reads these values from a line-oriented config file. Refuse
    // control characters rather than emitting a block ssh cannot parse; the
    // SSH transport itself implements --header-command for valid values.
    if block_options
        .headers
        .iter()
        .chain(block_options.header_command.iter())
        .any(|value| value.chars().any(|ch| matches!(ch, '\0' | '\r' | '\n')))
    {
        bail!(
            "--header and --header-command values must not contain NUL or newline characters in SSH config"
        );
    }
    let deployment = if ctx.url.is_some() {
        match configssh::fetch_deployment_ssh(cp, ctx).await {
            Ok(deployment) => Some(deployment),
            Err(error) if !should_fallback_to_local_ssh(&error) => return Err(error),
            Err(error) => {
                writeln!(
                    err,
                    "warning: deployment SSH configuration unavailable; using local configuration: {error}"
                )?;
                None
            }
        }
    } else {
        None
    };
    let (block_options, dropped) = if let Some(deployment) = deployment {
        configssh::merge_block_options(
            &block_options,
            &deployment,
            args.ssh_host_prefix.is_some()
                || previous_value(&previous, "ssh-host-prefix").is_some(),
            args.hostname_suffix.is_some()
                || previous_value(&previous, "hostname-suffix").is_some(),
            args.yes
                || block_options.user_options.iter().any(|(key, value)| {
                    key.eq_ignore_ascii_case("ForwardAgent") && value.eq_ignore_ascii_case("yes")
                }),
        )?
    } else {
        (block_options, Vec::new())
    };
    for key in dropped {
        writeln!(err, "warning: dropped deployment SSH option {key:?}")?;
    }
    let block = configssh::try_render_block(&block_options)?;

    if args.dry_run {
        write!(out, "{block}")?;
        return Ok(EXIT_OK);
    }

    if let Some(include_path) = &args.include {
        let merged = configssh::replace_block(existing_include.as_deref().unwrap_or(""), &block)?;
        write_private_file(include_path, &merged)?;
        let with_include =
            configssh::ensure_include(&existing, &include_path.display().to_string());
        write_private_file(&ssh_path, &with_include)?;
        writeln!(
            out,
            "Wrote managed block to {} and included it from {}",
            include_path.display(),
            ssh_path.display()
        )?;
    } else {
        let merged = configssh::replace_block(&existing, &block)?;
        write_private_file(&ssh_path, &merged)?;
        writeln!(out, "Wrote managed block to {}", ssh_path.display())?;
    }
    writeln!(out, "Try: ssh {}<workspace>", block_options.ssh_host_prefix)?;
    out.flush()?;
    Ok(EXIT_OK)
}

/// Fetch failures may be degraded to the local defaults, but a response that
/// was received and rejected as unsafe must remain a hard error.
fn should_fallback_to_local_ssh(error: &anyhow::Error) -> bool {
    if error
        .to_string()
        .starts_with("invalid deployment SSH response:")
    {
        return false;
    }
    if let Some(client::ClientError::Api { status, .. }) =
        error.downcast_ref::<client::ClientError>()
    {
        return !matches!(*status, 400 | 422);
    }
    true
}

fn previous_value<'a>(previous: &'a [(String, String)], key: &str) -> Option<&'a str> {
    previous
        .iter()
        .find(|(candidate, _)| candidate == key)
        .map(|(_, value)| value.as_str())
}

fn previous_flag(previous: &[(String, String)], key: &str) -> Result<bool> {
    previous_value(previous, key).map_or(Ok(false), |value| match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("invalid replayed config-ssh option {key}={value:?}: expected true or false"),
    })
}

fn parse_wait_policy(value: &str) -> Result<WaitPolicy> {
    match value {
        "auto" => Ok(WaitPolicy::Auto),
        "yes" => Ok(WaitPolicy::Yes),
        "no" => Ok(WaitPolicy::No),
        _ => bail!("invalid replayed wait policy {value:?}: expected auto, yes, or no"),
    }
}

fn parse_ssh_option(option: &str) -> Result<(String, String)> {
    let (key, value) = option
        .split_once('=')
        .ok_or_else(|| anyhow!("invalid --ssh-option {option:?}: expected KEY=VALUE"))?;
    if key.trim().is_empty() {
        bail!("invalid --ssh-option {option:?}: empty option name");
    }
    Ok((key.trim().to_owned(), value.trim().to_owned()))
}

fn read_to_string_or_empty(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(source) => {
            Err(anyhow::Error::new(source).context(format!("failed to read {}", path.display())))
        }
    }
}

fn write_private_file(path: &Path, contents: &str) -> Result<()> {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_private_dir(parent)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} is not a file path", path.display()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(
        ".{}.{}.{}.{}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
        nonce,
        sequence
    ));

    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("failed to open {}", temporary.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to secure {}", temporary.display()))?;
        }
        file.write_all(contents.as_bytes())
            .and_then(|()| file.sync_all())
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        drop(file);
        std::fs::rename(&temporary, path).with_context(|| {
            format!(
                "failed to replace {} with {}",
                path.display(),
                temporary.display()
            )
        })?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn create_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to secure {}", path.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    Ok(())
}

async fn organization_roles(
    action: cli::RolesCommand,
    organization: Option<String>,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    match action {
        cli::RolesCommand::List(table) => {
            let organization_id = match organization.as_deref() {
                Some(organization) => {
                    resolve_api_id(cp, ctx, "organizations", organization).await?
                }
                None => resolve_organization_id(cp, ctx).await?,
            };
            let collection = format!("/api/v1/organizations/{organization_id}/members/roles");
            let catalog = client::remote(cp, ctx, "GET", &collection, None).await?;
            let roles = catalog
                .get("roles")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| anyhow!("malformed organization role catalog: expected roles"))?;
            if table.output == OutputFormat::Json {
                // Keep the complete mounted catalog, including its permission
                // vocabulary, instead of silently dropping half the response.
                write_response(&catalog, table.output, &table.column, out)?;
            } else {
                // A table is a role list; rendering the catalog's second array
                // as another column would produce a misleading wide row.
                write_response(&Value::Array(roles), table.output, &table.column, out)?;
            }
            Ok(EXIT_OK)
        }
        cli::RolesCommand::Show { role } => {
            let organization_id = match organization.as_deref() {
                Some(organization) => {
                    resolve_api_id(cp, ctx, "organizations", organization).await?
                }
                None => resolve_organization_id(cp, ctx).await?,
            };
            let collection = format!("/api/v1/organizations/{organization_id}/members/roles");
            get_json(
                cp,
                ctx,
                &format!("{collection}/{}", encode_path_segment(&role)),
                OutputFormat::Json,
                out,
            )
            .await
        }
        cli::RolesCommand::Create {
            name,
            display_name,
            grant,
        } => {
            let grants = parse_role_grants(&grant)?;
            let organization_id = match organization.as_deref() {
                Some(organization) => {
                    resolve_api_id(cp, ctx, "organizations", organization).await?
                }
                None => resolve_organization_id(cp, ctx).await?,
            };
            let collection = format!("/api/v1/organizations/{organization_id}/members/roles");
            let mut body = json!({ "name": name, "grants": grants });
            if let Some(display_name) = display_name {
                body["display_name"] = json!(display_name);
            }
            mutate_with_body(cp, ctx, "POST", &collection, body, out).await
        }
        cli::RolesCommand::Update {
            name,
            display_name,
            grant,
            clear_grants,
        } => {
            if display_name.is_none() && grant.is_empty() && !clear_grants {
                return Err(no_changes("roles update", &name));
            }
            let requested_grants = if clear_grants {
                Some(Vec::new())
            } else if grant.is_empty() {
                None
            } else {
                Some(parse_role_grants(&grant)?)
            };
            let organization_id = match organization.as_deref() {
                Some(organization) => {
                    resolve_api_id(cp, ctx, "organizations", organization).await?
                }
                None => resolve_organization_id(cp, ctx).await?,
            };
            let collection = format!("/api/v1/organizations/{organization_id}/members/roles");
            // PUT replaces the whole role. Read the current row so an update
            // to only one field cannot silently erase the other field.
            let current = client::remote(
                cp,
                ctx,
                "GET",
                &format!("{collection}/{}", encode_path_segment(&name)),
                None,
            )
            .await?;
            let current_name = current
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("malformed organization role response: expected name"))?;
            let current_display_name = current
                .get("display_name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let grants = match requested_grants {
                Some(grants) => grants,
                None => current
                    .get("grants")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        anyhow!("malformed organization role response: expected grants")
                    })?
                    .iter()
                    .map(|grant| {
                        Ok(json!({
                            "effect": grant.get("effect").and_then(Value::as_str).ok_or_else(|| anyhow!("malformed organization role grant: expected effect"))?,
                            "resource_type": grant.get("resource_type").and_then(Value::as_str).ok_or_else(|| anyhow!("malformed organization role grant: expected resource_type"))?,
                            "action": grant.get("action").and_then(Value::as_str).ok_or_else(|| anyhow!("malformed organization role grant: expected action"))?,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?,
            };
            let body = json!({
                "name": current_name,
                "display_name": display_name.unwrap_or_else(|| current_display_name.to_owned()),
                "grants": grants,
            });
            mutate_with_body(cp, ctx, "PUT", &collection, body, out).await
        }
        cli::RolesCommand::Delete { name } => {
            let organization_id = match organization.as_deref() {
                Some(organization) => {
                    resolve_api_id(cp, ctx, "organizations", organization).await?
                }
                None => resolve_organization_id(cp, ctx).await?,
            };
            let collection = format!("/api/v1/organizations/{organization_id}/members/roles");
            mutate(
                cp,
                ctx,
                "DELETE",
                &format!("{collection}/{}", encode_path_segment(&name)),
                out,
            )
            .await
        }
    }
}

fn parse_role_grants(raw: &[String]) -> Result<Vec<Value>> {
    raw.iter()
        .map(|entry| {
            let mut parts = entry.split(':');
            let (Some(effect), Some(resource_type), Some(action), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                bail!("invalid --grant {entry:?}: expected EFFECT:RESOURCE:ACTION");
            };
            let effect = effect.trim().to_ascii_lowercase();
            if !matches!(effect.as_str(), "allow" | "deny") {
                bail!("invalid --grant {entry:?}: effect must be allow or deny");
            }
            let resource_type = resource_type.trim().to_ascii_lowercase();
            let action = action.trim().to_ascii_lowercase();
            if resource_type.is_empty() || action.is_empty() {
                bail!("invalid --grant {entry:?}: resource and action must not be empty");
            }
            Ok(json!({
                "effect": effect,
                "resource_type": resource_type,
                "action": action,
            }))
        })
        .collect()
}

fn encode_path_segment(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn organization_member_path(organization: &str, user: &str) -> String {
    format!(
        "/api/v1/organizations/{}/members/{}",
        encode_path_segment(organization),
        encode_path_segment(user)
    )
}

async fn organization_members(
    action: cli::OrganizationMembersCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    match action {
        cli::OrganizationMembersCommand::Add { target, user } => {
            let organization_id = resolve_api_id(cp, ctx, "organizations", &target).await?;
            let user_id = resolve_api_id(cp, ctx, "users", &user).await?;
            mutate_with_body(
                cp,
                ctx,
                "POST",
                &format!("/api/v1/organizations/{organization_id}/members"),
                json!({ "user_id": user_id, "roles": [] }),
                out,
            )
            .await
        }
        cli::OrganizationMembersCommand::Remove { target, user } => {
            let organization_id = resolve_api_id(cp, ctx, "organizations", &target).await?;
            let user_id = resolve_api_id(cp, ctx, "users", &user).await?;
            mutate(
                cp,
                ctx,
                "DELETE",
                &format!("/api/v1/organizations/{organization_id}/members/{user_id}"),
                out,
            )
            .await
        }
        cli::OrganizationMembersCommand::List { target } => {
            let organization_id = resolve_api_id(cp, ctx, "organizations", &target).await?;
            get_json(
                cp,
                ctx,
                &format!("/api/v1/organizations/{organization_id}/members"),
                OutputFormat::Table,
                out,
            )
            .await
        }
        cli::OrganizationMembersCommand::Show { target, user } => {
            get_json(
                cp,
                ctx,
                &organization_member_path(&target, &user),
                OutputFormat::Json,
                out,
            )
            .await
        }
        cli::OrganizationMembersCommand::UpdateRoles {
            target,
            user,
            roles,
        } => {
            let path = organization_member_path(&target, &user);
            client::remote(
                cp,
                ctx,
                "PUT",
                &format!("{path}/roles"),
                Some(json!({ "roles": roles })),
            )
            .await?;
            // The replacement receipt is not the member projection. Read the
            // concrete row back so callers see the roles actually stored.
            get_json(cp, ctx, &path, OutputFormat::Json, out).await
        }
    }
}

async fn group_members(
    action: cli::MembersCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    let (target, user, remove) = match &action {
        cli::MembersCommand::Add { target, user } => (target, Some(user), false),
        cli::MembersCommand::Remove { target, user } => (target, Some(user), true),
        cli::MembersCommand::List { target } => (target, None, false),
    };
    let group_id = resolve_group_id(cp, ctx, target).await?;
    let response = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/groups/{group_id}/members"),
        None,
    )
    .await?;
    let members = response
        .get("users")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| anyhow!("group membership lookup for {target:?} returned no users"))?;
    let Some(user) = user else {
        write_response(&Value::Array(members), OutputFormat::Table, &[], out)?;
        return Ok(EXIT_OK);
    };

    let user_id = resolve_api_id(cp, ctx, "users", user).await?;
    let mut user_ids = members
        .iter()
        .map(|member| {
            member
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    anyhow!("group membership for {target:?} returned a user with no id")
                })
        })
        .collect::<Result<Vec<_>>>()?;
    let before = user_ids.clone();
    if remove {
        user_ids.retain(|id| id != &user_id);
    } else if !user_ids.contains(&user_id) {
        user_ids.push(user_id);
    }
    if user_ids == before {
        write_response(&Value::Array(members), OutputFormat::Json, &[], out)?;
        return Ok(EXIT_OK);
    }
    mutate_with_body(
        cp,
        ctx,
        "PUT",
        &format!("/api/v1/groups/{group_id}/members"),
        json!({ "users": user_ids }),
        out,
    )
    .await
}

async fn resolve_token_id(cp: &dyn ControlPlane, ctx: &Context, reference: &str) -> Result<String> {
    resolve_user_token_id(cp, ctx, "me", reference).await
}

/// Name/id resolution against any listing the caller may read (`me` or,
/// with fleet authority, another user's page).
async fn resolve_user_token_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    user: &str,
    reference: &str,
) -> Result<String> {
    if reference.starts_with("ldv_") {
        bail!("token values are not accepted; use a token ID or name");
    }
    resolve_listed_id(
        cp,
        ctx,
        "tokens",
        &format!("/api/v1/users/{user}/tokens"),
        reference,
        |row| {
            row.get("id").and_then(Value::as_str) == Some(reference)
                || row.get("name").and_then(Value::as_str) == Some(reference)
        },
    )
    .await
}

async fn token_list(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    output: OutputFormat,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<i32> {
    let body = client::remote(cp, ctx, "GET", path, None).await?;
    let rows = if body.is_array() {
        body
    } else {
        body.get("items")
            .cloned()
            .ok_or_else(|| anyhow!("malformed token list response: expected an array"))?
    };
    let rows: Vec<TokenListRow> = serde_json::from_value(rows)
        .map_err(|error| anyhow!("malformed token list response: {error}"))?;
    let metadata = rows
        .into_iter()
        .map(TokenMetadata::from)
        .collect::<Vec<_>>();
    let mut default_columns = ["id", "name", "scopes", "expires_at", "last_used_at"]
        .map(str::to_owned)
        .to_vec();
    if metadata
        .iter()
        .any(|row| row.username.as_ref().is_some_and(|name| !name.is_empty()))
    {
        default_columns.splice(1..1, ["username".to_owned()]);
    }
    if metadata.iter().any(|row| !row.allowed_resources.is_empty()) {
        default_columns.push("allowed_resources".to_owned());
    }
    let body = serde_json::to_value(metadata)?;
    let columns = if columns.is_empty() {
        &default_columns
    } else {
        columns
    };
    write_response(&body, output, columns, out)?;
    Ok(EXIT_OK)
}

async fn get_json(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    output: OutputFormat,
    out: &mut dyn Write,
) -> Result<i32> {
    get_json_columns(cp, ctx, path, output, &[], out).await
}

async fn get_json_columns(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    output: OutputFormat,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<i32> {
    let body = client::remote(cp, ctx, "GET", path, None).await?;
    write_response(&body, output, columns, out)?;
    Ok(EXIT_OK)
}

async fn provisioner_organization(
    cp: &dyn ControlPlane,
    ctx: &Context,
    organization: Option<&str>,
) -> Result<Option<String>> {
    match organization.or(ctx.organization.as_deref()) {
        Some(organization) => Ok(Some(
            resolve_api_id(cp, ctx, "organizations", organization).await?,
        )),
        None => Ok(None),
    }
}

fn provisioner_query_path(path: &str, filters: &[(&str, String)]) -> String {
    if filters.is_empty() {
        return path.to_owned();
    }
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in filters {
        query.append_pair(name, value);
    }
    format!("{path}?{}", query.finish())
}

async fn table_get(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    table: TableArgs,
    out: &mut dyn Write,
) -> Result<i32> {
    get_json_columns(cp, ctx, path, table.output, &table.column, out).await
}

/// User listing with an explicit principal label in table output. JSON stays
/// byte-for-byte the server projection; the label is only a presentation
/// aid for operators scanning a mixed human/machine directory.
async fn user_list(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    table: TableArgs,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut body = client::remote(cp, ctx, "GET", path, None).await?;
    if table.output == OutputFormat::Json {
        return write_response(&body, table.output, &table.column, out).map(|()| EXIT_OK);
    }
    fn label(rows: &mut [Value]) {
        for row in rows {
            let service = row
                .get("is_service_account")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            row["account_type"] =
                Value::String(if service { "service account" } else { "user" }.to_owned());
        }
    }
    if let Some(rows) = body.as_array_mut() {
        label(rows);
    } else if let Some(rows) = body.get_mut("items").and_then(Value::as_array_mut) {
        label(rows);
    }
    write_response(&body, table.output, &table.column, out).map(|()| EXIT_OK)
}

fn write_response(
    body: &Value,
    output: OutputFormat,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<()> {
    match output {
        OutputFormat::Json => writeln!(out, "{}", serde_json::to_string_pretty(body)?)?,
        OutputFormat::Table => write!(out, "{}", render_table(body, columns)?)?,
    }
    Ok(())
}

pub(crate) fn render_table(body: &Value, requested_columns: &[String]) -> Result<String> {
    let rows: Vec<&Value> = match body {
        Value::Array(rows) => rows.iter().collect(),
        Value::Object(map) => {
            if let Some(items) = map.get("items").and_then(Value::as_array) {
                items.iter().collect()
            } else if map.len() == 1
                && let Some(items) = map.values().next().and_then(Value::as_array)
            {
                items.iter().collect()
            } else {
                vec![body]
            }
        }
        _ => vec![body],
    };

    let mut columns = requested_columns.to_vec();
    if columns.is_empty() {
        let mut names = Vec::new();
        for row in &rows {
            if let Value::Object(map) = row {
                for name in map.keys() {
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
            }
        }
        names.sort();
        columns = names;
        if columns.is_empty() && !rows.is_empty() {
            columns.push("value".to_owned());
        }
    }
    if columns.is_empty() {
        return Ok(String::new());
    }

    for column in &columns {
        if column == "value" && rows.iter().any(|row| !row.is_object()) {
            continue;
        }
        if !rows
            .iter()
            .any(|row| row.as_object().is_some_and(|map| map.contains_key(column)))
            && !rows.is_empty()
        {
            bail!("unknown output column {column:?}");
        }
    }

    let headers: Vec<String> = columns.iter().map(|column| column.to_uppercase()).collect();
    let mut cells = Vec::with_capacity(rows.len());
    for row in rows {
        cells.push(
            columns
                .iter()
                .map(|column| {
                    let value = if column == "value" && !row.is_object() {
                        Some(row)
                    } else {
                        row.get(column.as_str())
                    };
                    value.map_or_else(String::new, display_cell)
                })
                .collect::<Vec<_>>(),
        );
    }

    let mut widths: Vec<usize> = headers
        .iter()
        .map(|header| header.chars().count())
        .collect();
    for row in &cells {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }

    let mut rendered = String::new();
    write_table_row(&mut rendered, &headers, &widths);
    for row in &cells {
        write_table_row(&mut rendered, row, &widths);
    }
    Ok(rendered)
}

fn write_table_row(rendered: &mut String, cells: &[String], widths: &[usize]) {
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            rendered.push_str("  ");
        }
        rendered.push_str(cell);
        if index + 1 < cells.len() {
            let padding = widths[index].saturating_sub(cell.chars().count());
            rendered.push_str(&" ".repeat(padding));
        }
    }
    rendered.push('\n');
}

fn display_cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

async fn workspace_proxy_update(
    proxy: &str,
    body: Value,
    rotation_requested: bool,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let path = format!("/api/v1/workspaceproxies/{}", encode_path_segment(proxy));
    let response = client::remote(cp, ctx, "PATCH", &path, Some(body)).await?;
    let token = response
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty());
    if rotation_requested && token.is_none() {
        bail!("workspace-proxy rotation response did not include the one-time token");
    }
    if !rotation_requested && response.get("token").is_some() {
        bail!("workspace-proxy metadata response unexpectedly included a token");
    }
    render_mutation_response(&response, "PATCH", &path, out)?;
    if token.is_some() {
        writeln!(
            err,
            "note: the regenerated token above is shown once and cannot be recovered; store it now"
        )?;
    }
    Ok(EXIT_OK)
}

async fn mutate(
    cp: &dyn ControlPlane,
    ctx: &Context,
    method: &str,
    path: &str,
    out: &mut dyn Write,
) -> Result<i32> {
    mutate_request(cp, ctx, method, path, None, out).await
}

async fn mutate_with_body(
    cp: &dyn ControlPlane,
    ctx: &Context,
    method: &str,
    path: &str,
    body: Value,
    out: &mut dyn Write,
) -> Result<i32> {
    mutate_request(cp, ctx, method, path, Some(body), out).await
}

fn render_mutation_response(
    response: &Value,
    method: &str,
    path: &str,
    out: &mut dyn Write,
) -> Result<()> {
    if response.is_null() {
        writeln!(out, "ok: {method} {path}")?;
    } else {
        write_response(response, OutputFormat::Json, &[], out)?;
    }
    Ok(())
}

async fn mutate_request(
    cp: &dyn ControlPlane,
    ctx: &Context,
    method: &str,
    path: &str,
    body: Option<Value>,
    out: &mut dyn Write,
) -> Result<i32> {
    let response = client::remote(cp, ctx, method, path, body).await?;
    render_mutation_response(&response, method, path, out)?;
    Ok(EXIT_OK)
}

fn parse_parameters(raw: &[String]) -> Result<Vec<Value>> {
    raw.iter()
        .map(|entry| {
            let (name, value) = entry
                .split_once('=')
                .ok_or_else(|| anyhow!("invalid --var {entry:?}: expected KEY=VALUE"))?;
            if name.trim().is_empty() {
                bail!("invalid --var {entry:?}: empty name");
            }
            Ok(json!({ "name": name.trim(), "value": value.trim() }))
        })
        .collect()
}

fn parse_duration_ms(raw: &str) -> Result<i64> {
    let raw = raw.trim();
    let (number, multiplier) = if let Some(number) = raw.strip_suffix("ms") {
        (number, 1_i64)
    } else if let Some(number) = raw.strip_suffix('s') {
        (number, 1_000_i64)
    } else if let Some(number) = raw.strip_suffix('m') {
        (number, 60_000_i64)
    } else if let Some(number) = raw.strip_suffix('h') {
        (number, 3_600_000_i64)
    } else if let Some(number) = raw.strip_suffix('d') {
        (number, 86_400_000_i64)
    } else {
        (raw, 1_000_i64)
    };
    let number = number.parse::<i64>().with_context(|| {
        format!("invalid duration {raw:?}: expected an integer with ms, s, m, h, or d suffix")
    })?;
    let duration = number
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow!("duration {raw:?} is too large"))?;
    if duration <= 0 {
        bail!("duration must be positive, got {raw:?}");
    }
    Ok(duration)
}

/// Read one line from an injected input stream (no `BufRead` on the trait
/// object). Confirmation answers are ASCII template names by construction.
fn read_line(input: &mut dyn std::io::Read) -> Result<String> {
    let mut line = String::new();
    let mut byte = [0u8; 1];
    loop {
        let read = input.read(&mut byte)?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(byte[0] as char);
    }
    Ok(line)
}

fn no_changes(command: &str, target: &str) -> anyhow::Error {
    anyhow!(
        "`{command}` for {target:?} has no requested changes; refusing to send an empty mutation"
    )
}

/// Ops health-listener default for `server healthcheck` with no session
/// (spec 31 F7; matches the `health.address` config default).
const DEFAULT_OPS_HEALTH_ADDRESS: &str = "127.0.0.1:9120";

/// Swap a context's URL for a probe target, keeping every other layer
/// (token, headers). The ops listener serves `/api/v1/health`
/// unauthenticated on its loopback bind; a bearer token rides only when
/// the operator supplied one globally (`--token`, `LIBREDEV_SESSION_TOKEN`).
fn probe_context(ctx: &Context, raw: &str) -> Result<Context> {
    let raw = if raw.contains("://") {
        std::borrow::Cow::Borrowed(raw)
    } else {
        std::borrow::Cow::Owned(format!("http://{raw}"))
    };
    let url = session::validate_url(&raw)?;
    let mut probe = ctx.clone();
    probe.url = Some(url);
    Ok(probe)
}

/// Probe `/api/v1/health` and print the honest verdict (spec 19 packaging).
/// Target resolution: `--health-address`, then
/// `LIBREDEV_HEALTHCHECK_ADDRESS` (the config engine's known name for
/// `health.address`, so a shared environment stays valid for
/// `libredev server`), then the session deployment URL, then the ops
/// listener default `127.0.0.1:9120` so a bare probe works inside the
/// container (spec 31 F7).
async fn server_healthcheck(
    cp: &dyn ControlPlane,
    ctx: &Context,
    env: &Env,
    health_address: Option<&str>,
    out: &mut dyn Write,
) -> Result<i32> {
    let (probe_ctx, ops_form) =
        match health_address.or_else(|| env.lookup("LIBREDEV_HEALTHCHECK_ADDRESS")) {
            Some(raw) => (probe_context(ctx, raw)?, true),
            None => match &ctx.url {
                Some(_) => (ctx.clone(), false),
                None => (probe_context(ctx, DEFAULT_OPS_HEALTH_ADDRESS)?, true),
            },
        };
    let report = match operations::fetch_health(cp, &probe_ctx).await {
        Ok(report) => report,
        // An ops-form failure names its loopback-only target so operators
        // see which address was dialed.
        Err(error) if ops_form => {
            let target = probe_ctx
                .url
                .as_ref()
                .map_or_else(String::new, std::string::ToString::to_string);
            return Err(error).with_context(|| format!("health probe of {target} failed"));
        }
        Err(error) => return Err(error),
    };
    let (ready, severity, issues) = operations::assess_healthcheck(&report)?;
    let (heading, exit) = match (ready, severity) {
        (true, operations::HealthcheckSeverity::Ok) => (
            format!("OK: server {} is ready", report.server_version),
            EXIT_OK,
        ),
        (true, operations::HealthcheckSeverity::Warning) => (
            format!(
                "WARNING: server {} is ready with warnings",
                report.server_version
            ),
            EXIT_OK,
        ),
        _ => (
            format!("UNREADY: server {} is not ready", report.server_version),
            EXIT_ERROR,
        ),
    };
    writeln!(out, "{heading}")?;
    for issue in issues {
        writeln!(out, "- {issue}")?;
    }
    Ok(exit)
}

async fn server(
    mut args: ServerArgs,
    env: &Env,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    if args.debug_options {
        // Introspection first: the source table must render even when the
        // assembled values would not pass cross-field validation.
        let resolved = server_config_loader(&args, env).resolve()?;
        write!(out, "{}", resolved.debug_options())?;
        return Ok(EXIT_OK);
    }
    match args.command.take() {
        Some(ServerCommand::CreateAdminUser {
            username,
            email,
            password,
        }) => {
            // Initial administrator creation is the public bootstrap
            // endpoint (spec 02: `users/first` folded into `POST
            // /bootstrap`); the returned session token is deliberately not
            // echoed.
            let config = server_config_loader(&args, env).load()?;
            let base = match config.access_url.clone() {
                Some(url) => url,
                None => Url::parse(&format!("http://{}/", config.http_address))
                    .context("configured http_address yields an invalid URL")?,
            };
            let mut body = json!({
                "email": &email,
                "username": &username,
                "password": &password,
            });
            if let Some(token) = &config.initial_setup.setup_token {
                body["setup_token"] = Value::String(token.reveal().to_owned());
            }
            // Bootstrap is a public first-run route. Never forward a stored
            // (or ambient) bearer while changing to its configured URL.
            let probe = Context {
                url: Some(base),
                token: None,
                token_from_store: false,
                stored_token_url: None,
                refused_stored_token: None,
                ..ctx.clone()
            };
            client::remote(cp, &probe, "POST", "/api/v1/bootstrap", Some(body)).await?;
            writeln!(out, "Created administrator {username} <{email}>")?;
            return Ok(EXIT_OK);
        }
        Some(ServerCommand::MigrationPreflightCheck(args)) => {
            // Read-only preflight (reports/migration-preflight-operator-
            // workflow.md): `run_url` is the zero-write path and must stay
            // the only thing this arm calls. It deliberately does not use
            // `server_start`, `boot::connect_pool`, `boot::assemble_with`,
            // or the startup migration path, any of which can apply
            // migrations. `Ok(0)` is a readable success, `Ok(1)` a rendered
            // typed refusal; DB/connection/output failures propagate to the
            // top-level error handler.
            let url = db_connection_url(args.pg_connection_url.as_deref(), env)?;
            let migrations = bundled_migrations().context("failed to load bundled migrations")?;
            return migration_preflight::run_url(
                &url,
                &migrations,
                env!("CARGO_PKG_VERSION"),
                out,
            )
            .await
            .map_err(anyhow::Error::new);
        }
        Some(ServerCommand::Migrate) => {
            let config = server_config_loader(&args, env).load()?;
            let url = config
                .postgres
                .url
                .as_ref()
                .map(|secret| secret.reveal().to_owned())
                .ok_or_else(|| {
                    anyhow!(
                        "server migrate needs a database URL: set postgres.url, \
                         LIBREDEV_PG_CONNECTION_URL, or pass --postgres-url"
                    )
                })?;
            return run_schema_migrations(MigrateDirection::Up, &url, out).await;
        }
        Some(ServerCommand::OidcMigration { args: raw }) => {
            // Direct-database break-glass recovery
            // (reports/oidc-issuer-migration-recovery.md): no HTTP route.
            // The module owns the safety posture: the dry run is the
            // default (its synthetic preview confirmation is discarded and
            // only the operator's literal `--confirm-issuer` reaches the
            // apply path), a `None` configured issuer still analyzes but
            // refuses every recovery, and the in-transaction site-owner
            // recheck is the durable authority. The audit rows are durable
            // `audit_logs` only (`without_exporters`); webhook fan-out is a
            // documented server-process follow-up, not a CLI safety gap.
            let config = server_config_loader(&args, env).load()?;
            let pool = libredev_server::boot::connect_pool(&config).await?;
            let configured = config.oidc.as_ref().map(|oidc| oidc.issuer.clone());
            let invocation = match oidc_migration::parse_invocation(&raw) {
                Ok(invocation) => invocation,
                // Parse refusals are usage errors: the clap tree stays a
                // thin pass-through and the hand-rolled parser names the
                // exact problem (spec 11 exit-code idiom: usage is 2).
                Err(oidc_migration::CliError::Usage(message)) => {
                    let _ = writeln!(err, "error: {message}");
                    return Ok(EXIT_USAGE);
                }
                Err(error) => return Err(error.into()),
            };
            return match oidc_migration::execute(&pool, &invocation, configured).await {
                Ok(report) => {
                    write!(out, "{report}")?;
                    Ok(EXIT_OK)
                }
                Err(oidc_migration::CliError::Usage(message)) => {
                    let _ = writeln!(err, "error: {message}");
                    Ok(EXIT_USAGE)
                }
                // Honest refusals (unverified continuity, confirmation
                // mismatch, off-config target, store rollbacks) are handled
                // errors: exit 1 with the module's remediation message.
                Err(error) => Err(error.into()),
            };
        }
        Some(ServerCommand::RotateVapidKeypair { confirm }) => {
            // The module owns the args, the exact-phrase confirmation gate
            // (non-TTY and wrong-phrase refusals), the config-supplied-key
            // refusal that happens before any database connection, the
            // rotation call, and public-only output. Nothing else to plumb.
            let config = server_config_loader(&args, env).load()?;
            return vapid_rotation::rotate_vapid_keypair(
                &vapid_rotation::RotateVapidKeyPairArgs { confirm },
                &config,
                out,
            )
            .await;
        }
        Some(ServerCommand::Healthcheck { health_address }) => {
            return server_healthcheck(cp, ctx, env, health_address.as_deref(), out).await;
        }
        None => {}
    }
    if let Some(write_path) = &args.write_config {
        let config = server_config_loader(&args, env).load()?;
        let rendered = config.to_toml_string()?;
        if write_path == Path::new("-") {
            write!(out, "{rendered}")?;
        } else {
            std::fs::write(write_path, &rendered)
                .with_context(|| format!("failed to write config to {}", write_path.display()))?;
            writeln!(out, "Wrote resolved config to {}", write_path.display())?;
        }
        return Ok(EXIT_OK);
    }
    server_start(&args, env, out, err).await
}

/// Config loader for `libredev server ...`: env (including honored legacy
/// aliases), config file, then flags, in engine precedence order.
fn server_config_loader(args: &ServerArgs, env: &Env) -> ConfigLoader {
    let mut loader = ConfigLoader::new().with_env(env.config_vars());
    if let Some(path) = args
        .config
        .config
        .clone()
        .or_else(|| env.lookup("LIBREDEV_CONFIG").map(PathBuf::from))
    {
        loader = loader.config_path(path);
    }
    loader.flags(args.to_flags())
}

/// Boot the control plane in the spec-19 packaging sequence: validated
/// config -> spec-35 root-key refusal gate -> tracing and config-warning
/// rendering -> pool -> assembly (startup migrations unless `--migrate-never`)
/// -> bind -> serve under the ctrl-C/SIGTERM drain. Errors propagate as
/// handled failures (exit 1); a completed drain maps through
/// [`server_exit_code`].
async fn server_start(
    args: &ServerArgs,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let resolved = server_config_loader(args, env).resolve_validated()?;
    let deployment = resolved.config.clone();
    guard_root_key_policy(&deployment)?;
    // Tracing installs before the pool dials so every boot line, including
    // connection failures, flows through the configured subscriber. The ops
    // seam also opens `log.file` here, so an invalid path fails before any
    // database work; the handle holds OTLP export open to process exit (spec
    // 17 section 2.4).
    let _trace = libredev_server::ops::init_tracing(&deployment)
        .map_err(|error| anyhow::anyhow!("failed to install the log subscriber: {error}"))?;
    // Config compatibility notices reach the operator twice over: as
    // stdout-adjacent stderr lines for the packaging surface (same shape as
    // the env deprecation notices in `dispatch`), and on the state so the
    // server records them through the subscriber (spec 17 section 2.5).
    for warning in &resolved.warnings {
        writeln!(err, "warning: {warning}")?;
    }
    let pool = libredev_server::boot::connect_pool(&deployment)
        .await
        .context("failed to connect the deployment database")?;
    let options = server_options_for(&deployment);
    let assembly = libredev_server::boot::assemble_with(deployment, pool, options).await?;
    for line in startup_migration_lines(assembly.migrations.as_ref()) {
        writeln!(out, "{line}")?;
    }
    let listen = primary_listen_address(&assembly.state.config);
    let listener = libredev_server::bind_listener(listen)
        .await
        .with_context(|| format!("failed to bind the control-plane listener on {listen}"))?;
    let redirect_listen = redirect_listen_address(&assembly.state.config);
    let redirect_listener = match redirect_listen {
        Some(address) => Some(
            libredev_server::bind_listener(address)
                .await
                .with_context(|| format!("failed to bind the redirect-only listener on {address}"))?,
        ),
        None => None,
    };
    let scheme = if assembly.state.config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    writeln!(
        out,
        "libredev {} is listening on {scheme}://{listen}",
        env!("CARGO_PKG_VERSION")
    )?;
    if let Some(access_url) = &assembly.state.config.access_url {
        writeln!(out, "access url: {access_url}")?;
    }
    if let Some(address) = redirect_listen {
        writeln!(out, "redirect-only listener: http://{address}")?;
    }
    writeln!(
        out,
        "health probes: http://{}/ (/healthz, /readyz)",
        assembly.state.config.health.address
    )?;
    let state = assembly.state.with_config_warnings(resolved.warnings);
    let outcome = match redirect_listener {
        Some(redirect_listener) => {
            libredev_server::serve_with_redirect_listener(state, listener, redirect_listener).await?
        }
        None => libredev_server::serve(state, listener).await?,
    };
    Ok(server_exit_code(outcome))
}

/// Spec 35 section 5.3 fail-closed gate, evaluated before any database
/// contact so a keyless deployment refuses without touching the network.
/// The refusal text is the server crate's canonical
/// [`BootError::RootKeyRequired`] message verbatim: the flag and env names
/// (`--secret-key-file`, `LIBREDEV_SECRET_KEY`, `LIBREDEV_SECRET_KEY_FILE`,
/// `--dangerous-ephemeral-auth`) cannot drift between the two surfaces.
fn guard_root_key_policy(deployment: &Deployment) -> Result<()> {
    let decision = decide_boot(
        deployment.secret_key.is_some(),
        deployment.dangerous_ephemeral_auth,
    );
    if decision == BootDecision::RefuseWithoutRootKey {
        return Err(anyhow::Error::new(BootError::RootKeyRequired));
    }
    Ok(())
}

/// Translate the deployment into server-crate knobs. Rate limiting is the
/// only limiter the config carries today (`--dangerous-disable-rate-limits`
/// drops it to zero); the metrics flag is mirrored so the ops listener
/// mount and the main listener agree (decision F7).
#[must_use]
pub fn server_options_for(deployment: &Deployment) -> ServerOptions {
    let mut options = ServerOptions {
        metrics_enable: deployment.metrics.enable,
        path_apps_enable: deployment.path_apps,
        ..ServerOptions::default()
    };
    if deployment.dangerous_disable_rate_limits {
        options.rate_limit_per_minute = 0;
    }
    options
}

/// The address the control-plane listener binds. With TLS configured and a
/// dedicated `tls.address` set, that is the primary surface (the config
/// engine remaps the legacy `--address` there, mirroring the reference),
/// otherwise `http_address`.
#[must_use]
pub fn primary_listen_address(deployment: &Deployment) -> SocketAddr {
    deployment
        .tls
        .as_ref()
        .and_then(|tls| tls.address)
        .unwrap_or(deployment.http_address)
}

/// Return the separate plain-HTTP address that should serve redirects when TLS
/// has a dedicated address. TLS without a dedicated address keeps its existing
/// single listener; binding a second socket on the same address would either
/// fail or silently change the deployment's listener contract.
#[must_use]
pub fn redirect_listen_address(deployment: &Deployment) -> Option<SocketAddr> {
    let tls = deployment.tls.as_ref()?;
    let tls_address = tls.address?;
    if tls_address == deployment.http_address {
        return None;
    }
    let redirect_enabled = tls.redirect_http_to_https || deployment.redirect_to_access_url;
    let canonical_https = deployment
        .access_url
        .as_ref()
        .is_some_and(|url| url.scheme() == "https");
    (redirect_enabled && canonical_https).then_some(deployment.http_address)
}

/// Map a completed [`ServeOutcome`] drain to the process exit code
/// (spec 11: 0 success, SIGINT cancellation 130, handled errors 1).
///
/// * `Terminate`: a service stop request (SIGTERM) drained cleanly: success.
/// * `Interrupt`: ctrl-C cancellation exits 130 without printing an error.
/// * `Programmatic`: this binary only reaches `libredev_server::serve`
///   through [`server_start`], where a signal always resolves the drain
///   first; a signal-less return means the dedicated ops listeners died,
///   and an instance that cannot answer its own probes is leaving the pool
///   in a failed state, not succeeding.
#[must_use]
pub const fn server_exit_code(outcome: ServeOutcome) -> i32 {
    match outcome {
        ServeOutcome::Terminate => EXIT_OK,
        ServeOutcome::Interrupt => EXIT_CANCELLED,
        ServeOutcome::Programmatic => EXIT_ERROR,
    }
}

/// One stdout line per startup migration outcome, mirroring the
/// `server migrate` verb. `None` means `--migrate-never`: an external
/// migration job owns schema changes (spec 19).
#[must_use]
pub fn startup_migration_lines(migrations: Option<&MigrateOutcome>) -> Vec<String> {
    match migrations {
        None => vec!["startup migrations skipped (--migrate-never)".to_owned()],
        Some(outcome) if outcome.applied.is_empty() => {
            vec!["schema is already up to date".to_owned()]
        }
        Some(outcome) => outcome
            .applied
            .iter()
            .map(|version| format!("applied {version}"))
            .collect(),
    }
}

/// Resolve a database URL for the direct migration verbs: flag first, then
/// `LIBREDEV_PG_CONNECTION_URL` (with its deprecated alias).
fn db_connection_url(explicit: Option<&str>, env: &Env) -> Result<String> {
    if let Some(url) = explicit {
        return Ok(url.to_owned());
    }
    env.lookup("LIBREDEV_PG_CONNECTION_URL")
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow!("no database URL: pass --pg-connection-url or set LIBREDEV_PG_CONNECTION_URL")
        })
}

/// `libredev migrate up|down`: run the real schema runner against one URL.
async fn db_migrate(
    direction: MigrateDirection,
    args: &MigrateDbArgs,
    env: &Env,
    out: &mut dyn Write,
) -> Result<i32> {
    let url = db_connection_url(args.pg_connection_url.as_deref(), env)?;
    run_schema_migrations(direction, &url, out).await
}

/// Drive `libredev-db`'s directional migration runner with the bundled
/// migrations and print one line per version. Errors (drift, forward-only
/// down SQL, unreachable database) propagate as handled failures.
async fn run_schema_migrations(
    direction: MigrateDirection,
    url: &str,
    out: &mut dyn Write,
) -> Result<i32> {
    let migrations = bundled_migrations().context("failed to load bundled migrations")?;
    let pool = single_connection_pool(url).context("failed to connect to the database")?;
    let result = libredev_db::migrate(&pool, &migrations, direction).await;
    pool.close().await;
    let outcome = result.context("schema migration failed")?;
    match direction {
        MigrateDirection::Up => {
            if outcome.applied.is_empty() {
                writeln!(out, "schema is already up to date")?;
            }
            for version in &outcome.applied {
                writeln!(out, "applied {version}")?;
            }
        }
        MigrateDirection::DownToZero => {
            if outcome.reverted.is_empty() {
                writeln!(out, "schema is already at zero")?;
            }
            for version in &outcome.reverted {
                writeln!(out, "reverted {version}")?;
            }
        }
    }
    Ok(EXIT_OK)
}

// ---------------------------------------------------------------------------
// `templates push` (spec 04 upload flow: files -> template -> version -> active)
// ---------------------------------------------------------------------------

/// Fixed mtime for every archive entry (2026-01-01T00:00:00Z), so the bundle is
/// a pure function of the source tree.
const PUSH_MTIME: u64 = 1_767_225_600;
/// Entry and byte caps mirroring the control plane's archive validator.
const PUSH_MAX_ENTRIES: u64 = 2_048;
const PUSH_MAX_BYTES: u64 = 64 * 1024 * 1024;
const PUSH_MANIFEST: &str = "libredev.yaml";
/// Source extensions the control plane's archive validator accepts (spec 04).
/// Enforcing them locally turns an after-upload rejection into an instant,
/// path-pointing message.
const PUSH_ALLOWED_EXTENSIONS: &[&str] = &[
    ".tf", ".tfvars", ".tf.json", ".tpl", ".md", ".sh", ".json", ".yaml", ".yml",
];
/// Names dropped before the allowlist check, mirroring the validator.
const PUSH_IGNORED_NAMES: &[&str] = &[".git", ".terraform", ".DS_Store"];
const PUSH_VERSION_POLL: Duration = Duration::from_millis(200);
const PUSH_VERSION_TIMEOUT: Duration = Duration::from_secs(300);

/// Push one template directory: validate locally, upload a deterministic tar,
/// create the template when unknown, start a version (waiting for the import
/// job), and activate it. Every server rejection surfaces with its status,
/// message, `code`, and per-field `validations`.
#[expect(
    clippy::too_many_lines,
    reason = "one straight-line script of the spec 04 upload flow"
)]
async fn template_push(
    cp: &dyn ControlPlane,
    ctx: &Context,
    name: &str,
    variables: Vec<(String, String)>,
    directory: Option<PathBuf>,
    out: &mut dyn Write,
) -> Result<i32> {
    let source = directory.unwrap_or_else(|| PathBuf::from("."));
    if !source.is_dir() {
        bail!("template source {} is not a directory", source.display());
    }
    let mut files = Vec::new();
    collect_template_sources(&source, &source, 0, &mut files)?;
    files.sort();
    if files.is_empty() {
        bail!(
            "no template sources found under {} (allowed extensions: {})",
            source.display(),
            PUSH_ALLOWED_EXTENSIONS.join(", ")
        );
    }
    if !source.join(PUSH_MANIFEST).try_exists()? {
        writeln!(
            out,
            "warning: {} has no {PUSH_MANIFEST} manifest; the control plane accepts the \
             bundle without one, and its defaults apply",
            source.display()
        )?;
    }
    let bundle = build_template_archive(&files)?;
    let (status, file_body) = cp
        .upload_file(ctx, "/api/v1/files", "file", "template.tar", bundle)
        .await?;
    if !ok_status(status) {
        return Err(push_api_error(status, &file_body));
    }
    let file_id = file_body
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("file upload response carries no id"))?;

    // Organization-scoped name lookup (never an unscoped first match): the
    // push targets the configured/default organization only. A miss here is
    // the create-if-missing branch, and the `409` reconciliation below reruns
    // the exact same scoped lookup.
    let template_id = if let Some(id) = find_template_id(cp, ctx, name).await? {
        id
    } else {
        let mut body = json!({ "name": name, "provisioner": "terraform" });
        if let Some(organization) = ctx
            .organization
            .as_deref()
            .filter(|organization| !organization.is_empty() && !is_uuid(organization))
        {
            body["organization_name"] = Value::String(organization.to_owned());
        }
        let (status, created) = cp
            .request_full(ctx, "POST", "/api/v1/templates", Some(body))
            .await?;
        if ok_status(status) {
            created
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("template create response carries no id"))?
                .to_owned()
        } else if status == 409 {
            // A concurrent create won the race; use the row that exists now
            // in the same organization the create targeted — never another
            // organization's same-named template.
            find_template_id(cp, ctx, name).await?.ok_or_else(|| {
                anyhow!("template {name} exists but does not appear in the scoped template list")
            })?
        } else {
            return Err(push_api_error(status, &created));
        }
    };

    let mut body = json!({ "file_id": file_id });
    if !variables.is_empty() {
        let mut parameters = serde_json::Map::new();
        for (key, value) in &variables {
            parameters.insert(key.clone(), Value::String(value.clone()));
        }
        body["parameter_values"] = Value::Object(parameters);
    }
    let (status, version) = cp
        .request_full(
            ctx,
            "POST",
            &format!("/api/v1/templates/{template_id}/versions"),
            Some(body),
        )
        .await?;
    if !ok_status(status) {
        return Err(push_api_error(status, &version));
    }
    let version = wait_for_template_version(cp, ctx, &template_id, &version).await?;
    let version_id = version
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template version response carries no id"))?;
    let version_name = version
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(version_id);
    let (status, activated) = cp
        .request_full(
            ctx,
            "PUT",
            &format!("/api/v1/templates/{template_id}/versions/active"),
            Some(json!({ "version_id": version_id })),
        )
        .await?;
    if !ok_status(status) {
        return Err(push_api_error(status, &activated));
    }
    writeln!(
        out,
        "pushed template {name} version {version_name} and made it active"
    )?;
    Ok(EXIT_OK)
}

/// Walk the source tree collecting allowlisted files. Symlinks are refused,
/// ignored names dropped, and only paths under `root` are ever produced, so an
/// upload cannot escape the directory the user pointed at.
fn collect_template_sources(
    root: &Path,
    directory: &Path,
    depth: u32,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if depth > 32 {
        bail!(
            "template source tree below {} is deeper than 32 levels",
            root.display()
        );
    }
    let mut entries = std::fs::read_dir(directory)
        .with_context(|| format!("cannot read template source {}", directory.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if relative.is_empty()
            || relative.split('/').any(|segment| segment == "..")
            || relative.starts_with('/')
        {
            bail!("template source {relative:?} escapes {}", root.display());
        }
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if PUSH_IGNORED_NAMES.contains(&file_name.as_ref()) || file_name.contains(".tfstate") {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("cannot stat template source {relative}"))?;
        if metadata.file_type().is_symlink() {
            bail!(
                "template source {relative} is a symlink; push refuses links so the \
                 uploaded bundle matches what was reviewed locally"
            );
        }
        if metadata.is_dir() {
            collect_template_sources(root, &path, depth + 1, files)?;
            continue;
        }
        if !PUSH_ALLOWED_EXTENSIONS
            .iter()
            .any(|extension| file_name.ends_with(extension))
        {
            bail!(
                "template source file {relative} is not allowlisted for upload \
                 (allowed extensions: {})",
                PUSH_ALLOWED_EXTENSIONS.join(", ")
            );
        }
        if files.len() as u64 >= PUSH_MAX_ENTRIES {
            bail!("template source tree exceeds the {PUSH_MAX_ENTRIES}-file upload limit");
        }
        files.push((relative, path));
    }
    Ok(())
}

/// Assemble a deterministic uncompressed tar: entries in sorted relative-path
/// order with fixed ownership, mode, and mtime. The control plane's validator
/// reads raw tars directly, so no compression layer is added.
fn build_template_archive(files: &[(String, PathBuf)]) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut total = 0_u64;
    for (relative, path) in files {
        let data = std::fs::read(path)
            .with_context(|| format!("cannot read template source {relative}"))?;
        total += data.len() as u64;
        if total > PUSH_MAX_BYTES {
            bail!("template source tree exceeds the {PUSH_MAX_BYTES}-byte upload limit");
        }
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header
            .set_path(relative)
            .with_context(|| format!("cannot archive template source {relative}"))?;
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(PUSH_MTIME);
        header.set_uid(0);
        header.set_gid(0);
        header.set_cksum();
        builder
            .append(&header, data.as_slice())
            .with_context(|| format!("cannot archive template source {relative}"))?;
    }
    Ok(builder.into_inner()?)
}

/// Poll the version record until its import job settles. A version is only
/// activated after `succeeded`; anything else exits non-zero with the job
/// state, since the version record carries no error text of its own.
async fn wait_for_template_version(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template_id: &str,
    first: &Value,
) -> Result<Value> {
    let version_id = first
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template version response carries no id"))?;
    let version_name = first
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(version_id);
    let deadline = tokio::time::Instant::now() + PUSH_VERSION_TIMEOUT;
    let mut record = first.clone();
    loop {
        let status = record
            .get("job_status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        match status {
            "succeeded" => return Ok(record),
            "pending" | "running" | "canceling" => {}
            other => bail!(
                "template version {version_name} import ended {other} (import job {}); \
                 the version was not activated",
                record
                    .get("import_job_id")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            ),
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "template version {version_name} import is still {status} after {}s; the \
                 version was not activated",
                PUSH_VERSION_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(PUSH_VERSION_POLL).await;
        record = client::remote(
            cp,
            ctx,
            "GET",
            &format!("/api/v1/templates/{template_id}/versions/{version_id}"),
            None,
        )
        .await?;
    }
}

/// HTTP success band check for `u16` status codes.
fn ok_status(status: u16) -> bool {
    (200..=299).contains(&status)
}

/// Render a control-plane failure envelope with every field the CLI can act
/// on, so server-side validation messages survive transport to the terminal.
fn push_api_error(status: u16, body: &Value) -> anyhow::Error {
    use std::fmt::Write as _;

    let message = body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("template push request failed");
    let mut rendered = format!("template push failed: HTTP {status}: {message}");
    if let Some(detail) = body.get("detail").and_then(Value::as_str)
        && !detail.is_empty()
    {
        let _ = write!(rendered, " ({detail})");
    }
    if let Some(code) = body.get("code").and_then(Value::as_str)
        && !code.is_empty()
    {
        let _ = write!(rendered, " [{code}]");
    }
    if let Some(validations) = body.get("validations").and_then(Value::as_array) {
        for field in validations {
            let name = field
                .get("field")
                .and_then(Value::as_str)
                .unwrap_or("request");
            let detail = field
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("invalid value");
            let _ = write!(rendered, "\n  {name}: {detail}");
        }
    }
    anyhow!(rendered)
}

/// Parse repeatable `KEY=VALUE` flags into an ordered key list.
fn parse_kvs(raw: &[String], flag: &str) -> Result<Vec<(String, String)>> {
    raw.iter()
        .map(|entry| {
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| anyhow!("invalid {flag} {entry:?}: expected KEY=VALUE"))?;
            if key.trim().is_empty() {
                bail!("invalid {flag} {entry:?}: empty key");
            }
            Ok((key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// `provisioner daemon` (spec 06 session loop via libredev-provisionerd)
// ---------------------------------------------------------------------------

/// Everything `provisioner daemon` takes from argv, with `LIBREDEV_*`
/// environment fallbacks resolved in [`provisioner_daemon`].
struct DaemonFlags {
    server_url: Option<String>,
    token_stdin: bool,
    name: Option<String>,
    provisioners: Vec<String>,
    organization: Option<String>,
    tags: Option<String>,
    health_address: Option<String>,
}

/// Session credentials provisionerd accepts, checked shape-first before any
/// discovery, bind, or dial so a malformed token fails instantly: a
/// server-issued provisioner token (`ldv_pr_...`) or user session token
/// (`ldv_at_...`) in `<prefix><id12>_<secret43>` form (base62 id, base64url
/// secret; mirrors the server's `authn::tokens::parse`).
fn looks_like_provisioner_token(raw: &str) -> bool {
    [TOKEN_PREFIX, "ldv_at_"].iter().any(|prefix| {
        raw.strip_prefix(*prefix).is_some_and(|rest| {
            rest.split_once('_').is_some_and(|(id, secret)| {
                id.len() == 12
                    && secret.len() == 43
                    && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    && secret
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            })
        })
    })
}

/// Organization resolution for `provisioner daemon`: `--organization`
/// wins over `LIBREDEV_ORGANIZATION`; a value that is present but blank is
/// a refusal, never a silent omission, because a PSK daemon without a
/// declared organization is rejected by the control plane on every claim
/// (spec 06 "Auth handshake").
///
/// # Errors
///
/// Returns an error when the resolved value is present but blank.
pub fn resolve_daemon_organization(explicit: Option<&str>, env: &Env) -> Result<Option<String>> {
    let Some(raw) = explicit
        .map(str::to_owned)
        .or_else(|| env.lookup("LIBREDEV_ORGANIZATION").map(str::to_owned))
    else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!(
            "the provisioner daemon organization is empty: pass --organization <NAME|ID> \
             or set LIBREDEV_ORGANIZATION"
        );
    }
    Ok(Some(trimmed.to_owned()))
}

/// Resolve the `libredev/libredev` provider bundle for the bridge (the
/// `with_provider` seam; spec 20 section 5.4). Search order:
/// `LIBREDEV_PROVIDER_BIN`, then the provider installed next to this
/// executable (the provisioner-capable image ships
/// `terraform-provider-libredev` beside `/usr/local/bin/libredev` for
/// exactly this lookup). The version is `LIBREDEV_PROVIDER_VERSION`,
/// defaulting to this build's version, which is the version the workspace
/// built the provider at. Package hashes stay empty on purpose: the mirror
/// serves the raw binary, and `OpenTofu` installs it unauthenticated and
/// records its locally computed checksum itself (the golden-path mirror
/// shape; see `ProviderBundle::hashes`).
fn provider_bundle(env: &Env) -> Result<ProviderBundle> {
    let name = if cfg!(windows) {
        "terraform-provider-libredev.exe"
    } else {
        "terraform-provider-libredev"
    };
    let binary = env
        .lookup("LIBREDEV_PROVIDER_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .map(|exe| exe.with_file_name(name))
                .filter(|path| path.is_file())
        });
    let Some(binary) = binary else {
        bail!(
            "no {name} bundle to serve with: the control-plane image ships neither \
             OpenTofu nor the provider; run the provisioner-capable image (Dockerfile \
             target `provisionerd`) or set LIBREDEV_PROVIDER_BIN to a built provider binary"
        );
    };
    if !binary.is_file() {
        bail!("LIBREDEV_PROVIDER_BIN {} is not a file", binary.display());
    }
    let version = env
        .lookup("LIBREDEV_PROVIDER_VERSION")
        .map_or_else(|| env!("CARGO_PKG_VERSION").to_owned(), str::to_owned);
    if !is_valid_version(&version) {
        bail!("LIBREDEV_PROVIDER_VERSION {version:?} is not a usable provider version");
    }
    let extra_mirror_dir = env
        .lookup("LIBREDEV_PROVIDER_MIRROR_DIR")
        .map(PathBuf::from);
    if let Some(dir) = &extra_mirror_dir
        && !dir.is_dir()
    {
        bail!(
            "LIBREDEV_PROVIDER_MIRROR_DIR {} is not a directory",
            dir.display()
        );
    }
    Ok(ProviderBundle {
        version,
        binary_source: binary,
        hashes: Vec::new(),
        extra_mirror_dir,
    })
}

/// Serve the local Terraform/OpenTofu CLI as a provisioner daemon until ctrl-c.
async fn provisioner_daemon(env: &Env, flags: DaemonFlags, err: &mut dyn Write) -> Result<i32> {
    let server_url = flags.server_url.ok_or_else(|| {
        anyhow!(
            "provisioner daemon needs --server-url <URL> (the control plane's provisionerd \
             gRPC address: https:// in production, grpc:// or http:// on loopback for \
             development)"
        )
    })?;
    let mut token = String::new();
    if flags.token_stdin {
        // Blocking read is fine: nothing else runs before the daemon connects.
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("cannot read the provisioner token from stdin")?;
        line.trim_end_matches(['\r', '\n']).clone_into(&mut token);
    }
    if token.is_empty() {
        token = env
            .lookup("LIBREDEV_PROVISIONER_PSK")
            .map(str::to_owned)
            .or_else(|| {
                env.lookup("LIBREDEV_PROVISIONER_PSK_FILE")
                    .and_then(|path| std::fs::read_to_string(path).ok())
                    .map(|secret| secret.trim().to_owned())
            })
            .unwrap_or_default();
    }
    if token.is_empty() {
        bail!(
            "the provisioner token is read from stdin only: pipe it with --token-stdin \
             or set LIBREDEV_PROVISIONER_PSK (a token on argv is visible to every local \
             process, so there is no --token flag)"
        );
    }
    if !looks_like_provisioner_token(&token) {
        bail!(
            "the provisioner token is malformed: expected `{TOKEN_PREFIX}<id12>_<secret43>` \
             (a server-issued provisioner token, or the deployment PSK in the same form)"
        );
    }
    let organization = resolve_daemon_organization(flags.organization.as_deref(), env)?;

    let mut cfg = DaemonConfig::new(
        server_url.clone(),
        token,
        flags.name.unwrap_or_else(|| "provisioner".to_owned()),
    );
    cfg.organization = organization;
    if !flags.provisioners.is_empty() {
        cfg.provisioners = flags.provisioners;
    }
    if let Some(raw) = &flags.tags {
        cfg.tags = parse_tags(raw).map_err(|error| anyhow!("invalid --tags {raw:?}: {error}"))?;
    }
    let health_address = flags
        .health_address
        .or_else(|| {
            env.lookup("LIBREDEV_PROVISIONER_HEALTHCHECK_ADDRESS")
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "127.0.0.1:9122".to_owned());

    let bridge = TerraformBridge::discover(None).await.context(
        "no supported Terraform/OpenTofu CLI to serve with (install `tofu` or set \
         LIBREDEV_TOFU_BIN)",
    )?;
    let bundle = provider_bundle(env)?;
    let bridge = bridge.with_provider(bundle.clone());
    start_daemon_liveness(&health_address, err)?;
    writeln!(
        err,
        "provisioner daemon {} serving {server_url} (provisioners: {})",
        cfg.name,
        cfg.provisioners.join(","),
    )?;
    writeln!(
        err,
        "provider bundle {} installed as libredev/libredev v{}",
        bundle.binary_source.display(),
        bundle.version,
    )?;

    let cancel = CancelToken::new();
    let backend: std::sync::Arc<dyn ProvisionerBackend> = std::sync::Arc::new(bridge);
    let running = run_daemon(cfg, backend, cancel.clone());
    tokio::pin!(running);
    tokio::select! {
        result = &mut running => result
            .map(|()| EXIT_OK)
            .map_err(|error| anyhow!("provisioner daemon stopped: {error}")),
        signal = tokio::signal::ctrl_c() => {
            signal.context("cannot listen for ctrl-c")?;
            cancel.cancel();
            match tokio::time::timeout(Duration::from_secs(60), &mut running).await {
                Ok(result) => result
                    .map(|()| EXIT_OK)
                    .map_err(|error| anyhow!("provisioner daemon stopped: {error}")),
                Err(_) => Ok(EXIT_CANCELLED),
            }
        }
    }
}

/// Answer plain HTTP 200 on the health address while the process lives.
/// provisionerd speaks gRPC only and defines no HTTP surface, so
/// `LIBREDEV_PROVISIONER_HEALTHCHECK_ADDRESS` would otherwise bind nothing;
/// this is process liveness, not session health.
fn start_daemon_liveness(address: &str, err: &mut dyn Write) -> Result<()> {
    let listener = std::net::TcpListener::bind(address)
        .with_context(|| format!("cannot bind the daemon health address {address}"))?;
    writeln!(err, "liveness listening on http://{address}")?;
    std::thread::spawn(move || {
        use std::io::Write as _;

        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\
                  connection: close\r\n\r\nok",
            );
        }
    });
    Ok(())
}

fn pending(feature: &str) -> anyhow::Error {
    anyhow!("`{feature}` is not implemented in this build")
}

fn blocked(feature: &str, capability: &str) -> anyhow::Error {
    anyhow!("`{feature}` is not implemented in this build: {capability}")
}

fn unavailable(feature: &str) -> anyhow::Error {
    anyhow!("`{feature}` is not implemented: the control-plane API does not define this operation")
}

/// Build the browser handoff page for an interactive CLI login. The
/// deployment's path prefix is preserved (`https://host/deploy` hands off at
/// `https://host/deploy/cli-auth`), matching how the API base is joined.
pub(crate) fn cli_auth_url(base: &Url) -> Url {
    let mut url = base.clone();
    let prefix = url.path().trim_end_matches('/').to_owned();
    url.set_path(&format!("{prefix}/cli-auth"));
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn browser_command(url: &Url) -> std::process::Command {
    #[cfg(target_os = "macos")]
    {
        let mut command = std::process::Command::new("open");
        command.arg(url.as_str());
        command
    }
    #[cfg(target_os = "windows")]
    {
        let mut command = std::process::Command::new("cmd");
        command.args(["/C", "start", "", url.as_str()]);
        command
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(url.as_str());
        command
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = url;
        std::process::Command::new("false")
    }
}

fn open_browser(url: &Url, no_open: bool, out: &mut dyn Write) -> Result<()> {
    if !no_open
        && let Ok(status) = browser_command(url).status()
        && status.success()
    {
        writeln!(out, "Your browser has been opened to visit:\n\n\t{url}\n")?;
        return Ok(());
    }
    writeln!(out, "Open the following in your browser:\n\n\t{url}\n")?;
    Ok(())
}

/// `libredev login`: validate the token against the deployment, then persist
/// `session`, `url`, and `organization` files. Interactive login hands off to
/// `/cli-auth` and reads the pasted token without echoing it.
async fn login(
    args: LoginArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    let raw = args
        .url
        .as_deref()
        .map(str::to_owned)
        .or_else(|| ctx.url.as_ref().map(Url::to_string));
    let Some(raw) = raw else {
        bail!("no deployment URL: pass it as an argument or via --url");
    };
    let url = validate_url(&raw)?;
    // A positional login URL is not visible to `Context::resolve`. Do not
    // accidentally probe the new deployment with the old session's bearer;
    // only an explicitly supplied token may cross that boundary.
    let stored_token_matches = ctx
        .stored_token_url
        .as_ref()
        .is_some_and(|stored_url| stored_url == &url);
    let reusable_token = args.token.clone().or_else(|| {
        if ctx.token_from_store && !stored_token_matches {
            None
        } else {
            ctx.token.clone()
        }
    });
    let token = if let Some(token) = reusable_token {
        token
    } else {
        let auth_url = cli_auth_url(&url);
        open_browser(&auth_url, ctx.no_open, out)?;
        let token = rpassword::prompt_password("Paste your token here: ")
            .context("could not read the token; pass --token instead")?;
        let token = token.trim().to_owned();
        if token.is_empty() {
            bail!("the pasted token was empty");
        }
        token
    };
    let probe = Context {
        url: Some(url.clone()),
        token: Some(token.clone()),
        // The probe token was either explicitly supplied or verified to
        // belong to this URL above; it is not an ambient stored credential.
        token_from_store: false,
        stored_token_url: None,
        refused_stored_token: None,
        ..ctx.clone()
    };
    let me = client::whoami(cp, &probe).await?;
    ctx.store.save_url(&url)?;
    ctx.store.save_token(&token)?;
    let organization = me
        .organization
        .clone()
        .or_else(|| ctx.organization.clone())
        .unwrap_or_else(|| "default".to_owned());
    ctx.store.save_organization(&organization)?;
    writeln!(
        out,
        "Logged in as {} to {url} (organization: {organization})",
        me.username
    )?;
    Ok(EXIT_OK)
}

// ---- `libredev debug` — administrative profile diagnostics -----------------
//
// The profile workflow rides the typed SDK (`libredev_client::profiling`),
// the same precedent the secrets bulk-import path uses: one client, no
// second HTTP layer. The server owns every bound (allowlist, duration
// window, single-flight, archive ceiling); this command parses the request
// shape, refuses obviously-bad input locally, and writes the raw bytes it
// gets back without re-encoding them.

async fn debug_command(
    args: cli::DebugArgs,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    match args.action {
        cli::DebugCommand::Profile(profile) => debug_profile(profile, ctx, out, err).await,
    }
}

async fn debug_profile(
    args: cli::DebugProfileArgs,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let client = profile_client(ctx)?;
    if args.list {
        let catalog = client
            .profile_catalog()
            .await
            .map_err(|error| anyhow!("{}", profile_failure_text(&error)))?;
        if args.json {
            let rendered = serde_json::to_string_pretty(&catalog)?;
            writeln!(out, "{rendered}")?;
        } else {
            write!(out, "{}", render_profile_catalog(&catalog))?;
        }
        return Ok(EXIT_OK);
    }
    let (kind, duration_ms) = profile_selection(&args)?;
    let options = duration_ms.map_or_else(
        libredev_client::types::profiling::ProfileCollectionOptions::new,
        |ms| libredev_client::types::profiling::ProfileCollectionOptions::new().with_duration_ms(ms),
    );
    let archive = client
        .collect_profile(kind, &options)
        .await
        .map_err(|error| anyhow!("{}", profile_failure_text(&error)))?;
    if archive.is_empty() {
        bail!(
            "the deployment served an empty {} archive; nothing was written",
            profile_kind_name(kind)
        );
    }
    // `-` keeps stdout byte-pure: the archive goes to stdout, the summary
    // to stderr, so `--file - | gunzip` stays parseable.
    let destination = args
        .file
        .clone()
        .unwrap_or_else(|| PathBuf::from(libredev_client::types::profiling::profile_archive_filename(kind)));
    let rendered_target = if destination == Path::new("-") {
        out.write_all(&archive.bytes)?;
        "stdout".to_owned()
    } else {
        std::fs::write(&destination, &archive.bytes)
            .with_context(|| format!("cannot write profile archive to {}", destination.display()))?;
        destination.display().to_string()
    };
    let summary = format!(
        "Collected {} profile ({} bytes) to {rendered_target}",
        profile_kind_name(kind),
        archive.len(),
    );
    if destination == Path::new("-") {
        let _ = writeln!(err, "{summary}");
    } else {
        writeln!(out, "{summary}")?;
    }
    Ok(EXIT_OK)
}

/// Build the bearer SDK client from the resolved CLI context. Credentials
/// never appear in rendered output anywhere on this path (the SDK redacts
/// its own debug/error shapes). Since gate 118 this is the gate-117 seam
/// itself: `debug profile` dials with the ONE reviewed `--client-tls-ca-file`
/// `Arc` from `Context::resolve`, exactly like every other typed command.
fn profile_client(ctx: &Context) -> Result<libredev_client::Client> {
    client::typed_client(ctx)
}

/// Resolve the positional profile and `--duration` into the request. All
/// refusals here are local shape errors; the server stays the authority on
/// every semantic bound.
fn profile_selection(
    args: &cli::DebugProfileArgs,
) -> Result<(libredev_client::types::profiling::ProfileKind, Option<i64>)> {
    use libredev_client::types::profiling::{MAX_PROFILE_DURATION_MS, ProfileKind};
    let raw = args
        .profile
        .as_deref()
        .ok_or_else(|| anyhow!("name a profile (cpu, wall, heap, alloc) or pass --list"))?;
    let kind = ProfileKind::from_wire(raw).ok_or_else(|| {
        let go_hint = matches!(
            raw,
            "goroutine" | "block" | "mutex" | "threadcreate" | "trace" | "expvar" | "cmdline"
        )
        .then_some(" (Go runtime pprof families are not exposed by libredev servers)")
        .unwrap_or_default();
        anyhow!("unknown profile {raw:?}{go_hint}; the allow-list is cpu, wall, heap, alloc")
    })?;
    if let Some(duration) = args.duration.as_deref() {
        let ms = parse_profile_duration_ms(duration)?;
        if !kind.supports_duration() {
            bail!(
                "the {raw} profile is a point-in-time snapshot; drop --duration",
            );
        }
        if ms > MAX_PROFILE_DURATION_MS {
            bail!("--duration must not exceed {MAX_PROFILE_DURATION_MS} ms (the server ceiling)");
        }
        return Ok((kind, Some(ms)));
    }
    Ok((kind, None))
}

/// Parse `15s` / `500ms` style windows (same shape the `ping`/`speedtest`
/// duration flags accept).
fn parse_profile_duration_ms(raw: &str) -> Result<i64> {
    let raw = raw.trim();
    let (number, multiplier): (&str, i64) =
        if let Some(number) = raw.strip_suffix("ms") {
            (number, 1)
        } else if let Some(number) = raw.strip_suffix('s') {
            (number, 1_000)
        } else {
            bail!("--duration must be a duration like 15s or 500ms, got {raw:?}");
        };
    let value: i64 = number
        .trim()
        .parse()
        .with_context(|| format!("invalid duration {raw:?}"))?;
    let ms = value
        .checked_mul(multiplier)
        .with_context(|| format!("duration {raw:?} overflows"))?;
    if ms <= 0 {
        bail!("--duration must be positive, got {raw:?}");
    }
    Ok(ms)
}

/// Wire name of a resolved kind (the CLI only ever holds allow-listed
/// kinds, so the fallback is unreachable in practice).
fn profile_kind_name(kind: libredev_client::types::profiling::ProfileKind) -> &'static str {
    kind.wire_name().unwrap_or("unknown")
}

/// One-line human catalog rendering: backend state first (a disabled
/// profiler must be obvious), then limits, then the allow-list.
fn render_profile_catalog(catalog: &libredev_client::types::profiling::ProfileCatalog) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    let _ = writeln!(
        text,
        "profiler backend: {}",
        if catalog.profiler_enabled {
            "enabled"
        } else {
            "disabled (collections answer UNAVAILABLE)"
        }
    );
    let _ = writeln!(
        text,
        "duration window: default {} ms, maximum {} ms",
        catalog.default_duration_ms, catalog.max_duration_ms
    );
    let _ = writeln!(text, "archive ceiling: {} bytes", catalog.max_archive_bytes);
    for profile in &catalog.profiles {
        let timed = if profile.supports_duration {
            "timed (--duration applies)"
        } else {
            "snapshot (no duration)"
        };
        let _ = writeln!(
            text,
            "  {:<6} {timed}; {}",
            profile_kind_name(profile.kind),
            profile.description
        );
    }
    text
}

/// Render a client failure for stderr: the spec 17 envelope already
/// carries message/code/request-id (never any credential); the hint maps
/// the status to the operator's next step.
fn profile_failure_text(error: &libredev_client::Error) -> String {
    let hint = match error {
        libredev_client::Error::Api { status, .. } => match *status {
            401 => " (log in with a principal holding the deployment grant)",
            403 => " (catalog reads need the deployment read grant; collections need the update grant)",
            409 => " (only one collection runs at a time; retry after it finishes)",
            413 => " (the archive exceeded the server ceiling; nothing was truncated)",
            503 => " (no profiler backend is enabled on this deployment, or a drain is in progress)",
            _ => "",
        },
        _ => "",
    };
    format!("{error}{hint}")
}

// ---- `libredev experiments` — effective static experiment state ----------
//
// Thin dispatch glue over the gate 84 helpers (`reports/static-experiments-
// effective-state.md`): the rendering and both decode paths live in
// [`experiments`], and the wire contract is the existing additive
// `GET /buildinfo` content — no new server route. Missing or malformed
// effective state is a decode error (exit 1), never a synthetic default,
// and the SDK's closed deserializer refuses unknown experiment keys.

async fn experiments_command(
    args: &cli::ExperimentsArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    input: &mut dyn std::io::Read,
    out: &mut dyn Write,
) -> Result<i32> {
    let state = match &args.bundle {
        Some(path) => {
            let raw = if path == Path::new("-") {
                let mut text = String::new();
                input
                    .read_to_string(&mut text)
                    .context("cannot read the support bundle from stdin")?;
                text
            } else {
                std::fs::read_to_string(path).with_context(|| {
                    format!("cannot read support bundle {}", path.display())
                })?
            };
            let bundle: Value = serde_json::from_str(&raw).with_context(|| {
                format!("support bundle {} is not valid JSON", path.display())
            })?;
            experiments::from_support_bundle(&bundle)
                .context("the support bundle carries no valid effective experiment state")?
        }
        None => {
            let buildinfo = client::remote(cp, ctx, "GET", "/api/v1/buildinfo", None).await?;
            experiments::from_build_info(&buildinfo)
                .context("the deployment build info carries no valid effective experiment state")?
        }
    };
    write!(out, "{}", experiments::render(&state, args.output)?)?;
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install_metadata(available: bool) -> serde_json::Value {
        let artifacts = if available {
            vec![serde_json::json!({
                "platform": "linux-x86_64",
                "os": "linux",
                "arch": "x86_64",
                "url": "/cli/1.2.3/abc123/linux-x86_64/libredev",
                "sha256": "a".repeat(64),
            })]
        } else {
            Vec::new()
        };
        serde_json::json!({
            "origin": "https://canonical.example",
            "version": "1.2.3",
            "commit": "abc123",
            "available": available,
            "reason": if available {
                serde_json::Value::Null
            } else {
                serde_json::json!("artifacts-unavailable")
            },
            "artifacts": artifacts,
            // Unknown members model a hostile response and must never be
            // retained by the CLI's closed public projection.
            "token": "INSTALL-TOKEN-NEVER-PRINT",
            "private_key": "INSTALL-PRIVATE-KEY-NEVER-PRINT",
            "private_path": "/home/private/install",
        })
    }

    async fn run_install_cli(argv: &[&str], env: &Env) -> (i32, String, String) {
        let mut full = vec!["libredev".to_owned()];
        full.extend(argv.iter().map(|argument| (*argument).to_owned()));
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(full, env, &mut out, &mut err).await;
        (
            code,
            String::from_utf8(out).expect("stdout is UTF-8"),
            String::from_utf8(err).expect("stderr is UTF-8"),
        )
    }

    fn install_env(uri: String, dir: &std::path::Path) -> Env {
        Env::default()
            .with("LIBREDEV_URL", uri)
            .with("LIBREDEV_SESSION_TOKEN", "INSTALL-SESSION-TOKEN-NEVER-PRINT")
            .with("LIBREDEV_CONFIG_DIR", dir.to_str().expect("UTF-8 config dir"))
    }

    async fn mount_install_metadata(server: &wiremock::MockServer, body: Value) {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/cli-install"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(server)
            .await;
    }

    // ---- `libredev debug profile` shape, rendering, and redaction ----

    fn profile_args(
        profile: Option<&str>,
        duration: Option<&str>,
    ) -> cli::DebugProfileArgs {
        cli::DebugProfileArgs {
            profile: profile.map(str::to_owned),
            list: false,
            duration: duration.map(str::to_owned),
            file: None,
            json: false,
        }
    }

    #[test]
    fn profile_duration_flags_parse_ms_and_seconds() {
        assert_eq!(parse_profile_duration_ms("500ms").unwrap(), 500);
        assert_eq!(parse_profile_duration_ms("15s").unwrap(), 15_000);
        assert_eq!(parse_profile_duration_ms(" 60s ").unwrap(), 60_000);
        for rejected in ["10", "abc", "1.5s", "-5s", "0s", "s", "ms", "9999999999999999999999s"] {
            assert!(
                parse_profile_duration_ms(rejected).is_err(),
                "{rejected:?} must be refused"
            );
        }
    }

    #[test]
    fn profile_selection_accepts_the_allowlist_and_flags_go_families() {
        for name in ["cpu", "wall", "heap", "alloc"] {
            let (kind, duration) = profile_selection(&profile_args(Some(name), None)).expect(name);
            assert_eq!(kind.wire_name(), Some(name));
            assert_eq!(duration, None);
        }
        let (_, duration) = profile_selection(&profile_args(Some("cpu"), Some("15s")))
            .expect("timed cpu");
        assert_eq!(duration, Some(15_000));

        let error = profile_selection(&profile_args(Some("goroutine"), None))
            .expect_err("Go families refuse locally");
        let message = error.to_string();
        assert!(message.contains("allow-list") && message.contains("Go runtime"), "{message}");

        // Snapshots refuse --duration locally before any network call.
        let error = profile_selection(&profile_args(Some("heap"), Some("5s")))
            .expect_err("heap takes no window");
        assert!(error.to_string().contains("point-in-time"), "{error}");

        // The client-side ceiling mirrors the server's so `--duration 2h`
        // refuses with the ceiling named instead of after a round trip.
        let error = profile_selection(&profile_args(Some("cpu"), Some("90s")))
            .expect_err("overflow refuses locally");
        assert!(error.to_string().contains("60000"), "{error}");

        let error = profile_selection(&profile_args(None, None)).expect_err("name or --list");
        assert!(error.to_string().contains("--list"), "{error}");
    }

    #[test]
    fn profile_catalog_rendering_leads_with_backend_state_and_limits() {
        let catalog = libredev_client::types::profiling::ProfileCatalog {
            profiler_enabled: false,
            profiles: libredev_client::types::profiling::ProfileKind::ALLOWED
                .iter()
                .map(|kind| libredev_client::types::profiling::ProfileDescriptor {
                    kind: *kind,
                    description: kind.description().to_owned(),
                    supports_duration: kind.supports_duration(),
                })
                .collect(),
            default_duration_ms: 10_000,
            max_duration_ms: 60_000,
            max_archive_bytes: 33_554_432,
        };
        let text = render_profile_catalog(&catalog);
        assert!(text.starts_with("profiler backend: disabled"), "{text}");
        assert!(text.contains("default 10000 ms, maximum 60000 ms"), "{text}");
        for name in ["cpu", "wall", "heap", "alloc"] {
            assert!(text.contains(name), "{name} missing from {text}");
        }
        assert!(text.contains("timed (--duration applies)"), "{text}");
        assert!(text.contains("snapshot (no duration)"), "{text}");
    }

    #[test]
    fn profile_failures_map_statuses_to_next_steps_without_leaking_credentials() {
        let token = "ldv_at_supersecret-value";
        let envelope = |code: libredev_client::ErrorCode, status: u16| {
            libredev_client::Error::Api {
                status,
                error: libredev_client::ApiError {
                    message: "You do not have permission to perform this action.".to_owned(),
                    detail: None,
                    validations: Vec::new(),
                    code,
                    request_id: "req-7".to_owned(),
                },
            }
        };
        let forbidden = profile_failure_text(&envelope(libredev_client::ErrorCode::Forbidden, 403));
        assert!(forbidden.contains("FORBIDDEN"), "{forbidden}");
        assert!(forbidden.contains("deployment read grant"), "{forbidden}");
        let conflict = profile_failure_text(&envelope(libredev_client::ErrorCode::Conflict, 409));
        assert!(conflict.contains("one collection"), "{conflict}");
        let unavailable =
            profile_failure_text(&envelope(libredev_client::ErrorCode::Unavailable, 503));
        assert!(unavailable.contains("profiler backend"), "{unavailable}");
        // The rendered text is the envelope plus the hint: the session
        // token never rides either.
        let rendered = format!("profile collection failed: {forbidden} (token {token})");
        assert!(rendered.contains(token), "fixture sanity");
        let cli_text = profile_failure_text(&envelope(libredev_client::ErrorCode::Forbidden, 403));
        assert!(
            !cli_text.contains("ldv_at_"),
            "the CLI error path must never echo credentials: {cli_text}"
        );
    }

    #[test]
    fn debug_profile_clap_tree_accepts_the_documented_shapes() {
        let cli = Cli::try_parse_from(["libredev", "debug", "profile", "cpu", "--duration", "5s"])
            .expect("timed collection parses");
        let Command::Debug(debug) = cli.command else {
            panic!("expected the debug group")
        };
        let cli::DebugCommand::Profile(profile) = debug.action else {
            panic!("expected profile")
        };
        assert_eq!(profile.profile.as_deref(), Some("cpu"));
        assert_eq!(profile.duration.as_deref(), Some("5s"));
        assert!(!profile.list);

        Cli::try_parse_from(["libredev", "debug", "profile", "--list", "--json"])
            .expect("catalog listing parses");
        Cli::try_parse_from(["libredev", "debug", "profile", "heap", "-f", "/tmp/heap.bin"])
            .expect("explicit file parses");
        // JSON output only exists for the catalog; --duration needs a name.
        assert!(
            Cli::try_parse_from(["libredev", "debug", "profile", "cpu", "--json"]).is_err(),
            "--json requires --list"
        );
        assert!(
            Cli::try_parse_from(["libredev", "debug", "profile", "--duration", "5s"]).is_err(),
            "--duration requires a profile name"
        );
    }

    #[test]
    fn workspace_owner_accepts_flat_and_nested_api_shapes() {
        assert_eq!(
            workspace_owner_name(&serde_json::json!({"owner_name": "alice"})),
            Some("alice")
        );
        assert_eq!(
            workspace_owner_name(&serde_json::json!({
                "owner_name": "",
                "owner": {"username": "wfairclo", "name": ""}
            })),
            Some("wfairclo")
        );
        assert_eq!(
            workspace_owner_name(&serde_json::json!({
                "owner": {"username": "", "name": "Alice"}
            })),
            Some("Alice")
        );
        assert_eq!(
            workspace_owner_name(&serde_json::json!({"owner": {}})),
            None
        );
    }

    #[test]
    fn color_policy_prefers_no_color_then_tty() {
        let env = Env::default();
        assert!(color_enabled(&env, true, false));
        let env = Env::default().with("NO_COLOR", "1");
        assert!(!color_enabled(&env, true, true));
        let env = Env::default().with("NO_COLOR", "");
        assert!(!color_enabled(&env, true, true));
        let env = Env::default();
        assert!(!color_enabled(&env, false, false));
        assert!(color_enabled(&env, false, true));
    }

    #[test]
    fn global_env_layers_parse_only_sane_values() {
        for truthy in ["1", "true", "YES", "on"] {
            assert!(parse_env_bool("X", truthy).unwrap(), "{truthy}");
        }
        for falsy in ["0", "false", "No", "off"] {
            assert!(!parse_env_bool("X", falsy).unwrap(), "{falsy}");
        }
        let error = parse_env_bool("LIBREDEV_FORCE_TTY", "perhaps")
            .expect_err("an unusable boolean must be an error, not a silence");
        assert!(error.to_string().contains("invalid LIBREDEV_FORCE_TTY"));

        assert_eq!(parse_env_count("X", "0").unwrap(), 0);
        assert_eq!(parse_env_count("X", "2").unwrap(), 2);
        assert_eq!(parse_env_count("X", "true").unwrap(), 1);
        assert_eq!(parse_env_count("X", "off").unwrap(), 0);
        let error = parse_env_count("LIBREDEV_VERBOSE", "maybe")
            .expect_err("an unusable count must be an error, not a silence");
        assert!(error.to_string().contains("invalid LIBREDEV_VERBOSE"));
        let error = parse_env_count("LIBREDEV_VERBOSE", "999")
            .expect_err("a count beyond u8 is not a verbosity level");
        assert!(error.to_string().contains("invalid LIBREDEV_VERBOSE"));
    }

    #[test]
    fn verbose_diagnostics_redact_credential_shaped_text() {
        // Query parameters naming credentials.
        assert_eq!(
            redact_secrets("/api/v1/debug?session_token=super-secret&kind=x"),
            "/api/v1/debug?session_token=[redacted]&kind=x"
        );
        // Header-style pairs and bearer values.
        assert_eq!(
            redact_secrets("authorization: Bearer dlp_some_token"),
            "authorization: Bearer [redacted]"
        );
        assert_eq!(
            redact_secrets("token: abc123, kind=template"),
            "token: [redacted], kind=template"
        );
        // URL userinfo passwords.
        assert_eq!(
            redact_secrets("https://admin:hunter2@deploy.example/api"),
            "https://admin:[redacted]@deploy.example/api"
        );
        // Ordinary diagnostic text passes through untouched.
        assert_eq!(
            redact_secrets("GET /api/v1/workspaces?limit=5"),
            "GET /api/v1/workspaces?limit=5"
        );
        assert_eq!(
            redact_secrets("https://deploy.example/api/v1/users/me"),
            "https://deploy.example/api/v1/users/me"
        );
    }

    #[test]
    fn verbose_diagnostics_never_print_the_token_value() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::default()
            .with("LIBREDEV_URL", "https://deploy.example")
            .with("LIBREDEV_SESSION_TOKEN", "dlp_super_secret_value")
            .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
        let ctx = Context::resolve(
            &cli::Cli::try_parse_from(["libredev", "whoami"]).expect("parses").global,
            &env,
        )
        .expect("resolves");
        let mut err = Vec::new();
        verbose_diagnostics(&ctx, &env, false, &mut err).expect("writes");
        let rendered = String::from_utf8(err).expect("UTF-8");
        assert!(rendered.contains("debug: deployment: https://deploy.example/"), "{rendered}");
        assert!(
            rendered.contains("session token source: environment (value not shown)"),
            "{rendered}"
        );
        assert!(!rendered.contains("dlp_super_secret_value"), "{rendered}");
    }

    #[test]
    fn cli_auth_url_preserves_the_deployment_prefix_and_drops_query_or_fragment() {
        let base = Url::parse("https://dev.example.com/base?old=query#old").unwrap();
        assert_eq!(
            cli_auth_url(&base).as_str(),
            "https://dev.example.com/base/cli-auth"
        );
    }

    #[test]
    fn header_parsing() {
        assert_eq!(
            parse_header("x-api-key = secret ").unwrap(),
            ("x-api-key".to_owned(), "secret".to_owned())
        );
        assert!(parse_header("novalue").is_err());
        assert!(parse_header("=v").is_err());
    }

    #[test]
    fn daemon_organization_precedence() {
        let env = Env::default();
        assert_eq!(resolve_daemon_organization(None, &env).unwrap(), None);
        assert_eq!(
            resolve_daemon_organization(Some("acme"), &env).unwrap(),
            Some("acme".to_owned())
        );
        let env = Env::default().with("LIBREDEV_ORGANIZATION", "from-env");
        assert_eq!(
            resolve_daemon_organization(None, &env).unwrap(),
            Some("from-env".to_owned())
        );
        assert_eq!(
            resolve_daemon_organization(Some("from-flag"), &env).unwrap(),
            Some("from-flag".to_owned())
        );
        assert_eq!(
            resolve_daemon_organization(Some("  padded  "), &env).unwrap(),
            Some("padded".to_owned())
        );
        // A present-but-blank flag never falls through to the environment:
        // a silent omission is exactly the configuration that used to loop
        // claim rejections forever.
        let error = resolve_daemon_organization(Some("  "), &env).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("--organization") && message.contains("LIBREDEV_ORGANIZATION"),
            "the refusal must name both honored channels: {message}"
        );
        let blank_env = Env::default().with("LIBREDEV_ORGANIZATION", "");
        assert!(resolve_daemon_organization(None, &blank_env).is_err());
    }

    #[test]
    fn install_help_and_clap_tree_are_unique_and_preserve_existing_verbs() {
        Cli::command_tree().debug_assert();
        let mut root = Cli::command_tree();
        let version = root.find_subcommand_mut("version").expect("version command");
        let help = version.render_long_help().to_string();
        let flattened = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for expected in [
            "--install",
            "/api/v1/cli-install",
            "/install",
            "SHA-256",
            "version/commit",
        ] {
            assert!(flattened.contains(expected), "version help missing {expected}:\n{help}");
        }
        assert_eq!(
            version
                .get_arguments()
                .filter(|argument| argument.get_long() == Some("install"))
                .count(),
            1,
            "the opt-in install flag must be registered exactly once"
        );

        let root = Cli::command_tree();
        let find = |name: &str| root.get_subcommands().find(|command| command.get_name() == name);
        assert!(find("publickey").is_some_and(|command| {
            command.get_visible_aliases().any(|alias| alias == "pubkey")
        }));
        assert!(find("prebuilds").is_some_and(|command| {
            command.get_visible_aliases().any(|alias| alias == "prebuild")
        }));
        assert!(find("external-workspaces").is_some());
        assert!(find("experiments").is_some());
        assert!(find("migrate").is_some_and(clap::Command::is_hide_set));
        assert!(find("ssh").is_some_and(clap::Command::is_hide_set));
        for flag in ["url", "token", "force-tty", "verbose", "client-tls-ca-file"] {
            assert!(
                root.get_arguments()
                    .any(|argument| argument.get_long() == Some(flag)),
                "existing global flag {flag} was changed"
            );
        }
        assert!(
            !root
                .get_arguments()
                .any(|argument| argument.get_long() == Some("access-url")),
            "installation must not duplicate the server-only access-url flag"
        );

        let server = find("server").expect("server command");
        let server_verb = |name: &str| {
            server
                .get_subcommands()
                .find(|command| command.get_name() == name)
        };
        assert!(server_verb("healthcheck").is_some_and(clap::Command::is_hide_set));
        assert!(server_verb("migrate").is_some_and(clap::Command::is_hide_set));
        for verb in [
            "migration-preflight-check",
            "oidc-migration",
            "rotate-vapid-keypair",
        ] {
            assert!(server_verb(verb).is_some(), "gate-85 verb {verb} changed");
        }
        for flag in ["access-url", "proxy-trusted-origins"] {
            assert!(
                server
                    .get_arguments()
                    .any(|argument| argument.get_long() == Some(flag)),
                "inventory-driven server flag {flag} is missing"
            );
        }
        let users = find("users").expect("users command");
        assert!(users
            .get_subcommands()
            .any(|command| command.get_name() == "oidc-claims"));
    }

    #[test]
    fn install_metadata_validation_preserves_platforms_and_drops_secrets() {
        for (os, arch, platform) in [
            ("linux", "x86_64", "linux-x86_64"),
            ("linux", "aarch64", "linux-aarch64"),
            ("macos", "x86_64", "macos-x86_64"),
            ("macos", "aarch64", "macos-aarch64"),
            ("windows", "x86_64", "windows-x86_64"),
            ("windows", "aarch64", "windows-aarch64"),
        ] {
            assert_eq!(
                normalize_install_platform(os, arch).expect("supported platform").2,
                platform
            );
        }
        assert_eq!(
            normalize_install_platform("darwin", "arm64")
                .expect("install-page aliases")
                .2,
            "macos-aarch64"
        );
        assert!(normalize_install_platform("plan9", "x86_64").is_none());
        assert!(normalize_install_platform("linux", "mips").is_none());

        let metadata: CliInstallMetadata =
            serde_json::from_value(install_metadata(true)).expect("public fixture");
        let metadata = validate_cli_install_metadata(metadata).expect("valid release");
        assert_eq!(metadata.artifacts[0].sha256, "a".repeat(64));
        let mut local = VersionJson::current();
        local.version = "0.0.0-local".to_owned();
        local.commit = None;
        let mut rendered = Vec::new();
        write_install_instructions(&mut rendered, &local, &metadata).expect("instructions");
        let rendered = String::from_utf8(rendered).expect("UTF-8 instructions");
        assert!(rendered.contains("version skew"), "{rendered}");
        let mut version = VersionJson::current();
        version.installation = Some(metadata);
        let value = serde_json::to_value(&version).expect("version JSON");
        assert!(value["installation"]["available"].as_bool().expect("available flag"));
        assert!(value.get("private_key").is_none());
        assert!(!value.to_string().contains("INSTALL-"));

        let mut bad_artifact: CliInstallMetadata =
            serde_json::from_value(install_metadata(true)).expect("public fixture");
        bad_artifact.artifacts[0].url =
            "/cli/1.2.3/abc123/linux-x86_64/../libredev".to_owned();
        let error = validate_cli_install_metadata(bad_artifact).expect_err("traversal refuses");
        assert!(!error.to_string().contains("/home/private"));

        let mut wrong_version: CliInstallMetadata =
            serde_json::from_value(install_metadata(true)).expect("public fixture");
        wrong_version.artifacts[0].url =
            "/cli/9.9.9/abc123/linux-x86_64/libredev".to_owned();
        assert!(
            validate_cli_install_metadata(wrong_version).is_err(),
            "an artifact whose version does not match the manifest must refuse"
        );

        let mut bad_origin: CliInstallMetadata =
            serde_json::from_value(install_metadata(true)).expect("public fixture");
        bad_origin.origin = Some(
            "https://user:password@canonical.example/private?token=secret".to_owned(),
        );
        let error = validate_cli_install_metadata(bad_origin).expect_err("unsafe origin refuses");
        assert!(!error.to_string().contains("password"));
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn install_metadata_validation_rejects_inconsistent_and_hostile_shapes() {
        let fixture = || {
            serde_json::from_value::<CliInstallMetadata>(install_metadata(true))
                .expect("public fixture")
        };

        let mut available_with_reason = fixture();
        available_with_reason.reason = Some("artifacts-unavailable".to_owned());
        assert!(validate_cli_install_metadata(available_with_reason).is_err());

        let mut available_without_artifacts = fixture();
        available_without_artifacts.artifacts.clear();
        assert!(validate_cli_install_metadata(available_without_artifacts).is_err());

        let mut unavailable_with_artifacts = fixture();
        unavailable_with_artifacts.available = false;
        unavailable_with_artifacts.reason = Some("artifacts-unavailable".to_owned());
        assert!(validate_cli_install_metadata(unavailable_with_artifacts).is_err());

        let mut unavailable_without_reason: CliInstallMetadata =
            serde_json::from_value(install_metadata(false)).expect("public fixture");
        unavailable_without_reason.reason = None;
        assert!(validate_cli_install_metadata(unavailable_without_reason).is_err());

        let mut dot_version = fixture();
        dot_version.version = ".".to_owned();
        assert!(validate_cli_install_metadata(dot_version).is_err());

        let mut wrong_commit = fixture();
        wrong_commit.artifacts[0].url = "/cli/1.2.3/wrong/linux-x86_64/libredev".to_owned();
        assert!(validate_cli_install_metadata(wrong_commit).is_err());

        let mut wrong_platform = fixture();
        wrong_platform.artifacts[0].platform = "linux-aarch64".to_owned();
        assert!(validate_cli_install_metadata(wrong_platform).is_err());

        let mut hostile_url = fixture();
        hostile_url.artifacts[0].url = "https://evil.example/libredev".to_owned();
        assert!(validate_cli_install_metadata(hostile_url).is_err());

        let unavailable: CliInstallMetadata =
            serde_json::from_value(install_metadata(false)).expect("public fixture");
        assert!(validate_cli_install_metadata(unavailable).is_ok());
    }

    #[test]
    fn local_version_uses_build_identity_without_install_metadata() {
        let mut version = VersionJson::current();
        version.version = "1.2.3".to_owned();
        version.commit = Some("abc123".to_owned());
        assert_eq!(local_version_line(&version), "libredev v1.2.3 (abc123)");
        version.commit = None;
        assert_eq!(local_version_line(&version), "libredev v1.2.3");
        assert!(version.installation.is_none());
    }

    #[test]
    fn verbose_identity_embeds_the_exact_version_line_and_platform() {
        let stamped = VersionJson {
            version: "1.2.3".to_owned(),
            commit: Some("abc123".to_owned()),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            installation: None,
        };
        let version_line = local_version_line(&stamped);
        assert_eq!(version_line, "libredev v1.2.3 (abc123)");
        assert_eq!(
            verbose_identity_line(&stamped),
            "libredev v1.2.3 (abc123) (linux x86_64)"
        );
        assert!(verbose_identity_line(&stamped).starts_with(version_line.as_str()));

        let development = VersionJson {
            version: "0.0.0-dev".to_owned(),
            commit: None,
            os: "darwin".to_owned(),
            arch: "arm64".to_owned(),
            installation: None,
        };
        assert_eq!(
            verbose_identity_line(&development),
            "libredev v0.0.0-dev (darwin arm64)"
        );
    }

    #[tokio::test]
    async fn install_version_uses_canonical_metadata_and_credential_free_precedence() {
        let env_server = wiremock::MockServer::start().await;
        let flag_server = wiremock::MockServer::start().await;
        let mut env_body = install_metadata(true);
        env_body["origin"] = serde_json::json!("https://env-canonical.example");
        mount_install_metadata(&env_server, env_body).await;
        mount_install_metadata(&flag_server, install_metadata(true)).await;
        let dir = tempfile::tempdir().expect("config dir");
        let env_url = env_server.uri();
        let flag_url = flag_server.uri();
        let env = install_env(env_url, dir.path());

        let (code, out, err) = run_install_cli(
            &[
                "--url",
                flag_url.as_str(),
                "--header",
                "Host=attacker.example",
                "--header",
                "Forwarded=host=attacker.example;proto=https",
                "version",
                "--install",
            ],
            &env,
        )
        .await;
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.contains("https://canonical.example/install"), "{out}");
        assert!(!out.contains("env-canonical.example"), "{out}");
        assert!(!out.contains("attacker.example"), "{out}");
        assert!(out.contains("1.2.3") && out.contains("abc123"), "{out}");
        let expected_sha = "a".repeat(64);
        assert!(out.contains(expected_sha.as_str()), "{out}");
        assert!(out.contains("SHA-256"), "{out}");
        assert!(
            out.find("Verify SHA-256").expect("checksum step")
                < out
                    .find("Only after checksum verification")
                    .expect("execution step"),
            "checksum verification must precede execution: {out}"
        );
        for marker in [
            "INSTALL-TOKEN-NEVER-PRINT",
            "INSTALL-PRIVATE-KEY-NEVER-PRINT",
            "/home/private/install",
            "INSTALL-SESSION-TOKEN-NEVER-PRINT",
        ] {
            assert!(!out.contains(marker) && !err.contains(marker), "leaked {marker}");
        }

        let requests = flag_server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert!(request.headers.get("authorization").is_none());
        assert!(request.headers.get("forwarded").is_none());
        assert!(request.headers.get("x-forwarded-host").is_none());
        assert_ne!(
            request
                .headers
                .get("host")
                .and_then(|value| value.to_str().ok()),
            Some("attacker.example")
        );
        assert!(
            env_server.received_requests().await.expect("requests").is_empty(),
            "the flag URL must win over LIBREDEV_URL"
        );

        let (code, out, err) = run_install_cli(&["version", "--install"], &env).await;
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.contains("https://env-canonical.example/install"), "{out}");
        assert_eq!(
            env_server.received_requests().await.expect("requests").len(),
            1,
            "the environment URL is used when no flag is present"
        );
    }

    #[tokio::test]
    async fn install_version_reports_unavailable_artifacts_without_urls_or_secrets() {
        let server = wiremock::MockServer::start().await;
        let mut body = install_metadata(false);
        body["download_url"] = serde_json::json!("https://attacker.example/cli/private");
        mount_install_metadata(&server, body).await;
        let dir = tempfile::tempdir().expect("config dir");
        let env = install_env(server.uri(), dir.path());
        let (code, out, err) = run_install_cli(&["version", "--install"], &env).await;
        assert_eq!(code, 1, "stdout: {out}; stderr: {err}");
        assert!(out.is_empty(), "unavailable install wrote stdout: {out}");
        assert!(err.contains("unavailable") && err.contains("artifacts-unavailable"), "{err}");
        for forbidden in [
            "/cli/",
            "attacker.example",
            "INSTALL-TOKEN-NEVER-PRINT",
            "INSTALL-PRIVATE-KEY-NEVER-PRINT",
            "/home/private/install",
        ] {
            assert!(!out.contains(forbidden) && !err.contains(forbidden), "leaked {forbidden}");
        }
    }

    #[test]
    fn provider_bundle_resolves_binary_and_version() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let binary = dir.path().join("terraform-provider-libredev");
        std::fs::write(&binary, b"#!/bin/sh\n").expect("write provider stand-in");
        let env = Env::default().with("LIBREDEV_PROVIDER_BIN", binary.to_str().unwrap());
        let bundle = provider_bundle(&env).expect("bundle from explicit binary");
        assert_eq!(bundle.binary_source, binary);
        assert_eq!(bundle.version, env!("CARGO_PKG_VERSION"));
        assert!(bundle.hashes.is_empty(), "mirror installs unauthenticated");
        let env = env.with("LIBREDEV_PROVIDER_VERSION", "1.2.3-rc1");
        assert_eq!(
            provider_bundle(&env).expect("explicit version").version,
            "1.2.3-rc1"
        );
        let missing = Env::default().with(
            "LIBREDEV_PROVIDER_BIN",
            dir.path().join("nowhere").to_str().unwrap(),
        );
        assert!(
            provider_bundle(&missing).is_err(),
            "a named non-file refuses"
        );
        let weird = env.with("LIBREDEV_PROVIDER_VERSION", "0. 0");
        assert!(provider_bundle(&weird).is_err(), "a blank version refuses");
    }
}
