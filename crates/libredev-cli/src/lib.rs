//! The libredev command-line interface.
//!
//! The binary is a thin wrapper over [`execute`], which drives the full clap
//! tree (spec 11) against an injectable environment and output streams so
//! tests can assert exit codes, precedence, and output shapes without
//! spawning processes or touching the real `$HOME`.

pub mod cli;
pub mod client;
pub mod configssh;
pub mod migrate;
pub mod operations;
pub mod session;
pub mod ssh;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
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
    OutputFormat, PingArgs, PortForwardArgs, ServerArgs, ServerCommand, SpeedtestArgs, TableArgs,
    TemplatesCommand, VersionsCommand, WorkspaceCommand,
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
            .or(stored.url);
        let token = global
            .token
            .clone()
            .or_else(|| env.lookup("LIBREDEV_SESSION_TOKEN").map(str::to_owned))
            .or(stored.token);
        let mut headers = Vec::new();
        for header in &global.header {
            headers.push(parse_header(header)?);
        }
        let mut proxy_headers = global.header.clone();
        if let Some(header) = env.lookup("LIBREDEV_HEADER") {
            headers.push(parse_header(header)?);
            proxy_headers.push(header.to_owned());
        }
        Ok(Self {
            url,
            token,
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
            verbose: global.verbose,
            no_open: global.no_open,
            force_tty: global.force_tty,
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

    /// Session token or a message naming every way to set one.
    ///
    /// # Errors
    ///
    /// [`anyhow`] when no layer (flag, env, session file) provided a token.
    pub fn require_token(&self) -> Result<&str> {
        self.token
            .as_deref()
            .ok_or_else(|| anyhow!("no session token: pass --token, set LIBREDEV_SESSION_TOKEN, or run `libredev login`"))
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

/// Run the CLI end-to-end with injected environment and streams. Returns the
/// process exit code (0/1/2, 130/255 reserved for signals and tunnels).
pub async fn execute<I, S>(argv: I, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> i32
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
    match Box::pin(dispatch(cli, env, out, err)).await {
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
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let code = runtime.block_on(execute(std::env::args_os(), &env, &mut out, &mut err));
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[derive(Debug, Serialize)]
struct VersionJson {
    version: &'static str,
    os: &'static str,
    arch: &'static str,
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
}

#[derive(Debug, Serialize)]
struct TokenMetadata {
    id: String,
    name: String,
    scopes: Vec<String>,
    expires_at: String,
    last_used_at: Option<String>,
}

impl From<TokenListRow> for TokenMetadata {
    fn from(row: TokenListRow) -> Self {
        Self {
            id: row.id.chars().take(5).collect(),
            name: row.name,
            scopes: row.scopes,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
        }
    }
}

fn reject_unsupported_global_flags(global: &cli::GlobalArgs) -> Result<()> {
    let unsupported = [
        (global.no_version_warning, "--no-version-warning"),
        (global.force_tty, "--force-tty"),
        (global.verbose > 0, "--verbose"),
        (
            global.disable_direct_connections,
            "--disable-direct-connections",
        ),
        (global.client_tls_ca_file.is_some(), "--client-tls-ca-file"),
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
async fn dispatch(cli: Cli, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> Result<i32> {
    reject_unsupported_global_flags(&cli.global)?;
    for notice in env.deprecation_notices() {
        writeln!(err, "warning: {notice}")?;
    }
    let ctx = Context::resolve(&cli.global, env)?;
    let cp = HttpClient::new();
    match cli.command {
        Command::Server(args) => server(*args, env, &cp, &ctx, out, err).await,
        Command::Login(args) => login(args, &cp, &ctx, out).await,
        Command::Logout => {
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
        Command::Workspace(args) => workspace(args.action, &cp, &ctx, out).await,
        Command::Templates(args) => templates(args.action, &cp, &ctx, out).await,
        Command::Ports(ports) => match ports.action {
            cli::PortsCommand::List { workspace, .. } => Err(anyhow!(
                "ports list for {workspace} is deferred: the apps model is not in v1 (spec 11)"
            )),
            cli::PortsCommand::Forward(args) => port_forward(&args),
        },
        Command::PortForward(args) => port_forward(&args),
        Command::ConfigSsh(args) => config_ssh(&args, &cp, &ctx, out).await,
        Command::Ssh(args) => Box::pin(ssh::run(&args, &cp, &ctx)).await,
        Command::Netcheck => Err(blocked(
            "netcheck",
            "the mesh connectivity report is not built in this binary",
        )),
        Command::Ping(args) => {
            let PingArgs { workspace } = args;
            Err(blocked(
                &format!("ping for {workspace}"),
                "mesh agent probes are not built in this binary",
            ))
        }
        Command::Speedtest(SpeedtestArgs { workspace }) => Err(blocked(
            &format!("speedtest for {workspace}"),
            "mesh bandwidth probes are not built in this binary",
        )),
        Command::Tokens(tokens) => match tokens.action {
            cli::TokensCommand::List {
                all,
                output,
                json: json_output,
                column,
            } => {
                if all {
                    return Err(unavailable("tokens list --all"));
                }
                token_list(
                    &cp,
                    &ctx,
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
            cli::TokensCommand::Create {
                name,
                lifetime,
                scope,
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
                mutate_with_body(&cp, &ctx, "POST", "/api/v1/users/me/tokens", body, out).await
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
            cli::TokensCommand::Revoke { token } => {
                let token = resolve_token_id(&cp, &ctx, &token).await?;
                mutate(&cp, &ctx, "DELETE", &format!("/api/v1/tokens/{token}"), out).await
            }
        },
        Command::Users(users) => match users.action {
            cli::UsersCommand::List(table) => {
                table_get(&cp, &ctx, "/api/v1/users", table, out).await
            }
            cli::UsersCommand::Create {
                username,
                email,
                password,
            } => {
                let email = email.ok_or_else(|| {
                    anyhow!("users create requires --email when no interactive prompt is available")
                })?;
                let organization_id = resolve_organization_id(&cp, &ctx).await?;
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
                set_user_status(&cp, &ctx, &username, "active", out).await
            }
            cli::UsersCommand::Suspend { username } => {
                set_user_status(&cp, &ctx, &username, "suspended", out).await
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
            cli::GroupsCommand::Create { name } => {
                let organization_id = resolve_organization_id(&cp, &ctx).await?;
                mutate_with_body(
                    &cp,
                    &ctx,
                    "POST",
                    &format!("/api/v1/organizations/{organization_id}/groups"),
                    json!({
                        "name": name,
                        "display_name": "",
                        "avatar_url": "",
                        "quota_allowance_ms": 0,
                    }),
                    out,
                )
                .await
            }
            cli::GroupsCommand::Update { name } => Err(no_changes("groups update", &name)),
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
        Command::Roles(roles) => match roles.action {
            cli::RolesCommand::List(table) => {
                table_get(&cp, &ctx, "/api/v1/roles", table, out).await
            }
            cli::RolesCommand::Show { role } => Err(unavailable(&format!("roles show for {role}"))),
            cli::RolesCommand::Create { name } => {
                Err(unavailable(&format!("roles create for {name}")))
            }
            cli::RolesCommand::Update { name } => Err(no_changes("roles update", &name)),
            cli::RolesCommand::Delete { name } => {
                Err(unavailable(&format!("roles delete for {name}")))
            }
        },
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
                mutate_with_body(
                    &cp,
                    &ctx,
                    "POST",
                    "/api/v1/permissions/check",
                    json!({ "action": action, "object": { "type": resource } }),
                    out,
                )
                .await
            }
        },
        Command::Secrets(secrets) => {
            match secrets.action {
                cli::SecretsCommand::List(table) => {
                    table_get(&cp, &ctx, "/api/v1/users/me/secrets", table, out).await
                }
                cli::SecretsCommand::Create { name, value } => {
                    let value = value.ok_or_else(|| {
                    anyhow!("secrets create requires --value when no interactive prompt is available")
                })?;
                    mutate_with_body(
                        &cp,
                        &ctx,
                        "POST",
                        "/api/v1/users/me/secrets",
                        json!({
                            "name": name,
                            "description": "",
                            "value": value,
                            "env_name": "",
                            "file_path": "",
                            "enabled": true,
                        }),
                        out,
                    )
                    .await
                }
                cli::SecretsCommand::Update { name, value } => {
                    let value = value.ok_or_else(|| {
                    anyhow!("secrets update requires --value when no interactive prompt is available")
                })?;
                    mutate_with_body(
                        &cp,
                        &ctx,
                        "PATCH",
                        &format!("/api/v1/users/me/secrets/{name}"),
                        json!({ "value": value }),
                        out,
                    )
                    .await
                }
                cli::SecretsCommand::Delete { name } => {
                    mutate(
                        &cp,
                        &ctx,
                        "DELETE",
                        &format!("/api/v1/users/me/secrets/{name}"),
                        out,
                    )
                    .await
                }
            }
        }
        Command::Notifications(notifications) => match notifications.action {
            cli::NotificationsCommand::Test { method } => {
                // The dispatch endpoint is the only notification path the
                // API defines; "test" is a dispatch flagged as a test.
                let mut body = json!({ "test": true });
                if let Some(method) = &method {
                    body["method"] = Value::String(method.clone());
                }
                client::remote(
                    &cp,
                    &ctx,
                    "POST",
                    "/api/v1/notifications/dispatch",
                    Some(body),
                )
                .await?;
                writeln!(
                    out,
                    "Requested a test notification (method: {})",
                    method.as_deref().unwrap_or("all configured")
                )?;
                Ok(EXIT_OK)
            }
            cli::NotificationsCommand::Custom { title, message } => {
                client::remote(
                    &cp,
                    &ctx,
                    "POST",
                    "/api/v1/notifications/dispatch",
                    Some(json!({ "title": &title, "body": &message })),
                )
                .await?;
                writeln!(out, "Sent notification {title:?}")?;
                Ok(EXIT_OK)
            }
        },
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
        Command::Doctor(DoctorArgs { output }) => operations::doctor(&cp, &ctx, output, out).await,
        Command::Support(args) => operations::support(&cp, &ctx, &args, args.output, out).await,
        Command::Edge(edge) => match edge.action {
            cli::EdgeCommand::Run { .. } => Err(blocked(
                "edge run",
                "the edge proxy runtime is not wired into this binary",
            )),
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
            cli::ProvisionerCommand::List(table) => {
                table_get(&cp, &ctx, "/api/v1/provisioners", table, out).await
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
            writeln!(out, "libredev v{}", env!("CARGO_PKG_VERSION"))?;
            Err(blocked(
                "update",
                "no signed self-update channel exists; install updates through the channel \
                 that provided this binary",
            ))
        }
        Command::Version(args) => {
            let version = VersionJson {
                version: env!("CARGO_PKG_VERSION"),
                os: std::env::consts::OS,
                arch: std::env::consts::ARCH,
            };
            match args.output {
                OutputFormat::Json => {
                    writeln!(out, "{}", serde_json::to_string_pretty(&version)?)?;
                }
                OutputFormat::Table => {
                    writeln!(out, "libredev v{}", version.version)?;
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

#[expect(clippy::too_many_lines, reason = "one arm per workspace verb")]
async fn workspace(
    action: WorkspaceCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    match action {
        WorkspaceCommand::List(table) => table_get(cp, ctx, "/api/v1/workspaces", table, out).await,
        WorkspaceCommand::Create {
            name,
            template,
            var,
            no_wait,
        } => {
            if !no_wait {
                return Err(pending("workspace create wait behavior"));
            }
            let name = name.ok_or_else(|| {
                anyhow!("workspace create requires a name when no interactive prompt is available")
            })?;
            let template = template.ok_or_else(|| {
                anyhow!(
                    "workspace create requires --template when no interactive prompt is available"
                )
            })?;
            let template_id = resolve_template_id(cp, ctx, &template).await?;
            mutate_with_body(
                cp,
                ctx,
                "POST",
                "/api/v1/workspaces",
                json!({
                    "name": name,
                    "template_id": template_id,
                    "parameters": parse_parameters(&var)?,
                }),
                out,
            )
            .await
        }
        WorkspaceCommand::Start { workspace, no_wait } => {
            if !no_wait {
                return Err(pending("workspace start wait behavior"));
            }
            create_build(cp, ctx, &workspace, "start", false, out).await
        }
        WorkspaceCommand::Stop { workspace } => {
            create_build(cp, ctx, &workspace, "stop", false, out).await
        }
        WorkspaceCommand::Restart { workspace } => {
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            let current = client::remote(
                cp,
                ctx,
                "GET",
                &format!("/api/v1/workspaces/{workspace_id}"),
                None,
            )
            .await?;
            recreate_workspace(cp, ctx, &workspace_id, &current, None, "restarted", out).await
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
                create_build(cp, ctx, &workspace, "delete", true, out).await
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
        WorkspaceCommand::Update { workspace } => workspace_update(cp, ctx, &workspace, out).await,
        WorkspaceCommand::Watch {
            workspace,
            interval,
        } => {
            if interval == 0 {
                bail!("workspace watch requires --interval of at least 1 second");
            }
            watch_workspace(cp, ctx, &workspace, Duration::from_secs(interval), out).await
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
        WorkspaceCommand::Logs { workspace, .. } => Err(blocked(
            &format!("workspace logs for {workspace}"),
            "build logs are served only as an SSE stream (GET /builds/{id}/logs) and this \
             client cannot consume streaming responses",
        )),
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
        WorkspaceCommand::State { workspace, action } => {
            if action == cli::StateAction::Push {
                return Err(pending("ws state push"));
            }
            // Pull reads the stored state of the workspace's latest build
            // (spec 02: GET /builds/{id}/state).
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            let latest = client::remote(
                cp,
                ctx,
                "GET",
                &format!("/api/v1/workspaces/{workspace_id}"),
                None,
            )
            .await?;
            let build_id = latest
                .get("latest_build")
                .and_then(|build| build.get("id"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    anyhow!("workspace {workspace:?} has no latest build to read state from")
                })?;
            get_json(
                cp,
                ctx,
                &format!("/api/v1/builds/{build_id}/state"),
                OutputFormat::Json,
                out,
            )
            .await
        }
        WorkspaceCommand::Schedule { workspace, hours } => {
            let workspace_id = resolve_workspace_id(cp, ctx, &workspace).await?;
            let Some(hours) = hours else {
                return get_json(
                    cp,
                    ctx,
                    &ws_path(&workspace_id, "scheduling"),
                    OutputFormat::Table,
                    out,
                )
                .await;
            };
            let duration_ms = i64::from(hours)
                .checked_mul(60 * 60 * 1000)
                .ok_or_else(|| anyhow!("schedule duration is too large"))?;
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
        WorkspaceCommand::Share {
            workspace,
            user,
            group,
            remove,
        } => Err(anyhow!(
            "workspace sharing for {workspace} is not implemented (user: {}, group: {}, remove: {remove})",
            user.as_deref().unwrap_or("-"),
            group.as_deref().unwrap_or("-"),
        )),
    }
}

fn ws_path(workspace: &str, verb: &str) -> String {
    format!("/api/v1/workspaces/{workspace}/{verb}")
}

async fn create_build(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
    transition: &str,
    orphan: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let workspace_id = resolve_workspace_id(cp, ctx, workspace).await?;
    mutate_with_body(
        cp,
        ctx,
        "POST",
        &ws_path(&workspace_id, "builds"),
        json!({
            "transition": transition,
            "rich_parameter_values": [],
            "dry_run": false,
            "orphan": orphan,
        }),
        out,
    )
    .await
}

/// How often build-following commands re-read build status; the API exposes
/// build progress as an SSE stream, which this client cannot consume.
const BUILD_POLL_INTERVAL: Duration = Duration::from_secs(3);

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

/// Recreate a workspace: stop it when the latest build left it running, wait
/// for the stop build to succeed, then submit a start build. The API gates
/// starts on a completed stop (spec 05), so the CLI enforces the order.
/// `template_version_id` pins the start to a specific version (`ws update`).
async fn recreate_workspace(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace_id: &str,
    current: &Value,
    template_version_id: Option<&str>,
    purpose: &str,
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
            Some(json!({
                "transition": "stop",
                "rich_parameter_values": [],
                "dry_run": false,
                "orphan": false,
            })),
        )
        .await?;
        writeln!(out, "Stopping workspace {name}")?;
        let stop_id = stop.get("id").and_then(Value::as_str).ok_or_else(|| {
            anyhow!("stop build for workspace {name} returned no id; refusing to guess")
        })?;
        let (status, error) = wait_for_build(cp, ctx, stop_id, BUILD_POLL_INTERVAL).await?;
        if status != "succeeded" {
            let detail = error.map_or_else(String::new, |error| format!(": {error}"));
            bail!("workspace {name} was not {purpose}: its stop build ended {status}{detail}");
        }
        writeln!(out, "Stopped workspace {name}")?;
    }
    writeln!(out, "Starting workspace {name}")?;
    let mut body = json!({
        "transition": "start",
        "rich_parameter_values": [],
        "dry_run": false,
        "orphan": false,
    });
    if let Some(version) = template_version_id {
        body["template_version_id"] = Value::String(version.to_owned());
    }
    mutate_with_body(cp, ctx, "POST", &ws_path(workspace_id, "builds"), body, out).await
}

/// `ws update`: recreate the workspace on its template's active version, or
/// report that it already runs that version.
async fn workspace_update(
    cp: &dyn ControlPlane,
    ctx: &Context,
    workspace: &str,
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
    let template_id = current
        .get("template_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("workspace lookup returned no template id"))?;
    let template = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/templates/{template_id}"),
        None,
    )
    .await?;
    let active_version = template
        .get("active_version_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("template lookup returned no active version id"))?;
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
        "updated",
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
        "organizations" | "templates" => {
            let path = format!("/api/v1/{collection}");
            resolve_listed_id(cp, ctx, collection, &path, reference, |row| {
                row.get("name").and_then(Value::as_str) == Some(reference)
            })
            .await
        }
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

pub(crate) async fn resolve_workspace_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    reference: &str,
) -> Result<String> {
    if is_uuid(reference) {
        return Ok(reference.to_owned());
    }
    resolve_listed_id(
        cp,
        ctx,
        "workspaces",
        "/api/v1/workspaces",
        reference,
        |row| {
            let Some(name) = row.get("name").and_then(Value::as_str) else {
                return false;
            };
            if name == reference {
                return true;
            }
            workspace_owner_name(row).is_some_and(|owner| reference == format!("{owner}/{name}"))
        },
    )
    .await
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
        let rows = body
            .as_array()
            .map(Vec::as_slice)
            .or_else(|| {
                body.get("items")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
            })
            .ok_or_else(|| anyhow!("malformed {collection} list response: expected items"))?;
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
    mutate_with_body(
        cp,
        ctx,
        "POST",
        &format!("/api/v1/users/{user_id}/status"),
        json!({ "status": status }),
        out,
    )
    .await
}

async fn resolve_template_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    template: &str,
) -> Result<String> {
    resolve_api_id(cp, ctx, "templates", template).await
}

async fn resolve_organization_id(cp: &dyn ControlPlane, ctx: &Context) -> Result<String> {
    resolve_api_id(
        cp,
        ctx,
        "organizations",
        ctx.organization.as_deref().unwrap_or("default"),
    )
    .await
}

fn is_uuid(value: &str) -> bool {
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
    out: &mut dyn Write,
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
        TemplatesCommand::Plan { directory, var } => {
            if !directory.join("main.tf").try_exists()? {
                bail!(
                    "{} is not a template directory: no main.tf",
                    directory.display()
                );
            }
            Err(blocked(
                &format!(
                    "templates plan for {} (variables: {})",
                    directory.display(),
                    var.join(",")
                ),
                "OpenTofu plan dry-run support is missing",
            ))
        }
        TemplatesCommand::Pull { name, destination } => Err(pending(&format!(
            "templates pull for {name} (destination: {})",
            destination
                .as_deref()
                .unwrap_or_else(|| Path::new("."))
                .display()
        ))),
        TemplatesCommand::Delete { name, yes } => {
            if !yes {
                bail!("templates delete requires --yes when no interactive prompt is available");
            }
            let template_id = resolve_template_id(cp, ctx, &name).await?;
            mutate(
                cp,
                ctx,
                "DELETE",
                &format!("/api/v1/templates/{template_id}"),
                out,
            )
            .await
        }
        TemplatesCommand::Modify { name, description } => {
            let description = description.ok_or_else(|| no_changes("templates modify", &name))?;
            let template_id = resolve_template_id(cp, ctx, &name).await?;
            mutate_with_body(
                cp,
                ctx,
                "PATCH",
                &format!("/api/v1/templates/{template_id}"),
                json!({ "description": description }),
                out,
            )
            .await
        }
        TemplatesCommand::Presets => Err(unavailable("templates presets without a template")),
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
            VersionsCommand::Promote { template, version } => Err(unavailable(&format!(
                "templates versions promote for {template} version {version}"
            ))),
        },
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

fn port_forward(args: &PortForwardArgs) -> Result<i32> {
    if args.tcp.is_empty() && args.udp.is_empty() {
        bail!("port-forward requires at least one --tcp/--udp LOCAL:REMOTE pair");
    }
    Err(pending(&format!(
        "port-forward for {} (TCP: {}, UDP: {})",
        args.workspace,
        args.tcp.join(","),
        args.udp.join(",")
    )))
}

#[expect(clippy::too_many_lines, reason = "flag translation plus write policy")]
async fn config_ssh(
    args: &ConfigSshArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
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
    let block = configssh::render_block(&block_options);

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

async fn organization_members(
    action: cli::MembersCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
) -> Result<i32> {
    match action {
        cli::MembersCommand::Add { target, user } => {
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
        cli::MembersCommand::Remove { target, user } => {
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
        cli::MembersCommand::List { target } => {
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
    let group = client::remote(cp, ctx, "GET", &format!("/api/v1/groups/{group_id}"), None).await?;
    let members = group
        .get("members")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("group lookup for {target:?} returned no members"))?;
    let Some(user) = user else {
        write_response(
            &Value::Array(members.clone()),
            OutputFormat::Table,
            &[],
            out,
        )?;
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
                .ok_or_else(|| anyhow!("group lookup for {target:?} returned a member with no id"))
        })
        .collect::<Result<Vec<_>>>()?;
    if remove {
        user_ids.retain(|id| id != &user_id);
    } else if !user_ids.contains(&user_id) {
        user_ids.push(user_id);
    }
    mutate_with_body(
        cp,
        ctx,
        "PUT",
        &format!("/api/v1/groups/{group_id}/members"),
        json!({ "user_ids": user_ids }),
        out,
    )
    .await
}

async fn resolve_token_id(cp: &dyn ControlPlane, ctx: &Context, reference: &str) -> Result<String> {
    if reference.starts_with("ldv_") {
        bail!("token values are not accepted; use a token ID or name");
    }
    resolve_listed_id(
        cp,
        ctx,
        "tokens",
        "/api/v1/users/me/tokens",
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
    output: OutputFormat,
    columns: &[String],
    out: &mut dyn Write,
) -> Result<i32> {
    let body = client::remote(cp, ctx, "GET", "/api/v1/users/me/tokens", None).await?;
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
    let body = serde_json::to_value(metadata)?;
    let default_columns = ["id", "name", "scopes", "expires_at", "last_used_at"]
        .map(str::to_owned)
        .to_vec();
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

async fn table_get(
    cp: &dyn ControlPlane,
    ctx: &Context,
    path: &str,
    table: TableArgs,
    out: &mut dyn Write,
) -> Result<i32> {
    get_json_columns(cp, ctx, path, table.output, &table.column, out).await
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

async fn mutate_request(
    cp: &dyn ControlPlane,
    ctx: &Context,
    method: &str,
    path: &str,
    body: Option<Value>,
    out: &mut dyn Write,
) -> Result<i32> {
    let response = client::remote(cp, ctx, method, path, body).await?;
    if response.is_null() {
        writeln!(out, "ok: {method} {path}")?;
    } else {
        write_response(&response, OutputFormat::Json, &[], out)?;
    }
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
            let probe = Context {
                url: Some(base),
                ..ctx.clone()
            };
            client::remote(cp, &probe, "POST", "/api/v1/bootstrap", Some(body)).await?;
            writeln!(out, "Created administrator {username} <{email}>")?;
            return Ok(EXIT_OK);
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
    guard_log_file(&deployment)?;
    // Tracing installs before the pool dials so every boot line, including
    // connection failures, flows through the configured subscriber; the
    // handle holds OTLP export open to process exit (spec 17 section 2.4).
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
    writeln!(
        out,
        "health probes: http://{}/ (/healthz, /readyz)",
        assembly.state.config.health.address
    )?;
    let state = assembly.state.with_config_warnings(resolved.warnings);
    let outcome = libredev_server::serve(state, listener).await?;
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

/// `log.file` has no writer behind it yet and fails closed rather than
/// being silently ignored. Tracing installation itself lives in the
/// server crate's ops seam ([`libredev_server::ops::init_tracing`]), which
/// also records the spec-35 boot warnings and gates OTLP export behind the
/// `otel` feature (spec 17 sections 2.4/2.8).
fn guard_log_file(deployment: &Deployment) -> Result<()> {
    if let Some(path) = &deployment.log.file {
        bail!(
            "--log-file (log.file) is not wired in this build: logs go to stderr, \
             requested file {}",
            path.display()
        );
    }
    Ok(())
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
            // A concurrent create won the race; use the row that exists now.
            find_template_id(cp, ctx, name).await?.ok_or_else(|| {
                anyhow!("template {name} exists but does not appear in the template list")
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

/// First-page name lookup with an `Option` result (create-if-missing needs the
/// negative answer; `resolve_template_id` only has the error path).
async fn find_template_id(
    cp: &dyn ControlPlane,
    ctx: &Context,
    name: &str,
) -> Result<Option<String>> {
    let body = client::remote(cp, ctx, "GET", "/api/v1/templates", None).await?;
    Ok(body
        .get("items")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|row| row.get("name").and_then(Value::as_str) == Some(name))
        })
        .and_then(|row| row.get("id").and_then(Value::as_str))
        .map(str::to_owned))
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

/// Build the browser handoff page for an interactive CLI login.
pub(crate) fn cli_auth_url(base: &Url) -> Url {
    let mut url = base.clone();
    url.set_path("/cli-auth");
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
    let token = if let Some(token) = args.token.clone().or_else(|| ctx.token.clone()) {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn cli_auth_url_uses_the_deployment_root_without_query_or_fragment() {
        let base = Url::parse("https://dev.example.com/base?old=query#old").unwrap();
        assert_eq!(
            cli_auth_url(&base).as_str(),
            "https://dev.example.com/cli-auth"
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
