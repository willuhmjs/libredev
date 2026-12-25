//! Full `libredev` clap derive tree (specs 11, 22 §3.5, 13 (c)).
//!
//! Layout follows spec 22's `libredev <group> <action>` form: ordinary
//! workspace verbs live under `workspace` (aliased `ws`), while the Coder-
//! compatible `sharing` and `state` recovery groups are also available at the
//! top level. No `license` command exists. Global flags exist on the root
//! parser with `global = true` so `ProxyCommand` invocations can repeat them
//! after the subcommand.

use std::path::PathBuf;

use clap::{
    Arg, ArgAction, ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use clap_complete::Shell;

use crate::configssh::WaitPolicy;

/// The `libredev` command line.
#[derive(Debug, Parser)]
#[command(
    name = "libredev",
    version,
    about = "libredev: self-hosted developer workspaces"
)]
pub struct Cli {
    /// Global flags accepted by every command
    #[command(flatten)]
    pub global: GlobalArgs,
    /// Command to run
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Fresh `clap::Command` for completion generation and help rendering.
    #[must_use]
    pub fn command_tree() -> clap::Command {
        <Self as CommandFactory>::command()
    }
}

/// Global flags (spec 11 "Global flags"); precedence is
/// flag > env > session file > default.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one bool per global CLI flag"
)]
#[derive(Debug, Args)]
#[command(next_help_heading = "Global Options")]
pub struct GlobalArgs {
    /// Control plane URL (falls back to `LIBREDEV_URL`, then the session file)
    #[arg(long, value_name = "URL", global = true)]
    pub url: Option<String>,
    /// Session token (falls back to `LIBREDEV_SESSION_TOKEN`, then the session
    /// file)
    #[arg(long, value_name = "TOKEN", global = true)]
    pub token: Option<String>,
    /// Session/config directory (default ~/.config/libredev)
    #[arg(long, value_name = "DIR", global = true)]
    pub global_config: Option<PathBuf>,
    /// Extra request header as KEY=VALUE (repeatable)
    #[arg(long, value_name = "KEY=VALUE", global = true)]
    pub header: Vec<String>,
    /// Command that prints extra headers, refreshed on expiry
    #[arg(long, value_name = "COMMAND", global = true)]
    pub header_command: Option<String>,
    /// Do not open a browser automatically
    #[arg(long, global = true)]
    pub no_open: bool,
    /// Suppress client/server version skew warnings
    #[arg(long, global = true)]
    pub no_version_warning: bool,
    /// Force TTY behavior (prompts, colors)
    #[arg(long, global = true)]
    pub force_tty: bool,
    /// Increase verbosity (repeatable)
    #[arg(short = 'v', long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,
    /// Do not attempt peer-to-peer workspace connections
    #[arg(long, global = true)]
    pub disable_direct_connections: bool,
    /// Custom CA bundle for control-plane TLS
    #[arg(long, value_name = "FILE", global = true)]
    pub client_tls_ca_file: Option<PathBuf>,
    /// Store session tokens in the OS keyring (reserved; file storage in v1)
    #[arg(long, global = true)]
    pub use_keyring: bool,
}

/// The command tree. Groups mirror spec 22 §3.5.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum Command {
    /// Run the libredev control plane server
    Server(Box<ServerArgs>),
    /// Authenticate against a deployment and store the session
    Login(LoginArgs),
    /// Delete the stored session token
    Logout,
    /// Show the identity and session behind the current token
    Whoami,
    /// Output the Git SSH public key the deployment authenticates with
    #[command(visible_alias = "pubkey")]
    Publickey {
        /// Rotate the keypair; requires an explicit confirmation
        #[arg(long)]
        reset: bool,
        /// Non-interactive confirmation phrase; must be exactly `rotate`
        #[arg(long, value_name = "PHRASE")]
        confirm: Option<String>,
    },
    /// Manage workspaces
    #[command(visible_alias = "ws")]
    Workspace(Box<WorkspaceArgs>),
    /// Manage workspace sharing and row-level permissions
    #[command(visible_alias = "share")]
    Sharing(SharingArgs),
    /// Read or replace a workspace's Terraform state
    State(StateArgs),
    /// Sample local CPU, memory, and filesystem usage
    Stat(StatArgs),
    /// Clone, update, and install a first-party dotfiles repository
    Dotfiles(DotfilesArgs),
    /// Author, upload, and list templates
    Templates(Box<TemplatesArgs>),
    /// List and forward workspace ports
    Ports(PortsArgs),
    /// Forward a workspace port to a local port
    #[command(visible_alias = "pf")]
    PortForward(PortForwardArgs),
    /// Write the managed block into the SSH config
    ConfigSsh(Box<ConfigSshArgs>),
    /// Connect to a workspace over SSH (used by `ProxyCommand`)
    #[command(hide = true)]
    Ssh(Box<SshArgs>),
    /// Check relay and, optionally, workspace-mesh reachability
    Netcheck(NetcheckArgs),
    /// Ping a workspace agent over the mesh
    Ping(PingArgs),
    /// Measure bandwidth to a workspace agent
    Speedtest(SpeedtestArgs),
    /// Run experimental load-test scenarios (unstable; not a stable public API)
    Loadtest(Box<libredev_loadtest::cli::LoadtestArgs>),
    /// Administrative deployment diagnostics (deployment grants required)
    Debug(DebugArgs),
    /// Manage API tokens
    Tokens(TokensArgs),
    /// Manage users
    Users(UsersArgs),
    /// Manage groups
    Groups(GroupsArgs),
    /// Manage organizations
    Organizations(OrganizationsArgs),
    /// Manage RBAC roles
    Roles(RolesArgs),
    /// Manage RBAC policies
    Policies(PoliciesArgs),
    /// Check RBAC permissions
    Permissions(PermissionsArgs),
    /// Manage vault secrets
    Secrets(SecretsArgs),
    /// Test notification methods
    Notifications(NotificationsArgs),
    /// Query the audit log
    Audit(AuditArgs),
    /// Deployment insights
    Insights(InsightsArgs),
    /// Show the deployment's effective static experiment state
    Experiments(ExperimentsArgs),
    /// Workspaces whose agents run on external machines
    ExternalWorkspaces(Box<crate::external_workspaces::ExternalWorkspacesArgs>),
    /// Manage deployment-wide prebuild reconciliation
    #[command(visible_alias = "prebuild")]
    Prebuilds(crate::prebuilds::PrebuildsArgs),
    /// Check connectivity, session, and server health (spec 17 section 2.2)
    Doctor(DoctorArgs),
    /// Print a redacted troubleshooting bundle (spec 17 section 2.5)
    Support(SupportArgs),
    /// Run an edge (workspace proxy) process
    Edge(EdgeArgs),
    /// Run and inspect provisioner daemons
    Provisioner(ProvisionerArgs),
    /// Manage self-hosted workspace proxies (relay edges serving a region)
    WorkspaceProxies(WorkspaceProxiesArgs),
    /// Import data from other deployments
    #[command(hide = true)]
    Migrate(MigrateArgs),
    /// Print the installed CLI version; use the deployment's `/install` page for updates
    Update,
    /// Print the CLI version and, optionally, deployment-local installation metadata
    Version(VersionArgs),
    /// Generate a shell completion script
    Completion(CompletionArgs),
}

/// `libredev server`: flags mirror the `libredev-config` override table
/// (names from `libredev_config::flag_names()`), so every flag reaches the
/// config engine's flag > env > file > default precedence.
#[derive(Debug)]
pub struct ServerArgs {
    /// Shared `--config` file argument from the config engine.
    pub config: libredev_config::cli::ConfigArgs,
    /// Write the resolved configuration to this file (or `-` for stdout) and
    /// exit without booting.
    pub write_config: Option<PathBuf>,
    /// Print each server option's value source (flag/env/file/default) and
    /// exit without booting (spec 11 `--debug-options`).
    pub debug_options: bool,
    /// Server subcommands.
    pub command: Option<ServerCommand>,
    flags: Vec<(String, String)>,
}

impl ServerArgs {
    /// Parsed flags as `(long-name, value)` pairs for
    /// `libredev_config::ConfigLoader::flags`. Unset flags are absent, so the
    /// engine's env/file/default layers still apply.
    #[must_use]
    pub fn to_flags(&self) -> Vec<(String, String)> {
        self.flags.clone()
    }
}

fn server_flag_aliases(flag: &str) -> &'static [&'static str] {
    match flag {
        "wildcard-access-url" => &["wildcard-domain"],
        "metrics-address" => &["prometheus-address"],
        "pg-connection-url" => &["postgres-url"],
        "postgres-conn-max-open" => &["postgres-max-open-conns"],
        "relay-server-enable" => &["relay-embedded"],
        "relay-server-region-id" => &["relay-region-id"],
        "oidc-issuer-url" => &["oidc-issuer"],
        "oidc-email-domain" => &["oidc-allowed-email-domains"],
        "proxy-trusted-origins" => &["trusted-proxies"],
        "session-duration" => &["session-token-ttl"],
        "session-absolute-max" => &["session-absolute-ttl"],
        _ => &[],
    }
}

impl Args for ServerArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let cmd = <libredev_config::cli::ConfigArgs as Args>::augment_args(cmd);
        let cmd = cmd.arg(
            Arg::new("write-config")
                .long("write-config")
                .value_name("PATH")
                .help("Write the resolved configuration and exit"),
        );
        let cmd = cmd.arg(
            Arg::new("debug-options")
                .long("debug-options")
                .action(ArgAction::SetTrue)
                .hide(true)
                .help("Print each option's value source and exit"),
        );
        let cmd = libredev_config::flag_names()
            .into_iter()
            .fold(cmd, |cmd, flag| {
                let arg = Arg::new(flag)
                    .long(flag)
                    .value_name("VALUE")
                    .action(ArgAction::Set);
                let arg = server_flag_aliases(flag)
                    .iter()
                    .fold(arg, |arg, alias| arg.visible_alias(*alias));
                cmd.arg(arg)
            });
        <ServerCommand as Subcommand>::augment_subcommands(cmd)
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for ServerArgs {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        let config =
            <libredev_config::cli::ConfigArgs as FromArgMatches>::from_arg_matches_mut(matches)?;
        let write_config = matches.get_one::<String>("write-config").map(PathBuf::from);
        let debug_options = matches.get_flag("debug-options");
        let flags = libredev_config::flag_names()
            .into_iter()
            .filter_map(|flag| {
                matches
                    .get_one::<String>(flag)
                    .map(|value| (flag.to_owned(), value.clone()))
            })
            .collect();
        let command = if matches
            .subcommand_name()
            .is_some_and(<ServerCommand as Subcommand>::has_subcommand)
        {
            Some(<ServerCommand as FromArgMatches>::from_arg_matches_mut(
                matches,
            )?)
        } else {
            None
        };
        Ok(Self {
            config,
            write_config,
            debug_options,
            command,
            flags,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        self.update_from_arg_matches_mut(&mut matches.clone())
    }

    fn update_from_arg_matches_mut(&mut self, matches: &mut ArgMatches) -> Result<(), clap::Error> {
        <libredev_config::cli::ConfigArgs as FromArgMatches>::update_from_arg_matches_mut(
            &mut self.config,
            matches,
        )?;
        if let Some(path) = matches.get_one::<String>("write-config") {
            self.write_config = Some(PathBuf::from(path));
        }
        if matches.get_flag("debug-options") {
            self.debug_options = true;
        }
        for flag in libredev_config::flag_names() {
            if let Some(value) = matches.get_one::<String>(flag) {
                if let Some((_, current)) = self.flags.iter_mut().find(|(name, _)| name == flag) {
                    value.clone_into(current);
                } else {
                    self.flags.push((flag.to_owned(), value.clone()));
                }
            }
        }
        if matches
            .subcommand_name()
            .is_some_and(<ServerCommand as Subcommand>::has_subcommand)
        {
            self.command = Some(<ServerCommand as FromArgMatches>::from_arg_matches_mut(
                matches,
            )?);
        }
        Ok(())
    }
}

/// `libredev server <subcommand>` (spec 11: `create-admin-user` user-facing;
/// `healthcheck`/`migrate` hidden packaging verbs).
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum ServerCommand {
    /// Create the initial administrator account
    CreateAdminUser {
        /// New administrator username
        #[arg(long)]
        username: String,
        /// New administrator email
        #[arg(long)]
        email: String,
        /// New administrator password
        #[arg(long)]
        password: String,
    },
    /// Probe a running server's health endpoint (packaging verb)
    #[command(hide = true)]
    Healthcheck {
        /// Probe this `HOST:PORT` or URL instead of the session deployment.
        /// Falls back to `LIBREDEV_HEALTHCHECK_ADDRESS`, then the session
        /// URL, then the ops health listener default `127.0.0.1:9120`.
        #[arg(long, value_name = "ADDRESS")]
        health_address: Option<String>,
    },
    /// Show pending database schema work without applying it (read-only
    /// preflight; refuses on dirty state, lock contention, or drift)
    MigrationPreflightCheck(MigrateDbArgs),
    /// Apply pending database migrations and exit (packaging verb)
    #[command(hide = true)]
    Migrate,
    /// Analyze / repair OIDC identity links after an issuer migration
    /// (direct-database break-glass action; there is no HTTP route)
    OidcMigration {
        /// Flags for the migration workflow (see `parse_invocation`):
        /// --from/--to/--as/--confirm-issuer/--allow-insecure-http
        #[arg(last = true, value_name = "ARGS")]
        args: Vec<String>,
    },
    /// Rotate the deployment Web Push VAPID keypair (invalidates all
    /// browser subscriptions; requires --confirm rotate)
    RotateVapidKeypair {
        /// Literal confirmation phrase; must be exactly `rotate`
        #[arg(long, value_name = "PHRASE")]
        confirm: Option<String>,
    },
}

/// `libredev login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Deployment URL (falls back to the session file or `--url`)
    pub url: Option<String>,
    /// Authenticate with an existing token instead of the browser flow
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,
}

/// `libredev workspace <action>` (spec 22: all workspace verbs live here).
#[derive(Debug, Args)]
pub struct WorkspaceArgs {
    /// Workspace action
    #[command(subcommand)]
    pub action: WorkspaceCommand,
}

/// Automatic-update policy accepted by `workspace autoupdate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WorkspaceAutoupdatePolicy {
    /// Install automatic template updates.
    Always,
    /// Never install automatic template updates.
    Never,
}

/// Workspace verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum WorkspaceCommand {
    /// List workspaces
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        table: TableArgs,
        /// Only show favorited workspaces
        #[arg(long)]
        favorites: bool,
    },
    /// Create a workspace from a template
    Create {
        /// Workspace name (defaults to `user`-prefixed prompt in a TTY)
        name: Option<String>,
        /// Template to create from
        #[arg(long, value_name = "TEMPLATE")]
        template: Option<String>,
        /// Parameter override KEY=VALUE (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Return before the first build finishes
        #[arg(long)]
        no_wait: bool,
    },
    /// Start a stopped workspace
    Start {
        /// Workspace (`owner/name`, name, or ID)
        workspace: String,
        /// Rich parameter override KEY=VALUE (repeatable); omitted values inherit
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Return before the build finishes
        #[arg(long)]
        no_wait: bool,
    },
    /// Stop a running workspace
    Stop {
        /// Workspace to stop
        workspace: String,
        /// Return before the build finishes
        #[arg(long)]
        no_wait: bool,
    },
    /// Stop and start a workspace
    Restart {
        /// Workspace to restart
        workspace: String,
        /// Rich parameter override KEY=VALUE (repeatable); omitted values inherit
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Return before the start build finishes (a required stop is still awaited)
        #[arg(long)]
        no_wait: bool,
    },
    /// Delete a workspace
    #[command(visible_alias = "rm")]
    Delete {
        /// Workspace to delete
        workspace: String,
        /// Keep a failed workspace's resources behind an orphan record
        #[arg(long)]
        orphan: bool,
        /// Skip the confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Recreate the workspace on the newest template version
    Update {
        /// Workspace to update
        workspace: String,
        /// Rich parameter override KEY=VALUE (repeatable); omitted values inherit
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Return before the start build finishes (a required stop is still awaited)
        #[arg(long)]
        no_wait: bool,
    },
    /// Follow the workspace's latest build until it settles
    Watch {
        /// Workspace to watch
        workspace: String,
        /// Seconds between status polls
        #[arg(long, value_name = "SECONDS", default_value_t = 3)]
        interval: u64,
    },
    /// Cancel the latest or selected workspace build
    Cancel {
        /// Workspace whose build to cancel
        workspace: String,
        /// Build id or build number (defaults to the latest build)
        #[arg(long)]
        build: Option<String>,
        /// Require the job to be pending or running before canceling
        #[arg(long, value_name = "STATUS")]
        expect_status: Option<String>,
    },
    /// Configure automatic template updates for a workspace
    Autoupdate {
        /// Workspace (`owner/name`, name, or ID)
        workspace: String,
        /// Policy: `always` or `never` (alternatively use `--always`/`--never`)
        #[arg(value_enum, conflicts_with_all = ["always", "never"])]
        policy: Option<WorkspaceAutoupdatePolicy>,
        /// Enable automatic updates
        #[arg(long, conflicts_with = "never")]
        always: bool,
        /// Disable automatic updates
        #[arg(long)]
        never: bool,
    },
    /// Rename a workspace
    Rename {
        /// Workspace to rename
        workspace: String,
        /// New name
        new_name: String,
    },
    /// Print the URL that opens a workspace (no browser is launched)
    Open {
        /// Workspace to open
        workspace: String,
        /// App slug or `terminal` (defaults to the workspace console URL)
        #[arg(long, value_name = "TARGET")]
        editor: Option<String>,
    },
    /// Print build logs
    Logs {
        /// Workspace whose latest build to print
        workspace: String,
        /// Keep polling new log lines until the job settles
        #[arg(long, short = 'f')]
        follow: bool,
        /// Resume strictly after this log id
        #[arg(long, default_value_t = 0)]
        after: i64,
    },
    /// Show workspace details
    Show {
        /// Workspace (defaults to your own in a TTY)
        workspace: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t)]
        output: OutputFormat,
    },
    /// Read (or push) the workspace's provisioner state
    State {
        /// Workspace whose state to read or replace
        workspace: String,
        /// Pull or push; omitted means pull. For compatibility, a file name
        /// may be supplied here instead of the explicit action.
        #[arg(value_name = "ACTION|FILE")]
        action: Option<String>,
        /// Output file for pull, or input file for push (`-` means stdin)
        file: Option<PathBuf>,
        /// Build id or build number to target (defaults to the latest build)
        #[arg(long, short = 'b', value_name = "BUILD")]
        build: Option<String>,
        /// Replace state directly instead of triggering a workspace build
        #[arg(long, short = 'n')]
        no_build: bool,
        /// Echo the workspace name when replacing state directly
        #[arg(long, value_name = "WORKSPACE")]
        confirm: Option<String>,
        /// Audit reason required when replacing state directly
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
    },
    /// Show or change the workspace autostop schedule
    Schedule {
        /// Workspace whose schedule to change
        workspace: String,
        /// Extend the autostop deadline by N hours
        #[arg(long, value_name = "HOURS")]
        hours: Option<u32>,
        /// Extend the autostop deadline by a duration (45m, 4h, 2d; the
        /// server accepts one minute through thirty days)
        #[arg(long, value_name = "DURATION")]
        extend: Option<String>,
    },
    /// Mark a workspace as a favorite
    Favorite {
        /// Workspace to favorite
        workspace: String,
    },
    /// Remove a workspace from your favorites
    Unfavorite {
        /// Workspace to unfavorite
        workspace: String,
    },
    /// Manage workspace sharing and row-level permissions
    Sharing(SharingArgs),
    /// Grant or revoke another user or group access to a workspace
    Share {
        /// Workspace to share
        workspace: String,
        /// Grant or revoke this user (repeatable; comma-separated values accepted)
        #[arg(long, value_name = "USERNAME", value_delimiter = ',')]
        user: Vec<String>,
        /// Grant or revoke this group (repeatable; comma-separated values accepted)
        #[arg(long, value_name = "GROUP", value_delimiter = ',')]
        group: Vec<String>,
        /// Actions to grant or selectively revoke (defaults to read,connect)
        #[arg(long, value_name = "ACTION", value_delimiter = ',')]
        action: Vec<String>,
        /// Revoke the grant instead of adding it
        #[arg(long)]
        remove: bool,
        #[command(flatten)]
        table: TableArgs,
    },
}

/// State transfer direction for the legacy `ws state` positional form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum StateAction {
    /// Download the state.
    #[default]
    Pull,
    /// Upload the state.
    Push,
}

/// `libredev sharing <action>` and `ws sharing <action>`.
#[derive(Debug, Args)]
pub struct SharingArgs {
    /// Sharing action
    #[command(subcommand)]
    pub action: SharingCommand,
}

/// Workspace row-level permission verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum SharingCommand {
    /// List users and groups the workspace is shared with
    #[command(visible_alias = "list")]
    Status {
        /// Workspace (`owner/name`, name, or ID)
        workspace: String,
        #[command(flatten)]
        table: TableArgs,
    },
    /// Grant workspace access to users or groups
    #[command(visible_alias = "grant")]
    Add {
        /// Workspace to share
        workspace: String,
        /// Users to grant (repeatable; comma-separated values accepted)
        #[arg(long, value_name = "USERNAME", value_delimiter = ',')]
        user: Vec<String>,
        /// Groups to grant (repeatable; comma-separated values accepted)
        #[arg(long, value_name = "GROUP", value_delimiter = ',')]
        group: Vec<String>,
        /// Actions to grant (defaults to read,connect)
        #[arg(long, value_name = "ACTION", value_delimiter = ',')]
        action: Vec<String>,
        #[command(flatten)]
        table: TableArgs,
    },
    /// Revoke workspace access from users or groups
    #[command(visible_alias = "revoke")]
    Remove {
        /// Workspace to unshare
        workspace: String,
        /// Users to revoke (repeatable; comma-separated values accepted)
        #[arg(long, value_name = "USERNAME", value_delimiter = ',')]
        user: Vec<String>,
        /// Groups to revoke (repeatable; comma-separated values accepted)
        #[arg(long, value_name = "GROUP", value_delimiter = ',')]
        group: Vec<String>,
        /// Revoke only these actions instead of the whole principal grant
        #[arg(long, value_name = "ACTION", value_delimiter = ',')]
        action: Vec<String>,
        #[command(flatten)]
        table: TableArgs,
    },
}

/// `libredev state <action>`.
#[derive(Debug, Args)]
pub struct StateArgs {
    /// State action
    #[command(subcommand)]
    pub action: StateCommand,
}

/// Raw Terraform state transfer verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum StateCommand {
    /// Pull raw state to stdout or a file
    Pull {
        /// Workspace (`owner/name`, name, or ID)
        workspace: String,
        /// Output file (`-` means stdout)
        file: Option<PathBuf>,
        /// Build id or build number to target (defaults to the latest build)
        #[arg(long, short = 'b', value_name = "BUILD")]
        build: Option<String>,
    },
    /// Push raw state from a file or stdin
    Push {
        /// Workspace (`owner/name`, name, or ID)
        workspace: String,
        /// Input file (`-` means stdin)
        file: PathBuf,
        /// Build id or build number to target (defaults to the latest build)
        #[arg(long, short = 'b', value_name = "BUILD")]
        build: Option<String>,
        /// Replace state directly instead of triggering a workspace build
        #[arg(long, short = 'n')]
        no_build: bool,
        /// Echo the workspace name when replacing state directly
        #[arg(long, value_name = "WORKSPACE")]
        confirm: Option<String>,
        /// Audit reason required when replacing state directly
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
    },
}

/// `libredev stat <metric>`.
#[derive(Debug, Args)]
pub struct StatArgs {
    /// Resource metric to sample
    #[command(subcommand)]
    pub action: StatCommand,
}

/// Local resource metrics used by agent metadata collectors.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum StatCommand {
    /// Show CPU usage in cores
    Cpu(StatCpuArgs),
    /// Show memory usage in the selected binary unit
    Mem(StatMemArgs),
    /// Show filesystem usage in the selected binary unit
    Disk(StatDiskArgs),
}

/// CPU sampling flags.
#[derive(Debug, Args)]
pub struct StatCpuArgs {
    /// Measure the host instead of the current container/cgroup
    #[arg(long)]
    pub host: bool,
    #[command(flatten)]
    pub output: StatOutputArgs,
}

/// Memory sampling flags.
#[derive(Debug, Args)]
pub struct StatMemArgs {
    /// Measure the host instead of the current container/cgroup
    #[arg(long)]
    pub host: bool,
    /// Binary unit for the scalar and JSON value
    #[arg(long, value_enum, default_value_t)]
    pub prefix: StatPrefix,
    #[command(flatten)]
    pub output: StatOutputArgs,
}

/// Filesystem sampling flags.
#[derive(Debug, Args)]
pub struct StatDiskArgs {
    /// Label the sample as host-scoped (the path still selects the filesystem)
    #[arg(long)]
    pub host: bool,
    /// Path whose containing filesystem should be sampled
    #[arg(long, value_name = "PATH", default_value = "/")]
    pub path: PathBuf,
    /// Binary unit for the scalar and JSON value
    #[arg(long, value_enum, default_value_t)]
    pub prefix: StatPrefix,
    #[command(flatten)]
    pub output: StatOutputArgs,
}

/// Binary prefixes accepted by the metadata script contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum StatPrefix {
    #[value(name = "Ki", alias = "ki")]
    Ki,
    #[value(name = "Mi", alias = "mi")]
    Mi,
    #[default]
    #[value(name = "Gi", alias = "gi")]
    Gi,
    #[value(name = "Ti", alias = "ti")]
    Ti,
}

impl StatPrefix {
    /// Canonical spelling used in JSON and help output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ki => "Ki",
            Self::Mi => "Mi",
            Self::Gi => "Gi",
            Self::Ti => "Ti",
        }
    }
}

/// Scalar output is the default for metadata collectors; JSON is optional.
#[derive(Debug, Clone, Args)]
pub struct StatOutputArgs {
    /// Output format (`table` means one stable scalar for `stat`)
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
    /// Convenience alias for `--output json`
    #[arg(long)]
    pub json: bool,
}

impl StatOutputArgs {
    /// Whether this invocation requested a JSON document.
    #[must_use]
    pub fn is_json(&self) -> bool {
        self.json || self.output == OutputFormat::Json
    }
}

/// `libredev dotfiles [REPO_URL]`.
#[derive(Debug, Args)]
pub struct DotfilesArgs {
    /// Git repository URL (or `LIBREDEV_DOTFILES_REPO`)
    pub repo_url: Option<String>,
    /// Repository directory, relative to the home directory unless absolute
    #[arg(long, value_name = "DIR", default_value = ".dotfiles")]
    pub repo_dir: PathBuf,
    /// Directory receiving dotfile symlinks (defaults to the home directory)
    #[arg(long, value_name = "DIR")]
    pub symlink_dir: Option<PathBuf>,
    /// Home directory and lifecycle-state location
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,
    /// Branch to clone or fast-forward
    #[arg(long, short = 'b', value_name = "BRANCH")]
    pub branch: Option<String>,
    /// Confirm recognized install scripts without an interactive prompt
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Print the persisted lifecycle state instead of applying a repository
    #[arg(long)]
    pub status: bool,
    #[command(flatten)]
    pub output: StatOutputArgs,
}

/// `libredev templates <action>`.
#[derive(Debug, Args)]
pub struct TemplatesArgs {
    /// Template action
    #[command(subcommand)]
    pub action: TemplatesCommand,
}

/// Template verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum TemplatesCommand {
    /// Scaffold a template in a directory
    Init {
        /// Target directory
        directory: Option<PathBuf>,
    },
    /// Register a new template with an initial version
    ///
    /// Alias of `templates push`: uploads the directory, creates the template when
    /// the control plane does not know the name, starts a version, waits for the
    /// import, and makes that version active.
    Create {
        /// Template name
        name: String,
        /// Directory containing the template source (defaults to the current
        /// directory)
        directory: Option<PathBuf>,
        /// Directory containing the template source (same as the positional argument)
        #[arg(long = "directory", value_name = "DIR")]
        directory_flag: Option<PathBuf>,
    },
    /// Create or update a template with a new version
    ///
    /// Uploads the directory as a deterministic bundle, creates the template when
    /// the control plane does not know the name, starts a version with the given
    /// parameter overrides, waits for the import to finish, and makes that version
    /// active. A `libredev.yaml` manifest in the source root is optional; pushing
    /// without one warns here. Re-running push after editing the source creates a
    /// new version.
    ///
    /// Sources must stay inside the given directory and are limited to the
    /// infrastructure source extensions the importer allowlists (.tf, .tfvars,
    /// .tf.json, .tpl, .md, .sh, .json, .yaml, .yml); VCS metadata and Terraform
    /// working state are ignored, and symlinks are refused so what is reviewed
    /// locally is what gets uploaded.
    Push {
        /// Template name
        name: String,
        /// Directory containing the template source (defaults to the current
        /// directory)
        directory: Option<PathBuf>,
        /// Parameter override KEY=VALUE (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Directory containing the template source (same as the positional argument)
        #[arg(long = "directory", value_name = "DIR")]
        directory_flag: Option<PathBuf>,
    },
    /// List templates
    #[command(visible_alias = "ls")]
    List(TableArgs),
    /// Create a new version of an existing template from this directory and
    /// dry-run it without activating the version or creating a workspace
    Plan {
        /// Template directory to plan
        directory: PathBuf,
        /// Existing template to receive the planning version (defaults to the directory name)
        #[arg(long, value_name = "TEMPLATE")]
        template: Option<String>,
        /// Parameter override KEY=VALUE (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
    },
    /// Download a template version's source
    Pull {
        /// Template to pull
        name: String,
        /// Destination directory
        destination: Option<PathBuf>,
        /// Version selector: active (default), latest, a version name, or an id
        #[arg(long, value_name = "VERSION", default_value = "active")]
        version: String,
        /// Write the original tar archive to stdout instead of extracting
        #[arg(long)]
        tar: bool,
        /// Overwrite a non-empty destination without prompting
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Delete a template
    Delete {
        /// Template to delete
        name: String,
        /// Skip the confirmation prompt
        #[arg(long, short = 'y')]
        yes: bool,
        /// Delete even while live workspaces still pin the template's
        /// versions. Existing workspaces keep working; only the template
        /// itself is removed.
        #[arg(long)]
        force: bool,
    },
    /// Modify template settings
    Modify {
        /// Template to modify
        name: String,
        /// New description
        #[arg(long)]
        description: Option<String>,
        /// Rename the template (requires the template to allow renames)
        #[arg(long, value_name = "NEW_NAME")]
        rename: Option<String>,
        /// New display name
        #[arg(long)]
        display_name: Option<String>,
        /// New icon path or URL
        #[arg(long)]
        icon: Option<String>,
        /// Mark deprecated with a message; pass an empty string to clear
        #[arg(long, value_name = "MESSAGE")]
        deprecate: Option<String>,
    },
    /// List parameter presets of a template version
    Presets {
        /// Template name or id
        template: String,
        /// List the presets of this version (name or id) instead of the
        /// template's active version
        #[arg(long, value_name = "VERSION")]
        template_version: Option<String>,
    },
    /// Inspect template versions
    Versions {
        /// Version action
        #[command(subcommand)]
        action: VersionsCommand,
    },
}

/// Template version verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum VersionsCommand {
    /// List versions of a template
    #[command(visible_alias = "ls")]
    List {
        /// Template whose versions to list
        template: String,
    },
    /// Print or follow a version's import logs
    Logs {
        /// Template whose version to inspect
        template: String,
        /// Version name or id
        version: String,
        /// Keep polling until the import settles
        #[arg(long, short = 'f')]
        follow: bool,
        /// Resume strictly after this log id
        #[arg(long, default_value_t = 0)]
        after: i64,
    },
    /// Cancel an in-flight version import
    Cancel {
        /// Template whose import to cancel
        template: String,
        /// Version name or id
        version: String,
    },
    /// Plan a published version without creating or changing a workspace
    DryRun {
        /// Template whose version to plan
        template: String,
        /// Version name or id
        version: String,
        /// Workspace name used only as plan context
        #[arg(long, default_value = "dry-run")]
        workspace_name: String,
        /// Classic variable override KEY=VALUE (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Follow dry-run logs until the job settles
        #[arg(long, short = 'f')]
        follow: bool,
    },
    /// Promote a version to current
    Promote {
        /// Template name
        template: String,
        /// Version to promote
        version: String,
    },
    /// Archive a version so it can no longer be activated
    Archive {
        /// Template whose version to archive
        template: String,
        /// Version name or id
        version: String,
    },
    /// Restore an archived version to the activatable pool
    Unarchive {
        /// Template whose version to unarchive
        template: String,
        /// Version name or id
        version: String,
    },
}

/// `libredev ports <action>`.
#[derive(Debug, Args)]
pub struct PortsArgs {
    /// Ports action
    #[command(subcommand)]
    pub action: PortsCommand,
}

/// Ports verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum PortsCommand {
    /// List forwarded ports for a workspace
    #[command(visible_alias = "ls")]
    List {
        /// Workspace whose ports to list
        workspace: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t)]
        output: OutputFormat,
    },
    /// Forward a workspace port (same as `libredev port-forward`)
    Forward(PortForwardArgs),
}

/// `libredev port-forward` / `ports forward`.
#[derive(Debug, Args)]
pub struct PortForwardArgs {
    /// Workspace whose agent port to forward
    pub workspace: String,
    /// Forward TCP [host:]LOCAL:REMOTE (repeatable; TCP only — UDP is not
    /// supported by the mesh transport, so there is deliberately no flag)
    #[arg(long = "tcp", value_name = "[HOST:]LOCAL:REMOTE")]
    pub tcp: Vec<String>,
    /// Agent name or id when the workspace has multiple root agents
    #[arg(long, value_name = "AGENT")]
    pub agent: Option<String>,
}

/// `libredev config-ssh` (spec 13 section (c)).
#[expect(
    clippy::struct_excessive_bools,
    reason = "one bool per config-ssh flag"
)]
#[derive(Debug, Args)]
pub struct ConfigSshArgs {
    /// SSH config file to manage (default ~/.ssh/config)
    #[arg(long, value_name = "FILE")]
    pub ssh_config_file: Option<PathBuf>,
    /// Absolute binary path used in `ProxyCommand` (defaults to the current
    /// executable)
    #[arg(long, value_name = "PATH")]
    pub libredev_binary_path: Option<PathBuf>,
    /// Extra `ssh_config` option KEY=VALUE for managed hosts (repeatable)
    #[arg(short = 'o', long = "ssh-option", value_name = "KEY=VALUE")]
    pub ssh_option: Vec<String>,
    /// Print the block instead of writing it
    #[arg(long, short = 'n')]
    pub dry_run: bool,
    /// Reuse the options from the block already on disk
    #[arg(long)]
    pub use_previous_options: bool,
    /// Prefix for name-based hosts (default libredev-)
    #[arg(long, value_name = "PREFIX")]
    pub ssh_host_prefix: Option<String>,
    /// DNS suffix for mesh hosts (default libredev.internal)
    #[arg(long, value_name = "SUFFIX")]
    pub hostname_suffix: Option<String>,
    /// Wait policy embedded in `ProxyCommand`
    #[arg(long, value_enum)]
    pub wait: Option<WaitPolicy>,
    /// `ProxyCommand` must not autostart stopped workspaces
    #[arg(long)]
    pub disable_autostart: bool,
    /// Emit one stanza per workspace instead of wildcard blocks
    #[arg(long)]
    pub no_wildcard: bool,
    /// Unix-only mode for `ProxyCommand` path escaping
    #[arg(long)]
    pub force_unix_filepaths: bool,
    /// Omit `ProxyCommand` lines (testing)
    #[arg(long, hide = true)]
    pub skip_proxy_command: bool,
    /// Manage the block in a separate file included by the SSH config
    #[arg(long, value_name = "FILE")]
    pub include: Option<PathBuf>,
    /// Skip the confirmation prompt
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// Hidden `libredev ssh`, the `ProxyCommand` transport.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one bool per ssh transport flag"
)]
#[derive(Debug, Args)]
pub struct SshArgs {
    /// Workspace, or `owner/name[.agent]`
    pub workspace: Option<String>,
    /// Remote command to execute
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
    /// Operate as an `OpenSSH` `ProxyCommand` over stdio
    #[arg(long)]
    pub stdio: bool,
    /// Prefix to strip from `%h`
    #[arg(long, value_name = "PREFIX")]
    pub ssh_host_prefix: Option<String>,
    /// Suffix to strip from `%h`
    #[arg(long, value_name = "SUFFIX")]
    pub hostname_suffix: Option<String>,
    /// Wait policy for agent readiness
    #[arg(long, value_enum, default_value_t)]
    pub wait: WaitPolicy,
    /// Do not autostart a stopped workspace
    #[arg(long, action = clap::ArgAction::Set, default_value_t = false)]
    pub disable_autostart: bool,
    /// Allocate a PTY
    #[arg(short = 't', long)]
    pub tty: bool,
    /// Forward the local ssh-agent
    #[arg(short = 'A', long)]
    pub forward_agent: bool,
    /// Remote forward `REMOTE:LOCAL_HOST:LOCAL_PORT` (repeatable)
    #[arg(short = 'R', long, value_name = "REMOTE:HOST:PORT")]
    pub remote_forward: Vec<String>,
    /// Set a remote environment variable KEY=VALUE (repeatable)
    #[arg(short = 'e', long, value_name = "KEY=VALUE")]
    pub env: Vec<String>,
}

/// `libredev netcheck`.
#[derive(Debug, Clone, Args)]
pub struct NetcheckArgs {
    /// Optional workspace for an authorized mesh TCP probe
    #[arg(requires = "port")]
    pub workspace: Option<String>,
    /// Agent name or id when the workspace has multiple root agents
    #[arg(long, requires = "workspace")]
    pub agent: Option<String>,
    /// Forwardable agent TCP port for the optional mesh probe
    #[arg(long, value_name = "PORT", requires = "workspace", value_parser = clap::value_parser!(u16).range(9..=65535))]
    pub port: Option<u16>,
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
    /// Timeout for each network operation
    #[arg(long, default_value = "5s", value_name = "DURATION")]
    pub timeout: String,
}

/// `libredev ping`.
#[derive(Debug, Clone, Args)]
pub struct PingArgs {
    /// Workspace agent to ping
    pub workspace: String,
    /// Agent name or id when the workspace has multiple root agents
    #[arg(long, value_name = "AGENT")]
    pub agent: Option<String>,
    /// Forwardable agent TCP port used for the tunnel probe (required)
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(9..=65535))]
    pub port: Option<u16>,
    /// Number of bounded probes
    #[arg(short = 'n', long, default_value_t = 4)]
    pub count: u32,
    /// Delay between probes
    #[arg(long, default_value = "1s", value_name = "DURATION")]
    pub interval: String,
    /// Timeout for each probe
    #[arg(short = 't', long, default_value = "5s", value_name = "DURATION")]
    pub timeout: String,
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
}

/// `libredev speedtest`.
#[derive(Debug, Clone, Args)]
pub struct SpeedtestArgs {
    /// Workspace agent to test
    pub workspace: String,
    /// Agent name or id when the workspace has multiple root agents
    #[arg(long, value_name = "AGENT")]
    pub agent: Option<String>,
    /// Forwardable TCP port running a byte-echo service (required)
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(9..=65535))]
    pub port: Option<u16>,
    /// Measurement direction
    #[arg(long, value_enum, default_value_t = SpeedDirection::Both)]
    pub direction: SpeedDirection,
    /// Maximum duration of the echo measurement
    #[arg(short = 't', long, default_value = "5s", value_name = "DURATION")]
    pub time: String,
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
}

/// Speedtest direction. Both directions use the same bounded echo
/// round trips; no third-party bandwidth service is contacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum SpeedDirection {
    /// Client-to-agent payload throughput
    Up,
    /// Agent-to-client payload throughput
    Down,
    /// Report both payload directions
    #[default]
    Both,
}

/// `libredev debug`. Administrative diagnostic verbs; every action runs
/// against the deployment's authorized `/debug/*` surface (the server
/// gates each with the deployment-resource grant).
#[derive(Debug, Args)]
pub struct DebugArgs {
    /// Debug action
    #[command(subcommand)]
    pub action: DebugCommand,
}

/// Debug verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum DebugCommand {
    /// Collect a runtime profile archive from the deployment
    Profile(DebugProfileArgs),
}

/// `libredev debug profile`: bounded runtime profile collection through
/// `GET /api/v1/debug/profile`. The server bounds the window (10 s
/// default, 60 s maximum) and the archive size; this command only parses
/// the request shape and writes the raw bytes it gets back.
#[derive(Debug, Clone, Args)]
pub struct DebugProfileArgs {
    /// Profile name (`cpu`, `wall`, `heap`, or `alloc`); omit with `--list`
    pub profile: Option<String>,
    /// List the profiles the server allows, with its limits
    #[arg(long, conflicts_with = "profile")]
    pub list: bool,
    /// Sampling window (e.g. `15s`, `500ms`; timed profiles only, server
    /// default 10 s and maximum 60 s)
    #[arg(long, value_name = "DURATION", requires = "profile")]
    pub duration: Option<String>,
    /// Write the archive to this file (`-` for stdout); defaults to
    /// `libredev-<profile>-profile.bin` in the current directory
    #[arg(short, long, value_name = "FILE")]
    pub file: Option<PathBuf>,
    /// Emit the catalog as JSON (only with `--list`)
    #[arg(long, conflicts_with = "profile", requires = "list")]
    pub json: bool,
}

/// `libredev tokens <action>`.
#[derive(Debug, Args)]
pub struct TokensArgs {
    /// Token action
    #[command(subcommand)]
    pub action: TokensCommand,
}

/// Token verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum TokensCommand {
    /// List tokens
    #[command(visible_alias = "ls")]
    List {
        /// List every user's tokens (admin; adds the owner column)
        #[arg(long)]
        all: bool,
        /// Keep only one credential kind
        #[arg(long, value_name = "KIND", value_parser = ["pat", "session", "provisioner", "oauth_app"])]
        kind: Option<String>,
        /// Drop expired tokens from the page
        #[arg(long)]
        hide_expired: bool,
        /// Drop revoked tokens from the page
        #[arg(long)]
        hide_revoked: bool,
        /// Output format
        #[arg(short, long, value_enum, default_value_t)]
        output: OutputFormat,
        /// Emit JSON (convenience alias for `--output json`)
        #[arg(long, conflicts_with = "output")]
        json: bool,
        /// Restrict the table to these columns (repeatable)
        #[arg(long, value_name = "COLUMN")]
        column: Vec<String>,
    },
    /// List the mintable token scopes (public server catalog, with
    /// descriptions; the server's mint validation stays the authority)
    Scopes {
        /// Output format
        #[arg(short, long, value_enum, default_value_t)]
        output: OutputFormat,
        /// Emit JSON (convenience alias for `--output json`)
        #[arg(long, conflicts_with = "output")]
        json: bool,
    },
    /// Create a token
    Create {
        /// Token name
        name: Option<String>,
        /// Lifetime, e.g. `720h`
        #[arg(long, value_name = "DURATION")]
        lifetime: Option<String>,
        /// Token scope (repeatable; server scope names are accepted)
        #[arg(long, value_name = "SCOPE", action = ArgAction::Append)]
        scope: Vec<String>,
        /// Resource id the token may reach (repeatable; must stay inside the
        /// calling credential's allow list)
        #[arg(long, value_name = "ID")]
        allowed_resource: Vec<String>,
        /// Create for another user (admin; defaults to the calling user)
        #[arg(long, value_name = "USER")]
        user: Option<String>,
    },
    /// View one token
    View {
        /// Token name or ID
        token: String,
    },
    /// Revoke a token
    #[command(visible_alias = "remove", alias = "rm")]
    Revoke {
        /// Token name or ID (not a token value)
        token: Option<String>,
        /// Revoke in another user's scope (admin)
        #[arg(long, value_name = "USER")]
        user: Option<String>,
        /// Revoke every of the user's tokens (requires `--user`)
        #[arg(long, requires = "user")]
        all: bool,
    },
}

/// `libredev users <action>`.
#[derive(Debug, Args)]
pub struct UsersArgs {
    /// User action
    #[command(subcommand)]
    pub action: UsersCommand,
}

/// User verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum UsersCommand {
    /// List users and machine principals
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        table: TableArgs,
        /// Only list non-interactive service accounts
        #[arg(long, alias = "service-accounts")]
        service_account: bool,
    },
    /// Create a user or non-interactive service account
    Create {
        /// Username
        username: String,
        /// Email address (human users only)
        #[arg(long, conflicts_with = "service_account")]
        email: Option<String>,
        /// Initial password (human users only)
        #[arg(long, conflicts_with = "service_account")]
        password: Option<String>,
        /// Create a machine principal with no password or interactive login
        #[arg(long)]
        service_account: bool,
    },
    /// Show a user
    Show {
        /// Username, ID, or `me`
        user: Option<String>,
    },
    /// Show the authenticated user's own OIDC claims
    OidcClaims {
        /// Output format
        #[arg(short, long, value_enum, default_value_t)]
        output: OutputFormat,
    },
    /// Edit a user's roles
    #[command(visible_alias = "edit-roles")]
    Edit {
        /// User to edit
        username: String,
        /// Replacement role assignments, e.g. `auditor` or
        /// `organization-member:<org>` (repeatable)
        #[arg(long, value_name = "ROLE")]
        role: Vec<String>,
    },
    /// Reset a user's password
    Passwd {
        /// User whose password to reset
        username: String,
    },
    /// Delete a user
    Delete {
        /// User to delete
        username: String,
    },
    /// Activate a suspended user
    Activate {
        /// User to activate
        username: String,
    },
    /// Suspend a user
    Suspend {
        /// User to suspend
        username: String,
    },
}

/// `libredev groups <action>` (libredev core; Coder keeps groups enterprise).
#[derive(Debug, Args)]
pub struct GroupsArgs {
    /// Group action
    #[command(subcommand)]
    pub action: GroupsCommand,
}

/// Group verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum GroupsCommand {
    /// List groups
    #[command(visible_alias = "ls")]
    List(TableArgs),
    /// Show a group
    Show {
        /// Group name or ID
        group: String,
    },
    /// Create a group
    Create {
        /// Group name
        name: String,
        /// Human-readable group label
        #[arg(long)]
        display_name: Option<String>,
        /// Avatar path or URL
        #[arg(long)]
        avatar_url: Option<String>,
        /// Generic whole credits/day allowed to each member
        #[arg(long, value_parser = clap::value_parser!(i64).range(0..))]
        quota_allowance_credits: Option<i64>,
        /// Deprecated legacy allowance in uptime milliseconds
        #[arg(long, value_parser = clap::value_parser!(i64).range(0..))]
        quota_allowance_ms: Option<i64>,
    },
    /// Update a group's metadata or credit quota
    Update {
        /// Group to update (name or ID)
        name: String,
        /// Replace the group name
        #[arg(long, alias = "name", value_name = "NEW_NAME")]
        new_name: Option<String>,
        /// Replace the human-readable label; pass an empty string to clear it
        #[arg(long)]
        display_name: Option<String>,
        /// Replace the avatar; pass an empty string to clear it
        #[arg(long)]
        avatar_url: Option<String>,
        /// Replace the generic whole credits/day allowance
        #[arg(long, value_parser = clap::value_parser!(i64).range(0..), conflicts_with = "clear_quota_allowance_credits")]
        quota_allowance_credits: Option<i64>,
        /// Clear the generic credit allowance (the previous `null` state)
        #[arg(long)]
        clear_quota_allowance_credits: bool,
        /// Replace the deprecated legacy allowance in uptime milliseconds
        #[arg(long, value_parser = clap::value_parser!(i64).range(0..))]
        quota_allowance_ms: Option<i64>,
    },
    /// Delete a group
    Delete {
        /// Group to delete
        name: String,
    },
    /// Manage group membership
    Members {
        /// Membership action
        #[command(subcommand)]
        action: MembersCommand,
    },
}

/// Shared `members` sub-verbs for groups.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum MembersCommand {
    /// Add a member
    Add {
        /// Group or organization
        target: String,
        /// Username to add
        #[arg(long, value_name = "USERNAME")]
        user: String,
    },
    /// Remove a member
    Remove {
        /// Group or organization
        target: String,
        /// Username to remove
        #[arg(long, value_name = "USERNAME")]
        user: String,
    },
    /// List members
    #[command(visible_alias = "ls")]
    List {
        /// Group or organization
        target: String,
    },
}

/// Organization membership verbs. This is separate from the shared group
/// command so group membership keeps its existing add/remove/list behavior.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum OrganizationMembersCommand {
    /// Add a member
    Add {
        /// Organization id or name
        target: String,
        /// Username or id to add
        #[arg(long, value_name = "USER")]
        user: String,
    },
    /// Remove a member
    Remove {
        /// Organization id or name
        target: String,
        /// Username or id to remove
        #[arg(long, value_name = "USER")]
        user: String,
    },
    /// List members
    #[command(visible_alias = "ls")]
    List {
        /// Organization id or name
        target: String,
    },
    /// Show one member by organization and user id or name
    #[command(visible_alias = "view")]
    Show {
        /// Organization id or name
        target: String,
        /// Username or id
        user: String,
    },
    /// Replace a member's organization roles and read the member back
    UpdateRoles {
        /// Organization id or name
        target: String,
        /// Username or id
        user: String,
        /// Organization role; repeat to assign several, omit to clear all
        #[arg(long = "role", value_name = "ROLE")]
        roles: Vec<String>,
    },
}

/// `libredev organizations <action>`.
#[derive(Debug, Args)]
pub struct OrganizationsArgs {
    /// Organization action
    #[command(subcommand)]
    pub action: OrganizationsCommand,
}

/// Organization verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum OrganizationsCommand {
    /// List organizations
    #[command(visible_alias = "ls")]
    List(TableArgs),
    /// Show an organization
    Show {
        /// Organization ID or name (defaults to yours)
        organization: Option<String>,
    },
    /// Create an organization
    Create {
        /// Organization name
        name: String,
    },
    /// Update an organization
    Update {
        /// Organization to update
        name: String,
    },
    /// Delete an organization
    Delete {
        /// Organization to delete
        name: String,
    },
    /// Manage organization membership
    Members {
        /// Membership action
        #[command(subcommand)]
        action: OrganizationMembersCommand,
    },
}

/// `libredev roles <action>`.
#[derive(Debug, Args)]
pub struct RolesArgs {
    /// Organization id or name (defaults to the configured organization)
    #[arg(long, global = true, value_name = "NAME|ID")]
    pub organization: Option<String>,
    /// Role action
    #[command(subcommand)]
    pub action: RolesCommand,
}

/// Role verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum RolesCommand {
    /// List roles
    #[command(visible_alias = "ls")]
    List(TableArgs),
    /// Show a role
    Show {
        /// Role name or ID
        role: String,
    },
    /// Create a custom organization role
    Create {
        /// Role name
        name: String,
        /// Human-readable role label
        #[arg(long)]
        display_name: Option<String>,
        /// Organization grant `EFFECT:RESOURCE:ACTION` (repeatable)
        #[arg(long = "grant", value_name = "EFFECT:RESOURCE:ACTION")]
        grant: Vec<String>,
    },
    /// Replace a custom role's display name and grants
    Update {
        /// Custom role to update (the name cannot be changed)
        name: String,
        /// Replace the human-readable label; pass an empty string to clear it
        #[arg(long)]
        display_name: Option<String>,
        /// Replacement organization grant `EFFECT:RESOURCE:ACTION` (repeatable)
        #[arg(long = "grant", value_name = "EFFECT:RESOURCE:ACTION")]
        grant: Vec<String>,
        /// Replace the grant set with an empty list
        #[arg(long, conflicts_with = "grant")]
        clear_grants: bool,
    },
    /// Delete a role
    Delete {
        /// Role to delete
        name: String,
    },
}

/// `libredev policies <action>`.
#[derive(Debug, Args)]
pub struct PoliciesArgs {
    /// Policy action
    #[command(subcommand)]
    pub action: PoliciesCommand,
}

/// Policy verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum PoliciesCommand {
    /// List policies
    #[command(visible_alias = "ls")]
    List(TableArgs),
    /// Create a policy
    Create {
        /// Policy name
        name: String,
        /// Actions the policy grants (repeatable)
        #[arg(long, value_name = "ACTION")]
        action: Vec<String>,
    },
    /// Update a policy
    Update {
        /// Policy to update
        name: String,
    },
    /// Delete a policy
    Delete {
        /// Policy to delete
        name: String,
    },
}

/// `libredev permissions <action>` (thin debug aid for
/// `POST /api/v1/authorization/check`).
#[derive(Debug, Args)]
pub struct PermissionsArgs {
    /// Permission action
    #[command(subcommand)]
    pub action: PermissionsCommand,
}

/// Permission verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum PermissionsCommand {
    /// Check whether the current token may perform an action on a resource
    Check {
        /// RBAC action, e.g. `create` or `update`
        action: String,
        /// RBAC resource type, e.g. `workspace`
        resource: String,
    },
}

/// `libredev secrets <action>`.
#[derive(Debug, Args)]
pub struct SecretsArgs {
    /// Secret action
    #[command(subcommand)]
    pub action: SecretsCommand,
}

/// Serialized format accepted by the atomic secrets import route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecretsImportFormat {
    /// Dotenv-style `KEY=VALUE` lines.
    Env,
    /// A flat JSON object with string values.
    Json,
    /// A flat YAML mapping with string values.
    Yaml,
}

impl SecretsImportFormat {
    /// Wire spelling used by the batch-import request.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Json => "json",
            Self::Yaml => "yaml",
        }
    }
}

/// Secret verbs. Values are read from stdin or a no-echo terminal prompt;
/// there is intentionally no `--value` command-line option.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum SecretsCommand {
    /// List secret metadata (values are never returned)
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        table: TableArgs,
        /// Organization id or name (defaults to the configured organization)
        #[arg(long)]
        organization: Option<String>,
    },
    /// Show one secret's metadata
    Show {
        /// Secret name
        name: String,
        /// Organization id or name
        #[arg(long)]
        organization: Option<String>,
    },
    /// Create a secret, reading its value from stdin or a no-echo prompt
    Create {
        /// Secret name
        name: String,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
        /// Environment variable target; defaults to NAME when enabled and no file target is set
        #[arg(long)]
        env_name: Option<String>,
        /// Absolute or ~/ file target
        #[arg(long)]
        file_path: Option<String>,
        /// Store without delivering to workspaces
        #[arg(long)]
        disabled: bool,
        /// Read the value from stdin even when attached to a terminal
        #[arg(long)]
        value_stdin: bool,
        /// Organization id or name
        #[arg(long)]
        organization: Option<String>,
    },
    /// Update metadata, delivery targets, enabled state, and optionally the value
    Update {
        /// Secret name
        name: String,
        /// Optional new description
        #[arg(long)]
        description: Option<String>,
        /// New environment target; pass an empty string to clear it
        #[arg(long)]
        env_name: Option<String>,
        /// New file target; pass an empty string to clear it
        #[arg(long)]
        file_path: Option<String>,
        /// Enable workspace delivery
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Disable workspace delivery
        #[arg(long)]
        disable: bool,
        /// Replace the value using stdin (never a command-line argument)
        #[arg(long)]
        value_stdin: bool,
        /// Organization id or name
        #[arg(long)]
        organization: Option<String>,
    },
    /// Delete a secret
    Delete {
        /// Secret name
        name: String,
        /// Organization id or name
        #[arg(long)]
        organization: Option<String>,
    },
    /// Atomically import secrets from an env, JSON, or YAML file
    Import {
        /// Input file, or `-` to read the document from stdin
        #[arg(value_name = "FILE|-")]
        file: PathBuf,
        /// Explicit input format; overrides filename extension inference
        #[arg(long, value_enum, value_name = "FORMAT")]
        input_format: Option<SecretsImportFormat>,
        /// Organization id or name
        #[arg(long)]
        organization: Option<String>,
    },
}

/// `libredev notifications <action>`.
#[derive(Debug, Args)]
pub struct NotificationsArgs {
    /// Notification action
    #[command(subcommand)]
    pub action: NotificationsCommand,
}

/// Notification verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum NotificationsCommand {
    /// Pause deployment notification delivery
    Pause,
    /// Resume deployment notification delivery
    Resume,
    /// Send a test notification to your account
    Test {
        /// Only test one method (e.g. `smtp`)
        #[arg(long, value_name = "METHOD")]
        method: Option<String>,
    },
    /// Send a custom notification to your account
    Custom {
        /// Notification title
        title: String,
        /// Notification body
        message: String,
    },
}

/// `libredev audit <action>`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Audit action
    #[command(subcommand)]
    pub action: AuditCommand,
}

/// Audit verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum AuditCommand {
    /// Query the audit log
    #[command(visible_alias = "ls")]
    List(TableArgs),
}

/// `libredev insights <action>`.
#[derive(Debug, Args)]
pub struct InsightsArgs {
    /// Insights action
    #[command(subcommand)]
    pub action: InsightsCommand,
}

/// Insights verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum InsightsCommand {
    /// Show deployment insights
    #[command(visible_alias = "ls")]
    List(TableArgs),
}

/// `libredev edge <action>`: runs the edge process (delegates to the
/// edge lib once it lands).
#[derive(Debug, Args)]
pub struct EdgeArgs {
    /// Edge action
    #[command(subcommand)]
    pub action: EdgeCommand,
}

/// Edge verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum EdgeCommand {
    /// Run a workspace-proxy edge: register with the control plane, keep
    /// the region live with heartbeats, and serve the relay WebSocket that
    /// carries workspace mesh traffic (SSH, apps, port-forwards). The
    /// registration token (`ldv_px_...`) comes from stdin (`--token-stdin`)
    /// or `LIBREDEV_WORKSPACE_PROXY_TOKEN`, never from argv.
    Run {
        /// Address the relay WebSocket listener binds (agents dial it
        /// through `--advertise-host`; default: 127.0.0.1:3001)
        #[arg(long, value_name = "IP:PORT")]
        listen_address: Option<String>,
        /// Bare hostname agents dial for this proxy (the control plane
        /// publishes it in the relay map; no scheme, no port)
        #[arg(long, value_name = "HOST")]
        advertise_host: Option<String>,
        /// Relay WebSocket path to register (default: /api/v1/relay/ws)
        #[arg(long, value_name = "PATH")]
        advertise_wss_path: Option<String>,
        /// STUN port to advertise for agent netcheck (0 = none)
        #[arg(long, value_name = "PORT")]
        stun_port: Option<u16>,
        /// UDP address to serve the advertised STUN port on
        #[arg(long, value_name = "IP:PORT")]
        stun_listen: Option<String>,
        /// Ops listener: liveness, readiness, status, metrics
        /// (default: 127.0.0.1:9121)
        #[arg(long, value_name = "IP:PORT")]
        ops_address: Option<String>,
        /// JSON file listing the relay token trust set (kid + ed25519 pub)
        /// whose signed tokens this relay admits
        #[arg(long, value_name = "FILE")]
        token_trust_file: Option<PathBuf>,
        /// Read the registration token from the first line of stdin
        #[arg(long)]
        token_stdin: bool,
        /// Proxy version reported at registration (default: this binary's)
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
    },
}

/// `libredev provisioner <action>`.
#[derive(Debug, Args)]
pub struct ProvisionerArgs {
    /// Provisioner action
    #[command(subcommand)]
    pub action: ProvisionerCommand,
}

/// Provisioner verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum ProvisionerCommand {
    /// Run a provisioner daemon (delegates to provisionerd once it lands)
    Run {
        /// Provisioner key (`ldv_pr_...`)
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        /// Daemon name reported to the control plane
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
    },
    /// Run a provisioner daemon connected to the control plane
    ///
    /// Serves plans and applies with the locally discovered Terraform/OpenTofu CLI
    /// over the provisionerd session protocol until ctrl-c. The token is read from
    /// stdin (`--token-stdin`) or `LIBREDEV_PROVISIONER_PSK`; it is never accepted
    /// on the command line, where other local processes could read it.
    Daemon {
        /// Control plane gRPC URL (https:// in production; grpc:// or http:// on
        /// loopback for development)
        #[arg(long = "server-url", alias = "server", value_name = "URL")]
        server_url: Option<String>,
        /// Read the provisioner token from the first line of stdin
        #[arg(long)]
        token_stdin: bool,
        /// Daemon name reported to the control plane (default: provisioner)
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Provisioner kind to register (repeatable; default: terraform)
        #[arg(long, value_name = "KIND")]
        provisioner: Vec<String>,
        /// Organization this daemon serves, by name or id
        /// (`LIBREDEV_ORGANIZATION` when unset). A PSK-authenticated daemon
        /// must declare one; the control plane rejects unknown or missing
        /// declarations instead of queueing forever.
        #[arg(long, value_name = "NAME|ID")]
        organization: Option<String>,
        /// Scheduler tags as a comma-separated KEY=VALUE list
        #[arg(long, value_name = "K=V,...")]
        tags: Option<String>,
        /// Liveness HTTP address (default: `LIBREDEV_PROVISIONER_HEALTHCHECK_ADDRESS`
        /// or 127.0.0.1:9122)
        #[arg(long, value_name = "ADDR")]
        health_address: Option<String>,
    },
    /// List provisioner daemons
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        table: TableArgs,
        /// Organization id or name (defaults to the configured organization)
        #[arg(long, value_name = "NAME|ID")]
        organization: Option<String>,
        /// Only daemons with this status: `offline`, `idle`, or `busy`
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Case-insensitive daemon name substring
        #[arg(long, alias = "query", value_name = "TEXT")]
        q: Option<String>,
        /// Maximum number of daemons to return
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
    },
    /// List provisioner jobs (queue view, newest first)
    Jobs {
        #[command(flatten)]
        table: TableArgs,
        /// Only jobs of this kind: `template_version_import`,
        /// `workspace_build`, or `template_version_dry_run`
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Only jobs with this status: `pending`, `running`, `succeeded`,
        /// `canceling`, `canceled`, or `failed`
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Organization id or name (defaults to the configured organization)
        #[arg(long, value_name = "NAME|ID")]
        organization: Option<String>,
        /// Maximum number of jobs to return
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
        /// Opaque keyset cursor from a previous `next_cursor`
        #[arg(long, value_name = "CURSOR")]
        after: Option<String>,
    },
    /// Cancel a queued or running provisioner job
    Cancel {
        /// Job id
        job_id: String,
    },
    /// Administer scoped provisioner keys
    Key {
        #[command(subcommand)]
        action: ProvisionerKeyCommand,
    },
}

/// `libredev provisioner key …` — organization-scoped daemon credentials.
/// Create prints the complete daemon token exactly once; the server keeps
/// only its public id and an HMAC, so a lost token means delete + create.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum ProvisionerKeyCommand {
    /// List provisioner keys
    List {
        #[command(flatten)]
        table: TableArgs,
        /// Organization id or name (defaults to the configured organization)
        #[arg(long, value_name = "NAME|ID")]
        organization: Option<String>,
        /// Maximum number of keys to return
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
    },
    /// Create a provisioner key and print its one-time daemon token
    Create {
        /// Organization id or name (defaults to the configured organization)
        #[arg(long, value_name = "NAME|ID")]
        organization: Option<String>,
        /// Key name (unique per organization)
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Fixed tag restrictions as a comma-separated KEY=VALUE list;
        /// daemons must declare tags that contain them
        #[arg(long, value_name = "K=V,...")]
        tags: Option<String>,
    },
    /// Delete (revoke) a provisioner key; connected daemons drop out of
    /// service within the heartbeat budget
    Delete {
        /// Key id
        key_id: String,
    },
}

/// `libredev workspace-proxies <action>`: self-hosted relay edges that
/// carry workspace mesh traffic (SSH, apps, port-forwards) close to users
/// while dashboard and API stay on the control plane.
#[derive(Debug, Args)]
pub struct WorkspaceProxiesArgs {
    /// Proxy action
    #[command(subcommand)]
    pub action: WorkspaceProxiesCommand,
}

/// Workspace-proxy verbs. Create prints the complete registration token
/// exactly once; the server keeps only its public id and an HMAC, so a
/// lost token means delete and create again.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum WorkspaceProxiesCommand {
    /// List workspace proxies with live status
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        table: TableArgs,
    },
    /// Create a workspace proxy and print its one-time registration token
    Create {
        /// Proxy name (unique per deployment)
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Display label for region listings
        #[arg(long, value_name = "TEXT")]
        display_name: Option<String>,
        /// Icon as an absolute path or http(s) URL
        #[arg(long, value_name = "URL")]
        icon: Option<String>,
        /// Wildcard hostname this proxy serves workspace apps on
        #[arg(long, value_name = "HOST")]
        wildcard_hostname: Option<String>,
        /// Pin the mesh relay region id (>= 2; auto-assigned when unset)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(i32).range(2..))]
        region_id: Option<i32>,
        /// Heartbeat budget in seconds (10-3600; default 120)
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(i32).range(10..=3600))]
        heartbeat_ttl: Option<i32>,
    },
    /// Show one proxy by id or name
    Show {
        /// Proxy id or name
        proxy: String,
    },
    /// Edit proxy metadata, optionally rotating its credential in one request
    Update {
        /// Proxy id or name
        proxy: String,
        /// Replacement display label; an empty string clears it
        #[arg(long)]
        display_name: Option<String>,
        /// Replacement icon; an empty string clears it
        #[arg(long)]
        icon: Option<String>,
        /// Replacement wildcard hostname; an empty string clears it
        #[arg(long)]
        wildcard_hostname: Option<String>,
        /// New heartbeat budget in seconds (10-3600)
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(i32).range(10..=3600))]
        heartbeat_ttl: Option<i32>,
        /// Re-pin the relay region id (>= 2)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(i32).range(2..))]
        region_id: Option<i32>,
        /// Revoke the old credential and print its replacement exactly once
        #[arg(long)]
        rotate_token: bool,
    },
    /// Rotate a proxy's registration credential
    #[command(visible_alias = "rotate")]
    RotateToken {
        /// Proxy id or name
        proxy: String,
    },
    /// Revoke a proxy: its registration credential dies with it
    Delete {
        /// Proxy id or name
        proxy: String,
    },
}

/// Hidden `libredev migrate` command. The `from-coder` import verb is the
/// user-facing entry point and is not implemented in this build. The hidden
/// `up`/`down` verbs drive the `libredev-db` schema runner directly, like
/// the `server migrate` packaging verb (spec 22 §3.5).
#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Migration action
    #[command(subcommand)]
    pub action: MigrateCommand,
}

/// Schema verbs and the importer entry point.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum MigrateCommand {
    /// Apply pending database schema migrations and exit (packaging verb)
    #[command(hide = true)]
    Up(MigrateDbArgs),
    /// Revert applied migrations to zero using their explicit down SQL
    /// (packaging verb; forward-only migrations are a hard error)
    #[command(hide = true)]
    Down(MigrateDbArgs),
    /// Import users, templates, and workspaces from a Coder deployment
    FromCoder(FromCoderArgs),
}

/// Shared flags for the hidden schema verbs.
#[derive(Debug, Args)]
pub struct MigrateDbArgs {
    /// Postgres connection URL (falls back to `LIBREDEV_PG_CONNECTION_URL`)
    #[arg(long, value_name = "URL")]
    pub pg_connection_url: Option<String>,
}

/// `libredev migrate from-coder` (spec 24). The importer plans offline
/// from a captured export bundle and applies through the public API.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // one bool per CLI flag
pub struct FromCoderArgs {
    /// Export bundle directory captured from the source deployment
    #[arg(long, value_name = "BUNDLE")]
    pub source: Option<String>,
    /// Carry the legacy PBKDF2 password verifier (spec 31 F8)
    #[arg(long)]
    pub legacy_password_verifier: bool,
    /// Comma-separated organizations to import (default: all captured)
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    pub orgs: Vec<String>,
    /// Import every organization in the bundle
    #[arg(long)]
    pub all_orgs: bool,
    /// Entity groups to import: orgs, users, members, groups, templates,
    /// or all (default: all)
    #[arg(long, value_name = "LIST")]
    pub entities: Option<String>,
    /// Write `plan.json` and refuse to send any request
    #[arg(long)]
    pub dry_run: bool,
    /// coder-to-libredev mapping file (default: `<workdir>/coder-to-libredev.json`)
    #[arg(long, value_name = "PATH")]
    pub mapping: Option<PathBuf>,
    /// Directory for `plan.json`, `report.json`, and the mapping file
    /// (default: the current directory)
    #[arg(long, value_name = "DIR")]
    pub workdir: Option<PathBuf>,
    /// Which template versions to import
    #[arg(long, value_enum, default_value_t)]
    pub template_versions: TemplateVersionScope,
    /// How to handle source password hashes
    #[arg(long, value_enum, default_value_t)]
    pub password_policy: PasswordPolicyChoice,
    /// Keep applying after a failed action
    #[arg(long, action = ArgAction::Set, default_value_t = true)]
    pub continue_on_error: bool,
}

/// `--template-versions`: import only the active version of each
/// template, or every captured revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum TemplateVersionScope {
    /// Only each template's active version (default)
    #[default]
    Active,
    /// Every captured version, oldest first
    All,
}

/// `--password-policy`: what happens to source password hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum PasswordPolicyChoice {
    /// Import without a credential; users reset their password
    #[default]
    Reset,
    /// Carry the legacy verifier (refused by this build; see spec 24 §1)
    LegacyVerify,
}

/// `libredev version`.
///
/// With `--install`, read the selected deployment's public
/// `GET /api/v1/cli-install` metadata and show its canonical `/install` page,
/// release version/commit, approved artifact paths, and SHA-256 verification
/// steps. The command never downloads or executes an artifact. The origin is
/// supplied by the deployment's canonical `access_url`/trusted-proxy handling,
/// not by request Host or Forwarded headers. Refuse installation whenever an
/// artifact is unavailable or its checksum/version/commit does not match.
#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
    /// Show deployment-local installation discovery and verification instructions
    #[arg(long)]
    pub install: bool,
}

/// `libredev completion <shell>`.
#[derive(Debug, Args)]
pub struct CompletionArgs {
    /// Shell to generate completions for
    pub shell: Shell,
}

/// Shared `--output`/`--column` flags for table-shaped commands.
#[derive(Debug, Clone, Args)]
pub struct TableArgs {
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
    /// Restrict the table to these columns (repeatable)
    #[arg(long, value_name = "COLUMN")]
    pub column: Vec<String>,
}

/// `libredev doctor`.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
}

/// `libredev support`. JSON is the default output: the bundle is meant to
/// be pasted into a ticket; `-o table` prints a human summary instead.
#[derive(Debug, Clone, Args)]
pub struct SupportArgs {
    /// Optional workspace to include in a full ZIP support bundle
    pub workspace: Option<String>,
    /// Optional agent name or id within `workspace`
    #[arg(requires = "workspace")]
    pub agent: Option<String>,
    /// Include resolved server-config provenance from this TOML file
    /// (secret fields masked, origins only; run on the server host)
    #[arg(long, value_name = "PATH")]
    pub server_config: Option<PathBuf>,
    /// Write a bounded, redacted ZIP bundle to this path
    #[arg(
        short = 'O',
        long = "output-file",
        visible_alias = "output-path",
        value_name = "PATH"
    )]
    pub output_file: Option<PathBuf>,
    /// Output format for the basic bundle or full-bundle summary
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Json)]
    pub output: OutputFormat,
}

/// `libredev experiments`: the effective state of the closed static
/// experiment catalog (gate 84, reports/static-experiments-effective-state.md).
/// Default reads the deployment's existing `GET /buildinfo` surface; the
/// `--bundle` form decodes a saved support bundle without any network access.
/// No new server route backs this command.
#[derive(Debug, Args)]
pub struct ExperimentsArgs {
    /// Output format
    #[arg(short, long, value_enum, default_value_t)]
    pub output: OutputFormat,
    /// Decode the effective state from a saved support-bundle JSON file
    /// (`-` reads stdin) instead of querying the deployment's build info
    #[arg(long, value_name = "FILE")]
    pub bundle: Option<PathBuf>,
}

/// Per-command output format. JSON convenience flags are command-local.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFormat {
    /// Human-readable table
    #[default]
    Table,
    /// Machine-readable JSON
    Json,
}

impl OutputFormat {
    /// Canonical name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Json => "json",
        }
    }
}
