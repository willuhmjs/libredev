//! `libredev server` tests: clap-to-config pass-through (flags reach the
//! config engine untouched, precedence stays the engine's), the hidden
//! `--debug-options` source table, the pure boot decision functions, and
//! the fail-closed boot paths. The in-process tests never boot a server or
//! reach a database: the boot paths that would connect use refused or
//! unroutable configurations that terminate before or at the connection
//! attempt. The end of the file carries the one real proof: the built
//! `libredev` binary spawned against a fresh `TestPg` database (the CLI-SERVER
//! proof that unblocks golden-path leg 1). It honors
//! `LIBREDEV_TEST_SERVER_BIN` (falling back to `CARGO_BIN_EXE_libredev`,
//! which cargo always provides for this package's own bin) and skips with a
//! note when the Postgres dependency is explicitly unavailable outside CI,
//! the same posture as `libredev-server/tests/workspaces_pg.rs`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use clap::Parser as _;
use libredev_cli::cli::{Cli, Command as CliCommand};
use libredev_cli::{
    EXIT_CANCELLED, EXIT_ERROR, EXIT_OK, Env, primary_listen_address, redirect_listen_address,
    server_exit_code, server_options_for, startup_migration_lines,
};
use libredev_db::MigrateOutcome;
use libredev_server::{ServeOutcome, boot::ONE_TIME_SETUP_TOKEN_PREFIX};
use serde_json::{Value, json};

/// Drive `execute` with a synthetic binary name so clap treats argv
/// correctly.
async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|s| (*s).to_string()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn parse_server(argv: &[&str]) -> libredev_cli::cli::ServerArgs {
    let mut full = vec!["libredev", "server"];
    full.extend_from_slice(argv);
    let parsed = Cli::try_parse_from(full.iter().copied().map(std::string::ToString::to_string))
        .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
    match parsed.command {
        CliCommand::Server(server_args) => *server_args,
        other => panic!("expected the server command, got {other:?}"),
    }
}

fn assert_tab_row(table: &str, expected: &str) {
    assert!(
        table
            .lines()
            .any(|line| line.split('\t').collect::<Vec<_>>()
                == expected.split('\t').collect::<Vec<_>>()),
        "table is missing the row {expected:?}:\n{table}"
    );
}

#[test]
fn flags_pass_through_to_the_config_engine_untouched() {
    let args = parse_server(&[
        "--http-address",
        "0.0.0.0:3001",
        "--access-url",
        "https://ld.dev",
    ]);
    // The engine resolves precedence, so the CLI forwards (name, value)
    // pairs in the config engine's canonical order, not argv order.
    let mut got = args.to_flags();
    got.sort();
    let mut expected = vec![
        ("http-address".to_owned(), "0.0.0.0:3001".to_owned()),
        ("access-url".to_owned(), "https://ld.dev".to_owned()),
    ];
    expected.sort();
    assert_eq!(
        got, expected,
        "flag pairs must reach ConfigLoader::flags untouched"
    );
}

#[test]
fn flag_aliases_carry_the_canonical_binding_name() {
    // `--postgres-url` is the spec-11 alias of the engine's canonical
    // `pg-connection-url` binding; the engine resolves precedence, so the
    // CLI only forwards `(canonical name, value)` pairs.
    let args = parse_server(&["--postgres-url", "postgres://u:p@db:5432/ld"]);
    assert_eq!(
        args.to_flags(),
        vec![(
            "pg-connection-url".to_owned(),
            "postgres://u:p@db:5432/ld".to_owned()
        )]
    );
}

#[test]
fn unset_flags_are_absent_from_the_loader_input() {
    let args = parse_server(&[]);
    assert!(
        args.to_flags().is_empty(),
        "unset flags must stay absent so env/file/default layers apply"
    );
    assert!(!args.debug_options);
    assert!(args.command.is_none());
}

#[test]
fn debug_options_is_hidden_and_never_a_forwarded_flag() {
    let args = parse_server(&["--debug-options"]);
    assert!(args.debug_options);
    assert!(
        args.to_flags().is_empty(),
        "--debug-options is CLI introspection, not a config option"
    );
    let mut root = Cli::command_tree();
    let help = root
        .find_subcommand_mut("server")
        .expect("server subcommand")
        .render_long_help()
        .to_string();
    assert!(
        !help.contains("--debug-options"),
        "--debug-options must stay hidden from help (spec 11)"
    );
}

#[tokio::test]
async fn debug_options_reports_the_winning_layer_per_option() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("server.toml");
    std::fs::write(&config_path, "access_url = \"https://from.file.dev\"\n").unwrap();
    let env = Env::default()
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap())
        .with("LIBREDEV_HTTP_ADDRESS", "1.2.3.4:1010")
        .with("LIBREDEV_HEALTHCHECK_ADDRESS", "127.0.0.1:9999");
    let (code, out, err) = run(
        &[
            "server",
            "--debug-options",
            "--config",
            config_path.to_str().unwrap(),
            "--http-address",
            "9.9.9.9:3001",
        ],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(
        out.starts_with("FLAG\tENV\tSOURCE\tORIGIN\n"),
        "stdout: {out}"
    );
    // Flag beats env for the same option; the engine owns precedence.
    assert_tab_row(
        &out,
        "http-address\tLIBREDEV_HTTP_ADDRESS\tflag\t--http-address",
    );
    // Env alone wins over the file and the default.
    assert_tab_row(
        &out,
        "healthcheck-address\tLIBREDEV_HEALTHCHECK_ADDRESS\tenv\tLIBREDEV_HEALTHCHECK_ADDRESS",
    );
    // File alone beats the default, with the file path as origin.
    assert_tab_row(
        &out,
        &format!(
            "access-url\tLIBREDEV_ACCESS_URL\tfile\t{}",
            config_path.display()
        ),
    );
    // Untouched options report the default layer.
    assert_tab_row(&out, "pprof-enable\tLIBREDEV_PPROF_ENABLE\tdefault\t-");
}

#[tokio::test]
async fn debug_options_works_without_a_bootable_deployment() {
    // Introspection must not require a valid configuration (no postgres.url
    // here): the point of the table is to show where each value came from.
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["server", "--debug-options"],
        &Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap()),
    )
    .await;
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    // The table lists every canonical binding; check two representatives.
    assert_tab_row(&out, "address\tLIBREDEV_ADDRESS\tdefault\t-");
    assert_tab_row(&out, "migrate-never\tLIBREDEV_MIGRATE_NEVER\tdefault\t-");
}

#[test]
fn serve_outcome_maps_to_spec_11_exit_codes() {
    assert_eq!(
        server_exit_code(ServeOutcome::Terminate),
        EXIT_OK,
        "a SIGTERM service stop that drained is success"
    );
    assert_eq!(
        server_exit_code(ServeOutcome::Interrupt),
        EXIT_CANCELLED,
        "ctrl-C cancellation exits 130 (spec 11)"
    );
    assert_eq!(
        server_exit_code(ServeOutcome::Programmatic),
        EXIT_ERROR,
        "a signal-less serve return means the ops listeners died: failed exit"
    );
}

#[test]
fn server_options_mirror_the_deployment() {
    let default_options = server_options_for(&libredev_config::Deployment::default());
    assert!(
        !default_options.metrics_enable,
        "metrics follow the (off by default) config flag"
    );
    assert_eq!(
        default_options.rate_limit_per_minute,
        libredev_server::ServerOptions::default().rate_limit_per_minute,
        "the limiter stays at the server-crate default unless disabled"
    );

    let mut deployment = libredev_config::Deployment::default();
    deployment.metrics.enable = true;
    assert!(
        server_options_for(&deployment).metrics_enable,
        "ServerOptions::metrics_enable must mirror config.metrics.enable"
    );
    deployment.dangerous_disable_rate_limits = true;
    assert_eq!(
        server_options_for(&deployment).rate_limit_per_minute,
        0,
        "--dangerous-disable-rate-limits must drop the limiter to zero"
    );
}

#[test]
fn primary_listen_address_follows_the_tls_remap() {
    let deployment = libredev_config::Deployment::default();
    assert_eq!(
        primary_listen_address(&deployment),
        deployment.http_address,
        "plain HTTP binds http_address"
    );

    let tls = libredev_config::TlsConfig::default();
    let without_tls_address = libredev_config::Deployment {
        tls: Some(tls.clone()),
        ..libredev_config::Deployment::default()
    };
    assert_eq!(
        primary_listen_address(&without_tls_address),
        without_tls_address.http_address,
        "TLS without a dedicated address still binds http_address"
    );
    let tls_address: std::net::SocketAddr = "10.0.0.1:3443".parse().unwrap();
    let with_tls_address = libredev_config::Deployment {
        tls: Some(libredev_config::TlsConfig {
            address: Some(tls_address),
            ..tls
        }),
        ..libredev_config::Deployment::default()
    };
    assert_eq!(
        primary_listen_address(&with_tls_address),
        tls_address,
        "the engine remaps legacy --address onto tls.address; that is the bind"
    );
}

#[test]
fn dedicated_tls_address_gets_a_redirect_only_plain_listener() {
    let tls_address: std::net::SocketAddr = "10.0.0.1:3443".parse().unwrap();
    let plain_address: std::net::SocketAddr = "10.0.0.1:3001".parse().unwrap();
    let deployment = libredev_config::Deployment {
        http_address: plain_address,
        access_url: Some("https://canonical.example".parse().unwrap()),
        tls: Some(libredev_config::TlsConfig {
            address: Some(tls_address),
            ..libredev_config::TlsConfig::default()
        }),
        ..libredev_config::Deployment::default()
    };
    assert_eq!(redirect_listen_address(&deployment), Some(plain_address));

    let no_redirect = libredev_config::Deployment {
        tls: Some(libredev_config::TlsConfig {
            redirect_http_to_https: false,
            ..deployment.tls.clone().unwrap()
        }),
        ..deployment.clone()
    };
    assert_eq!(redirect_listen_address(&no_redirect), None);

    let same_address = libredev_config::Deployment {
        tls: Some(libredev_config::TlsConfig {
            address: Some(plain_address),
            ..deployment.tls.clone().unwrap()
        }),
        ..deployment
    };
    assert_eq!(redirect_listen_address(&same_address), None);
}

#[test]
fn startup_migration_lines_cover_all_three_states() {
    assert_eq!(
        startup_migration_lines(None),
        vec!["startup migrations skipped (--migrate-never)".to_owned()]
    );
    assert_eq!(
        startup_migration_lines(Some(&MigrateOutcome::default())),
        vec!["schema is already up to date".to_owned()]
    );
    let applied = MigrateOutcome {
        applied: vec!["0009_oauth2".to_owned(), "0010_auth_shape".to_owned()],
        reverted: Vec::new(),
    };
    assert_eq!(
        startup_migration_lines(Some(&applied)),
        vec![
            "applied 0009_oauth2".to_owned(),
            "applied 0010_auth_shape".to_owned()
        ]
    );
}

#[tokio::test]
async fn boot_without_a_database_fails_closed_before_any_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["server"],
        &Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap()),
    )
    .await;
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("postgres.url is required"),
        "stderr must name the missing binding: {err}"
    );
}

#[tokio::test]
async fn boot_refuses_without_a_root_key_naming_the_exact_controls() {
    // Spec 35 section 5.3: a database-backed deployment without a root key
    // must fail closed, and the message must name the exact flag and env
    // names. The refusal happens before the database is contacted, so the
    // unroutable URL below is never dialed.
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgres://ld:secret@127.0.0.1:1/never-dialed",
        )
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["server"], &env).await;
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty(), "stdout: {out}");
    for control in [
        "--secret-key-file",
        "LIBREDEV_SECRET_KEY_FILE",
        "LIBREDEV_SECRET_KEY",
        "--dangerous-ephemeral-auth",
    ] {
        assert!(err.contains(control), "stderr must name {control}: {err}");
    }
}

#[tokio::test]
async fn ephemeral_auth_opt_in_passes_the_refusal_gate_and_reaches_the_database() {
    // With --dangerous-ephemeral-auth (via env) the gate opens and the boot
    // proceeds to connect the pool; the refused-to-connect loopback URL is
    // the first honest failure. This proves the opt-in changes the decision
    // without booting anything real.
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgres://ld:secret@127.0.0.1:1/never-listening",
        )
        .with("LIBREDEV_DANGEROUS_EPHEMERAL_AUTH", "true")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["server"], &env).await;
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        !err.contains("refusing to boot"),
        "the explicit opt-in must not hit the refusal: {err}"
    );
    assert!(
        err.contains("failed to connect the deployment database"),
        "the boot must advance to the pool: {err}"
    );
}

#[test]
fn log_file_is_accepted_and_boot_reaches_the_database() {
    let scratch = tempfile::tempdir().unwrap();
    let config_dir = scratch.path().join("config");
    std::fs::create_dir(&config_dir).unwrap();
    let log_path = scratch.path().join("boot.log");

    // Use a child process: a successful in-process init would install the
    // process-wide subscriber and interfere with unrelated boot tests. The
    // refused loopback connection proves the old pre-tracing refusal is gone;
    // creation of the configured file proves the sink was initialized first.
    let mut command = Command::new(server_binary_path());
    command.env_clear();
    for key in ["PATH", "HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let output = command
        .env("LIBREDEV_CONFIG_DIR", &config_dir)
        .env(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgres://ld:secret@127.0.0.1:1/never-listening",
        )
        .env("LIBREDEV_DANGEROUS_EPHEMERAL_AUTH", "true")
        .arg("server")
        .arg("--log-file")
        .arg(&log_path)
        .output()
        .expect("run libredev with a configured log file");
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("failed to connect the deployment database"),
        "boot did not reach the database: {err}"
    );
    assert!(!err.contains("not wired in this build"), "old refusal: {err}");
    assert!(log_path.is_file(), "configured log file was not opened");
}

#[tokio::test]
async fn invalid_log_file_fails_before_database_without_disclosing_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "credential-bearing-private-path";
    let log_path = dir.path().join(secret).join("missing").join("boot.log");
    let env = Env::default()
        .with(
            "LIBREDEV_PG_CONNECTION_URL",
            "postgres://ld:secret@127.0.0.1:1/never-listening",
        )
        .with("LIBREDEV_DANGEROUS_EPHEMERAL_AUTH", "true")
        .with("LIBREDEV_LOG_FILE", log_path.to_str().unwrap())
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, _out, err) = run(&["server"], &env).await;
    assert_eq!(code, EXIT_ERROR);
    assert!(
        err.contains("failed to initialize the configured log file"),
        "stderr: {err}"
    );
    assert!(!err.contains(secret), "path leaked: {err}");
    assert!(!err.contains("not wired in this build"), "old refusal: {err}");
    assert!(
        !err.contains("failed to connect the deployment database"),
        "database was contacted before log validation: {err}"
    );
}

#[tokio::test]
async fn write_config_still_short_circuits_before_the_boot_gate() {
    // The packaging verbs keep working even with configurations the boot
    // gate would refuse (--write-config renders, it does not boot).
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let out_path = dir.path().join("resolved.toml");
    let (code, _out, err) = run(
        &["server", "--write-config", out_path.to_str().unwrap()],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(
        Path::new(&out_path).is_file(),
        "resolved config was not written"
    );
}

#[tokio::test]
async fn migrate_never_flag_switches_schema_ownership_in_the_resolved_deployment() {
    // Schema ownership is a config decision the boot acts on through
    // `startup_migration_lines(None)` (covered above): the CLI-level half
    // is that `--migrate-never` reaches the engine and flips the binding
    // the external migration job depends on.
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(
        &["server", "--debug-options", "--migrate-never", "true"],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert_tab_row(
        &out,
        "migrate-never\tLIBREDEV_MIGRATE_NEVER\tflag\t--migrate-never",
    );
    let (code, out, err) = run(
        &["server", "--migrate-never", "true", "--write-config", "-"],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_OK, "stderr: {err}");
    assert!(
        out.contains("migrate_never = true"),
        "the rendered deployment must carry the schema-ownership flip: {out}"
    );
}

#[tokio::test]
async fn config_file_errors_name_the_file_and_exit_one() {
    // Boot refuses bad configuration files as handled errors that point at
    // the offending path; nothing is dialed while the operator fixes them.
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("server.toml");
    std::fs::write(&broken, "this is not valid toml [[[").unwrap();
    let (code, out, err) = run(
        &["server", "--config", broken.to_str().unwrap()],
        &Env::default(),
    )
    .await;
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("invalid TOML in config file") && err.contains("server.toml"),
        "stderr must name the offending file: {err}"
    );

    let missing = dir.path().join("absent.toml");
    let (code, out, err) = run(
        &["server", "--config", missing.to_str().unwrap()],
        &Env::default(),
    )
    .await;
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("failed to read file") && err.contains("absent.toml"),
        "stderr must name the unreadable file: {err}"
    );
}

#[tokio::test]
async fn invalid_flag_values_are_engine_errors_not_clap_usage() {
    // clap accepts any VALUE for the engine-forwarded flags by design; the
    // engine owns parsing, so a bad address surfaces as a handled config
    // failure naming the flag, never as a clap usage error (exit 2).
    let (code, out, err) = run(
        &["server", "--http-address", "not-an-address"],
        &Env::default(),
    )
    .await;
    assert_eq!(code, EXIT_ERROR);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("invalid value for") && err.contains("--http-address"),
        "stderr must name the flag the engine rejected: {err}"
    );
}

// ---------------------------------------------------------------------------
// Binary-spawn proof (CLI-SERVER lane, golden-path leg 1 unblocker). The one
// test that boots the BUILT `libredev` binary: a fresh TestPg database, the
// startup migrations run by the binary itself, `/healthz` readiness on the
// main listener and on the remapped ops listener, first-account bootstrap
// with the configured setup token, real authenticated API round trips,
// durable-store proof of the seeded rows, and a SIGTERM graceful drain.
// ---------------------------------------------------------------------------

/// Upper bound from spawn to the first successful main-listener `/healthz`.
/// The binary must run the full startup migration set against an empty
/// database before it binds anything.
const BOOT_DEADLINE: Duration = Duration::from_secs(90);
/// Upper bound for the dedicated ops (health) listener to answer after the
/// main listener already does: `serve()` spawns it concurrently.
const OPS_DEADLINE: Duration = Duration::from_secs(15);
/// Upper bound on the graceful drain after SIGTERM (the
/// `ServerOptions::shutdown_timeout` default is 30s).
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(60);
/// Comfortably over the server's 52-bit entropy floor, in the style of the
/// golden-path fixture credentials.
const SPAWN_ADMIN_PASSWORD: &str = "cli-spawn-proof-first-owner-2026!";

/// The binary to spawn: `LIBREDEV_TEST_SERVER_BIN` (what
/// `scripts/gate-golden.sh` exports) wins over `CARGO_BIN_EXE_libredev`,
/// which cargo always provides for this package's own bin target, so the
/// proof runs under `cargo test -p libredev-cli` without any extra export.
fn server_binary_path() -> PathBuf {
    if let Some(path) = std::env::var_os("LIBREDEV_TEST_SERVER_BIN") {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "LIBREDEV_TEST_SERVER_BIN points at a missing file ({}); build \
             `cargo build -p libredev-cli --bin libredev` (scripts/gate-golden.sh does)",
            path.display()
        );
        return path;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_libredev"))
}

/// Asks the OS for two DISTINCT currently-free loopback ports (public and
/// ops listener). Both probe listeners are held simultaneously before
/// release so the two ports cannot collide; binding fixed ops ports is the
/// standing gate rule, and the drop-then-spawn race is the standard,
/// accepted cost of the probe.
fn probe_free_loopback_ports() -> (u16, u16) {
    let first = std::net::TcpListener::bind("127.0.0.1:0").expect("probe first free loopback port");
    let second =
        std::net::TcpListener::bind("127.0.0.1:0").expect("probe second free loopback port");
    let ports = (
        first.local_addr().expect("probe address").port(),
        second.local_addr().expect("probe address").port(),
    );
    drop((first, second));
    ports
}

/// SIGTERM without a `libc`/`nix` dev-dependency (this lane does not extend
/// Cargo.toml): the POSIX `kill` utility is the dependency-free surface.
fn send_sigterm(pid: u32) -> std::io::Result<std::process::ExitStatus> {
    let pid = pid.to_string();
    Command::new("kill").args(["-TERM", pid.as_str()]).status()
}

/// The spawned child plus its on-disk log. The [`Drop`] backstop kills the
/// child so a panic in the test can never leak the bound ports.
struct ServerChild {
    child: std::process::Child,
    log_path: PathBuf,
    /// Optional separate stdout capture (the one-time setup token test
    /// splits the streams to prove the token never reaches stdout).
    #[allow(dead_code)]
    stdout_path: Option<PathBuf>,
    /// Scratch dir holding the log and the isolated config dir; it must
    /// outlive the child.
    #[allow(dead_code)]
    scratch: tempfile::TempDir,
}

impl ServerChild {
    /// The child's captured stderr (boot lines plus tracing; the merged
    /// log when stdout shares this file).
    fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_else(|error| {
            format!(
                "<server log {} unreadable: {error}>",
                self.log_path.display()
            )
        })
    }

    /// The child's separately captured stdout, when the test split the
    /// streams.
    #[allow(dead_code)]
    fn read_stdout(&self) -> String {
        let path = self
            .stdout_path
            .as_ref()
            .expect("stdout is captured separately");
        std::fs::read_to_string(path)
            .unwrap_or_else(|error| format!("<stdout log {} unreadable: {error}>", path.display()))
    }

    /// Panics with the full child output appended, so spawn-side
    /// diagnostics are never lost.
    fn fail(&self, message: &str) -> ! {
        panic!(
            "{message}\n--- libredev server child log ---\n{}",
            self.read_log()
        );
    }

    /// SIGTERM, then a bounded wait for the drain to finish with the
    /// spec-11 success exit code (`ServeOutcome::Terminate` maps to 0).
    async fn stop_gracefully(mut self) {
        let pid = self.child.id();
        match send_sigterm(pid) {
            Ok(status) if status.success() => {}
            Ok(status) => self.fail(&format!("`kill -TERM {pid}` failed: {status}")),
            Err(error) => {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("cannot run `kill -TERM {pid}` on this host: {error}");
            }
        }
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DEADLINE;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    let log = self.read_log();
                    assert!(
                        status.success(),
                        "the SIGTERM drain must exit with the success code (spec 11): \
                         {status}\n{log}"
                    );
                    return;
                }
                Ok(None) => {}
                Err(error) => self.fail(&format!("waiting on the child failed: {error}")),
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.fail("server never finished the graceful drain after SIGTERM");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        // Best-effort: never leak the child (or its binds) past the test.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn spawned_binary_boots_bootstraps_and_drains() {
    let Some(pg) = libredev_db::TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP spawned_binary_boots_bootstraps_and_drains: Postgres is unavailable");
        return;
    };
    let fresh = pg
        .fresh_db("cli_server_spawn")
        .await
        .expect("fresh database");

    let binary = server_binary_path();
    let scratch = tempfile::tempdir().expect("scratch dir");
    let config_dir = scratch.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    let log_path = scratch.path().join("server.log");
    let log = std::fs::File::create(&log_path).expect("create server log");
    let log_err = log.try_clone().expect("clone server log handle");
    let (http_port, health_port) = probe_free_loopback_ports();
    let setup_token = "cli-spawn-proof-setup-token";

    // Clean environment: the child boots from this explicit matrix only,
    // never from stray `LIBREDEV_*` variables in the ambient developer env.
    let mut command = Command::new(&binary);
    command.env_clear();
    for key in ["PATH", "HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
        .env("LIBREDEV_CONFIG_DIR", &config_dir)
        .env("LIBREDEV_PG_CONNECTION_URL", &fresh.url)
        .env("LIBREDEV_SECRET_KEY", "ab".repeat(32))
        .env("LIBREDEV_HTTP_ADDRESS", format!("127.0.0.1:{http_port}"))
        .env(
            "LIBREDEV_HEALTHCHECK_ADDRESS",
            format!("127.0.0.1:{health_port}"),
        )
        .env("LIBREDEV_SETUP_TOKEN", setup_token)
        .env("LIBREDEV_DANGEROUS_DISABLE_RATE_LIMITS", "true")
        .env("RUST_LOG", "info")
        .arg("server")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => panic!("spawning {} failed: {error}", binary.display()),
    };
    let mut server = ServerChild {
        child,
        log_path,
        stdout_path: None,
        scratch,
    };

    let http = reqwest::Client::new();
    let base_url = format!("http://127.0.0.1:{http_port}");

    // Main-listener readiness. The binary runs the startup migrations
    // against the fresh database before it binds, so the wait covers the
    // whole boot; an early child exit fails loudly with the child log.
    let boot_deadline = tokio::time::Instant::now() + BOOT_DEADLINE;
    loop {
        if let Some(status) = server.child.try_wait().expect("poll child liveness") {
            server.fail(&format!(
                "server exited (status {status}) before answering GET {base_url}/healthz"
            ));
        }
        let live = matches!(
            http.get(format!("{base_url}/healthz")).send().await,
            Ok(response) if response.status().is_success()
        );
        if live {
            break;
        }
        if tokio::time::Instant::now() >= boot_deadline {
            server.fail(&format!(
                "server never answered GET {base_url}/healthz within {}s",
                BOOT_DEADLINE.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The ops health listener must answer on the REMAPPED address
    // (`LIBREDEV_HEALTHCHECK_ADDRESS`): direct proof that `serve()` bound
    // the dedicated listener without touching the fixed :9120 port.
    let ops_url = format!("http://127.0.0.1:{health_port}/healthz");
    let ops_deadline = tokio::time::Instant::now() + OPS_DEADLINE;
    loop {
        if matches!(
            http.get(&ops_url).send().await,
            Ok(response) if response.status().is_success()
        ) {
            break;
        }
        if tokio::time::Instant::now() >= ops_deadline {
            server.fail(&format!("ops listener never answered GET {ops_url}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The startup announcements (written before `serve()` accepted a
    // connection, line-flushed) must name the actual ephemeral binds.
    let log = server.read_log();
    let announcements = [
        "applied ".to_owned(),
        format!("is listening on http://127.0.0.1:{http_port}"),
        format!("health probes: http://127.0.0.1:{health_port}/"),
    ];
    for announcement in &announcements {
        assert!(
            log.contains(announcement.as_str()),
            "child log lacks the startup announcement {announcement:?}:\n{log}"
        );
    }

    // First-account bootstrap. The setup token is CONFIGURED in this
    // spawn (decision C11 keeps `initial_setup.setup_token` /
    // `LIBREDEV_SETUP_TOKEN` byte-compatible for operator-managed
    // installs; the tokenless path generates one, proven by
    // `spawned_binary_prints_a_one_time_setup_token...`), and the
    // bootstrap API must refuse requests that lack it.
    let bootstrap_url = format!("{base_url}/api/v1/bootstrap");
    let account = json!({
        "email": "admin@cli-spawn.test",
        "username": "admin",
        "password": SPAWN_ADMIN_PASSWORD,
    });
    for refusal in [
        account.clone(),
        json!({ "setup_token": "the-wrong-token", "email": account["email"],
                "username": account["username"], "password": account["password"] }),
    ] {
        let response = http
            .post(&bootstrap_url)
            .json(&refusal)
            .send()
            .await
            .expect("bootstrap refusal request");
        let status = response.status();
        let body: Value = response.json().await.unwrap_or_else(|error| {
            panic!("bootstrap refusal body unreadable ({error}) after {status}")
        });
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "bootstrap without the configured setup token must be refused: {body}"
        );
    }
    let response = http
        .post(&bootstrap_url)
        .json(&json!({
            "setup_token": setup_token,
            "email": account["email"],
            "username": account["username"],
            "password": account["password"],
        }))
        .send()
        .await
        .expect("bootstrap request");
    let status = response.status();
    let body: Value = response
        .json()
        .await
        .unwrap_or_else(|error| panic!("bootstrap body unreadable ({error}) after {status}"));
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "POST /api/v1/bootstrap with the configured token must create the owner: {body}"
    );
    assert_eq!(body["user"]["username"], json!("admin"), "body: {body}");
    let admin_token = body["session_token"]
        .as_str()
        .filter(|token| !token.is_empty())
        .unwrap_or_else(|| panic!("bootstrap response lacks a session token: {body}"))
        .to_owned();

    // Real authenticated round trips through the spawned binary: the
    // sectioned health report must show the database reachable (spec 17
    // section 2.2), and the domain routers must be mounted (the fallback
    // 404 is the only honest existence-hiding answer, router.rs).
    let response = http
        .get(format!("{base_url}/api/v1/health"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .expect("health request");
    let status = response.status();
    let report: Value = response
        .json()
        .await
        .unwrap_or_else(|error| panic!("health body unreadable ({error}) after {status}"));
    assert_eq!(status, reqwest::StatusCode::OK, "report: {report}");
    let sections = report["sections"]
        .as_array()
        .unwrap_or_else(|| panic!("health report lacks sections: {report}"));
    let database = sections
        .iter()
        .find(|section| section["section"] == json!("database"))
        .cloned()
        .unwrap_or_else(|| panic!("no database section: {report}"));
    assert_eq!(
        database["reachable"],
        json!(true),
        "database section unreachable through the spawned server: {database}"
    );
    for path in ["/api/v1/templates", "/api/v1/workspaces"] {
        let response = http
            .get(format!("{base_url}{path}"))
            .bearer_auth(&admin_token)
            .send()
            .await
            .expect("route probe request");
        assert_ne!(
            response.status(),
            reqwest::StatusCode::NOT_FOUND,
            "GET {path} answers the router fallback 404; the booted binary must \
             mount the domain routers it assembles services for"
        );
    }

    // Durable-store proof: the bootstrap landed in the SAME fresh database
    // the child migrated, including the first-owner org membership seeded
    // inside the durable store (commit b177122).
    let pool = fresh.pool().await.expect("pool over the spawned database");
    let username: Option<String> =
        sqlx::query_scalar("SELECT username FROM users WHERE username = 'admin'")
            .fetch_optional(&pool)
            .await
            .expect("query the seeded user");
    assert_eq!(
        username.as_deref(),
        Some("admin"),
        "bootstrap did not persist the first owner in the durable store"
    );
    let memberships: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM organization_members om \
         JOIN users u ON u.id = om.user_id WHERE u.username = 'admin'",
    )
    .fetch_one(&pool)
    .await
    .expect("query the seeded membership");
    pool.close().await;
    assert!(
        memberships >= 1,
        "the first owner has no organization membership rows (seed_first_owner_tx)"
    );

    // Graceful shutdown: SIGTERM starts the bounded drain and the process
    // leaves with the success code (spec 11), with no leaked ports.
    drop(http);
    server.stop_gracefully().await;
    fresh.destroy().await.expect("drop the fresh database");
}

/// Decision C11 tokenless first boot: with NO configured
/// `LIBREDEV_SETUP_TOKEN`, the spawned binary generates a one-time
/// high-entropy token, prints it exactly once to STDERR on the fixed
/// greppable line, and the bootstrap endpoint accepts only that token
/// (loopback included). stdout and stderr are captured to SEPARATE files
/// to prove the token never reaches stdout.
#[tokio::test]
async fn spawned_binary_prints_a_one_time_setup_token_on_tokenless_first_boot() {
    let Some(pg) = libredev_db::TestPg::start_or_skip()
        .await
        .expect("postgres container error")
    else {
        eprintln!("postgres unavailable, skipping the one-time setup token spawn proof");
        return;
    };
    let fresh = pg
        .fresh_db("cli_server_setup_token")
        .await
        .expect("fresh database");

    let binary = server_binary_path();
    let scratch = tempfile::tempdir().expect("scratch dir");
    let config_dir = scratch.path().join("config");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    let stderr_path = scratch.path().join("server.stderr.log");
    let stdout_path = scratch.path().join("server.stdout.log");
    let stderr_log = std::fs::File::create(&stderr_path).expect("create stderr log");
    let stdout_log = std::fs::File::create(&stdout_path).expect("create stdout log");
    let (http_port, health_port) = probe_free_loopback_ports();

    // Same clean env matrix as the configured-token spawn proof, minus
    // `LIBREDEV_SETUP_TOKEN`: this boot must generate its own token.
    let mut command = Command::new(&binary);
    command.env_clear();
    for key in ["PATH", "HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
        .env("LIBREDEV_CONFIG_DIR", &config_dir)
        .env("LIBREDEV_PG_CONNECTION_URL", &fresh.url)
        .env("LIBREDEV_SECRET_KEY", "ab".repeat(32))
        .env("LIBREDEV_HTTP_ADDRESS", format!("127.0.0.1:{http_port}"))
        .env(
            "LIBREDEV_HEALTHCHECK_ADDRESS",
            format!("127.0.0.1:{health_port}"),
        )
        .env("LIBREDEV_DANGEROUS_DISABLE_RATE_LIMITS", "true")
        .env("RUST_LOG", "info")
        .arg("server")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_log))
        .stderr(Stdio::from(stderr_log));
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => panic!("spawning {} failed: {error}", binary.display()),
    };
    let mut server = ServerChild {
        child,
        log_path: stderr_path,
        stdout_path: Some(stdout_path),
        scratch,
    };

    let http = reqwest::Client::new();
    let base_url = format!("http://127.0.0.1:{http_port}");
    let boot_deadline = tokio::time::Instant::now() + BOOT_DEADLINE;
    loop {
        if let Some(status) = server.child.try_wait().expect("poll child liveness") {
            server.fail(&format!(
                "server exited (status {status}) before answering GET {base_url}/healthz"
            ));
        }
        let live = matches!(
            http.get(format!("{base_url}/healthz")).send().await,
            Ok(response) if response.status().is_success()
        );
        if live {
            break;
        }
        if tokio::time::Instant::now() >= boot_deadline {
            server.fail(&format!(
                "server never answered GET {base_url}/healthz within {}s",
                BOOT_DEADLINE.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The fixed line exists exactly once on stderr (the token is minted
    // during assembly, strictly before the listener that answered above).
    let stderr_text = server.read_log();
    let token_lines: Vec<&str> = stderr_text
        .lines()
        .filter(|line| line.starts_with(ONE_TIME_SETUP_TOKEN_PREFIX))
        .collect();
    assert_eq!(
        token_lines.len(),
        1,
        "stderr must carry exactly one one-time setup token line:\n{stderr_text}"
    );
    let setup_token = token_lines[0][ONE_TIME_SETUP_TOKEN_PREFIX.len()..].to_owned();
    assert!(
        setup_token.len() >= 40 && setup_token.bytes().all(|b| b.is_ascii_graphic()),
        "the generated token must be high-entropy base64url, got {:?}",
        setup_token.len()
    );

    // Never stdout: the CLI's stdout announcements are not a token channel.
    let stdout_text = server.read_stdout();
    assert!(
        !stdout_text.contains(&setup_token),
        "the one-time setup token leaked to stdout:\n{stdout_text}"
    );

    // The printed token IS the acceptance credential: missing 403, wrong
    // 403, the grepped value 201 (no loopback exemption).
    let bootstrap_url = format!("{base_url}/api/v1/bootstrap");
    let account = json!({
        "email": "admin@cli-token.test",
        "username": "admin",
        "password": SPAWN_ADMIN_PASSWORD,
    });
    for refusal in [
        account.clone(),
        json!({ "setup_token": "not-the-printed-token", "email": account["email"],
                "username": account["username"], "password": account["password"] }),
    ] {
        let response = http
            .post(&bootstrap_url)
            .json(&refusal)
            .send()
            .await
            .expect("bootstrap refusal request");
        let status = response.status();
        let body: Value = response.json().await.unwrap_or_else(|error| {
            panic!("bootstrap refusal body unreadable ({error}) after {status}")
        });
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "bootstrap without the printed setup token must be refused: {body}"
        );
    }
    let response = http
        .post(&bootstrap_url)
        .json(&json!({
            "setup_token": setup_token,
            "email": account["email"],
            "username": account["username"],
            "password": account["password"],
        }))
        .send()
        .await
        .expect("bootstrap request");
    let status = response.status();
    let body: Value = response
        .json()
        .await
        .unwrap_or_else(|error| panic!("bootstrap body unreadable ({error}) after {status}"));
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "POST /api/v1/bootstrap with the printed one-time token must create the owner: {body}"
    );

    // A second attempt after accounts exist is 409 regardless of token
    // (the emptiness gate is the consumption point, unchanged).
    let response = http
        .post(&bootstrap_url)
        .json(&json!({
            "setup_token": setup_token,
            "email": "second@cli-token.test",
            "username": "second",
            "password": SPAWN_ADMIN_PASSWORD,
        }))
        .send()
        .await
        .expect("second bootstrap request");
    assert_eq!(response.status(), reqwest::StatusCode::CONFLICT);

    drop(http);
    server.stop_gracefully().await;
    fresh.destroy().await.expect("drop the fresh database");
}
