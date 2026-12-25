//! Gate 98 security-config CLI help-surface tests
//! (reports/security-config-cli-help.md).
//!
//! Scope is exactly the CLI help surface for the gate-95 deployment-security
//! registrations: `--http-additional-csp-policy`, the SMTP client-certificate
//! path pair, the OIDC PKI/JWT client-assertion path fields, and the RDS IAM
//! PostgreSQL authentication fields. The CLI exposes these through the
//! existing inventory-driven registration in `cli.rs` (the
//! `libredev_config::flag_names()` fold inside `ServerArgs::augment_args`),
//! so this lane adds no static flag definitions — these tests prove that
//! every contract-required flag is exposed exactly once with its canonical
//! env/TOML mapping, that values pass through the CLI unparsed into the
//! engine's existing list-binding machinery, that default-no-flag behavior
//! and the handled-error/exit-code idioms are preserved, that private keys,
//! RDS tokens, and PEM contents never appear on the help/provenance surface,
//! and that the gate-85/gate-94 command trees are unchanged.
//!
//! Domain behaviors (CSP grammar, boot composition, PEM parsing, RDS token
//! signing) stay owned by their own suites; nothing here re-implements a
//! domain fake or compiles/refuses policies in the CLI.

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::{Cli, Command as CliCommand, ServerArgs, ServerCommand};
use libredev_cli::{EXIT_ERROR, EXIT_OK, EXIT_USAGE};

/// The full canonical security surface gate 95 registered and this gate
/// verifies is exposed: (long flag, canonical env name). Names come from the
/// domain contracts (`reports/additive-csp-policy-configuration.md`,
/// `reports/smtp-client-certificate-authentication.md`,
/// `reports/oidc-pki-jwt-client-assertions.md`,
/// `reports/aws-rds-iam-postgresql-authentication.md`) and gate 95's
/// `OVERRIDES` registrations, never invented here.
const SECURITY_SURFACE: &[(&str, &str)] = &[
    ("http-additional-csp-policy", "LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY"),
    (
        "postgres-authentication-mode",
        "LIBREDEV_POSTGRES_AUTHENTICATION_MODE",
    ),
    ("postgres-aws-region", "LIBREDEV_POSTGRES_AWS_REGION"),
    ("oidc-client-key-file", "LIBREDEV_OIDC_CLIENT_KEY_FILE"),
    ("oidc-client-cert-file", "LIBREDEV_OIDC_CLIENT_CERT_FILE"),
    ("oidc-assertion-subject", "LIBREDEV_OIDC_ASSERTION_SUBJECT"),
    ("oidc-assertion-kid", "LIBREDEV_OIDC_ASSERTION_KID"),
    ("oidc-assertion-x5t", "LIBREDEV_OIDC_ASSERTION_X5T"),
    (
        "oidc-assertion-lifetime-secs",
        "LIBREDEV_OIDC_ASSERTION_LIFETIME_SECS",
    ),
    ("smtp-client-cert-file", "LIBREDEV_SMTP_CLIENT_CERT_FILE"),
    ("smtp-client-key-file", "LIBREDEV_SMTP_CLIENT_KEY_FILE"),
];

/// Drive `execute` with a synthetic binary name.
async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| (*argument).to_owned()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

/// A local-only environment: isolated session/config dir, nothing else set.
fn local_env() -> (tempfile::TempDir, Env) {
    let dir = tempfile::tempdir().expect("temp config dir");
    let env = Env::default().with(
        "LIBREDEV_CONFIG_DIR",
        dir.path().to_str().expect("utf8 path"),
    );
    (dir, env)
}

fn parse_server(argv: &[&str]) -> ServerArgs {
    let mut full = vec!["libredev", "server"];
    full.extend_from_slice(argv);
    let parsed = Cli::try_parse_from(full).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    match parsed.command {
        CliCommand::Server(args) => *args,
        other => panic!("expected the server command, got {other:?}"),
    }
}

fn server_subcommand(argv: &[&str]) -> ServerCommand {
    let mut full = vec!["libredev", "server"];
    full.extend_from_slice(argv);
    let parsed = Cli::try_parse_from(full).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    match parsed.command {
        CliCommand::Server(args) => args.command.expect("expected a server subcommand"),
        other => panic!("expected the server command, got {other:?}"),
    }
}

fn help_text(argv: &[&str]) -> String {
    let mut full = vec!["libredev"];
    full.extend_from_slice(argv);
    Cli::try_parse_from(full)
        .expect_err("--help renders through the error channel")
        .render()
        .to_string()
}

/// About prose wraps at the terminal width, so phrase assertions run through
/// whitespace normalization instead of matching raw help bytes.
fn flattened(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The `server` subtree of the clap tree.
fn server_command() -> clap::Command {
    let mut root = Cli::command_tree();
    root.find_subcommand_mut("server")
        .expect("the server command is registered")
        .clone()
}

/// Every long flag name declared on `command` and (recursively) its
/// subcommands.
fn long_names(command: &clap::Command) -> Vec<&str> {
    let mut names: Vec<&str> = command
        .get_arguments()
        .filter_map(|arg| arg.get_long())
        .collect();
    for subcommand in command.get_subcommands() {
        names.extend(long_names(subcommand));
    }
    names
}

/// The `Commands:` block of a rendered help page (options live under
/// `Options:` and must not blur the verb assertions).
fn commands_section(help: &str) -> &str {
    let start = help.find("Commands:").expect("help has a Commands section");
    let rest = &help[start..];
    let end = rest.find("Options:").unwrap_or(rest.len());
    &rest[..end]
}

fn has_tab_row(table: &str, row: &str) -> bool {
    table
        .lines()
        .any(|line| line.split('\t').collect::<Vec<_>>() == row.split('\t').collect::<Vec<_>>())
}

// ---------------------------------------------------------------------------
// Help-surface exposure: exact canonical names, exactly once
// ---------------------------------------------------------------------------

#[test]
fn security_inventory_exposes_every_new_flag_and_env_name_once() {
    let flags = libredev_config::flag_names();
    let envs = libredev_config::env_var_names();
    for (flag, env) in SECURITY_SURFACE {
        assert!(
            flags.iter().filter(|name| name == flag).count() == 1,
            "--{flag} must appear exactly once in flag_names()"
        );
        assert!(
            envs.iter().filter(|name| name == env).count() == 1,
            "{env} must appear exactly once in env_var_names()"
        );
    }
}

#[test]
fn server_help_documents_each_new_security_flag() {
    let help = help_text(&["server", "--help"]);
    for (flag, _) in SECURITY_SURFACE {
        // The inventory loop renders each config flag with the shared
        // `<VALUE>` placeholder and no invented per-flag prose.
        assert!(
            help.contains(&format!("--{flag} <VALUE>")),
            "server help must expose --{flag} as a valued option:\n{help}"
        );
    }
    // The whole tree stays valid (catches duplicate ids/aliases introduced
    // anywhere, including by this surface).
    Cli::command_tree().debug_assert();
}

#[test]
fn security_flags_are_registered_exactly_once_with_no_alias_duplicates() {
    let server = server_command();
    let names = long_names(&server);
    for (flag, _) in SECURITY_SURFACE {
        assert_eq!(
            names.iter().filter(|name| name == flag).count(),
            1,
            "--{flag} must be registered exactly once on the server parser"
        );
        for arg in server
            .get_arguments()
            .filter(|arg| arg.get_long() == Some(*flag))
        {
            // Aliasing a security flag would open a second config path;
            // the inventory contract keeps exactly one canonical name.
            assert!(
                arg.get_all_aliases().is_none_or(|aliases| aliases.is_empty()),
                "--{flag} must not gain aliases"
            );
        }
    }
}

#[test]
fn no_inline_pem_token_or_replacement_flags_are_registered_anywhere() {
    // Contracts pin path-only credentials and closed values: no near-miss
    // flag may exist that would carry key material, an RDS token, an inline
    // PEM document, or a replacement CSP policy.
    let forbidden = [
        "oidc-client-key",
        "oidc-client-cert",
        "oidc-client-assertion",
        "oidc-assertion",
        "smtp-client-cert",
        "smtp-client-key",
        "http-csp-policy",
        "http-additional-csp",
        "additional-csp-policy",
        "postgres-rds-token",
        "postgres-auth-token",
        "rds-token",
        "postgres-aws-access-key",
        "postgres-aws-secret-key",
    ];
    let root = Cli::command_tree();
    let names = long_names(&root);
    for flag in forbidden {
        assert!(
            !names.iter().any(|name| *name == flag),
            "--{flag} must not exist: contracts forbid inline PEM/token/secret options and duplicate config paths"
        );
    }
    for name in &names {
        assert!(
            !name.to_ascii_lowercase().contains("pem"),
            "no flag may take inline PEM: found --{name}"
        );
    }
    // Help text itself never carries PEM armor or key vocabulary.
    let help = help_text(&["server", "--help"]);
    for marker in ["BEGIN", "PRIVATE KEY", "-----"] {
        assert!(!help.contains(marker), "help leaked {marker:?}");
    }
}

// ---------------------------------------------------------------------------
// Parsing: the CLI stays a thin pass-through to the engine's bindings
// ---------------------------------------------------------------------------

#[test]
fn additional_csp_policy_passes_through_clap_as_one_raw_value() {
    // The list binding (`parse_strings` on the canonical key) is the only
    // parser; clap must not split, trim, or interpret the policy text.
    let raw = "script-src https://cdn.example, connect-src wss://live.example";
    let args = parse_server(&["--http-additional-csp-policy", raw]);
    let flags = args.to_flags();
    let hits: Vec<&String> = flags
        .iter()
        .filter(|(name, _)| name == "http-additional-csp-policy")
        .map(|(_, value)| value)
        .collect();
    assert_eq!(hits.len(), 1, "the flag forwards exactly one pair");
    assert_eq!(hits[0], raw, "the CLI must forward the policy unparsed");
}

#[test]
fn security_flags_round_trip_through_the_existing_binding_machinery() {
    // End-to-end proof through the *existing* list/path binding machinery:
    // the comma list lands as parsed TOML array entries and the credential
    // fields stay operator-supplied paths under their canonical keys. The
    // nonexistent paths are loadable precisely because the CLI and config
    // layers never read file contents (boot owns that).
    let (_dir, env) = local_env();
    let (code, out, err) = run(
        &[
            "server",
            "--http-additional-csp-policy",
            "script-src https://cdn.example,connect-src wss://live.example",
            "--smtp-host",
            "smtp.example",
            "--smtp-client-cert-file",
            "/etc/libredev/smtp_client.pem",
            "--smtp-client-key-file",
            "/etc/libredev/smtp_client.key",
            "--oidc-client-key-file",
            "/etc/libredev/oidc_client.key",
            "--oidc-client-cert-file",
            "/etc/libredev/oidc_client.pem",
            "--postgres-authentication-mode",
            "password",
            "--postgres-aws-region",
            "eu-central-1",
            "--write-config",
            "-",
        ],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_OK, "resolved config must render: {err}");
    let flat = flattened(&out);
    for expected in [
        "additional_csp_policy = [",
        "\"script-src https://cdn.example\"",
        "\"connect-src wss://live.example\"",
        "client_cert_file = \"/etc/libredev/smtp_client.pem\"",
        "client_key_file = \"/etc/libredev/smtp_client.key\"",
        "client_key_file = \"/etc/libredev/oidc_client.key\"",
        "client_cert_file = \"/etc/libredev/oidc_client.pem\"",
        "authentication_mode = \"password\"",
        "aws_region = \"eu-central-1\"",
    ] {
        assert!(flat.contains(expected), "rendered config lacks {expected:?}:\n{flat}");
    }
    // Only paths were ever configured, so no secret-shaped text may render.
    for marker in ["BEGIN", "PRIVATE KEY", "-----"] {
        assert!(!out.contains(marker), "rendered config leaked {marker:?}");
    }
}

// ---------------------------------------------------------------------------
// Environment fallback through the canonical names
// ---------------------------------------------------------------------------

#[test]
fn environment_fallback_drives_every_new_binding() {
    // `--debug-options` renders the engine's source table and exits without
    // booting, proving each canonical env name reaches its binding through
    // the existing loader path (`server_config_loader` ->
    // `ConfigLoader::with_env(env.config_vars())`).
    let (_dir, env) = local_env();
    let env = env
        .with(
            "LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY",
            "script-src https://env.example",
        )
        .with(
            "LIBREDEV_SMTP_CLIENT_CERT_FILE",
            "/etc/libredev/env_smtp_client.pem",
        )
        .with(
            "LIBREDEV_SMTP_CLIENT_KEY_FILE",
            "/etc/libredev/env_smtp_client.key",
        )
        .with(
            "LIBREDEV_OIDC_CLIENT_KEY_FILE",
            "/etc/libredev/env_oidc_client.key",
        )
        .with(
            "LIBREDEV_OIDC_CLIENT_CERT_FILE",
            "/etc/libredev/env_oidc_client.pem",
        )
        .with("LIBREDEV_OIDC_ASSERTION_SUBJECT", "svc-subject")
        .with("LIBREDEV_OIDC_ASSERTION_KID", "env-key-1")
        .with("LIBREDEV_OIDC_ASSERTION_X5T", "sha256")
        .with("LIBREDEV_OIDC_ASSERTION_LIFETIME_SECS", "120")
        .with("LIBREDEV_POSTGRES_AUTHENTICATION_MODE", "awsiamrds")
        .with("LIBREDEV_POSTGRES_AWS_REGION", "eu-central-1");
    let (code, out, err) = run(&["server", "--debug-options"], &env).await;
    assert_eq!(code, EXIT_OK, "the source table must render: {err}");
    for (flag, env_name) in SECURITY_SURFACE {
        assert!(
            has_tab_row(&out, &format!("{flag}\t{env_name}\tenv\t{env_name}")),
            "the source table must attribute {flag} to {env_name}:\n{out}"
        );
    }
    // Origins name inputs, never values: no configured value may appear.
    for leaked in [
        "env.example",
        ".pem",
        ".key",
        "awsiamrds",
        "eu-central-1",
        "svc-subject",
        "env-key-1",
        "sha256",
        "120",
    ] {
        assert!(
            !out.contains(leaked),
            "debug options leaked the value {leaked:?}:\n{out}"
        );
    }
}

#[test]
fn flag_provenance_names_the_flag_and_never_the_value() {
    let (_dir, env) = local_env();
    let (code, out, err) = run(
        &[
            "server",
            "--debug-options",
            "--http-additional-csp-policy",
            "script-src https://flag.example",
            "--smtp-client-key-file",
            "/etc/libredev/flag_client.key",
        ],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_OK, "{err}");
    assert!(
        has_tab_row(
            &out,
            "http-additional-csp-policy\tLIBREDEV_HTTP_ADDITIONAL_CSP_POLICY\tflag\t--http-additional-csp-policy"
        ),
        "the flag source row is missing:\n{out}"
    );
    assert!(
        has_tab_row(
            &out,
            "smtp-client-key-file\tLIBREDEV_SMTP_CLIENT_KEY_FILE\tflag\t--smtp-client-key-file"
        ),
        "the flag source row is missing:\n{out}"
    );
    assert!(!out.contains("flag.example") && !out.contains("flag_client.key"), "{out}");
}

#[tokio::test]
async fn environment_list_value_parses_through_the_existing_list_binding() {
    let (_dir, env) = local_env();
    let env = env.with(
        "LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY",
        "img-src https://img.example, connect-src wss://ws.example",
    );
    let (code, out, err) = run(&["server", "--write-config", "-"], &env).await;
    assert_eq!(code, EXIT_OK, "the env list must resolve: {err}");
    let flat = flattened(&out);
    assert!(flat.contains("additional_csp_policy = ["), "{flat}");
    assert!(
        flat.contains("\"img-src https://img.example\"")
            && flat.contains("\"connect-src wss://ws.example\""),
        "the canonical env name must land as parsed list entries:\n{flat}"
    );
}

// ---------------------------------------------------------------------------
// Default-no-flag compatibility
// ---------------------------------------------------------------------------

#[tokio::test]
async fn default_no_flag_builds_keep_the_empty_surface() {
    // No new flag or variable: the additive CSP list stays empty (the
    // emitted header stays byte-identical server-side), and no credential
    // field renders. This is the unchanged behavior for existing
    // deployments.
    let (dir, env) = local_env();
    let (code, out, err) = run(&["server", "--write-config", "-"], &env).await;
    assert_eq!(code, EXIT_OK, "{err}");
    let flat = flattened(&out);
    assert!(
        flat.contains("additional_csp_policy = []"),
        "the CSP list must default to empty:\n{flat}"
    );
    for absent in [
        "client_cert_file",
        "client_key_file",
        "authentication_mode",
        "aws_region",
    ] {
        assert!(
            !flat.contains(&format!("{absent} =")),
            "{absent} must stay absent by default:\n{flat}"
        );
    }
    let (code, out, err) = run(
        &[
            "server",
            "--http-additional-csp-policy",
            "",
            "--write-config",
            "-",
        ],
        &env,
    )
    .await;
    assert_eq!(
        code, EXIT_OK,
        "an empty value resolves to the same empty list: {err}"
    );
    assert!(
        flattened(&out).contains("additional_csp_policy = []"),
        "an empty flag value must not invent an entry:\n{out}"
    );
    // The default layer is visible in the source table too.
    let (code, out, err) = run(&["server", "--debug-options"], &env).await;
    assert_eq!(code, EXIT_OK, "{err}");
    assert!(
        has_tab_row(
            &out,
            "http-additional-csp-policy\tLIBREDEV_HTTP_ADDITIONAL_CSP_POLICY\tdefault\t-"
        ),
        "the default source row is missing:\n{out}"
    );
    drop(dir);
}

// ---------------------------------------------------------------------------
// Handled errors and exit-code idioms
// ---------------------------------------------------------------------------

#[tokio::test]
async fn closed_set_mode_refusals_are_handled_errors_for_flag_and_env() {
    // The closed set is enforced by the config binding (gate 95) at load
    // time; the CLI forwards and the root error path renders. `--write-config`
    // still short-circuits before boot, so the refusal proves the binding
    // boundary, not a server start.
    let (_dir, env) = local_env();
    let (code, out, err) = run(
        &[
            "server",
            "--postgres-authentication-mode",
            "bogus",
            "--write-config",
            "-",
        ],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_ERROR, "an invalid mode is a handled error: {err}");
    assert!(out.is_empty(), "a refusal prints no configuration");
    assert!(err.contains("password or awsiamrds"), "{err}");

    let (_dir, env) = local_env();
    let env = env.with("LIBREDEV_POSTGRES_AUTHENTICATION_MODE", "aws-iam");
    let (code, out, err) = run(&["server", "--write-config", "-"], &env).await;
    assert_eq!(code, EXIT_ERROR, "an invalid env mode is a handled error: {err}");
    assert!(out.is_empty());
    assert!(err.contains("password or awsiamrds"), "{err}");
}

#[tokio::test]
async fn half_configured_smtp_pair_refuses_before_any_connection() {
    // The pair rule lives in config validation (gate 95); through the CLI it
    // must reach the boot path as a handled error (exit 1) naming both
    // canonical keys, with no stdout, no boot, and no secret-shaped text.
    let (_dir, env) = local_env();
    let (code, out, err) = run(
        &[
            "server",
            "--smtp-host",
            "smtp.example",
            "--smtp-client-cert-file",
            "/etc/libredev/smtp_client.pem",
        ],
        &env,
    )
    .await;
    assert_eq!(code, EXIT_ERROR, "a half pair must refuse: {err}");
    assert!(out.is_empty(), "a refusal prints nothing");
    assert!(err.contains("must be configured together"), "{err}");
    assert!(err.contains("smtp.client_key_file"), "{err}");
    assert!(!err.contains("listening"), "the server must not boot: {err}");
    for marker in ["BEGIN", "PRIVATE KEY"] {
        assert!(!err.contains(marker), "the refusal leaked {marker:?}: {err}");
    }
}

#[tokio::test]
async fn unknown_security_flag_and_env_names_keep_refusing() {
    // Unknown-flag refusal stays a clap usage error (exit 2)...
    let (_dir, env) = local_env();
    let (code, out, err) = run(&["server", "--http-additional-csp-polic", "x"], &env).await;
    assert_eq!(code, EXIT_USAGE, "a misspelled flag is a usage error: {err}");
    assert!(out.is_empty());
    assert!(err.contains("unexpected argument"), "{err}");

    // ...and an unknown near-miss variable still refuses through the
    // engine's classification, so no hidden alias was introduced here.
    let (_dir, env) = local_env();
    let env = env.with("LIBREDEV_HTTP_ADDITIONAL_CSP_POLICIES", "script-src https://x.example");
    let (code, out, err) = run(&["server", "--write-config", "-"], &env).await;
    assert_eq!(code, EXIT_ERROR, "an unknown variable must refuse: {err}");
    assert!(out.is_empty());
    assert!(err.contains("unknown environment variable"), "{err}");
}

// ---------------------------------------------------------------------------
// Registration-source invariants (no duplicates, single inventory path)
// ---------------------------------------------------------------------------

#[test]
fn security_flags_are_registered_once_from_the_inventory_only() {
    // This lane adds no static definitions: none of the new flag or env
    // names may be hardcoded in the CLI sources. If a future edit hardcodes
    // one next to the inventory loop, clap's duplicate-id debug_assert also
    // fires, but this scan names the offending lane directly.
    let cli_src = include_str!("../src/cli.rs");
    let lib_src = include_str!("../src/lib.rs");
    for (flag, env) in SECURITY_SURFACE {
        assert!(
            !cli_src.contains(*flag) && !lib_src.contains(*flag),
            "--{flag} must come from flag_names(), never a hardcoded CLI definition"
        );
        assert!(
            !cli_src.contains(*env) && !lib_src.contains(*env),
            "{env} must come from the config engine, never a hardcoded CLI fallback"
        );
    }
    // The inventory fold/collect/merge passes exist exactly once each, and
    // the server dispatch feeds one flag vector into the loader.
    for marker in [
        "let cmd = libredev_config::flag_names()",
        "let flags = libredev_config::flag_names()",
        "for flag in libredev_config::flag_names()",
    ] {
        assert_eq!(
            cli_src.matches(marker).count(),
            1,
            "{marker} must appear exactly once in cli.rs"
        );
    }
    assert_eq!(
        lib_src.matches("loader.flags(args.to_flags())").count(),
        1,
        "the server loader must consume the flag vector through one seam"
    );
    // CSP grammar stays out of the CLI entirely.
    assert!(!cli_src.to_ascii_lowercase().contains("csp"));
    assert!(!lib_src.to_ascii_lowercase().contains("csp"));
}

// ---------------------------------------------------------------------------
// Gate-85 / gate-94 command trees are unchanged by this lane
// ---------------------------------------------------------------------------

#[test]
fn gate_85_and_gate_94_trees_are_unchanged() {
    let root_help = flattened(&help_text(&["--help"]));
    for expected in [
        "experiments",
        "prebuilds",
        "external-workspaces",
        "doctor",
        "support",
    ] {
        assert!(
            root_help.contains(expected),
            "root help lost {expected:?}:\n{root_help}"
        );
    }

    let server_help = help_text(&["server", "--help"]);
    let commands = commands_section(&server_help);
    for verb in [
        "create-admin-user",
        "migration-preflight-check",
        "oidc-migration",
        "rotate-vapid-keypair",
    ] {
        assert!(commands.contains(verb), "server help lost {verb:?}:\n{commands}");
    }
    for hidden in ["migrate", "healthcheck"] {
        assert!(
            !commands.contains(hidden),
            "`server {hidden}` must stay hidden:\n{commands}"
        );
    }

    let root = Cli::command_tree();
    let server = server_command();
    let verb = |command: &clap::Command, name: &str| {
        command
            .get_subcommands()
            .find(|subcommand| subcommand.get_name() == name)
    };
    for name in [
        "create-admin-user",
        "migration-preflight-check",
        "oidc-migration",
        "rotate-vapid-keypair",
    ] {
        assert!(
            verb(&server, name).is_some_and(|subcommand| !subcommand.is_hide_set()),
            "the {name} verb must stay visible"
        );
    }
    for name in ["migrate", "healthcheck"] {
        assert!(
            verb(&server, name).is_some_and(clap::Command::is_hide_set),
            "the hidden {name} verb must stay hidden"
        );
    }
    assert!(
        verb(&root, "migrate").is_some_and(clap::Command::is_hide_set),
        "the root migrate group must stay hidden"
    );

    // Registration parses exactly as before (pure clap, no execution).
    assert!(matches!(
        server_subcommand(&["migration-preflight-check"]),
        ServerCommand::MigrationPreflightCheck(_)
    ));
    let ServerCommand::OidcMigration { args } = server_subcommand(&[
        "oidc-migration", "--", "--from", "https://old.example", "--to", "https://new.example",
        "--as", "admin",
    ]) else {
        panic!("oidc-migration must parse")
    };
    assert_eq!(args.len(), 6, "the pass-through tail is untouched");
    let ServerCommand::RotateVapidKeypair { confirm } =
        server_subcommand(&["rotate-vapid-keypair", "--confirm", "rotate"])
    else {
        panic!("rotate-vapid-keypair must parse")
    };
    assert_eq!(confirm.as_deref(), Some("rotate"));
    assert!(matches!(server_subcommand(&["migrate"]), ServerCommand::Migrate));
    for group in [
        vec!["prebuilds", "pause"],
        vec!["prebuild", "resume"],
        vec!["external-workspaces", "list"],
    ] {
        let mut full = vec!["libredev"];
        full.extend_from_slice(&group);
        let parsed = Cli::try_parse_from(full).unwrap_or_else(|error| panic!("{group:?}: {error}"));
        assert!(
            matches!(parsed.command, CliCommand::Prebuilds(_) | CliCommand::ExternalWorkspaces(_)),
            "{group:?} must still reach its gate-94 group"
        );
    }
    for argv in [
        vec!["libredev", "migrate", "up"],
        vec!["libredev", "migrate", "down"],
        vec!["libredev", "experiments"],
    ] {
        assert!(
            Cli::try_parse_from(argv.clone()).is_ok(),
            "{argv:?} must still parse"
        );
    }
}
