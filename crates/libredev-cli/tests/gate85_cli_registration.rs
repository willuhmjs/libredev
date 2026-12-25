//! Gate 85 CLI/client registration tests (reports/operator-workflows-cli-integration.md).
//!
//! Scope is the registration glue added by the integration lane: the clap
//! variants/help surface for `server oidc-migration`,
//! `server migration-preflight-check`, `server rotate-vapid-keypair`, and
//! `experiments`; the pass-through contracts from clap into each domain
//! module's authoritative parser/gate; the safety invariants that must hold
//! *before* any database or network contact; and the guarantee that no
//! module is declared twice and the client crate stayed unregistered
//! because gates 75/83/84 already registered what they reuse.
//!
//! The domain behaviors themselves (planning, apply, refusal shapes) are
//! owned and covered by each module's inline suite and its report's
//! contract tests; nothing here re-implements a domain fake. Tests that
//! would need a live PostgreSQL or a live OIDC provider are intentionally
//! not asserted here — they belong to each report's PG suite.

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::{Cli, Command, ExperimentsArgs, OutputFormat, ServerCommand};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Drive `execute` with a synthetic binary name and injected stdin.
async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    run_with_stdin(argv, env, "").await
}

async fn run_with_stdin(argv: &[&str], env: &Env, stdin: &str) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| (*argument).to_owned()));
    let mut input = std::io::Cursor::new(stdin.to_owned());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code =
        libredev_cli::execute_with_input(full, env, &mut input, false, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn temp_config_env() -> (tempfile::TempDir, Env) {
    let dir = tempfile::tempdir().expect("temp config dir");
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().expect("utf8 path"));
    (dir, env)
}

fn server_subcommand(argv: &[&str]) -> ServerCommand {
    let cli = Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    let Command::Server(args) = cli.command else {
        panic!("expected the server group")
    };
    args.command.expect("expected a server subcommand")
}

fn experiments_args(argv: &[&str]) -> ExperimentsArgs {
    let cli = Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    let Command::Experiments(args) = cli.command else {
        panic!("expected the experiments command")
    };
    args
}

// ---------------------------------------------------------------------------
// clap variant / help registration
// ---------------------------------------------------------------------------

#[test]
fn clap_registers_all_gate_85_server_verbs() {
    let ServerCommand::MigrationPreflightCheck(args) =
        server_subcommand(&["libredev", "server", "migration-preflight-check"])
    else {
        panic!("migration-preflight-check must parse")
    };
    assert_eq!(args.pg_connection_url, None);

    let ServerCommand::MigrationPreflightCheck(args) = server_subcommand(&[
        "libredev",
        "server",
        "migration-preflight-check",
        "--pg-connection-url",
        "postgresql://operator@db/libredev",
    ]) else {
        panic!("migration-preflight-check accepts the shared migrate-db flag")
    };
    assert_eq!(
        args.pg_connection_url.as_deref(),
        Some("postgresql://operator@db/libredev")
    );

    let ServerCommand::OidcMigration { args } = server_subcommand(&[
        "libredev",
        "server",
        "oidc-migration",
        "--",
        "--from",
        "https://old.example",
        "--to",
        "https://new.example",
        "--as",
        "admin",
    ]) else {
        panic!("oidc-migration must parse")
    };
    assert_eq!(
        args.iter().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "--from",
            "https://old.example",
            "--to",
            "https://new.example",
            "--as",
            "admin",
        ]
    );

    let ServerCommand::RotateVapidKeypair { confirm } =
        server_subcommand(&["libredev", "server", "rotate-vapid-keypair"])
    else {
        panic!("rotate-vapid-keypair must parse")
    };
    assert_eq!(confirm, None);

    let ServerCommand::RotateVapidKeypair { confirm } =
        server_subcommand(&["libredev", "server", "rotate-vapid-keypair", "--confirm", "rotate"])
    else {
        panic!("rotate-vapid-keypair --confirm must parse")
    };
    assert_eq!(confirm.as_deref(), Some("rotate"));
}

fn help_text(argv: &[&str]) -> String {
    let mut full = vec!["libredev"];
    full.extend_from_slice(argv);
    Cli::try_parse_from(full)
        .expect_err("--help renders through the error channel")
        .render()
        .to_string()
}

#[test]
fn help_documents_every_registered_verb_and_flag() {
    // About prose wraps at the terminal width, so help assertions pin the
    // stable tokens: verb names and flag names never get re-wrapped.
    let server_help = help_text(&["server", "--help"]);
    for expected in [
        "migration-preflight-check",
        "oidc-migration",
        "rotate-vapid-keypair",
    ] {
        assert!(
            server_help.contains(expected),
            "server help must list {expected:?}:\n{server_help}"
        );
    }
    // The immediate-apply packaging verb stays hidden exactly as before.
    // (Scoped to the Commands list because the server config surface has a
    // `--migrate-never` option, which lives under Options, not Commands.)
    let commands = &server_help[server_help
        .find("Commands:")
        .expect("server help must have a Commands section")..];
    assert!(
        !commands.contains("migrate"),
        "the hidden `server migrate` verb must not become visible:\n{commands}"
    );

    assert!(
        help_text(&["server", "migration-preflight-check", "--help"]).contains("--pg-connection-url"),
        "preflight help must expose the shared migrate-db flag"
    );
    let oidc_help = help_text(&["server", "oidc-migration", "--help"]);
    assert!(
        oidc_help.contains("ARGS"),
        "the pass-through tail must be a documented positional:\n{oidc_help}"
    );
    let rotate_help = help_text(&["server", "rotate-vapid-keypair", "--help"]);
    assert!(
        rotate_help.contains("--confirm"),
        "rotation help must expose the confirmation flag:\n{rotate_help}"
    );

    let root_help = help_text(&["--help"]);
    assert!(
        root_help.contains("experiments"),
        "the effective-state command must be visible:\n{root_help}"
    );
    let experiments_help = help_text(&["experiments", "--help"]);
    assert!(
        experiments_help.contains("--output") && experiments_help.contains("--bundle"),
        "experiments help must show its flags:\n{experiments_help}"
    );
}

// ---------------------------------------------------------------------------
// Gate 80 — OIDC issuer migration registration
// ---------------------------------------------------------------------------

fn oidc_tail(argv: &[&str]) -> Vec<String> {
    let ServerCommand::OidcMigration { args } = server_subcommand(argv) else {
        panic!("oidc-migration must parse")
    };
    args
}

#[test]
fn oidc_migration_tail_passes_through_clap_to_the_hand_rolled_parser() {
    // `last = true` keeps clap a thin pass-through: the raw tail arrives
    // verbatim (unknown long flags included), and only after `--`.
    let tail = oidc_tail(&[
        "libredev",
        "server",
        "oidc-migration",
        "--",
        "--from",
        "https://old.example",
        "--allow-insecure-http",
        "--as",
        "admin",
        "--bogus",
    ]);
    assert_eq!(tail.last().map(String::as_str), Some("--bogus"));
    // The hand-rolled parser is the authority, and it refuses --bogus.
    let error = libredev_cli::oidc_migration::parse_invocation(&tail)
        .expect_err("the module parser must reject unknown arguments");
    let message = error.to_string();
    assert!(message.contains("unknown argument \"--bogus\""), "{message}");
    assert!(message.contains("server oidc-migration"), "{message}");

    // Without the `--` separator clap refuses the workflow flags itself,
    // so no half-parsed invocation can reach the module.
    assert!(Cli::try_parse_from([
        "libredev", "server", "oidc-migration", "--from", "https://old.example",
    ])
    .is_err());
}

#[test]
fn oidc_migration_dry_run_is_the_default_and_literal_confirmation_survives() {
    let parsed = libredev_cli::oidc_migration::parse_invocation(&oidc_tail(&[
        "libredev",
        "server",
        "oidc-migration",
        "--",
        "--from",
        "https://old.example",
        "--to",
        "https://new.example",
        "--as",
        "admin",
    ]))
    .expect("a complete tail parses");
    assert_eq!(parsed.confirm_issuer, None, "no flag means dry run");

    // A mismatching confirmation must reach the module as the operator's
    // literal string (the module refuses before any write; the plan and
    // apply are the same code path so a refusal writes nothing).
    let parsed = libredev_cli::oidc_migration::parse_invocation(&oidc_tail(&[
        "libredev",
        "server",
        "oidc-migration",
        "--",
        "--from",
        "https://old.example",
        "--to",
        "https://new.example",
        "--as",
        "admin",
        "--confirm-issuer",
        "https://attacker.example",
    ]))
    .expect("the confirmation passes through unchanged");
    assert_eq!(
        parsed.confirm_issuer.as_deref(),
        Some("https://attacker.example")
    );

    // Value-eating and duplicate flags are parse-time refusals, not
    // silently-defaulted dry runs.
    for tail in [
        vec!["--from", "a", "--to", "b", "--as", "admin", "--confirm-issuer"]
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
        vec!["--from", "a", "--from", "b", "--to", "b", "--as", "admin"]
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    ] {
        assert!(
            libredev_cli::oidc_migration::parse_invocation(&tail).is_err(),
            "{tail:?} must refuse"
        );
    }
}

#[test]
fn oidc_migration_apply_path_outranks_the_synthetic_dry_run_preview() {
    // The dry run renders a preview plan built from a synthetic
    // confirmation that is discarded; only the operator's literal
    // `--confirm-issuer` may feed the plan that reaches `apply_relink`.
    // The dispatch arm adds no apply path of its own.
    let module = include_str!("../src/oidc_migration.rs");
    let synthetic_preview = module
        .find("plan_recovery(&snapshot, &build_request(Some(next.issuer.clone())))")
        .expect("the dry-run preview must build its plan from a synthetic confirmation");
    let apply_plan = module
        .find("plan_recovery(&snapshot, &build_request(invocation.confirm_issuer.clone()))")
        .expect("the apply plan must be built from the operator's literal confirmation");
    assert!(synthetic_preview < apply_plan, "preview must precede apply");
    assert_eq!(
        module.matches(".apply_relink(").count(),
        1,
        "exactly one write path exists, behind the literal confirmation"
    );
    assert!(module.contains("let dry_run = invocation.confirm_issuer.is_none();"));

    // The registered arm only parses, executes, and prints; usage refusals
    // map to exit 2 and every other refusal surfaces through the handled
    // error path (exit 1).
    let arm = dispatch_arm("Some(ServerCommand::OidcMigration { args: raw })");
    for expected in [
        "server_config_loader(&args, env).load()?",
        "libredev_server::boot::connect_pool(&config)",
        "config.oidc.as_ref().map",
        "oidc_migration::parse_invocation(&raw)",
        "oidc_migration::execute(&pool, &invocation, configured)",
        "EXIT_USAGE",
    ] {
        assert!(arm.contains(expected), "arm must contain {expected:?}:\n{arm}");
    }
}

// ---------------------------------------------------------------------------
// Gate 81 — migration preflight registration
// ---------------------------------------------------------------------------

fn dispatch_arm(start_marker: &str) -> String {
    let source = include_str!("../src/lib.rs");
    let start = source
        .find(start_marker)
        .unwrap_or_else(|| panic!("missing dispatch arm {start_marker:?}"));
    let rest = &source[start + start_marker.len()..];
    let end = rest
        .find("Some(ServerCommand::")
        .unwrap_or(rest.len());
    source[start..start + start_marker.len() + end].to_owned()
}

#[test]
fn preflight_dispatch_calls_run_url_never_a_startup_migration_path() {
    let arm = dispatch_arm("Some(ServerCommand::MigrationPreflightCheck(args))");
    assert!(
        arm.contains("migration_preflight::run_url("),
        "the arm must call the zero-write run_url entry point:\n{arm}"
    );
    assert!(
        arm.contains("db_connection_url(args.pg_connection_url.as_deref(), env)")
            && arm.contains("bundled_migrations()"),
        "the arm resolves the URL like `migrate up` and plans against the \
         bundled migrations:\n{arm}"
    );
    for forbidden in [
        "server_start(",
        "boot::connect_pool",
        "assemble_with",
        "run_schema_migrations",
        "MigrateDirection",
    ] {
        assert!(
            !arm.contains(forbidden),
            "preflight must never touch a path that can apply migrations ({forbidden}):\n{arm}"
        );
    }
    // And it is registered before the immediate-apply packaging verb.
    let source = include_str!("../src/lib.rs");
    let preflight = source
        .find("Some(ServerCommand::MigrationPreflightCheck(args))")
        .expect("preflight arm");
    let migrate = source
        .find("Some(ServerCommand::Migrate)")
        .expect("migrate arm");
    assert!(preflight < migrate, "the preflight arm must precede Migrate");
}

#[tokio::test]
async fn preflight_without_a_database_url_fails_before_any_connection() {
    let (_dir, env) = temp_config_env();
    let (code, out, err) = run(&["server", "migration-preflight-check"], &env).await;
    assert_eq!(code, 1, "a missing URL is a handled error: {err}");
    assert!(out.is_empty(), "nothing may be printed before the refusal");
    assert!(
        err.contains("--pg-connection-url") && err.contains("LIBREDEV_PG_CONNECTION_URL"),
        "the refusal must name both channels: {err}"
    );
    assert!(
        !err.contains("listening"),
        "preflight must not boot the server: {err}"
    );
}

// ---------------------------------------------------------------------------
// Gate 82 — VAPID rotation registration
// ---------------------------------------------------------------------------

#[test]
fn vapid_wrong_phrase_refuses_through_the_clap_supplied_args() {
    let ServerCommand::RotateVapidKeypair { confirm } =
        server_subcommand(&["libredev", "server", "rotate-vapid-keypair", "--confirm", "yes"])
    else {
        panic!("rotate-vapid-keypair must parse")
    };
    let args = libredev_cli::vapid_rotation::RotateVapidKeyPairArgs { confirm };
    let error = libredev_cli::vapid_rotation::confirmed_by_flag(&args)
        .expect_err("a wrong phrase is an error, never a silent cancel");
    let message = error.to_string();
    assert!(message.contains("--confirm must be exactly `rotate`"), "{message}");
    assert!(message.contains("nothing was rotated"), "{message}");

    // No flag defers to the interactive prompt — which on a non-TTY is the
    // module's loud refusal, not a hang.
    let ServerCommand::RotateVapidKeypair { confirm } =
        server_subcommand(&["libredev", "server", "rotate-vapid-keypair"])
    else {
        panic!("rotate-vapid-keypair must parse")
    };
    let deferred = libredev_cli::vapid_rotation::RotateVapidKeyPairArgs { confirm };
    assert_eq!(
        libredev_cli::vapid_rotation::confirmed_by_flag(&deferred).expect("no flag parses"),
        None,
        "the flag-only gate defers the non-TTY refusal to the module"
    );
}

#[tokio::test]
async fn vapid_config_supplied_keys_refuse_before_connecting() {
    // The refusal is dispatch's contract: configuration-supplied keys bail
    // before URL resolution or any pool exists, so this runs with no
    // database URL configured at all.
    let (_dir, env) = temp_config_env();
    let env = env
        .with("LIBREDEV_WEBPUSH_VAPID_PUBLIC_KEY", "test-public-key-material")
        .with("LIBREDEV_WEBPUSH_VAPID_PRIVATE_KEY", "test-private-key-material");
    let (code, out, err) = run(
        &["server", "rotate-vapid-keypair", "--confirm", "rotate"],
        &env,
    )
    .await;
    assert_eq!(code, 1, "the config refusal is a handled error: {err}");
    assert!(out.is_empty(), "a refusal must not print any key output");
    assert!(err.contains("webpush.vapid_public_key"), "{err}");
    assert!(err.contains("Nothing was changed"), "{err}");
    assert!(
        !err.contains("test-private-key-material"),
        "the refusal must never echo the configured private key: {err}"
    );
}

#[test]
fn vapid_module_gates_precede_every_connection_and_rotation_call() {
    // The exact order the dispatch relies on (module body, lines 88-146):
    // config-supplied-key refusal -> URL requirement -> lazy pool ->
    // confirmation gate -> the single rotation call.
    let module = include_str!("../src/vapid_rotation.rs");
    let config_refusal = module
        .find("if config.webpush.is_some()")
        .expect("the config-supplied-key refusal heads the function body");
    let url_requirement = module
        .find("server rotate-vapid-keypair needs a database URL")
        .expect("the URL requirement follows the config refusal");
    let connect = module
        .find("single_connection_pool(&url)")
        .expect("the module owns its pool");
    let rotate = module
        .find(".rotate_vapid_identity(")
        .expect("the module owns the rotation call");
    assert!(
        config_refusal < url_requirement,
        "the config refusal must outrank URL resolution"
    );
    assert!(url_requirement < connect, "the URL precedes the pool");
    assert!(connect < rotate, "the pool precedes the rotation call");
    let non_tty = module
        .find("requires confirmation: pass --confirm rotate")
        .expect("the non-TTY refusal exists");
    assert!(non_tty < rotate, "the non-TTY refusal precedes any rotation");

    // The dispatch arm is a pure delegation with the module's own args.
    let arm = dispatch_arm("Some(ServerCommand::RotateVapidKeypair { confirm })");
    assert!(
        arm.contains("server_config_loader(&args, env).load()?")
            && arm.contains("vapid_rotation::rotate_vapid_keypair(")
            && arm.contains("RotateVapidKeyPairArgs { confirm }"),
        "the arm only loads config and delegates:\n{arm}"
    );
}

// ---------------------------------------------------------------------------
// Gate 84 — experiments effective-state registration
// ---------------------------------------------------------------------------

#[test]
fn experiments_clap_defaults_to_table_and_accepts_documented_flags() {
    let args = experiments_args(&["libredev", "experiments"]);
    assert_eq!(args.output, OutputFormat::Table, "table is the default");
    assert_eq!(args.bundle, None, "the default reads the deployment");

    let args = experiments_args(&["libredev", "experiments", "-o", "json"]);
    assert_eq!(args.output, OutputFormat::Json);

    let args = experiments_args(&["libredev", "experiments", "--bundle", "-"]);
    assert_eq!(args.bundle.as_deref(), Some(std::path::Path::new("-")));

    assert!(Cli::try_parse_from(["libredev", "experiments", "--output", "yaml"]).is_err());
}

async fn mocked_buildinfo(body: Value) -> MockServer {
    let server = MockServer::start().await;
    // No `.expect(n)`: the helper serves several call patterns (table + json
    // runs share one server), and each test asserts the rendered result.
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn experiments_effective_state_renders_default_table_and_json() {
    let server = mocked_buildinfo(json!({
        "version": "0.1.0",
        "experiments": {"fleet_build_updates": true, "fleet_notifications": false},
    }))
    .await;
    let (_dir, env) = temp_config_env();
    let env = env
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token");

    let (code, out, err) = run(&["experiments"], &env).await;
    assert_eq!(code, 0, "default table run must succeed: {err}");
    assert!(
        out.contains("fleet_build_updates: enabled")
            && out.contains("fleet_notifications: disabled"),
        "{out}"
    );

    let (code, out, err) = run(&["experiments", "--output", "json"], &env).await;
    assert_eq!(code, 0, "json run must succeed: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).expect("typed json"),
        json!({"fleet_build_updates": true, "fleet_notifications": false}),
    );
}

#[tokio::test]
async fn experiments_refuses_unknown_keys_and_malformed_state_instead_of_defaulting() {
    // A closed catalog: an unknown experiment key is a decode error, and
    // missing state is never synthesized into an enabled/disabled default.
    for malformed in [
        json!({"version": "0.1.0"}),
        json!({"version": "0.1.0", "experiments": {}}),
        json!({"version": "0.1.0", "experiments": {
            "fleet_build_updates": true, "fleet_notifications": false, "surprise": true,
        }}),
        json!({"version": "0.1.0", "experiments": {
            "fleet_build_updates": "yes", "fleet_notifications": false,
        }}),
    ] {
        let server = mocked_buildinfo(malformed.clone()).await;
        let (_dir, env) = temp_config_env();
        let env = env
            .with("LIBREDEV_URL", server.uri())
            .with("LIBREDEV_SESSION_TOKEN", "test-token");
        let (code, out, err) = run(&["experiments"], &env).await;
        assert_eq!(code, 1, "{malformed} must refuse: {out}");
        assert!(out.is_empty(), "a refusal must print no partial state");
        assert!(
            err.contains("build info carries no valid effective experiment state"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn experiments_bundle_mode_decodes_offline_and_refuses_unknown_keys() {
    let dir = tempfile::tempdir().expect("bundle dir");
    let bundle = dir.path().join("bundle.json");
    std::fs::write(
        &bundle,
        serde_json::to_vec(&json!({
            "server": {"experiments": {"fleet_build_updates": false, "fleet_notifications": true}},
        }))
        .expect("serialize bundle"),
    )
    .expect("write bundle");
    // No URL/token in the environment: bundle mode never touches the wire.
    let (_config_dir, env) = temp_config_env();
    let (code, out, err) = run(
        &[
            "experiments",
            "--bundle",
            bundle.to_str().expect("utf8 path"),
            "--output",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "offline decode must succeed: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).expect("typed json"),
        json!({"fleet_build_updates": false, "fleet_notifications": true}),
    );

    // The stdin form streams the same closed projection.
    let (code, out, err) = run_with_stdin(
        &["experiments", "--bundle", "-"],
        &env,
        r#"{"server":{"buildinfo":{"experiments":{"fleet_build_updates":true,"fleet_notifications":true}}}}"#,
    )
    .await;
    assert_eq!(code, 0, "stdin bundle must decode: {err}");
    assert!(
        out.contains("fleet_build_updates: enabled")
            && out.contains("fleet_notifications: enabled"),
        "{out}"
    );

    // Unknown keys refuse in this path too (the module's closed decoder).
    let bad = dir.path().join("bad.json");
    std::fs::write(
        &bad,
        br#"{"server":{"experiments":{"fleet_build_updates":true}}}"#,
    )
    .expect("write bad bundle");
    let (code, out, err) = run(
        &["experiments", "--bundle", bad.to_str().expect("utf8 path")],
        &env,
    )
    .await;
    assert_eq!(code, 1, "incomplete state must refuse: {out}");
    assert!(out.is_empty(), "a refusal must print no partial state");
    assert!(
        err.contains("support bundle carries no valid effective experiment state"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Module-declaration and client-registration invariants
// ---------------------------------------------------------------------------

#[test]
fn no_duplicate_module_declarations_in_cli_lib() {
    let source = include_str!("../src/lib.rs");
    for declaration in [
        "pub mod experiments;",
        "pub mod migration_preflight;",
        "pub mod oidc_migration;",
        "pub mod vapid_rotation;",
    ] {
        assert_eq!(
            source.matches(declaration).count(),
            1,
            "{declaration} must appear exactly once"
        );
    }
}

#[test]
fn client_registration_is_unchanged_because_gates_75_83_and_84_already_registered() {
    // reports/administrator-oidc-claim-inspection.md (gate 83) reuses
    // oidc_claims.rs and reports/static-experiments-effective-state.md
    // (gate 84) extends deployment.rs, both already registered; gate 75
    // registered workspace_resolution. The integration lane verified this
    // and made no client/lib.rs edit — this test pins that state.
    let source = include_str!("../../libredev-client/src/lib.rs");
    for declaration in [
        "pub mod workspace_resolution;",
        "pub mod oidc_claims;",
        "pub mod deployment;",
    ] {
        assert_eq!(
            source.matches(declaration).count(),
            1,
            "{declaration} must appear exactly once"
        );
    }
    // CLI-side gate modules never leak into the client crate.
    for foreign in [
        "pub mod experiments;",
        "pub mod migration_preflight;",
        "pub mod oidc_migration;",
        "pub mod vapid_rotation;",
    ] {
        assert!(
            !source.contains(foreign),
            "{foreign} belongs to the CLI crate only"
        );
    }
}
