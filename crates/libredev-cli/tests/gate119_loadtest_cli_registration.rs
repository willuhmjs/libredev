//! Gate 119: register the documented experimental loadtest workflow.
//!
//! This suite covers the CLI-owned seam only. It does not claim that the
//! live REST driver has implemented gate 120's `AgentControl`; the blocked
//! health-check case deliberately creates no workload resources.

use std::path::Path;

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::{Cli, Command};
use libredev_loadtest::{CheckStatus, ScenarioId};
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn parse(argv: &[&str]) -> Cli {
    Cli::try_parse_from(argv.iter().copied())
        .unwrap_or_else(|error| panic!("{argv:?}: {error}"))
}

fn loadtest_args(argv: &[&str]) -> libredev_loadtest::cli::LoadtestArgs {
    let Command::Loadtest(args) = parse(argv).command else {
        panic!("{argv:?} must reach the loadtest command")
    };
    *args
}

fn help_text(argv: &[&str]) -> String {
    let mut full = vec!["libredev"];
    full.extend_from_slice(argv);
    Cli::try_parse_from(full)
        .expect_err("--help renders through clap's error channel")
        .render()
        .to_string()
}

fn flattened(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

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

fn local_env() -> (tempfile::TempDir, Env) {
    let dir = tempfile::tempdir().expect("temp config dir");
    let env = Env::default().with(
        "LIBREDEV_CONFIG_DIR",
        dir.path().to_str().expect("UTF-8 config dir"),
    );
    (dir, env)
}

fn top_level_arm(start_marker: &str, end_marker: &str) -> String {
    let source = include_str!("../src/lib.rs");
    let start = source
        .find(start_marker)
        .unwrap_or_else(|| panic!("missing dispatch arm {start_marker:?}"));
    let rest = &source[start + start_marker.len()..];
    let end = rest
        .find(end_marker)
        .unwrap_or_else(|| panic!("missing arm terminator {end_marker:?}"));
    source[start..start + start_marker.len() + end].to_owned()
}

fn cargo_package<'a>(lock: &'a str, name: &str) -> &'a str {
    let marker = format!("name = \"{name}\"");
    let start = lock
        .find(&marker)
        .unwrap_or_else(|| panic!("missing lock package {name}"));
    let rest = &lock[start..];
    let end = rest.find("\n[[package]]").unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn dependency_feature_variant_and_dispatch_are_registered_exactly_once() {
    let manifest = include_str!("../Cargo.toml");
    assert_eq!(manifest.matches("libredev-loadtest =").count(), 1);
    assert!(manifest.contains(
        "libredev-loadtest = { path = \"../libredev-loadtest\", features = [\"cli\"] }"
    ));

    let loadtest_manifest = include_str!("../../libredev-loadtest/Cargo.toml");
    assert_eq!(
        loadtest_manifest.matches("cli = [\"dep:clap\"]").count(),
        1,
        "the loadtest crate must expose its clap surface through one cli feature"
    );

    let lock = include_str!("../../../Cargo.lock");
    assert_eq!(lock.matches("name = \"libredev-loadtest\"").count(), 1);
    let cli_lock = cargo_package(lock, "libredev-cli");
    assert_eq!(cli_lock.matches(" \"libredev-loadtest\",").count(), 1);

    let cli = include_str!("../src/cli.rs");
    assert_eq!(
        cli.matches("Loadtest(Box<libredev_loadtest::cli::LoadtestArgs>)")
            .count(),
        1
    );
    let lib = include_str!("../src/lib.rs");
    assert_eq!(lib.matches("Command::Loadtest(args)").count(), 1);
    assert_eq!(
        lib.matches("libredev_loadtest::cli::run_cli_with_context(*args, context)")
            .count(),
        1
    );
    let loadtest_cli = include_str!("../../libredev-loadtest/src/cli.rs");
    assert_eq!(loadtest_cli.matches("pub async fn run_cli(args: LoadtestArgs)").count(), 1);
    assert_eq!(
        loadtest_cli
            .matches("pub async fn run_cli_with_context(")
            .count(),
        1
    );
}

#[test]
fn clap_registers_experimental_loadtest_help_and_all_scenario_arguments() {
    Cli::command_tree().debug_assert();
    let root = Cli::command_tree();
    let loadtest = root
        .get_subcommands()
        .filter(|command| command.get_name() == "loadtest")
        .collect::<Vec<_>>();
    assert_eq!(loadtest.len(), 1, "loadtest must be registered once");
    assert!(!loadtest[0].is_hide_set(), "the documented workflow is discoverable");
    let about = loadtest[0]
        .get_about()
        .map(|about| about.to_string())
        .unwrap_or_default();
    assert!(about.contains("experimental"), "help must not imply stability: {about}");
    assert!(about.contains("unstable"), "help must mark the API unstable: {about}");

    let args = loadtest_args(&[
        "libredev",
        "loadtest",
        "stream_fanout",
        "--config",
        "e2e/load/stream_fanout.toml",
        "--url",
        "https://loadtest.example",
        "--token",
        "ldv_ag_gate119-test",
        "--metrics-url",
        "https://metrics.example/metrics",
        "--template-id",
        "template-1",
        "--output",
        "result.json",
        "--digest",
        "abc123",
    ]);
    assert_eq!(args.scenario, "stream_fanout");
    assert_eq!(args.config.as_deref(), Some(Path::new("e2e/load/stream_fanout.toml")));
    assert_eq!(args.url.as_deref(), Some("https://loadtest.example"));
    assert_eq!(args.token.as_deref(), Some("ldv_ag_gate119-test"));
    assert_eq!(args.metrics_url.as_deref(), Some("https://metrics.example/metrics"));
    assert_eq!(args.template_id.as_deref(), Some("template-1"));
    assert_eq!(args.output.as_deref(), Some(Path::new("result.json")));
    assert_eq!(args.digest.as_deref(), Some("abc123"));

    let help = flattened(&help_text(&["loadtest", "--help"]));
    for expected in [
        "connect_storm",
        "reconnect_churn",
        "stream_fanout",
        "log_stream",
        "notify_burst",
        "rollup_under_load",
        "replica_failure",
        "metadata_batch",
        "--config",
        "--url",
        "--token",
        "--metrics-url",
        "--template-id",
        "--output",
        "--digest",
    ] {
        assert!(help.contains(expected), "loadtest help lacks {expected}:\n{help}");
    }
    assert!(flattened(&help_text(&["--help"])).contains("loadtest"));
}

#[test]
fn scenario_parser_preserves_documented_snake_case_names() {
    let names = [
        "connect_storm",
        "reconnect_churn",
        "stream_fanout",
        "log_stream",
        "notify_burst",
        "rollup_under_load",
        "replica_failure",
        "metadata_batch",
    ];
    assert_eq!(ScenarioId::ALL.len(), names.len());
    for (scenario, name) in ScenarioId::ALL.into_iter().zip(names) {
        assert_eq!(scenario.as_str(), name);
        assert_eq!(name.parse::<ScenarioId>().expect("documented scenario"), scenario);
        let args = loadtest_args(&["libredev", "loadtest", name]);
        assert_eq!(args.scenario, name);
    }
    assert_eq!(
        "stream_fanout".parse::<ScenarioId>().expect("documented scenario"),
        ScenarioId::StreamFanout
    );
    let error = "stream-fanout"
        .parse::<ScenarioId>()
        .expect_err("the CLI scenario spelling is snake_case");
    assert!(error.to_string().contains("unknown scenario"));
    assert!(error.to_string().contains("stream_fanout"));
}

#[test]
fn dispatch_delegates_without_remapping_valid_result_codes() {
    let arm = top_level_arm("Command::Loadtest(args) =>", "Command::Debug(args)");
    for expected in [
        ".parse::<libredev_loadtest::ScenarioId>()",
        "libredev_loadtest::cli::run_cli_with_context(*args, context)",
        ".map_err(anyhow::Error::new)",
        "EXIT_USAGE",
    ] {
        assert!(arm.contains(expected), "dispatch arm lacks {expected}:\n{arm}");
    }
    for forbidden in ["EXIT_OK", "EXIT_ERROR"] {
        assert!(
            !arm.contains(forbidden),
            "valid run_cli result codes must pass through, not be remapped: {forbidden}\n{arm}"
        );
    }

    for (status, expected) in [
        (CheckStatus::Pass, 0),
        (CheckStatus::Fail, 1),
        (CheckStatus::Blocked, 2),
        (CheckStatus::NotRun, 2),
    ] {
        assert_eq!(libredev_loadtest::report::exit_code_for(status), expected);
    }
}

#[test]
fn existing_run_cli_text_and_json_rendering_remains_the_single_renderer() {
    let module = include_str!("../../libredev-loadtest/src/cli.rs");
    for expected in [
        "loadtest {} (scale {}, run {}): {} [{}]",
        "cleanup: {} released, {} failed",
        "result JSON: {}",
        "report.to_json_string()",
        "Ok(report.aggregate.exit_code)",
    ] {
        assert!(
            module.contains(expected),
            "the delegated renderer must retain {expected:?}:\n{module}"
        );
    }
}

#[tokio::test]
async fn help_success_and_usage_errors_keep_distinct_exit_codes() {
    let (_dir, env) = local_env();
    for argv in [
        vec!["loadtest"],
        vec!["loadtest", "stream-fanout"],
        vec!["loadtest", "stream_fanout", "--not-a-loadtest-flag"],
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 2, "{argv:?} must be a usage error: {err}");
        assert!(out.is_empty(), "usage errors must not write stdout: {out}");
    }

    let (code, out, err) = run(&["loadtest", "--help"], &env).await;
    assert_eq!(code, 0, "help is a successful parse: {err}");
    assert!(out.contains("stream_fanout"), "help must list scenarios: {out}");
    assert!(err.is_empty(), "help must not write stderr: {err}");
}

#[tokio::test]
async fn operational_configuration_errors_use_the_handled_exit_one_path() {
    let (dir, env) = local_env();
    let missing = dir.path().join("missing-loadtest.toml");
    let (code, out, err) = run(
        &[
            "loadtest",
            "stream_fanout",
            "--config",
            missing.to_str().expect("UTF-8 path"),
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1, "configuration I/O is operational: {err}");
    assert!(out.is_empty(), "a configuration refusal writes no report: {out}");
    assert!(err.contains("configuration io error"), "{err}");
}

#[tokio::test]
async fn blocked_stream_fanout_writes_versioned_json_without_creating_resources() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;

    let (dir, env) = local_env();
    let output = dir.path().join("stream-fanout-result.json");
    let url = server.uri();
    let (code, out, err) = run(
        &[
            "loadtest",
            "stream_fanout",
            "--url",
            url.as_str(),
            "--output",
            output.to_str().expect("UTF-8 output path"),
            "--digest",
            "gate119",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 2, "an incomplete/blocked run is not green: {err}");
    assert!(err.is_empty(), "a rendered blocked report is not an operational error: {err}");
    assert!(out.contains("loadtest stream_fanout"), "injected stdout: {out}");
    assert!(out.contains("BLOCKED"), "injected stdout: {out}");
    assert!(
        out.contains(&format!("result JSON: {}", output.display())),
        "injected stdout: {out}"
    );

    let raw = std::fs::read_to_string(&output).expect("result JSON was written");
    let report: Value = serde_json::from_str(&raw).expect("versioned result JSON");
    assert_eq!(report["aggregate"]["status"].as_str(), Some("BLOCKED"));
    assert_eq!(report["aggregate"]["exit_code"].as_i64(), Some(2));
    assert_eq!(report["environment"]["scenario"].as_str(), Some("stream_fanout"));
    assert_eq!(report["environment"]["build_digest"].as_str(), Some("gate119"));
    assert_eq!(report["scenarios"][0]["status"].as_str(), Some("BLOCKED"));
    assert!(
        report["scenarios"][0]["error"]
            .as_str()
            .is_some_and(|error| error.contains("target unreachable")),
        "the health failure must remain visible in the report: {report}"
    );
    assert_eq!(report["scenarios"][0]["cleanup"]["released"].as_u64(), Some(0));
    assert_eq!(report["scenarios"][0]["cleanup"]["failed"].as_u64(), Some(0));

    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 1, "health refusal must not create workloads");
    assert_eq!(requests[0].url.path(), "/api/v1/health");
}

#[test]
fn gate_85_94_112_115_command_trees_and_hidden_verbs_are_preserved() {
    let root = Cli::command_tree();
    let find = |name: &str| {
        root.get_subcommands()
            .find(|command| command.get_name() == name)
    };
    for name in [
        "server",
        "experiments",
        "prebuilds",
        "external-workspaces",
        "publickey",
        "users",
        "version",
        "update",
        "migrate",
        "ssh",
    ] {
        assert!(find(name).is_some(), "existing command {name} disappeared");
    }
    assert!(find("migrate").is_some_and(clap::Command::is_hide_set));
    assert!(find("ssh").is_some_and(clap::Command::is_hide_set));

    let server = find("server").expect("server command");
    let server_verb = |name: &str| {
        server
            .get_subcommands()
            .find(|command| command.get_name() == name)
    };
    for name in [
        "migration-preflight-check",
        "oidc-migration",
        "rotate-vapid-keypair",
    ] {
        assert!(server_verb(name).is_some(), "gate-85 verb {name} changed");
    }
    assert!(server_verb("healthcheck").is_some_and(clap::Command::is_hide_set));
    assert!(server_verb("migrate").is_some_and(clap::Command::is_hide_set));

    let prebuilds = find("prebuilds").expect("prebuilds command");
    assert!(
        prebuilds
            .get_visible_aliases()
            .any(|alias| alias == "prebuild")
    );
    for name in ["pause", "resume"] {
        assert!(prebuilds.get_subcommands().any(|command| command.get_name() == name));
    }
    let external = find("external-workspaces").expect("external workspaces command");
    for alias in ["instructions", "ls"] {
        let has_alias = external.get_subcommands().any(|command| {
            command
                .get_visible_aliases()
                .any(|candidate| candidate == alias)
        });
        assert!(has_alias, "gate-94 alias {alias} changed");
    }

    let publickey = find("publickey").expect("publickey command");
    assert!(publickey.get_visible_aliases().any(|alias| alias == "pubkey"));
    let users = find("users").expect("users command");
    assert!(users.get_subcommands().any(|command| command.get_name() == "oidc-claims"));

    let version = find("version").expect("version command");
    assert!(version.get_arguments().any(|argument| {
        argument.get_long() == Some("install")
    }));
    for flag in ["url", "token", "force-tty", "verbose", "client-tls-ca-file"] {
        assert!(
            root.get_arguments()
                .any(|argument| argument.get_long() == Some(flag)),
            "existing global flag {flag} changed"
        );
    }
}
