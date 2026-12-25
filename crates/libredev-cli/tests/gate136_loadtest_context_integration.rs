//! Gate 136: injected loadtest env/streams, precedence, rendering, and identity.
//!
//! WRITE ONLY: these tests were authored but not compiled or executed. The
//! wiremock cases are local fixtures for a later authorized validation lane;
//! no live deployment or external network is involved.

use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex};

use libredev_cli::Env;
use libredev_cli::cli::Cli;
use libredev_cli::session::SessionStore;
use libredev_common::buildinfo::BuildInfo;
use libredev_loadtest::cli::{
    LoadtestArgs, LoadtestCliContext, run_cli_with_context,
};
use libredev_loadtest::config::{
    CONFIG_SCHEMA_VERSION, ChaosConfig, Config, ScenarioId, ScenarioParams, TargetConfig,
};
use libredev_loadtest::driver::{FakeDriver, FakeOptions, LoadDriver};
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn run(argv: &[impl AsRef<str>], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| argument.as_ref().to_owned()));
    let mut input = Cursor::new(String::new());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute_with_input(
        full,
        env,
        &mut input,
        false,
        &mut out,
        &mut err,
    )
    .await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn local_env(dir: &Path) -> Env {
    Env::default().with(
        "LIBREDEV_CONFIG_DIR",
        dir.to_str().expect("UTF-8 config dir"),
    )
}

async fn blocked_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    server
}

fn args() -> LoadtestArgs {
    LoadtestArgs {
        scenario: "stream_fanout".to_owned(),
        config: None,
        url: None,
        token: None,
        metrics_url: None,
        template_id: None,
        output: None,
        digest: None,
    }
}

fn report(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("result JSON"))
        .expect("valid result JSON")
}

#[test]
fn loadtest_clap_flags_have_no_process_env_side_channel() {
    let root = Cli::command_tree();
    let loadtest = root
        .get_subcommands()
        .find(|command| command.get_name() == "loadtest")
        .expect("gate-119 loadtest registration");
    assert!(
        loadtest
            .get_about()
            .is_some_and(|about| about.to_string().contains("experimental")),
        "gate-119 experimental help must remain"
    );
    assert!(
        loadtest
            .get_about()
            .is_some_and(|about| about.to_string().contains("unstable")),
        "gate-119 unstable help must remain"
    );
    for name in ["url", "token", "metrics-url", "digest"] {
        let argument = loadtest
            .get_arguments()
            .find(|argument| argument.get_long() == Some(name))
            .unwrap_or_else(|| panic!("missing --{name}"));
        assert!(
            argument.get_env().is_none(),
            "--{name} must resolve through injected Env, not process env"
        );
    }

    // Gate 120's existing constructor call shape remains source-compatible;
    // the new with_client constructor is additive rather than a replacement.
    let driver = include_str!("../../libredev-loadtest/src/driver.rs");
    assert!(driver.contains("Self::with_client(client, token, target, chaos)"));
    assert_eq!(driver.matches("pub fn with_client(").count(), 1);
    let gate120 = include_str!("../../libredev-loadtest/tests/gate120_live_agent_control.rs");
    assert!(gate120.contains("RestDriver::new("));
}

#[test]
fn process_env_cannot_override_the_injected_env() {
    // The child receives poisoned process-global values through Command's
    // scoped environment API. Its test body below still supplies a distinct
    // injected Env, proving that clap and dispatch never read the parent
    // process values. This avoids unsafe set_var/remove_var in a threaded test.
    let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .arg("injected_env_beats_process_env_and_injected_streams_capture_the_report")
        .arg("--exact")
        .arg("--nocapture")
        .env("GATE136_PROCESS_ENV_CHILD", "1")
        .env("LIBREDEV_URL", "http://127.0.0.1:9")
        .env("LIBREDEV_TOKEN", "process-token-never-use")
        .env(
            "LIBREDEV_LOADTEST_METRICS_URL",
            "http://127.0.0.1:9/metrics",
        )
        .env(
            "LIBREDEV_LOADTEST_BUILD_DIGEST",
            "process-digest-never-use",
        )
        .status()
        .expect("run isolated child test");
    assert!(status.success(), "poisoned-process child failed: {status}");
}

#[tokio::test]
async fn injected_env_beats_process_env_and_injected_streams_capture_the_report() {
    if std::env::var_os("GATE136_PROCESS_ENV_CHILD").is_none() {
        // The parent test above launches the actual body in a process whose
        // environment is deliberately poisoned. A normal full-suite run should
        // not duplicate that child process recursively.
        return;
    }

    let server = blocked_server().await;
    let dir = tempfile::tempdir().expect("config dir");
    let output = dir.path().join("injected.json");
    let env = local_env(dir.path())
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_TOKEN", "injected-token")
        .with(
            "LIBREDEV_LOADTEST_METRICS_URL",
            "http://injected.example/metrics",
        )
        .with("LIBREDEV_LOADTEST_BUILD_DIGEST", "injected-digest");
    let argv = vec![
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &env).await;
    assert_eq!(code, 2, "stderr: {err}");
    assert!(err.is_empty(), "unexpected stderr: {err}");
    assert!(out.contains("loadtest stream_fanout"), "stdout: {out}");
    assert!(out.contains("BLOCKED"), "stdout: {out}");
    assert!(out.contains("result JSON:"), "stdout: {out}");

    let raw = std::fs::read_to_string(&output).expect("result JSON");
    let report: Value = serde_json::from_str(&raw).expect("valid result JSON");
    assert_eq!(report["environment"]["base_url"], server.uri());
    assert_eq!(report["environment"]["build_digest"], "injected-digest");
    assert_eq!(report["aggregate"]["exit_code"], 2);
    let expected_config = Config {
        schema_version: CONFIG_SCHEMA_VERSION,
        scale: "ga".to_owned(),
        target: TargetConfig {
            base_url: Some(server.uri()),
            metrics_url: Some("http://injected.example/metrics".to_owned()),
            ..TargetConfig::default()
        },
        chaos: ChaosConfig::default(),
        params: ScenarioParams::default_for(ScenarioId::StreamFanout),
    };
    let expected_hash = expected_config.config_hash().expect("config hash");
    assert_eq!(
        report["environment"]["config_hash"].as_str(),
        Some(expected_hash.as_str())
    );
    for forbidden in [
        "process-token-never-use",
        "process-digest-never-use",
        "127.0.0.1:9",
    ] {
        assert!(!raw.contains(forbidden), "JSON leaked {forbidden}: {raw}");
        assert!(!out.contains(forbidden), "stdout leaked {forbidden}: {out}");
        assert!(!err.contains(forbidden), "stderr leaked {forbidden}: {err}");
    }
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 1, "health refusal must not create workloads");
    assert_eq!(requests[0].url.path(), "/api/v1/health");
    assert_eq!(
        requests[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer injected-token")
    );
}

#[tokio::test]
async fn flags_beat_canonical_env_and_aliases_without_alias_notices() {
    let flag = blocked_server().await;
    let canonical = blocked_server().await;
    let alias = blocked_server().await;
    let dir = tempfile::tempdir().expect("config dir");
    let output = dir.path().join("flag.json");
    let env = local_env(dir.path())
        .with("LIBREDEV_URL", canonical.uri())
        .with("CODER_URL", alias.uri())
        .with("LIBREDEV_TOKEN", "canonical-token")
        .with("CODER_TOKEN", "alias-token")
        .with("LIBREDEV_LOADTEST_METRICS_URL", "http://canonical.example/metrics")
        .with("CODER_LOADTEST_METRICS_URL", "http://alias.example/metrics")
        .with("LIBREDEV_LOADTEST_BUILD_DIGEST", "canonical-digest")
        .with("CODER_LOADTEST_BUILD_DIGEST", "alias-digest");
    let argv = vec![
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--url".to_owned(),
        flag.uri(),
        "--token".to_owned(),
        "flag-token".to_owned(),
        "--metrics-url".to_owned(),
        "http://flag.example/metrics".to_owned(),
        "--digest".to_owned(),
        // Explicit `unknown` must still beat either environment layer; this
        // pins why the flag representation is Option<String>, not a sentinel.
        "unknown".to_owned(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &env).await;
    assert_eq!(code, 2, "stdout: {out}; stderr: {err}");
    assert!(!err.contains("deprecated"), "overridden alias announced: {err}");
    let report = report(&output);
    assert_eq!(report["environment"]["base_url"], flag.uri());
    assert_eq!(report["environment"]["build_digest"], "unknown");
    assert_eq!(flag.received_requests().await.expect("flag requests").len(), 1);
    assert!(canonical.received_requests().await.expect("canonical requests").is_empty());
    assert!(alias.received_requests().await.expect("alias requests").is_empty());
    let requests = flag.received_requests().await.expect("flag requests");
    assert_eq!(
        requests[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer flag-token")
    );
}

#[tokio::test]
async fn canonical_env_beats_alias_and_honored_aliases_notice_exactly_once() {
    let canonical = blocked_server().await;
    let alias = blocked_server().await;
    let dir = tempfile::tempdir().expect("config dir");
    let canonical_output = dir.path().join("canonical.json");
    let env = local_env(dir.path())
        .with("LIBREDEV_URL", canonical.uri())
        .with("CODER_URL", alias.uri())
        // Canonical session auth must also beat the deprecated loadtest alias.
        .with("LIBREDEV_SESSION_TOKEN", "canonical-token")
        .with("CODER_TOKEN", "alias-token")
        .with("LIBREDEV_LOADTEST_BUILD_DIGEST", "canonical-digest")
        .with("CODER_LOADTEST_BUILD_DIGEST", "alias-digest");
    let argv = vec![
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--output".to_owned(),
        canonical_output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, _, err) = run(&argv, &env).await;
    assert_eq!(code, 2, "stderr: {err}");
    assert!(!err.contains("deprecated"), "overridden alias announced: {err}");
    assert_eq!(
        report(&canonical_output)["environment"]["build_digest"],
        "canonical-digest"
    );
    let canonical_requests = canonical.received_requests().await.expect("canonical requests");
    assert_eq!(canonical_requests.len(), 1);
    assert_eq!(
        canonical_requests[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer canonical-token")
    );
    assert!(alias.received_requests().await.expect("alias requests").is_empty());

    // A fresh server and output isolate the alias-only case. There is no
    // canonical URL/session token, so CODER_URL is resolved by Context and
    // the three loadtest-specific aliases by the mapped LoadtestEnv.
    let alias = blocked_server().await;
    let alias_output = dir.path().join("alias.json");
    let env = local_env(dir.path())
        .with("CODER_URL", alias.uri())
        .with("CODER_TOKEN", "alias-token")
        .with("CODER_LOADTEST_METRICS_URL", "http://alias.example/metrics")
        .with("CODER_LOADTEST_BUILD_DIGEST", "alias-digest");
    let argv = vec![
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--output".to_owned(),
        alias_output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &env).await;
    assert_eq!(code, 2, "stdout: {out}; stderr: {err}");
    for (legacy, canonical) in [
        ("CODER_URL", "LIBREDEV_URL"),
        ("CODER_TOKEN", "LIBREDEV_TOKEN"),
        (
            "CODER_LOADTEST_METRICS_URL",
            "LIBREDEV_LOADTEST_METRICS_URL",
        ),
        (
            "CODER_LOADTEST_BUILD_DIGEST",
            "LIBREDEV_LOADTEST_BUILD_DIGEST",
        ),
    ] {
        assert_eq!(
            err.matches(&format!("{legacy} is deprecated")).count(),
            1,
            "alias {legacy} must be announced exactly once: {err}"
        );
        assert!(err.contains(canonical), "notice names canonical value: {err}");
    }
    assert_eq!(
        report(&alias_output)["environment"]["build_digest"],
        "alias-digest"
    );
    let requests = alias.received_requests().await.expect("alias requests");
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer alias-token")
    );
    for secret in ["alias-token"] {
        assert!(!out.contains(secret), "stdout leaked token: {out}");
        assert!(!err.contains(secret), "stderr leaked token: {err}");
    }
}

#[tokio::test]
async fn stored_token_never_follows_a_loadtest_local_url_override() {
    let stored = blocked_server().await;
    let override_server = blocked_server().await;
    let dir = tempfile::tempdir().expect("config dir");
    let store = SessionStore::new(dir.path().to_path_buf());
    store
        .save_url(&url::Url::parse(&stored.uri()).expect("stored URL"))
        .expect("save stored URL");
    store.save_token("stored-token-never-send").expect("save token");
    let output = dir.path().join("credential-isolation.json");
    let argv = vec![
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--url".to_owned(),
        override_server.uri(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &local_env(dir.path())).await;
    assert_eq!(code, 1, "scope refusal is operational: {out}; {err}");
    assert!(out.is_empty(), "no report is produced: {out}");
    assert!(err.contains("credential isolation"), "stderr: {err}");
    assert!(!output.exists(), "a refused run writes no result JSON");
    assert!(stored.received_requests().await.expect("stored requests").is_empty());
    assert!(
        override_server
            .received_requests()
            .await
            .expect("override requests")
            .is_empty(),
        "scope refusal happens before any network request"
    );
    assert!(!err.contains("stored-token-never-send"), "stderr: {err}");
}

#[tokio::test]
async fn stored_token_is_used_only_for_its_matching_normalized_url() {
    let server = blocked_server().await;
    let dir = tempfile::tempdir().expect("config dir");
    let store = SessionStore::new(dir.path().to_path_buf());
    store
        .save_url(
            &url::Url::parse(&format!("{}/", server.uri())).expect("stored root URL"),
        )
        .expect("save stored URL");
    store.save_token("stored-token-matching").expect("save token");
    let output = dir.path().join("matching-session.json");
    let argv = vec![
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &local_env(dir.path())).await;
    assert_eq!(code, 2, "stdout: {out}; stderr: {err}");
    let requests = server.received_requests().await.expect("recorded requests");
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0]
            .headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()),
        Some("Bearer stored-token-matching")
    );
    let raw = std::fs::read_to_string(output).expect("result JSON");
    for surface in [&out, &err, &raw] {
        assert!(
            !surface.contains("stored-token-matching"),
            "stored token leaked: {surface}"
        );
    }
}

#[tokio::test]
async fn context_runner_applies_flag_then_context_precedence_with_no_driver_io() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_by_factory = Arc::clone(&seen);
    let factory = move |
        base_url: &str,
        token: Option<&str>,
        target: TargetConfig,
        _chaos: ChaosConfig,
    | {
        seen_by_factory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((
                base_url.to_owned(),
                token.map(str::to_owned),
                target.metrics_url.clone(),
            ));
        Arc::new(FakeDriver::new(FakeOptions {
            target_reachable: false,
            ..FakeOptions::default()
        })) as Arc<dyn LoadDriver>
    };
    let dir = tempfile::tempdir().expect("config dir");

    let mut flag_args = args();
    flag_args.url = Some("http://flag.example".to_owned());
    flag_args.token = Some("flag-token".to_owned());
    flag_args.metrics_url = Some("http://flag.example/metrics".to_owned());
    flag_args.digest = Some("flag-digest".to_owned());
    let flag_output = dir.path().join("flag-fake.json");
    flag_args.output = Some(flag_output.clone());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_context(
        flag_args,
        LoadtestCliContext {
            url: Some("http://context.example".to_owned()),
            token: Some("context-token".to_owned()),
            stored_token: None,
            metrics_url: Some("http://context.example/metrics".to_owned()),
            build_digest: Some("context-digest".to_owned()),
            deprecation_notices: Vec::new(),
            driver_factory: Some(&factory),
            out: &mut out,
            err: &mut err,
        },
    )
    .await
    .expect("blocked fake run renders");
    assert_eq!(code, 2);
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8(out).expect("UTF-8").contains("BLOCKED"));
    assert_eq!(report(&flag_output)["environment"]["build_digest"], "flag-digest");

    let mut context_args = args();
    let context_output = dir.path().join("context-fake.json");
    context_args.output = Some(context_output.clone());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_with_context(
        context_args,
        LoadtestCliContext {
            url: Some("http://context.example".to_owned()),
            token: Some("context-token".to_owned()),
            stored_token: None,
            metrics_url: Some("http://context.example/metrics".to_owned()),
            build_digest: Some("context-digest".to_owned()),
            deprecation_notices: vec!["CODER_TOKEN is deprecated; set LIBREDEV_TOKEN instead".to_owned()],
            driver_factory: Some(&factory),
            out: &mut out,
            err: &mut err,
        },
    )
    .await
    .expect("blocked fake run renders");
    assert_eq!(code, 2);
    assert_eq!(
        String::from_utf8(err).expect("UTF-8")
            .matches("CODER_TOKEN is deprecated")
            .count(),
        1
    );
    assert!(String::from_utf8(out).expect("UTF-8").contains("cleanup: 0 released, 0 failed"));
    assert_eq!(
        report(&context_output)["environment"]["build_digest"],
        "context-digest"
    );

    let seen = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(
        seen,
        vec![
            (
                "http://flag.example".to_owned(),
                Some("flag-token".to_owned()),
                Some("http://flag.example/metrics".to_owned()),
            ),
            (
                "http://context.example".to_owned(),
                Some("context-token".to_owned()),
                Some("http://context.example/metrics".to_owned()),
            ),
        ]
    );
}

#[tokio::test]
async fn verbose_loadtest_preserves_gate137_identity_and_redacts_text_and_json() {
    let server = blocked_server().await;
    let dir = tempfile::tempdir().expect("config dir");
    let output = dir.path().join("redacted.json");
    let authority = server
        .uri()
        .split_once("://")
        .expect("HTTP URI")
        .1
        .to_owned();
    let env = local_env(dir.path())
        .with(
            "LIBREDEV_URL",
            format!("http://admin:url-secret-never-print@{authority}"),
        )
        .with("LIBREDEV_TOKEN", "loadtest-token-never-print");
    let argv = vec![
        "--verbose".to_owned(),
        "loadtest".to_owned(),
        "stream_fanout".to_owned(),
        "--output".to_owned(),
        output.to_str().expect("UTF-8 output").to_owned(),
    ];
    let (code, out, err) = run(&argv, &env).await;
    assert_eq!(code, 2, "stdout: {out}; stderr: {err}");

    let build = BuildInfo::current();
    let mut identity = format!("libredev v{}", build.version);
    if let Some(commit) = build.commit.as_deref() {
        identity.push_str(&format!(" ({commit})"));
    }
    let diagnostic = format!("debug: {identity} ({} {})", build.target_os, build.target_arch);
    assert_eq!(err.matches(identity.as_str()).count(), 1, "stderr: {err}");
    assert!(err.lines().any(|line| line == diagnostic), "stderr: {err}");
    assert!(err.contains("admin:[redacted]@"), "stderr: {err}");
    assert!(!out.contains("debug:"), "stdout: {out}");

    let raw = std::fs::read_to_string(&output).expect("result JSON");
    for secret in ["url-secret-never-print", "loadtest-token-never-print"] {
        assert!(!out.contains(secret), "stdout leaked {secret}: {out}");
        assert!(!err.contains(secret), "stderr leaked {secret}: {err}");
        assert!(!raw.contains(secret), "JSON leaked {secret}: {raw}");
    }
    assert!(raw.contains("[redacted]"), "redacted JSON: {raw}");
}
