//! Gate 137: verbose diagnostics and `libredev version` share BuildInfo identity.
//!
//! These tests are stamp-aware: a validation build with `LIBREDEV_VERSION` and
//! `GIT_COMMIT` set exercises the release identity, while an unstamped build
//! proves the honest crate-version/no-commit development fallback.

use std::io::Cursor;

use libredev_cli::Env;
use libredev_common::buildinfo::BuildInfo;
use serde_json::{Value, json};

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| (*argument).to_owned()));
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

fn expected_version_line(build: &BuildInfo) -> String {
    let mut line = format!("libredev v{}", build.version);
    if let Some(commit) = build.commit.as_deref() {
        line.push_str(" (");
        line.push_str(commit);
        line.push(')');
    }
    line
}

fn assert_compile_time_identity(build: &BuildInfo, identity: &str) {
    let expected_version =
        option_env!("LIBREDEV_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    assert_eq!(build.version, expected_version);

    let expected_identity = if let Some(commit) = option_env!("GIT_COMMIT") {
        assert_eq!(build.commit.as_deref(), Some(commit));
        format!("libredev v{expected_version} ({commit})")
    } else {
        assert!(build.commit.is_none());
        assert!(!identity.contains(" ()"), "empty commit rendered: {identity}");
        format!("libredev v{expected_version}")
    };
    assert_eq!(
        identity,
        expected_identity.as_str(),
        "identity must come from the actual compile-time stamps or development fallback"
    );
}

#[tokio::test]
async fn verbose_and_version_share_one_buildinfo_identity_and_platform() {
    let build = BuildInfo::current();
    let identity = expected_version_line(&build);
    assert_compile_time_identity(&build, &identity);
    let diagnostic =
        format!("debug: {identity} ({} {})", build.target_os, build.target_arch);
    let dir = tempfile::tempdir().expect("config dir");
    // The explicit flag must still beat the environment's quiet setting.
    let env = Env::default()
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().expect("UTF-8 path"))
        .with("LIBREDEV_VERBOSE", "0");

    let (code, out, err) = run(&["--verbose", "version"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, format!("{identity}\n"));
    assert_eq!(out.matches(identity.as_str()).count(), 1, "stdout: {out}");
    assert_eq!(err.matches(identity.as_str()).count(), 1, "stderr: {err}");
    assert_eq!(
        err.lines()
            .filter(|line| *line == diagnostic.as_str())
            .count(),
        1,
        "stderr: {err}"
    );
    assert!(err.contains("debug: verbosity: 1;"), "stderr: {err}");
    assert!(!out.contains("debug:"), "stdout: {out}");

    let (code, out, err) = run(&["--verbose", "version", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let value: Value = serde_json::from_str(&out).expect("version JSON");
    assert_eq!(value["version"], json!(build.version.as_str()));
    assert_eq!(value["commit"], json!(build.commit.as_deref()));
    assert_eq!(value["os"], json!(build.target_os.as_str()));
    assert_eq!(value["arch"], json!(build.target_arch.as_str()));
    assert_eq!(err.matches(identity.as_str()).count(), 1, "stderr: {err}");
    assert_eq!(
        err.lines()
            .filter(|line| *line == diagnostic.as_str())
            .count(),
        1,
        "stderr: {err}"
    );
    assert!(!out.contains("debug:"), "stdout: {out}");
}

#[tokio::test]
async fn verbose_identity_preserves_redaction_and_private_path_omission() {
    const TOKEN: &str = "gate137-session-token-never-print";
    const QUERY_SECRET: &str = "gate137-query-secret-never-print";
    const HEADER_SECRET: &str = "gate137-header-secret-never-print";

    let build = BuildInfo::current();
    let identity = expected_version_line(&build);
    let dir = tempfile::tempdir().expect("config dir");
    let private_config = dir.path().join("private-config");
    let private_config = private_config.to_str().expect("UTF-8 path");
    let env = Env::default()
        .with(
            "LIBREDEV_URL",
            format!("https://deploy.example/private?access_token={QUERY_SECRET}"),
        )
        .with("LIBREDEV_SESSION_TOKEN", TOKEN)
        .with("LIBREDEV_HEADER", format!("Authorization={HEADER_SECRET}"))
        .with("LIBREDEV_CONFIG_DIR", private_config);

    let (code, out, err) = run(&["--verbose", "version"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        err.contains(
            "debug: deployment: https://deploy.example/private?access_token=[redacted]"
        ),
        "stderr: {err}"
    );
    assert!(
        err.contains("debug: extra headers: Authorization (names only)"),
        "stderr: {err}"
    );
    for forbidden in [TOKEN, QUERY_SECRET, HEADER_SECRET, private_config] {
        assert!(!err.contains(forbidden), "stderr leaked {forbidden}: {err}");
        assert!(!out.contains(forbidden), "stdout leaked {forbidden}: {out}");
    }
    assert_eq!(out, format!("{identity}\n"));
    assert_eq!(out.matches(identity.as_str()).count(), 1, "stdout: {out}");
    assert_eq!(err.matches(identity.as_str()).count(), 1, "stderr: {err}");
    assert!(!out.contains("debug:"), "stdout: {out}");
}
