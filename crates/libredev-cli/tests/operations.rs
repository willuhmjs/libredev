//! Operations commands (spec 17 sections 2.2 and 2.5) end to end: `doctor`
//! citing stable codes with docs anchors, `support` proving redaction, and
//! the health-probe target resolution (flag, env, session, ops-listener
//! default).

use std::path::Path;

use libredev_cli::Env;
use libredev_common::buildinfo::BuildInfo;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

fn remote_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

/// The canonical report shape the server's shared `build_report` emits.
fn health_report(
    severity: &str,
    database_severity: &str,
    reachable: bool,
    error: &Value,
    warnings: &Value,
) -> Value {
    json!({
        "time": "2026-12-19T00:00:00Z",
        "severity": severity,
        "server_version": "0.1.0",
        "sections": [{
            "section": "database",
            "severity": database_severity,
            "error": error,
            "warnings": warnings,
            "dismissed": false,
            "reachable": reachable,
            "latency_ms": if reachable { json!(1) } else { Value::Null },
            "threshold_ms": 15,
        }],
    })
}

fn ok_report() -> Value {
    health_report("ok", "ok", true, &Value::Null, &json!([]))
}

fn build_info() -> Value {
    json!({
        "version": "0.1.0",
        "commit": "abc1234",
        "build_time": "2026-12-19T00:00:00Z",
        "dirty": false,
        "target_os": "linux",
        "target_arch": "x86_64",
        "agent_api_version": "1",
        "provisioner_api_version": "1",
        "external_url": "http://127.0.0.1:3000",
    })
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

#[tokio::test]
async fn doctor_reports_a_healthy_deployment_and_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(build_info()))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_report()))
        .expect(2)
        .mount(&server)
        .await;

    let (code, out, err) = run(&["doctor"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("session"), "out: {out}");
    assert!(out.contains("build-info"), "out: {out}");
    assert!(out.contains("server version 0.1.0"), "out: {out}");
    assert!(out.contains("all sections ok"), "out: {out}");

    let (code, out, err) = run(
        &["doctor", "--output", "json"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let value: Value = serde_json::from_str(&out).expect("doctor json");
    assert_eq!(value["healthy"], json!(true));
    assert_eq!(value["checks"].as_array().expect("checks").len(), 3);
}

#[tokio::test]
async fn doctor_cites_stable_codes_with_docs_anchors() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(build_info()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(health_report(
            "warning",
            "warning",
            true,
            &Value::Null,
            &json!([{ "code": "LDB02", "message": "median ping latency above threshold" }]),
        )))
        .mount(&server)
        .await;

    // Warnings keep the catalog's success exit: the server is serving.
    let (code, out, err) = run(&["doctor"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("LDB02"), "out: {out}");
    assert!(
        out.contains("https://libredev.dev/admin/monitoring/health-check#ldb02"),
        "out: {out}"
    );
    assert!(out.contains("health:database"), "out: {out}");
}

#[tokio::test]
async fn doctor_fails_on_error_sections_and_missing_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(build_info()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(health_report(
            "error",
            "error",
            false,
            &json!("database ping failed"),
            &json!([{ "code": "LDB01", "message": "no database connection" }]),
        )))
        .mount(&server)
        .await;

    let (code, out, err) = run(&["doctor"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("LDB01"), "out: {out}");
    assert!(
        out.contains("https://libredev.dev/admin/monitoring/health-check#ldb01"),
        "out: {out}"
    );

    // Without a session the answer is local only: UNAUTHENTICATED, exit 1,
    // and not one request leaves the process.
    let served_before = server
        .received_requests()
        .await
        .expect("wiremock records requests")
        .len();
    let bare = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["doctor"], &bare).await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("UNAUTHENTICATED"), "out: {out}");
    assert_eq!(
        server
            .received_requests()
            .await
            .expect("wiremock records requests")
            .len(),
        served_before,
        "doctor must not egress without a configured URL"
    );
}

#[tokio::test]
async fn doctor_names_unavailable_when_the_server_is_down() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    let uri = server.uri();
    drop(server);
    let env = Env::default()
        .with("LIBREDEV_URL", uri.as_str())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let (code, out, err) = run(&["doctor", "--output", "json"], &env).await;
    assert_eq!(code, 1, "stderr: {err}");
    let value: Value = serde_json::from_str(&out).expect("doctor json");
    assert_eq!(value["healthy"], json!(false));
    let codes = value["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .flat_map(|check| check["codes"].as_array().cloned().unwrap_or_default())
        .collect::<Vec<_>>();
    assert!(
        codes.contains(&json!("UNAVAILABLE")),
        "out: {out}: {codes:?}"
    );
}

// ---------------------------------------------------------------------------
// health probe target resolution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn healthcheck_flag_targets_the_ops_listener_without_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    // The ops listener serves the report unauthenticated on loopback: no
    // authorization matcher, proving no token is required or sent.
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_report()))
        .expect(1)
        .mount(&server)
        .await;
    let address = server.address().to_string();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let (code, out, err) = run(
        &["server", "healthcheck", "--health-address", &address],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, "OK: server 0.1.0 is ready\n", "out: {out}");
}

#[tokio::test]
async fn healthcheck_env_names_the_ops_listener_and_beats_the_default() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(ok_report()))
        .expect(1)
        .mount(&server)
        .await;
    let env = Env::default()
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap())
        .with("LIBREDEV_HEALTHCHECK_ADDRESS", server.address().to_string());

    let (code, out, err) = run(&["server", "healthcheck"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.starts_with("OK: server 0.1.0 is ready"), "out: {out}");
}

#[tokio::test]
async fn healthcheck_falls_back_to_the_loopback_ops_default() {
    let dir = tempfile::tempdir().unwrap();
    // No session, no flag, no env: the probe dials the shipped default,
    // and the failure message names that loopback-only target.
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let (code, _out, err) = run(&["server", "healthcheck"], &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("http://127.0.0.1:9120/"), "stderr: {err}");
}

// ---------------------------------------------------------------------------
// support
// ---------------------------------------------------------------------------

#[tokio::test]
async fn support_bundle_carries_identity_and_never_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("libredev.toml");
    std::fs::write(
        &config_path,
        "[postgres]\nurl = \"postgresql://user:dbpass@localhost:5432/libredev\"\n",
    )
    .unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/buildinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(build_info()))
        .mount(&server)
        .await;
    // A hostile-ish health body: a secret-named field in the section
    // detail and credential-shaped strings in prose. Layer two (the common
    // redactor over the whole bundle) must mask all of it.
    let mut hostile = ok_report();
    hostile["sections"][0]["token"] = json!("leaked-from-server");
    hostile["sections"][0]["probe"] =
        json!("connect postgres://admin:hunter2@db.internal:5432 failed");
    Mock::given(method("GET"))
        .and(path("/api/v1/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(hostile))
        .mount(&server)
        .await;

    let (code, out, err) = run(
        &["support", "--server-config", config_path.to_str().unwrap()],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");

    // The session token and every secret-shaped value stay out of stdout.
    assert!(!out.contains("test-token"), "token leaked: {out}");
    assert!(!out.contains("dbpass"), "config secret leaked: {out}");
    assert!(!out.contains("hunter2"), "url credential leaked: {out}");
    assert!(!out.contains("leaked-from-server"), "detail leaked: {out}");

    let bundle: Value = serde_json::from_str(&out).expect("support json is default output");
    let build = BuildInfo::current();
    assert_eq!(bundle["cli"]["version"], json!(build.version.as_str()));
    assert_eq!(bundle["cli"]["commit"], json!(build.commit.as_deref()));
    assert_eq!(
        bundle["cli"]["target_os"],
        json!(build.target_os.as_str())
    );
    assert_eq!(
        bundle["cli"]["target_arch"],
        json!(build.target_arch.as_str())
    );
    // `validate_url` normalizes the deployment URL to a `/` root path.
    assert!(
        bundle["server"]["url"]
            .as_str()
            .expect("server url")
            .starts_with(server.uri().as_str()),
        "bundle: {bundle}"
    );
    assert_eq!(bundle["server"]["buildinfo"]["version"], json!("0.1.0"));
    assert_eq!(
        bundle["server"]["health"]["sections"][0]["token"],
        json!("[redacted]")
    );
    let resolved = bundle["config"]["resolved"].as_str().expect("toml string");
    assert!(
        resolved.contains("***"),
        "secrets must be masked: {resolved}"
    );
    let provenance = bundle["config"]["provenance"]
        .as_array()
        .expect("provenance rows");
    let row = provenance
        .iter()
        .find(|row| row["flag"] == json!("pg-connection-url"))
        .expect("pg-connection-url provenance row");
    assert_eq!(row["source"], json!("file"));
    assert_eq!(row["origin"], json!(config_path.display().to_string()));
}

#[tokio::test]
async fn support_runs_offline_and_summarizes_in_table_mode() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());

    let (code, out, err) = run(&["support"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let bundle: Value = serde_json::from_str(&out).expect("support json");
    assert!(
        bundle["server"].get("error").is_some(),
        "offline bundle: {bundle}"
    );
    assert_eq!(bundle["config"]["included"], json!(false));
    let no_guidance: &[serde_json::Value] = &[];
    assert_ne!(
        bundle["logs"]["guidance"]
            .as_array()
            .expect("guidance")
            .as_slice(),
        no_guidance,
        "offline bundle must carry guidance"
    );

    let (code, out, err) = run(&["support", "-o", "table"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("support bundle"), "out: {out}");
    assert!(out.contains("server: not configured"), "out: {out}");
}

#[tokio::test]
async fn support_output_file_writes_a_bounded_zip_offline() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("support.zip");
    let env = Env::default().with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(
        &[
            "support",
            "--output-file",
            output.to_str().unwrap(),
            "-o",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let summary: Value = serde_json::from_str(&out).expect("summary JSON");
    assert_eq!(summary["output"], json!(output.display().to_string()));
    let bytes = std::fs::read(output).expect("ZIP output");
    assert!(bytes.starts_with(b"PK\x03\x04"), "not a ZIP archive");
    assert!(bytes.len() <= 8 * 1024 * 1024, "archive exceeded its bound");
}
