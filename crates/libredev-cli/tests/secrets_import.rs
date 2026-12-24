//! Contract tests for atomic user-secret file imports.

use std::path::Path;

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::Cli;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const SECRET_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const TIMESTAMP: &str = "2026-01-01T00:00:00Z";

fn remote_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_ORGANIZATION", ORG_ID)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

async fn run_bytes(argv: &[&str], env: &Env, input: Vec<u8>) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| (*argument).to_owned()));
    let mut input = std::io::Cursor::new(input);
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

async fn run_file(path: &Path, env: &Env) -> (i32, String, String) {
    run_bytes(
        &["secrets", "import", path.to_str().unwrap()],
        env,
        Vec::new(),
    )
    .await
}

fn row(name: &str, env_name: &str) -> Value {
    json!({
        "id": SECRET_ID,
        "name": name,
        "description": "",
        "env_name": env_name,
        "file_path": "",
        "enabled": !env_name.is_empty(),
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP
    })
}

async fn mount_import(
    server: &MockServer,
    format: &str,
    content: &str,
    status: u16,
    response: Value,
) {
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/secrets/batch"))
        .and(query_param("organization", ORG_ID))
        .and(body_json(json!({"format": format, "content": content})))
        .respond_with(ResponseTemplate::new(status).set_body_json(response))
        .expect(1)
        .mount(server)
        .await;
}

#[test]
fn import_has_no_plaintext_value_argument() {
    let error = Cli::try_parse_from([
        "libredev",
        "secrets",
        "import",
        "secrets.env",
        "--value",
        "argv-plaintext",
    ])
    .expect_err("import must only accept a file or stdin");
    let rendered = error.to_string();
    assert!(rendered.contains("--value"));
    assert!(!rendered.contains("argv-plaintext"));
}

#[tokio::test]
async fn import_infers_env_and_reports_created_rows_and_target_warnings() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(".env");
    let content = "GOOD=plaintext-good\nbad-key=plaintext-bad\n";
    std::fs::write(&file, content).unwrap();
    mount_import(
        &server,
        "env",
        content,
        201,
        json!([row("GOOD", "GOOD"), row("bad-key", "")]),
    )
    .await;

    let (code, out, err) = run_file(&file, &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Created 2 secrets."), "stdout: {out}");
    assert!(err.contains("warning: bad-key"), "stderr: {err}");
    assert!(!out.contains("plaintext-good") && !out.contains("plaintext-bad"));
    assert!(!err.contains("plaintext-good") && !err.contains("plaintext-bad"));
    server.verify().await;
}

#[tokio::test]
async fn import_supports_json_yaml_inference_and_explicit_stdin_format() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let json_file = dir.path().join("secrets.json");
    let json_content = "{\"JSON_KEY\":\"json-plaintext\"}";
    std::fs::write(&json_file, json_content).unwrap();
    mount_import(
        &server,
        "json",
        json_content,
        201,
        json!([row("JSON_KEY", "JSON_KEY")]),
    )
    .await;
    let (code, out, err) = run_file(&json_file, &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Created 1 secret."));

    let yaml_file = dir.path().join("secrets.yml");
    let yaml_content = "YAML_KEY: yaml-plaintext\n";
    std::fs::write(&yaml_file, yaml_content).unwrap();
    mount_import(
        &server,
        "yaml",
        yaml_content,
        201,
        json!([row("YAML_KEY", "YAML_KEY")]),
    )
    .await;
    let (code, _, err) = run_file(&yaml_file, &env).await;
    assert_eq!(code, 0, "stderr: {err}");

    let stdin_content = "STDIN_KEY=stdin-plaintext\n";
    mount_import(
        &server,
        "env",
        stdin_content,
        201,
        json!([row("STDIN_KEY", "STDIN_KEY")]),
    )
    .await;
    let (code, _, err) = run_bytes(
        &["secrets", "import", "-", "--input-format", "env"],
        &env,
        stdin_content.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn import_explicit_format_overrides_an_unknown_extension() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("secrets.txt");
    let content = "{\"KEY\":\"value\"}";
    std::fs::write(&file, content).unwrap();
    mount_import(&server, "json", content, 201, json!([row("KEY", "KEY")])).await;
    let (code, _, err) = run_bytes(
        &[
            "secrets",
            "import",
            file.to_str().unwrap(),
            "--input-format",
            "json",
        ],
        &remote_env(&server, dir.path()),
        Vec::new(),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn import_refuses_missing_format_before_reading_or_network() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run_bytes(
        &["secrets", "import", "-"],
        &env,
        b"KEY=do-not-send\n".to_vec(),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("--input-format"), "stderr: {err}");
    assert!(!err.contains("do-not-send"));
    assert!(server.received_requests().await.unwrap().is_empty());

    let file = dir.path().join("secrets.txt");
    std::fs::write(&file, "KEY=do-not-send\n").unwrap();
    let (code, _, err) = run_file(&file, &env).await;
    assert_eq!(code, 1);
    assert!(err.contains("cannot infer"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn import_refuses_oversize_and_invalid_utf8_before_network() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());

    let (code, out, err) = run_bytes(
        &["secrets", "import", "-", "--input-format", "env"],
        &env,
        vec![b'A'; (1 << 20) + 1],
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("1 MiB"), "stderr: {err}");

    let (code, out, err) = run_bytes(
        &["secrets", "import", "-", "--input-format", "env"],
        &env,
        vec![b'A', b'=', 0xff, b'\n'],
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("UTF-8"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn import_failures_remain_nonzero_and_never_log_response_plaintext() {
    let content = "KEY=do-not-log-plaintext\n";
    for (status, code) in [
        (400, "VALIDATION_FAILED"),
        (409, "CONFLICT"),
        (403, "FORBIDDEN"),
    ] {
        // Use a fresh server so identical request matchers cannot make the
        // next iteration receive the previous status response.
        let server = MockServer::start().await;
        let dir = tempfile::tempdir().unwrap();
        let env = remote_env(&server, dir.path());
        mount_import(
            &server,
            "env",
            content,
            status,
            json!({
                "message": format!("reflected do-not-log-plaintext {code}"),
                "code": code,
                "request_id": "request-id"
            }),
        )
        .await;
        let (exit, out, err) = run_bytes(
            &["secrets", "import", "-", "--input-format", "env"],
            &env,
            content.as_bytes().to_vec(),
        )
        .await;
        assert_eq!(exit, 1, "status {status}: {err}");
        assert!(out.is_empty());
        assert!(err.contains(code), "expected {code:?}; stderr: {err}");
        assert!(!err.contains("do-not-log-plaintext"), "stderr: {err}");
        server.verify().await;
    }
}
