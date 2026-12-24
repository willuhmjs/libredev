//! Dispatch-level integration tests for server-driven `config-ssh` metadata.

use std::path::Path;

use libredev_cli::Env;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const GOLDEN_BLOCK: &str = include_str!("golden/ssh_config_block.txt");

async fn run(argv: &[String], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend_from_slice(argv);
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

fn config_args(ssh_path: &Path, dry_run: bool) -> Vec<String> {
    let mut args = vec![
        "--global-config".to_owned(),
        "/Users/me/.libredev".to_owned(),
        "config-ssh".to_owned(),
        "--ssh-config-file".to_owned(),
        ssh_path.to_str().unwrap().to_owned(),
        "--libredev-binary-path".to_owned(),
        "/usr/local/bin/libredev".to_owned(),
    ];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

async fn mount_deployment(server: &MockServer, body: Value, times: u64) {
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/ssh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(times)
        .mount(server)
        .await;
}

#[tokio::test]
async fn config_ssh_without_a_deployment_url_uses_local_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let (code, out, err) = run(&config_args(&ssh_path, true), &Env::default()).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, GOLDEN_BLOCK);
    assert!(err.is_empty(), "stderr: {err}");
}

#[tokio::test]
async fn config_ssh_merges_server_hostnames_and_allowlisted_options() {
    let server = MockServer::start().await;
    mount_deployment(
        &server,
        json!({
            "hostname_prefix": "server-",
            "hostname_suffix": "workspaces.example",
            "ssh_config_options": {
                "ConnectTimeout": "5",
                "IdentityFile": "/tmp/private-key"
            }
        }),
        2,
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let env = remote_env(&server, dir.path());
    let argv = config_args(&ssh_path, true);

    let (code, out, err) = run(&argv, &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Host server-*"), "stdout: {out}");
    assert!(out.contains("Host *.workspaces.example"), "stdout: {out}");
    assert!(out.contains("ConnectTimeout=5"), "stdout: {out}");
    assert!(!out.contains("IdentityFile"), "stdout: {out}");
    assert!(
        err.contains("dropped") && err.contains("IdentityFile"),
        "stderr: {err}"
    );

    let mut explicit = argv;
    explicit.extend([
        "--ssh-host-prefix".to_owned(),
        "user-".to_owned(),
        "--hostname-suffix".to_owned(),
        "user.example".to_owned(),
    ]);
    let (code, out, err) = run(&explicit, &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Host user-*"), "stdout: {out}");
    assert!(out.contains("Host *.user.example"), "stdout: {out}");
    assert!(!out.contains("Host server-*"), "stdout: {out}");
    assert!(out.contains("ConnectTimeout=5"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn config_ssh_refuses_invalid_server_options_without_writing() {
    let server = MockServer::start().await;
    mount_deployment(
        &server,
        json!({
            "hostname_prefix": "server-",
            "hostname_suffix": "workspaces.example",
            "ssh_config_options": { "ProxyCommand": "id" }
        }),
        1,
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let original = "Host keep-me\n\tUser dev\n";
    std::fs::write(&ssh_path, original).unwrap();
    let (code, out, err) = run(
        &config_args(&ssh_path, false),
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(
        err.contains("invalid deployment SSH response"),
        "stderr: {err}"
    );
    assert!(err.contains("ProxyCommand"), "stderr: {err}");
    assert_eq!(std::fs::read_to_string(&ssh_path).unwrap(), original);
    server.verify().await;

    let rejecting_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/ssh"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "invalid deployment option"
        })))
        .expect(1)
        .mount(&rejecting_server)
        .await;
    let (code, out, err) = run(
        &config_args(&ssh_path, false),
        &remote_env(&rejecting_server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("HTTP 400"), "stderr: {err}");
    assert_eq!(std::fs::read_to_string(ssh_path).unwrap(), original);
    rejecting_server.verify().await;
}

#[tokio::test]
async fn config_ssh_requires_explicit_forward_agent_consent() {
    let server = MockServer::start().await;
    mount_deployment(
        &server,
        json!({
            "hostname_prefix": "server-",
            "hostname_suffix": "workspaces.example",
            "ssh_config_options": { "ForwardAgent": "yes" }
        }),
        3,
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let env = remote_env(&server, dir.path());
    let argv = config_args(&ssh_path, true);

    let (code, out, err) = run(&argv, &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(!out.contains("ForwardAgent=yes"), "stdout: {out}");
    assert!(out.contains("ForwardAgent=no"), "stdout: {out}");
    assert!(
        err.contains("dropped") && err.contains("ForwardAgent"),
        "stderr: {err}"
    );

    for consent in [
        vec!["--yes".to_owned()],
        vec!["--ssh-option".to_owned(), "ForwardAgent=yes".to_owned()],
    ] {
        let mut consented = argv.clone();
        consented.extend(consent);
        let (code, out, err) = run(&consented, &env).await;
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.contains("ForwardAgent=yes"), "stdout: {out}");
        assert!(
            !err.contains("dropped deployment SSH option \"ForwardAgent\""),
            "stderr: {err}"
        );
    }
    server.verify().await;
}

#[tokio::test]
async fn config_ssh_fetch_failure_falls_back_to_local_configuration() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/ssh"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "message": "metadata unavailable"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let ssh_path = dir.path().join("config");
    let (code, out, err) = run(
        &config_args(&ssh_path, true),
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out, GOLDEN_BLOCK);
    assert!(err.contains("using local configuration"), "stderr: {err}");
    assert!(err.contains("500"), "stderr: {err}");
    server.verify().await;
}
