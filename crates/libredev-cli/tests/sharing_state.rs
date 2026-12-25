//! Wire-level tests for workspace sharing and raw Terraform-state recovery.

use std::path::Path;

use base64::Engine as _;
use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::Cli;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const GROUP_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f305";
const BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f310";
const VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f312";

async fn run(argv: &[&str], env: &Env) -> (i32, Vec<u8>, Vec<u8>) {
    run_with_input(argv, env, &[]).await
}

async fn run_with_input(argv: &[&str], env: &Env, input_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|argument| (*argument).to_owned()));
    let mut input = std::io::Cursor::new(input_bytes.to_vec());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code =
        libredev_cli::execute_with_input(full, env, &mut input, false, &mut out, &mut err).await;
    (code, out, err)
}

fn remote_env(server: &MockServer, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

#[test]
fn recovery_command_forms_parse() {
    for argv in [
        vec!["libredev", "sharing", "list", "dev"],
        vec!["libredev", "share", "grant", "dev", "--user", "bob"],
        vec!["libredev", "state", "pull", "dev"],
        vec!["libredev", "ws", "state", "dev", "pull"],
        vec!["libredev", "ws", "state", "pull", "dev"],
        vec!["libredev", "ws", "state", "push", "dev", "-"],
        vec![
            "libredev", "ws", "sharing", "revoke", "dev", "--group", "platform",
        ],
    ] {
        Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("failed to parse recovery argv: {error}"));
    }
}

/// Mounts the workspace detail read. Every id reference now costs two reads:
/// the shared resolver's existence check plus the command's own fetch
/// (reports/cli-organization-safe-resolution.md), so callers pass the total.
async fn mount_workspace(server: &MockServer, expected: u64) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "organization_id": ORG_ID,
            "latest_build": {
                "id": BUILD_ID,
                "transition": "start",
                "template_version_id": VERSION_ID
            }
        })))
        .expect(expected)
        .mount(&server)
        .await;
}

fn permissions_view() -> Value {
    json!({
        "grants": [
            {
                "principal_type": "user",
                "principal_id": USER_ID,
                "principal_name": "bob",
                "principal_display_name": "Bob",
                "actions": ["read", "connect"]
            },
            {
                "principal_type": "group",
                "principal_id": GROUP_ID,
                "principal_name": "platform",
                "principal_display_name": "Platform",
                "actions": ["read"]
            }
        ],
        "can_manage": true,
        "available_actions": ["read", "connect", "start", "stop", "update", "delete"]
    })
}

#[tokio::test]
async fn sharing_status_lists_resolved_principals() {
    let server = MockServer::start().await;
    mount_workspace(&server, 2).await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/workspaces/{WORKSPACE_ID}/permissions"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(permissions_view()))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["sharing", "status", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("bob") && out.contains("platform"),
        "stdout: {out}"
    );
    assert!(
        out.contains("read") && out.contains("connect"),
        "stdout: {out}"
    );
    server.verify().await;
}

#[tokio::test]
async fn sharing_grant_and_revoke_resolve_names_and_send_permission_bodies() {
    let server = MockServer::start().await;
    mount_workspace(&server, 6).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_ID}/members")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "members": [{"user": {"id": USER_ID, "username": "bob"}}]
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_ID}/groups")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "groups": [{"id": GROUP_ID, "name": "platform"}]
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/workspaces/{WORKSPACE_ID}/permissions"
        )))
        .and(body_json(json!({
            "principal_type": "user",
            "principal_id": USER_ID,
            "actions": ["read", "connect"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(permissions_view()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/workspaces/{WORKSPACE_ID}/permissions"
        )))
        .and(body_json(json!({
            "principal_type": "group",
            "principal_id": GROUP_ID,
            "actions": ["read", "connect"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(permissions_view()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/api/v1/workspaces/{WORKSPACE_ID}/permissions"
        )))
        .and(body_json(json!({
            "principal_type": "user",
            "principal_id": USER_ID,
            "actions": ["read"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(permissions_view()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/api/v1/workspaces/{WORKSPACE_ID}/permissions"
        )))
        .and(body_json(json!({
            "principal_type": "group",
            "principal_id": GROUP_ID
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(permissions_view()))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, _out, err) = run(
        &[
            "sharing",
            "add",
            WORKSPACE_ID,
            "--user",
            "bob",
            "--group",
            "platform",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "grant stderr: {}", String::from_utf8_lossy(&err));
    let (code, _out, err) = run(
        &[
            "ws",
            "share",
            WORKSPACE_ID,
            "--user",
            "bob",
            "--remove",
            "--action",
            "read",
        ],
        &env,
    )
    .await;
    assert_eq!(
        code,
        0,
        "user revoke stderr: {}",
        String::from_utf8_lossy(&err)
    );
    let (code, _out, err) = run(
        &["sharing", "remove", WORKSPACE_ID, "--group", "platform"],
        &env,
    )
    .await;
    assert_eq!(
        code,
        0,
        "group revoke stderr: {}",
        String::from_utf8_lossy(&err)
    );
    server.verify().await;
}

#[tokio::test]
async fn sharing_authorization_failure_is_not_reported_as_success() {
    let server = MockServer::start().await;
    mount_workspace(&server, 2).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{ORG_ID}/members")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "members": [{"user": {"id": USER_ID, "username": "bob"}}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/workspaces/{WORKSPACE_ID}/permissions"
        )))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "sharing is not authorized"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["sharing", "add", WORKSPACE_ID, "--user", "bob"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {}", String::from_utf8_lossy(&out));
    assert!(
        String::from_utf8_lossy(&err).contains("403"),
        "stderr: {}",
        String::from_utf8_lossy(&err)
    );
    server.verify().await;
}

#[tokio::test]
async fn state_pull_decodes_raw_bytes_to_stdout_and_file() {
    let server = MockServer::start().await;
    mount_workspace(&server, 4).await;
    let raw = vec![0, 255, 10, 123, 125];
    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/state")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "build_id": BUILD_ID,
            "state": {"version": 4},
            "state_base64": encoded,
            "size_bytes": raw.len()
        })))
        .expect(2)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["state", "pull", WORKSPACE_ID], &env).await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, raw, "stdout must contain decoded bytes, not metadata");

    let destination = dir.path().join("recovered.tfstate");
    let destination_arg = destination.to_str().unwrap();
    let (code, out, err) = run(
        &["ws", "state", "pull", WORKSPACE_ID, destination_arg],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty());
    assert_eq!(std::fs::read(&destination).unwrap(), raw);
    server.verify().await;
}

#[tokio::test]
async fn state_push_supports_file_direct_replace_and_stdin_build_trigger() {
    let server = MockServer::start().await;
    mount_workspace(&server, 4).await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.tfstate");
    let file_bytes = b"{\"version\":4,\"resources\":[]}\n";
    std::fs::write(&source, file_bytes).unwrap();
    let file_encoded = base64::engine::general_purpose::STANDARD.encode(file_bytes);
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/state")))
        .and(body_json(json!({
            "confirm": "dev",
            "reason": "repair corrupted state",
            "state": file_encoded
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
        .expect(1)
        .mount(&server)
        .await;

    let stdin_bytes = vec![0, 255, 1, 2];
    let stdin_encoded = base64::engine::general_purpose::STANDARD.encode(&stdin_bytes);
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(json!({
            "transition": "start",
            "template_version_id": VERSION_ID,
            "dry_run": false,
            "orphan": false,
            "state": stdin_encoded
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "new-build"})))
        .expect(1)
        .mount(&server)
        .await;

    let env = remote_env(&server, dir.path());
    let source_arg = source.to_str().unwrap();
    let (code, out, err) = run(
        &[
            "state",
            "push",
            WORKSPACE_ID,
            source_arg,
            "--no-build",
            "--confirm",
            "dev",
            "--reason",
            "repair corrupted state",
        ],
        &env,
    )
    .await;
    assert_eq!(
        code,
        0,
        "file push stderr: {}",
        String::from_utf8_lossy(&err)
    );
    assert!(String::from_utf8_lossy(&out).contains("State updated successfully"));

    let (code, out, err) = run_with_input(
        &["state", "push", WORKSPACE_ID, "-", "--confirm", "dev"],
        &env,
        &stdin_bytes,
    )
    .await;
    assert_eq!(
        code,
        0,
        "stdin push stderr: {}",
        String::from_utf8_lossy(&err)
    );
    assert!(String::from_utf8_lossy(&out).contains("new-build"));
    server.verify().await;
}

#[tokio::test]
async fn state_push_rejects_invalid_reason_and_confirmation_without_mutation() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let source = dir.path().join("input.tfstate");
    std::fs::write(&source, b"state").unwrap();
    let source_arg = source.to_str().unwrap();
    let (code, out, err) = run(
        &[
            "state",
            "push",
            WORKSPACE_ID,
            source_arg,
            "--no-build",
            "--confirm",
            "dev",
            "--reason",
            "  ",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("reason"));
    assert!(server.received_requests().await.unwrap().is_empty());

    mount_workspace(&server, 2).await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/state")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let (code, out, err) = run(
        &[
            "state",
            "push",
            WORKSPACE_ID,
            source_arg,
            "--no-build",
            "--confirm",
            "wrong",
            "--reason",
            "repair",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("confirmation"));
    server.verify().await;
}

#[tokio::test]
async fn state_authorization_failure_is_not_reported_as_success() {
    let server = MockServer::start().await;
    mount_workspace(&server, 2).await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/state")))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "raw state update is not authorized"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.tfstate");
    std::fs::write(&source, b"state").unwrap();
    let (code, out, err) = run(
        &[
            "state",
            "push",
            WORKSPACE_ID,
            source.to_str().unwrap(),
            "--no-build",
            "--confirm",
            "dev",
            "--reason",
            "repair",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("403"));
    server.verify().await;
}
