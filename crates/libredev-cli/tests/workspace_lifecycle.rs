//! Wire-level regression tests for workspace lifecycle waiting and no-wait mode.

use std::path::Path;

use clap::Parser as _;
use libredev_cli::Env;
use libredev_cli::cli::Cli;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f310";
const STOP_BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f311";
const START_BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f314";
const ACTIVE_VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f312";
const OLD_VERSION_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f313";

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|value| (*value).to_owned()));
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
        .with("LIBREDEV_ORGANIZATION", ORG_ID)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

/// The lifecycle path waits once, then the log follower checks the terminal
/// status once more while draining the final page.
async fn mount_build_completion(
    server: &MockServer,
    build_id: &str,
    status: &str,
    error: Option<&str>,
    output: &str,
) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{build_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": build_id,
            "job": { "status": status, "error": error }
        })))
        .expect(2)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{build_id}/logs")))
        .and(query_param("follow", "false"))
        .and(query_param("after", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": 1, "output": output }
        ])))
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_workspace(server: &MockServer, transition: &str, template_version_id: Option<&str>) {
    let latest = match template_version_id {
        Some(version) => json!({
            "id": BUILD_ID,
            "transition": transition,
            "template_version_id": version,
            "template_version_name": "old"
        }),
        None => json!({ "id": BUILD_ID, "transition": transition }),
    };
    // Every id reference now costs two reads of the same document: the
    // shared resolver's existence check plus the command's own fetch.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "template_active_version_id": ACTIVE_VERSION_ID,
            "latest_build": latest
        })))
        .expect(2)
        .mount(server)
        .await;
}

/// The resolver's standalone existence check for commands that otherwise
/// never read the workspace document (`ws start`/`ws stop` enqueue paths).
async fn mount_id_read(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
        })))
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_build_post(server: &MockServer, body: Value, build_id: &str) {
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .and(body_json(body))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": build_id })))
        .expect(1)
        .mount(server)
        .await;
}

#[test]
fn lifecycle_no_wait_flags_are_part_of_the_cli_contract() {
    for argv in [
        vec![
            "libredev",
            "ws",
            "create",
            "dev",
            "--template",
            "base",
            "--no-wait",
        ],
        vec!["libredev", "ws", "start", WORKSPACE_ID, "--no-wait"],
        vec!["libredev", "ws", "stop", WORKSPACE_ID, "--no-wait"],
        vec!["libredev", "ws", "restart", WORKSPACE_ID, "--no-wait"],
        vec!["libredev", "ws", "update", WORKSPACE_ID, "--no-wait"],
    ] {
        Cli::try_parse_from(argv)
            .unwrap_or_else(|error| panic!("lifecycle flag did not parse: {error}"));
    }
}

#[tokio::test]
async fn default_create_waits_for_its_first_build_and_renders_logs() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": TEMPLATE_ID, "name": "base" }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .and(body_json(json!({
            "name": "dev",
            "template_id": TEMPLATE_ID,
            "parameters": []
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": WORKSPACE_ID,
            "latest_build": { "id": BUILD_ID }
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_completion(&server, BUILD_ID, "succeeded", None, "create complete").await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "create", "dev", "--template", "base"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("create complete"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn default_start_and_stop_wait_for_their_builds() {
    for (command, transition) in [("start", "start"), ("stop", "stop")] {
        let server = MockServer::start().await;
        mount_id_read(&server).await;
        mount_build_post(
            &server,
            json!({
                "transition": transition,
                "dry_run": false,
                "orphan": false
            }),
            BUILD_ID,
        )
        .await;
        mount_build_completion(
            &server,
            BUILD_ID,
            "succeeded",
            None,
            &format!("{transition} complete"),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let (code, out, err) = run(
            &["ws", command, WORKSPACE_ID],
            &remote_env(&server, dir.path()),
        )
        .await;
        assert_eq!(code, 0, "{command} stderr: {err}");
        assert!(
            out.contains(&format!("{transition} complete")),
            "stdout: {out}"
        );
        server.verify().await;
    }
}

#[tokio::test]
async fn provisioner_failure_is_nonzero_after_rendering_final_logs() {
    let server = MockServer::start().await;
    mount_id_read(&server).await;
    mount_build_post(
        &server,
        json!({ "transition": "start", "dry_run": false, "orphan": false }),
        BUILD_ID,
    )
    .await;
    mount_build_completion(
        &server,
        BUILD_ID,
        "failed",
        Some("provisioner crashed"),
        "failed build log",
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "start", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("failed build log"), "stdout: {out}");
    assert!(err.contains("ended failed"), "stderr: {err}");
    assert!(err.contains("provisioner crashed"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn canceled_build_is_nonzero_after_rendering_final_logs() {
    let server = MockServer::start().await;
    mount_id_read(&server).await;
    mount_build_post(
        &server,
        json!({ "transition": "stop", "dry_run": false, "orphan": false }),
        STOP_BUILD_ID,
    )
    .await;
    mount_build_completion(
        &server,
        STOP_BUILD_ID,
        "canceled",
        Some("stop canceled by operator"),
        "canceled build log",
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "stop", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("canceled build log"), "stdout: {out}");
    assert!(err.contains("ended canceled"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn restart_reports_a_failure_in_the_second_start_phase() {
    let server = MockServer::start().await;
    mount_workspace(&server, "start", None).await;
    mount_build_post(
        &server,
        json!({ "transition": "stop", "dry_run": false, "orphan": false }),
        STOP_BUILD_ID,
    )
    .await;
    mount_build_completion(&server, STOP_BUILD_ID, "succeeded", None, "stop complete").await;
    mount_build_post(
        &server,
        json!({ "transition": "start", "dry_run": false, "orphan": false }),
        START_BUILD_ID,
    )
    .await;
    mount_build_completion(
        &server,
        START_BUILD_ID,
        "failed",
        Some("start provisioner failed"),
        "second phase log",
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "restart", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("second phase log"), "stdout: {out}");
    assert!(err.contains("start build ended failed"), "stderr: {err}");
    assert!(err.contains("start provisioner failed"), "stderr: {err}");
    let posts = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.method == "POST")
        .count();
    assert_eq!(posts, 2, "both stop and start must have been enqueued");
    server.verify().await;
}

#[tokio::test]
async fn update_reports_a_failed_version_start() {
    let server = MockServer::start().await;
    mount_workspace(&server, "stop", Some(OLD_VERSION_ID)).await;
    mount_build_post(
        &server,
        json!({
            "transition": "start",
            "template_version_id": ACTIVE_VERSION_ID,
            "dry_run": false,
            "orphan": false
        }),
        START_BUILD_ID,
    )
    .await;
    mount_build_completion(
        &server,
        START_BUILD_ID,
        "failed",
        Some("new version failed"),
        "update log",
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "update", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1, "stderr: {err}");
    assert!(out.contains("update log"), "stdout: {out}");
    assert!(err.contains("was not updated"), "stderr: {err}");
    assert!(err.contains("new version failed"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn explicit_no_wait_stop_enqueues_without_status_or_log_reads() {
    let server = MockServer::start().await;
    mount_id_read(&server).await;
    mount_build_post(
        &server,
        json!({ "transition": "stop", "dry_run": false, "orphan": false }),
        STOP_BUILD_ID,
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "stop", WORKSPACE_ID, "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["id"],
        STOP_BUILD_ID
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        2,
        "no-wait must only verify the target and enqueue: {requests:?}"
    );
    assert!(
        requests.iter().all(|request| {
            request.method != "GET" || request.url.path() == format!("/api/v1/workspaces/{WORKSPACE_ID}")
        }),
        "the only read is the resolver's id check: {requests:?}"
    );
    server.verify().await;
}

#[tokio::test]
async fn explicit_no_wait_restart_and_update_skip_only_the_start_wait() {
    for command in ["restart", "update"] {
        let server = MockServer::start().await;
        mount_workspace(&server, "stop", Some(OLD_VERSION_ID)).await;
        let mut body = json!({ "transition": "start", "dry_run": false, "orphan": false });
        if command == "update" {
            body["template_version_id"] = Value::String(ACTIVE_VERSION_ID.to_owned());
        }
        mount_build_post(&server, body, START_BUILD_ID).await;
        let dir = tempfile::tempdir().unwrap();
        let (code, _, err) = run(
            &["ws", command, WORKSPACE_ID, "--no-wait"],
            &remote_env(&server, dir.path()),
        )
        .await;
        assert_eq!(code, 0, "{command} stderr: {err}");
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests.iter().all(|request| {
                request.method != "GET" || !request.url.path().starts_with("/api/v1/builds/")
            }),
            "{command} no-wait must not read start status or logs: {requests:?}"
        );
        server.verify().await;
    }
}

#[tokio::test]
async fn no_wait_restart_still_awaits_a_required_stop_but_not_the_start() {
    let server = MockServer::start().await;
    mount_workspace(&server, "start", None).await;
    mount_build_post(
        &server,
        json!({ "transition": "stop", "dry_run": false, "orphan": false }),
        STOP_BUILD_ID,
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{STOP_BUILD_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": STOP_BUILD_ID,
            "job": { "status": "succeeded" }
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_build_post(
        &server,
        json!({ "transition": "start", "dry_run": false, "orphan": false }),
        START_BUILD_ID,
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = run(
        &["ws", "restart", WORKSPACE_ID, "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.iter().all(|request| {
            request.url.path() != format!("/api/v1/builds/{START_BUILD_ID}")
                && request.url.path() != format!("/api/v1/builds/{START_BUILD_ID}/logs")
        }),
        "no-wait restart must return after enqueueing start: {requests:?}"
    );
    server.verify().await;
}
