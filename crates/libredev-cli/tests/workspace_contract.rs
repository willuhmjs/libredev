//! Wiremock contract tests for the workspace favorite, favorites-list,
//! deadline-extension, and update commands: each asserts the exact HTTP
//! verb, path, query, and body the delivered router mounts, plus how
//! refusal codes (403/404/409) surface through exit codes and stderr.
//! The authorization matrix itself rides the real router in
//! `workspace_favorites_pg.rs`; this file pins the wire contract.

use std::path::Path;

use libredev_cli::Env;
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WS_ID: &str = "01946d3e-5a9d-7000-8000-000000000001";
const V1: &str = "01946d3e-5a9d-7000-8000-0000000000a1";
const V2: &str = "01946d3e-5a9d-7000-8000-0000000000a2";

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

fn view(overrides: Value) -> Value {
    let mut view = json!({
        "id": WS_ID,
        "name": "dev",
        "organization_id": "org",
        "owner": {"id": "u", "username": "ada", "name": "Ada", "avatar_url": ""},
        "template_id": "tpl",
        "template_name": "docker",
        "last_used_at": "2026-01-01T00:00:00Z",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "is_prebuild": false,
        "favorite": false,
        "automatic_updates": "never",
        "lock_updates": false,
        "outdated": false,
        "status": "stopped",
        "latest_build": {
            "id": "b1", "build_number": 1, "transition": "stop",
            "template_version_id": V1, "status": "stopped",
            "job": {"id": "j1", "status": "succeeded"},
        },
    });
    let Value::Object(patch) = overrides else {
        return view;
    };
    let base = view.as_object_mut().expect("fixture is an object");
    for (key, value) in patch {
        base.insert(key, value);
    }
    view
}

// ---------------------------------------------------------------------------
// favorite / unfavorite
// ---------------------------------------------------------------------------

/// The shared resolver verifies every id reference with one bounded read
/// before the command's own call (reports/cli-organization-safe-resolution.md).
async fn mount_id_read(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view(Value::Null)))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn favorite_puts_the_subresource_and_reports_success() {
    let server = MockServer::start().await;
    mount_id_read(&server).await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/favorite")))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["ws", "favorite", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains(&format!("ok: PUT /api/v1/workspaces/{WS_ID}/favorite")),
        "stdout: {out}"
    );
}

#[tokio::test]
async fn unfavorite_deletes_the_subresource() {
    let server = MockServer::start().await;
    mount_id_read(&server).await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/favorite")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "unfavorite", WS_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains(&format!("ok: DELETE /api/v1/workspaces/{WS_ID}/favorite")),
        "stdout: {out}"
    );
}

#[tokio::test]
async fn favorite_refusals_surface_their_status_codes() {
    for (status, expect) in [(403_u16, "HTTP 403"), (404, "HTTP 404")] {
        let server = MockServer::start().await;
        mount_id_read(&server).await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/workspaces/{WS_ID}/favorite")))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(json!({"code": "X", "message": "denied"})),
            )
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let (code, _out, err) =
            run(&["ws", "favorite", WS_ID], &remote_env(&server, dir.path())).await;
        assert_eq!(code, 1, "{status} must fail the command");
        assert!(err.contains(expect), "stderr for {status}: {err}");
    }
}

// ---------------------------------------------------------------------------
// ws ls --favorites
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_sends_the_favorites_filter_and_keeps_the_view_fields() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("favorites", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [view(json!({"favorite": true, "outdated": true}))],
            "next_cursor": null,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "ls", "--favorites", "-o", "json"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let parsed: Value = serde_json::from_str(out.trim()).expect("json page");
    let items = parsed["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["favorite"], json!(true));
    assert_eq!(items[0]["outdated"], json!(true));
}

#[tokio::test]
async fn list_without_the_flag_never_sends_the_filter() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(&["ws", "ls"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    let request = &server.received_requests().await.expect("requests")[0];
    assert!(
        !request
            .url
            .query()
            .unwrap_or_default()
            .contains("favorites"),
        "plain listing must not filter: {}",
        request.url
    );
}

// ---------------------------------------------------------------------------
// ws schedule (extend)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn schedule_extend_posts_milliseconds_for_durations_and_hours() {
    for (arg, expected_ms) in [("--extend", 5_400_000_i64), ("--hours", 43_200_000)] {
        let server = MockServer::start().await;
        mount_id_read(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/workspaces/{WS_ID}/extend")))
            .and(body_partial_json(json!({"duration_ms": expected_ms})))
            .respond_with(ResponseTemplate::new(200).set_body_json(view(Value::Null)))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let argv: Vec<&str> = match arg {
            "--extend" => vec!["ws", "schedule", WS_ID, "--extend", "90m"],
            _ => vec!["ws", "schedule", WS_ID, "--hours", "12"],
        };
        let (code, _out, err) = run(&argv, &remote_env(&server, dir.path())).await;
        assert_eq!(code, 0, "{arg:?} stderr: {err}");
    }
}

#[tokio::test]
async fn schedule_extend_rejects_bad_input_before_any_request() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["ws", "schedule", WS_ID, "--extend", "abc"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("invalid duration"), "stderr: {err}");

    let (code, _out, err) = run(
        &["ws", "schedule", WS_ID, "--hours", "2", "--extend", "1h"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("not both"), "stderr: {err}");
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty(),
        "client-side validation issues no request"
    );
}

#[tokio::test]
async fn schedule_extend_surfaces_server_validation() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view(Value::Null)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/extend")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "code": "VALIDATION_FAILED",
            "message": "Extension must not exceed 30 days.",
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(
        &["ws", "schedule", WS_ID, "--extend", "40d"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 400"), "stderr: {err}");
    assert!(err.contains("30 days"), "stderr: {err}");
}

#[tokio::test]
async fn schedule_without_flags_reads_the_scheduling_resource() {
    let server = MockServer::start().await;
    mount_id_read(&server).await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/scheduling")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "autostart_schedule": null, "ttl_ms": 3_600_000,
            "automatic_updates": "always", "deadline_at": "2026-01-01T12:00:00Z",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["ws", "schedule", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("AUTOMATIC_UPDATES"), "stdout: {out}");
}

// ---------------------------------------------------------------------------
// ws update (automatic-updates / outdated lane)
// ---------------------------------------------------------------------------

fn outdated_view() -> Value {
    view(json!({
        "outdated": true,
        "automatic_updates": "always",
        "template_active_version_id": V2,
    }))
}

#[tokio::test]
async fn update_rides_the_views_active_version() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(outdated_view()))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/builds")))
        .and(body_partial_json(
            json!({"transition": "start", "template_version_id": V2}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "b2", "workspace_id": WS_ID, "build_number": 2,
            "transition": "start", "template_version_id": V2,
            "status": "starting", "job": {"id": "j2", "status": "pending"},
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/builds/b2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "b2", "job": {"status": "succeeded"}
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/builds/b2/logs"))
        .and(query_param("follow", "false"))
        .and(query_param("after", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["ws", "update", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Starting workspace dev"), "stdout: {out}");
}

#[tokio::test]
async fn update_on_the_current_version_is_a_labeled_no_op() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(view(json!({"template_active_version_id": V1}))),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/builds")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["ws", "update", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains("already using template version"),
        "stdout: {out}"
    );
}

#[tokio::test]
async fn update_explains_locks_and_missing_active_versions_without_building() {
    // Locked: the refusal names the lock and no build is enqueued (the
    // server would answer 409; the CLI says so first).
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view(
            json!({"outdated": true, "template_active_version_id": V2, "lock_updates": true}),
        )))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/builds")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(&["ws", "update", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 1);
    assert!(err.contains("locked"), "stderr: {err}");

    // No active version: honest error, no build.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view(Value::Null)))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(&["ws", "update", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 1);
    assert!(err.contains("no active version"), "stderr: {err}");
}

#[tokio::test]
async fn update_surfaces_a_server_conflict_verbatim() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(outdated_view()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WS_ID}/builds")))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "code": "CONFLICT",
            "message": "Workspace updates are locked; unlock updates first.",
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, _out, err) = run(&["ws", "update", WS_ID], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 409"), "stderr: {err}");
    assert!(err.contains("locked"), "stderr: {err}");
}
