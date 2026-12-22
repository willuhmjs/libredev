//! Truthfulness integration tests: commands that once printed false success
//! either drive their real API call (and surface server failures as non-zero
//! exits) or fail loudly without touching the wire. Also covers the one-time
//! deprecation notices for legacy `CODER_*` environment aliases (spec 22 §3.4).

use std::path::Path;

use libredev_cli::Env;
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f310";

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

#[tokio::test]
async fn roles_list_sends_a_real_request_and_surfaces_failures() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/roles"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"name": "admin", "built_in": true}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["roles", "ls"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("admin"), "stdout: {out}");

    // A deployment without the route fails; it never prints an empty success.
    let missing = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/roles"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "not found"
        })))
        .mount(&missing)
        .await;
    let (code, out, err) = run(&["roles", "ls"], &remote_env(&missing, dir.path())).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("HTTP 404"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn permissions_check_posts_the_canonical_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/permissions/check"))
        .and(body_json(json!({
            "action": "createWorkspace",
            "object": { "type": "workspace" }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"allowed": true})))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["permissions", "check", "createWorkspace", "workspace"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("allowed"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn notifications_post_to_the_dispatch_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/notifications/dispatch"))
        .and(body_json(json!({ "test": true, "method": "smtp" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/notifications/dispatch"))
        .and(body_json(json!({ "title": "hi", "body": "there" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["notifications", "test", "--method", "smtp"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("test notification"), "stdout: {out}");
    let (code, out, err) = run(&["notifications", "custom", "hi", "there"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("hi"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn insights_list_requests_the_usage_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/insights/usage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"resource": "workspaces", "count": 3}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["insights", "ls", "-o", "json"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("workspaces"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn users_passwd_requests_a_one_time_passcode_for_the_email() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": USER_ID, "username": "bob"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/users/{USER_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": USER_ID,
            "username": "bob",
            "email": "bob@example.com"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/otp/request"))
        .and(body_json(json!({ "email": "bob@example.com" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["users", "passwd", "bob"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("one-time passcode"), "stdout: {out}");
    assert!(!out.contains("password updated"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn workspace_state_pull_reads_the_latest_build_state() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": WORKSPACE_ID, "name": "dev", "owner_name": "alice"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
            "latest_build": { "id": BUILD_ID }
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD_ID}/state")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": 4,
            "resources": [{"name": "instances[0]"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["ws", "state", "dev"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("resources"), "stdout: {out}");

    // Push stays an honest refusal even though pull works now.
    let (code, out, err) = run(
        &["ws", "state", "dev", "push"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("ws state push"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn server_create_admin_user_bootstraps_without_leaking_the_session() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bootstrap"))
        .and(body_json(json!({
            "email": "admin@example.com",
            "username": "admin",
            "password": "hunter2",
            "setup_token": "setup-secret"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user": { "username": "admin" },
            "session_token": "ldv_at_must_not_be_printed"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path())
        .with("LIBREDEV_ACCESS_URL", server.uri())
        .with("LIBREDEV_SETUP_TOKEN", "setup-secret");
    let (code, out, err) = run(
        &[
            "server",
            "create-admin-user",
            "--username",
            "admin",
            "--email",
            "admin@example.com",
            "--password",
            "hunter2",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Created administrator admin"), "stdout: {out}");
    assert!(
        !out.contains("ldv_at_must_not_be_printed") && !err.contains("ldv_at_must_not_be_printed"),
        "session token leaked"
    );
    server.verify().await;
}

#[tokio::test]
async fn server_bootstrap_failures_exit_nonzero() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/bootstrap"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "message": "invalid setup token"
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with("LIBREDEV_ACCESS_URL", server.uri());
    let (code, out, err) = run(
        &[
            "server",
            "create-admin-user",
            "--username",
            "admin",
            "--email",
            "admin@example.com",
            "--password",
            "hunter2",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("invalid setup token"), "stderr: {err}");
}

#[tokio::test]
async fn deferred_commands_fail_loudly_without_touching_the_wire() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    // Commands whose API surface is implemented now run for real (with wire
    // mocks in cli.rs): ws restart/watch/open/update, `migrate from-coder`
    // against captured bundles (migrate.rs), and `provisioner daemon`
    // (cli.rs). The argv below still refuses, and each refusal must stay
    // loud, wire-free, and non-zero.
    let cases: Vec<Vec<&str>> = vec![
        vec!["ports", "list", "dev"],
        vec!["ws", "logs", "dev"],
        vec!["migrate", "from-coder"],
        vec!["edge", "run", "--listen-address", "0.0.0.0:4444"],
        vec!["provisioner", "run", "--key", "ldv_pr_x", "--name", "tf"],
    ];
    for argv in cases {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?} must not exit 0: {out}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(err.starts_with("error:"), "argv {argv:?}: {err}");
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "deferred commands must not send requests"
    );
}

#[tokio::test]
async fn kept_refusals_name_the_missing_capability() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let template_dir = dir.path().join("tpl");
    std::fs::create_dir(&template_dir).unwrap();
    std::fs::write(template_dir.join("main.tf"), "# x\n").unwrap();
    let env = remote_env(&server, dir.path());
    let cases = [
        (
            vec!["ws", "logs", "dev"],
            "build logs are served only as an SSE stream",
        ),
        (vec!["ssh", "dev"], "the mesh tunnel transport"),
        (vec!["netcheck"], "mesh connectivity report"),
        (vec!["ping", "dev"], "mesh agent probes"),
        (vec!["speedtest", "dev"], "mesh bandwidth probes"),
        (vec!["edge", "run"], "edge proxy runtime"),
        (vec!["provisioner", "run"], "provisioner daemon runtime"),
        // The importer itself is real now (spec 24 bundles, see migrate.rs);
        // the kept refusal is the live source-deployment channel. An older
        // ledger string ("Coder importer") matched the new refusal only by
        // accident, so the case names the gap the message actually keeps.
        (
            vec!["migrate", "from-coder"],
            "live source-deployment channel",
        ),
        (
            vec!["templates", "plan", template_dir.to_str().unwrap()],
            "OpenTofu plan dry-run",
        ),
    ];
    for (argv, capability) in cases {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?}: {err}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(
            err.contains("is not implemented in this build") && err.contains(capability),
            "argv {argv:?} did not name the missing capability: {err}"
        );
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "refused commands must not send requests"
    );
}

#[tokio::test]
async fn update_reports_the_installed_version_and_refuses_self_update() {
    let (code, out, err) = run(&["update"], &Env::default()).await;
    assert_eq!(code, 1);
    assert!(
        out.contains(&format!("libredev v{}", env!("CARGO_PKG_VERSION"))),
        "stdout did not report the installed version: {out}"
    );
    assert!(err.contains("self-update"), "stderr: {err}");
    assert!(err.contains("not implemented"), "stderr: {err}");
    assert!(!out.contains("updated"), "stdout claimed success: {out}");
}

#[tokio::test]
async fn legacy_coder_aliases_are_honored_with_a_one_time_notice() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "username": "alice",
            "id": "u-1"
        })))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with("CODER_URL", server.uri())
        .with("CODER_SESSION_TOKEN", "legacy-token")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("alice"), "stdout: {out}");
    assert_eq!(
        err.matches("CODER_URL is deprecated").count(),
        1,
        "stderr: {err}"
    );
    assert_eq!(
        err.matches("CODER_SESSION_TOKEN is deprecated").count(),
        1,
        "stderr: {err}"
    );
    assert!(err.contains("LIBREDEV_URL instead"), "stderr: {err}");

    // Canonical names win and print no notice.
    let env = Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "canon-token")
        .with("CODER_URL", "http://legacy.invalid.")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["whoami"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("alice"), "stdout: {out}");
    assert!(!err.contains("deprecated"), "stderr: {err}");
}

#[tokio::test]
async fn legacy_config_alias_reaches_the_server_config_loader_with_notice() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::default()
        .with("CODER_HTTP_ADDRESS", "6.6.6.6:3999")
        .with("LIBREDEV_CONFIG_DIR", dir.path().to_str().unwrap());
    let (code, out, err) = run(&["server", "--write-config", "-"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains("http_address = \"6.6.6.6:3999\""),
        "stdout: {out}"
    );
    assert!(
        err.contains("CODER_HTTP_ADDRESS is deprecated"),
        "stderr: {err}"
    );
}
