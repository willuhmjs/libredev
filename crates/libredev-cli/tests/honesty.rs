//! Truthfulness integration tests: commands that once printed false success
//! either drive their real API call (and surface server failures as non-zero
//! exits) or fail loudly without touching the wire. Also covers the one-time
//! deprecation notices for legacy `CODER_*` environment aliases (spec 22 §3.4).

use std::path::Path;

use libredev_cli::Env;
use serde_json::json;
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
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
    // The mounted catalog is organization-scoped and includes the permission
    // vocabulary alongside the role rows.
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/organizations/{ORG_ID}/members/roles"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roles": [{"name": "owner"}],
            "permission_catalog": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path()).with("LIBREDEV_ORGANIZATION", ORG_ID);
    let (code, out, err) = run(&["roles", "ls"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("owner"), "stdout: {out}");

    // A deployment without the route fails; it never prints an empty success.
    let missing = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/organizations/{ORG_ID}/members/roles"
        )))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "not found"
        })))
        .mount(&missing)
        .await;
    let env = remote_env(&missing, dir.path()).with("LIBREDEV_ORGANIZATION", ORG_ID);
    let (code, out, err) = run(&["roles", "ls"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("HTTP 404"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn permissions_check_posts_the_canonical_body() {
    let server = MockServer::start().await;
    // The real engine is `POST /authorization/check` with the flat
    // `{action, resource_type}` body, answering `{allow, reason}`.
    Mock::given(method("POST"))
        .and(path("/api/v1/authorization/check"))
        .and(body_json(json!({
            "action": "create",
            "resource_type": "workspace"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allow": true,
            "reason": "owner"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // A denial is a 200 answer, reported honestly with a non-zero exit.
    Mock::given(method("POST"))
        .and(path("/api/v1/authorization/check"))
        .and(body_json(json!({
            "action": "update",
            "resource_type": "user"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allow": false,
            "reason": "forbidden"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["permissions", "check", "create", "workspace"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("allow"), "stdout: {out}");
    let (code, out, err) = run(&["permissions", "check", "update", "user"], &env).await;
    assert_eq!(code, 1, "a denial must exit non-zero: stdout {out}");
    assert!(out.contains("deny"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn notifications_verbs_use_durable_routes_and_report_queued_state() {
    let server = MockServer::start().await;
    for (route, body) in [
        (
            "/api/v1/notifications/settings",
            json!({ "notifier_paused": true }),
        ),
        (
            "/api/v1/notifications/settings",
            json!({ "notifier_paused": false }),
        ),
        ("/api/v1/notifications/test", json!({ "method": "smtp" })),
        ("/api/v1/notifications/test", json!({})),
        (
            "/api/v1/notifications/custom",
            json!({ "content": { "title": "hi", "message": "there" } }),
        ),
    ] {
        let expected_method = if route.ends_with("settings") {
            "PUT"
        } else {
            "POST"
        };
        let response = if route.ends_with("settings") {
            // The mounted settings handler returns the updated settings object.
            ResponseTemplate::new(200).set_body_json(body.clone())
        } else {
            // Test/custom enqueue handlers return 204 No Content.
            ResponseTemplate::new(204)
        };
        Mock::given(method(expected_method))
            .and(path(route))
            .and(body_json(body))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
    }
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for (argv, expected) in [
        (vec!["notifications", "pause"], "paused"),
        (vec!["notifications", "resume"], "resumed"),
        (vec!["notifications", "test", "--method", "smtp"], "queued"),
        (vec!["notifications", "test"], "queued"),
        (vec!["notifications", "custom", "hi", "there"], "queued"),
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 0, "argv {argv:?} failed: {err}");
        assert!(out.contains(expected), "argv {argv:?} output: {out}");
    }
    server.verify().await;
}

#[tokio::test]
async fn notifications_surface_server_errors_without_success_output() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/notifications/settings"))
        .and(body_json(json!({ "notifier_paused": true })))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "deployment administrator required"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/notifications/test"))
        .and(body_json(json!({ "method": "carrier-pigeon" })))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "invalid notification method"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for (argv, status) in [
        (vec!["notifications", "pause"], "403"),
        (
            vec!["notifications", "test", "--method", "carrier-pigeon"],
            "400",
        ),
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?} unexpectedly succeeded: {out}");
        assert!(out.is_empty(), "argv {argv:?} wrote success output: {out}");
        assert!(err.contains(status), "argv {argv:?} stderr: {err}");
    }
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
        .and(query_param("owner", "me"))
        .and(query_param("name", "dev"))
        .and(query_param("limit", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": WORKSPACE_ID,
                "name": "dev",
                "owner": {"id": USER_ID, "username": "alice"}
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": USER_ID,
            "username": "alice"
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
            "build_id": BUILD_ID,
            "state_base64": "eyJ2ZXJzaW9uIjo0LCJyZXNvdXJjZXMiOlt7Im5hbWUiOiJpbnN0YW5jZXNbMF0ifV19"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(&["ws", "state", "dev"], &remote_env(&server, dir.path())).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("resources"), "stdout: {out}");
    assert!(
        !out.contains("state_base64"),
        "stdout exposed the envelope: {out}"
    );
    server.verify().await;
    let received = server.received_requests().await.expect("requests");
    let paths: Vec<String> = received
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect();
    assert_eq!(
        paths,
        vec![
            "/api/v1/workspaces".to_owned(),
            "/api/v1/users/me".to_owned(),
            format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            format!("/api/v1/builds/{BUILD_ID}/state"),
        ],
        "the bare-name state flow makes one list, one identity, one detail, and one state read"
    );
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
    // against captured bundles (migrate.rs), `provisioner daemon` (cli.rs),
    // and the Ports surface (`ports list` plus TCP `port-forward`, see
    // portforward.rs). `port-forward --udp` is not a deferred command but a
    // removed flag: clap rejects the unknown argument (exit 2, also
    // wire-free). The argv below still refuses, and each refusal must stay
    // loud, wire-free, and non-zero.
    let cases: Vec<Vec<&str>> = vec![
        vec!["migrate", "from-coder"],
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
async fn port_forward_udp_flag_is_gone_without_a_wire_call() {
    // Honest TCP-only posture: `--udp` does not parse (usage exit), so the
    // CLI can never advertise UDP forwarding.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["port-forward", "dev", "--udp", "5353:5353"], &env).await;
    assert_eq!(code, libredev_cli::EXIT_USAGE, "out: {out}");
    assert!(out.is_empty(), "stdout: {out}");
    assert!(err.contains("--udp"), "stderr: {err}");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "the refused UDP parse must not send requests"
    );
}

#[tokio::test]
async fn kept_refusals_name_the_missing_capability() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let cases = [
        (vec!["provisioner", "run"], "provisioner daemon runtime"),
        // The importer itself is real now (spec 24 bundles, see migrate.rs);
        // the kept refusal is the live source-deployment channel. An older
        // ledger string ("Coder importer") matched the new refusal only by
        // accident, so the case names the gap the message actually keeps.
        (
            vec!["migrate", "from-coder"],
            "live source-deployment channel",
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
    let build = libredev_common::buildinfo::BuildInfo::current();
    let mut identity = format!("libredev v{}", build.version);
    if let Some(commit) = build.commit.as_deref() {
        identity.push_str(" (");
        identity.push_str(commit);
        identity.push(')');
    }
    let (code, out, err) = run(&["update"], &Env::default()).await;
    assert_eq!(code, 1);
    assert_eq!(
        out,
        format!("{identity}\n"),
        "stdout did not report the exact installed BuildInfo identity"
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
