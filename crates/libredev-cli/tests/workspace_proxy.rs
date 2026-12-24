//! Route contracts and preflight honesty for `libredev workspace-proxies`
//! and the `libredev edge run` proxy daemon. CRUD verbs must drive the
//! server's exact paths and print the one-time token with its warning;
//! the daemon must refuse unusable configurations before it touches the
//! wire (the registration/heartbeat plane itself is covered by the
//! server-side pg suite).

use std::path::Path;

use libredev_cli::Env;
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PROXY_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f3aa";

fn proxy_row() -> serde_json::Value {
    json!({
        "id": PROXY_ID,
        "name": "eu-west",
        "display_name": "Frankfurt",
        "icon": "/icon.png",
        "region_id": 2,
        "wildcard_hostname": "*.apps.example",
        "endpoint_host": "",
        "wss_path": "/api/v1/relay/ws",
        "stun_port": 0,
        "heartbeat_ttl_seconds": 120,
        "version": "",
        "status": "offline",
        "registered_at": null,
        "last_heartbeat_at": null,
        "deregistered_at": null,
        "created_at": "2026-01-01T00:00:00Z",
    })
}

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
async fn create_posts_the_canonical_body_and_prints_the_token_once() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaceproxies"))
        .and(body_json(json!({
            "name": "eu-west",
            "display_name": "Frankfurt",
            "icon": "/icon.png",
            "wildcard_hostname": "*.apps.example",
            "region_id": 2,
            "heartbeat_ttl_seconds": 60,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(),
            "token": "ldv_px_aaaaaaaaaaaa_bb",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(
        &[
            "workspace-proxies",
            "create",
            "--name",
            "eu-west",
            "--display-name",
            "Frankfurt",
            "--icon",
            "/icon.png",
            "--wildcard-hostname",
            "*.apps.example",
            "--region-id",
            "2",
            "--heartbeat-ttl",
            "60",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "out: {out} err: {err}");
    assert!(out.contains("ldv_px_aaaaaaaaaaaa_bb"), "stdout: {out}");
    assert!(
        err.contains("shown once"),
        "one-time warning missing: {err}"
    );
}

#[tokio::test]
async fn list_show_and_delete_drive_the_documented_paths() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaceproxies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"proxies": [proxy_row()]})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .respond_with(ResponseTemplate::new(200).set_body_json(proxy_row()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .respond_with(ResponseTemplate::new(200).set_body_json(proxy_row()))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for argv in [
        vec!["workspace-proxies", "list", "-o", "json"],
        vec!["workspace-proxies", "show", "eu-west"],
        vec!["workspace-proxies", "delete", "eu-west"],
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 0, "argv {argv:?} out: {out} err: {err}");
        assert!(out.contains("eu-west"), "argv {argv:?} stdout: {out}");
    }
}

#[tokio::test]
async fn metadata_update_omits_rotation_and_never_warns_about_a_token() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .and(body_json(json!({
            "display_name": "Frankfurt West",
            "icon": "/west.png",
            "wildcard_hostname": "*.west.example",
            "heartbeat_ttl_seconds": 90,
            "region_id": 3,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(),
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "workspace-proxies",
            "update",
            "eu-west",
            "--display-name",
            "Frankfurt West",
            "--icon",
            "/west.png",
            "--wildcard-hostname",
            "*.west.example",
            "--heartbeat-ttl",
            "90",
            "--region-id",
            "3",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stdout: {out} stderr: {err}");
    assert!(out.contains("eu-west"), "stdout: {out}");
    assert!(!out.contains("ldv_px_"), "metadata exposed a token: {out}");
    assert!(
        !err.contains("shown once"),
        "unexpected token warning: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn rotation_prints_the_regenerated_token_once_and_show_does_not() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .and(body_json(json!({"rotate_token": true})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(),
            "token": "ldv_px_aaaaaaaaaaaa_new_secret",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .respond_with(ResponseTemplate::new(200).set_body_json(proxy_row()))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["workspace-proxies", "rotate-token", "eu-west"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(out.matches("ldv_px_aaaaaaaaaaaa_new_secret").count(), 1);
    assert!(err.contains("regenerated token") && err.contains("shown once"));

    let (code, out, err) = run(&["workspace-proxies", "show", "eu-west"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(!out.contains("ldv_px_"), "show recovered a token: {out}");
    assert!(
        !err.contains("shown once"),
        "show repeated the warning: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn metadata_and_rotation_can_share_one_atomic_patch() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .and(body_json(json!({
            "display_name": "Frankfurt West",
            "rotate_token": true,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(),
            "token": "ldv_px_aaaaaaaaaaaa_combined_secret",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "workspace-proxies",
            "update",
            "eu-west",
            "--display-name",
            "Frankfurt West",
            "--rotate-token",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("ldv_px_aaaaaaaaaaaa_combined_secret"));
    assert!(err.contains("regenerated token"));
    server.verify().await;
}

#[tokio::test]
async fn proxy_update_validation_is_wire_free_and_authorization_is_not_hidden() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["workspace-proxies", "update", "eu-west"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("no requested changes"), "stderr: {err}");

    for argv in [
        vec![
            "workspace-proxies",
            "update",
            "eu-west",
            "--heartbeat-ttl",
            "9",
        ],
        vec!["workspace-proxies", "update", "eu-west", "--region-id", "1"],
        vec![
            "workspace-proxies",
            "update",
            "eu-west",
            "--endpoint-host",
            "relay.example.com",
        ],
    ] {
        let (code, out, _) = run(&argv, &env).await;
        assert_eq!(code, libredev_cli::EXIT_USAGE, "argv {argv:?}");
        assert!(out.is_empty());
    }
    assert!(server.received_requests().await.unwrap().is_empty());

    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .and(body_json(json!({"rotate_token": true})))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "workspace_proxy update permission required"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let (code, out, err) = run(&["workspace-proxies", "rotate-token", "eu-west"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("403") && err.contains("permission"),
        "stderr: {err}"
    );
    assert!(!err.contains("ldv_px_"), "error leaked a token: {err}");
    server.verify().await;
}

#[tokio::test]
async fn edge_run_refuses_unusable_configurations_without_touching_the_wire() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut base = remote_env(&server, dir.path());

    // No advertised host: nothing to register, so the daemon says so.
    let (code, out, err) = run(&["edge", "run"], &base).await;
    assert_eq!(code, 1, "out: {out} err: {err}");
    assert!(err.contains("--advertise-host"), "stderr: {err}");

    // Host set but no credential: the stdin-only posture is enforced.
    let (code, out, err) = run(
        &["edge", "run", "--advertise-host", "relay.example.com"],
        &base,
    )
    .await;
    assert_eq!(code, 1, "out: {out} err: {err}");
    assert!(err.contains("stdin"), "stderr: {err}");

    // Credential present but the relay trust set absent: admitting nothing
    // while advertising a region would be a lie, so startup refuses.
    base = base.with("LIBREDEV_WORKSPACE_PROXY_TOKEN", "ldv_px_aaaaaaaaaaaa_bb");
    let (code, out, err) = run(
        &["edge", "run", "--advertise-host", "relay.example.com"],
        &base,
    )
    .await;
    assert_eq!(code, 1, "out: {out} err: {err}");
    assert!(err.contains("--token-trust-file"), "stderr: {err}");

    // A foreign credential shape is rejected locally, before any call.
    base = base.with("LIBREDEV_WORKSPACE_PROXY_TOKEN", "ldv_pat_aaaaaaaaaaaa_bb");
    let (code, out, err) = run(
        &[
            "edge",
            "run",
            "--advertise-host",
            "relay.example.com",
            "--token-trust-file",
            "/nonexistent/trust.json",
        ],
        &base,
    )
    .await;
    assert_eq!(code, 1, "out: {out} err: {err}");
    assert!(err.contains("ldv_px_"), "stderr: {err}");

    // The global session `--token` is a usage error, never a silent drop.
    base = base.with("LIBREDEV_WORKSPACE_PROXY_TOKEN", "ldv_px_aaaaaaaaaaaa_bb");
    let (code, out, err) = run(
        &[
            "--token",
            "ldv_px_aaaaaaaaaaaa_bb",
            "edge",
            "run",
            "--advertise-host",
            "relay.example.com",
        ],
        &base,
    )
    .await;
    assert_eq!(code, libredev_cli::EXIT_USAGE, "out: {out} err: {err}");
    assert!(
        err.contains("unexpected argument '--token'"),
        "stderr: {err}"
    );

    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "preflight refusals must not send requests"
    );
}
