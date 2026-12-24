//! Offline CLI checks for relay diagnostics and argument/authorization posture.

use std::path::Path;

use libredev_cli::Env;
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|argument| (*argument).to_string()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout UTF-8"),
        String::from_utf8(err).expect("stderr UTF-8"),
    )
}

fn remote_env(server: &MockServer, dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", server.uri())
        .with("LIBREDEV_SESSION_TOKEN", "test-token")
        .with("LIBREDEV_CONFIG_DIR", dir.to_str().unwrap())
}

#[tokio::test]
async fn netcheck_reports_only_libredev_observations() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/mesh/relaymap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"regions": []})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/relay/latency-check"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["netcheck", "-o", "json"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let report: Value = serde_json::from_str(&out).expect("netcheck JSON");
    assert_eq!(report["derp"]["available"], false);
    assert_eq!(report["stun"]["available"], false);
    assert!(report["relay_data_plane_reachable"].is_null());
    assert!(
        report["control_plane_note"]
            .as_str()
            .unwrap_or_default()
            .contains("not a data-plane")
    );
}

#[tokio::test]
async fn workspace_probes_require_an_explicit_forwardable_port() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for argv in [vec!["ping", "dev"], vec!["speedtest", "dev"]] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?}: {err}");
        assert!(out.is_empty(), "argv {argv:?} wrote stdout: {out}");
        assert!(err.contains("--port"), "argv {argv:?} error: {err}");
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "missing-port errors must not touch the control plane"
    );
}
