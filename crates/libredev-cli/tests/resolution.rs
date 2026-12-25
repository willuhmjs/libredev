//! Targeted coverage for the shared resolvers in
//! `crates/libredev-cli/src/resolution.rs`
//! (reports/cli-organization-safe-resolution.md): organization-scoped
//! template lookups (case rules, ambiguity, malformed responses) and the
//! bounded workspace reference contract (rejections that must never touch
//! the wire, client-side verification of server answers).

use std::path::Path;

use libredev_cli::Env;
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const SECOND_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f309";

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
        .with("LIBREDEV_ORGANIZATION", ORG_ID)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap())
}

async fn mount_current_user(server: &MockServer, expected: u64) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": USER_ID,
            "username": "alice",
            "organization": ORG_ID,
        })))
        .expect(expected)
        .mount(server)
        .await;
}

/// Answers the resolver's organization-scoped template listing verbatim.
async fn mount_org_templates(server: &MockServer, body: Value) {
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", ORG_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(server)
        .await;
}

/// Proves a failed command never deleted anything.
async fn mount_no_delete(server: &MockServer) {
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(server)
        .await;
}

async fn delete_named_template(server: &MockServer, name: &str) -> (i32, String, String) {
    let dir = tempfile::tempdir().unwrap();
    run(
        &["templates", "delete", name, "--yes"],
        &remote_env(server, dir.path()),
    )
    .await
}

#[tokio::test]
async fn a_case_variant_of_the_requested_name_resolves() {
    // The server matches template names case-insensitively
    // (`lower(name) = $n`), so `Base` must satisfy a request for `base`.
    let server = MockServer::start().await;
    mount_org_templates(
        &server,
        json!({"items": [{
            "id": TEMPLATE_ID,
            "name": "Base",
            "organization_id": ORG_ID
        }]}),
    )
    .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/templates/{TEMPLATE_ID}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let (code, _out, err) = delete_named_template(&server, "base").await;
    assert_eq!(code, 0, "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn two_rows_matching_the_name_are_ambiguous_and_untargetable() {
    let server = MockServer::start().await;
    mount_org_templates(
        &server,
        json!({"items": [
            {"id": TEMPLATE_ID, "name": "base", "organization_id": ORG_ID},
            {"id": SECOND_ID, "name": "Base", "organization_id": ORG_ID}
        ]}),
    )
    .await;
    mount_no_delete(&server).await;
    let (code, _out, err) = delete_named_template(&server, "base").await;
    assert_eq!(code, 1);
    assert!(err.contains("multiple records"), "stderr: {err}");
    server.verify().await;
}

#[tokio::test]
async fn a_malformed_scoped_listing_is_an_error_not_a_miss() {
    // A body without the `items` array must never be mistaken for
    // "no such template": the user hears about the broken response.
    let server = MockServer::start().await;
    mount_org_templates(&server, json!({"unexpected": true})).await;
    mount_no_delete(&server).await;
    let (code, _out, err) = delete_named_template(&server, "base").await;
    assert_eq!(code, 1);
    assert!(
        err.contains("malformed") && err.contains("templates"),
        "stderr: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn a_workspace_reference_is_rejected_before_any_request() {
    // Malformed references fail locally: the command never contacts the
    // server, so RBAC and existence stay completely unprobed.
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    for bad in ["alice/", "/dev", "alice/dev/extra"] {
        let (code, out, err) = run(
            &["ws", "stop", bad, "--no-wait"],
            &remote_env(&server, dir.path()),
        )
        .await;
        assert_eq!(code, 1, "reference {bad:?} must be rejected");
        assert!(out.is_empty(), "stdout: {out}");
        assert!(err.contains("workspace reference"), "stderr: {err}");
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "invalid references must not touch the wire"
    );
}

#[tokio::test]
async fn an_owner_scoped_listing_is_verified_before_use() {
    let dir = tempfile::tempdir().unwrap();

    // Two rows under one filter cannot be disambiguated client-side.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "me"))
        .and(query_param("name", "dev"))
        .and(query_param("limit", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                {"id": WORKSPACE_ID, "name": "dev", "owner_name": "alice"},
                {"id": SECOND_ID, "name": "dev", "owner_name": "alice"}
            ],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_current_user(&server, 1).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let (code, _out, err) = run(
        &["ws", "stop", "dev", "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("multiple workspaces"), "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;

    // A row whose name does not match the request is rejected even when
    // the (ignored) filter returned it.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", "me"))
        .and(query_param("name", "dev"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": WORKSPACE_ID, "name": "other", "owner_name": "alice"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    mount_current_user(&server, 0).await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}/builds")))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let (code, _out, err) = run(
        &["ws", "stop", "dev", "--no-wait"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("no workspace"), "stderr: {err}");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;
}
