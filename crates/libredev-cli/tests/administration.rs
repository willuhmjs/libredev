//! Administration CLI wire contracts for groups, automatic workspace updates,
//! and organization custom roles. All requests stay against mock servers.

use std::path::Path;

use libredev_cli::Env;
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
const GROUP_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f305";

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|argument| (*argument).to_string()));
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

#[tokio::test]
async fn group_update_patches_metadata_rename_and_both_quota_families() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}")))
        .and(body_json(json!({
            "name": "platform-next",
            "display_name": "Platform",
            "avatar_url": "/platform.png",
            "quota_allowance_credits": null,
            "quota_allowance_ms": 3_600_000,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": GROUP_ID,
            "name": "platform-next",
            "quota_allowance_credits": null,
            "quota_allowance_ms": 3_600_000,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "groups",
            "update",
            GROUP_ID,
            "--new-name",
            "platform-next",
            "--display-name",
            "Platform",
            "--avatar-url",
            "/platform.png",
            "--clear-quota-allowance-credits",
            "--quota-allowance-ms",
            "3600000",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let body: Value = serde_json::from_str(&out).expect("mutation json");
    assert_eq!(body["name"], "platform-next");
    assert!(body["quota_allowance_credits"].is_null());
    server.verify().await;
}

#[tokio::test]
async fn group_delete_uses_the_mounted_row_route() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": GROUP_ID,
            "deleted": true,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["groups", "delete", GROUP_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let body: Value = serde_json::from_str(&out).expect("delete json");
    assert_eq!(body["deleted"], true);
    server.verify().await;
}

#[tokio::test]
async fn group_noop_and_invalid_quota_do_not_touch_the_wire() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["groups", "update", GROUP_ID], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("no requested changes"), "stderr: {err}");

    let (code, out, err) = run(
        &[
            "groups",
            "update",
            GROUP_ID,
            "--quota-allowance-credits",
            "-1",
        ],
        &env,
    )
    .await;
    assert_eq!(code, libredev_cli::EXIT_USAGE, "stderr: {err}");
    assert!(out.is_empty());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn group_membership_uses_users_and_skips_an_existing_add() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/groups/{GROUP_ID}/members")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": USER_ID, "username": "bob"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": USER_ID, "username": "bob"}],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["groups", "members", "add", GROUP_ID, "--user", "bob"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let body: Value = serde_json::from_str(&out).expect("member json");
    assert_eq!(body[0]["id"], USER_ID);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn autoupdate_patches_the_policy_and_rename_keeps_its_own_body() {
    let server = MockServer::start().await;
    // Each command verifies the id reference with one bounded read before
    // it patches (reports/cli-organization-safe-resolution.md).
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev",
        })))
        .expect(3)
        .mount(&server)
        .await;
    for policy in ["always", "never"] {
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
            .and(body_json(json!({"automatic_updates": policy})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": WORKSPACE_ID,
                "automatic_updates": policy,
            })))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE_ID}")))
        .and(body_json(json!({"name": "dev-next"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": WORKSPACE_ID,
            "name": "dev-next",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for argv in [
        vec!["ws", "autoupdate", WORKSPACE_ID, "always"],
        vec!["ws", "autoupdate", WORKSPACE_ID, "--never"],
        vec!["ws", "rename", WORKSPACE_ID, "dev-next"],
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 0, "argv {argv:?}: {err}");
        assert!(!out.is_empty(), "argv {argv:?} did not render its response");
    }
    server.verify().await;
}

#[tokio::test]
async fn autoupdate_requires_a_policy_without_touching_the_wire() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["ws", "autoupdate", WORKSPACE_ID],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("requires POLICY"), "stderr: {err}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

fn role_json() -> Value {
    json!({
        "id": "01890a5c-45d7-7e89-8f3a-bcf4c924f320",
        "name": "reader",
        "display_name": "Reader",
        "organization_id": ORG_ID,
        "is_system": false,
        "grants": [{
            "level": "org",
            "effect": "allow",
            "resource_type": "template",
            "action": "read"
        }],
        "assignable": true,
        "built_in": false
    })
}

#[tokio::test]
async fn custom_role_catalog_crud_uses_the_mounted_routes() {
    let server = MockServer::start().await;
    let collection = format!("/api/v1/organizations/{ORG_ID}/members/roles");
    Mock::given(method("GET"))
        .and(path(&collection))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "roles": [role_json()],
            "permission_catalog": [{"resource_type": "template", "actions": ["read"]}],
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(&collection))
        .and(body_json(json!({
            "name": "writer",
            "display_name": "Writer",
            "grants": [{"effect": "allow", "resource_type": "workspace", "action": "update"}],
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "name": "writer"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{collection}/reader")))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(&collection))
        .and(body_json(json!({
            "name": "reader",
            "display_name": "Template reader",
            "grants": [{"effect": "allow", "resource_type": "template", "action": "read"}],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "reader",
            "display_name": "Template reader",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{collection}/reader")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["roles", "ls", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let listed: Value = serde_json::from_str(&out).expect("role list json");
    assert_eq!(listed["roles"].as_array().unwrap().len(), 1);
    assert_eq!(listed["permission_catalog"].as_array().unwrap().len(), 1);

    let (code, _, err) = run(
        &[
            "roles",
            "create",
            "writer",
            "--display-name",
            "Writer",
            "--grant",
            "allow:workspace:update",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");

    let (code, out, err) = run(
        &[
            "roles",
            "update",
            "reader",
            "--display-name",
            "Template reader",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Template reader"), "stdout: {out}");

    let (code, out, err) = run(&["roles", "delete", "reader"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("ok: DELETE"), "stdout: {out}");
    server.verify().await;
}

#[tokio::test]
async fn custom_role_validation_and_noop_are_wire_free() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    for argv in [
        vec!["roles", "create", "reader", "--grant", "allow:template"],
        vec!["roles", "update", "reader"],
    ] {
        let (code, out, err) = run(&argv, &env).await;
        assert_eq!(code, 1, "argv {argv:?} unexpectedly parsed: {err}");
        assert!(out.is_empty());
        assert!(!err.contains("unavailable"), "stale refusal: {err}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn custom_role_scope_and_delegation_errors_surface_without_success() {
    let server = MockServer::start().await;
    let collection = format!("/api/v1/organizations/{ORG_ID}/members/roles");
    Mock::given(method("POST"))
        .and(path(&collection))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "user:manage scope required"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{collection}/reader")))
        .respond_with(ResponseTemplate::new(200).set_body_json(role_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(&collection))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "cannot delegate this grant"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let env = remote_env(&server, dir.path());
    let (code, out, err) = run(&["roles", "create", "writer"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("403") && err.contains("user:manage"),
        "stderr: {err}"
    );

    let (code, out, err) = run(&["roles", "update", "reader", "--clear-grants"], &env).await;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("403") && err.contains("delegate"),
        "stderr: {err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn organization_member_show_reads_the_concrete_row_without_collection_lookups() {
    let server = MockServer::start().await;
    let member_path = "/api/v1/organizations/acme/members/ada";
    Mock::given(method("GET"))
        .and(path(member_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "joined_at": "2026-01-01T00:00:00Z",
            "roles": ["member"],
            "user": {"id": USER_ID, "username": "ada", "email": "ada@example.com"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &["organizations", "members", "show", "acme", "ada"],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let body: Value = serde_json::from_str(&out).expect("member json");
    assert_eq!(body["user"]["username"], "ada");
    assert_eq!(body["roles"], json!(["member"]));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;
}

#[tokio::test]
async fn organization_member_role_update_reads_back_the_stored_projection() {
    let server = MockServer::start().await;
    let member_path = "/api/v1/organizations/acme/members/ada";
    Mock::given(method("PUT"))
        .and(path(format!("{member_path}/roles")))
        .and(body_json(json!({"roles": ["reader"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "user_id": USER_ID,
            "organization_id": ORG_ID,
            "roles": ["reader"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(member_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "joined_at": "2026-01-01T00:00:00Z",
            "roles": ["reader"],
            "user": {"id": USER_ID, "username": "ada", "email": "ada@example.com"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run(
        &[
            "organizations",
            "members",
            "update-roles",
            "acme",
            "ada",
            "--role",
            "reader",
        ],
        &remote_env(&server, dir.path()),
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let body: Value = serde_json::from_str(&out).expect("read-back member json");
    assert_eq!(body["roles"], json!(["reader"]));
    assert_eq!(body["user"]["username"], "ada");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}
