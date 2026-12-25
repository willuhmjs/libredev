//! Wire-contract coverage for the lane-owned `workspace_resolution` client
//! module (`crates/libredev-client/src/workspace_resolution.rs`): the exact
//! bounded `GET /workspaces` filter query, the single `GET /workspaces/{id}`
//! read for uuid references, the UUID-shaped-name 404 fallback, verbatim
//! non-404 propagation, and client-side identity verification
//! (reports/cli-organization-safe-resolution.md). The pinned bodies mirror
//! the server's `types::Workspace` view verbatim.

use libredev_client::workspace_resolution::{
    is_workspace_name, resolve_workspace, resolve_workspace_id, split_workspace_reference,
    WorkspaceResolutionError, OWNER_SELF,
};
use libredev_client::{Client, Error};
use serde_json::json;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WORKSPACE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a02";
const OTHER_WORKSPACE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a09";
const USER: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a05";
const ORG: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a07";
const TEMPLATE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a08";
const TS: &str = "2026-01-01T00:00:00Z";

fn client(server: &MockServer) -> Client {
    Client::new(server.uri(), "test-token")
}

/// One served workspace view (`types::Workspace`) with the requested name
/// and owner username.
fn workspace_view(id: &str, name: &str, owner: &str) -> serde_json::Value {
    json!({
        "id": id,
        "name": name,
        "organization_id": ORG,
        "owner": {"id": USER, "username": owner, "name": "Owner", "avatar_url": ""},
        "template_id": TEMPLATE,
        "template_name": "docker",
        "last_used_at": TS,
        "dormant_at": null,
        "created_at": TS,
        "updated_at": TS,
        "favorite": false,
        "automatic_updates": "never",
        "lock_updates": false,
        "outdated": false,
        "status": "running",
        "health": { "healthy": true, "failing_agents": [] },
        "shared_with": []
    })
}

fn workspace_page(rows: Vec<serde_json::Value>) -> serde_json::Value {
    json!({ "items": rows, "next_cursor": null })
}

fn envelope(status: u16, code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "message": message,
        "code": code,
        "request_id": "req-1",
    }))
}

async fn mount_list(server: &MockServer, owner: &str, name: &str, body: serde_json::Value, expected: u64) {
    // The resolver must always send exactly one bounded page with both
    // filters and never an `after` cursor or `favorites` narrowing.
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("limit", "2"))
        .and(query_param("owner", owner))
        .and(query_param("name", name))
        .and(query_param_is_missing("after"))
        .and(query_param_is_missing("favorites"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(expected)
        .mount(server)
        .await;
}

#[tokio::test]
async fn bare_name_sends_one_self_scoped_bounded_query() {
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "dev", "alice")]),
        1,
    )
    .await;
    let resolved = resolve_workspace(&client(&server), "dev")
        .await
        .expect("the caller's own workspace resolves");
    assert_eq!(resolved.id.to_string(), WORKSPACE);
    assert_eq!(resolved.name, "dev");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;
}

#[tokio::test]
async fn owner_name_queries_the_named_owner_and_verifies_the_row_identity() {
    // A row owned by somebody else (a filter-ignoring endpoint or proxy)
    // is never accepted for an owner-qualified reference.
    let server = MockServer::start().await;
    mount_list(
        &server,
        "alice",
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "dev", "bob")]),
        1,
    )
    .await;
    let error = resolve_workspace(&client(&server), "alice/dev")
        .await
        .expect_err("identity is verified client-side");
    assert!(
        matches!(error, WorkspaceResolutionError::NotFound(_)),
        "{error:?}"
    );
    server.verify().await;

    // The server matches names and owners case-insensitively, so the
    // client-side check must be case-insensitive too.
    let server = MockServer::start().await;
    mount_list(
        &server,
        "alice",
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "DEV", "ALICE")]),
        1,
    )
    .await;
    let resolved = resolve_workspace_id(&client(&server), "alice/dev")
        .await
        .expect("case-insensitive identity match");
    assert_eq!(resolved.to_string(), WORKSPACE);
    server.verify().await;
}

#[tokio::test]
async fn two_rows_are_ambiguous_and_the_cursor_is_never_followed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("owner", OWNER_SELF))
        .and(query_param("name", "dev"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                workspace_view(WORKSPACE, "dev", "alice"),
                workspace_view(OTHER_WORKSPACE, "dev", "alice"),
            ],
            "next_cursor": "never-followed",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("two rows under one filter must be an ambiguity error");
    assert!(
        matches!(error, WorkspaceResolutionError::Ambiguous(_)),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;
}

#[tokio::test]
async fn uuid_reference_is_a_single_id_read() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(workspace_view(WORKSPACE, "dev", "alice")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_page(vec![])))
        .expect(0)
        .mount(&server)
        .await;
    let resolved = resolve_workspace(&client(&server), WORKSPACE)
        .await
        .expect("ids are direct-id reads");
    assert_eq!(resolved.id.to_string(), WORKSPACE);
    server.verify().await;
}

#[tokio::test]
async fn id_404_on_an_illegal_name_shape_is_the_final_answer() {
    // `018f…` cannot be a workspace name (names start with `a-z`), so the
    // id read's 404 — including RBAC existence hiding — is verbatim final.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}")))
        .respond_with(envelope(404, "NOT_FOUND", "workspace not found"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_page(vec![])))
        .expect(0)
        .mount(&server)
        .await;
    let error = resolve_workspace(&client(&server), WORKSPACE)
        .await
        .expect_err("a 404 on an illegal name shape is preserved");
    assert!(
        matches!(
            error,
            WorkspaceResolutionError::Api(Error::Api { status: 404, .. })
        ),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;
}

#[tokio::test]
async fn uuid_shaped_name_falls_back_to_a_self_scoped_name_lookup_after_404() {
    // Dashed lowercase UUIDs satisfy `^[a-z][a-z0-9-]{0,63}$`, so after the
    // id read misses, exactly one `owner=me` name lookup may follow.
    let name = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{name}")))
        .respond_with(envelope(404, "NOT_FOUND", "workspace not found"))
        .expect(1)
        .mount(&server)
        .await;
    mount_list(
        &server,
        OWNER_SELF,
        name,
        workspace_page(vec![workspace_view(WORKSPACE, name, "alice")]),
        1,
    )
    .await;
    let resolved = resolve_workspace(&client(&server), name)
        .await
        .expect("a UUID-shaped name resolves through the name fallback");
    assert_eq!(resolved.id.to_string(), WORKSPACE);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn non_404_id_failures_surface_unchanged_without_a_retry() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}")))
        .respond_with(envelope(
            403,
            "FORBIDDEN",
            "workspace read is not authorized",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_page(vec![])))
        .expect(0)
        .mount(&server)
        .await;
    let error = resolve_workspace(&client(&server), WORKSPACE)
        .await
        .expect_err("denials must surface verbatim");
    assert!(
        matches!(
            error,
            WorkspaceResolutionError::Api(Error::Api { status: 403, .. })
        ),
        "{error:?}"
    );
    server.verify().await;
}

#[test]
fn references_split_with_the_self_default_and_names_validate_like_the_server() {
    assert_eq!(
        split_workspace_reference("dev").expect("bare"),
        (OWNER_SELF.to_owned(), "dev".to_owned())
    );
    assert_eq!(
        split_workspace_reference("alice/dev").expect("owner pair"),
        ("alice".to_owned(), "dev".to_owned())
    );
    for bad in ["", "/dev", "alice/", "a/b/c", "alice//dev"] {
        assert!(
            split_workspace_reference(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
    // `workspaces::validate_workspace_name` semantics.
    assert!(is_workspace_name("a"));
    assert!(is_workspace_name("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
    assert!(!is_workspace_name("Dev"));
    assert!(!is_workspace_name("0starts-with-a-digit"));
    assert!(!is_workspace_name("under_score"));
    assert!(!is_workspace_name(&"a".repeat(65)));
}
