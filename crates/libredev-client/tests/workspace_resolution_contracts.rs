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
const OTHER_USER: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a06";
const ORG: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a07";
const TEMPLATE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a08";
const TS: &str = "2026-01-01T00:00:00Z";

fn client(server: &MockServer) -> Client {
    Client::new(server.uri(), "test-token")
}

/// One served workspace view (`types::Workspace`) with explicit owner identity.
fn workspace_view_with_owner(
    id: &str,
    name: &str,
    owner_id: &str,
    owner: &str,
) -> serde_json::Value {
    json!({
        "id": id,
        "name": name,
        "organization_id": ORG,
        "owner": {"id": owner_id, "username": owner, "name": "Owner", "avatar_url": ""},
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

/// One served workspace view using the current user's id.
fn workspace_view(id: &str, name: &str, owner: &str) -> serde_json::Value {
    workspace_view_with_owner(id, name, USER, owner)
}

/// Full typed `types::User` answer returned by `Client::me()`.
fn user_view(id: &str, username: &str) -> serde_json::Value {
    json!({
        "id": id,
        "username": username,
        "name": "Current User",
        "avatar_url": "",
        "email": "current@example.test",
        "created_at": TS,
        "updated_at": TS,
        "last_seen_at": null,
        "status": "active",
        "login_type": "password",
        "is_service_account": false,
        "organization_ids": [ORG],
        "roles": []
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

async fn mount_list(
    server: &MockServer,
    owner: &str,
    name: &str,
    body: serde_json::Value,
    expected: u64,
) {
    // The resolver must always send exactly one bounded page with both
    // filters and never an `after` cursor or optional list narrowing.
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("limit", "2"))
        .and(query_param("owner", owner))
        .and(query_param("name", name))
        .and(query_param_is_missing("after"))
        .and(query_param_is_missing("favorites"))
        .and(query_param_is_missing("has_external_agent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(expected)
        .mount(server)
        .await;
}

async fn mount_me(server: &MockServer, id: &str, username: &str, expected: u64) {
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(user_view(id, username)))
        .expect(expected)
        .mount(server)
        .await;
}

#[tokio::test]
async fn bare_name_sends_one_bounded_query_and_one_identity_read() {
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "DEV", "ALICE")]),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 1).await;
    let resolved = resolve_workspace(&client(&server), "dev")
        .await
        .expect("the caller's own workspace resolves case-insensitively");
    assert_eq!(resolved.id.to_string(), WORKSPACE);
    assert_eq!(resolved.name, "DEV");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn explicit_me_owners_remain_self_scoped_and_verify_identity() {
    for (reference, query_owner) in [("me/dev", "me"), ("ME/dev", "ME")] {
        let server = MockServer::start().await;
        mount_list(
            &server,
            query_owner,
            "dev",
            workspace_page(vec![workspace_view(WORKSPACE, "dev", "alice")]),
            1,
        )
        .await;
        mount_me(&server, USER, "alice", 1).await;
        let resolved = resolve_workspace_id(&client(&server), reference)
            .await
            .expect("an explicit me owner still verifies the caller's own row");
        assert_eq!(resolved.to_string(), WORKSPACE);
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            2,
            "one bounded list and at most one identity read for {reference}"
        );
        server.verify().await;

        let server = MockServer::start().await;
        mount_list(
            &server,
            query_owner,
            "dev",
            workspace_page(vec![workspace_view_with_owner(
                WORKSPACE,
                "dev",
                OTHER_USER,
                "mallory",
            )]),
            1,
        )
        .await;
        mount_me(&server, USER, "alice", 1).await;
        let error = resolve_workspace(&client(&server), reference)
            .await
            .expect_err("explicit me must not trust a foreign row");
        assert!(
            matches!(error, WorkspaceResolutionError::NotFound(_)),
            "{error:?}"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        server.verify().await;
    }
}

#[tokio::test]
async fn self_lookup_rejects_foreign_rows_even_in_the_same_organization() {
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view_with_owner(
            WORKSPACE,
            "dev",
            OTHER_USER,
            "mallory",
        )]),
        1,
    )
    .await;
    // Both users share ORG. Organization membership is not ownership evidence.
    mount_me(&server, USER, "alice", 1).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("a filter-ignoring endpoint cannot select a foreign row");
    assert!(
        matches!(error, WorkspaceResolutionError::NotFound(_)),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;

    // A bounded page may contain a foreign row beside the caller's row. Drop
    // the foreign row rather than calling the page ambiguous or selecting it.
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![
            workspace_view_with_owner(OTHER_WORKSPACE, "dev", OTHER_USER, "mallory"),
            workspace_view(WORKSPACE, "dev", "alice"),
        ]),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 1).await;
    let resolved = resolve_workspace_id(&client(&server), "dev")
        .await
        .expect("the unique current-user row remains resolvable");
    assert_eq!(resolved.to_string(), WORKSPACE);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

#[tokio::test]
async fn self_lookup_skips_identity_without_a_verifiable_candidate() {
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "other", "alice")]),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 0).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("a mismatched name is not a candidate");
    assert!(
        matches!(error, WorkspaceResolutionError::NotFound(_)),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;

    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![]),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 0).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("an empty page is not a verifiable candidate");
    assert!(
        matches!(error, WorkspaceResolutionError::NotFound(_)),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;

    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "dev", "")]),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 0).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("an empty row username cannot be verified");
    assert!(
        matches!(error, WorkspaceResolutionError::NotFound(_)),
        "{error:?}"
    );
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
    mount_me(&server, USER, "alice", 0).await;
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
    mount_me(&server, USER, "alice", 0).await;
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
        .and(query_param("limit", "2"))
        .and(query_param_is_missing("after"))
        .and(query_param_is_missing("has_external_agent"))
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
    mount_me(&server, USER, "alice", 1).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("two current-user rows under one filter must be ambiguous");
    assert!(
        matches!(error, WorkspaceResolutionError::Ambiguous(_)),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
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
    mount_me(&server, USER, "alice", 0).await;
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
    mount_me(&server, USER, "alice", 0).await;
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
    mount_me(&server, USER, "alice", 1).await;
    let resolved = resolve_workspace(&client(&server), name)
        .await
        .expect("a UUID-shaped name resolves through the name fallback");
    assert_eq!(resolved.id.to_string(), WORKSPACE);
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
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
    mount_me(&server, USER, "alice", 0).await;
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

#[tokio::test]
async fn malformed_self_responses_are_errors_not_misses() {
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view(WORKSPACE, "dev", "alice")]),
        1,
    )
    .await;
    mount_me(&server, USER, "", 1).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("an empty current username cannot verify ownership");
    assert!(
        matches!(error, WorkspaceResolutionError::Api(Error::Decode(_))),
        "{error:?}"
    );
    server.verify().await;

    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        json!({"items": [{"id": WORKSPACE, "name": "dev"}], "next_cursor": null}),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 0).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("a workspace row without typed owner metadata is malformed");
    assert!(
        matches!(error, WorkspaceResolutionError::Api(Error::Decode(_))),
        "{error:?}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    server.verify().await;
}

#[tokio::test]
async fn self_lookup_rejects_inconsistent_owner_ids_and_usernames() {
    let server = MockServer::start().await;
    mount_list(
        &server,
        OWNER_SELF,
        "dev",
        workspace_page(vec![workspace_view_with_owner(
            WORKSPACE,
            "dev",
            OTHER_USER,
            "alice",
        )]),
        1,
    )
    .await;
    mount_me(&server, USER, "alice", 1).await;
    let error = resolve_workspace(&client(&server), "dev")
        .await
        .expect_err("a matching username must not override a different owner id");
    assert!(
        matches!(error, WorkspaceResolutionError::NotFound(_)),
        "{error:?}"
    );
    server.verify().await;
}

#[tokio::test]
async fn typed_nested_identity_rejects_each_conflict_beside_a_valid_own_row() {
    // The SDK decodes one typed nested owner, so it has no flat/nested
    // precedence bug. These regressions pin both halves of its identity check:
    // neither a matching username nor a matching id may mask the other field.
    for (owner_id, owner_username) in [(OTHER_USER, "alice"), (USER, "mallory")] {
        let server = MockServer::start().await;
        mount_list(
            &server,
            OWNER_SELF,
            "dev",
            workspace_page(vec![
                workspace_view_with_owner(
                    OTHER_WORKSPACE,
                    "dev",
                    owner_id,
                    owner_username,
                ),
                workspace_view(WORKSPACE, "dev", "alice"),
            ]),
            1,
        )
        .await;
        mount_me(&server, USER, "alice", 1).await;
        let resolved = resolve_workspace_id(&client(&server), "dev")
            .await
            .expect("only the fully consistent current-user row may resolve");
        assert_eq!(resolved.to_string(), WORKSPACE);
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        server.verify().await;
    }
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
