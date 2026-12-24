//! Wire-level route contracts for the current server surface. These tests pin
//! paths, verbs, query parameters, and response decoding without contacting a
//! live server. Unsupported catalog entries must fail before any request.

use libredev_client::types;
use libredev_client::{Client, Cursor, Error, ListQuery, ListWorkspacesQuery};
use serde_json::json;
use wiremock::matchers::{
    body_json, body_string, body_string_contains, header, method, path, query_param,
    query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

#[tokio::test]
async fn favorites_filter_and_mutations_use_the_mounted_workspace_routes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .and(query_param("favorites", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [], "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{}/favorite", id())))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/workspaces/{}/favorite", id())))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let page = client
        .workspaces(&ListWorkspacesQuery {
            favorites: Some(true),
            ..ListWorkspacesQuery::default()
        })
        .await
        .expect("favorite workspace page");
    assert_eq!(page.items, []);
    client
        .favorite_workspace(id())
        .await
        .expect("favorite workspace");
    client
        .unfavorite_workspace(id())
        .await
        .expect("unfavorite workspace");
}

#[tokio::test]
async fn build_parameters_uses_the_build_parameter_read_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{}/parameters", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"name": "region", "value": "us-east"}
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let parameters = Client::new(server.uri(), "t")
        .build_parameters(id())
        .await
        .expect("build parameters");
    assert_eq!(parameters.len(), 1);
    assert_eq!(parameters[0].name, "region");
    assert_eq!(parameters[0].value, "us-east");
}

#[tokio::test]
async fn agent_detail_decodes_the_mounted_agent_view() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(agent_json(true)))
        .expect(1)
        .mount(&server)
        .await;

    let agent = Client::new(server.uri(), "t")
        .agent(id())
        .await
        .expect("agent detail");
    assert_eq!(agent.id, id());
    assert_eq!(agent.lifecycle_state, types::agents::AgentLifecycle::Ready);
    assert!(agent.health.healthy);
}

#[tokio::test]
async fn agent_startup_logs_uses_the_agent_log_read_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{}/startup-logs", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": 7,
            "created_at": "2026-01-01T00:00:00Z",
            "output": "starting",
            "level": "info",
            "source_id": id()
        }])))
        .expect(1)
        .mount(&server)
        .await;

    let logs = Client::new(server.uri(), "t")
        .agent_startup_logs(id())
        .await
        .expect("agent startup logs");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].id, 7);
    assert_eq!(logs[0].output, "starting");
}

#[tokio::test]
async fn provisioner_inventory_sends_org_search_and_limit_filters() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioners"))
        .and(query_param("organization_id", id().to_string()))
        .and(query_param("q", "terraform"))
        .and(query_param("limit", "10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;

    let provisioners = Client::new(server.uri(), "t")
        .provisioners(&ListQuery {
            cursor: Cursor {
                limit: Some(10),
                after: None,
            },
            q: Some("terraform".into()),
            organization_id: Some(id()),
        })
        .await
        .expect("provisioner inventory");
    assert_eq!(provisioners, []);
}

/// Scoped provisioner-key CRUD rides the mounted core router: the list
/// cursor keysets over key ids, create addresses the organization through
/// the query string (the body stays the name/tags document), and delete
/// returns the removed row. The REST token exchange stays unsupported (the
/// minted key is the daemon credential), pinned above.
#[tokio::test]
async fn provisioner_key_crud_uses_the_mounted_key_routes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/provisioners/keys"))
        .and(query_param("limit", "5"))
        .and(query_param("after", id().to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{
                "id": id(),
                "organization_id": id(),
                "name": "tf",
                "tags": {"env": "prod"},
                "created_at": "2026-01-01T00:00:00Z"
            }],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/provisioners/keys"))
        .and(query_param("organization_id", id().to_string()))
        .and(body_json(json!({"name": "tf", "tags": {"env": "prod"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "key": {
                "id": id(),
                "organization_id": id(),
                "name": "tf",
                "tags": {"env": "prod"},
                "created_at": "2026-01-01T00:00:00Z"
            },
            "token": "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/provisioners/keys/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": id(),
            "organization_id": id(),
            "name": "tf",
            "tags": {"env": "prod"},
            "created_at": "2026-01-01T00:00:00Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let page = client
        .provisioner_keys(&Cursor {
            limit: Some(5),
            after: Some(id().to_string()),
        })
        .await
        .expect("key page");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].name, "tf");

    let mut tags = std::collections::BTreeMap::new();
    tags.insert("env".to_owned(), "prod".to_owned());
    let created = client
        .create_provisioner_key(
            id(),
            &types::CreateProvisionerKey {
                name: "tf".into(),
                tags,
            },
        )
        .await
        .expect("created key");
    assert!(created.token.starts_with("ldv_pr_"));
    // The one-time secret must never reach logs/Debug output.
    assert!(
        !format!("{created:?}").contains("q6urq6ur"),
        "Debug redacts the token"
    );

    let deleted = client
        .delete_provisioner_key(id())
        .await
        .expect("deleted key row");
    assert_eq!(deleted.id, id());
}

#[tokio::test]
async fn passkey_registration_uses_the_webauthn_collection_and_finish_routes() {
    let server = MockServer::start().await;
    let passkey = json!({
        "id": id(),
        "nickname": "laptop",
        "transports": ["internal"],
        "discoverable": true,
        "created_at": "2026-01-01T00:00:00Z",
        "last_used_at": null
    });
    Mock::given(method("GET"))
        .and(path("/api/v1/auth/webauthn/passkeys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([passkey.clone()])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/webauthn/passkeys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "challenge": {"publicKey": {}}, "ceremony_id": "ceremony"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let finish = json!({
        "ceremony_id": "ceremony",
        "credential": {"id": "credential"},
        "nickname": "laptop",
        "transports": ["internal"]
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/auth/webauthn/passkeys/finish"))
        .and(body_json(finish.clone()))
        .respond_with(ResponseTemplate::new(201).set_body_json(passkey.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let listed = client.list_passkeys().await.expect("list passkeys");
    assert_eq!(listed, vec![passkey.clone()]);
    let begun = client.passkey_begin().await.expect("begin registration");
    assert_eq!(begun["ceremony_id"], "ceremony");
    let finished = client
        .passkey_finish(&finish)
        .await
        .expect("finish registration");
    assert_eq!(finished, passkey);
}

#[tokio::test]
async fn workspace_delete_and_batch_inbox_read_match_no_content_and_batch_shapes() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/workspaces/{}", id())))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/notifications/read"))
        .and(body_json(json!({"ids": [id()]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"updated": 1})))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    client
        .delete_workspace(id())
        .await
        .expect("delete workspace");
    let updated = client
        .mark_inbox_read(&[id()])
        .await
        .expect("mark inbox rows read");
    assert_eq!(updated, 1);
}

#[tokio::test]
async fn inbox_read_all_uses_put_without_a_body_and_returns_transition_counts() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/notifications/inbox/read-all"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"updated": 2})))
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/notifications/inbox/read-all"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"updated": 0})))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    assert_eq!(
        client
            .mark_inbox_read_all()
            .await
            .expect("mark whole inbox read"),
        2
    );
    assert_eq!(
        client
            .mark_inbox_read_all()
            .await
            .expect("idempotent read-all replay"),
        0
    );
    server.verify().await;
}

#[tokio::test]
async fn inbox_row_read_supports_both_directions_and_idempotent_replays() {
    let server = MockServer::start().await;
    let row_path = format!("/api/v1/notifications/inbox/{}/read", id());

    Mock::given(method("PUT"))
        .and(path(&row_path))
        .and(body_json(json!({"read": true})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 1, "read": true
        })))
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(&row_path))
        .and(body_json(json!({"read": true})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 0, "read": true
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(&row_path))
        .and(body_json(json!({"read": false})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 1, "read": false
        })))
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(&row_path))
        .and(body_json(json!({"read": false})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "updated": 0, "read": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let marked = client
        .set_inbox_read(id(), true)
        .await
        .expect("mark row read");
    assert_eq!(marked.updated, 1);
    assert!(marked.read);
    let marked_replay = client
        .set_inbox_read(id(), true)
        .await
        .expect("idempotent mark-read replay");
    assert_eq!(marked_replay.updated, 0);
    assert!(marked_replay.read);
    let marked_unread = client
        .set_inbox_read(id(), false)
        .await
        .expect("mark row unread");
    assert_eq!(marked_unread.updated, 1);
    assert!(!marked_unread.read);
    let unread_replay = client
        .set_inbox_read(id(), false)
        .await
        .expect("idempotent mark-unread replay");
    assert_eq!(unread_replay.updated, 0);
    assert!(!unread_replay.read);
    server.verify().await;
}

#[tokio::test]
async fn inbox_row_read_surfaces_identical_foreign_and_unknown_404_envelopes() {
    let server = MockServer::start().await;
    let foreign = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("foreign id");
    let unknown = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a57").expect("unknown id");
    let envelope = json!({
        "message": types::ApiError::NOT_FOUND_MESSAGE,
        "code": "NOT_FOUND",
        "request_id": "01JINBOX"
    });
    for row in [foreign, unknown] {
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/notifications/inbox/{row}/read")))
            .and(body_json(json!({"read": true})))
            .respond_with(ResponseTemplate::new(404).set_body_json(envelope.clone()))
            .expect(1)
            .mount(&server)
            .await;
    }

    let client = Client::new(server.uri(), "t");
    let foreign_error = expect_api_error(
        client
            .set_inbox_read(foreign, true)
            .await
            .expect_err("foreign row must not be readable"),
        404,
        types::ErrorCode::NotFound,
    );
    let unknown_error = expect_api_error(
        client
            .set_inbox_read(unknown, true)
            .await
            .expect_err("unknown row must not be readable"),
        404,
        types::ErrorCode::NotFound,
    );
    assert_eq!(foreign_error.message, types::ApiError::NOT_FOUND_MESSAGE);
    assert_eq!(foreign_error.request_id, "01JINBOX");
    assert_eq!(foreign_error.message, unknown_error.message);
    assert_eq!(foreign_error.request_id, unknown_error.request_id);
    server.verify().await;
}

#[tokio::test]
async fn notification_preferences_use_the_mounted_routes() {
    let server = MockServer::start().await;
    let template_id = id();
    let response = json!([{
        "id": template_id,
        "notification_template_id": template_id,
        "disabled": true,
        "updated_at": "2026-01-01T00:00:00Z"
    }]);
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/notifications/preferences"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/users/me/notifications/preferences"))
        .and(body_json(
            json!({ "disabled": { template_id.to_string(): true } }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "t");
    let preferences = client
        .notification_preferences()
        .await
        .expect("preferences");
    assert_eq!(preferences.len(), 1);
    assert!(preferences[0].disabled);
    let update: types::NotificationPreferencesUpdate =
        serde_json::from_value(json!({ "disabled": { template_id.to_string(): true } }))
            .expect("preference update");
    let updated = client
        .put_notification_preferences(&update)
        .await
        .expect("updated preferences");
    assert_eq!(updated.len(), 1);
    server.verify().await;
}

// ---- mounted wire-view decode contracts --------------------------------
//
// These pin the response shapes the server ACTUALLY mounts (built against
// `libredev-server`'s `WorkspaceView`, `BuildView`, org/group envelopes, and
// the vault routes) so the shared DTOs can never silently drift back into
// shapes no router can produce.

const TS: &str = "2026-01-01T00:00:00Z";

fn user_json() -> serde_json::Value {
    json!({
        "id": id(), "username": "dev", "name": "Dev", "avatar_url": "",
        "email": "dev@example.com", "created_at": TS, "updated_at": TS,
        "last_seen_at": null, "status": "active", "login_type": "password",
        "is_service_account": false, "organization_ids": [id()],
        "roles": [{"name": "member", "display_name": "Member", "organization_id": null}]
    })
}

/// One fan-out agent; `healthy` mirrors the store's live rollup (a ready
/// agent whose connection dropped reports unhealthy).
fn agent_json(healthy: bool) -> serde_json::Value {
    json!({
        "id": id(), "parent_id": null, "name": "dev", "resource_id": id(),
        "instance_id": "", "architecture": "amd64", "operating_system": "linux",
        "directory": "/home/dev", "expanded_directory": "/home/dev",
        "version": "v0.1.0", "connection_timeout_seconds": 120,
        "first_connected_at": TS, "last_connected_at": TS, "disconnected_at": null,
        "started_at": TS, "ready_at": TS,
        "status": if healthy { "connected" } else { "disconnected" },
        "lifecycle_state": "ready",
        "health": {"healthy": healthy, "reason": if healthy { "" } else { "agent is disconnected" }},
        "environment_variables": {}, "apps": [], "log_sources": [], "scripts": [],
        "metadata": [], "subsystems": [], "display_apps": [],
        "troubleshooting_url": "", "logs_length": 0, "logs_overflowed": false,
        "created_at": TS, "updated_at": TS
    })
}

fn resource_json(agent: &serde_json::Value) -> serde_json::Value {
    json!({
        "id": id(), "workspace_id": id(), "workspace_build_id": id(),
        "job_id": id(), "transition": "start", "kind": "docker_container",
        "name": "dev", "hidden": false, "icon": "", "agents": [agent],
        "metadata": [], "daily_cost_credits": null, "daily_cost_ms": null,
        "created_at": TS
    })
}

/// `builds::store::BuildView` exactly: flat `initiator_id`, the embedded
/// `JobView` (error fields absent while null), resources attached only once
/// projected.
fn build_view_json(agents_healthy: bool) -> serde_json::Value {
    json!({
        "id": id(), "workspace_id": id(), "workspace_name": "dev",
        "template_version_id": id(), "template_version_name": "v1",
        "build_number": 1, "transition": "start", "reason": "initiator",
        "initiator_id": id(),
        "job": {
            "id": id(), "status": "succeeded", "created_at": TS,
            "started_at": TS, "completed_at": TS, "canceled_at": null
        },
        "status": "running",
        "daily_cost_credits": null, "daily_cost_ms": null,
        "created_at": TS, "updated_at": TS,
        "has_external_agent": false,
        "resources": [resource_json(&agent_json(agents_healthy))]
    })
}

/// `workspaces::WorkspaceView` exactly, health rollup and sharing ACL
/// principals included.
fn workspace_view_json(agents_healthy: bool) -> serde_json::Value {
    json!({
        "id": id(), "name": "dev", "organization_id": id(),
        "owner": {"id": id(), "username": "dev", "name": "Dev", "avatar_url": ""},
        "template_id": id(), "template_name": "docker",
        "last_used_at": TS, "created_at": TS, "updated_at": TS,
        "is_prebuild": false, "favorite": false, "automatic_updates": "never",
        "lock_updates": false, "can_update": true, "outdated": false,
        "template_active_version_id": id(), "status": "running",
        "latest_build": build_view_json(agents_healthy),
        "health": {
            "healthy": agents_healthy,
            "failing_agents": if agents_healthy { json!([]) } else { json!([id()]) }
        },
        "shared_with": [
            {"id": id(), "actor_type": "user", "name": "teammate", "roles": ["read"]},
            {"id": id(), "actor_type": "group", "name": "devs", "roles": ["read", "update"]}
        ]
    })
}

fn group_response_json() -> serde_json::Value {
    json!({
        "id": id(), "name": "devs", "display_name": "Devs", "avatar_url": "",
        "organization_id": id(), "source": "user",
        "quota_allowance_credits": null, "quota_allowance_ms": 0,
        "members_count": 1, "created_at": TS, "updated_at": TS
    })
}

#[tokio::test]
async fn workspace_reads_decode_the_mounted_view_with_health_and_sharing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_view_json(true)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [workspace_view_json(true), workspace_view_json(false)],
            "next_cursor": null
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Create/claim replies omit the caller-specific `can_update` and the
    // agent rollup arrives before any agent connected: an unprojected
    // latest build still decodes.
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": id(), "name": "dev", "organization_id": id(),
            "owner": {"id": id(), "username": "dev", "name": "Dev", "avatar_url": ""},
            "template_id": id(), "template_name": "docker",
            "last_used_at": TS, "created_at": TS, "updated_at": TS,
            "is_prebuild": false, "favorite": false, "automatic_updates": "never",
            "lock_updates": false, "outdated": false, "status": "pending",
            "health": {"healthy": true, "failing_agents": []},
            "shared_with": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces/claim-prebuild"))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_view_json(true)))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let workspace = client.workspace(id()).await.expect("workspace view");
    assert_eq!(workspace.owner.username, "dev");
    assert_eq!(workspace.status, types::WorkspaceStatus::Running);
    assert_eq!(workspace.can_update, Some(true));
    assert!(workspace.health.healthy);
    assert!(workspace.health.failing_agents.is_empty());
    let build = workspace.latest_build.as_ref().expect("latest build");
    assert_eq!(build.initiator_id, id());
    assert_eq!(build.resources[0].agents[0].name, "dev");
    assert_eq!(workspace.shared_with.len(), 2);
    assert_eq!(
        workspace.shared_with[0].actor_type,
        types::workspaces::SharedActorType::User
    );
    assert_eq!(
        workspace.shared_with[1].actor_type,
        types::workspaces::SharedActorType::Group
    );
    assert_eq!(workspace.shared_with[1].roles, ["read", "update"]);

    let page = client
        .workspaces(&ListWorkspacesQuery::default())
        .await
        .expect("workspace page");
    assert_eq!(page.items.len(), 2);
    assert!(!page.items[1].health.healthy);
    assert_eq!(page.items[1].health.failing_agents, [id()]);

    let created = client
        .create_workspace(&types::CreateWorkspaceRequest {
            name: "dev".into(),
            template_id: id(),
            template_version_id: None,
            preset_id: None,
            parameters: vec![],
            variable_values: None,
            autostart_schedule: None,
            ttl_ms: None,
            secrets: vec![],
        })
        .await
        .expect("created workspace view");
    assert_eq!(created.can_update, None);
    assert!(created.latest_build.is_none());
    assert!(created.shared_with.is_empty());

    let claimed = client
        .claim_prebuild(&types::ClaimPrebuildRequest {
            template_id: id(),
            preset_id: None,
            pool_id: None,
            name: "dev".into(),
            parameters: vec![],
            variable_values: None,
        })
        .await
        .expect("claimed prebuild view");
    assert!(claimed.health.healthy);
}

#[tokio::test]
async fn workspace_build_reads_answer_bare_arrays_of_the_mounted_build_view() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{}/builds", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            build_view_json(true),
            // An unprojected build simply omits `resources` (skip-if-empty).
            {
                "id": id(), "workspace_id": id(), "workspace_name": "dev",
                "template_version_id": id(), "template_version_name": "v1",
                "build_number": 2, "transition": "stop", "reason": "autostop",
                "initiator_id": id(),
                "job": {"id": id(), "status": "pending", "created_at": TS,
                        "started_at": null, "completed_at": null, "canceled_at": null},
                "status": "stopping",
                "daily_cost_credits": null, "daily_cost_ms": null,
                "created_at": TS, "updated_at": TS, "has_external_agent": false
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/workspaces/{}/builds", id())))
        .respond_with(ResponseTemplate::new(201).set_body_json(build_view_json(true)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(build_view_json(true)))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let builds = client
        .workspace_builds(id())
        .await
        .expect("bare build array");
    assert_eq!(builds.len(), 2);
    assert_eq!(builds[0].build_number, 1);
    assert_eq!(builds[0].resources.len(), 1);
    assert_eq!(builds[1].build_number, 2);
    assert!(builds[1].resources.is_empty());
    assert_eq!(builds[1].reason, types::BuildReason::Autostop);
    assert_eq!(builds[1].job.status, types::JobStatus::Pending);

    let created = client
        .create_build(
            id(),
            &types::CreateBuildRequest {
                transition: types::Transition::Start,
                template_version_id: None,
                rich_parameter_values: vec![],
                variable_values: None,
                preset_id: None,
                dry_run: false,
                state: None,
                orphan: false,
                secrets: vec![],
            },
        )
        .await
        .expect("created build view");
    assert_eq!(created.status, types::WorkspaceStatus::Running);

    let build = client.build(id()).await.expect("build view");
    assert_eq!(build.job.error, None);
    assert_eq!(build.matched_provisioners, None);
    assert_eq!(build.preset_id, None);
}

#[tokio::test]
async fn organization_directory_decodes_the_mounted_envelopes() {
    let server = MockServer::start().await;
    let organization = json!({
        "id": id(), "name": "acme", "display_name": "Acme", "description": "",
        "icon": "", "is_default": true, "default_member_roles": ["member"],
        "created_at": TS, "updated_at": TS
    });
    Mock::given(method("GET"))
        .and(path("/api/v1/organizations"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"organizations": [organization]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/organizations"))
        .and(body_json(json!({
            "name": "acme", "display_name": "Acme", "icon": "", "description": ""
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(organization.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{}/members", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "members": [{"joined_at": TS, "roles": ["member"], "user": user_json()}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/organizations/acme/members/ada"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "joined_at": TS, "roles": ["member"], "user": user_json()
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/organizations/{}/members", id())))
        .and(body_json(json!({"user_id": id(), "roles": ["member"]})))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"user": user_json()})))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let organizations = client.organizations().await.expect("organization envelope");
    assert_eq!(organizations.len(), 1);
    assert_eq!(organizations[0].name, "acme");
    assert!(organizations[0].is_default);

    let created = client
        .create_organization(&types::CreateOrganizationRequest {
            name: "acme".into(),
            display_name: "Acme".into(),
            icon: String::new(),
            description: String::new(),
        })
        .await
        .expect("created organization");
    assert_eq!(created.id, id());

    let members = client
        .organization_members(id())
        .await
        .expect("member envelope");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].roles, ["member"]);
    assert_eq!(members[0].user.username, "dev");

    let member = client
        .organization_member("acme", "ada")
        .await
        .expect("single member projection");
    assert_eq!(member.roles, ["member"]);
    assert_eq!(member.user.username, "dev");

    let added = client
        .add_organization_member(
            id(),
            &types::AddOrganizationMember {
                user_id: id(),
                roles: vec!["member".into()],
            },
        )
        .await
        .expect("added member payload");
    assert_eq!(added.id, id());
}

#[tokio::test]
async fn group_crud_decodes_the_mounted_group_response() {
    let server = MockServer::start().await;
    let group = group_response_json();
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/organizations/{}/groups", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"groups": [group.clone()]})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/organizations/{}/groups", id())))
        .respond_with(ResponseTemplate::new(201).set_body_json(group.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/groups/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(group.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/groups/{}/members", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [user_json()]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/groups/{}/members", id())))
        .and(body_json(json!({"users": [id()]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [user_json()]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let groups = client.groups(id()).await.expect("group envelope");
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].members_count, 1);
    assert_eq!(groups[0].source, types::GroupSource::User);
    assert_eq!(groups[0].quota_allowance_credits, None);

    let created = client
        .create_group(
            id(),
            &types::CreateGroupRequest {
                name: "devs".into(),
                display_name: "Devs".into(),
                avatar_url: String::new(),
                quota_allowance_credits: None,
                quota_allowance_ms: None,
            },
        )
        .await
        .expect("created group");
    assert_eq!(created.name, "devs");

    let fetched = client.group(id()).await.expect("group row");
    assert_eq!(fetched.organization_id, id());

    let members = client
        .group_members(id())
        .await
        .expect("group member users");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].username, "dev");

    let replaced = client
        .set_group_members(id(), &types::GroupMembersRequest { users: vec![id()] })
        .await
        .expect("replacement member users");
    assert_eq!(replaced.len(), 1);
}

#[tokio::test]
async fn vault_routes_send_organization_and_decode_bare_arrays() {
    let server = MockServer::start().await;
    let secret = json!({
        "id": id(), "name": "npm", "description": "", "env_name": "NPM_TOKEN",
        "file_path": "", "enabled": true, "created_at": TS, "updated_at": TS
    });
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/secrets"))
        .and(query_param("organization", "acme"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([secret.clone()])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/secrets"))
        .and(query_param("organization", "acme"))
        .and(body_json(json!({
            "name": "npm", "description": "", "value": "hunter2",
            "env_name": "NPM_TOKEN", "file_path": "", "enabled": true
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(secret.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/users/me/secrets/npm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/api/v1/users/me/secrets/npm"))
        .and(query_param("organization", id().to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(secret.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/users/me/secrets/npm"))
        .and(query_param("organization", "acme"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/deployment/user-secrets/capabilities"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"file_path_delivery_enabled": true})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let listed = client
        .vault_secrets(Some("acme"))
        .await
        .expect("bare vault array");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].env_name, "NPM_TOKEN");

    let created = client
        .create_vault_secret(
            Some("acme"),
            &types::CreateVaultSecretRequest {
                name: "npm".into(),
                description: String::new(),
                value: "hunter2".into(),
                env_name: "NPM_TOKEN".into(),
                file_path: String::new(),
                enabled: true,
            },
        )
        .await
        .expect("created secret");
    assert_eq!(created.name, "npm");

    // Organization omitted: the single-membership inference path sends no
    // query parameter at all.
    let fetched = client.vault_secret("npm", None).await.expect("secret row");
    assert!(fetched.enabled);

    let updated = client
        .update_vault_secret(
            "npm",
            Some(&id().to_string()),
            &types::UpdateVaultSecretRequest {
                ..types::UpdateVaultSecretRequest::default()
            },
        )
        .await
        .expect("updated secret");
    assert_eq!(updated.id, id());

    client
        .delete_vault_secret("npm", Some("acme"))
        .await
        .expect("deleted secret");
    assert!(client.vault_capabilities().await.expect("capabilities"));
}

#[tokio::test]
async fn vault_batch_import_posts_the_file_document_and_decodes_created_rows() {
    let server = MockServer::start().await;
    let row = |name: &str, env_name: &str| {
        json!({
            "id": id(), "name": name, "description": "", "env_name": env_name,
            "file_path": "", "enabled": true, "created_at": TS, "updated_at": TS
        })
    };
    // Organization-selected import: the same `?organization=` contract as
    // every other vault route.
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/secrets/batch"))
        .and(query_param("organization", "acme"))
        .and(body_json(json!({
            "format": "env", "content": "NPM_TOKEN=hunter2\n"
        })))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(json!([row("NPM_TOKEN", "NPM_TOKEN")])),
        )
        .expect(1)
        .mount(&server)
        .await;
    // Single-membership inference: omitting the organization sends no query
    // parameter at all, and a JSON document rides the same envelope.
    Mock::given(method("POST"))
        .and(path("/api/v1/users/me/secrets/batch"))
        .and(body_json(json!({
            "format": "json", "content": "{\"AWS_ACCESS_KEY_ID\":\"AKIA\"}"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!([
            row("AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"),
            row("AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY")
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let imported = client
        .batch_import_vault_secrets(
            Some("acme"),
            &types::BatchImportVaultSecretsRequest {
                format: types::vault::VaultSecretsFileFormat::Env,
                content: "NPM_TOKEN=hunter2\n".into(),
            },
        )
        .await
        .expect("env batch import");
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].name, "NPM_TOKEN");
    assert_eq!(imported[0].env_name, "NPM_TOKEN");

    let imported = client
        .batch_import_vault_secrets(
            None,
            &types::BatchImportVaultSecretsRequest {
                format: types::vault::VaultSecretsFileFormat::Json,
                content: "{\"AWS_ACCESS_KEY_ID\":\"AKIA\"}".into(),
            },
        )
        .await
        .expect("json batch import");
    assert_eq!(imported.len(), 2);
    assert!(imported.iter().all(|secret| secret.enabled));
}

/// `templates::store::TemplateRecord` verbatim; `false` is the freshly
/// created state where no version has been promoted yet.
fn template_record_json(active: bool) -> serde_json::Value {
    json!({
        "id": id(), "organization_id": id(), "name": "docker",
        "display_name": "Docker", "description": "Container workspaces",
        "icon": "", "provisioner": "terraform",
        "active_version_id": if active {
            serde_json::Value::String(id().to_string())
        } else {
            serde_json::Value::Null
        },
        "created_by": id(), "deprecated_reason": "", "allow_renames": false,
        "max_port_share_level": "organization",
        // Emitted by the landed server TTL lane; the DTO must ignore
        // unknown keys so it decodes with and without it.
        "default_ttl_ms": 86_400_000,
        "created_at": TS, "updated_at": TS
    })
}

#[tokio::test]
async fn template_crud_round_trips_the_mounted_record_and_envelope() {
    let server = MockServer::start().await;
    // Create without a TTL: the exact-body matcher proves the client puts
    // no `default_ttl_ms` (nor any other unaccepted key) on the wire for
    // the strict `CreateTemplateBody` (`deny_unknown_fields`).
    Mock::given(method("POST"))
        .and(path("/api/v1/templates"))
        .and(body_json(json!({
            "name": "docker",
            "organization_name": "acme",
            "display_name": "Docker",
            "description": "Container workspaces",
            "provisioner": "terraform",
            "max_port_share_level": "organization"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(template_record_json(false)))
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // A supplied TTL is the one case where the key rides along.
    Mock::given(method("POST"))
        .and(path("/api/v1/templates"))
        .and(body_json(json!({
            "name": "docker",
            "organization_name": "acme",
            "default_ttl_ms": 3_600_000i64
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(template_record_json(false)))
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(template_record_json(true)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param("organization", "acme"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [template_record_json(true), template_record_json(false)],
            "total": 2
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Unfiltered list: no query parameter at all, empty envelope.
    Mock::given(method("GET"))
        .and(path("/api/v1/templates"))
        .and(query_param_is_missing("organization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "total": 0})))
        .expect(1)
        .mount(&server)
        .await;
    // PATCH: the shared merge document is what the mounted handler itself
    // deserializes; the deprecation fact comes back as `deprecated_reason`.
    let deprecated = {
        let mut row = template_record_json(true);
        row["deprecated_reason"] = json!("use docker-v2");
        row
    };
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/templates/{}", id())))
        .and(body_json(json!({
            "display_name": "Docker",
            "deprecation_message": "use docker-v2"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(deprecated))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let created = client
        .create_template(&types::CreateTemplateRequest {
            name: "docker".into(),
            organization_name: Some("acme".into()),
            display_name: Some("Docker".into()),
            description: Some("Container workspaces".into()),
            provisioner: Some("terraform".into()),
            max_port_share_level: Some(types::apps::PortShareLevel::Organization),
            ..Default::default()
        })
        .await
        .expect("created template record");
    assert!(
        created.active_version_id.is_none(),
        "a new template has no active version"
    );
    assert_eq!(created.provisioner, "terraform");
    assert_eq!(created.created_by, id());
    assert!(created.deprecated_reason.is_empty());
    // The landed TTL lane always emits the column; the DTO surfaces it.
    assert_eq!(created.default_ttl_ms, Some(86_400_000));
    assert_eq!(
        created.max_port_share_level,
        types::apps::PortShareLevel::Organization
    );

    let with_ttl = client
        .create_template(&types::CreateTemplateRequest {
            name: "docker".into(),
            organization_name: Some("acme".into()),
            default_ttl_ms: Some(3_600_000),
            ..Default::default()
        })
        .await
        .expect("created template with optional ttl");
    assert!(with_ttl.active_version_id.is_none());

    let fetched = client.template(id()).await.expect("template record");
    assert_eq!(fetched.active_version_id, Some(id()));

    let listed = client
        .templates(Some("acme"))
        .await
        .expect("items+total envelope");
    assert_eq!(listed.total, 2);
    assert_eq!(listed.items.len(), 2);
    assert_eq!(listed.items[0].active_version_id, Some(id()));
    assert!(listed.items[1].active_version_id.is_none());

    let empty = client.templates(None).await.expect("empty envelope");
    assert!(empty.items.is_empty());
    assert_eq!(empty.total, 0);

    let updated = client
        .update_template(
            id(),
            &types::UpdateTemplateRequest {
                display_name: Some("Docker".into()),
                deprecation_message: Some("use docker-v2".into()),
                ..Default::default()
            },
        )
        .await
        .expect("updated template record");
    assert_eq!(updated.deprecated_reason, "use docker-v2");
}

#[tokio::test]
async fn template_error_envelopes_decode_with_field_validations() {
    let server = MockServer::start().await;
    // `validation_field("organization_name", ...)` as the mounted handler
    // renders it (spec 17 flat envelope).
    Mock::given(method("POST"))
        .and(path("/api/v1/templates"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "validations": [{
                "field": "organization_name",
                "detail": "the organization does not exist and no default is configured"
            }],
            "code": "VALIDATION_FAILED",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // A deployment predating the server TTL lane rejects a supplied
    // `default_ttl_ms` by naming the field; the SDK surfaces that intact.
    Mock::given(method("PATCH"))
        .and(path(format!("/api/v1/templates/{}", id())))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "default_ttl_ms is not supported by this deployment",
            "validations": [{"field": "default_ttl_ms", "detail": "unsupported field"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client
        .create_template(&types::CreateTemplateRequest {
            name: "docker".into(),
            organization_name: Some("missing-org".into()),
            ..Default::default()
        })
        .await
        .expect_err("unknown organization");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 400);
    assert_eq!(error.code, types::ErrorCode::ValidationFailed);
    assert_eq!(error.request_id, "01JREQ");
    assert_eq!(error.validations[0].field, "organization_name");

    let error = client
        .update_template(
            id(),
            &types::UpdateTemplateRequest {
                default_ttl_ms: Some(3_600_000),
                ..Default::default()
            },
        )
        .await
        .expect_err("deployment without ttl support");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 400);
    assert_eq!(error.validations[0].field, "default_ttl_ms");
}

/// `templates::store::VersionRecord` verbatim.
fn version_record_json(archived: bool, job_status: &str) -> serde_json::Value {
    json!({
        "id": id(), "template_id": id(), "organization_id": id(),
        "name": "v2", "message": "bump images", "readme": "# Docker",
        "source_file_id": id().to_string(),
        "import_job_id": id(),
        "archived": archived, "job_status": job_status, "workspace_count": 3,
        "created_at": TS, "updated_at": TS
    })
}

#[tokio::test]
async fn version_reads_import_and_activation_use_the_mounted_shapes() {
    let server = MockServer::start().await;
    let empty_template = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a99").expect("id");
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{}/versions", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [
                version_record_json(false, "succeeded"),
                version_record_json(true, "canceled")
            ],
            "total": 2
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions",
            empty_template
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "total": 0})))
        .expect(1)
        .mount(&server)
        .await;
    // Import from an uploaded file: exact body, 201 record in `pending`.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/templates/{}/versions", id())))
        .and(body_json(json!({
            "file_id": id().to_string(),
            "name": "v2",
            "message": "bump images"
        })))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(version_record_json(false, "pending")),
        )
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // Import from an embedded example with classic variable values.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/templates/{}/versions", id())))
        .and(body_json(json!({
            "example_id": "docker",
            "variable_values": {"REGION": "eu"}
        })))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(version_record_json(false, "running")),
        )
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let legacy = {
        let mut row = version_record_json(false, "succeeded");
        row["source_file_id"] = serde_json::Value::Null;
        row
    };
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{}", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(legacy))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}",
            id(),
            id()
        )))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(version_record_json(false, "succeeded")),
        )
        .expect(1)
        .mount(&server)
        .await;
    // Activation replies with the updated TEMPLATE record.
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/templates/{}/versions/active", id())))
        .and(body_json(json!({"version_id": id().to_string()})))
        .respond_with(ResponseTemplate::new(200).set_body_json(template_record_json(true)))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}/parameters",
            id(),
            id()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"name": "image", "schema": {"type": "string", "x-libredev": {"widget": "text"}}}
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{}/logs", id())))
        .and(query_param("follow", "false"))
        .and(query_param("after", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 7, "created_at": TS, "source": "provisioner", "level": "info",
             "stage": "import", "output": "parsed main.tf"}
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/versions/{}/cancel", id())))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let listed = client
        .template_versions(id())
        .await
        .expect("items+total version envelope");
    assert_eq!(listed.total, 2);
    assert_eq!(listed.items[0].job_status, "succeeded");
    assert_eq!(listed.items[0].workspace_count, 3);
    assert_eq!(listed.items[0].readme, "# Docker");
    assert!(listed.items[1].archived);
    assert_eq!(listed.items[1].job_status, "canceled");

    let empty = client
        .template_versions(empty_template)
        .await
        .expect("empty version envelope");
    assert!(empty.items.is_empty());
    assert_eq!(empty.total, 0);

    let imported = client
        .create_template_version(
            id(),
            &types::CreateTemplateVersionRequest {
                file_id: Some(id()),
                name: Some("v2".into()),
                message: Some("bump images".into()),
                ..Default::default()
            },
        )
        .await
        .expect("import from file");
    assert_eq!(imported.job_status, "pending");
    assert_eq!(imported.source_file_id, Some(id()));

    let example = client
        .create_template_version(
            id(),
            &types::CreateTemplateVersionRequest {
                example_id: Some("docker".into()),
                variable_values: [("REGION".to_string(), "eu".to_string())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        )
        .await
        .expect("import from example");
    assert_eq!(example.job_status, "running");

    let flat = client
        .template_version(id())
        .await
        .expect("flat version record");
    assert!(flat.source_file_id.is_none(), "legacy row without source");
    let nested = client
        .template_version_on_template(id(), id())
        .await
        .expect("nested version record");
    assert_eq!(nested.template_id, id());

    let template = client
        .activate_template_version(id(), id())
        .await
        .expect("activation replies the template record");
    assert_eq!(template.active_version_id, Some(id()));

    let parameters = client
        .template_version_parameters(id(), id())
        .await
        .expect("nested parameter schema");
    assert_eq!(parameters[0].name, "image");
    assert_eq!(parameters[0].schema["x-libredev"]["widget"], "text");

    let logs = client
        .template_version_logs(id(), 0)
        .await
        .expect("import log page");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].source, types::jobs::LogSourceKind::Provisioner);
    assert_eq!(logs[0].output, "parsed main.tf");

    client
        .cancel_template_version(id())
        .await
        .expect("cancel answers 204");
}

#[tokio::test]
async fn version_import_and_activation_errors_decode() {
    let server = MockServer::start().await;
    let bad_template = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a77").expect("id");
    // The server validates the file_id/example_id either-or itself.
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/templates/{}/versions", bad_template)))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "validations": [{
                "field": "file_id",
                "detail": "exactly one of `file_id` or `example_id` is required"
            }],
            "code": "VALIDATION_FAILED",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/active",
            bad_template
        )))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "Only a succeeded, unarchived version of this template can be activated.",
            "code": "CONFLICT",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client
        .create_template_version(
            bad_template,
            &types::CreateTemplateVersionRequest {
                file_id: Some(id()),
                example_id: Some("docker".into()),
                ..Default::default()
            },
        )
        .await
        .expect_err("both sources");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 400);
    assert_eq!(error.validations[0].field, "file_id");

    let error = client
        .activate_template_version(bad_template, id())
        .await
        .expect_err("not activatable");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 409);
    assert_eq!(error.code, types::ErrorCode::Conflict);
}

#[tokio::test]
async fn template_files_and_version_reads_round_trip_the_mounted_payloads() {
    let server = MockServer::start().await;
    let file_id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a66").expect("id");
    let upload_body = json!({
        "id": file_id.to_string(),
        "hash": "8f14e45fceea167a5a36dedd4bea2543a2c8cba42d5e6a4b17e0e5e5e5e5e5e5"
    });
    // First insert: 201, and the multipart envelope rides the exact field
    // name the server parses (`file`) under the form boundary.
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .and(header(
            "content-type",
            "multipart/form-data; boundary=libredev-file-upload",
        ))
        .and(body_string_contains(
            "Content-Disposition: form-data; name=\"file\"",
        ))
        .and(body_string_contains("ARCHIVE-A"))
        .respond_with(ResponseTemplate::new(201).set_body_json(upload_body.clone()))
        .expect(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // Identical bytes again: the server dedups to 200 with the same row.
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .and(body_string_contains("ARCHIVE-A"))
        .respond_with(ResponseTemplate::new(200).set_body_json(upload_body))
        .expect(1)
        .mount(&server)
        .await;
    // Raw download: exact bytes (including non-UTF-8) plus the stored
    // mimetype, never a JSON body.
    let raw = vec![0x1f_u8, 0x8b, 0x00, 0xff, 0x7f];
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/files/{file_id}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(raw.clone())
                .insert_header("content-type", "application/gzip")
                .insert_header(
                    "content-disposition",
                    format!("attachment; filename=\"{file_id}.tar\""),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}/source",
            id(),
            id()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version_id": id().to_string(),
            "source_file_id": file_id.to_string(),
            "files": [{"path": "main.tf", "content": "resource \"x\" \"y\" {}"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Flat resources: an import that declared none is the empty list.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{}/resources", id())))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    // Nested resources: the declared row, masked projection.
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}/resources",
            id(),
            id()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": id().to_string(), "job_id": id().to_string(),
                "transition": "start", "kind": "docker_image", "name": "image",
                "hidden": false, "icon": "/icon/docker.svg",
                "agents": [], "metadata": [],
                "daily_cost_credits": null, "daily_cost_ms": null,
                "created_at": TS
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}/variables",
            id(),
            id()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"name": "REGION", "description": "deploy region", "type": "string",
             "value": "eu", "default_value": "us", "required": true,
             "sensitive": false, "has_value": true},
            {"name": "TOKEN", "description": "", "type": "string",
             "value": "*redacted*", "default_value": "*redacted*",
             "required": false, "sensitive": true, "has_value": false}
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let uploaded = client
        .upload_template_file("application/gzip", b"ARCHIVE-A".to_vec())
        .await
        .expect("201 upload receipt");
    assert_eq!(uploaded.id, file_id);
    let dedup = client
        .upload_template_file("application/gzip", b"ARCHIVE-A".to_vec())
        .await
        .expect("200 dedup receipt");
    assert_eq!(dedup, uploaded, "both success bodies decode identically");

    let downloaded = client.download_file(file_id).await.expect("raw download");
    assert_eq!(downloaded.bytes, raw, "binary body survives verbatim");
    assert_eq!(downloaded.content_type, "application/gzip");

    let source = client
        .template_version_source(id(), id())
        .await
        .expect("source response");
    assert_eq!(source.version_id, id());
    assert_eq!(source.source_file_id, file_id);
    assert_eq!(source.files[0].path, "main.tf");

    let empty = client
        .template_version_resources(id())
        .await
        .expect("empty resource list");
    assert!(empty.is_empty());

    let declared = client
        .template_version_resources_on_template(id(), id())
        .await
        .expect("declared resource row");
    assert_eq!(declared.len(), 1);
    assert_eq!(declared[0].kind, "docker_image");
    assert_eq!(declared[0].transition, types::builds::Transition::Start);
    assert_eq!(declared[0].daily_cost_credits, None);

    let variables = client
        .template_version_variables(id(), id())
        .await
        .expect("variable rows");
    assert_eq!(variables[0].variable_type, "string");
    assert_eq!(variables[0].value, "eu");
    assert_eq!(variables[1].value, "*redacted*");
    assert!(!variables[1].has_value);
}

#[tokio::test]
async fn template_file_and_version_reads_decode_authorization_errors() {
    let server = MockServer::start().await;
    // Empty upload: the server names the `file` field.
    Mock::given(method("POST"))
        .and(path("/api/v1/files"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "validations": [{"field": "file", "detail": "upload must not be empty"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Unknown and unauthorized file ids share the 404 posture.
    let other = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a77").expect("id");
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/files/{other}")))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "Resource not found or you do not have access to this resource",
            "code": "NOT_FOUND",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Variables before the import finishes: 409.
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}/variables",
            id(),
            id()
        )))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "The template version import has not finished.",
            "code": "CONFLICT",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Source of a legacy version without a stored archive: 404.
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/versions/{}/source",
            id(),
            id()
        )))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "Resource not found or you do not have access to this resource",
            "code": "NOT_FOUND",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Token-scope denial on the flat resources read: 403.
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{}/resources", id())))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "Token scope does not permit this operation.",
            "code": "FORBIDDEN",
            "request_id": "01JREQ"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client
        .upload_template_file("application/gzip", Vec::new())
        .await
        .expect_err("empty upload");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 400);
    assert_eq!(error.validations[0].field, "file");

    let error = client
        .download_file(other)
        .await
        .expect_err("unknown or unreadable file");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 404);
    assert_eq!(error.code, types::ErrorCode::NotFound);

    let error = client
        .template_version_variables(id(), id())
        .await
        .expect_err("import still running");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 409);
    assert_eq!(error.code, types::ErrorCode::Conflict);

    let error = client
        .template_version_source(id(), id())
        .await
        .expect_err("no stored source");
    let Error::Api { status, .. } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 404);

    let error = client
        .template_version_resources(id())
        .await
        .expect_err("token scope denied");
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, 403);
    assert_eq!(error.code, types::ErrorCode::Forbidden);
}

#[tokio::test]
async fn unsupported_catalog_routes_are_refused_without_network_traffic() {
    let server = MockServer::start().await;
    let client = Client::new(server.uri(), "t");

    macro_rules! assert_unsupported {
        ($expected:expr, $call:expr) => {{
            let error = $call.await.expect_err("route must be refused client-side");
            match error {
                Error::Unsupported { endpoint, .. } => assert_eq!(endpoint, $expected),
                other => panic!("expected unsupported endpoint, got {other:?}"),
            }
        }};
    }

    assert_unsupported!(
        "POST /auth/mfa/recovery-codes",
        client.mfa_rotate_recovery_codes()
    );
    assert_unsupported!(
        "PUT /tokens/config",
        client.set_token_policy(&types::TokenConfig {
            default_token_lifetime_ms: 1,
            max_token_lifetime_ms: 2,
        })
    );
    assert_unsupported!(
        "PUT /users/{id}/status/dormant",
        client.set_user_status(id(), types::UserStatus::Dormant)
    );
    assert_unsupported!(
        "PUT /users/{id}/status/unknown",
        client.set_user_status(id(), types::UserStatus::Unknown)
    );
    assert_unsupported!(
        "PATCH /versions/{id}",
        client.update_template_version(id(), &json!({}))
    );
    assert_unsupported!(
        "POST /workspaces/{id}/usage",
        client.workspace_usage(id(), &types::UsagePing::default())
    );
    assert_unsupported!(
        "POST /provisioners/keys/{id}/token",
        client.provisioner_token(id())
    );
    assert_unsupported!("GET /edges", client.edges());
    assert_unsupported!(
        "POST /edges",
        client.create_edge(&types::CreateEdgeRequest {
            name: "edge".into(),
            display_name: String::new(),
            icon: String::new(),
            url: "https://edge.example.com".into(),
            wildcard_hostname: String::new(),
            region: String::new(),
            relay_enabled: true,
            relay_only: false,
        })
    );
    assert_unsupported!(
        "PATCH /edges/{id}",
        client.update_edge(id(), &types::UpdateEdgeRequest::default())
    );
    assert_unsupported!("DELETE /edges/{id}", client.delete_edge(id()));

    let requests = server.received_requests().await.expect("request recording");
    assert!(
        requests.is_empty(),
        "unsupported routes must not perform I/O: {requests:?}"
    );
}

fn dry_run_job_json(job_id: types::Id, version_id: types::Id, status: &str) -> serde_json::Value {
    json!({
        "id": job_id,
        "template_version_id": version_id,
        "initiator_id": id(),
        "status": status,
        "tags": {"region": "eu"},
        "created_at": TS,
        "started_at": (status != "pending").then_some(TS),
        "completed_at": matches!(status, "succeeded" | "failed" | "canceled").then_some(TS),
        "canceled_at": (status == "canceled").then_some(TS)
    })
}

fn template_example_json() -> serde_json::Value {
    json!({
        "id": "docker-local",
        "name": "Docker (local)",
        "description": "A local Docker container workspace with one agent and code-server.",
        "icon": "/icon/docker.svg",
        "tags": ["linux", "docker"],
        "path": "templates/docker-local",
        "markdown": ""
    })
}

fn expect_api_error(
    error: Error,
    expected_status: u16,
    expected_code: types::ErrorCode,
) -> types::ApiError {
    let Error::Api { status, error } = error else {
        panic!("expected api error, got {error:?}");
    };
    assert_eq!(status, expected_status);
    assert_eq!(error.code, expected_code);
    error
}

#[tokio::test]
async fn dry_run_create_get_and_both_cancellation_verbs_use_the_control_job_view() {
    let server = MockServer::start().await;
    let version_id = id();
    let job_id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a88").expect("job id");
    let patch_job_id =
        types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a99").expect("patch job id");
    let create_path = format!("/api/v1/versions/{version_id}/dry-run");
    let job_path = format!("/api/v1/versions/{version_id}/dry-run/{job_id}");
    let patch_job_path = format!("/api/v1/versions/{version_id}/dry-run/{patch_job_id}");

    Mock::given(method("POST"))
        .and(path(&create_path))
        .and(body_json(json!({
            "workspace_name": "preview",
            "rich_parameter_values": [{"name": "region", "value": "eu"}],
            "variable_values": {"TOKEN": "secret"}
        })))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(dry_run_job_json(job_id, version_id, "pending")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(&job_path))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(dry_run_job_json(job_id, version_id, "running")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{job_path}/cancel")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(dry_run_job_json(job_id, version_id, "canceled")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(format!("{patch_job_path}/cancel")))
        .respond_with(ResponseTemplate::new(200).set_body_json(dry_run_job_json(
            patch_job_id,
            version_id,
            "canceled",
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let created = client
        .create_template_dry_run(
            version_id,
            &types::CreateTemplateVersionDryRunRequest {
                workspace_name: "preview".into(),
                rich_parameter_values: vec![types::BuildParameter {
                    name: "region".into(),
                    value: "eu".into(),
                }],
                variable_values: [("TOKEN".to_owned(), "secret".to_owned())]
                    .into_iter()
                    .collect(),
            },
        )
        .await
        .expect("create dry run");
    assert_eq!(created.status, types::JobStatus::Pending);
    assert_eq!(created.template_version_id, version_id);
    assert_eq!(created.tags["region"], "eu");
    assert_eq!(created.started_at, None);

    let fetched = client
        .template_dry_run(version_id, job_id)
        .await
        .expect("get dry run");
    assert_eq!(fetched.status, types::JobStatus::Running);
    assert!(fetched.started_at.is_some());

    let canceled = client
        .cancel_template_dry_run(version_id, job_id)
        .await
        .expect("POST cancellation returns the updated job");
    assert_eq!(canceled.status, types::JobStatus::Canceled);
    assert!(canceled.canceled_at.is_some());
    let patched = client
        .cancel_template_dry_run_with_patch(version_id, patch_job_id)
        .await
        .expect("PATCH cancellation returns the updated job");
    assert_eq!(patched.id, patch_job_id);
    assert_eq!(patched.status, types::JobStatus::Canceled);
}

#[tokio::test]
async fn dry_run_logs_cover_json_pages_and_real_sse_frames() {
    let server = MockServer::start().await;
    let version_id = id();
    let job_id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a88").expect("job id");
    let logs_path = format!("/api/v1/versions/{version_id}/dry-run/{job_id}/logs");
    let log = json!({
        "id": 8,
        "created_at": TS,
        "source": "provisioner",
        "level": "info",
        "stage": "plan",
        "output": "Planning: preview only"
    });

    Mock::given(method("GET"))
        .and(path(&logs_path))
        .and(query_param("follow", "false"))
        .and(query_param("after", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([log.clone()])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(&logs_path))
        .and(query_param("follow", "false"))
        .and(query_param("after", "8"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    let sse_body =
        format!("id: 8\ndata: {log}\n\nevent: terminal\ndata: {{\"status\":\"canceled\"}}\n\n");
    Mock::given(method("GET"))
        .and(path(&logs_path))
        .and(query_param_is_missing("follow"))
        .and(query_param_is_missing("after"))
        .and(header("accept", "text/event-stream"))
        .and(header("last-event-id", "7"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(sse_body)
                .insert_header("content-type", "text/event-stream"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let logs = client
        .template_dry_run_logs(version_id, job_id, 7)
        .await
        .expect("dry-run JSON log page");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].id, 8);
    assert_eq!(logs[0].output, "Planning: preview only");
    let empty_logs = client
        .template_dry_run_logs(version_id, job_id, 8)
        .await
        .expect("drained dry-run log page");
    assert_eq!(empty_logs, []);

    let mut stream = client
        .watch_template_dry_run_logs(version_id, job_id, Some(7))
        .await
        .expect("open dry-run SSE");
    let first = stream
        .next::<types::JobLog>()
        .await
        .expect("SSE log frame")
        .expect("decode JobLog");
    let libredev_client::StreamItem::Event(event) = first else {
        panic!("expected log event");
    };
    assert_eq!(event.id.as_deref(), Some("8"));
    assert_eq!(event.data.output, "Planning: preview only");
    assert_eq!(stream.last_event_id(), Some("8"));
    let terminal = stream
        .next::<serde_json::Value>()
        .await
        .expect("SSE terminal frame")
        .expect("decode terminal status");
    let libredev_client::StreamItem::Event(event) = terminal else {
        panic!("expected terminal event");
    };
    assert_eq!(event.event.as_deref(), Some("terminal"));
    assert_eq!(event.data["status"], "canceled");
    assert!(stream.next::<serde_json::Value>().await.is_none());
}

#[tokio::test]
async fn dry_run_resources_and_diagnostics_cover_flat_and_nested_routes() {
    let server = MockServer::start().await;
    let template_id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a77").expect("id");
    let version_id = id();
    let job_id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a88").expect("job id");

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{version_id}/dry-run/{job_id}/resources"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": id(),
            "job_id": job_id,
            "transition": "start",
            "kind": "libredev_instance",
            "name": "preview",
            "hidden": false,
            "icon": "",
            "agents": [],
            "metadata": [{"key": "password", "value": "[redacted]", "sensitive": true}],
            "daily_cost_credits": null,
            "daily_cost_ms": null,
            "created_at": TS
        }])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{version_id}/dry-run/{job_id}/matched-provisioners"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "count": 2,
            "available": 1,
            "most_recently_seen": TS
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "count": 0,
            "available": 0,
            "most_recently_seen": null
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let empty = client
        .template_dry_run_resources(version_id, job_id)
        .await
        .expect("empty dry-run resources");
    assert_eq!(empty, []);
    let resources = client
        .template_dry_run_resources_on_template(template_id, version_id, job_id)
        .await
        .expect("nested dry-run resources");
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].name, "preview");
    assert_eq!(resources[0].metadata[0].value, "[redacted]");
    assert!(resources[0].metadata[0].sensitive);

    let matched = client
        .template_dry_run_matched_provisioners(version_id, job_id)
        .await
        .expect("flat matched provisioners");
    assert_eq!(matched.count, 2);
    assert_eq!(matched.available, 1);
    assert!(matched.most_recently_seen.is_some());
    let none = client
        .template_dry_run_matched_provisioners_on_template(template_id, version_id, job_id)
        .await
        .expect("nested matched provisioners");
    assert_eq!(none.count, 0);
    assert_eq!(none.available, 0);
    assert_eq!(none.most_recently_seen, None);
}

#[tokio::test]
async fn template_examples_decode_envelopes_details_and_raw_archives() {
    let server = MockServer::start().await;
    let example = template_example_json();
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/examples"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "examples": [example.clone()], "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/examples/docker-local"))
        .respond_with(ResponseTemplate::new(200).set_body_json(example))
        .expect(1)
        .mount(&server)
        .await;
    let archive = b"tar-archive-\0-\xff".to_vec();
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/examples/docker-local/archive"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(archive.clone())
                .insert_header("content-type", "application/x-tar")
                .insert_header(
                    "content-disposition",
                    "attachment; filename=\"docker-local.tar\"",
                ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let list = client.template_examples().await.expect("example list");
    assert_eq!(list.total, 1);
    assert_eq!(list.examples.len(), 1);
    assert_eq!(list.examples[0].id, "docker-local");
    let detail = client
        .template_example("docker-local")
        .await
        .expect("example detail");
    assert_eq!(detail.path, "templates/docker-local");
    assert_eq!(detail.tags, ["linux", "docker"]);
    let downloaded = client
        .download_template_example("docker-local")
        .await
        .expect("raw example archive");
    assert_eq!(downloaded.bytes, archive);
    assert_eq!(downloaded.content_type, "application/x-tar");

    let empty_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/examples"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "examples": [], "total": 0
        })))
        .expect(1)
        .mount(&empty_server)
        .await;
    let empty = Client::new(empty_server.uri(), "t")
        .template_examples()
        .await
        .expect("empty example envelope");
    assert_eq!(empty.examples, []);
    assert_eq!(empty.total, 0);
}

#[tokio::test]
async fn dry_run_and_example_errors_decode_without_faking_success() {
    let server = MockServer::start().await;
    let version_id = id();
    let job_id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a88").expect("job id");
    let create_path = format!("/api/v1/versions/{version_id}/dry-run");
    Mock::given(method("POST"))
        .and(path(&create_path))
        .and(body_json(json!({"workspace_name": "Nope!"})))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Workspace name must start with a lowercase letter and contain only lowercase letters, digits, and dashes (max 64 characters).",
            "validations": [{"field": "name", "detail": "invalid workspace name"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01JDRY"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{version_id}/dry-run/{job_id}/resources"
        )))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "The template dry-run job has not completed.",
            "code": "VALIDATION_FAILED",
            "request_id": "01JDRY"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/api/v1/versions/{version_id}/dry-run/{job_id}/cancel"
        )))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "Job has already been marked as canceled.",
            "code": "CONFLICT",
            "request_id": "01JDRY"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let not_found = json!({
        "message": types::ApiError::NOT_FOUND_MESSAGE,
        "code": "NOT_FOUND",
        "request_id": "01JDRY"
    });
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/examples/nope"))
        .respond_with(ResponseTemplate::new(404).set_body_json(not_found.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/examples/nope/archive"))
        .respond_with(ResponseTemplate::new(404).set_body_json(not_found))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let error = client
        .create_template_dry_run(
            version_id,
            &types::CreateTemplateVersionDryRunRequest {
                workspace_name: "Nope!".into(),
                ..Default::default()
            },
        )
        .await
        .expect_err("invalid workspace name");
    let error = expect_api_error(error, 400, types::ErrorCode::ValidationFailed);
    assert_eq!(error.validations[0].field, "name");

    let error = client
        .template_dry_run_resources(version_id, job_id)
        .await
        .expect_err("pending dry run has no resource projection");
    let error = expect_api_error(error, 400, types::ErrorCode::ValidationFailed);
    assert_eq!(error.message, "The template dry-run job has not completed.");

    let error = client
        .cancel_template_dry_run(version_id, job_id)
        .await
        .expect_err("terminal cancellation conflict");
    let error = expect_api_error(error, 409, types::ErrorCode::Conflict);
    assert_eq!(error.message, "Job has already been marked as canceled.");

    let error = client
        .template_example("nope")
        .await
        .expect_err("unknown example");
    expect_api_error(error, 404, types::ErrorCode::NotFound);
    let error = client
        .download_template_example("nope")
        .await
        .expect_err("unknown example archive uses the same envelope");
    expect_api_error(error, 404, types::ErrorCode::NotFound);
}
