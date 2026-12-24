//! Wire-contract coverage for the lane-owned `workspace_operations` client
//! module (`crates/libredev-client/src/workspace_operations.rs`): method,
//! path, body/query shape, honest no-data and 304 semantics, base64
//! byte-exactness, and SSE watch frames against the delivered server
//! modules (`crates/libredev-server/src/builds/`, `workspaces/dormant.rs`,
//! `workspaces/sharing.rs`, `portforward.rs`, `ports_stream.rs`,
//! `authorization/`). The pinned bodies mirror the server structs verbatim —
//! LibreDev shapes, not Coder `buildstate`/`authcheck` envelopes.

use libredev_client::types;
use libredev_client::workspace_operations::{
    group_permission, user_permission, AuthorizationCheckReason, BuildStateSource,
    ListeningPortsReport, ReplaceBuildStateRequest, WorkspacePermissionMutation,
    WorkspacePermissionsView, LISTENING_PORTS_WATCH_EVENT,
};
use libredev_client::{Client, Error, StreamItem};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BUILD: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a01";
const WORKSPACE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a02";
const JOB: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a03";
const AGENT: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a04";
const USER: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a05";
const GROUP: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a06";
const ORG: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a07";
const TEMPLATE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a08";
const TS: &str = "2026-01-01T00:00:00Z";

fn client(server: &MockServer) -> Client {
    Client::new(server.uri(), "test-token")
}

fn id(value: &str) -> types::Id {
    types::Id::parse_str(value).expect("id")
}

fn envelope(status: u16, code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "message": message,
        "code": code,
        "request_id": "req-1",
    }))
}

/// The exact `GET /builds/{id}/state` answer `builds::BuildStateView`
/// serializes: no `previous_sha256`, parsed `state` present, base64 raw
/// bytes alongside.
fn pinned_state_view(state_base64: &str, size_bytes: u64) -> serde_json::Value {
    json!({
        "build_id": BUILD,
        "workspace_id": WORKSPACE,
        "build_number": 3,
        "job_status": "succeeded",
        "source": "projected",
        "size_bytes": size_bytes,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "corrupted": false,
        "state": {"version": 4, "terraform_version": "1.0.0", "resources": []},
        "state_base64": state_base64,
    })
}

/// The served workspace view (`types::Workspace`) the dormancy route
/// answers on change; `dormant_at` follows the requested state.
fn workspace_view(dormant: bool) -> serde_json::Value {
    json!({
        "id": WORKSPACE,
        "name": "dev",
        "organization_id": ORG,
        "owner": {"id": USER, "username": "alice", "name": "Alice Example", "avatar_url": ""},
        "template_id": TEMPLATE,
        "template_name": "docker",
        "last_used_at": TS,
        "dormant_at": dormant.then_some(TS),
        "created_at": TS,
        "updated_at": TS,
        "favorite": false,
        "automatic_updates": "never",
        "lock_updates": false,
        "outdated": false,
        "status": if dormant { "stopped" } else { "running" },
        "health": { "healthy": true, "failing_agents": [] },
        "shared_with": []
    })
}

fn pinned_permissions_view() -> serde_json::Value {
    json!({
        "grants": [{
            "principal_type": "user",
            "principal_id": USER,
            "principal_name": "alice",
            "principal_display_name": "Alice Example",
            "actions": ["read", "connect"]
        }],
        "can_manage": true,
        "available_actions": ["read", "connect", "start", "stop", "update", "delete"]
    })
}

fn ports_report(ports: &[u16], collected_at: Option<&str>, stale: bool) -> serde_json::Value {
    json!({
        "agent_id": AGENT,
        "protocol": "tcp",
        "ports": ports,
        "collected_at": collected_at,
        "stale": stale,
    })
}

// ---- Build provisioner state ----

#[tokio::test]
async fn build_state_gets_the_exact_route_and_decodes_the_pinned_view() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(pinned_state_view("eyJ2ZXJzaW9uIjo0fQ==", 9))
                .insert_header("cache-control", "no-store"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let view = client(&server)
        .build_state(id(BUILD))
        .await
        .expect("state read succeeds");
    assert_eq!(view.build_id, id(BUILD));
    assert_eq!(view.workspace_id, id(WORKSPACE));
    assert_eq!(view.build_number, 3);
    assert_eq!(view.job_status, types::JobStatus::Succeeded);
    assert_eq!(view.source, BuildStateSource::Projected);
    assert_eq!(view.size_bytes, 9);
    assert!(!view.corrupted);
    assert_eq!(view.state.expect("parsed document")["version"], json!(4));
    assert_eq!(view.state_base64, "eyJ2ZXJzaW9uIjo0fQ==");
    assert_eq!(
        view.previous_sha256, None,
        "reads never carry the fingerprint"
    );
}

#[tokio::test]
async fn build_state_bytes_return_the_exact_bytes_even_when_not_utf8() {
    // `eyL//n0=` is `{"` + 0xFF 0xFE + `}`: the base64 transport exists
    // precisely so corrupted (non-UTF-8) payloads survive byte-exact.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .respond_with(ResponseTemplate::new(200).set_body_json({
            let mut view = pinned_state_view("eyL//n0=", 5);
            view["corrupted"] = json!(true);
            view["parse_error"] = json!("state is not valid JSON");
            view.as_object_mut().expect("object").remove("state");
            view
        }))
        .expect(1)
        .mount(&server)
        .await;

    let bytes = client(&server)
        .build_state_bytes(id(BUILD))
        .await
        .expect("byte-exact read");
    assert_eq!(bytes, vec![0x7b, 0x22, 0xff, 0xfe, 0x7d]);
}

#[tokio::test]
async fn replace_sends_confirm_reason_and_decodes_the_replaced_reply() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .and(body_json(json!({
            "confirm": "dev",
            "reason": "state drifted after a provider crash",
            "state": "eyJ2ZXJzaW9uIjo0fQ==",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json({
            let mut view = pinned_state_view("eyJ2ZXJzaW9uIjo0fQ==", 9);
            view["source"] = json!("replaced");
            view["previous_sha256"] =
                json!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
            view
        }))
        .expect(1)
        .mount(&server)
        .await;

    let reply = client(&server)
        .replace_build_state(
            id(BUILD),
            &ReplaceBuildStateRequest {
                confirm: "dev".to_owned(),
                reason: "state drifted after a provider crash".to_owned(),
                state: Some("eyJ2ZXJzaW9uIjo0fQ==".to_owned()),
            },
        )
        .await
        .expect("replacement reply");
    assert_eq!(reply.source, BuildStateSource::Replaced);
    assert_eq!(
        reply.previous_sha256.as_deref(),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
}

#[tokio::test]
async fn replace_without_state_resets_and_never_sends_a_null_state_key() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .and(body_json(json!({
            "confirm": "dev",
            "reason": "clear the pin so the next build starts clean",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json({
            // The reset reply carries the canonical empty Terraform v4
            // document (`builds::EMPTY_TERRAFORM_STATE`), never empty bytes.
            let mut view = pinned_state_view(
                "eyJ2ZXJzaW9uIjo0LCJ0ZXJyYWZvcm1fdmVyc2lvbiI6IjEuMC4wIiwibGluZWFnZSI6ImxpYnJlZGV2LWJ1aWxkLXN0YXRlLXJlc2V0IiwicmVzb3VyY2VzIjpbXX0=",
                95,
            );
            view["source"] = json!("replaced");
            view["state"] = json!({
                "version": 4,
                "terraform_version": "1.0.0",
                "lineage": "libredev-build-state-reset",
                "resources": [],
            });
            view["previous_sha256"] = json!("0".repeat(64));
            view
        }))
        .expect(1)
        .mount(&server)
        .await;

    let reply = client(&server)
        .replace_build_state_bytes(
            id(BUILD),
            "dev",
            "clear the pin so the next build starts clean",
            None,
        )
        .await
        .expect("reset reply");
    assert_eq!(reply.source, BuildStateSource::Replaced);
    assert_eq!(
        reply.state.expect("canonical empty document")["lineage"],
        json!("libredev-build-state-reset")
    );
    assert_eq!(
        reply.previous_sha256.as_deref(),
        Some("0".repeat(64).as_str())
    );
}

#[tokio::test]
async fn replace_bytes_encodes_the_payload_as_standard_base64() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .and(body_json(json!({
            "confirm": "dev",
            "reason": "restore the recovered pin",
            "state": "eyL//n0=",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pinned_state_view("eyL//n0=", 5)))
        .expect(1)
        .mount(&server)
        .await;

    client(&server)
        .replace_build_state_bytes(
            id(BUILD),
            "dev",
            "restore the recovered pin",
            Some(&[0x7b, 0x22, 0xff, 0xfe, 0x7d]),
        )
        .await
        .expect("replacement reply");
}

#[tokio::test]
async fn build_state_denials_decode_the_spec17_envelope() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .respond_with(envelope(
            403,
            "FORBIDDEN",
            "Missing permission: workspace_build_state",
        ))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/builds/{BUILD}/state")))
        .respond_with(envelope(
            409,
            "CONFLICT",
            "The latest build must be terminal before its state can be replaced",
        ))
        .mount(&server)
        .await;

    let error = client(&server)
        .build_state(id(BUILD))
        .await
        .expect_err("the dedicated permission gates the read");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 403);
            assert_eq!(error.code, types::ErrorCode::Forbidden);
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }

    let error = client(&server)
        .replace_build_state_bytes(id(BUILD), "dev", "reason", None)
        .await
        .expect_err("a live build blocks the escape hatch");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 409);
            assert_eq!(error.code, types::ErrorCode::Conflict);
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}

// ---- Build/workspace timings ----

#[tokio::test]
async fn build_timings_decodes_the_three_array_envelope() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/builds/{BUILD}/timings")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "provisioner_timings": [{
                "job_id": JOB,
                "started_at": TS,
                "ended_at": "2026-01-01T00:00:05Z",
                "stage": "start",
                "source": "libredev_agent.main",
                "action": "create",
                "resource": "libredev_agent.main",
            }],
            "agent_script_timings": [{
                "started_at": "2026-01-01T00:00:06Z",
                "ended_at": "2026-01-01T00:00:07Z",
                "exit_code": null,
                "stage": "start",
                "status": "running",
                "display_name": "init script",
                "workspace_agent_id": AGENT,
                "workspace_agent_name": "dev",
            }],
            "agent_connection_timings": [{
                "started_at": "2026-01-01T00:00:04Z",
                "ended_at": "2026-01-01T00:00:05Z",
                "stage": "connect",
                "workspace_agent_id": AGENT,
                "workspace_agent_name": "dev",
            }],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let timings = client(&server)
        .build_timings(id(BUILD))
        .await
        .expect("timings read");
    assert_eq!(timings.provisioner_timings[0].job_id, id(JOB));
    assert_eq!(timings.provisioner_timings[0].action, "create");
    assert_eq!(
        timings.agent_script_timings[0].exit_code, None,
        "an open script run stays None, never a fabricated exit code"
    );
    assert_eq!(timings.agent_connection_timings[0].stage, "connect");
}

#[tokio::test]
async fn workspace_timings_answer_for_the_latest_build_and_empty_stays_empty() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/timings")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "provisioner_timings": [],
            "agent_script_timings": [],
            "agent_connection_timings": [],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let timings = client(&server)
        .workspace_timings(id(WORKSPACE))
        .await
        .expect("latest-build timings");
    assert!(timings.provisioner_timings.is_empty());
    assert!(timings.agent_script_timings.is_empty());
    assert!(timings.agent_connection_timings.is_empty());
}

#[tokio::test]
async fn workspace_without_a_build_is_a_404_not_a_fabricated_timeline() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/timings")))
        .respond_with(envelope(
            404,
            "NOT_FOUND",
            types::ApiError::NOT_FOUND_MESSAGE,
        ))
        .mount(&server)
        .await;

    let error = client(&server)
        .workspace_timings(id(WORKSPACE))
        .await
        .expect_err("no build means no timeline");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 404);
            assert_eq!(error.code, types::ErrorCode::NotFound);
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}

// ---- Manual dormancy ----

#[tokio::test]
async fn setting_dormancy_puts_the_exact_body_and_decodes_the_served_view() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/dormant")))
        .and(body_json(json!({ "dormant": true })))
        .respond_with(ResponseTemplate::new(200).set_body_json(workspace_view(true)))
        .expect(1)
        .mount(&server)
        .await;

    let updated = client(&server)
        .set_workspace_dormancy(id(WORKSPACE), true)
        .await
        .expect("dormancy transition")
        .expect("a change answers the served view");
    assert_eq!(updated.name, "dev");
    assert_eq!(
        updated.dormant_at.expect("dormant stamp"),
        chrono::DateTime::parse_from_rfc3339(TS)
            .expect("timestamp")
            .with_timezone(&chrono::Utc)
    );
    assert_eq!(updated.status, types::WorkspaceStatus::Stopped);
}

#[tokio::test]
async fn an_already_in_place_state_is_the_contract_304_not_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/dormant")))
        .and(body_json(json!({ "dormant": false })))
        .respond_with(ResponseTemplate::new(304))
        .expect(1)
        .mount(&server)
        .await;

    let outcome = client(&server)
        .set_workspace_dormancy(id(WORKSPACE), false)
        .await
        .expect("304 is the successful no-op the route contract promises");
    assert!(outcome.is_none(), "no view means nothing was written");
}

#[tokio::test]
async fn dormancy_errors_keep_their_decoded_envelope() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/dormant")))
        .respond_with(envelope(
            409,
            "CONFLICT",
            "Claim the prebuilt workspace before changing its dormancy",
        ))
        .mount(&server)
        .await;

    let error = client(&server)
        .set_workspace_dormancy(id(WORKSPACE), true)
        .await
        .expect_err("prebuilt workspaces refuse dormancy writes");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 409);
            assert_eq!(error.code, types::ErrorCode::Conflict);
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}

// ---- Workspace row-level ACL ----

#[tokio::test]
async fn permissions_get_resolves_grants_manage_flag_and_vocabulary() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/permissions")))
        .respond_with(ResponseTemplate::new(200).set_body_json(pinned_permissions_view()))
        .expect(1)
        .mount(&server)
        .await;

    let view = client(&server)
        .workspace_permissions(id(WORKSPACE))
        .await
        .expect("permissions read");
    assert!(view.can_manage);
    assert_eq!(view.grants[0].principal_name, "alice");
    assert!(!view.grants[0].has_all_actions_alias());
    assert_eq!(view.available_actions, types::WORKSPACE_SHARE_ACTIONS);
}

#[tokio::test]
async fn permission_put_sends_the_full_replacement_and_returns_the_refreshed_view() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/permissions")))
        .and(body_json(json!({
            "principal_type": "user",
            "principal_id": USER,
            "actions": ["read", "connect"],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pinned_permissions_view()))
        .expect(1)
        .mount(&server)
        .await;

    let view = client(&server)
        .set_workspace_permission(
            id(WORKSPACE),
            &user_permission(id(USER), &["read", "connect"]),
        )
        .await
        .expect("grant accepted");
    assert_eq!(
        view.grants.len(),
        1,
        "the reply doubles as the refreshed list"
    );
}

#[tokio::test]
async fn permission_delete_with_actions_targets_exactly_those_actions() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/permissions")))
        .and(body_json(json!({
            "principal_type": "group",
            "principal_id": GROUP,
            "actions": ["connect"],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [], "can_manage": true,
            "available_actions": ["read", "connect", "start", "stop", "update", "delete"],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let view: WorkspacePermissionsView = client(&server)
        .delete_workspace_permission(id(WORKSPACE), &group_permission(id(GROUP), &["connect"]))
        .await
        .expect("targeted removal");
    assert!(view.grants.is_empty());
}

#[tokio::test]
async fn removing_a_principal_strips_actions_so_the_whole_grant_set_goes() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/permissions")))
        .and(body_json(json!({
            "principal_type": "user",
            "principal_id": USER,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(pinned_permissions_view()))
        .expect(1)
        .mount(&server)
        .await;

    // Even a mutation that carries actions is reduced to the whole-principal
    // document; a serialized empty/absent list would be a server 400.
    let mutation = WorkspacePermissionMutation {
        principal_type: "user".to_owned(),
        principal_id: USER.to_owned(),
        actions: Some(vec!["read".to_owned()]),
    };
    client(&server)
        .remove_workspace_principal(id(WORKSPACE), &mutation)
        .await
        .expect("every grant to the principal is removed");
}

#[tokio::test]
async fn an_unescalatable_grant_surfaces_as_a_decoded_forbidden() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/workspaces/{WORKSPACE}/permissions")))
        .respond_with(envelope(
            403,
            "FORBIDDEN",
            "You can only grant actions you hold on this workspace",
        ))
        .mount(&server)
        .await;

    let error = client(&server)
        .set_workspace_permission(id(WORKSPACE), &user_permission(id(USER), &["delete"]))
        .await
        .expect_err("the escalation guard refuses");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 403);
            assert_eq!(error.code, types::ErrorCode::Forbidden);
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}

// ---- Agent listening ports (snapshot + SSE watch) ----

#[tokio::test]
async fn listening_ports_get_decodes_reported_and_honest_no_data_shapes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AGENT}/listening-ports")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ports_report(
            &[9, 8080],
            Some(TS),
            true,
        )))
        .mount(&server)
        .await;
    let reported = client(&server)
        .agent_listening_ports(id(AGENT))
        .await
        .expect("stale snapshot");
    assert!(reported.has_data());
    assert!(reported.is_tcp());
    assert!(reported.stale);
    assert_eq!(reported.ports, vec![9, 8080]);

    let no_data_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AGENT}/listening-ports")))
        .respond_with(ResponseTemplate::new(200).set_body_json(ports_report(&[], None, false)))
        .expect(1)
        .mount(&no_data_server)
        .await;
    let no_data = client(&no_data_server)
        .agent_listening_ports(id(AGENT))
        .await
        .expect("no-data answer");
    assert!(
        !no_data.has_data(),
        "null collected_at means *no data*, never 'nothing is listening'"
    );
    assert!(!no_data.stale);
}

#[tokio::test]
async fn listening_ports_denial_is_the_forward_tunnel_denial() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/agents/{AGENT}/listening-ports")))
        .respond_with(envelope(403, "FORBIDDEN", "Missing scope: connection:use"))
        .mount(&server)
        .await;

    let error = client(&server)
        .agent_listening_ports(id(AGENT))
        .await
        .expect_err("reads are as strict as forwarding");
    match error {
        Error::Api { status, .. } => assert_eq!(status, 403),
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}

#[tokio::test]
async fn the_watch_streams_full_snapshots_and_ends_on_resync() {
    let server = MockServer::start().await;
    // The server frame shape: heartbeat comments, full-snapshot
    // `listening-ports` events carrying the projection cursor, and a
    // terminal `resync` when authorization or the backend changes.
    let body = format!(
        concat!(
            ": ping\n\n",
            "event: {event}\nid: none\ndata: {first}\n\n",
            "event: {event}\nid: 2026-01-01T00:00:05.000000000Z\ndata: {second}\n\n",
            "event: resync\ndata: {{\"reason\":\"workspace-changed\"}}\n\n",
        ),
        event = LISTENING_PORTS_WATCH_EVENT,
        first = ports_report(&[], None, false),
        second = ports_report(&[3000], Some("2026-01-01T00:00:05Z"), false),
    );
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/agents/{AGENT}/listening-ports/watch"
        )))
        .and(header("accept", "text/event-stream"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(body)
                .insert_header("content-type", "text/event-stream"),
        )
        .expect(1)
        .mount(&server)
        .await;

    let mut stream = client(&server)
        .watch_agent_listening_ports(id(AGENT))
        .await
        .expect("open listening-port SSE");

    let first = stream
        .next::<ListeningPortsReport>()
        .await
        .expect("no-data replay frame")
        .expect("decodes a report");
    let StreamItem::Event(event) = first else {
        panic!("expected a snapshot event");
    };
    assert_eq!(event.event.as_deref(), Some(LISTENING_PORTS_WATCH_EVENT));
    assert!(
        !event.data.has_data(),
        "the connection replays the honest current snapshot"
    );
    assert_eq!(stream.last_event_id(), Some("none"));

    let second = stream
        .next::<ListeningPortsReport>()
        .await
        .expect("changed-snapshot frame")
        .expect("decodes a report");
    let StreamItem::Event(event) = second else {
        panic!("expected a snapshot event");
    };
    assert_eq!(event.data.ports, vec![3000]);
    assert!(
        event.data.ports_are_forwardable(),
        "every reported port sits above the forward floor"
    );
    assert_eq!(
        stream.last_event_id(),
        Some("2026-01-01T00:00:05.000000000Z"),
        "the cursor is the snapshot's collected_at"
    );

    let terminal = stream
        .next::<ListeningPortsReport>()
        .await
        .expect("terminal resync frame")
        .expect("resync decodes");
    let StreamItem::Resync { reason } = terminal else {
        panic!("expected the terminal resync");
    };
    assert_eq!(reason, "workspace-changed");
    assert!(
        stream.next::<ListeningPortsReport>().await.is_none(),
        "nothing is delivered after the resync"
    );
}

#[tokio::test]
async fn the_watch_refusal_arrives_before_any_frame() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/agents/{AGENT}/listening-ports/watch"
        )))
        .respond_with(envelope(403, "FORBIDDEN", "Missing scope: connection:use"))
        .expect(1)
        .mount(&server)
        .await;

    let error = client(&server)
        .watch_agent_listening_ports(id(AGENT))
        .await
        .expect_err("authorization happens before the stream opens");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 403);
            assert_eq!(error.code, types::ErrorCode::Forbidden);
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}

// ---- Authorization check ----

#[tokio::test]
async fn check_posts_the_document_and_decodes_the_allow_answer() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/authorization/check"))
        .and(body_json(json!({
            "action": "read",
            "resource_type": "workspace",
            "resource_id": WORKSPACE,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allow": true, "reason": "granted",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let request =
        types::AuthorizationCheckRequest::new("read", "workspace").with_resource(WORKSPACE);
    let answer = client(&server)
        .check_authorization(&request)
        .await
        .expect("check answers");
    assert!(answer.is_allowed());
    assert_eq!(answer.reason, AuthorizationCheckReason::Granted);
}

#[tokio::test]
async fn denials_are_successful_answers_never_errors() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/authorization/check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allow": false, "reason": "resource_unavailable",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let answer = client(&server)
        .check_authorization(&types::AuthorizationCheckRequest::new(
            "delete",
            "workspace",
        ))
        .await
        .expect("the endpoint answers a question, it is never an access path");
    assert!(!answer.is_allowed());
    assert_eq!(
        answer.reason,
        AuthorizationCheckReason::ResourceUnavailable,
        "an unresolvable id denies without leaking existence"
    );
}

#[tokio::test]
async fn the_get_twin_sends_query_parameters_and_omits_an_absent_resource_id() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/authorization/check"))
        .and(query_param("action", "create"))
        .and(query_param("resource_type", "workspace"))
        .and(query_param_is_missing("resource_id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allow": false, "reason": "not_permitted",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/authorization/check"))
        .and(query_param("action", "connect"))
        .and(query_param("resource_type", "workspace"))
        .and(query_param("resource_id", WORKSPACE))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "allow": true, "reason": "granted",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let type_set = client
        .check_authorization_via_get(&types::AuthorizationCheckRequest::new(
            "create",
            "workspace",
        ))
        .await
        .expect("type-set check");
    assert!(!type_set.is_allowed());
    assert_eq!(type_set.reason, AuthorizationCheckReason::NotPermitted);

    let scoped = client
        .check_authorization_via_get(
            &types::AuthorizationCheckRequest::new("connect", "workspace").with_resource(WORKSPACE),
        )
        .await
        .expect("id-scoped check");
    assert!(scoped.is_allowed());
}

#[tokio::test]
async fn a_malformed_action_is_the_only_error_the_check_answers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/authorization/check"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid authorization check.",
            "code": "VALIDATION_FAILED",
            "request_id": "req-2",
            "validations": [{ "field": "action", "detail": "unknown action \"fly\"" }],
        })))
        .mount(&server)
        .await;

    let error = client(&server)
        .check_authorization(&types::AuthorizationCheckRequest::new("fly", "workspace"))
        .await
        .expect_err("engine actions only");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 400);
            assert_eq!(error.validations[0].field, "action");
        }
        other => panic!("expected a decoded API envelope, got {other:?}"),
    }
}
