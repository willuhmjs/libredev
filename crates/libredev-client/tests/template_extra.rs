//! Contracts for the template-extra mounted surfaces. HTTP routes use
//! wiremock; the evaluation socket uses an in-process Axum router so the test
//! exercises a real WebSocket upgrade rather than a fabricated stream.

use axum::response::IntoResponse as _;
use libredev_client::types;
use libredev_client::{Client, Error};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TS: &str = "2026-01-01T00:00:00Z";

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

fn other_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a99").expect("other id")
}

fn third_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a88").expect("third id")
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

fn builder_base_json() -> Value {
    json!({
        "id": "docker-local",
        "name": "Docker (local)",
        "description": "A local Docker workspace",
        "icon": "/icon/docker.svg",
        "os": "linux",
        "provisioner": "terraform",
        "starter_id": "docker-local",
        "prerequisites": [{"id": "docker", "name": "Docker daemon", "description": "Required on the host"}],
        "agents": [{"name": "main", "os": "linux", "description": "Workspace agent"}],
        "included_modules": ["code-server"],
        "variables": [{
            "name": "image",
            "description": "Container image",
            "type": "string",
            "default": "libredev/workspace:latest",
            "required": false,
            "sensitive": false,
            "options": [{"name": "Alpine", "value": "alpine:3.20", "description": ""}],
            "source": "docker-local"
        }, {
            "name": "cpus",
            "description": "CPU count",
            "type": "number",
            "default": 2,
            "required": false,
            "sensitive": false,
            "minimum": 1.0,
            "maximum": 8.0,
            "source": "docker-local"
        }]
    })
}

fn builder_module_json() -> Value {
    json!({
        "id": "workspace-tag",
        "name": "Environment tag",
        "description": "Tags workspaces",
        "icon": "/icon/tag.svg",
        "category": "governance",
        "version": "1.0.0",
        "compatible_os": ["linux"],
        "compatible_bases": [],
        "requires": [],
        "conflicts": [],
        "included_by": [],
        "attaches_to_agent": false,
        "variables": [{
            "name": "environment_tag",
            "description": "Environment label",
            "type": "string",
            "default": "dev",
            "required": false,
            "sensitive": false,
            "options": [{"name": "Development", "value": "dev", "description": ""}],
            "source": "workspace-tag"
        }]
    })
}

#[tokio::test]
async fn builder_catalogs_and_compose_decode_the_mounted_json_shapes() {
    let server = MockServer::start().await;
    let base = builder_base_json();
    let module = builder_module_json();
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/builder/bases"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "bases": [base], "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/builder/modules"))
        .and(query_param("base", "docker-local"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "modules": [module], "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/builder/modules"))
        .and(query_param_is_missing("base"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "modules": [], "total": 0
        })))
        .expect(1)
        .mount(&server)
        .await;
    let compose_request = json!({
        "base_id": "docker-local",
        "base_variables": {"image": "alpine:3.20", "cpus": 4},
        "modules": [{"id": "git-config", "agent_name": "main", "variables": {"enabled": true}}]
    });
    Mock::given(method("POST"))
        .and(path("/api/v1/templates/builder/compose"))
        .and(body_json(compose_request))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "base_id": "docker-local",
            "module_ids": ["git-config"],
            "files": [{"path": "main.tf", "content": "resource \"x\" \"y\" {}"}],
            "readme": "# Composed template",
            "hash": "0123456789abcdef",
            "archive": "dGFyLWFyY2hpdmU=",
            "warnings": ["sensitive value embedded"]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let bases = client.template_builder_bases().await.expect("bases");
    assert_eq!(bases.total, 1);
    assert_eq!(bases.bases[0].starter_id, "docker-local");
    assert_eq!(bases.bases[0].prerequisites[0].id, "docker");
    assert_eq!(bases.bases[0].variables[1].minimum, Some(1.0));
    let modules = client
        .template_builder_modules(Some("docker-local"))
        .await
        .expect("filtered modules");
    assert_eq!(modules.total, 1);
    assert_eq!(
        modules.modules[0].variables[0].options[0].value,
        json!("dev")
    );
    let empty = client
        .template_builder_modules(None)
        .await
        .expect("empty modules");
    assert_eq!(empty.total, 0);
    assert_eq!(empty.modules, []);

    let composed = client
        .template_builder_compose(&types::TemplateBuilderComposeRequest {
            base_id: "docker-local".to_owned(),
            base_variables: [
                ("image".to_owned(), json!("alpine:3.20")),
                ("cpus".to_owned(), json!(4)),
            ]
            .into_iter()
            .collect(),
            modules: vec![types::TemplateBuilderComposeModule {
                id: "git-config".to_owned(),
                agent_name: Some("main".to_owned()),
                variables: [("enabled".to_owned(), json!(true))].into_iter().collect(),
            }],
        })
        .await
        .expect("compose");
    assert_eq!(composed.module_ids, ["git-config"]);
    assert_eq!(composed.files[0].path, "main.tf");
    assert_eq!(composed.archive, "dGFyLWFyY2hpdmU=");
    assert_eq!(composed.warnings.len(), 1);
}

#[tokio::test]
async fn builder_validation_errors_decode_field_scoped_envelopes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/templates/builder/modules"))
        .and(query_param("base", "nope"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "validations": [{"field": "base", "detail": "unknown base"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01BUILDER"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/templates/builder/compose"))
        .and(body_json(json!({"base_id": "nope"})))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "validations": [{"field": "base_id", "detail": "unknown base template"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01BUILDER"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "t");
    let error = client
        .template_builder_modules(Some("nope"))
        .await
        .expect_err("unknown base filter");
    let error = expect_api_error(error, 400, types::ErrorCode::ValidationFailed);
    assert_eq!(error.validations[0].field, "base");
    let error = client
        .template_builder_compose(&types::TemplateBuilderComposeRequest {
            base_id: "nope".to_owned(),
            ..Default::default()
        })
        .await
        .expect_err("unknown compose base");
    let error = expect_api_error(error, 400, types::ErrorCode::ValidationFailed);
    assert_eq!(error.validations[0].field, "base_id");
}

#[tokio::test]
async fn one_shot_parameter_evaluation_decodes_results_empty_states_and_errors() {
    let server = MockServer::start().await;
    let template_id = other_id();
    let version_id = id();
    let empty_version = third_id();
    let error_version =
        types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a77").expect("error id");
    let evaluate_path = |version: types::Id| {
        format!("/api/v1/templates/{template_id}/versions/{version}/parameters/evaluate")
    };
    Mock::given(method("POST"))
        .and(path(evaluate_path(version_id)))
        .and(body_json(json!({
            "parameters": [{"name": "region", "value": "eu"}],
            "previous": [{"name": "tier", "value": "small"}]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "parameters": [{"name": "region", "schema": {"type": "string", "x-libredev": {"options": []}}, "value": "eu"}],
            "diagnostics": [{"severity": "warning", "field": "region", "code": "conditional", "message": "computed from owner"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(evaluate_path(empty_version)))
        .and(body_json(json!({})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "parameters": [], "diagnostics": []
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(evaluate_path(error_version)))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "The template version import has not finished.",
            "code": "CONFLICT",
            "request_id": "01EVAL"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let response = client
        .evaluate_template_parameters(
            template_id,
            version_id,
            &types::EvaluateParametersRequest {
                parameters: vec![types::BuildParameter {
                    name: "region".to_owned(),
                    value: "eu".to_owned(),
                }],
                previous: vec![types::BuildParameter {
                    name: "tier".to_owned(),
                    value: "small".to_owned(),
                }],
            },
        )
        .await
        .expect("evaluation");
    assert_eq!(response.parameters[0].value, "eu");
    assert_eq!(response.diagnostics[0].code, "conditional");
    let empty = client
        .evaluate_template_parameters(
            template_id,
            empty_version,
            &types::EvaluateParametersRequest::default(),
        )
        .await
        .expect("empty evaluation");
    assert_eq!(empty.parameters, []);
    assert_eq!(empty.diagnostics, []);
    let error = client
        .evaluate_template_parameters(
            template_id,
            error_version,
            &types::EvaluateParametersRequest::default(),
        )
        .await
        .expect_err("unfinished import");
    expect_api_error(error, 409, types::ErrorCode::Conflict);
}

#[tokio::test]
async fn template_permissions_cover_grant_revoke_empty_and_validation_paths() {
    let server = MockServer::start().await;
    let template_id = id();
    let principal_id = other_id();
    let permissions_path = format!("/api/v1/templates/{template_id}/permissions");
    let grant = json!({
        "principal_type": "user",
        "principal_id": principal_id,
        "principal_name": "ada",
        "principal_display_name": "Ada Lovelace",
        "actions": ["read", "update"]
    });
    Mock::given(method("GET"))
        .and(path(&permissions_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [grant], "can_manage": true, "available_actions": ["read", "update", "delete"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let mutation = json!({
        "principal_type": "user", "principal_id": principal_id, "actions": ["read", "update"]
    });
    Mock::given(method("PUT"))
        .and(path(&permissions_path))
        .and(body_json(mutation))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [grant], "can_manage": true, "available_actions": ["read", "update", "delete"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(&permissions_path))
        .and(body_json(json!({
            "principal_type": "user", "principal_id": principal_id
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [], "can_manage": true, "available_actions": ["read", "update", "delete"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{}/permissions",
            other_id()
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [], "can_manage": false, "available_actions": ["read", "update", "delete"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "t");
    let view = client
        .template_permissions(template_id)
        .await
        .expect("permissions");
    assert_eq!(view.grants.len(), 1);
    assert_eq!(view.grants[0].principal_name, "ada");
    let mutation = types::TemplatePermissionMutation {
        principal_type: "user".to_owned(),
        principal_id: principal_id.to_string(),
        actions: Some(vec!["read".to_owned(), "update".to_owned()]),
    };
    let updated = client
        .put_template_permission(template_id, &mutation)
        .await
        .expect("grant");
    assert!(updated.can_manage);
    let removed = client
        .delete_template_permission(
            template_id,
            &types::TemplatePermissionMutation {
                actions: None,
                ..mutation
            },
        )
        .await
        .expect("revoke all");
    assert_eq!(removed.grants, []);
    let empty = client
        .template_permissions(other_id())
        .await
        .expect("empty ACL");
    assert!(!empty.can_manage);
    assert_eq!(empty.grants, []);
}

#[tokio::test]
async fn template_permission_validation_errors_decode_field_scoped_envelopes() {
    let server = MockServer::start().await;
    let template_id = id();
    Mock::given(method("PUT"))
        .and(path(format!("/api/v1/templates/{template_id}/permissions")))
        .and(body_json(json!({
            "principal_type": "user", "principal_id": "not-a-uuid", "actions": ["read"]
        })))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid sharing request.",
            "validations": [{"field": "principal_id", "detail": "expected a UUID"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01ACL"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let error = Client::new(server.uri(), "t")
        .put_template_permission(
            template_id,
            &types::TemplatePermissionMutation {
                principal_type: "user".to_owned(),
                principal_id: "not-a-uuid".to_owned(),
                actions: Some(vec!["read".to_owned()]),
            },
        )
        .await
        .expect_err("invalid principal");
    let error = expect_api_error(error, 400, types::ErrorCode::ValidationFailed);
    assert_eq!(error.validations[0].field, "principal_id");
}

#[tokio::test]
async fn template_schedule_reads_updates_empty_merge_and_errors() {
    let server = MockServer::start().await;
    let template_id = id();
    let empty_template = other_id();
    let error_template = third_id();
    let schedule_path = |id: types::Id| format!("/api/v1/templates/{id}/schedule");
    let view = json!({
        "autostop_requirement_days_of_week": 127,
        "autostop_requirement_weeks": 2,
        "autostart_block_days_of_week": 3,
        "allow_user_autostart": true,
        "allow_user_autostop": false,
        "failure_ttl_ms": 86_400_000,
        "dormant_after_ms": 0,
        "auto_delete_when_dormant_ms": 604_800_000,
        "activity_bump_ms": 3_600_000,
        "allow_user_cancel_jobs": false,
        "can_update": true
    });
    Mock::given(method("GET"))
        .and(path(schedule_path(template_id)))
        .respond_with(ResponseTemplate::new(200).set_body_json(view.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(schedule_path(template_id)))
        .and(body_json(json!({
            "autostop_requirement_days_of_week": 127,
            "autostop_requirement_weeks": 2,
            "allow_user_autostart": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(view))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(schedule_path(empty_template)))
        .and(body_json(json!({})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "autostop_requirement_days_of_week": 0,
            "autostop_requirement_weeks": 0,
            "autostart_block_days_of_week": 0,
            "allow_user_autostart": false,
            "allow_user_autostop": true,
            "failure_ttl_ms": 0,
            "dormant_after_ms": 0,
            "auto_delete_when_dormant_ms": 0,
            "activity_bump_ms": 3_600_000,
            "allow_user_cancel_jobs": true,
            "can_update": false
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(schedule_path(error_template)))
        .and(body_json(json!({"autostop_requirement_days_of_week": 128})))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid workspace scheduling document.",
            "validations": [{"field": "days_of_week", "detail": "bitmap bits beyond Sunday are not allowed"}],
            "code": "VALIDATION_FAILED",
            "request_id": "01SCHED"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let current = client
        .template_schedule(template_id)
        .await
        .expect("schedule");
    assert_eq!(current.autostop_requirement_days_of_week, 127);
    assert!(current.can_update);
    // Lifecycle-policy keys are required on the view: zero/false decode as
    // the real disabled/false facts they are, never as absence.
    assert_eq!(current.failure_ttl_ms, 86_400_000);
    assert_eq!(current.dormant_after_ms, 0);
    assert_eq!(current.auto_delete_when_dormant_ms, 604_800_000);
    assert_eq!(current.activity_bump_ms, 3_600_000);
    assert!(!current.allow_user_cancel_jobs);
    let updated = client
        .put_template_schedule(
            template_id,
            &types::UpdateTemplateScheduleRequest {
                autostop_requirement_days_of_week: Some(127),
                autostop_requirement_weeks: Some(2),
                allow_user_autostart: Some(true),
                ..Default::default()
            },
        )
        .await
        .expect("update schedule");
    assert_eq!(updated.autostop_requirement_weeks, 2);
    let empty = client
        .put_template_schedule(
            empty_template,
            &types::UpdateTemplateScheduleRequest::default(),
        )
        .await
        .expect("empty merge");
    assert!(!empty.can_update);
    assert_eq!(empty.autostop_requirement_days_of_week, 0);
    let error = client
        .put_template_schedule(
            error_template,
            &types::UpdateTemplateScheduleRequest {
                autostop_requirement_days_of_week: Some(128),
                ..Default::default()
            },
        )
        .await
        .expect_err("invalid bitmap");
    let error = expect_api_error(error, 400, types::ErrorCode::ValidationFailed);
    assert_eq!(error.validations[0].field, "days_of_week");
}

#[tokio::test]
async fn template_version_external_auth_supports_both_mounted_aliases() {
    let server = MockServer::start().await;
    let version_id = id();
    let empty_version = other_id();
    let error_version = third_id();
    let row = json!({
        "id": "github",
        "type": "github",
        "display_name": "GitHub",
        "display_icon": "/icon/github.svg",
        "authenticate_url": "/api/v1/external-auth/github/authorize",
        "authenticated": true,
        "optional": false,
        "configured": true,
        "expires_at": TS,
        "validate_error": ""
    });
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/versions/{version_id}/external-auth")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([row, {
            "id": "gitlab",
            "type": "unknown",
            "display_name": "gitlab",
            "display_icon": "",
            "authenticate_url": "",
            "authenticated": false,
            "optional": true,
            "configured": false,
            "expires_at": null,
            "validate_error": "provider is not configured"
        }])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templateversions/{empty_version}/external-auth"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/versions/{error_version}/external-auth"
        )))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": types::ApiError::NOT_FOUND_MESSAGE,
            "code": "NOT_FOUND",
            "request_id": "01AUTH"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "t");
    let status = client
        .template_version_external_auth(version_id)
        .await
        .expect("flat external auth");
    assert_eq!(status.len(), 2);
    assert!(status[0].configured);
    assert!(status[0].authenticated);
    assert!(!status[1].configured);
    let empty = client
        .template_version_external_auth_coder(empty_version)
        .await
        .expect("Coder-style empty alias");
    assert_eq!(empty, []);
    let error = client
        .template_version_external_auth(error_version)
        .await
        .expect_err("unknown version");
    expect_api_error(error, 404, types::ErrorCode::NotFound);
}

async fn evaluation_ws_handler(
    axum::extract::Path((template_id, version_id)): axum::extract::Path<(types::Id, types::Id)>,
    headers: axum::http::HeaderMap,
    upgrade: axum::extract::ws::WebSocketUpgrade,
) -> axum::response::Response {
    if template_id != id() || version_id != id() {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    if headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        != Some("Bearer t")
    {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            axum::Json(json!({
                "message": "Unauthenticated",
                "code": "UNAUTHENTICATED",
                "request_id": "01WS"
            })),
        )
            .into_response();
    }
    upgrade.on_upgrade(|mut socket| async move {
        while let Some(Ok(axum::extract::ws::Message::Text(text))) = socket.recv().await {
            let request: Value = serde_json::from_str(text.as_str()).expect("test request JSON");
            let request_id = request["id"].as_str().expect("request id").to_owned();
            if request_id == "invalid-json" {
                if socket
                    .send(axum::extract::ws::Message::Text("not-json".into()))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            let reply = match request_id.as_str() {
                "bad" => json!({
                    "id": request_id,
                    "ok": false,
                    "error": {
                        "message": "Invalid request.",
                        "validations": [{"field": "ghost", "detail": "unknown parameter"}],
                        "code": "VALIDATION_FAILED",
                        "request_id": "01WS"
                    }
                }),
                "malformed" => json!({"error": "malformed evaluation request"}),
                "empty" => json!({"id": request_id, "ok": true, "parameters": [], "diagnostics": []}),
                _ => json!({
                    "id": request_id,
                    "ok": true,
                    "parameters": [{"name": "region", "schema": {"type": "string"}, "value": "eu"}],
                    "diagnostics": [{"severity": "info", "field": "region", "code": "computed", "message": "evaluated"}]
                }),
            };
            if socket
                .send(axum::extract::ws::Message::Text(reply.to_string().into()))
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

#[tokio::test]
async fn evaluation_websocket_pairs_real_frames_and_decodes_all_error_shapes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test router");
    let address = listener.local_addr().expect("test address");
    let app = axum::Router::new().route(
        "/api/v1/templates/{template_id}/versions/{version_id}/parameters/evaluate-ws",
        axum::routing::get(evaluation_ws_handler),
    );
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("test WebSocket server");
    });
    let base = format!("http://{address}");
    let client = Client::new(&base, "t");
    let mut stream = client
        .evaluate_template_parameters_ws(id(), id())
        .await
        .expect("WebSocket upgrade");

    let request = |request_id: &str| types::EvaluateParametersWsRequest {
        id: request_id.to_owned(),
        parameters: vec![types::BuildParameter {
            name: "region".to_owned(),
            value: "eu".to_owned(),
        }],
        previous: vec![],
    };
    stream.send(&request("one")).await.expect("send first");
    let first = stream
        .next()
        .await
        .expect("first response")
        .expect("decode first response");
    assert_eq!(first.id.as_deref(), Some("one"));
    assert_eq!(first.ok, Some(true));
    assert_eq!(first.parameters[0].value, "eu");
    assert_eq!(first.diagnostics[0].code, "computed");

    stream.send(&request("empty")).await.expect("send empty");
    let empty = stream
        .next()
        .await
        .expect("empty response")
        .expect("decode empty response");
    assert_eq!(empty.id.as_deref(), Some("empty"));
    assert_eq!(empty.parameters, []);
    assert_eq!(empty.diagnostics, []);

    stream.send(&request("bad")).await.expect("send invalid");
    let bad = stream
        .next()
        .await
        .expect("structured error response")
        .expect("decode structured error");
    assert_eq!(bad.ok, Some(false));
    match bad.error {
        Some(types::EvaluateParametersWsError::Api(error)) => {
            assert_eq!(error.validations[0].field, "ghost");
        }
        other => panic!("expected structured API error, got {other:?}"),
    }

    stream
        .send(&request("malformed"))
        .await
        .expect("send malformed case");
    let malformed = stream
        .next()
        .await
        .expect("malformed error response")
        .expect("decode malformed error");
    assert_eq!(malformed.id, None);
    assert!(matches!(
        malformed.error,
        Some(types::EvaluateParametersWsError::Malformed(_))
    ));

    stream
        .send(&request("invalid-json"))
        .await
        .expect("send invalid JSON case");
    let invalid_json = stream
        .next()
        .await
        .expect("invalid JSON frame")
        .expect_err("invalid JSON must be a decode error");
    assert!(matches!(invalid_json, Error::Decode(_)));
    stream.close().await.expect("close socket");

    let error = Client::anonymous(&base)
        .evaluate_template_parameters_ws(id(), id())
        .await
        .expect_err("anonymous upgrade must fail");
    expect_api_error(error, 401, types::ErrorCode::Unauthenticated);
    task.abort();
}
