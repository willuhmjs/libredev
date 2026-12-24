//! Wire-level contracts for the prebuild authorization client methods.
//! All requests stay on a local wiremock server; no live system is contacted.

use libredev_client::types;
use libredev_client::{Client, Error};
use serde_json::json;
use wiremock::matchers::{body_json, body_string, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const FORBIDDEN_MESSAGE: &str = "You do not have permission to perform this action.";

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

fn other_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("other id")
}

fn third_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a57").expect("third id")
}

fn fourth_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a58").expect("fourth id")
}

fn expect_api_error(
    error: Error,
    expected_status: u16,
    expected_code: types::ErrorCode,
) -> types::ApiError {
    let Error::Api { status, error } = error else {
        panic!("expected API error, got {error:?}");
    };
    assert_eq!(status, expected_status);
    assert_eq!(error.code, expected_code);
    error
}

fn forbidden_envelope(request_id: &str) -> serde_json::Value {
    json!({
        "message": FORBIDDEN_MESSAGE,
        "code": "FORBIDDEN",
        "request_id": request_id
    })
}

fn not_found_envelope() -> serde_json::Value {
    json!({
        "message": types::ApiError::NOT_FOUND_MESSAGE,
        "code": "NOT_FOUND",
        "request_id": "01JPRESET"
    })
}

#[tokio::test]
async fn reconciliation_routes_use_typed_views_and_the_required_paused_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .and(header("authorization", "Bearer ldv_at_prebuild"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "reconciliation_paused": false
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .and(header("authorization", "Bearer ldv_at_prebuild"))
        .and(body_json(json!({"paused": true})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "reconciliation_paused": true
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_at_prebuild");
    let current = client
        .prebuild_reconciliation()
        .await
        .expect("reconciliation state");
    assert!(!current.reconciliation_paused);
    let updated = client
        .put_prebuild_reconciliation(&types::ReconciliationRequest { paused: true })
        .await
        .expect("updated reconciliation state");
    assert!(updated.reconciliation_paused);
    server.verify().await;
}

#[tokio::test]
async fn preset_invalidation_posts_no_body_and_decodes_the_stamp() {
    let server = MockServer::start().await;
    let template_id = id();
    let preset_id = other_id();
    Mock::given(method("POST"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/presets/{preset_id}/invalidate"
        )))
        .and(header("authorization", "Bearer ldv_at_prebuild"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "preset_id": preset_id,
            "invalidated_at": "2026-12-23T12:34:56Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let view = Client::new(server.uri(), "ldv_at_prebuild")
        .invalidate_prebuild_preset(template_id, preset_id)
        .await
        .expect("preset invalidation");
    assert_eq!(view.preset_id, preset_id);
    let expected_invalidated_at: chrono::DateTime<chrono::Utc> =
        "2026-12-23T12:34:56Z".parse().expect("RFC 3339 timestamp");
    assert_eq!(view.invalidated_at, expected_invalidated_at);
    server.verify().await;
}

#[tokio::test]
async fn prebuild_mutations_keep_cookie_csrf_behavior() {
    let server = MockServer::start().await;
    let template_id = id();
    let preset_id = other_id();
    let cookie = "__Host-libredev_session_token=session; libredev_csrf=csrf";
    Mock::given(method("GET"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .and(header("cookie", cookie))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "reconciliation_paused": false
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .and(header("cookie", cookie))
        .and(header("x-csrf-token", "csrf"))
        .and(body_json(json!({"paused": true})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "reconciliation_paused": true
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/presets/{preset_id}/invalidate"
        )))
        .and(header("cookie", cookie))
        .and(header("x-csrf-token", "csrf"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "preset_id": preset_id,
            "invalidated_at": "2026-12-23T12:34:56Z"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::with_cookies(server.uri(), "session", "csrf");
    client
        .prebuild_reconciliation()
        .await
        .expect("reconciliation read");
    client
        .put_prebuild_reconciliation(&types::ReconciliationRequest { paused: true })
        .await
        .expect("reconciliation update");
    client
        .invalidate_prebuild_preset(template_id, preset_id)
        .await
        .expect("preset invalidation");

    let requests = server.received_requests().await.expect("request recording");
    assert_eq!(requests.len(), 3);
    assert_eq!(request_header(&requests[0], "x-csrf-token"), None);
    assert_eq!(request_header(&requests[1], "x-csrf-token"), Some("csrf"));
    assert_eq!(request_header(&requests[2], "x-csrf-token"), Some("csrf"));
    assert!(
        requests
            .iter()
            .all(|request| request_header(request, "authorization") == None)
    );
    server.verify().await;
}

#[tokio::test]
async fn deployment_and_template_rbac_errors_decode_as_403() {
    let server = MockServer::start().await;
    let template_id = id();
    let preset_id = other_id();
    Mock::given(method("GET"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .respond_with(ResponseTemplate::new(403).set_body_json(forbidden_envelope("01JDEPLOYREAD")))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/prebuilds/reconciliation"))
        .and(body_json(json!({"paused": false})))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(forbidden_envelope("01JDEPLOYWRITE")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/presets/{preset_id}/invalidate"
        )))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(403).set_body_json(forbidden_envelope("01JTEMPLATE")))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "token");
    let read = expect_api_error(
        client
            .prebuild_reconciliation()
            .await
            .expect_err("deployment read must be forbidden"),
        403,
        types::ErrorCode::Forbidden,
    );
    let update = expect_api_error(
        client
            .put_prebuild_reconciliation(&types::ReconciliationRequest { paused: false })
            .await
            .expect_err("deployment update must be forbidden"),
        403,
        types::ErrorCode::Forbidden,
    );
    let invalidate = expect_api_error(
        client
            .invalidate_prebuild_preset(template_id, preset_id)
            .await
            .expect_err("template update must be forbidden"),
        403,
        types::ErrorCode::Forbidden,
    );
    for error in [read, update, invalidate] {
        assert_eq!(error.message, FORBIDDEN_MESSAGE);
        assert!(error.validations.is_empty());
        assert!(error.detail.is_none());
    }
    server.verify().await;
}

#[tokio::test]
async fn foreign_templates_and_foreign_or_unknown_presets_have_identical_404s() {
    let server = MockServer::start().await;
    let template_id = id();
    let foreign_template_id = other_id();
    let foreign_preset_id = third_id();
    let unknown_preset_id = fourth_id();
    let paths = [
        format!("/api/v1/templates/{foreign_template_id}/presets/{foreign_preset_id}/invalidate"),
        format!("/api/v1/templates/{template_id}/presets/{foreign_preset_id}/invalidate"),
        format!("/api/v1/templates/{template_id}/presets/{unknown_preset_id}/invalidate"),
    ];
    for route in &paths {
        Mock::given(method("POST"))
            .and(path(route))
            .and(body_string(""))
            .respond_with(ResponseTemplate::new(404).set_body_json(not_found_envelope()))
            .expect(1)
            .mount(&server)
            .await;
    }

    let client = Client::new(server.uri(), "token");
    let foreign_template = expect_api_error(
        client
            .invalidate_prebuild_preset(foreign_template_id, foreign_preset_id)
            .await
            .expect_err("foreign template must be hidden"),
        404,
        types::ErrorCode::NotFound,
    );
    let foreign_preset = expect_api_error(
        client
            .invalidate_prebuild_preset(template_id, foreign_preset_id)
            .await
            .expect_err("foreign preset must be hidden"),
        404,
        types::ErrorCode::NotFound,
    );
    let unknown_preset = expect_api_error(
        client
            .invalidate_prebuild_preset(template_id, unknown_preset_id)
            .await
            .expect_err("unknown preset must be hidden"),
        404,
        types::ErrorCode::NotFound,
    );
    assert_eq!(foreign_template, foreign_preset);
    assert_eq!(foreign_template, unknown_preset);
    assert_eq!(foreign_template.message, types::ApiError::NOT_FOUND_MESSAGE);
    assert!(foreign_template.validations.is_empty());
    server.verify().await;
}

#[tokio::test]
async fn deprecated_template_claim_conflict_preserves_the_existing_wire_shape() {
    let server = MockServer::start().await;
    let template_id = id();
    let preset_id = other_id();
    let request = types::ClaimPrebuildRequest {
        template_id,
        preset_id: Some(preset_id),
        pool_id: None,
        name: "dev".into(),
        parameters: vec![],
        variable_values: None,
    };
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaces/claim-prebuild"))
        .and(body_json(json!({
            "template_id": template_id,
            "preset_id": preset_id,
            "name": "dev",
            "parameters": []
        })))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "This template is deprecated and does not accept new workspaces: use docker-v2.",
            "code": "CONFLICT",
            "request_id": "01JCLAIM"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = expect_api_error(
        Client::new(server.uri(), "token")
            .claim_prebuild(&request)
            .await
            .expect_err("deprecated template must refuse the claim"),
        409,
        types::ErrorCode::Conflict,
    );
    assert_eq!(
        error.message,
        "This template is deprecated and does not accept new workspaces: use docker-v2."
    );
    assert!(error.validations.is_empty());
    assert!(error.detail.is_none());
    server.verify().await;
}

fn request_header<'a>(request: &'a wiremock::Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
}
