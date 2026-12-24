//! Wire-level contracts for the bulk active-version preset invalidation
//! client method. All requests stay on a local wiremock server; no live
//! system is contacted.

use libredev_client::prebuild_invalidation::ActiveVersionPresetInvalidationView;
use libredev_client::types;
use libredev_client::{Client, Error};
use serde_json::json;
use wiremock::matchers::{body_string, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id")
}

fn other_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("other id")
}

fn third_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a57").expect("third id")
}

fn expect_api_error(error: Error, expected_status: u16, expected_code: types::ErrorCode) -> types::ApiError {
    let Error::Api { status, error } = error else {
        panic!("expected API error, got {error:?}");
    };
    assert_eq!(status, expected_status);
    assert_eq!(error.code, expected_code);
    error
}

fn bulk_route(template_id: types::Id) -> String {
    format!("/api/v1/templates/{template_id}/prebuilds/invalidate")
}

#[tokio::test]
async fn bulk_invalidation_posts_no_body_and_decodes_the_stamp_sweep() {
    let server = MockServer::start().await;
    let template_id = id();
    let active_version_id = other_id();
    let first_preset = third_id();
    let second_preset = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a58").expect("id");
    Mock::given(method("POST"))
        .and(path(bulk_route(template_id)))
        .and(header("authorization", "Bearer ldv_at_prebuild"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active_version_id": active_version_id,
            "invalidated_at": "2026-12-23T12:34:56Z",
            "preset_ids": [first_preset, second_preset],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let view = Client::new(server.uri(), "ldv_at_prebuild")
        .invalidate_active_version_presets(template_id)
        .await
        .expect("bulk invalidation");
    assert_eq!(
        view,
        ActiveVersionPresetInvalidationView {
            active_version_id,
            invalidated_at: "2026-12-23T12:34:56Z"
                .parse()
                .expect("RFC 3339 timestamp"),
            preset_ids: vec![first_preset, second_preset],
        }
    );
    server.verify().await;
}

#[tokio::test]
async fn empty_active_version_answers_the_successful_empty_sweep() {
    let server = MockServer::start().await;
    let template_id = id();
    Mock::given(method("POST"))
        .and(path(bulk_route(template_id)))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active_version_id": other_id(),
            "invalidated_at": "2026-12-23T12:34:56Z",
            "preset_ids": [],
        })))
        .expect(1)
        .mount(&server)
        .await;

    let view = Client::new(server.uri(), "token")
        .invalidate_active_version_presets(template_id)
        .await
        .expect("empty sweep is a success, not a conflict");
    assert!(view.preset_ids.is_empty());
    server.verify().await;
}

#[tokio::test]
async fn bulk_invalidation_denials_decode_as_the_pinned_envelopes() {
    let server = MockServer::start().await;
    // Unreadable template (and the PAT-allow-list intersection): 404.
    Mock::given(method("POST"))
        .and(path(bulk_route(id())))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": types::ApiError::NOT_FOUND_MESSAGE,
            "code": "NOT_FOUND",
            "request_id": "01JBULK404"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Readable-but-insufficient template: 403.
    Mock::given(method("POST"))
        .and(path(bulk_route(other_id())))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "You do not have permission to perform this action.",
            "code": "FORBIDDEN",
            "request_id": "01JBULK403"
        })))
        .expect(1)
        .mount(&server)
        .await;
    // No active version to target: 409, the pool-write conflict.
    Mock::given(method("POST"))
        .and(path(bulk_route(third_id())))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "The template has no active version whose presets could be invalidated.",
            "code": "CONFLICT",
            "request_id": "01JBULK409",
            "validations": [
                { "field": "template_id", "detail": "template has no active version" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "token");
    let hidden = expect_api_error(
        client
            .invalidate_active_version_presets(id())
            .await
            .expect_err("unreadable template must be hidden"),
        404,
        types::ErrorCode::NotFound,
    );
    assert_eq!(hidden.message, types::ApiError::NOT_FOUND_MESSAGE);
    assert!(hidden.validations.is_empty());
    let refused = expect_api_error(
        client
            .invalidate_active_version_presets(other_id())
            .await
            .expect_err("insufficient rights must be refused"),
        403,
        types::ErrorCode::Forbidden,
    );
    assert!(refused.validations.is_empty());
    let conflict = expect_api_error(
        client
            .invalidate_active_version_presets(third_id())
            .await
            .expect_err("missing active version must conflict"),
        409,
        types::ErrorCode::Conflict,
    );
    assert_eq!(conflict.validations.len(), 1);
    assert_eq!(conflict.validations[0].field, "template_id");
    assert_eq!(
        conflict.validations[0].detail,
        "template has no active version"
    );
    server.verify().await;
}

#[tokio::test]
async fn bulk_invalidation_keeps_cookie_csrf_behavior() {
    let server = MockServer::start().await;
    let template_id = id();
    Mock::given(method("POST"))
        .and(path(bulk_route(template_id)))
        .and(header("cookie", "__Host-libredev_session_token=session; libredev_csrf=csrf"))
        .and(header("x-csrf-token", "csrf"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "active_version_id": other_id(),
            "invalidated_at": "2026-12-23T12:34:56Z",
            "preset_ids": [],
        })))
        .expect(1)
        .mount(&server)
        .await;

    Client::with_cookies(server.uri(), "session", "csrf")
        .invalidate_active_version_presets(template_id)
        .await
        .expect("cookie-authenticated bulk invalidation");
    server.verify().await;
}
