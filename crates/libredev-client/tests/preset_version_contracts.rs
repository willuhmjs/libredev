//! Wire-level contracts for the preset enumeration client methods: the
//! version-scoped route, the active-version compatibility route, and their
//! shared 404 existence-hiding envelope. All requests stay on a local
//! wiremock server; no live system is contacted.

use libredev_client::types;
use libredev_client::Client;
use serde_json::json;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn template_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("template id")
}

fn version_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("version id")
}

fn preset_json(id: types::Id, version: types::Id, name: &str, is_default: bool) -> serde_json::Value {
    json!({
        "id": id.to_string(),
        "template_version_id": version.to_string(),
        "name": name,
        "description": format!("preset {name}"),
        "icon": "/icon.png",
        "is_default": is_default,
        "default_values": [{ "name": "size", "value": "m" }],
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    })
}

#[tokio::test]
async fn template_version_presets_gets_the_nested_version_route() {
    let server = MockServer::start().await;
    let template_id = template_id();
    let version_id = version_id();
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/versions/{version_id}/presets"
        )))
        .and(header("authorization", "Bearer ldv_at_presets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(vec![preset_json(version_id, version_id, "medium", true)]),
        )
        .expect(1)
        .mount(&server)
        .await;

    let presets = Client::new(server.uri(), "ldv_at_presets")
        .template_version_presets(template_id, version_id)
        .await
        .expect("version presets");
    assert_eq!(presets.len(), 1);
    assert_eq!(presets[0].name, "medium");
    assert!(presets[0].is_default);
    assert_eq!(presets[0].template_version_id, version_id);
    assert_eq!(presets[0].default_values[0].name, "size");
    server.verify().await;
}

#[tokio::test]
async fn versionless_templates_answer_the_empty_array_on_both_routes() {
    let server = MockServer::start().await;
    let template_id = template_id();
    let version_id = version_id();
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/versions/{version_id}/presets"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/templates/{template_id}/presets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_at_presets");
    assert!(
        client
            .template_version_presets(template_id, version_id)
            .await
            .expect("version-scoped empty listing")
            .is_empty()
    );
    assert!(
        client
            .template_presets(template_id)
            .await
            .expect("active-route empty listing")
            .is_empty()
    );
    server.verify().await;
}

/// Foreign template/version pairs (and unreadable templates) are the server's
/// NOT_FOUND envelope on the version route as well; the typed client surfaces
/// the status without inventing a 403 distinction.
#[tokio::test]
async fn foreign_version_pairs_decode_as_not_found() {
    let server = MockServer::start().await;
    let template_id = template_id();
    let version_id = version_id();
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v1/templates/{template_id}/versions/{version_id}/presets"
        )))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": types::ApiError::NOT_FOUND_MESSAGE,
            "code": "NOT_FOUND",
            "request_id": "01JFOREIGN"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = Client::new(server.uri(), "ldv_at_presets")
        .template_version_presets(template_id, version_id)
        .await
        .expect_err("foreign pair must not decode");
    let libredev_client::Error::Api { status, error } = error else {
        panic!("expected API error, got {error:?}");
    };
    assert_eq!(status, 404);
    assert_eq!(error.code, types::ErrorCode::NotFound);
    server.verify().await;
}
