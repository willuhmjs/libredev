//! Wire-contract coverage for the lane-owned `workspace_proxy` client module
//! (`crates/libredev-client/src/workspace_proxy.rs`): method, path, body
//! shape, and the token-once decode rules against the delivered server
//! module `crates/libredev-server/src/workspace_proxy/`.

use libredev_client::{Client, Error, types::workspace_proxies::*};
use serde_json::json;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn proxy_row(overrides: serde_json::Value) -> serde_json::Value {
    let mut row = json!({
        "id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        "name": "eu-west",
        "display_name": "Frankfurt",
        "icon": "",
        "region_id": 2,
        "wildcard_hostname": "*.apps.example",
        "endpoint_host": "relay.example.com",
        "wss_path": "/api/v1/relay/ws",
        "stun_port": 0,
        "heartbeat_ttl_seconds": 120,
        "version": "v0.1.0",
        "status": "connected",
        "registered_at": "2026-01-01T00:00:00Z",
        "last_heartbeat_at": "2026-01-01T00:00:30Z",
        "deregistered_at": null,
        "created_at": "2026-01-01T00:00:00Z"
    });
    if let (Some(target), Some(overrides)) = (row.as_object_mut(), overrides.as_object()) {
        for (key, value) in overrides {
            target.insert(key.clone(), value.clone());
        }
    }
    row
}

#[tokio::test]
async fn list_create_and_detail_use_the_mounted_routes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaceproxies"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "proxies": [proxy_row(json!({}))] })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/workspaceproxies"))
        // The Rust client serializes the full create DTO; unset optionals
        // ride as nulls (the server treats absent and null identically).
        .and(body_json(json!({
            "name": "eu-west",
            "display_name": "",
            "icon": "",
            "wildcard_hostname": "",
            "region_id": null,
            "heartbeat_ttl_seconds": 60
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(json!({ "status": "offline" })),
            "token": "ldv_px_aaaaaaaaaaaa_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .respond_with(ResponseTemplate::new(200).set_body_json(proxy_row(json!({}))))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "session-token");
    let proxies = client.workspace_proxies().await.expect("list");
    assert_eq!(proxies.len(), 1);
    assert_eq!(proxies[0].name, "eu-west");

    let created = client
        .create_workspace_proxy(&CreateWorkspaceProxy {
            name: "eu-west".to_owned(),
            display_name: String::new(),
            icon: String::new(),
            wildcard_hostname: String::new(),
            region_id: None,
            heartbeat_ttl_seconds: Some(60),
        })
        .await
        .expect("create");
    assert!(created.token.starts_with("ldv_px_"), "one-time token");
    assert_eq!(created.proxy.region_id, 2);
    // The minted token never rides Debug output.
    assert!(!format!("{created:?}").contains("aaaaaaaaaaaa"));

    let detail = client.workspace_proxy("eu-west").await.expect("detail");
    assert_eq!(detail.status, WorkspaceProxyStatus::Connected);
}

#[tokio::test]
async fn patch_sends_only_present_fields_and_decodes_token_once() {
    let server = MockServer::start().await;
    // Metadata-only PATCH: the server response carries no token key at all.
    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .and(body_json(
            json!({ "display_name": "Frankfurt", "heartbeat_ttl_seconds": 60 }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(json!({ "display_name": "Frankfurt", "heartbeat_ttl_seconds": 60 }))
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Rotation PATCH: explicit rotate_token, response carries the new token.
    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .and(body_json(json!({ "rotate_token": true })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "proxy": proxy_row(json!({})),
            "token": "ldv_px_bbbbbbbbbbbb_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "session-token");
    let updated = client
        .update_workspace_proxy(
            "eu-west",
            &UpdateWorkspaceProxy {
                display_name: Some("Frankfurt".to_owned()),
                icon: None,
                wildcard_hostname: None,
                heartbeat_ttl_seconds: Some(60),
                region_id: None,
                rotate_token: false,
            },
        )
        .await
        .expect("metadata patch");
    assert!(updated.token.is_none(), "no token without rotation");

    let rotated = client
        .rotate_workspace_proxy_token("eu-west")
        .await
        .expect("rotate");
    let token = rotated
        .token
        .as_deref()
        .expect("rotation returns the new token");
    assert!(token.starts_with("ldv_px_"));
    assert!(
        !format!("{rotated:?}").contains("bbbbbbbbbbbb"),
        "Debug leaked"
    );
}

#[tokio::test]
async fn selector_is_path_encoded_and_delete_returns_the_dead_row() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .respond_with(ResponseTemplate::new(200).set_body_json(proxy_row(json!({}))))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/workspaceproxies/018f%2F6d7f"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "message": "resource not found",
            "code": "NOT_FOUND",
            "request_id": "018f0000-0000-7000-8000-000000000000"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "session-token");
    let removed = client
        .delete_workspace_proxy("eu-west")
        .await
        .expect("delete");
    assert_eq!(
        removed.id.to_string(),
        "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
    );

    let error = client
        .workspace_proxy("018f/6d7f")
        .await
        .expect_err("segment-breaking selector must be encoded, not spliced");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 404);
            assert_eq!(error.message, "resource not found");
        }
        other => panic!("expected decoded 404 envelope, got {other:?}"),
    }
}

#[tokio::test]
async fn validation_errors_decode_the_server_field_list() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/api/v1/workspaceproxies/eu-west"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "Invalid request.",
            "code": "VALIDATION_FAILED",
            "request_id": "018f0000-0000-7000-8000-000000000001",
            "validations": [{ "field": "heartbeat_ttl_seconds", "detail": "must be between 10 and 3600" }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = Client::new(server.uri(), "session-token");
    let error = client
        .update_workspace_proxy(
            "eu-west",
            &UpdateWorkspaceProxy {
                display_name: None,
                icon: None,
                wildcard_hostname: None,
                heartbeat_ttl_seconds: Some(9),
                region_id: None,
                rotate_token: false,
            },
        )
        .await
        .expect_err("out-of-range ttl is a 400");
    match error {
        Error::Api { status, error } => {
            assert_eq!(status, 400);
            assert_eq!(error.validations[0].field, "heartbeat_ttl_seconds");
        }
        other => panic!("expected 400 envelope, got {other:?}"),
    }
}
