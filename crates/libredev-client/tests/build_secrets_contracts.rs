//! Wire contracts for the value-free build-secret metadata client.
//! Requests stay on a local wiremock server; no live system is contacted.

use libredev_client::build_secrets::WorkspaceBuildSecretView;
use libredev_client::types::Id;
use libredev_client::Client;
use serde_json::json;
use wiremock::matchers::{body_string, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BUILD_ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55";
const WORKSPACE_ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56";
const SECRET_ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a57";

fn build_id() -> Id {
    Id::parse_str(BUILD_ID).expect("build id")
}

fn route() -> String {
    format!("/api/v1/builds/{BUILD_ID}/secrets")
}

#[tokio::test]
async fn list_uses_the_exact_get_path_and_decodes_the_shared_metadata_dto() {
    let server = MockServer::start().await;
    let payload = json!([{
        "id": SECRET_ID,
        "workspace_id": WORKSPACE_ID,
        "workspace_build_id": BUILD_ID,
        "name": "API_TOKEN",
        "env_name": "API_TOKEN_ENV",
        "file_path": "",
        "ephemeral": false,
        "source": "request",
        "cleared": true,
        "created_at": "2026-12-25T10:00:00Z",
        "cleared_at": "2026-12-25T11:00:00Z"
    }]);
    Mock::given(method("GET"))
        .and(path(route()))
        .and(header("authorization", "Bearer ldv_at_build_secret_read"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(payload.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let rows = Client::new(server.uri(), "ldv_at_build_secret_read")
        .list_build_secrets(build_id())
        .await
        .expect("metadata read");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.id, Id::parse_str(SECRET_ID).expect("secret id"));
    assert_eq!(
        row.workspace_id,
        Id::parse_str(WORKSPACE_ID).expect("workspace id")
    );
    assert_eq!(row.workspace_build_id, build_id());
    assert_eq!(row.name, "API_TOKEN");
    assert_eq!(row.env_name, "API_TOKEN_ENV");
    assert_eq!(row.source, "request");
    assert!(row.cleared);
    assert_eq!(
        row.cleared_at,
        Some("2026-12-25T11:00:00Z".parse().expect("cleared timestamp"))
    );
    assert_eq!(
        rows,
        serde_json::from_value::<Vec<WorkspaceBuildSecretView>>(payload)
            .expect("independent shared-DTO decode")
    );
    server.verify().await;
}

#[tokio::test]
async fn list_decodes_a_readable_build_with_no_secrets_as_an_empty_array() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(route()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&server)
        .await;

    let rows = Client::new(server.uri(), "token")
        .list_build_secrets(build_id())
        .await
        .expect("empty metadata list");
    assert!(rows.is_empty());
    server.verify().await;
}

#[tokio::test]
async fn list_decodes_an_omitted_cleared_at_without_inventing_value_fields() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(route()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": SECRET_ID,
            "workspace_id": WORKSPACE_ID,
            "workspace_build_id": BUILD_ID,
            "name": "API_TOKEN",
            "env_name": "API_TOKEN_ENV",
            "file_path": "",
            "ephemeral": true,
            "source": "carry_forward",
            "cleared": false,
            "created_at": "2026-12-25T10:00:00Z"
        }])))
        .expect(1)
        .mount(&server)
        .await;

    let rows = Client::new(server.uri(), "token")
        .list_build_secrets(build_id())
        .await
        .expect("live metadata row");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cleared_at, None);
    let object = serde_json::to_value(&rows[0])
        .expect("serialize decoded DTO")
        .as_object()
        .expect("DTO object")
        .clone();
    for forbidden in [
        "value",
        "plaintext",
        "ciphertext",
        "encrypted_value",
        "key_version",
        "stored",
        "stored_text",
    ] {
        assert!(!object.contains_key(forbidden), "unexpected field {forbidden}");
    }
    server.verify().await;
}
