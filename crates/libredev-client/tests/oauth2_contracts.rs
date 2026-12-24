//! Wiremock contracts for the mounted `OAuth2` administration API.
//!
//! These tests intentionally use only the routes present in the server
//! handlers. They also pin the distinction between metadata responses and the
//! two explicit one-time-secret responses.

use libredev_client::types::oauth2::{
    CreateOAuth2ClientRequest, OAuth2ProviderSettings, UpdateOAuth2ClientRequest,
};
use libredev_client::{Client, Error, types};
use serde_json::{Value, json};
use wiremock::matchers::{
    body_json, body_string, method, path, query_param, query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TS: &str = "2026-01-01T00:00:00Z";
const CREATE_SECRET: &str = "lcs_create_contract_marker";
const ROTATE_SECRET: &str = "lcs_rotate_contract_marker";

fn organization_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("organization id")
}

fn user_id() -> types::Id {
    types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56").expect("user id")
}

fn client_json() -> Value {
    json!({
        "client_id": "client_contract",
        "organization_id": organization_id(),
        "name": "Contract app",
        "icon": "icon",
        "client_type": "confidential",
        "redirect_uris": ["https://example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "scopes": ["read"],
        "has_secret": true,
        "created_by": user_id(),
        "created_at": TS,
        "updated_at": TS
    })
}

fn created_json(secret: Option<&str>) -> Value {
    let mut body = client_json();
    let object = body.as_object_mut().expect("client object");
    object.remove("has_secret");
    if let Some(secret) = secret {
        object.insert("client_secret".to_owned(), json!(secret));
    } else {
        object.insert("client_type".to_owned(), json!("public"));
    }
    body
}

fn updated_client_json() -> Value {
    let mut body = client_json();
    body["name"] = json!("Updated app");
    body["icon"] = json!("updated-icon");
    body["redirect_uris"] = json!(["https://example.com/updated"]);
    body["grant_types"] = json!(["authorization_code"]);
    body["scopes"] = json!(["read", "write"]);
    body
}

fn grant_json() -> Value {
    json!({
        "client_id": "client_contract",
        "organization_id": organization_id(),
        "name": "Contract app",
        "icon": "icon",
        "client_type": "confidential",
        "scopes": ["read"],
        "granted_at": TS,
        "last_used_at": null,
        "access_expires_at": TS,
        "refresh_expires_at": null,
        "active_grants": 2,
        "pending_codes": 1
    })
}

fn create_request(name: &str) -> CreateOAuth2ClientRequest {
    CreateOAuth2ClientRequest {
        name: name.to_owned(),
        icon: "icon".to_owned(),
        client_type: "confidential".to_owned(),
        redirect_uris: vec!["https://example.com/callback".to_owned()],
        scopes: vec!["read".to_owned()],
    }
}

fn update_request() -> UpdateOAuth2ClientRequest {
    UpdateOAuth2ClientRequest {
        name: "Updated app".to_owned(),
        icon: "updated-icon".to_owned(),
        redirect_uris: vec!["https://example.com/updated".to_owned()],
        grant_types: vec!["authorization_code".to_owned()],
        scopes: vec!["read".to_owned(), "write".to_owned()],
    }
}

fn error_body(code: types::ErrorCode, message: &str) -> Value {
    json!({
        "message": message,
        "detail": null,
        "validations": [],
        "code": code.as_str(),
        "request_id": "req-oauth2-contract"
    })
}

fn assert_api_error(error: Error, status: u16, code: types::ErrorCode, message: &str) {
    match error {
        Error::Api {
            status: actual_status,
            error,
        } => {
            assert_eq!(actual_status, status);
            assert_eq!(error.code, code);
            assert_eq!(error.message, message);
            assert_eq!(error.request_id, "req-oauth2-contract");
        }
        other => panic!("expected API envelope, got {other:?}"),
    }
}

#[tokio::test]
async fn settings_read_and_replace_use_the_always_mounted_routes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/oauth2/settings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "enable": true,
            "allow_dynamic_registration": false
        })))
        .expect(1)
        .mount(&server)
        .await;
    let replacement = OAuth2ProviderSettings {
        enable: false,
        allow_dynamic_registration: true,
    };
    Mock::given(method("PUT"))
        .and(path("/api/v1/oauth2/settings"))
        .and(body_json(json!({
            "enable": false,
            "allow_dynamic_registration": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "enable": false,
            "allow_dynamic_registration": true
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    let current = client
        .get_oauth2_provider_settings()
        .await
        .expect("settings read");
    assert!(current.enable);
    assert!(!current.allow_dynamic_registration);
    let updated = client
        .update_oauth2_provider_settings(&replacement)
        .await
        .expect("settings update");
    assert_eq!(updated, replacement);
    server.verify().await;
}

#[tokio::test]
async fn client_crud_uses_organization_queries_and_the_mounted_verbs() {
    let server = MockServer::start().await;
    let organization = organization_id().to_string();
    let collection = "/api/v1/oauth2/clients";
    let row = format!("{collection}/client_contract");

    Mock::given(method("GET"))
        .and(path(collection))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clients": [client_json()]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(&row))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(200).set_body_json(client_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(collection))
        .and(query_param("organization_id", &organization))
        .and(body_json(json!({
            "name": "Contract app",
            "icon": "icon",
            "client_type": "confidential",
            "redirect_uris": ["https://example.com/callback"],
            "scopes": ["read"]
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(created_json(Some(CREATE_SECRET))))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(&row))
        .and(query_param("organization_id", &organization))
        .and(body_json(json!({
            "name": "Updated app",
            "icon": "updated-icon",
            "redirect_uris": ["https://example.com/updated"],
            "grant_types": ["authorization_code"],
            "scopes": ["read", "write"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated_client_json()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(&row))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    let listed = client
        .list_oauth2_clients(organization_id())
        .await
        .expect("client list");
    assert_eq!(listed.len(), 1);
    assert!(listed[0].has_secret);
    let fetched = client
        .get_oauth2_client(organization_id(), "client_contract")
        .await
        .expect("client get");
    assert_eq!(fetched.client_id, "client_contract");
    let created = client
        .create_oauth2_client(organization_id(), &create_request("Contract app"))
        .await
        .expect("client create");
    assert_eq!(
        created
            .client_secret
            .as_ref()
            .expect("one-time secret")
            .as_str(),
        CREATE_SECRET
    );
    assert!(!format!("{created:?}").contains(CREATE_SECRET));
    assert!(!created.to_string().contains(CREATE_SECRET));
    let updated = client
        .update_oauth2_client(organization_id(), "client_contract", &update_request())
        .await
        .expect("client update");
    assert_eq!(updated.name, "Updated app");
    client
        .delete_oauth2_client(organization_id(), "client_contract")
        .await
        .expect("client delete");
    server.verify().await;
}

async fn mount_secret_contract_mocks(
    server: &MockServer,
    organization: &str,
    collection: &str,
    row: &str,
) {
    // Public creation succeeds without a secret.
    Mock::given(method("POST"))
        .and(path(collection))
        .and(query_param("organization_id", organization))
        .and(body_json(json!({
            "name": "Public app",
            "icon": "icon",
            "client_type": "public",
            "redirect_uris": ["https://example.com/callback"],
            "scopes": ["read"]
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(created_json(None)))
        .expect(1)
        .mount(server)
        .await;

    // Each metadata response has no client_secret key in its DTO wire form.
    Mock::given(method("GET"))
        .and(path(collection))
        .and(query_param("organization_id", organization))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "clients": [client_json()]
        })))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(row))
        .and(query_param("organization_id", organization))
        .respond_with(ResponseTemplate::new(200).set_body_json(client_json()))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(row))
        .and(query_param("organization_id", organization))
        .respond_with(ResponseTemplate::new(200).set_body_json(updated_client_json()))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{row}/secret")))
        .and(query_param("organization_id", organization))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "client_secret": ROTATE_SECRET
        })))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn only_create_and_rotate_expose_one_time_secrets() {
    let server = MockServer::start().await;
    let organization = organization_id().to_string();
    let collection = "/api/v1/oauth2/clients";
    let row = format!("{collection}/client_contract");

    let mut public_request = create_request("Public app");
    public_request.client_type = "public".to_owned();
    mount_secret_contract_mocks(&server, &organization, collection, &row).await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    let public = client
        .create_oauth2_client(organization_id(), &public_request)
        .await
        .expect("public create");
    assert!(public.client_secret.is_none());
    assert!(
        serde_json::to_value(&public)
            .expect("public create wire")
            .get("client_secret")
            .is_none()
    );

    let listed = client
        .list_oauth2_clients(organization_id())
        .await
        .expect("metadata list");
    let fetched = client
        .get_oauth2_client(organization_id(), "client_contract")
        .await
        .expect("metadata get");
    let updated = client
        .update_oauth2_client(organization_id(), "client_contract", &update_request())
        .await
        .expect("metadata update");
    for value in [
        serde_json::to_value(&listed).expect("list wire"),
        serde_json::to_value(&fetched).expect("get wire"),
        serde_json::to_value(&updated).expect("update wire"),
    ] {
        assert!(value.get("client_secret").is_none());
        assert!(!value.to_string().contains(CREATE_SECRET));
        assert!(!value.to_string().contains(ROTATE_SECRET));
    }

    let rotated = client
        .rotate_oauth2_client_secret(organization_id(), "client_contract")
        .await
        .expect("secret rotation");
    assert_eq!(
        rotated.client_secret.as_str(),
        ROTATE_SECRET,
        "rotation is the explicit secret response"
    );
    assert!(!format!("{rotated:?}").contains(ROTATE_SECRET));
    assert!(!rotated.to_string().contains(ROTATE_SECRET));
    assert_eq!(
        serde_json::to_value(&rotated).expect("rotate wire"),
        json!({"client_secret": ROTATE_SECRET})
    );
    server.verify().await;
}

/// The additive secret lifecycle: the inventory lists metadata rows
/// (masked display, last-used), and retirement addresses ONE row and
/// answers 204. The listing must never carry a usable secret form.
#[tokio::test]
async fn secret_inventory_lists_metadata_and_retires_one_row() {
    let server = MockServer::start().await;
    let organization = organization_id().to_string();
    let row = "/api/v1/oauth2/clients/client_contract";
    let secret_id = types::Id::new_v4();

    Mock::given(method("GET"))
        .and(path(format!("{row}/secrets")))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "secrets": [
                {
                    "id": secret_id.to_string(),
                    "display_secret": "lcs_****nd8x",
                    "created_at": TS,
                    "last_used_at": TS,
                    "expires_at": null
                },
                {
                    "id": types::Id::new_v4().to_string(),
                    "display_secret": "lcs_****old1",
                    "created_at": TS,
                    "expires_at": null
                }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{row}/secrets/{secret_id}")))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    let secrets = client
        .list_oauth2_client_secrets(organization_id(), "client_contract")
        .await
        .expect("secret inventory");
    assert_eq!(secrets.len(), 2);
    assert_eq!(secrets[0].id, secret_id);
    assert_eq!(secrets[0].display_secret, "lcs_****nd8x");
    assert!(secrets[0].last_used_at.is_some());
    assert!(
        secrets[1].last_used_at.is_none(),
        "missing last_used_at decodes as never used"
    );
    assert!(
        !format!("{secrets:?}").contains("lcs_secret_marker"),
        "the inventory never carries a usable secret form"
    );

    client
        .retire_oauth2_client_secret(organization_id(), "client_contract", secret_id)
        .await
        .expect("retire one credential");
    server.verify().await;
}

#[tokio::test]
async fn grants_are_subject_scoped_and_revocation_has_no_subject_parameter() {
    let server = MockServer::start().await;
    let grants_path = "/api/v1/oauth2/grants";

    Mock::given(method("GET"))
        .and(path(grants_path))
        .and(query_param_is_missing("user_id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [grant_json()]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(grants_path))
        .and(query_param("user_id", "me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"grants": []})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(grants_path))
        .and(query_param("user_id", "alice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "grants": [grant_json()]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(format!("{grants_path}/client_contract")))
        .and(query_param_is_missing("user_id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "revoked": 2,
            "codes": 1
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path(grants_path))
        .and(query_param_is_missing("user_id"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "revoked": 3,
            "codes": 2
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    assert_eq!(
        client
            .list_oauth2_grants(None)
            .await
            .expect("own grants")
            .len(),
        1
    );
    assert_eq!(
        client
            .list_oauth2_grants(Some("me"))
            .await
            .expect("explicit own grants"),
        Vec::new()
    );
    assert_eq!(
        client
            .list_oauth2_grants(Some("alice"))
            .await
            .expect("owner-selected subject")
            .len(),
        1
    );
    let one = client
        .revoke_oauth2_grants("client_contract")
        .await
        .expect("revoke one application");
    assert_eq!((one.revoked, one.codes), (2, 1));
    let all = client
        .revoke_all_oauth2_grants()
        .await
        .expect("revoke all applications");
    assert_eq!((all.revoked, all.codes), (3, 2));
    server.verify().await;
}

#[tokio::test]
async fn grant_subject_denials_keep_403_and_404_envelopes() {
    let server = MockServer::start().await;
    let grants_path = "/api/v1/oauth2/grants";
    Mock::given(method("GET"))
        .and(path(grants_path))
        .and(query_param("user_id", "alice"))
        .respond_with(ResponseTemplate::new(403).set_body_json(error_body(
            types::ErrorCode::Forbidden,
            "Only the subject or a site owner may list their authorized applications.",
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(grants_path))
        .and(query_param("user_id", "missing"))
        .respond_with(ResponseTemplate::new(404).set_body_json(error_body(
            types::ErrorCode::NotFound,
            types::ApiError::NOT_FOUND_MESSAGE,
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    let forbidden = client
        .list_oauth2_grants(Some("alice"))
        .await
        .expect_err("cross-subject read must be denied");
    assert_api_error(
        forbidden,
        403,
        types::ErrorCode::Forbidden,
        "Only the subject or a site owner may list their authorized applications.",
    );
    let missing = client
        .list_oauth2_grants(Some("missing"))
        .await
        .expect_err("unknown subject must be hidden");
    assert_api_error(
        missing,
        404,
        types::ErrorCode::NotFound,
        types::ApiError::NOT_FOUND_MESSAGE,
    );
    server.verify().await;
}

#[tokio::test]
async fn validation_and_rbac_failures_preserve_api_envelopes() {
    let server = MockServer::start().await;
    let organization = organization_id().to_string();
    let collection = "/api/v1/oauth2/clients";
    let row = format!("{collection}/client_contract");

    Mock::given(method("POST"))
        .and(path(collection))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(400).set_body_json(error_body(
            types::ErrorCode::ValidationFailed,
            "name must be 1..=64 characters.",
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/oauth2/settings"))
        .respond_with(ResponseTemplate::new(403).set_body_json(error_body(
            types::ErrorCode::Forbidden,
            "deployment update is required",
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{row}/secret")))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(403).set_body_json(error_body(
            types::ErrorCode::Forbidden,
            "oauth2_app:manage is required",
        )))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(&row))
        .and(query_param("organization_id", &organization))
        .respond_with(ResponseTemplate::new(404).set_body_json(error_body(
            types::ErrorCode::NotFound,
            types::ApiError::NOT_FOUND_MESSAGE,
        )))
        .expect(1)
        .mount(&server)
        .await;

    let client = Client::new(server.uri(), "ldv_pat_test");
    let validation = client
        .create_oauth2_client(organization_id(), &create_request(""))
        .await
        .expect_err("invalid client name");
    assert_api_error(
        validation,
        400,
        types::ErrorCode::ValidationFailed,
        "name must be 1..=64 characters.",
    );
    let settings = client
        .update_oauth2_provider_settings(&OAuth2ProviderSettings {
            enable: true,
            allow_dynamic_registration: false,
        })
        .await
        .expect_err("deployment RBAC denial");
    assert_api_error(
        settings,
        403,
        types::ErrorCode::Forbidden,
        "deployment update is required",
    );
    let rotation = client
        .rotate_oauth2_client_secret(organization_id(), "client_contract")
        .await
        .expect_err("organization RBAC denial");
    assert_api_error(
        rotation,
        403,
        types::ErrorCode::Forbidden,
        "oauth2_app:manage is required",
    );
    let missing = client
        .get_oauth2_client(organization_id(), "client_contract")
        .await
        .expect_err("hidden or missing client");
    assert_api_error(
        missing,
        404,
        types::ErrorCode::NotFound,
        types::ApiError::NOT_FOUND_MESSAGE,
    );
    server.verify().await;
}
