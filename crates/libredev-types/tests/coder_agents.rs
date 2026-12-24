use libredev_types::coder_agents::*;
use serde_json::{Value, json};
#[cfg(feature = "utoipa")]
use utoipa::OpenApi;

const ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55";
const OTHER_ID: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a56";
const TIMESTAMP: &str = "2026-12-18T09:30:00Z";

fn create_chat_json() -> Value {
    json!({
        "schema_version": 1,
        "organization_id": ID,
        "workspace_id": OTHER_ID,
        "title": "Foundation",
        "provider_id": ID,
        "model_id": "model-1"
    })
}

fn chat_json() -> Value {
    json!({
        "schema_version": 1,
        "id": ID,
        "organization_id": OTHER_ID,
        "owner_id": ID,
        "workspace_id": null,
        "title": "Foundation",
        "status": "active",
        "provider_id": ID,
        "model_id": "model-1",
        "revision": 8,
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP
    })
}

fn mcp_server_json() -> Value {
    json!({
        "schema_version": 1,
        "id": ID,
        "organization_id": OTHER_ID,
        "owner_id": ID,
        "name": "outbound",
        "url": "https://mcp.example.com/stream",
        "transport": "streamable_http",
        "enabled": true,
        "timeout_ms": 2500,
        "revision": 3,
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP
    })
}

#[test]
fn schema_version_is_required_and_only_v1_is_accepted() {
    let request: CreateChat = serde_json::from_value(create_chat_json()).expect("v1 request");
    assert_eq!(request.schema_version, 1);
    assert_eq!(
        serde_json::to_value(&request).expect("serialize v1"),
        create_chat_json()
    );

    let mut unsupported = create_chat_json();
    unsupported["schema_version"] = json!(2);
    let error = serde_json::from_value::<CreateChat>(unsupported).expect_err("reject v2");
    assert!(error.to_string().contains("expected 1"));

    let mut missing = create_chat_json();
    missing
        .as_object_mut()
        .expect("object")
        .remove("schema_version");
    let error = serde_json::from_value::<CreateChat>(missing).expect_err("require version");
    assert!(error.to_string().contains("schema_version"));

    let invalid = CreateChat {
        schema_version: 2,
        ..request
    };
    assert!(
        serde_json::to_value(invalid).is_err(),
        "an invalid in-memory version cannot be emitted"
    );
}

#[test]
fn empty_pages_have_a_versioned_array_and_null_cursor() {
    let page = CoderAgentPage::<Chat>::default();
    let encoded = serde_json::to_string(&page).expect("serialize empty page");
    assert_eq!(
        encoded,
        r#"{"schema_version":1,"items":[],"next_cursor":null}"#
    );
    let decoded: CoderAgentPage<Chat> = serde_json::from_str(&encoded).expect("decode page");
    assert_eq!(decoded, page);
}

#[test]
fn inbound_dtos_reject_unknown_fields_at_every_request_layer() {
    let mut create = create_chat_json();
    create["future_field"] = json!(true);
    let error = serde_json::from_value::<CreateChat>(create).expect_err("reject unknown field");
    assert!(error.to_string().contains("unknown field `future_field`"));

    let update = json!({
        "schema_version": 1,
        "expected_revision": 7,
        "revision": 8
    });
    let error =
        serde_json::from_value::<UpdateChat>(update).expect_err("reject response-only field");
    assert!(error.to_string().contains("unknown field `revision`"));

    let acl = json!({
        "schema_version": 1,
        "expected_revision": 7,
        "acl": {
            "user_grants": [{
                "principal_id": ID,
                "actions": ["read"],
                "future_grant_field": true
            }],
            "group_grants": []
        }
    });
    let error =
        serde_json::from_value::<ChatAclMutation>(acl).expect_err("reject nested unknown field");
    assert!(error.to_string().contains("future_grant_field"));
}

#[test]
fn revisions_uuid_timestamps_and_milliseconds_are_golden() {
    let update: UpdateChat = serde_json::from_value(json!({
        "schema_version": 1,
        "expected_revision": 7,
        "title": "Updated"
    }))
    .expect("revisioned update");
    assert_eq!(update.expected_revision, 7);
    assert_eq!(
        serde_json::to_value(update).expect("serialize update"),
        json!({"schema_version": 1, "expected_revision": 7, "title": "Updated"})
    );
    let mcp_acl: McpServerAclMutation = serde_json::from_value(json!({
        "schema_version": 1,
        "expected_revision": 2,
        "acl": {"user_grants": [], "group_grants": []}
    }))
    .expect("MCP ACL revision");
    assert_eq!(mcp_acl.expected_revision, 2);

    let chat: Chat = serde_json::from_value(chat_json()).expect("public chat");
    assert_eq!(chat.revision, 8);
    assert_eq!(
        serde_json::to_value(&chat).expect("serialize chat"),
        chat_json()
    );

    let server: McpServer = serde_json::from_value(mcp_server_json()).expect("public MCP server");
    assert_eq!(server.timeout_ms, 2_500);
    assert_eq!(
        serde_json::to_value(&server).expect("serialize MCP server"),
        mcp_server_json()
    );
    let encoded = serde_json::to_value(&server).expect("serialize MCP server");
    assert!(encoded.get("timeout_seconds").is_none());
}

#[test]
fn every_public_wire_enum_has_an_unknown_fallback() {
    macro_rules! assert_unknown {
        ($($ty:ty),+ $(,)?) => {
            $(
                let decoded: $ty = serde_json::from_str("\"future_value\"")
                    .expect("unknown enum fallback");
                assert_eq!(decoded, <$ty>::Unknown);
            )+
        };
    }

    assert_unknown!(
        AiProviderType,
        ChatStatus,
        ChatMessageRole,
        ChatRunStatus,
        ChatEventKind,
        McpTransport,
        CredentialKind,
        McpToolResultKind,
        McpOAuthConnectionStatus,
    );

    let event: ChatEventFrame = serde_json::from_value(json!({
        "schema_version": 1,
        "id": 42,
        "event": "future_event",
        "data": {"text": "normalized"}
    }))
    .expect("nested event fallback");
    assert_eq!(event.event, ChatEventKind::Unknown);
    assert_eq!(event.id, 42);
}

#[test]
fn credentials_redact_debug_display_and_never_serialize() {
    const SECRET: &str = "coder-agents-canary-secret";
    const HEADER_SECRET: &str = "coder-agents-canary-header";

    let credential: CredentialWrite = serde_json::from_value(json!({
        "schema_version": 1,
        "kind": "api_key",
        "label": "primary",
        "secret": SECRET
    }))
    .expect("decode write-only credential");
    for rendered in [format!("{credential:?}"), credential.to_string()] {
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(SECRET), "credential leaked: {rendered}");
    }
    let error = serde_json::to_string(&credential).expect_err("write-only DTO cannot serialize");
    assert!(error.to_string().contains("cannot be serialized"));
    assert!(!error.to_string().contains(SECRET));

    let mcp: McpCredentialWrite = serde_json::from_value(json!({
        "schema_version": 1,
        "kind": "static_headers",
        "label": "upstream",
        "headers": {"authorization": HEADER_SECRET}
    }))
    .expect("decode write-only MCP credential");
    for rendered in [format!("{mcp:?}"), mcp.to_string()] {
        assert!(rendered.contains("<redacted>"));
        assert!(
            !rendered.contains(HEADER_SECRET),
            "header leaked: {rendered}"
        );
    }
    assert!(serde_json::to_value(mcp).is_err());

    let secret = WriteOnlySecret::from_string(SECRET.to_owned());
    assert!(!format!("{secret:?}").contains(SECRET));
    assert!(!secret.to_string().contains(SECRET));
    assert!(serde_json::to_string(&secret).is_err());
}

#[test]
fn credential_revision_fields_are_explicit_and_secret_free() {
    let write: CredentialWrite = serde_json::from_value(json!({
        "schema_version": 1,
        "kind": "api_key",
        "label": "primary",
        "expected_revision": 7,
        "secret": "revision-canary"
    }))
    .expect("revisioned credential write");
    assert_eq!(write.expected_revision, 7);
    assert!(!format!("{write:?}").contains("revision-canary"));
    assert!(serde_json::to_string(&write).is_err());

    let summary: AiProviderCredentialSummary = serde_json::from_value(json!({
        "schema_version": 1,
        "id": ID,
        "provider_id": OTHER_ID,
        "kind": "api_key",
        "label": "primary",
        "configured": true,
        "key_version": 3,
        "revision": 7,
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
        "rotated_at": null
    }))
    .expect("revisioned credential summary");
    let encoded = serde_json::to_value(summary).expect("serialize summary");
    assert_eq!(encoded["revision"], json!(7));
    for forbidden in ["secret", "ciphertext", "key_material"] {
        assert!(encoded.get(forbidden).is_none());
    }
}

#[test]
fn public_credential_projections_contain_metadata_only() {
    let summary: McpCredentialSummary = serde_json::from_value(json!({
        "schema_version": 1,
        "id": ID,
        "server_id": OTHER_ID,
        "kind": "static_headers",
        "label": "upstream",
        "configured": true,
        "key_version": 2,
        "created_at": TIMESTAMP,
        "updated_at": TIMESTAMP,
        "rotated_at": null
    }))
    .expect("credential summary");
    let encoded = serde_json::to_value(summary).expect("serialize public summary");
    for forbidden in ["secret", "headers", "token", "ciphertext"] {
        assert!(encoded.get(forbidden).is_none(), "unexpected {forbidden}");
    }
    assert_eq!(encoded["configured"], json!(true));
    assert_eq!(encoded["key_version"], json!(2));
}

#[cfg(feature = "utoipa")]
#[test]
fn schemas_are_registered_without_mounting_vertical_routes() {
    let document = serde_json::to_value(libredev_types::ApiDoc::openapi()).expect("OpenAPI");
    let schemas = document["components"]["schemas"]
        .as_object()
        .expect("schemas");
    for name in [
        "CreateChat",
        "Chat",
        "CredentialWrite",
        "McpCredentialWrite",
        "McpServerAclView",
        "McpServerAclMutation",
        "OrganizationSkill",
    ] {
        assert!(schemas.contains_key(name), "missing schema {name}");
    }
    assert!(
        schemas
            .keys()
            .any(|name| name.starts_with("CoderAgentPage")),
        "missing versioned page schema"
    );

    if let Some(paths) = document["paths"].as_object() {
        assert!(
            paths.keys().all(|path| !path.contains("coder-agents")),
            "DTO registration must not mount routes"
        );
        assert!(paths.keys().all(|path| !path.contains("/api/v2")));
    }
}
