#![cfg(feature = "utoipa")]

use libredev_types::{ApiDoc, PageParams, SESSION_COOKIE_NAME};
use serde_json::Value;
use utoipa::OpenApi;

#[allow(dead_code)]
#[derive(utoipa::ToSchema)]
struct RouteOnly {
    value: String,
}

#[derive(OpenApi)]
#[openapi(components(schemas(RouteOnly)))]
struct RouteDoc;

#[derive(OpenApi)]
#[openapi(paths(page_route))]
struct PageDoc;

#[allow(dead_code)]
#[utoipa::path(
    get,
    path = "/pages",
    params(PageParams),
    responses((status = 200, description = "Success"))
)]
fn page_route() {}

#[test]
fn shared_document_has_server_security_and_build_schema() {
    let document = ApiDoc::openapi();
    let value = serde_json::to_value(document).expect("serialize OpenAPI");
    assert_eq!(value["servers"][0]["url"], "/api/v1");
    assert!(value.get("security").is_none());

    let security = &value["components"]["securitySchemes"];
    assert_eq!(security["bearer_auth"]["type"], "http");
    assert_eq!(security["bearer_auth"]["scheme"], "bearer");
    assert_eq!(security["cookie_auth"]["type"], "apiKey");
    assert_eq!(security["cookie_auth"]["in"], "cookie");
    assert_eq!(security["cookie_auth"]["name"], SESSION_COOKIE_NAME);

    let schemas = &value["components"]["schemas"];
    assert!(schemas.get("AuthToken").is_some());
    assert!(schemas.get("UserView").is_some());
    assert!(schemas.get("PageParams").is_some());
    let build = &schemas["CreateBuildRequest"]["properties"];
    assert!(build.get("rich_parameter_values").is_some());
    assert!(build.get("orphan").is_some());
    assert!(build.get("parameters").is_none());
    let state = &build["state"];
    let state_type = find_key(state, "type")
        .and_then(Value::as_array)
        .expect("state type");
    assert!(state_type.contains(&Value::String("string".into())));
    assert!(state_type.contains(&Value::String("null".into())));
    assert_eq!(
        find_key(state, "format"),
        Some(&Value::String("byte".into()))
    );
}

/// The health mute settings document must live in the shared catalog: the
/// `/debug/health/settings` surface rows `$ref` it, and a missing schema
/// would ship a dangling reference in the generated snapshot.
#[test]
fn shared_document_carries_health_settings_schema() {
    let value = serde_json::to_value(ApiDoc::openapi()).expect("serialize OpenAPI");
    let schemas = &value["components"]["schemas"];
    assert!(schemas.get("HealthSettings").is_some());
    assert!(schemas.get("HealthReport").is_some());
    let dismissed = &schemas["HealthSettings"]["properties"]["dismissed_sections"];
    assert_eq!(dismissed["type"], "array");
    assert!(
        dismissed["items"]["$ref"]
            .as_str()
            .is_some_and(|r#ref| r#ref.ends_with("/HealthSection"))
    );
}

/// The mounted user projection always emits nullable fields, including when
/// their value is `null`. Pin both requiredness and the nested enum/array
/// references so the surface rows cannot silently fall back to free-form JSON.
#[test]
fn shared_user_schema_pins_mounted_nullable_fields() {
    let value = serde_json::to_value(ApiDoc::openapi()).expect("serialize OpenAPI");
    let schemas = &value["components"]["schemas"];
    let user = &schemas["User"];
    assert_eq!(
        user["properties"]["last_seen_at"]["type"],
        serde_json::json!(["string", "null"])
    );
    assert!(
        user["required"]
            .as_array()
            .expect("User required fields")
            .iter()
            .any(|field| field.as_str() == Some("last_seen_at"))
    );
    assert_eq!(
        user["properties"]["status"]["$ref"],
        "#/components/schemas/UserStatus"
    );
    assert_eq!(
        user["properties"]["login_type"]["$ref"],
        "#/components/schemas/LoginType"
    );
    assert_eq!(user["properties"]["is_service_account"]["type"], "boolean");
    assert_eq!(user["properties"]["organization_ids"]["type"], "array");
    assert_eq!(
        user["properties"]["roles"]["items"]["$ref"],
        "#/components/schemas/SlimRole"
    );

    let role = &schemas["SlimRole"];
    assert_eq!(
        role["properties"]["organization_id"]["type"],
        serde_json::json!(["string", "null"])
    );
    assert!(
        role["required"]
            .as_array()
            .expect("SlimRole required fields")
            .iter()
            .any(|field| field.as_str() == Some("organization_id"))
    );

    let login_types = schemas["LoginType"]["enum"]
        .as_array()
        .expect("LoginType enum");
    assert!(login_types.contains(&serde_json::json!("none")));
    assert!(login_types.contains(&serde_json::json!("unknown")));
    let statuses = schemas["UserStatus"]["enum"]
        .as_array()
        .expect("UserStatus enum");
    for status in ["active", "dormant", "suspended"] {
        assert!(statuses.contains(&serde_json::json!(status)));
    }
}

#[test]
fn page_params_generate_limit_and_after_query_parameters() {
    let value = serde_json::to_value(PageDoc::openapi()).expect("serialize OpenAPI");
    let parameters = value["paths"]["/pages"]["get"]["parameters"]
        .as_array()
        .expect("page parameters");
    assert_eq!(parameters.len(), 2);
    let limit = parameters
        .iter()
        .find(|parameter| parameter["name"] == "limit")
        .expect("limit parameter");
    let after = parameters
        .iter()
        .find(|parameter| parameter["name"] == "after")
        .expect("after parameter");
    for parameter in [limit, after] {
        assert_eq!(parameter["in"], "query");
        assert_eq!(parameter["required"], false);
    }
}

#[test]
fn shared_document_merges_with_route_schemas() {
    let mut document = RouteDoc::openapi();
    document.merge(ApiDoc::openapi());
    let value = serde_json::to_value(document).expect("serialize merged OpenAPI");
    let schemas = &value["components"]["schemas"];
    assert!(schemas.get("RouteOnly").is_some());
    assert!(schemas.get("CreateBuildRequest").is_some());
    assert!(
        value["components"]["securitySchemes"]
            .get("bearer_auth")
            .is_some()
    );
    assert!(
        value["components"]["securitySchemes"]
            .get("cookie_auth")
            .is_some()
    );
    assert_eq!(value["servers"][0]["url"], "/api/v1");
}

fn find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|nested| find_key(nested, key))),
        Value::Array(items) => items.iter().find_map(|nested| find_key(nested, key)),
        _ => None,
    }
}
