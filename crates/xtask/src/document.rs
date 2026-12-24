//! `OpenAPI` document assembly: mounted surface + shared schemas, pruned to
//! what the mounted paths actually reference, normalized for byte-stable
//! output (spec 33 R2.2 determinism rules).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use utoipa::OpenApi;

use crate::surface::{self, Field, Op, QueryParam, Req, Res, Ty};

/// `OpenAPI` component references as emitted in the document.
const SCHEMA_REF: &str = "#/components/schemas/";
const RESPONSE_REF: &str = "#/components/responses/";

/// Security scheme names (spec 16): cookie session + bearer token.
const COOKIE_SCHEME: &str = libredev_types::openapi::COOKIE_SECURITY_SCHEME;
const BEARER_SCHEME: &str = libredev_types::openapi::BEARER_SECURITY_SCHEME;

/// Shared error responses (spec 17 section 2.1 envelope). Every operation
/// references this set, so the envelope schema is documented exactly once.
fn shared_responses() -> Value {
    let envelope = |description: &str| {
        json!({
            "description": description,
            "content": {
                "application/json": { "$ref": format!("{SCHEMA_REF}ApiError") }
            }
        })
    };
    json!({
        "BadRequest": envelope("Malformed request or failed validation (VALIDATION_FAILED)"),
        "Unauthorized": envelope("No valid session or bearer token (UNAUTHENTICATED)"),
        "Forbidden": envelope("Authenticated but not permitted (FORBIDDEN)"),
        "NotFound": envelope("Unknown id, or existence hidden (NOT_FOUND)"),
        "TooManyRequests": envelope("Caller exceeded the rate limit (RATE_LIMITED)"),
        "ServiceUnavailable": envelope("A required backend is not connected (UNAVAILABLE)"),
    })
}

/// Responses every operation lists: shared envelopes plus the default.
fn operation_error_responses() -> Value {
    json!({
        "400": { "$ref": format!("{RESPONSE_REF}BadRequest") },
        "401": { "$ref": format!("{RESPONSE_REF}Unauthorized") },
        "403": { "$ref": format!("{RESPONSE_REF}Forbidden") },
        "404": { "$ref": format!("{RESPONSE_REF}NotFound") },
        "429": { "$ref": format!("{RESPONSE_REF}TooManyRequests") },
        "503": { "$ref": format!("{RESPONSE_REF}ServiceUnavailable") },
        "default": { "$ref": format!("{RESPONSE_REF}ServiceUnavailable") },
    })
}

fn ty_to_value(ty: Ty) -> Value {
    match ty {
        Ty::Str => json!({ "type": "string" }),
        Ty::Int => json!({ "type": "integer" }),
        Ty::Bool => json!({ "type": "boolean" }),
        Ty::Any => json!({}),
        Ty::ArrStr => json!({ "type": "array", "items": { "type": "string" } }),
        Ty::ArrAny => json!({ "type": "array", "items": {} }),
        Ty::Enum(values) => json!({ "type": "string", "enum": values }),
        Ty::Binary => json!({ "type": "string", "format": "binary" }),
        Ty::Ref(name) => json!({ "$ref": format!("{SCHEMA_REF}{name}") }),
        Ty::Arr(item) => json!({ "type": "array", "items": res_to_value(item) }),
    }
}

fn obj_to_value(fields: &[Field]) -> Value {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();
    for field in fields {
        properties.insert(field.name.to_owned(), ty_to_value(field.ty));
        if field.required {
            required.push(json!(field.name));
        }
    }
    let mut obj = serde_json::Map::new();
    obj.insert("type".to_owned(), json!("object"));
    obj.insert("properties".to_owned(), Value::Object(properties));
    if !required.is_empty() {
        obj.insert("required".to_owned(), json!(required));
    }
    obj.insert("additionalProperties".to_owned(), json!(true));
    Value::Object(obj)
}

fn res_to_value(res: &Res) -> Value {
    match res {
        Res::Ref(name) => json!({ "$ref": format!("{SCHEMA_REF}{name}") }),
        Res::Freeform => json!({ "type": "object", "additionalProperties": true }),
        Res::Obj(fields) => obj_to_value(fields),
        Res::Arr(item) => json!({ "type": "array", "items": res_to_value(item) }),
        Res::Sse(item) => res_to_value(item),
        Res::Page(item) => json!({
            "type": "object",
            "required": ["items", "next_cursor"],
            "properties": {
                "items": { "type": "array", "items": res_to_value(item) },
                "next_cursor": { "type": ["string", "null"] }
            },
            "additionalProperties": false
        }),
    }
}

fn req_to_body_value(req: &Req) -> Option<Value> {
    let (content_type, schema) = match req {
        Req::None => return None,
        Req::Ref(name) => (
            "application/json",
            json!({ "$ref": format!("{SCHEMA_REF}{name}") }),
        ),
        Req::Freeform => (
            "application/json",
            json!({ "type": "object", "additionalProperties": true }),
        ),
        Req::Multipart(fields) => ("multipart/form-data", obj_to_value(fields)),
        Req::Obj(fields) => ("application/json", obj_to_value(fields)),
        Req::ObjStrict(fields) => {
            let mut schema = obj_to_value(fields);
            schema["additionalProperties"] = json!(false);
            ("application/json", schema)
        }
    };
    Some(json!({
        "required": true,
        "content": { content_type: schema }
    }))
}

/// The `{param}` names inside a route path, in order of appearance.
fn path_params(path: &str) -> Vec<String> {
    let mut params = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let tail = &rest[open + 1..];
        let Some(close) = tail.find('}') else { break };
        params.push(tail[..close].to_owned());
        rest = &tail[close + 1..];
    }
    params
}

/// Deterministic operation id: `getAgentsAgentIdApps`-style, derived purely
/// from the method and path so regeneration can never drift by hand edits.
fn operation_id(method: &str, path: &str) -> String {
    let mut id = String::from(method);
    let mut capitalize = false;
    for ch in path.chars() {
        match ch {
            '/' | '-' | '_' | '{' | '}' => capitalize = true,
            _ => {
                if capitalize {
                    id.extend(ch.to_uppercase());
                    capitalize = false;
                } else {
                    id.push(ch);
                }
            }
        }
    }
    id
}

fn tag_for(path: &str) -> &str {
    let first = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("system");
    if first.is_empty() { "system" } else { first }
}

fn parameter_list(op: &Op) -> Vec<Value> {
    let mut params: Vec<Value> = path_params(op.path)
        .into_iter()
        .map(|name| {
            json!({
                "name": name,
                "in": "path",
                "required": true,
                "description": "Path parameter (id or name as accepted by the route)",
                "schema": { "type": "string" }
            })
        })
        .collect();
    params.extend(op.query.iter().map(|QueryParam { name, required }| {
        json!({
            "name": name,
            "in": "query",
            "required": required,
            "schema": { "type": "string" }
        })
    }));
    params
}

/// Success response object for one operation: JSON body, SSE stream, WS
/// upgrade, redirect, empty 204, or the text/binary specials.
fn success_response(op: &Op) -> (String, Value) {
    let code = op.ok.code.to_owned();
    if op.ok.code == "101" {
        return (
            code,
            json!({ "description": "WebSocket upgrade (message frames are out of schema scope)" }),
        );
    }
    if op.ok.code == "302" || op.ok.code == "307" {
        return (
            code,
            json!({ "description": "Redirect to the target origin" }),
        );
    }
    match op.ok.body {
        Some(Res::Ref("JobLog")) if op.path == "/builds/{buildId}/logs" && op.method == "get" => (
            code,
            json!({
                "description": "Event stream of JobLog JSON payloads",
                "content": { "text/event-stream": res_to_value(&Res::Ref("JobLog")) }
            }),
        ),
        Some(Res::Sse(item)) => (
            code,
            json!({
                "description": "Event stream of JSON payloads",
                "content": { "text/event-stream": res_to_value(item) }
            }),
        ),
        Some(res) => (
            code,
            json!({
                "description": "Success",
                "content": { "application/json": res_to_value(&res) }
            }),
        ),
        None if op.ok.code == "204" || op.ok.code == "2XX" => {
            (code, json!({ "description": "Success, no body" }))
        }
        None => {
            // Text/binary successes (example archive download, latency probe).
            let content_type = if op.path.ends_with("/archive") {
                "application/octet-stream"
            } else {
                "text/plain"
            };
            (
                code,
                json!({
                    "description": "Success",
                    "content": { content_type: { "format": "binary" } }
                }),
            )
        }
    }
}

fn operation_value(op: &Op) -> Value {
    let mut responses = serde_json::Map::new();
    let (code, response) = success_response(op);
    responses.insert(code, response.clone());
    if let Some(alt) = op.ok.alt {
        responses.insert(alt.to_owned(), response);
    }
    if let Some(errors) = operation_error_responses().as_object() {
        for (code, reference) in errors {
            responses.insert(code.clone(), reference.clone());
        }
    }
    let mut value = json!({
        "operationId": operation_id(op.method, op.path),
        "summary": op.summary,
        "tags": [tag_for(op.path)],
        "responses": Value::Object(responses),
    });
    let params = parameter_list(op);
    if !params.is_empty() {
        value["parameters"] = json!(params);
    }
    if let Some(body) = req_to_body_value(&op.req) {
        value["requestBody"] = body;
    }
    if !op.public {
        let mut cookie = serde_json::Map::new();
        cookie.insert(COOKIE_SCHEME.to_owned(), json!([]));
        let mut bearer = serde_json::Map::new();
        bearer.insert(BEARER_SCHEME.to_owned(), json!([]));
        value["security"] = json!([Value::Object(cookie), Value::Object(bearer)]);
    }
    value
}

fn build_paths() -> Value {
    let mut paths: BTreeMap<&str, serde_json::Map<String, Value>> = BTreeMap::new();
    for op in surface::OPS {
        paths
            .entry(op.path)
            .or_default()
            .insert(op.method.to_owned(), operation_value(op));
    }
    let mut out = serde_json::Map::new();
    for (path, item) in paths {
        out.insert(path.to_owned(), Value::Object(item));
    }
    Value::Object(out)
}

/// Registered write DTOs whose mounted parser carries
/// `deny_unknown_fields` (strict create/dry-run bodies, builder compose,
/// and the ACL mutation — parsers verified in `templates/handlers.rs`,
/// `templates/control.rs`, `templates/builder.rs`, and `acl.rs`). utoipa 6
/// cannot emit `additionalProperties: false` at struct level, so the
/// surface generator closes exactly these components; response DTOs stay
/// tolerant.
const STRICT_WRITE_SCHEMAS: &[&str] = &[
    "CreateTemplateVersionRequest",
    "CreateTemplateVersionDryRunRequest",
    "TemplateBuilderComposeRequest",
    "TemplatePermissionMutation",
    // `backfill::notifications::SetRowReadRequest` (the mounted
    // `PUT /notifications/inbox/{id}/read` parser) carries
    // `deny_unknown_fields`; `MarkInboxRead` is its registered twin.
    // `ReconciliationRequest` deliberately stays tolerant: the mounted
    // parser IS the DTO and it has no `deny_unknown_fields`.
    "MarkInboxRead",
    // Coder Agents provider slice: the mounted parsers ARE these registered
    // DTOs and all three carry `deny_unknown_fields`
    // (`coder_agents/routes.rs` handlers).
    "CreateAiProvider",
    "UpdateAiProvider",
    "CredentialWrite",
];

/// Stamp `additionalProperties: false` onto the strict write DTOs.
fn mark_strict_write_schemas(document: &mut Value) {
    let Some(schemas) = document
        .get_mut("components")
        .and_then(Value::as_object_mut)
        .and_then(|components| components.get_mut("schemas"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    for name in STRICT_WRITE_SCHEMAS {
        if let Some(schema) = schemas.get_mut(*name).and_then(Value::as_object_mut) {
            schema.insert("additionalProperties".to_owned(), json!(false));
        }
    }
}

/// Collect `#/components/...` references reachable from a JSON subtree.
fn collect_refs(value: &Value, found: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get("$ref")
                && (reference.starts_with(SCHEMA_REF) || reference.starts_with(RESPONSE_REF))
            {
                found.insert(reference.clone());
            }
            for nested in map.values() {
                collect_refs(nested, found);
            }
        }
        Value::Array(items) => {
            for nested in items {
                collect_refs(nested, found);
            }
        }
        _ => {}
    }
}

fn component_map(
    components: &serde_json::Map<String, Value>,
    key: &str,
) -> BTreeMap<String, Value> {
    components
        .get(key)
        .and_then(Value::as_object)
        .map_or_default(|map| {
            map.iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        })
}

/// Prune `components.schemas` to the transitive closure of what `paths`
/// references. Dormant DTOs registered for other surfaces (quota, prebuild,
/// vault, ...) never reach the snapshot (spec 33 generated-output rule).
fn prune_components(document: &mut Value) {
    let Some(components) = document.get("components").and_then(Value::as_object) else {
        return;
    };
    let schemas = component_map(components, "schemas");
    let responses = component_map(components, "responses");
    let paths = document.get("paths").cloned().unwrap_or(Value::Null);

    let mut pending = BTreeSet::new();
    collect_refs(&paths, &mut pending);
    let mut kept_responses: BTreeSet<String> = BTreeSet::new();
    let mut kept_schemas: BTreeSet<String> = BTreeSet::new();
    while let Some(reference) = pending.pop_first() {
        if let Some(name) = reference.strip_prefix(RESPONSE_REF) {
            if !kept_responses.insert(name.to_owned()) {
                continue;
            }
            if let Some(value) = responses.get(name) {
                collect_refs(value, &mut pending);
            }
        } else if let Some(name) = reference.strip_prefix(SCHEMA_REF) {
            if !kept_schemas.insert(name.to_owned()) {
                continue;
            }
            if let Some(value) = schemas.get(name) {
                collect_refs(value, &mut pending);
            }
        }
    }

    let pruned_schemas: serde_json::Map<String, Value> = schemas
        .iter()
        .filter(|(name, _)| kept_schemas.contains(name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let pruned_responses: serde_json::Map<String, Value> = responses
        .iter()
        .filter(|(name, _)| kept_responses.contains(name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let components = document
        .get_mut("components")
        .and_then(Value::as_object_mut)
        .expect("components object");
    components.insert("schemas".to_owned(), Value::Object(pruned_schemas));
    components.insert("responses".to_owned(), Value::Object(pruned_responses));
}

/// Recursively sort every object's keys so the serialized bytes depend only
/// on the input data, never on map iteration order.
fn sort_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let entries: Vec<(String, Value)> =
                map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            map.clear();
            for (key, mut nested) in entries {
                sort_keys(&mut nested);
                map.insert(key, nested);
            }
        }
        Value::Array(items) => {
            for nested in items {
                sort_keys(nested);
            }
        }
        _ => {}
    }
}

/// Build the full deterministic snapshot document.
#[must_use]
pub fn build_document() -> Value {
    let mut document = serde_json::to_value(libredev_types::openapi::ApiDoc::openapi())
        .expect("serialize ApiDoc components");
    assert_eq!(
        document.get("openapi").and_then(Value::as_str),
        Some("3.1.0"),
        "utoipa must emit OpenAPI 3.1 (spec 16 section 2.1)"
    );
    mark_strict_write_schemas(&mut document);
    document["info"] = json!({
        "title": "libredev control plane API",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Wire contract for the libredev control plane. Generated from the mounted router by `cargo run -p xtask -- openapi --write`; describes mounted behavior only."
    });
    document
        .as_object_mut()
        .expect("document object")
        .entry("components")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("components object")
        .insert("responses".to_owned(), shared_responses());
    document["paths"] = build_paths();
    prune_components(&mut document);
    sort_keys(&mut document);
    document
}

/// The exact committed bytes for the snapshot.
#[must_use]
pub fn render() -> String {
    let document = build_document();
    let mut text = serde_json::to_string_pretty(&document).expect("serialize document");
    text.push('\n');
    text
}

/// Snapshot statistics for the write/check output.
#[must_use]
pub fn stats() -> (usize, usize, usize) {
    let document = build_document();
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    let operations = document
        .get("paths")
        .and_then(Value::as_object)
        .map_or_default(|paths| {
            paths
                .values()
                .filter_map(Value::as_object)
                .map(serde_json::Map::len)
                .sum::<usize>()
        });
    let schemas = document
        .get("components")
        .and_then(|components| components.get("schemas"))
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    (paths, operations, schemas)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(method: &str, path: &'static str) -> &'static Op {
        surface::OPS
            .iter()
            .find(|candidate| candidate.method == method && candidate.path == path)
            .unwrap_or_else(|| panic!("surface table is missing the {method} {path} row"))
    }

    fn ok_schema(method: &str, path: &'static str) -> Value {
        let (_, response) = success_response(op(method, path));
        response["content"]["application/json"].clone()
    }

    /// The closed-enum field type renders exactly the listed wire spellings
    /// and nothing else (the batch-import format is the pinning use).
    #[test]
    fn closed_wire_enum_renders_exact_spellings() {
        assert_eq!(
            ty_to_value(Ty::Enum(&["env", "json", "yaml"])),
            json!({"type": "string", "enum": ["env", "json", "yaml"]})
        );
    }

    /// `POST /users/{user}/secrets/batch`: the request documents the closed
    /// `format` enum the mounted parser accepts (the registered DTO's schema
    /// carries the serde-other fallback and would over-claim `unknown`).
    #[test]
    fn batch_import_documents_the_closed_format_enum() {
        let body = req_to_body_value(&op("post", "/users/{user}/secrets/batch").req)
            .expect("the batch import takes a JSON body");
        let schema = &body["content"]["application/json"];
        assert_eq!(
            schema["properties"]["format"],
            json!({"type": "string", "enum": ["env", "json", "yaml"]})
        );
        assert_eq!(schema["properties"]["content"], json!({"type": "string"}));
        assert_eq!(schema["required"], json!(["format", "content"]));
    }

    /// Envelope rows must reference the registered DTOs, so regeneration
    /// emits `Group`/`OrganizationMember`/`User` instead of free-form rows.
    #[test]
    fn member_and_group_rows_reference_registered_dto_schemas() {
        let group_array = json!({"type": "array", "items": {"$ref": "#/components/schemas/Group"}});
        let member_array =
            json!({"type": "array", "items": {"$ref": "#/components/schemas/OrganizationMember"}});
        let user_array = json!({"type": "array", "items": {"$ref": "#/components/schemas/User"}});
        let group_ref = json!({"$ref": "#/components/schemas/Group"});
        let cases = [
            (
                "get",
                "/organizations/{organization}/members",
                json!({"members": member_array}),
            ),
            (
                "get",
                "/organizations/{organization}/groups",
                json!({"groups": group_array}),
            ),
            ("get", "/groups", json!({"groups": group_array})),
        ];
        for (method, path, expected_shape) in cases {
            let schema = ok_schema(method, path);
            for (key, expected) in expected_shape.as_object().expect("object shape") {
                assert_eq!(
                    schema["properties"][key], *expected,
                    "{method} {path} field {key}"
                );
            }
        }
        assert_eq!(ok_schema("get", "/groups/{group}"), group_ref);
        assert_eq!(ok_schema("patch", "/groups/{group}"), group_ref);
        assert_eq!(
            ok_schema("post", "/organizations/{organization}/groups"),
            group_ref
        );
        assert_eq!(
            ok_schema("get", "/groups/{group}/members")["properties"]["users"],
            user_array
        );
        assert_eq!(
            ok_schema("put", "/groups/{group}/members")["properties"]["users"],
            user_array
        );
        // The membership body references the registered request DTO.
        let body = req_to_body_value(&op("put", "/groups/{group}/members").req)
            .expect("the membership replacement takes a JSON body");
        assert_eq!(
            body["content"]["application/json"],
            json!({"$ref": "#/components/schemas/GroupMembersRequest"})
        );
    }

    /// The former `USER` free-form rows are the mounted backfill projection:
    /// single-user reads/updates use `User`, and the directory uses the same
    /// item schema inside the cursor envelope.
    #[test]
    fn user_rows_reference_registered_dto_and_page_envelope() {
        let user_ref = json!({"$ref": format!("{SCHEMA_REF}User")});
        for (method, path) in [
            ("get", "/users/me"),
            ("patch", "/users/me"),
            ("get", "/users/{user}"),
        ] {
            assert_eq!(ok_schema(method, path), user_ref, "{method} {path}");
        }

        let page = ok_schema("get", "/users");
        assert_eq!(page["type"], "object");
        assert_eq!(page["required"], json!(["items", "next_cursor"]));
        assert_eq!(
            page["properties"]["items"],
            json!({"type": "array", "items": user_ref})
        );
        assert_eq!(
            page["properties"]["next_cursor"],
            json!({"type": ["string", "null"]})
        );
        assert_eq!(page["additionalProperties"], false);

        let document = build_document();
        let schemas = document["components"]["schemas"]
            .as_object()
            .expect("rendered document carries components");
        for name in ["User", "LoginType", "SlimRole", "UserStatus"] {
            assert!(
                schemas.contains_key(name),
                "{name} was pruned despite the user rows referencing it"
            );
        }
    }

    /// Pruning keeps exactly what the mounted paths reference: the DTOs the
    /// member/group rows now name survive into the rendered document.
    #[test]
    fn built_document_retains_the_referenced_dto_schemas() {
        let document = build_document();
        let schemas = document["components"]["schemas"]
            .as_object()
            .expect("rendered document carries components");
        for name in [
            "Group",
            "OrganizationMember",
            "User",
            "GroupMembersRequest",
            "AddOrganizationMember",
            "Template",
            "TemplateList",
            "TemplateVersion",
            "TemplateVersionList",
            "TemplateVersionParameter",
            "TemplateVersionSource",
            "TemplateVariable",
            "TemplateFileUpload",
            "CreateTemplateVersionRequest",
            "CreateTemplateVersionDryRunRequest",
            "TemplateDryRunJob",
            "MatchedProvisioners",
            "TemplateExample",
            "TemplateExampleList",
            "TemplateBuilderBasesResponse",
            "TemplateBuilderModulesResponse",
            "TemplateBuilderComposeRequest",
            "TemplateBuilderComposeResponse",
            "EvaluateParametersRequest",
            "EvaluateParametersResponse",
            "TemplatePermissionsView",
            "TemplatePermissionGrant",
            "TemplatePermissionMutation",
            "TemplateScheduleView",
            "UpdateTemplateScheduleRequest",
            "MarkInboxReadResponse",
            "SetInboxReadResponse",
            "MarkInboxRead",
            "PresetInvalidationView",
            "ReconciliationView",
            "ReconciliationRequest",
            "DeploymentStats",
            "WorkspaceDeploymentStats",
            "WorkspaceConnectionLatencyMs",
            "SessionCountDeploymentStats",
            "SessionCountApp",
            "SshConfigResponse",
            "TokenConfig",
            "AvailableWorkspaceOwners",
            "UserRef",
            "AiProvider",
            "AiProviderType",
            "AiProviderModel",
            "AiProviderCredentialSummary",
            "UserAiProviderCredentialSummary",
            "CredentialKind",
            "CoderAgentPage_AiProvider",
            "CoderAgentPage_UserAiProviderCredentialSummary",
            "CreateAiProvider",
            "UpdateAiProvider",
            "CredentialWrite",
        ] {
            assert!(
                schemas.contains_key(name),
                "{name} was pruned despite being referenced"
            );
        }
    }

    /// `POST /files` is multipart-only on the mounted handler: the request
    /// documents a `file` binary part (not a raw body), and both success
    /// codes — 201 first insert, 200 identical re-upload — carry the same
    /// `TemplateFileUpload` receipt.
    #[test]
    fn file_upload_documents_multipart_and_both_receipt_codes() {
        let op = op("post", "/files");
        let body = req_to_body_value(&op.req).expect("the upload takes a body");
        assert_eq!(
            body["content"]["multipart/form-data"]["properties"]["file"],
            json!({"type": "string", "format": "binary"})
        );
        assert_eq!(
            body["content"]["multipart/form-data"]["required"],
            json!(["file"])
        );
        assert!(
            body["content"].get("application/octet-stream").is_none(),
            "the raw-body media type must be gone"
        );
        let (_, response) = success_response(op);
        assert_eq!(
            response["content"]["application/json"],
            json!({"$ref": format!("{SCHEMA_REF}TemplateFileUpload")})
        );
        assert_eq!(op.ok.alt, Some("200"));
        let mut responses = serde_json::Map::new();
        let (code, success) = success_response(op);
        responses.insert(code, success.clone());
        if let Some(alt) = op.ok.alt {
            responses.insert(alt.to_owned(), success);
        }
        assert_eq!(responses["201"], responses["200"]);
    }

    /// The strict create/activate/archive bodies reject unknown keys on
    /// the wire (`deny_unknown_fields`), so every rendered write schema
    /// for them says `additionalProperties: false` — inline rows via
    /// `Req::ObjStrict`, registered DTOs via the generator's strict map.
    #[test]
    fn wave_rows_reference_registered_dto_schemas() {
        let inbox = json!({"$ref": "#/components/schemas/MarkInboxReadResponse"});
        for (method, path) in [
            ("post", "/notifications/read"),
            ("put", "/notifications/read"),
            ("put", "/notifications/inbox/read-all"),
        ] {
            assert_eq!(ok_schema(method, path), inbox, "{method} {path}");
        }
        assert_eq!(
            ok_schema("put", "/notifications/inbox/{id}/read"),
            json!({"$ref": "#/components/schemas/SetInboxReadResponse"})
        );
        assert_eq!(
            req_to_body_value(&op("put", "/notifications/inbox/{id}/read").req).expect("body")["content"]
                ["application/json"],
            json!({"$ref": "#/components/schemas/MarkInboxRead"})
        );
        assert_eq!(
            ok_schema(
                "post",
                "/templates/{template_id}/presets/{preset_id}/invalidate"
            ),
            json!({"$ref": "#/components/schemas/PresetInvalidationView"})
        );
        for method in ["get", "put"] {
            assert_eq!(
                ok_schema(method, "/prebuilds/reconciliation"),
                json!({"$ref": "#/components/schemas/ReconciliationView"}),
                "{method} /prebuilds/reconciliation"
            );
        }
        assert_eq!(
            req_to_body_value(&op("put", "/prebuilds/reconciliation").req).expect("body")["content"]
                ["application/json"],
            json!({"$ref": "#/components/schemas/ReconciliationRequest"})
        );
        assert_eq!(
            ok_schema("get", "/deployment/stats"),
            json!({"$ref": "#/components/schemas/DeploymentStats"})
        );
        assert_eq!(
            ok_schema("get", "/deployment/ssh"),
            json!({"$ref": "#/components/schemas/SshConfigResponse"})
        );
        assert_eq!(
            ok_schema("get", "/tokens/config"),
            json!({"$ref": "#/components/schemas/TokenConfig"})
        );
    }

    #[test]
    fn delegated_creation_rows_reference_registered_dto_schemas() {
        assert_eq!(
            ok_schema("post", "/users/{user}/workspaces"),
            json!({"$ref": "#/components/schemas/Workspace"}),
            "the server WorkspaceView matches the Workspace DTO field-for-field"
        );
        assert_eq!(
            req_to_body_value(&op("post", "/users/{user}/workspaces").req).expect("body")["content"]
                ["application/json"],
            json!({"$ref": "#/components/schemas/CreateWorkspaceRequest"}),
            "delegated create reuses the unchanged self-service body"
        );
        assert_eq!(
            ok_schema("get", "/templates/{template_id}/available-owners"),
            json!({"$ref": "#/components/schemas/AvailableWorkspaceOwners"})
        );
    }

    #[test]
    fn coder_agents_provider_rows_reference_registered_dto_schemas() {
        let provider = json!({"$ref": "#/components/schemas/AiProvider"});
        let org_credential = json!({"$ref": "#/components/schemas/AiProviderCredentialSummary"});
        let personal = json!({"$ref": "#/components/schemas/UserAiProviderCredentialSummary"});
        assert_eq!(
            ok_schema("get", "/coder-agents/v1/ai/providers"),
            json!({"$ref": "#/components/schemas/CoderAgentPage_AiProvider"})
        );
        assert!(
            op("get", "/coder-agents/v1/ai/providers")
                .query
                .iter()
                .any(|param| param.name == "organization_id" && param.required),
            "the collection requires an explicit organization id"
        );
        assert_eq!(
            req_to_body_value(&op("post", "/coder-agents/v1/ai/providers").req).expect("body")["content"]
                ["application/json"],
            json!({"$ref": "#/components/schemas/CreateAiProvider"})
        );
        assert_eq!(ok_schema("post", "/coder-agents/v1/ai/providers"), provider);
        let one = "/coder-agents/v1/ai/providers/{provider_id}";
        assert_eq!(ok_schema("get", one), provider);
        assert_eq!(ok_schema("patch", one), provider);
        assert_eq!(ok_schema("delete", one), provider);
        let cred = "/coder-agents/v1/ai/providers/{provider_id}/credentials";
        let cred_one = "/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}";
        assert_eq!(ok_schema("post", cred), org_credential);
        assert_eq!(ok_schema("put", cred_one), org_credential);
        assert_eq!(ok_schema("delete", cred_one), org_credential);
        let write = json!({"$ref": "#/components/schemas/CredentialWrite"});
        for (method, path) in [
            ("post", cred),
            ("put", cred_one),
            ("put", "/me/ai-provider-credentials/{provider_id}"),
        ] {
            assert_eq!(
                req_to_body_value(&op(method, path).req).expect("body")["content"]["application/json"],
                write,
                "{method} {path}"
            );
        }
        assert_eq!(
            ok_schema("get", "/me/ai-provider-credentials"),
            json!({
                "$ref": "#/components/schemas/CoderAgentPage_UserAiProviderCredentialSummary"
            })
        );
        let personal_put = op("put", "/me/ai-provider-credentials/{provider_id}");
        assert_eq!(personal_put.ok.code, "201");
        assert_eq!(personal_put.ok.alt, Some("200"));
        assert_eq!(
            ok_schema("put", "/me/ai-provider-credentials/{provider_id}"),
            personal
        );
        assert_eq!(
            ok_schema("delete", "/me/ai-provider-credentials/{provider_id}"),
            personal
        );
        // Secret discipline: the only credential body keeps `secret`
        // write-only; no contract surface can return it.
        let document = build_document();
        let secret = &document["components"]["schemas"]["CredentialWrite"]["properties"]["secret"];
        assert_eq!(secret["writeOnly"], json!(true));
        assert_eq!(secret["type"], json!("string"));
    }

    #[test]
    fn strict_write_bodies_close_additional_properties() {
        for (method, path) in [
            ("post", "/templates"),
            ("put", "/templates/{template_id}/versions/active"),
            ("patch", "/templates/{template_id}/versions/{version_id}"),
        ] {
            let body = req_to_body_value(&op(method, path).req).expect("these writes take a body");
            assert_eq!(
                body["content"]["application/json"]["additionalProperties"],
                json!(false),
                "{method} {path} must refuse unknown keys like the handler does"
            );
        }
        let document = build_document();
        for name in [
            "CreateTemplateVersionRequest",
            "CreateTemplateVersionDryRunRequest",
            "TemplateBuilderComposeRequest",
            "TemplatePermissionMutation",
            "MarkInboxRead",
            "CreateAiProvider",
            "UpdateAiProvider",
            "CredentialWrite",
        ] {
            assert_eq!(
                document["components"]["schemas"][name]["additionalProperties"],
                json!(false),
                "{name} mirrors a deny_unknown_fields parser"
            );
        }
    }

    /// Wire honesty of the promoted template schemas: the PATCH body no
    /// longer advertises the unsupported `require_active_version` mode,
    /// the write sharing enum excludes the decode-only `unknown`
    /// fallback, the response side keeps `unknown` for tolerance, and
    /// `Template.default_ttl_ms` is a required non-null integer.
    #[test]
    fn template_write_schemas_stay_wire_honest() {
        let document = build_document();
        let schemas = &document["components"]["schemas"];
        let update = schemas["UpdateTemplateRequest"]["properties"]
            .as_object()
            .expect("PATCH body renders properties");
        assert!(
            update.get("require_active_version").is_none(),
            "the lifecycle PATCH refuses this mode; the contract must not offer it"
        );
        let level = &update["max_port_share_level"]["oneOf"];
        assert_eq!(
            level[0]["enum"],
            json!(["owner", "authenticated", "organization", "public"])
        );
        assert_eq!(level[1], json!({"type": "null"}));
        assert!(
            schemas["AppSharingLevel"]["enum"]
                .as_array()
                .expect("response enum")
                .iter()
                .any(|value| value == "unknown"),
            "response decoding keeps the tolerant fallback"
        );
        let template = &schemas["Template"];
        assert!(
            template["required"]
                .as_array()
                .expect("Template has required keys")
                .iter()
                .any(|value| value == "default_ttl_ms"),
            "the mounted record always emits the TTL key"
        );
        assert_eq!(
            template["properties"]["default_ttl_ms"]["type"],
            json!("integer")
        );
    }
}
