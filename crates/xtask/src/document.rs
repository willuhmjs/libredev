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
        Req::Bytes => ("application/octet-stream", json!({ "format": "binary" })),
        Req::Obj(fields) => ("application/json", obj_to_value(fields)),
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
    if op.ok.code == "302" {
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
    responses.insert(code, response);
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
