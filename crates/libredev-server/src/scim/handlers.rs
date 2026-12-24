//! HTTP handlers for the `/api/v1/scim/v2` surface.
//!
//! Every response — success or error — carries `application/scim+json`.
//! Bodies are parsed from raw [`bytes::Bytes`] with tolerant JSON parsing
//! so malformed input answers a spec-shaped `invalidSyntax` 400 instead of
//! axum's default plain-text rejection. Authentication already happened in
//! the `/scim` gate ([`super::scim_gate`]); handlers only need the raw
//! [`Parts`] for audit metadata.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use serde_json::{Map, Value};
use std::collections::HashMap;

use crate::AppState;

use super::error::ScimError;
use super::model::{self, SCHEMA_USER, list_response, user_resource_type, user_schema};
use super::service;
use super::{SCIM_CONTENT_TYPE, SCIM_MAX_RESULTS};

type ScimResult = Result<Response, ScimError>;

/// `GET /Users` — one directory page in the `ListResponse` envelope.
pub(crate) async fn list_users(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ScimResult {
    let params = service::parse_list_params(&params)?;
    let directory = service::resolve_directory(&state).await?;
    let (rows, total) = service::list_users(&state, &directory, &params).await?;
    let resources: Vec<Value> = rows.iter().map(service::resource).collect();
    // RFC 7644: an empty page reports startIndex 1 and itemsPerPage 0.
    let start_index = if resources.is_empty() {
        1
    } else {
        params.start_index
    };
    Ok(scim_json(
        StatusCode::OK,
        &list_response(resources, total, start_index),
    ))
}

/// `POST /Users` — create (201) or idempotently converge (200).
pub(crate) async fn create_user(
    State(state): State<AppState>,
    parts: axum::http::request::Parts,
    body: Bytes,
) -> ScimResult {
    let attributes = object_body(body).await?;
    let directory = service::resolve_directory(&state).await?;
    let (created, row) = service::create_user(&state, &parts, &directory, &attributes).await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(scim_json(status, &service::resource(&row)))
}

/// `GET /Users/{id}`.
pub(crate) async fn get_user(State(state): State<AppState>, Path(id): Path<String>) -> ScimResult {
    let directory = service::resolve_directory(&state).await?;
    let row = service::get_user(&state, &directory, &id).await?;
    Ok(scim_json(StatusCode::OK, &service::resource(&row)))
}

/// `PUT /Users/{id}` — full replace.
pub(crate) async fn replace_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    parts: axum::http::request::Parts,
    body: Bytes,
) -> ScimResult {
    let attributes = object_body(body).await?;
    let directory = service::resolve_directory(&state).await?;
    let row = service::replace_user(&state, &parts, &directory, &id, &attributes).await?;
    Ok(scim_json(StatusCode::OK, &service::resource(&row)))
}

/// `PATCH /Users/{id}` — `PatchOp` message; lifecycle `active` honored.
pub(crate) async fn patch_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    parts: axum::http::request::Parts,
    body: Bytes,
) -> ScimResult {
    let attributes = object_body(body).await?;
    let directory = service::resolve_directory(&state).await?;
    let row = service::patch_user(&state, &parts, &directory, &id, &attributes).await?;
    Ok(scim_json(StatusCode::OK, &service::resource(&row)))
}

/// `DELETE /Users/{id}` — deprovision (suspend + revoke), 204 on success.
pub(crate) async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    parts: axum::http::request::Parts,
) -> ScimResult {
    let directory = service::resolve_directory(&state).await?;
    service::delete_user(&state, &parts, &directory, &id).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------
// Static discovery documents (RFC 7644 sections 4, 6, 7)
// ---------------------------------------------------------------------------

/// `GET /ServiceProviderConfig`.
pub(crate) async fn service_provider_config() -> Response {
    scim_json(
        StatusCode::OK,
        &model::service_provider_config(SCIM_MAX_RESULTS),
    )
}

/// `GET /ResourceTypes` — the bare JSON array the spec prescribes.
pub(crate) async fn resource_types() -> Response {
    scim_json(StatusCode::OK, &Value::Array(vec![user_resource_type()]))
}

/// `GET /ResourceTypes/{name}` — only `User` exists here.
pub(crate) async fn resource_type(Path(name): Path<String>) -> ScimResult {
    if name.eq_ignore_ascii_case("User") {
        return Ok(scim_json(StatusCode::OK, &user_resource_type()));
    }
    Err(ScimError::not_found_path(&format!(
        "/api/v1/scim/v2/ResourceTypes/{name}"
    )))
}

/// `GET /Schemas` — the bare JSON array of schema documents.
pub(crate) async fn schemas() -> Response {
    scim_json(StatusCode::OK, &Value::Array(vec![user_schema()]))
}

/// `GET /Schemas/{id}` — only the core User schema is served.
pub(crate) async fn schema(Path(id): Path<String>) -> ScimResult {
    if id == SCHEMA_USER {
        return Ok(scim_json(StatusCode::OK, &user_schema()));
    }
    Err(ScimError::not_found_path(&format!(
        "/api/v1/scim/v2/Schemas/{id}"
    )))
}

/// `POST /Bulk` — declared unsupported in `ServiceProviderConfig`; the
/// answer follows RFC 7644 section 3.12 (spec 3.13 reserves this shape
/// for unimplemented features).
pub(crate) async fn bulk() -> ScimResult {
    Err(ScimError::invalid_syntax(
        "bulk operations are not supported by this service provider",
    ))
}

/// Anything else under `/scim` (including a mistyped `/v2` path): the
/// honest SCIM-shaped 404 so identity providers get JSON, not HTML.
pub(crate) async fn scim_fallback(uri: axum::http::Uri) -> ScimError {
    ScimError::not_found_path(uri.path())
}

// ---------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------

/// The success-shape SCIM response: JSON body under the `scim+json`
/// media type (RFC 7644 section 3.1).
fn scim_json(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static(SCIM_CONTENT_TYPE))],
        body.to_string(),
    )
        .into_response()
}

/// Parse a request body into a JSON object with spec-shaped failures.
async fn object_body(body: Bytes) -> Result<Map<String, Value>, ScimError> {
    if body.is_empty() {
        return Err(ScimError::invalid_syntax(
            "request body must be a JSON object",
        ));
    }
    let value: Value = serde_json::from_slice(&body).map_err(|error| {
        ScimError::invalid_syntax(format!("request body is not valid JSON: {error}"))
    })?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| ScimError::invalid_syntax("request body must be a JSON object"))
}
