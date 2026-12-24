//! `GET`/`POST /api/v1/authorization/check` (spec 02 "RBAC helper":
//! replaces Coder's `authcheck`; used by the UI and, later, agents).
//!
//! The endpoint answers a question about the authenticated caller; it is
//! never an access path, so denials answer `200 { allow: false }` with a
//! coarse reason code instead of 403. Detailed denial context goes to
//! structured logs only (spec 03).
//!
//! Response reason codes: `granted`, `not_permitted` (no grant at any
//! level), `explicit_deny` (a deny grant decided), `scope_denied` (token
//! scope intersection), `resource_unavailable` (the id could not be resolved
//! to owner/org facts, which includes "no probe wired for that type" and
//! "row does not exist": existence never leaks either way).

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::rejection::{JsonRejection, QueryRejection},
    extract::{Query, State},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{
        engine::Decision,
        model::{Action, Resource},
        probe::ResourceProbe,
        resolve::Authz,
    },
};

/// `POST` body: `{ "action", "resource_type", "resource_id"? }`.
#[derive(Debug, Clone, Deserialize)]
pub struct CheckRequest {
    pub action: String,
    pub resource_type: String,
    #[serde(default)]
    pub resource_id: Option<String>,
}

/// `GET` query twin of [`CheckRequest`].
#[derive(Debug, Clone, Deserialize)]
pub struct CheckQuery {
    pub action: String,
    pub resource_type: String,
    #[serde(default)]
    pub resource_id: Option<String>,
}

/// Shared response: `{ "allow", "reason" }`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckResponse {
    pub allow: bool,
    pub reason: &'static str,
}

impl CheckResponse {
    #[must_use]
    pub fn denial(reason: &'static str) -> Self {
        Self {
            allow: false,
            reason,
        }
    }
}

fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid authorization check.")
            .with_validation(field, detail),
    )
}

/// `POST /api/v1/authorization/check`.
///
/// # Errors
///
/// Returns 401 unauthenticated, 400 on an unknown action or malformed
/// fields. Denials are 200 answers, not errors.
pub async fn post_check(
    State(state): State<AppState>,
    auth: AuthContext,
    probe: Option<Extension<Arc<dyn ResourceProbe>>>,
    body: Result<Json<CheckRequest>, JsonRejection>,
) -> ApiResult<Json<CheckResponse>> {
    let Json(request) = body.map_err(|_| validation("body", "expected a JSON check request"))?;
    check(
        &state,
        &auth,
        probe.as_deref(),
        &request.action,
        &request.resource_type,
        request.resource_id.as_deref(),
    )
    .await
    .map(Json)
}

/// `GET /api/v1/authorization/check?action=...&resource_type=...&resource_id=...`.
///
/// # Errors
///
/// Same contract as [`post_check`].
pub async fn get_check(
    State(state): State<AppState>,
    auth: AuthContext,
    probe: Option<Extension<Arc<dyn ResourceProbe>>>,
    query: Result<Query<CheckQuery>, QueryRejection>,
) -> ApiResult<Json<CheckResponse>> {
    let Query(query) =
        query.map_err(|_| validation("query", "expected action and resource_type"))?;
    check(
        &state,
        &auth,
        probe.as_deref(),
        &query.action,
        &query.resource_type,
        query.resource_id.as_deref(),
    )
    .await
    .map(Json)
}

async fn check(
    state: &AppState,
    auth: &AuthContext,
    probe: Option<&Arc<dyn ResourceProbe>>,
    action: &str,
    resource_type: &str,
    resource_id: Option<&str>,
) -> ApiResult<CheckResponse> {
    let Ok(action) = action.parse::<Action>() else {
        return Err(validation("action", "unknown action"));
    };
    let resource_type = resource_type.trim().to_lowercase();
    if resource_type.is_empty() {
        return Err(validation("resource_type", "must not be empty"));
    }
    let resource_id = match resource_id {
        Some(raw) => Some(
            Uuid::parse_str(raw.trim())
                .map_err(|_| validation("resource_id", "expected a UUID"))?,
        ),
        None => None,
    };

    let mut resolved = Authz::from_state(state)
        .resolve_user(
            auth.user.id,
            auth.user.role == crate::authn::store::Role::Owner,
        )
        .await
        .map_err(super::resolve::ResolveError::into_api_error)?;
    // Same intersection as the request guard: an allow-listed PAT answering a
    // check about its own reach must see the scope refuse outside the list.
    resolved.actor.scope = auth.authorization_scope();

    // Without an id this is a type-set / "any org" check (UI gating:
    // "may I do this somewhere?"). With an id, fetch-then-authorize needs
    // owner/org facts; no facts means no allow (fail closed).
    let resource = match (resource_id, probe) {
        (None, _) => Resource::new(resource_type).in_any_org(),
        (Some(id), Some(probe)) => match probe.probe(&resource_type, id).await {
            Ok(Some(facts)) => {
                let mut resource = Resource::new(resource_type).with_id(id).with_acl(facts.acl);
                if let Some(owner) = facts.owner {
                    resource = resource.with_owner(owner);
                }
                if let Some(organization) = facts.organization {
                    resource = resource.in_org(organization);
                }
                resource
            }
            Ok(None) => return Ok(CheckResponse::denial("resource_unavailable")),
            Err(error) => {
                tracing::warn!(%error, resource_type, %id, "authorization probe failed");
                return Ok(CheckResponse::denial("resource_unavailable"));
            }
        },
        (Some(_), None) => return Ok(CheckResponse::denial("resource_unavailable")),
    };

    let decision = crate::authorization::engine::evaluate(
        &resolved.actor,
        &resolved.grants,
        action,
        &resource,
    );
    if let Decision::Deny(reason) = &decision {
        tracing::debug!(
            actor = %auth.user.id,
            %action,
            resource_type = %resource.resource_type,
            denial = %reason.detail,
            "authorization check denied"
        );
    }
    Ok(CheckResponse {
        allow: decision.is_allow(),
        reason: decision.reason_code(),
    })
}
