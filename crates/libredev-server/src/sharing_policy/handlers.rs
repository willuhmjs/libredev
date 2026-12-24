//! HTTP surface of the organization workspace-sharing policy.
//!
//! Both routes resolve `{organization}` by id or name exactly like the
//! organization CRUD lane, and gate on plain organization RBAC: `read`
//! opens the settings view, `update` (the same permission that renames
//! the organization) sets the mode. Deployment owners pass both checks
//! through their site wildcard.

use std::collections::BTreeMap;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::PgPool;

use crate::audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::users::store::resolve_organization;
use crate::users::{internal as internal_error, record_audit_tx, validation};
use crate::{ApiError, ApiResult, AppState};

use super::store;
use super::{
    SHAREABLE_OWNERS_FIELD, ShareableWorkspaceOwners, UpdateWorkspaceSharingSettingsRequest,
    WorkspaceSharingSettings,
};

/// The organization sharing-settings routes (paths relative to `/api/v1`).
/// Merged by `router.rs::api_router_with_auth`.
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/organizations/{organization}/settings/workspace-sharing",
        get(get_settings).patch(patch_settings),
    )
}

/// `GET /organizations/{organization}/settings/workspace-sharing`: the
/// organization's mode plus the derived `sharing_disabled` flag.
async fn get_settings(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
) -> ApiResult<Json<WorkspaceSharingSettings>> {
    auth.require_scope("read")?;
    let db = pool(&state)?;
    let organization = resolve_organization(db, &raw).await?;
    authz.require(
        Action::Read,
        &Resource::new(resources::ORGANIZATION).in_org(organization.id),
    )?;
    let mode = store::policy_of(db, organization.id).await?;
    Ok(Json(WorkspaceSharingSettings::new(mode)))
}

/// `PATCH /organizations/{organization}/settings/workspace-sharing`: set
/// the mode and, when the new mode revokes, strip the now-invalid ACLs on
/// the same transaction. Any failure (validation, revocation, audit)
/// rolls the whole change back; the previous mode and every existing
/// share stay exactly as they were.
async fn patch_settings(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(raw): Path<String>,
    body: Result<Json<UpdateWorkspaceSharingSettingsRequest>, JsonRejection>,
) -> ApiResult<Json<WorkspaceSharingSettings>> {
    auth.require_scope("update")?;
    let db = pool(&state)?;
    let organization = resolve_organization(db, &raw).await?;
    authz.require(
        Action::Update,
        &Resource::new(resources::ORGANIZATION).in_org(organization.id),
    )?;
    let request = body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(
                "Request body must be a workspace-sharing settings document.",
            )
            .with_detail(error.body_text()),
        )
    })?;
    let mode = request
        .0
        .resolve_mode()
        .map_err(|problem| validation(SHAREABLE_OWNERS_FIELD, problem.detail))?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal_error("begin", &error))?;
    // Row lock first: the change serializes against workspace grant
    // writes (whose predicate reads this row) and against a second
    // concurrent PATCH, so the revocation below observes a stable world.
    let before = store::lock_policy(&mut *tx, organization.id).await?;
    // The revocation IS the emergency-revocation path: switching to a
    // stricter mode strips the ACLs it no longer permits in this same
    // transaction, so the shares die exactly when the policy does.
    let revoked = if mode == ShareableWorkspaceOwners::Everyone {
        0
    } else {
        store::revoke_acls_for_mode(&mut *tx, organization.id, mode).await?
    };
    store::set_policy(&mut *tx, organization.id, mode).await?;

    let mut diff = BTreeMap::new();
    diff.insert(
        SHAREABLE_OWNERS_FIELD.to_owned(),
        AuditDiffField {
            old: Some(json!(before.as_str())),
            new: Some(json!(mode.as_str())),
            secret: false,
        },
    );
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(
            AuditResourceType::from("organization_sharing_settings"),
            organization.id.to_string(),
        )
        .with_target(organization.name.clone()),
    )
    .with_organization(organization.id)
    .with_diff_map(diff)
    .with_additional(json!({
        "kind": "organization_workspace_sharing_policy_changed",
        "mode": mode.as_str(),
        "revoked_workspace_count": revoked,
    }));
    // With an export outbox attached, the queue row commits here too;
    // without one the recorder still lands the audit row in this
    // transaction (in-memory test stores fall back per recorder policy).
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal_error("commit", &error))?;

    Ok(Json(WorkspaceSharingSettings::new(mode)))
}

fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Workspace-sharing settings need the control-plane database.",
        ))
    })
}
