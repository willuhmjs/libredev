//! Handlers for the `/groups` tree: group CRUD and whole-set membership
//! replacement. Organization-scoped creation and listing live in
//! [`crate::users::orgs_handlers`].

use axum::{
    Json,
    extract::{Path, State},
    http::request::Parts,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource, invalidate_role_cache, resources},
};

use super::model::{GroupResponse, UpdateGroupMembersRequest, UpdateGroupRequest};
use super::{ApiResult, group_snapshot, internal, pool, record_audit_tx, store, validation};

/// `GET /groups`: every group whose organization passes the caller's
/// `read group` decision with the credential scope attached. There is no
/// deployment-owner shortcut: owners ride their site wildcard grant
/// through the same funnel, so restricted owner PATs and explicit denies
/// project exactly like they do on every other surface.
///
/// # Errors
///
/// 500 storage failure.
pub(crate) async fn list_all_groups(
    State(state): State<AppState>,
    authz: Authorizer,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let groups = store::list_groups(db, None).await?;
    let visible: Vec<GroupResponse> = groups
        .into_iter()
        .filter(|group| {
            authz
                .decision(
                    Action::Read,
                    &Resource::new(resources::GROUP).in_org(group.organization_id),
                )
                .is_allow()
        })
        .collect();
    Ok(Json(json!({ "groups": visible })))
}

/// `GET /groups/{group}`.
///
/// # Errors
///
/// 403/401 auth, 404 unknown group, 500 storage failure.
pub(crate) async fn get_group(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<GroupResponse>> {
    let db = pool(&state)?;
    let (organization_id, _name) = store::group_scope(db, group_id).await?;
    authz.require(
        Action::Read,
        &Resource::new(resources::GROUP)
            .with_id(group_id)
            .in_org(organization_id),
    )?;
    Ok(Json(group_payload(db, group_id).await?))
}

/// `PATCH /groups/{group}`. Credit and legacy quota fields are outside the
/// audit lane's tracked group fields, so changes land in `additional_fields`.
///
/// # Errors
///
/// 400 invalid fields, 403 missing permission, 404 unknown group,
/// 409 taken name, 500 storage or audit failure.
pub(crate) async fn update_group(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(group_id): Path<Uuid>,
    Json(body): Json<UpdateGroupRequest>,
) -> ApiResult<Json<GroupResponse>> {
    let db = pool(&state)?;
    let (organization_id, _name) = store::group_scope(db, group_id).await?;
    authz.require(
        Action::Update,
        &Resource::new(resources::GROUP)
            .with_id(group_id)
            .in_org(organization_id),
    )?;
    let quota_credits = body.quota_allowance_credits;
    let quota_ms = body.quota_allowance_ms;
    if quota_credits.flatten().is_some_and(|quota| quota < 0) {
        return Err(validation(
            "quota_allowance_credits",
            "must be zero or a positive whole credit/day value",
        ));
    }
    if quota_ms.is_some_and(|quota| quota < 0) {
        return Err(validation("quota_allowance_ms", "must be zero or positive"));
    }
    if let Some(name) = body.name.as_deref() {
        let valid = !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !valid {
            return Err(validation(
                "name",
                "must be 1-64 characters of letters, digits, '_' or '-'",
            ));
        }
        // Renaming onto an existing live name is a conflict, not a no-op.
        let current = group_payload(db, group_id).await?;
        if !name.eq_ignore_ascii_case(&current.name)
            && store::organization_has_group_name(db, organization_id, name).await?
        {
            return Err(ApiError::from(libredev_common::Error::conflict(
                "A group with this name already exists in the organization.",
            )));
        }
    }
    let before = group_payload(db, group_id).await?;
    // The store applies `COALESCE` per column and `CASE` for the credit
    // knob, so the post-update values are known before the write commits and
    // the audit event can join the mutation transaction.
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::update_group(
        &mut tx,
        group_id,
        body.name.as_deref(),
        body.display_name.as_deref(),
        body.avatar_url.as_deref(),
        quota_ms,
        quota_credits,
    )
    .await?;
    let after_name = body.name.as_deref().unwrap_or(before.name.as_str());
    let after_display_name = body
        .display_name
        .as_deref()
        .unwrap_or(before.display_name.as_str());
    let after_quota_ms = quota_ms.unwrap_or(before.quota_allowance_ms);
    let after_quota_credits = quota_credits.unwrap_or(before.quota_allowance_credits);

    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::Group, group_id.to_string())
            .with_target(before.name.clone()),
    )
    .with_optional_diff(
        Some(&group_snapshot(&before)),
        Some(&group_payload_snapshot(after_name, after_display_name)),
    );
    let mut quota_audit = serde_json::Map::new();
    if before.quota_allowance_ms != after_quota_ms {
        quota_audit.insert(
            "quota_allowance_ms".to_owned(),
            json!({ "old": before.quota_allowance_ms, "new": after_quota_ms }),
        );
    }
    if before.quota_allowance_credits != after_quota_credits {
        quota_audit.insert(
            "quota_allowance_credits".to_owned(),
            json!({
                "old": before.quota_allowance_credits,
                "new": after_quota_credits,
            }),
        );
    }
    if !quota_audit.is_empty() {
        event = event.with_additional(serde_json::Value::Object(quota_audit));
    }
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    Ok(Json(group_payload(db, group_id).await?))
}

/// Snapshot shaped exactly like [`super::group_snapshot`] for the update
/// diff, built from the values the store is about to write.
fn group_payload_snapshot(name: &str, display_name: &str) -> serde_json::Value {
    serde_json::json!({ "name": name, "display_name": display_name })
}

/// `DELETE /groups/{group}`: soft delete plus hard removal of membership
/// rows (`group_members` carries no tombstone column).
///
/// # Errors
///
/// 403 missing permission, 404 unknown group, 500 storage or audit failure.
pub(crate) async fn delete_group(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let (organization_id, _name) = store::group_scope(db, group_id).await?;
    authz.require(
        Action::Delete,
        &Resource::new(resources::GROUP)
            .with_id(group_id)
            .in_org(organization_id),
    )?;
    let before = group_payload(db, group_id).await?;
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::delete_group(&mut tx, group_id).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::Group, group_id.to_string())
            .with_target(before.name.clone())
            .with_deleted(true),
    )
    .with_optional_diff(Some(&group_snapshot(&before)), None);
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    Ok(Json(json!({ "id": group_id, "deleted": true })))
}

/// `GET /groups/{group}/members`: full user payloads for the group's live
/// members who are also live members of its organization. Legacy
/// cross-organization membership rows are filtered out of this projection
/// (no profile disclosure) and stay hidden until an authorized replacement
/// omits them.
///
/// # Errors
///
/// 403/401 auth, 404 unknown group, 500 storage failure.
pub(crate) async fn get_members(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(group_id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let (organization_id, _name) = store::group_scope(db, group_id).await?;
    authz.require(
        Action::Read,
        &Resource::new(resources::GROUP)
            .with_id(group_id)
            .in_org(organization_id),
    )?;
    let member_ids = store::group_member_ids_in_organization(db, group_id, organization_id).await?;
    let users = crate::backfill::users::load(db, &member_ids).await?;
    Ok(Json(json!({ "users": users })))
}

/// `PUT /groups/{group}/members`: replace the whole member set. Group
/// membership feeds grant resolution, so the role cache is invalidated
/// afterwards.
///
/// The final set is validated against the group organization's live
/// membership inside the replacement transaction (see
/// [`store::require_organization_member_ids`]), before any delete, insert,
/// or audit/outbox write. This server-side boundary is the authority the
/// settings UI mirrors client-side; direct API callers cannot bypass it.
///
/// # Errors
///
/// 400 unknown user ids or ids outside the group's organization,
/// 403 missing permission, 404 unknown group, 500 storage or audit failure.
pub(crate) async fn replace_members(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(group_id): Path<Uuid>,
    Json(body): Json<UpdateGroupMembersRequest>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let (organization_id, _name) = store::group_scope(db, group_id).await?;
    authz.require(
        Action::Update,
        &Resource::new(resources::GROUP)
            .with_id(group_id)
            .in_org(organization_id),
    )?;
    store::require_live_users(db, &body.users).await?;
    let group = group_payload(db, group_id).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    // Queue concurrent replacements (and group mutations) on the group row
    // lock, then re-derive the organization from the locked row, so the
    // eligibility check below and the writes consuming it see one state.
    let organization_id = store::lock_group_organization(&mut tx, group_id).await?;
    // Refusals return here: the transaction rolls back untouched, so a
    // mixed valid/invalid set leaves memberships, audit rows, and outbox
    // entries exactly as they were.
    store::require_organization_member_ids(&mut tx, organization_id, &body.users).await?;
    let (added, removed) = store::replace_group_members(&mut tx, group_id, &body.users).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::Group, group_id.to_string())
            .with_target(group.name.clone()),
    )
    .with_additional(json!({
        "added": added.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "removed": removed.iter().map(ToString::to_string).collect::<Vec<_>>(),
    }));
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    let member_ids = store::group_member_ids_in_organization(db, group_id, organization_id).await?;
    let users = crate::backfill::users::load(db, &member_ids).await?;
    Ok(Json(json!({ "users": users })))
}

/// Full payload for one live group.
pub(crate) async fn group_payload(db: &sqlx::PgPool, group_id: Uuid) -> ApiResult<GroupResponse> {
    store::group_scope(db, group_id).await?;
    store::list_groups(db, None)
        .await?
        .into_iter()
        .find(|group| group.id == group_id)
        .ok_or_else(super::not_found)
}
