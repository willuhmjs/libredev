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
use super::{ApiResult, group_snapshot, internal, pool, record_audit, store, validation};

/// `GET /groups`: every group whose organization the caller can read.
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
            authz.is_deployment_owner()
                || authz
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

/// `PATCH /groups/{group}`. `quota_allowance_ms` is outside the audit
/// lane's tracked group fields, so quota changes land in
/// `additional_fields`.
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
    let quota = body.quota_allowance_ms;
    if quota.is_some_and(|quota| quota < 0) {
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
    let mut conn = db
        .acquire()
        .await
        .map_err(|error| internal("acquire", &error))?;
    store::update_group(
        &mut conn,
        group_id,
        body.name.as_deref(),
        body.display_name.as_deref(),
        body.avatar_url.as_deref(),
        quota,
    )
    .await?;
    drop(conn);
    let after = group_payload(db, group_id).await?;

    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::Group, group_id.to_string())
            .with_target(before.name.clone()),
    )
    .with_optional_diff(
        Some(&group_snapshot(&before)),
        Some(&group_snapshot(&after)),
    );
    if before.quota_allowance_ms != after.quota_allowance_ms {
        event = event.with_additional(json!({
            "quota_allowance_ms": {
                "old": before.quota_allowance_ms,
                "new": after.quota_allowance_ms,
            },
        }));
    }
    record_audit(&state.audit, &event).await?;

    Ok(Json(after))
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
    let mut conn = db
        .acquire()
        .await
        .map_err(|error| internal("acquire", &error))?;
    store::delete_group(&mut conn, group_id).await?;
    drop(conn);
    invalidate_role_cache();

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::Group, group_id.to_string())
            .with_target(before.name.clone())
            .with_deleted(true),
    )
    .with_optional_diff(Some(&group_snapshot(&before)), None);
    record_audit(&state.audit, &event).await?;

    Ok(Json(json!({ "id": group_id, "deleted": true })))
}

/// `GET /groups/{group}/members`: full user payloads for live members.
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
    let member_ids = store::group_member_ids(db, group_id).await?;
    let users = crate::backfill::users::load(db, &member_ids).await?;
    Ok(Json(json!({ "users": users })))
}

/// `PUT /groups/{group}/members`: replace the whole member set. Group
/// membership feeds grant resolution, so the role cache is invalidated
/// afterwards.
///
/// # Errors
///
/// 400 unknown user ids, 403 missing permission, 404 unknown group,
/// 500 storage or audit failure.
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
    let (added, removed) = store::replace_group_members(&mut tx, group_id, &body.users).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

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
    record_audit(&state.audit, &event).await?;

    let member_ids = store::group_member_ids(db, group_id).await?;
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
