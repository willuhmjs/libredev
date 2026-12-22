//! Handlers for the `/organizations` tree: org CRUD, membership, in-org
//! role assignment, and org-scoped group creation/listing.

use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, request::Parts},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource, invalidate_role_cache, resources},
};

use super::groups_handlers::group_payload;
use super::model::{
    AddOrganizationMemberRequest, CreateGroupRequest, CreateOrganizationRequest,
    OrganizationMemberResponse, OrganizationResponse, UpdateMemberRolesRequest,
    UpdateOrganizationRequest,
};
use super::users_handlers::type_set;
use super::{
    ApiResult, ORGANIZATION_MEMBER, internal, not_found, pool, record_audit, store, validation,
};

/// `POST /organizations`. The creator joins the new organization so
/// org-scoped checks can succeed immediately afterwards.
///
/// # Errors
///
/// 400 invalid name, 403 missing permission, 409 taken name, 500 storage
/// or audit failure.
pub(crate) async fn create_organization(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Json(body): Json<CreateOrganizationRequest>,
) -> ApiResult<(StatusCode, Json<OrganizationResponse>)> {
    let db = pool(&state)?;
    authz.require(Action::Create, &type_set(resources::ORGANIZATION))?;
    validate_org_name(&body.name)?;
    let display_name = body.display_name.as_deref().unwrap_or(body.name.as_str());

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    let organization_id = store::insert_organization(
        &mut tx,
        &body.name,
        display_name,
        body.description.as_deref().unwrap_or_default(),
        body.icon.as_deref().unwrap_or_default(),
    )
    .await?;
    store::add_organization_member(&mut tx, organization_id, auth.user.id).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    let org = store::resolve_organization(db, &organization_id.to_string()).await?;
    let mut event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::Organization, org.id.to_string())
            .with_target(org.name.clone()),
    )
    .with_optional_diff(None, Some(&super::organization_snapshot(&org)));
    event.organization_id = Some(org.id);
    record_audit(&state.audit, &event).await?;

    Ok((StatusCode::CREATED, Json(org)))
}

/// `GET /organizations`: organizations the caller may read. Deployment
/// owners see everything; everyone else is filtered per organization by a
/// `read` decision.
///
/// # Errors
///
/// 500 storage failure.
pub(crate) async fn list_organizations(
    State(state): State<AppState>,
    authz: Authorizer,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let orgs = store::list_organizations(db).await?;
    let visible: Vec<OrganizationResponse> = orgs
        .into_iter()
        .filter(|org| {
            authz.is_deployment_owner()
                || authz
                    .decision(
                        Action::Read,
                        &Resource::new(resources::ORGANIZATION)
                            .with_id(org.id)
                            .in_org(org.id),
                    )
                    .is_allow()
        })
        .collect();
    Ok(Json(json!({ "organizations": visible })))
}

/// `GET /organizations/{organization}`.
///
/// # Errors
///
/// 403/401 auth, 404 unknown organization, 500 storage failure.
pub(crate) async fn get_organization(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(raw): Path<String>,
) -> ApiResult<Json<OrganizationResponse>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Read, &org_set(resources::ORGANIZATION, org.id))?;
    Ok(Json(org))
}

/// `PATCH /organizations/{organization}`.
///
/// # Errors
///
/// 400 invalid fields, 403 missing permission, 404 unknown organization,
/// 409 taken name, 500 storage or audit failure.
pub(crate) async fn update_organization(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdateOrganizationRequest>,
) -> ApiResult<Json<OrganizationResponse>> {
    let db = pool(&state)?;
    let before = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Update, &org_set(resources::ORGANIZATION, before.id))?;
    if let Some(name) = body.name.as_deref() {
        validate_org_name(name)?;
    }
    let mut conn = db
        .acquire()
        .await
        .map_err(|error| internal("acquire", &error))?;
    store::update_organization(
        &mut conn,
        before.id,
        body.name.as_deref(),
        body.display_name.as_deref(),
        body.description.as_deref(),
        body.icon.as_deref(),
    )
    .await?;
    drop(conn);
    let after = store::resolve_organization(db, &before.id.to_string()).await?;

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::Organization, after.id.to_string())
            .with_target(after.name.clone()),
    )
    .with_optional_diff(
        Some(&super::organization_snapshot(&before)),
        Some(&super::organization_snapshot(&after)),
    );
    record_audit(&state.audit, &event).await?;

    Ok(Json(after))
}

/// `DELETE /organizations/{organization}`: refuses the default
/// organization and any organization that still has members or workspaces.
///
/// # Errors
///
/// 403 missing permission, 404 unknown organization, 409 non-empty or
/// default, 500 storage or audit failure.
pub(crate) async fn delete_organization(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Delete, &org_set(resources::ORGANIZATION, org.id))?;
    if org.is_default {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The default organization cannot be deleted.",
        )));
    }
    if store::organization_member_count(db, org.id).await? > 0 {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The organization still has members.",
        )));
    }
    if store::organization_workspace_count(db, org.id).await? > 0 {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The organization still has workspaces.",
        )));
    }
    let mut conn = db
        .acquire()
        .await
        .map_err(|error| internal("acquire", &error))?;
    store::delete_organization(&mut conn, org.id).await?;
    drop(conn);

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::Organization, org.id.to_string())
            .with_target(org.name.clone())
            .with_deleted(true),
    )
    .with_optional_diff(Some(&super::organization_snapshot(&org)), None);
    record_audit(&state.audit, &event).await?;

    Ok(Json(json!({ "id": org.id, "deleted": true })))
}

/// `GET /organizations/{organization}/members`: live members with their
/// in-org role names and full user payloads. Gated by `read` on `user`
/// inside the organization.
///
/// # Errors
///
/// 403/401 auth, 404 unknown organization, 500 storage failure.
pub(crate) async fn list_members(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(raw): Path<String>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Read, &org_set(resources::USER, org.id))?;
    let rows = store::list_organization_members(db, org.id).await?;
    let ids: Vec<Uuid> = rows.iter().map(|row| row.user_id).collect();
    let users = crate::backfill::users::load(db, &ids).await?;
    let members: Vec<OrganizationMemberResponse> = rows
        .iter()
        .filter_map(|row| {
            users
                .iter()
                .find(|user| user.id == row.user_id)
                .map(|user| OrganizationMemberResponse {
                    joined_at: row.joined_at,
                    roles: row.roles.clone(),
                    user: serde_json::to_value(user)
                        .unwrap_or_else(|_| Value::Object(serde_json::Map::new())),
                })
        })
        .collect();
    Ok(Json(json!({ "members": members })))
}

/// `POST /organizations/{organization}/members`: attach a live user,
/// optionally assigning in-org roles in the same transaction.
///
/// # Errors
///
/// 400 unknown org role, 403 missing permission, 404 unknown user,
/// 409 existing member, 500 storage or audit failure.
pub(crate) async fn add_member(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<AddOrganizationMemberRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    let target = store::resolve_user_id(db, &body.user_id.to_string()).await?;
    authz.require(
        Action::Create,
        &member_resource(ORGANIZATION_MEMBER, target, org.id),
    )?;
    if !body.roles.is_empty() {
        authz.require(Action::Assign, &org_set(resources::ASSIGN_ORG_ROLE, org.id))?;
    }
    let roles = store::resolve_role_names(db, &body.roles, Some(org.id)).await?;
    if store::organization_has_member(db, org.id, target).await? {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The user is already a member of this organization.",
        )));
    }
    let row = store::fetch_user_row(db, target).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    if !store::add_organization_member(&mut tx, org.id, target).await? {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "The user is already a member of this organization.",
        )));
    }
    for role in &roles {
        store::assign_role(&mut tx, role.id, target, org.id).await?;
    }
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::OrganizationMember, target.to_string())
            .with_target(row.username.clone()),
    )
    .with_additional(json!({
        "organization_id": org.id,
        "roles": roles.iter().map(|role| role.name.clone()).collect::<Vec<_>>(),
    }));
    record_audit(&state.audit, &event).await?;

    let users = crate::backfill::users::load(db, &[target]).await?;
    Ok((StatusCode::CREATED, Json(json!({ "user": users.first() }))))
}

/// `DELETE /organizations/{organization}/members/{user}`: drops the
/// membership and the user's role assignments inside that organization.
///
/// # Errors
///
/// 403 missing permission, 404 unknown org/user/membership, 500 storage
/// or audit failure.
pub(crate) async fn remove_member(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path((org_raw, user_raw)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &org_raw).await?;
    let target = store::resolve_user_id(db, &user_raw).await?;
    authz.require(
        Action::Delete,
        &member_resource(ORGANIZATION_MEMBER, target, org.id),
    )?;
    let row = store::fetch_user_row(db, target).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    if !store::delete_organization_membership(&mut tx, org.id, target).await? {
        return Err(not_found());
    }
    store::delete_role_assignments(&mut tx, target, Some(org.id)).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::OrganizationMember, target.to_string())
            .with_target(row.username.clone())
            .with_deleted(true),
    )
    .with_additional(json!({ "organization_id": org.id }));
    record_audit(&state.audit, &event).await?;

    Ok(Json(
        json!({ "user_id": target, "organization_id": org.id, "deleted": true }),
    ))
}

/// `GET /organizations/{organization}/members/roles`: the role catalog
/// assignable inside this organization (its org-scope roles).
///
/// # Errors
///
/// 403/401 auth, 404 unknown organization, 500 storage failure.
pub(crate) async fn list_member_roles(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(raw): Path<String>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Read, &org_set(resources::ORGANIZATION, org.id))?;
    let roles = store::list_roles(db, Some(org.id)).await?;
    Ok(Json(json!({ "roles": roles })))
}

/// `PUT /organizations/{organization}/members/{user}/roles`: replace the
/// member's in-org role set. Adding roles requires `assign` and removing
/// requires `unassign` on `assign_org_role` inside the organization.
///
/// # Errors
///
/// 400 unknown org role, 403 missing permission, 404 unknown org/user or
/// not a member, 500 storage or audit failure.
pub(crate) async fn update_member_roles(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path((org_raw, user_raw)): Path<(String, String)>,
    Json(body): Json<UpdateMemberRolesRequest>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &org_raw).await?;
    let target = store::resolve_user_id(db, &user_raw).await?;
    if !store::organization_has_member(db, org.id, target).await? {
        return Err(not_found());
    }
    let before: Vec<String> = store::roles_for_user(db, target)
        .await?
        .into_iter()
        .filter(|role| role.organization_id == Some(org.id))
        .map(|role| role.name)
        .collect();
    let desired: Vec<String> = body.roles.clone();
    let added: Vec<&String> = desired
        .iter()
        .filter(|name| !before.contains(name))
        .collect();
    let removed: Vec<&String> = before
        .iter()
        .filter(|name| !desired.contains(name))
        .collect();
    let scope = org_set(resources::ASSIGN_ORG_ROLE, org.id);
    if !added.is_empty() {
        authz.require(Action::Assign, &scope)?;
    }
    if !removed.is_empty() {
        authz.require(Action::Unassign, &scope)?;
    }
    let roles = store::resolve_role_names(db, &desired, Some(org.id)).await?;
    let row = store::fetch_user_row(db, target).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::delete_role_assignments(&mut tx, target, Some(org.id)).await?;
    for role in &roles {
        store::assign_role(&mut tx, role.id, target, org.id).await?;
    }
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::OrganizationMember, target.to_string())
            .with_target(row.username.clone()),
    )
    .with_additional(json!({
        "organization_id": org.id,
        "added": added.iter().map(|name| (*name).clone()).collect::<Vec<_>>(),
        "removed": removed.iter().map(|name| (*name).clone()).collect::<Vec<_>>(),
    }));
    record_audit(&state.audit, &event).await?;

    Ok(Json(json!({
        "user_id": target,
        "organization_id": org.id,
        "roles": desired,
    })))
}

/// `GET /organizations/{organization}/groups`.
///
/// # Errors
///
/// 403/401 auth, 404 unknown organization, 500 storage failure.
pub(crate) async fn list_groups(
    State(state): State<AppState>,
    authz: Authorizer,
    Path(raw): Path<String>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Read, &org_set(resources::GROUP, org.id))?;
    let groups = store::list_groups(db, Some(org.id)).await?;
    Ok(Json(json!({ "groups": groups })))
}

/// `POST /organizations/{organization}/groups`.
///
/// # Errors
///
/// 400 invalid name or quota, 403 missing permission, 404 unknown
/// organization, 409 taken name, 500 storage or audit failure.
pub(crate) async fn create_group(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<CreateGroupRequest>,
) -> ApiResult<(StatusCode, Json<super::model::GroupResponse>)> {
    let db = pool(&state)?;
    let org = store::resolve_organization(db, &raw).await?;
    authz.require(Action::Create, &org_set(resources::GROUP, org.id))?;
    validate_group_name(&body.name)?;
    let quota = body.quota_allowance_ms.unwrap_or(0);
    if quota < 0 {
        return Err(validation("quota_allowance_ms", "must be zero or positive"));
    }
    if store::organization_has_group_name(db, org.id, &body.name).await? {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "A group with this name already exists in the organization.",
        )));
    }
    let display_name = body.display_name.as_deref().unwrap_or(body.name.as_str());
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    let group_id = store::insert_group(
        &mut tx,
        org.id,
        &body.name,
        display_name,
        body.avatar_url.as_deref().unwrap_or_default(),
        quota,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    let group = group_payload(db, group_id).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::Group, group.id.to_string())
            .with_target(group.name.clone()),
    )
    .with_optional_diff(None, Some(&super::group_snapshot(&group)));
    record_audit(&state.audit, &event).await?;

    Ok((StatusCode::CREATED, Json(group)))
}

pub(crate) fn org_set(resource_type: &str, organization_id: Uuid) -> Resource {
    Resource::new(resource_type).in_org(organization_id)
}

pub(crate) fn member_resource(
    resource_type: &str,
    member_id: Uuid,
    organization_id: Uuid,
) -> Resource {
    Resource::new(resource_type)
        .with_id(member_id)
        .in_org(organization_id)
}

fn validate_org_name(name: &str) -> Result<(), ApiError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(validation(
            "name",
            "must be 1-64 characters of lowercase letters, digits, '-' or '_'",
        ))
    }
}

fn validate_group_name(name: &str) -> Result<(), ApiError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(validation(
            "name",
            "must be 1-64 characters of letters, digits, '_' or '-'",
        ))
    }
}
