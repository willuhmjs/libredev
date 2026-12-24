//! HTTP handlers for organization custom-role CRUD and the role catalog.
//!
//! Routes live under `/organizations/{organization}/members/roles` to match
//! the existing member-role catalog. Assignment continues through the
//! whole-set member-role endpoint; the shared policy in `policy.rs` is also
//! called by that endpoint and by member creation.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, request::Parts},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType},
    authn::{AuthContext, store::SCOPE_USER_MANAGE},
    authorization::{Action, Authorizer, Resource, invalidate_role_cache, resources},
};

use super::super::{
    ApiResult, internal, not_found, pool, record_audit_tx, store as user_store, validation,
};
use super::model::{
    CreateOrganizationRoleRequest, OrganizationRoleResponse, PERMISSION_CATALOG, RoleScope,
    StoredRole, UpdateOrganizationRoleRequest, is_reserved_role_name, validate_role,
};
use super::{policy::Authority, store};

/// `GET /organizations/{organization}/members/roles`: live built-in and
/// custom roles in this organization, plus the permission vocabulary for the
/// Roles UI. `assignable` is a UI hint; every mutation re-checks authority.
pub(crate) async fn list_roles(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
) -> ApiResult<Json<Value>> {
    let db = pool(&state)?;
    let organization = user_store::resolve_organization(db, &raw).await?;
    require_catalog_read(&authz, organization.id)?;
    let roles = store::list(db, organization.id).await?;
    let authority = Authority::load(&state, &auth).await?;
    let scope = RoleScope::Organization(organization.id);
    let roles = roles
        .into_iter()
        .map(|role| {
            let assignable = authority.can_assign(&role, scope);
            role.into_response(assignable)
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "roles": roles,
        "permission_catalog": PERMISSION_CATALOG,
    })))
}

/// `GET /organizations/{organization}/members/roles/{role}`: one live role,
/// including a system role for read-only inspection.
pub(crate) async fn get_role(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path((raw_org, raw_role)): Path<(String, String)>,
) -> ApiResult<Json<OrganizationRoleResponse>> {
    let db = pool(&state)?;
    let organization = user_store::resolve_organization(db, &raw_org).await?;
    require_catalog_read(&authz, organization.id)?;
    let role = store::fetch(db, organization.id, &raw_role).await?;
    let authority = Authority::load(&state, &auth).await?;
    let assignable = authority.can_assign(&role, RoleScope::Organization(organization.id));
    Ok(Json(role.into_response(assignable)))
}

/// `POST /organizations/{organization}/members/roles`: create a custom role.
pub(crate) async fn create_role(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<CreateOrganizationRoleRequest>,
) -> ApiResult<(StatusCode, Json<OrganizationRoleResponse>)> {
    let db = pool(&state)?;
    let organization = user_store::resolve_organization(db, &raw).await?;
    authz.require(
        Action::Create,
        &org_resource(resources::ASSIGN_ORG_ROLE, organization.id),
    )?;
    // Member-role administration must be named by the credential: a
    // read-only PAT (including a deployment owner's) cannot write role
    // rows even though the owner's resolved site wildcard would pass the
    // engine gate above. The `ensure_grants` check below additionally
    // intersects the delegation with the credential scope.
    auth.require_scope(SCOPE_USER_MANAGE)?;
    let role = validate_role(&body.name, body.display_name.as_deref(), body.grants)?;
    if is_reserved_role_name(&role.name)
        || store::name_taken(db, organization.id, &role.name).await?
    {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "A built-in or existing role with this name is already in use.",
        )));
    }
    let authority = Authority::load(&state, &auth).await?;
    authority.ensure_grants(&role.grants, RoleScope::Organization(organization.id))?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin custom role create", &error))?;
    let role_id = store::insert(
        &mut tx,
        organization.id,
        &role.name,
        &role.display_name,
        &role.grants,
    )
    .await?;
    let stored = StoredRole {
        id: role_id,
        name: role.name.clone(),
        display_name: role.display_name.clone(),
        organization_id: Some(organization.id),
        is_system: false,
        grants: role.grants.clone(),
    };
    let event = role_audit_event(
        &parts,
        &auth,
        AuditAction::Create,
        organization.id,
        None,
        Some(&stored),
    );
    record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit custom role create", &error))?;
    state.audit.export_after_commit(&event).await;
    invalidate_role_cache();

    let assignable = authority.can_assign(&stored, RoleScope::Organization(organization.id));
    Ok((StatusCode::CREATED, Json(stored.into_response(assignable))))
}

/// `PUT /organizations/{organization}/members/roles`: replace a custom role's
/// display name and grants. The request name selects the row; renaming is not
/// part of this operation.
pub(crate) async fn update_role(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdateOrganizationRoleRequest>,
) -> ApiResult<Json<OrganizationRoleResponse>> {
    let db = pool(&state)?;
    let organization = user_store::resolve_organization(db, &raw).await?;
    authz.require(
        Action::Update,
        &org_resource(resources::ASSIGN_ORG_ROLE, organization.id),
    )?;
    // See `create_role`: role replacement is member-role administration
    // and must be named by the credential's scope vocabulary.
    auth.require_scope(SCOPE_USER_MANAGE)?;
    let before = store::fetch(db, organization.id, &body.name).await?;
    ensure_custom_role(&before)?;
    let role = validate_role(&body.name, body.display_name.as_deref(), body.grants)?;
    if role.name != before.name.to_ascii_lowercase() {
        return Err(validation(
            "name",
            "a role cannot be renamed through this endpoint",
        ));
    }
    let authority = Authority::load(&state, &auth).await?;
    authority.ensure_grants(&role.grants, RoleScope::Organization(organization.id))?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin custom role update", &error))?;
    // Lock and re-check the row in the write transaction. The SQL update also
    // carries `is_system = false` as a defense-in-depth guard.
    let locked = store::roles_by_ids_tx(
        &mut tx,
        RoleScope::Organization(organization.id),
        &[before.id],
    )
    .await?;
    let locked = locked.into_iter().next().ok_or_else(not_found)?;
    ensure_custom_role(&locked)?;
    store::update(
        &mut tx,
        organization.id,
        before.id,
        &role.display_name,
        &role.grants,
    )
    .await?;
    let after = StoredRole {
        id: before.id,
        name: before.name.clone(),
        display_name: role.display_name.clone(),
        organization_id: Some(organization.id),
        is_system: false,
        grants: role.grants.clone(),
    };
    let event = role_audit_event(
        &parts,
        &auth,
        AuditAction::Write,
        organization.id,
        Some(&before),
        Some(&after),
    );
    record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit custom role update", &error))?;
    state.audit.export_after_commit(&event).await;
    invalidate_role_cache();

    let assignable = authority.can_assign(&after, RoleScope::Organization(organization.id));
    Ok(Json(after.into_response(assignable)))
}

/// `DELETE /organizations/{organization}/members/roles/{role}`: soft-delete a
/// custom role and remove its grants and assignments atomically.
pub(crate) async fn delete_role(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path((raw_org, raw_role)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let db = pool(&state)?;
    let organization = user_store::resolve_organization(db, &raw_org).await?;
    authz.require(
        Action::Delete,
        &org_resource(resources::ASSIGN_ORG_ROLE, organization.id),
    )?;
    // Deletion removes grants and assignments: same member-role
    // administration gate as create/update, so a read-only credential (an
    // owner PAT included) cannot mutate role state.
    auth.require_scope(SCOPE_USER_MANAGE)?;
    let before = store::fetch(db, organization.id, &raw_role).await?;
    ensure_custom_role(&before)?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin custom role delete", &error))?;
    let locked = store::roles_by_ids_tx(
        &mut tx,
        RoleScope::Organization(organization.id),
        &[before.id],
    )
    .await?;
    let locked = locked.into_iter().next().ok_or_else(not_found)?;
    ensure_custom_role(&locked)?;
    store::delete(&mut tx, organization.id, before.id).await?;
    let event = role_audit_event(
        &parts,
        &auth,
        AuditAction::Delete,
        organization.id,
        Some(&before),
        None,
    );
    record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit custom role delete", &error))?;
    state.audit.export_after_commit(&event).await;
    invalidate_role_cache();
    Ok(StatusCode::NO_CONTENT)
}

fn require_catalog_read(authz: &Authorizer, organization_id: Uuid) -> Result<(), ApiError> {
    // Enterprise exposes the assignable-role catalog with assign_org_role:read.
    // Keep the older organization:read path working as well for existing
    // member screens, while requiring one of the two explicit grants.
    let organization_read = authz
        .decision(
            Action::Read,
            &org_resource(resources::ORGANIZATION, organization_id),
        )
        .is_allow();
    let assignment_read = authz
        .decision(
            Action::Read,
            &org_resource(resources::ASSIGN_ORG_ROLE, organization_id),
        )
        .is_allow();
    if organization_read || assignment_read {
        return Ok(());
    }
    authz.require(
        Action::Read,
        &org_resource(resources::ASSIGN_ORG_ROLE, organization_id),
    )
}

fn ensure_custom_role(role: &StoredRole) -> Result<(), ApiError> {
    if role.is_system || role.organization_id.is_none() {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Built-in and system roles cannot be modified or deleted.",
        )));
    }
    Ok(())
}

fn org_resource(resource_type: &str, organization_id: Uuid) -> Resource {
    Resource::new(resource_type).in_org(organization_id)
}

fn role_audit_event(
    parts: &Parts,
    auth: &AuthContext,
    action: AuditAction,
    organization_id: Uuid,
    before: Option<&StoredRole>,
    after: Option<&StoredRole>,
) -> AuditEvent {
    let target = after
        .or(before)
        .map(|role| role.name.clone())
        .unwrap_or_default();
    let deleted = before.is_some() && after.is_none();
    let resource = AuditResource::new(
        AuditResourceType::CustomRole,
        after
            .or(before)
            .map(|role| role.id.to_string())
            .unwrap_or_default(),
    )
    .with_target(target)
    .in_organization(organization_id)
    .with_deleted(deleted);
    AuditEvent::from_auth(parts, auth, action, resource)
        .with_diff_map(role_diff(before, after))
        .with_additional(json!({
            "organization_id": organization_id,
            "before": before.map(role_snapshot),
            "after": after.map(role_snapshot),
        }))
}

fn role_snapshot(role: &StoredRole) -> Value {
    json!({
        "name": role.name,
        "display_name": role.display_name,
        "grants": role.grants,
    })
}

fn role_diff(
    before: Option<&StoredRole>,
    after: Option<&StoredRole>,
) -> BTreeMap<String, AuditDiffField> {
    let mut output = BTreeMap::new();
    for field in ["name", "display_name", "grants"] {
        let old = before.and_then(|role| role_field(role, field));
        let new = after.and_then(|role| role_field(role, field));
        if old == new {
            continue;
        }
        output.insert(
            field.to_owned(),
            AuditDiffField {
                old,
                new,
                secret: false,
            },
        );
    }
    output
}

fn role_field(role: &StoredRole, field: &str) -> Option<Value> {
    match field {
        "name" => Some(json!(role.name)),
        "display_name" => Some(json!(role.display_name)),
        "grants" => Some(json!(role.grants)),
        _ => None,
    }
}
