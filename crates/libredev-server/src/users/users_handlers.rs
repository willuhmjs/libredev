//! Handlers for the `/users` tree (mutations only; the read/self routes
//! stay with the backfill lane).

use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, request::Parts},
};
use serde_json::json;
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    audit::{AuditAction, AuditDiffField, AuditEvent, AuditResource, AuditResourceType},
    authn::AuthContext,
    authorization::{Action, Resource, invalidate_role_cache, resources},
    backfill::users::User,
};

use super::model::{
    CreateUserRequest, UpdatePasswordRequest, UpdateProfileRequest, UpdateSiteRolesRequest,
    UpdateUserRequest,
};
use super::{
    ApiResult, SITE_ROLE_SENTINEL, StatusChange, apply_status_change, internal, not_found, pool,
    record_audit, revoke_all_sessions, store, user_snapshot, validate_email, validate_username,
    validation,
};

/// `POST /users`: admin create. The row, its organization memberships, and
/// the status trail commit together; password hashing reuses the shared
/// `PasswordHasher`.
///
/// # Errors
///
/// 400 validation, 403 missing permission, 409 taken username/email,
/// 500 storage or audit failure.
pub(crate) async fn create_user(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Json(body): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<User>)> {
    let db = pool(&state)?;
    authz.require(Action::Create, &type_set(resources::USER))?;

    validate_username(&body.username)?;
    validate_email(&body.email)?;
    let name = body.name.as_deref().unwrap_or(body.username.as_str());
    if name.chars().count() > 100 {
        return Err(validation("name", "must be at most 100 characters"));
    }
    if let Some(login_type) = body.login_type.as_deref()
        && login_type != "password"
    {
        return Err(validation(
            "login_type",
            "only the password login type is implemented",
        ));
    }
    let status = body.status.as_deref().unwrap_or("dormant");
    if !matches!(status, "dormant" | "active") {
        return Err(validation("status", "must be dormant or active"));
    }
    let password = body
        .password
        .as_deref()
        .filter(|password| !password.is_empty());
    if let Some(password) = password {
        crate::authn::passwords::validate_password(
            password,
            crate::authn::passwords::DEFAULT_ENTROPY_FLOOR,
        )
        .map_err(|error| validation("password", error.message()))?;
    }
    let organization_ids = match body.organization_ids {
        Some(ids) if !ids.is_empty() => ids,
        _ => vec![store::default_organization_id(db).await?.ok_or_else(|| {
            validation(
                "organization_ids",
                "no organizations exist; create one first",
            )
        })?],
    };
    for organization_id in &organization_ids {
        store::resolve_organization(db, &organization_id.to_string())
            .await
            .map_err(|_| {
                validation(
                    "organization_ids",
                    format!("unknown organization {organization_id}"),
                )
            })?;
    }

    if let Some(field) =
        store::find_taken_field(db, Some(&body.username), Some(&body.email), Uuid::nil()).await?
    {
        return Err(ApiError::from(libredev_common::Error::conflict(format!(
            "The {field} is already in use."
        ))));
    }
    let hashed = match password {
        Some(password) => Some(state.auth.passwords().hash(password).map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not hash password.").with_detail(error),
            )
        })?),
        None => None,
    };

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    let user_id = store::insert_user(
        &mut tx,
        &body.username,
        &body.email,
        name,
        hashed.as_deref().map(str::as_bytes),
        status,
    )
    .await?;
    for organization_id in &organization_ids {
        store::add_organization_member(&mut tx, *organization_id, user_id).await?;
    }
    store::insert_status_change(&mut tx, user_id, status).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::User, user_id.to_string())
            .with_target(body.username.clone()),
    )
    .with_optional_diff(
        None,
        Some(&user_snapshot(&body.username, &body.email, status)),
    );
    record_audit(&state.audit, &event).await?;

    let user = load_one(db, user_id).await?;
    Ok((StatusCode::CREATED, Json(user)))
}

/// `PATCH /users/{user}`: profile mutation. Self-edits proceed with
/// authentication only (mirroring the shipped `PATCH /users/me`); editing
/// someone else requires `update` on `user`.
///
/// # Errors
///
/// 400 validation, 403/401 auth, 404 unknown user, 409 taken field,
/// 500 storage or audit failure.
pub(crate) async fn update_user(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdateUserRequest>,
) -> ApiResult<Json<User>> {
    let db = pool(&state)?;
    let target = store::resolve_user_id(db, &raw).await?;
    let is_self = target == auth.user.id;
    if !is_self {
        authz.require(Action::Update, &per_user(resources::USER, target))?;
    }
    if let Some(username) = body.username.as_deref() {
        validate_username(username)?;
    }
    if let Some(email) = body.email.as_deref() {
        validate_email(email)?;
    }
    if let Some(name) = body.name.as_deref()
        && name.chars().count() > 100
    {
        return Err(validation("name", "must be at most 100 characters"));
    }
    if let Some(field) =
        store::find_taken_field(db, body.username.as_deref(), body.email.as_deref(), target).await?
    {
        return Err(ApiError::from(libredev_common::Error::conflict(format!(
            "The {field} is already in use."
        ))));
    }

    let before = store::fetch_user_row(db, target).await?;
    let mut conn = db
        .acquire()
        .await
        .map_err(|error| internal("acquire", &error))?;
    store::update_user_profile(
        &mut conn,
        target,
        body.username.as_deref(),
        body.email.as_deref(),
        body.name.as_deref(),
        body.avatar_url.as_deref(),
    )
    .await?;
    drop(conn);

    let after = store::fetch_user_row(db, target).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.to_string())
            .with_target(before.username.clone()),
    )
    .with_optional_diff(
        Some(&user_snapshot(
            &before.username,
            &before.email,
            &before.status,
        )),
        Some(&user_snapshot(&after.username, &after.email, &after.status)),
    );
    record_audit(&state.audit, &event).await?;

    Ok(Json(load_one(db, target).await?))
}

/// `PUT /users/{user}/profile`: the spec-02 owner surface for full name
/// and avatar. The owner path needs no permission; admins use `update` on
/// `user`.
///
/// # Errors
///
/// 400 validation, 403/401 auth, 404 unknown user, 500 storage or audit.
pub(crate) async fn update_profile(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdateProfileRequest>,
) -> ApiResult<Json<User>> {
    let db = pool(&state)?;
    let target = store::resolve_user_id(db, &raw).await?;
    if target != auth.user.id {
        authz.require(Action::Update, &per_user(resources::USER, target))?;
    }
    if let Some(name) = body.name.as_deref()
        && name.chars().count() > 100
    {
        return Err(validation("name", "must be at most 100 characters"));
    }
    let before = store::fetch_user_row(db, target).await?;
    let mut conn = db
        .acquire()
        .await
        .map_err(|error| internal("acquire", &error))?;
    store::update_user_profile(
        &mut conn,
        target,
        None,
        None,
        body.name.as_deref(),
        body.avatar_url.as_deref(),
    )
    .await?;
    drop(conn);

    let after = store::fetch_user_row(db, target).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.to_string())
            .with_target(before.username.clone()),
    )
    .with_optional_diff(
        Some(&user_snapshot(
            &before.username,
            &before.email,
            &before.status,
        )),
        Some(&user_snapshot(&after.username, &after.email, &after.status)),
    );
    record_audit(&state.audit, &event).await?;

    Ok(Json(load_one(db, target).await?))
}

/// `PUT /users/{user}/password`: admin reset (`update` on `user`) or a
/// self-service change that proves the current password. Every session is
/// revoked afterwards (spec 10 revocation matrix).
///
/// # Errors
///
/// 400 validation, 403 wrong current password or missing permission,
/// 404 unknown user, 500 storage or audit failure.
pub(crate) async fn change_password(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdatePasswordRequest>,
) -> ApiResult<Json<User>> {
    let db = pool(&state)?;
    let target = store::resolve_user_id(db, &raw).await?;
    let is_self = target == auth.user.id;
    let row = store::fetch_user_row(db, target).await?;
    if is_self {
        let Some(old_password) = body.old_password.as_deref() else {
            return Err(validation(
                "old_password",
                "changing your own password requires the current one",
            ));
        };
        let stored = row
            .hashed_password
            .as_deref()
            .map_or_else(String::new, |bytes| {
                String::from_utf8_lossy(bytes).into_owned()
            });
        if stored.is_empty() || !state.auth.passwords().verify(old_password, &stored) {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "The provided password is incorrect.",
            )));
        }
    } else {
        authz.require(Action::Update, &per_user(resources::USER, target))?;
    }
    crate::authn::passwords::validate_password(
        &body.password,
        crate::authn::passwords::DEFAULT_ENTROPY_FLOOR,
    )
    .map_err(|error| validation("password", error.message()))?;
    let hashed = state
        .auth
        .passwords()
        .hash(&body.password)
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not hash password.").with_detail(error),
            )
        })?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::set_password(&mut tx, target, hashed.as_bytes()).await?;
    revoke_all_sessions(&state, &mut tx, target).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.to_string())
            .with_target(row.username.clone()),
    );
    let mut diff = std::collections::BTreeMap::new();
    diff.insert(
        "hashed_password".to_owned(),
        AuditDiffField {
            old: None,
            new: None,
            secret: true,
        },
    );
    let event = event
        .with_diff_map(diff)
        .with_additional(json!({ "password_changed": true }));
    record_audit(&state.audit, &event).await?;

    Ok(Json(load_one(db, target).await?))
}

/// `PUT /users/{user}/status/activate`.
///
/// # Errors
///
/// Propagates [`apply_status_change`].
pub(crate) async fn activate_user(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
) -> ApiResult<Json<User>> {
    set_status(&state, &authz, &auth, &parts, &raw, StatusChange::Activate).await
}

/// `PUT /users/{user}/status/suspend`. Refuses suspending yourself or a
/// holder of the site `owner` role (mirrors the upstream lifecycle
/// protections).
///
/// # Errors
///
/// Propagates [`apply_status_change`].
pub(crate) async fn suspend_user(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
) -> ApiResult<Json<User>> {
    set_status(&state, &authz, &auth, &parts, &raw, StatusChange::Suspend).await
}

async fn set_status(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    auth: &AuthContext,
    parts: &Parts,
    raw: &str,
    change: StatusChange,
) -> ApiResult<Json<User>> {
    let db = pool(state)?;
    let target = store::resolve_user_id(db, raw).await?;
    authz.require(Action::Update, &per_user(resources::USER, target))?;
    let user = apply_status_change(state, parts, auth, target, change).await?;
    Ok(Json(user))
}

/// `DELETE /users/{user}`: soft delete plus role/group/membership cleanup
/// and session revocation. Self-delete and deleting a user who still owns
/// workspaces are refused.
///
/// # Errors
///
/// 403 self-delete, 409 live workspaces, 404 unknown user, 500 storage or
/// audit failure.
pub(crate) async fn delete_user(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let db = pool(&state)?;
    let target = store::resolve_user_id(db, &raw).await?;
    if target == auth.user.id {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "You cannot delete your own account.",
        )));
    }
    authz.require(Action::Delete, &per_user(resources::USER, target))?;
    if store::count_live_workspaces(db, target).await? > 0 {
        // Deviation from upstream (which answers 417): spec 17 has no
        // 417 in the catalog, so the conflict shape carries the refusal.
        return Err(ApiError::from(libredev_common::Error::conflict(
            "This user still owns workspaces. Delete them first.",
        )));
    }

    let before = store::fetch_user_row(db, target).await?;
    let roles = store::roles_for_user(db, target).await?;
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    if !store::soft_delete_user(&mut tx, target).await? {
        return Err(not_found());
    }
    store::delete_role_assignments(&mut tx, target, None).await?;
    store::delete_group_memberships(&mut tx, target).await?;
    revoke_all_sessions(&state, &mut tx, target).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    crate::authorization::invalidate_role_cache();

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Delete,
        AuditResource::new(AuditResourceType::User, target.to_string())
            .with_target(before.username.clone())
            .with_deleted(true),
    )
    .with_optional_diff(
        Some(&user_snapshot(
            &before.username,
            &before.email,
            &before.status,
        )),
        None,
    )
    .with_additional(json!({
        "roles": roles.iter().map(|role| role.name.clone()).collect::<Vec<_>>(),
    }));
    record_audit(&state.audit, &event).await?;

    Ok(Json(json!({
        "id": target,
        "username": before.username,
        "deleted": true,
    })))
}

/// `GET /users/{user}/organizations`: spec-02 membership lookup. The
/// subject sees their own rows; everyone else needs `read` on `user`.
///
/// # Errors
///
/// 403/401 auth, 404 unknown user, 500 storage failure.
pub(crate) async fn list_user_organizations(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let db = pool(&state)?;
    let target = store::resolve_user_id(db, &raw).await?;
    if target != auth.user.id {
        authz.require(Action::Read, &per_user(resources::USER, target))?;
    }
    let orgs = store::list_organizations_for_user(db, target).await?;
    Ok(Json(json!({ "organizations": orgs })))
}

/// `GET /users/roles`: the assignable role catalog (site and org scope,
/// with grant statements). Gated by `read` on `user`.
///
/// # Errors
///
/// 403/401 auth, 500 storage failure.
pub(crate) async fn list_roles(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
) -> ApiResult<Json<serde_json::Value>> {
    let db = pool(&state)?;
    authz.require(Action::Read, &type_set(resources::USER))?;
    let roles = store::list_roles(db, None).await?;
    Ok(Json(json!({ "roles": roles })))
}

/// `PUT /users/{user}/roles`: replace the site-scope role set. Requires
/// `assign` on `assign_role`.
///
/// # Errors
///
/// 400 unknown site role, 403 missing permission, 404 unknown user,
/// 500 storage or audit failure.
pub(crate) async fn update_site_roles(
    State(state): State<AppState>,
    authz: crate::authorization::Authorizer,
    auth: AuthContext,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdateSiteRolesRequest>,
) -> ApiResult<Json<User>> {
    let db = pool(&state)?;
    let target = store::resolve_user_id(db, &raw).await?;
    authz.require(Action::Assign, &type_set(resources::ASSIGN_ROLE))?;
    let roles = store::resolve_role_names(db, &body.roles, None).await?;
    let row = store::fetch_user_row(db, target).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::delete_role_assignments(&mut tx, target, Some(SITE_ROLE_SENTINEL)).await?;
    for role in &roles {
        store::assign_role(&mut tx, role.id, target, SITE_ROLE_SENTINEL).await?;
    }
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, target.to_string())
            .with_target(row.username.clone()),
    )
    .with_additional(json!({
        "site_roles": roles.iter().map(|role| role.name.clone()).collect::<Vec<_>>(),
    }));
    record_audit(&state.audit, &event).await?;

    Ok(Json(load_one(db, target).await?))
}

pub(crate) fn type_set(resource_type: &str) -> Resource {
    Resource::new(resource_type).in_any_org()
}

pub(crate) fn per_user(resource_type: &str, user_id: Uuid) -> Resource {
    Resource::new(resource_type).with_id(user_id).in_any_org()
}

async fn load_one(db: &sqlx::PgPool, user_id: Uuid) -> ApiResult<User> {
    crate::backfill::users::load(db, std::slice::from_ref(&user_id))
        .await?
        .into_iter()
        .next()
        .ok_or_else(not_found)
}
