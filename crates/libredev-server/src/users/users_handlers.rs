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
    authn::{AuthContext, store::SCOPE_USER_MANAGE},
    authorization::{Action, Resource, invalidate_role_cache, resources},
    backfill::users::User,
};

use super::custom_roles::{model::RoleScope, policy::Authority, store as custom_role_store};
use super::model::{
    CreateUserRequest, UpdatePasswordRequest, UpdateProfileRequest, UpdateSiteRolesRequest,
    UpdateUserRequest,
};
use super::{
    ApiResult, SITE_ROLE_SENTINEL, StatusChange, apply_status_change, internal, not_found, pool,
    record_audit_tx, revoke_all_sessions, store, user_snapshot, validate_email, validate_username,
    validation,
};

/// `POST /users`: admin create. The row, its organization memberships, and
/// the status trail commit together; password hashing reuses the shared
/// `PasswordHasher`. With `disable_password_auth` set, provisioning a human
/// account with a password is refused (403) for every caller including
/// owners; password-free human creation and machine principals stay
/// available, and the RBAC checks run before and independently of the
/// deployment switch.
///
/// # Errors
///
/// 400 validation, 403 missing permission or password provisioning while
/// `disable_password_auth` is set, 409 taken username/email,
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
    // Owner break-glass extends only to full-scope credentials. The RBAC
    // site wildcard resolves for every deployment owner regardless of what
    // their token names, so the credential's scope vocabulary is enforced
    // here: a read-only owner PAT cannot reach user administration, while
    // `user:manage` and `libredev:all` credentials (including browser
    // sessions) keep the intended behavior.
    auth.require_scope(SCOPE_USER_MANAGE)?;

    validate_username(&body.username)?;
    if !body.service_account {
        validate_email(&body.email)?;
    }
    let name = body.name.as_deref().unwrap_or(body.username.as_str());
    if name.chars().count() > 100 {
        return Err(validation("name", "must be at most 100 characters"));
    }
    let login_type = if body.service_account {
        if let Some(requested) = body.login_type.as_deref()
            && requested != "none"
        {
            return Err(validation(
                "login_type",
                "service accounts must use login type 'none'",
            ));
        }
        "none"
    } else {
        if body.login_type.as_deref() == Some("none") {
            return Err(validation(
                "login_type",
                "login type 'none' requires a service account",
            ));
        }
        if body
            .login_type
            .as_deref()
            .is_some_and(|value| value != "password")
        {
            return Err(validation(
                "login_type",
                "only the password login type is implemented for human users",
            ));
        }
        "password"
    };
    if body.service_account && !body.email.is_empty() {
        return Err(validation(
            "email",
            "email cannot be set for service accounts",
        ));
    }
    let status = body.status.as_deref().unwrap_or(if body.service_account {
        "active"
    } else {
        "dormant"
    });
    if body.service_account && status == "dormant" {
        return Err(validation("status", "service accounts cannot be dormant"));
    }
    if (body.service_account && !matches!(status, "active" | "suspended"))
        || (!body.service_account && !matches!(status, "dormant" | "active"))
    {
        return Err(validation("status", "invalid initial account status"));
    }
    let password = body
        .password
        .as_deref()
        .filter(|password| !password.is_empty());
    if body.service_account && password.is_some() {
        return Err(validation(
            "password",
            "password cannot be set for service accounts",
        ));
    }
    // Deployment password kill switch (`disable_password_auth`, owned by
    // the configuration-root lane). Provisioning a human account WITH a
    // password provisions a sign-in credential, so the switch refuses it
    // here — for every caller, owners included (this runs after the RBAC
    // checks, never instead of them). Creating a human account WITHOUT a
    // password stays available (the row simply carries no credential while
    // password sign-in is off), and the RBAC-gated admin reset in
    // [`change_password`] remains available as break-glass credential
    // management. The separate first-run bootstrap policy is untouched.
    if password.is_some() && state.config.disable_password_auth {
        return Err(ApiError::from(
            libredev_common::Error::forbidden(
                "Password authentication is disabled by the deployment administrator.",
            )
            .with_validation(
                "password",
                "password provisioning is disabled while password authentication is off",
            ),
        ));
    }
    if let Some(password) = password {
        crate::authn::passwords::validate_password(
            password,
            crate::authn::passwords::DEFAULT_ENTROPY_FLOOR,
        )
        .map_err(|error| validation("password", error.message()))?;
    }
    let organization_ids = match body.organization_ids.or_else(|| {
        body.organization_id
            .map(|organization_id| vec![organization_id])
    }) {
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
        if body.service_account {
            // The any-org create check above is only a coarse gate. Machine
            // principals must additionally be creatable in every target org;
            // an org-A administrator cannot create one in org B.
            authz.require(
                Action::Create,
                &crate::authorization::Resource::new(resources::USER).in_org(*organization_id),
            )?;
        }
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
        login_type,
        body.service_account,
    )
    .await?;
    state
        .ensure_git_ssh_key_for_new_user(&mut tx, user_id)
        .await?;
    for organization_id in &organization_ids {
        store::add_organization_member(&mut tx, *organization_id, user_id).await?;
    }
    store::insert_status_change(&mut tx, user_id, status).await?;
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Create,
        AuditResource::new(AuditResourceType::User, user_id.to_string())
            .with_target(body.username.clone()),
    )
    .with_optional_diff(
        None,
        Some(&user_snapshot(
            &body.username,
            &body.email,
            status,
            login_type,
        )),
    );
    // The audit trail commits inside the create transaction: no crash window
    // between the user row and the record that created it.
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    if body.service_account {
        // The durable store reads the committed row through its default
        // implementation. Memory-only stores insert the matching `none`
        // principal so subsequent PAT issuance and authentication use the
        // same identity as the API projection.
        state
            .auth
            .store()
            .create_service_account(
                user_id,
                &body.username,
                crate::authn::store::Role::Member,
                match status {
                    "suspended" => crate::authn::store::UserStatus::Suspended,
                    "dormant" => crate::authn::store::UserStatus::Dormant,
                    _ => crate::authn::store::UserStatus::Active,
                },
            )
            .await?;
    }

    let user = load_one(db, user_id).await?;
    Ok((StatusCode::CREATED, Json(user)))
}

/// `PATCH /users/{user}`: profile mutation. Self-edits proceed with
/// authentication only (mirroring the shipped `PATCH /users/me`); editing
/// someone else requires `update` on `user`. The legacy email field is
/// rejected on every caller: address changes use the verified workflow, which
/// also revokes target credentials and writes the security audit atomically.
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
        require_principal_action(&state, &authz, target, resources::USER, Action::Update).await?;
    }
    if body.email.is_some() {
        return Err(validation(
            "email",
            "email changes require the verified email-change workflow",
        ));
    }
    if let Some(username) = body.username.as_deref() {
        validate_username(username)?;
    }
    if let Some(name) = body.name.as_deref()
        && name.chars().count() > 100
    {
        return Err(validation("name", "must be at most 100 characters"));
    }
    if let Some(field) =
        store::find_taken_field(db, body.username.as_deref(), None, target).await?
    {
        return Err(ApiError::from(libredev_common::Error::conflict(format!(
            "The {field} is already in use."
        ))));
    }

    let before = store::fetch_user_row(db, target).await?;
    // The post-update snapshot is computed from the request (the store
    // applies `COALESCE` per field and status is untouched), so the audit
    // event can be built inside the mutation transaction without a second
    // read round-trip.
    let after_username = body.username.as_deref().unwrap_or(before.username.as_str());
    let after_email = before.email.as_str();
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::update_user_profile(
        &mut *tx,
        target,
        body.username.as_deref(),
        None,
        body.name.as_deref(),
        body.avatar_url.as_deref(),
    )
    .await?;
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
            &before.login_type,
        )),
        Some(&user_snapshot(
            after_username,
            after_email,
            &before.status,
            &before.login_type,
        )),
    );
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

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
        require_principal_action(&state, &authz, target, resources::USER, Action::Update).await?;
    }
    if let Some(name) = body.name.as_deref()
        && name.chars().count() > 100
    {
        return Err(validation("name", "must be at most 100 characters"));
    }
    let before = store::fetch_user_row(db, target).await?;
    // Username, email, and status are untouched by this surface, so the
    // after-snapshot is known before the write commits.
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::update_user_profile(
        &mut *tx,
        target,
        None,
        None,
        body.name.as_deref(),
        body.avatar_url.as_deref(),
    )
    .await?;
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
            &before.login_type,
        )),
        Some(&user_snapshot(
            &before.username,
            &before.email,
            &before.status,
            &before.login_type,
        )),
    );
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

    Ok(Json(load_one(db, target).await?))
}

/// `PUT /users/{user}/password`: admin reset (`update` on `user`) or a
/// self-service change that proves the current password. Every session is
/// revoked afterwards (spec 10 revocation matrix).
///
/// Deployment password kill switch: `disable_password_auth` turns off
/// password SIGN-IN (login, OTP recovery, password provisioning). This
/// route deliberately stays available as break-glass credential
/// management — the reset is RBAC-gated (`update` on `user`), audited, and
/// useful precisely when sign-in is off; while the switch is set the new
/// password still cannot be used to sign in until an administrator
/// re-enables password authentication (the administrative UI says exactly
/// that).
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
    if row.is_service_account {
        return Err(validation(
            "password",
            "service accounts cannot have a password; issue a scoped API token instead",
        ));
    }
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
        require_principal_action(&state, &authz, target, resources::USER, Action::Update).await?;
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
    store::set_password(&mut *tx, target, hashed.as_bytes()).await?;
    revoke_all_sessions(&state, &mut *tx, target).await?;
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
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;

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
    require_principal_action(state, authz, target, resources::USER, Action::Update).await?;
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
    require_principal_action(&state, &authz, target, resources::USER, Action::Delete).await?;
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
            &before.login_type,
        )),
        None,
    )
    .with_additional(json!({
        "roles": roles.iter().map(|role| role.name.clone()).collect::<Vec<_>>(),
    }));
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    if before.is_service_account {
        state.auth.store().delete_user(target).await?;
    }
    crate::authorization::invalidate_role_cache();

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
        require_principal_action(&state, &authz, target, resources::USER, Action::Read).await?;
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
    let roles = store::list_roles(db, None)
        .await?
        .into_iter()
        .filter(|role| role.organization_id.is_none())
        .collect::<Vec<_>>();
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
    let target_row = store::fetch_user_row(db, target).await?;
    if target_row.is_service_account {
        require_principal_action(
            &state,
            &authz,
            target,
            resources::ASSIGN_ROLE,
            Action::Assign,
        )
        .await?;
    } else {
        authz.require(Action::Assign, &type_set(resources::ASSIGN_ROLE))?;
    }
    // The `assign` gate above is an engine check, and a deployment owner
    // passes it through the resolved site wildcard whatever their token
    // names. Site role replacement is user administration, so the
    // credential's scope vocabulary must cover it as well: read-only owner
    // PATs stop here, and the delegation check below additionally
    // intersects the caller's authority (and fails closed for credentials
    // pinned to concrete resource ids).
    auth.require_scope(SCOPE_USER_MANAGE)?;
    let roles = store::resolve_role_names(db, &body.roles, None).await?;
    let before = store::roles_for_user(db, target)
        .await?
        .into_iter()
        .filter(|role| role.organization_id.is_none())
        .map(|role| role.name)
        .collect::<Vec<_>>();
    let added_role_ids = roles
        .iter()
        .filter(|role| !before.contains(&role.name))
        .map(|role| role.id)
        .collect::<Vec<_>>();
    let authority = if added_role_ids.is_empty() {
        None
    } else {
        Some(Authority::load(&state, &auth).await?)
    };
    if let Some(authority) = &authority {
        let stored = custom_role_store::roles_by_ids(db, RoleScope::Site, &added_role_ids).await?;
        authority.ensure_roles(&stored, RoleScope::Site)?;
    }
    let row = store::fetch_user_row(db, target).await?;

    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    if let Some(authority) = &authority {
        let stored =
            custom_role_store::roles_by_ids_tx(&mut tx, RoleScope::Site, &added_role_ids).await?;
        authority.ensure_roles(&stored, RoleScope::Site)?;
    }
    store::delete_role_assignments(&mut tx, target, Some(SITE_ROLE_SENTINEL)).await?;
    for role in &roles {
        store::assign_role(&mut tx, role.id, target, SITE_ROLE_SENTINEL).await?;
    }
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
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    invalidate_role_cache();

    Ok(Json(load_one(db, target).await?))
}

/// Evaluate an operation on a principal without turning a denial into an
/// error. Human rows retain the existing any-org user-admin behavior. Machine
/// principals are tenant-scoped: every organization containing the principal
/// must grant the requested action.
pub(crate) async fn principal_action_allowed(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    target: Uuid,
    resource_type: &str,
    action: Action,
) -> Result<bool, ApiError> {
    let Some(db) = state.db.as_ref() else {
        // Memory-only auth tests have no tenant rows. Keep the coarse shape;
        // deployment owners still pass through their site wildcard.
        return Ok(authz
            .decision(
                action,
                &Resource::new(resource_type).with_id(target).in_any_org(),
            )
            .is_allow());
    };
    let row = store::fetch_user_row(db, target).await?;
    if !row.is_service_account {
        return Ok(authz
            .decision(
                action,
                &Resource::new(resource_type).with_id(target).in_any_org(),
            )
            .is_allow());
    }
    let organizations = store::list_organizations_for_user(db, target).await?;
    if organizations.is_empty() {
        return Ok(authz
            .decision(action, &Resource::new(resource_type).with_id(target))
            .is_allow());
    }
    for organization in organizations {
        if !authz
            .decision(
                action,
                &Resource::new(resource_type)
                    .with_id(target)
                    .in_org(organization.id),
            )
            .is_allow()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Authorize an operation on a principal. Machine principals use the strict
/// tenant check above; denials keep the canonical generic forbidden envelope.
///
/// # Errors
///
/// Returns storage errors while loading principal facts, or the canonical
/// forbidden envelope when the requested action is not allowed.
pub async fn require_principal_action(
    state: &AppState,
    authz: &crate::authorization::Authorizer,
    target: Uuid,
    resource_type: &str,
    action: Action,
) -> Result<(), ApiError> {
    if principal_action_allowed(state, authz, target, resource_type, action).await? {
        return Ok(());
    }
    Err(ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this action.",
    )))
}

pub(crate) fn type_set(resource_type: &str) -> Resource {
    Resource::new(resource_type).in_any_org()
}

#[allow(dead_code)]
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
