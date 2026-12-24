//! The SCIM provisioning service: create, read, list, replace, patch, and
//! deprovision, all expressed against the existing identity stores.
//!
//! Every mutation runs in one transaction together with its status-trail
//! row, organization membership, external anchor, session revocation
//! (suspension only), and audit event — the same commit discipline as the
//! users lane. Suspension always revokes sessions; deprovisioning by
//! `DELETE` never removes the identity row.

use axum::http::request::Parts;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use uuid::Uuid;

use crate::AppState;
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::users::model::OrganizationResponse;
use crate::users::{
    self, record_audit_tx, revoke_all_sessions, user_snapshot, validate_email, validate_username,
};

use super::error::ScimError;
use super::filter::{Bind, parse_filter};
use super::model::{
    SCHEMA_PATCH_OP, ScimUserRow, attribute, attribute_bool, attribute_string, formatted_name,
    mapped_attribute, primary_email, sanitize_username, user_resource,
};
use super::store;
use super::{SCIM_MAX_RESULTS, internal, pool};

/// Provisioned identities authenticate through the connected IdP; the
/// platform never stores a password for them. `"oidc"` is the lifecycle
/// spelling the authn layer maps to SSO-only login.
const SCIM_LOGIN_TYPE: &str = "oidc";

/// The organization one SCIM directory owns. All reads, lists, mutations,
/// and new memberships are scoped to it.
pub(crate) struct Directory {
    pub(crate) organization: OrganizationResponse,
}

/// Resolve the directory organization from config (`scim.organization` by
/// name or id, else the deployment's default organization). A missing or
/// unknown organization is a deployment error: answer 500 with the knob
/// named in the log rather than silently serving the wrong directory.
pub(crate) async fn resolve_directory(state: &AppState) -> Result<Directory, ScimError> {
    let db = pool(state)?;
    let configured = state.config.scim.as_ref().ok_or_else(ScimError::disabled)?;
    let organization = match configured.organization.as_deref() {
        Some(raw) => users::store::resolve_organization(db, raw)
            .await
            .map_err(|_| {
                internal_directory_error(&format!(
                    "scim.organization {raw:?} does not name a live organization"
                ))
            })?,
        None => {
            let default_id = users::store::default_organization_id(db)
                .await
                .map_err(|_| {
                    internal_directory_error("the default organization could not be read")
                })?
                .ok_or_else(|| {
                    internal_directory_error(
                        "no default organization exists; set scim.organization",
                    )
                })?;
            users::store::resolve_organization(db, &default_id.to_string())
                .await
                .map_err(|_| {
                    internal_directory_error("the default organization could not be resolved")
                })?
        }
    };
    Ok(Directory { organization })
}

fn internal_directory_error(detail: &str) -> ScimError {
    tracing::warn!(detail, "SCIM directory is misconfigured");
    ScimError::internal()
}

/// Map a SCIM `active` intent onto a lifecycle status transition, writing
/// the status trail, revoking sessions on suspension, and recording the
/// audit event on one transaction. Returns whether a transition happened;
/// idempotent calls are side-effect free.
pub(crate) async fn set_active(
    state: &AppState,
    parts: &Parts,
    directory: &Directory,
    row: &ScimUserRow,
    active: bool,
) -> Result<bool, ScimError> {
    let desired = match active {
        true => "active",
        false => "suspended",
    };
    if row.status == desired {
        return Ok(false);
    }
    let db = pool(state)?;
    let mut tx = db.begin().await.map_err(|e| internal("begin", &e))?;
    users::store::update_user_status(&mut tx, row.id, desired).await?;
    users::store::insert_status_change(&mut tx, row.id, desired).await?;
    if !active {
        // Suspension must take credential effect immediately (spec 10
        // revocation matrix), same as the users lane's suspend route. The
        // role cache covers group-derived grants, so refresh it too.
        revoke_all_sessions(state, &mut tx, row.id).await?;
    }
    let event = scim_event(parts, AuditAction::Write, row, directory)
        .with_optional_diff(
            Some(&user_snapshot(
                &row.username,
                &row.email,
                &row.status,
                &row.login_type,
            )),
            Some(&user_snapshot(
                &row.username,
                &row.email,
                desired,
                &row.login_type,
            )),
        )
        .with_additional(json!({
            "automatic_actor": "libredev",
            "automatic_subsystem": "scim",
            "status": desired,
            "external_id": row.external_id,
        }));
    record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit().await.map_err(|e| internal("commit", &e))?;
    crate::authorization::invalidate_role_cache();
    Ok(true)
}

/// The audit skeleton every SCIM mutation records: user resource,
/// directory organization, and the `automatic_subsystem = "scim"` tag
/// (the provisioner is not a real user, so the actor id stays nil —
/// `AuditEvent::new` leaves it unset and the store binds nil).
fn scim_event(
    parts: &Parts,
    action: AuditAction,
    row: &ScimUserRow,
    directory: &Directory,
) -> AuditEvent {
    AuditEvent::new(
        parts,
        action,
        AuditResource::new(AuditResourceType::User, row.id.to_string())
            .with_target(row.username.clone())
            .in_organization(directory.organization.id),
    )
}

/// Render the SCIM resource document for a row.
#[must_use]
pub(crate) fn resource(row: &ScimUserRow) -> Value {
    user_resource(row)
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

/// `POST /Users`.
///
/// Idempotency ladder (RFC 7644 section 3.3 plus the platform rule that
/// deprovisioning suspends instead of deleting):
///
/// 1. a live user already linked to `externalId` whose username or email
///    the request also claims → apply the `active` flag and return `200`
///    with that user (replayed create); a foreign identity riding a known
///    externalId is a `409` `uniqueness` conflict;
/// 2. a *suspended* user claiming the username/email (and no live owner of
///    `externalId`) → take the row over: link, membership, `active` flag,
///    `200` (re-provisioning after the IdP "deleted" the user);
/// 3. a *live* user claiming the username or email → `409` `uniqueness`;
/// 4. otherwise → create, with organization membership, status trail,
///    anchor, Git SSH key, and audit row on one transaction, `201`.
pub(crate) async fn create_user(
    state: &AppState,
    parts: &Parts,
    directory: &Directory,
    attributes: &Map<String, Value>,
) -> Result<(bool, ScimUserRow), ScimError> {
    let db = pool(state)?;
    let email = primary_email(attributes)
        .ok_or_else(|| ScimError::invalid_value("a primary email is required to create a user"))?;
    validate_email(&email)?;

    let username = derive_username(state, attributes)?;
    let name = formatted_name(attributes).unwrap_or_else(|| username.clone());
    if name.chars().count() > 100 {
        return Err(ScimError::invalid_value(
            "name.formatted must be at most 100 characters",
        ));
    }
    let external_id = attribute_string(attributes, "externalId")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let active = match attribute_bool(attributes, "active") {
        Some(Ok(active)) => active,
        Some(Err(())) => return Err(ScimError::invalid_value("active must be a boolean")),
        None => true,
    };

    // (1) external-anchor replay.
    if let Some(external_id) = &external_id {
        match store::user_by_external_id(db, external_id).await? {
            Some(existing) => {
                // The anchor names one account. Treat the request as a replay
                // (and converge the `active` flag) only when it also claims
                // that account's username or email; a foreign identity riding
                // a known externalId is a conflict, not a rename.
                let same_identity = existing.username.eq_ignore_ascii_case(&username)
                    || existing.email.eq_ignore_ascii_case(&email);
                if !same_identity {
                    return Err(ScimError::uniqueness(format!(
                        "externalId {external_id:?} is already attached to another user"
                    )));
                }
                ensure_directory_membership(state, directory, existing.id).await?;
                set_active(state, parts, directory, &existing, active).await?;
                let current = reload(state, directory, existing.id).await?;
                return Ok((false, current));
            }
            // No live user owns the anchor. If the anchor row itself exists,
            // its user was hard-removed: refuse rather than silently
            // re-pointing a historical anchor. Otherwise the anchor is free
            // and the create proceeds to link it.
            None if store::external_id_taken(db, external_id).await? => {
                return Err(ScimError::uniqueness(format!(
                    "externalId {external_id:?} is attached to a deleted user"
                )));
            }
            None => {}
        }
    }

    // (2)/(3) username and email collision. Any live claimant conflicts;
    // an all-suspended set is adoptable (re-provisioning after the IdP
    // "deleted" the user).
    let claimants = store::users_matching_username_or_email(db, &username, &email).await?;
    if let Some(live) = claimants.iter().find(|row| row.status != "suspended") {
        return Err(ScimError::uniqueness(format!(
            "a user already exists with username {:?} or email {:?}",
            live.username, live.email
        )));
    }
    if let Some(existing) = claimants.first() {
        return Ok((
            false,
            adopt_suspended_user(
                state,
                parts,
                directory,
                existing,
                external_id.as_deref(),
                active,
            )
            .await?,
        ));
    }

    // (4) fresh create.
    let status = if active { "active" } else { "suspended" };
    let mut tx = db.begin().await.map_err(|e| internal("begin", &e))?;
    let user_id = users::store::insert_user(
        &mut tx,
        &username,
        &email,
        &name,
        // SCIM identities authenticate through the IdP; the platform
        // never stores a password for them.
        None,
        status,
        SCIM_LOGIN_TYPE,
        false,
    )
    .await?;
    state
        .ensure_git_ssh_key_for_new_user(&mut tx, user_id)
        .await?;
    users::store::add_organization_member(&mut tx, directory.organization.id, user_id).await?;
    users::store::insert_status_change(&mut tx, user_id, status).await?;
    if let Some(external_id) = &external_id {
        store::put_external_id_tx(&mut tx, user_id, external_id)
            .await
            .map_err(|error| scim_unique_conflict(error, "externalId"))?;
    }
    let event = scim_event(
        parts,
        AuditAction::Create,
        &ScimUserRow {
            id: user_id,
            username: username.clone(),
            email: email.clone(),
            name: name.clone(),
            external_id: external_id.clone(),
            status: status.to_owned(),
            login_type: SCIM_LOGIN_TYPE.to_owned(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
        directory,
    )
    .with_optional_diff(
        None,
        Some(&user_snapshot(&username, &email, status, SCIM_LOGIN_TYPE)),
    )
    .with_additional(json!({
        "automatic_actor": "libredev",
        "automatic_subsystem": "scim",
        "external_id": external_id,
    }));
    record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit().await.map_err(|e| internal("commit", &e))?;

    let created = reload(state, directory, user_id).await?;
    Ok((true, created))
}

/// Take over a suspended identity: attach the anchor, join the directory,
/// apply the requested `active` intent, and audit. Shared by create-ladder
/// step (2).
async fn adopt_suspended_user(
    state: &AppState,
    parts: &Parts,
    directory: &Directory,
    existing: &ScimUserRow,
    external_id: Option<&str>,
    active: bool,
) -> Result<ScimUserRow, ScimError> {
    let db = pool(state)?;
    if let Some(external_id) = external_id
        && existing.external_id.as_deref() != Some(external_id)
    {
        let mut tx = db.begin().await.map_err(|e| internal("begin", &e))?;
        store::put_external_id_tx(&mut tx, existing.id, external_id)
            .await
            .map_err(|error| scim_unique_conflict(error, "externalId"))?;
        let event =
            scim_event(parts, AuditAction::Write, existing, directory).with_additional(json!({
                "automatic_actor": "libredev",
                "automatic_subsystem": "scim",
                "adopted_suspended_user": true,
                "external_id": external_id,
            }));
        record_audit_tx(&state.audit, &mut tx, &event).await?;
        tx.commit().await.map_err(|e| internal("commit", &e))?;
    }
    ensure_directory_membership(state, directory, existing.id).await?;
    let current = reload(state, directory, existing.id).await?;
    if current.status == "suspended" && active {
        set_active(state, parts, directory, &current, true).await?;
        return reload(state, directory, existing.id).await;
    }
    Ok(current)
}

/// Join the directory organization if the user has not already (`ON
/// CONFLICT DO NOTHING` inside the users store keeps this cheap and
/// replay-safe).
async fn ensure_directory_membership(
    state: &AppState,
    directory: &Directory,
    user_id: Uuid,
) -> Result<(), ScimError> {
    let db = pool(state)?;
    if users::store::organization_has_member(db, directory.organization.id, user_id).await? {
        return Ok(());
    }
    let mut tx = db.begin().await.map_err(|e| internal("begin", &e))?;
    users::store::add_organization_member(&mut tx, directory.organization.id, user_id).await?;
    tx.commit().await.map_err(|e| internal("commit", &e))?;
    Ok(())
}

/// Derive the platform username from the configured attribute mapping.
/// The chain is: configured path → `userName` → the email's local part;
/// each candidate is sanitized into the users lane's username rule, and
/// the first non-empty result wins.
fn derive_username(state: &AppState, attributes: &Map<String, Value>) -> Result<String, ScimError> {
    let configured_path = state
        .config
        .scim
        .as_ref()
        .and_then(|scim| scim.username_attribute.as_deref())
        .unwrap_or("userName");
    let mut candidates: Vec<String> = Vec::new();
    if let Some(value) =
        mapped_attribute(attributes, configured_path).filter(|v| !v.trim().is_empty())
    {
        candidates.push(value);
    }
    if configured_path != "userName"
        && let Some(value) =
            attribute_string(attributes, "userName").filter(|v| !v.trim().is_empty())
    {
        candidates.push(value.to_owned());
    }
    if let Some(email) = primary_email(attributes)
        && let Some(local) = email.split('@').next()
    {
        candidates.push(local.to_owned());
    }
    for candidate in candidates {
        let sanitized = sanitize_username(&candidate);
        if sanitized.is_empty() {
            continue;
        }
        validate_username(&sanitized).map_err(|_| {
            ScimError::invalid_value(
                "the mapped username attribute is not a valid userName (1-64 characters of [A-Za-z0-9_-])",
            )
        })?;
        return Ok(sanitized);
    }
    Err(ScimError::invalid_value(
        "no usable username: provide userName (or map scim.username_attribute to a populated attribute)",
    ))
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

/// `GET /Users/{id}`. Non-UUID ids cannot name a resource → 404.
pub(crate) async fn get_user(
    state: &AppState,
    directory: &Directory,
    raw_id: &str,
) -> Result<ScimUserRow, ScimError> {
    let db = pool(state)?;
    let Some(id) = store::parse_resource_id(raw_id) else {
        return Err(ScimError::resource_not_found(raw_id));
    };
    store::user_in_directory(db, directory.organization.id, id)
        .await?
        .ok_or_else(|| ScimError::resource_not_found(raw_id))
}

/// Fresh read after a mutation (also refreshes `updated_at` and the
/// external anchor for the response).
async fn reload(
    state: &AppState,
    directory: &Directory,
    user_id: Uuid,
) -> Result<ScimUserRow, ScimError> {
    let db = pool(state)?;
    store::user_in_directory(db, directory.organization.id, user_id)
        .await?
        .ok_or_else(ScimError::internal)
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

/// A parsed `GET /Users` page request.
pub(crate) struct ListParams {
    pub(crate) start_index: i64,
    pub(crate) count: i64,
    pub(crate) filter: Option<String>,
}

/// Parse pagination/filter query parameters into validated bounds
/// (`count` outside `0..=200` is clamped, per `ServiceProviderConfig`).
///
/// # Errors
///
/// `invalidSyntax` for malformed `startIndex`/`count` values.
pub(crate) fn parse_list_params(query: &HashMap<String, String>) -> Result<ListParams, ScimError> {
    let mut start_index = 1;
    let mut count = super::SCIM_DEFAULT_RESULTS;
    let mut filter = None;
    for (name, value) in query {
        match name.as_str() {
            "startIndex" => {
                start_index = value
                    .parse::<i64>()
                    .map_err(|_| ScimError::invalid_syntax("startIndex must be an integer"))?;
            }
            "count" => {
                count = value
                    .parse::<i64>()
                    .map_err(|_| ScimError::invalid_syntax("count must be an integer"))?;
            }
            "filter" => filter = Some(value.clone()),
            _ => {}
        }
    }
    Ok(ListParams {
        start_index: start_index.max(1),
        count: count.clamp(0, SCIM_MAX_RESULTS),
        filter,
    })
}

/// `GET /Users`: one directory page plus the RFC `ListResponse` total.
pub(crate) async fn list_users(
    state: &AppState,
    directory: &Directory,
    params: &ListParams,
) -> Result<(Vec<ScimUserRow>, i64), ScimError> {
    let db = pool(state)?;
    let mut binds: Vec<Bind> = Vec::new();
    let mut predicate = None;
    if let Some(raw_filter) = &params.filter
        && !raw_filter.trim().is_empty()
    {
        let expr = parse_filter(raw_filter)?;
        // $1 is reserved for the organization bind in the store.
        let mut index = 2;
        predicate = Some(expr.compile(&mut binds, &mut index)?);
    }
    if params.count == 0 {
        // `count=0` asks for the total only (spec 3.4.2.4 search example).
        let (rows, total) = store::list_directory_users(
            db,
            directory.organization.id,
            predicate.as_deref(),
            &binds,
            0,
            0,
        )
        .await?;
        debug_assert!(rows.is_empty());
        return Ok((rows, total));
    }
    let offset = params.start_index - 1;
    store::list_directory_users(
        db,
        directory.organization.id,
        predicate.as_deref(),
        &binds,
        params.count,
        offset,
    )
    .await
    .map_err(ScimError::from)
}

// ---------------------------------------------------------------------------
// Replace / Patch
// ---------------------------------------------------------------------------

/// `PUT /Users/{id}`: attribute replace. `userName` is immutable (matching
/// the users lane, where renames are not a supported operation);
/// `emails`/`name`/`active`/`externalId` are honored. Idempotent: a PUT
/// that changes nothing writes no audit row.
pub(crate) async fn replace_user(
    state: &AppState,
    parts: &Parts,
    directory: &Directory,
    raw_id: &str,
    attributes: &Map<String, Value>,
) -> Result<ScimUserRow, ScimError> {
    let current = get_user(state, directory, raw_id).await?;
    let db = pool(state)?;

    if let Some(user_name) = attribute_string(attributes, "userName")
        && user_name != current.username
    {
        return Err(ScimError::invalid_value(format!(
            "changing 'userName' is not supported (current value: {:?})",
            current.username
        )));
    }
    let email = primary_email(attributes).filter(|email| email != &current.email);
    if let Some(email) = &email {
        validate_email(email)?;
        // The users-lane uniqueness probe (self-excluded) is the single
        // answer here; the unique index stays the race guard.
        if users::store::find_taken_field(db, None, Some(email), current.id)
            .await?
            .is_some()
        {
            return Err(ScimError::uniqueness("that email is already in use"));
        }
    }
    let name = formatted_name(attributes).filter(|name| name != &current.name);
    if let Some(name) = &name
        && name.chars().count() > 100
    {
        return Err(ScimError::invalid_value(
            "name.formatted must be at most 100 characters",
        ));
    }
    let external_id = attribute_string(attributes, "externalId")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .filter(|value| Some(value.as_str()) != current.external_id.as_deref());
    let requested_active = match attribute_bool(attributes, "active") {
        Some(Ok(active)) => Some(active),
        Some(Err(())) => return Err(ScimError::invalid_value("active must be a boolean")),
        None => None,
    };

    let has_profile_change = email.is_some() || name.is_some();
    if !has_profile_change && external_id.is_none() {
        if let Some(active) = requested_active {
            set_active(state, parts, directory, &current, active).await?;
        }
        return reload(state, directory, current.id).await;
    }

    let mut tx = db.begin().await.map_err(|e| internal("begin", &e))?;
    users::store::update_user_profile(
        &mut tx,
        current.id,
        None,
        email.as_deref(),
        name.as_deref(),
        None,
    )
    .await?;
    if let Some(external_id) = &external_id {
        store::put_external_id_tx(&mut tx, current.id, external_id)
            .await
            .map_err(|error| scim_unique_conflict(error, "externalId"))?;
    }
    let after_email = email.clone().unwrap_or_else(|| current.email.clone());
    let event = scim_event(parts, AuditAction::Write, &current, directory)
        .with_optional_diff(
            Some(&user_snapshot(
                &current.username,
                &current.email,
                &current.status,
                &current.login_type,
            )),
            Some(&user_snapshot(
                &current.username,
                &after_email,
                &current.status,
                &current.login_type,
            )),
        )
        .with_additional(json!({
            "automatic_actor": "libredev",
            "automatic_subsystem": "scim",
            "external_id": external_id,
            "email_changed": email.is_some(),
            "name_changed": name.is_some(),
        }));
    record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit().await.map_err(|e| internal("commit", &e))?;

    if let Some(active) = requested_active {
        // Re-read after the profile commit so the status guard sees fresh
        // rows; `set_active` no-ops when already at the desired status.
        let current = reload(state, directory, current.id).await?;
        set_active(state, parts, directory, &current, active).await?;
    }
    reload(state, directory, current.id).await
}

/// `PATCH /Users/{id}` (RFC 7644 section 3.5.2, `PatchOp` message). The
/// lifecycle attribute `active` is honored through both value forms
/// (`{"op":"replace","path":"active","value":false}` and
/// `{"op":"replace","value":{"active":false}}`); a `remove` of `active`
/// suspends. Operations on unmanaged paths are ignored so strict IdP patch
/// batches that also carry unmanaged attributes still land the lifecycle
/// change.
pub(crate) async fn patch_user(
    state: &AppState,
    parts: &Parts,
    directory: &Directory,
    raw_id: &str,
    body: &Map<String, Value>,
) -> Result<ScimUserRow, ScimError> {
    let current = get_user(state, directory, raw_id).await?;
    if let Some(schemas) = attribute(body, "schemas") {
        let declares_patch = schemas.as_array().is_some_and(|list| {
            list.iter()
                .any(|schema| schema.as_str() == Some(SCHEMA_PATCH_OP))
        });
        if !declares_patch {
            return Err(ScimError::invalid_syntax(format!(
                "a PATCH body must declare the {SCHEMA_PATCH_OP} schema"
            )));
        }
    }
    let operations = attribute(body, "Operations")
        .and_then(Value::as_array)
        .ok_or_else(|| ScimError::invalid_syntax("a PATCH body needs an Operations array"))?;
    if operations.is_empty() {
        return Err(ScimError::invalid_syntax("Operations must not be empty"));
    }

    let mut requested_active: Option<bool> = None;
    for operation in operations {
        let operation = operation
            .as_object()
            .ok_or_else(|| ScimError::invalid_syntax("each operation must be an object"))?;
        let op = attribute_string(operation, "op")
            .ok_or_else(|| ScimError::invalid_syntax("each operation needs an 'op'"))?
            .to_ascii_lowercase();
        let path_targets_active = match attribute(operation, "path") {
            Some(Value::String(path)) => Some(path.eq_ignore_ascii_case("active")),
            Some(Value::Object(path)) => Some(
                path.get("value")
                    .and_then(Value::as_str)
                    .is_some_and(|value| value.eq_ignore_ascii_case("active")),
            ),
            Some(_) => {
                return Err(ScimError::invalid_syntax("operation path must be a string"));
            }
            None => None,
        };
        match op.as_str() {
            "add" | "replace" => {
                if path_targets_active == Some(true) {
                    requested_active = Some(match attribute(operation, "value") {
                        Some(Value::Bool(active)) => *active,
                        Some(Value::String(text)) => match text.to_ascii_lowercase().as_str() {
                            "true" => true,
                            "false" => false,
                            _ => {
                                return Err(ScimError::invalid_value("active must be a boolean"));
                            }
                        },
                        _ => {
                            return Err(ScimError::invalid_value(
                                "replace of 'active' needs a boolean value",
                            ));
                        }
                    });
                } else if path_targets_active.is_none()
                    // Value-only form: `{"op":"replace","value":{"active":...}}`.
                    && let Some(value) = attribute(operation, "value").and_then(Value::as_object)
                    && let Some(active) = attribute_bool(value, "active")
                {
                    requested_active = Some(
                        active.map_err(|_| ScimError::invalid_value("active must be a boolean"))?,
                    );
                }
            }
            "remove" => {
                if path_targets_active == Some(true) {
                    requested_active = Some(false);
                } else if path_targets_active.is_none() {
                    return Err(ScimError::invalid_syntax("a remove operation needs a path"));
                }
            }
            other => {
                return Err(ScimError::invalid_syntax(format!(
                    "unknown patch operation {other:?}"
                )));
            }
        }
    }

    if let Some(active) = requested_active {
        set_active(state, parts, directory, &current, active).await?;
    }
    reload(state, directory, current.id).await
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

/// `DELETE /Users/{id}`: deprovision = suspend + full session revocation,
/// even when the user is already suspended (replay-safe). The identity row
/// is never deleted.
pub(crate) async fn delete_user(
    state: &AppState,
    parts: &Parts,
    directory: &Directory,
    raw_id: &str,
) -> Result<(), ScimError> {
    let current = get_user(state, directory, raw_id).await?;
    if current.status != "suspended" {
        set_active(state, parts, directory, &current, false).await?;
        return Ok(());
    }
    // Already suspended: still revoke in case a session outlived an
    // out-of-band status change; no status trail or audit row for a no-op.
    let db = pool(state)?;
    let mut tx = db.begin().await.map_err(|e| internal("begin", &e))?;
    revoke_all_sessions(state, &mut tx, current.id).await?;
    tx.commit().await.map_err(|e| internal("commit", &e))?;
    Ok(())
}

/// Map a raw store failure on an anchor write to the SCIM `uniqueness`
/// error when the unique index caught a race, else the honest internal
/// error. (`users`-store calls map their own uniqueness already.)
fn scim_unique_conflict(error: sqlx::Error, field: &str) -> ScimError {
    users::unique_conflict(&error, field).map_or_else(
        || ScimError::from(internal("scim anchor write", &error)),
        ScimError::from,
    )
}
