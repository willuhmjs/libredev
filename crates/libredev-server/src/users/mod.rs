//! Users, organizations, and groups HTTP surface (spec 02 users/orgs/groups
//! rows, spec 03 RBAC and audit semantics).
//!
//! Route ownership: the read routes `GET /users`, `GET /users/{user}`,
//! `GET /users/me`, and `PATCH /users/me` are served by `crate::backfill`
//! and are deliberately not mounted here (axum `merge` refuses duplicate
//! method routes). Everything this lane owns lives in [`routes`].
//!
//! Conventions inherited from `crate::workspaces` and `crate::backfill`:
//! handlers take the [`Authorizer`] single funnel, `ApiError` envelopes per
//! spec 17, and every statement in [`store`] is org-scoped where the schema
//! allows. Password hashing always goes through the shared
//! [`crate::authn::passwords::PasswordHasher`]; this module never
//! implements a KDF.

pub mod bootstrap;

mod appearance;
mod custom_roles;
// Dotfiles server-route lane (reports/dotfiles-server-route.md): owns
// `users/dotfiles.rs` and this one registration; durable state is
// `user_dotfiles` from migration 0058.
mod dotfiles;
mod email_change;
mod groups_handlers;
pub(crate) mod model;
mod orgs_handlers;
pub(crate) mod store;
mod users_handlers;

#[allow(unused_imports)]
pub(crate) use users_handlers::principal_action_allowed;
#[allow(unused_imports)]
pub use users_handlers::require_principal_action;
// Shared dotfiles argv-safety validators: the agent lifecycle-ingestion
// lane (`crate::agents::dotfiles`, reports/dotfiles-lifecycle-ingestion.md)
// binds CLI state reports with the exact same rule the user PUT uses, so
// there is one validator, not two.
pub(crate) use dotfiles::{validate_branch, validate_repository};

use axum::{
    Router,
    middleware::from_fn,
    routing::{delete, get, patch, post, put},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{ApiError, AppState, audit::AuditRecorder};

/// Resource constant for organization membership rows. The authorization
/// lane's `resources` module has no `ORGANIZATION_MEMBER` yet (lane
/// HANDOFFS requests the upstream constant); until it lands, every check on
/// membership uses this spelling.
pub(crate) const ORGANIZATION_MEMBER: &str = "organization_member";

/// `role_assignments.organization_id` sentinel for site-scope assignments,
/// matching `crate::authorization::resolve`.
pub(crate) const SITE_ROLE_SENTINEL: Uuid = Uuid::nil();

/// Mount every route this lane owns (spec 02 users/orgs/groups rows).
pub fn routes() -> Router<AppState> {
    Router::new()
        // Users tree. The four read/self routes stay with the backfill
        // lane; see the module docs.
        .route("/users", post(users_handlers::create_user))
        .route("/users/roles", get(users_handlers::list_roles))
        .route(
            "/users/me/appearance",
            get(appearance::get).put(appearance::update),
        )
        .route(
            "/users/me/dotfiles",
            get(dotfiles::get).put(dotfiles::update),
        )
        .route(
            "/users/{user}",
            patch(users_handlers::update_user).delete(users_handlers::delete_user),
        )
        // Deployment-read target claims inspection lives at a debug URL but
        // stays in this always-mounted router so anonymous/non-admin callers
        // receive the handler's 401/403 even when OIDC login is disabled.
        .route(
            "/debug/users/{user}/oidc-claims",
            get(crate::oidc::handlers::administrative_oidc_claims)
                .layer(from_fn(crate::oidc::handlers::no_store)),
        )
        .route("/users/{user}/profile", put(users_handlers::update_profile))
        .route(
            "/users/{user}/email-change",
            put(email_change::start).post(email_change::confirm),
        )
        .route(
            "/users/{user}/email-change/resend",
            post(email_change::resend),
        )
        .route(
            "/users/{user}/password",
            put(users_handlers::change_password),
        )
        .route(
            "/users/{user}/roles",
            put(users_handlers::update_site_roles),
        )
        .route(
            "/users/{user}/status/activate",
            put(users_handlers::activate_user),
        )
        .route(
            "/users/{user}/status/suspend",
            put(users_handlers::suspend_user),
        )
        .route(
            "/users/{user}/organizations",
            get(users_handlers::list_user_organizations),
        )
        // Organizations tree.
        .route(
            "/organizations",
            get(orgs_handlers::list_organizations).post(orgs_handlers::create_organization),
        )
        .route(
            "/organizations/{organization}",
            get(orgs_handlers::get_organization)
                .patch(orgs_handlers::update_organization)
                .delete(orgs_handlers::delete_organization),
        )
        .route(
            "/organizations/{organization}/members",
            get(orgs_handlers::list_members).post(orgs_handlers::add_member),
        )
        .route(
            "/organizations/{organization}/members/roles",
            get(orgs_handlers::list_member_roles)
                .post(custom_roles::handlers::create_role)
                .put(custom_roles::handlers::update_role),
        )
        .route(
            "/organizations/{organization}/members/roles/{role}",
            get(custom_roles::handlers::get_role).delete(custom_roles::handlers::delete_role),
        )
        .route(
            "/organizations/{organization}/members/{user}",
            get(orgs_handlers::get_member).delete(orgs_handlers::remove_member),
        )
        .route(
            "/organizations/{organization}/members/{user}/roles",
            put(orgs_handlers::update_member_roles),
        )
        .route(
            "/organizations/{organization}/groups",
            get(orgs_handlers::list_groups).post(orgs_handlers::create_group),
        )
        // Groups tree.
        .route("/groups", get(groups_handlers::list_all_groups))
        .route(
            "/groups/{group}",
            get(groups_handlers::get_group)
                .patch(groups_handlers::update_group)
                .delete(groups_handlers::delete_group),
        )
        .route(
            "/groups/{group}/members",
            get(groups_handlers::get_members).put(groups_handlers::replace_members),
        )
}

/// Database handle or the honest 503 shape (the users surface never runs
/// against the memory-only development assembly).
pub(crate) fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The users API requires a database connection.",
        ))
    })
}

/// Spec-17 validation envelope for one field.
pub(crate) fn validation(field: &str, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid request body.").with_validation(field, detail),
    )
}

/// Database failure envelope; the detail carries the driver message for
/// operators, never for end users.
pub(crate) fn internal(context: &str, error: &sqlx::Error) -> ApiError {
    tracing::warn!(%error, context, "users query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(format!("{context}: {error}")),
    )
}

/// Generic 404; details name only ids the caller already holds.
pub(crate) fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

/// Username rule: 1 to 64 characters of `[A-Za-z0-9_-]`.
pub(crate) fn validate_username(username: &str) -> Result<(), ApiError> {
    let ok = !username.is_empty()
        && username.len() <= 64
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(validation(
            "username",
            "must be 1-64 characters of letters, digits, '_' or '-'",
        ))
    }
}

/// Email rule: a single `@`, no ASCII whitespace, at most 254 characters.
pub(crate) fn validate_email(email: &str) -> Result<(), ApiError> {
    let at_count = email.chars().filter(|c| *c == '@').count();
    let ok = at_count == 1 && email.len() <= 254 && !email.chars().any(char::is_whitespace);
    if ok {
        Ok(())
    } else {
        Err(validation("email", "must be a valid email address"))
    }
}

/// Audit snapshot for user events, shaped for the audit lane's
/// `USER_FIELDS` tracked list (`name`/`avatar_url` ride along untracked so
/// a later rule extension needs no call-site change).
pub(crate) fn user_snapshot(username: &str, email: &str, status: &str, login_type: &str) -> Value {
    json!({
        "username": username,
        "email": email,
        "status": status,
        "login_type": login_type,
    })
}

/// Audit snapshot for organization events (`ORGANIZATION_FIELDS`).
pub(crate) fn organization_snapshot(org: &crate::users::model::OrganizationResponse) -> Value {
    json!({
        "name": org.name,
        "display_name": org.display_name,
        "description": org.description,
    })
}

/// Audit snapshot for group events (`GROUP_FIELDS` plus the quota knob,
/// which the tracked list does not carry yet; quota changes therefore land
/// in `additional_fields`).
pub(crate) fn group_snapshot(group: &crate::users::model::GroupResponse) -> Value {
    json!({
        "name": group.name,
        "display_name": group.display_name,
    })
}

/// Record one audit event after the mutation committed, mapping durable
/// store failures to 500s. With an export outbox attached the audit row and
/// its queued export commit atomically; without one the write is followed by
/// the best-effort exporter pass. Prefer [`record_audit_tx`] whenever the
/// handler still holds its mutation transaction: that variant removes the
/// crash window between the domain commit and the audit insert entirely.
///
/// Kept for pool-based lanes (builds, quotas) that mutate outside any
/// transaction the server owns. Partial-source test harnesses that
/// `include!` this module without those callers legitimately see it unused.
#[allow(dead_code)]
pub(crate) async fn record_audit(
    recorder: &AuditRecorder,
    event: &crate::audit::AuditEvent,
) -> Result<(), ApiError> {
    recorder.record(event).await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Audit recording failed.").with_detail(error),
        )
    })
}

/// Record one audit event on the caller's open mutation transaction. The
/// audit row (and, with an outbox, the export queue entry) commits or rolls
/// back together with the domain writes, so a crash cannot split them.
/// Assemblies whose recorder store genuinely cannot join a transaction
/// (in-memory test recorders) fall back to the standalone durable write.
pub(crate) async fn record_audit_tx(
    recorder: &AuditRecorder,
    conn: &mut sqlx::PgConnection,
    event: &crate::audit::AuditEvent,
) -> Result<(), ApiError> {
    recorder
        .record_tx_or_record(conn, event)
        .await
        .map(|_joined_transaction| ())
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Audit recording failed.").with_detail(error),
            )
        })
}

/// Revoke every live session for a user across both auth store halves: the
/// mounted [`crate::authn::AuthService`] store and the durable
/// `api_keys.revoked_at` column.
pub(crate) async fn revoke_all_sessions(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> Result<(), ApiError> {
    state
        .auth
        .store()
        .revoke_all_for_user(user_id)
        .await
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Session revocation failed.").with_detail(error),
            )
        })?;
    store::revoke_api_keys(conn, user_id).await
}

/// Shared status-change pipeline: guards, transition, status trail, session
/// revocation (suspension only), and the audit event.
pub(crate) async fn apply_status_change(
    state: &AppState,
    parts: &axum::http::request::Parts,
    auth: &crate::authn::AuthContext,
    target: Uuid,
    status: StatusChange,
) -> ApiResult<crate::backfill::users::User> {
    use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
    use crate::authorization::invalidate_role_cache;

    let db = pool(state)?;
    let before = store::fetch_user_row(db, target).await?;
    let after_status = match status {
        StatusChange::Activate => "active",
        StatusChange::Suspend => "suspended",
    };
    if status == StatusChange::Suspend {
        if target == auth.user.id {
            return Err(validation(
                "status",
                "a user cannot suspend their own account",
            ));
        }
        if !before.is_service_account && store::has_site_owner_role(db, target).await? {
            return Err(validation(
                "status",
                "a user holding the owner role cannot be suspended",
            ));
        }
    }
    // One transaction over status trail, revocation, and audit: the durable
    // security trail commits with the transition it describes.
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin", &error))?;
    store::update_user_status(&mut *tx, target, after_status).await?;
    store::insert_status_change(&mut *tx, target, after_status).await?;
    if status == StatusChange::Suspend {
        // Suspension must take credential effect immediately (spec 10
        // revocation matrix), and role grants resolve through group and
        // org rows, so refresh the process-wide cache as well.
        revoke_all_sessions(state, &mut *tx, target).await?;
    }
    let event = AuditEvent::from_auth(
        parts,
        auth,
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
            after_status,
            &before.login_type,
        )),
    )
    .with_additional(json!({ "status": after_status }));
    record_audit_tx(&state.audit, &mut *tx, &event).await?;
    tx.commit()
        .await
        .map_err(|error| internal("commit", &error))?;
    state
        .auth
        .store()
        .set_user_status(
            target,
            match after_status {
                "suspended" => crate::authn::store::UserStatus::Suspended,
                "dormant" => crate::authn::store::UserStatus::Dormant,
                _ => crate::authn::store::UserStatus::Active,
            },
        )
        .await?;
    invalidate_role_cache();

    let users = crate::backfill::users::load(db, &[target]).await?;
    users.into_iter().next().ok_or_else(not_found)
    // `load` reports only live rows; the update above keeps the row live.
}

/// Which lifecycle transition was requested (route shape per spec 02:
/// `PUT /users/{user}/status/activate` and `/suspend`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StatusChange {
    /// dormant/dormant-equivalent or suspended to active.
    Activate,
    /// Any live status to suspended.
    Suspend,
}

/// Shared envelope alias used across the submodules.
pub(crate) type ApiResult<T> = crate::ApiResult<T>;

/// Map a unique-violation SQL state on an insert to a 409 naming the field.
pub(crate) fn unique_conflict(error: &sqlx::Error, field: &str) -> Option<ApiError> {
    if error
        .as_database_error()
        .is_some_and(|db| db.code().as_deref() == Some("23505"))
    {
        Some(ApiError::from(libredev_common::Error::conflict(format!(
            "The {field} is already in use."
        ))))
    } else {
        None
    }
}
