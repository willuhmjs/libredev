//! Workspace sharing API: `GET`/`PUT`/`DELETE /workspaces/{id}/permissions`.
//!
//! Row-level ACL management over the `user_acl` / `group_acl` jsonb columns
//! the engine already evaluates ([`crate::acl`]). The gates mirror the rest
//! of the workspace lane exactly:
//!
//! - Reads require the same `Action::Read` decision as `GET /workspaces/{id}`
//!   (invisible workspaces answer 404, never 403).
//! - Mutations require `Action::Share` on the workspace, decided with the
//!   owner floor `resolve_workspace_actor` provides: the workspace owner,
//!   holders of an actual `workspace share` role grant, and the deployment
//!   owner qualify; plain organization members do not.
//! - Escalation guard: a PUT may only hand out actions the caller holds
//!   themselves on this same row, so a peer shared `read` (even together
//!   with a role-granted `share`) cannot mint permissions they never had.
//! - Organization boundary: a grant target must be an active member of the
//!   workspace's organization (users) or a live group inside it. The engine
//!   would ignore a cross-org ACL entry anyway; rejecting here keeps the
//!   stored document honest and the UI error actionable.
//! - Organization sharing policy ([`crate::sharing_policy`]): the
//!   organization's `shareable_workspace_owners` mode gates every grant —
//!   `none` blocks all shares, `service_accounts` only exempts workspaces
//!   owned by machine principals. The check runs up front for an honest
//!   403, and the grant `UPDATE` re-checks the same predicate atomically,
//!   so a grant racing a policy flip cannot resurrect revoked ACLs.
//!   Removals are never blocked: a policy may only shrink access.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::acl::{
    self, PermissionMutation, PermissionsView, PrincipalKind, WORKSPACE_SHARE_ACTIONS,
    acl_remove_entry, acl_set_entry, grants_from_columns, principal_is_eligible, render_grants,
};
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::authn::AuthContext;
use crate::authorization::model::Action;
use crate::{ApiError, AppState, authorization};

use super::store::WorkspaceRow;
use super::{WorkspaceService, resolve_workspace_actor, workspace_resource};

/// The sharing routes (paths relative to `/api/v1`), merged into
/// [`super::routes`].
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/workspaces/{workspaceId}/permissions",
        get(list_permissions)
            .put(add_permission)
            .delete(remove_permission),
    )
}

/// `GET /workspaces/{id}/permissions`: every ACL grant with resolved
/// principals, the caller's management flag, and the action vocabulary.
async fn list_permissions(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Json<PermissionsView>, ApiError> {
    auth.require_scope("read")?;
    let service = WorkspaceService::from_state(&state)?;
    let row = service.require_access(&auth, workspace_id).await?;
    Ok(Json(view(&service.pool, &row, &auth).await?))
}

async fn add_permission(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(workspace_id): Path<Uuid>,
    body: Result<Json<PermissionMutation>, JsonRejection>,
) -> Result<Json<PermissionsView>, ApiError> {
    let body = parse_body(body, "workspace permission")?;
    auth.require_scope("workspace:update")?;
    mutate(state, auth, parts, workspace_id, body, true).await
}

async fn remove_permission(
    State(state): State<AppState>,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    Path(workspace_id): Path<Uuid>,
    body: Result<Json<PermissionMutation>, JsonRejection>,
) -> Result<Json<PermissionsView>, ApiError> {
    let body = parse_body(body, "workspace permission removal")?;
    auth.require_scope("workspace:update")?;
    mutate(state, auth, parts, workspace_id, body, false).await
}

fn parse_body(
    body: Result<Json<PermissionMutation>, JsonRejection>,
    noun: &str,
) -> Result<PermissionMutation, ApiError> {
    body.map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(format!(
                "Request body must be a valid {noun} document."
            ))
            .with_detail(error.body_text()),
        )
    })
    .map(|Json(body)| body)
}

#[allow(clippy::too_many_lines)] // One linear pipeline: gate, guard, eligibility, write, audit.
async fn mutate(
    state: AppState,
    auth: AuthContext,
    parts: axum::http::request::Parts,
    workspace_id: Uuid,
    body: PermissionMutation,
    is_grant: bool,
) -> Result<Json<PermissionsView>, ApiError> {
    let parsed = body.parse(WORKSPACE_SHARE_ACTIONS, is_grant)?;
    let service = WorkspaceService::from_state(&state)?;
    let mut row = super::store::fetch_workspace(&service.pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    // Share gate with the lane's existence-hiding rule (403 readable-but-
    // ungranted, 404 invisible).
    service
        .require_access_for_action(&auth, &row, Action::Share)
        .await?;

    // Organization sharing policy: the mode decides whether this workspace
    // may carry grants at all. Only the grant path consults it — removals
    // always proceed, since shrinking access is legal under every mode.
    let policy =
        crate::sharing_policy::store::policy_of(&service.pool, row.organization_id).await?;
    let grant_allowed = !is_grant
        || !policy.blocks_grant(
            crate::sharing_policy::store::owner_is_service_account(&service.pool, row.owner_id)
                .await?,
        );
    if !grant_allowed {
        return Err(ApiError::from(policy.block_error()));
    }

    if is_grant {
        // Escalation guard: every action being handed out must be one the
        // caller holds on this same row (token scope and explicit denies
        // included).
        let resolved = resolve_workspace_actor(&service.pool, &auth).await?;
        let resource = workspace_resource(&row);
        for action in parsed.actions.as_deref().unwrap_or_default() {
            let Ok(action) = action.parse::<Action>() else {
                continue;
            };
            if authorization::evaluate(&resolved.actor, &resolved.grants, action, &resource)
                .is_deny()
            {
                return Err(ApiError::from(libredev_common::Error::forbidden(format!(
                    "You cannot grant \"{action}\" because you do not hold it on this workspace."
                ))));
            }
        }
    }

    // Removals only shrink the document, so eligibility (a grant-shape
    // requirement) is only enforced when actions are being added.
    if is_grant
        && !principal_is_eligible(
            &service.pool,
            parsed.kind,
            parsed.principal,
            row.organization_id,
        )
        .await?
    {
        return Err(ApiError::from(
            libredev_common::Error::validation("Invalid sharing request.").with_validation(
                "principal_id",
                "the target is not an eligible sharing principal for this workspace's organization",
            ),
        ));
    }

    let before_user = row.user_acl.clone();
    let before_group = row.group_acl.clone();
    let grant_actions = parsed.actions.clone().unwrap_or_default();
    let (user_column, group_column) = match (parsed.kind, is_grant) {
        (PrincipalKind::User, true) => (
            acl_set_entry(&row.user_acl, parsed.principal, &grant_actions),
            row.group_acl.clone(),
        ),
        (PrincipalKind::Group, true) => (
            row.user_acl.clone(),
            acl_set_entry(&row.group_acl, parsed.principal, &grant_actions),
        ),
        (PrincipalKind::User, false) => (
            acl_remove_entry(
                &row.user_acl,
                parsed.principal,
                parsed.actions.as_deref(),
                WORKSPACE_SHARE_ACTIONS,
            ),
            row.group_acl.clone(),
        ),
        (PrincipalKind::Group, false) => (
            row.user_acl.clone(),
            acl_remove_entry(
                &row.group_acl,
                parsed.principal,
                parsed.actions.as_deref(),
                WORKSPACE_SHARE_ACTIONS,
            ),
        ),
    };

    // Grants write through the policy-embedded statement (see
    // [`crate::sharing_policy::store::GRANT_UPDATE_SQL`]): if a policy flip
    // committed between the up-front check above and this write, the qual
    // no longer matches and the grant lands as zero rows instead of
    // resurrecting revoked ACLs. Removals only ever shrink the document,
    // so they keep the plain write.
    let updated = if is_grant {
        sqlx::query(sqlx::AssertSqlSafe(
            crate::sharing_policy::store::GRANT_UPDATE_SQL,
        ))
        .bind(workspace_id)
        .bind(&user_column)
        .bind(&group_column)
        .bind(row.organization_id)
        .execute(&service.pool)
        .await
        .map_err(acl::internal)?
    } else {
        sqlx::query(
            "UPDATE workspaces SET user_acl = $2, group_acl = $3, updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(workspace_id)
        .bind(&user_column)
        .bind(&group_column)
        .execute(&service.pool)
        .await
        .map_err(acl::internal)?
    };
    if updated.rows_affected() == 0 {
        // Either the workspace stopped existing (the common case) or the
        // policy raced stricter after the up-front check.
        if is_grant
            && super::store::fetch_workspace(&service.pool, workspace_id)
                .await?
                .is_some()
        {
            let raced =
                crate::sharing_policy::store::policy_of(&service.pool, row.organization_id).await?;
            return Err(ApiError::from(raced.block_error()));
        }
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }

    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        if is_grant {
            AuditAction::Write
        } else {
            AuditAction::Delete
        },
        AuditResource::new(AuditResourceType::Workspace, workspace_id.to_string())
            .with_target(row.name.clone()),
    )
    .with_organization(row.organization_id)
    .with_optional_diff(
        Some(&json!({ "user_acl": before_user, "group_acl": before_group })),
        Some(&json!({ "user_acl": user_column, "group_acl": group_column })),
    )
    .with_additional(json!({
        "change": if is_grant { "permission_grant" } else { "permission_revoke" },
        "principal_type": parsed.kind.as_str(),
        "principal_id": parsed.principal.to_string(),
        "actions": parsed.actions,
    }));
    crate::users::record_audit(&state.audit, &event).await?;

    row.user_acl = user_column;
    row.group_acl = group_column;
    Ok(Json(view(&service.pool, &row, &auth).await?))
}

/// Shared render: resolved grants plus the caller-specific `can_manage`
/// (Share decision, owner floor, and token scope combined).
async fn view(
    pool: &PgPool,
    row: &WorkspaceRow,
    auth: &AuthContext,
) -> Result<PermissionsView, ApiError> {
    let grants = render_grants(pool, &grants_from_columns(&row.user_acl, &row.group_acl)).await?;
    let resolved = resolve_workspace_actor(pool, auth).await?;
    let can_manage = authorization::evaluate(
        &resolved.actor,
        &resolved.grants,
        Action::Share,
        &workspace_resource(row),
    )
    .is_allow()
        && auth
            .token
            .scopes
            .iter()
            .any(|scope| scope == "libredev:all" || scope == "workspace:update");
    Ok(PermissionsView {
        grants,
        can_manage,
        available_actions: acl::action_names(WORKSPACE_SHARE_ACTIONS),
    })
}
