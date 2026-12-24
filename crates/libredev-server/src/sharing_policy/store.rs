//! SQL for the organization workspace-sharing policy.
//!
//! Three shapes: the plain read used by the sharing routes and the
//! workspace enforcement gate, the `FOR UPDATE` read that serializes a
//! policy flip against in-flight grant writes, and the transactional
//! write pair (set mode + revoke ACLs the new mode no longer permits).
//! Everything is single-statement `sqlx` — the same posture as the rest
//! of the server; there is no ORM layer under this lane.

use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

use crate::ApiError;

use super::ShareableWorkspaceOwners;

/// Current mode for an organization. The column is `NOT NULL` with a
/// product default, so every live row answers a mode; a soft-deleted or
/// unknown organization is a 404 (callers resolve organizations first,
/// so this firing means concurrent deletion).
///
/// # Errors
///
/// 404 when the organization is gone, 500 on storage failure.
pub(crate) async fn policy_of(
    pool: &PgPool,
    organization: Uuid,
) -> Result<ShareableWorkspaceOwners, ApiError> {
    let row = sqlx::query("SELECT shareable_workspace_owners FROM organizations WHERE id = $1")
        .bind(organization)
        .fetch_optional(pool)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)?;
    decode_mode(&row)
}

/// Lock the organization row and read its mode. The policy-change
/// transaction takes this first, so it cannot interleave with the
/// grant-path predicate below (which reads the same row) and every
/// revocation statement sees the pre-change state exactly once.
///
/// # Errors
///
/// 404 when the organization is gone, 500 on storage failure.
pub(crate) async fn lock_policy(
    conn: &mut PgConnection,
    organization: Uuid,
) -> Result<ShareableWorkspaceOwners, ApiError> {
    let row = sqlx::query(
        "SELECT shareable_workspace_owners FROM organizations
         WHERE id = $1 AND deleted_at IS NULL
         FOR UPDATE",
    )
    .bind(organization)
    .fetch_optional(&mut *conn)
    .await
    .map_err(internal)?
    .ok_or_else(not_found)?;
    decode_mode(&row)
}

/// Persist the new mode. Callers hold the row lock from [`lock_policy`].
///
/// # Errors
///
/// 500 on storage failure.
pub(crate) async fn set_policy(
    conn: &mut PgConnection,
    organization: Uuid,
    mode: ShareableWorkspaceOwners,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE organizations SET shareable_workspace_owners = $2, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(organization)
    .bind(mode.as_str())
    .execute(&mut *conn)
    .await
    .map_err(internal)?;
    Ok(())
}

/// Emergency revocation half of a policy change: strip the sharing ACLs
/// the new mode no longer permits inside the caller's transaction.
///
/// - `none` clears every live workspace row in the organization.
/// - `service_accounts` clears every row except those owned by a machine
///   principal (mirrors the reference behavior of preserving ACLs on
///   service-account workspaces).
/// - `everyone` only ever widens, so it revokes nothing and callers skip
///   this statement.
///
/// Only rows that actually carry a grant are touched (and bumped), so the
/// returned count is exactly the number of workspaces whose shares were
/// revoked, and untouched rows keep their `updated_at`.
///
/// # Errors
///
/// 500 on storage failure.
pub(crate) async fn revoke_acls_for_mode(
    conn: &mut PgConnection,
    organization: Uuid,
    mode: ShareableWorkspaceOwners,
) -> Result<u64, ApiError> {
    let result = sqlx::query(
        "UPDATE workspaces SET user_acl = '{}'::jsonb, group_acl = '{}'::jsonb, updated_at = now()
         WHERE organization_id = $1 AND deleted_at IS NULL
           AND (user_acl <> '{}'::jsonb OR group_acl <> '{}'::jsonb)
           AND ($2 = 'none'
                OR NOT EXISTS (
                    SELECT 1 FROM users u
                    WHERE u.id = workspaces.owner_id AND u.is_service_account
                ))",
    )
    .bind(organization)
    .bind(mode.as_str())
    .execute(&mut *conn)
    .await
    .map_err(internal)?;
    Ok(result.rows_affected())
}

/// Whether a workspace owner is a machine principal, the second input to
/// [`ShareableWorkspaceOwners::blocks_grant`]. A vanished owner row counts
/// as human (conservative: it cannot be the service account the policy
/// would exempt).
///
/// # Errors
///
/// 500 on storage failure.
pub(crate) async fn owner_is_service_account(pool: &PgPool, owner: Uuid) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT is_service_account FROM users WHERE id = $1")
        .bind(owner)
        .fetch_optional(pool)
        .await
        .map_err(internal)?;
    Ok(row.is_some_and(|row| row.get("is_service_account")))
}

/// The race-safe grant write used by the workspace sharing lane. The
/// policy predicate is embedded in the `UPDATE` itself: at READ COMMITTED
/// the statement re-evaluates this qual (subquery included) against the
/// newest row version once it wins the workspace row lock, so a policy
/// flip that commits first makes a racing grant match zero rows instead
/// of resurrecting just-revoked ACLs. Parameters: `$1` workspace id,
/// `$2`/`$3` the new ACL documents, `$4` the workspace's organization id.
pub(crate) const GRANT_UPDATE_SQL: &str =
    "UPDATE workspaces SET user_acl = $2, group_acl = $3, updated_at = now()
   WHERE id = $1 AND deleted_at IS NULL
     AND EXISTS (
       SELECT 1 FROM organizations o
       WHERE o.id = $4 AND o.deleted_at IS NULL
         AND (o.shareable_workspace_owners = 'everyone'
              OR (o.shareable_workspace_owners = 'service_accounts'
                  AND EXISTS (
                      SELECT 1 FROM users u
                      WHERE u.id = workspaces.owner_id AND u.is_service_account
                  )))
     )";

fn decode_mode(row: &sqlx::postgres::PgRow) -> Result<ShareableWorkspaceOwners, ApiError> {
    let raw: String = row
        .try_get("shareable_workspace_owners")
        .map_err(internal)?;
    ShareableWorkspaceOwners::parse(&raw).ok_or_else(|| {
        ApiError::from(libredev_common::Error::internal(
            "Stored workspace-sharing policy is invalid.",
        ))
    })
}

fn internal(error: sqlx::Error) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.").with_detail(error),
    )
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}
