//! Focused account-credential operations that must share a database
//! transaction with another account mutation.
//!
//! This module deliberately does not extend `AuthStore`. Gate 64 owns the
//! rotation decorators and the general credential trait; the durable store
//! already reads `users`, `api_keys`, and `one_time_keys` from the same pool.
//! These helpers therefore operate on a caller-owned `PgConnection` (or start
//! their own transaction for recovery) and never call a second store method
//! after a domain commit.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

use super::{AuthService, pg_store::PgAuthStore, store::StoreError};

fn internal(error: impl std::fmt::Display) -> StoreError {
    StoreError::Internal(error.to_string())
}

/// Whether credential reads and writes are backed by the same durable pool as
/// the users API. Rotation decorators forward `as_any` to `PgAuthStore`, so
/// this also recognizes the production metered store without inspecting it.
#[must_use]
pub(crate) fn has_durable_store(service: &AuthService) -> bool {
    service
        .store()
        .as_any()
        .downcast_ref::<PgAuthStore>()
        .is_some()
}

/// Revoke every live API credential belonging to `user_id` on the caller's
/// transaction. This includes browser sessions, PATs, provisioner keys, and
/// OAuth application credentials. No token material is returned or logged.
pub(crate) async fn revoke_all_for_user_tx(
    conn: &mut PgConnection,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<u64, StoreError> {
    let result = sqlx::query(
        "UPDATE api_keys SET revoked_at = $2, updated_at = $2 \
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(internal)?;
    Ok(result.rows_affected())
}

/// Invalidate outstanding password-recovery codes for a target. Email change
/// calls this in the same transaction as the address update, so a code issued
/// for the old address cannot be replayed after the change.
pub(crate) async fn invalidate_password_recovery_tx(
    conn: &mut PgConnection,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<u64, StoreError> {
    let result = sqlx::query(
        "UPDATE one_time_keys SET used_at = $2 \
         WHERE user_id = $1 AND used_at IS NULL AND reason = 'password_reset'",
    )
    .bind(user_id)
    .bind(now)
    .execute(&mut *conn)
    .await
    .map_err(internal)?;
    Ok(result.rows_affected())
}

/// Store a password-recovery OTP only if the target still has the email that
/// was used for the request. The user row lock makes the check and the OTP
/// supersede/insert one atomic operation. `false` is the same non-enumerating
/// outcome as an unknown address; storage failures remain errors.
pub(crate) async fn set_password_otp_for_current_email(
    pool: &PgPool,
    user_id: Uuid,
    expected_email: &str,
    hashed_otp: &str,
    expires_at: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let mut tx = pool.begin().await.map_err(internal)?;
    let row = sqlx::query(
        "SELECT email, login_type FROM users \
         WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    let Some(row) = row else {
        tx.rollback().await.map_err(internal)?;
        return Ok(false);
    };
    let email: String = row.try_get("email").map_err(internal)?;
    let login_type: String = row.try_get("login_type").map_err(internal)?;
    if login_type == "none" || !email.trim().eq_ignore_ascii_case(expected_email.trim()) {
        tx.rollback().await.map_err(internal)?;
        return Ok(false);
    }

    sqlx::query(
        "UPDATE one_time_keys SET used_at = now() \
         WHERE user_id = $1 AND used_at IS NULL AND reason = 'password_reset'",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    sqlx::query(
        "INSERT INTO one_time_keys (hashed_secret, reason, ip_address, expires_at, user_id) \
         VALUES ($1, 'password_reset', $2::inet, $3, $4)",
    )
    .bind(hashed_otp)
    .bind(None::<String>)
    .bind(expires_at)
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(internal)?;
    tx.commit().await.map_err(internal)?;
    Ok(true)
}

/// Atomically consume a password-recovery OTP, replace the password, and
/// revoke credentials only while the target still has the requested email.
/// The expected hash and user id are both checked by the claim statement;
/// concurrent redemptions therefore have a single winner. This is the durable
/// counterpart of the existing in-memory store operation and leaves its
/// behavior untouched for memory-only development assemblies.
pub(crate) async fn consume_password_otp_for_current_email(
    pool: &PgPool,
    user_id: Uuid,
    expected_hashed_otp: &str,
    hashed_password: &str,
    now: DateTime<Utc>,
    expected_email: &str,
) -> Result<bool, StoreError> {
    let mut tx = pool.begin().await.map_err(internal)?;
    let row = sqlx::query(
        "SELECT email, login_type, is_service_account FROM users \
         WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    let Some(row) = row else {
        tx.rollback().await.map_err(internal)?;
        return Ok(false);
    };
    let email: String = row.try_get("email").map_err(internal)?;
    let login_type: String = row.try_get("login_type").map_err(internal)?;
    let service_account: bool = row.try_get("is_service_account").map_err(internal)?;
    if service_account
        || login_type == "none"
        || !email.trim().eq_ignore_ascii_case(expected_email.trim())
    {
        tx.rollback().await.map_err(internal)?;
        return Ok(false);
    }

    let claimed = sqlx::query(
        "UPDATE one_time_keys SET used_at = $3 \
         WHERE id = ( \
             SELECT candidate.id FROM one_time_keys candidate \
             WHERE candidate.user_id = $1 AND candidate.hashed_secret = $2 \
               AND candidate.reason = 'password_reset' AND candidate.used_at IS NULL \
               AND candidate.expires_at > $4 \
             ORDER BY candidate.created_at LIMIT 1 \
         ) AND used_at IS NULL AND expires_at > $4 RETURNING id",
    )
    .bind(user_id)
    .bind(expected_hashed_otp)
    .bind(now)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    if claimed.is_none() {
        tx.rollback().await.map_err(internal)?;
        return Ok(false);
    }

    let updated = sqlx::query(
        "UPDATE users SET hashed_password = $2, updated_at = $3 \
         WHERE id = $1 AND deleted_at IS NULL AND NOT is_service_account RETURNING id",
    )
    .bind(user_id)
    .bind(hashed_password.as_bytes())
    .bind(now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    if updated.is_none() {
        tx.rollback().await.map_err(internal)?;
        return Ok(false);
    }
    revoke_all_for_user_tx(&mut *tx, user_id, now).await?;
    tx.commit().await.map_err(internal)?;
    Ok(true)
}
