//! Durable statements behind [`super::service`] (spec 35 section 6 step P5).
//!
//! Every statement is a static string (nothing composed at runtime, so no
//! `AssertSqlSafe` is required). Row persistence mirrors
//! `PgAuthStore::seed_token_hash_ring` exactly: the `secret` column holds
//! base64url of the raw key material because envelope wrapping (spec 35
//! section 2.4, contradiction C1) has not landed yet; [`encode_row_secret`]
//! is the single point where wrapping will replace that.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone, Utc};
use sqlx::{PgConnection, PgPool, Row as _};

use crate::authn::store::StoreError;

/// Advisory-lock namespace for rotations. Distinct from the bootstrap lock
/// (`lock token-hash-keyring-bootstrap`, spec 35 section 4.5) so first-boot
/// seeding and rotation never contend on one key.
pub(super) const ROTATION_LOCK_KEY: &str = "lock token-hash-keyring-rotate";

const LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)";

/// Rotation insert; identical shape to the first-boot seed statement so
/// both paths converge on one row shape. `RETURNING` distinguishes a won
/// slot from an `ON CONFLICT` miss (a stale plan that a concurrent
/// transaction already filled).
const INSERT_ROW_SQL: &str = "INSERT INTO encryption_keys (feature, sequence, secret, starts_at)
  VALUES ($1, $2, $3, $4) ON CONFLICT (feature, sequence) DO NOTHING RETURNING sequence";

/// Announce the retirement of the superseded sequence once: rows that
/// already carry a `deletes_at` keep their announced schedule (the ring
/// decision in `libredev_crypto::ring::KeyRing::insert` is built on the
/// same promise).
const SCHEDULE_SQL: &str = "UPDATE encryption_keys SET deletes_at = $3
  WHERE feature = $1 AND sequence = $2 AND deletes_at IS NULL RETURNING deletes_at";

const SELECT_SCHEDULE_SQL: &str =
    "SELECT deletes_at FROM encryption_keys WHERE feature = $1 AND sequence = $2";

/// Admin retire: pull the schedule forward, never push it back.
const RETIRE_SQL: &str = "UPDATE encryption_keys SET deletes_at = $3
  WHERE feature = $1 AND sequence = $2 AND (deletes_at IS NULL OR deletes_at > $3)
  RETURNING deletes_at";

/// Token population per stored hash sequence (spec 35 section 3.3's
/// admin-visible count). The 4-byte big-endian prefix of
/// `api_keys.hashed_secret` is the keyring sequence; the decode in
/// [`tokens_by_sequence`] skips anything too short to carry one.
const TOKENS_BY_SEQUENCE_SQL: &str =
    "SELECT substring(hashed_secret FROM 1 FOR 4) AS seq, count(*)::bigint AS total
     FROM api_keys GROUP BY 1";

/// Current stored hash of one token row, for the re-hash confirmation read
/// in [`super::metrics::MeteredAuthStore`].
pub(super) const SELECT_TOKEN_HASH_SQL: &str =
    "SELECT hashed_secret FROM api_keys WHERE token_id = $1";

fn internal(error: impl std::fmt::Display) -> StoreError {
    StoreError::Internal(error.to_string())
}

fn sequence_to_i32(sequence: u32) -> Result<i32, StoreError> {
    i32::try_from(sequence)
        .map_err(|_| StoreError::Internal("keyring sequence exceeds the int4 column".to_owned()))
}

/// Persist one rotation row's `secret`. Envelope wrapping (spec 35
/// section 2.4) is not implemented in `libredev-crypto` yet (contradiction
/// C1), so this is plain base64url, matching what
/// `PgAuthStore::seed_token_hash_ring` writes and
/// `PgAuthStore::load_token_hash_ring` reads.
pub(super) fn encode_row_secret(key: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

/// `SystemTime` -> `chrono::DateTime<Utc>`; pre-epoch clamps to the epoch,
/// matching the store-layer conversion in `authn/pg_store.rs` (its helpers
/// are private; rotation must not fork the semantics, only the code).
pub(super) fn from_system_time(value: SystemTime) -> DateTime<Utc> {
    value
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| {
            let secs = i64::try_from(since.as_secs()).ok()?;
            Utc.timestamp_opt(secs, since.subsec_nanos()).single()
        })
        .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now))
}

/// Transaction-scoped advisory lock so exactly one rotation reads a plan
/// and applies it at a time.
pub(super) async fn lock_rotation(conn: &mut PgConnection) -> Result<(), StoreError> {
    sqlx::query(LOCK_SQL)
        .bind(ROTATION_LOCK_KEY)
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(internal)
}

/// Insert the freshly minted row. `false` means the planned sequence was
/// already taken (stale plan): the caller replans under the lock.
pub(super) async fn insert_row(
    conn: &mut PgConnection,
    feature: &str,
    sequence: u32,
    secret: &str,
    starts_at: SystemTime,
) -> Result<bool, StoreError> {
    let won = sqlx::query(INSERT_ROW_SQL)
        .bind(feature)
        .bind(sequence_to_i32(sequence)?)
        .bind(secret)
        .bind(from_system_time(starts_at))
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?;
    Ok(won.is_some())
}

/// Announce `deletes_at` for the superseded sequence unless one was already
/// announced; returns the effective schedule (the freshly bound value, or
/// the pre-existing one when the announce-once guard refused the update).
pub(super) async fn schedule_retirement(
    conn: &mut PgConnection,
    feature: &str,
    sequence: u32,
    deletes_at: SystemTime,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    let bound = from_system_time(deletes_at);
    let updated = sqlx::query(SCHEDULE_SQL)
        .bind(feature)
        .bind(sequence_to_i32(sequence)?)
        .bind(bound)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?;
    if let Some(row) = updated {
        let effective: Option<DateTime<Utc>> = row.try_get("deletes_at").map_err(internal)?;
        return Ok(Some(effective.unwrap_or(bound)));
    }
    sqlx::query(SELECT_SCHEDULE_SQL)
        .bind(feature)
        .bind(sequence_to_i32(sequence)?)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?
        .map_or_else(
            || {
                Err(internal(format!(
                    "superseded keyring row {feature}/{sequence} vanished"
                )))
            },
            |row| {
                row.try_get::<Option<DateTime<Utc>>, _>("deletes_at")
                    .map_err(internal)
            },
        )
}

/// Force `sequence` to retire at `now` (earlier than an announced schedule,
/// never later). `Ok(Some(_))` is the effective `deletes_at`: this call's
/// bound when it fired, or the already-earlier schedule it confirmed.
pub(super) async fn retire_row(
    conn: &mut PgConnection,
    feature: &str,
    sequence: u32,
    now: SystemTime,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    let seq = sequence_to_i32(sequence)?;
    let bound = from_system_time(now);
    let updated = sqlx::query(RETIRE_SQL)
        .bind(feature)
        .bind(seq)
        .bind(bound)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?;
    if let Some(row) = updated {
        let effective: Option<DateTime<Utc>> = row.try_get("deletes_at").map_err(internal)?;
        return Ok(Some(effective.unwrap_or(bound)));
    }
    sqlx::query(SELECT_SCHEDULE_SQL)
        .bind(feature)
        .bind(seq)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?
        .map_or_else(
            || {
                Err(internal(format!(
                    "keyring row {feature}/{sequence} vanished"
                )))
            },
            |row| {
                row.try_get::<Option<DateTime<Utc>>, _>("deletes_at")
                    .map_err(internal)
            },
        )
}

/// Token rows grouped by the keyring sequence their stored hash carries
/// (ascending), the admin-visible "tokens still carrying retired
/// sequences" count (spec 35 section 3.3).
pub(super) async fn tokens_by_sequence(pool: &PgPool) -> Result<Vec<(u32, u64)>, StoreError> {
    let rows = sqlx::query(TOKENS_BY_SEQUENCE_SQL)
        .fetch_all(pool)
        .await
        .map_err(internal)?;
    let mut counts = Vec::new();
    for row in rows {
        let seq: Option<Vec<u8>> = row.try_get("seq").map_err(internal)?;
        let total: i64 = row.try_get("total").map_err(internal)?;
        if let Some(bytes) = seq.filter(|bytes| bytes.len() == 4) {
            let sequence = u32::from_be_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .expect("length checked to four bytes"),
            );
            counts.push((sequence, u64::try_from(total).unwrap_or(u64::MAX)));
        }
    }
    counts.sort_by_key(|(sequence, _)| *sequence);
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_keep_the_rotation_guards() {
        // The insert mirrors the seed shape (convergence on one row shape),
        // the schedule statement carries the announce-once guard, and the
        // retire statement can only pull the schedule forward.
        assert!(INSERT_ROW_SQL.contains("ON CONFLICT (feature, sequence) DO NOTHING"));
        assert!(SCHEDULE_SQL.contains("AND deletes_at IS NULL"));
        assert!(RETIRE_SQL.contains("AND (deletes_at IS NULL OR deletes_at > $3)"));
        assert!(LOCK_SQL.contains("pg_advisory_xact_lock"));
        assert_eq!(ROTATION_LOCK_KEY, "lock token-hash-keyring-rotate");
    }

    #[test]
    fn row_secret_is_the_loadable_base64url_form() {
        let decoded = URL_SAFE_NO_PAD
            .decode(encode_row_secret(&[7u8; 32]))
            .expect("roundtrip");
        assert_eq!(decoded, [7u8; 32]);
    }

    #[test]
    fn system_time_maps_after_the_epoch() {
        let value = DateTime::from_timestamp(1_700_000_000, 500).expect("valid");
        let system = UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 500);
        assert_eq!(from_system_time(system), value);
    }

    #[test]
    fn oversized_sequences_are_refused_before_binding() {
        assert!(sequence_to_i32(u32::MAX).is_err());
        assert_eq!(sequence_to_i32(1).expect("small"), 1);
    }
}
