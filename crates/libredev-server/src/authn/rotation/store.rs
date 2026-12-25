//! Durable statements behind [`super::service`] (spec 35 section 6 step P5).
//!
//! Every statement is a static string (nothing composed at runtime, so no
//! `AssertSqlSafe` is required). At-rest contract for `encryption_keys`:
//!
//! - **Wrapped (target format).** `secret` holds
//!   `env1.<key_version>.<base64url(nonce||ciphertext||tag)>`: the versioned
//!   AES-256-GCM envelope from [`libredev_crypto::envelope`] sealed under the
//!   deployment envelope keyring ([`envelope::Keyring`]). The AAD binds
//!   table `encryption_keys`, row id `"<feature>/<sequence>"`, the
//!   [`envelope::Purpose::TokenHashKey`] purpose, and the key version, so a
//!   wrapped secret cannot be replayed onto another feature, sequence, or
//!   wrap key. The key version also rides inside the text (self-describing),
//!   which is the `secret_key_id` of this row: clearing `secret` on
//!   retirement clears the key id with it (there is no separate mirror
//!   column on `encryption_keys`).
//! - **Legacy (pre-lane format).** Plain base64url of the raw 32-byte key,
//!   exactly what `PgAuthStore::seed_token_hash_ring` writes. It remains
//!   readable, and every rotation transaction transactionally re-wraps the
//!   legacy rows it sees under the lock (spec 35 section 2.4, contradiction
//!   C1 closure).
//! - **Unknown formats fail closed.** Any `secret` that is neither canonical
//!   legacy base64url(32 bytes) nor a well-formed, authenticating `env1.`
//!   envelope aborts the ring load (and therefore the rotation/retirement
//!   that depends on it) with an error. Nothing is ever "best-effort read"
//!   past a row this store cannot prove the shape of.
//! - **Retirement clears material only after references drain.** Forced
//!   retirement sets `secret = NULL` together with `deletes_at`, and every
//!   rotation/retirement transaction sweeps expired rows
//!   (`deletes_at <= now()`) to NULL only when neither `api_keys` nor a live
//!   `workspace_agents` row still carries that sequence prefix. Expiry ends
//!   verification; it does not revoke the reference-count guard. Rows stay as
//!   lifecycle markers; hard deletion stays with the retention lane.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone, Utc};
use libredev_crypto::{
    envelope::{Context, Envelope, Keyring, Purpose},
    ring::FEATURE_TOKEN_HASH,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};

use crate::authn::store::StoreError;

/// Advisory-lock namespace for rotations. Distinct from the bootstrap lock
/// (`lock token-hash-keyring-bootstrap`, spec 35 section 4.5) so first-boot
/// seeding and rotation never contend on one key.
pub(super) const ROTATION_LOCK_KEY: &str = "lock token-hash-keyring-rotate";

/// Table name bound into every row's envelope AAD.
pub(super) const ENCRYPTION_KEYS_TABLE: &str = "encryption_keys";

/// Text encoding of a wrapped row secret:
/// `env1.<key_version>.<base64url(ciphertext)>`. The `.` separators are not
/// in the base64url alphabet, so wrapped and legacy text forms are
/// unambiguously distinguishable.
pub(super) const ENVELOPE_PREFIX: &str = "env1.";

const LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)";

/// The durable signing sequence: the highest sequence whose material exists
/// and whose `starts_at`/`deletes_at` bounds make it live at the database's
/// current time. Credential writers compare their already-computed hash
/// prefix with this value after taking [`lock_credential_writer`]. This is
/// the database counterpart of `KeyRing::active_entry`, and is deliberately
/// read from durable state rather than a replica's possibly-lagging shared
/// ring.
const SIGNING_SEQUENCE_SQL: &str = "SELECT sequence FROM encryption_keys
  WHERE feature = $1 AND secret IS NOT NULL AND starts_at <= now()
    AND (deletes_at IS NULL OR deletes_at > now())
  ORDER BY sequence DESC LIMIT 1";

const RING_INITIALIZED_SQL: &str =
    "SELECT EXISTS (SELECT 1 FROM encryption_keys WHERE feature = $1)";

/// Rotation insert; identical shape to the first-boot seed statement so
/// both paths converge on one row shape. `RETURNING` distinguishes a won
/// slot from an `ON CONFLICT` miss (a stale plan that a concurrent
/// transaction already filled).
const INSERT_ROW_SQL: &str = "INSERT INTO encryption_keys (feature, sequence, secret, starts_at)
  VALUES ($1, $2, $3, $4) ON CONFLICT (feature, sequence) DO NOTHING RETURNING sequence";

/// Announce the retirement of the superseded sequence once: rows that
/// already carry a `deletes_at` keep their announced schedule (the ring
/// decision in `libredev_crypto::ring::KeyRing::insert` is built on the
/// same promise). The material stays until the schedule is reached — the
/// keep-old window still has to verify (spec 35 section 3.3).
const SCHEDULE_SQL: &str = "UPDATE encryption_keys SET deletes_at = $3
  WHERE feature = $1 AND sequence = $2 AND deletes_at IS NULL RETURNING deletes_at";

const SELECT_SCHEDULE_SQL: &str =
    "SELECT deletes_at FROM encryption_keys WHERE feature = $1 AND sequence = $2";

/// Admin retire: pull the schedule forward, never push it back, and clear
/// the wrapped material together with its embedded key version only when no
/// credential row references the sequence. The service rechecks the same
/// populations after taking the rotation lock; these predicates keep the
/// final write itself reference-aware as defense in depth.
const RETIRE_SQL: &str = "UPDATE encryption_keys AS key
  SET secret = NULL, deletes_at = $3
  WHERE key.feature = $1 AND key.sequence = $2
    AND (key.deletes_at IS NULL OR key.deletes_at > $3)
    AND NOT EXISTS (
        SELECT 1 FROM api_keys
         WHERE substring(api_keys.hashed_secret FROM 1 FOR 4) = int4send(key.sequence)
    )
    AND NOT EXISTS (
        SELECT 1 FROM workspace_agents
         WHERE workspace_agents.auth_token_hash IS NOT NULL
           AND workspace_agents.deleted_at IS NULL
           AND substring(workspace_agents.auth_token_hash FROM 1 FOR 4) = int4send(key.sequence)
    )
  RETURNING key.deletes_at";

/// Backlog sweep inside every rotation/retirement transaction. Reaching
/// `deletes_at` ends verification, but material remains while any API-key row
/// or live agent row still carries the prefix. This preserves the conservative
/// no-clear-before-drain invariant and lets a later forced retire answer
/// `TokensExist` rather than `UnknownSequence`. Soft-deleted and token-less
/// agents remain the intentional exclusions; retained API-key rows continue
/// to count exactly as they do in `TOKENS_BY_SEQUENCE_SQL`.
const CLEAR_EXPIRED_SQL: &str = "UPDATE encryption_keys AS key SET secret = NULL
  WHERE key.feature = $1 AND key.secret IS NOT NULL
    AND key.deletes_at IS NOT NULL AND key.deletes_at <= now()
    AND NOT EXISTS (
        SELECT 1 FROM api_keys
         WHERE substring(api_keys.hashed_secret FROM 1 FOR 4) = int4send(key.sequence)
    )
    AND NOT EXISTS (
        SELECT 1 FROM workspace_agents
         WHERE workspace_agents.auth_token_hash IS NOT NULL
           AND workspace_agents.deleted_at IS NULL
           AND substring(workspace_agents.auth_token_hash FROM 1 FOR 4) = int4send(key.sequence)
    )";

/// Exact reference count for one sequence, using the same populations and
/// exclusions as the admin union and the two clearing statements.
const TOKEN_REFERENCES_SQL: &str = "SELECT
    (SELECT count(*) FROM api_keys
      WHERE substring(hashed_secret FROM 1 FOR 4) = int4send($1))
    +
    (SELECT count(*) FROM workspace_agents
      WHERE auth_token_hash IS NOT NULL AND deleted_at IS NULL
        AND substring(auth_token_hash FROM 1 FOR 4) = int4send($1)) AS total";

/// Compare-and-swap re-wrap of one legacy row: the old text must still be
/// the loaded value, so a concurrent writer that beat the advisory lock
/// (bootstrap seed uses a different lock) can never be silently overwritten.
const REWRAP_SQL: &str = "UPDATE encryption_keys SET secret = $3
  WHERE feature = $1 AND sequence = $2 AND secret = $4";

/// Ring rows for the rotation lane's own loader (same projection as the
/// store bootstrap reader; retired rows with cleared material stay visible
/// for lifecycle reporting while `secret IS NULL` rows are skipped by the
/// loader).
const RING_ROWS_SQL: &str = "SELECT feature, sequence, secret, starts_at, deletes_at
  FROM encryption_keys WHERE feature = $1 ORDER BY sequence";

/// Transactional propagation: `pg_notify` inside an open transaction is
/// delivered to listeners only when the transaction commits, so an aborted
/// rotation (injected audit failure, re-wrap error, lost insert race) can
/// never publish a ring epoch nobody can load.
const NOTIFY_SQL: &str = "SELECT pg_notify($1, $2)";

/// Ordered, secret-free input to the ring epoch fingerprint. Every row's
/// identity and complete lifecycle bounds are included, together with material
/// presence. In particular, clearing `secret` and moving a non-maximum
/// `deletes_at` earlier cannot hide behind aggregate max/count values.
/// Timestamp microseconds match PostgreSQL `timestamptz` precision; hashing
/// them in Rust keeps the NOTIFY payload fixed at 64 hexadecimal characters.
const RING_EPOCH_ROWS_SQL: &str = "SELECT sequence, starts_at, deletes_at,
    secret IS NOT NULL AS secret_present
  FROM encryption_keys WHERE feature = $1 ORDER BY sequence";

#[derive(Debug, Clone, PartialEq, Eq)]
struct RingEpochRow {
    sequence: i32,
    starts_at: DateTime<Utc>,
    deletes_at: Option<DateTime<Utc>>,
    secret_present: bool,
}

/// Token population per stored hash sequence (spec 35 section 3.3's
/// admin-visible count). The 4-byte big-endian prefix of
/// `api_keys.hashed_secret` AND of live `workspace_agents.auth_token_hash`
/// is the keyring sequence; the decode in [`tokens_by_sequence`] skips
/// anything too short to carry one. Agent rows MUST be counted here: they
/// authenticate through the same durable `token_hash` ring
/// (`agents::DurableAgentKeyRing`), so a sequence any live agent still
/// carries is a live reference — retiring under it would silently revoke
/// running workspaces, and an `api_keys`-only count reports zero while
/// agent rows still resolve through the sequence. Soft-deleted agents
/// never verify again, so they do not count; child rows whose permanent
/// token was never minted carry `NULL` and do not count either.
const TOKENS_BY_SEQUENCE_SQL: &str =
    "SELECT seq, sum(total)::bigint AS total FROM (
        SELECT substring(hashed_secret FROM 1 FOR 4) AS seq, count(*)::bigint AS total
          FROM api_keys GROUP BY 1
        UNION ALL
        SELECT substring(auth_token_hash FROM 1 FOR 4) AS seq, count(*)::bigint AS total
          FROM workspace_agents
         WHERE auth_token_hash IS NOT NULL AND deleted_at IS NULL GROUP BY 1
     ) carriers GROUP BY seq";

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

/// Row identity bound into the envelope AAD. A wrapped secret authenticates
/// only under its own `(feature, sequence)` slot (the `row_id` carries both).
fn row_context<'a>(row_id: &'a str) -> Context<'a> {
    Context::new(ENCRYPTION_KEYS_TABLE, row_id, Purpose::TokenHashKey)
}

fn row_id_text(feature: &str, sequence: u32) -> String {
    format!("{feature}/{sequence}")
}

/// Legacy row secret encoding: plain base64url of the raw key material
/// (what `PgAuthStore::seed_token_hash_ring` writes). Only the
/// no-envelope-keyring escape hatch (a deployment assembled without any
/// root key) still WRITES this form; wrapped rows are the contract and the
/// rotation transaction re-wraps every legacy row it reads.
pub(super) fn encode_legacy_row_secret(key: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

/// Seal one row secret under the envelope keyring and encode the
/// `env1.<key_version>.<base64url>` text form.
///
/// # Errors
///
/// [`StoreError::Internal`] on nonce, derivation, or cipher failure
/// (envelope errors never carry key or plaintext material).
pub(super) fn wrap_row_secret(
    keyring: &Keyring,
    feature: &str,
    sequence: u32,
    key: &[u8],
) -> Result<String, StoreError> {
    let row_id = row_id_text(feature, sequence);
    let envelope = keyring
        .encrypt(row_context(&row_id), key)
        .map_err(internal)?;
    let (key_version, ciphertext) = envelope.into_parts();
    Ok(format!(
        "{ENVELOPE_PREFIX}{key_version}.{}",
        URL_SAFE_NO_PAD.encode(ciphertext)
    ))
}

/// One decoded `encryption_keys.secret` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RowFormat {
    /// Legacy plain base64url of raw key material: readable, pending
    /// re-wrap by the next rotation transaction.
    Legacy([u8; 32]),
    /// `env1.` envelope that authenticated under this row's bound identity.
    /// `key_version` is the `secret_key_id` embedded in the row text.
    Wrapped { key_version: u32, key: [u8; 32] },
}

/// Parse the `env1.<key_version>.<base64url>` text into envelope parts.
/// Strict: exact prefix, decimal version, canonical unpadded base64url.
fn parse_wrapped_row(stored: &str) -> Result<(u32, Vec<u8>), StoreError> {
    let rest = stored
        .strip_prefix(ENVELOPE_PREFIX)
        .ok_or_else(|| internal("keyring row secret has an unknown encoding"))?;
    let (version, body) = rest
        .split_once('.')
        .ok_or_else(|| internal("keyring row secret is missing its key version"))?;
    let key_version = u32::try_from(
        version
            .parse::<u64>()
            .map_err(|_| internal("keyring row secret key version is invalid"))?,
    )
    .map_err(|_| internal("keyring row secret key version exceeds the storage range"))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|error| internal(format!("keyring row secret body is not base64url: {error}")))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != body {
        return Err(internal(
            "keyring row secret body is not canonical base64url",
        ));
    }
    Ok((key_version, decoded))
}

/// Decode one row secret under the row's bound identity. `keyring` is the
/// envelope keyring; `None` (an assembly without a root key) refuses every
/// wrapped row instead of guessing — fail closed, never partial.
///
/// # Errors
///
/// [`StoreError::Internal`] for an unknown text form, a wrapped row without
/// an envelope keyring, an unknown envelope key version, a failed
/// authentication (row moved, tampered, or sealed for another sequence),
/// or decoded material that is not 32 bytes.
pub(super) fn decode_row_secret(
    keyring: Option<&Keyring>,
    feature: &str,
    sequence: u32,
    stored: &str,
) -> Result<RowFormat, StoreError> {
    if stored.starts_with(ENVELOPE_PREFIX) {
        let (key_version, ciphertext) = parse_wrapped_row(stored)?;
        let keyring = keyring.ok_or_else(|| {
            internal(format!(
                "keyring row {feature}/{sequence} is envelope-wrapped but this assembly has no envelope keyring"
            ))
        })?;
        let row_id = row_id_text(feature, sequence);
        let envelope = Envelope::from_parts(key_version, ciphertext).map_err(internal)?;
        let plaintext = keyring
            .decrypt(&envelope, row_context(&row_id))
            .map_err(internal)?;
        let key: [u8; 32] = plaintext
            .try_into()
            .map_err(|_| internal("keyring row secret does not unwrap to 32 bytes"))?;
        return Ok(RowFormat::Wrapped { key_version, key });
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(stored)
        .map_err(|error| internal(format!("keyring row secret has an unknown format: {error}")))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != stored {
        return Err(internal("keyring row secret is not canonical base64url"));
    }
    let key: [u8; 32] = decoded
        .try_into()
        .map_err(|_| internal("legacy keyring row secret is not 32 bytes"))?;
    Ok(RowFormat::Legacy(key))
}

/// One loaded ring row (key material already proven by [`decode_row_secret`]).
pub(super) struct LoadedRow {
    /// Keyring sequence.
    pub sequence: u32,
    /// Exact stored text (needed for the compare-and-swap re-wrap).
    pub stored: String,
    /// Decoded secret format.
    pub format: RowFormat,
    /// Row `starts_at` bound.
    pub starts_at: SystemTime,
    /// Row `deletes_at` schedule, when announced.
    pub deletes_at: Option<SystemTime>,
}

/// The rotation lane's view of one feature's rows: a runtime ring for
/// planning plus the rows still in the legacy encoding (sequence, exact
/// stored text, key material) so the apply transaction can re-wrap them.
pub(super) struct RingSnapshot {
    /// Runtime ring (cleared/retired rows absent, entries carry their
    /// lifecycle bounds).
    pub ring: libredev_crypto::ring::KeyRing,
    /// Rows readable but not yet envelope-wrapped, ascending.
    pub legacy: Vec<(u32, String, [u8; 32])>,
}

/// Load `feature`'s rows and build the [`RingSnapshot`]. Cleared rows are
/// skipped (missing entries verify false, matching the `deletes_at` rule of
/// spec 35 section 3.2); every other row must decode through
/// [`decode_row_secret`] or the load fails — an unknown format is never
/// read past, only refused (fail closed).
///
/// # Errors
///
/// Database failures, unknown or misbound row formats, wrapped rows without
/// an envelope keyring, and ring-construction failures (duplicate
/// sequences).
pub(super) async fn load_ring<'e, E>(
    exec: E,
    feature: &str,
    keyring: Option<&Keyring>,
) -> Result<RingSnapshot, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query(RING_ROWS_SQL)
        .bind(feature)
        .fetch_all(exec)
        .await
        .map_err(internal)?;
    let mut entries = Vec::with_capacity(rows.len());
    let mut legacy = Vec::new();
    for row in rows {
        let feature_name: String = row.try_get("feature").map_err(internal)?;
        let sequence: i32 = row.try_get("sequence").map_err(internal)?;
        let sequence = u32::try_from(sequence)
            .map_err(|_| internal("encryption_keys sequence must be non-negative"))?;
        let Some(stored): Option<String> = row.try_get("secret").map_err(internal)? else {
            // Cleared by retirement: no entry.
            continue;
        };
        let format = decode_row_secret(keyring, &feature_name, sequence, &stored)?;
        let starts_at: DateTime<Utc> = row.try_get("starts_at").map_err(internal)?;
        let deletes_at: Option<DateTime<Utc>> = row.try_get("deletes_at").map_err(internal)?;
        let key = match &format {
            RowFormat::Legacy(key) => {
                legacy.push((sequence, stored.clone(), *key));
                *key
            }
            RowFormat::Wrapped { key, .. } => *key,
        };
        let mut entry = libredev_crypto::ring::KeyEntry::new(feature_name, sequence, key)
            .with_starts_at(to_system_time(starts_at));
        if let Some(deletes_at) = deletes_at {
            entry = entry.with_deletes_at(to_system_time(deletes_at));
        }
        entries.push(entry);
    }
    let ring = libredev_crypto::ring::KeyRing::new(entries).map_err(internal)?;
    Ok(RingSnapshot { ring, legacy })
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

/// Inverse of [`from_system_time`].
fn to_system_time(value: DateTime<Utc>) -> SystemTime {
    value
        .timestamp()
        .try_into()
        .map_or(UNIX_EPOCH, |secs: u64| {
            UNIX_EPOCH + std::time::Duration::new(secs, value.timestamp_subsec_nanos())
        })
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

/// Join the credential-write side of the rotation protocol. Hashing may
/// happen before this lock; the final insert/update may happen only after it.
/// Updating writers take their credential row lock first, then this lock;
/// rotation/retirement take this lock and never take credential row locks, so
/// the order is acyclic. The transaction-scoped lock covers the final write
/// and commit on every PostgreSQL replica, not just one process.
pub(crate) async fn lock_credential_writer(
    conn: &mut PgConnection,
) -> Result<(), StoreError> {
    lock_rotation(conn).await
}

/// Return whether `stored_hash` carries the durable signing sequence at this
/// instant. The caller MUST hold [`lock_credential_writer`] for the same
/// transaction; otherwise rotation could invalidate the check before write.
/// Malformed hashes and HA-lagged hashes both return `false`: the writer must
/// reject or re-hash/retry, never return plaintext for a stale storage form.
pub(crate) async fn token_hash_is_signing(
    conn: &mut PgConnection,
    stored_hash: &[u8],
) -> Result<bool, StoreError> {
    if stored_hash.len() != 36 {
        return Ok(false);
    }
    let sequence = u32::from_be_bytes([
        stored_hash[0],
        stored_hash[1],
        stored_hash[2],
        stored_hash[3],
    ]);
    let sequence = sequence_to_i32(sequence)?;
    let signing = sqlx::query_scalar::<_, i32>(SIGNING_SEQUENCE_SQL)
        .bind(FEATURE_TOKEN_HASH)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?;
    Ok(signing == Some(sequence))
}

/// API-key compatibility wrapper around [`token_hash_is_signing`]. A wholly
/// uninitialized feature (no lifecycle rows, including no cleared markers) is
/// the intentional pre-keyring/legacy-store exclusion and keeps its old write
/// behavior. Once any row exists, validation is strict: an empty signing
/// result caused by cleared or expired material fails closed.
pub(crate) async fn api_token_hash_is_signing(
    conn: &mut PgConnection,
    stored_hash: &[u8],
) -> Result<bool, StoreError> {
    let initialized = sqlx::query_scalar::<_, bool>(RING_INITIALIZED_SQL)
        .bind(FEATURE_TOKEN_HASH)
        .fetch_one(&mut *conn)
        .await
        .map_err(internal)?;
    if !initialized {
        return Ok(true);
    }
    token_hash_is_signing(conn, stored_hash).await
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

/// Transactional re-wrap of one legacy row under the envelope keyring,
/// compare-and-swapping on the exact loaded text. Returns whether this
/// statement rewrote the row (`false` = someone else changed it: the
/// caller aborts and retries under the lock, never trusts either value).
///
/// # Errors
///
/// Wrap failures (nonce/derivation/cipher) or database failures.
pub(super) async fn rewrap_legacy_row(
    conn: &mut PgConnection,
    keyring: &Keyring,
    feature: &str,
    sequence: u32,
    legacy_text: &str,
    key: &[u8; 32],
) -> Result<bool, StoreError> {
    let wrapped = wrap_row_secret(keyring, feature, sequence, key)?;
    let updated = sqlx::query(REWRAP_SQL)
        .bind(feature)
        .bind(sequence_to_i32(sequence)?)
        .bind(&wrapped)
        .bind(legacy_text)
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    Ok(updated.rows_affected() == 1)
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

/// Result of the reference-aware target update.
pub(super) enum RetireRowOutcome {
    /// The effective schedule and whether this call changed it.
    Updated(DateTime<Utc>, bool),
    /// The final update's reference predicate refused to clear material.
    Referenced(u64),
}

/// Force `sequence` to retire at `now` (earlier than an announced schedule,
/// never later) and clear its key material together with the embedded key
/// version. Returns the effective `deletes_at` (this call's bound when it
/// fired, or the already-earlier schedule it confirmed) and whether the row
/// changed state during this call (`false` = idempotent confirmation of an
/// earlier schedule). A reference discovered by the final statement is
/// returned distinctly so the service can answer `TokensExist`.
pub(super) async fn retire_row(
    conn: &mut PgConnection,
    feature: &str,
    sequence: u32,
    now: SystemTime,
) -> Result<RetireRowOutcome, StoreError> {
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
        return Ok(RetireRowOutcome::Updated(effective.unwrap_or(bound), true));
    }
    let existing = sqlx::query(SELECT_SCHEDULE_SQL)
        .bind(feature)
        .bind(seq)
        .fetch_optional(&mut *conn)
        .await
        .map_err(internal)?
        .ok_or_else(|| internal(format!("keyring row {feature}/{sequence} vanished")))?;
    let references = token_references(conn, sequence).await?;
    if references > 0 {
        return Ok(RetireRowOutcome::Referenced(references));
    }
    let existing = existing
        .try_get::<Option<DateTime<Utc>>, _>("deletes_at")
        .map_err(internal)?;
    Ok(RetireRowOutcome::Updated(
        existing.unwrap_or(bound),
        false,
    ))
}

/// Count API-key and live-agent references to one sequence on the caller's
/// transaction. Retirement calls this only after acquiring the coordination
/// lock, never from a pre-lock pool read.
pub(super) async fn token_references(
    conn: &mut PgConnection,
    sequence: u32,
) -> Result<u64, StoreError> {
    let total = sqlx::query_scalar::<_, i64>(TOKEN_REFERENCES_SQL)
        .bind(sequence_to_i32(sequence)?)
        .fetch_one(conn)
        .await
        .map_err(internal)?;
    Ok(u64::try_from(total).unwrap_or(u64::MAX))
}

/// Clear the key material of every unreferenced row already at or past
/// `deletes_at` inside the caller's transaction. Expiry makes a sequence
/// unreadable, but referenced material is retained until the credential rows
/// drain so forced retirement keeps its conservative `TokensExist` guard.
/// Returns the number of rows actually cleared.
pub(super) async fn clear_expired_material(
    conn: &mut PgConnection,
    feature: &str,
) -> Result<u64, StoreError> {
    let updated = sqlx::query(CLEAR_EXPIRED_SQL)
        .bind(feature)
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    Ok(updated.rows_affected())
}

/// Fingerprint one ordered durable projection. The domain separator versions
/// the algorithm; fixed-width numeric fields and explicit NULL/presence flags
/// make every lifecycle or material-presence mutation change the digest.
fn ring_epoch_fingerprint(feature: &str, rows: &[RingEpochRow]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"libredev/authn/ring-epoch/v2\0");
    hasher.update(
        u64::try_from(feature.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(feature.as_bytes());
    hasher.update(
        u64::try_from(rows.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for row in rows {
        hasher.update(row.sequence.to_be_bytes());
        hasher.update(row.starts_at.timestamp_micros().to_be_bytes());
        match &row.deletes_at {
            Some(deletes_at) => {
                hasher.update([1]);
                hasher.update(deletes_at.timestamp_micros().to_be_bytes());
            }
            None => hasher.update([0]),
        }
        hasher.update([u8::from(row.secret_present)]);
    }
    hex::encode(hasher.finalize())
}

async fn read_ring_epoch<'e, E>(exec: E, feature: &str) -> Result<String, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query(RING_EPOCH_ROWS_SQL)
        .bind(feature)
        .fetch_all(exec)
        .await
        .map_err(internal)?;
    let mut projection = Vec::with_capacity(rows.len());
    for row in rows {
        projection.push(RingEpochRow {
            sequence: row.try_get("sequence").map_err(internal)?,
            starts_at: row.try_get("starts_at").map_err(internal)?,
            deletes_at: row.try_get("deletes_at").map_err(internal)?,
            secret_present: row.try_get("secret_present").map_err(internal)?,
        });
    }
    Ok(ring_epoch_fingerprint(feature, &projection))
}

/// Read the ring epoch on the caller's transaction and `pg_notify` it on
/// [`super::ring_sync::TOKEN_RING_CHANNEL`]. Delivery is commit-bound:
/// listeners see this only if the transaction commits. Returns the epoch
/// payload (for outcome reporting and tests).
pub(super) async fn publish_epoch(
    conn: &mut PgConnection,
    feature: &str,
    channel: &str,
) -> Result<String, StoreError> {
    let epoch = read_ring_epoch(&mut *conn, feature).await?;
    sqlx::query(NOTIFY_SQL)
        .bind(channel)
        .bind(&epoch)
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    Ok(epoch)
}

/// Read the current ring epoch without notifying (backstop comparison in
/// [`super::ring_sync`]).
pub async fn ring_epoch(pool: &PgPool, feature: &str) -> Result<String, StoreError> {
    read_ring_epoch(pool, feature).await
}

/// Token rows (API keys plus live workspace agents) grouped by the keyring
/// sequence their stored hash carries (ascending), the admin-visible
/// "tokens still carrying retired sequences" count and the retirement
/// reference guard (spec 35 section 3.3).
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
        // the schedule statement carries the announce-once guard, and both
        // clearing paths are reference-aware as well as schedule-aware.
        assert!(INSERT_ROW_SQL.contains("ON CONFLICT (feature, sequence) DO NOTHING"));
        assert!(SCHEDULE_SQL.contains("AND deletes_at IS NULL"));
        assert!(RETIRE_SQL.contains("AND (key.deletes_at IS NULL OR key.deletes_at > $3)"));
        assert!(RETIRE_SQL.contains("SET secret = NULL"));
        assert!(CLEAR_EXPIRED_SQL.contains("key.deletes_at <= now()"));
        assert!(REWRAP_SQL.contains("AND secret = $4"));
        assert!(LOCK_SQL.contains("pg_advisory_xact_lock"));
        for statement in [RETIRE_SQL, CLEAR_EXPIRED_SQL] {
            assert!(statement.contains("FROM api_keys"), "API keys must block clearing");
            assert!(
                statement.contains("FROM workspace_agents"),
                "live agents must block clearing"
            );
            assert!(statement.contains("NOT EXISTS"));
            assert!(statement.contains("deleted_at IS NULL"));
            assert!(statement.contains("auth_token_hash IS NOT NULL"));
            assert!(statement.contains("int4send(key.sequence)"));
        }
        assert!(TOKEN_REFERENCES_SQL.contains("FROM api_keys"));
        assert!(TOKEN_REFERENCES_SQL.contains("FROM workspace_agents"));
        assert!(TOKEN_REFERENCES_SQL.contains("deleted_at IS NULL"));
        assert!(TOKEN_REFERENCES_SQL.contains("auth_token_hash IS NOT NULL"));
        // The admin count retains exactly the same populations/exclusions.
        assert!(TOKENS_BY_SEQUENCE_SQL.contains("FROM api_keys"));
        assert!(TOKENS_BY_SEQUENCE_SQL.contains("FROM workspace_agents"));
        assert!(TOKENS_BY_SEQUENCE_SQL.contains("deleted_at IS NULL"));
        assert!(TOKENS_BY_SEQUENCE_SQL.contains("auth_token_hash IS NOT NULL"));
        // Mint validation is against durable material and the highest live
        // sequence, not the writer's possibly-lagging process-local ring.
        assert!(SIGNING_SEQUENCE_SQL.contains("secret IS NOT NULL"));
        assert!(SIGNING_SEQUENCE_SQL.contains("starts_at <= now()"));
        assert!(SIGNING_SEQUENCE_SQL.contains("deletes_at > now()"));
        assert!(SIGNING_SEQUENCE_SQL.contains("ORDER BY sequence DESC LIMIT 1"));
        assert!(RING_INITIALIZED_SQL.contains("SELECT EXISTS"));
        assert!(RING_EPOCH_ROWS_SQL.contains("sequence, starts_at, deletes_at"));
        assert!(RING_EPOCH_ROWS_SQL.contains("secret IS NOT NULL AS secret_present"));
        assert!(RING_EPOCH_ROWS_SQL.contains("ORDER BY sequence"));
        assert_eq!(ROTATION_LOCK_KEY, "lock token-hash-keyring-rotate");
    }

    #[test]
    fn epoch_fingerprint_covers_every_row_bound_and_material_presence() {
        let started = DateTime::from_timestamp_micros(1_700_000_000_000_000)
            .expect("valid starts_at");
        let first_deadline = DateTime::from_timestamp_micros(1_700_000_100_000_001)
            .expect("valid first deletes_at");
        let maximum_deadline = DateTime::from_timestamp_micros(1_700_000_200_000_002)
            .expect("valid maximum deletes_at");
        let rows = vec![
            RingEpochRow {
                sequence: 1,
                starts_at: started,
                deletes_at: Some(first_deadline),
                secret_present: true,
            },
            RingEpochRow {
                sequence: 2,
                starts_at: started,
                deletes_at: Some(maximum_deadline),
                secret_present: true,
            },
        ];
        let baseline = ring_epoch_fingerprint(FEATURE_TOKEN_HASH, &rows);
        assert_eq!(baseline.len(), 64);
        assert_eq!(
            baseline,
            ring_epoch_fingerprint(FEATURE_TOKEN_HASH, &rows),
            "an unchanged durable ring has a stable epoch"
        );

        let mut pulled_forward = rows.clone();
        pulled_forward[0].deletes_at = DateTime::from_timestamp_micros(1_700_000_050_000_001);
        assert_ne!(
            baseline,
            ring_epoch_fingerprint(FEATURE_TOKEN_HASH, &pulled_forward),
            "a non-maximum, subsecond schedule pull-forward must change the epoch"
        );

        let mut cleared = rows.clone();
        cleared[0].secret_present = false;
        assert_ne!(
            baseline,
            ring_epoch_fingerprint(FEATURE_TOKEN_HASH, &cleared),
            "secret -> NULL must change the epoch even with identical bounds"
        );

        let mut restarted = rows.clone();
        restarted[1].starts_at = DateTime::from_timestamp_micros(1_700_000_000_000_001)
            .expect("valid changed starts_at");
        assert_ne!(
            baseline,
            ring_epoch_fingerprint(FEATURE_TOKEN_HASH, &restarted),
            "starts_at is part of every sequence's lifecycle fingerprint"
        );

        let mut retired = rows.clone();
        retired[0].deletes_at = Some(started);
        retired[0].secret_present = false;
        assert_ne!(
            baseline,
            ring_epoch_fingerprint(FEATURE_TOKEN_HASH, &retired),
            "retirement changes both lifecycle and material presence"
        );
    }

    #[test]
    fn legacy_secret_is_the_loadable_base64url_form() {
        let decoded = URL_SAFE_NO_PAD
            .decode(encode_legacy_row_secret(&[7u8; 32]))
            .expect("roundtrip");
        assert_eq!(decoded, [7u8; 32]);
    }

    fn keyring() -> Keyring {
        Keyring::new(
            1,
            core::array::from_fn(|index| u8::try_from(index).expect("small index")),
        )
    }

    #[test]
    fn wrapped_roundtrip_is_self_describing_and_sequence_bound() {
        let keyring = keyring();
        let key = [0x5Au8; 32];
        let wrapped = wrap_row_secret(&keyring, "token_hash", 2, &key).expect("wrap");
        assert!(wrapped.starts_with("env1.1."));
        match decode_row_secret(Some(&keyring), "token_hash", 2, &wrapped).expect("unwrap") {
            RowFormat::Wrapped {
                key_version,
                key: out,
            } => {
                assert_eq!(key_version, 1);
                assert_eq!(out, key);
            }
            RowFormat::Legacy(_) => panic!("wrapped text must decode as wrapped"),
        }
        // The AAD binds the sequence: the same text under another sequence
        // fails authentication (fail closed), never a silent wrong key.
        assert!(decode_row_secret(Some(&keyring), "token_hash", 3, &wrapped).is_err());
        // ...and the feature likewise.
        assert!(decode_row_secret(Some(&keyring), "other", 2, &wrapped).is_err());
        // A second keyring (different root) cannot read it either.
        assert!(
            decode_row_secret(
                Some(&Keyring::new(1, [0xFF; 32])),
                "token_hash",
                2,
                &wrapped
            )
            .is_err()
        );
        // No keyring at all refuses a wrapped row instead of guessing.
        assert!(decode_row_secret(None, "token_hash", 2, &wrapped).is_err());
    }

    #[test]
    fn legacy_rows_still_decode_and_unknown_formats_fail_closed() {
        let legacy = encode_legacy_row_secret(&[9u8; 32]);
        assert_eq!(
            decode_row_secret(None, "token_hash", 1, &legacy).expect("legacy decodes"),
            RowFormat::Legacy([9u8; 32])
        );
        for garbage in [
            "",
            "not base64!",
            &URL_SAFE_NO_PAD.encode([1u8; 31]),
            "env1.",
            "env1.x.abc",
            "env1.1",
            "env1.0.",
            "env1.1.not!base64",
            "v1:00000001:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$x",
        ] {
            assert!(
                decode_row_secret(Some(&keyring()), "token_hash", 1, garbage).is_err(),
                "accepted {garbage:?}"
            );
        }
        // Canonical form is enforced even though it decodes: non-canonical
        // base64url (padded) is an unknown format.
        assert!(
            decode_row_secret(
                None,
                "token_hash",
                1,
                &URL_SAFE_NO_PAD.encode([3u8; 32]) + "="
            )
            .is_err()
        );
    }

    #[test]
    fn wrapped_key_version_must_exist_in_the_keyring() {
        let keyring = keyring();
        let wrapped = wrap_row_secret(&keyring, "token_hash", 1, &[1u8; 32]).expect("wrap");
        let versioned = wrapped.replacen("env1.1.", "env1.9.", 1);
        assert!(decode_row_secret(Some(&keyring), "token_hash", 1, &versioned).is_err());
    }

    #[test]
    fn system_time_maps_after_the_epoch() {
        let value = DateTime::from_timestamp(1_700_000_000, 500).expect("valid");
        let system = UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 500);
        assert_eq!(from_system_time(system), value);
        assert_eq!(to_system_time(from_system_time(system)), system);
    }

    #[test]
    fn oversized_sequences_are_refused_before_binding() {
        assert!(sequence_to_i32(u32::MAX).is_err());
        assert_eq!(sequence_to_i32(1).expect("small"), 1);
    }
}
