//! Repository for the three MFA tables in migration `0001_baseline_core.sql`.
//!
//! Written against the real columns (L266-313):
//!
//! - `user_passkeys(id, user_id, credential_id bytea, public_key bytea,
//!   nickname, transports jsonb, discoverable, sign_count bigint,
//!   last_used_at, created_at, updated_at)` with the deployment-unique
//!   `user_passkeys_credential` index.
//! - `user_security(user_id, totp_secret, totp_enabled_at, created_at,
//!   updated_at)`: the DDL's own staging model. An empty `totp_secret` means
//!   not enrolled; a non-empty secret with `totp_enabled_at IS NULL` is a
//!   staged (unconfirmed) enrollment; both set means enrolled.
//! - `user_recovery_codes(id, user_id, hashed_code bytea, used_at, created_at)`
//!   with the `used_at IS NULL` partial index.
//!
//! FLAGS carried into the durable implementation (`PgMfaStore` below):
//!
//! - `hashed_code`/`public_key` are `bytea`; the store keeps the argon2id PHC
//!   string as UTF-8 bytes in `hashed_code` (the salt and parameters ride
//!   inside the PHC string; raw 32-byte tags cannot be verified without a
//!   sibling salt column).
//! - FLAG: `public_key` holds the serialized WebAuthn library credential
//!   (the `webauthn_rs::prelude::Passkey` struct as JSON, which embeds the
//!   COSE key), not raw COSE bytes. `webauthn-rs` 0.6 has no public API to
//!   rebuild a verifiable credential from COSE alone, so the round-trippable
//!   serde form is stored in the same column. A future schema should rename
//!   or document the column accordingly.
//! - The schema has no webauthn-rs companion columns (aaguid, attestation
//!   format, credential-protection flags, backup state, creation RP id). The
//!   passkey flows here need only `credential_id`, `public_key`, `sign_count`,
//!   and `discoverable`; any attestation-backed policy needs new columns.
//! - No `(user_id, nickname)` uniqueness exists; duplicate nicknames are
//!   allowed by the schema and by this module.
//!
//! `PgMfaStore` implements the durability contract on the real columns:
//! `create_passkey` maps the `user_passkeys_credential` unique index to
//! `Conflict`, `consume_recovery_code` is a conditional
//! `UPDATE ... WHERE used_at IS NULL RETURNING id` (single-use), and
//! `replace_recovery_codes` runs inside one transaction. Sealed TOTP seeds
//! (`ldv1.<key_version>.<base64>`, see [`crate::mfa::EnvelopeSecretBox`])
//! mirror their key version into the 0015 `totp_key_version` column, and the
//! read path fails closed when the mirror and the blob disagree.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::authn::store::StoreError;

/// One row of `user_passkeys`.
#[derive(Debug, Clone)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    /// Raw credential id bytes (unique deployment-wide per the DDL comment).
    pub credential_id: Vec<u8>,
    /// Serialized library credential bytes (JSON; embeds the COSE key).
    pub public_key: Vec<u8>,
    pub nickname: String,
    /// `transports` jsonb array; entries are `usb|nfc|hybrid|internal`.
    pub transports: Vec<String>,
    /// Resident-key credential usable for usernameless login.
    pub discoverable: bool,
    pub sign_count: i64,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Insert shape for `user_passkeys`.
#[derive(Debug, Clone)]
pub struct NewPasskey {
    pub user_id: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub nickname: String,
    pub transports: Vec<String>,
    pub discoverable: bool,
    pub sign_count: i64,
}

/// One row of `user_security` (TOTP state only).
#[derive(Clone)]
pub struct SecurityRecord {
    pub user_id: Uuid,
    /// Envelope-encrypted seed (`SecretBox`); empty string means never enrolled.
    pub totp_secret: String,
    /// `Some` once the user confirmed enrollment with a valid code.
    pub totp_enabled_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for SecurityRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityRecord")
            .field("user_id", &self.user_id)
            .field("totp_secret", &"<redacted>")
            .field("totp_enabled_at", &self.totp_enabled_at)
            .finish()
    }
}

/// One row of `user_recovery_codes`.
#[derive(Clone)]
pub struct RecoveryCodeRow {
    pub id: Uuid,
    pub user_id: Uuid,
    /// UTF-8 argon2id PHC bytes of the code.
    pub hashed_code: Vec<u8>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for RecoveryCodeRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodeRow")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("hashed_code", &"<redacted>")
            .field("used_at", &self.used_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// JSON projection of a passkey row for API responses.
#[derive(Debug, Serialize)]
pub struct PasskeyView {
    pub id: Uuid,
    pub nickname: String,
    pub transports: Vec<String>,
    pub discoverable: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl From<&PasskeyRecord> for PasskeyView {
    fn from(record: &PasskeyRecord) -> Self {
        Self {
            id: record.id,
            nickname: record.nickname.clone(),
            transports: record.transports.clone(),
            discoverable: record.discoverable,
            created_at: record.created_at,
            last_used_at: record.last_used_at,
        }
    }
}

/// Persistence seam for passkeys, TOTP state, and recovery codes.
#[async_trait]
#[allow(clippy::missing_errors_doc)] // uniform StoreError across all methods
pub trait MfaStore: Send + Sync {
    async fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeyRecord>, StoreError>;
    async fn find_passkey(&self, id: Uuid) -> Result<Option<PasskeyRecord>, StoreError>;
    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRecord>, StoreError>;
    async fn count_passkeys(&self, user_id: Uuid) -> Result<usize, StoreError>;
    async fn has_discoverable_passkey(&self, user_id: Uuid) -> Result<bool, StoreError>;
    /// Conflict when the credential id already exists (unique index).
    async fn create_passkey(&self, row: NewPasskey) -> Result<PasskeyRecord, StoreError>;
    /// Persist a fresh assertion counter and stamp `last_used_at`/`updated_at`.
    async fn touch_passkey(&self, id: Uuid, sign_count: i64) -> Result<(), StoreError>;
    /// Returns the deleted row so the caller can audit it.
    async fn delete_passkey(&self, id: Uuid) -> Result<Option<PasskeyRecord>, StoreError>;

    async fn security(&self, user_id: Uuid) -> Result<Option<SecurityRecord>, StoreError>;
    /// Stage a seed for enrollment confirmation (replaces any prior stage).
    /// Leaves `totp_enabled_at` untouched.
    async fn stage_totp(&self, user_id: Uuid, encrypted_secret: &str) -> Result<(), StoreError>;
    /// Mark the staged seed confirmed: `totp_enabled_at = now`.
    async fn enable_totp(&self, user_id: Uuid, now: DateTime<Utc>) -> Result<(), StoreError>;
    /// Wipe the factor: secret back to `''`, `totp_enabled_at` NULL.
    async fn clear_totp(&self, user_id: Uuid) -> Result<(), StoreError>;

    /// Delete every code for the user and insert `hashed_codes`; returns the
    /// inserted count. One transaction in durable stores.
    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        hashed_codes: &[Vec<u8>],
    ) -> Result<usize, StoreError>;
    async fn active_recovery_codes(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<RecoveryCodeRow>, StoreError>;
    async fn count_active_recovery_codes(&self, user_id: Uuid) -> Result<usize, StoreError>;
    /// Single-use consumption: `true` only when this call flipped
    /// `used_at IS NULL` to `now`.
    async fn consume_recovery_code(&self, id: Uuid, now: DateTime<Utc>)
    -> Result<bool, StoreError>;
}

/// Process-local store used by tests and by unwired development servers.
#[derive(Default)]
pub struct InMemoryMfaStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    passkeys: HashMap<Uuid, PasskeyRecord>,
    security: HashMap<Uuid, SecurityRecord>,
    recovery: HashMap<Uuid, Vec<RecoveryCodeRow>>,
}

impl fmt::Debug for InMemoryMfaStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemoryMfaStore")
    }
}

impl InMemoryMfaStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl MfaStore for InMemoryMfaStore {
    async fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeyRecord>, StoreError> {
        let mut rows: Vec<PasskeyRecord> = self
            .inner
            .lock()
            .expect("mfa store lock")
            .passkeys
            .values()
            .filter(|row| row.user_id == user_id)
            .cloned()
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));
        Ok(rows)
    }

    async fn find_passkey(&self, id: Uuid) -> Result<Option<PasskeyRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .passkeys
            .get(&id)
            .cloned())
    }

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .passkeys
            .values()
            .find(|row| row.credential_id == credential_id)
            .cloned())
    }

    async fn count_passkeys(&self, user_id: Uuid) -> Result<usize, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .passkeys
            .values()
            .filter(|row| row.user_id == user_id)
            .count())
    }

    async fn has_discoverable_passkey(&self, user_id: Uuid) -> Result<bool, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .passkeys
            .values()
            .any(|row| row.user_id == user_id && row.discoverable))
    }

    async fn create_passkey(&self, row: NewPasskey) -> Result<PasskeyRecord, StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        if inner
            .passkeys
            .values()
            .any(|existing| existing.credential_id == row.credential_id)
        {
            return Err(StoreError::Conflict(
                "credential id already registered".to_owned(),
            ));
        }
        let now = Utc::now();
        let record = PasskeyRecord {
            id: Uuid::now_v7(),
            user_id: row.user_id,
            credential_id: row.credential_id,
            public_key: row.public_key,
            nickname: row.nickname,
            transports: row.transports,
            discoverable: row.discoverable,
            sign_count: row.sign_count,
            last_used_at: None,
            created_at: now,
            updated_at: now,
        };
        inner.passkeys.insert(record.id, record.clone());
        Ok(record)
    }

    async fn touch_passkey(&self, id: Uuid, sign_count: i64) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        if let Some(row) = inner.passkeys.get_mut(&id) {
            let now = Utc::now();
            row.sign_count = sign_count.max(row.sign_count);
            row.last_used_at = Some(now);
            row.updated_at = now;
        }
        Ok(())
    }

    async fn delete_passkey(&self, id: Uuid) -> Result<Option<PasskeyRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .passkeys
            .remove(&id))
    }

    async fn security(&self, user_id: Uuid) -> Result<Option<SecurityRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .security
            .get(&user_id)
            .cloned())
    }

    async fn stage_totp(&self, user_id: Uuid, encrypted_secret: &str) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        let row = inner.security.entry(user_id).or_insert(SecurityRecord {
            user_id,
            totp_secret: String::new(),
            totp_enabled_at: None,
        });
        encrypted_secret.clone_into(&mut row.totp_secret);
        Ok(())
    }

    async fn enable_totp(&self, user_id: Uuid, now: DateTime<Utc>) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        let row = inner
            .security
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("no staged authenticator secret".to_owned()))?;
        if row.totp_secret.is_empty() {
            return Err(StoreError::Internal(
                "no staged authenticator secret".to_owned(),
            ));
        }
        row.totp_enabled_at = Some(now);
        Ok(())
    }

    async fn clear_totp(&self, user_id: Uuid) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        if let Some(row) = inner.security.get_mut(&user_id) {
            row.totp_secret = String::new();
            row.totp_enabled_at = None;
        }
        Ok(())
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        hashed_codes: &[Vec<u8>],
    ) -> Result<usize, StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        let now = Utc::now();
        let rows: Vec<RecoveryCodeRow> = hashed_codes
            .iter()
            .map(|hashed| RecoveryCodeRow {
                id: Uuid::now_v7(),
                user_id,
                hashed_code: hashed.clone(),
                used_at: None,
                created_at: now,
            })
            .collect();
        let count = rows.len();
        inner.recovery.insert(user_id, rows);
        Ok(count)
    }

    async fn active_recovery_codes(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<RecoveryCodeRow>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .recovery
            .get(&user_id)
            .map_or_else(Vec::new, |rows| {
                rows.iter()
                    .filter(|row| row.used_at.is_none())
                    .cloned()
                    .collect()
            }))
    }

    async fn count_active_recovery_codes(&self, user_id: Uuid) -> Result<usize, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("mfa store lock")
            .recovery
            .get(&user_id)
            .map_or(0, |rows| {
                rows.iter().filter(|row| row.used_at.is_none()).count()
            }))
    }

    async fn consume_recovery_code(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut inner = self.inner.lock().expect("mfa store lock");
        for rows in inner.recovery.values_mut() {
            if let Some(row) = rows
                .iter_mut()
                .find(|row| row.id == id && row.used_at.is_none())
            {
                row.used_at = Some(now);
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Durable Postgres backend (0001 baseline tables; 0015 key-version mirror).
// ---------------------------------------------------------------------------

/// Full `user_passkeys` projection (0001 L296-309), shared by the read paths.
const LIST_PASSKEYS_SQL: &str = "SELECT id, user_id, credential_id, public_key, nickname, \
         transports, discoverable, sign_count, last_used_at, created_at, updated_at \
    FROM user_passkeys WHERE user_id = $1 ORDER BY created_at DESC, id";

const FIND_PASSKEY_SQL: &str = "SELECT id, user_id, credential_id, public_key, nickname, \
         transports, discoverable, sign_count, last_used_at, created_at, updated_at \
    FROM user_passkeys WHERE id = $1";

const FIND_PASSKEY_BY_CREDENTIAL_SQL: &str = "SELECT id, user_id, credential_id, public_key, \
         nickname, transports, discoverable, sign_count, last_used_at, created_at, updated_at \
    FROM user_passkeys WHERE credential_id = $1";

/// Delete-and-echo so the caller can audit the removed credential.
const DELETE_PASSKEY_SQL: &str = "DELETE FROM user_passkeys WHERE id = $1 RETURNING \
    id, user_id, credential_id, public_key, nickname, transports, discoverable, \
    sign_count, last_used_at, created_at, updated_at";

const LIST_ACTIVE_CODES_SQL: &str = "SELECT id, user_id, hashed_code, used_at, created_at \
    FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL ORDER BY created_at, id";

fn internal(error: impl std::fmt::Display) -> StoreError {
    StoreError::Internal(error.to_string())
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.code().as_deref() == Some("23505"))
}

/// Key version self-described by an [`crate::mfa::EnvelopeSecretBox`] seal
/// (`ldv1.<key_version>.<base64>`); `None` marks a plaintext or empty seed.
fn sealed_key_version(stored: &str) -> Option<u32> {
    let rest = stored.strip_prefix(crate::mfa::SEALED_TEXT_PREFIX)?;
    let (version, _) = rest.split_once('.')?;
    version.parse::<u32>().ok()
}

fn passkey_from_row(row: &sqlx::postgres::PgRow) -> Result<PasskeyRecord, StoreError> {
    let transports: serde_json::Value = row.try_get("transports").map_err(internal)?;
    // The 0001 CHECK keeps `transports` a JSON array; non-string entries are
    // dropped rather than failing the read (defensive, unreachable in-schema).
    let transports = transports.as_array().map_or_default(|entries| {
        entries
            .iter()
            .filter_map(|entry| entry.as_str().map(str::to_owned))
            .collect()
    });
    Ok(PasskeyRecord {
        id: row.try_get("id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        credential_id: row.try_get("credential_id").map_err(internal)?,
        public_key: row.try_get("public_key").map_err(internal)?,
        nickname: row.try_get("nickname").map_err(internal)?,
        transports,
        discoverable: row.try_get("discoverable").map_err(internal)?,
        sign_count: row.try_get("sign_count").map_err(internal)?,
        last_used_at: row.try_get("last_used_at").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
        updated_at: row.try_get("updated_at").map_err(internal)?,
    })
}

fn recovery_code_from_row(row: &sqlx::postgres::PgRow) -> Result<RecoveryCodeRow, StoreError> {
    Ok(RecoveryCodeRow {
        id: row.try_get("id").map_err(internal)?,
        user_id: row.try_get("user_id").map_err(internal)?,
        hashed_code: row.try_get("hashed_code").map_err(internal)?,
        used_at: row.try_get("used_at").map_err(internal)?,
        created_at: row.try_get("created_at").map_err(internal)?,
    })
}

/// Durable [`MfaStore`] over `user_passkeys`, `user_security`, and
/// `user_recovery_codes` (migration `0001_baseline_core.sql` L266-313, seed
/// key-version mirror from `0015`).
///
/// The store persists TOTP seed material verbatim: sealing and opening ride
/// [`crate::mfa::SecretBox`] at the service layer (the handlers seal before
/// [`MfaStore::stage_totp`] and open after [`MfaStore::security`]), so the
/// Pg backend owns storage plus the spec-18 mirror discipline and never
/// double-seals. A write whose value parses as a sealed blob stamps the
/// 0015 `totp_key_version` column; any other value (empty default, legacy
/// plaintext base32) stores NULL. Reads demand the mirror and the blob agree
/// (a sealed `ldv1.<version>.<base64>` prefix must equal the column),
/// failing closed on a one-sided rewrite, exactly like the 0013
/// `vault_secrets` contract.
#[derive(Debug)]
pub struct PgMfaStore {
    pool: PgPool,
}

impl PgMfaStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The backing pool (test seams and future rewrap sweeps).
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Spec 18 item 12 column-mirror check shared by the security read path.
    fn check_seed_mirror(stored: &str, column: Option<i32>) -> Result<(), StoreError> {
        let agrees = match (column, sealed_key_version(stored)) {
            (None, None) => true,
            (Some(column), Some(blob_version)) => {
                u32::try_from(column).is_ok_and(|column| column == blob_version)
            }
            _ => false,
        };
        if agrees {
            return Ok(());
        }
        Err(StoreError::Internal(
            "stored TOTP key version mirror disagrees with the seed encoding".to_owned(),
        ))
    }
}

#[async_trait]
impl MfaStore for PgMfaStore {
    async fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeyRecord>, StoreError> {
        let rows = sqlx::query(LIST_PASSKEYS_SQL)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        rows.iter().map(passkey_from_row).collect()
    }

    async fn find_passkey(&self, id: Uuid) -> Result<Option<PasskeyRecord>, StoreError> {
        let row = sqlx::query(FIND_PASSKEY_SQL)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(passkey_from_row).transpose()
    }

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRecord>, StoreError> {
        let row = sqlx::query(FIND_PASSKEY_BY_CREDENTIAL_SQL)
            .bind(credential_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        row.as_ref().map(passkey_from_row).transpose()
    }

    async fn count_passkeys(&self, user_id: Uuid) -> Result<usize, StoreError> {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*)::bigint FROM user_passkeys WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&self.pool)
                .await
                .map_err(internal)?;
        usize::try_from(count).map_err(internal)
    }

    async fn has_discoverable_passkey(&self, user_id: Uuid) -> Result<bool, StoreError> {
        let found: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_passkeys WHERE user_id = $1 AND discoverable)",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        Ok(found)
    }

    async fn create_passkey(&self, row: NewPasskey) -> Result<PasskeyRecord, StoreError> {
        let transports = serde_json::Value::Array(
            row.transports
                .iter()
                .map(|transport| serde_json::Value::String(transport.clone()))
                .collect(),
        );
        let inserted = sqlx::query(
            "INSERT INTO user_passkeys \
                 (user_id, credential_id, public_key, nickname, transports, discoverable, sign_count) \
             VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7) \
             RETURNING id, created_at, updated_at",
        )
        .bind(row.user_id)
        .bind(&row.credential_id)
        .bind(&row.public_key)
        .bind(&row.nickname)
        .bind(transports)
        .bind(row.discoverable)
        .bind(row.sign_count)
        .fetch_one(&self.pool)
        .await
        .map_err(|error| {
            if is_unique_violation(&error) {
                StoreError::Conflict("credential id already registered".to_owned())
            } else {
                internal(error)
            }
        })?;
        Ok(PasskeyRecord {
            id: inserted.try_get("id").map_err(internal)?,
            user_id: row.user_id,
            credential_id: row.credential_id,
            public_key: row.public_key,
            nickname: row.nickname,
            transports: row.transports,
            discoverable: row.discoverable,
            sign_count: row.sign_count,
            last_used_at: None,
            created_at: inserted.try_get("created_at").map_err(internal)?,
            updated_at: inserted.try_get("updated_at").map_err(internal)?,
        })
    }

    async fn touch_passkey(&self, id: Uuid, sign_count: i64) -> Result<(), StoreError> {
        // Clamped like the in-memory store: a replayed lower counter never
        // rewinds the credential's high-water mark.
        sqlx::query(
            "UPDATE user_passkeys \
                SET sign_count = GREATEST(sign_count, $2), last_used_at = now(), updated_at = now() \
              WHERE id = $1",
        )
        .bind(id)
        .bind(sign_count)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn delete_passkey(&self, id: Uuid) -> Result<Option<PasskeyRecord>, StoreError> {
        let deleted = sqlx::query(DELETE_PASSKEY_SQL)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        deleted.as_ref().map(passkey_from_row).transpose()
    }

    async fn security(&self, user_id: Uuid) -> Result<Option<SecurityRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT user_id, totp_secret, totp_enabled_at, totp_key_version \
               FROM user_security WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let totp_secret: String = row.try_get("totp_secret").map_err(internal)?;
        let key_version: Option<i32> = row.try_get("totp_key_version").map_err(internal)?;
        Self::check_seed_mirror(&totp_secret, key_version)?;
        Ok(Some(SecurityRecord {
            user_id: row.try_get("user_id").map_err(internal)?,
            totp_secret,
            totp_enabled_at: row.try_get("totp_enabled_at").map_err(internal)?,
        }))
    }

    async fn stage_totp(&self, user_id: Uuid, encrypted_secret: &str) -> Result<(), StoreError> {
        let key_version = sealed_key_version(encrypted_secret)
            .map(i32::try_from)
            .transpose()
            .map_err(internal)?;
        // Insert keeps `totp_enabled_at` at its NULL default; the conflict
        // arm replaces the staged seed and mirror without touching a prior
        // confirmation timestamp (trait contract).
        sqlx::query(
            "INSERT INTO user_security (user_id, totp_secret, totp_key_version) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (user_id) DO UPDATE \
                SET totp_secret = EXCLUDED.totp_secret, \
                    totp_key_version = EXCLUDED.totp_key_version, \
                    updated_at = now()",
        )
        .bind(user_id)
        .bind(encrypted_secret)
        .bind(key_version)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn enable_totp(&self, user_id: Uuid, now: DateTime<Utc>) -> Result<(), StoreError> {
        let confirmed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE user_security SET totp_enabled_at = $2, updated_at = now() \
              WHERE user_id = $1 AND totp_secret <> '' RETURNING user_id",
        )
        .bind(user_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        if confirmed.is_none() {
            return Err(StoreError::Internal(
                "no staged authenticator secret".to_owned(),
            ));
        }
        Ok(())
    }

    async fn clear_totp(&self, user_id: Uuid) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE user_security SET totp_secret = '', totp_key_version = NULL, \
                    totp_enabled_at = NULL, updated_at = now() WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(())
    }

    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        hashed_codes: &[Vec<u8>],
    ) -> Result<usize, StoreError> {
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let mut inserted = 0_usize;
        for hashed in hashed_codes {
            let result = sqlx::query(
                "INSERT INTO user_recovery_codes (user_id, hashed_code) VALUES ($1, $2)",
            )
            .bind(user_id)
            .bind(hashed)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
            inserted += usize::try_from(result.rows_affected()).map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok(inserted)
    }

    async fn active_recovery_codes(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<RecoveryCodeRow>, StoreError> {
        let rows = sqlx::query(LIST_ACTIVE_CODES_SQL)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        rows.iter().map(recovery_code_from_row).collect()
    }

    async fn count_active_recovery_codes(&self, user_id: Uuid) -> Result<usize, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        usize::try_from(count).map_err(internal)
    }

    async fn consume_recovery_code(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        // Conditional flip: READ COMMITTED re-evaluates `used_at IS NULL`
        // after lock release, so concurrent consumers race to one winner.
        let result = sqlx::query(
            "UPDATE user_recovery_codes SET used_at = $2 WHERE id = $1 AND used_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        Ok(result.rows_affected() == 1)
    }
}

/// Shared handle type matching [`crate::authn::store::StoreHandle`].
pub type MfaStoreHandle = Arc<dyn MfaStore>;

#[cfg(test)]
mod tests {
    use super::*;

    fn new_passkey(user_id: Uuid, credential: &[u8]) -> NewPasskey {
        NewPasskey {
            user_id,
            credential_id: credential.to_vec(),
            public_key: vec![0xa5],
            nickname: "laptop".to_owned(),
            transports: vec!["internal".to_owned()],
            discoverable: true,
            sign_count: 0,
        }
    }

    #[tokio::test]
    async fn passkey_credential_ids_are_unique_per_deployment() {
        let store = InMemoryMfaStore::new();
        let one = Uuid::now_v7();
        let other = Uuid::now_v7();
        store
            .create_passkey(new_passkey(one, b"dup"))
            .await
            .unwrap();
        assert!(matches!(
            store.create_passkey(new_passkey(other, b"dup")).await,
            Err(StoreError::Conflict(_))
        ));
        assert!(store.has_discoverable_passkey(one).await.unwrap());
        assert!(!store.has_discoverable_passkey(other).await.unwrap());
    }

    #[tokio::test]
    async fn recovery_codes_are_single_use_and_replaced_atomically() {
        let store = InMemoryMfaStore::new();
        let user = Uuid::now_v7();
        store
            .replace_recovery_codes(user, &[b"a".to_vec(), b"b".to_vec()])
            .await
            .unwrap();
        let rows = store.active_recovery_codes(user).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            store
                .consume_recovery_code(rows[0].id, Utc::now())
                .await
                .unwrap()
        );
        assert!(
            !store
                .consume_recovery_code(rows[0].id, Utc::now())
                .await
                .unwrap()
        );
        assert_eq!(store.count_active_recovery_codes(user).await.unwrap(), 1);
        store.replace_recovery_codes(user, &[]).await.unwrap();
        assert_eq!(store.count_active_recovery_codes(user).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn staged_secret_model_matches_ddl_columns() {
        let store = InMemoryMfaStore::new();
        let user = Uuid::now_v7();
        assert!(store.security(user).await.unwrap().is_none());
        store.stage_totp(user, "c2VjcmV0").await.unwrap();
        let staged = store.security(user).await.unwrap().unwrap();
        assert_eq!(staged.totp_secret, "c2VjcmV0");
        assert!(staged.totp_enabled_at.is_none());
        store.enable_totp(user, Utc::now()).await.unwrap();
        let enabled = store.security(user).await.unwrap().unwrap();
        assert!(enabled.totp_enabled_at.is_some());
        store.clear_totp(user).await.unwrap();
        let cleared = store.security(user).await.unwrap().unwrap();
        assert_eq!(cleared.totp_secret, "");
        assert!(cleared.totp_enabled_at.is_none());
        assert!(matches!(
            InMemoryMfaStore::new().enable_totp(user, Utc::now()).await,
            Err(StoreError::Internal(_))
        ));
    }
}
