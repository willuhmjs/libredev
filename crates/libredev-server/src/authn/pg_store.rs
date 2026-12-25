//! Durable `AuthStore` over Postgres (spec 35 section 5, `PgAuthStore`).
//!
//! New-file slice P3: this module is not declared from `authn/mod.rs` yet;
//! wiring is a HANDOFF item (spec 35 section 6 step P4). The integration
//! harness at `tests/pg_auth_store.rs` path-includes this file and drives it
//! against the real `AuthStore` trait, so behavior is gated before wiring.
//!
//! Storage contract:
//!
//! - `api_keys.hashed_secret` stores the canonical section 3.1 bytes
//!   (`sequence(4BE) || HMAC-SHA256(k_tok(seq), secret)`). The trait speaks
//!   the section 3.5 text form (`v1:<seq-hex>:<base64url>`), so the store
//!   converts text -> bytes on write and bytes -> text on read
//!   ([`ring::decode_text`] / [`ring::encode_text`]). Callers therefore use
//!   [`TokenHasher::verify`] against `TokenRecord.hashed_secret` unchanged.
//! - Sliding re-hash (section 3.3) rides the verification path via
//!   [`PgAuthStore::verify_token_secret`]: a stale-but-live sequence that
//!   verifies is rewritten under the active sequence best-effort; the update
//!   failure is logged and never fails authentication.
//! - `one_time_keys.hashed_secret` mixes PHC (`$argon2id$...`) and `v1:`
//!   forms; every consume path branches on [`ring::is_phc_hash`] so argon2
//!   material is never HMAC-compared and vice versa (section 3.5).
//! - Consumption is single-row: the claim statement re-checks
//!   `used_at IS NULL AND expires_at > now()` outside the id subselect so a
//!   concurrent winner's commit forces the loser to zero rows (READ
//!   COMMITTED re-evaluates the outer predicate after lock release).
//!
//! Schema divergences from `InMemoryAuthStore` are documented in
//! `tests/pg_auth_store.rs`; the remaining one is that `last_used_at` is
//! `NOT NULL` (first-use is a sentinel). The 0010 deltas closed the others:
//! `api_keys.csrf_token`/`pending_mfa` round-trip through the record, and
//! `one_time_keys.user_id` binds password-reset passcodes to their user for
//! supersede, hydration, and redemption.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SubsecRound, TimeZone, Utc};
use libredev_crypto::ring::{
    self, FEATURE_TOKEN_HASH, KeyEntry, KeyRing, decode_text, encode_text, is_phc_hash,
};
use sqlx::{AssertSqlSafe, PgPool, Row as _};
use uuid::Uuid;

use crate::authn::{
    passwords::PasswordHasher,
    store::{
        Amr, AuthMethod, AuthStore, NewToken, Role, StoreError, TokenKind, TokenRecord, UserRecord,
        UserStatus,
    },
    tokens::{SharedTokenRing, TokenHasher},
};

/// Advisory-lock namespace for first-user setup (spec 35 section 5.1:
/// `lock first-user-setup`). The lock is transaction-scoped.
const FIRST_USER_LOCK_KEY: &str = "lock first-user-setup";
/// Advisory-lock namespace for the first-boot `encryption_keys` seed
/// (ring.rs call-site contract: one row survives parallel first boots).
const KEYRING_BOOTSTRAP_LOCK_KEY: &str = "lock token-hash-keyring-bootstrap";
/// Advisory-lock key width: `pg_advisory_xact_lock` takes bigint.
const LOCK_KEY_SQL: &str = "SELECT pg_advisory_xact_lock(hashtext($1)::bigint)";

const INSERT_USER_SQL: &str = "INSERT INTO users (id, username, email, hashed_password, status)
 VALUES ($1, $2, $3, $4, 'active') RETURNING created_at";

const SELECT_USER_COLUMNS: &str = "SELECT users.id, users.username, users.email, users.hashed_password, \
        users.login_type, users.status::text AS status, users.created_at, \
        otp.hashed_secret AS pending_otp, otp.expires_at AS pending_otp_expires \
   FROM users \
   LEFT JOIN LATERAL ( \
        SELECT o.hashed_secret, o.expires_at FROM one_time_keys o \
         WHERE o.user_id = users.id AND o.used_at IS NULL \
           AND o.reason = 'password_reset' AND o.expires_at > now() \
         ORDER BY o.created_at DESC LIMIT 1 \
   ) otp ON TRUE";

const INSERT_TOKEN_SQL: &str = "INSERT INTO api_keys (
   token_id, kind, user_id, hashed_secret, name, scopes, allowed_resources,
   created_at, updated_at, last_used_at, expires_at, absolute_expires_at, auth_method, amr,
   csrf_token, pending_mfa
 ) VALUES (
   $1, $2::api_key_kind, $3, $4, $5, $6, $7,
   $8, $8, $8, $9, $10, $11, $12, $13, $14
 )";

const SELECT_TOKEN_COLUMNS: &str = "SELECT token_id, kind::text AS kind, user_id, hashed_secret,
   name, scopes, allowed_resources,
   created_at, last_used_at, host(last_used_ip) AS last_used_ip, expires_at,
   absolute_expires_at, auth_method, amr, revoked_at, csrf_token, pending_mfa,
   (extract(epoch from (expires_at - created_at)))::bigint AS lifetime_secs
 FROM api_keys";

/// Section 3.3 persistence step; parameter 1 is the re-hashed 36-byte value.
const UPDATE_TOKEN_HASH_SQL: &str =
    "UPDATE api_keys SET hashed_secret = $1, updated_at = now() \
     WHERE token_id = $2 AND hashed_secret = $3";

const REVOKE_TOKEN_SQL: &str = "UPDATE api_keys SET revoked_at = now(), updated_at = now() WHERE token_id = $1 AND revoked_at IS NULL";

/// Revoke-now semantics (spec 35 section 5.1): only live rows flip, and the
/// returned row count is the number revoked by this statement.
const REVOKE_ALL_SQL: &str = "UPDATE api_keys SET revoked_at = $2, updated_at = $2
 WHERE user_id = $1 AND revoked_at IS NULL RETURNING token_id";

/// `used_at` is the tombstone (0001 column contract); the outer predicate
/// re-check makes concurrent redemptions single-winner.
const CONSUME_PASSCODE_SQL: &str = "UPDATE one_time_keys SET used_at = $2
 WHERE id = (
   SELECT candidate.id FROM one_time_keys candidate
   WHERE candidate.hashed_secret = $1 AND candidate.used_at IS NULL AND candidate.expires_at > $3
   ORDER BY candidate.created_at
   LIMIT 1
 )
 AND used_at IS NULL AND expires_at > $3
 RETURNING id, reason";

/// Login-code consume: hard delete after the row-level verification, with
/// the same outer re-check so a concurrent consumer gets `None`.
const CONSUME_KEY_SQL: &str = "DELETE FROM one_time_keys
 WHERE id = $1 AND used_at IS NULL AND expires_at > $2
 RETURNING id, reason, expires_at";

const SELECT_ONE_TIME_CANDIDATES_SQL: &str = "SELECT id, hashed_secret, reason, expires_at
 FROM one_time_keys
 WHERE used_at IS NULL AND expires_at > now() AND reason = $1 AND hashed_secret LIKE $2
 ORDER BY created_at";

const INSERT_ONE_TIME_KEY_SQL: &str =
    "INSERT INTO one_time_keys (hashed_secret, reason, ip_address, expires_at, user_id)
 VALUES ($1, $2, $3::inet, $4, $5)";

const UPDATE_USER_PASSWORD_SQL: &str = "UPDATE users SET hashed_password = $2, updated_at = $3 \
     WHERE id = $1 AND NOT is_service_account RETURNING id";

/// Account-activity write behind [`AuthStore::mark_user_seen`]. `GREATEST`
/// keeps `last_seen_at` a monotonic high-water mark: clock skew between
/// replicas can never rewind observed activity, which is the dormancy
/// sweeper's cutoff source. Soft-deleted rows stay untouched.
const MARK_USER_SEEN_SQL: &str = "UPDATE users SET last_seen_at = GREATEST(last_seen_at, $2), \
     updated_at = now() WHERE id = $1 AND deleted_at IS NULL RETURNING id";

/// Sign-in reactivation: the dormant→active flip and the activity refresh
/// are one write, so a reactivated account never looks stale to the
/// dormancy sweeper between the two statements. Non-dormant rows keep
/// their status and only refresh the timestamp.
const REACTIVATE_USER_SQL: &str = "UPDATE users \
     SET status = CASE WHEN status = 'dormant' THEN 'active'::user_status ELSE status END, \
         last_seen_at = GREATEST(last_seen_at, now()), updated_at = now() \
   WHERE id = $1 AND deleted_at IS NULL RETURNING id";

/// Expired-credential purge behind
/// [`crate::audit::retention::ExpiredKeyPurger`]. Mirrors the audit
/// retention deletes: a bounded, deterministic id set first, never an
/// unbounded `DELETE ... WHERE expires_at < ...`. The `revoked_at IS NULL`
/// predicate both keeps the revoke audit trail (soft-revoked rows are the
/// forensic record and stay in place, unusable) and matches the partial
/// `api_keys_expiry_sweep` index so the scan stays index-driven.
const DELETE_EXPIRED_KEYS_SQL: &str = "
    WITH expired AS (
        SELECT token_id
        FROM api_keys
        WHERE revoked_at IS NULL AND expires_at < $1
        ORDER BY expires_at ASC, token_id ASC
        LIMIT $2
    )
    DELETE FROM api_keys AS target
    USING expired
    WHERE target.token_id = expired.token_id
    RETURNING target.token_id";

const SEED_KEYRING_SQL: &str = "INSERT INTO encryption_keys (feature, sequence, secret, starts_at)
 VALUES ($1, $2, $3, $4) ON CONFLICT (feature, sequence) DO NOTHING";

const SELECT_KEYRING_SQL: &str = "SELECT feature, sequence, secret, starts_at, deletes_at
 FROM encryption_keys WHERE feature = $1 ORDER BY sequence";

/// `api_keys.last_used_at` is `NOT NULL` (0001), while the model says "NULL
/// until first touch" (spec 10). Fresh rows mirror `created_at`; the read
/// path maps that sentinel back to `None` so middleware throttling starts
/// from "never used".
fn last_used_from_row(
    last_used_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    (last_used_at > created_at).then_some(last_used_at)
}

/// Splits a canonical `scopes` list into the plain scope names (the
/// `scopes text[]` column) and the `resource:<uuid>` allow-list ids (the
/// 0028 `allowed_resources uuid[]` column). Malformed `resource:` entries
/// drop out of both sides; the handler validation that produces them is the
/// only place a bad id could have entered.
fn split_scopes(scopes: &[String]) -> (Vec<String>, Vec<Uuid>) {
    let mut plain = Vec::new();
    let mut allowed = Vec::new();
    for scope in scopes {
        if scope.starts_with(crate::authn::store::RESOURCE_ALLOW_PREFIX) {
            if let Some(id) = crate::authn::store::resource_scope_id(scope) {
                if !allowed.contains(&id) {
                    allowed.push(id);
                }
            }
        } else if !plain.contains(scope) {
            plain.push(scope.clone());
        }
    }
    (plain, allowed)
}

/// Inverse of [`split_scopes`]: re-joins the two durable columns back into
/// the record's canonical `scopes` list (plain names first, then the
/// allow-list entries in stored order).
fn merge_scopes(plain: Vec<String>, allowed: Vec<Uuid>) -> Vec<String> {
    let mut scopes = plain;
    scopes.extend(
        allowed
            .into_iter()
            .map(crate::authn::store::resource_scope_entry),
    );
    scopes
}

fn kind_to_text(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Session => "session",
        TokenKind::Pat => "pat",
        TokenKind::Provisioner => "provisioner",
        TokenKind::OauthApp => "oauth_app",
    }
}

fn kind_from_text(text: &str) -> Result<TokenKind, StoreError> {
    match text {
        "session" => Ok(TokenKind::Session),
        "pat" => Ok(TokenKind::Pat),
        "provisioner" => Ok(TokenKind::Provisioner),
        "oauth_app" => Ok(TokenKind::OauthApp),
        other => Err(StoreError::Internal(format!(
            "unknown api_key_kind {other:?}"
        ))),
    }
}

fn auth_method_to_text(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::Password => "password",
        AuthMethod::Oidc => "oidc",
        AuthMethod::Passkey => "passkey",
        AuthMethod::Token => "token",
        AuthMethod::None => "none",
    }
}

fn auth_method_from_text(text: &str) -> Result<AuthMethod, StoreError> {
    match text {
        "password" => Ok(AuthMethod::Password),
        "oidc" => Ok(AuthMethod::Oidc),
        "passkey" => Ok(AuthMethod::Passkey),
        "token" => Ok(AuthMethod::Token),
        "none" => Ok(AuthMethod::None),
        other => Err(StoreError::Internal(format!(
            "unknown auth_method {other:?}"
        ))),
    }
}

fn status_from_text(text: &str) -> Result<UserStatus, StoreError> {
    match text {
        "dormant" => Ok(UserStatus::Dormant),
        "active" => Ok(UserStatus::Active),
        "suspended" => Ok(UserStatus::Suspended),
        other => Err(StoreError::Internal(format!(
            "unknown user_status {other:?}"
        ))),
    }
}

/// P2 HANDOFF 1: `chrono::DateTime<Utc>` <-> `std::time::SystemTime`.
/// Pre-epoch times clamp to the epoch; ring bounds only ever compare
/// coarse-grained rotation instants, so the clamp cannot extend a key's
/// validity in practice.
fn to_system_time(value: DateTime<Utc>) -> SystemTime {
    let secs = value.timestamp();
    let nanos = value.timestamp_subsec_nanos();
    if secs < 0 {
        return UNIX_EPOCH;
    }
    UNIX_EPOCH + Duration::new(u64::try_from(secs).unwrap_or(u64::MAX), nanos)
}

fn from_system_time(value: SystemTime) -> DateTime<Utc> {
    value
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| {
            let secs = i64::try_from(since.as_secs()).ok()?;
            Utc.timestamp_opt(secs, since.subsec_nanos()).single()
        })
        .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now))
}

/// One bindable value for the runtime-built `touch_token` UPDATE.
#[derive(Debug)]
enum TouchParam {
    UsedAt(DateTime<Utc>),
    UsedIp(Option<String>),
    Expires(DateTime<Utc>),
    Id(String),
}

/// The runtime-composed statement behind [`AuthStore::touch_token`]. Kept as
/// a pure function so the SQL shape (throttle columns, `inet` cast, and the
/// absolute-expiry `CASE` clamp from spec 35 section 4.1) is unit-gated
/// without a database; placeholders are positional against the returned
/// parameter list.
fn touch_plan(
    id: &str,
    last_used_at: Option<DateTime<Utc>>,
    last_used_ip: Option<String>,
    expires_at: Option<DateTime<Utc>>,
) -> (String, Vec<TouchParam>) {
    use std::fmt::Write as _;

    let mut sql = String::from("UPDATE api_keys SET updated_at = now()");
    let mut params: Vec<TouchParam> = Vec::new();
    let mut next = 1usize;
    if let Some(used_at) = last_used_at {
        let _ = write!(sql, ", last_used_at = ${next}");
        params.push(TouchParam::UsedAt(used_at));
        next += 1;
        // Mirror the in-memory contract: the IP travels only with a
        // last-used update and may clear (NULL) when the transport has no IP.
        let _ = write!(sql, ", last_used_ip = ${next}::inet");
        params.push(TouchParam::UsedIp(last_used_ip));
        next += 1;
    }
    if let Some(expires) = expires_at {
        // Sliding refresh never passes `absolute_expires_at` (spec 35
        // section 4.1). Middleware already caps; this is the durable guard.
        let _ = write!(
            sql,
            ", expires_at = CASE WHEN absolute_expires_at IS NULL OR ${next} <= absolute_expires_at THEN ${next} ELSE expires_at END"
        );
        params.push(TouchParam::Expires(expires));
    }
    sql.push_str(" WHERE token_id = $");
    // `Id` is always last; the placeholder number is the bind position.
    sql.push_str(&params.len().saturating_add(1).to_string());
    params.push(TouchParam::Id(id.to_owned()));
    (sql, params)
}

/// Dynamic `SET` builder for [`touch_plan`] output.
fn bind_touch_params<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
    params: &[TouchParam],
) -> sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments> {
    for param in params {
        query = match param {
            TouchParam::UsedAt(value) | TouchParam::Expires(value) => query.bind(*value),
            TouchParam::UsedIp(value) => query.bind(value.clone()),
            TouchParam::Id(value) => query.bind(value),
        };
    }
    query
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.code().as_deref() == Some("23505"))
}

fn internal(error: impl std::fmt::Display) -> StoreError {
    StoreError::Internal(error.to_string())
}

/// Reason discriminator on `one_time_keys.reason` (0001 CHECK).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneTimeKeyReason {
    /// Low-entropy 6-digit code, stored as an argon2id PHC string.
    PasswordReset,
    /// Full-entropy `ldv_ot_` login code, stored as the `v1:` text form.
    LoginCode,
}

impl OneTimeKeyReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password_reset",
            Self::LoginCode => "login_code",
        }
    }
}

/// A consumed `one_time_keys` row.
#[derive(Debug, Clone)]
#[allow(dead_code)] // consumed-row provenance carried for R3 audit surfaces
pub struct ConsumedOneTimeKey {
    /// Consumed row id.
    pub id: Uuid,
    /// `password_reset` or `login_code`.
    pub reason: String,
    /// Row expiry at consume time.
    pub expires_at: DateTime<Utc>,
}

/// A newly minted credential is live only while both of its expiries are
/// strictly later than the validity check. This is the same boundary used by
/// authentication (`expires_at <= now` is already dead), including the
/// absolute ceiling when one is present.
fn token_validity_is_live(
    expires_at: &DateTime<Utc>,
    absolute_expires_at: Option<&DateTime<Utc>>,
    checked_at: &DateTime<Utc>,
) -> bool {
    expires_at > checked_at
        && absolute_expires_at.is_none_or(|absolute| absolute > checked_at)
}

/// Durable Postgres credential store (spec 35 section 5).
#[derive(Clone)]
pub struct PgAuthStore {
    pool: PgPool,
    ring: Arc<KeyRing>,
    hasher: TokenHasher,
    rehash_observer: Option<Arc<dyn Fn(RehashOutcome) + Send + Sync + 'static>>,
}

impl std::fmt::Debug for PgAuthStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PgAuthStore")
            .field("ring", &self.ring)
            .finish_non_exhaustive()
    }
}

/// Sequence a stored text hash (`v1:<hex8>:<base64url>`) carries; `None`
/// for non-canonical or argon2id PHC values. Sequence zero is refused:
/// [`libredev_crypto::ring::FIRST_SEQUENCE`] is 1, so zero means the value
/// predates the keyring and no re-hash applies to it.
pub(crate) fn stored_sequence(text: &str) -> Option<u32> {
    let bytes = decode_text(text).ok()?;
    let sequence = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
    (sequence > 0).then_some(sequence)
}

/// One token-secret verification outcome, reported to the observer from
/// [`PgAuthStore::with_rehash_observer`] feeding the rotation counter family
/// (spec 35 section 3.3). Mirrors what `MeteredAuthStore` counts, without
/// the decorator's confirmation read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RehashOutcome {
    /// A verification was attempted; the payload is the stored keyring
    /// sequence (`None` for non-canonical hashes) for the by-sequence label.
    Attempted(Option<u32>),
    /// Verified with the stored hash already on the active sequence.
    Fresh,
    /// Verified on a stale sequence and the rewrite write landed.
    StaleAndRefreshed,
    /// Verified on a stale sequence but the rewrite write did not land.
    StaleAndWriteFailed,
}

impl PgAuthStore {
    /// Wrap a migrated pool and the runtime `token_hash` ring. The store
    /// rehashes only within `ring`'s view, so rotating the ring is a matter
    /// of loading rows again and rebuilding (spec 35 section 3.3).
    ///
    /// Durable assemblies that must adopt rotation/retirement without a
    /// restart build through [`Self::new_shared`] on the deployment's
    /// [`SharedTokenRing`] instead.
    #[must_use]
    pub fn new(pool: PgPool, ring: Arc<KeyRing>) -> Self {
        let hasher = TokenHasher::with_ring((*ring).clone());
        Self {
            pool,
            ring,
            hasher,
            rehash_observer: None,
        }
    }

    /// Live-ring construction (spec 35 section 6 P5, the boot/pg_store
    /// handoff from `reports/token-key-rotation-security.md`): verification
    /// and the sliding re-hash read through `shared` on every operation, so
    /// a ring swap by the rotation apply path or the epoch listener changes
    /// this store's behavior without reconstruction. The `ring` field keeps
    /// the construction-time snapshot as the `Debug` projection only.
    #[must_use]
    pub fn new_shared(pool: PgPool, shared: Arc<SharedTokenRing>) -> Self {
        let hasher = TokenHasher::with_shared_ring(Arc::clone(&shared));
        Self {
            pool,
            ring: shared.snapshot(),
            hasher,
            rehash_observer: None,
        }
    }

    /// Feed verification outcomes to `observer` (boot wires this — through
    /// [`MeteredAuthStore::with_rehash_observer`](crate::authn::rotation::MeteredAuthStore::with_rehash_observer)
    /// — to `RotationMetrics::observe`; spec 35 section 3.3).
    #[must_use]
    pub fn with_rehash_observer(
        mut self,
        observer: impl Fn(RehashOutcome) + Send + Sync + 'static,
    ) -> Self {
        self.rehash_observer = Some(Arc::new(observer));
        self
    }

    fn observe(&self, outcome: RehashOutcome) {
        if let Some(observer) = &self.rehash_observer {
            observer(outcome);
        }
    }

    /// First boot per spec 35 section 4.5 and the ring.rs call-site
    /// contract: derive the deterministic `(token_hash, 1)` seed, hold a
    /// transaction-scoped advisory lock, and `INSERT ... ON CONFLICT DO
    /// NOTHING` so parallel boots converge on one row.
    ///
    /// Envelope wrapping (section 2.4) is not yet available in
    /// `libredev-crypto`; the row secret is stored as base64url of the
    /// derived key material. Reported in the P3 report as a contradiction
    /// with the removal-pending note.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on any database failure.
    pub async fn seed_token_hash_ring(
        pool: &PgPool,
        root_key: &[u8; 32],
    ) -> Result<bool, StoreError> {
        let mut tx = pool.begin().await.map_err(internal)?;
        sqlx::query(LOCK_KEY_SQL)
            .bind(KEYRING_BOOTSTRAP_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let now = SystemTime::now();
        let entry = ring::first_boot_entry(root_key, now);
        let result = sqlx::query(SEED_KEYRING_SQL)
            .bind(FEATURE_TOKEN_HASH)
            .bind(i32::try_from(entry.sequence()).unwrap_or(i32::MAX))
            .bind(URL_SAFE_NO_PAD.encode(entry.secret()))
            .bind(from_system_time(now))
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let inserted = result.rows_affected() == 1;
        if inserted {
            tracing::warn!(
                "seeded token_hash keyring row without envelope wrapping; \
                 envelope wrap lands with the rotation-ops lane (spec 35 sections 2.4, 6 P5)"
            );
        }
        Ok(inserted)
    }

    /// Load the `token_hash` ring from `encryption_keys` rows. Rows whose
    /// `secret` was cleared by rotation retire are skipped: a missing entry
    /// verifies false, matching the `deletes_at` rule (section 3.2).
    ///
    /// **Legacy-format load.** This reader decodes the plain-base64url row
    /// format only. Once a rotation has written `env1.` envelope rows the
    /// load REFUSES them (fail closed — it cannot unlock them); durable
    /// assemblies must then load through the rotation lane's dual-format
    /// loader ([`crate::authn::rotation::load_into_shared`], the boot path
    /// `boot::load_shared_token_ring` uses) and construct through
    /// [`Self::new_shared`] (spec 35 sections 2.4 + 6 P5,
    /// `reports/token-rotation-boot-compatibility.md`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on a database failure or a
    /// malformed stored secret (including envelope rows).
    pub async fn load_token_hash_ring(pool: &PgPool) -> Result<KeyRing, StoreError> {
        let rows = sqlx::query(SELECT_KEYRING_SQL)
            .bind(FEATURE_TOKEN_HASH)
            .fetch_all(pool)
            .await
            .map_err(internal)?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(secret): Option<String> = row.try_get("secret").map_err(internal)? else {
                continue;
            };
            let decoded = URL_SAFE_NO_PAD.decode(&secret).map_err(|error| {
                internal(format!(
                    "encryption_keys secret has an unknown format ({error}); \
                     envelope-wrapped `env1.` rows require the rotation-lane \
                     loader (crate::authn::rotation::load_into_shared)"
                ))
            })?;
            let key: [u8; 32] = decoded
                .try_into()
                .map_err(|_| internal("encryption_keys secret is not 32 bytes"))?;
            let feature: String = row.try_get("feature").map_err(internal)?;
            let sequence: i32 = row.try_get("sequence").map_err(internal)?;
            let sequence = u32::try_from(sequence)
                .map_err(|_| internal("encryption_keys sequence must be non-negative"))?;
            let starts_at: DateTime<Utc> = row.try_get("starts_at").map_err(internal)?;
            let deletes_at: Option<DateTime<Utc>> = row.try_get("deletes_at").map_err(internal)?;
            let mut entry =
                KeyEntry::new(feature, sequence, key).with_starts_at(to_system_time(starts_at));
            if let Some(deletes_at) = deletes_at {
                entry = entry.with_deletes_at(to_system_time(deletes_at));
            }
            entries.push(entry);
        }
        KeyRing::new(entries).map_err(internal)
    }

    /// Durable assembly convenience: seed, load, construct (spec 35
    /// sections 4.5 and 5.3 - the refusal flag and config live in the P4
    /// wiring handoff, not here).
    ///
    /// Legacy-format path: the load is [`Self::load_token_hash_ring`], so
    /// this constructor refuses a database whose rows a rotation has
    /// envelope-wrapped, and the resulting store carries a frozen ring
    /// snapshot. Server boot no longer uses it — it seeds through
    /// [`Self::seed_token_hash_ring`] and assembles the live-ring shape
    /// (`boot::load_shared_token_ring` + [`Self::new_shared`], spec 35
    /// section 6 P5).
    ///
    /// # Errors
    ///
    /// As [`Self::seed_token_hash_ring`] and [`Self::load_token_hash_ring`].
    pub async fn connect_durable(pool: PgPool, root_key: &[u8; 32]) -> Result<Self, StoreError> {
        Self::seed_token_hash_ring(&pool, root_key).await?;
        let ring = Self::load_token_hash_ring(&pool).await?;
        Ok(Self::new(pool, Arc::new(ring)))
    }

    /// Verify a presented secret against a record loaded by
    /// [`AuthStore::find_token_by_id`], and - on success against a retired
    /// but not deleted sequence - rewrite the row under the active sequence
    /// best-effort on this same async path (spec 35 section 3.3: the rewrite
    /// failure is logged, never fails authentication). Revocation and expiry
    /// stay the middleware's predicates (`require_session`), like the
    /// in-memory path, so this returns whether the secret itself matches.
    #[must_use]
    pub async fn verify_token_secret(&self, record: &TokenRecord, presented_secret: &str) -> bool {
        self.observe(RehashOutcome::Attempted(stored_sequence(
            &record.hashed_secret,
        )));
        if !self.hasher.verify(presented_secret, &record.hashed_secret) {
            return false;
        }
        if let Some(refreshed) = self
            .hasher
            .rehash_if_stale(presented_secret, &record.hashed_secret)
        {
            let persisted: Result<bool, StoreError> = async {
                let previous = decode_text(&record.hashed_secret).map_err(|error| {
                    StoreError::Internal(format!("stored token hash is not canonical: {error}"))
                })?;
                let bytes = decode_text(&refreshed).map_err(|error| {
                    StoreError::Internal(format!("re-hashed token is not canonical: {error}"))
                })?;
                let mut tx = self.pool.begin().await.map_err(internal)?;
                // Credential row -> rotation is the updating-writer order.
                let found = sqlx::query_scalar::<_, String>(
                    "SELECT token_id FROM api_keys WHERE token_id = $1 FOR UPDATE",
                )
                .bind(&record.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(internal)?
                .is_some();
                if !found {
                    tx.rollback().await.map_err(internal)?;
                    return Ok(false);
                }
                crate::authn::rotation::lock_credential_writer(&mut tx)
                    .await?;
                if !crate::authn::rotation::api_token_hash_is_signing(&mut tx, &bytes).await? {
                    tx.rollback().await.map_err(internal)?;
                    return Ok(false);
                }
                let updated = sqlx::query(UPDATE_TOKEN_HASH_SQL)
                    .bind(bytes)
                    .bind(&record.id)
                    .bind(previous)
                    .execute(&mut *tx)
                    .await
                    .map_err(internal)?;
                if updated.rows_affected() != 1 {
                    tx.rollback().await.map_err(internal)?;
                    return Ok(false);
                }
                tx.commit().await.map_err(internal)?;
                Ok(true)
            }
            .await;
            let landed = match persisted {
                Ok(landed) => landed,
                Err(error) => {
                    tracing::warn!(
                        token_id = %record.id,
                        %error,
                        "token hash re-hash persistence failed (spec 35 3.3, best effort)"
                    );
                    false
                }
            };
            self.observe(if landed {
                RehashOutcome::StaleAndRefreshed
            } else {
                RehashOutcome::StaleAndWriteFailed
            });
        } else {
            self.observe(RehashOutcome::Fresh);
        }
        true
    }

    /// Persist an `one_time_keys` row. `hashed_secret` must already be in one
    /// of the two section 3.5 forms (argon2id PHC or `v1:` text); the form
    /// and `reason` must agree but both are accepted for forward flexibility.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] for a non-canonical hash form or a
    /// database failure.
    pub async fn store_one_time_key(
        &self,
        hashed_secret: &str,
        reason: OneTimeKeyReason,
        expires_at: DateTime<Utc>,
        ip: Option<&str>,
    ) -> Result<(), StoreError> {
        let canonical = is_phc_hash(hashed_secret) || decode_text(hashed_secret).is_ok();
        if !canonical {
            return Err(StoreError::Internal(
                "one-time key hash must be a PHC or v1: canonical string".to_owned(),
            ));
        }
        sqlx::query(INSERT_ONE_TIME_KEY_SQL)
            .bind(hashed_secret)
            .bind(reason.as_str())
            .bind(ip)
            .bind(expires_at)
            .bind(None::<Uuid>)
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        Ok(())
    }

    /// Consume a full-entropy login code (a `ldv_ot_` secret segment) with
    /// delete-then-`RETURNING` race safety. Scans `v1:` rows only, so
    /// argon2id material is never HMAC-compared (spec 35 section 3.5), and
    /// verifies each with the ring so codes minted under a now-retired
    /// sequence still consume. The winning `DELETE ... RETURNING` row is the
    /// only `Some`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] when a stored `v1:` row is
    /// malformed or the database fails.
    pub async fn consume_one_time_key(
        &self,
        presented_secret: &str,
    ) -> Result<Option<ConsumedOneTimeKey>, StoreError> {
        let rows = sqlx::query(SELECT_ONE_TIME_CANDIDATES_SQL)
            .bind(OneTimeKeyReason::LoginCode.as_str())
            .bind("v1:%")
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        for row in rows {
            let stored: String = row.try_get("hashed_secret").map_err(internal)?;
            if !self.hasher.verify(presented_secret, &stored) {
                continue;
            }
            let id: Uuid = row.try_get("id").map_err(internal)?;
            let consumed = sqlx::query(CONSUME_KEY_SQL)
                .bind(id)
                .bind(Utc::now())
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?;
            if let Some(consumed) = consumed {
                let reason: String = consumed.try_get("reason").map_err(internal)?;
                let expires_at: DateTime<Utc> = consumed.try_get("expires_at").map_err(internal)?;
                return Ok(Some(ConsumedOneTimeKey {
                    id,
                    reason,
                    expires_at,
                }));
            }
            // A concurrent consumer claimed this exact row; keep scanning.
        }
        Ok(None)
    }

    /// Consume a low-entropy password-reset OTP (6-digit code) with the same
    /// single-winner claim. Only PHC rows are scanned so full-entropy `v1:`
    /// rows are never argon2-compared (spec 35 section 3.5). The
    /// [`PasswordHasher`] rides the call, matching the handler-owned hasher
    /// model; test assemblies must pass test parameters (spec 18 section 6
    /// item 2).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] on a database failure.
    pub async fn consume_password_otp(
        &self,
        presented_otp: &str,
        reason: OneTimeKeyReason,
        passwords: &PasswordHasher,
    ) -> Result<Option<ConsumedOneTimeKey>, StoreError> {
        let rows = sqlx::query(SELECT_ONE_TIME_CANDIDATES_SQL)
            .bind(reason.as_str())
            .bind("$argon2id$%")
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        for row in rows {
            let stored: String = row.try_get("hashed_secret").map_err(internal)?;
            if !is_phc_hash(&stored) || !passwords.verify(presented_otp, &stored) {
                continue;
            }
            let id: Uuid = row.try_get("id").map_err(internal)?;
            let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(internal)?;
            let reason_text: String = row.try_get("reason").map_err(internal)?;
            let claim = sqlx::query(CONSUME_KEY_SQL)
                .bind(id)
                .bind(Utc::now())
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?;
            if claim.is_some() {
                return Ok(Some(ConsumedOneTimeKey {
                    id,
                    reason: reason_text,
                    expires_at,
                }));
            }
        }
        Ok(None)
    }

    /// Bounded hard-delete of API keys whose `expires_at` passed at or
    /// before `cutoff`, run on the caller's transaction so the HA election
    /// lock and the delete commit together. Expired-credential grace is the
    /// caller's `cutoff` arithmetic (see
    /// [`crate::audit::retention::ExpiredKeyPurger`]); this statement only
    /// enforces the bound and the revoked-row exclusion. Returns the number
    /// of rows deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Internal`] for a non-positive batch limit or a
    /// database failure.
    pub async fn purge_expired_keys_tx(
        conn: &mut sqlx::PgConnection,
        cutoff: DateTime<Utc>,
        batch_limit: i64,
    ) -> Result<u64, StoreError> {
        if batch_limit <= 0 {
            return Err(StoreError::Internal(
                "expired key purge batch limit must be positive".to_owned(),
            ));
        }
        let deleted = sqlx::query(DELETE_EXPIRED_KEYS_SQL)
            .bind(cutoff)
            .bind(batch_limit)
            .execute(&mut *conn)
            .await
            .map_err(internal)?
            .rows_affected();
        Ok(deleted)
    }

    fn user_from_row(row: &sqlx::postgres::PgRow) -> Result<UserRecord, StoreError> {
        let hashed: Option<Vec<u8>> = row.try_get("hashed_password").map_err(internal)?;
        let login_type: String = row.try_get("login_type").map_err(internal)?;
        let hashed_password = match hashed {
            Some(bytes) => String::from_utf8(bytes).map_err(internal)?,
            None => String::new(),
        };
        Ok(UserRecord {
            id: row.try_get("id").map_err(internal)?,
            email: row.try_get("email").map_err(internal)?,
            username: row.try_get("username").map_err(internal)?,
            hashed_password,
            login_type: match login_type.as_str() {
                "password" => AuthMethod::Password,
                "oidc" => AuthMethod::Oidc,
                "none" => AuthMethod::None,
                // Unknown and application/token identities must never become
                // password-login principals through a storage fallback.
                _ => AuthMethod::Token,
            },
            // roles/role_assignments are RBAC-scope and outside spec 35;
            // reads cannot reconstruct the create-time role. Divergence D4.
            role: Role::Member,
            status: status_from_text(row.try_get("status").map_err(internal)?)?,
            created_at: row.try_get("created_at").map_err(internal)?,
            // Pending password-reset passcode hydrated from `one_time_keys`
            // through the 0010 user binding (0008-era divergence D5 closed).
            hashed_otp: row.try_get("pending_otp").map_err(internal)?,
            otp_expires_at: row.try_get("pending_otp_expires").map_err(internal)?,
        })
    }

    async fn user_exists(&self, user_id: Uuid) -> Result<bool, StoreError> {
        let found =
            sqlx::query("SELECT 1 AS found FROM users WHERE id = $1 AND deleted_at IS NULL")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(internal)?;
        Ok(found.is_some())
    }
}

#[async_trait]
#[allow(clippy::missing_errors_doc)]
impl AuthStore for PgAuthStore {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn count_users(&self) -> Result<u64, StoreError> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM users WHERE deleted_at IS NULL AND NOT is_system",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        Ok(u64::try_from(count.max(0)).unwrap_or(u64::MAX))
    }

    async fn create_user(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
        role: Role,
    ) -> Result<UserRecord, StoreError> {
        let email = email.trim().to_lowercase();
        let username = username.trim();
        let id = Uuid::now_v7();
        let created_at_row = sqlx::query(INSERT_USER_SQL)
            .bind(id)
            .bind(username)
            .bind(&email)
            .bind(hashed_password.as_bytes())
            .fetch_one(&self.pool)
            .await
            .map_err(|error| {
                if is_unique_violation(&error) {
                    StoreError::Conflict("email already exists".to_owned())
                } else {
                    internal(error)
                }
            })?;
        Ok(UserRecord {
            id,
            email,
            username: username.to_owned(),
            hashed_password: hashed_password.to_owned(),
            login_type: AuthMethod::Password,
            role,
            status: UserStatus::Active,
            created_at: created_at_row
                .try_get::<DateTime<Utc>, _>("created_at")
                .map_err(internal)?,
            hashed_otp: None,
            otp_expires_at: None,
        })
    }

    /// Emptiness check and insert run on one connection under a
    /// transaction-scoped advisory lock (spec 35 section 5.1); losers
    /// observe `AlreadyExists` as [`StoreError::Conflict`]. The insert uses
    /// the locked transaction's own connection so the whole sequence is
    /// atomic even on a single-connection pool.
    async fn create_first_owner(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
    ) -> Result<UserRecord, StoreError> {
        let email = email.trim().to_lowercase();
        let username = username.trim();
        let mut tx = self.pool.begin().await.map_err(internal)?;
        sqlx::query(LOCK_KEY_SQL)
            .bind(FIRST_USER_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM users WHERE deleted_at IS NULL AND NOT is_system",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        if count > 0 {
            tx.rollback().await.map_err(internal)?;
            return Err(StoreError::Conflict(
                "Initial setup is already complete.".to_owned(),
            ));
        }
        let id = Uuid::now_v7();
        let row = sqlx::query(INSERT_USER_SQL)
            .bind(id)
            .bind(username)
            .bind(&email)
            .bind(hashed_password.as_bytes())
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| {
                if is_unique_violation(&error) {
                    StoreError::Conflict("email already exists".to_owned())
                } else {
                    internal(error)
                }
            })?;
        let created_at: DateTime<Utc> = row.try_get("created_at").map_err(internal)?;
        // The first owner must hold the site owner role and default-org
        // membership the moment it exists (spec 03 initial-owner rules);
        // RBAC resolves authority from these rows, not the enum column.
        crate::users::bootstrap::seed_first_owner_tx(&mut tx, id)
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        crate::authorization::invalidate_role_cache();
        Ok(UserRecord {
            id,
            email,
            username: username.to_owned(),
            hashed_password: hashed_password.to_owned(),
            login_type: AuthMethod::Password,
            role: Role::Owner,
            status: UserStatus::Active,
            created_at,
            hashed_otp: None,
            otp_expires_at: None,
        })
    }

    async fn find_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(AssertSqlSafe(format!(
            "{SELECT_USER_COLUMNS} WHERE deleted_at IS NULL AND lower(email) = lower($1)"
        )))
        .bind(email.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.as_ref().map(Self::user_from_row).transpose()
    }

    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(AssertSqlSafe(format!(
            "{SELECT_USER_COLUMNS} WHERE deleted_at IS NULL AND id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.as_ref().map(Self::user_from_row).transpose()
    }

    async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(AssertSqlSafe(format!(
            "{SELECT_USER_COLUMNS} WHERE deleted_at IS NULL AND username = $1"
        )))
        .bind(username.trim())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        row.as_ref().map(Self::user_from_row).transpose()
    }

    async fn reactivate_user(&self, user_id: Uuid) -> Result<(), StoreError> {
        // Status flip plus the `last_seen_at` refresh in one statement:
        // sign-in is real activity, and the reactivated account must not
        // look stale to the dormancy sweeper between separate writes.
        let changed = sqlx::query(REACTIVATE_USER_SQL)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        if changed.is_none() && !self.user_exists(user_id).await? {
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        Ok(())
    }

    async fn mark_user_seen(
        &self,
        user_id: Uuid,
        seen_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let changed = sqlx::query(MARK_USER_SEEN_SQL)
            .bind(user_id)
            .bind(seen_at)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        if changed.is_none() {
            // Match the in-memory store's fail-closed contract; the
            // sweeper and middleware only ever mark principals that
            // authenticated, so a miss here means a deleted/unknown row.
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        Ok(())
    }

    async fn set_password(&self, user_id: Uuid, hashed_password: &str) -> Result<(), StoreError> {
        let changed = sqlx::query(UPDATE_USER_PASSWORD_SQL)
            .bind(user_id)
            .bind(hashed_password.as_bytes())
            .bind(Utc::now())
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?;
        if changed.is_none() {
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        Ok(())
    }

    /// Rows land in `one_time_keys` bound to their user (0010 `user_id`);
    /// outstanding passcodes for the same user are superseded first, so at
    /// most one live code can redeem (spec 10 reset flow).
    async fn set_one_time_passcode(
        &self,
        user_id: Uuid,
        hashed_otp: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        if self
            .find_user_by_id(user_id)
            .await?
            .is_some_and(|user| user.login_type == AuthMethod::None)
        {
            return Err(StoreError::Internal(
                "service accounts cannot use password reset".to_owned(),
            ));
        }
        sqlx::query(
            "UPDATE one_time_keys SET used_at = now() \
             WHERE user_id = $1 AND used_at IS NULL AND reason = 'password_reset'",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(internal)?;
        sqlx::query(INSERT_ONE_TIME_KEY_SQL)
            .bind(hashed_otp)
            .bind(OneTimeKeyReason::PasswordReset.as_str())
            .bind(None::<String>)
            .bind(expires_at)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        Ok(())
    }

    /// Spec 35 section 5.1 override of the fail-closed default: the passcode
    /// row is claimed by a single `UPDATE ... RETURNING` (the outer
    /// `used_at IS NULL AND expires_at > now()` re-check makes concurrent
    /// redemptions single-winner), then the password write and the
    /// revoke-all run in the same transaction. The handler-verified expected
    /// hash remains the user binding (rows also carry the 0010 `user_id`);
    /// the transaction still guarantees all-or-nothing.
    async fn consume_one_time_passcode(
        &self,
        user_id: Uuid,
        expected_hashed_otp: &str,
        hashed_password: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        if self
            .find_user_by_id(user_id)
            .await?
            .is_some_and(|user| user.login_type == AuthMethod::None)
        {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await.map_err(internal)?;
        let claimed = sqlx::query(CONSUME_PASSCODE_SQL)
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
        let wrote = sqlx::query(UPDATE_USER_PASSWORD_SQL)
            .bind(user_id)
            .bind(hashed_password.as_bytes())
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
        if wrote.is_none() {
            // Unknown user: undo the claim exactly like the in-memory store
            // returning `false` without side effects.
            tx.rollback().await.map_err(internal)?;
            return Ok(false);
        }
        sqlx::query(REVOKE_ALL_SQL)
            .bind(user_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(true)
    }

    async fn create_token(&self, id: &str, row: NewToken) -> Result<TokenRecord, StoreError> {
        if !self.user_exists(row.user_id).await? {
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        let stored = decode_text(&row.hashed_secret).map_err(|_| {
            StoreError::Internal("token hash must be the canonical v1: text form".to_owned())
        })?;
        // The record's canonical `scopes` carry `resource:<uuid>` allow-list
        // entries; the durable home is the `allowed_resources uuid[]` column
        // (0028), so the write splits them out and the reads rejoin them.
        let (plain_scopes, allowed_resources) = split_scopes(&row.scopes);
        let mut tx = self.pool.begin().await.map_err(internal)?;
        crate::authn::rotation::lock_credential_writer(&mut tx).await?;
        if !crate::authn::rotation::api_token_hash_is_signing(&mut tx, &stored).await? {
            tx.rollback().await.map_err(internal)?;
            return Err(StoreError::Conflict(
                "token hash sequence is stale; retry credential mint".to_owned(),
            ));
        }
        // Postgres stores `timestamptz` at microsecond precision; round the
        // mint instant so the echoed record and the stored row agree exactly.
        // Stamp validity only after the rotation wait: time spent queued for
        // that lock must not consume the new credential's TTL.
        let created_at = Utc::now().round_subsecs(6);
        let expires_at = created_at + chrono::Duration::seconds(row.lifetime_secs);
        let absolute_expires_at = row
            .absolute_lifetime_secs
            .map(|seconds| created_at + chrono::Duration::seconds(seconds));
        if !token_validity_is_live(
            &expires_at,
            absolute_expires_at.as_ref(),
            &Utc::now(),
        ) {
            tx.rollback().await.map_err(internal)?;
            return Err(StoreError::Conflict(
                "token validity window must end in the future".to_owned(),
            ));
        }
        sqlx::query(INSERT_TOKEN_SQL)
            .bind(id)
            .bind(kind_to_text(row.kind))
            .bind(row.user_id)
            .bind(stored)
            .bind(&row.name)
            .bind(&plain_scopes)
            .bind(&allowed_resources)
            .bind(created_at)
            .bind(expires_at)
            .bind(absolute_expires_at)
            .bind(auth_method_to_text(row.auth_method))
            .bind(i16::from(row.amr.0))
            .bind(&row.csrf_token)
            .bind(row.pending_mfa)
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                if is_unique_violation(&error) {
                    StoreError::Conflict("token id already exists".to_owned())
                } else {
                    internal(error)
                }
            })?;
        tx.commit().await.map_err(internal)?;
        Ok(TokenRecord {
            id: id.to_owned(),
            user_id: row.user_id,
            kind: row.kind,
            hashed_secret: row.hashed_secret,
            scopes: row.scopes,
            name: row.name,
            created_at,
            lifetime_secs: row.lifetime_secs,
            last_used_at: None,
            last_used_ip: None,
            expires_at,
            absolute_expires_at,
            auth_method: row.auth_method,
            amr: row.amr,
            revoked_at: None,
            // Durable sessions carry their CSRF token and the pending-MFA
            // gate exactly as minted (0010 columns; 0008-era omissions).
            csrf_token: row.csrf_token.clone(),
            pending_mfa: row.pending_mfa,
        })
    }

    async fn find_token_by_id(&self, id: &str) -> Result<Option<TokenRecord>, StoreError> {
        let row = sqlx::query(AssertSqlSafe(format!(
            "{SELECT_TOKEN_COLUMNS} WHERE token_id = $1"
        )))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal)?;
        let Some(row) = row else { return Ok(None) };
        let stored: Vec<u8> = row.try_get("hashed_secret").map_err(internal)?;
        let hashed_secret = encode_text(&stored).map_err(internal)?;
        let created_at: DateTime<Utc> = row.try_get("created_at").map_err(internal)?;
        let last_used_at: DateTime<Utc> = row.try_get("last_used_at").map_err(internal)?;
        let amr_raw: i16 = row.try_get("amr").map_err(internal)?;
        Ok(Some(TokenRecord {
            id: id.to_owned(),
            user_id: row.try_get("user_id").map_err(internal)?,
            kind: kind_from_text(row.try_get("kind").map_err(internal)?)?,
            hashed_secret,
            scopes: merge_scopes(
                row.try_get("scopes").map_err(internal)?,
                row.try_get("allowed_resources").map_err(internal)?,
            ),
            name: row.try_get("name").map_err(internal)?,
            created_at,
            lifetime_secs: row.try_get("lifetime_secs").map_err(internal)?,
            last_used_at: last_used_from_row(last_used_at, created_at),
            last_used_ip: row.try_get("last_used_ip").map_err(internal)?,
            expires_at: row.try_get("expires_at").map_err(internal)?,
            absolute_expires_at: row.try_get("absolute_expires_at").map_err(internal)?,
            auth_method: auth_method_from_text(row.try_get("auth_method").map_err(internal)?)?,
            amr: Amr(u8::try_from(amr_raw).map_err(internal)?),
            revoked_at: row.try_get("revoked_at").map_err(internal)?,
            csrf_token: row.try_get("csrf_token").map_err(internal)?,
            pending_mfa: row.try_get("pending_mfa").map_err(internal)?,
        }))
    }

    async fn touch_token(
        &self,
        id: &str,
        last_used_at: Option<DateTime<Utc>>,
        last_used_ip: Option<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), StoreError> {
        let (sql, params) = touch_plan(id, last_used_at, last_used_ip, expires_at);
        let query = bind_touch_params(sqlx::query(AssertSqlSafe(sql)), &params);
        query.execute(&self.pool).await.map_err(internal)?;
        Ok(())
    }

    /// Soft revoke: `revoked_at` keeps the row for audit (spec 35 section
    /// 4.1); repeat revokes preserve the first revoke timestamp.
    async fn revoke_token(&self, id: &str) -> Result<(), StoreError> {
        sqlx::query(REVOKE_TOKEN_SQL)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(internal)?;
        Ok(())
    }

    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, StoreError> {
        let rows = sqlx::query(REVOKE_ALL_SQL)
            .bind(user_id)
            .bind(Utc::now())
            .fetch_all(&self.pool)
            .await
            .map_err(internal)?;
        Ok(u64::try_from(rows.len()).unwrap_or(u64::MAX))
    }

    async fn list_tokens_for_user(&self, user_id: Uuid) -> Result<Vec<TokenRecord>, StoreError> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            "{SELECT_TOKEN_COLUMNS} WHERE user_id = $1 ORDER BY created_at DESC, token_id DESC"
        )))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let mut tokens = Vec::with_capacity(rows.len());
        for row in rows {
            let stored: Vec<u8> = row.try_get("hashed_secret").map_err(internal)?;
            let created_at: DateTime<Utc> = row.try_get("created_at").map_err(internal)?;
            let last_used_at: DateTime<Utc> = row.try_get("last_used_at").map_err(internal)?;
            let amr_raw: i16 = row.try_get("amr").map_err(internal)?;
            tokens.push(TokenRecord {
                id: row.try_get("token_id").map_err(internal)?,
                user_id: row.try_get("user_id").map_err(internal)?,
                kind: kind_from_text(row.try_get("kind").map_err(internal)?)?,
                hashed_secret: encode_text(&stored).map_err(internal)?,
                scopes: merge_scopes(
                    row.try_get("scopes").map_err(internal)?,
                    row.try_get("allowed_resources").map_err(internal)?,
                ),
                name: row.try_get("name").map_err(internal)?,
                created_at,
                lifetime_secs: row.try_get("lifetime_secs").map_err(internal)?,
                last_used_at: last_used_from_row(last_used_at, created_at),
                last_used_ip: row.try_get("last_used_ip").map_err(internal)?,
                expires_at: row.try_get("expires_at").map_err(internal)?,
                absolute_expires_at: row.try_get("absolute_expires_at").map_err(internal)?,
                auth_method: auth_method_from_text(row.try_get("auth_method").map_err(internal)?)?,
                amr: Amr(u8::try_from(amr_raw).map_err(internal)?),
                revoked_at: row.try_get("revoked_at").map_err(internal)?,
                csrf_token: row.try_get("csrf_token").map_err(internal)?,
                pending_mfa: row.try_get("pending_mfa").map_err(internal)?,
            });
        }
        Ok(tokens)
    }

    /// Fleet `include_all` listing. The row bound keeps the response and the
    /// per-row authorization filter bounded; newest-first order makes the
    /// truncation drop the oldest rows (callers wanting a stale tail can
    /// filter per user through `list_tokens_for_user`).
    async fn list_all_tokens(&self) -> Result<Vec<TokenRecord>, StoreError> {
        let rows = sqlx::query(AssertSqlSafe(format!(
            "{SELECT_TOKEN_COLUMNS} ORDER BY created_at DESC, token_id DESC LIMIT 1000"
        )))
        .fetch_all(&self.pool)
        .await
        .map_err(internal)?;
        let mut tokens = Vec::with_capacity(rows.len());
        for row in rows {
            let stored: Vec<u8> = row.try_get("hashed_secret").map_err(internal)?;
            let created_at: DateTime<Utc> = row.try_get("created_at").map_err(internal)?;
            let last_used_at: DateTime<Utc> = row.try_get("last_used_at").map_err(internal)?;
            let amr_raw: i16 = row.try_get("amr").map_err(internal)?;
            tokens.push(TokenRecord {
                id: row.try_get("token_id").map_err(internal)?,
                user_id: row.try_get("user_id").map_err(internal)?,
                kind: kind_from_text(row.try_get("kind").map_err(internal)?)?,
                hashed_secret: encode_text(&stored).map_err(internal)?,
                scopes: merge_scopes(
                    row.try_get("scopes").map_err(internal)?,
                    row.try_get("allowed_resources").map_err(internal)?,
                ),
                name: row.try_get("name").map_err(internal)?,
                created_at,
                lifetime_secs: row.try_get("lifetime_secs").map_err(internal)?,
                last_used_at: last_used_from_row(last_used_at, created_at),
                last_used_ip: row.try_get("last_used_ip").map_err(internal)?,
                expires_at: row.try_get("expires_at").map_err(internal)?,
                absolute_expires_at: row.try_get("absolute_expires_at").map_err(internal)?,
                auth_method: auth_method_from_text(row.try_get("auth_method").map_err(internal)?)?,
                amr: Amr(u8::try_from(amr_raw).map_err(internal)?),
                revoked_at: row.try_get("revoked_at").map_err(internal)?,
                csrf_token: row.try_get("csrf_token").map_err(internal)?,
                pending_mfa: row.try_get("pending_mfa").map_err(internal)?,
            });
        }
        Ok(tokens)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(secs, 0).single().expect("valid")
    }

    #[test]
    fn token_validity_uses_a_strict_future_boundary_for_both_expiries() {
        let now = at(1_000);
        let live = at(1_001);
        assert!(!token_validity_is_live(&now, None, &now));
        assert!(token_validity_is_live(&live, None, &now));
        assert!(!token_validity_is_live(&live, Some(&now), &now));
        assert!(token_validity_is_live(&live, Some(&live), &now));
    }

    #[test]
    fn touch_sql_shape_never_moves_expiry_past_absolute() {
        let (sql, params) = touch_plan("tok", None, None, Some(at(2_000)));
        assert_eq!(
            sql,
            "UPDATE api_keys SET updated_at = now(), expires_at = CASE WHEN absolute_expires_at IS NULL OR $1 <= absolute_expires_at THEN $1 ELSE expires_at END WHERE token_id = $2"
        );
        assert!(matches!(params[0], TouchParam::Expires(_)));
        assert!(matches!(&params[1], TouchParam::Id(id) if id == "tok"));
    }

    #[test]
    fn touch_sql_shape_carries_last_used_and_inet_cast() {
        let (sql, params) =
            touch_plan("tok", Some(at(1_000)), Some("203.0.113.7".to_owned()), None);
        assert_eq!(
            sql,
            "UPDATE api_keys SET updated_at = now(), last_used_at = $1, last_used_ip = $2::inet WHERE token_id = $3"
        );
        assert_eq!(params.len(), 3);
        assert!(matches!(&params[2], TouchParam::Id(id) if id == "tok"));
    }

    #[test]
    fn touch_sql_shape_without_updates_is_a_bump_only() {
        let (sql, params) = touch_plan("tok", None, None, None);
        assert_eq!(
            sql,
            "UPDATE api_keys SET updated_at = now() WHERE token_id = $1"
        );
        assert_eq!(params.len(), 1);
    }

    #[test]
    fn mark_user_seen_and_reactivate_sql_stay_monotonic_and_delete_safe() {
        // The dormancy cutoff reads last_seen_at, so a lagging replica's
        // write can only advance it (GREATEST), and soft-deleted rows must
        // never be touched by either write.
        assert!(MARK_USER_SEEN_SQL.contains("last_seen_at = GREATEST(last_seen_at, $2)"));
        assert!(MARK_USER_SEEN_SQL.contains("deleted_at IS NULL"));
        assert!(REACTIVATE_USER_SQL.contains(
            "status = CASE WHEN status = 'dormant' THEN 'active'::user_status ELSE status END"
        ));
        assert!(REACTIVATE_USER_SQL.contains("last_seen_at = GREATEST(last_seen_at, now())"));
        assert!(REACTIVATE_USER_SQL.contains("deleted_at IS NULL"));
    }

    #[test]
    fn expired_key_delete_sql_is_bounded_index_shaped_and_skips_revoked() {
        // Bounded id-set delete (never an unbounded DELETE), the partial
        // `api_keys_expiry_sweep` predicate, and the revoke audit trail
        // surviving the sweep are all pinned here.
        assert!(DELETE_EXPIRED_KEYS_SQL.contains("WHERE revoked_at IS NULL AND expires_at < $1"));
        assert!(DELETE_EXPIRED_KEYS_SQL.contains("ORDER BY expires_at ASC, token_id ASC"));
        assert!(DELETE_EXPIRED_KEYS_SQL.contains("LIMIT $2"));
        assert!(DELETE_EXPIRED_KEYS_SQL.contains("DELETE FROM api_keys AS target"));
    }

    #[test]
    fn touch_sql_placeholders_match_bind_positions() {
        let (sql, params) = touch_plan("tok", Some(at(1_000)), None, Some(at(2_000)));
        // last_used_at, ip (possibly NULL), expires, id bind in order; every
        // $n in the SQL must be within the number of binds.
        assert_eq!(params.len(), 4);
        for n in sql.split(['$', ' ']).filter_map(|piece| {
            piece
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse::<usize>()
                .ok()
        }) {
            assert!(n <= params.len(), "placeholder ${n} beyond {params:?}");
        }
    }

    #[test]
    fn consume_passcode_sql_carries_outer_race_guard() {
        // The outer predicate is the single-winner guarantee; dropping it
        // reopens double consumption (spec 35 section 5.1).
        assert!(CONSUME_PASSCODE_SQL.contains("AND used_at IS NULL AND expires_at > $3"));
        assert!(CONSUME_PASSCODE_SQL.contains("RETURNING id, reason"));
        assert!(CONSUME_KEY_SQL.contains("DELETE FROM one_time_keys"));
        assert!(CONSUME_KEY_SQL.contains("AND used_at IS NULL AND expires_at > $2"));
        assert!(CONSUME_KEY_SQL.contains("RETURNING id, reason, expires_at"));
    }

    #[test]
    fn seed_sql_is_the_idempotent_advisory_locked_shape() {
        assert!(SEED_KEYRING_SQL.contains("ON CONFLICT (feature, sequence) DO NOTHING"));
        assert!(LOCK_KEY_SQL.contains("pg_advisory_xact_lock"));
    }

    #[test]
    fn token_sql_casts_enum_and_decodes_lifetime() {
        assert!(INSERT_TOKEN_SQL.contains("$2::api_key_kind"));
        // The 0028 allow-list column is part of the insert/read pair: a
        // minted token's restriction must survive the round trip.
        assert!(INSERT_TOKEN_SQL.contains("allowed_resources"));
        assert!(SELECT_TOKEN_COLUMNS.contains("allowed_resources"));
        // `list_tokens_for_user` hydrates `TokenRecord.id` from the row.
        assert!(SELECT_TOKEN_COLUMNS.contains("SELECT token_id,"));
        // Fresh rows stamp last_used_at = created_at (the sentinel); reads
        // map equality back to None.
        assert!(INSERT_TOKEN_SQL.contains("$8, $8, $8"));
        assert!(SELECT_TOKEN_COLUMNS.contains("::bigint AS lifetime_secs"));
        assert!(SELECT_TOKEN_COLUMNS.contains("host(last_used_ip)"));
    }

    #[test]
    fn last_used_sentinel_roundtrips() {
        let created = at(1_000);
        assert_eq!(last_used_from_row(created, created), None);
        assert_eq!(last_used_from_row(at(1_001), created), Some(at(1_001)));
    }

    #[test]
    fn enum_mappings_roundtrip() {
        for kind in [
            TokenKind::Session,
            TokenKind::Pat,
            TokenKind::Provisioner,
            TokenKind::OauthApp,
        ] {
            assert_eq!(kind_from_text(kind_to_text(kind)).expect("roundtrip"), kind);
        }
        for method in [
            AuthMethod::Password,
            AuthMethod::Oidc,
            AuthMethod::Passkey,
            AuthMethod::Token,
            AuthMethod::None,
        ] {
            assert_eq!(
                auth_method_from_text(auth_method_to_text(method)).expect("roundtrip"),
                method
            );
        }
        assert!(kind_from_text("personal").is_err());
        assert!(auth_method_from_text("github").is_err());
        assert!(status_from_text("retired").is_err());
    }

    #[test]
    fn system_time_mapping_roundtrips_after_the_epoch() {
        for value in [at(0), at(1_700_000_000), at(4_102_444_800)] {
            assert_eq!(from_system_time(to_system_time(value)), value);
        }
        // Pre-epoch clamps to the epoch instead of underflowing.
        assert_eq!(from_system_time(to_system_time(at(-10))), at(0));
    }

    #[test]
    fn one_time_reason_uses_the_ddl_vocabulary() {
        assert_eq!(OneTimeKeyReason::PasswordReset.as_str(), "password_reset");
        assert_eq!(OneTimeKeyReason::LoginCode.as_str(), "login_code");
    }
}
