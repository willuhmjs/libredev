//! Bounded background rewrap (re-encryption) sweep for the envelope-sealed
//! secret columns (spec 18 section 4; admin key-rotation procedure).
//!
//! Token-key rotation rebuilds the deployment [`Keyring`] with a newer active
//! version, and 0013 mirrored each row's sealing version into the
//! `key_version` columns, but rotation itself rewrites nothing: a sealed row
//! keeps its old wrapped DEK until some read rewrites it. Rows nobody reads
//! (vault owners that stopped building, dormant workspace secrets) would hold
//! DEKs wrapped under retired root keys forever. This module is the
//! background half of rotation: a bounded, paced pass that decrypts every row
//! sealed under an older key version and re-seals it at the active version
//! with the exact same AAD row binding ([`super::atrest`], table + row UUID +
//! purpose), so a rewrapped row is byte-different but semantically identical.
//!
//! Covered today: `vault_secrets.encrypted_value` and
//! `workspace_secrets.value` (the two 0013 mirror tables). Not covered here:
//! `user_identities.oauth_access_token` / `oauth_refresh_token`; the OIDC
//! store seals those columns and exports no rewrap seam, so re-wrapping them
//! from here would duplicate a mid-review module's format logic. That is a
//! recorded hand-off to the OIDC lane (its read-upgrade CAS covers legacy
//! plaintext only; envelopes at retired versions converge only when a login
//! refresh carries new token material).
//!
//! # Safety model
//!
//! - **Single replica.** The whole pass runs behind
//!   `LockSection::SecretRewrap` (`libredev_db::coord`): every replica
//!   ticks, `coord::acquire` elects exactly one worker per run,
//!   losers return [`RewrapOutcome::Locked`] and no-op (spec 21 section 2.6).
//!   The election transaction also bounds the run: the work is
//!   `max_batches * batch_rows` rows, so the lock (and the open transaction
//!   holding it) can never be held for an unbounded backlog.
//! - **Never clobbers a concurrent writer.** Every rewrite is a CAS against
//!   the exact old value and old `key_version` mirror just read
//!   (`WHERE id = ... AND value = old AND key_version = old`). A concurrent
//!   `update_vault_secret` / `put_workspace_secret` that committed in
//!   between makes the CAS match zero rows; the pass counts the row as a
//!   skip and moves on. Both write paths seal at the active version, so the
//!   two paths always converge and never fight: whichever write commits
//!   last simply produced the current envelope, and every committed row is
//!   the output of a full seal under some keyring version that still opens.
//!   This is the same compare-and-set idiom as the OIDC store's
//!   `upgrade_legacy_token` read-upgrade; a future read-path upgrade for
//!   these tables can coexist with this pass unchanged.
//! - **Never re-wraps under an unknown version.** A row whose envelope
//!   version is absent from this process' keyring (retired key, or a peer
//!   already rotated ahead) fails to open and is counted
//!   [`RewrapReport::unreadable`], never rewritten. The candidate filter is
//!   `key_version < active`, so rows sealed at a *newer* version than this
//!   process even knows never enter the scan. A row whose mirror and blob
//!   disagree fails [`super::atrest::check_key_version`] and is likewise
//!   left untouched (spec 18 item 12 fail-closed).
//! - **No keyring, no pass.** A process constructed without the deployment
//!   root key ([`SecretRewrapper::new`] with `None`, mirroring
//!   `PgOidcStore::new`) warns once at construction and every run returns
//!   [`RewrapOutcome::NoKeyring`] before touching the database.
//!
//! # Batching and pacing rationale
//!
//! Steady state the candidate scan finds nothing; its cost per tick is two
//! index-range probes on `key_version` plus two `UPDATE`-free round trips.
//! Only right after a rotation is there real work, and the ceiling below
//! trades convergence speed against per-run impact:
//!
//! - [`DEFAULT_BATCH_ROWS`] (200 rows): one batch is at most 200 AEAD open +
//!   seal pairs (microseconds each) and 200 single-row UPDATEs, keeping the
//!   WAL burst and the round-trip count small without drowning the pass in
//!   batch bookkeeping.
//! - [`DEFAULT_MAX_BATCHES`] (8 batches): hard cap of 1600 rows per tick, so
//!   one guarded transaction (and the advisory lock inside it) cannot run
//!   long on a huge backlog; a tick boundary hands the rest to the next run
//!   (`truncated` says so). Convergence after a rotation is therefore
//!   1600 rows per [`DEFAULT_TICK`], and the pass is idempotent: rows already
//!   at the active version are not candidates.
//! - [`BATCH_PAUSE`] (250 ms): spreads CPU and WAL write bursts *inside* the
//!   guarded transaction (which stays open across batches by design, see the
//!   election note); it caps the run at ~1.75 s of sleep plus work and keeps
//!   the transaction's xmin horizon contribution bounded.

use std::sync::Arc;
use std::time::Duration;

use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_db::coord::{self, LockSection};

use super::atrest;
use super::error::SecretsError;
use super::store;

/// Default sweeper cadence. Rotation is a rare administrative event, so the
/// steady-state tick is cheap and slow; after a rotation the bounded passes
/// drain the backlog across ticks (see the module's batching rationale).
pub const DEFAULT_TICK: Duration = Duration::from_secs(300);

/// Rows re-sealed per batch (per SELECT + per-row CAS round).
pub const DEFAULT_BATCH_ROWS: u32 = 200;

/// Batches per guarded run per table before the pass stops and marks the
/// report `truncated`; the remainder waits for the next tick.
pub const DEFAULT_MAX_BATCHES: u32 = 8;

/// Sleep between batches, bounding CPU/WAL bursts inside one guarded run.
pub const BATCH_PAUSE: Duration = Duration::from_millis(250);

/// Per-run work limits for [`SecretRewrapper`]; [`RewrapLimits::default`]
/// carries the `DEFAULT_*` constants above.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewrapLimits {
    /// Rows per batch.
    pub batch_rows: u32,
    /// Batches per run per table.
    pub max_batches: u32,
    /// Pause between batches.
    pub batch_pause: Duration,
}

impl Default for RewrapLimits {
    fn default() -> Self {
        Self {
            batch_rows: DEFAULT_BATCH_ROWS,
            max_batches: DEFAULT_MAX_BATCHES,
            batch_pause: BATCH_PAUSE,
        }
    }
}

/// Counts from one guarded run (live or dry). Live runs fill `rewrapped`
/// and `concurrent_skips`; dry runs fill `would_rewrap` instead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RewrapReport {
    /// Candidate rows considered (old-version rows fetched).
    pub scanned: u64,
    /// Dry-run only: rows that opened cleanly at an old version and would
    /// have been CAS-rewrapped.
    pub would_rewrap: u64,
    /// Live only: rows whose CAS wrote the re-sealed envelope (1 row each).
    pub rewrapped: u64,
    /// Live only: CAS matched zero rows because a concurrent write won; the
    /// pass never clobbered it.
    pub concurrent_skips: u64,
    /// Rows left sealed as-is because they do not open under this keyring
    /// (retired/unknown version, mirror-vs-blob disagreement, tamper, or an
    /// undecodable blob). Never rewritten.
    pub unreadable: u64,
    /// Batches fetched across both tables.
    pub batches: u32,
    /// The run hit [`RewrapLimits::max_batches`] on at least one table;
    /// older-version rows may remain and will be picked up next tick.
    pub truncated: bool,
    /// True when the run only counted (no writes were attempted).
    pub dry_run: bool,
}

impl RewrapReport {
    /// True when the pass had nothing to do and found nothing unusual.
    #[must_use]
    pub const fn quiet(&self) -> bool {
        self.scanned == 0
    }
}

/// Outcome of one [`SecretRewrapper::rewrap_once`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewrapOutcome {
    /// This process has no envelope keyring (no deployment root key); the
    /// pass skipped cleanly without touching the database.
    NoKeyring,
    /// A peer replica holds the `secret-rewrap` election; clean skip.
    Locked,
    /// This replica ran the bounded pass.
    Ran(RewrapReport),
}

/// The singleton rewrap sweep. Cheap to clone through [`Arc`]; construct one
/// per process with the deployment envelope keyring (or `None` in ephemeral
/// keyringless mode) and call [`SecretRewrapper::spawn_sweeper`].
pub struct SecretRewrapper {
    pool: sqlx::PgPool,
    keyring: Option<Arc<Keyring>>,
    limits: RewrapLimits,
}

impl std::fmt::Debug for SecretRewrapper {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretRewrapper")
            .field("keyring", &self.keyring)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Vault candidate rows: id, mirror version, and the exact stored blob the
/// CAS compares against. Keyset pagination on `id` keeps the batch scan
/// forward-only even when rows fail to open (they stay candidates); no live
/// write path ever *adds* old-version rows behind the cursor, because every
/// store write seals at the active version. Soft-deleted rows are skipped:
/// they never reach an open path again, so re-wrapping them would only
/// churn WAL.
const VAULT_CANDIDATES_SQL: &str = "
    SELECT id, key_version, encrypted_value
      FROM vault_secrets
     WHERE key_version < $1 AND id > $2 AND deleted_at IS NULL
     ORDER BY id
     LIMIT $3";

/// Compare-and-set on the exact stored blob and mirror version just read: a
/// concurrent committed write makes this match zero rows, and the pass
/// skips instead of clobbering.
const VAULT_REWRAP_SQL: &str = "
    UPDATE vault_secrets
       SET encrypted_value = $2, key_version = $3, updated_at = now()
     WHERE id = $1 AND encrypted_value = $4 AND key_version = $5";

/// Workspace candidate rows. Cleared rows (`value IS NULL`) stay skipped:
/// their mirror keeps the last sealed version as audit trail (0013) and the
/// open path never sees them.
const WORKSPACE_CANDIDATES_SQL: &str = "
    SELECT id, key_version, value
      FROM workspace_secrets
     WHERE key_version < $1 AND id > $2 AND value IS NOT NULL
     ORDER BY id
     LIMIT $3";

/// `workspace_secrets` has no `updated_at` column (0004 DDL); the CAS touches
/// exactly the two envelope columns.
const WORKSPACE_REWRAP_SQL: &str = "
    UPDATE workspace_secrets
       SET value = $2, key_version = $3
     WHERE id = $1 AND value = $4 AND key_version = $5";

impl SecretRewrapper {
    /// Construct with the deployment envelope keyring, or `None` when the
    /// deployment carries no root key (ephemeral development boot, the same
    /// split as `PgOidcStore::new`). Keyringless construction warns once:
    /// rows sealed under retired versions will never be re-wrapped by this
    /// process (spec 18).
    #[must_use]
    pub fn new(pool: sqlx::PgPool, keyring: Option<Arc<Keyring>>) -> Self {
        if keyring.is_none() {
            tracing::warn!(
                "secret rewrap sweep has no envelope keyring; rows sealed under retired key \
                 versions will never be re-wrapped (spec 18)"
            );
        }
        Self {
            pool,
            keyring,
            limits: RewrapLimits::default(),
        }
    }

    /// Override the per-run work bounds (tests; doctor tooling).
    #[must_use]
    pub const fn with_limits(mut self, limits: RewrapLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Periodic singleton sweep: the returned handle runs until aborted,
    /// mirroring the other sweepers. Live passes log their counts at debug
    /// and any unreadable row at warn (an operator signal: tamper, a key
    /// retired too early, or a pre-0013 row the backfill could not read).
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.rewrap_once().await {
                    Ok(RewrapOutcome::Ran(report)) if !report.quiet() => {
                        tracing::debug!(?report, "secret rewrap sweep ran");
                        if report.unreadable > 0 {
                            tracing::warn!(
                                unreadable = report.unreadable,
                                "secret rewrap left sealed rows that do not open under this \
                                 keyring (retired key, mirror disagreement, or tampering)"
                            );
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "secret rewrap sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }

    /// One bounded pass: win the `secret-rewrap` election, re-seal every
    /// candidate row that opens, CAS-write each one, and commit.
    ///
    /// # Errors
    ///
    /// Propagates storage failures; the guarded transaction then rolls back,
    /// which un-commits the whole run (rewraps are idempotent, so the next
    /// tick simply redoes them). A version outside the mirror column's range
    /// is a keyring misconfiguration and errors via
    /// [`super::atrest::version_column`].
    pub async fn rewrap_once(&self) -> Result<RewrapOutcome, SecretsError> {
        self.run(false).await
    }

    /// Count-only variant of [`SecretRewrapper::rewrap_once`] for support
    /// tooling: wins the same election, scans and decrypt-attempts every
    /// candidate, but writes nothing (the guarded transaction rolls back).
    ///
    /// # Errors
    ///
    /// As [`SecretRewrapper::rewrap_once`].
    pub async fn rewrap_once_dry_run(&self) -> Result<RewrapOutcome, SecretsError> {
        self.run(true).await
    }

    async fn run(&self, dry_run: bool) -> Result<RewrapOutcome, SecretsError> {
        // No root key: skip cleanly. Re-sealing requires opening every old
        // row first, and this process can open none it did not seal.
        let Some(keyring) = &self.keyring else {
            tracing::debug!("secret rewrap sweep skipped: no envelope keyring in this process");
            return Ok(RewrapOutcome::NoKeyring);
        };
        let active = atrest::version_column(keyring.active_version())?;
        let Some(mut guard) = coord::acquire(&self.pool, LockSection::SecretRewrap).await? else {
            return Ok(RewrapOutcome::Locked);
        };
        let mut report = RewrapReport {
            dry_run,
            ..RewrapReport::default()
        };
        let swept = {
            let tx = guard.tx();
            self.sweep(tx, keyring, active, dry_run, &mut report).await
        };
        match swept {
            // A dry run did no writes; rolling back still releases the
            // election cleanly and guarantees nothing slipped out.
            Ok(()) if dry_run => {
                guard.rollback().await?;
                Ok(RewrapOutcome::Ran(report))
            }
            Ok(()) => {
                guard.commit().await?;
                Ok(RewrapOutcome::Ran(report))
            }
            Err(error) => {
                guard.rollback().await?;
                Err(error)
            }
        }
    }

    async fn sweep(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        keyring: &Keyring,
        active: i32,
        dry_run: bool,
        report: &mut RewrapReport,
    ) -> Result<(), SecretsError> {
        self.drain_vault(tx, keyring, active, dry_run, report)
            .await?;
        self.drain_workspace(tx, keyring, active, dry_run, report)
            .await
    }

    #[allow(clippy::too_many_arguments, reason = "pass-through sweep context")]
    async fn drain_vault(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        keyring: &Keyring,
        active: i32,
        dry_run: bool,
        report: &mut RewrapReport,
    ) -> Result<(), SecretsError> {
        let mut cursor = Uuid::nil();
        for batch_index in 0..self.limits.max_batches {
            let rows = sqlx::query(VAULT_CANDIDATES_SQL)
                .bind(active)
                .bind(cursor)
                .bind(i64::from(self.limits.batch_rows))
                .fetch_all(&mut **tx)
                .await?;
            report.batches += 1;
            let mut fetched = 0_u32;
            for row in &rows {
                fetched += 1;
                report.scanned += 1;
                let id: Uuid = row.try_get("id")?;
                cursor = id;
                let column_version: i32 = row.try_get("key_version")?;
                let blob: Vec<u8> = row.try_get("encrypted_value")?;
                let Some(plaintext) = Self::open_vault(keyring, id, column_version, &blob, report)
                else {
                    continue;
                };
                let (sealed_version, ciphertext) = atrest::seal(
                    keyring,
                    atrest::VAULT_TABLE,
                    id,
                    store::VAULT_PURPOSE,
                    &plaintext,
                )?;
                let new_blob = atrest::encode_vault_blob(sealed_version, &ciphertext);
                let new_column = atrest::version_column(sealed_version)?;
                if dry_run {
                    report.would_rewrap += 1;
                    continue;
                }
                let updated = sqlx::query(VAULT_REWRAP_SQL)
                    .bind(id)
                    .bind(&new_blob)
                    .bind(new_column)
                    .bind(&blob)
                    .bind(column_version)
                    .execute(&mut **tx)
                    .await?;
                if updated.rows_affected() == 1 {
                    report.rewrapped += 1;
                } else {
                    report.concurrent_skips += 1;
                }
            }
            if fetched < self.limits.batch_rows {
                return Ok(());
            }
            if batch_index + 1 == self.limits.max_batches {
                report.truncated = true;
                return Ok(());
            }
            tokio::time::sleep(self.limits.batch_pause).await;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments, reason = "pass-through sweep context")]
    async fn drain_workspace(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        keyring: &Keyring,
        active: i32,
        dry_run: bool,
        report: &mut RewrapReport,
    ) -> Result<(), SecretsError> {
        let mut cursor = Uuid::nil();
        for batch_index in 0..self.limits.max_batches {
            let rows = sqlx::query(WORKSPACE_CANDIDATES_SQL)
                .bind(active)
                .bind(cursor)
                .bind(i64::from(self.limits.batch_rows))
                .fetch_all(&mut **tx)
                .await?;
            report.batches += 1;
            let mut fetched = 0_u32;
            for row in &rows {
                fetched += 1;
                report.scanned += 1;
                let id: Uuid = row.try_get("id")?;
                cursor = id;
                let column_version: i32 = row.try_get("key_version")?;
                let stored: String = row.try_get("value")?;
                let Some(plaintext) =
                    Self::open_workspace(keyring, id, column_version, &stored, report)
                else {
                    continue;
                };
                let (sealed_version, ciphertext) = atrest::seal(
                    keyring,
                    atrest::WORKSPACE_TABLE,
                    id,
                    store::WORKSPACE_PURPOSE,
                    &plaintext,
                )?;
                let new_stored = atrest::encode_workspace_text(sealed_version, &ciphertext);
                let new_column = atrest::version_column(sealed_version)?;
                if dry_run {
                    report.would_rewrap += 1;
                    continue;
                }
                let updated = sqlx::query(WORKSPACE_REWRAP_SQL)
                    .bind(id)
                    .bind(&new_stored)
                    .bind(new_column)
                    .bind(&stored)
                    .bind(column_version)
                    .execute(&mut **tx)
                    .await?;
                if updated.rows_affected() == 1 {
                    report.rewrapped += 1;
                } else {
                    report.concurrent_skips += 1;
                }
            }
            if fetched < self.limits.batch_rows {
                return Ok(());
            }
            if batch_index + 1 == self.limits.max_batches {
                report.truncated = true;
                return Ok(());
            }
            tokio::time::sleep(self.limits.batch_pause).await;
        }
        Ok(())
    }

    /// Open one vault candidate; `None` counts it unreadable and leaves the
    /// row sealed exactly as found (unknown key version, mirror-vs-blob
    /// disagreement, tamper, or malformed blob all land here, fail closed).
    fn open_vault(
        keyring: &Keyring,
        id: Uuid,
        column_version: i32,
        blob: &[u8],
        report: &mut RewrapReport,
    ) -> Option<Vec<u8>> {
        let opened = atrest::decode_vault_blob(blob).and_then(|(blob_version, ciphertext)| {
            atrest::check_key_version(column_version, blob_version)?;
            atrest::open(
                keyring,
                atrest::VAULT_TABLE,
                id,
                store::VAULT_PURPOSE,
                blob_version,
                &ciphertext,
            )
        });
        match opened {
            Ok(plaintext) => Some(plaintext),
            Err(error) => {
                report.unreadable += 1;
                tracing::warn!(
                    table = atrest::VAULT_TABLE,
                    %id,
                    %error,
                    "secret rewrap could not open row; leaving it sealed as-is"
                );
                None
            }
        }
    }

    /// Open one workspace candidate (same fail-closed contract as
    /// [`SecretRewrapper::open_vault`], plus the column's UTF-8 contract).
    fn open_workspace(
        keyring: &Keyring,
        id: Uuid,
        column_version: i32,
        stored: &str,
        report: &mut RewrapReport,
    ) -> Option<Vec<u8>> {
        let opened = atrest::decode_workspace_text(stored)
            .and_then(|(blob_version, ciphertext)| {
                atrest::check_key_version(column_version, blob_version)?;
                atrest::open(
                    keyring,
                    atrest::WORKSPACE_TABLE,
                    id,
                    store::WORKSPACE_PURPOSE,
                    blob_version,
                    &ciphertext,
                )
            })
            .and_then(|plaintext| {
                String::from_utf8(plaintext)
                    .map(String::into_bytes)
                    .map_err(|_| {
                        SecretsError::Crypto("stored secret value is not valid UTF-8".to_owned())
                    })
            });
        match opened {
            Ok(plaintext) => Some(plaintext),
            Err(error) => {
                report.unreadable += 1;
                tracing::warn!(
                    table = atrest::WORKSPACE_TABLE,
                    %id,
                    %error,
                    "secret rewrap could not open row; leaving it sealed as-is"
                );
                None
            }
        }
    }
}
