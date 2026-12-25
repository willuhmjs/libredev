//! Orchestration for token-hash keyring rotations (spec 35 section 6 step P5).
//!
//! [`RotationService`] is the single writer for the `token_hash` feature of
//! `encryption_keys`:
//!
//! - rotate mints the next signing sequence and announces the superseded
//!   sequence's retirement in one transaction, serialized on a
//!   rotation-scoped advisory lock. The lifecycle decision itself (which
//!   sequence signs, which keeps verifying, when the old one dies) is
//!   computed by the additive [`libredev_crypto::ring::KeyRing`] API; this
//!   service only persists what that decision says, so sequence semantics
//!   stay in one crate.
//! - retire pulls a non-signing sequence's `deletes_at` forward to now AND
//!   clears the row's key material, refusing the signing sequence and any
//!   sequence tokens still reference (spec 35 section 6.4: rows are retained
//!   until no token carries them).
//! - state answers the operator view: lifecycle per sequence, token counts
//!   per sequence, and the live re-hash counters.
//!
//! Atomicity (spec 18 section 2): the key insert, the announce-once
//! schedule, the transactional envelope re-wrap of legacy rows, the
//! expired-material sweep, the audit row, the export-outbox entry, and the
//! `pg_notify` of the new ring epoch ALL ride one transaction. Any failure
//! — including an injected audit or outbox failure — rolls the key
//! mutation back, so the database never holds a rotated ring whose audit
//! trail is missing, and a retry replans from the unchanged durable state
//! rather than double-incrementing the sequence. The live ring adopts the
//! new state only after the commit succeeds.

use std::{sync::Arc, time::Duration, time::SystemTime};

use chrono::{DateTime, Utc};
use libredev_crypto::{
    envelope::Keyring,
    ring::{FEATURE_TOKEN_HASH, SequenceStatus},
};
use sqlx::PgPool;

use super::{
    metrics::RotationMetrics,
    ring_sync,
    store::{self, encode_legacy_row_secret},
};
use crate::{
    audit::{AuditEvent, AuditRecorder},
    authn::{store::StoreError, tokens::SharedTokenRing},
};

/// Default retirement window, 7 days: comfortably longer than the lifetime
/// of the slowest stale-path re-hash (spec 35 section 3.3) while still
/// bounded, so old key material does not live forever by default.
pub const DEFAULT_KEEP_OLD_SECS: u64 = 7 * 24 * 60 * 60;

/// Upper bound for a requested window, 1 year: a mistyped value cannot
/// silently keep superseded key material verifying for a decade.
pub const MAX_KEEP_OLD_SECS: u64 = 365 * 24 * 60 * 60;

/// Rotation failures; the handlers map each variant to an HTTP status.
#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    /// The server has no durable auth database, so there is no
    /// `encryption_keys` ring to rotate (spec 35 section 7).
    #[error("durable token-hash keyring is not configured")]
    NoDurableAuth,
    /// A sequence number is not a row of the `token_hash` feature.
    #[error("keyring sequence {0} does not exist")]
    UnknownSequence(u32),
    /// The newest signing sequence cannot be retired; rotate first.
    #[error("keyring sequence {0} is the signing key; rotate before retiring it")]
    RefusesSigning(u32),
    /// Tokens still verify against the requested sequence.
    #[error("keyring sequence {sequence} is still carried by {count} token(s)")]
    TokensExist {
        /// The blocked sequence.
        sequence: u32,
        /// How many credential rows (API keys and live workspace agents)
        /// still store a hash under it.
        count: u64,
    },
    /// Bad operator input (window out of range).
    #[error(transparent)]
    Validation(libredev_common::Error),
    /// The apply transaction's audit row (or outbox entry) failed, so the
    /// key mutation rolled back with it: the keyring is exactly as it was
    /// and a retry is safe. This is the closed gap — an audit failure can
    /// no longer strand an audited-less committed rotation (or vice versa).
    #[error("keyring mutation rolled back with its audit write: {0}")]
    Audit(String),
    /// The assembly is not wired for transactional audit (no recorder
    /// installed): a key change nobody can audit is refused before any
    /// write is attempted.
    #[error("keyring rotation is not wired for transactional audit; refusing mutation")]
    NotWired,
    /// Database or entropy failure.
    #[error(transparent)]
    Store(StoreError),
}

impl From<StoreError> for RotationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Facts available to the rotate audit event once the key row is inserted
/// (the handlers build the event from these; the event itself is written
/// on the apply transaction, see [`RotationService::rotate`]).
#[derive(Debug, Clone, Copy)]
pub struct RotateAuditContext<'a> {
    /// The freshly minted signing sequence.
    pub signing_sequence: u32,
    /// The sequence that stopped signing, when the ring was not empty.
    pub superseded: Option<u32>,
    /// When the superseded sequence stops verifying (`None` = never or
    /// overflow-left unscheduled, same semantics as
    /// [`RotateOutcome::superseded_deletes_at`]).
    pub superseded_deletes_at: Option<SystemTime>,
    /// The keep-old window the operator requested.
    pub keep_old: Duration,
    /// Legacy rows re-wrapped under the envelope keyring in this same
    /// transaction.
    pub rewrapped: &'a [u32],
}

/// What one successful rotation did.
#[derive(Debug)]
pub struct RotateOutcome {
    /// The freshly minted signing sequence.
    pub signing_sequence: u32,
    /// The sequence that stopped signing, when the feature was not empty.
    pub superseded: Option<u32>,
    /// When the superseded sequence stops verifying. `None` when nothing
    /// was superseded, or the schedule overflowed and was deliberately
    /// left unset (see [`libredev_crypto::ring::KeyRing::insert`]).
    pub superseded_deletes_at: Option<SystemTime>,
    /// Sequences that still verify after the rotation, ascending
    /// (includes the new signing sequence).
    pub verifying: Vec<u32>,
    /// Sequences already past their `deletes_at` at this instant: rows
    /// carrying them no longer verify.
    pub unreadable: Vec<u32>,
    /// Sequences whose rows were still in the legacy plain-base64url
    /// encoding and got envelope re-wrapped by this transaction (spec 35
    /// section 2.4's convergence; empty once the table is fully wrapped).
    pub rewrapped: Vec<u32>,
    /// Unreferenced rows whose announced retirement schedule had been reached
    /// and whose key material this transaction cleared. Expired rows with
    /// API-key or live-agent references are deliberately retained.
    pub cleared_expired: u64,
}

/// What one successful forced retirement did.
#[derive(Debug)]
pub struct RetireOutcome {
    /// The retired sequence.
    pub sequence: u32,
    /// The effective `deletes_at` after the call: this call's `now`, or an
    /// already-earlier schedule the call confirmed (retirement is never
    /// pushed back).
    pub deletes_at: DateTime<Utc>,
    /// Whether the row changed during this call (`false` = already retired
    /// at an earlier schedule; the material is cleared either way).
    pub changed: bool,
}

/// The operator view returned by [`RotationService::state`].
#[derive(Debug)]
pub struct RingState {
    /// Lifecycle per sequence, ascending, key material withheld.
    pub sequences: Vec<SequenceStatus>,
    /// The sequence signing new hashes right now, if any.
    pub signing: Option<u32>,
    /// Sequences whose rows no longer verify.
    pub unreadable: Vec<u32>,
    /// Token rows per stored-hash sequence, ascending (spec 35 section 3.3's
    /// "tokens still carrying retired sequences" count).
    pub tokens_by_sequence: Vec<(u32, u64)>,
    /// Live re-hash counters, when metrics are installed.
    pub rehash: Option<RehashSnapshot>,
}

/// Snapshot of the sliding re-hash counters (spec 35 section 3.3).
#[derive(Debug, Clone, Copy, Default)]
pub struct RehashSnapshot {
    /// Successful background re-hash writes since boot.
    pub rehashed_total: u64,
    /// Stale-path verifications whose re-hash write did not land.
    pub rehash_failed_total: u64,
}

/// Use-cases over the durable `token_hash` ring. Cheap to clone; the
/// handlers build one per request from `state.db` plus the durable
/// assembly's lifecycle handles (envelope keyring, live ring, audit).
#[derive(Clone)]
pub struct RotationService {
    pool: PgPool,
    metrics: Option<Arc<RotationMetrics>>,
    /// Envelope keyring sealing row secrets at rest. `None` is the
    /// no-root-key escape hatch: rows are written legacy-format and any
    /// wrapped row is refused on read (fail closed, never guessed).
    keyring: Option<Arc<Keyring>>,
    /// The consumers' live ring view. A committed rotation/retirement
    /// reloads the durable ring into it so every hasher sharing the handle
    /// adopts without reconstruction (spec 35 section 6 step P5).
    shared: Option<Arc<SharedTokenRing>>,
    /// Durable recorder whose `record_tx` half the apply transaction writes
    /// the audit row and outbox entry through.
    audit: Option<Arc<AuditRecorder>>,
}

impl std::fmt::Debug for RotationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotationService")
            .field("envelope_keyring", &self.keyring.is_some())
            .field("live_ring", &self.shared.is_some())
            .field("audit", &self.audit.is_some())
            .field("metrics", &self.metrics.is_some())
            .finish_non_exhaustive()
    }
}

impl RotationService {
    /// Build a service over the durable auth pool, optionally reporting the
    /// installed re-hash counters in [`Self::state`]. Durable assemblies
    /// additionally install the envelope keyring ([`Self::with_envelope_
    /// keyring`]), the consumers' live ring ([`Self::with_shared_ring`]),
    /// and the audit recorder ([`Self::with_audit`]); without a recorder,
    /// mutations refuse ([`RotationError::NotWired`]) — an unaudited key
    /// change is never attempted.
    #[must_use]
    pub fn new(pool: PgPool, metrics: Option<Arc<RotationMetrics>>) -> Self {
        Self {
            pool,
            metrics,
            keyring: None,
            shared: None,
            audit: None,
        }
    }

    /// Seal written rows and read wrapped rows under `keyring` (the
    /// deployment envelope keyring, `Keyring::new(1, root_key)` at boot).
    #[must_use]
    pub fn with_envelope_keyring(mut self, keyring: Arc<Keyring>) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Publish committed lifecycle changes into `shared`, the same handle
    /// the consumers' hashers read through.
    #[must_use]
    pub fn with_shared_ring(mut self, shared: Arc<SharedTokenRing>) -> Self {
        self.shared = Some(shared);
        self
    }

    /// Write the lifecycle audit rows (and outbox entries) on the apply
    /// transaction through `audit`.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<AuditRecorder>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// The envelope keyring this service wraps with, when wired (boot
    /// hands the same handle to the ring-sync listener).
    #[must_use]
    pub fn envelope_keyring(&self) -> Option<Arc<Keyring>> {
        self.keyring.clone()
    }

    /// Mint the next signing key and schedule the previous signing
    /// sequence's retirement for `now + keep_old` (spec 35 section 6.3).
    ///
    /// Shape: the ring is planned from a fresh read taken *after* the
    /// transaction-scoped advisory lock is held, so exactly one rotator
    /// plans at a time and the planned sequence cannot be stale. The
    /// durable guards then make the apply idempotent-safe on their own:
    /// the insert is `ON CONFLICT DO NOTHING`, and the schedule only ever
    /// binds a still-`NULL` `deletes_at`, so a retry after a disconnect
    /// can neither double-schedule nor retire anything early. Within the
    /// same transaction, rows still in the legacy plain-base64url encoding
    /// are envelope re-wrapped (compare-and-swap on the loaded text) and
    /// unreferenced rows past their announced `deletes_at` lose their key
    /// material; referenced expired rows remain until they drain. The
    /// audit event is written on this transaction via
    /// [`AuditRecorder::record_tx`] (row + export outbox atomically), and
    /// the new ring epoch is `pg_notify`-ed with commit-bound delivery —
    /// an aborted rotation notifies nobody. After the commit the live ring
    /// (and every hasher sharing the handle) reloads the durable ring.
    ///
    /// # Errors
    ///
    /// [`RotationError::Validation`] when `keep_old` exceeds
    /// [`MAX_KEEP_OLD_SECS`]; [`RotationError::NotWired`] without an audit
    /// recorder; [`RotationError::Audit`] when the audit insert or outbox
    /// enqueue failed (the key mutation rolled back with it);
    /// [`RotationError::Store`] on any other database or entropy failure.
    pub async fn rotate<F>(
        &self,
        keep_old: Duration,
        event: F,
    ) -> Result<RotateOutcome, RotationError>
    where
        F: FnOnce(&RotateAuditContext<'_>) -> AuditEvent,
    {
        if keep_old.as_secs() > MAX_KEEP_OLD_SECS {
            return Err(RotationError::Validation(
                libredev_common::Error::validation("keep_old_seconds must not exceed one year"),
            ));
        }
        let audit = self.audit.clone().ok_or(RotationError::NotWired)?;
        let secret = libredev_crypto::rng::random::<32>()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        store::lock_rotation(&mut tx).await?;
        // Read the clock after any lock wait so the inserted lifecycle bounds
        // describe the serialized apply, not the time the request arrived.
        let now = SystemTime::now();
        // Fresh committed view through the fail-closed dual-format loader
        // (unknown row formats abort instead of poisoning the plan): every
        // concurrent rotator waits on the lock above, so this read is the
        // plan's only input (the bootstrap seed uses a different lock but
        // only ever writes sequence 1, which converges harmlessly through
        // ON CONFLICT).
        let snapshot =
            store::load_ring(&mut *tx, FEATURE_TOKEN_HASH, self.keyring.as_deref()).await?;
        let mut candidate = snapshot.ring.clone();
        let inserted = candidate
            .insert(FEATURE_TOKEN_HASH, secret, keep_old, now)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let secret = match &self.keyring {
            Some(keyring) => {
                store::wrap_row_secret(keyring, FEATURE_TOKEN_HASH, inserted.sequence, &secret)?
            }
            None => encode_legacy_row_secret(&secret),
        };
        store::insert_row(&mut tx, FEATURE_TOKEN_HASH, inserted.sequence, &secret, now)
            .await?
            .then_some(())
            .ok_or_else(|| {
                StoreError::Internal(format!(
                    "planned keyring sequence {} was taken under the rotation lock",
                    inserted.sequence
                ))
            })?;
        if let (Some(superseded), Some(deletes_at)) =
            (inserted.superseded, inserted.superseded_deletes_at)
        {
            store::schedule_retirement(&mut tx, FEATURE_TOKEN_HASH, superseded, deletes_at).await?;
        }
        let mut rewrapped = Vec::new();
        if let Some(keyring) = self.keyring.as_deref() {
            for (sequence, stored, key) in &snapshot.legacy {
                let rewrote = store::rewrap_legacy_row(
                    &mut tx,
                    keyring,
                    FEATURE_TOKEN_HASH,
                    *sequence,
                    stored,
                    key,
                )
                .await?;
                if !rewrote {
                    return Err(StoreError::Internal(format!(
                        "keyring row {FEATURE_TOKEN_HASH}/{sequence} changed during rotation"
                    ))
                    .into());
                }
                rewrapped.push(*sequence);
            }
        }
        let cleared_expired = store::clear_expired_material(&mut tx, FEATURE_TOKEN_HASH).await?;
        let context = RotateAuditContext {
            signing_sequence: inserted.sequence,
            superseded: inserted.superseded,
            superseded_deletes_at: inserted.superseded_deletes_at,
            keep_old,
            rewrapped: &rewrapped,
        };
        let event = event(&context);
        audit
            .record_tx(&mut *tx, &event)
            .await
            .map_err(|error| RotationError::Audit(error.to_string()))?;
        store::publish_epoch(&mut tx, FEATURE_TOKEN_HASH, ring_sync::TOKEN_RING_CHANNEL).await?;
        tx.commit().await.map_err(store_err)?;
        self.reload_live_view().await;

        let decision = candidate.rotation_decision(FEATURE_TOKEN_HASH, now);
        Ok(RotateOutcome {
            signing_sequence: inserted.sequence,
            superseded: inserted.superseded,
            superseded_deletes_at: inserted.superseded_deletes_at,
            verifying: decision.verifying,
            unreadable: decision.unreadable,
            rewrapped,
            cleared_expired,
        })
    }

    /// Retire `sequence` now (its rows stop verifying as soon as their next
    /// check happens) AND clear the row's key material together with the
    /// key version embedded in its wrapped text: a retired sequence never
    /// verifies again, so keeping its material at rest only widens the
    /// exposure (spec 35 section 6.4). Refusals: the signing sequence
    /// (rotating is the only way to supersede it), unknown sequences, and
    /// sequences any credential row still carries — API keys AND live
    /// `workspace_agents` rows, which authenticate through the same
    /// durable ring.
    ///
    /// The ring decision and token-count guard are both read inside the
    /// transaction after acquiring the same advisory lock used by rotation
    /// and every durable credential writer. Hashing can occur before that
    /// lock, but a writer's final insert/update must prove its hash still
    /// carries the durable signing sequence while holding it. Thus a delayed
    /// writer either lands before retirement and is counted, or revalidates
    /// after retirement and rejects/re-hashes instead of recreating a reference
    /// to cleared material. Sliding re-hash likewise conditionally replaces
    /// only the exact row hash it authenticated.
    ///
    /// Expiry ends verification at `deletes_at`; it does not erase references.
    /// Both the automatic sweep and the target update retain material until
    /// API-key and live-agent rows drain, so a forced retirement that still
    /// sees agent rows refuses rather than silently revoking running
    /// workspaces or degrading to `UnknownSequence` after an earlier sweep.
    ///
    /// # Errors
    ///
    /// As [`Self::rotate`], plus [`RotationError::UnknownSequence`],
    /// [`RotationError::RefusesSigning`], and [`RotationError::TokensExist`].
    pub async fn retire<F>(&self, sequence: u32, event: F) -> Result<RetireOutcome, RotationError>
    where
        F: FnOnce(DateTime<Utc>) -> AuditEvent,
    {
        let audit = self.audit.clone().ok_or(RotationError::NotWired)?;
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        store::lock_rotation(&mut tx).await?;
        let now = SystemTime::now();
        // Every decision input is read after the coordination lock. In
        // particular, do not retain the old pre-lock pool count: a delayed
        // mint/exchange/re-hash may have committed while this call waited.
        let snapshot =
            store::load_ring(&mut *tx, FEATURE_TOKEN_HASH, self.keyring.as_deref()).await?;
        let decision = snapshot.ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        if decision.signing == Some(sequence) {
            return Err(RotationError::RefusesSigning(sequence));
        }
        let references = store::token_references(&mut tx, sequence).await?;
        if references > 0 {
            // Check references before the loader's cleared-row omission. A row
            // affected by the old reference-blind sweep can therefore still
            // answer TokensExist rather than misreporting UnknownSequence.
            return Err(RotationError::TokensExist {
                sequence,
                count: references,
            });
        }
        if snapshot.ring.entry(FEATURE_TOKEN_HASH, sequence).is_none() {
            return Err(RotationError::UnknownSequence(sequence));
        }
        // Retiring one sequence also sweeps the rest, but expiry alone never
        // clears material while either credential population references it.
        store::clear_expired_material(&mut tx, FEATURE_TOKEN_HASH).await?;
        let (deletes_at, changed) = match store::retire_row(
            &mut tx,
            FEATURE_TOKEN_HASH,
            sequence,
            now,
        )
        .await?
        {
            store::RetireRowOutcome::Updated(deletes_at, changed) => (deletes_at, changed),
            store::RetireRowOutcome::Referenced(count) => {
                return Err(RotationError::TokensExist {
                    sequence,
                    count,
                });
            }
        };
        let event = event(deletes_at);
        audit
            .record_tx(&mut *tx, &event)
            .await
            .map_err(|error| RotationError::Audit(error.to_string()))?;
        store::publish_epoch(&mut tx, FEATURE_TOKEN_HASH, ring_sync::TOKEN_RING_CHANNEL).await?;
        tx.commit().await.map_err(store_err)?;
        self.reload_live_view().await;
        Ok(RetireOutcome {
            sequence,
            deletes_at,
            changed,
        })
    }

    /// Lifecycle, token distribution, and re-hash counters for the admin
    /// state view.
    ///
    /// # Errors
    ///
    /// [`RotationError::Store`] on any database failure.
    pub async fn state(&self) -> Result<RingState, RotationError> {
        let now = SystemTime::now();
        let snapshot =
            store::load_ring(&self.pool, FEATURE_TOKEN_HASH, self.keyring.as_deref()).await?;
        let decision = snapshot.ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        let tokens = store::tokens_by_sequence(&self.pool).await?;
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.record_token_counts(&tokens);
        }
        Ok(RingState {
            sequences: snapshot.ring.list_with_state(FEATURE_TOKEN_HASH, now),
            signing: decision.signing,
            unreadable: decision.unreadable,
            tokens_by_sequence: tokens,
            rehash: self.metrics.as_ref().map(|metrics| {
                let snapshot = metrics.snapshot();
                RehashSnapshot {
                    rehashed_total: snapshot.rehashed_total,
                    rehash_failed_total: snapshot.rehash_failed_total,
                }
            }),
        })
    }

    /// Post-commit adoption: reload the durable ring into the shared live
    /// view. A failure is loud but non-fatal: the durable commit already
    /// happened, and the boot ring-sync listener (or the next apply)
    /// converges the view.
    async fn reload_live_view(&self) {
        let Some(shared) = &self.shared else {
            return;
        };
        if let Err(error) =
            ring_sync::refresh_shared(&self.pool, self.keyring.as_deref(), shared).await
        {
            tracing::error!(
                %error,
                "token-hash keyring live view reload failed after commit"
            );
        }
    }
}

fn store_err(error: sqlx::Error) -> StoreError {
    StoreError::Internal(error.to_string())
}
