//! Orchestration for token-hash keyring rotations (spec 35 section 6 step P5).
//!
//! [`RotationService`] is the single writer for the `token_hash` feature of
//! `encryption_keys`:
//!
//! - rotate mints the next sequence and announces the superseded sequence's
//!   retirement in one transaction, serialized on a rotation-scoped advisory
//!   lock. The lifecycle decision itself (which sequence signs, which keeps
//!   verifying, when the old one dies) is computed by the additive
//!   [`libredev_crypto::ring::KeyRing`] API; this service only persists what
//!   that decision says, so sequence semantics stay in one crate.
//! - retire pulls a non-signing sequence's `deletes_at` forward to now,
//!   refusing the signing sequence and any sequence tokens still reference
//!   (spec 35 section 6.4: rows are retained until no token carries them).
//! - state answers the operator view: lifecycle per sequence, token counts
//!   per sequence, and the live re-hash counters.

use std::{sync::Arc, time::Duration, time::SystemTime};

use chrono::{DateTime, Utc};
use libredev_crypto::ring::{FEATURE_TOKEN_HASH, SequenceStatus};
use sqlx::PgPool;

use super::{
    metrics::RotationMetrics,
    store::{self, encode_row_secret},
};
use crate::authn::{pg_store::PgAuthStore, store::StoreError};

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
        /// How many token rows still store a hash under it.
        count: u64,
    },
    /// Bad operator input (window out of range).
    #[error(transparent)]
    Validation(libredev_common::Error),
    /// Database or entropy failure.
    #[error(transparent)]
    Store(StoreError),
}

impl From<StoreError> for RotationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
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
/// handlers build one per request from `state.db`.
#[derive(Clone)]
pub struct RotationService {
    pool: PgPool,
    metrics: Option<Arc<RotationMetrics>>,
}

impl RotationService {
    /// Build a service over the durable auth pool, optionally reporting the
    /// installed re-hash counters in [`Self::state`].
    #[must_use]
    pub fn new(pool: PgPool, metrics: Option<Arc<RotationMetrics>>) -> Self {
        Self { pool, metrics }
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
    /// can neither double-schedule nor retire anything early.
    ///
    /// # Errors
    ///
    /// [`RotationError::Validation`] when `keep_old` exceeds
    /// [`MAX_KEEP_OLD_SECS`];
    /// [`RotationError::Store`] on any database or entropy failure.
    pub async fn rotate(&self, keep_old: Duration) -> Result<RotateOutcome, RotationError> {
        if keep_old.as_secs() > MAX_KEEP_OLD_SECS {
            return Err(RotationError::Validation(
                libredev_common::Error::validation("keep_old_seconds must not exceed one year"),
            ));
        }
        let secret = libredev_crypto::rng::random::<32>()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let now = SystemTime::now();
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        store::lock_rotation(&mut tx).await?;
        // Fresh committed view: every concurrent rotator waits on the lock
        // above, so this read is the plan's only input (the bootstrap seed
        // uses a different lock but only ever writes sequence 1, which
        // converges harmlessly through ON CONFLICT).
        let ring = PgAuthStore::load_token_hash_ring(&self.pool).await?;
        let mut candidate = ring.clone();
        let inserted = candidate
            .insert(FEATURE_TOKEN_HASH, secret, keep_old, now)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        store::insert_row(
            &mut tx,
            FEATURE_TOKEN_HASH,
            inserted.sequence,
            &encode_row_secret(&secret),
            now,
        )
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
        tx.commit().await.map_err(store_err)?;

        let decision = candidate.rotation_decision(FEATURE_TOKEN_HASH, now);
        Ok(RotateOutcome {
            signing_sequence: inserted.sequence,
            superseded: inserted.superseded,
            superseded_deletes_at: inserted.superseded_deletes_at,
            verifying: decision.verifying,
            unreadable: decision.unreadable,
        })
    }

    /// Retire `sequence` now (its rows stop verifying as soon as their next
    /// check happens). Refusals: the signing sequence (rotating is the only
    /// way to supersede it), unknown sequences, and sequences any token row
    /// still carries (spec 35 section 6.4).
    ///
    /// The token-count guard reads outside the lock, which is sound: only
    /// the signing sequence gains new rows, and it is refused above, so the
    /// count of a non-signing sequence only ever decreases concurrently.
    ///
    /// # Errors
    ///
    /// As [`Self::rotate`], plus [`RotationError::UnknownSequence`],
    /// [`RotationError::RefusesSigning`], and [`RotationError::TokensExist`].
    pub async fn retire(&self, sequence: u32) -> Result<RetireOutcome, RotationError> {
        let now = SystemTime::now();
        let ring = PgAuthStore::load_token_hash_ring(&self.pool).await?;
        let decision = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        if decision.signing == Some(sequence) {
            return Err(RotationError::RefusesSigning(sequence));
        }
        if ring.entry(FEATURE_TOKEN_HASH, sequence).is_none() {
            return Err(RotationError::UnknownSequence(sequence));
        }
        let references = store::tokens_by_sequence(&self.pool)
            .await?
            .into_iter()
            .find(|(counted, _)| *counted == sequence)
            .map_or(0, |(_, count)| count);
        if references > 0 {
            return Err(RotationError::TokensExist {
                sequence,
                count: references,
            });
        }
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        store::lock_rotation(&mut tx).await?;
        let deletes_at = store::retire_row(&mut tx, FEATURE_TOKEN_HASH, sequence, now).await?;
        tx.commit().await.map_err(store_err)?;
        Ok(RetireOutcome {
            sequence,
            deletes_at: deletes_at.ok_or_else(|| {
                StoreError::Internal(format!(
                    "keyring row vanished before sequence {sequence} could retire"
                ))
            })?,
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
        let ring = PgAuthStore::load_token_hash_ring(&self.pool).await?;
        let decision = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        let tokens = store::tokens_by_sequence(&self.pool).await?;
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.record_token_counts(&tokens);
        }
        Ok(RingState {
            sequences: ring.list_with_state(FEATURE_TOKEN_HASH, now),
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
}

fn store_err(error: sqlx::Error) -> StoreError {
    StoreError::Internal(error.to_string())
}
