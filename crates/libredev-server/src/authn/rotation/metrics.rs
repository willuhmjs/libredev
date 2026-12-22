//! Sliding re-hash metrics (spec 35 section 3.3, section 6 step P5).
//!
//! [`RotationMetrics`] holds the counters and is installed once into the
//! server's shared Prometheus registry. [`MeteredAuthStore`] is a decorator
//! over [`PgAuthStore`] that observes verification outcomes without editing
//! `pg_store.rs`: `PgAuthStore::verify_token_secret` already performs the
//! best-effort re-hash write and swallows its failures, so the decorator
//! confirms the write landed by re-reading the row whenever the verified
//! hash was stale. One extra indexed read per stale-path verification is
//! an acceptable price for a durable counter; the hot path (rows already
//! under the signing sequence) pays nothing.

use std::sync::Arc;
use std::time::SystemTime;

use libredev_crypto::ring::{FEATURE_TOKEN_HASH, KeyRing, decode_text};
use prometheus::{IntCounter, IntCounterVec, Opts, Registry};
use sqlx::PgPool;

use super::store::SELECT_TOKEN_HASH_SQL;
use crate::authn::{
    pg_store::{PgAuthStore, stored_sequence},
    store::TokenRecord,
};

/// Successful durable re-hash writes: stale rows moved onto the signing
/// sequence.
pub const REHASHED_TOTAL: &str = "libredev_auth_token_rehashed_total";
/// Stale-path verifications where the re-hash write did not land (spec 35
/// section 3.3: never fails auth, but operators must see the backlog).
pub const REHASH_FAILED_TOTAL: &str = "libredev_auth_token_rehash_failed_total";
/// Verifications grouped by the keyring sequence the stored hash carries;
/// a nonzero count on a retiring sequence is the re-hash backlog gauge.
pub const VERIFY_BY_SEQUENCE_TOTAL: &str = "libredev_auth_token_verify_by_sequence_total";
/// Token rows still carrying each stored-hash sequence. Spec 35 section 3.3
/// names this series explicitly; [`super::service::RotationService::state`]
/// samples the durable count into it whenever an operator refreshes the
/// state view (a full `api_keys` scan, so not per-request).
pub const HASH_SEQ_TOTAL: &str = "libredev_auth_token_hash_seq_total";

/// Registration failure for the rotation collectors, e.g. two boots
/// installing into the same registry.
#[derive(Debug, thiserror::Error)]
#[error("rotation metrics already registered in this registry: {0}")]
pub struct RotationMetricsError(prometheus::Error);

/// The rotation counter family. Cheap to clone through its `Arc`.
#[derive(Clone)]
pub struct RotationMetrics {
    rehashed: IntCounter,
    rehash_failed: IntCounter,
    verify_by_sequence: IntCounterVec,
    token_hash_seq: prometheus::IntGaugeVec,
}

impl RotationMetrics {
    /// Register the rotation collectors in `registry` and return the handle
    /// counters flow through. Fails only when a collector of the same name
    /// is already registered, which means another install owns the series.
    ///
    /// # Errors
    ///
    /// [`RotationMetricsError`] when any collector name is already taken.
    pub fn install(registry: &Registry) -> Result<Self, RotationMetricsError> {
        let rehashed = counter(
            REHASHED_TOTAL,
            "Token hash rows re-hashed onto the signing key sequence.",
        )?;
        let rehash_failed = counter(
            REHASH_FAILED_TOTAL,
            "Stale token-hash verifications whose re-hash write did not land.",
        )?;
        let verify_by_sequence = IntCounterVec::new(
            Opts::new(
                VERIFY_BY_SEQUENCE_TOTAL,
                "Token verifications by the keyring sequence the stored hash carries.",
            ),
            &["sequence"],
        )
        .map_err(RotationMetricsError)?;
        let token_hash_seq = prometheus::IntGaugeVec::new(
            Opts::new(
                HASH_SEQ_TOTAL,
                "Token rows by the keyring sequence their stored hash carries (sampled at the admin state view).",
            ),
            &["seq"],
        )
        .map_err(RotationMetricsError)?;
        registry
            .register(Box::new(rehashed.clone()))
            .map_err(RotationMetricsError)?;
        registry
            .register(Box::new(rehash_failed.clone()))
            .map_err(RotationMetricsError)?;
        registry
            .register(Box::new(verify_by_sequence.clone()))
            .map_err(RotationMetricsError)?;
        registry
            .register(Box::new(token_hash_seq.clone()))
            .map_err(RotationMetricsError)?;
        Ok(Self {
            rehashed,
            rehash_failed,
            verify_by_sequence,
            token_hash_seq,
        })
    }

    /// Current counter values, for the admin state endpoint.
    #[must_use]
    pub fn snapshot(&self) -> RotationMetricsSnapshot {
        RotationMetricsSnapshot {
            rehashed_total: self.rehashed.get(),
            rehash_failed_total: self.rehash_failed.get(),
        }
    }

    fn counted_verify(&self, record: &TokenRecord) {
        let sequence = stored_sequence(&record.hashed_secret)
            .map_or_else(|| "unknown".to_owned(), |sequence| sequence.to_string());
        self.verify_by_sequence
            .with_label_values(&[&sequence])
            .inc();
    }

    /// Observer sink for [`PgAuthStore::with_rehash_observer`](super::super::pg_store::PgAuthStore::with_rehash_observer):
    /// maps durable-store verification outcomes onto the counter family with
    /// the same semantics as [`MeteredAuthStore::verify_token_secret`].
    pub fn observe(&self, outcome: crate::authn::pg_store::RehashOutcome) {
        use crate::authn::pg_store::RehashOutcome;
        match outcome {
            RehashOutcome::Attempted(sequence) => {
                let label = sequence.map_or_else(|| "unknown".to_owned(), |s| s.to_string());
                self.verify_by_sequence.with_label_values(&[&label]).inc();
            }
            RehashOutcome::Fresh => {}
            RehashOutcome::StaleAndRefreshed => self.rehashed.inc(),
            RehashOutcome::StaleAndWriteFailed => self.rehash_failed.inc(),
        }
    }

    /// Sample the durable per-sequence token counts into the spec-named
    /// gauge (spec 35 section 3.3). Reset first, so sequences whose rows
    /// drained to zero disappear and the gauge always equals the admin
    /// state view it was sampled from.
    pub fn record_token_counts(&self, counts: &[(u32, u64)]) {
        self.token_hash_seq.reset();
        for (sequence, tokens) in counts {
            self.token_hash_seq
                .with_label_values(&[&sequence.to_string()])
                .set(i64::try_from(*tokens).unwrap_or(i64::MAX));
        }
    }
}

fn counter(name: &str, help: &str) -> Result<IntCounter, RotationMetricsError> {
    IntCounter::with_opts(Opts::new(name, help)).map_err(RotationMetricsError)
}

/// Live values of the two re-hash counters (spec 35 section 3.3).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RotationMetricsSnapshot {
    /// Successful re-hash writes since boot.
    pub rehashed_total: u64,
    /// Failed re-hash writes since boot.
    pub rehash_failed_total: u64,
}

/// [`PgAuthStore`] plus rotation metrics. Construct it where the durable
/// store is built and use it in its place: every inherent [`PgAuthStore`]
/// method stays reachable through [`Deref`], and the shadowing
/// [`Self::verify_token_secret`] keeps the same contract (returns whether
/// the secret matches; re-hash failures never fail verification).
pub struct MeteredAuthStore {
    inner: PgAuthStore,
    pool: PgPool,
    ring: Arc<KeyRing>,
    metrics: Arc<RotationMetrics>,
}

impl MeteredAuthStore {
    /// Wrap the pool and ring the durable store would have been built with.
    #[must_use]
    pub fn new(pool: PgPool, ring: Arc<KeyRing>, metrics: Arc<RotationMetrics>) -> Self {
        let inner = PgAuthStore::new(pool.clone(), Arc::clone(&ring));
        Self {
            inner,
            pool,
            ring,
            metrics,
        }
    }

    /// The shared metrics handle, for installing into a
    /// [`axum::Extension`] the state endpoint reads.
    #[must_use]
    pub fn metrics(&self) -> Arc<RotationMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Verify, count, and confirm the sliding re-hash. The stale-path
    /// confirmation read treats "the stored bytes are no longer the ones
    /// this verification carried" as success, which also covers a
    /// concurrent legitimate move; anything else (unchanged bytes, row
    /// gone, read failure) counts as a failed re-hash.
    pub async fn verify_token_secret(&self, record: &TokenRecord, presented_secret: &str) -> bool {
        self.metrics.counted_verify(record);
        let stale = self.is_stale(record);
        let verified = self
            .inner
            .verify_token_secret(record, presented_secret)
            .await;
        if verified && stale {
            if self.rehash_landed(record).await {
                self.metrics.rehashed.inc();
            } else {
                self.metrics.rehash_failed.inc();
                tracing::debug!(
                    token_id = %record.id,
                    "token hash re-hash did not land (spec 35 3.3 counter)"
                );
            }
        }
        verified
    }

    fn is_stale(&self, record: &TokenRecord) -> bool {
        let now = SystemTime::now();
        let Some(stored) = stored_sequence(&record.hashed_secret) else {
            return false;
        };
        self.ring
            .active_entry(FEATURE_TOKEN_HASH, now)
            .is_some_and(|entry| entry.sequence() != stored)
    }

    async fn rehash_landed(&self, record: &TokenRecord) -> bool {
        let Ok(before) = decode_text(&record.hashed_secret) else {
            return false;
        };
        let row = sqlx::query(SELECT_TOKEN_HASH_SQL)
            .bind(&record.id)
            .fetch_optional(&self.pool)
            .await;
        match row {
            Ok(Some(row)) => {
                let after: Option<Vec<u8>> = sqlx::Row::try_get(&row, "hashed_secret").ok();
                after.is_some_and(|after| after != before)
            }
            Ok(None) => false,
            Err(error) => {
                tracing::debug!(token_id = %record.id, %error, "re-hash confirmation read failed");
                false
            }
        }
    }
}

impl std::ops::Deref for MeteredAuthStore {
    type Target = PgAuthStore;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::fmt::Debug for MeteredAuthStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeteredAuthStore")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_sequence_reads_the_v1_prefix_only() {
        assert_eq!(stored_sequence(&text_for_sequence(3)), Some(3));
        assert_eq!(stored_sequence("$argon2id$v=19$m=1,t=2,p=3$AAAA"), None);
        assert_eq!(stored_sequence("garbage"), None);
        // Sequence zero predates the keyring and is not a ring sequence.
        assert_eq!(stored_sequence(&text_for_sequence(0)), None);
    }

    #[test]
    fn install_is_per_registry_and_snapshot_starts_at_zero() {
        let registry = Registry::new();
        let metrics = RotationMetrics::install(&registry).expect("first install");
        assert_eq!(metrics.snapshot(), RotationMetricsSnapshot::default());
        assert!(RotationMetrics::install(&registry).is_err());
        // A fresh registry accepts a fresh install.
        assert!(RotationMetrics::install(&Registry::new()).is_ok());
    }

    #[test]
    fn counters_render_under_their_registered_names() {
        let registry = Registry::new();
        let metrics = RotationMetrics::install(&registry).expect("install");
        metrics.counted_verify(&record_with_hash(7));
        metrics.rehashed.inc();
        let rendered = prometheus::TextEncoder::new()
            .encode_to_string(&registry.gather())
            .expect("encode");
        assert!(rendered.contains(&format!("{VERIFY_BY_SEQUENCE_TOTAL}{{sequence=\"7\"}} 1")));
        assert!(rendered.contains(&format!("{REHASHED_TOTAL} 1")));
    }

    fn text_for_sequence(sequence: u32) -> String {
        let stored = [sequence.to_be_bytes().as_slice(), &[0u8; 32]].concat();
        libredev_crypto::ring::encode_text(&stored).expect("canonical text form")
    }

    fn record_with_hash(sequence: u32) -> TokenRecord {
        TokenRecord {
            id: "tok_test".to_owned(),
            user_id: uuid::Uuid::nil(),
            kind: crate::authn::store::TokenKind::Pat,
            hashed_secret: text_for_sequence(sequence),
            scopes: Vec::new(),
            name: "test".to_owned(),
            created_at: chrono::Utc::now(),
            lifetime_secs: 3600,
            last_used_at: None,
            last_used_ip: None,
            expires_at: chrono::Utc::now(),
            absolute_expires_at: None,
            auth_method: crate::authn::store::AuthMethod::Token,
            amr: crate::authn::store::Amr::default(),
            revoked_at: None,
            csrf_token: None,
            pending_mfa: false,
        }
    }
}
