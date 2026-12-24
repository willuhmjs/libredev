//! Singleton, bounded retention sweeps for audit and connection logs, plus
//! the companion expired-API-key purge sweep.
//!
//! The log SQL itself lives in [`super::store::SqlAuditStore`]; this module
//! owns the deployment-wide election and the periodic task lifecycle. Each
//! pass deletes at most one batch per enabled log type, so a large backlog
//! converges over subsequent ticks without creating an unbounded DELETE.
//!
//! [`ExpiredKeyPurger`] rides beside the log sweeps but is deliberately
//! separate in every respect that matters: its own election section
//! ([`LockSection::ApiKeyPurge`]), its own opt-in window
//! (`retention.expired_api_keys_grace`, never implied by log retention), and
//! a grace floor so freshly expired credentials stay visible to their owners
//! before any deletion. Its SQL lives with the credential store
//! ([`crate::authn::pg_store::PgAuthStore::purge_expired_keys_tx`]).

use std::{sync::Arc, time::Duration as StdDuration};

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};

use super::{AuditError, AuditPurgeReport, AuditRetentionConfig, SqlAuditStore};

/// Default number of rows deleted from each log table in one pass.
pub const DEFAULT_PURGE_BATCH_LIMIT: i64 = 1_000;

/// Result of one retention attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditPurgeOutcome {
    /// Both retention windows are disabled; no lock or delete was needed.
    Disabled,
    /// Another replica holds the retention election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(AuditPurgeReport),
}

/// Periodic log-retention worker.
pub struct AuditPurger {
    store: SqlAuditStore,
    retention: AuditRetentionConfig,
    batch_limit: i64,
}

impl AuditPurger {
    #[must_use]
    pub fn new(store: SqlAuditStore, retention: AuditRetentionConfig) -> Self {
        Self {
            store,
            retention,
            batch_limit: DEFAULT_PURGE_BATCH_LIMIT,
        }
    }

    /// Override the per-table batch bound (useful for tests and operators with
    /// a smaller maintenance window).
    #[must_use]
    pub const fn with_batch_limit(mut self, batch_limit: i64) -> Self {
        self.batch_limit = batch_limit;
        self
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.retention.enabled()
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures. A failed pass rolls
    /// back its election transaction and can be retried on the next tick.
    pub async fn purge_once(&self) -> Result<AuditPurgeOutcome, AuditError> {
        self.purge_once_at(Utc::now()).await
    }

    /// Run one pass using an explicit clock value.
    ///
    /// This is public to make retention cutoffs deterministic in operational
    /// tests; production sweepers normally call [`Self::purge_once`].
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures.
    pub async fn purge_once_at(&self, now: DateTime<Utc>) -> Result<AuditPurgeOutcome, AuditError> {
        if !self.enabled() {
            return Ok(AuditPurgeOutcome::Disabled);
        }
        let Some(mut guard) =
            coord::acquire(self.store.pool(), LockSection::AuditRetention).await?
        else {
            return Ok(AuditPurgeOutcome::Locked);
        };
        let report = SqlAuditStore::purge_expired_tx(
            &mut *guard.tx(),
            now,
            self.retention,
            self.batch_limit,
        )
        .await?;
        guard.commit().await?;
        Ok(AuditPurgeOutcome::Ran(report))
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted and
    /// should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.purge_once().await {
                    Ok(AuditPurgeOutcome::Ran(report))
                        if report.audit_logs > 0 || report.connection_logs > 0 =>
                    {
                        tracing::debug!(
                            audit_logs = report.audit_logs,
                            connection_logs = report.connection_logs,
                            "audit retention sweep purged rows"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "audit retention sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Expired API-key purge (identity-lifecycle lane)
// ---------------------------------------------------------------------------

/// Number of expired credential rows hard-deleted per pass.
pub const DEFAULT_KEY_PURGE_BATCH_LIMIT: i64 = 1_000;

/// Rows deleted by one expired-key pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyPurgeReport {
    /// API keys past expiry plus the configured grace window.
    pub deleted: u64,
}

/// Result of one expired-key purge attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurgeOutcome {
    /// `retention.expired_api_keys_grace` is zero; no lock or delete ran.
    Disabled,
    /// Another replica holds the key-purge election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(KeyPurgeReport),
}

/// Compute the purge cutoff: only keys that expired at or before this
/// instant are eligible. A zero grace never reaches here (the sweep is
/// disabled), and out-of-range graces fail closed like the firewall's.
fn key_purge_cutoff(now: DateTime<Utc>, grace: StdDuration) -> Result<DateTime<Utc>, AuditError> {
    if grace.is_zero() {
        return Err(AuditError::Store(
            "expired key purge grace must be positive".to_owned(),
        ));
    }
    let window = TimeDelta::from_std(grace)
        .map_err(|_| AuditError::Store("expired key grace is too large".to_owned()))?;
    now.checked_sub_signed(window)
        .ok_or_else(|| AuditError::Store("expired key purge cutoff out of range".to_owned()))
}

/// Periodic expired-credential purge worker.
///
/// Contract: a key is deleted only once `expires_at < now - grace`. Rows
/// revoked early stay in place forever (they are the revoke audit trail,
/// and both soft-revoked and expired rows authenticate as unusable long
/// before this sweep). The delete itself is the bounded, index-shaped
/// statement behind [`PgAuthStore::purge_expired_keys_tx`], executed in
/// the same transaction as the [`LockSection::ApiKeyPurge`] election.
pub struct ExpiredKeyPurger {
    store: SqlAuditStore,
    retention: AuditRetentionConfig,
    batch_limit: i64,
}

impl ExpiredKeyPurger {
    #[must_use]
    pub fn new(store: SqlAuditStore, retention: AuditRetentionConfig) -> Self {
        Self {
            store,
            retention,
            batch_limit: DEFAULT_KEY_PURGE_BATCH_LIMIT,
        }
    }

    /// Override the per-pass batch bound (useful for tests and operators
    /// with a smaller maintenance window).
    #[must_use]
    pub const fn with_batch_limit(mut self, batch_limit: i64) -> Self {
        self.batch_limit = batch_limit;
        self
    }

    /// Whether the sweep is enabled — the grace window alone decides; log
    /// retention settings never imply credential deletion.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.retention.expired_api_keys_enabled()
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures. A failed pass rolls
    /// back its election transaction and can be retried on the next tick.
    pub async fn purge_once(&self) -> Result<KeyPurgeOutcome, AuditError> {
        self.purge_once_at(Utc::now()).await
    }

    /// Run one pass using an explicit clock value.
    ///
    /// This is public to make grace cutoffs deterministic in operational
    /// tests; production sweepers normally call [`Self::purge_once`].
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures.
    pub async fn purge_once_at(&self, now: DateTime<Utc>) -> Result<KeyPurgeOutcome, AuditError> {
        if !self.enabled() {
            return Ok(KeyPurgeOutcome::Disabled);
        }
        let cutoff = key_purge_cutoff(now, self.retention.expired_api_keys_grace)?;
        let Some(mut guard) = coord::acquire(self.store.pool(), LockSection::ApiKeyPurge).await?
        else {
            return Ok(KeyPurgeOutcome::Locked);
        };
        let deleted = crate::authn::pg_store::PgAuthStore::purge_expired_keys_tx(
            &mut *guard.tx(),
            cutoff,
            self.batch_limit,
        )
        .await
        .map_err(|error| AuditError::Store(error.to_string()))?;
        guard.commit().await?;
        Ok(KeyPurgeOutcome::Ran(KeyPurgeReport { deleted }))
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted
    /// and should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.purge_once().await {
                    Ok(KeyPurgeOutcome::Ran(report)) if report.deleted > 0 => {
                        tracing::debug!(deleted = report.deleted, "expired key sweep purged rows");
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "expired key retention sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}

#[cfg(test)]
mod key_purge_tests {
    use super::*;

    #[test]
    fn cutoff_requires_a_positive_grace_and_subtracts_it() {
        let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
            .expect("fixed clock")
            .with_timezone(&Utc);
        let cutoff =
            key_purge_cutoff(now, StdDuration::from_secs(24 * 60 * 60)).expect("one-day grace");
        assert_eq!(
            cutoff,
            DateTime::parse_from_rfc3339("2026-01-14T00:00:00Z")
                .expect("fixed cutoff")
                .with_timezone(&Utc)
        );
        key_purge_cutoff(now, StdDuration::ZERO).expect_err("zero grace never purges");
        key_purge_cutoff(now, StdDuration::from_secs(u64::MAX)).expect_err("out of range");
    }
}
