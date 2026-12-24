//! Singleton, bounded retention sweeps for the notification outbox.
//!
//! Mirrors the audit-log retention lane (`libredev_server::audit::retention`):
//! the SQL lives in [`Store::purge_expired_terminal_tx`](crate::Store), this
//! module owns the deployment-wide election and the periodic lifecycle. Each
//! pass removes at most one batch of terminal rows that have aged past the
//! retention window while preserving dedupe-keyed rows and rows with a live
//! inbox relationship (see the store docs for the exact predicates).
//!
//! The window is fed from the identity/config lane's handoff
//! (`retention.notification_messages` in the deployment config); a zero
//! duration disables the sweep entirely and no lock or delete is taken.

use std::{sync::Arc, time::Duration as StdDuration};

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};

use crate::error::NotifyError;
use crate::store::Store;

/// Default number of terminal messages deleted in one pass.
pub const DEFAULT_PURGE_BATCH_LIMIT: i64 = 1_000;

/// Notification-message retention window. Zero keeps terminal messages
/// indefinitely; the sweep is then fully disabled (no election, no delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationRetention {
    /// Maximum age of terminal rows (`sent`, `permanent_failure`,
    /// `inhibited`) before a sweep may remove them. Non-terminal rows are
    /// never removed regardless of age.
    pub window: StdDuration,
}

impl Default for NotificationRetention {
    fn default() -> Self {
        // Disabled by default: retention only deletes after an operator
        // opts a deployment in through the config lane.
        Self {
            window: StdDuration::ZERO,
        }
    }
}

impl NotificationRetention {
    /// Whether the sweep is enabled by a non-zero window.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        !self.window.is_zero()
    }

    /// The window as a Postgres interval, if it fits chrono's range.
    fn time_delta(&self) -> Result<TimeDelta, NotifyError> {
        TimeDelta::from_std(self.window).map_err(|error| {
            NotifyError::Invalid(format!("retention window is too large: {error}"))
        })
    }
}

/// Result of one retention attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationPurgeOutcome {
    /// The retention window is disabled; no lock or delete was needed.
    Disabled,
    /// Another replica holds the retention election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(NotificationPurgeReport),
}

/// Rows removed by one bounded pass. Counts only — never message content,
/// recipients, or dedupe keys (the sweep's log/projection surface carries no
/// notification payload).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotificationPurgeReport {
    /// Terminal `notification_messages` rows deleted.
    pub messages: u64,
}

/// Periodic notification-message retention worker.
///
/// Deliberately `Debug`-free beyond the retention knobs: it holds the store
/// (and through it the pool/URL material), and the sweeper's only outward
/// projection is [`NotificationPurgeReport`] counts.
pub struct NotificationPurger {
    store: Store,
    retention: NotificationRetention,
    batch_limit: i64,
}

impl NotificationPurger {
    #[must_use]
    pub fn new(store: Store, retention: NotificationRetention) -> Self {
        Self {
            store,
            retention,
            batch_limit: DEFAULT_PURGE_BATCH_LIMIT,
        }
    }

    /// Override the batch bound (useful for tests and operators with a
    /// smaller maintenance window).
    #[must_use]
    pub const fn with_batch_limit(mut self, batch_limit: i64) -> Self {
        self.batch_limit = batch_limit;
        self
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.retention.enabled()
    }

    /// The retention knobs this purger projects (window only; no content).
    #[must_use]
    pub const fn retention(&self) -> NotificationRetention {
        self.retention
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures. A failed pass rolls
    /// back its election transaction and can be retried on the next tick.
    pub async fn purge_once(&self) -> Result<NotificationPurgeOutcome, NotifyError> {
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
    pub async fn purge_once_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<NotificationPurgeOutcome, NotifyError> {
        if !self.enabled() {
            return Ok(NotificationPurgeOutcome::Disabled);
        }
        let window = self.retention.time_delta()?;
        let Some(mut guard) =
            coord::acquire(self.store.pool(), LockSection::NotificationRetention).await?
        else {
            return Ok(NotificationPurgeOutcome::Locked);
        };
        let messages = self
            .store
            .purge_expired_terminal_tx(&mut *guard.tx(), now, window, self.batch_limit)
            .await?;
        guard.commit().await?;
        Ok(NotificationPurgeOutcome::Ran(NotificationPurgeReport {
            messages,
        }))
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted and
    /// should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.purge_once().await {
                    Ok(NotificationPurgeOutcome::Ran(report)) if report.messages > 0 => {
                        tracing::debug!(
                            messages = report.messages,
                            "notification retention sweep purged terminal rows"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "notification retention sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}
