//! The dispatch loop: an explicit one-shot [`Dispatcher::tick`] plus an
//! interval-driven `run` loop that shuts down through a
//! [`tokio::sync::watch`] signal (spec 14 "notifier loop").

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::TimeDelta;
use tokio::sync::watch;
use tracing::warn;

use crate::Method;
use crate::channel::{Channel, DeliverError};
use crate::error::NotifyError;
use crate::store::Store;

/// Tuning knobs for [`Dispatcher`] (spec 14 "Deployment config").
#[derive(Debug, Clone)]
pub struct DispatcherConfig {
    /// Pause between dispatch ticks in [`Dispatcher::run`].
    pub poll_interval: Duration,
    /// Maximum rows claimed per tick.
    pub batch_size: i64,
    /// How long a claimed row stays `leased` before another dispatcher may
    /// re-claim it.
    pub lease_duration: TimeDelta,
    /// Base interval for the bounded backoff
    /// `retry_interval * 2^min(attempt_count, 4)` (spec 14 "Retry/backoff").
    pub retry_interval: TimeDelta,
    /// Attempts after which a failing row becomes `permanent_failure`.
    pub max_attempts: i16,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(60),
            batch_size: 32,
            lease_duration: TimeDelta::minutes(1),
            retry_interval: TimeDelta::minutes(1),
            max_attempts: 5,
        }
    }
}

/// Per-tick accounting, returned by [`Dispatcher::tick`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Rows leased by this tick.
    pub claimed: usize,
    /// Rows whose channel succeeded; their rows are now `sent`.
    pub delivered: usize,
    /// Rows whose channel failed or had no channel; recorded through
    /// [`Store::record_failure`](crate::Store::record_failure).
    pub failed: usize,
}

/// Leases due `notification_messages` rows and drives them through the
/// registered [`Channel`] registry. Tests drive [`tick`](Self::tick)
/// directly; production uses [`run`](Self::run).
pub struct Dispatcher {
    store: Store,
    channels: BTreeMap<Method, Arc<dyn Channel>>,
    config: DispatcherConfig,
}

impl std::fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher")
            .field("store", &self.store)
            .field("channels", &self.channels.keys().collect::<Vec<_>>())
            .field("config", &self.config)
            .finish()
    }
}

impl Dispatcher {
    /// A dispatcher with no channels registered yet; every claimed row then
    /// fails (temporarily) with "no channel", so registration order cannot
    /// lose work.
    #[must_use]
    pub fn new(store: Store, config: DispatcherConfig) -> Self {
        Self {
            store,
            channels: BTreeMap::new(),
            config,
        }
    }

    /// Registers (replacing any previous channel for that method).
    #[must_use]
    pub fn with_channel(mut self, channel: Arc<dyn Channel>) -> Self {
        self.channels.insert(channel.method(), channel);
        self
    }

    /// One bounded dispatch cycle: claim up to `batch_size` due rows, run
    /// each through its channel, and record every outcome. A store failure
    /// aborts the tick and is returned to the caller.
    /// # Errors
    ///
    /// Propagates the [`Store`] failures of claim, record, and inbox writes:
    /// [`NotifyError::Sqlx`], [`NotifyError::NotFound`], and
    /// [`NotifyError::Invalid`]. Channel outcomes are recorded, not returned.
    pub async fn tick(&self) -> Result<TickReport, NotifyError> {
        let claimed = self
            .store
            .claim_due(
                self.config.lease_duration,
                self.config.max_attempts,
                self.config.batch_size,
            )
            .await?;
        let mut report = TickReport {
            claimed: claimed.len(),
            delivered: 0,
            failed: 0,
        };
        for message in claimed {
            let outcome = match self.channels.get(&message.method) {
                Some(channel) => channel.deliver(&message).await,
                None => Err(DeliverError::Temporary(format!(
                    "no channel registered for method `{}`",
                    message.method.as_str()
                ))),
            };
            match outcome {
                Ok(()) => {
                    self.store.mark_sent(message.id).await?;
                    report.delivered += 1;
                }
                Err(DeliverError::Permanent(reason)) => {
                    self.record_failure(message.id, &reason, false).await?;
                    report.failed += 1;
                }
                Err(DeliverError::Temporary(reason)) => {
                    self.record_failure(message.id, &reason, true).await?;
                    report.failed += 1;
                }
            }
        }
        Ok(report)
    }

    /// Polls [`tick`](Self::tick) on `config.poll_interval` until `shutdown`
    /// carries `true` or its sender is dropped. Individual tick failures are
    /// logged, not propagated: the queue is durable and the next tick
    /// retries.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(self.config.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(error) = self.tick().await {
                        warn!(%error, "notification dispatch tick failed");
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        return;
                    }
                }
            }
        }
    }

    async fn record_failure(
        &self,
        id: uuid::Uuid,
        reason: &str,
        retryable: bool,
    ) -> Result<(), NotifyError> {
        self.store
            .record_failure(
                id,
                reason,
                retryable,
                self.config.max_attempts,
                self.config.retry_interval,
            )
            .await?;
        Ok(())
    }
}
