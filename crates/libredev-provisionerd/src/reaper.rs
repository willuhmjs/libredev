//! Background maintenance: daemon staleness and the crash reaper.
//!
//! Spec 06: daemons with no contact for `stale_after` report `offline`;
//! a job whose lease expired while its owning daemon is offline becomes
//! terminally failed ("provisioner daemon <name> died while running this
//! job"). We deliberately fail, never requeue: applies are not idempotent
//! and a user re-triggers.

use std::sync::Arc;

use chrono::TimeDelta;
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::store::DbStore;

/// Runs [`DbStore::mark_stale_daemons_offline`] then
/// [`DbStore::reap_expired_leases`] every `interval` until `cancel`.
pub fn spawn_reaper<S: DbStore>(
    store: Arc<S>,
    interval: std::time::Duration,
    stale_after: TimeDelta,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = tick.tick() => {}
            }
            if let Err(e) = store
                .mark_stale_daemons_offline(chrono::Utc::now(), stale_after)
                .await
            {
                tracing::warn!(error = %e, "daemon staleness sweep failed");
            }
            match store.reap_expired_leases(chrono::Utc::now()).await {
                Ok(ids) => {
                    for id in ids {
                        info!(job_id = %id, "failed job with expired lease and offline daemon");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "lease reaper pass failed"),
            }
        }
    })
}
