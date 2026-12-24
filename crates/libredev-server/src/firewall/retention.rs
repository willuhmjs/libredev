//! Singleton, bounded retention sweeps for the agent firewall decision trail.
//!
//! Mirrors the audit-log retention lane ([`crate::audit::retention`]): the
//! statements live in [`super::store`], this module owns the deployment-wide
//! election and the periodic task lifecycle. One pass deletes at most one
//! batch of expired decisions and then — in the SAME election transaction,
//! and strictly after the decision delete — one batch of childless sessions.
//! That fixed order is the referential contract: decisions are never
//! observable without their session row at any commit point, a session is
//! only removed once its entire trail is gone, and a session whose decisions
//! are still inside the retention window keeps its parent row.
//!
//! The window is fed from the identity/config lane's handoff
//! (`retention.firewall_decisions` in the deployment config); a zero duration
//! disables the sweep entirely and no lock or delete is taken. The same
//! window ages both stages (decision rows and fully drained sessions), which
//! keeps the childless-session stage from ever outrunning the trail it
//! depends on.

use std::{sync::Arc, time::Duration as StdDuration};

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};
use sqlx::PgPool;

use super::store;
use crate::ApiError;

/// Default number of rows deleted from each trail table in one pass.
pub const DEFAULT_PURGE_BATCH_LIMIT: i64 = 1_000;

/// Firewall decision-trail retention window. Zero keeps decisions (and their
/// sessions) indefinitely; the sweep is then fully disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallRetention {
    /// Maximum server-arrival age of `agent_network_decisions` rows. The
    /// same window gates removal of childless `agent_network_sessions` rows.
    pub decisions: StdDuration,
}

impl Default for FirewallRetention {
    fn default() -> Self {
        // Disabled by default: retention only deletes after an operator
        // opts a deployment in through the config lane.
        Self {
            decisions: StdDuration::ZERO,
        }
    }
}

impl FirewallRetention {
    /// Whether the sweep is enabled by a non-zero window.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        !self.decisions.is_zero()
    }
}

/// Result of one retention attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallPurgeOutcome {
    /// The retention window is disabled; no lock or delete was needed.
    Disabled,
    /// Another replica holds the retention election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(FirewallPurgeReport),
}

/// Rows removed by one bounded pass. Counts only — never destinations,
/// agents, or workspaces (the sweep's log/projection surface carries no
/// decision content).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FirewallPurgeReport {
    /// `agent_network_decisions` rows deleted.
    pub decisions: u64,
    /// Childless `agent_network_sessions` rows deleted.
    pub sessions: u64,
}

/// Run one ordered purge pass inside an already-open transaction: expired
/// decisions first, then childless sessions. Both stages share the caller's
/// transaction, so a commit never exposes decisions whose session was
/// removed first. Public within the crate so tests can drive the stages
/// deterministically inside a rollback transaction; production entry is
/// [`FirewallPurger::purge_once`].
///
/// # Errors
///
/// Returns a store error for a non-positive batch limit, a retention
/// duration outside chrono's range, or a database failure.
pub async fn purge_expired_tx(
    conn: &mut sqlx::PgConnection,
    now: DateTime<Utc>,
    retention: FirewallRetention,
    batch_limit: i64,
) -> Result<FirewallPurgeReport, ApiError> {
    if batch_limit <= 0 {
        return Err(crate::ApiError::from(libredev_common::Error::internal(
            "firewall retention batch limit must be positive",
        )));
    }
    if retention.decisions.is_zero() {
        return Err(crate::ApiError::from(libredev_common::Error::internal(
            "firewall retention window must be positive",
        )));
    }
    let window = TimeDelta::from_std(retention.decisions).map_err(|_| {
        crate::ApiError::from(libredev_common::Error::internal(
            "firewall retention duration is too large",
        ))
    })?;
    let cutoff = now.checked_sub_signed(window).ok_or_else(|| {
        crate::ApiError::from(libredev_common::Error::internal(
            "firewall retention cutoff is outside the supported timestamp range",
        ))
    })?;
    // ORDER IS CONTRACTUAL: decisions first (a session may never be removed
    // while its decisions still exist), childless sessions second, evaluated
    // against the post-delete decision state.
    let decisions = store::purge_expired_decisions_tx(conn, cutoff, batch_limit).await?;
    let sessions = store::purge_childless_sessions_tx(conn, cutoff, batch_limit).await?;
    Ok(FirewallPurgeReport {
        decisions,
        sessions,
    })
}

/// Periodic firewall decision-trail retention worker.
///
/// Deliberately `Debug`-free: it holds the pool (URL material) and the
/// sweeper's only outward projection is [`FirewallPurgeReport`] counts.
pub struct FirewallPurger {
    db: PgPool,
    retention: FirewallRetention,
    batch_limit: i64,
}

impl FirewallPurger {
    #[must_use]
    pub fn new(db: PgPool, retention: FirewallRetention) -> Self {
        Self {
            db,
            retention,
            batch_limit: DEFAULT_PURGE_BATCH_LIMIT,
        }
    }

    /// Override the per-table batch bound (useful for tests and operators
    /// with a smaller maintenance window).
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
    pub const fn retention(&self) -> FirewallRetention {
        self.retention
    }

    /// The election-guarded pool (for tests composing their own locks).
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.db
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures. A failed pass rolls
    /// back its election transaction and can be retried on the next tick.
    pub async fn purge_once(&self) -> Result<FirewallPurgeOutcome, ApiError> {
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
    ) -> Result<FirewallPurgeOutcome, ApiError> {
        if !self.enabled() {
            return Ok(FirewallPurgeOutcome::Disabled);
        }
        let Some(mut guard) = coord::acquire(&self.db, LockSection::FirewallRetention)
            .await
            .map_err(|error| store::internal("firewall retention election", &error))?
        else {
            return Ok(FirewallPurgeOutcome::Locked);
        };
        let report =
            purge_expired_tx(&mut *guard.tx(), now, self.retention, self.batch_limit).await?;
        guard
            .commit()
            .await
            .map_err(|error| store::internal("commit firewall retention", &error))?;
        Ok(FirewallPurgeOutcome::Ran(report))
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted and
    /// should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.purge_once().await {
                    Ok(FirewallPurgeOutcome::Ran(report))
                        if report.decisions > 0 || report.sessions > 0 =>
                    {
                        tracing::debug!(
                            decisions = report.decisions,
                            sessions = report.sessions,
                            "firewall retention sweep purged rows"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(error = ?error, "firewall retention sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}
