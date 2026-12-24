//! Singleton, bounded retention purge for `workspace_usage_pings` (the
//! usage-rollup lane's deletion half; the aggregation half lives in
//! [`super::rollup`]).
//!
//! Rollup-only designs leave the ping table growing forever. This module
//! adds the missing, explicitly opt-in purge: every replica ticks,
//! [`libredev_db::coord`] elects exactly one worker per interval behind
//! [`LockSection::UsagePingRetention`] (the same pattern as the rollup, the
//! audit/firewall retention sweeps, and spec 21 section 2.6), and the winner
//! deletes at most one bounded batch of rows per pass so a large backlog
//! converges over ticks without an unbounded `DELETE`.
//!
//! # Deletion contract (all of it must hold for a row to die)
//!
//! 1. *Durably rolled up.* A row is eligible only once
//!    `pinged_at <= purge_cutoff`, and the cutoff is clamped to the durable
//!    watermark (`settings` row [`WATERMARK_SETTING_KEY`]) — never past it.
//!    The watermark is read inside the election transaction, so a row is
//!    only ever deleted after the commit that folded every window covering
//!    it; unrolled rows (anything above the watermark) can never be deleted.
//!    Late arrivals are not rolled up by design (a window folds rows
//!    *visible at fold time*), and the [`PURGE_SAFETY_MARGIN`] additionally
//!    keeps the deletion bound behind the watermark so an insert racing the
//!    fold still sees its predecessor.
//! 2. *Outside the retention window.* Rows newer than
//!    `now - retention_window` survive regardless of the watermark. The
//!    window is `retention.usage_pings` in the deployment config; zero (the
//!    default) disables the sweep entirely — no lock, no delete.
//! 3. *The predecessor exception survives.* Exactly one row per workspace —
//!    the newest by `(pinged_at, id)` at or below the cutoff — is kept as
//!    the attribution predecessor for the next window. Without it, the
//!    first ping after a purge would lose its `lag()` predecessor and the
//!    next window's first interval would undercount (or vanish, when the
//!    workspace's only history was purged). This invariant is what lets
//!    [`rollup`]'s aggregate use a bounded predecessor probe instead of a
//!    full-history window pass: after any committed purge, the surviving
//!    predecessor of any future-window row equals its full-history
//!    predecessor — every deleted row's workspace still has its newest
//!    deleted row on disk, and any surviving row between the preserved row
//!    and the window is naturally the nearer predecessor.
//!
//! # Metrics
//!
//! [`UsageRetentionMetrics`] exposes the purged-row counter and the observed
//! rollup watermark as a gauge; singleton wins/skips/errors ride the shared
//! [`CoordinationTelemetry`] section counter like every other sweep.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};
use prometheus::{IntCounter, IntGauge, Opts, Registry, Result as PrometheusResult};
use sqlx::PgPool;

use super::coordination::{CoordinationTelemetry, NoopCoordinationTelemetry, SingletonOutcome};
use super::rollup::{WATERMARK_SETTING_KEY, read_watermark};
use crate::middleware::MetricsHandle;

/// Purge cadence: the rollup cadence, so backlog drains pace with folding.
pub const DEFAULT_TICK: StdDuration = super::rollup::DEFAULT_TICK;

/// Number of ping rows deleted in one pass.
pub const DEFAULT_PURGE_BATCH_LIMIT: i64 = 1_000;

/// How far behind the watermark (and the retention-window edge) the delete
/// bound stays. Covers clock skew and an insert that raced the fold whose
/// watermark just committed, so a ping is never deleted while any window
/// could still attribute against it.
pub const PURGE_SAFETY_MARGIN: StdDuration = StdDuration::from_secs(15 * 60);

/// Metric names for the usage-ping purge. Pinned here so the runbook and
/// the tests scrape the same strings.
pub const METRIC_USAGE_PINGS_PURGED: &str = "libredev_usage_pings_purged_rows_total";
pub const METRIC_USAGE_PING_WATERMARK: &str = "libredev_usage_ping_retention_watermark_seconds";

/// Maps storage failures into the crate error with a context string.
fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// Outcome of one purge attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsagePurgeOutcome {
    /// `retention.usage_pings` is zero; no lock or delete was needed.
    Disabled,
    /// Another replica holds the retention election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(UsagePurgeReport),
}

/// Rows removed and watermark observed by one pass. Counts and the durable
/// watermark only — the sweep's projection surface carries no ping content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsagePurgeReport {
    /// `workspace_usage_pings` rows deleted (capped by the batch limit).
    pub purged_rows: u64,
    /// The durable rollup watermark this pass bounded itself against;
    /// `None` when no watermark exists yet (nothing was eligible).
    pub watermark: Option<DateTime<Utc>>,
}

/// Compute this pass's delete bound: rows at or before it may die (subject
/// to the per-workspace predecessor exception).
///
/// The bound is `min(watermark, now - window) - PURGE_SAFETY_MARGIN`: the
/// watermark keeps it inside durably folded history, the window keeps at
/// least `window` of history on disk, and the margin keeps it behind any
/// in-flight fold. `None` means "delete nothing this pass" — either no
/// watermark exists yet, or the arithmetic left the supported timestamp
/// range (failure-closed: a window too large for chrono retains everything).
#[must_use]
pub fn purge_cutoff(
    now: DateTime<Utc>,
    watermark: Option<DateTime<Utc>>,
    window: StdDuration,
) -> Option<DateTime<Utc>> {
    let watermark = watermark?;
    let window = TimeDelta::from_std(window).ok()?;
    let margin = TimeDelta::from_std(PURGE_SAFETY_MARGIN).ok()?;
    let windowed = now.checked_sub_signed(window)?;
    let bound = if watermark < windowed {
        watermark
    } else {
        windowed
    };
    bound.checked_sub_signed(margin)
}

/// Run one bounded delete inside an already-open transaction: keep the
/// newest at-or-before-`cutoff` row per workspace (the `lag()` predecessor
/// exception), delete up to `batch_limit` of the rest, oldest first. Public
/// within the crate so tests drive the statement deterministically inside a
/// rollback transaction; production entry is [`UsagePingPurger::purge_once`].
///
/// # Errors
///
/// Returns a store error for a non-positive batch limit or a database
/// failure. The watermark/cutoff arithmetic is the caller's
/// ([`purge_cutoff`]); this statement trusts `cutoff` to already be clamped
/// to the durable watermark read in the same transaction.
pub async fn purge_expired_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    cutoff: DateTime<Utc>,
    batch_limit: i64,
) -> Result<u64, libredev_common::Error> {
    if batch_limit <= 0 {
        return Err(libredev_common::Error::internal(
            "usage-ping retention batch limit must be positive",
        ));
    }
    let rows = sqlx::query(PURGE_SQL)
        .bind(cutoff)
        .bind(batch_limit)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("purge usage pings", error))?
        .rows_affected();
    Ok(rows)
}

/// The bounded purge statement. `keep` pins each workspace's newest
/// at-or-before-cutoff row (deleted rows never all die: the newest stays as
/// the next window's `lag()` predecessor); `batch` then takes the oldest
/// victims up to the limit. Deletion is by primary key only.
const PURGE_SQL: &str = "
    WITH keep AS (
        SELECT DISTINCT ON (p.workspace_id) p.id
        FROM workspace_usage_pings p
        WHERE p.pinged_at <= $1
        ORDER BY p.workspace_id, p.pinged_at DESC, p.id DESC
    ),
    batch AS (
        SELECT p.id
        FROM workspace_usage_pings p
        WHERE p.pinged_at <= $1
          AND NOT EXISTS (SELECT 1 FROM keep k WHERE k.id = p.id)
        ORDER BY p.pinged_at, p.id
        LIMIT $2
    )
    DELETE FROM workspace_usage_pings p
    USING batch b
    WHERE p.id = b.id";

/// The singleton usage-ping purge worker. Cheap to clone through [`Arc`];
/// [`UsagePingPurger::spawn_sweeper`] mirrors the other sweepers. Deliberately
/// `Debug`-free: it holds the pool (URL material).
pub struct UsagePingPurger {
    pool: PgPool,
    window: StdDuration,
    batch_limit: i64,
    telemetry: Arc<dyn CoordinationTelemetry>,
    metrics: Option<UsageRetentionMetrics>,
}

impl UsagePingPurger {
    /// Build with a retention window (`StdDuration::ZERO` disables every
    /// pass before the election is taken) and the default batch bound.
    #[must_use]
    pub fn new(pool: PgPool, window: StdDuration) -> Self {
        Self {
            pool,
            window,
            batch_limit: DEFAULT_PURGE_BATCH_LIMIT,
            telemetry: Arc::new(NoopCoordinationTelemetry),
            metrics: None,
        }
    }

    /// Override the per-pass batch bound (useful for tests and operators
    /// with a smaller maintenance window).
    #[must_use]
    pub const fn with_batch_limit(mut self, batch_limit: i64) -> Self {
        self.batch_limit = batch_limit;
        self
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<dyn CoordinationTelemetry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: UsageRetentionMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Whether the sweep is enabled — the opt-in window alone decides.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        !self.window.is_zero()
    }

    /// The retention window this purger projects (window only; no content).
    #[must_use]
    pub const fn window(&self) -> StdDuration {
        self.window
    }

    /// The election-guarded pool (for tests composing their own locks).
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, watermark-read, or database failures. A failed
    /// pass rolls back its election transaction — deletes included — and can
    /// be retried on the next tick.
    pub async fn purge_once(&self) -> Result<UsagePurgeOutcome, libredev_common::Error> {
        self.purge_once_at(Utc::now()).await
    }

    /// Run one pass using an explicit clock value.
    ///
    /// This is public to make retention cutoffs deterministic in operational
    /// tests; production sweepers normally call [`Self::purge_once`].
    ///
    /// # Errors
    ///
    /// Returns election, watermark-read, or database failures.
    pub async fn purge_once_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<UsagePurgeOutcome, libredev_common::Error> {
        if !self.enabled() {
            return Ok(UsagePurgeOutcome::Disabled);
        }
        let section = LockSection::UsagePingRetention;
        let section_name = section.name();
        let Some(mut guard) = coord::acquire(&self.pool, section)
            .await
            .map_err(|error| db_err("begin usage-ping retention", error))?
        else {
            self.telemetry
                .record_singleton(&section_name, SingletonOutcome::Skipped);
            return Ok(UsagePurgeOutcome::Locked);
        };

        let outcome = self.purge_guarded(&mut guard, now).await;
        match outcome {
            Ok(report) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Ran);
                Ok(UsagePurgeOutcome::Ran(report))
            }
            Err(error) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Error);
                Err(error)
            }
        }
    }

    /// The guarded body: the watermark read and the delete commit (or roll
    /// back) as one unit with the election lock.
    async fn purge_guarded(
        &self,
        guard: &mut coord::Guard<'_>,
        now: DateTime<Utc>,
    ) -> Result<UsagePurgeReport, libredev_common::Error> {
        let watermark = read_watermark(guard.tx()).await?;
        let purged_rows = match purge_cutoff(now, watermark, self.window) {
            Some(cutoff) => purge_expired_tx(guard.tx(), cutoff, self.batch_limit).await?,
            None => 0,
        };
        guard
            .commit()
            .await
            .map_err(|error| db_err("commit usage-ping retention", error))?;
        if let Some(metrics) = &self.metrics {
            metrics.observe(purged_rows, watermark);
        }
        Ok(UsagePurgeReport {
            purged_rows,
            watermark,
        })
    }

    /// Periodic purge: the returned handle runs until aborted and should be
    /// owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.purge_once().await {
                    Ok(UsagePurgeOutcome::Ran(report)) if report.purged_rows > 0 => {
                        tracing::debug!(
                            purged_rows = report.purged_rows,
                            watermark = report.watermark.map(|at| at.to_rfc3339()),
                            "usage-ping retention sweep purged rows"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "usage-ping retention sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}

/// The installed usage-purge counters. Cheap to clone; every clone updates
/// the same shared values registered on the scraped registry.
#[derive(Clone)]
pub struct UsageRetentionMetrics {
    purged_rows: IntCounter,
    watermark: IntGauge,
}

impl std::fmt::Debug for UsageRetentionMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageRetentionMetrics")
            .finish_non_exhaustive()
    }
}

impl UsageRetentionMetrics {
    /// Build the counters and register them on the deployment-wide handle
    /// (boot wiring; see this lane's report for the handoff). A second
    /// install against the same registry errors rather than double-register.
    pub fn install(handle: &MetricsHandle) -> PrometheusResult<Self> {
        Self::install_into(handle.registry())
    }

    /// The same installation against an explicit registry, so tests scrape a
    /// private [`prometheus::Registry`] instead of racing for the global one.
    pub fn install_into(registry: &Registry) -> PrometheusResult<Self> {
        let purged_rows = IntCounter::with_opts(Opts::new(
            METRIC_USAGE_PINGS_PURGED,
            "workspace_usage_pings rows deleted by the usage-ping retention sweep",
        ))?;
        let watermark = IntGauge::with_opts(Opts::new(
            METRIC_USAGE_PING_WATERMARK,
            "Unix seconds of the durable usage-rollup watermark observed by the last purge pass",
        ))?;
        // Cloning a prometheus collector shares its backing atomics.
        registry.register(Box::new(purged_rows.clone()))?;
        registry.register(Box::new(watermark.clone()))?;
        Ok(Self {
            purged_rows,
            watermark,
        })
    }

    /// Record one committed pass: rows deleted and the watermark the pass
    /// bounded itself against (the gauge is untouched when no watermark
    /// exists yet — there is no durable bound to report).
    pub fn observe(&self, purged_rows: u64, watermark: Option<DateTime<Utc>>) {
        self.purged_rows.inc_by(purged_rows);
        if let Some(at) = watermark {
            self.watermark.set(at.timestamp());
        }
    }

    #[must_use]
    pub fn purged_rows_value(&self) -> u64 {
        self.purged_rows.get()
    }

    #[must_use]
    pub fn watermark_value(&self) -> i64 {
        self.watermark.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).expect("fixed clock")
    }

    #[test]
    fn no_watermark_means_no_cutoff() {
        assert_eq!(
            purge_cutoff(at(100_000), None, StdDuration::from_secs(3600)),
            None
        );
    }

    #[test]
    fn stale_watermark_narrows_deletion() {
        // A stalled rollup never widens the deletion horizon past the
        // durable watermark, however old the window says the rows are.
        let now = at(1_750_000_000);
        let watermark = now - ChronoDuration::days(90);
        let cutoff =
            purge_cutoff(now, Some(watermark), StdDuration::from_secs(86_400)).expect("cutoff");
        assert_eq!(
            cutoff,
            watermark - TimeDelta::from_std(PURGE_SAFETY_MARGIN).expect("margin")
        );
    }

    #[test]
    fn fresh_watermark_leaves_the_window_in_charge() {
        // With the rollup current, the retention window is the binding
        // constraint: the newest `window` of history always survives.
        let now = at(1_750_000_000);
        let cutoff = purge_cutoff(now, Some(now), StdDuration::from_secs(86_400)).expect("cutoff");
        assert_eq!(
            cutoff,
            now - ChronoDuration::days(1)
                - TimeDelta::from_std(PURGE_SAFETY_MARGIN).expect("margin")
        );
    }

    #[test]
    fn out_of_range_arithmetic_retains_everything() {
        // A window chrono cannot represent fails closed (retain), never
        // "purge everything".
        let huge = StdDuration::from_secs(u64::from(u32::MAX) * 86_400);
        assert_eq!(purge_cutoff(at(100_000), Some(at(100_000)), huge), None);
    }

    #[tokio::test]
    async fn disabled_window_never_touches_the_pool() {
        // connect_lazy never opens a connection; reaching the database from
        // the disabled path would hang or error, not return `Disabled`.
        let pool = PgPool::connect_lazy("postgres://invalid.invalid:1/disabled").expect("lazy");
        let purger = UsagePingPurger::new(pool, StdDuration::ZERO);
        assert!(!purger.enabled());
        assert!(matches!(
            purger
                .purge_once_at(Utc::now())
                .await
                .expect("disabled pass"),
            UsagePurgeOutcome::Disabled
        ));
    }

    #[test]
    fn metrics_install_share_and_double_install_fails() {
        let registry = Registry::new();
        let metrics = UsageRetentionMetrics::install_into(&registry).expect("install");
        let clone = metrics.clone();
        metrics.observe(7, Some(at(1_700_000_000)));
        assert_eq!(clone.purged_rows_value(), 7);
        assert_eq!(metrics.watermark_value(), 1_700_000_000);
        // No watermark: the counter still accrues, the gauge keeps the last
        // durable bound (there is nothing newer to report).
        clone.observe(3, None);
        assert_eq!(metrics.purged_rows_value(), 10);
        assert_eq!(metrics.watermark_value(), 1_700_000_000);
        assert!(
            UsageRetentionMetrics::install_into(&registry).is_err(),
            "a second install on the same registry reports an error"
        );
    }
}
