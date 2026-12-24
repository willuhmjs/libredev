//! Singleton, bounded historical agent-log retention (the agents lane's
//! cleanup half; the append path lives in [`super::logs`]).
//!
//! `workspace_agent_logs` grows unconditionally: `logs_overflowed` only
//! *tells an agent* to stop enqueueing (see [`super::store::agent_log_bytes`]
//! — the per-agent overflow basis), it never removes anything, and fleet
//! history from superseded builds stays on disk forever. This module adds
//! the explicitly opt-in, HA-coordinated counterpart: every replica ticks,
//! [`libredev_db::coord`] elects exactly one worker per interval behind
//! [`LockSection::AgentLogRetention`] (the audit/firewall retention
//! pattern), and the winner deletes at most one bounded batch of old rows
//! belonging to old disconnected agents.
//!
//! # Preservation contract (what can never be deleted)
//!
//! - **Recent logs.** Only rows with `created_at <= now - window` are
//!   candidates, evaluated in the delete statement itself.
//! - **Live agents.** An agent that is connected right now (`disconnected_at`
//!   is `NULL` — every `hello`/`heartbeat` clears it) is never a candidate,
//!   regardless of window. A connected agent's logs cannot be older than the
//!   cutoff in practice, and its build is by definition its workspace's
//!   latest build; both rules independently protect it.
//! - **The workspace's latest build.** An agent's build resolves through the
//!   existing agent → resource → job → build relationship
//!   ([`super::store::AGENT_CONTEXT_SQL`] shape); if that build is the
//!   workspace's newest by `build_number`, the agent's logs stay in full, at
//!   any age. They are the workspace's current troubleshooting material.
//!   Only agents on *superseded* builds of that workspace can lose rows.
//! - **Unresolvable chains.** An agent whose resource/build chain does not
//!   resolve cannot be proven non-latest, so it is never a candidate.
//!
//! # Liveness clocks
//!
//! Connected-then-disconnected agents age from `disconnected_at`.
//! Never-connected agents (`first_connected_at` is `NULL`; they never had a
//! session, though server-owned sources such as devcontainer children may
//! have written rows on their behalf) age from `created_at`, so a build that
//! never came up still eventually drains its troubleshooting rows — once a
//! *newer* build exists for the workspace, which the latest-build rule
//! guarantees.
//!
//! # Independence from the overflow signal
//!
//! This sweep reads no byte totals and writes no flags; the append-path
//! `logs_overflowed` computation reads no retention state. The per-agent
//! overflow basis is live storage (it may shrink as a side effect of a
//! committed fleet cleanup, which is honest bookkeeping, not coupling); the
//! fleet decision to delete is age + supersession + liveness only. A tiny
//! old row on a superseded build purges; a huge latest-build log never does.
//!
//! # Metrics
//!
//! [`AgentLogRetentionMetrics`] exposes purged rows, scanned candidates, and
//! the observed retention edge (cutoff gauge); singleton wins/skips/errors
//! ride the shared [`CoordinationTelemetry`] section counter.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, TimeDelta, Utc};
use libredev_db::coord::{self, LockSection};
use prometheus::{IntCounter, IntGauge, Opts, Registry, Result as PrometheusResult};
use sqlx::PgPool;

use crate::ApiError;
use crate::agents::store;
use crate::middleware::MetricsHandle;
use crate::scheduler::coordination::{
    CoordinationTelemetry, NoopCoordinationTelemetry, SingletonOutcome,
};

/// Default purge cadence; mirrors the boot lane's audit-retention interval
/// so fleet cleanup rides the maintenance rhythm, not the API rhythm.
pub const DEFAULT_TICK: StdDuration = StdDuration::from_secs(600);

/// Upper bound on candidate agents examined in one pass.
pub const DEFAULT_AGENT_BATCH: i64 = 50;

/// Upper bound on log rows deleted in one pass.
pub const DEFAULT_ROW_BATCH: i64 = 1_000;

/// Metric names for the agent-log purge. Pinned here so the runbook and the
/// tests scrape the same strings.
pub const METRIC_AGENT_LOG_ROWS_PURGED: &str = "libredev_agent_log_rows_purged_total";
pub const METRIC_AGENT_LOG_AGENTS_SCANNED: &str = "libredev_agent_log_candidate_agents_total";
pub const METRIC_AGENT_LOG_RETENTION_CUTOFF: &str = "libredev_agent_log_retention_cutoff_seconds";

/// Result of one retention attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentLogPurgeOutcome {
    /// `retention.agent_logs` is zero; no lock or delete was needed.
    Disabled,
    /// Another replica holds the retention election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(AgentLogPurgeReport),
}

/// Work done by one bounded pass. Counts only — no agent identities, no log
/// content (the sweep's projection surface stays content-free).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgentLogPurgeReport {
    /// Candidate agents this pass examined (bounded by the agent batch).
    pub agents_scanned: u64,
    /// `workspace_agent_logs` rows deleted (bounded by the row batch).
    pub rows_purged: u64,
}

/// Compute this pass's retention edge: rows stamped at or before it are old
/// enough to die *if* their agent is an eligible candidate. Fails closed on
/// durations chrono cannot represent (retain everything), mirroring the
/// firewall sweep's out-of-range refusal.
///
/// # Errors
///
/// Returns an internal error when `window` is zero (the sweep must be
/// disabled then and never reach here) or outside chrono's range.
pub fn retention_cutoff(
    now: DateTime<Utc>,
    window: StdDuration,
) -> Result<DateTime<Utc>, ApiError> {
    if window.is_zero() {
        return Err(ApiError::from(libredev_common::Error::internal(
            "agent-log retention window must be positive",
        )));
    }
    let window = TimeDelta::from_std(window).map_err(|_| {
        ApiError::from(libredev_common::Error::internal(
            "agent-log retention duration is too large",
        ))
    })?;
    now.checked_sub_signed(window).ok_or_else(|| {
        ApiError::from(libredev_common::Error::internal(
            "agent-log retention cutoff is outside the supported timestamp range",
        ))
    })
}

/// Run one bounded pass inside an already-open transaction: scan at most
/// `agent_batch` superseded-build candidates aged out on their liveness
/// clock, then delete at most `row_batch` of their rows older than
/// `cutoff`. Public within the crate so tests drive the stages
/// deterministically inside a rollback transaction; production entry is
/// [`AgentLogPurger::purge_once`].
///
/// # Errors
///
/// Returns a store error for a non-positive batch bound or a database
/// failure.
pub async fn purge_expired_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    cutoff: DateTime<Utc>,
    agent_batch: i64,
    row_batch: i64,
) -> Result<AgentLogPurgeReport, ApiError> {
    if agent_batch <= 0 || row_batch <= 0 {
        return Err(ApiError::from(libredev_common::Error::internal(
            "agent-log retention batch bounds must be positive",
        )));
    }
    let candidates = store::retention_candidate_agents_tx(tx, cutoff, agent_batch).await?;
    let rows_purged = store::purge_agent_logs_tx(tx, &candidates, cutoff, row_batch).await?;
    Ok(AgentLogPurgeReport {
        agents_scanned: u64::try_from(candidates.len()).unwrap_or(u64::MAX),
        rows_purged,
    })
}

/// Periodic historical agent-log retention worker.
///
/// Deliberately `Debug`-free: it holds the pool (URL material) and the
/// sweep's only outward projection is [`AgentLogPurgeReport`] counts.
pub struct AgentLogPurger {
    db: PgPool,
    window: StdDuration,
    agent_batch: i64,
    row_batch: i64,
    telemetry: Arc<dyn CoordinationTelemetry>,
    metrics: Option<AgentLogRetentionMetrics>,
}

impl AgentLogPurger {
    /// Build with a retention window (`StdDuration::ZERO` disables every
    /// pass before the election is taken) and the default batch bounds.
    #[must_use]
    pub fn new(db: PgPool, window: StdDuration) -> Self {
        Self {
            db,
            window,
            agent_batch: DEFAULT_AGENT_BATCH,
            row_batch: DEFAULT_ROW_BATCH,
            telemetry: Arc::new(NoopCoordinationTelemetry),
            metrics: None,
        }
    }

    /// Override the candidate-agent bound (useful for tests and operators
    /// with a smaller maintenance window).
    #[must_use]
    pub const fn with_agent_batch(mut self, agent_batch: i64) -> Self {
        self.agent_batch = agent_batch;
        self
    }

    /// Override the per-pass row bound.
    #[must_use]
    pub const fn with_row_batch(mut self, row_batch: i64) -> Self {
        self.row_batch = row_batch;
        self
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<dyn CoordinationTelemetry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: AgentLogRetentionMetrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Whether the sweep is enabled — the opt-in window alone decides; no
    /// other retention setting implies it.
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
        &self.db
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures. A failed pass rolls
    /// back its election transaction — deletes included — and can be retried
    /// on the next tick.
    pub async fn purge_once(&self) -> Result<AgentLogPurgeOutcome, ApiError> {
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
    ) -> Result<AgentLogPurgeOutcome, ApiError> {
        if !self.enabled() {
            return Ok(AgentLogPurgeOutcome::Disabled);
        }
        let cutoff = retention_cutoff(now, self.window)?;
        let section = LockSection::AgentLogRetention;
        let section_name = section.name();
        let Some(mut guard) = coord::acquire(&self.db, section)
            .await
            .map_err(|error| store::internal(error))?
        else {
            self.telemetry
                .record_singleton(&section_name, SingletonOutcome::Skipped);
            return Ok(AgentLogPurgeOutcome::Locked);
        };
        match self.purge_guarded(&mut guard, cutoff).await {
            Ok(report) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Ran);
                if let Some(metrics) = &self.metrics {
                    metrics.observe(report, cutoff);
                }
                Ok(AgentLogPurgeOutcome::Ran(report))
            }
            Err(error) => {
                self.telemetry
                    .record_singleton(&section_name, SingletonOutcome::Error);
                Err(error)
            }
        }
    }

    /// The guarded body: scan and delete commit (or roll back) as one unit
    /// with the election lock.
    async fn purge_guarded(
        &self,
        guard: &mut coord::Guard<'_>,
        cutoff: DateTime<Utc>,
    ) -> Result<AgentLogPurgeReport, ApiError> {
        let report = purge_expired_tx(guard.tx(), cutoff, self.agent_batch, self.row_batch).await?;
        guard
            .commit()
            .await
            .map_err(|error| store::internal(error))?;
        Ok(report)
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted and
    /// should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.purge_once().await {
                    Ok(AgentLogPurgeOutcome::Ran(report)) if report.rows_purged > 0 => {
                        tracing::debug!(
                            agents_scanned = report.agents_scanned,
                            rows_purged = report.rows_purged,
                            "agent-log retention sweep purged rows"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(error = ?error, "agent-log retention sweep failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}

/// The installed agent-log purge counters. Cheap to clone; every clone
/// updates the same shared values registered on the scraped registry.
#[derive(Clone)]
pub struct AgentLogRetentionMetrics {
    rows_purged: IntCounter,
    agents_scanned: IntCounter,
    cutoff: IntGauge,
}

impl std::fmt::Debug for AgentLogRetentionMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentLogRetentionMetrics")
            .finish_non_exhaustive()
    }
}

impl AgentLogRetentionMetrics {
    /// Build the counters and register them on the deployment-wide handle
    /// (boot wiring; see this lane's report for the handoff). A second
    /// install against the same registry errors rather than double-register.
    pub fn install(handle: &MetricsHandle) -> PrometheusResult<Self> {
        Self::install_into(handle.registry())
    }

    /// The same installation against an explicit registry, so tests scrape a
    /// private [`prometheus::Registry`] instead of racing for the global one.
    pub fn install_into(registry: &Registry) -> PrometheusResult<Self> {
        let rows_purged = IntCounter::with_opts(Opts::new(
            METRIC_AGENT_LOG_ROWS_PURGED,
            "workspace_agent_logs rows deleted by the agent-log retention sweep",
        ))?;
        let agents_scanned = IntCounter::with_opts(Opts::new(
            METRIC_AGENT_LOG_AGENTS_SCANNED,
            "Superseded-build candidate agents examined by the agent-log retention sweep",
        ))?;
        let cutoff = IntGauge::with_opts(Opts::new(
            METRIC_AGENT_LOG_RETENTION_CUTOFF,
            "Unix seconds of the retention edge observed by the last agent-log purge pass",
        ))?;
        // Cloning a prometheus collector shares its backing atomics.
        registry.register(Box::new(rows_purged.clone()))?;
        registry.register(Box::new(agents_scanned.clone()))?;
        registry.register(Box::new(cutoff.clone()))?;
        Ok(Self {
            rows_purged,
            agents_scanned,
            cutoff,
        })
    }

    /// Record one committed pass.
    pub fn observe(&self, report: AgentLogPurgeReport, cutoff: DateTime<Utc>) {
        self.rows_purged.inc_by(report.rows_purged);
        self.agents_scanned.inc_by(report.agents_scanned);
        self.cutoff.set(cutoff.timestamp());
    }

    #[must_use]
    pub fn rows_purged_value(&self) -> u64 {
        self.rows_purged.get()
    }

    #[must_use]
    pub fn agents_scanned_value(&self) -> u64 {
        self.agents_scanned.get()
    }

    #[must_use]
    pub fn cutoff_value(&self) -> i64 {
        self.cutoff.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(seconds, 0).expect("fixed clock")
    }

    #[test]
    fn cutoff_subtracts_the_window() {
        let cutoff =
            retention_cutoff(at(100_000), StdDuration::from_secs(3_600)).expect("one-hour window");
        assert_eq!(cutoff, at(96_400));
    }

    #[test]
    fn zero_and_out_of_range_windows_fail_closed() {
        retention_cutoff(at(100_000), StdDuration::ZERO).expect_err("zero never reaches cutoff");
        let huge = StdDuration::from_secs(u64::from(u32::MAX) * 86_400);
        retention_cutoff(at(100_000), huge).expect_err("unrepresentable window retains everything");
    }

    #[tokio::test]
    async fn disabled_window_never_touches_the_pool() {
        // connect_lazy never opens a connection; reaching the database from
        // the disabled path would hang or error, not return `Disabled`.
        let pool = PgPool::connect_lazy("postgres://invalid.invalid:1/disabled").expect("lazy");
        let purger = AgentLogPurger::new(pool, StdDuration::ZERO);
        assert!(!purger.enabled());
        assert!(matches!(
            purger
                .purge_once_at(Utc::now())
                .await
                .expect("disabled pass"),
            AgentLogPurgeOutcome::Disabled
        ));
    }

    #[tokio::test]
    async fn enabled_sweep_is_age_driven_not_byte_driven() {
        // The overflow basis is a byte cap; the purger's enablement and
        // cutoff never consult bytes: the window alone gates the pass and
        // the cutoff is pure clock arithmetic.
        let pool = PgPool::connect_lazy("postgres://invalid.invalid:1/disabled").expect("lazy");
        let purger = AgentLogPurger::new(pool, StdDuration::from_secs(86_400));
        assert!(purger.enabled());
        assert_eq!(purger.window(), StdDuration::from_secs(86_400));
        let cutoff = retention_cutoff(at(200_000), purger.window()).expect("one-day window");
        assert_eq!(cutoff, at(113_600));
    }

    #[test]
    fn metrics_install_share_and_double_install_fails() {
        let registry = Registry::new();
        let metrics = AgentLogRetentionMetrics::install_into(&registry).expect("install");
        let clone = metrics.clone();
        metrics.observe(
            AgentLogPurgeReport {
                agents_scanned: 3,
                rows_purged: 12,
            },
            at(1_700_000_000),
        );
        assert_eq!(clone.rows_purged_value(), 12);
        assert_eq!(metrics.agents_scanned_value(), 3);
        assert_eq!(metrics.cutoff_value(), 1_700_000_000);
        assert!(
            AgentLogRetentionMetrics::install_into(&registry).is_err(),
            "a second install on the same registry reports an error"
        );
    }
}
