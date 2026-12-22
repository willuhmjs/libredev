//! Operational counters for the coordination planes (spec 21 §2.6).
//!
//! Every singleton job reports an outcome through [`CoordinationMetrics`], and
//! the membership tracker reports stale detection and shard rehome. The
//! counters are installed onto the deployment-wide
//! [`crate::middleware::MetricsHandle`] at boot, through its public
//! `registry()` accessor, so the existing `/api/v2/monitoring/metrics` scrape
//! exposes them without the metrics core changing.
//!
//! Spec 21 §2.6 says every coordination section "SHOULD emit a counter for
//! each run outcome" and membership "SHOULD emit" counters for stale
//! detection, shard rehome, and agents disconnected without a reconnect.
//! These are the `should` tier, not the `must` tier: the counters exist to
//! make the failure modes observable, not to gate behavior.

use std::collections::HashMap;

use prometheus::{IntCounter, IntCounterVec, IntGauge, Opts, Registry, Result as PrometheusResult};

use crate::middleware::MetricsHandle;

/// Metric names for the coordination counters. Pinned here so the runbook
/// and the tests scrape the same strings.
pub const METRIC_SINGLETON_RUNS: &str = "libredev_singleton_runs_total";
pub const METRIC_MEMBERSHIP_STALE: &str = "libredev_membership_stale_replicas_total";
pub const METRIC_MEMBERSHIP_REHOMES: &str = "libredev_membership_rehomes_total";
pub const METRIC_MEMBERSHIP_GHOSTS: &str = "libredev_membership_ghost_agents_disconnected_total";
pub const METRIC_MEMBERSHIP_LIVE: &str = "libredev_membership_live_replicas";

/// Outcome label for a singleton run. `skipped` means the advisory lock was
/// held elsewhere and nothing ran (the common case for every replica but the
/// winner); `error` means the job body failed after winning the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingletonOutcome {
    Ran,
    Skipped,
    Error,
}

impl SingletonOutcome {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ran => "ran",
            Self::Skipped => "skipped",
            Self::Error => "error",
        }
    }
}

/// What a coordination job reports after each attempt. Jobs that run behind
/// [`libredev_db::try_acquire_singleton`] map the lock result to an outcome
/// and call [`CoordinationTelemetry::record_singleton`]; the membership
/// loop additionally reports its reap tallies through the `note_*` hooks.
pub trait CoordinationTelemetry: Send + Sync + 'static {
    fn record_singleton(&self, section: &str, outcome: SingletonOutcome);

    /// Replicas the last reap marked dead.
    fn note_stale_replicas(&self, _count: u64) {}

    /// Shards rehomed because their owner's replica departed.
    fn note_rehomes(&self, _count: u64) {}

    /// Agents closed out by a reap (ghost connections).
    fn note_ghosts_disconnected(&self, _count: u64) {}

    /// Size of the current live replica view.
    fn note_live_replicas(&self, _count: i64) {}
}

/// Telemetry for a deployment running without the metrics handle wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopCoordinationTelemetry;

impl CoordinationTelemetry for NoopCoordinationTelemetry {
    fn record_singleton(&self, _section: &str, _outcome: SingletonOutcome) {}
}

/// The installed coordination counters. Cheap to clone; every clone updates
/// the same shared values registered on the scraped registry.
#[derive(Clone)]
pub struct CoordinationMetrics {
    runs: IntCounterVec,
    stale_replicas: IntCounter,
    rehomed_shards: IntCounter,
    ghosts_disconnected: IntCounter,
    live_replicas: IntGauge,
}

impl std::fmt::Debug for CoordinationMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinationMetrics")
            .finish_non_exhaustive()
    }
}

impl CoordinationMetrics {
    /// Build the counters and register them on the deployment-wide handle.
    /// Called from the server boot sequence (see `scheduler/HANDOFFS.md`).
    ///
    /// A second install against the same registry returns an error rather
    /// than double-registering, so boot wiring mistakes are visible instead
    /// of silently splitting counts.
    pub fn install(handle: &MetricsHandle) -> PrometheusResult<Self> {
        Self::install_into(handle.registry())
    }

    /// The same installation against an explicit registry. Exposed so tests
    /// can scrape a private [`prometheus::Registry`] instead of racing for
    /// the global one.
    pub fn install_into(registry: &Registry) -> PrometheusResult<Self> {
        let runs = IntCounterVec::new(
            Opts::new(
                METRIC_SINGLETON_RUNS,
                "Singleton coordination runs by section and outcome",
            ),
            &["section", "outcome"],
        )?;
        let stale_replicas = IntCounter::with_opts(Opts::new(
            METRIC_MEMBERSHIP_STALE,
            "Replicas marked dead by heartbeat expiry",
        ))?;
        let rehomed_shards = IntCounter::with_opts(Opts::new(
            METRIC_MEMBERSHIP_REHOMES,
            "Mesh shards rehomed after a replica departed",
        ))?;
        let ghosts_disconnected = IntCounter::with_opts(Opts::new(
            METRIC_MEMBERSHIP_GHOSTS,
            "Agents disconnected because their owning replica died (ghost agents)",
        ))?;
        let live_replicas = IntGauge::with_opts(Opts::new(
            METRIC_MEMBERSHIP_LIVE,
            "Server replicas currently considered live",
        ))?;

        // Cloning a prometheus collector shares its backing atomics, so the
        // handle kept here and the collector registered on the scrape path
        // always agree.
        registry.register(Box::new(runs.clone()))?;
        registry.register(Box::new(stale_replicas.clone()))?;
        registry.register(Box::new(rehomed_shards.clone()))?;
        registry.register(Box::new(ghosts_disconnected.clone()))?;
        registry.register(Box::new(live_replicas.clone()))?;

        Ok(Self {
            runs,
            stale_replicas,
            rehomed_shards,
            ghosts_disconnected,
            live_replicas,
        })
    }

    fn run_counter(&self, section: &str, outcome: SingletonOutcome) -> IntCounter {
        self.runs.with_label_values(&[section, outcome.as_str()])
    }

    /// Current value of one singleton-runs series. `0` before the first run
    /// for that pair (the vector creates the counter on first touch).
    #[must_use]
    pub fn counter_value(&self, section: &str, outcome: SingletonOutcome) -> u64 {
        self.run_counter(section, outcome).get()
    }

    pub fn inc_stale_replicas(&self, n: u64) {
        self.stale_replicas.inc_by(n);
    }

    pub fn inc_rehomed_shards(&self, n: u64) {
        self.rehomed_shards.inc_by(n);
    }

    pub fn set_live_replicas(&self, n: u64) {
        self.live_replicas.set(i64::try_from(n).unwrap_or(i64::MAX));
    }

    pub fn inc_ghosts_disconnected(&self, agents: u64) {
        self.ghosts_disconnected.inc_by(agents);
    }

    /// Current counter values. Exposed for health glue and tests; the scrape
    /// path reads the same registered collectors.
    #[must_use]
    pub fn stale_replicas_value(&self) -> u64 {
        self.stale_replicas.get()
    }

    #[must_use]
    pub fn rehomed_shards_value(&self) -> u64 {
        self.rehomed_shards.get()
    }

    #[must_use]
    pub fn ghosts_disconnected_value(&self) -> u64 {
        self.ghosts_disconnected.get()
    }

    #[must_use]
    pub fn live_replicas_value(&self) -> i64 {
        self.live_replicas.get()
    }
}

impl CoordinationTelemetry for CoordinationMetrics {
    fn record_singleton(&self, section: &str, outcome: SingletonOutcome) {
        self.run_counter(section, outcome).inc();
    }

    fn note_stale_replicas(&self, count: u64) {
        self.inc_stale_replicas(count);
    }

    fn note_rehomes(&self, count: u64) {
        self.inc_rehomed_shards(count);
    }

    fn note_ghosts_disconnected(&self, count: u64) {
        self.inc_ghosts_disconnected(count);
    }

    fn note_live_replicas(&self, count: i64) {
        self.live_replicas.set(count);
    }
}

/// Telemetry target that forwards to a [`CoordinationMetrics`] when one is
/// installed and to nothing otherwise, so job wiring takes one argument.
#[derive(Clone, Default)]
pub struct OptionalCoordinationTelemetry(pub Option<CoordinationMetrics>);

impl std::fmt::Debug for OptionalCoordinationTelemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OptionalCoordinationTelemetry")
            .field(&self.0.as_ref().map(|_| ".."))
            .finish()
    }
}

impl CoordinationTelemetry for OptionalCoordinationTelemetry {
    fn record_singleton(&self, section: &str, outcome: SingletonOutcome) {
        if let Some(metrics) = &self.0 {
            metrics.record_singleton(section, outcome);
        }
    }
}

/// Aggregate outcome map for job loops that want `HashMap<section, (ran,
/// skipped, errored)>` style summaries in logs. Small helper; not on the
/// hot path.
pub fn outcome_totals(
    outcomes: impl Iterator<Item = (String, SingletonOutcome)>,
) -> HashMap<String, [u64; 3]> {
    let mut totals: HashMap<String, [u64; 3]> = HashMap::new();
    for (section, outcome) in outcomes {
        let slot = totals.entry(section).or_insert([0; 3]);
        match outcome {
            SingletonOutcome::Ran => slot[0] += 1,
            SingletonOutcome::Skipped => slot[1] += 1,
            SingletonOutcome::Error => slot[2] += 1,
        }
    }
    totals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counters_install_and_record() {
        let registry = Registry::new();
        let metrics = CoordinationMetrics::install_into(&registry).expect("install");
        assert_eq!(
            metrics.counter_value("usage_rollup", SingletonOutcome::Ran),
            0
        );
        metrics.record_singleton("usage_rollup", SingletonOutcome::Ran);
        metrics.record_singleton("usage_rollup", SingletonOutcome::Ran);
        metrics.record_singleton("usage_rollup", SingletonOutcome::Skipped);
        metrics.record_singleton("membership_reap", SingletonOutcome::Error);
        assert_eq!(
            metrics.counter_value("usage_rollup", SingletonOutcome::Ran),
            2
        );
        assert_eq!(
            metrics.counter_value("usage_rollup", SingletonOutcome::Skipped),
            1
        );
        assert_eq!(
            metrics.counter_value("membership_reap", SingletonOutcome::Error),
            1
        );
        // Untouched pairs read as zero rather than panicking.
        assert_eq!(
            metrics.counter_value("usage_rollup", SingletonOutcome::Error),
            0
        );
    }

    #[tokio::test]
    async fn clones_share_the_backing_values() {
        let registry = Registry::new();
        let metrics = CoordinationMetrics::install_into(&registry).expect("install");
        let clone = metrics.clone();
        metrics.inc_stale_replicas(3);
        clone.inc_rehomed_shards(2);
        clone.set_live_replicas(4);
        clone.inc_ghosts_disconnected(7);
        // Both handles see the shared backing atomics.
        assert_eq!(metrics.stale_replicas_value(), 3);
        assert_eq!(metrics.rehomed_shards_value(), 2);
        assert_eq!(clone.stale_replicas_value(), 3);
        assert_eq!(metrics.ghosts_disconnected_value(), 7);
        assert_eq!(metrics.live_replicas_value(), 4);
    }

    #[tokio::test]
    async fn double_install_is_an_error_not_a_panic() {
        let registry = Registry::new();
        let _first = CoordinationMetrics::install_into(&registry).expect("first install");
        assert!(
            CoordinationMetrics::install_into(&registry).is_err(),
            "a second install on the same registry reports an error so boot \
             wiring cannot silently double-register"
        );
    }

    #[test]
    fn outcome_totals_buckets_by_section() {
        let totals = outcome_totals(
            vec![
                ("a".to_string(), SingletonOutcome::Ran),
                ("a".to_string(), SingletonOutcome::Skipped),
                ("b".to_string(), SingletonOutcome::Error),
            ]
            .into_iter(),
        );
        assert_eq!(totals["a"], [1, 1, 0]);
        assert_eq!(totals["b"], [0, 0, 1]);
    }
}
