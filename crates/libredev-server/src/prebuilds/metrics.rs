//! Prometheus collectors for the prebuild pool lane.
//!
//! Independent of the HTTP metrics middleware: this collector is installed
//! into the server's shared [`Registry`] (the same one `Metrics::registry()`
//! exposes to the ops listener, boot lane wires it), so the prebuild
//! families export from `GET :9121/metrics` next to the HTTP and process
//! families without any scrape-time database query.
//!
//! Two collection paths, one cache:
//!
//! - **Counters** ([`PENDING`] events and direct [`PrebuildMetrics::observe_event`]
//!   calls) only ever move on durable facts. The reconciler accumulates a
//!   [`PendingEvents`] tally *inside* the sweep transaction and flushes it
//!   once, after `tx.commit()` succeeded — a rolled-back tick applies
//!   nothing (the flush consumes the tally, so double-application is not
//!   expressible through the API). Claim commits use [`EventKind::Claimed`]
//!   / [`EventKind::Replacement`] the same way (claim lane wiring is a
//!   documented handoff; this module only owns the sink).
//! - **Gauges** are a snapshot installed by the reconciler after each
//!   committed sweep ([`PrebuildMetrics::record_snapshot`]) from data the
//!   sweep already read (pool targets, member states, the pause key). The
//!   snapshot is *replace-all*: every pool gauge vec is reset before the
//!   fresh rows are set, so a deleted pool's series disappears on the next
//!   tick and the exported set always equals the last observed fleet, never
//!   a union of history. Scrapes read only these in-memory values.
//!
//! Bounds (this is a metrics path, not a query path):
//!
//! - At most [`MAX_SNAPSHOT_POOLS`] pools are exported per snapshot; pools
//!   past the cap (sweep order is by id, so the excess is deterministic)
//!   are dropped with a warning.
//! - The counter family caps its distinct `(organization, template, preset)`
//!   label sets at install time (default [`DEFAULT_EVENT_LABEL_SET_LIMIT`]).
//!   Once full, events for new sets fold onto a single overflow label set
//!   (organization/template/preset = `overflow`) so totals per kind stay
//!   exact while series count stays bounded.
//! - Snapshot freshness is exported as
//!   [`LAST_UPDATE_TIMESTAMP`] (unix seconds of the last install); staleness
//!   is `time() - libredev_prebuild_metrics_last_update_timestamp_seconds`
//!   on the Prometheus side, [`PrebuildMetrics::snapshot_age`] in-process.
//!   A paused or lock-deferring sweep keeps the previous snapshot (the fleet
//!   was not observed, so its state must not be erased); the paused gauge
//!   moves independently via [`PrebuildMetrics::set_reconciliation_paused`].
//!
//! Labels are stable entity ids (UUID text), never display names: a renamed
//! template or preset must not fork a pool's series history.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prometheus::{Histogram, HistogramOpts, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry};
use uuid::Uuid;

/// Member create/claim/replacement outcome counter, labeled by pool
/// (`organization`, `template`, `preset`) and `kind`. One increment per
/// durable fact: sweep-committed creates and counted failures, claim-commit
/// consumption and refill obligations.
pub const EVENTS_TOTAL: &str = "libredev_prebuild_events_total";
/// Desired ready members per pool, as the reconciler last decided (0 for
/// out-of-window, frozen, or validation-failed pools).
pub const POOL_DESIRED: &str = "libredev_prebuild_pool_desired";
/// Live members per pool (`building` + `ready`), post-mutation view of the
/// last committed sweep.
pub const POOL_RUNNING: &str = "libredev_prebuild_pool_running";
/// Claim-eligible members per pool (`ready`), post-mutation view of the
/// last committed sweep.
pub const POOL_ELIGIBLE: &str = "libredev_prebuild_pool_eligible";
/// 1 while the pool sits in `hard_limited` health (failure limit reached;
/// creates frozen until an admin writes the pool).
pub const POOL_HARD_LIMITED: &str = "libredev_prebuild_pool_hard_limited";
/// 1 while the pool sits in `validation_failed` health (no buildable active
/// version, missing preset, or invalid stored schedule zone).
pub const POOL_VALIDATION_FAILED: &str = "libredev_prebuild_pool_validation_failed";
/// Unix seconds of each pool row's `updated_at` as the snapshot observed it:
/// how recently the pool was last written or reconciled into a new state.
pub const POOL_LAST_UPDATED: &str = "libredev_prebuild_pool_last_updated_seconds";
/// Deployment-wide reconciliation pause (`settings` key
/// `prebuilds.reconciliation_paused`), as observed by the last sweep that
/// acquired the lock. 1 = the reconciler is standing down.
pub const RECONCILIATION_PAUSED: &str = "libredev_prebuild_reconciliation_paused";
/// Unix seconds of the last snapshot install: subtract from `time()` to
/// detect a stalled reconciler (snapshot keeps last values, freshness must
/// not).
pub const LAST_UPDATE_TIMESTAMP: &str = "libredev_prebuild_metrics_last_update_timestamp_seconds";
/// End-to-end duration of one sweep transaction (lock acquisition through
/// commit), observed once per executed sweep.
pub const RECONCILE_DURATION: &str = "libredev_prebuild_reconcile_duration_seconds";

/// Fold target for counter events arriving after the label-set cap is full.
/// Distinct from every UUID, so an overflow fold can never collide with a
/// real pool's series.
pub const OVERFLOW_LABEL: &str = "overflow";

/// Upper bound on pools exported per snapshot (see module docs).
pub const MAX_SNAPSHOT_POOLS: usize = 256;

/// Default cap on distinct pool label sets accepted by the event counter.
pub const DEFAULT_EVENT_LABEL_SET_LIMIT: usize = 1024;

/// Sweep duration buckets, seconds: sweeps are serialized behind one
/// advisory-lock transaction, 10 ms..120 s covers healthy through stuck.
const DURATION_BUCKETS: &[f64] = &[
    0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0,
];

/// Registration failure for the prebuild collectors, e.g. two boots
/// installing into the same registry.
#[derive(Debug, thiserror::Error)]
#[error("prebuild metrics already registered in this registry: {0}")]
pub struct PrebuildMetricsError(prometheus::Error);

/// Durable pool-lane facts the event counter counts. The reconciler emits
/// [`EventKind::Created`] and [`EventKind::Failed`] after a committed sweep;
/// the claim lane emits [`EventKind::Claimed`] and
/// [`EventKind::Replacement`] after a committed claim (wiring handoff — see
/// the lane report; this module owns only the sink and semantics):
///
/// - `claimed`: one member transferred to a user by a committed claim.
/// - `replacement`: one committed claim that left the pool below its
///   desired count and therefore created a refill obligation (the pool must
///   create one member to return to `min_ready`). A claim against a pool
///   already over desired (out-of-window drain, `min_ready` lowered) is
///   `claimed` only, with no `replacement`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// Member created by a committed sweep (savepoint released, build
    /// enqueued on the sweep transaction).
    Created,
    /// Build failure counted into a pool's linear backoff (failed member
    /// build or enqueue-level create failure) on a committed sweep.
    Failed,
    /// Member consumed by a committed claim transaction.
    Claimed,
    /// Refill obligation created by a committed claim.
    Replacement,
}

impl EventKind {
    /// Stable `kind` label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Failed => "failed",
            Self::Claimed => "claimed",
            Self::Replacement => "replacement",
        }
    }
}

/// The pool a metric belongs to. Ids (UUID text), never names: stable under
/// renames and bounded by the live pool set. The pool key `(template,
/// preset)` is unique among live pools; the organization rides along so
/// dashboards can group without a join.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PoolLabels {
    /// Pool's organization id.
    pub organization: Uuid,
    /// Pool's template id.
    pub template: Uuid,
    /// Pool's preset id (pins the template version the pool builds).
    pub preset: Uuid,
}

impl PoolLabels {
    /// Label values in label-name order (`organization`, `template`,
    /// `preset`).
    fn values(&self) -> [String; 3] {
        [
            self.organization.to_string(),
            self.template.to_string(),
            self.preset.to_string(),
        ]
    }
}

/// One pool row of a gauge snapshot: everything the last committed sweep
/// observed or decided for that pool. Built by the reconciler from the data
/// it already read (no extra queries); the collector only renders it.
#[derive(Clone, Debug)]
pub struct PoolGaugeSample {
    /// Which pool.
    pub labels: PoolLabels,
    /// Desired ready count this tick (schedule-window gated; 0 for frozen
    /// pools).
    pub desired: i64,
    /// Live members after the sweep's mutations (`building` + `ready`,
    /// including members created this tick).
    pub running: i64,
    /// Claim-eligible members after the sweep's mutations (`ready`).
    pub eligible: i64,
    /// Pool health was `hard_limited` at sweep end.
    pub hard_limited: bool,
    /// Pool health was `validation_failed` at sweep end.
    pub validation_failed: bool,
    /// The pool row's `updated_at` as loaded this tick.
    pub updated_at: SystemTime,
}

/// Counter increments accumulated by one sweep transaction, applied exactly
/// once when (and only when) the transaction commits. [`PrebuildMetrics`]
/// consumes it by value, so neither double-flush nor post-commit re-flush
/// is expressible.
#[derive(Clone, Debug, Default)]
pub struct PendingEvents {
    entries: Vec<(PoolLabels, EventKind, u64)>,
}

impl PendingEvents {
    /// Charge `count` events of `kind` to one pool. Zero counts are dropped
    /// (an idle tick leaves the tally empty).
    pub fn add(&mut self, labels: PoolLabels, kind: EventKind, count: u64) {
        if count > 0 {
            self.entries.push((labels, kind, count));
        }
    }

    /// Nothing pending (nothing to apply; an idle sweep's flush is free).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The prebuild collector family. Install once per process (boot lane
/// handoff), share behind an [`std::sync::Arc`].
pub struct PrebuildMetrics {
    events: IntCounterVec,
    desired: IntGaugeVec,
    running: IntGaugeVec,
    eligible: IntGaugeVec,
    hard_limited: IntGaugeVec,
    validation_failed: IntGaugeVec,
    last_updated: IntGaugeVec,
    paused: IntGauge,
    last_update: IntGauge,
    duration: Histogram,
    /// `(organization, template, preset)` sets the event counter has opened
    /// series for; the cardinality bound, checked under a plain std lock
    /// held across a map insert only (no await inside).
    known_event_labels: Mutex<HashSet<[String; 3]>>,
    event_label_set_limit: usize,
    /// Warn-once latch for the overflow fold (see [`Self::event_identity`]).
    overflow_folded: std::sync::atomic::AtomicBool,
    /// When the current gauge snapshot was installed; `None` before the
    /// first sweep committed anything.
    snapshot_refreshed_at: Mutex<Option<SystemTime>>,
}

impl PrebuildMetrics {
    /// Register the prebuild collectors in `registry` with the default
    /// event-label cap. Fails only when a collector of the same name is
    /// already registered, which means another install owns the series.
    ///
    /// # Errors
    ///
    /// [`PrebuildMetricsError`] when any collector name is already taken.
    pub fn install(registry: &Registry) -> Result<Self, PrebuildMetricsError> {
        Self::install_with_event_label_limit(registry, DEFAULT_EVENT_LABEL_SET_LIMIT)
    }

    /// Install with an explicit event-label-set cap (tests and deployments
    /// with unusual pool churn). Gauge snapshots always reset per refresh,
    /// so this cap only bounds the monotonic counter vec.
    ///
    /// # Errors
    ///
    /// [`PrebuildMetricsError`] when any collector name is already taken.
    pub fn install_with_event_label_limit(
        registry: &Registry,
        event_label_set_limit: usize,
    ) -> Result<Self, PrebuildMetricsError> {
        let events = counter_family(
            EVENTS_TOTAL,
            "Prebuild pool member events by pool and kind (created/failed from committed sweeps, claimed/replacement from committed claims).",
        )?;
        let desired = gauge_pool_vec(
            POOL_DESIRED,
            "Desired ready members per prebuild pool (last committed sweep decision).",
        )?;
        let running = gauge_pool_vec(
            POOL_RUNNING,
            "Live prebuild pool members (building + ready) at last committed sweep.",
        )?;
        let eligible = gauge_pool_vec(
            POOL_ELIGIBLE,
            "Claim-eligible prebuild pool members (ready) at last committed sweep.",
        )?;
        let hard_limited = gauge_pool_vec(
            POOL_HARD_LIMITED,
            "1 while the prebuild pool is hard_limited (failure limit reached).",
        )?;
        let validation_failed = gauge_pool_vec(
            POOL_VALIDATION_FAILED,
            "1 while the prebuild pool is validation_failed (no buildable target version).",
        )?;
        let last_updated = gauge_pool_vec(
            POOL_LAST_UPDATED,
            "Unix seconds of the prebuild pool row's updated_at as last observed by a committed sweep.",
        )?;
        let paused = scalar(
            RECONCILIATION_PAUSED,
            "1 while prebuild reconciliation is globally paused (settings key prebuilds.reconciliation_paused).",
        )?;
        let last_update = scalar(
            LAST_UPDATE_TIMESTAMP,
            "Unix seconds of the last prebuild gauge snapshot install (staleness = time() minus this).",
        )?;
        let duration = Histogram::with_opts(
            HistogramOpts::new(
                RECONCILE_DURATION,
                "Prebuild reconciliation sweep duration (lock acquisition through commit) in seconds.",
            )
            .buckets(DURATION_BUCKETS.to_vec()),
        )
        .map_err(PrebuildMetricsError)?;
        for collector in [
            Box::new(events.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(desired.clone()),
            Box::new(running.clone()),
            Box::new(eligible.clone()),
            Box::new(hard_limited.clone()),
            Box::new(validation_failed.clone()),
            Box::new(last_updated.clone()),
            Box::new(paused.clone()),
            Box::new(last_update.clone()),
            Box::new(duration.clone()),
        ] {
            registry.register(collector).map_err(PrebuildMetricsError)?;
        }
        Ok(Self {
            events,
            desired,
            running,
            eligible,
            hard_limited,
            validation_failed,
            last_updated,
            paused,
            last_update,
            duration,
            known_event_labels: Mutex::new(HashSet::new()),
            event_label_set_limit,
            overflow_folded: std::sync::atomic::AtomicBool::new(false),
            snapshot_refreshed_at: Mutex::new(None),
        })
    }

    /// Count one durable event for one pool. Safe at any call rate; the
    /// label-set cap folds excess onto [`OVERFLOW_LABEL`].
    pub fn observe_event(&self, labels: &PoolLabels, kind: EventKind) {
        self.observe_event_n(labels, kind, 1);
    }

    /// Count `count` events at once (sweep tallies).
    pub fn observe_event_n(&self, labels: &PoolLabels, kind: EventKind, count: u64) {
        if count == 0 {
            return;
        }
        let [organization, template, preset] = self.event_identity(labels);
        self.events
            .with_label_values(&[&organization, &template, &preset, kind.as_str()])
            .inc_by(count);
    }

    /// Apply a sweep tally exactly once. Call only after the sweep
    /// transaction committed; consuming the tally by value is the
    /// exactly-once contract (a rolled-back tick simply drops it).
    pub fn record_sweep_events(&self, events: PendingEvents) {
        for (labels, kind, count) in events.entries {
            self.observe_event_n(&labels, kind, count);
        }
    }

    /// Replace the pool gauge snapshot with `samples` (sweep order is by
    /// pool id; the first [`MAX_SNAPSHOT_POOLS`] are exported) and stamp
    /// freshness. Paused/lock-deferring sweeps must NOT call this — keeping
    /// the previous snapshot honest.
    pub fn record_snapshot(&self, samples: &[PoolGaugeSample], paused: bool) {
        self.record_snapshot_at(samples, paused, SystemTime::now());
    }

    /// [`Self::record_snapshot`] with an explicit freshness timestamp (tests
    /// and replay paths).
    pub fn record_snapshot_at(
        &self,
        samples: &[PoolGaugeSample],
        paused: bool,
        refreshed_at: SystemTime,
    ) {
        // Replace-all keeps the exported series set equal to the last
        // observed fleet: pools deleted or soft-deleted since the previous
        // snapshot stop rendering, and cardinality per refresh is bounded by
        // the cap regardless of pool churn between ticks.
        self.desired.reset();
        self.running.reset();
        self.eligible.reset();
        self.hard_limited.reset();
        self.validation_failed.reset();
        self.last_updated.reset();
        if samples.len() > MAX_SNAPSHOT_POOLS {
            tracing::warn!(
                pools = samples.len(),
                exported = MAX_SNAPSHOT_POOLS,
                "prebuild gauge snapshot truncated at the cardinality cap"
            );
        }
        for sample in samples.iter().take(MAX_SNAPSHOT_POOLS) {
            let [organization, template, preset] = sample.labels.values();
            let labels = [organization.as_str(), template.as_str(), preset.as_str()];
            self.desired.with_label_values(&labels).set(sample.desired);
            self.running.with_label_values(&labels).set(sample.running);
            self.eligible
                .with_label_values(&labels)
                .set(sample.eligible);
            self.hard_limited
                .with_label_values(&labels)
                .set(i64::from(sample.hard_limited));
            self.validation_failed
                .with_label_values(&labels)
                .set(i64::from(sample.validation_failed));
            self.last_updated
                .with_label_values(&labels)
                .set(unix_seconds(sample.updated_at));
        }
        self.paused.set(i64::from(paused));
        self.last_update.set(unix_seconds(refreshed_at));
        let mut refreshed = self
            .snapshot_refreshed_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *refreshed = Some(refreshed_at);
    }

    /// Move the pause gauge without touching the pool snapshot: a paused
    /// sweep observed the pause but (deliberately) not the fleet.
    pub fn set_reconciliation_paused(&self, paused: bool) {
        self.paused.set(i64::from(paused));
    }

    /// Observe one executed sweep's duration (called after commit, or after
    /// the early pause return; lock-deferring no-ops are not a duration).
    pub fn observe_reconcile_duration(&self, duration: Duration) {
        self.duration.observe(duration.as_secs_f64());
    }

    /// Age of the currently exported gauge snapshot; `None` until the first
    /// committed sweep installed one.
    #[must_use]
    pub fn snapshot_age(&self) -> Option<Duration> {
        let refreshed = *self
            .snapshot_refreshed_at
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        refreshed?.elapsed().ok()
    }

    /// Resolve a pool's counter label set, opening a new series set on first
    /// use and folding onto [`OVERFLOW_LABEL`] once the cap is full (kind is
    /// kept, so per-kind totals stay exact while series count stays bounded).
    fn event_identity(&self, labels: &PoolLabels) -> [String; 3] {
        let key = labels.values();
        let mut known = self
            .known_event_labels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if known.contains(&key) {
            return key;
        }
        if known.len() >= self.event_label_set_limit {
            // The fold is logged once per install: a cap that keeps filling
            // would otherwise make the log the thing operators watch.
            drop(known);
            if !self
                .overflow_folded
                .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                tracing::warn!(
                    limit = self.event_label_set_limit,
                    "prebuild event counter label cap reached; later pools fold onto the overflow series"
                );
            }
            return [
                OVERFLOW_LABEL.to_owned(),
                OVERFLOW_LABEL.to_owned(),
                OVERFLOW_LABEL.to_owned(),
            ];
        }
        known.insert(key.clone());
        key
    }
}

fn counter_family(name: &str, help: &str) -> Result<IntCounterVec, PrebuildMetricsError> {
    IntCounterVec::new(
        Opts::new(name, help),
        &["organization", "template", "preset", "kind"],
    )
    .map_err(PrebuildMetricsError)
}

fn gauge_pool_vec(name: &str, help: &str) -> Result<IntGaugeVec, PrebuildMetricsError> {
    IntGaugeVec::new(
        Opts::new(name, help),
        &["organization", "template", "preset"],
    )
    .map_err(PrebuildMetricsError)
}

fn scalar(name: &str, help: &str) -> Result<IntGauge, PrebuildMetricsError> {
    IntGauge::with_opts(Opts::new(name, help)).map_err(PrebuildMetricsError)
}

fn unix_seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::TextEncoder;
    use prometheus::proto::MetricType;

    fn pool() -> PoolLabels {
        PoolLabels {
            organization: Uuid::parse_str("11111111-1111-7111-8111-111111111111").unwrap(),
            template: Uuid::parse_str("22222222-2222-7222-8222-222222222222").unwrap(),
            preset: Uuid::parse_str("33333333-3333-7333-8333-333333333333").unwrap(),
        }
    }

    fn other_pool() -> PoolLabels {
        PoolLabels {
            organization: pool().organization,
            template: Uuid::parse_str("44444444-4444-7444-8444-444444444444").unwrap(),
            preset: Uuid::parse_str("55555555-5555-7555-8555-555555555555").unwrap(),
        }
    }

    fn sample(labels: &PoolLabels) -> PoolGaugeSample {
        PoolGaugeSample {
            labels: labels.clone(),
            desired: 3,
            running: 2,
            eligible: 1,
            hard_limited: false,
            validation_failed: false,
            updated_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_765_000_000),
        }
    }

    fn family(registry: &Registry, name: &str) -> Vec<(Vec<(String, String)>, f64)> {
        registry
            .gather()
            .into_iter()
            .find(|family| family.name() == name)
            .map(|family| {
                // The plain proto model fills every value field per Metric
                // (defaults to zero), so the family's declared type picks
                // which accessor is meaningful.
                let field_type = family.get_field_type();
                family
                    .get_metric()
                    .iter()
                    .map(|metric| {
                        let labels = metric
                            .get_label()
                            .iter()
                            .map(|pair| (pair.name().to_owned(), pair.value().to_owned()))
                            .collect();
                        let value = match field_type {
                            MetricType::COUNTER => metric.get_counter().get_value(),
                            MetricType::GAUGE => metric.get_gauge().get_value(),
                            _ => 0.0,
                        };
                        (labels, value)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn install_is_per_registry_and_rejects_double_install() {
        let registry = Registry::new();
        assert!(PrebuildMetrics::install(&registry).is_ok());
        // A second install would double-own the series; the boot lane owns
        // exactly one install.
        assert!(PrebuildMetrics::install(&registry).is_err());
        assert!(PrebuildMetrics::install(&Registry::new()).is_ok());
    }

    #[test]
    fn sweep_tally_applies_once_per_commit_and_never_on_rollback() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        // A sweep tallied two creates and one failure. Rollback path first:
        // the tally is dropped without a flush, and no series opens.
        let mut rolled_back = PendingEvents::default();
        rolled_back.add(pool(), EventKind::Created, 2);
        rolled_back.add(pool(), EventKind::Failed, 1);
        assert!(!rolled_back.is_empty());
        drop(rolled_back);
        assert!(family(&registry, EVENTS_TOTAL).is_empty());
        // Commit path: the flush consumes the tally; values land once.
        let mut committed = PendingEvents::default();
        committed.add(pool(), EventKind::Created, 2);
        committed.add(pool(), EventKind::Failed, 1);
        committed.add(other_pool(), EventKind::Created, 3);
        // Zero counts never open a series.
        committed.add(other_pool(), EventKind::Failed, 0);
        metrics.record_sweep_events(committed);
        let lines = family(&registry, EVENTS_TOTAL);
        assert_eq!(lines.len(), 3, "exactly the non-zero tallies");
        let kind_total = |kind: &str| -> f64 {
            lines
                .iter()
                .filter(|(labels, _)| {
                    labels
                        .iter()
                        .any(|(name, value)| name == "kind" && value == kind)
                })
                .map(|(_, value)| *value)
                .sum()
        };
        assert_eq!(kind_total("created"), 5.0, "2 + 3 creates, one pool each");
        assert_eq!(kind_total("failed"), 1.0);
    }

    #[test]
    fn claim_kinds_render_as_stable_label_values() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        // The claim lane's handoff API: one claim, one refill obligation.
        metrics.observe_event(&pool(), EventKind::Claimed);
        metrics.observe_event(&pool(), EventKind::Replacement);
        let lines = family(&registry, EVENTS_TOTAL);
        assert_eq!(lines.len(), 2);
        for kind in ["claimed", "replacement"] {
            assert!(
                lines.iter().any(|(labels, value)| labels
                    .iter()
                    .any(|(name, v)| name == "kind" && v == kind)
                    && *value == 1.0),
                "missing kind={kind}"
            );
        }
        // Kind strings are the wire contract; they never change spelling.
        assert_eq!(EventKind::Created.as_str(), "created");
        assert_eq!(EventKind::Failed.as_str(), "failed");
        assert_eq!(EventKind::Claimed.as_str(), "claimed");
        assert_eq!(EventKind::Replacement.as_str(), "replacement");
    }

    #[test]
    fn gauge_snapshot_projects_desired_running_eligible_and_flags() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        let mut hard = sample(&pool());
        hard.hard_limited = true;
        hard.desired = 0;
        hard.running = 0;
        hard.eligible = 0;
        let mut broken = sample(&other_pool());
        broken.validation_failed = true;
        let refreshed_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_765_000_100);
        metrics.record_snapshot_at(&[hard, broken], false, refreshed_at);

        let value_at = |name: &str, template: Uuid| {
            family(&registry, name)
                .into_iter()
                .find(|(labels, _)| {
                    labels
                        .iter()
                        .any(|(key, value)| key == "template" && *value == template.to_string())
                })
                .map(|(_, value)| value)
                .expect("pool present")
        };
        assert_eq!(value_at(POOL_DESIRED, pool().template), 0.0);
        assert_eq!(value_at(POOL_RUNNING, pool().template), 0.0);
        assert_eq!(value_at(POOL_ELIGIBLE, pool().template), 0.0);
        assert_eq!(value_at(POOL_HARD_LIMITED, pool().template), 1.0);
        assert_eq!(value_at(POOL_VALIDATION_FAILED, pool().template), 0.0);
        assert_eq!(value_at(POOL_DESIRED, other_pool().template), 3.0);
        assert_eq!(value_at(POOL_RUNNING, other_pool().template), 2.0);
        assert_eq!(value_at(POOL_ELIGIBLE, other_pool().template), 1.0);
        assert_eq!(value_at(POOL_HARD_LIMITED, other_pool().template), 0.0);
        assert_eq!(value_at(POOL_VALIDATION_FAILED, other_pool().template), 1.0);
        assert_eq!(
            value_at(POOL_LAST_UPDATED, other_pool().template),
            1_765_000_000.0
        );
        // Freshness is stamped from the install time, not wall-clock tests.
        assert_eq!(
            family(&registry, LAST_UPDATE_TIMESTAMP)[0].1,
            1_765_000_100.0
        );
        assert_eq!(family(&registry, RECONCILIATION_PAUSED)[0].1, 0.0);
    }

    #[test]
    fn stale_snapshots_age_and_removed_pools_stop_rendering() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        assert!(
            metrics.snapshot_age().is_none(),
            "no snapshot before the first committed sweep"
        );
        let hour_ago = SystemTime::now() - Duration::from_secs(3_600);
        metrics.record_snapshot_at(&[sample(&pool())], false, hour_ago);
        let age = metrics.snapshot_age().expect("installed");
        assert!((3_599..3_601).contains(&age.as_secs()), "age = {age:?}");
        // While stalled, the LAST fleet view stays exported (honest for the
        // window it describes) and freshness exposes the staleness:
        // time() - last_update ~= 3600.
        let rendered = TextEncoder::new()
            .encode_to_string(&registry.gather())
            .expect("encode");
        assert!(rendered.contains(&format!(
            "{LAST_UPDATE_TIMESTAMP} {}",
            unix_seconds(hour_ago)
        )));

        // Next sweep: the pool is gone (admin deleted it). Replace-all drops
        // its series entirely instead of pinning a phantom at its last
        // values.
        metrics.record_snapshot(&[sample(&other_pool())], false);
        assert_eq!(family(&registry, POOL_DESIRED).len(), 1);
        assert!(metrics.snapshot_age().expect("fresh").as_secs() < 2);
        let rendered = TextEncoder::new()
            .encode_to_string(&registry.gather())
            .expect("encode");
        assert!(!rendered.contains(&pool().template.to_string()));
    }

    #[test]
    fn pause_flips_the_gauge_without_erasing_the_fleet_view() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        metrics.record_snapshot(&[sample(&pool())], false);
        // The operator pauses; the next sweep observes the pause but
        // deliberately does not observe the fleet.
        metrics.set_reconciliation_paused(true);
        assert_eq!(family(&registry, RECONCILIATION_PAUSED)[0].1, 1.0);
        // The snapshot (and its age) are untouched: erasing it would read
        // as "fleet drained" while the warm fleet is untouched.
        assert_eq!(family(&registry, POOL_ELIGIBLE)[0].1, 1.0);
        assert_eq!(family(&registry, POOL_DESIRED).len(), 1);
        // Unpause: the next committed sweep clears the flag with its fresh
        // snapshot.
        metrics.record_snapshot(&[sample(&pool())], false);
        assert_eq!(family(&registry, RECONCILIATION_PAUSED)[0].1, 0.0);
    }

    #[test]
    fn event_label_cardinality_is_capped_and_totals_stay_exact() {
        let registry = Registry::new();
        let limit = 2;
        let metrics =
            PrebuildMetrics::install_with_event_label_limit(&registry, limit).expect("install");
        // Four distinct pools, one event each: two open real series, the
        // rest fold onto the overflow set per kind.
        for _ in 0..2 {
            metrics.observe_event(&pool(), EventKind::Created);
            metrics.observe_event(&other_pool(), EventKind::Created);
        }
        for i in 0..3u128 {
            let churned = PoolLabels {
                organization: pool().organization,
                template: Uuid::from_u128(0xe0 + i),
                preset: Uuid::from_u128(0xf0 + i),
            };
            metrics.observe_event(&churned, EventKind::Failed);
        }
        let lines = family(&registry, EVENTS_TOTAL);
        // 2 real sets x created + 1 overflow set x failed = 3 series, no
        // matter how many pools churned past the cap.
        assert_eq!(lines.len(), limit + 1);
        let created_total: f64 = lines
            .iter()
            .filter(|(labels, _)| labels.iter().any(|(n, v)| n == "kind" && v == "created"))
            .map(|(_, value)| *value)
            .sum();
        let failed_total: f64 = lines
            .iter()
            .filter(|(labels, _)| labels.iter().any(|(n, v)| n == "kind" && v == "failed"))
            .map(|(_, value)| *value)
            .sum();
        assert_eq!(created_total, 4.0, "folded pools never lose counts");
        assert_eq!(failed_total, 3.0);
        let overflow = lines
            .iter()
            .find(|(labels, _)| {
                labels
                    .iter()
                    .any(|(n, v)| n == "organization" && v == OVERFLOW_LABEL)
            })
            .expect("overflow series");
        assert_eq!(overflow.1, 3.0);
    }

    #[test]
    fn gauge_snapshot_is_bounded_at_the_pool_cap() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        let many: Vec<PoolGaugeSample> = (0..u128::try_from(MAX_SNAPSHOT_POOLS + 8).unwrap())
            .map(|i| {
                let labels = PoolLabels {
                    organization: pool().organization,
                    template: Uuid::from_u128(0x100 + i),
                    preset: Uuid::from_u128(0x200 + i),
                };
                sample(&labels)
            })
            .collect();
        metrics.record_snapshot(&many, false);
        for name in [
            POOL_DESIRED,
            POOL_RUNNING,
            POOL_ELIGIBLE,
            POOL_HARD_LIMITED,
            POOL_VALIDATION_FAILED,
            POOL_LAST_UPDATED,
        ] {
            assert_eq!(
                family(&registry, name).len(),
                MAX_SNAPSHOT_POOLS,
                "{name} must export at most the cap"
            );
        }
    }

    #[test]
    fn reconciliation_duration_observes_one_sample_per_sweep() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        metrics.observe_reconcile_duration(Duration::from_millis(120));
        metrics.observe_reconcile_duration(Duration::from_millis(480));
        let gathered = registry.gather();
        let duration = gathered
            .iter()
            .find(|family| family.name() == RECONCILE_DURATION)
            .expect("duration family registered");
        let metric = &duration.get_metric()[0];
        assert_eq!(metric.get_histogram().get_sample_count(), 2);
        let sum = metric.get_histogram().get_sample_sum();
        assert!((0.55..0.65).contains(&sum), "sum = {sum}");
    }

    #[test]
    fn exposition_renders_every_prebuild_family() {
        let registry = Registry::new();
        let metrics = PrebuildMetrics::install(&registry).expect("install");
        let mut pending = PendingEvents::default();
        pending.add(pool(), EventKind::Created, 2);
        metrics.record_sweep_events(pending);
        metrics.observe_event(&pool(), EventKind::Claimed);
        metrics.record_snapshot(&[sample(&pool())], false);
        metrics.observe_reconcile_duration(Duration::from_millis(5));
        let rendered = TextEncoder::new()
            .encode_to_string(&registry.gather())
            .expect("encode");
        for name in [
            EVENTS_TOTAL,
            POOL_DESIRED,
            POOL_RUNNING,
            POOL_ELIGIBLE,
            POOL_HARD_LIMITED,
            POOL_VALIDATION_FAILED,
            POOL_LAST_UPDATED,
            RECONCILIATION_PAUSED,
            LAST_UPDATE_TIMESTAMP,
            RECONCILE_DURATION,
        ] {
            assert!(
                rendered.contains(&format!("# TYPE {name} ")),
                "missing {name}"
            );
        }
        assert!(rendered.contains(&format!("{RECONCILIATION_PAUSED} 0")));
        // Label identity is UUID text: a rename cannot fork the series.
        assert!(rendered.contains(&format!("template=\"{}\"", pool().template)));
        assert!(rendered.contains(&format!("preset=\"{}\"", pool().preset)));
        assert!(rendered.contains(&format!("organization=\"{}\"", pool().organization)));
    }
}
