//! Resource stats collector: cpu and memory via `sysinfo`, live session and
//! connection counters, cumulative byte counters, and server-negotiated report
//! cadence (spec 07 `Stats`). The stats report doubles as data-plane activity;
//! the `stop` class cancels it on shutdown.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use libredev_agent_api::{StatsReport, StatsRequest};
use sysinfo::System;
use tokio::sync::watch;
use tokio::time::Duration;

use crate::api::AgentApi;

/// Live counters shared by connection hosts and the stats reporter.
#[derive(Default)]
pub struct StatsCounters {
    session_count: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    tx_packets: AtomicU64,
    connections_by_protocol: Mutex<BTreeMap<String, u64>>,
    /// Recent loopback connect latencies (ms); bounded so a long-lived
    /// agent cannot grow the report window without limit.
    connection_latency: Mutex<std::collections::VecDeque<f64>>,
    /// Live loopback sessions per app label, the per-application session
    /// count the stats report carries to the server.
    app_sessions: Mutex<BTreeMap<String, u64>>,
}

/// Kept latency samples behind the median (newest end wins).
const LATENCY_SAMPLES: usize = 512;
/// Distinct app labels remembered before new ones are refused (the agent
/// manifest bounds real app counts far below this).
const APP_LABELS: usize = 256;

impl StatsCounters {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one newly active session.
    pub fn session_opened(&self) {
        self.session_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a session closing, saturating at zero for duplicate notifications.
    pub fn session_closed(&self) {
        let _ = self
            .session_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(1))
            });
    }

    /// Record one newly active connection for `protocol`.
    pub fn connection_opened(&self, protocol: &str) {
        let mut connections = self
            .connections_by_protocol
            .lock()
            .expect("stats connections lock poisoned");
        *connections.entry(protocol_name(protocol)).or_insert(0) += 1;
    }

    /// Record a connection closing, removing empty protocol buckets.
    pub fn connection_closed(&self, protocol: &str) {
        let protocol = protocol_name(protocol);
        let mut connections = self
            .connections_by_protocol
            .lock()
            .expect("stats connections lock poisoned");
        if let Some(count) = connections.get_mut(&protocol) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                connections.remove(&protocol);
            }
        }
    }

    /// Add received bytes to the cumulative counter.
    pub fn record_rx_bytes(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Add transmitted bytes to the cumulative counter.
    pub fn record_tx_bytes(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Add received packets (pumped chunks) to the cumulative counter.
    pub fn record_rx_packets(&self, packets: u64) {
        self.rx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// Add transmitted packets (pumped chunks) to the cumulative counter.
    pub fn record_tx_packets(&self, packets: u64) {
        self.tx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// Record one loopback connect latency sample; non-finite and negative
    /// values are ignored so a broken clock cannot poison the median.
    pub fn record_connection_latency_ms(&self, latency_ms: f64) {
        if !latency_ms.is_finite() || latency_ms < 0.0 {
            return;
        }
        let mut samples = self
            .connection_latency
            .lock()
            .expect("stats latency lock poisoned");
        samples.push_back(latency_ms);
        while samples.len() > LATENCY_SAMPLES {
            samples.pop_front();
        }
    }

    /// Count a live loopback session for `label` (the authorized app/port).
    /// Returns false when the label table is full and the session could not
    /// be tracked; callers may ignore the result, the gauge stays honest.
    pub fn app_session_opened(&self, label: &str) -> bool {
        let mut sessions = self
            .app_sessions
            .lock()
            .expect("stats app sessions lock poisoned");
        if let Some(count) = sessions.get_mut(label) {
            *count += 1;
            return true;
        }
        if sessions.len() >= APP_LABELS {
            return false;
        }
        sessions.insert(label.to_owned(), 1);
        true
    }

    /// Close one live loopback session, saturating at zero and dropping
    /// empty labels so the report never shows phantom apps.
    pub fn app_session_closed(&self, label: &str) {
        let mut sessions = self
            .app_sessions
            .lock()
            .expect("stats app sessions lock poisoned");
        if let Some(count) = sessions.get_mut(label) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                sessions.remove(label);
            }
        }
    }

    fn snapshot(&self) -> CounterSnapshot {
        let samples = self
            .connection_latency
            .lock()
            .expect("stats latency lock poisoned")
            .iter()
            .copied()
            .collect::<Vec<f64>>();
        CounterSnapshot {
            session_count: self.session_count.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            connection_median_latency_ms: median(&samples),
            connections_by_protocol: self
                .connections_by_protocol
                .lock()
                .expect("stats connections lock poisoned")
                .clone(),
            apps_session_count: self
                .app_sessions
                .lock()
                .expect("stats app sessions lock poisoned")
                .clone(),
        }
    }
}

/// Statistical median; 0.0 for an empty window ("never measured").
fn median(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        f64::midpoint(sorted[mid - 1], sorted[mid])
    }
}

struct CounterSnapshot {
    session_count: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    connection_median_latency_ms: f64,
    connections_by_protocol: BTreeMap<String, u64>,
    apps_session_count: BTreeMap<String, u64>,
}

fn protocol_name(protocol: &str) -> String {
    if protocol.trim().is_empty() {
        "unknown".to_owned()
    } else {
        protocol.to_owned()
    }
}

/// Take one sample with empty connection counters.
#[must_use]
pub fn sample(system: &mut System) -> StatsReport {
    sample_with_counters(system, &StatsCounters::default())
}

/// Take one sample into the wire shape using the shared connection counters.
#[must_use]
pub fn sample_with_counters(system: &mut System, counters: &StatsCounters) -> StatsReport {
    system.refresh_cpu_all();
    system.refresh_memory();
    let counters = counters.snapshot();
    StatsReport {
        session_count: counters.session_count,
        rx_bytes: counters.rx_bytes,
        tx_bytes: counters.tx_bytes,
        rx_packets: counters.rx_packets,
        tx_packets: counters.tx_packets,
        connection_median_latency_ms: counters.connection_median_latency_ms,
        connections_by_protocol: counters.connections_by_protocol,
        apps_session_count: counters.apps_session_count,
        cpu_percent: f64::from(system.global_cpu_usage()),
        memory_bytes: system.used_memory(),
    }
}

/// Report stats every `interval`, adopting `report_interval_ms` from each
/// response. Ends when `stop` fires.
pub async fn run(
    api: Arc<dyn AgentApi>,
    epoch: u64,
    initial_interval: Duration,
    stop: watch::Receiver<bool>,
) {
    run_with_counters(
        api,
        epoch,
        initial_interval,
        Arc::new(StatsCounters::default()),
        stop,
    )
    .await;
}

/// Report stats using counters fed by the active connection hosts.
pub async fn run_with_counters(
    api: Arc<dyn AgentApi>,
    epoch: u64,
    initial_interval: Duration,
    counters: Arc<StatsCounters>,
    mut stop: watch::Receiver<bool>,
) {
    // sysinfo 0.40 returns a Result from System::new_all(): an
    // uninitialized sampler disables stats rather than poisoning the loop
    // (the report path has no failure channel to surface it through).
    let Ok(mut system) = System::new_all() else {
        tracing::warn!("stats: the system sampler could not initialize; stats disabled");
        return;
    };
    system.refresh_cpu_all();
    let mut interval = initial_interval.max(Duration::from_millis(100));
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            () = tokio::time::sleep(interval) => {}
        }
        let req = StatsRequest {
            epoch,
            stats: sample_with_counters(&mut system, &counters),
            metrics: Vec::new(),
        };
        match api.stats(req).await {
            Ok(resp) => {
                if resp.report_interval_ms > 0 {
                    interval = Duration::from_millis(
                        u64::try_from(resp.report_interval_ms).unwrap_or(60_000),
                    );
                }
            }
            Err(error) => tracing::debug!(%error, "stats report failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_is_plausible() {
        let mut system = System::new_all().expect("sysinfo sampler");
        let report = sample(&mut system);
        assert!(
            (0.0..=100.0).contains(&report.cpu_percent),
            "cpu {}",
            report.cpu_percent
        );
        assert!(report.memory_bytes > 0, "memory used must be nonzero");
        // An agent that never dialed reports honest zeros, not fabrications.
        assert_eq!(report.rx_packets, 0);
        assert_eq!(report.tx_packets, 0);
        assert_eq!(report.connection_median_latency_ms, 0.0);
        assert!(report.apps_session_count.is_empty());
    }

    #[test]
    fn counters_flow_into_the_report_without_being_dropped() {
        let counters = StatsCounters::new();
        counters.record_rx_bytes(100);
        counters.record_tx_bytes(200);
        counters.record_rx_packets(7);
        counters.record_tx_packets(9);
        counters.record_connection_latency_ms(10.0);
        counters.record_connection_latency_ms(30.0);
        counters.record_connection_latency_ms(-5.0); // poisoned: ignored
        counters.record_connection_latency_ms(f64::NAN); // ignored
        assert!(counters.app_session_opened("localhost:9000"));
        assert!(counters.app_session_opened("localhost:9000"));
        assert!(counters.app_session_opened("127.0.0.1:8080"));
        counters.app_session_closed("127.0.0.1:8080");

        let mut system = System::new_all().expect("sysinfo sampler");
        let report = sample_with_counters(&mut system, &counters);
        assert_eq!(report.rx_bytes, 100);
        assert_eq!(report.tx_bytes, 200);
        assert_eq!(report.rx_packets, 7);
        assert_eq!(report.tx_packets, 9);
        assert_eq!(report.connection_median_latency_ms, 20.0);
        assert_eq!(
            report.apps_session_count,
            BTreeMap::from([("localhost:9000".to_owned(), 2_u64)])
        );
    }

    #[test]
    fn median_is_exact_and_bounded() {
        assert_eq!(median(&[]), 0.0);
        assert_eq!(median(&[5.0]), 5.0);
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), 2.5);

        let counters = StatsCounters::new();
        for sample in 0..(LATENCY_SAMPLES + 50) {
            counters.record_connection_latency_ms(f64::from(u32::try_from(sample).unwrap()));
        }
        let kept = counters
            .connection_latency
            .lock()
            .expect("latency lock")
            .len();
        assert_eq!(kept, LATENCY_SAMPLES, "the window must stay bounded");
        // Oldest samples were evicted: median of the newest 512 (50..=561).
        assert_eq!(counters.snapshot().connection_median_latency_ms, 305.5);
    }

    #[test]
    fn app_session_gauge_saturates_and_prunes() {
        let counters = StatsCounters::new();
        assert!(counters.app_session_opened("a"));
        counters.app_session_closed("a");
        counters.app_session_closed("a"); // duplicate close saturates at zero
        assert!(counters.snapshot().apps_session_count.is_empty());
        let counters = StatsCounters::new();
        for index in 0..APP_LABELS {
            assert!(counters.app_session_opened(&format!("app-{index}")));
        }
        assert!(
            !counters.app_session_opened("overflow"),
            "a full label table must refuse, never evict live counts"
        );
    }
}
