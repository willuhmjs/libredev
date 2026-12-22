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
    connections_by_protocol: Mutex<BTreeMap<String, u64>>,
}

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

    fn snapshot(&self) -> CounterSnapshot {
        CounterSnapshot {
            session_count: self.session_count.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            connections_by_protocol: self
                .connections_by_protocol
                .lock()
                .expect("stats connections lock poisoned")
                .clone(),
        }
    }
}

struct CounterSnapshot {
    session_count: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    connections_by_protocol: BTreeMap<String, u64>,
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
        connections_by_protocol: counters.connections_by_protocol,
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
    }
}
