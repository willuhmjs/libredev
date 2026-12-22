//! Process-wide collectors for the ops metrics listener (spec 17 section
//! 2.3 "process/std collectors" row).
//!
//! These are the process basics the `prometheus` crate's own process
//! collector cannot provide portably here (its `process` feature is
//! Linux/procfs only and is not enabled workspace-wide). The struct keeps
//! its collectors in a private registry so the ops listener can append the
//! process families to the shared HTTP registry's exposition without the
//! two paths fighting over registration; swapping in a real process
//! collector later only touches this file.

use std::time::{SystemTime, UNIX_EPOCH};

use prometheus::{Encoder, Gauge, GaugeVec, Opts, Registry, TextEncoder};

/// Start time, uptime, and build identity for this process.
#[derive(Debug)]
pub struct ProcessStats {
    registry: Registry,
    start: SystemTime,
    uptime: Gauge,
}

impl Default for ProcessStats {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessStats {
    /// Build the collectors and stamp the constant series (start time,
    /// `libredev_build_info`).
    ///
    /// # Panics
    ///
    /// Never: static metric definitions are valid by construction and each
    /// collector registers once per private registry.
    #[must_use]
    pub fn new() -> Self {
        let registry = Registry::new();
        let start = SystemTime::now();
        let started_at = Gauge::new(
            "libredev_process_start_time_seconds",
            "Unix time at which this process started",
        )
        .expect("static metric definition");
        started_at.set(
            start
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64(),
        );
        let uptime = Gauge::new(
            "libredev_process_uptime_seconds",
            "Seconds this process has been running",
        )
        .expect("static metric definition");
        // The local replacement for telemetry as a "is anyone running us"
        // channel: purely local, no outbound calls (spec 17 section 2.8).
        // Both label values are compile-time constants, so this family
        // holds exactly one series per process.
        let build_info_vec = GaugeVec::new(
            Opts::new(
                "libredev_build_info",
                "Build identity of this process, constant 1",
            ),
            &["version", "commit"],
        )
        .expect("static metric definition");
        let build = libredev_common::buildinfo::BuildInfo::current();
        build_info_vec
            .with_label_values(&[&build.version, build.commit.as_deref().unwrap_or("unknown")])
            .set(1.0);
        for collector in [
            Box::new(started_at) as Box<dyn prometheus::core::Collector>,
            Box::new(uptime.clone()),
            Box::new(build_info_vec),
        ] {
            registry
                .register(collector)
                .expect("collectors register once per registry");
        }
        Self {
            registry,
            start,
            uptime,
        }
    }

    /// Text exposition of the process families. Uptime is evaluated at call
    /// time, so the listener calls this on every scrape.
    #[must_use]
    pub fn render(&self) -> String {
        self.uptime
            .set(self.start.elapsed().unwrap_or_default().as_secs_f64());
        let mut out = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut out)
            .unwrap_or_default();
        String::from_utf8(out).unwrap_or_default()
    }
}
