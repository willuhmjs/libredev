//! Minimal Prometheus metrics: the three relay series plus labeled
//! drop reasons, rendered in exposition text format on demand.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct Metrics {
    sessions_active: AtomicI64,
    bytes_total: AtomicU64,
    last_forward: AtomicI64,
    drop_no_session: AtomicU64,
    drop_slow_consumer: AtomicU64,
    drop_rate_limited: AtomicU64,
    drop_replaced: AtomicU64,
    drop_malformed: AtomicU64,
}

impl Metrics {
    fn add(&self, c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn inc_session(&self) {
        self.sessions_active.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn dec_session(&self) {
        self.sessions_active.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn add_bytes(&self, n: u64) {
        self.add(&self.bytes_total, n);
        self.last_forward
            .store(crate::now_unix(), Ordering::Relaxed);
    }

    /// Unix seconds of the last successful forward, `0` when none yet.
    #[must_use]
    pub fn last_forward_unix(&self) -> i64 {
        self.last_forward.load(Ordering::Relaxed)
    }

    pub(crate) fn inc_drop_no_session(&self) {
        self.add(&self.drop_no_session, 1);
    }

    pub(crate) fn inc_drop_slow_consumer(&self) {
        self.add(&self.drop_slow_consumer, 1);
    }

    pub(crate) fn inc_drop_rate_limited(&self) {
        self.add(&self.drop_rate_limited, 1);
    }

    pub(crate) fn inc_drop_replaced(&self) {
        self.add(&self.drop_replaced, 1);
    }

    pub(crate) fn inc_drop_malformed(&self) {
        self.add(&self.drop_malformed, 1);
    }

    #[must_use]
    pub fn sessions_active(&self) -> u64 {
        self.sessions_active.load(Ordering::Relaxed).max(0) as u64
    }

    #[must_use]
    pub fn bytes_total(&self) -> u64 {
        self.bytes_total.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn drop_total(&self, reason: &str) -> u64 {
        let c = match reason {
            "no_session" => &self.drop_no_session,
            "slow_consumer" => &self.drop_slow_consumer,
            "rate_limited" => &self.drop_rate_limited,
            "replaced" => &self.drop_replaced,
            "malformed" => &self.drop_malformed,
            _ => return 0,
        };
        c.load(Ordering::Relaxed)
    }

    /// Prometheus text exposition (version 0.0.4 style, no buckets).
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# HELP relay_sessions_active Currently attached relay sessions.\n\
             # TYPE relay_sessions_active gauge\n\
             relay_sessions_active {}\n\
             # HELP relay_ready 1 when the relay has attached routes, 0 when degraded.\n\
             # TYPE relay_ready gauge\n\
             relay_ready {}\n\
             # HELP relay_bytes_total Payload bytes forwarded between sessions.\n\
             # TYPE relay_bytes_total counter\n\
             relay_bytes_total {}\n\
             # HELP relay_drop_total Frames dropped or sessions closed by cause.\n\
             # TYPE relay_drop_total counter",
            self.sessions_active(),
            u64::from(self.sessions_active() > 0),
            self.bytes_total(),
        );
        for reason in [
            "no_session",
            "slow_consumer",
            "rate_limited",
            "replaced",
            "malformed",
        ] {
            let _ = writeln!(
                out,
                "relay_drop_total{{reason=\"{reason}\"}} {}",
                self.drop_total(reason)
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_is_stable_and_complete() {
        let m = Metrics::default();
        assert!(m.render().contains("relay_ready 0"));
        assert_eq!(m.last_forward_unix(), 0);
        m.inc_session();
        m.add_bytes(7);
        m.inc_drop_no_session();
        let text = m.render();
        assert!(text.contains("relay_sessions_active 1"));
        assert!(text.contains("relay_ready 1"));
        assert!(text.contains("relay_bytes_total 7"));
        assert!(text.contains("relay_drop_total{reason=\"no_session\"} 1"));
        assert!(text.contains("relay_drop_total{reason=\"slow_consumer\"} 0"));
        assert!(text.contains("# TYPE relay_sessions_active gauge"));
        assert!(m.last_forward_unix() > 0);
    }
}
