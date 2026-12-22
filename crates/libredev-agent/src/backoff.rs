//! Reconnect backoff: golden-ratio growth with stability reset (spec 07).

use std::f64::consts::GOLDEN_RATIO;
use std::time::Duration;

/// Smallest retry delay.
pub const FLOOR: Duration = Duration::from_millis(100);
/// Largest retry delay.
pub const CEIL: Duration = Duration::from_secs(10);
/// Uniform jitter added on top so agents that lost the same replica do not
/// redial in lockstep.
pub const MAX_JITTER: Duration = Duration::from_secs(1);
/// A connection must survive at least this long before the backoff resets.
pub const STABLE: Duration = Duration::from_secs(10);

/// Golden ratio, the per-attempt growth factor.
const PHI: f64 = GOLDEN_RATIO;

/// Delay before attempt `attempt` (zero-based), before jitter.
#[must_use]
pub fn backoff_delay(attempt: u32) -> Duration {
    let base = FLOOR.as_secs_f64() * PHI.powi(i32::try_from(attempt).unwrap_or(i32::MAX));
    let clamped = base.min(CEIL.as_secs_f64());
    Duration::from_secs_f64(clamped)
}

/// Uniform random jitter in `[0, MAX_JITTER]` drawn from `OsRNG` bytes.
#[must_use]
pub fn jitter() -> Duration {
    let mut buf = [0u8; 4];
    if getrandom::fill(&mut buf).is_err() {
        return Duration::ZERO;
    }
    let unit = f64::from(u32::from_be_bytes(buf)) / f64::from(u32::MAX);
    Duration::from_secs_f64(unit * MAX_JITTER.as_secs_f64())
}

/// Stateful reconnect backoff owned by the session supervisor.
#[derive(Debug, Default)]
pub struct ReconnectBackoff {
    attempt: u32,
}

impl ReconnectBackoff {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Next delay: growth plus jitter, capped at `CEIL + MAX_JITTER`.
    pub fn next_delay(&mut self) -> Duration {
        let delay = backoff_delay(self.attempt) + jitter();
        self.attempt = self.attempt.saturating_add(1);
        delay.min(CEIL + MAX_JITTER)
    }

    /// Record a completed connection: the attempt counter only resets when the
    /// connection lived at least [`STABLE`]. A connection that dies right
    /// after the manifest still grows the backoff.
    pub fn note_connection_lived(&mut self, lived: Duration) {
        if lived >= STABLE {
            self.attempt = 0;
        }
    }

    #[must_use]
    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Golden sequence: floor 100ms, x phi, ceiling 10s (no jitter).
    #[test]
    fn golden_backoff_sequence() {
        let want_ms: [f64; 12] = [
            100.0, 161.8, 261.8, 423.6, 685.4, 1109.0, 1794.4, 2903.4, 4697.9, 7601.3, 10000.0,
            10000.0,
        ];
        for (attempt, want) in want_ms.iter().enumerate() {
            let got = backoff_delay(u32::try_from(attempt).unwrap()).as_secs_f64() * 1000.0;
            assert!(
                (got - want).abs() < 0.1,
                "attempt {attempt}: got {got}ms want {want}ms"
            );
        }
    }

    #[test]
    fn backoff_bounds() {
        assert_eq!(backoff_delay(0), Duration::from_millis(100));
        assert_eq!(backoff_delay(u32::MAX), CEIL);
        for attempt in 0..40 {
            let d = backoff_delay(attempt);
            assert!(d >= FLOOR && d <= CEIL);
        }
    }

    #[test]
    fn jitter_within_budget() {
        for _ in 0..20 {
            let j = jitter();
            assert!(j <= MAX_JITTER);
        }
    }

    #[test]
    fn reset_only_after_stable() {
        let mut b = ReconnectBackoff::new();
        b.next_delay();
        b.next_delay();
        assert_eq!(b.attempt(), 2);
        // A short-lived connection does not reset the counter.
        b.note_connection_lived(Duration::from_millis(500));
        assert_eq!(b.attempt(), 2);
        // A stable connection does.
        b.note_connection_lived(STABLE);
        assert_eq!(b.attempt(), 0);
        // Delayed retries stay inside the capped envelope.
        let mut big = ReconnectBackoff::new();
        for _ in 0..100 {
            big.next_delay();
        }
        assert!(big.next_delay() <= CEIL + MAX_JITTER);
    }
}
