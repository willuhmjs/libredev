//! Bounded shutdown plumbing (spec 17 section 2.6).
//!
//! SIGTERM means drain, SIGINT means fast exit. Components await
//! [`shutdown_signal`] and get told which flavor arrived; [`with_grace`] caps
//! any single drain step so one hung leg cannot stall the process forever.
//!
//! On top of the signal model this module provides the ordered phase skeleton
//! from spec 17 section 2.6 ([`Phase`]: stop accepting, drain in-flight with
//! a timeout, force) and a [`Deadline`] over an injectable [`Clock`] so tests
//! can pin monotonic time instead of sleeping. The hard bound is
//! [`Drain::run_phase`]: every phase gets `min(phase grace, remaining hard
//! budget)`, and [`Drain::run_force`] is the last-resort close bounded only
//! by its own grace, matching "DeadlineExceeded/Canceled exit 0; anything
//! else nonzero".

use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::time::timeout;

/// Which shutdown signal was received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownSignal {
    /// Drain mode: finish in-flight work within the configured budget.
    Drain,
    /// Fast-exit mode: bounded grace, then cancel.
    FastExit,
}

/// Resolve when the process is asked to stop.
///
/// Unix: SIGTERM yields [`ShutdownSignal::Drain`], SIGINT yields
/// [`ShutdownSignal::FastExit`]. Other platforms: Ctrl-C yields `FastExit`.
///
/// # Panics
///
/// Panics if a signal handler cannot be installed (invalid runtime context).
#[must_use]
pub async fn shutdown_signal() -> ShutdownSignal {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("installing SIGINT handler");
        tokio::select! {
            _ = term.recv() => ShutdownSignal::Drain,
            _ = int.recv() => ShutdownSignal::FastExit,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        ShutdownSignal::FastExit
    }
}

/// Manual, race-free trigger for the same decision a signal makes: the server
/// lane flips readiness and starts the drain from a signal handler, a watchdog
/// timeout, or a test without sending real signals (spec 17 section 2.6:
/// "any other exit triggers the same path"). Cloneable and cheap.
#[derive(Clone)]
pub struct ShutdownTrigger {
    tx: Arc<watch::Sender<Option<ShutdownSignal>>>,
    rx: watch::Receiver<Option<ShutdownSignal>>,
}

impl Default for ShutdownTrigger {
    fn default() -> Self {
        let (tx, rx) = watch::channel(None);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }
}

impl ShutdownTrigger {
    /// A trigger that has not fired yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fire the trigger. Returns `true` for the first caller; later calls
    /// keep the first mode (first signal wins, like the select in
    /// [`shutdown_signal`]).
    #[must_use = "the return value reports whether this call was the first signal"]
    pub fn trigger(&self, mode: ShutdownSignal) -> bool {
        self.tx.send_if_modified(|current| {
            if current.is_some() {
                false
            } else {
                *current = Some(mode);
                true
            }
        })
    }

    /// The mode if already fired.
    #[must_use]
    pub fn signaled(&self) -> Option<ShutdownSignal> {
        *self.rx.borrow()
    }

    /// Resolve with the mode once triggered.
    ///
    /// # Panics
    ///
    /// Panics if the trigger is dropped while this future waits (only
    /// possible when no clone holding the sender remains).
    pub async fn wait(&self) -> ShutdownSignal {
        let mut rx = self.rx.clone();
        if let Some(mode) = *rx.borrow_and_update() {
            return mode;
        }
        let current = rx
            .wait_for(Option::is_some)
            .await
            .expect("trigger sender outlives the receiver clone");
        (*current).expect("the wait condition guarantees Some")
    }
}

/// One bounded leg of the shutdown order (spec 17 section 2.6, condensed to
/// the generic skeleton the server lane wires concrete work into).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// Stop accepting new work/connections (readiness already 503).
    StopAccepting,
    /// Drain in-flight work with a per-phase timeout.
    DrainInFlight,
    /// Force-close whatever is left.
    ForceClose,
}

/// The canonical order, ascending.
pub const PHASES: [Phase; 3] = [
    Phase::StopAccepting,
    Phase::DrainInFlight,
    Phase::ForceClose,
];

impl Phase {
    /// Stable label for log lines.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StopAccepting => "stop_accepting",
            Self::DrainInFlight => "drain_in_flight",
            Self::ForceClose => "force_close",
        }
    }

    /// The next phase, or `None` after [`Phase::ForceClose`].
    #[must_use]
    pub const fn next(self) -> Option<Phase> {
        match self {
            Self::StopAccepting => Some(Self::DrainInFlight),
            Self::DrainInFlight => Some(Self::ForceClose),
            Self::ForceClose => None,
        }
    }
}

/// Monotonic time source, injectable for tests (spec 17 section 2.6 bounds
/// must be testable without sleeping).
pub trait Clock: Send + Sync {
    /// Monotonic elapsed time from the clock's own epoch.
    fn now(&self) -> Duration;
}

/// Production clock: monotonic microseconds since first use.
#[derive(Default)]
pub struct SystemClock {
    base: OnceLock<Instant>,
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        let base = self.base.get_or_init(Instant::now);
        base.elapsed()
    }
}

/// Test clock with hand-advanced monotonic time.
#[derive(Default)]
pub struct FixedClock(AtomicU64);

impl FixedClock {
    /// A clock reading `start`.
    #[must_use]
    pub fn new(start: Duration) -> Self {
        let nanos = u64::try_from(start.as_nanos()).unwrap_or(u64::MAX);
        Self(AtomicU64::new(nanos))
    }

    /// Jump time forward, returning the new reading.
    #[must_use]
    pub fn advance(&self, delta: Duration) -> Duration {
        // Clamp so the micros-to-nanos multiply cannot overflow u64.
        let micros = u64::try_from(delta.as_micros())
            .unwrap_or(u64::MAX / 1_000)
            .min(u64::MAX / 1_000);
        let ns = self.0.fetch_add(micros * 1_000, Ordering::Relaxed);
        Duration::from_nanos(ns.saturating_add(micros * 1_000))
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }
}

/// Monotonic deadline over an injected [`Clock`]: the "hard upper bound"
/// helper. Pure arithmetic; no timers, no sleeps.
#[derive(Clone)]
pub struct Deadline {
    at: Duration,
    clock: Arc<dyn Clock>,
}

impl Deadline {
    /// A deadline `grace` from now on `clock`.
    #[must_use]
    pub fn after(grace: Duration, clock: Arc<dyn Clock>) -> Self {
        Self {
            at: clock.now() + grace,
            clock,
        }
    }

    /// Time left, saturating at zero.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.at.saturating_sub(self.clock.now())
    }

    /// Whether the budget is spent.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.clock.now() >= self.at
    }

    /// Cap a per-phase grace by the remaining budget.
    #[must_use]
    pub fn cap(&self, grace: Duration) -> Duration {
        grace.min(self.remaining())
    }
}

/// The bounded drain driver: one hard wall-clock [`Deadline`] for the whole
/// sequence, per-phase graces capped by what is left.
#[derive(Clone)]
pub struct Drain {
    hard: Deadline,
}

impl Drain {
    /// Budget the entire shutdown sequence from now.
    #[must_use]
    pub fn new(budget: Duration, clock: Arc<dyn Clock>) -> Self {
        Self {
            hard: Deadline::after(budget, clock),
        }
    }

    /// The shared hard bound.
    #[must_use]
    pub fn hard_deadline(&self) -> &Deadline {
        &self.hard
    }

    /// Run one drain phase under `min(grace, remaining hard budget)`.
    ///
    /// Returns `None` when either bound elapsed (the future is dropped, which
    /// is how cancellation actually happens); the caller then decides whether
    /// to proceed to the next phase. Logs on overrun like [`with_grace`].
    ///
    /// # Panics
    ///
    /// Panics outside a tokio time runtime, same as [`tokio::time::timeout`].
    pub async fn run_phase<F>(&self, phase: Phase, grace: Duration, fut: F) -> Option<F::Output>
    where
        F: std::future::Future,
    {
        if self.hard.is_expired() && phase != Phase::ForceClose {
            let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
            tracing::warn!(
                phase = phase.label(),
                grace_ms,
                "shutdown phase skipped: hard deadline already elapsed"
            );
            return None;
        }
        let bound = self.hard.cap(grace);
        if let Ok(output) = timeout(bound, fut).await {
            return Some(output);
        }
        let bound_ms = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX);
        tracing::warn!(
            phase = phase.label(),
            bound_ms,
            "shutdown phase exceeded its bound"
        );
        None
    }

    /// Run the force-close leg, bounded only by its own grace (never skipped:
    /// closing is what guarantees exit even when the drain budget is spent).
    ///
    /// # Panics
    ///
    /// Panics outside a tokio time runtime, same as [`tokio::time::timeout`].
    pub async fn run_force<F>(&self, grace: Duration, fut: F) -> Option<F::Output>
    where
        F: std::future::Future,
    {
        if let Ok(output) = timeout(grace, fut).await {
            return Some(output);
        }
        let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        tracing::warn!(
            phase = Phase::ForceClose.label(),
            grace_ms,
            "force close exceeded its grace; abandoning the leg"
        );
        None
    }
}

/// Run `fut` with a wall-clock cap, logging on overrun.
///
/// Returns `None` when the grace period elapsed and the caller decides whether
/// to proceed or escalate (the future is dropped on the way out, which is how
/// cancellation actually happens).
///
/// # Panics
///
/// Panics outside a tokio time runtime, same as [`tokio::time::timeout`].
pub async fn with_grace<F>(grace: Duration, fut: F) -> Option<F::Output>
where
    F: std::future::Future,
{
    let result = timeout(grace, fut).await;
    if let Ok(output) = result {
        return Some(output);
    }
    let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
    tracing::warn!(grace_ms, "shutdown step exceeded its grace period");
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn with_grace_completes_fast_work() {
        let value = with_grace(Duration::from_secs(5), async { 7u8 })
            .await
            .unwrap();
        assert_eq!(value, 7);
    }

    #[tokio::test(start_paused = true)]
    async fn with_grace_elapses_on_hung_work() {
        let result = with_grace(Duration::from_millis(50), async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        })
        .await;
        assert!(result.is_none());
    }

    #[test]
    fn phases_are_ordered_and_named() {
        assert_eq!(
            PHASES,
            [
                Phase::StopAccepting,
                Phase::DrainInFlight,
                Phase::ForceClose
            ]
        );
        for pair in PHASES.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{} before {}",
                pair[0].label(),
                pair[1].label()
            );
            assert_eq!(pair[0].next(), Some(pair[1]));
        }
        assert_eq!(Phase::ForceClose.next(), None);
        assert_eq!(Phase::StopAccepting.label(), "stop_accepting");
    }

    #[test]
    fn deadline_math_with_fixed_clock() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(100)));
        let deadline = Deadline::after(
            Duration::from_secs(10),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        assert_eq!(deadline.remaining(), Duration::from_secs(10));
        assert!(!deadline.is_expired());
        assert_eq!(
            clock.advance(Duration::from_secs(4)),
            Duration::from_secs(104)
        );
        assert_eq!(deadline.remaining(), Duration::from_secs(6));
        assert_eq!(
            deadline.cap(Duration::from_secs(30)),
            Duration::from_secs(6)
        );
        assert_eq!(deadline.cap(Duration::from_secs(2)), Duration::from_secs(2));
        assert_eq!(
            clock.advance(Duration::from_secs(10)),
            Duration::from_secs(114)
        );
        assert!(deadline.is_expired());
        assert_eq!(deadline.remaining(), Duration::ZERO);
    }

    #[test]
    fn system_clock_is_monotonic() {
        let clock = SystemClock::default();
        let a = clock.now();
        let b = clock.now();
        assert!(b >= a);
    }

    #[tokio::test(start_paused = true)]
    async fn run_phase_completes_inside_budget() {
        let clock = Arc::new(FixedClock::default());
        let drain = Drain::new(
            Duration::from_secs(600),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let out = drain
            .run_phase(Phase::StopAccepting, Duration::from_secs(1), async {
                "readyz=503"
            })
            .await;
        assert_eq!(out, Some("readyz=503"));
    }

    #[tokio::test(start_paused = true)]
    async fn run_phase_is_cut_by_the_hard_deadline() {
        // No sleeps: the tokio clock is paused, the hard deadline is already
        // spent, so a phase must be refused without touching the future.
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let drain = Drain::new(
            Duration::from_secs(10),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        assert_eq!(
            clock.advance(Duration::from_secs(11)),
            Duration::from_secs(11)
        );
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&started);
        let out = drain
            .run_phase(Phase::DrainInFlight, Duration::from_secs(30), async move {
                flag.store(true, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(3600)).await;
            })
            .await;
        assert_eq!(out, None, "expired hard deadline must refuse the phase");
        assert!(
            !started.load(Ordering::Relaxed),
            "skipped phase must not run"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_phase_timeout_cancels_hung_work() {
        let clock = Arc::new(FixedClock::default());
        let drain = Drain::new(
            Duration::from_secs(3600),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let out = drain
            .run_phase(Phase::DrainInFlight, Duration::from_millis(50), async {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            })
            .await;
        assert_eq!(out, None);
    }

    #[tokio::test(start_paused = true)]
    async fn force_close_runs_even_after_the_budget_is_spent() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let drain = Drain::new(Duration::from_secs(1), Arc::clone(&clock) as Arc<dyn Clock>);
        assert_eq!(
            clock.advance(Duration::from_secs(5)),
            Duration::from_secs(5)
        );
        let out = drain
            .run_force(Duration::from_millis(50), async {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            })
            .await;
        assert_eq!(out, None, "force leg is bounded by its own grace");
        let out = drain
            .run_force(Duration::from_millis(50), async { "closed" })
            .await;
        assert_eq!(out, Some("closed"), "force leg must still run");
    }

    #[tokio::test]
    async fn trigger_first_signal_wins() {
        let trigger = ShutdownTrigger::new();
        assert_eq!(trigger.signaled(), None);
        assert!(trigger.trigger(ShutdownSignal::Drain));
        assert!(
            !trigger.trigger(ShutdownSignal::FastExit),
            "second signal must not overwrite"
        );
        assert_eq!(trigger.signaled(), Some(ShutdownSignal::Drain));
        assert_eq!(trigger.wait().await, ShutdownSignal::Drain);

        // Waiting before the trigger resolves once it fires.
        let trigger2 = ShutdownTrigger::new();
        let waiter = {
            let trigger2 = trigger2.clone();
            tokio::spawn(async move { trigger2.wait().await })
        };
        assert!(trigger2.trigger(ShutdownSignal::FastExit));
        assert_eq!(trigger2.signaled(), Some(ShutdownSignal::FastExit));
        assert_eq!(waiter.await.unwrap(), ShutdownSignal::FastExit);
    }

    /// The drain skeleton the server lane wires into: phases execute in
    /// order, each producing its label in the trace.
    #[tokio::test(start_paused = true)]
    async fn ordered_phase_trace() {
        let clock = Arc::new(FixedClock::default());
        let drain = Drain::new(
            Duration::from_secs(60),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let mut trace = Vec::new();
        let mut phase = Some(Phase::StopAccepting);
        while let Some(current) = phase {
            let ran = drain
                .run_phase(current, Duration::from_secs(1), async { current.label() })
                .await;
            trace.push(ran.expect("budget covers every phase"));
            phase = current.next();
        }
        assert_eq!(
            trace,
            vec!["stop_accepting", "drain_in_flight", "force_close"],
            "phase order is the spec 17 section 2.6 skeleton"
        );
    }
}
