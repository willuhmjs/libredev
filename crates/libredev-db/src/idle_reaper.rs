//! Bounded idle-connection reaper enforcing `postgres.max_idle_conns`.
//!
//! SQLx `PoolOptions` (checked against sqlx 0.9.1) expresses maximum open,
//! minimum open, acquire timeout, idle timeout, and max lifetime — but no
//! maximum-idle setting. `idle_timeout` bounds how long a connection may sit
//! idle, not how many may; a burst of returned connections stays idle in full
//! until each times out. The bound is therefore enforced here: a background
//! task periodically compares `Pool::num_idle()` against the bound and closes
//! the excess.
//!
//! Reaping mechanics: SQLx's `Pool::try_acquire` is fair — it returns `None`
//! immediately when no idle connection is available *or* when a real acquirer
//! is already queued, so the reaper never steals a connection from a waiter.
//! The acquired handle is [`detach`]ed before its connection is closed: a
//! detached connection never returns to the pool, so each reap permanently
//! shrinks the idle count by one. A close error means the socket was already
//! dead, which is exactly the outcome the reaper wanted anyway.
//!
//! The loop is driven through the [`IdlePool`] seam so the trimming
//! arithmetic, the waiter priority, and the shutdown edge are unit-testable
//! without a Postgres; [`spawn`] wires the seam to a real [`sqlx::PgPool`].
//! The reaper holds a pool handle for the loop's lifetime and stops once
//! [`Pool::close`] has been called explicitly, waking its close-event wait
//! immediately. [`crate::pool::ManagedPool::shutdown`] retains and joins the
//! spawn handle; unmanaged constructors still detach it. This does not establish
//! that any particular server shutdown path calls [`Pool::close`].
//!
//! Interaction with `min_connections`: SQLx's own maintenance task keeps the
//! pool at or above its minimum. A bound below that minimum would make the
//! two loops fight (the reaper closes, maintenance reconnects); [`PoolConfig`]
//! prevents that by clamping the SQLx minimum to the bound before
//! construction (see [`PoolConfig::effective_min_connections`]), so the
//! steady state sits at `max(min, min(burst, bound))` without churn.
//!
//! [`detach`]: sqlx::PoolConnection::detach
//! [`Pool::close`]: sqlx::PgPool::close
//! [`PoolConfig`]: crate::pool::PoolConfig
//! [`PoolConfig::effective_min_connections`]: crate::pool::PoolConfig::effective_min_connections

use std::time::Duration;

use sqlx::PgPool;

/// The reaper loop's view of a pool, so the loop logic can be exercised
/// without a database.
trait IdlePool: Send + Sync + 'static {
    /// Current number of idle (not checked out) connections.
    fn num_idle(&self) -> usize;

    /// Whether [`sqlx::PgPool::close`] (or equivalent) was called; the loop
    /// refuses to touch a closed pool and exits.
    fn is_closed(&self) -> bool;

    /// Attempt to close one idle connection. Returns `true` when one was
    /// reaped, `false` when nothing could be reaped right now (no idle
    /// connection, or a queued acquirer took priority). Must not block.
    fn try_reap_one(&self) -> impl Future<Output = bool> + Send;

    /// Wait up to `budget` for the pool to close; `true` means it closed
    /// (stop the loop), `false` means the budget elapsed (next tick).
    fn wait_closed(&self, budget: Duration) -> impl Future<Output = bool> + Send;
}

/// The [`IdlePool`] implementation over a real SQLx pool.
struct SqlxIdlePool(PgPool);

impl IdlePool for SqlxIdlePool {
    fn num_idle(&self) -> usize {
        self.0.num_idle()
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    async fn try_reap_one(&self) -> bool {
        let Some(conn) = self.0.try_acquire() else {
            return false;
        };
        let conn = conn.detach();
        if sqlx::Connection::close(conn).await.is_err() {
            // Already dead on the wire: still out of the idle set, which is
            // the whole point. Log and move on.
            tracing::debug!("idle reaper: connection close failed; connection discarded");
        }
        true
    }

    async fn wait_closed(&self, budget: Duration) -> bool {
        // Wakes the moment `Pool::close()` is called instead of finishing
        // the tick first, so shutdown never waits a full interval.
        sqlx::__rt::timeout(budget, self.0.close_event())
            .await
            .is_ok()
    }
}

/// Spawn the bounded reaper for a connected pool: every `interval` (and
/// immediately at start), close idle connections beyond `max_idle`. One task
/// per pool, spawned by the pool constructors only when a bound is configured;
/// a never-bound pool keeps the pre-lane SQLx surface exactly.
///
/// The returned handle is retained by [`crate::pool::ManagedPool`] for managed
/// connections. Unmanaged constructors immediately drop it, which retains
/// SQLx's existing detach-on-drop behavior; dropping a handle is not a stop or
/// join operation.
pub(crate) fn spawn(
    pool: PgPool,
    max_idle: u32,
    interval: Duration,
) -> crate::pool::TaskHandle {
    let interval = interval.max(Duration::from_millis(1));
    tracing::debug!(
        max_idle,
        ?interval,
        "database idle-connection reaper started"
    );
    sqlx::__rt::spawn(run(SqlxIdlePool(pool), max_idle, interval))
}

/// The loop itself, generic over [`IdlePool`] for unit testing: trim the
/// excess, then sleep until the next tick or pool close, whichever comes
/// first. Never closes a connection when the idle count already sits at or
/// below the bound, and never spins when a reap is refused (a queued acquirer
/// wins the connection; the count is re-checked next tick).
async fn run(pool: impl IdlePool, max_idle: u32, interval: Duration) {
    let max_idle = usize::try_from(max_idle).unwrap_or(usize::MAX);
    loop {
        if pool.is_closed() {
            return;
        }
        while pool.num_idle() > max_idle && pool.try_reap_one().await {}
        if pool.wait_closed(interval).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;

    use super::*;

    /// Scriptable stand-in for the SQLx pool: idle count, closed flag, and a
    /// `reapable` switch that simulates `try_acquire` yielding to a queued
    /// acquirer (returns `None`, so no reap happens).
    #[derive(Clone)]
    struct MockPool {
        state: Arc<MockState>,
    }

    struct MockState {
        idle: AtomicUsize,
        closed: AtomicBool,
        reapable: AtomicBool,
        reaped: AtomicUsize,
        attempts: AtomicUsize,
        ticks: AtomicUsize,
    }

    impl MockPool {
        fn new(idle: usize) -> Self {
            Self {
                state: Arc::new(MockState {
                    idle: AtomicUsize::new(idle),
                    closed: AtomicBool::new(false),
                    reapable: AtomicBool::new(true),
                    reaped: AtomicUsize::new(0),
                    attempts: AtomicUsize::new(0),
                    ticks: AtomicUsize::new(0),
                }),
            }
        }

        fn idle(&self) -> usize {
            self.state.idle.load(Ordering::SeqCst)
        }

        fn set_idle(&self, idle: usize) {
            self.state.idle.store(idle, Ordering::SeqCst);
        }

        fn close(&self) {
            self.state.closed.store(true, Ordering::SeqCst);
        }

        fn set_reapable(&self, reapable: bool) {
            self.state.reapable.store(reapable, Ordering::SeqCst);
        }

        fn reaped(&self) -> usize {
            self.state.reaped.load(Ordering::SeqCst)
        }

        fn attempts(&self) -> usize {
            self.state.attempts.load(Ordering::SeqCst)
        }

        fn ticks(&self) -> usize {
            self.state.ticks.load(Ordering::SeqCst)
        }
    }

    impl IdlePool for MockPool {
        fn num_idle(&self) -> usize {
            self.idle()
        }

        fn is_closed(&self) -> bool {
            self.state.closed.load(Ordering::SeqCst)
        }

        async fn try_reap_one(&self) -> bool {
            self.state.attempts.fetch_add(1, Ordering::SeqCst);
            if !self.state.reapable.load(Ordering::SeqCst) || self.idle() == 0 {
                return false;
            }
            self.state.idle.fetch_sub(1, Ordering::SeqCst);
            self.state.reaped.fetch_add(1, Ordering::SeqCst);
            true
        }

        async fn wait_closed(&self, budget: Duration) -> bool {
            tokio::time::sleep(budget).await;
            self.state.ticks.fetch_add(1, Ordering::SeqCst);
            self.state.closed.load(Ordering::SeqCst)
        }
    }

    const TICK: Duration = Duration::from_millis(2);

    async fn eventually<F: FnMut() -> bool>(mut condition: F) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("condition not reached in time");
    }

    #[tokio::test]
    async fn trims_surplus_idle_down_to_the_bound() {
        let pool = MockPool::new(7);
        let reaper = pool.clone();
        let handle = tokio::spawn(run(pool, 5, TICK));
        eventually(|| reaper.idle() == 5 && reaper.reaped() == 2).await;

        // A later burst of returns is trimmed back on the next tick, too.
        reaper.set_idle(9);
        eventually(|| reaper.idle() == 5 && reaper.reaped() == 6).await;

        reaper.close();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("the reaper exits once the pool closes")
            .expect("reaper task does not panic");
    }

    #[tokio::test]
    async fn never_reaps_at_or_below_the_bound() {
        // Exactly at the bound: zero reap attempts, idle untouched.
        let pool = MockPool::new(5);
        let observed = pool.clone();
        let handle = tokio::spawn(run(pool, 5, TICK));
        eventually(|| observed.ticks() >= 3).await;
        observed.close();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("reaper exits on close")
            .expect("reaper task does not panic");
        assert_eq!(observed.attempts(), 0, "no reap attempt at the bound");
        assert_eq!(observed.idle(), 5);

        // Below the bound: same.
        let pool = MockPool::new(3);
        let observed = pool.clone();
        let handle = tokio::spawn(run(pool, 5, TICK));
        eventually(|| observed.ticks() >= 3).await;
        observed.close();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("reaper exits on close")
            .expect("reaper task does not panic");
        assert_eq!(observed.attempts(), 0, "no reap attempt below the bound");
        assert_eq!(observed.idle(), 3);
    }

    #[tokio::test]
    async fn yields_to_queued_acquirers_instead_of_stealing() {
        let pool = MockPool::new(7);
        // Simulate waiters in front of the reaper's tickets: every
        // `try_acquire` returns None, so nothing may be reaped...
        pool.set_reapable(false);
        let observed = pool.clone();
        let handle = tokio::spawn(run(pool, 5, TICK));
        eventually(|| observed.attempts() >= 2).await;
        assert_eq!(observed.idle(), 7, "refused reaps must not shrink the pool");
        assert_eq!(observed.reaped(), 0);

        // ...once the waiters are gone, the bound is enforced normally.
        observed.set_reapable(true);
        eventually(|| observed.idle() == 5).await;

        observed.close();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("reaper exits on close")
            .expect("reaper task does not panic");
    }

    #[tokio::test]
    async fn exits_immediately_on_a_pool_that_is_already_closed() {
        let pool = MockPool::new(9);
        pool.close();
        let observed = pool.clone();
        tokio::time::timeout(Duration::from_secs(5), run(pool, 1, TICK))
            .await
            .expect("a closed pool stops the loop before the first tick");
        assert_eq!(observed.attempts(), 0, "a closed pool is never touched");
    }

    /// Test-only decorator that reports when the real SQLx close wait is pending.
    struct SignaledSqlxPool {
        inner: SqlxIdlePool,
        wait_pending: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl IdlePool for SignaledSqlxPool {
        fn num_idle(&self) -> usize {
            self.inner.num_idle()
        }

        fn is_closed(&self) -> bool {
            self.inner.is_closed()
        }

        async fn try_reap_one(&self) -> bool {
            self.inner.try_reap_one().await
        }

        async fn wait_closed(&self, budget: Duration) -> bool {
            let mut wait = Box::pin(self.inner.wait_closed(budget));
            poll_fn(|cx| match std::future::Future::poll(wait.as_mut(), cx) {
                Poll::Ready(closed) => Poll::Ready(closed),
                Poll::Pending => {
                    if let Some(signal) = self
                        .wait_pending
                        .lock()
                        .expect("close-wait signal lock should not be poisoned")
                        .take()
                    {
                        let _ = signal.send(());
                    }
                    Poll::Pending
                }
            })
            .await
        }
    }

    #[tokio::test]
    async fn pool_close_interrupts_sqlx_reaper_wait() {
        // A lazy pool opens no connections, so this exercises the real
        // close_event() path without requiring a database or network access.
        let pool = PgPool::connect_lazy("postgres://postgres@localhost/postgres")
            .expect("lazy pool URL should parse");
        let (wait_pending_tx, wait_pending_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(run(
            SignaledSqlxPool {
                inner: SqlxIdlePool(pool.clone()),
                wait_pending: Mutex::new(Some(wait_pending_tx)),
            },
            0,
            Duration::from_secs(60),
        ));

        // A yield only lets the task run; it does not prove that the task reached
        // wait_closed. Wait until the real SQLx wait future has returned Pending,
        // so close() interrupts an existing wait rather than winning the initial
        // is_closed check or racing the task's first scheduled poll.
        tokio::time::timeout(Duration::from_secs(1), wait_pending_rx)
            .await
            .expect("reaper must enter its SQLx close-event wait before pool close")
            .expect("reaper exited before entering its SQLx close-event wait");

        // Bound the close side as well as the join. If close itself exceeds its
        // guard, abort is only test cleanup; the subsequent bounded join ensures
        // that this failure path cannot leave an unbounded await in the test.
        let close_result =
            tokio::time::timeout(Duration::from_secs(1), pool.close()).await;
        if close_result.is_err() {
            handle.abort();
        }
        let join_result = tokio::time::timeout(Duration::from_secs(1), handle).await;
        match (close_result, join_result) {
            (Ok(()), Ok(Ok(()))) => {}
            (Err(_), _) => panic!("pool close did not complete within its one-second guard"),
            (Ok(()), Err(_)) => {
                panic!("pool close did not interrupt the reaper's long wait before the join guard")
            }
            (Ok(()), Ok(Err(error))) => panic!("reaper task failed during join: {error}"),
        }
    }

    #[tokio::test]
    async fn zero_bound_keeps_no_idle_connections() {
        // `postgres.max_idle_conns = 0`: every returned connection goes away.
        let pool = MockPool::new(4);
        let observed = pool.clone();
        let handle = tokio::spawn(run(pool, 0, TICK));
        eventually(|| observed.idle() == 0).await;
        assert_eq!(observed.reaped(), 4);
        observed.close();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("reaper exits on close")
            .expect("reaper task does not panic");
    }
}
