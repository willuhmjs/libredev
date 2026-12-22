//! The coordination seam (spec 21 section 2.5's process-local half).
//!
//! Spec 21 section 2.5 gives the replica-level guarantees: singleton
//! background jobs guarded by `pg_try_advisory_lock`, replica membership
//! rows with heartbeat/staleness/dead-letter rules, and shard ownership for
//! scaling scans. Those belong to the R5.3-B coordination lane, not here.
//! What this lane owns is the seam they plug into, so realtime code (and
//! future schedulers) can ask "should this replica run the singleton work
//! right now" without depending on R5.3-B's landing order.
//!
//! [`NoopCoordination`] is the honest single-replica default: every job
//! runs here, always. R5.3-B replaces the hub's installed implementation
//! with the advisory-lock leader; no call site changes.

use std::future::Future;
use std::sync::Arc;

/// Ask whether this replica currently owns a named singleton job.
///
/// Implementations must be cheap and non-blocking: schedulers poll this on
/// a tick, never hold a lock across work (spec 21 section 2.5: advisory
/// locks are per-connection, try-lock only, released promptly).
#[async_trait::async_trait]
pub trait Coordination: Send + Sync + 'static {
    /// Whether this replica may run `job` right now. `false` means another
    /// replica holds it (or coordination is degraded); the caller skips the
    /// tick and retries on its next poll.
    async fn owns(&self, job: &SingletonJob) -> bool;
}

/// A named background job that must run on at most one replica at a time
/// (spec 21 section 2.5's singleton list: TTL enforcement, cost aggregation,
/// prebuild pool refill, and so on). The name is the advisory-lock key
/// material; keep it stable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SingletonJob {
    /// Stable identifier, e.g. `"ttl-enforcement"`.
    pub name: &'static str,
}

impl SingletonJob {
    /// A singleton job by stable name.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }
}

/// Single-replica coordination: always the owner. This is correct while
/// one replica runs (the default deployment) and is what
/// [`super::RealtimeHub`] installs until the R5.3-B lane provides the
/// advisory-lock implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCoordination;

#[async_trait::async_trait]
impl Coordination for NoopCoordination {
    async fn owns(&self, _job: &SingletonJob) -> bool {
        true
    }
}

/// The hub's installed coordination handle. R5.3-B swaps the value on the
/// hub once its advisory-lock implementation lands; schedulers read it per
/// tick.
pub type CoordinationHandle = Arc<dyn Coordination>;

/// Run `work` only while this replica owns `job`, polling `owns` on the
/// given cadence through [`Coordination`] (helper for scheduler authors;
/// R5.3-B's tests exercise the guard without a database).
pub async fn run_when_owned<F, Fut>(
    coordination: &CoordinationHandle,
    job: &SingletonJob,
    poll: std::time::Duration,
    mut work: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    loop {
        if coordination.owns(job).await {
            work().await;
        }
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn noop_always_owns_and_runs_the_work() {
        let coordination: CoordinationHandle = Arc::new(NoopCoordination);
        let job = SingletonJob::new("test-singleton");
        assert!(coordination.owns(&job).await);

        let runs = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&runs);
        let driver = tokio::spawn(async move {
            run_when_owned(
                &coordination,
                &job,
                std::time::Duration::from_millis(5),
                move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                },
            )
            .await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        driver.abort();
        assert!(runs.load(Ordering::Relaxed) >= 3, "polled the tick");
    }
}
