//! Session-advisory-lock leader election with a durable fenced registry.
//!
//! Two halves, per spec 21 §2.6 and migration `0039_ha_control_plane`:
//!
//! - The **lock** is `pg_try_advisory_lock(section.key())` held on one
//!   dedicated pool connection for the whole term. A session advisory lock
//!   dies with its connection, so a crashed, partitioned, or killed leader
//!   releases the section automatically - there is no lease expiry to tune
//!   and no stale-lock garbage collection. Unlike [`libredev_db::coord`]'s
//!   transaction-scoped sections (tick work, lock lives = transaction
//!   lives), leadership is long-lived by nature: exactly this connection's
//!   lifetime is the term.
//! - The **registry row** in `coordination_leaders` records the current
//!   holder and hands out a monotonically increasing `fencing_token` per
//!   acquisition (assigned under the lock, so tokens are totally ordered by
//!   term). Guarded writers can carry the token and reject work attempted by
//!   a stale ex-leader that wakes late.
//!
//! Liveness checks are pings on the lock connection itself: a successful
//! query proves the backend is alive, and an alive backend still holds our
//! session lock (no one else can take a held advisory lock). A failed ping
//! ends the term - we never re-verify the lock out-of-band because there is
//! no honest out-of-band answer.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgConnection;
use uuid::Uuid;

/// How often a candidate probes for the lock and a leader renews its
/// registry row. Renewing is bookkeeping only; correctness is the session
/// lock, so this is a latency knob, not a safety knob.
pub const LEADER_POLL: Duration = Duration::from_secs(5);

/// Term transitions: `Some(fencing_token)` when this replica wins, `None`
/// when it loses (connection death, deliberate step-down, shutdown).
/// Handlers must be idempotent: a loss may be reported after work already
/// ran, and wins/losses alternate for as long as the election runs.
pub type TermChange =
    Arc<dyn Fn(Option<i64>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static>;

/// One running election. Dropping the handle ends the term (best-effort
/// `pg_advisory_unlock`) and stops the driver task.
#[derive(Clone)]
pub struct LeaderHandle {
    inner: Arc<LeaderInner>,
}

struct LeaderInner {
    leader: AtomicBool,
    fencing_token: AtomicI64,
    stop: AtomicBool,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for LeaderHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LeaderHandle")
            .field("leader", &self.is_leader())
            .field("fencing_token", &self.fencing_token())
            .finish_non_exhaustive()
    }
}

impl LeaderHandle {
    /// Start an election for `section`. `node` identifies this replica in
    /// `coordination_leaders.holder` (use a fresh `Uuid::now_v7()` per
    /// process). `on_change` fires on every term transition, off the
    /// election task (a slow handler delays only this handle's next
    /// transition, never the lock's liveness checks).
    #[must_use]
    pub fn spawn(
        pool: PgPool,
        section: libredev_db::coord::LockSection,
        node: Uuid,
        poll_interval: Duration,
        on_change: TermChange,
    ) -> Self {
        let inner = Arc::new(LeaderInner {
            leader: AtomicBool::new(false),
            fencing_token: AtomicI64::new(0),
            stop: AtomicBool::new(false),
            task: Mutex::new(None),
        });
        let driver_inner = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            run_election(pool, section, node, poll_interval, driver_inner, on_change).await;
        });
        *inner.task.lock().expect("leader task lock") = Some(task);
        Self { inner }
    }

    /// Whether this replica currently holds the section.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.inner.leader.load(Ordering::SeqCst)
    }

    /// The fencing token of the current term, or `0` while not leader.
    /// Tokens strictly increase across the whole deployment.
    #[must_use]
    pub fn fencing_token(&self) -> i64 {
        self.inner.fencing_token.load(Ordering::SeqCst)
    }

    /// Give up leadership (if held) and stop probing.
    pub async fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        let task = self.inner.task.lock().expect("leader task lock").take();
        if let Some(task) = task {
            let _ = tokio::time::timeout(Duration::from_secs(15), task).await;
        }
    }
}

impl Drop for LeaderInner {
    fn drop(&mut self) {
        // Last handle gone: stop and abort the driver. The lock connection
        // is detached, so dropping the aborted task's state closes it and
        // the session lock dies with the backend (no stranded lock).
        self.stop.store(true, Ordering::SeqCst);
        if let Some(task) = self.task.get_mut().ok().and_then(Option::take) {
            task.abort();
        }
    }
}

async fn run_election(
    pool: PgPool,
    section: libredev_db::coord::LockSection,
    node: Uuid,
    poll_interval: Duration,
    inner: std::sync::Weak<LeaderInner>,
    on_change: TermChange,
) {
    let section_name = section.name();
    let key = section.key();
    // The driver holds only a Weak handle: a strong one would keep
    // LeaderInner alive and its Drop (which sets `stop`) could never run -
    // the last handle dropping must end the election.
    while !stop_requested(&inner) {
        // Candidate loop: probe on a pooled connection and detach only
        // when the probe wins. Losing probes return the connection.
        let mut probe = match pool.acquire().await {
            Ok(conn) => conn,
            Err(error) => {
                tracing::warn!(%error, section = %section_name, "leader election: database unavailable, retrying");
                sleep_stoppable(&inner, poll_interval).await;
                continue;
            }
        };
        match probe_lock(&mut probe, key).await {
            Ok(true) => {}
            Ok(false) => {
                sleep_stoppable(&inner, poll_interval).await;
                continue;
            }
            Err(error) => {
                tracing::warn!(%error, section = %section_name, "leader election: probe failed, retrying");
                sleep_stoppable(&inner, poll_interval).await;
                continue;
            }
        }
        // Won: detach from the pool so the lock's lifetime is a dedicated
        // backend. A PoolConnection dropped (or leaked by a task abort)
        // returns to the pool with the session lock still held; a detached
        // PgConnection closes, and the lock dies with the backend - which
        // is exactly the crash semantics the election promises.
        let mut conn = probe.detach();
        let token = match register_term(&mut conn, &section_name, node).await {
            Ok(token) => token,
            Err(error) => {
                // The row write failed (or died mid-registration): release
                // and retry; a half-written term must not be announced.
                tracing::warn!(%error, section = %section_name, "leader election: registry write failed, retrying");
                let _ = release_lock(&mut conn, key).await;
                sleep_stoppable(&inner, poll_interval).await;
                continue;
            }
        };
        let Some(announcer) = inner.upgrade() else {
            // Every handle vanished while acquiring: tear the term down
            // honestly (nobody is left to observe it) and end the task.
            let _ = release_lock(&mut conn, key).await;
            let _ = mark_released(&mut conn, &section_name, node).await;
            return;
        };
        tracing::info!(
            section = %section_name,
            %node,
            fencing_token = token,
            "leader election: this replica is now the leader"
        );
        announcer.fencing_token.store(token, Ordering::SeqCst);
        announcer.leader.store(true, Ordering::SeqCst);
        drop(announcer);
        on_change(Some(token)).await;

        // Term loop: a ping that succeeds proves the backend (and therefore
        // our session lock) is alive; stamp the registry row so observers
        // can name a live holder.
        let lost = loop {
            if stop_requested(&inner) {
                break false;
            }
            sleep_stoppable(&inner, poll_interval).await;
            if stop_requested(&inner) {
                break false;
            }
            match renew(&mut conn, &section_name, node).await {
                Ok(()) => {}
                Err(error) => {
                    tracing::warn!(
                        %error,
                        section = %section_name,
                        fencing_token = token,
                        "leader election: lock connection lost, stepping down"
                    );
                    break true;
                }
            }
        };

        if let Some(announcer) = inner.upgrade() {
            announcer.leader.store(false, Ordering::SeqCst);
            announcer.fencing_token.store(0, Ordering::SeqCst);
        }
        if !lost {
            let _ = release_lock(&mut conn, key).await;
            let _ = mark_released(&mut conn, &section_name, node).await;
            tracing::info!(section = %section_name, %node, "leader election: stepped down");
        }
        on_change(None).await;
        drop(conn);
    }
}

/// `pg_try_advisory_lock` on `conn`'s session. The lock survives until this
/// connection dies or we unlock - that lifetime IS the term.
async fn probe_lock(conn: &mut PgConnection, key: i64) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut *conn)
        .await
}

async fn release_lock(conn: &mut PgConnection, key: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// Assign the next fencing token and claim the row, one statement, run
/// while our session lock is held - the token sequence is therefore
/// consistent with the lock's term order.
async fn register_term(
    conn: &mut PgConnection,
    section: &str,
    node: Uuid,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "INSERT INTO coordination_leaders (section, holder, fencing_token, acquired_at, renewed_at)
         VALUES ($1, $2, COALESCE((SELECT fencing_token FROM coordination_leaders WHERE section = $1), 0) + 1, now(), now())
         ON CONFLICT (section) DO UPDATE
           SET holder = EXCLUDED.holder,
               fencing_token = coordination_leaders.fencing_token + 1,
               acquired_at = now(),
               renewed_at = now(),
               released_at = NULL
         RETURNING fencing_token",
    )
    .bind(section)
    .bind(node)
    .fetch_one(&mut *conn)
    .await
}

async fn renew(conn: &mut PgConnection, section: &str, node: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE coordination_leaders SET renewed_at = now() WHERE section = $1 AND holder = $2",
    )
    .bind(section)
    .bind(node)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn mark_released(
    conn: &mut PgConnection,
    section: &str,
    node: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE coordination_leaders SET released_at = now() WHERE section = $1 AND holder = $2",
    )
    .bind(section)
    .bind(node)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// Whether the election should stop: an explicit `stop` flag, or every
/// handle gone (the Weak is dead, nothing can observe the term anymore).
fn stop_requested(inner: &std::sync::Weak<LeaderInner>) -> bool {
    match inner.upgrade() {
        Some(inner) => inner.stop.load(Ordering::SeqCst),
        None => true,
    }
}

/// Sleep that wakes early when the handle is shutting down, so a stop never
/// waits a full poll interval. Holds no strong reference: sleeping must not
/// keep `LeaderInner` (and therefore the drop-driven stop) alive.
async fn sleep_stoppable(inner: &std::sync::Weak<LeaderInner>, poll: Duration) {
    const TICK: Duration = Duration::from_millis(50);
    let mut waited = Duration::ZERO;
    while waited < poll {
        if stop_requested(inner) {
            return;
        }
        let step = TICK.min(poll.saturating_sub(waited));
        tokio::time::sleep(step).await;
        waited += step;
    }
}

/// The deployment's currently recorded leader for `section`, from the
/// durable registry (observability; `renewed_at` staleness tells observers
/// the row is behind a dead holder).
pub async fn recorded_leader(
    pool: &PgPool,
    section: libredev_db::coord::LockSection,
) -> Result<Option<RecordedLeader>, sqlx::Error> {
    sqlx::query_as::<_, RecordedLeader>(
        "SELECT section, holder, fencing_token, acquired_at, renewed_at, released_at
         FROM coordination_leaders WHERE section = $1",
    )
    .bind(section.name())
    .fetch_optional(pool)
    .await
}

/// A row of `coordination_leaders`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RecordedLeader {
    /// Lock section name.
    pub section: String,
    /// Holder node id of the last (or current) term.
    pub holder: Uuid,
    /// Fencing token of that term.
    pub fencing_token: i64,
    /// When that term was won.
    pub acquired_at: chrono::DateTime<chrono::Utc>,
    /// Last heartbeat stamped by the holder.
    pub renewed_at: chrono::DateTime<chrono::Utc>,
    /// Set when the holder deliberately released the lock.
    pub released_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use libredev_db::coord::LockSection;

    #[test]
    fn registry_names_are_stable_lock_keys() {
        // The durable registry keys on `name()`; two variants mapping to one
        // name would silently share a term.
        assert_eq!(
            LockSection::MeshCoordinatorLeader.name(),
            "mesh-coordinator-leader"
        );
        assert_eq!(LockSection::Leader("x").name(), "leader:x");
        assert_ne!(
            LockSection::MeshCoordinatorLeader.key(),
            LockSection::Leader("x").key()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sleep_stoppable_wakes_on_stop() {
        let inner = Arc::new(LeaderInner {
            leader: AtomicBool::new(false),
            fencing_token: AtomicI64::new(0),
            stop: AtomicBool::new(false),
            task: Mutex::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let sleeper = {
            tokio::spawn(async move { sleep_stoppable(&weak, Duration::from_secs(3600)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        inner.stop.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_millis(200), sleeper)
            .await
            .expect("stop wakes the sleeper")
            .expect("sleep task joined");
    }

    #[tokio::test(start_paused = true)]
    async fn sleep_stoppable_wakes_when_the_handle_is_gone() {
        let inner = Arc::new(LeaderInner {
            leader: AtomicBool::new(false),
            fencing_token: AtomicI64::new(0),
            stop: AtomicBool::new(false),
            task: Mutex::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let sleeper = {
            tokio::spawn(async move { sleep_stoppable(&weak, Duration::from_secs(3600)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(inner); // no stop flag, but nobody can observe the term anymore
        tokio::time::timeout(Duration::from_millis(200), sleeper)
            .await
            .expect("a dead handle ends the sleep")
            .expect("sleep task joined");
    }
}
