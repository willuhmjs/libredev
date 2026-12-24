//! The `realtime::coordination::Coordination` seam, leader-backed.
//!
//! [`crate::realtime::coordination::NoopCoordination`] is correct for one
//! replica; with several, a named singleton job must run only where the
//! lease is held. This implementation takes one [`LeaderElection`] per job
//! name (lazily, on first `owns` call - the singleton list is small and
//! closed, so the set of elections a deployment runs is bounded by the
//! scheduler registry, not by traffic) and answers `owns` from the
//! election's in-process term bit: no database round-trip on the tick path.
//!
//! Each lease is the session advisory lock for
//! `LockSection::Leader(job.name)` plus its fenced `coordination_leaders`
//! row, so a named job's ownership is observable and fenced exactly like
//! the mesh coordinator's.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_db::coord::LockSection;

use super::leader::{LEADER_POLL, LeaderHandle, TermChange};
use crate::realtime::coordination::{Coordination, SingletonJob};

/// Leader-backed singleton-job coordination.
pub struct LeaderCoordination {
    pool: PgPool,
    node: Uuid,
    poll: Duration,
    /// Optional term-change sink handed to every spawned election (e.g. to
    /// start/stop the guarded job eagerly instead of polling `owns`).
    on_change: Option<TermChange>,
    elections: Mutex<HashMap<&'static str, LeaderHandle>>,
}

impl std::fmt::Debug for LeaderCoordination {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LeaderCoordination")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl LeaderCoordination {
    /// Build the coordinator for this replica (`node` identifies it in the
    /// durable registry; pass one `Uuid::now_v7()` per process).
    #[must_use]
    pub fn new(pool: PgPool, node: Uuid) -> Self {
        Self {
            pool,
            node,
            poll: LEADER_POLL,
            on_change: None,
            elections: Mutex::new(HashMap::new()),
        }
    }

    /// Attach a term-change sink for every job lease (see [`TermChange`]).
    #[must_use]
    pub fn with_term_changes(mut self, on_change: TermChange) -> Self {
        self.on_change = Some(on_change);
        self
    }

    fn election(&self, job: &SingletonJob) -> LeaderHandle {
        let mut guard = match self.elections.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let handle = guard.entry(job.name).or_insert_with(|| {
            LeaderHandle::spawn(
                self.pool.clone(),
                LockSection::Leader(job.name),
                self.node,
                self.poll,
                self.on_change
                    .clone()
                    .unwrap_or_else(|| Arc::new(|_| Box::pin(async {}))),
            )
        });
        handle.clone()
    }

    /// Stop every held lease (shutdown path).
    pub async fn shutdown(&self) {
        let handles: Vec<_> = self
            .elections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for handle in handles {
            handle.shutdown().await;
        }
    }
}

#[async_trait]
impl Coordination for LeaderCoordination {
    async fn owns(&self, job: &SingletonJob) -> bool {
        self.election(job).is_leader()
    }
}
