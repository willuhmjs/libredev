//! PostgreSQL-backed storage for agent-reported TCP listening ports.
//!
//! The HTTP routes in [`crate::portforward`] authenticate the agent and the
//! user before calling this store. This module deliberately has no auth or
//! route concerns: its job is to make the latest snapshot durable and to
//! enforce the storage invariants shared by every replica.
//!
//! There is one row per agent. A newer `collected_at` replaces the row; an
//! equal-timestamp retry is a no-op, and an older delayed report cannot
//! overwrite a newer snapshot. Organization and workspace ids are derived
//! from the agent's current build chain by SQL, never supplied by the agent.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

/// A snapshot becomes stale after three normal ten-second scan intervals plus
/// reporting/redial slack. This is a read projection, not a deletion rule.
pub const LISTENING_PORTS_STALE_AFTER: Duration = Duration::seconds(45);
/// Keep stale evidence available for diagnostics, but bound the table. GC is
/// traffic-driven and bounded; it does not require a new leader-election job.
pub const LISTENING_PORTS_RETENTION: Duration = Duration::hours(24);
/// Maximum rows removed by each of the two idempotent GC statements.
pub const LISTENING_PORTS_GC_BATCH_LIMIT: i64 = 256;

/// The durable latest-state row for one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPortsSnapshot {
    pub agent_id: Uuid,
    pub organization_id: Uuid,
    pub workspace_id: Uuid,
    pub ports: Vec<u16>,
    pub collected_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
}

/// Result of attempting to record a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// The row was inserted or replaced by a newer snapshot.
    Recorded,
    /// An equal-timestamp retry left the existing row unchanged.
    Replayed,
    /// A delayed older report left the newer row unchanged.
    Stale,
}

/// Storage failures are kept separate from HTTP errors so the store can also
/// be exercised directly by PostgreSQL integration tests.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("listening-port database failure: {0}")]
    Database(#[from] sqlx::Error),
    #[error("agent {0} is not attached to a live workspace build")]
    AgentNotFound(Uuid),
    #[error("port {0} is reserved and cannot be reported")]
    ReservedPort(u16),
    #[error("stored port {0} cannot be represented as u16")]
    InvalidStoredPort(i32),
    #[error("garbage-collection batch limit must be positive")]
    InvalidBatchLimit,
    #[error("retention cutoff is outside the supported timestamp range")]
    InvalidRetention,
}

/// A cloneable handle to the shared registry. All replicas construct this
/// from the same `PgPool`; no process-local snapshot map is involved.
#[derive(Debug, Clone)]
pub struct ListeningPortStore {
    pool: PgPool,
}

impl ListeningPortStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Record a report using the server clock for both timestamps.
    ///
    /// # Errors
    /// Returns a storage error, a reserved port, or an agent whose live build
    /// chain disappeared after authentication.
    pub async fn record(
        &self,
        agent_id: Uuid,
        ports: Vec<u16>,
    ) -> Result<RecordOutcome, StoreError> {
        let now = Utc::now();
        self.record_at(agent_id, ports, now, now).await
    }

    /// Record a report with explicit server timestamps. The explicit clock is
    /// useful for deterministic replay/staleness tests; production callers
    /// use [`Self::record`].
    ///
    /// # Errors
    /// Returns a storage error, a reserved port, or an agent whose live build
    /// chain disappeared after authentication.
    pub async fn record_at(
        &self,
        agent_id: Uuid,
        ports: Vec<u16>,
        collected_at: DateTime<Utc>,
        received_at: DateTime<Utc>,
    ) -> Result<RecordOutcome, StoreError> {
        let ports = canonical_ports(&ports)?;
        let row = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO agent_listening_ports
                 (agent_id, organization_id, workspace_id, ports, collected_at, received_at)
             SELECT a.id, w.organization_id, w.id, $2::integer[], $3, $4
               FROM workspace_agents a
               JOIN workspace_resources r ON r.id = a.resource_id
               JOIN workspace_builds b ON b.job_id = r.job_id
               JOIN workspaces w ON w.id = b.workspace_id
              WHERE a.id = $1 AND a.deleted_at IS NULL AND w.deleted_at IS NULL
             ON CONFLICT (agent_id) DO UPDATE
                 SET organization_id = EXCLUDED.organization_id,
                     workspace_id = EXCLUDED.workspace_id,
                     ports = EXCLUDED.ports,
                     collected_at = EXCLUDED.collected_at,
                     received_at = EXCLUDED.received_at,
                     updated_at = now()
               WHERE agent_listening_ports.collected_at < EXCLUDED.collected_at
             RETURNING agent_id",
        )
        .bind(agent_id)
        .bind(ports)
        .bind(collected_at)
        .bind(received_at)
        .fetch_optional(&self.pool)
        .await?;
        if row.is_some() {
            return Ok(RecordOutcome::Recorded);
        }

        // No RETURNING row means either the agent/build chain vanished or the
        // conflict predicate rejected a replay/older report. Distinguish those
        // cases without ever writing another agent's row.
        let Some(existing) = self.snapshot(agent_id).await? else {
            return Err(StoreError::AgentNotFound(agent_id));
        };
        if existing.collected_at > collected_at {
            Ok(RecordOutcome::Stale)
        } else {
            Ok(RecordOutcome::Replayed)
        }
    }

    /// Load the latest row by agent id.
    ///
    /// # Errors
    /// Returns a database error or an invalid stored port value.
    pub async fn snapshot(
        &self,
        agent_id: Uuid,
    ) -> Result<Option<ListeningPortsSnapshot>, StoreError> {
        let row = sqlx::query_as::<_, SnapshotRow>(
            "SELECT agent_id, organization_id, workspace_id, ports, collected_at, received_at
               FROM agent_listening_ports
              WHERE agent_id = $1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(SnapshotRow::into_snapshot).transpose()
    }

    /// Load a row only when it belongs to the authorized workspace. A
    /// workspace mismatch is indistinguishable from no data to the caller.
    ///
    /// # Errors
    /// Returns a database error or an invalid stored port value.
    pub async fn snapshot_for_workspace(
        &self,
        agent_id: Uuid,
        workspace_id: Uuid,
    ) -> Result<Option<ListeningPortsSnapshot>, StoreError> {
        let row = sqlx::query_as::<_, SnapshotRow>(
            "SELECT agent_id, organization_id, workspace_id, ports, collected_at, received_at
               FROM agent_listening_ports
              WHERE agent_id = $1 AND workspace_id = $2",
        )
        .bind(agent_id)
        .bind(workspace_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(SnapshotRow::into_snapshot).transpose()
    }

    /// Run one bounded GC pass using the default retention window.
    ///
    /// Both statements are idempotent and use `SKIP LOCKED`; concurrent
    /// replicas may therefore run the same pass without needing a leader or
    /// duplicating work on a row.
    ///
    /// # Errors
    /// Returns a database error or an out-of-range retention cutoff.
    pub async fn collect_garbage(&self, now: DateTime<Utc>) -> Result<u64, StoreError> {
        let cutoff = now
            .checked_sub_signed(LISTENING_PORTS_RETENTION)
            .ok_or(StoreError::InvalidRetention)?;
        self.collect_garbage_before(cutoff, LISTENING_PORTS_GC_BATCH_LIMIT)
            .await
    }

    /// Run bounded GC with an explicit cutoff. Expired rows and rows whose
    /// agent/workspace chain no longer resolves are removed independently.
    ///
    /// # Errors
    /// Returns a database error when `batch_limit` is not positive.
    pub async fn collect_garbage_before(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: i64,
    ) -> Result<u64, StoreError> {
        if batch_limit <= 0 {
            return Err(StoreError::InvalidBatchLimit);
        }
        let expired = sqlx::query(
            "DELETE FROM agent_listening_ports
              WHERE agent_id IN (
                    SELECT agent_id
                      FROM agent_listening_ports
                     WHERE collected_at < $1
                     ORDER BY collected_at, agent_id
                     LIMIT $2
                     FOR UPDATE SKIP LOCKED
              )",
        )
        .bind(cutoff)
        .bind(batch_limit)
        .execute(&self.pool)
        .await?
        .rows_affected();

        let orphaned = sqlx::query(
            "DELETE FROM agent_listening_ports lp
              WHERE lp.agent_id IN (
                    SELECT candidate.agent_id
                      FROM agent_listening_ports candidate
                     WHERE NOT EXISTS (
                           SELECT 1
                             FROM workspace_agents a
                             JOIN workspace_resources r ON r.id = a.resource_id
                             JOIN workspace_builds b ON b.job_id = r.job_id
                             JOIN workspaces w ON w.id = b.workspace_id
                            WHERE a.id = candidate.agent_id
                              AND a.deleted_at IS NULL
                              AND w.deleted_at IS NULL
                              AND w.id = candidate.workspace_id
                              AND w.organization_id = candidate.organization_id
                     )
                     ORDER BY candidate.collected_at, candidate.agent_id
                     LIMIT $1
                     FOR UPDATE SKIP LOCKED
              )",
        )
        .bind(batch_limit)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(expired.saturating_add(orphaned))
    }
}

/// Canonicalize and validate the small, bounded report before it reaches SQL.
fn canonical_ports(reported: &[u16]) -> Result<Vec<i32>, StoreError> {
    let mut ports = Vec::with_capacity(reported.len());
    for port in reported {
        if *port < 9 {
            return Err(StoreError::ReservedPort(*port));
        }
        ports.push(i32::from(*port));
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

#[derive(Debug, sqlx::FromRow)]
struct SnapshotRow {
    agent_id: Uuid,
    organization_id: Uuid,
    workspace_id: Uuid,
    ports: Vec<i32>,
    collected_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
}

impl SnapshotRow {
    fn into_snapshot(self) -> Result<ListeningPortsSnapshot, StoreError> {
        let ports = self
            .ports
            .into_iter()
            .map(|port| u16::try_from(port).map_err(|_| StoreError::InvalidStoredPort(port)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ListeningPortsSnapshot {
            agent_id: self.agent_id,
            organization_id: self.organization_id,
            workspace_id: self.workspace_id,
            ports,
            collected_at: self.collected_at,
            received_at: self.received_at,
        })
    }
}

/// Whether a snapshot is beyond the read-side freshness bound at `now`.
#[must_use]
pub fn is_stale(snapshot: &ListeningPortsSnapshot, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(snapshot.collected_at)
        .to_std()
        .is_ok_and(|age| age > LISTENING_PORTS_STALE_AFTER.to_std().expect("positive span"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ports_are_sorted_deduped_and_bounded() {
        assert_eq!(canonical_ports(&[9, 9, 443, 22]).unwrap(), vec![9, 22, 443]);
        assert_eq!(canonical_ports(&[65535]).unwrap(), vec![65535]);
        assert!(matches!(
            canonical_ports(&[8]),
            Err(StoreError::ReservedPort(8))
        ));
    }

    #[test]
    fn staleness_uses_the_snapshot_timestamp() {
        let now = Utc::now();
        let snapshot = ListeningPortsSnapshot {
            agent_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            workspace_id: Uuid::new_v4(),
            ports: vec![8080],
            collected_at: now - LISTENING_PORTS_STALE_AFTER - Duration::seconds(1),
            received_at: now,
        };
        assert!(is_stale(&snapshot, now));
        assert!(!is_stale(&snapshot, snapshot.collected_at));
    }
}
