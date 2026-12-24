//! Durable transactional outbox for post-commit audit export.
//!
//! Mutating handlers call [`super::AuditRecorder::record_tx`] on their open
//! transaction. When an outbox is attached the recorder also inserts one
//! `audit_export_outbox` row on that same connection, so the audit row, the
//! domain mutation, and the queued export commit or roll back together. A
//! crash after commit can therefore never lose a security event: the queued
//! row survives, and [`AuditDispatcher::dispatch_once`] fans it out to the
//! exporters on a later tick.
//!
//! Delivery semantics:
//!
//! - **At-least-once.** A row is deleted only after every exporter accepted
//!   it. A failure between "exporter received" and "row deleted" redelivers;
//!   consumers deduplicate on the event `id`.
//! - **Ordered.** Rows are claimed with `id ASC` and dispatched in that
//!   order. A failing row stops the tick (head-of-line blocking) so later
//!   events never overtake it; the attempt budget bounds how long a poison
//!   row can block, after which it moves to the `dead` quarantine.
//! - **Backoff and quarantine.** Each failed attempt doubles the delay up to
//!   [`OutboxConfig::max_backoff`]. After [`OutboxConfig::max_attempts`]
//!   claims the row becomes `dead` for operator review;
//!   [`AuditOutbox::requeue_dead`] returns quarantined rows to the queue.
//! - **Multi-replica safe.** Claims use `FOR UPDATE SKIP LOCKED` plus a
//!   lease, so replicas never dispatch the same row twice concurrently and a
//!   crashed dispatcher's rows become due again when the lease expires.

use std::{sync::Arc, time::Duration};

use serde_json::Value;
use sqlx::{PgConnection, PgPool, Row as _};

use super::{AuditError, AuditEvent, Auditor, exporters::FanoutAuditor, store::SqlAuditStore};

/// Default number of outbox rows claimed per dispatch pass.
pub const DEFAULT_DISPATCH_BATCH: i64 = 100;
/// Default number of claims a row may consume before quarantine.
pub const DEFAULT_MAX_ATTEMPTS: i32 = 12;
/// Default delay before the first retry of a failed row.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// Default cap on the exponential retry delay.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(900);
/// Default period a claimed row stays hidden from other claimants while a
/// dispatcher works on it.
pub const DEFAULT_CLAIM_LEASE: Duration = Duration::from_secs(60);

/// Retry, lease, and batch policy for one outbox deployment.
#[derive(Debug, Clone, Copy)]
pub struct OutboxConfig {
    /// Maximum rows claimed per dispatch pass.
    pub batch_size: i64,
    /// Claims allowed before a row is quarantined as `dead`.
    pub max_attempts: i32,
    /// Delay after the first failed attempt; each further failure doubles it.
    pub initial_backoff: Duration,
    /// Upper bound for the exponential retry delay.
    pub max_backoff: Duration,
    /// How long a claimed row stays leased before other replicas may retry.
    pub claim_lease: Duration,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_DISPATCH_BATCH,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            claim_lease: DEFAULT_CLAIM_LEASE,
        }
    }
}

/// One claimed outbox row. `event` is `None` when the stored payload could
/// not be deserialized; the dispatcher quarantines such rows without an
/// export attempt.
#[derive(Debug, Clone)]
pub struct OutboxEntry {
    /// Outbox sequence id; the dispatch order key.
    pub id: i64,
    /// Number of claims consumed by this row, including this one.
    pub attempts: i32,
    /// Event reconstructed from the captured wire payload.
    pub event: Option<AuditEvent>,
}

/// Row counts produced by one dispatch pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchReport {
    /// Rows claimed by this pass.
    pub claimed: usize,
    /// Rows delivered to every exporter and deleted.
    pub published: usize,
    /// Rows rescheduled (the failed row) plus rows whose lease now covers
    /// them because the pass stopped to preserve ordering.
    pub retried: usize,
    /// Rows quarantined by this pass.
    pub dead: usize,
}

const ENQUEUE_SQL: &str = "INSERT INTO audit_export_outbox
    (audit_id, occurred_at, user_id, organization_id, is_agent, payload)
    VALUES ($1, $2, $3, $4, $5, $6)";

/// Claim one batch and take a lease by pushing `next_attempt_at` past the
/// lease window. `attempts` counts claims, so a dispatcher that dies
/// mid-batch burns attempt budget rather than spinning forever.
const CLAIM_SQL: &str = "
    WITH picked AS (
        SELECT id
        FROM audit_export_outbox
        WHERE state = 'pending' AND next_attempt_at <= now()
        ORDER BY id ASC
        LIMIT $1
        FOR UPDATE SKIP LOCKED
    )
    UPDATE audit_export_outbox AS target
    SET next_attempt_at = now() + make_interval(secs => $2::double precision),
        attempts = target.attempts + 1
    FROM picked
    WHERE target.id = picked.id
    RETURNING target.id, target.user_id, target.organization_id,
              target.is_agent, target.attempts, target.payload";

const PUBLISH_SQL: &str = "DELETE FROM audit_export_outbox WHERE id = $1";

const RETRY_SQL: &str = "UPDATE audit_export_outbox
    SET last_error = $2, next_attempt_at = now() + make_interval(secs => $3::double precision)
    WHERE id = $1 AND state = 'pending'";

const QUARANTINE_SQL: &str = "UPDATE audit_export_outbox
    SET state = 'dead', last_error = $2
    WHERE id = $1 AND state = 'pending'";

/// Postgres-backed export queue over `audit_export_outbox`.
#[derive(Debug, Clone)]
pub struct AuditOutbox {
    pool: PgPool,
    config: OutboxConfig,
}

impl AuditOutbox {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            config: OutboxConfig::default(),
        }
    }

    /// Override the retry, lease, and batch policy.
    #[must_use]
    pub const fn with_config(mut self, config: OutboxConfig) -> Self {
        self.config = config;
        self
    }

    #[must_use]
    pub const fn config(&self) -> &OutboxConfig {
        &self.config
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Queue the event's export on the caller's open transaction.
    ///
    /// This is the crash-window-closing half of the record flow: the queue
    /// row commits or rolls back together with the audit row and the domain
    /// mutation.
    ///
    /// # Errors
    ///
    /// Returns a serialization or SQL failure. A SQL failure poisons the
    /// caller's transaction exactly like a failing audit insert would.
    pub async fn enqueue_tx(conn: &mut PgConnection, event: &AuditEvent) -> Result<(), AuditError> {
        let payload = serde_json::to_value(event)
            .map_err(|error| AuditError::Store(format!("audit export payload: {error}")))?;
        sqlx::query(ENQUEUE_SQL)
            .bind(event.id)
            .bind(event.time)
            .bind(event.user_id)
            .bind(event.organization_id)
            .bind(event.is_agent)
            .bind(payload)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Standalone atomic write: audit row and queue row on one transaction.
    ///
    /// # Errors
    ///
    /// Returns the store failure; nothing is written unless both rows commit.
    pub async fn record_and_enqueue(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut tx = self.pool.begin().await?;
        SqlAuditStore::insert_tx(&mut *tx, event).await?;
        Self::enqueue_tx(&mut *tx, event).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Claim the due rows in insertion order and lease them.
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    pub async fn claim(&self) -> Result<Vec<OutboxEntry>, AuditError> {
        let lease_secs = f64::try_from(self.config.claim_lease.as_secs_f64()).unwrap_or(f64::MAX);
        let rows = sqlx::query(CLAIM_SQL)
            .bind(self.config.batch_size.max(1))
            .bind(lease_secs)
            .fetch_all(&self.pool)
            .await?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Value = row.try_get("payload")?;
            let event: Option<AuditEvent> = match serde_json::from_value::<AuditEvent>(payload) {
                Ok(mut event) => {
                    // Restore the join keys the wire form deliberately skips
                    // so exporters observe exactly the recorded event.
                    event.user_id = row.try_get("user_id")?;
                    event.organization_id = row.try_get("organization_id")?;
                    event.is_agent = row.try_get("is_agent")?;
                    Some(event)
                }
                Err(error) => {
                    tracing::warn!(%error, "audit outbox payload could not be deserialized");
                    None
                }
            };
            entries.push(OutboxEntry {
                id: row.try_get("id")?,
                attempts: row.try_get("attempts")?,
                event,
            });
        }
        Ok(entries)
    }

    /// Delete a row delivered to every exporter.
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    pub async fn mark_published(&self, id: i64) -> Result<(), AuditError> {
        sqlx::query(PUBLISH_SQL)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Reschedule one failed row with exponential backoff, or quarantine it
    /// as `dead` once the claim budget is exhausted.
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    pub async fn mark_failed(&self, id: i64, attempts: i32, error: &str) -> Result<(), AuditError> {
        let error = truncate_error(error);
        if attempts >= self.config.max_attempts.max(1) {
            sqlx::query(QUARANTINE_SQL)
                .bind(id)
                .bind(&error)
                .execute(&self.pool)
                .await?;
            return Ok(());
        }
        let backoff = self.backoff_for(attempts);
        let secs = f64::try_from(backoff.as_secs_f64()).unwrap_or(f64::MAX);
        sqlx::query(RETRY_SQL)
            .bind(id)
            .bind(&error)
            .bind(secs)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Exponential backoff after `attempts` claims: `initial * 2^(n-1)`,
    /// capped at [`OutboxConfig::max_backoff`].
    #[must_use]
    pub fn backoff_for(&self, attempts: i32) -> Duration {
        let exponent = attempts.max(1) as u32 - 1;
        let cap = self.config.max_backoff.max(self.config.initial_backoff);
        let mut delay = self.config.initial_backoff;
        for _ in 0..exponent {
            delay = delay.saturating_mul(2);
            if delay >= cap {
                return cap;
            }
        }
        delay.min(cap)
    }

    /// Count of rows waiting for their next attempt (includes live leases).
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    pub async fn count_pending(&self) -> Result<i64, AuditError> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_export_outbox WHERE state = 'pending'",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Count of quarantined rows awaiting operator review.
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    pub async fn count_dead(&self) -> Result<i64, AuditError> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_export_outbox WHERE state = 'dead'",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Return up to `limit` quarantined rows to the queue with a fresh
    /// attempt budget (operator recovery for an exporter outage).
    ///
    /// # Errors
    ///
    /// Returns a database failure.
    pub async fn requeue_dead(&self, limit: i64) -> Result<u64, AuditError> {
        let requeued = sqlx::query(
            "WITH picked AS (
                 SELECT id FROM audit_export_outbox
                 WHERE state = 'dead'
                 ORDER BY id ASC
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
             )
             UPDATE audit_export_outbox AS target
             SET state = 'pending', attempts = 0, next_attempt_at = now(), last_error = ''
             FROM picked
             WHERE target.id = picked.id",
        )
        .bind(limit.max(0))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(requeued)
    }
}

fn truncate_error(error: &str) -> String {
    const LIMIT: usize = 512;
    if error.len() <= LIMIT {
        return error.to_owned();
    }
    let mut end = LIMIT;
    while !error.is_char_boundary(end) {
        end -= 1;
    }
    error[..end].to_owned()
}

/// Durable export dispatcher: drains the outbox through the recorder's
/// exporter fan-out.
#[derive(Debug, Clone)]
pub struct AuditDispatcher {
    outbox: Arc<AuditOutbox>,
    fanout: Arc<FanoutAuditor>,
}

impl AuditDispatcher {
    #[must_use]
    pub fn new(outbox: Arc<AuditOutbox>, exporters: Vec<Arc<dyn Auditor>>) -> Self {
        Self {
            outbox,
            fanout: Arc::new(FanoutAuditor::new(exporters)),
        }
    }

    #[must_use]
    pub fn outbox(&self) -> &Arc<AuditOutbox> {
        &self.outbox
    }

    /// Run one ordered dispatch pass.
    ///
    /// Rows are claimed in `id` order and exported one at a time. The first
    /// failure quarantines or reschedules that row and ends the pass so no
    /// later event is delivered ahead of it; the remaining leased rows come
    /// back when their lease expires. Undeserializable payloads are
    /// quarantined immediately without an export attempt.
    ///
    /// # Errors
    ///
    /// Returns an outbox storage failure. Exporter failures are reported in
    /// the [`DispatchReport`] instead of being returned.
    pub async fn dispatch_once(&self) -> Result<DispatchReport, AuditError> {
        let entries = self.outbox.claim().await?;
        let total = entries.len();
        let mut report = DispatchReport {
            claimed: total,
            ..DispatchReport::default()
        };
        for (position, entry) in entries.into_iter().enumerate() {
            let Some(event) = entry.event else {
                self.outbox
                    .mark_failed(
                        entry.id,
                        self.outbox.config().max_attempts,
                        "outbox payload could not be deserialized",
                    )
                    .await?;
                report.dead += 1;
                continue;
            };
            match self.fanout.export(&event).await {
                Ok(()) => {
                    self.outbox.mark_published(entry.id).await?;
                    report.published += 1;
                }
                Err(error) => {
                    tracing::warn!(
                        outbox_id = entry.id,
                        attempts = entry.attempts,
                        %error,
                        "audit export dispatch failed; row rescheduled"
                    );
                    let quarantined = entry.attempts >= self.outbox.config().max_attempts.max(1);
                    self.outbox
                        .mark_failed(entry.id, entry.attempts, &error.to_string())
                        .await?;
                    if quarantined {
                        report.dead += 1;
                    } else {
                        report.retried += 1;
                    }
                    // Head-of-line block: rows after the failed one keep
                    // their lease and reappear when it expires. Counting
                    // them as retried keeps the report accounting total.
                    report.retried += total - position - 1;
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted and
    /// should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.dispatch_once().await {
                    Ok(report) if report.published > 0 || report.dead > 0 || report.retried > 0 => {
                        tracing::debug!(
                            published = report.published,
                            retried = report.retried,
                            dead = report.dead,
                            "audit export dispatch pass finished"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "audit export dispatch pass failed");
                    }
                }
                tokio::time::sleep(interval).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn backoff_doubles_and_caps() {
        // `connect_lazy` never dials but still needs a Tokio runtime to
        // construct the idle pool.
        let outbox =
            AuditOutbox::new(PgPool::connect_lazy("postgres://localhost/x").expect("lazy pool"))
                .with_config(OutboxConfig {
                    initial_backoff: Duration::from_millis(100),
                    max_backoff: Duration::from_millis(400),
                    ..OutboxConfig::default()
                });
        assert_eq!(outbox.backoff_for(1), Duration::from_millis(100));
        assert_eq!(outbox.backoff_for(2), Duration::from_millis(200));
        assert_eq!(outbox.backoff_for(3), Duration::from_millis(400));
        assert_eq!(outbox.backoff_for(9), Duration::from_millis(400));
        assert_eq!(outbox.backoff_for(0), Duration::from_millis(100));
    }

    #[test]
    fn error_truncation_is_boundary_safe() {
        let long = "é".repeat(600);
        let truncated = truncate_error(&long);
        assert!(truncated.len() <= 512);
        assert!(truncated.is_char_boundary(truncated.len()));
        assert_eq!(truncate_error("short"), "short");
    }
}
