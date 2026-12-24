//! Inactive-account dormancy sweeper (identity-lifecycle lane).
//!
//! Real account activity lands on `users.last_seen_at` through
//! [`crate::authn::AuthStore::mark_user_seen`] — successful session
//! issuance, the hourly authenticated credential touch, and sign-in
//! reactivation. This module closes the loop: every replica ticks,
//! [`libredev_db::coord`] elects exactly one worker per interval behind
//! [`LockSection::UserDormancy`], and the winner marks accounts whose
//! activity predates the configured threshold `dormant`.
//!
//! Contract, pinned by `tests/dormancy_pg.rs`:
//!
//! - Only human accounts are candidates: `status = 'active'`, not
//!   soft-deleted, `NOT is_system`, `NOT is_service_account`. Machine
//!   principals have no human activity by construction, and suspensions
//!   are an operator action dormancy must never overwrite.
//! - The cutoff compares `COALESCE(last_seen_at, created_at)`, so an
//!   account that predates activity tracking is judged by its creation
//!   date, never exempted by a NULL. Comparison is strict (`<`): an
//!   account seen exactly at the cutoff boundary is still active.
//! - Each transition writes the `users` flip, its `user_status_changes`
//!   trail row, and its audit record (tagged `dormancy` in
//!   `additional_fields`) in the same transaction as the election lock.
//!   A rollback therefore leaves a transition that is visible nowhere,
//!   and a crash retries cleanly on the next tick.
//! - Dormancy NEVER revokes sessions or credentials. Sessions keep
//!   authenticating (dormant users can sign in); a later sign-in flips
//!   the account back through `AuthStore::reactivate_user`, which
//!   refreshes `last_seen_at` in the same write so the sweeper cannot
//!   re-demote a reactivated account on the next tick.
//! - Passes are batch-bounded (`batch_limit` per tick), mirroring the
//!   audit/firewall retention sweeps: a large backlog converges over
//!   subsequent ticks without an unbounded update.
//!
//! The sweeper is off until an operator sets `activity.inactive_after`
//! (see [`libredev_config::ActivityConfig`]); the config layer refuses
//! sub-day thresholds so daily users can never be swept on a typo.

use std::{sync::Arc, time::Duration as StdDuration};

use chrono::{DateTime, TimeDelta, Utc};
use libredev_config::ActivityConfig;
use libredev_db::coord::{self, LockSection};
use serde_json::json;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::ApiError;
use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType, SqlAuditStore};

/// Default number of accounts transitioned in one sweep pass.
pub const DEFAULT_DORMANCY_BATCH_LIMIT: i64 = 200;

/// Status-trail row behind every dormancy transition. Mirrors the
/// `user_status_changes` inserts in `users/store.rs` (append-only, no FK).
const INSERT_DORMANT_STATUS_CHANGE_SQL: &str =
    "INSERT INTO user_status_changes (user_id, new_status) VALUES ($1, 'dormant')";

/// One-statement mark: a bounded, lock-skipping candidate scan plus the
/// conditional `active → dormant` flip, so the sweep cannot block a
/// concurrent sign-in (`SKIP LOCKED`) and cannot demote a row that
/// reactivated or refreshed its activity between the scan and the update
/// (the outer predicates re-check `status` and the cutoff). The
/// `RETURNING` list feeds the same-transaction trail and audit writes.
const MARK_INACTIVE_SQL: &str = "
    WITH candidates AS (
        SELECT id
        FROM users
        WHERE status = 'active'
          AND deleted_at IS NULL
          AND NOT is_system
          AND NOT is_service_account
          AND COALESCE(last_seen_at, created_at) < $1
        ORDER BY COALESCE(last_seen_at, created_at) ASC, id ASC
        FOR UPDATE SKIP LOCKED
        LIMIT $2
    ),
    marked AS (
        UPDATE users AS u
        SET status = 'dormant', updated_at = now()
        FROM candidates c
        WHERE u.id = c.id
          AND u.status = 'active'
          AND COALESCE(u.last_seen_at, u.created_at) < $1
        RETURNING u.id, u.username
    )
    SELECT id, username FROM marked";

/// Accounts transitioned by one sweep pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DormancyReport {
    /// Human accounts flipped `active → dormant`.
    pub marked: u64,
}

/// Result of one dormancy attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DormancyOutcome {
    /// `activity.inactive_after` is zero; no lock or update was needed.
    Disabled,
    /// Another replica holds the dormancy election for this pass.
    Locked,
    /// This replica completed one bounded pass.
    Ran(DormancyReport),
}

/// The dormancy cutoff for `now`: activity strictly older than this is
/// eligible. Errors when the threshold exceeds chrono's timestamp span
/// (same guard as the firewall retention cutoff).
fn cutoff_for(now: DateTime<Utc>, inactive_after: StdDuration) -> Result<DateTime<Utc>, ApiError> {
    if inactive_after.is_zero() {
        return Err(internal("dormancy threshold must be positive"));
    }
    let window = TimeDelta::from_std(inactive_after)
        .map_err(|_| internal("dormancy threshold is too large for chrono timestamps"))?;
    now.checked_sub_signed(window)
        .ok_or_else(|| internal("dormancy cutoff is outside the supported timestamp range"))
}

fn internal(message: &'static str) -> ApiError {
    ApiError::from(libredev_common::Error::internal(message))
}

/// Database failure folded into the shared internal-error shape (the
/// source chain is preserved for logs, the wire message stays generic).
fn store_err(context: &'static str, source: sqlx::Error) -> ApiError {
    ApiError::from(libredev_common::Error::from_source(
        context,
        Box::new(source),
    ))
}

/// Audit record for one dormancy transition. Deliberately actor-less:
/// this is a background system sweep, and the `dormancy` tag in
/// `additional_fields` is what operators filter on.
fn dormancy_audit_event(user_id: Uuid, username: &str, cutoff: DateTime<Utc>) -> AuditEvent {
    AuditEvent::background(
        AuditAction::Write,
        AuditResource::new(AuditResourceType::User, user_id.to_string()).with_target(username),
    )
    .with_additional(json!({
        "trigger": "dormancy",
        "reason": "inactivity",
        "inactive_before": cutoff.to_rfc3339(),
    }))
}

/// Transition the batch, in the caller's transaction: the conditional
/// flip, then one trail row and one audit record per flipped account.
///
/// Exposed (crate-visible) so pg integration tests can drive the exact
/// production statement inside a rollback transaction; the production
/// entry point is [`DormancySweeper::mark_once`].
///
/// # Errors
///
/// Returns a store error for a non-positive batch limit or any database
/// failure (a failure rolls the whole transaction back with it).
pub async fn mark_inactive_tx(
    conn: &mut sqlx::PgConnection,
    cutoff: DateTime<Utc>,
    batch_limit: i64,
) -> Result<DormancyReport, ApiError> {
    if batch_limit <= 0 {
        return Err(internal("dormancy batch limit must be positive"));
    }
    let rows = sqlx::query(MARK_INACTIVE_SQL)
        .bind(cutoff)
        .bind(batch_limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(|error| store_err("dormancy sweep update", error))?;
    let mut marked = 0_u64;
    for row in &rows {
        let user_id: Uuid = row
            .try_get("id")
            .map_err(|error| store_err("dormancy sweep projection", error))?;
        let username: String = row
            .try_get("username")
            .map_err(|error| store_err("dormancy sweep projection", error))?;
        sqlx::query(INSERT_DORMANT_STATUS_CHANGE_SQL)
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|error| store_err("dormancy status trail", error))?;
        SqlAuditStore::insert_tx(conn, &dormancy_audit_event(user_id, &username, cutoff))
            .await
            .map_err(|error| store_err("dormancy audit record", error))?;
        marked += 1;
    }
    Ok(DormancyReport { marked })
}

/// Periodic inactive-account dormancy worker.
///
/// Deliberately `Debug`-free: it holds the pool (URL material) and the
/// sweeper's only outward projection is [`DormancyReport`] counts.
pub struct DormancySweeper {
    db: PgPool,
    config: ActivityConfig,
    batch_limit: i64,
}

impl DormancySweeper {
    #[must_use]
    pub fn new(db: PgPool, config: ActivityConfig) -> Self {
        Self {
            db,
            config,
            batch_limit: DEFAULT_DORMANCY_BATCH_LIMIT,
        }
    }

    /// Override the per-pass batch bound (useful for tests and operators
    /// with a smaller maintenance window).
    #[must_use]
    pub const fn with_batch_limit(mut self, batch_limit: i64) -> Self {
        self.batch_limit = batch_limit;
        self
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.config.enabled()
    }

    /// The activity knobs this sweeper projects (threshold/cadence only;
    /// no user content).
    #[must_use]
    pub const fn config(&self) -> ActivityConfig {
        self.config
    }

    /// The election-guarded pool (for tests composing their own locks).
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.db
    }

    /// Run one pass at the current time.
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures. A failed pass rolls
    /// back its election transaction — including any partial batch of
    /// transitions, trail rows, and audit records — and retries on the
    /// next tick.
    pub async fn mark_once(&self) -> Result<DormancyOutcome, ApiError> {
        self.mark_once_at(Utc::now()).await
    }

    /// Run one pass using an explicit clock value.
    ///
    /// This is public to make dormancy cutoffs deterministic in
    /// operational tests; production sweepers normally call
    /// [`Self::mark_once`].
    ///
    /// # Errors
    ///
    /// Returns election, cutoff, or database failures.
    pub async fn mark_once_at(&self, now: DateTime<Utc>) -> Result<DormancyOutcome, ApiError> {
        if !self.enabled() {
            return Ok(DormancyOutcome::Disabled);
        }
        let cutoff = cutoff_for(now, self.config.inactive_after)?;
        let Some(mut guard) = coord::acquire(&self.db, LockSection::UserDormancy)
            .await
            .map_err(|error| store_err("dormancy election", error))?
        else {
            return Ok(DormancyOutcome::Locked);
        };
        let report = mark_inactive_tx(&mut *guard.tx(), cutoff, self.batch_limit).await?;
        guard
            .commit()
            .await
            .map_err(|error| store_err("dormancy election commit", error))?;
        Ok(DormancyOutcome::Ran(report))
    }

    /// Spawn the periodic sweeper. The returned task runs until aborted
    /// and should be owned by the server's sweeper shutdown set.
    #[must_use = "the sweeper task runs until aborted; keep the handle for drain"]
    pub fn spawn_sweeper(self: Arc<Self>, interval: StdDuration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match self.mark_once().await {
                    Ok(DormancyOutcome::Ran(report)) if report.marked > 0 => {
                        tracing::debug!(marked = report.marked, "dormancy sweep marked accounts");
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(error = ?error, "dormancy sweep failed");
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

    fn pool() -> PgPool {
        // Lazy pools never touch the network, so the pure paths (disabled
        // gate, cutoff math, SQL shape) stay offline-testable.
        PgPool::connect_lazy("postgres://offline-test/unused").expect("lazy pool")
    }

    #[test]
    fn mark_sql_keeps_the_safety_predicates() {
        // Human-only candidacy: system actors, service accounts, soft
        // deletes, and operator suspensions are never dormancy candidates.
        assert!(MARK_INACTIVE_SQL.contains("status = 'active'"));
        assert!(MARK_INACTIVE_SQL.contains("deleted_at IS NULL"));
        assert!(MARK_INACTIVE_SQL.contains("NOT is_system"));
        assert!(MARK_INACTIVE_SQL.contains("NOT is_service_account"));
        // Created-but-never-seen accounts are judged by creation date.
        assert!(MARK_INACTIVE_SQL.contains("COALESCE(last_seen_at, created_at) < $1"));
        // Bounded and non-blocking, and the flip re-checks both predicates
        // so a racing sign-in can never be demoted.
        assert!(MARK_INACTIVE_SQL.contains("FOR UPDATE SKIP LOCKED"));
        assert!(MARK_INACTIVE_SQL.contains("LIMIT $2"));
        assert!(MARK_INACTIVE_SQL.contains("AND u.status = 'active'"));
        assert!(MARK_INACTIVE_SQL.contains("AND COALESCE(u.last_seen_at, u.created_at) < $1"));
        // Dormancy never touches credentials: the only table written here
        // is `users` (the trail/audit inserts are separate statements).
        assert!(!MARK_INACTIVE_SQL.contains("api_keys"));
        assert!(!MARK_INACTIVE_SQL.contains("sessions"));
    }

    #[test]
    fn status_trail_sql_matches_the_users_store_shape() {
        assert_eq!(
            INSERT_DORMANT_STATUS_CHANGE_SQL,
            "INSERT INTO user_status_changes (user_id, new_status) VALUES ($1, 'dormant')"
        );
    }

    #[test]
    fn cutoff_is_strict_and_range_guarded() {
        let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
            .expect("fixed clock")
            .with_timezone(&Utc);
        let cutoff =
            cutoff_for(now, StdDuration::from_secs(90 * 24 * 60 * 60)).expect("90-day window");
        assert_eq!(
            cutoff,
            DateTime::parse_from_rfc3339("2025-10-17T00:00:00Z")
                .expect("fixed cutoff")
                .with_timezone(&Utc)
        );
        cutoff_for(now, StdDuration::ZERO).expect_err("zero threshold is not a window");
        cutoff_for(now, StdDuration::from_secs(u64::MAX)).expect_err("out-of-range window");
    }

    #[tokio::test]
    async fn disabled_sweeper_short_circuits_before_any_database_use() {
        let sweeper = DormancySweeper::new(pool(), ActivityConfig::default());
        assert!(!sweeper.enabled());
        assert_eq!(
            sweeper.mark_once_at(Utc::now()).await.expect("no db touch"),
            DormancyOutcome::Disabled
        );
    }

    #[test]
    fn audit_record_carries_the_dormancy_tag() {
        let cutoff = DateTime::parse_from_rfc3339("2025-10-17T00:00:00Z")
            .expect("fixed cutoff")
            .with_timezone(&Utc);
        let user_id = Uuid::now_v7();
        let event = dormancy_audit_event(user_id, "idle-user", cutoff);
        assert_eq!(event.action, AuditAction::Write);
        assert_eq!(event.resource_type, AuditResourceType::User);
        assert_eq!(event.resource_id, user_id.to_string());
        assert_eq!(event.resource_target, "idle-user");
        // A background sweep has no human actor.
        assert!(event.user_id.is_none());
        assert_eq!(event.additional_fields["trigger"], json!("dormancy"));
        assert_eq!(event.additional_fields["reason"], json!("inactivity"));
        assert_eq!(
            event.additional_fields["inactive_before"],
            json!(cutoff.to_rfc3339())
        );
    }
}
