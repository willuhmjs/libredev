//! Build-time quota enforcement (C04: uptime milliseconds, spec 33 R3.2).
//!
//! One budget per `(owner_id, organization_id)` in `quota_policies`; the
//! budget boundary is `consumed_ms + cost_ms <= allowance_ms`, so spending
//! exactly the allowance passes and one millisecond more fails. A missing
//! policy row resolves to the group default budget: the sum of
//! `groups.quota_allowance_ms` over the owner's live group memberships in
//! the organization (deployment parity: group-summed allowances, recomputed
//! at check time until a consumption or an admin `PUT` materializes the
//! row).
//!
//! # Transition effects
//!
//! - `start` (initiator API, workspace-create's first build, scheduler
//!   autostart): settle the workspace's previous run, then reserve this
//!   build's cost inside the build transaction. The reservation cost is the
//!   last provisioned start build's `daily_cost_ms` (the version the new
//!   build pins re-provisions the same resources). Unknown cost (the
//!   workspace has never had a start build) never blocks: the start is
//!   admitted with an in-transaction audit warning.
//! - `stop` / `delete` (any path, including scheduler autostop, dormancy,
//!   autodelete, and orphan deletes): never rejected, never reserve. The
//!   active reservation is settled to actual uptime: the owner is charged
//!   `uptime_ms` (time from the successful start build's completion to now)
//!   in place of the reserved amount, clamped so `consumed_ms` never goes
//!   below zero.
//!
//! # Concurrency and lock order
//!
//! Every enforcement point runs on the caller's transaction, which already
//! holds the `workspaces` row lock (`FOR UPDATE` or a fresh insert). The
//! fixed lock order is therefore **workspace row, then `quota_policies`
//! row**, and it is never taken in reverse: nothing in the quota API locks
//! a workspace. Within that order, two concurrent builds racing for one
//! remaining budget serialize on the policy row: the winner's consumption
//! commits first, the loser re-reads under the lock and sees the exhausted
//! budget. `fence_version` (the R3.1 optimistic-concurrency token) is
//! bumped on every consumption write and checked in the update's `WHERE`
//! clause, so a lost-update race (two first-ever charges with no row to
//! lock) is a retryable `UNAVAILABLE` verdict rather than a
//! silently doubled spend.
//!
//! The policy-row lock is taken under a bounded transaction-local
//! `lock_timeout` (parity with coder's bounded quota-lock wait: 120 seconds
//! by default, restored immediately after acquisition). A lock-timeout is
//! reported as `UNAVAILABLE`: the budget could not be read, which is not a
//! quota verdict. The timeout is injectable via [`set_lock_timeout_ms`] so
//! contention behavior is testable without sleeps.
//!
//! Deferred by contract: `CommitQuota` stays unactivated (spec 06 paid-tier
//! boundary), so the completion projector does not re-charge actual costs;
//! the reservation stamped at start stands until the stop/delete settle
//! replaces it with actual uptime. Pool members (`workspaces.is_prebuild`)
//! are exempt end to end; the prebuild claim lane (R4.1) owns moving a
//! claimed instance's consumption to its new owner.

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::audit::store::SqlAuditStore;

/// Coder-parity default bound on waiting for the per-owner quota row
/// (spec 15 section 3: a build waits, then fails; it never queues forever).
pub const DEFAULT_LOCK_TIMEOUT_MS: u64 = 120_000;

static LOCK_TIMEOUT_MS: AtomicU64 = AtomicU64::new(DEFAULT_LOCK_TIMEOUT_MS);

/// The current bounded wait for the `quota_policies` row lock.
#[must_use]
pub fn lock_timeout_ms() -> u64 {
    LOCK_TIMEOUT_MS.load(Ordering::Relaxed)
}

/// Test seam: override the quota-lock wait bound process-wide.
pub fn set_lock_timeout_ms(ms: u64) {
    LOCK_TIMEOUT_MS.store(ms, Ordering::Relaxed);
}

fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// One locked `quota_policies` row.
struct PolicyRow {
    allowance_ms: i64,
    consumed_ms: i64,
    fence_version: i64,
}

/// The active reservation of a workspace: the newest build when that build
/// is a `start`, plus its job completion facts used to derive uptime.
struct Reservation {
    /// Milliseconds charged to the owner when this start was enqueued
    /// (the projector may since have rewritten it with the actual cost;
    /// completion re-charging is the unactivated `CommitQuota` seam).
    reserved_ms: i64,
    /// Actual uptime since the successful start completed; zero when the
    /// start did not succeed (a failed start consumed nothing).
    uptime_ms: i64,
}

/// Lock the owner's policy row under the bounded lock timeout. `None` means
/// no explicit policy exists yet and the group default governs.
///
/// The caller must already hold the workspace row lock (the fixed order
/// documented in the module header); the policy lock is always the second
/// lock in the transaction.
async fn policy_for_update(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<Option<PolicyRow>, libredev_common::Error> {
    let timeout = format!("{}ms", lock_timeout_ms());
    let previous: String = sqlx::query_scalar("SELECT current_setting('lock_timeout', true)")
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| db_err("read lock_timeout", error))?;
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(&timeout)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("set quota lock timeout", error))?;
    let locked = sqlx::query(
        "SELECT allowance_ms, consumed_ms, fence_version
         FROM quota_policies
         WHERE owner_id = $1 AND organization_id = $2
         FOR UPDATE",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await;
    // Restore the session's lock_timeout only while the transaction is
    // still usable; after a timeout the abort ends the transaction anyway.
    let row = match locked {
        Ok(row) => row,
        Err(error)
            if error
                .as_database_error()
                .is_some_and(|db| db.code().as_deref() == Some("55P03")) =>
        {
            return Err(libredev_common::Error::unavailable(
                "The quota budget is busy with another build; retry this request.",
            ));
        }
        Err(error) => return Err(db_err("lock quota policy", error)),
    };
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(if previous.is_empty() { "0" } else { &previous })
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("restore lock_timeout", error))?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some(
        row_to_policy(&row).map_err(|error| db_err("decode quota policy", error))?,
    ))
}

fn row_to_policy(row: &PgRow) -> Result<PolicyRow, sqlx::Error> {
    Ok(PolicyRow {
        allowance_ms: row.try_get("allowance_ms")?,
        consumed_ms: row.try_get("consumed_ms")?,
        fence_version: row.try_get("fence_version")?,
    })
}

/// Group default budget: the summed `quota_allowance_ms` of the owner's
/// live groups in the organization (parity with coder's group-summed
/// allowance). Absent memberships sum to zero.
async fn group_default_allowance(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<i64, libredev_common::Error> {
    let sum: Option<i64> = sqlx::query_scalar(
        "SELECT COALESCE(SUM(g.quota_allowance_ms)::bigint, 0)
         FROM group_members gm
         JOIN groups g ON g.id = gm.group_id
         WHERE gm.user_id = $1 AND g.organization_id = $2 AND g.deleted_at IS NULL",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("sum group allowances", error))?;
    Ok(sum.unwrap_or_default())
}

/// The workspace's newest build with its job facts, if any.
async fn latest_reservation(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<Reservation>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT b.transition::text AS transition, b.daily_cost_ms, b.created_at,
                j.status::text AS job_status, j.completed_at
         FROM workspace_builds b
         JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("read reservation", error))?;
    let Some(row) = row else { return Ok(None) };
    let transition: String = row
        .try_get("transition")
        .map_err(|error| db_err("decode reservation", error))?;
    if transition != "start" {
        return Ok(None); // nothing reserved: stopped, deleted, or never built
    }
    let reserved_ms = i64::from(
        row.try_get::<i32, _>("daily_cost_ms")
            .map_err(|error| db_err("decode reservation", error))?,
    );
    let status: String = row
        .try_get("job_status")
        .map_err(|error| db_err("decode reservation", error))?;
    let completed_at: Option<DateTime<Utc>> = row
        .try_get("completed_at")
        .map_err(|error| db_err("decode reservation", error))?;
    let uptime_ms = if status == "succeeded" {
        let started_at = completed_at
            .unwrap_or_else(|| row.try_get("created_at").unwrap_or_else(|_| Utc::now()));
        (Utc::now() - started_at).num_milliseconds().max(0)
    } else {
        0 // a failed or canceled start consumed no uptime
    };
    Ok(Some(Reservation {
        reserved_ms,
        uptime_ms,
    }))
}

/// The reservation cost for a new start: the last provisioned start build's
/// `daily_cost_ms`. `None` (never a start build) means the cost is unknown
/// and enforcement must not block on it.
async fn forecast_cost(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<i64>, libredev_common::Error> {
    let cost: Option<i32> = sqlx::query_scalar(
        "SELECT daily_cost_ms FROM workspace_builds
         WHERE workspace_id = $1 AND transition = 'start'
         ORDER BY build_number DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("forecast build cost", error))?;
    Ok(cost.map(i64::from))
}

/// Owner, organization, and pool-membership facts of the workspace. The
/// caller holds the row lock, so this read is lock-free.
async fn workspace_quota_subject(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<(Uuid, Uuid, bool)>, libredev_common::Error> {
    let row =
        sqlx::query("SELECT owner_id, organization_id, is_prebuild FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| db_err("read quota subject", error))?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some((
        row.try_get("owner_id")
            .map_err(|error| db_err("decode quota subject", error))?,
        row.try_get("organization_id")
            .map_err(|error| db_err("decode quota subject", error))?,
        row.try_get("is_prebuild")
            .map_err(|error| db_err("decode quota subject", error))?,
    )))
}

/// Write consumption through a `fence_version` compare-and-set and return
/// the row as stored afterwards. `allowance_ms` seeds a materialized policy
/// only when no explicit row existed yet.
async fn write_consumption_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
    allowance_ms: i64,
    consumed_ms: i64,
    expected_fence: i64,
) -> Result<PolicyRow, libredev_common::Error> {
    let row = sqlx::query(
        "INSERT INTO quota_policies
             (owner_id, organization_id, allowance_ms, consumed_ms, fence_version)
         VALUES ($1, $2, $3, $4, 1)
         ON CONFLICT (owner_id, organization_id) DO UPDATE
             SET consumed_ms = EXCLUDED.consumed_ms,
                 fence_version = quota_policies.fence_version + 1,
                 updated_at = now()
             WHERE quota_policies.fence_version = $5
         RETURNING allowance_ms, consumed_ms, fence_version",
    )
    .bind(owner_id)
    .bind(organization_id)
    .bind(allowance_ms)
    .bind(consumed_ms)
    .bind(expected_fence)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("write quota consumption", error))?;
    let Some(row) = row else {
        // The locked-row path makes this unreachable; it fires only for two
        // first-ever charges that raced with no row to lock. The loser's
        // `WHERE fence_version = $n` matched nothing, so no spend doubled:
        // report a retryable verdict instead.
        return Err(libredev_common::Error::unavailable(
            "The quota budget was updated by a concurrent build; retry this request.",
        ));
    };
    row_to_policy(&row).map_err(|error| db_err("decode quota policy", error))
}

/// In-transaction audit trail for one quota mutation (spec 33 R3.2: the
/// audit record commits or rolls back with the build it describes).
async fn audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    event: &AuditEvent,
) -> Result<(), libredev_common::Error> {
    SqlAuditStore::insert_tx(tx, event)
        .await
        .map_err(|error| db_err("record quota audit", error))
}

fn quota_event(
    action: AuditAction,
    workspace_id: Uuid,
    workspace_name: &str,
    organization_id: Uuid,
    owner_id: Uuid,
    description: &str,
    additional: serde_json::Value,
) -> AuditEvent {
    let resource = AuditResource::new(AuditResourceType::Workspace, workspace_id.to_string())
        .with_target(workspace_name.to_owned())
        .in_organization(organization_id);
    let mut event = AuditEvent::background(action, resource);
    event.user_id = Some(owner_id);
    description.clone_into(&mut event.description);
    event.additional_fields = additional;
    event
}

/// Enforce and reserve for a `start` build about to be enqueued.
///
/// The caller must hold the workspace row lock and pass the workspace's
/// name (for the audit trail). Returns the reservation cost to stamp onto
/// the new build row via [`stamp_reservation_tx`]; zero when nothing was
/// reserved (pool member, unknown cost, or a pure settle).
///
/// # Errors
///
/// `QUOTA_EXCEEDED` (429) when the budget cannot admit the build;
/// `UNAVAILABLE` (503) when the quota row lock times out; storage failures
/// otherwise. Any error rolls the caller's transaction back with it, so a
/// rejection leaves no build, no audit row, and no consumption.
pub async fn enforce_start_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    workspace_name: &str,
) -> Result<i64, libredev_common::Error> {
    let Some((owner_id, organization_id, is_prebuild)) =
        workspace_quota_subject(tx, workspace_id).await?
    else {
        return Err(libredev_common::Error::not_found());
    };
    if is_prebuild {
        // Pool members carry no owner budget (R4.1's claim transfer owns
        // moving consumption to a claiming user).
        return Ok(0);
    }
    let policy = policy_for_update(tx, owner_id, organization_id).await?;
    let allowance = match &policy {
        Some(row) => row.allowance_ms,
        None => group_default_allowance(tx, owner_id, organization_id).await?,
    };
    let consumed = policy.as_ref().map_or(0, |row| row.consumed_ms);
    let fence = policy.as_ref().map_or(0, |row| row.fence_version);

    // Settle the previous run of this workspace before reserving a new one:
    // a start replaces its own reservation (rebuild/reset), so only the
    // actual uptime survives.
    let settled = match latest_reservation(tx, workspace_id).await? {
        Some(reservation) => (consumed - reservation.reserved_ms + reservation.uptime_ms).max(0),
        None => consumed,
    };

    let Some(cost) = forecast_cost(tx, workspace_id).await? else {
        // Unknown resource cost never blocks (C04): admit with an audit
        // warning so the operator sees the unbudgeted spend.
        audit_tx(
            tx,
            &quota_event(
                AuditAction::Write,
                workspace_id,
                workspace_name,
                organization_id,
                owner_id,
                "workspace start admitted with an unknown resource cost",
                json!({ "kind": "quota_cost_unknown" }),
            ),
        )
        .await?;
        if settled != consumed {
            write_consumption_tx(tx, owner_id, organization_id, allowance, settled, fence).await?;
        }
        return Ok(0);
    };

    if settled + cost > allowance {
        return Err(libredev_common::Error::quota_exceeded(format!(
            "Workspace start exceeds the quota budget: this build reserves {cost} ms \
             and {settled} ms would be spent against an allowance of {allowance} ms \
             in this organization."
        )));
    }

    let stored = write_consumption_tx(
        tx,
        owner_id,
        organization_id,
        allowance,
        settled + cost,
        fence,
    )
    .await?;
    audit_tx(
        tx,
        &quota_event(
            AuditAction::Write,
            workspace_id,
            workspace_name,
            organization_id,
            owner_id,
            "quota reserved for a workspace start",
            json!({
                "kind": "quota_reserved",
                "reserved_ms": cost,
                "consumed_ms": stored.consumed_ms,
                "allowance_ms": stored.allowance_ms,
                "fence_version": stored.fence_version,
            }),
        ),
    )
    .await?;
    Ok(cost)
}

/// Settle the active reservation to actual uptime for a `stop` or `delete`
/// build about to be enqueued. These transitions are never rejected: a
/// quota-exhausted owner must always be able to stop spending.
///
/// The caller must hold the workspace row lock.
///
/// # Errors
///
/// Propagates storage failures (a settle failure never blocks a stop in the
/// sense of a budget verdict, but a broken transaction must not commit a
/// half-applied state either).
pub async fn settle_stop_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    workspace_name: &str,
) -> Result<(), libredev_common::Error> {
    let Some((owner_id, organization_id, is_prebuild)) =
        workspace_quota_subject(tx, workspace_id).await?
    else {
        return Ok(()); // already gone: nothing to settle
    };
    if is_prebuild {
        return Ok(());
    }
    let Some(reservation) = latest_reservation(tx, workspace_id).await? else {
        return Ok(()); // not running: no reservation exists
    };
    let Some(policy) = policy_for_update(tx, owner_id, organization_id).await? else {
        return Ok(()); // nothing was ever charged to this owner
    };
    let settled = (policy.consumed_ms - reservation.reserved_ms + reservation.uptime_ms).max(0);
    if settled == policy.consumed_ms {
        return Ok(());
    }
    let stored = write_consumption_tx(
        tx,
        owner_id,
        organization_id,
        policy.allowance_ms,
        settled,
        policy.fence_version,
    )
    .await?;
    audit_tx(
        tx,
        &quota_event(
            AuditAction::Write,
            workspace_id,
            workspace_name,
            organization_id,
            owner_id,
            "quota settled to actual uptime for a workspace stop",
            json!({
                "kind": "quota_settled",
                "reserved_ms": reservation.reserved_ms,
                "uptime_ms": reservation.uptime_ms,
                "consumed_ms": stored.consumed_ms,
                "allowance_ms": stored.allowance_ms,
                "fence_version": stored.fence_version,
            }),
        ),
    )
    .await
}

/// Stamp a start build's reservation cost onto its row (the settle ledger
/// read by [`settle_stop_tx`] and [`enforce_start_tx`]). The completion
/// projector later rewrites the column with the provisioner's actual cost;
/// completion-time re-charging is the unactivated `CommitQuota` seam.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn stamp_reservation_tx(
    tx: &mut Transaction<'_, Postgres>,
    build_id: Uuid,
    cost_ms: i64,
) -> Result<(), libredev_common::Error> {
    if cost_ms == 0 {
        return Ok(());
    }
    // `daily_cost_ms` keeps its integer width (0011 mapping); saturate.
    let stamped = i32::try_from(cost_ms).unwrap_or(i32::MAX);
    sqlx::query("UPDATE workspace_builds SET daily_cost_ms = $2 WHERE id = $1")
        .bind(build_id)
        .bind(stamped)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("stamp quota reservation", error))?;
    Ok(())
}
