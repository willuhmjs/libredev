//! Atomic generic-credit quota enforcement (quota schema v2).
//!
//! Credits are whole, reusable units per day; they are not USD, GPUs, or
//! uptime. The deprecated `*_ms` columns never participate in these checks.
//!
//! # Ledger and admission
//!
//! Each build has three distinct credit values:
//!
//! * `daily_cost_credits`: the declared forecast/actual cost (`NULL` is unknown,
//!   not zero), used for later forecasts and API display;
//! * `reserved_cost_credits`: the immutable admission forecast; and
//! * `quota_consumed_credits`: its **current** contribution to consumption.
//!
//! Only the latest build of each live, non-prebuild workspace contributes.
//! Consequently old build history never accumulates. A start replaces its
//! workspace's previous contribution, stop/delete releases it, and a failed
//! start releases it. Successful completion changes only that build's declared
//! and current costs in the same transaction as the quota check. Other
//! workspaces' reservations are read under the same owner lock and are never
//! overwritten with a stale absolute total.
//!
//! The caller holds the workspace row lock before calling these functions.
//! Credit operations then take an owner/organization advisory lock and the
//! `quota_policies` row lock. This serializes first-ever charges as well as
//! existing-row charges, so concurrent starts cannot both spend the last
//! credits. The lock wait is bounded and reported as `UNAVAILABLE`, not as a
//! quota verdict. Prebuild pool members contribute zero; claim reattributes the
//! workspace before calling [`enforce_start_tx`], which admits the warm build's
//! declared cost to the claimer in the claim transaction.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::audit::store::SqlAuditStore;

/// Coder-parity default bound on waiting for the per-owner quota lock.
pub const DEFAULT_LOCK_TIMEOUT_MS: u64 = 120_000;

static LOCK_TIMEOUT_MS: AtomicU64 = AtomicU64::new(DEFAULT_LOCK_TIMEOUT_MS);

/// The current bounded wait for the owner quota locks.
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

fn internal(message: String) -> libredev_common::Error {
    libredev_common::Error::internal("Credit quota ledger is inconsistent.").with_detail(message)
}

#[derive(Debug, Clone, Copy)]
struct PolicyRow {
    /// Explicit per-user credit override; `None` sums group allowances.
    allowance_credits: Option<i64>,
    fence_version: i64,
}

#[derive(Debug, Clone, Copy)]
struct BuildLedgerRow {
    id: Uuid,
    quota_consumed_credits: i64,
}

/// Take the owner credit locks under the configured bounded wait. The caller
/// must already hold the workspace row lock (workspace -> owner -> policy).
async fn policy_for_update(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<PolicyRow, libredev_common::Error> {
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

    let result = async {
        // The advisory lock closes the first-row race: two transactions cannot
        // both derive consumption before either one's policy row exists.
        let lock_key = format!("libredev-credit-quota:{owner_id}:{organization_id}");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(lock_key)
            .execute(&mut **tx)
            .await
            .map_err(|error| db_err("lock owner credit quota", error))?;
        sqlx::query(
            "INSERT INTO quota_policies (owner_id, organization_id, allowance_ms)
             SELECT $1, $2, COALESCE((
                 SELECT SUM(g.quota_allowance_ms)::bigint
                 FROM group_members gm
                 JOIN groups g ON g.id = gm.group_id
                 WHERE gm.user_id = $1 AND g.organization_id = $2
                   AND g.deleted_at IS NULL
             ), 0)
             WHERE TRUE
             ON CONFLICT (owner_id, organization_id) DO NOTHING",
        )
        .bind(owner_id)
        .bind(organization_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("initialize credit policy", error))?;
        sqlx::query(
            "SELECT allowance_credits, fence_version
             FROM quota_policies
             WHERE owner_id = $1 AND organization_id = $2
             FOR UPDATE",
        )
        .bind(owner_id)
        .bind(organization_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| db_err("lock quota policy", error))
    }
    .await;

    let row = match result {
        Ok(row) => row,
        Err(error) => {
            if let libredev_common::Error::Internal {
                source: Some(source),
                ..
            } = &error
                && let Some(sqlx_error) = source.downcast_ref::<sqlx::Error>()
                && sqlx_error
                    .as_database_error()
                    .is_some_and(|db| db.code().as_deref() == Some("55P03"))
            {
                return Err(libredev_common::Error::unavailable(
                    "The credit quota budget is busy with another build; retry this request.",
                ));
            }
            return Err(error);
        }
    };
    sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(if previous.is_empty() { "0" } else { &previous })
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("restore lock_timeout", error))?;
    Ok(PolicyRow {
        allowance_credits: row
            .try_get("allowance_credits")
            .map_err(|error| db_err("decode credit allowance", error))?,
        fence_version: row
            .try_get("fence_version")
            .map_err(|error| db_err("decode credit fence", error))?,
    })
}

/// Sum live group credit allowances. NULL legacy/unconfigured values add zero;
/// millisecond allowances are deliberately absent from this expression.
async fn group_default_allowance(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<i64, libredev_common::Error> {
    let sum: Option<i64> = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(g.quota_allowance_credits, 0))::bigint, 0)
         FROM group_members gm
         JOIN groups g ON g.id = gm.group_id
         WHERE gm.user_id = $1 AND g.organization_id = $2 AND g.deleted_at IS NULL",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("sum group credit allowances", error))?;
    Ok(sum.unwrap_or_default())
}

async fn effective_allowance(
    tx: &mut Transaction<'_, Postgres>,
    policy: PolicyRow,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<i64, libredev_common::Error> {
    match policy.allowance_credits {
        Some(allowance) => Ok(allowance),
        None => group_default_allowance(tx, owner_id, organization_id).await,
    }
}

/// Latest-build-only consumption for one owner and organization.
async fn consumed_credits(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
) -> Result<i64, libredev_common::Error> {
    let consumed: Option<i64> = sqlx::query_scalar(
        "SELECT COALESCE(SUM(COALESCE(lb.quota_consumed_credits, 0))::bigint, 0)
         FROM workspaces w
         LEFT JOIN LATERAL (
             SELECT b.quota_consumed_credits
             FROM workspace_builds b
             WHERE b.workspace_id = w.id
             ORDER BY b.build_number DESC
             LIMIT 1
         ) lb ON TRUE
         WHERE w.owner_id = $1 AND w.organization_id = $2
           AND w.deleted_at IS NULL AND w.is_prebuild = false",
    )
    .bind(owner_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("sum latest-build credit consumption", error))?;
    Ok(consumed.unwrap_or_default())
}

async fn latest_build_ledger(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<BuildLedgerRow>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT b.id, b.quota_consumed_credits
         FROM workspace_builds b
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("read latest credit build", error))?;
    row.as_ref()
        .map(|row| {
            Ok(BuildLedgerRow {
                id: row
                    .try_get("id")
                    .map_err(|error| db_err("decode credit build id", error))?,
                quota_consumed_credits: row
                    .try_get("quota_consumed_credits")
                    .map_err(|error| db_err("decode credit contribution", error))?,
            })
        })
        .transpose()
}

/// Last successfully completed start with a known declared cost. This is the
/// forecast for a restart or prebuild claim. Unknown and failed starts are not
/// treated as zero-cost forecasts.
async fn forecast_cost(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<i64>, libredev_common::Error> {
    let cost: Option<i64> = sqlx::query_scalar(
        "SELECT b.daily_cost_credits
         FROM workspace_builds b
         JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.workspace_id = $1 AND b.transition = 'start'
           AND b.daily_cost_credits IS NOT NULL AND j.status = 'succeeded'
         ORDER BY b.build_number DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("forecast credit build cost", error))?;
    Ok(cost)
}

/// Owner, organization, and pool-membership facts of the workspace. The
/// caller holds the row lock, so this read is lock-free.
async fn workspace_quota_subject(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<(Uuid, Uuid, bool)>, libredev_common::Error> {
    let row = sqlx::query(
        "SELECT owner_id, organization_id, is_prebuild
         FROM workspaces WHERE id = $1",
    )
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

/// Bump the policy fence without touching either unit family's allowance or
/// any other workspace's reservation.
async fn touch_policy_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_id: Uuid,
    organization_id: Uuid,
    expected_fence: i64,
) -> Result<i64, libredev_common::Error> {
    let fence: Option<i64> = sqlx::query_scalar(
        "UPDATE quota_policies
         SET fence_version = fence_version + 1, updated_at = now()
         WHERE owner_id = $1 AND organization_id = $2 AND fence_version = $3
         RETURNING fence_version",
    )
    .bind(owner_id)
    .bind(organization_id)
    .bind(expected_fence)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("fence credit quota", error))?;
    fence.ok_or_else(|| {
        libredev_common::Error::unavailable(
            "The credit quota budget was updated by a concurrent build; retry this request.",
        )
    })
}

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

/// Admit a start and return its known forecast. `Ok(None)` means either a
/// prebuild exemption or an unknown first cost; [`stamp_reservation_tx`]
/// preserves that distinction as NULL. A known zero returns `Ok(Some(0))`.
///
/// The reservation itself is stamped onto the new build by the caller in the
/// same transaction. Any error rolls back the build, release, fence, and audit.
pub async fn enforce_start_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    workspace_name: &str,
) -> Result<Option<i64>, libredev_common::Error> {
    let Some((owner_id, organization_id, is_prebuild)) =
        workspace_quota_subject(tx, workspace_id).await?
    else {
        return Err(libredev_common::Error::not_found());
    };
    if is_prebuild {
        return Ok(None);
    }

    let policy = policy_for_update(tx, owner_id, organization_id).await?;
    let allowance = effective_allowance(tx, policy, owner_id, organization_id).await?;
    let consumed = consumed_credits(tx, owner_id, organization_id).await?;
    let previous = latest_build_ledger(tx, workspace_id).await?;
    let previous_consumption = previous.map_or(0, |build| build.quota_consumed_credits);
    let settled = consumed.checked_sub(previous_consumption).ok_or_else(|| {
        internal(format!(
            "workspace {workspace_id} contribution {previous_consumption} exceeds owner consumption {consumed}"
        ))
    })?;
    let cost = forecast_cost(tx, workspace_id).await?;

    let Some(cost) = cost else {
        audit_tx(
            tx,
            &quota_event(
                AuditAction::Write,
                workspace_id,
                workspace_name,
                organization_id,
                owner_id,
                "workspace start admitted with an unknown credit cost",
                json!({
                    "kind": "quota_cost_unknown",
                    "consumed_credits": settled,
                    "allowance_credits": allowance,
                }),
            ),
        )
        .await?;
        let fence = touch_policy_tx(tx, owner_id, organization_id, policy.fence_version).await?;
        let _ = fence;
        return Ok(None);
    };

    let admitted = settled
        .checked_add(cost)
        .ok_or_else(|| internal(format!("credit consumption overflow: {settled} + {cost}")))?;
    if admitted > allowance {
        return Err(libredev_common::Error::quota_exceeded(format!(
            "Workspace start exceeds the credit quota: this build reserves {cost} credits/day \
             and {settled} credits/day would be spent against an allowance of {allowance} \
             credits/day in this organization."
        )));
    }

    let fence = touch_policy_tx(tx, owner_id, organization_id, policy.fence_version).await?;
    audit_tx(
        tx,
        &quota_event(
            AuditAction::Write,
            workspace_id,
            workspace_name,
            organization_id,
            owner_id,
            "credit quota reserved for a workspace start",
            json!({
                "kind": "quota_reserved",
                "reserved_credits": cost,
                "consumed_credits": admitted,
                "allowance_credits": allowance,
                "fence_version": fence,
            }),
        ),
    )
    .await?;
    Ok(Some(cost))
}

/// Release the latest build's current contribution for stop/delete. Declared
/// and reserved costs remain as history and as the next start's forecast.
/// Stop/delete are never budget-rejected.
pub async fn settle_stop_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
    workspace_name: &str,
) -> Result<(), libredev_common::Error> {
    let Some((owner_id, organization_id, is_prebuild)) =
        workspace_quota_subject(tx, workspace_id).await?
    else {
        return Ok(());
    };
    if is_prebuild {
        return Ok(());
    }
    let Some(latest) = latest_build_ledger(tx, workspace_id).await? else {
        return Ok(());
    };
    if latest.quota_consumed_credits == 0 {
        return Ok(());
    }
    let policy = policy_for_update(tx, owner_id, organization_id).await?;
    let released = latest.quota_consumed_credits;
    sqlx::query(
        "UPDATE workspace_builds
         SET quota_consumed_credits = 0
         WHERE id = $1 AND quota_consumed_credits = $2",
    )
    .bind(latest.id)
    .bind(released)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("release credit reservation", error))?;
    let fence = touch_policy_tx(tx, owner_id, organization_id, policy.fence_version).await?;
    let consumed = consumed_credits(tx, owner_id, organization_id).await?;
    audit_tx(
        tx,
        &quota_event(
            AuditAction::Write,
            workspace_id,
            workspace_name,
            organization_id,
            owner_id,
            "credit quota released for a workspace stop or delete",
            json!({
                "kind": "quota_released",
                "released_credits": released,
                "consumed_credits": consumed,
                "fence_version": fence,
            }),
        ),
    )
    .await
}

/// Stamp a new start build's forecast and current contribution. `None` keeps
/// all declared/reserved costs NULL (unknown), while its current contribution
/// is zero until completion supplies an actual cost.
pub async fn stamp_reservation_tx(
    tx: &mut Transaction<'_, Postgres>,
    build_id: Uuid,
    cost_credits: Option<i64>,
) -> Result<(), libredev_common::Error> {
    if cost_credits.is_some_and(|cost| cost < 0) {
        return Err(libredev_common::Error::validation(
            "Credit cost cannot be negative.",
        ));
    }
    sqlx::query(
        "UPDATE workspace_builds
         SET daily_cost_credits = $2,
             reserved_cost_credits = $2,
             quota_consumed_credits = COALESCE($2, 0)
         WHERE id = $1 AND transition = 'start'",
    )
    .bind(build_id)
    .bind(cost_credits)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("stamp credit reservation", error))?;
    Ok(())
}

/// Reconcile one completed build's actual cost with the latest-build ledger.
/// The caller holds the workspace row lock. For a latest start, actual cost is
/// admitted against the latest consumption of **all** the owner's workspaces
/// under the same owner lock used at enqueue. A newer build or a deleted
/// workspace makes this a historical projection: declared cost may be stored,
/// but current contribution stays zero.
///
/// `succeeded = false` releases a failed start at zero without inventing a
/// verified zero cost: its existing forecast or unknown (`NULL`) declared cost
/// is preserved. Non-start transitions always contribute zero even if their
/// provisioner reports a nonzero plan cost. Prebuilds store declared actual
/// cost but always contribute zero.
pub async fn settle_completed_build_tx(
    tx: &mut Transaction<'_, Postgres>,
    build_id: Uuid,
    actual_cost_credits: i64,
    succeeded: bool,
) -> Result<(), libredev_common::Error> {
    if actual_cost_credits < 0 {
        return Err(libredev_common::Error::validation(
            "Credit cost cannot be negative.",
        ));
    }
    let row = sqlx::query(
        "SELECT b.workspace_id, b.transition::text AS transition,
                b.daily_cost_credits, b.reserved_cost_credits,
                b.quota_consumed_credits,
                w.owner_id, w.organization_id, w.is_prebuild, w.deleted_at,
                (SELECT lb.id FROM workspace_builds lb
                 WHERE lb.workspace_id = b.workspace_id
                 ORDER BY lb.build_number DESC LIMIT 1) AS latest_build_id
         FROM workspace_builds b
         JOIN workspaces w ON w.id = b.workspace_id
         WHERE b.id = $1",
    )
    .bind(build_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("read completed credit build", error))?;
    let Some(row) = row else { return Ok(()) };
    let workspace_id: Uuid = row
        .try_get("workspace_id")
        .map_err(|error| db_err("decode completed workspace", error))?;
    let transition: String = row
        .try_get("transition")
        .map_err(|error| db_err("decode completed transition", error))?;
    let owner_id: Uuid = row
        .try_get("owner_id")
        .map_err(|error| db_err("decode completed owner", error))?;
    let organization_id: Uuid = row
        .try_get("organization_id")
        .map_err(|error| db_err("decode completed organization", error))?;
    let is_prebuild: bool = row
        .try_get("is_prebuild")
        .map_err(|error| db_err("decode completed prebuild", error))?;
    let deleted_at: Option<chrono::DateTime<chrono::Utc>> = row
        .try_get("deleted_at")
        .map_err(|error| db_err("decode completed deletion", error))?;
    let latest_build_id: Option<Uuid> = row
        .try_get("latest_build_id")
        .map_err(|error| db_err("decode latest completed build", error))?;
    let reserved_cost_credits: Option<i64> = row
        .try_get("reserved_cost_credits")
        .map_err(|error| db_err("decode reserved credit cost", error))?;
    let existing_cost_credits: Option<i64> = row
        .try_get("daily_cost_credits")
        .map_err(|error| db_err("decode declared credit cost", error))?;
    let previous_consumption: i64 = row
        .try_get("quota_consumed_credits")
        .map_err(|error| db_err("decode previous credit contribution", error))?;

    let is_start = transition == "start";
    // A failed projection has no trustworthy actual cost. Keep the admission
    // forecast (or NULL for an unknown first cost) instead of relabeling the
    // build as a verified zero-cost build. Consumption is released below.
    let declared_cost = if succeeded {
        Some(actual_cost_credits)
    } else {
        existing_cost_credits
    };
    let contribution = if is_start && succeeded {
        actual_cost_credits
    } else {
        0
    };
    let is_latest = latest_build_id == Some(build_id);

    if is_prebuild || !is_latest || deleted_at.is_some() {
        sqlx::query(
            "UPDATE workspace_builds
             SET daily_cost_credits = $2, quota_consumed_credits = 0
             WHERE id = $1",
        )
        .bind(build_id)
        .bind(declared_cost)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("project historical credit cost", error))?;
        return Ok(());
    }

    let policy = policy_for_update(tx, owner_id, organization_id).await?;
    let allowance = effective_allowance(tx, policy, owner_id, organization_id).await?;
    let consumed = consumed_credits(tx, owner_id, organization_id).await?;
    let settled = consumed.checked_sub(previous_consumption).ok_or_else(|| {
        internal(format!(
            "build {build_id} contribution {previous_consumption} exceeds owner consumption {consumed}"
        ))
    })?;
    let admitted = settled.checked_add(contribution).ok_or_else(|| {
        internal(format!(
            "credit consumption overflow: {settled} + {contribution}"
        ))
    })?;
    if is_start && succeeded && admitted > allowance {
        return Err(libredev_common::Error::quota_exceeded(format!(
            "Workspace start actual cost exceeds the credit quota: {contribution} credits/day \
             and {settled} credits/day would be spent against an allowance of {allowance} \
             credits/day in this organization."
        )));
    }

    sqlx::query(
        "UPDATE workspace_builds
         SET daily_cost_credits = $2, quota_consumed_credits = $3
         WHERE id = $1",
    )
    .bind(build_id)
    .bind(declared_cost)
    .bind(contribution)
    .execute(&mut **tx)
    .await
    .map_err(|error| db_err("settle completed credit cost", error))?;
    let fence = touch_policy_tx(tx, owner_id, organization_id, policy.fence_version).await?;
    if is_start {
        let workspace_name: String =
            sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1")
                .bind(workspace_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|error| db_err("read completed workspace name", error))?;
        audit_tx(
            tx,
            &quota_event(
                AuditAction::Write,
                workspace_id,
                &workspace_name,
                organization_id,
                owner_id,
                if succeeded {
                    "actual credit cost committed for a workspace start"
                } else {
                    "failed workspace start released its credit reservation"
                },
                json!({
                    "kind": if succeeded { "quota_completed" } else { "quota_released" },
                    "reserved_credits": reserved_cost_credits,
                    "actual_credits": if succeeded {
                        json!(actual_cost_credits)
                    } else {
                        serde_json::Value::Null
                    },
                    "previous_consumed_credits": previous_consumption,
                    "consumed_credits": admitted,
                    "allowance_credits": allowance,
                    "fence_version": fence,
                }),
            ),
        )
        .await?;
    }
    Ok(())
}
