//! The pool reconciliation sweep.
//!
//! One task per replica; the deployment-wide `pg_try_advisory_xact_lock`
//! (fixed key, lane brief) makes concurrent replicas harmless: the loser's
//! tick is a no-op. One transaction covers a whole tick so every pool's
//! observation, deletions, and creations commit together, and a mid-tick
//! storage failure rolls the tick back for retry on the next interval.
//!
//! Per pool, per tick, in order:
//!
//! 1. **Resolve the build target.** The pool builds against its preset's
//!    version; when the template's active version moves, the pool follows a
//!    same-named preset on the new version (members of the old version are
//!    deleted and refilled next tick) or goes `validation_failed` and
//!    drains. A template without a ready active version is `validation_failed`.
//! 2. **Observe member builds.** `building` members whose latest job
//!    succeeded with all agents attached flip to `ready` (TTL stamped);
//!    failed builds count against the pool's linear backoff
//!    (`last_failure_at + failure_count * backoff_tick`, hard limit
//!    [`super::HARD_FAILURE_LIMIT`] -> `hard_limited`), canceled builds just
//!    drain.
//! 3. **Delete expired** ready members (TTL lapsed).
//! 4. **Delete the oldest extraneous** members beyond the desired count
//!    (out of the schedule window the desired count is 0, so ready members
//!    drain; `building` members are left to finish, never killed mid-build).
//! 5. **Create** `desired - ready - building`, capped at `max_ready - live`,
//!    gated by `hard_limited`/`validation_failed`/open backoff windows.
//!
//! Members are removed through the standard delete-build enqueue (in-flight
//! jobs canceled first by [`super::store::delete_member_workspace_tx`]), so
//! pool traffic never bypasses the builds lane.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use libredev_types::templates::BuildParameter;

use crate::audit::event::AuditAction;
use crate::authorization::model::{Action, resources};
use crate::authorization::system::{DbActor, as_system_restricted, authorize_system};

use super::SAVEPOINT_MEMBER_CREATE;
use super::cron::CronSpec;
use super::store::{self, PoolTarget};
use super::{
    DEFAULT_BACKOFF_TICK, DEFAULT_SWEEP_INTERVAL, HARD_FAILURE_LIMIT, SWEEP_ADVISORY_KEY,
    member_state, pool_status,
};

/// Marker subsystem for reconciler DB work; declared beside the call sites
/// per the scheduler's convention, and seeded in
/// `authorization/system.rs::SYSTEM_GRANTS`.
pub const SUBSYSTEM: &str = "prebuilds";

/// The identity reconciler mutations are attributed to in logs and audit
/// markers. The workspace rows themselves carry the seeded `prebuilds` user
/// as owner and build initiator (attribution model, see [`super`]).
#[must_use]
pub fn system_actor() -> DbActor {
    DbActor::system(as_system_restricted(SUBSYSTEM))
}

/// Actions the reconciler performs that `authorization/system.rs` does not
/// seed for this subsystem yet, spelled `resource:action`. The sweeper logs
/// them at startup (handoff) and keeps running: it writes through the
/// marked-system code path directly, so like the scheduler the marker, not
/// a grant row, is the authorization here.
#[must_use]
pub fn missing_system_grants() -> Vec<String> {
    let marker = as_system_restricted(SUBSYSTEM);
    let required: [(Action, &str); 5] = [
        (Action::Read, resources::WORKSPACE),
        (Action::Create, resources::WORKSPACE),
        (Action::Update, resources::WORKSPACE),
        (Action::Stop, resources::WORKSPACE),
        (Action::Read, resources::TEMPLATE),
    ];
    required
        .iter()
        .filter(|(action, resource)| {
            let resource =
                crate::authorization::model::Resource::new(*resource).with_id(Uuid::nil());
            !authorize_system(marker, *action, &resource).is_allow()
        })
        .map(|(action, resource)| format!("{resource}:{action}"))
        .collect()
}

/// One sweep's tallies for logs and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Pools examined (live pools this tick).
    pub pools: usize,
    /// Members flipped `building -> ready`.
    pub members_ready: usize,
    /// Members retired (expiry, extraneous, failures, version drain).
    pub members_deleted: usize,
    /// Members created.
    pub members_created: usize,
    /// Build failures counted into pool backoff.
    pub failures_counted: usize,
    /// True when a peer replica held the sweep lock.
    pub lock_held: bool,
}

/// The reconciler. Cheap to clone behind an [`Arc`]; mount with
/// [`PrebuildReconciler::spawn_sweeper`] (wiring handoff: boot line listed
/// in the lane report).
pub struct PrebuildReconciler {
    pool: PgPool,
    access_url: Arc<str>,
    interval: StdDuration,
    backoff_tick: StdDuration,
    hard_failure_limit: i32,
}

/// One raw savepoint control statement inside the sweep transaction. Names
/// are const-built; never interpolate user data.
async fn savepoint(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    statement: String,
) -> Result<(), libredev_common::Error> {
    sqlx::query(AssertSqlSafe(statement))
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|error| store::db_err("prebuild sweep savepoint", error))
}

impl PrebuildReconciler {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: Arc::from(access_url.into()),
            interval: DEFAULT_SWEEP_INTERVAL,
            backoff_tick: DEFAULT_BACKOFF_TICK,
            hard_failure_limit: HARD_FAILURE_LIMIT,
        }
    }

    /// Override the sweep cadence and backoff unit (tests and knobs).
    #[must_use]
    pub fn with_intervals(mut self, interval: StdDuration, backoff_tick: StdDuration) -> Self {
        self.interval = interval;
        self.backoff_tick = backoff_tick;
        self
    }

    /// Sweep cadence this reconciler was configured with.
    #[must_use]
    pub fn interval(&self) -> StdDuration {
        self.interval
    }

    /// Periodic sweep; the returned handle runs until aborted, mirroring the
    /// scheduler sweeper's lifecycle.
    #[must_use]
    pub fn spawn_sweeper(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let missing = missing_system_grants();
        if !missing.is_empty() {
            tracing::warn!(
                subsystem = SUBSYSTEM,
                missing = %missing.join(", "),
                "SYSTEM_GRANTS is missing rows for the prebuilds subsystem (handoff)"
            );
        }
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(self.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                match self.sweep_once().await {
                    Ok(report) if report != SweepReport::default() => {
                        tracing::info!(
                            pools = report.pools,
                            ready = report.members_ready,
                            deleted = report.members_deleted,
                            created = report.members_created,
                            failures = report.failures_counted,
                            "prebuild reconciliation acted"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%error, "prebuild sweep failed; retrying next tick");
                    }
                }
            }
        })
    }

    /// One full sweep. `Ok` with an all-zero [`SweepReport`] means nothing
    /// needed doing (or a peer held the lock); storage errors abort the tick
    /// transaction for a clean retry.
    pub async fn sweep_once(&self) -> Result<SweepReport, libredev_common::Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| store::db_err("begin prebuild sweep", error))?;
        if !store::try_sweep_lock(&mut tx, SWEEP_ADVISORY_KEY).await? {
            return Ok(SweepReport {
                lock_held: true,
                ..SweepReport::default()
            });
        }
        let targets = store::list_pool_targets(&self.pool).await?;
        let mut report = SweepReport {
            pools: targets.len(),
            ..SweepReport::default()
        };
        let now = Utc::now();
        for target in &targets {
            let outcome = self
                .reconcile_pool(&mut tx, target, now)
                .await
                .map_err(|error| {
                    error.with_detail(format!("reconciling prebuild pool {}", target.id))
                })?;
            report.members_ready += outcome.members_ready;
            report.members_deleted += outcome.members_deleted;
            report.members_created += outcome.members_created;
            report.failures_counted += outcome.failures_counted;
        }
        tx.commit()
            .await
            .map_err(|error| store::db_err("commit prebuild sweep", error))?;
        Ok(report)
    }

    /// One pool's tick; see the module docs for the order.
    async fn reconcile_pool(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        target: &PoolTarget,
        now: DateTime<Utc>,
    ) -> Result<SweepReport, libredev_common::Error> {
        let mut outcome = SweepReport::default();

        // 1. Resolve the build target version (active-version binding).
        let active_ready = target
            .active_version_id
            .is_some_and(|_| target.active_version_ready.unwrap_or(false));
        if !active_ready {
            let drained = self.drain_members(tx, target).await?;
            outcome.members_deleted += drained;
            if target.status != pool_status::VALIDATION_FAILED {
                store::set_pool_status_tx(tx, target.id, pool_status::VALIDATION_FAILED).await?;
                store::insert_event_tx(
                    tx,
                    &store::pool_event(
                        AuditAction::Write,
                        target.id,
                        target.organization_id,
                        "prebuild pool has no buildable active template version",
                        json!({ "kind": "prebuild_validation_failed" }),
                    ),
                )
                .await?;
            }
            return Ok(outcome);
        }
        let active_version = target
            .active_version_id
            .expect("checked by active_ready above");
        if target.preset_version_id != active_version {
            // Version follow: prefer re-pointing at the same-named preset of
            // the new active version; otherwise the pool is stale.
            if let Some(follow_id) =
                store::find_version_preset(&self.pool, active_version, &target.preset_name).await?
            {
                store::retarget_pool_preset_tx(tx, target.id, follow_id).await?;
                outcome.members_deleted += self.drain_members(tx, target).await?;
                store::insert_event_tx(
                    tx,
                    &store::pool_event(
                        AuditAction::Write,
                        target.id,
                        target.organization_id,
                        "prebuild pool followed the template's active version",
                        json!({
                            "kind": "prebuild_version_follow",
                            "new_preset_id": follow_id.to_string(),
                            "new_version_id": active_version.to_string(),
                        }),
                    ),
                )
                .await?;
                tracing::info!(
                    pool_id = %target.id,
                    new_preset_id = %follow_id,
                    "prebuild pool re-pointed at the active version's preset"
                );
            } else {
                outcome.members_deleted += self.drain_members(tx, target).await?;
                if target.status != pool_status::VALIDATION_FAILED {
                    store::set_pool_status_tx(tx, target.id, pool_status::VALIDATION_FAILED)
                        .await?;
                    store::insert_event_tx(
                        tx,
                        &store::pool_event(
                            AuditAction::Write,
                            target.id,
                            target.organization_id,
                            "prebuild pool preset no longer exists on the active template version",
                            json!({ "kind": "prebuild_validation_failed" }),
                        ),
                    )
                    .await?;
                }
            }
            return Ok(outcome);
        }
        if target.status == pool_status::VALIDATION_FAILED {
            // The condition is gone (version ready again); heal.
            store::rearm_pool_tx(tx, target.id).await?;
        }

        let mut members = store::list_members_tx(tx, target.id).await?;

        // Pool health as observed this tick (failure observation can flip it
        // mid-sweep; the create gate below must see the fresh value).
        let mut status_now: Option<String> = None;
        // A failure recorded in THIS tick means the backoff window started
        // now; the target's loaded failure data is stale by definition.
        let mut failed_this_tick = false;

        // 2. Observe building members' latest builds.
        for member in &mut members {
            if member.state != member_state::BUILDING {
                continue;
            }
            match member.job_status.as_deref() {
                Some("succeeded")
                    if member.agent_total > 0 && member.agent_ready == member.agent_total =>
                {
                    if store::mark_member_ready_tx(tx, member.member_id, target.invalidate_after_ms)
                        .await?
                    {
                        member_state::READY.clone_into(&mut member.state);
                        member.expires_at = (target.invalidate_after_ms > 0).then(|| {
                            now + Duration::try_milliseconds(target.invalidate_after_ms)
                                .unwrap_or_default()
                        });
                        outcome.members_ready += 1;
                    }
                }
                Some("failed") => {
                    let failed_build = member.build_id.unwrap_or_else(Uuid::nil);
                    let new_status = store::note_failure_tx(
                        tx,
                        target.id,
                        failed_build,
                        self.hard_failure_limit,
                    )
                    .await?;
                    failed_this_tick = true;
                    outcome.failures_counted += 1;
                    if new_status == pool_status::HARD_LIMITED
                        && target.status != pool_status::HARD_LIMITED
                    {
                        store::insert_event_tx(
                            tx,
                            &store::pool_event(
                                AuditAction::Write,
                                target.id,
                                target.organization_id,
                                "prebuild pool hit its failure limit and stopped creating",
                                json!({
                                    "kind": "prebuild_hard_limited",
                                    "failure_limit": self.hard_failure_limit,
                                }),
                            ),
                        )
                        .await?;
                    }
                    // Refresh the loop's view: the status change gates step 5
                    // for this same tick.
                    if new_status != target.status {
                        // Record locally without a re-read; target.status is
                        // consumed below only through `status_now`.
                        status_now.replace(new_status.clone());
                    }
                    store::discard_member_tx(tx, member.member_id).await?;
                    store::delete_member_workspace_tx(
                        tx,
                        target,
                        member.workspace_id,
                        &self.access_url,
                    )
                    .await?;
                    member_state::DISCARDED.clone_into(&mut member.state);
                    outcome.members_deleted += 1;
                }
                Some("canceled") => {
                    // Canceled member builds (deletions we enqueued, or a
                    // manual cancel) drain without charging the backoff.
                    store::discard_member_tx(tx, member.member_id).await?;
                    store::delete_member_workspace_tx(
                        tx,
                        target,
                        member.workspace_id,
                        &self.access_url,
                    )
                    .await?;
                    member_state::DISCARDED.clone_into(&mut member.state);
                    outcome.members_deleted += 1;
                }
                _ => {}
            }
        }

        // 3. Delete expired members (TTL lapsed).
        for member in &mut members {
            if member.state == member_state::READY
                && member.expires_at.is_some_and(|expires| expires <= now)
            {
                store::discard_member_tx(tx, member.member_id).await?;
                store::delete_member_workspace_tx(
                    tx,
                    target,
                    member.workspace_id,
                    &self.access_url,
                )
                .await?;
                member_state::DISCARDED.clone_into(&mut member.state);
                outcome.members_deleted += 1;
            }
        }

        // 4. Desired count, gated by the schedule window.
        let status_now = status_now.unwrap_or_else(|| target.status.clone());
        let desired = if Self::in_window(target, now) {
            i64::from(target.min_ready)
        } else {
            0
        };
        let ready = i64::try_from(
            members
                .iter()
                .filter(|member| member.state == member_state::READY)
                .count(),
        )
        .unwrap_or(i64::MAX);

        // Oldest-first extraneous trim against the desired ready count. Out
        // of window (desired 0) every ready member drains; building members
        // finish first and drain next tick (a member is never killed
        // mid-build by the count logic).
        let mut trim = (ready - desired).max(0);
        if trim > 0 {
            for member in &mut members {
                if trim == 0 {
                    break;
                }
                if member.state == member_state::READY {
                    store::discard_member_tx(tx, member.member_id).await?;
                    store::delete_member_workspace_tx(
                        tx,
                        target,
                        member.workspace_id,
                        &self.access_url,
                    )
                    .await?;
                    member_state::DISCARDED.clone_into(&mut member.state);
                    outcome.members_deleted += 1;
                    trim -= 1;
                }
            }
        }

        // 5. Create toward desired. Frozen states skip creation; a backoff
        // window re-arms once `last_failure_at + failure_count * tick` has
        // passed (linear backoff), and a healed validation failure rearmed
        // above.
        if desired == 0 {
            return Ok(outcome);
        }
        match status_now.as_str() {
            s if s == pool_status::HARD_LIMITED => return Ok(outcome),
            s if s == pool_status::VALIDATION_FAILED => return Ok(outcome),
            s if s == pool_status::BACKOFF => {
                if failed_this_tick {
                    // Window opened this very tick: never due yet.
                    return Ok(outcome);
                }
                let due = target.last_failure_at.is_none_or(|last| {
                    let ticks = i64::from(target.failure_count.max(1));
                    let step = Duration::from_std(self.backoff_tick)
                        .unwrap_or_else(|_| Duration::minutes(1));
                    last + step * i32::try_from(ticks).unwrap_or(i32::MAX) <= now
                });
                if !due {
                    return Ok(outcome);
                }
                store::rearm_pool_tx(tx, target.id).await?;
            }
            _ => {}
        }
        // `live` counts from the post-mutation member view (discarded rows
        // were flipped in place), so `desired - live` is exactly the
        // reference formula `desired - valid - starting`.
        let live = i64::try_from(
            members
                .iter()
                .filter(|member| {
                    member.state == member_state::READY || member.state == member_state::BUILDING
                })
                .count(),
        )
        .unwrap_or(i64::MAX);
        let need = desired - live;
        let cap = i64::from(target.max_ready) - live;
        let to_create = need.min(cap).max(0);
        let parameters = self.target_parameters(target).await?;
        for _ in 0..to_create {
            // Savepoint per create: Postgres aborts the whole transaction on
            // the first failing statement, so the sentinel backoff below is
            // only writable once the failed create is rolled back to here
            // (sqlx 0.9 has no begin_nested; plain SAVEPOINT statements are
            // the Postgres-native spelling).
            savepoint(tx, format!("SAVEPOINT {SAVEPOINT_MEMBER_CREATE}")).await?;
            match store::create_member_tx(tx, target, active_version, &parameters, &self.access_url)
                .await
            {
                Ok(_) => {
                    sqlx::query(AssertSqlSafe(format!(
                        "RELEASE SAVEPOINT {SAVEPOINT_MEMBER_CREATE}"
                    )))
                    .execute(&mut **tx)
                    .await
                    .map_err(|error| {
                        store::db_err("release prebuild member create savepoint", error)
                    })?;
                    outcome.members_created += 1;
                }
                Err(error) => {
                    // Rolling back to the savepoint leaves the sweep
                    // transaction usable. Enqueue-level failure (no build row
                    // to attribute): charge the backoff with the sentinel
                    // build id so a persistent failure backs off linearly
                    // instead of hammering the same broken path every tick.
                    savepoint(
                        tx,
                        format!("ROLLBACK TO SAVEPOINT {SAVEPOINT_MEMBER_CREATE}"),
                    )
                    .await?;
                    let new_status =
                        store::note_failure_tx(tx, target.id, Uuid::nil(), self.hard_failure_limit)
                            .await?;
                    outcome.failures_counted += 1;
                    tracing::warn!(
                        pool_id = %target.id,
                        %error,
                        status = %new_status,
                        "prebuild member create failed; pool backs off"
                    );
                    break;
                }
            }
        }
        Ok(outcome)
    }

    /// Delete every live (building/ready) member's workspace through the
    /// delete path and retire the member rows. Used by version retirement
    /// and validation failure (the pool stops serving the old version;
    /// claimed workspaces belong to users and are never touched).
    async fn drain_members(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        target: &PoolTarget,
    ) -> Result<usize, libredev_common::Error> {
        let members = store::list_members_tx(tx, target.id).await?;
        let mut deleted = 0;
        for member in members.iter().filter(|member| {
            member.state != member_state::DISCARDED && member.state != member_state::CLAIMED
        }) {
            store::discard_member_tx(tx, member.member_id).await?;
            store::delete_member_workspace_tx(tx, target, member.workspace_id, &self.access_url)
                .await?;
            deleted += 1;
        }
        Ok(deleted)
    }

    /// The preset's declared defaults as build parameters (members are
    /// always created with the preset's own values).
    async fn target_parameters(
        &self,
        target: &PoolTarget,
    ) -> Result<Vec<BuildParameter>, libredev_common::Error> {
        let parameters = store::preset_parameters(&self.pool, target.preset_id).await?;
        Ok(parameters
            .into_iter()
            .map(|(name, value)| BuildParameter { name, value })
            .collect())
    }

    /// True when the pool's schedule window covers `now`. Empty cron means
    /// always; an unparseable cron logs once per occurrence and stays open
    /// (the reference's graceful fallback to the static desired count), and
    /// a non-UTC zone resolves as UTC with a warning until a timezone
    /// database joins the tree.
    fn in_window(target: &PoolTarget, now: DateTime<Utc>) -> bool {
        if target.schedule_cron.is_empty() {
            return true;
        }
        if !target.schedule_timezone.eq_ignore_ascii_case("UTC")
            && !target.schedule_timezone.is_empty()
        {
            tracing::warn!(
                pool_id = %target.id,
                timezone = %target.schedule_timezone,
                "prebuild pool schedule resolves as UTC (no timezone database yet)"
            );
        }
        match CronSpec::parse(&target.schedule_cron) {
            Ok(spec) => spec.matches(now),
            Err(error) => {
                tracing::warn!(
                    pool_id = %target.id,
                    cron = %target.schedule_cron,
                    reason = %error.0,
                    "invalid prebuild pool schedule; treating the window as open"
                );
                true
            }
        }
    }
}
