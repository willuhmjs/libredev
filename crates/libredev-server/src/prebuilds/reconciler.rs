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
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::templates::BuildParameter;

use crate::audit::event::AuditAction;
use crate::authorization::model::{Action, resources};
use crate::authorization::system::{DbActor, as_system_restricted, authorize_system};

use super::SAVEPOINT_MEMBER_CREATE;
use super::cron::{CronSpec, ScheduleWindow, schedule_window};
use super::metrics::{EventKind, PendingEvents, PoolGaugeSample, PoolLabels, PrebuildMetrics};
use super::store::{self, MemberRow, PoolTarget};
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
    parameter_keyring: Option<Arc<Keyring>>,
    interval: StdDuration,
    backoff_tick: StdDuration,
    hard_failure_limit: i32,
    /// Prometheus collector (lane report handoff: boot installs it into
    /// `Metrics::registry()` and passes it here). `None` keeps the sweep
    /// byte-for-byte the pre-metrics behavior: collection observes commits,
    /// it never gates them.
    metrics: Option<Arc<PrebuildMetrics>>,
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
            parameter_keyring: None,
            interval: DEFAULT_SWEEP_INTERVAL,
            backoff_tick: DEFAULT_BACKOFF_TICK,
            hard_failure_limit: HARD_FAILURE_LIMIT,
            metrics: None,
        }
    }

    /// Attach the prebuild Prometheus collector ([`PrebuildMetrics::install`]).
    /// Sweep outcomes (created/failed counters, pool gauges, sweep duration)
    /// are applied exactly once per committed tick; a rollback applies
    /// nothing. Pool decisions are unchanged by attachment.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<PrebuildMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Install the deployment envelope keyring for sensitive build inputs.
    #[must_use]
    pub fn with_parameter_keyring(mut self, keyring: Option<Arc<Keyring>>) -> Self {
        self.parameter_keyring = keyring;
        self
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
    ///
    /// With a collector attached ([`Self::with_metrics`]) metrics move only
    /// on durable outcomes: the pause return updates the pause gauge and
    /// duration; every other early `Err` (or a failed commit) leaves both
    /// counters and gauges untouched; only the successful `tx.commit()`
    /// flushes the tick's event tally and installs the fresh gauge snapshot.
    pub async fn sweep_once(&self) -> Result<SweepReport, libredev_common::Error> {
        let started = Instant::now();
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
        // Durable global pause, checked before any pool target is loaded:
        // while paused the sweep neither observes nor mutates the warm
        // fleet (claims and admin pool writes keep working; only this
        // reconciler's decisions stop). Metrics mirror that: the pause
        // gauge flips, the fleet snapshot stays as last observed.
        if store::reconciliation_paused(&self.pool).await? {
            if let Some(metrics) = &self.metrics {
                metrics.set_reconciliation_paused(true);
                metrics.observe_reconcile_duration(started.elapsed());
            }
            return Ok(SweepReport::default());
        }
        let targets = store::list_pool_targets(&self.pool).await?;
        let mut report = SweepReport {
            pools: targets.len(),
            ..SweepReport::default()
        };
        let now = Utc::now();
        let mut pending = PendingEvents::default();
        let mut samples = Vec::with_capacity(targets.len());
        for target in &targets {
            let (outcome, sample) =
                self.reconcile_pool(&mut tx, target, now)
                    .await
                    .map_err(|error| {
                        error.with_detail(format!("reconciling prebuild pool {}", target.id))
                    })?;
            report.members_ready += outcome.members_ready;
            report.members_deleted += outcome.members_deleted;
            report.members_created += outcome.members_created;
            report.failures_counted += outcome.failures_counted;
            // Pending until the tick commits: dropped on any error path,
            // flushed exactly once below.
            pending.add(
                sample.labels.clone(),
                EventKind::Created,
                u64::try_from(outcome.members_created).unwrap_or(u64::MAX),
            );
            pending.add(
                sample.labels.clone(),
                EventKind::Failed,
                u64::try_from(outcome.failures_counted).unwrap_or(u64::MAX),
            );
            samples.push(sample);
        }
        tx.commit()
            .await
            .map_err(|error| store::db_err("commit prebuild sweep", error))?;
        // Commit boundary: everything durable this tick happened here.
        if let Some(metrics) = &self.metrics {
            metrics.record_sweep_events(pending);
            metrics.record_snapshot(&samples, false);
            metrics.observe_reconcile_duration(started.elapsed());
        }
        Ok(report)
    }

    /// One pool's tick; see the module docs for the order.
    ///
    /// The second tuple element is the pool's row of the tick's gauge
    /// snapshot (see [`super::metrics`]): the desired decision plus the
    /// post-mutation member view, assembled from data this tick already
    /// read. Collection adds no queries and changes no decision.
    async fn reconcile_pool(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        target: &PoolTarget,
        now: DateTime<Utc>,
    ) -> Result<(SweepReport, PoolGaugeSample), libredev_common::Error> {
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
            // Drained and frozen: zero fleet, validation gauge lit.
            return Ok((outcome, gauge_sample(target, 0, 0, 0, false, true)));
        }
        let active_version = target
            .active_version_id
            .expect("checked by active_ready above");
        if target.preset_version_id != active_version {
            // Version follow: prefer re-pointing at the same-named preset of
            // the new active version; otherwise the pool is stale.
            let mut validation_now = false;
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
                validation_now = true;
            }
            // Members drained either way; health is the follow branch's
            // unchanged status, or validation failure after a stale preset.
            let (hard_limited, validation_failed) = if validation_now {
                (false, true)
            } else {
                status_flags(&target.status)
            };
            return Ok((
                outcome,
                gauge_sample(target, 0, 0, 0, hard_limited, validation_failed),
            ));
        }

        // A stored zone that no longer resolves is a validation failure, not
        // permission to evaluate the cron as UTC. Persist the existing
        // validation_failed health value and select zero desired candidates;
        // normal out-of-window trimming retires ready members without killing
        // an in-flight build. The admin status view discloses the same state.
        let window = schedule_window(&target.schedule_cron, &target.schedule_timezone, now);
        let degraded_status = degraded_pool_status(window);
        if degraded_status.is_some() {
            tracing::warn!(
                pool_id = %target.id,
                timezone = %target.schedule_timezone,
                "invalid prebuild pool schedule timezone; pool is validation_failed (no UTC fallback)"
            );
        }
        if window == ScheduleWindow::InvalidCron {
            if let Err(error) = CronSpec::parse(&target.schedule_cron) {
                tracing::warn!(
                    pool_id = %target.id,
                    cron = %target.schedule_cron,
                    reason = %error.0,
                    "invalid prebuild pool schedule; treating the window as open"
                );
            }
        }

        if degraded_status.is_none() && target.status == pool_status::VALIDATION_FAILED {
            // The condition is gone (version ready again); heal. An invalid
            // stored zone must not be re-armed into a UTC/static schedule.
            store::rearm_pool_tx(tx, target.id).await?;
        }

        let mut members = store::list_members_tx(tx, target.id).await?;

        // 2a. Drain members invalidated through their preset's stamp (an
        // admin invalidation or a template republish that stamped the
        // preset). Members created before the stamp go through the standard
        // delete-build path; claimed members belong to users and are never
        // touched, and the deficit refills below with members created after
        // the stamp.
        if let Some(stamp) = target.preset_invalidated_at {
            let mut drained = 0usize;
            for member in &mut members {
                if member.created_at < stamp
                    && member.state != member_state::CLAIMED
                    && member.state != member_state::DISCARDED
                {
                    store::discard_member_tx(tx, member.member_id).await?;
                    store::delete_member_workspace_tx(
                        tx,
                        target,
                        member.workspace_id,
                        &self.access_url,
                        self.parameter_keyring.clone(),
                    )
                    .await?;
                    member_state::DISCARDED.clone_into(&mut member.state);
                    drained += 1;
                }
            }
            if drained > 0 {
                outcome.members_deleted += drained;
                store::insert_event_tx(
                    tx,
                    &store::pool_event(
                        AuditAction::Write,
                        target.id,
                        target.organization_id,
                        "prebuild pool drained members invalidated through its preset",
                        json!({
                            "kind": "prebuild_preset_drain",
                            "preset_id": target.preset_id.to_string(),
                            "invalidated_at": stamp.to_rfc3339(),
                            "members_drained": drained,
                        }),
                    ),
                )
                .await?;
            }
        }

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
                        self.parameter_keyring.clone(),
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
                        self.parameter_keyring.clone(),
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
                    self.parameter_keyring.clone(),
                )
                .await?;
                member_state::DISCARDED.clone_into(&mut member.state);
                outcome.members_deleted += 1;
            }
        }

        // 4. Desired count, gated by the schedule window. Invalid timezones
        // select zero; invalid cron retains the static-count fallback.
        let mut status_now = status_now.unwrap_or_else(|| target.status.clone());
        if let Some(status) = degraded_status {
            // Member failure observation can change backoff health during this
            // sweep. Re-assert the timezone degradation after that observation
            // so the durable state cannot silently return to a schedulable one.
            if target.status != status || status_now != status {
                store::set_pool_status_tx(tx, target.id, status).await?;
                if target.status != status {
                    store::insert_event_tx(
                        tx,
                        &store::pool_event(
                            AuditAction::Write,
                            target.id,
                            target.organization_id,
                            "prebuild pool has an invalid stored schedule timezone",
                            json!({
                                "kind": "prebuild_invalid_timezone",
                                "timezone": target.schedule_timezone.clone(),
                            }),
                        ),
                    )
                    .await?;
                }
                status_now = status.to_owned();
            }
        }
        let desired = desired_instances(target.min_ready, window);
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
                        self.parameter_keyring.clone(),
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
        // Snapshot row for this pool. Counts are the settled post-mutation
        // member view plus members this tick created (passed at the final
        // return; every early return created nothing).
        let snapshot_row = |created: u64| -> PoolGaugeSample {
            let (running, eligible) = live_counts(&members);
            let (hard_limited, validation_failed) = status_flags(&status_now);
            let mut sample = gauge_sample(
                target,
                desired,
                running,
                eligible,
                hard_limited,
                validation_failed,
            );
            sample.running = sample
                .running
                .saturating_add(i64::try_from(created).unwrap_or(i64::MAX));
            sample
        };

        if desired == 0 {
            return Ok((outcome, snapshot_row(0)));
        }
        match status_now.as_str() {
            s if s == pool_status::HARD_LIMITED => return Ok((outcome, snapshot_row(0))),
            s if s == pool_status::VALIDATION_FAILED => return Ok((outcome, snapshot_row(0))),
            s if s == pool_status::BACKOFF => {
                if failed_this_tick {
                    // Window opened this very tick: never due yet.
                    return Ok((outcome, snapshot_row(0)));
                }
                let due = target.last_failure_at.is_none_or(|last| {
                    let ticks = i64::from(target.failure_count.max(1));
                    let step = Duration::from_std(self.backoff_tick)
                        .unwrap_or_else(|_| Duration::minutes(1));
                    last + step * i32::try_from(ticks).unwrap_or(i32::MAX) <= now
                });
                if !due {
                    return Ok((outcome, snapshot_row(0)));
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
            match store::create_member_tx(
                tx,
                target,
                active_version,
                &parameters,
                &self.access_url,
                self.parameter_keyring.clone(),
            )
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
        // Creates committed on the sweep transaction land in `running` (the
        // member rows exist once the savepoints are released).
        let created = u64::try_from(outcome.members_created).unwrap_or(u64::MAX);
        Ok((outcome, snapshot_row(created)))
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
            store::delete_member_workspace_tx(
                tx,
                target,
                member.workspace_id,
                &self.access_url,
                self.parameter_keyring.clone(),
            )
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
}

/// Map an invalid stored zone to the existing visible degraded health value.
/// Other schedule outcomes leave the reconciler's current health untouched.
fn degraded_pool_status(window: ScheduleWindow) -> Option<&'static str> {
    (window == ScheduleWindow::InvalidTimezone).then_some(pool_status::VALIDATION_FAILED)
}

/// Which frozen-health gauge families a pool status lights:
/// `(hard_limited, validation_failed)`. Backoff and healthy light neither;
/// backoff visibility stays event-driven (`failed` counter rate).
fn status_flags(status: &str) -> (bool, bool) {
    (
        status == pool_status::HARD_LIMITED,
        status == pool_status::VALIDATION_FAILED,
    )
}

/// `(running, eligible)` over the sweep's live member view: live is
/// `building + ready`, eligible is `ready` (what a claim can take).
fn live_counts(members: &[MemberRow]) -> (i64, i64) {
    let mut ready = 0i64;
    let mut building = 0i64;
    for member in members {
        match member.state.as_str() {
            s if s == member_state::READY => ready += 1,
            s if s == member_state::BUILDING => building += 1,
            _ => {}
        }
    }
    (ready.saturating_add(building), ready)
}

/// Assemble one pool's gauge snapshot row from the sweep's own reads.
fn gauge_sample(
    target: &PoolTarget,
    desired: i64,
    running: i64,
    eligible: i64,
    hard_limited: bool,
    validation_failed: bool,
) -> PoolGaugeSample {
    PoolGaugeSample {
        labels: PoolLabels {
            organization: target.organization_id,
            template: target.template_id,
            preset: target.preset_id,
        },
        desired,
        running,
        eligible,
        hard_limited,
        validation_failed,
        updated_at: target.updated_at.into(),
    }
}

/// Select the desired ready count for an already validated schedule window.
/// Invalid cron deliberately keeps the historical static-count fallback;
/// invalid timezones are handled as a degraded pool before this function is
/// used for creation, and also select zero as a defensive fail-closed default.
fn desired_instances(min_ready: i32, window: ScheduleWindow) -> i64 {
    match window {
        ScheduleWindow::Open | ScheduleWindow::InvalidCron => i64::from(min_ready),
        ScheduleWindow::Closed | ScheduleWindow::InvalidTimezone => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn candidate_selection_uses_the_configured_zone() {
        let now = at(2026, 12, 21, 8, 0); // 09:00 in Amsterdam
        let window = schedule_window("0 9 * * *", "Europe/Amsterdam", now);
        assert_eq!(window, ScheduleWindow::Open);
        assert_eq!(desired_instances(3, window), 3);

        let window = schedule_window("0 9 * * *", "Europe/Amsterdam", at(2026, 12, 21, 9, 0));
        assert_eq!(window, ScheduleWindow::Closed);
        assert_eq!(desired_instances(3, window), 0);

        let window = schedule_window("0 9 * * *", "Etc/GMT+2", at(2026, 12, 21, 11, 0));
        assert_eq!(window, ScheduleWindow::Open);
        assert_eq!(desired_instances(3, window), 3);
    }

    #[test]
    fn invalid_stored_zone_selects_no_candidates_and_invalid_cron_stays_open() {
        let now = at(2026, 12, 21, 8, 0);
        let invalid = schedule_window("0 9 * * *", "Not/AZone", now);
        assert_eq!(invalid, ScheduleWindow::InvalidTimezone);
        assert_eq!(degraded_pool_status(invalid), Some("validation_failed"));
        assert_eq!(desired_instances(3, invalid), 0);
        assert_eq!(degraded_pool_status(ScheduleWindow::Open), None);

        let invalid_cron = schedule_window("not a cron", "UTC", now);
        assert_eq!(invalid_cron, ScheduleWindow::InvalidCron);
        assert_eq!(desired_instances(3, invalid_cron), 3);
    }

    #[test]
    fn dst_boundaries_drive_candidate_selection_deterministically() {
        let gap = schedule_window(
            "30 2 * * *",
            "Europe/Amsterdam",
            at(2026, 3, 29, 1, 30), // 03:30 after the spring-forward gap
        );
        assert_eq!(gap, ScheduleWindow::Closed);
        assert_eq!(desired_instances(2, gap), 0);

        let first_overlap =
            schedule_window("30 2 * * *", "Europe/Amsterdam", at(2026, 10, 25, 0, 30));
        assert_eq!(first_overlap, ScheduleWindow::Open);
        assert_eq!(desired_instances(2, first_overlap), 2);
        let second_overlap =
            schedule_window("30 2 * * *", "Europe/Amsterdam", at(2026, 10, 25, 1, 30));
        assert_eq!(second_overlap, ScheduleWindow::Closed);
        assert_eq!(desired_instances(2, second_overlap), 0);
    }

    fn member(state: &str) -> MemberRow {
        MemberRow {
            member_id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            state: state.to_owned(),
            created_at: at(2026, 12, 20, 0, 0),
            expires_at: None,
            build_id: Some(Uuid::now_v7()),
            job_status: Some("succeeded".to_owned()),
            agent_total: 1,
            agent_ready: 1,
        }
    }

    fn target(status: &str) -> PoolTarget {
        PoolTarget {
            id: Uuid::now_v7(),
            organization_id: Uuid::nil(),
            template_id: Uuid::nil(),
            preset_id: Uuid::nil(),
            min_ready: 3,
            max_ready: 5,
            schedule_cron: "* * * * *".to_owned(),
            schedule_timezone: "UTC".to_owned(),
            status: status.to_owned(),
            failure_count: 0,
            last_failure_at: None,
            updated_at: at(2026, 12, 21, 0, 0),
            preset_name: "default".to_owned(),
            preset_version_id: Uuid::nil(),
            invalidate_after_ms: 0,
            preset_invalidated_at: None,
            template_name: "dev".to_owned(),
            provisioner: "docker".to_owned(),
            active_version_id: Some(Uuid::nil()),
            active_version_ready: Some(true),
        }
    }

    #[test]
    fn status_flags_light_only_the_frozen_health_values() {
        assert_eq!(status_flags("backoff"), (false, false));
        assert_eq!(status_flags("schedulable"), (false, false));
        assert_eq!(status_flags("hard_limited"), (true, false));
        assert_eq!(status_flags("validation_failed"), (false, true));
    }

    #[test]
    fn live_counts_split_running_and_eligible_and_ignore_terminal_members() {
        let members = vec![
            member(member_state::READY),
            member(member_state::READY),
            member(member_state::BUILDING),
            member(member_state::CLAIMED),
            member(member_state::DISCARDED),
        ];
        // running = building + ready (live fleet); eligible = ready (claimable).
        assert_eq!(live_counts(&members), (3, 2));
        assert_eq!(live_counts(&[]), (0, 0));
    }

    #[test]
    fn gauge_sample_labels_the_pool_by_stable_ids_and_carries_row_freshness() {
        let sample = gauge_sample(&target("hard_limited"), 3, 2, 1, true, false);
        // Labels are entity UUIDs (stable under renames), taken from the
        // pool row, not from the mutable display names.
        assert_eq!(sample.labels.organization, Uuid::nil());
        assert_eq!(sample.labels.template, Uuid::nil());
        assert_eq!(sample.labels.preset, Uuid::nil());
        assert_eq!((sample.desired, sample.running, sample.eligible), (3, 2, 1));
        assert!(sample.hard_limited && !sample.validation_failed);
        // updated_at crosses into SystemTime losslessly at second precision.
        assert_eq!(
            sample
                .updated_at
                .duration_since(std::time::UNIX_EPOCH)
                .expect("post-epoch")
                .as_secs(),
            u64::try_from(at(2026, 12, 21, 0, 0).timestamp()).expect("post-epoch")
        );
    }
}
