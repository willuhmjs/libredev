//! Durable-workspace lifecycle sweeper (spec 05 "Scheduler").
//!
//! One tokio task per control-plane replica; safe to run many replicas
//! concurrently. Every tick:
//!
//! 1. one candidate query selects workspaces whose durable columns
//!    (`deadline_at`, `next_start_at`, idle age vs `dormant_after_ms`,
//!    `deleting_at`) crossed the truncated clock;
//! 2. per workspace: `pg_try_advisory_xact_lock` (skip when a peer replica
//!    holds it), then the workspace row `FOR UPDATE`, then a *re-plan* from
//!    the locked snapshot. Actions run inside that transaction, so a
//!    concurrent replica sees committed state under the same lock and plans
//!    nothing (claim-then-act idempotency; spec 05: "ticks are idempotent
//!    because eligibility is re-checked under the advisory lock");
//! 3. build enqueue reuses the S2 path (`builds::enqueue::enqueue_build_tx`)
//!    behind the [`WorkspaceActions`] trait, with the active-build guard
//!    (`builds::store::build_guard_state`, the same check the POST /builds
//!    API answers 409 with) as the last-line no-op.
//!
//! Identity: the executor is a marked system actor,
//! `DbActor::system(as_system_restricted(SUBSYSTEM))` (spec 03 synthetic
//! system roles, spec 18 item 17). [`missing_system_grants`] lists the
//! `SYSTEM_GRANTS` rows this subsystem needs but `authorization/system.rs`
//! does not seed yet; the sweeper logs them at startup (handoff) and keeps
//! running because the marker itself, not a grant row, is the authorization
//! for these control-plane paths.
//!
//! Deferred by lane scope (see `HANDOFFS.md`): cron recompute of
//! `next_start_at` (this sweep only consumes it; a NULL value simply is
//! never due), autostop reminder stamping (no `notified_autostop_deadline`
//! column exists), notification enqueue for dormancy/warning, job reaper,
//! and quiet-hours `max_deadline` caps.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::{DateTime, Duration, DurationRound, Utc};
use futures_util::StreamExt as _;
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use libredev_types::builds::{BuildReason, Transition};

use crate::audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::audit::store::SqlAuditStore;
use crate::authorization::model::{Action, Resource, resources};
use crate::authorization::system::{DbActor, as_system_restricted, authorize_system};
use crate::builds::enqueue::{self, EnqueuedBuild, NewBuild};
use crate::builds::store::{build_guard_state, parse_job_status, parse_transition};
use crate::quotas;
use crate::workspaces::store::{
    fetch_version, latest_build_pin, latest_version_for_template, mark_workspace_deleting_tx,
    mark_workspace_started_tx,
};

use super::rules::{
    LatestBuild, ScheduledAction, StopReason, TemplateSchedule, WorkspaceScheduleRow, plan,
};

/// Greppable subsystem name for every schedule-triggered mutation.
pub const SUBSYSTEM: &str = "schedules";

/// Reference tick cadence (spec 05: `--autobuild-poll-interval` default).
pub const DEFAULT_TICK: StdDuration = StdDuration::from_secs(60);

/// Reference per-tick concurrency (spec 05: "processes up to 10 workspaces
/// concurrently").
pub const DEFAULT_BATCH: i64 = 10;

/// The system identity this executor mutates under. The row writes are the
/// dormancy/deleting/deleting-path updates; builds enqueue with the owner
/// as `initiator_id` (jobs carry `initiator_kind = 'automation'` so human
/// jobs keep claiming first, 0003 migration comment).
#[must_use]
pub fn system_actor() -> DbActor {
    DbActor::system(as_system_restricted(SUBSYSTEM))
}

/// The workspace actions the lifecycle rules authorize for `SUBSYSTEM`.
/// `Delete` is intentionally absent: deletion runs as a `delete` *build*,
/// which the build API gates with `workspace:stop`.
const REQUIRED_ACTIONS: [Action; 4] = [Action::Read, Action::Update, Action::Start, Action::Stop];

/// `SYSTEM_GRANTS` rows the sweep needs that `authorization/system.rs` does
/// not seed, spelled `workspace:<action>`. Empty while the seeded
/// `("schedules", Level::Org, "workspace", "read"|"update"|"start"|"stop")`
/// rows hold; kept as the sweeper's fail-loud self-report.
#[must_use]
pub fn missing_system_grants() -> Vec<String> {
    let marker = as_system_restricted(SUBSYSTEM);
    let workspace = Resource::new(resources::WORKSPACE).with_id(Uuid::nil());
    REQUIRED_ACTIONS
        .iter()
        .copied()
        .filter(|action| !authorize_system(marker, *action, &workspace).is_allow())
        .map(|action| format!("workspace:{action}"))
        .collect()
}

/// Maps storage failures into the crate error with a context string.
fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// Advisory-lock key: first eight bytes of the workspace UUID, big-endian.
/// Same construction as the build projector's job lock; false sharing
/// between the two key spaces only costs one skipped tick.
fn advisory_key(workspace_id: Uuid) -> i64 {
    let bytes: [u8; 8] = workspace_id.as_bytes()[..8]
        .try_into()
        .expect("uuid prefix is eight bytes");
    i64::from_be_bytes(bytes)
}

/// `dormant_after_ms` and friends: 0 means "disabled" in DDL defaults;
/// `None` is the rules' disabled spelling. Negative (nonsense) values also
/// read as disabled rather than panicking.
fn ms_to_duration(ms: i64) -> Option<Duration> {
    (ms > 0).then(|| Duration::try_milliseconds(ms)).flatten()
}

/// The sweep's reference clock: wall time truncated to the minute, so all
/// replicas plan from the same instant and every timestamp the sweep writes
/// survives the Postgres microsecond round-trip unchanged. The truncation
/// cannot fail for in-range datetimes (the minute span is well inside the
/// nanosecond window); the fallback keeps the value rather than skipping
/// the tick.
fn minute_clock(now: DateTime<Utc>) -> DateTime<Utc> {
    now.duration_trunc(Duration::minutes(1)).unwrap_or(now)
}

/// Side-effect interface for the decided actions, so the sweep loop, the
/// idempotency claims, and the rules can be exercised with a recording
/// double. Every method runs inside the caller's claim transaction;
/// returning `Ok(false)` is a *benign no-op* (another replica or the active
/// build guard beat us to it) and rolls the tick back for that workspace.
#[async_trait]
pub trait WorkspaceActions: Send + Sync + 'static {
    /// Enqueue a stop build (`autostop` / `failed_stop` reason).
    async fn stop(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        reason: StopReason,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error>;

    /// Enqueue a start build (`autostart` reason); clears `dormant_at`
    /// atomically with the insert via `mark_workspace_started_tx`.
    async fn start(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error>;

    /// Stamp `dormant_at = now`, compute `deleting_at` from the template
    /// autodelete duration, null `next_start_at` (the spec-05 "trigger or
    /// equivalent control-plane write path" nulling it on dormancy), and
    /// stop with reason `dormancy` when started. No-op when a peer already
    /// marked it dormant (the `dormant_at IS NULL` update guard).
    async fn mark_dormant(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error>;

    /// Record the pending-dormancy warning. Persistent evidence is one
    /// audit event per idle episode (deduped against the audit trail since
    /// `last_used_at`); notification delivery is a handoff.
    async fn warn_dormant(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error>;

    /// Mark `deleting_at` and enqueue a delete build (`autodelete` reason).
    async fn delete(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error>;
}

/// What one workspace's tick resolved to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepOutcome {
    /// A peer replica holds the workspace lock; nothing happened here.
    LockHeld,
    /// Workspace gone, soft-deleted, or no action due under the lock.
    NoAction,
    /// An action was planned but the action layer no-opped (active build
    /// present, or a peer won the same tick).
    Superseded,
    /// The action mutated durable state and the transaction committed.
    Acted(ScheduledAction),
}

/// One sweep's tallies, for logs, the telemetry seam, and tests.
#[derive(Clone, Debug, Default)]
pub struct SweepReport {
    pub considered: usize,
    pub acted: usize,
    pub no_action: usize,
    pub lock_held: usize,
    pub superseded: usize,
    pub failed: usize,
    /// `ScheduledAction::label()` of each committed action, in completion
    /// order.
    pub actions: Vec<&'static str>,
}

/// Metrics counter seam (the shared `Metrics` registry holds only HTTP
/// families today; registering scheduler collectors there is a wiring
/// handoff). Suggested series:
/// `libredev_scheduler_sweep_workspaces_total{outcome}` and
/// `libredev_scheduler_actions_total{action}`.
pub trait SchedulerTelemetry: Send + Sync + std::fmt::Debug {
    /// One committed action.
    fn action_performed(&self, action: &'static str);
    /// One completed sweep.
    fn sweep_finished(&self, report: &SweepReport);
}

/// Default no-op telemetry; the runner logs equivalents at debug level.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopTelemetry;

impl SchedulerTelemetry for NoopTelemetry {
    fn action_performed(&self, _action: &'static str) {}
    fn sweep_finished(&self, _report: &SweepReport) {}
}

/// Candidate scan. Deliberately coarse: every disjunct is a superset of the
/// matching rule arm (locks, owner activity, warning-window sanity, and the
/// autodelete backoff are re-decided by [`plan`] under the row lock), which
/// keeps this index-friendly and free of duplicated logic.
const CANDIDATES_SQL: &str = "
    SELECT w.id
    FROM workspaces w
    JOIN templates t ON t.id = w.template_id
    JOIN users u ON u.id = w.owner_id
    JOIN LATERAL (
        SELECT b.transition::text AS transition, b.deadline_at,
               j.status::text AS job_status, j.completed_at AS job_completed_at
        FROM workspace_builds b
        JOIN provisioner_jobs j ON j.id = b.job_id
        WHERE b.workspace_id = w.id
        ORDER BY b.build_number DESC
        LIMIT 1
    ) lb ON TRUE
    WHERE w.deleted_at IS NULL
      AND w.is_prebuild = false
      AND (
            (w.dormant_at IS NULL
             AND lb.transition = 'start' AND lb.job_status = 'succeeded'
             AND lb.deadline_at IS NOT NULL AND lb.deadline_at <= $1)
         OR (w.dormant_at IS NULL
             AND w.autostart_cron IS NOT NULL
             AND w.next_start_at IS NOT NULL AND w.next_start_at <= $1
             AND lb.transition = 'stop' AND lb.job_status = 'succeeded')
         OR (t.failure_ttl_ms > 0
             AND lb.job_status = 'failed' AND lb.transition <> 'delete'
             AND lb.job_completed_at + t.failure_ttl_ms * interval '1 millisecond' <= $1)
         OR (w.dormant_at IS NULL
             AND t.dormant_after_ms > 0
             AND (w.last_used_at + t.dormant_after_ms * interval '1 millisecond' <= $1
                  OR ($3::bigint IS NOT NULL
                      AND w.last_used_at
                          + GREATEST(t.dormant_after_ms - $3, 0) * interval '1 millisecond'
                          <= $1)))
         OR (w.dormant_at IS NOT NULL
             AND w.deleting_at IS NOT NULL
             AND t.auto_delete_when_dormant_ms > 0
             AND w.deleting_at < $1)
      )
    ORDER BY w.id
    LIMIT $2";

/// Locked per-workspace snapshot feeding [`plan`]. `FOR UPDATE OF w` is the
/// second idempotency claim (besides the advisory lock): a replica that
/// wins the lock re-plans against the winner's committed rows.
const SNAPSHOT_SQL: &str = "
    SELECT w.id, w.organization_id, w.owner_id, w.template_id, w.name,
           u.username AS owner_username,
           (u.status = 'active') AS owner_active,
           (w.autostart_cron IS NOT NULL) AS autostart_enabled,
           w.next_start_at, w.last_used_at, w.dormant_at, w.deleting_at,
           w.lock_autostart, w.lock_autostop, w.is_prebuild,
           t.allow_user_autostart,
           t.dormant_after_ms, t.auto_delete_when_dormant_ms, t.failure_ttl_ms,
           lb.transition AS latest_transition,
           lb.job_status AS latest_job_status,
           lb.job_completed_at AS latest_completed_at,
           lb.deadline_at AS latest_deadline_at
    FROM workspaces w
    JOIN templates t ON t.id = w.template_id
    JOIN users u ON u.id = w.owner_id
    LEFT JOIN LATERAL (
        SELECT b.transition::text AS transition, b.deadline_at,
               j.status::text AS job_status, j.completed_at AS job_completed_at
        FROM workspace_builds b
        JOIN provisioner_jobs j ON j.id = b.job_id
        WHERE b.workspace_id = w.id
        ORDER BY b.build_number DESC
        LIMIT 1
    ) lb ON TRUE
    WHERE w.id = $1 AND w.deleted_at IS NULL
    FOR UPDATE OF w";

fn snapshot_from_row(row: &PgRow) -> Result<WorkspaceScheduleRow, sqlx::Error> {
    let latest = match row.try_get::<Option<String>, _>("latest_transition")? {
        Some(transition) => Some(LatestBuild {
            transition: parse_transition(&transition),
            status: parse_job_status(&row.try_get::<String, _>("latest_job_status")?),
            completed_at: row.try_get("latest_completed_at")?,
            deadline_at: row.try_get("latest_deadline_at")?,
        }),
        None => None,
    };
    Ok(WorkspaceScheduleRow {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        owner_id: row.try_get("owner_id")?,
        template_id: row.try_get("template_id")?,
        name: row.try_get("name")?,
        owner_username: row.try_get("owner_username")?,
        owner_active: row.try_get("owner_active")?,
        autostart_enabled: row.try_get("autostart_enabled")?,
        next_start_at: row.try_get("next_start_at")?,
        last_used_at: row.try_get("last_used_at")?,
        dormant_at: row.try_get("dormant_at")?,
        deleting_at: row.try_get("deleting_at")?,
        lock_autostart: row.try_get("lock_autostart")?,
        lock_autostop: row.try_get("lock_autostop")?,
        is_prebuild: row.try_get("is_prebuild")?,
        template: TemplateSchedule {
            allow_user_autostart: row.try_get("allow_user_autostart")?,
            dormant_after: ms_to_duration(row.try_get("dormant_after_ms")?),
            dormant_warn_lead: None, // filled in by the scheduler from its knob
            auto_delete_when_dormant: ms_to_duration(row.try_get("auto_delete_when_dormant_ms")?),
            failure_ttl: ms_to_duration(row.try_get("failure_ttl_ms")?),
        },
        latest_build: latest,
    })
}

/// The lifecycle sweep. Cheap to clone through [`Arc`];
/// [`Scheduler::spawn_sweeper`] mirrors `BuildProjector::spawn_sweeper`.
pub struct Scheduler {
    pool: PgPool,
    actions: Arc<dyn WorkspaceActions>,
    telemetry: Arc<dyn SchedulerTelemetry>,
    /// Dormancy warning lead time; `None` disables `WarnDormant` (the knob
    /// config handoff names it `schedules_dormant_warn_lead`).
    dormant_warn_lead: Option<Duration>,
}

impl Scheduler {
    #[must_use]
    pub fn new(pool: PgPool, actions: Arc<dyn WorkspaceActions>) -> Self {
        Self {
            pool,
            actions,
            telemetry: Arc::new(NoopTelemetry),
            dormant_warn_lead: None,
        }
    }

    /// Wiring-knob overrides live on the constructor because the
    /// `libredev-config` fields are a handoff (see `HANDOFFS.md`).
    #[must_use]
    pub fn with_dormancy_warning(mut self, lead: StdDuration) -> Self {
        self.dormant_warn_lead = Duration::from_std(lead).ok();
        self
    }

    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<dyn SchedulerTelemetry>) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Periodic sweep: the returned handle runs until aborted; callers own
    /// its lifecycle (same pattern as the build projector sweeper). Logs
    /// the missing `SYSTEM_GRANTS` rows once at startup.
    #[must_use]
    pub fn spawn_sweeper(
        self: Arc<Self>,
        interval: StdDuration,
        batch: i64,
    ) -> tokio::task::JoinHandle<()> {
        let missing = missing_system_grants();
        if !missing.is_empty() {
            tracing::warn!(
                subsystem = SUBSYSTEM,
                missing = %missing.join(", "),
                "SYSTEM_GRANTS is missing rows for the schedules subsystem (handoff)"
            );
        }
        tokio::spawn(async move {
            loop {
                let now = minute_clock(Utc::now());
                match self.sweep_once(now, batch).await {
                    Ok(report) if report.considered > 0 => {
                        tracing::debug!(?report, "schedule sweep completed");
                    }
                    Err(error) => {
                        tracing::warn!(%error, "workspace schedule sweep failed");
                    }
                    _ => {}
                }
                tokio::time::sleep(interval).await;
            }
        })
    }

    /// One tick: scan, claim, re-plan, act. `now` should be truncated to
    /// the minute (the reference executor truncates its clock so all
    /// replicas decide identically).
    ///
    /// # Errors
    ///
    /// Propagates only the candidate-scan failure; per-workspace failures
    /// are counted in [`SweepReport::failed`] and logged, so one bad row
    /// cannot stall the sweep.
    pub async fn sweep_once(
        &self,
        now: DateTime<Utc>,
        batch: i64,
    ) -> Result<SweepReport, libredev_common::Error> {
        let now = minute_clock(now);
        let warn_lead_ms = self.dormant_warn_lead.map(|lead| lead.num_milliseconds());
        let ids = sqlx::query_scalar::<_, Uuid>(CANDIDATES_SQL)
            .bind(now)
            .bind(batch)
            .bind(warn_lead_ms)
            .fetch_all(&self.pool)
            .await
            .map_err(|error| db_err("find due workspaces", error))?;

        let mut report = SweepReport {
            considered: ids.len(),
            ..SweepReport::default()
        };
        // The reference executor processes candidates with bounded
        // concurrency (buffer_unordered(10)); each claim transaction is
        // independent, so results are order-insensitive except for the
        // report's `actions` list.
        let outcomes: Vec<Result<SweepOutcome, libredev_common::Error>> =
            futures_util::stream::iter(ids.into_iter().map(|id| self.process_one(id, now)))
                .buffer_unordered(usize::try_from(DEFAULT_BATCH.max(1)).unwrap_or(1))
                .collect()
                .await;
        for outcome in outcomes {
            match outcome {
                Ok(SweepOutcome::Acted(action)) => {
                    report.acted += 1;
                    report.actions.push(action.label());
                    self.telemetry.action_performed(action.label());
                }
                Ok(SweepOutcome::NoAction) => report.no_action += 1,
                Ok(SweepOutcome::LockHeld) => report.lock_held += 1,
                Ok(SweepOutcome::Superseded) => report.superseded += 1,
                Err(error) => {
                    report.failed += 1;
                    tracing::warn!(%error, "schedule sweep workspace failed");
                }
            }
        }
        self.telemetry.sweep_finished(&report);
        Ok(report)
    }

    /// Claim one workspace and execute the due action. Public for tests
    /// and for a future per-workspace admin nudge.
    ///
    /// # Errors
    ///
    /// Propagates storage failures after rollback; the transaction never
    /// commits partially.
    pub async fn process_one(
        &self,
        workspace_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<SweepOutcome, libredev_common::Error> {
        let now = minute_clock(now);
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| db_err("begin", error))?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
            .bind(advisory_key(workspace_id))
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| db_err("schedule lock", error))?;
        if !locked {
            return Ok(SweepOutcome::LockHeld); // peer replica owns this tick
        }
        let Some(mut row) = fetch_snapshot(&mut tx, workspace_id).await? else {
            return Ok(SweepOutcome::NoAction);
        };
        // Dormancy warning lead is a knob, not a column: inject it before
        // planning so the rules see the same shape either way.
        row.template.dormant_warn_lead = self.dormant_warn_lead;
        let Some(&action) = plan(&row, now).first() else {
            return Ok(SweepOutcome::NoAction);
        };
        let mutated = match action {
            ScheduledAction::Stop { reason } => {
                self.actions.stop(&mut tx, &row, reason, now).await?
            }
            ScheduledAction::Start => self.actions.start(&mut tx, &row, now).await?,
            ScheduledAction::Dormant => self.actions.mark_dormant(&mut tx, &row, now).await?,
            ScheduledAction::WarnDormant => self.actions.warn_dormant(&mut tx, &row, now).await?,
            ScheduledAction::Delete => self.actions.delete(&mut tx, &row, now).await?,
        };
        if !mutated {
            return Ok(SweepOutcome::Superseded);
        }
        tx.commit().await.map_err(|error| db_err("commit", error))?;
        // Post-commit status re-wake (memory transports): Stop/Start also
        // carry a build through `enqueue_build_tx`, whose own post-commit
        // build wake makes this a coalesced no-op there; Dormant on an
        // unstarted workspace is status-only and depends on this one.
        if !matches!(action, ScheduledAction::Delete) {
            crate::realtime::wake::workspace_local(
                row.owner_id,
                &crate::realtime::wake::workspace_status(row.id),
            )
            .await;
        }
        tracing::info!(
            workspace_id = %row.id,
            action = action.label(),
            actor = SUBSYSTEM,
            "executed scheduled workspace action"
        );
        Ok(SweepOutcome::Acted(action))
    }
}

/// Locked snapshot for one live workspace; `None` when gone/deleted.
async fn fetch_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceScheduleRow>, libredev_common::Error> {
    let row = sqlx::query(SNAPSHOT_SQL)
        .bind(workspace_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("lock workspace schedule", error))?;
    row.as_ref()
        .map(snapshot_from_row)
        .transpose()
        .map_err(|error| db_err("decode workspace schedule", error))
}

/// The production [`WorkspaceActions`]: enqueue through the S2 build path,
/// stamp dormancy/deletion columns, and audit automatic mutations. Build
/// rows carry `initiator_id = owner` (spec 26: initiator stays the baseline
/// owner identity; the `reason` column marks the action automatic) while
/// the provisioner job is flipped to `initiator_kind = 'automation'` so
/// human jobs keep claiming first.
pub struct DbWorkspaceActions {
    pool: PgPool,
    access_url: String,
}

impl DbWorkspaceActions {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: access_url.into(),
        }
    }
}

#[async_trait]
impl WorkspaceActions for DbWorkspaceActions {
    async fn stop(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        reason: StopReason,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        let reason = match reason {
            StopReason::Autostop => BuildReason::Autostop,
            StopReason::FailedCleanup => BuildReason::FailedStop,
        };
        let enqueued = enqueue_schedule_build(
            tx,
            &self.pool,
            row,
            Transition::Stop,
            reason,
            &self.access_url,
        )
        .await?;
        Ok(enqueued.is_some())
    }

    async fn start(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        let enqueued = enqueue_schedule_build(
            tx,
            &self.pool,
            row,
            Transition::Start,
            BuildReason::Autostart,
            &self.access_url,
        )
        .await?;
        Ok(enqueued.is_some())
    }

    async fn mark_dormant(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        // deleting_at = dormant_at + time_til_dormant_autodelete, computed
        // atomically with the dormant stamp (spec 05
        // UpdateWorkspaceDormantDeletingAt); next_start_at nulls on
        // dormancy so autostart stops firing until a recompute lands.
        let deleting_at = row
            .template
            .auto_delete_when_dormant
            .map(|window| now + window);
        let marked: Option<Uuid> = sqlx::query_scalar(
            "UPDATE workspaces
             SET dormant_at = $2,
                 deleting_at = COALESCE($3, deleting_at),
                 next_start_at = NULL,
                 updated_at = now()
             WHERE id = $1 AND dormant_at IS NULL
             RETURNING id",
        )
        .bind(row.id)
        .bind(now)
        .bind(deleting_at)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("mark workspace dormant", error))?;
        let Some(_marked) = marked else {
            return Ok(false); // a replica beat us; not dormant, not our stop
        };
        // Status wake for the dormancy stamp: an unstarted workspace
        // dorming moves no build row, so this is the only signal (the
        // stop-build path below adds its own build wake).
        crate::realtime::wake::workspace_in_tx(
            tx,
            row.owner_id,
            &crate::realtime::wake::workspace_status(row.id),
        )
        .await?;
        if row.is_started() {
            // Spec 05: dormancy issues the stop build only if started.
            enqueue_schedule_build(
                tx,
                &self.pool,
                row,
                Transition::Stop,
                BuildReason::Dormancy,
                &self.access_url,
            )
            .await?;
        }
        record_audit(
            tx,
            schedule_event(row, AuditAction::Write, "workspace auto-dormed", "dormancy"),
        )
        .await?;
        Ok(true)
    }

    async fn warn_dormant(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        // No `notified_dormant_at`-style column exists, so the audit trail
        // doubles as the dedupe ledger: one warning per idle episode (since
        // the last usage bump). Notification delivery is a handoff.
        let already: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM audit_logs
                 WHERE resource_type = 'workspace' AND resource_id = $1
                   AND action = 'write'
                   AND additional_values -> 'additional_fields' ->> 'automatic_actor' = $3
                   AND additional_values -> 'additional_fields' ->> 'kind' = 'dormancy_warning'
                   AND created_at > $2
             )",
        )
        .bind(row.id.to_string())
        .bind(row.last_used_at)
        .bind(SUBSYSTEM)
        .fetch_one(&mut **tx)
        .await
        .map_err(|error| db_err("check dormancy warning", error))?;
        if already {
            return Ok(false);
        }
        record_audit(
            tx,
            schedule_event(
                row,
                AuditAction::Write,
                "workspace nearing dormancy from inactivity",
                "dormancy_warning",
            ),
        )
        .await?;
        Ok(true)
    }

    async fn delete(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        mark_workspace_deleting_tx(tx, row.id).await?;
        let enqueued = enqueue_schedule_build(
            tx,
            &self.pool,
            row,
            Transition::Delete,
            BuildReason::Autodelete,
            &self.access_url,
        )
        .await?;
        Ok(enqueued.is_some())
    }
}

/// Enqueue-time template lookup (`workspaces::store::TemplateRow` filtered
/// out soft-deleted rows, which must not strand live workspaces).
#[derive(sqlx::FromRow)]
struct TemplateRow {
    id: Uuid,
    name: String,
    provisioner: String,
    active_version_id: Option<Uuid>,
}

/// Build + job enqueue shared by every transition the sweep triggers.
/// Mirrors `BuildService::create_build`'s version pinning (pinned version,
/// else template active, else newest) and tag copying, with the S2
/// active-build guard as a *benign no-op* instead of the API's 409: a
/// racing enqueue (manual build, peer replica) means the scheduled action
/// was already accomplished or superseded.
///
/// `Ok(None)` is that no-op; `Ok(Some)` names the inserted rows.
async fn enqueue_schedule_build(
    tx: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    row: &WorkspaceScheduleRow,
    transition: Transition,
    reason: BuildReason,
    access_url: &str,
) -> Result<Option<EnqueuedBuild>, libredev_common::Error> {
    let (active, latest_number) = build_guard_state(tx, row.id).await?;
    if active {
        tracing::debug!(
            workspace_id = %row.id,
            reason = %reason,
            "skipping scheduled build: another build is active"
        );
        return Ok(None);
    }
    let pin = latest_build_pin(tx, row.id).await?;
    // tx-scoped and delete-agnostic (unlike `store::fetch_template`): a
    // soft-deleted template must not strand its workspaces' lifecycle.
    let template: TemplateRow = sqlx::query_as(
        "SELECT id, name, provisioner::text AS provisioner, active_version_id
         FROM templates WHERE id = $1",
    )
    .bind(row.template_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load template for scheduled build", error))?
    .ok_or_else(libredev_common::Error::not_found)?;
    let version = if let Some((version_id, _)) = pin.as_ref() {
        fetch_version(pool, *version_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?
    } else if let Some(active_id) = template.active_version_id {
        fetch_version(pool, active_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?
    } else {
        latest_version_for_template(pool, row.template_id)
            .await?
            .ok_or_else(libredev_common::Error::not_found)?
    };
    let prior_state = pin.map_or_default(|(_, state)| state);
    let tags = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT workspace_tags FROM provisioner_jobs WHERE id = $1",
    )
    .bind(version.import_job_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("load version import job tags", error))?
    .filter(serde_json::Value::is_object)
    .unwrap_or_else(|| json!({}));
    let mut reservation: Option<i64> = None;
    if transition == Transition::Start {
        // R3.2 quota enforcement for scheduled autostarts, on the claim
        // transaction: an exhausted budget is a benign skip (like the
        // active-build guard above), not a sweep failure, and the rollback
        // discards the dormancy clear below together with the build.
        match quotas::enforce::enforce_start_tx(tx, row.id, &row.name).await {
            Ok(cost) => reservation = Some(cost),
            Err(error) if error.code() == libredev_common::Code::QuotaExceeded => {
                tracing::info!(
                    workspace_id = %row.id,
                    "skipping scheduled autostart: quota budget exhausted"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    } else {
        // Stop and delete settle the active reservation to actual uptime
        // and are never budget-rejected (spec 05 scheduler paths included).
        quotas::enforce::settle_stop_tx(tx, row.id, &row.name).await?;
    }
    if transition == Transition::Start {
        // Spec 05 #20925: a start clears `dormant_at` in the same
        // transaction as the build insert (also true for autostart).
        mark_workspace_started_tx(tx, row.id).await?;
    }
    let new = NewBuild {
        workspace_id: row.id,
        workspace_name: &row.name,
        organization_id: row.organization_id,
        initiator_id: row.owner_id,
        initiator_name: &row.owner_username,
        build_number: latest_number + 1,
        transition,
        reason,
        template_id: template.id,
        template_name: &template.name,
        template_version_id: version.id,
        provisioner: &template.provisioner,
        tags,
        prior_state,
        parameters: &[],
        access_url,
        complete_now: false,
    };
    let enqueued = enqueue::enqueue_build_tx(tx, &new).await?;
    if let Some(cost_ms) = reservation {
        quotas::enforce::stamp_reservation_tx(tx, enqueued.build_id, cost_ms).await?;
    }
    // The insert path stamps 'human'; scheduled jobs are automatic (queue
    // fairness, 0003 initiator_kind). Same transaction, so no claimer ever
    // observes the intermediate row.
    sqlx::query("UPDATE provisioner_jobs SET initiator_kind = 'automation' WHERE id = $1")
        .bind(enqueued.job_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("stamp automation initiator", error))?;
    Ok(Some(enqueued))
}

/// One automatic-actor audit event for `row`.
fn schedule_event(
    row: &WorkspaceScheduleRow,
    action: AuditAction,
    description: &str,
    kind: &str,
) -> AuditEvent {
    let resource = AuditResource::new(AuditResourceType::Workspace, row.id.to_string())
        .with_target(row.name.clone())
        .in_organization(row.organization_id);
    let mut event = AuditEvent::background(action, resource);
    event.user_id = Some(row.owner_id);
    description.clone_into(&mut event.description);
    event.additional_fields = json!({
        "automatic_actor": SUBSYSTEM,
        "kind": kind,
    });
    event
}

/// Write `event` on the claim transaction (commits or rolls back with the
/// action). Export to external auditors happens post-commit via the audit
/// recorder in the wiring lane (handoff); the durable row is what this
/// lane guarantees.
async fn record_audit(
    tx: &mut Transaction<'_, Postgres>,
    event: AuditEvent,
) -> Result<(), libredev_common::Error> {
    SqlAuditStore::insert_tx(tx, &event)
        .await
        .map_err(|error| db_err("record schedule audit", error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_grants_track_the_live_table() {
        // Self-consistent by construction: exactly the required actions the
        // SYSTEM_GRANTS table does not allow show up. With the schedules
        // rows seeded this is empty, and the loop still verifies the report
        // mirrors authorize_system.
        let marker = as_system_restricted(SUBSYSTEM);
        let workspace = Resource::new(resources::WORKSPACE).with_id(Uuid::nil());
        let missing = missing_system_grants();
        for action in REQUIRED_ACTIONS {
            let allowed = authorize_system(marker, action, &workspace).is_allow();
            assert_eq!(
                missing.contains(&format!("workspace:{action}")),
                !allowed,
                "grant report must mirror authorize_system for {action}"
            );
        }
    }

    #[test]
    fn system_actor_carries_the_subsystem_marker() {
        let actor = system_actor();
        assert_eq!(actor.subsystem(), Some(SUBSYSTEM));
        assert_eq!(actor.user_id(), None);
    }

    #[test]
    fn advisory_key_is_stable_and_uuid_scoped() {
        let id = Uuid::now_v7();
        assert_eq!(advisory_key(id), advisory_key(id));
        // Two now_v7() values minted in the same millisecond share the key
        // window except for 12 random bits, so probe distinctness on bytes
        // inside the window instead of relying on wall-clock separation.
        let mut other = *id.as_bytes();
        other[0] ^= 0x80;
        assert_ne!(advisory_key(id), advisory_key(Uuid::from_bytes(other)));
    }

    #[test]
    fn ms_durations_gate_on_positive_values() {
        assert_eq!(ms_to_duration(0), None);
        assert_eq!(ms_to_duration(-5), None);
        assert_eq!(ms_to_duration(1500), Some(Duration::milliseconds(1500)));
    }

    /// The report starts empty and tallies are additive.
    #[test]
    fn report_starts_empty() {
        let report = SweepReport::default();
        assert_eq!(report.considered, 0);
        assert_eq!(report.actions, Vec::<&'static str>::new());
    }
}
