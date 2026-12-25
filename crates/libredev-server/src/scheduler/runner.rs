//! Durable-workspace lifecycle sweeper (spec 05 "Scheduler").
//!
//! One tokio task per control-plane replica; safe to run many replicas
//! concurrently. Every tick:
//!
//! 1. keyset candidate pages select workspaces whose durable columns
//!    (`deadline_at`, `next_start_at`, idle age vs `dormant_after_ms`,
//!    `deleting_at`) crossed the truncated clock, draining until exhausted;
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
//! Cron cursors are initialized by this sweep when missing and advanced by
//! every successful start enqueue. The autostop reminder (`WarnAutostop`
//! writing the per-build `notified_autostop_deadline` ledger) and the
//! post-commit owner notifications for automatic transitions (dormancy,
//! automatic upgrade) run here. Deferred by lane scope (see `HANDOFFS.md`):
//! job reaper, non-UTC cron zones, and quiet-hours `max_deadline` caps.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::{DateTime, Duration, DurationRound, Utc};
use futures_util::StreamExt as _;
use serde_json::json;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_types::builds::{BuildReason, Transition};

use crate::audit::event::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::audit::store::SqlAuditStore;
use crate::authorization::model::{Action, Resource, resources};
use crate::authorization::system::{DbActor, as_system_restricted, authorize_system};
use crate::builds::enqueue::{self, EnqueuedBuild, NewBuild};
use crate::builds::store::{build_guard_state, parse_job_status, parse_transition};
use crate::builds::{VersionSource, choose_version_source, ready_upgrade_target};
use crate::quotas;
use crate::workspaces::schedule_policy;
use crate::workspaces::store::{
    fetch_version, latest_build_pin, latest_version_for_template, mark_workspace_deleting_tx,
    mark_workspace_started_tx, update_workspace_dormancy_tx,
};

use super::rules::{
    LatestBuild, ScheduledAction, StopReason, TemplateSchedule, WorkspaceScheduleRow,
    auto_delete_retry_after, plan,
};

/// Greppable subsystem name for every schedule-triggered mutation.
pub const SUBSYSTEM: &str = "schedules";

/// Reference tick cadence (spec 05: `--autobuild-poll-interval` default).
pub const DEFAULT_TICK: StdDuration = StdDuration::from_secs(60);

/// Reference candidate page size and per-tick execution-concurrency bound
/// (spec 05: "processes up to 10 workspaces concurrently"). The batch is a
/// keyset page size, not a cap on the number of candidates drained per tick.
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
    ) -> Result<StartOutcome, libredev_common::Error>;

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

    /// Deliver the autostop reminder for the effective deadline, stamping the
    /// per-build ledger (`workspace_builds.notified_autostop_deadline`) inside
    /// this transaction so delivery is at-most-once per deadline value (spec
    /// 05 `time_til_autostop_notify`). `Ok(false)` is the benign no-op (a
    /// replica already stamped this exact deadline, or the owner's
    /// notification preference gates it).
    async fn warn_autostop(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        deadline: DateTime<Utc>,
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

/// Result of the scheduled `Start` action: whether the sweep enqueued the
/// build, and the version the automatic-update policy moved onto when the
/// start rode `VersionSource::AutomaticUpgrade` (the sweep notifies the
/// owner post-commit; spec 05 automatic updates + spec 14 events).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartOutcome {
    /// `false` is the benign no-op (active-build guard, quota, peer claim).
    pub acted: bool,
    /// Set only when this start was an automatic upgrade; names the template
    /// version the new build pins.
    pub automatic_upgrade: Option<Uuid>,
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

/// One keyset candidate page. The scan remains deliberately coarse where a
/// locked re-plan can perform maintenance or enforce an intentional override:
/// no blanket lock-column or owner-activity filter is introduced. Active jobs
/// are excluded only from arms whose rules can never act on them;
/// the autodelete backoff uses the same duration as [`auto_delete_retry_after`].
/// Every selected row is still re-planned under its workspace lock.
const CANDIDATES_SQL: &str = "
    SELECT w.id
    FROM workspaces w
    JOIN templates t ON t.id = w.template_id
    JOIN users u ON u.id = w.owner_id
    JOIN LATERAL (
        SELECT b.transition::text AS transition, b.deadline_at, b.max_deadline_at,
               b.notified_autostop_deadline,
               j.status::text AS job_status, j.completed_at AS job_completed_at
        FROM workspace_builds b
        JOIN provisioner_jobs j ON j.id = b.job_id
        WHERE b.workspace_id = w.id
        ORDER BY b.build_number DESC
        LIMIT 1
    ) lb ON TRUE
    WHERE w.deleted_at IS NULL
      AND w.is_prebuild = false
      AND ($5::uuid IS NULL OR w.id > $5)
      AND (
            (w.dormant_at IS NULL
             AND lb.transition = 'start' AND lb.job_status = 'succeeded'
             AND lb.deadline_at IS NOT NULL AND lb.deadline_at <= $1)
         OR (w.dormant_at IS NULL
             AND u.status = 'suspended'
             AND lb.transition = 'start' AND lb.job_status = 'succeeded')
         OR (w.dormant_at IS NULL
             AND lb.transition = 'start' AND lb.job_status = 'succeeded'
             AND lb.deadline_at IS NOT NULL
             AND GREATEST(t.autostop_warn_ms, COALESCE($4, 0)) > 0
             AND LEAST(lb.deadline_at, COALESCE(lb.max_deadline_at, lb.deadline_at)) > $1
             AND LEAST(lb.deadline_at, COALESCE(lb.max_deadline_at, lb.deadline_at))
                   - GREATEST(t.autostop_warn_ms, COALESCE($4, 0)) * interval '1 millisecond' <= $1
             AND lb.notified_autostop_deadline IS DISTINCT FROM
                   LEAST(lb.deadline_at, COALESCE(lb.max_deadline_at, lb.deadline_at)))
         OR (w.dormant_at IS NULL
             AND w.autostart_cron IS NOT NULL
             AND w.next_start_at IS NOT NULL AND w.next_start_at <= $1
             AND lb.transition = 'stop' AND lb.job_status = 'succeeded')
         OR (w.dormant_at IS NULL
             AND w.autostart_cron IS NOT NULL AND w.next_start_at IS NULL)
         OR (w.dormant_at IS NULL
             AND t.failure_ttl_ms > 0
             AND lb.job_status = 'failed' AND lb.transition <> 'delete'
             AND lb.job_completed_at + t.failure_ttl_ms * interval '1 millisecond' <= $1)
         OR (w.dormant_at IS NULL
             AND t.dormant_after_ms > 0
             AND lb.job_status NOT IN ('pending', 'running', 'canceling')
             AND (w.last_used_at + t.dormant_after_ms * interval '1 millisecond' <= $1
                  OR ($3::bigint IS NOT NULL
                      AND w.last_used_at
                          + GREATEST(t.dormant_after_ms - $3, 0) * interval '1 millisecond'
                          <= $1)))
         OR (w.dormant_at IS NOT NULL
             AND w.deleting_at IS NOT NULL
             AND t.auto_delete_when_dormant_ms > 0
             AND w.deleting_at < $1
             AND lb.job_status NOT IN ('pending', 'running', 'canceling')
             AND (lb.transition <> 'delete'
                  OR lb.job_status <> 'failed'
                  OR lb.job_completed_at IS NULL
                  OR lb.job_completed_at + $6::bigint * interval '1 millisecond' <= $1))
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
           (u.status = 'suspended') AS owner_suspended,
           (w.autostart_cron IS NOT NULL) AS autostart_enabled,
           w.autostart_cron, w.next_start_at, w.last_used_at, w.dormant_at, w.deleting_at,
           w.lock_autostart, w.lock_autostop, w.is_prebuild,
           t.allow_user_autostart, t.autostart_block_days_of_week,
           t.dormant_after_ms, t.auto_delete_when_dormant_ms, t.failure_ttl_ms,
           t.autostop_warn_ms,
           lb.transition AS latest_transition,
           lb.job_status AS latest_job_status,
           lb.job_completed_at AS latest_completed_at,
           lb.deadline_at AS latest_deadline_at,
            lb.max_deadline_at AS latest_max_deadline_at,
           lb.notified_autostop_deadline AS latest_autostop_notified
    FROM workspaces w
    JOIN templates t ON t.id = w.template_id
    JOIN users u ON u.id = w.owner_id
    LEFT JOIN LATERAL (
        SELECT b.transition::text AS transition, b.deadline_at, b.max_deadline_at,
               b.notified_autostop_deadline,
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
    let autostart_block_days_of_week: i16 = row.try_get("autostart_block_days_of_week")?;
    let latest = match row.try_get::<Option<String>, _>("latest_transition")? {
        Some(transition) => Some(LatestBuild {
            transition: parse_transition(&transition),
            status: parse_job_status(&row.try_get::<String, _>("latest_job_status")?),
            completed_at: row.try_get("latest_completed_at")?,
            deadline_at: row.try_get("latest_deadline_at")?,
            max_deadline_at: row.try_get("latest_max_deadline_at")?,
            autostop_deadline_notified: row.try_get("latest_autostop_notified")?,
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
        owner_suspended: row.try_get("owner_suspended")?,
        autostart_enabled: row.try_get("autostart_enabled")?,
        autostart_blocked: false,
        autostart_cron: row.try_get("autostart_cron")?,
        next_start_at: row.try_get("next_start_at")?,
        last_used_at: row.try_get("last_used_at")?,
        dormant_at: row.try_get("dormant_at")?,
        deleting_at: row.try_get("deleting_at")?,
        lock_autostart: row.try_get("lock_autostart")?,
        lock_autostop: row.try_get("lock_autostop")?,
        is_prebuild: row.try_get("is_prebuild")?,
        template: TemplateSchedule {
            allow_user_autostart: row.try_get("allow_user_autostart")?,
            autostart_block_days_of_week: autostart_block_days_of_week as u8,
            dormant_after: ms_to_duration(row.try_get("dormant_after_ms")?),
            dormant_warn_lead: None, // filled in by the scheduler from its knob
            autostop_warn_lead: ms_to_duration(row.try_get("autostop_warn_ms")?),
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
    /// Deployment fallback for the autostop reminder lead window, used only
    /// for templates whose `autostop_warn_ms` column is 0 (the column is the
    /// source of truth; `None` keeps reminder scope template-only).
    autostop_warn_lead: Option<Duration>,
}

impl Scheduler {
    #[must_use]
    pub fn new(pool: PgPool, actions: Arc<dyn WorkspaceActions>) -> Self {
        Self {
            pool,
            actions,
            telemetry: Arc::new(NoopTelemetry),
            dormant_warn_lead: None,
            autostop_warn_lead: None,
        }
    }

    /// Wiring-knob overrides live on the constructor because the
    /// `libredev-config` fields are a handoff (see `HANDOFFS.md`).
    #[must_use]
    pub fn with_dormancy_warning(mut self, lead: StdDuration) -> Self {
        self.dormant_warn_lead = Duration::from_std(lead).ok();
        self
    }

    /// Deployment fallback for the autostop reminder lead window; the
    /// per-template `autostop_warn_ms` column always wins when non-zero.
    #[must_use]
    pub fn with_autostop_warning(mut self, lead: StdDuration) -> Self {
        self.autostop_warn_lead = Duration::from_std(lead).ok();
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

    /// One tick: drain keyset candidate pages, then claim, re-plan, and act.
    /// `now` should be truncated to the minute (the reference executor
    /// truncates its clock so all replicas decide identically). `batch` is the
    /// page size; execution concurrency remains bounded by [`DEFAULT_BATCH`].
    ///
    /// The cursor is the greatest ID selected, not the greatest ID that acted.
    /// Each ID is therefore considered at most once per sweep even when its
    /// action leaves it eligible or another writer changes it. Eligibility is
    /// re-checked under the row lock. A row that becomes eligible at or below
    /// the cursor waits for the next sweep; one above the cursor can join a
    /// later page. This avoids offset-style duplicates and skips without
    /// repeatedly scanning persistent no-op rows.
    ///
    /// # Errors
    ///
    /// Propagates candidate-scan failures; per-workspace failures are counted
    /// in [`SweepReport::failed`] and logged, so one bad row cannot stall the
    /// sweep. If a later page scan fails, earlier pages may already have
    /// committed their independent actions.
    pub async fn sweep_once(
        &self,
        now: DateTime<Utc>,
        batch: i64,
    ) -> Result<SweepReport, libredev_common::Error> {
        let now = minute_clock(now);
        let warn_lead_ms = self.dormant_warn_lead.map(|lead| lead.num_milliseconds());
        let autostop_warn_ms = self.autostop_warn_lead.map(|lead| lead.num_milliseconds());
        let retry_after_ms = auto_delete_retry_after().num_milliseconds();
        let page_size = batch.max(1);
        let concurrency = usize::try_from(DEFAULT_BATCH.max(1)).unwrap_or(1);
        let mut cursor = None;
        let mut report = SweepReport::default();

        loop {
            let ids = sqlx::query_scalar::<_, Uuid>(CANDIDATES_SQL)
                .bind(now)
                .bind(page_size)
                .bind(warn_lead_ms)
                .bind(autostop_warn_ms)
                .bind(cursor)
                .bind(retry_after_ms)
                .fetch_all(&self.pool)
                .await
                .map_err(|error| db_err("find due workspaces", error))?;
            if ids.is_empty() {
                break;
            }
            // Advance before execution: no outcome, including an error or a
            // persistent no-op, can make this sweep select the same ID again.
            cursor = ids.last().copied();
            report.considered += ids.len();

            // Pages bound memory and query work; buffer_unordered bounds only
            // execution concurrency. Independent claim transactions make the
            // outcomes order-insensitive except for the report's actions list.
            let outcomes: Vec<Result<SweepOutcome, libredev_common::Error>> =
                futures_util::stream::iter(ids.into_iter().map(|id| self.process_one(id, now)))
                    .buffer_unordered(concurrency)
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
        // Autostop reminder lead: the template column is authoritative (set
        // by the snapshot); the deployment knob only fills the gap for
        // templates whose column is 0.
        row.template.autostop_warn_lead =
            row.template.autostop_warn_lead.or(self.autostop_warn_lead);
        row.autostart_blocked = match (row.autostart_cron.as_deref(), row.next_start_at) {
            (Some(cron), Some(next)) => schedule_policy::autostart_blocked(
                cron,
                next,
                row.template.autostart_block_days_of_week,
            )
            .unwrap_or(false),
            _ => false,
        };
        let cursor_recomputed = recompute_autostart_cursor(&mut tx, &mut row, now).await?;
        let Some(&action) = plan(&row, now).first() else {
            // Maintenance is a real mutation even when no lifecycle action is
            // due; an early return would otherwise roll back the new cursor.
            if cursor_recomputed {
                tx.commit().await.map_err(|error| db_err("commit", error))?;
                crate::realtime::wake::workspace_local(
                    row.owner_id,
                    &crate::realtime::wake::workspace_status(row.id),
                )
                .await;
            }
            return Ok(SweepOutcome::NoAction);
        };
        let mut upgraded_to: Option<Uuid> = None;
        let mutated = match action {
            ScheduledAction::Stop { reason } => {
                self.actions.stop(&mut tx, &row, reason, now).await?
            }
            ScheduledAction::Start => {
                let outcome = self.actions.start(&mut tx, &row, now).await?;
                upgraded_to = outcome.automatic_upgrade;
                outcome.acted
            }
            ScheduledAction::Dormant => self.actions.mark_dormant(&mut tx, &row, now).await?,
            ScheduledAction::WarnDormant => self.actions.warn_dormant(&mut tx, &row, now).await?,
            ScheduledAction::WarnAutostop => match effective_autostop_deadline(&row) {
                Some(deadline) => {
                    self.actions
                        .warn_autostop(&mut tx, &row, deadline, now)
                        .await?
                }
                None => false,
            },
            ScheduledAction::Delete => self.actions.delete(&mut tx, &row, now).await?,
        };
        if !mutated {
            return Ok(SweepOutcome::Superseded);
        }
        tx.commit().await.map_err(|error| db_err("commit", error))?;
        // Post-commit, best-effort owner notifications for the automatic
        // transitions (spec 14): they never roll back or fail the committed
        // lifecycle action, and each writer dedupes on its own ledger.
        if action == ScheduledAction::Dormant {
            let deleting_at = row.template.auto_delete_when_dormant.map(|lead| now + lead);
            crate::notify::service::record(
                &self.pool,
                crate::notify::service::NotifyEvent::DormantAutomatic {
                    workspace_id: row.id,
                    deleting_at,
                },
            )
            .await;
        }
        if let Some(version_id) = upgraded_to {
            crate::notify::service::record(
                &self.pool,
                crate::notify::service::NotifyEvent::AutomaticUpgrade {
                    workspace_id: row.id,
                    template_version_id: version_id,
                },
            )
            .await;
        }
        // Post-commit status re-wake (memory transports): Stop/Start also
        // carry a build through `enqueue_build_tx`, whose own post-commit
        // build wake makes this a coalesced no-op there; Dormant on an
        // unstarted workspace is status-only and depends on this one.
        if !matches!(
            action,
            ScheduledAction::Delete | ScheduledAction::WarnAutostop
        ) {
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

/// Initialize a missing cron cursor for rows written before the scheduling API
/// existed (and for workspace creation, which stores the cron immediately).
/// The strictly-future result means maintenance itself never fires a start.
async fn recompute_autostart_cursor(
    tx: &mut Transaction<'_, Postgres>,
    row: &mut WorkspaceScheduleRow,
    now: DateTime<Utc>,
) -> Result<bool, libredev_common::Error> {
    if !row.autostart_enabled
        || (row.next_start_at.is_some() && !row.autostart_blocked)
        || row.dormant_at.is_some()
    {
        return Ok(false);
    }
    let Some(cron) = row.autostart_cron.as_deref() else {
        return Ok(false);
    };
    let next = match schedule_policy::next_start_after(
        cron,
        now,
        row.template.autostart_block_days_of_week,
    ) {
        Ok(next) => Some(next),
        Err(error) => {
            tracing::warn!(workspace_id = %row.id, %error, "invalid or fully blocked autostart cron");
            None
        }
    };
    let updated: Option<Uuid> = sqlx::query_scalar(
        "UPDATE workspaces
         SET next_start_at = $2, updated_at = now()
         WHERE id = $1 AND deleted_at IS NULL
         RETURNING id",
    )
    .bind(row.id)
    .bind(next)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|error| db_err("recompute autostart cursor", error))?;
    if updated.is_some() {
        row.next_start_at = next;
        row.autostart_blocked = false;
        crate::realtime::wake::workspace_in_tx(
            tx,
            row.owner_id,
            &crate::realtime::wake::workspace_status(row.id),
        )
        .await?;
    }
    Ok(updated.is_some())
}

/// Locked snapshot for one live workspace; `None` when gone/deleted.
/// The dormant HTTP mutation uses the same snapshot and transition as the
/// scheduler, so it cannot drift into a separate lifecycle implementation.
pub(crate) async fn fetch_snapshot(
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

/// The effective autostop deadline [`plan`] gated the reminder on: the build
/// deadline capped by `max_deadline_at` when present. The reminder arm
/// guarantees `Some`; this keeps the executor honest if the arms drift.
fn effective_autostop_deadline(row: &WorkspaceScheduleRow) -> Option<DateTime<Utc>> {
    let latest = row.latest_build?;
    latest.deadline_at.map(|deadline| {
        latest
            .max_deadline_at
            .map_or(deadline, |maximum| deadline.min(maximum))
    })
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
    parameter_keyring: Option<Arc<Keyring>>,
}

impl DbWorkspaceActions {
    #[must_use]
    pub fn new(pool: PgPool, access_url: impl Into<String>) -> Self {
        Self {
            pool,
            access_url: access_url.into(),
            parameter_keyring: None,
        }
    }

    /// Install the same envelope keyring used by interactive build requests.
    /// This is dependency wiring only; scheduling decisions are unchanged.
    #[must_use]
    pub fn with_parameter_keyring(mut self, keyring: Option<Arc<Keyring>>) -> Self {
        self.parameter_keyring = keyring;
        self
    }
}

/// Execute the scheduler's dormancy transition without recording an audit
/// event. The scheduler records its automatic-actor event after this helper;
/// the interactive dormant route records its own actor event on the same
/// transaction. Both paths therefore share the column update, wake, and
/// conditional dormancy stop build rather than maintaining two versions.
///
/// # Errors
///
/// Returns storage, build-enqueue, quota, or realtime failures.
pub(crate) async fn mark_dormant_transition(
    tx: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    row: &WorkspaceScheduleRow,
    now: DateTime<Utc>,
    access_url: &str,
    parameter_keyring: Option<Arc<Keyring>>,
) -> Result<bool, libredev_common::Error> {
    if !update_workspace_dormancy_tx(tx, row.id, true, now).await? {
        return Ok(false);
    }
    crate::realtime::wake::workspace_in_tx(
        tx,
        row.owner_id,
        &crate::realtime::wake::workspace_status(row.id),
    )
    .await?;
    if row.is_started() {
        // Spec 05: dormancy issues the stop build only if started. The shared
        // enqueue path retains the active-build guard and dormancy reason.
        enqueue_schedule_build(
            tx,
            pool,
            row,
            Transition::Stop,
            BuildReason::Dormancy,
            access_url,
            parameter_keyring,
        )
        .await?;
    }
    Ok(true)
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
            self.parameter_keyring.clone(),
        )
        .await?;
        Ok(enqueued.is_some())
    }

    async fn start(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<StartOutcome, libredev_common::Error> {
        let enqueued = enqueue_schedule_build(
            tx,
            &self.pool,
            row,
            Transition::Start,
            BuildReason::Autostart,
            &self.access_url,
            self.parameter_keyring.clone(),
        )
        .await?;
        let Some((_, automatic_upgrade)) = enqueued else {
            return Ok(StartOutcome::default());
        };
        Ok(StartOutcome {
            acted: true,
            automatic_upgrade,
        })
    }

    async fn mark_dormant(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        if !mark_dormant_transition(
            tx,
            &self.pool,
            row,
            now,
            &self.access_url,
            self.parameter_keyring.clone(),
        )
        .await?
        {
            return Ok(false); // a replica beat us; not dormant, not our stop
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

    async fn warn_autostop(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        deadline: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        crate::notify::service::record_autostop_reminder(&self.pool, tx, row.id, deadline).await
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
            self.parameter_keyring.clone(),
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
/// Mirrors `BuildService::create_build`'s shared version policy (explicit pin,
/// automatic upgrade, pinned version, then template active) and tag copying,
/// with the S2 active-build guard as a *benign no-op* instead of the API's 409: a
/// racing enqueue (manual build, peer replica) means the scheduled action
/// was already accomplished or superseded.
///
/// `Ok(None)` is that no-op; `Ok(Some((build, automatic_upgrade)))` names
/// the inserted rows and, when the start rode the automatic-update policy
/// onto a newer ready active version (`VersionSource::AutomaticUpgrade`),
/// that version so the sweep can notify the owner post-commit (spec 05
/// `automaticUpdates`, spec 14 `workspace-auto-upgraded`).
async fn enqueue_schedule_build(
    tx: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    row: &WorkspaceScheduleRow,
    transition: Transition,
    reason: BuildReason,
    access_url: &str,
    parameter_keyring: Option<Arc<Keyring>>,
) -> Result<Option<(EnqueuedBuild, Option<Uuid>)>, libredev_common::Error> {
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
    // Scheduled actions have no caller-supplied template pin. Passing `None`
    // here is intentional: a durable pin is reused, never a new non-admin
    // version selection. The shared resolver applies the same explicit-pin >
    // automatic-upgrade > pinned > template-active policy as manual starts.
    let (update_policy, lock_updates): (String, bool) = sqlx::query_as(
        "SELECT update_policy::text AS update_policy, lock_updates
         FROM workspaces WHERE id = $1",
    )
    .bind(row.id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| db_err("load scheduled update policy", error))?;
    let automatic_ready =
        if transition == Transition::Start && update_policy == "automatic" && !lock_updates {
            ready_upgrade_target(pool, template.id, template.active_version_id).await?
        } else {
            None
        };
    let (source, version_id) = match choose_version_source(
        transition,
        None,
        pin.as_ref().map(|(version_id, _)| *version_id),
        automatic_ready,
        template.active_version_id,
        &update_policy,
        lock_updates,
    ) {
        Ok(resolved) => resolved,
        Err(error) => {
            if transition != Transition::Start
                && pin.is_none()
                && template.active_version_id.is_none()
            {
                // Preserve the scheduler's historical stop/delete fallback for
                // a template with no active version. Autostart deliberately
                // uses the manual-start resolver and does not invent a newest
                // version. Tagged `TemplateActive` because the caller only
                // inspects the source for `AutomaticUpgrade`.
                let fallback = latest_version_for_template(pool, row.template_id)
                    .await?
                    .ok_or_else(libredev_common::Error::not_found)?
                    .id;
                (VersionSource::TemplateActive, fallback)
            } else {
                return Err(error);
            }
        }
    };
    let version = fetch_version(pool, version_id)
        .await?
        .filter(|version| version.template_id == Some(template.id))
        .ok_or_else(libredev_common::Error::not_found)?;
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
    let mut reservation: Option<Option<i64>> = None;
    if transition == Transition::Start {
        // Credit-quota enforcement for scheduled autostarts, on the claim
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
        // Stop and delete release the current credit contribution and are
        // never budget-rejected (spec 05 scheduler paths included).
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
        // Automation-driven builds carry the workspace's live secrets
        // forward exactly like user-driven ones (autostart after autostop
        // must not silently drop a stored secret); they never add new ones.
        secrets: &[],
        carry_secrets: true,
    };
    let enqueued =
        enqueue::enqueue_build_tx_with_options(tx, &new, parameter_keyring, None).await?;
    if let Some(cost_credits) = reservation {
        quotas::enforce::stamp_reservation_tx(tx, enqueued.build_id, cost_credits).await?;
    }
    // The insert path stamps 'human'; scheduled jobs are automatic (queue
    // fairness, 0003 initiator_kind). Same transaction, so no claimer ever
    // observes the intermediate row.
    sqlx::query("UPDATE provisioner_jobs SET initiator_kind = 'automation' WHERE id = $1")
        .bind(enqueued.job_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("stamp automation initiator", error))?;
    let automatic_upgrade = (source == VersionSource::AutomaticUpgrade).then_some(version_id);
    Ok(Some((enqueued, automatic_upgrade)))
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
