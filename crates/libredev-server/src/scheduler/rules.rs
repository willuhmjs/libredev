//! Pure schedule-decision rules for the workspace lifecycle executor
//! (spec 05 "Scheduler": the database is the scheduler; a stateless tick
//! compares durable columns to the clock).
//!
//! [`plan`] is the single decision function. It takes an immutable
//! [`WorkspaceScheduleRow`] snapshot (no database types beyond `Uuid` and
//! `chrono`) and returns the actions due at `now`, priority-ordered. The
//! reference priority is autostop -> autostart -> failure cleanup -> dormancy
//! stop -> autodelete (spec 05 "Autostart / autostop schedules": "Priority
//! order in getNextTransition (first match wins)"); the dormancy *warning*
//! fires only when no primary transition is due. The executor takes the
//! first entry; the `Vec` shape lets one due state compose (e.g. a future
//! "dormant + notify" pair) without changing callers.
//!
//! Column mapping against the real DDL (`0001_baseline_core.sql`), per
//! spec 26 DB2 (storage names from spec 01 win over spec 05's wire names):
//!
//! - `workspaces.autostart_cron` (wire `autostart_schedule`): non-NULL *is*
//!   autostart enablement. There is no `autostart_enabled` column; the
//!   snapshot carries `autostart_enabled = (autostart_cron IS NOT NULL)`.
//! - `workspace_builds.deadline_at` (not `workspaces.deadline_at`): the
//!   autostop deadline lives on the latest build, matching spec 05's
//!   per-build `deadline` model.
//! - `workspaces.next_start_at`, `.last_used_at`, `.dormant_at`,
//!   `.deleting_at`, `.lock_autostart`, `.lock_autostop`.
//! - `templates.dormant_after_ms`, `.auto_delete_when_dormant_ms`,
//!   `.failure_ttl_ms`, `.allow_user_autostart` (spec 05 names:
//!   `time_til_dormant`, `time_til_dormant_autodelete`, `failure_ttl`).
//!
//! Deliberate deviations, recorded in the lane's contradictions list:
//!
//! - *Dormancy warning window*: spec 05 speccs an autostop reminder
//!   (`time_til_autostop_notify`) but no dormancy-notify column, and the DDL
//!   carries no `dormant_notify` gate. `TemplateSchedule::dormant_warn_lead`
//!   is therefore a constructor knob (lead time subtracted from
//!   `dormant_after`), not a template column. The autostop reminder IS
//!   column-backed: the lead is `templates.autostop_warn_ms` and the
//!   per-deadline at-most-once ledger is
//!   `workspace_builds.notified_autostop_deadline` (migration 0010).
//! - *Failure-cleanup reason*: spec 05 says the failed-cleanup stop build
//!   uses `reason=autostop`; the DDL enum and spec 26 P4 keep a dedicated
//!   `failed_stop` value, so the executor enqueues this action
//!   ([`StopReason::FailedCleanup`]) with `build_reason = 'failed_stop'`.
//! - *Suspended-owner immediate autostop*: a succeeded start whose owner is
//!   suspended is stopped at the autostop priority without waiting for
//!   `deadline_at`. This is a security override of `lock_autostop`; the lock
//!   still suppresses ordinary deadline stops and reminders. Coder has the
//!   same unconditional suspended-owner rule and no corresponding lock gate.

use chrono::{DateTime, Duration, Utc};
use libredev_types::builds::Transition;
use libredev_types::jobs::JobStatus;
use uuid::Uuid;

/// A failed auto-delete build suppresses the next delete attempt for 24h
/// ("builds hold compute hostage", spec 05 "TTL / deadline / dormancy").
#[must_use]
pub fn auto_delete_retry_after() -> Duration {
    Duration::hours(24)
}

/// Why a `Stop` is due; maps to the `build_reason` enum at enqueue time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// `deadline_at` passed, or the owner became suspended (spec 05: "Stop
    /// fires when tick >= deadline"; suspension is the security override).
    Autostop,
    /// Latest start-or-stop build failed and `failure_ttl_ms` elapsed
    /// (spec 05 "Failure cleanup"). Enqueued with reason `failed_stop`.
    FailedCleanup,
}

/// One durable lifecycle action. `Dormant` means: stamp `dormant_at`,
/// compute `deleting_at` from the template autodelete duration, and stop
/// with reason `dormancy` when currently started (spec 05: "stop only if
/// currently started").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduledAction {
    Stop {
        reason: StopReason,
    },
    Start,
    Dormant,
    WarnDormant,
    /// Autostop reminder: the started workspace's effective deadline is in
    /// the future but inside `autostop_warn_lead`, and this exact deadline
    /// value has not been reminded yet (per-build ledger column
    /// `workspace_builds.notified_autostop_deadline`, spec 05
    /// `time_til_autostop_notify`).
    WarnAutostop,
    Delete,
}

impl ScheduledAction {
    /// Stable label for metrics counters and audit `additional_fields`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stop {
                reason: StopReason::Autostop,
            } => "stop-autostop",
            Self::Stop {
                reason: StopReason::FailedCleanup,
            } => "stop-failed-cleanup",
            Self::Start => "autostart",
            Self::Dormant => "dormant",
            Self::WarnDormant => "warn-dormant",
            Self::WarnAutostop => "warn-autostop",
            Self::Delete => "autodelete",
        }
    }
}

/// The template-side schedule gates relevant to the sweep
/// (`templates` columns; durations are `NULL` when the DDL value is 0,
/// meaning "disabled" per spec 05).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateSchedule {
    /// `templates.allow_user_autostart`: autostart skips workspaces on
    /// templates that disallow it (spec 05 autostart eligibility).
    pub allow_user_autostart: bool,
    /// Bitmap of weekdays on which automatic starts are blocked (Monday=0).
    pub autostart_block_days_of_week: u8,
    /// `templates.dormant_after_ms > 0`.
    pub dormant_after: Option<Duration>,
    /// Lead time before dormancy at which `WarnDormant` fires. `None` (or a
    /// value >= `dormant_after`) disables the warning. Constructor knob,
    /// not a template column; see the module docs.
    pub dormant_warn_lead: Option<Duration>,
    /// `templates.autostop_warn_ms > 0` (clamped through the deployment
    /// default lead by the runner): lead time before an autostop deadline at
    /// which `WarnAutostop` fires once per deadline value.
    pub autostop_warn_lead: Option<Duration>,
    /// `templates.auto_delete_when_dormant_ms > 0`.
    pub auto_delete_when_dormant: Option<Duration>,
    /// `templates.failure_ttl_ms > 0`.
    pub failure_ttl: Option<Duration>,
}

impl TemplateSchedule {
    /// Idle age at which the dormancy warning becomes due:
    /// `dormant_after - warn_lead`, when a warning window exists.
    #[must_use]
    pub fn dormant_warn_cutoff(&self) -> Option<Duration> {
        match (self.dormant_after, self.dormant_warn_lead) {
            (Some(after), Some(lead)) if lead < after => Some(after - lead),
            _ => None,
        }
    }
}

/// The workspace's latest build, as far as scheduling cares. `status` is the
/// derived job status over the `provisioner_jobs` timestamps (the generated
/// `status` column); `deadline_at` is `workspace_builds.deadline_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatestBuild {
    pub transition: Transition,
    pub status: JobStatus,
    pub completed_at: Option<DateTime<Utc>>,
    pub deadline_at: Option<DateTime<Utc>>,
    pub max_deadline_at: Option<DateTime<Utc>>,
    /// `workspace_builds.notified_autostop_deadline`: the deadline value the
    /// autostop reminder was already sent for (per-build at-most-once ledger;
    /// `None` = never reminded for this build).
    pub autostop_deadline_notified: Option<DateTime<Utc>>,
}

impl LatestBuild {
    /// `JobStatus::Active()` = pending | running | canceling (spec 05).
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self.status,
            JobStatus::Pending | JobStatus::Running | JobStatus::Canceling
        )
    }
}

/// Immutable snapshot of every column the rules read. The executor builds
/// one per workspace under the row lock and calls [`plan`]; keeping this the
/// only input makes the decision testable without a database.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // schedule flag columns; each maps to a DDL bit
pub struct WorkspaceScheduleRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub template_id: Uuid,
    pub name: String,
    pub owner_username: String,
    /// `users.status = 'active'` (spec 05: autostart requires an active
    /// owner).
    pub owner_active: bool,
    /// `users.status = 'suspended'`. A suspended owner's succeeded start is
    /// stopped immediately as a security measure, even when `lock_autostop`
    /// is set; see the autostop arm below.
    pub owner_suspended: bool,
    /// `autostart_cron IS NOT NULL`.
    pub autostart_enabled: bool,
    /// The current candidate is on a template-blocked weekday in the
    /// workspace schedule's timezone. Computed by the runner before planning.
    pub autostart_blocked: bool,
    /// Raw UTC cron used to initialize or advance the durable cursor.
    pub autostart_cron: Option<String>,
    pub next_start_at: Option<DateTime<Utc>>,
    pub last_used_at: DateTime<Utc>,
    pub dormant_at: Option<DateTime<Utc>>,
    pub deleting_at: Option<DateTime<Utc>>,
    pub lock_autostart: bool,
    pub lock_autostop: bool,
    /// `workspaces.is_prebuild`: prebuilt pool instances are reconciled by
    /// the pool scheduler, not the lifecycle sweep (spec 05 "Uncovered").
    pub is_prebuild: bool,
    pub template: TemplateSchedule,
    pub latest_build: Option<LatestBuild>,
}

impl WorkspaceScheduleRow {
    /// Currently started: latest build is a succeeded `start` (the only
    /// state a deadline, suspension, or dormancy stop applies to).
    #[must_use]
    pub fn is_started(&self) -> bool {
        self.latest_build.is_some_and(|build| {
            build.transition == Transition::Start && build.status == JobStatus::Succeeded
        })
    }

    fn is_dormant(&self) -> bool {
        self.dormant_at.is_some()
    }
}

/// Decide the actions due for `row` at `now`, priority-ordered; the
/// executor acts on the first entry. An empty vector means "no action this
/// tick". Every guard is re-checked by the executor under the workspace row
/// lock, so this function must stay pure and side-effect free.
#[must_use]
pub fn plan(row: &WorkspaceScheduleRow, now: DateTime<Utc>) -> Vec<ScheduledAction> {
    if row.is_prebuild {
        return Vec::new();
    }
    let Some(latest) = row.latest_build else {
        // Never built: nothing to stop, autostart requires a succeeded
        // stop as the previous state, dormancy needs usage history the
        // row already carries (last_used_at defaults to creation). A
        // never-built workspace only ages into dormancy.
        return dormant_and_warn(row, now);
    };
    if latest.is_active() {
        // Never stack builds on an active job (spec 05 checkRunningBuild).
        return Vec::new();
    }

    // 1. Autostop (spec 05: tick >= deadline; dormant workspaces are
    //    excluded from autostart/autostop; lock_autostop skips ordinary
    //    deadline stops, "locked => skip autostart/autostop with that
    //    reason"). Suspension is deliberately different: it is a security
    //    override and stops a succeeded start before any deadline. Coder's
    //    suspended-owner rule is likewise unconditional; Libredev's lock is
    //    retained for ordinary deadline stops and reminders.
    if !row.is_dormant() && row.owner_suspended && row.is_started() {
        return vec![ScheduledAction::Stop {
            reason: StopReason::Autostop,
        }];
    }

    // Ordinary autostop deadline and its reminder
    //    (spec 05 `time_til_autostop_notify`): inside the lead window of a
    //    still-future effective deadline, once per deadline value — the
    //    per-build ledger suppresses repeats, and an activity bump that moves
    //    the deadline both suppresses the reminder (outside the window) and
    //    re-arms it for the new value.
    if !row.is_dormant() && !row.lock_autostop && row.is_started() {
        if let Some(deadline) = latest.deadline_at {
            let effective = latest
                .max_deadline_at
                .map_or(deadline, |maximum| deadline.min(maximum));
            if now >= effective {
                return vec![ScheduledAction::Stop {
                    reason: StopReason::Autostop,
                }];
            }
            if let Some(lead) = row.template.autostop_warn_lead
                && now >= effective - lead
                && latest.autostop_deadline_notified != Some(effective)
            {
                return vec![ScheduledAction::WarnAutostop];
            }
        }
    }

    // 2. Autostart (spec 05 eligibility: owner active; latest job not
    //    failed; not dormant; latest build transition is stop; template
    //    allows user autostart; tick >= next_start_at). "Latest job not
    //    failed" is implied by requiring a succeeded stop build.
    if !row.is_dormant()
        && !row.lock_autostart
        && !row.autostart_blocked
        && row.autostart_enabled
        && row.template.allow_user_autostart
        && row.owner_active
        && row.next_start_at.is_some_and(|start| now >= start)
        && latest.transition == Transition::Stop
        && latest.status == JobStatus::Succeeded
    {
        return vec![ScheduledAction::Start];
    }

    // 3. Failure cleanup (spec 05: latest start-or-stop build's job failed
    //    longer than failure_ttl ago => stop). A failed start is cleaned
    //    up by stopping; a failed stop is retried by stopping again.
    if !row.is_dormant()
        && let Some(failure_ttl) = row.template.failure_ttl
        && latest.transition != Transition::Delete
        && latest.status == JobStatus::Failed
        && latest
            .completed_at
            .is_some_and(|done| now >= done + failure_ttl)
    {
        return vec![ScheduledAction::Stop {
            reason: StopReason::FailedCleanup,
        }];
    }

    // 4. Dormancy, and its warning when dormancy itself is not yet due.
    let due = dormant_and_warn(row, now);
    if !due.is_empty() {
        return due;
    }

    // 5. Auto-delete (spec 05: once tick > deleting_at and the template
    //    still has a non-zero autodelete duration; a failed delete retries
    //    only after 24h).
    if row.is_dormant()
        && row.template.auto_delete_when_dormant.is_some()
        && row.deleting_at.is_some_and(|deleting_at| now > deleting_at)
        && !delete_in_backoff(latest, now)
    {
        return vec![ScheduledAction::Delete];
    }

    Vec::new()
}

/// Dormancy stop and the dormancy warning arm shared by the full plan and
/// the never-built fast path.
fn dormant_and_warn(row: &WorkspaceScheduleRow, now: DateTime<Utc>) -> Vec<ScheduledAction> {
    if row.is_dormant() || row.is_prebuild {
        return Vec::new();
    }
    let idle = now - row.last_used_at;
    if let Some(after) = row.template.dormant_after
        && idle >= after
    {
        return vec![ScheduledAction::Dormant];
    }
    if row
        .template
        .dormant_warn_cutoff()
        .is_some_and(|cutoff| idle >= cutoff)
    {
        return vec![ScheduledAction::WarnDormant];
    }
    Vec::new()
}

/// A failed delete build that is younger than the 24h backoff suppresses
/// the next auto-delete attempt.
fn delete_in_backoff(latest: LatestBuild, now: DateTime<Utc>) -> bool {
    latest.transition == Transition::Delete
        && latest.status == JobStatus::Failed
        && latest
            .completed_at
            .is_some_and(|done| now < done + auto_delete_retry_after())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_row() -> WorkspaceScheduleRow {
        WorkspaceScheduleRow {
            id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            owner_id: Uuid::now_v7(),
            template_id: Uuid::now_v7(),
            name: "dev".to_owned(),
            owner_username: "ada".to_owned(),
            owner_active: true,
            owner_suspended: false,
            autostart_enabled: true,
            autostart_blocked: false,
            autostart_cron: Some("0 9 * * *".to_owned()),
            next_start_at: None,
            last_used_at: utc(0),
            dormant_at: None,
            deleting_at: None,
            lock_autostart: false,
            lock_autostop: false,
            is_prebuild: false,
            template: TemplateSchedule {
                allow_user_autostart: true,
                autostart_block_days_of_week: 0,
                dormant_after: None,
                dormant_warn_lead: None,
                autostop_warn_lead: None,
                auto_delete_when_dormant: None,
                failure_ttl: None,
            },
            latest_build: Some(LatestBuild {
                transition: Transition::Start,
                status: JobStatus::Succeeded,
                completed_at: Some(utc(-120)),
                deadline_at: None,
                max_deadline_at: None,
                autostop_deadline_notified: None,
            }),
        }
    }

    /// `minutes` offsets from a fixed epoch so table rows read as timelines.
    fn utc(minutes: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .expect("fixed epoch")
            .with_timezone(&Utc)
            + Duration::minutes(minutes)
    }

    fn minutes(m: i64) -> Duration {
        Duration::minutes(m)
    }

    fn stop_succeeded(row: &mut WorkspaceScheduleRow) {
        row.latest_build = Some(LatestBuild {
            transition: Transition::Stop,
            status: JobStatus::Succeeded,
            completed_at: Some(utc(-120)),
            deadline_at: None,
            max_deadline_at: None,
            autostop_deadline_notified: None,
        });
    }

    #[test]
    fn empty_when_never_built_and_fresh() {
        let mut row = base_row();
        row.latest_build = None;
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn empty_while_latest_job_active() {
        for status in [JobStatus::Pending, JobStatus::Running, JobStatus::Canceling] {
            let mut row = base_row();
            row.latest_build.as_mut().expect("latest").status = status;
            row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
            assert_eq!(
                plan(&row, utc(0)),
                Vec::new(),
                "{status:?} must block all actions"
            );
        }
    }

    #[test]
    fn prebuild_is_never_swept() {
        let mut row = base_row();
        row.is_prebuild = true;
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        row.template.dormant_after = Some(minutes(1));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn autostop_fires_at_deadline_boundary() {
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(0));
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::Autostop
            }]
        );
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(1));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn suspended_owner_stops_succeeded_start_before_deadline() {
        let mut row = base_row();
        row.owner_active = false;
        row.owner_suspended = true;
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(60));
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::Autostop
            }],
            "suspension does not wait for the ordinary deadline"
        );
    }

    #[test]
    fn suspension_is_an_explicit_lock_autostop_security_override() {
        let mut row = base_row();
        row.owner_active = false;
        row.owner_suspended = true;
        row.lock_autostop = true;
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::Autostop
            }],
            "a suspended owner cannot keep compute running behind the lock"
        );

        row.owner_suspended = false;
        row.owner_active = true;
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        assert_eq!(
            plan(&row, utc(0)),
            Vec::new(),
            "the lock still suppresses an ordinary deadline stop"
        );
    }

    #[test]
    fn suspended_owner_preserves_started_and_dormant_exclusions() {
        let mut row = base_row();
        row.owner_active = false;
        row.owner_suspended = true;

        row.latest_build.as_mut().expect("latest").status = JobStatus::Failed;
        assert_eq!(plan(&row, utc(0)), Vec::new(), "failed start is not running");
        row.template.failure_ttl = Some(minutes(60));
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::FailedCleanup
            }],
            "suspension does not replace the existing failed-job cleanup"
        );
        row.template.failure_ttl = None;

        row.latest_build.as_mut().expect("latest").status = JobStatus::Running;
        assert_eq!(plan(&row, utc(0)), Vec::new(), "active job blocks stacking");

        row.latest_build.as_mut().expect("latest").status = JobStatus::Succeeded;
        stop_succeeded(&mut row);
        assert_eq!(plan(&row, utc(0)), Vec::new(), "stopped workspace is excluded");

        row.latest_build = Some(LatestBuild {
            transition: Transition::Start,
            status: JobStatus::Succeeded,
            completed_at: Some(utc(-120)),
            deadline_at: None,
            max_deadline_at: None,
            autostop_deadline_notified: None,
        });
        row.dormant_at = Some(utc(-1));
        assert_eq!(plan(&row, utc(0)), Vec::new(), "dormant workspace is excluded");
    }

    #[test]
    fn autostop_guards() {
        // lock_autostop skips the deadline stop.
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        row.lock_autostop = true;
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // Dormant workspaces are excluded from autostop even with a stale
        // deadline (spec 05 dormancy rules).
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        row.lock_autostop = false;
        row.dormant_at = Some(utc(-5));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // A started-but-failed latest job does not autostop; it is failure
        // cleanup's (or nobody's) business.
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").status = JobStatus::Failed;
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn autostart_fires_when_due() {
        let mut row = base_row();
        stop_succeeded(&mut row);
        row.next_start_at = Some(utc(0));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Start]);
    }

    #[test]
    fn autostart_guards() {
        type AutostartCase = (&'static str, fn(&mut WorkspaceScheduleRow));
        let cases: Vec<AutostartCase> = vec![
            ("lock_autostart", |row| row.lock_autostart = true),
            ("cron unset", |row| row.autostart_enabled = false),
            ("template disallows", |row| {
                row.template.allow_user_autostart = false;
            }),
            ("owner inactive", |row| row.owner_active = false),
            ("next_start null", |row| row.next_start_at = None),
            ("not yet due", |row| row.next_start_at = Some(utc(1))),
            ("previous start", |row| {
                row.latest_build.as_mut().expect("latest").transition = Transition::Start;
            }),
            ("previous stop failed", |row| {
                row.latest_build.as_mut().expect("latest").status = JobStatus::Failed;
            }),
            ("dormant", |row| row.dormant_at = Some(utc(-1))),
        ];
        for (name, mutate) in cases {
            let mut row = base_row();
            stop_succeeded(&mut row);
            row.next_start_at = Some(utc(-1));
            mutate(&mut row);
            assert!(plan(&row, utc(0)).is_empty(), "{name} must block autostart");
        }
    }

    #[test]
    fn failure_cleanup_stops_after_ttl() {
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").status = JobStatus::Failed;
        row.latest_build.as_mut().expect("latest").completed_at = Some(utc(-61));
        row.template.failure_ttl = Some(minutes(60));
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::FailedCleanup
            }]
        );
        // Inside the ttl window: do nothing.
        row.latest_build.as_mut().expect("latest").completed_at = Some(utc(-59));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // failure_ttl disabled (0) never cleans up.
        row.template.failure_ttl = None;
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // A failed *delete* is autodelete's problem, never failure cleanup.
        let mut row = base_row();
        row.dormant_at = Some(utc(-200));
        row.latest_build = Some(LatestBuild {
            transition: Transition::Delete,
            status: JobStatus::Failed,
            completed_at: Some(utc(-200)),
            deadline_at: None,
            max_deadline_at: None,
            autostop_deadline_notified: None,
        });
        row.template.failure_ttl = Some(minutes(60));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn failure_cleanup_beats_dormancy() {
        // Priority order autostop -> autostart -> failure cleanup -> dormancy.
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").status = JobStatus::Failed;
        row.latest_build.as_mut().expect("latest").completed_at = Some(utc(-200));
        row.template.failure_ttl = Some(minutes(60));
        row.template.dormant_after = Some(minutes(60)); // last_used utc(0)-aged idle too
        row.last_used_at = utc(-120);
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::FailedCleanup
            }]
        );
    }

    #[test]
    fn dormancy_marks_idle_workspace() {
        let mut row = base_row();
        row.last_used_at = utc(-61);
        row.template.dormant_after = Some(minutes(60));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Dormant]);
        // Boundary: exactly at the duration is due.
        row.last_used_at = utc(-60);
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Dormant]);
        // Already dormant: no repeat.
        row.dormant_at = Some(utc(-1));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // dormant_after disabled: never.
        let mut row = base_row();
        row.last_used_at = utc(-10_000);
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn dormancy_warning_window() {
        let mut row = base_row();
        row.last_used_at = utc(-50);
        row.template.dormant_after = Some(minutes(60));
        row.template.dormant_warn_lead = Some(minutes(15));
        // 50 min idle: inside the 45..60 warning window.
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::WarnDormant]);
        // 44 min: outside the window.
        row.last_used_at = utc(-44);
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // 61 min: the real thing supersedes the warning.
        row.last_used_at = utc(-61);
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Dormant]);
        // Lead >= dormant_after disables the (never-meaningful) window.
        row.last_used_at = utc(-50);
        row.template.dormant_warn_lead = Some(minutes(60));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn warning_defers_to_primary_transitions() {
        // Past deadline: autostop wins over the warning.
        let mut row = base_row();
        row.last_used_at = utc(-50);
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        row.template.dormant_after = Some(minutes(60));
        row.template.dormant_warn_lead = Some(minutes(15));
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::Autostop
            }]
        );
        // Due autostart wins too.
        let mut row = base_row();
        stop_succeeded(&mut row);
        row.next_start_at = Some(utc(-1));
        row.last_used_at = utc(-50);
        row.template.dormant_after = Some(minutes(60));
        row.template.dormant_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Start]);
    }

    #[test]
    fn autodelete_requires_dormant_expired_and_enabled() {
        let mut row = base_row();
        row.dormant_at = Some(utc(-121));
        row.deleting_at = Some(utc(-1));
        row.latest_build = Some(LatestBuild {
            transition: Transition::Stop,
            status: JobStatus::Succeeded,
            completed_at: Some(utc(-121)),
            deadline_at: None,
            max_deadline_at: None,
            autostop_deadline_notified: None,
        });
        row.template.auto_delete_when_dormant = Some(minutes(120));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Delete]);
        // deleting_at in the future: not yet.
        row.deleting_at = Some(utc(1));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // Template autodelete duration removed: never delete.
        row.deleting_at = Some(utc(-1));
        row.template.auto_delete_when_dormant = None;
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // Manual start cleared dormancy: stale deleting_at must not delete.
        row.template.auto_delete_when_dormant = Some(minutes(120));
        row.dormant_at = None;
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn failed_autodelete_backs_off_24h() {
        let mut row = base_row();
        row.dormant_at = Some(utc(-300));
        row.deleting_at = Some(utc(-1));
        row.template.auto_delete_when_dormant = Some(minutes(120));
        row.latest_build = Some(LatestBuild {
            transition: Transition::Delete,
            status: JobStatus::Failed,
            completed_at: Some(utc(-23 * 60)),
            deadline_at: None,
            max_deadline_at: None,
            autostop_deadline_notified: None,
        });
        // 23h after the failed delete: suppressed.
        assert_eq!(plan(&row, utc(0)), Vec::new());
        row.latest_build.as_mut().expect("latest").completed_at = Some(utc(-25 * 60));
        // 25h after: retried as a new build.
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Delete]);
    }

    #[test]
    fn autostop_wins_over_autostart_and_dormancy() {
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        row.next_start_at = Some(utc(-1));
        row.last_used_at = utc(-100);
        row.template.dormant_after = Some(minutes(60));
        stop_succeeded(&mut row);
        // stop_succeeded replaced the deadline build; rebuild it:
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(-1));
        // Latest is now a succeeded stop *with* a stale deadline: the stop
        // arm requires a *started* workspace, so autostart wins.
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Start]);
        // With a started workspace the deadline wins over everything else.
        row.latest_build.as_mut().expect("latest").transition = Transition::Start;
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::Autostop
            }]
        );
    }

    #[test]
    fn autostop_reminder_fires_inside_lead_window() {
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::WarnAutostop]);
        // Outside the lead window: quiet.
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(16));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // Lead disabled (0 / no knob): the window never exists.
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = None;
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // At the deadline itself the stop supersedes the reminder.
        row.template.autostop_warn_lead = Some(minutes(15));
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(0));
        assert_eq!(
            plan(&row, utc(0)),
            vec![ScheduledAction::Stop {
                reason: StopReason::Autostop
            }]
        );
    }

    #[test]
    fn autostop_reminder_is_per_deadline_value() {
        // The ledger stamps the effective deadline it was sent for: the same
        // deadline never repeats, a bump re-arms, activity that moved the
        // deadline out of the window suppresses until it comes back.
        let mut row = base_row();
        let deadline = utc(10);
        row.latest_build.as_mut().expect("latest").deadline_at = Some(deadline);
        row.latest_build
            .as_mut()
            .expect("latest")
            .autostop_deadline_notified = Some(deadline);
        row.template.autostop_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), Vec::new(), "already reminded");
        // Deadline bump (activity or extension) re-arms the reminder.
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(12));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::WarnAutostop]);
        // A bump past the window is quiet until the window approaches again.
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(30));
        row.latest_build
            .as_mut()
            .expect("latest")
            .autostop_deadline_notified = None;
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // The cap (`max_deadline_at`) is the effective deadline the ledger
        // must match: reminded-for-cap suppresses even when the raw deadline
        // sits further out.
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.latest_build.as_mut().expect("latest").max_deadline_at = Some(utc(5));
        row.latest_build
            .as_mut()
            .expect("latest")
            .autostop_deadline_notified = Some(utc(5));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn autostop_reminder_guards() {
        // lock_autostop suppresses the reminder exactly like the stop.
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = Some(minutes(15));
        row.lock_autostop = true;
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // Dormant workspaces never get a stop reminder.
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = Some(minutes(15));
        row.dormant_at = Some(utc(-5));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // An active job blocks everything (checked before the arms).
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.latest_build.as_mut().expect("latest").status = JobStatus::Running;
        row.template.autostop_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), Vec::new());
        // A not-started workspace (succeeded stop) is not reminded.
        let mut row = base_row();
        stop_succeeded(&mut row);
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), Vec::new());
    }

    #[test]
    fn autostop_reminder_defers_to_due_autostart_and_failure_cleanup() {
        // Reminder requires a started workspace, so a due autostart on a
        // stopped workspace wins trivially.
        let mut row = base_row();
        stop_succeeded(&mut row);
        row.next_start_at = Some(utc(-1));
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::Start]);
    }

    #[test]
    fn autostop_reminder_beats_dormancy_warning() {
        // A started workspace inside both the autostop reminder window and
        // the dormancy warning window gets the stop reminder first.
        let mut row = base_row();
        row.latest_build.as_mut().expect("latest").deadline_at = Some(utc(10));
        row.template.autostop_warn_lead = Some(minutes(15));
        row.last_used_at = utc(-50);
        row.template.dormant_after = Some(minutes(60));
        row.template.dormant_warn_lead = Some(minutes(15));
        assert_eq!(plan(&row, utc(0)), vec![ScheduledAction::WarnAutostop]);
    }

    #[test]
    fn labels_are_stable() {
        assert_eq!(
            ScheduledAction::Stop {
                reason: StopReason::Autostop
            }
            .label(),
            "stop-autostop"
        );
        assert_eq!(ScheduledAction::Delete.label(), "autodelete");
        assert_eq!(ScheduledAction::WarnAutostop.label(), "warn-autostop");
    }
}
