//! Real-Postgres tests for workspace usage/activity accounting
//! (`libredev_server::workspaces::usage`, the libredev analog of the Coder
//! `coderd/workspacestats` reporter + activity bump).
//!
//! The properties that matter are lifecycle outcomes, not column pings: a
//! session-bearing activity record must make the *next* scheduler tick plan
//! no autostop and no dormancy, while a truly idle workspace still stops and
//! still dormants. Everything else pinned here is the honest-bump contract:
//! never create a deadline that does not exist, never move one backwards,
//! clamp at `max_deadline_at`, exclude dormant/prebuild rows, and keep
//! concurrent bumps monotone. Seeding follows `scheduler_pg.rs`: terminal
//! jobs the way the generated status column expects, sweeps through the
//! production `Scheduler`.

use std::sync::Arc;

use chrono::{DateTime, Duration, DurationRound, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::scheduler::{
    DbWorkspaceActions, ScheduledAction, Scheduler, StopReason, SweepOutcome,
};
use libredev_server::workspaces::usage::{self, ActivityFacts, ActivitySource};
use sqlx::PgPool;
use uuid::Uuid;

/// Every fixture timeline hangs off this instant, truncated the way the
/// sweep truncates (to the minute), so seeds and sweeps agree exactly.
fn base() -> DateTime<Utc> {
    Utc::now()
        .duration_trunc(Duration::minutes(1))
        .expect("in-range clock")
}

struct Fix {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    user_id: Uuid,
    organization_id: Uuid,
}

impl Fix {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let user_id = Uuid::now_v7();
        let organization_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed user");
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            user_id,
            organization_id,
        })
    }

    async fn finish(self) {
        let Self { fresh, pool, .. } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    /// Template with explicit lifecycle gates (milliseconds; 0 = disabled)
    /// and an explicit activity-bump window.
    #[allow(clippy::too_many_arguments)] // full lifecycle seed surface per template
    async fn add_template(
        &self,
        name: &str,
        dormant_after_ms: i64,
        activity_bump_ms: i64,
    ) -> (Uuid, Uuid) {
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("seed import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("seed-{version_id}"))
        .bind(self.user_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&self.pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(&self.pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by,
                  default_ttl_ms, dormant_after_ms, activity_bump_ms)
             VALUES ($1, $2, $3, 'terraform', $4, $5, 0, $6, $7)",
        )
        .bind(template_id)
        .bind(self.organization_id)
        .bind(name)
        .bind(version_id)
        .bind(self.user_id)
        .bind(dormant_after_ms)
        .bind(activity_bump_ms)
        .execute(&self.pool)
        .await
        .expect("seed template");
        (template_id, version_id)
    }

    #[allow(clippy::too_many_arguments)] // full workspace seed surface
    async fn add_workspace(
        &self,
        name: &str,
        template_id: Uuid,
        last_used_at: DateTime<Utc>,
    ) -> Uuid {
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(template_id)
        .bind(name)
        .bind(last_used_at)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        workspace_id
    }

    /// One build with its provisioner job terminalized per `job`, mirroring
    /// `scheduler_pg.rs`. `job` is `"succeeded"`, `"failed"`, or `"running"`.
    #[allow(clippy::too_many_arguments)] // full build seed surface for one row
    async fn add_build(
        &self,
        workspace_id: Uuid,
        version_id: Uuid,
        build_number: i32,
        transition: &str,
        job: &str,
        deadline_at: Option<DateTime<Utc>>,
        max_deadline_at: Option<DateTime<Utc>>,
    ) {
        let job_id = Uuid::now_v7();
        let (started_at, completed_at, error) = match job {
            "succeeded" => (
                Some(Utc::now() - Duration::minutes(5)),
                Some(Utc::now()),
                "",
            ),
            "failed" => (
                Some(Utc::now() - Duration::minutes(5)),
                Some(Utc::now()),
                "apply failed",
            ),
            _ => (Some(Utc::now() - Duration::minutes(5)), None, ""),
        };
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb, $4, $5, $6)",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(started_at)
        .bind(completed_at)
        .bind(error)
        .execute(&self.pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, deadline_at, max_deadline_at)
             VALUES ($1, $2, $3, $4, $5::workspace_transition, $6,
                     'initiator', $7, $8, $9)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(version_id)
        .bind(build_number)
        .bind(transition)
        .bind(self.user_id)
        .bind(job_id)
        .bind(deadline_at)
        .bind(max_deadline_at)
        .execute(&self.pool)
        .await
        .expect("seed build");
    }

    fn scheduler(&self) -> Arc<Scheduler> {
        let actions = Arc::new(DbWorkspaceActions::new(
            self.pool.clone(),
            "http://schedules.test/",
        ));
        Arc::new(Scheduler::new(self.pool.clone(), actions))
    }

    async fn record(
        &self,
        now: DateTime<Utc>,
        workspace_id: Uuid,
        source: ActivitySource,
    ) -> usage::ActivityOutcome {
        let facts = ActivityFacts {
            workspace_id,
            agent_id: None,
            user_id: Some(self.user_id),
        };
        usage::record_activity(&self.pool, now, &facts, source)
            .await
            .expect("record activity")
    }

    async fn deadline(&self, workspace_id: Uuid) -> (Option<DateTime<Utc>>, Option<String>) {
        sqlx::query_as::<_, (Option<DateTime<Utc>>, Option<String>)>(
            "SELECT b.deadline_at, b.deadline_reason::text
             FROM workspace_builds b
             WHERE b.workspace_id = $1
             ORDER BY b.build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("latest build deadline")
    }

    async fn last_used(&self, workspace_id: Uuid) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT last_used_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("workspace last_used_at")
    }

    async fn dormant_at(&self, workspace_id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT dormant_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("workspace dormant_at")
    }

    async fn build_count(&self, workspace_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("build count")
    }

    async fn ping_count(&self, workspace_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM workspace_usage_pings WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("ping count")
    }
}

/// The headline behavior: a session-bearing activity record makes the next
/// sweep skip the due autostop, and the *same* sweep still stops the twin
/// that stayed idle. Once the bumped window passes too, the active one stops
/// like any other — activity defers, it never disables.
#[tokio::test]
async fn activity_defers_autostop_while_idle_workspaces_still_stop() {
    let Some(fix) = Fix::start("usage-autostop").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("bump-tpl", 0, 3_600_000).await;
    let now = base();
    let mut workspaces = Vec::new();
    for name in ["busy", "idle"] {
        let ws = fix.add_workspace(name, template_id, now).await;
        // Latest start succeeded, deadline one minute overdue: due now.
        fix.add_build(
            ws,
            version_id,
            1,
            "start",
            "succeeded",
            Some(now - Duration::minutes(1)),
            None,
        )
        .await;
        workspaces.push(ws);
    }
    let (busy, idle) = (workspaces[0], workspaces[1]);

    // Terminal attach on `busy` at `now`: the bump is authorized-context
    // driven, so exercise the store entry point exactly as the handlers do.
    let outcome = fix.record(now, busy, ActivitySource::Terminal).await;
    assert!(outcome.deadline_bumped, "the deadline must move");
    assert_eq!(
        outcome.deadline_at,
        Some(now + Duration::hours(1)),
        "target is now + activity_bump_ms"
    );

    let scheduler = fix.scheduler();
    assert_eq!(
        scheduler.process_one(busy, now).await.expect("busy tick"),
        SweepOutcome::NoAction,
        "the bumped workspace must not be stopped as idle"
    );
    assert_eq!(
        scheduler.process_one(idle, now).await.expect("idle tick"),
        SweepOutcome::Acted(ScheduledAction::Stop {
            reason: StopReason::Autostop
        }),
        "the idle twin must still stop on the same tick"
    );
    assert_eq!(fix.build_count(busy).await, 1, "busy workspace not stopped");
    assert_eq!(fix.build_count(idle).await, 2, "idle workspace stopped");

    // Two hours later the bumped window has passed and `busy` is genuinely
    // idle: the sweep stops it.
    let later = now + Duration::hours(2);
    assert_eq!(
        scheduler.process_one(busy, later).await.expect("late tick"),
        SweepOutcome::Acted(ScheduledAction::Stop {
            reason: StopReason::Autostop
        }),
        "the stale bump must expire like any deadline"
    );
    assert_eq!(
        fix.build_count(busy).await,
        2,
        "busy workspace stopped late"
    );

    fix.finish().await;
}

/// Dormancy: bumping the usage clock with live sessions defers the template's
/// dormant gate; aging past it again dormants the workspace.
#[tokio::test]
async fn activity_defers_dormancy_until_the_clock_ages_out_again() {
    let Some(fix) = Fix::start("usage-dormancy").await else {
        return;
    };
    let dormant_after_ms = 7 * 24 * 3_600_000; // 7 days
    let (template_id, version_id) = fix
        .add_template("dormant-tpl", dormant_after_ms, 3_600_000)
        .await;
    let now = base();
    let ws = fix
        .add_workspace("old-usage", template_id, now - Duration::days(8))
        .await;
    // Manual shutdown (no deadline): the dormancy gate is the only mover.
    fix.add_build(ws, version_id, 1, "start", "succeeded", None, None)
        .await;

    let outcome = fix.record(now, ws, ActivitySource::Ssh).await;
    assert!(outcome.last_used_bumped, "the usage clock must move");
    assert!(!outcome.deadline_bumped, "no deadline exists to bump");
    assert_eq!(fix.last_used(ws).await, now);

    // Six days of quiet: still inside the gate.
    let scheduler = fix.scheduler();
    assert_eq!(
        scheduler
            .process_one(ws, now + Duration::days(6))
            .await
            .expect("sweep early"),
        SweepOutcome::NoAction,
        "recent activity defers dormancy"
    );
    assert!(fix.dormant_at(ws).await.is_none());

    // Eight days after the bump the gate passes for real.
    assert_eq!(
        scheduler
            .process_one(ws, now + Duration::days(8))
            .await
            .expect("sweep due"),
        SweepOutcome::Acted(ScheduledAction::Dormant),
        "idle workspace still dormants"
    );
    assert!(fix.dormant_at(ws).await.is_some());

    fix.finish().await;
}

/// The honest-bump contract for the deadline itself: never created, never
/// regressed, clamped at the build's max, stamped with the `activity` reason,
/// and untouched when the latest build is not a succeeded start.
#[tokio::test]
async fn deadline_bump_is_honest_monotone_and_clamped() {
    let Some(fix) = Fix::start("usage-deadline").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("honest-tpl", 0, 3_600_000).await;
    let now = base();

    // (a) Manual shutdown: deadline NULL stays NULL; the usage clock still
    // moves (dormancy protection applies regardless of autostop mode).
    let no_deadline = fix
        .add_workspace("manual", template_id, now - Duration::days(1))
        .await;
    fix.add_build(no_deadline, version_id, 1, "start", "succeeded", None, None)
        .await;
    let outcome = fix
        .record(now, no_deadline, ActivitySource::AgentStats)
        .await;
    assert!(!outcome.deadline_bumped);
    assert_eq!(outcome.deadline_at, None, "a bump never creates a deadline");
    assert!(outcome.last_used_bumped);

    // (b) Deadline far ahead of `now + bump`: no regression.
    let ahead = fix.add_workspace("ahead", template_id, now).await;
    let far = now + Duration::days(30);
    fix.add_build(ahead, version_id, 1, "start", "succeeded", Some(far), None)
        .await;
    let outcome = fix.record(now, ahead, ActivitySource::AgentStats).await;
    assert!(
        !outcome.deadline_bumped,
        "a past target must not lower the deadline"
    );
    assert_eq!(outcome.deadline_at, None);
    assert_eq!(fix.deadline(ahead).await.0, Some(far));

    // (c) max_deadline_at clamps the bump (quiet-hours / autostop-disabled
    // ceilings keep their authority over activity).
    let clamped = fix.add_workspace("clamped", template_id, now).await;
    let max = now + Duration::minutes(30);
    fix.add_build(
        clamped,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        Some(max),
    )
    .await;
    let outcome = fix.record(now, clamped, ActivitySource::Terminal).await;
    assert!(outcome.deadline_bumped);
    assert_eq!(outcome.deadline_at, Some(max), "LEAST(target, max) wins");
    let (deadline, reason) = fix.deadline(clamped).await;
    assert_eq!(deadline, Some(max));
    assert_eq!(reason.as_deref(), Some("activity"), "system-caused move");

    // (d) A stop is the latest build, or the start job has not succeeded:
    // nothing is "currently started", so there is nothing to extend.
    let stopped = fix
        .add_workspace("stopped", template_id, now - Duration::days(1))
        .await;
    fix.add_build(
        stopped,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now + Duration::hours(1)),
        None,
    )
    .await;
    fix.add_build(stopped, version_id, 2, "stop", "succeeded", None, None)
        .await;
    let outcome = fix.record(now, stopped, ActivitySource::Terminal).await;
    assert!(
        !outcome.deadline_bumped,
        "a stopped workspace has no live deadline"
    );
    assert_eq!(outcome.deadline_at, None);
    assert!(outcome.last_used_bumped, "usage is still recorded");

    let starting = fix
        .add_workspace("starting", template_id, now - Duration::days(1))
        .await;
    fix.add_build(
        starting,
        version_id,
        1,
        "start",
        "running",
        Some(now - Duration::minutes(1)),
        None,
    )
    .await;
    let outcome = fix.record(now, starting, ActivitySource::Terminal).await;
    assert!(
        !outcome.deadline_bumped,
        "an in-flight start is not started yet"
    );

    fix.finish().await;
}

/// Prebuild pool members and dormant workspaces are excluded from deadline
/// bumps (their reconcilers / manual start own them), and an id that resolves
/// to no workspace at all only appends evidence — the entry point is keyless
/// by design and must not error or touch anything.
#[tokio::test]
async fn excluded_and_unknown_targets_only_append_evidence() {
    let Some(fix) = Fix::start("usage-excluded").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("excluded-tpl", 0, 3_600_000).await;
    let now = base();

    // Dormant workspace: deadline untouched, usage clock not resurrected.
    let dormant = fix
        .add_workspace("dormant", template_id, now - Duration::days(9))
        .await;
    fix.add_build(
        dormant,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        None,
    )
    .await;
    sqlx::query("UPDATE workspaces SET dormant_at = now() WHERE id = $1")
        .bind(dormant)
        .execute(&fix.pool)
        .await
        .expect("mark dormant");
    let outcome = fix.record(now, dormant, ActivitySource::Terminal).await;
    assert!(!outcome.last_used_bumped, "dormant stays dormant");
    assert!(!outcome.deadline_bumped);
    assert_eq!(
        fix.deadline(dormant).await.0,
        Some(now - Duration::minutes(1))
    );
    assert_eq!(fix.ping_count(dormant).await, 1, "evidence still recorded");

    // Prebuild pool member: the reconciler owns its lifecycle.
    let prebuild = fix.add_workspace("prebuild", template_id, now).await;
    sqlx::query("UPDATE workspaces SET is_prebuild = true WHERE id = $1")
        .bind(prebuild)
        .execute(&fix.pool)
        .await
        .expect("mark prebuild");
    fix.add_build(
        prebuild,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        None,
    )
    .await;
    let outcome = fix.record(now, prebuild, ActivitySource::AgentStats).await;
    assert!(!outcome.last_used_bumped);
    assert!(!outcome.deadline_bumped);

    // Unknown workspace id: no rows exist to move, no error surfaces, and
    // the (deliberately keyless) evidence row still lands.
    let ghost = Uuid::now_v7();
    let outcome = fix.record(now, ghost, ActivitySource::Terminal).await;
    assert!(!outcome.last_used_bumped && !outcome.deadline_bumped);
    assert_eq!(outcome.deadline_at, None);
    assert_eq!(fix.ping_count(ghost).await, 1);

    fix.finish().await;
}

/// Reports without sessions are uptime evidence only: the rollups get the
/// ping, the lifecycle columns do not move (Coder's "no sessions, no bump").
#[tokio::test]
async fn uptime_pings_record_evidence_without_moving_lifecycle() {
    let Some(fix) = Fix::start("usage-uptime").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("uptime-tpl", 0, 3_600_000).await;
    let now = base();
    let ws = fix
        .add_workspace("quiet-agent", template_id, now - Duration::days(1))
        .await;
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        None,
    )
    .await;

    let facts = ActivityFacts {
        workspace_id: ws,
        agent_id: None,
        user_id: Some(fix.user_id),
    };
    usage::record_uptime_ping(&fix.pool, now, &facts, ActivitySource::AgentStats)
        .await
        .expect("uptime ping");

    assert_eq!(fix.ping_count(ws).await, 1, "evidence lands");
    assert_eq!(
        fix.last_used(ws).await,
        now - Duration::days(1),
        "uptime alone never touches the dormancy clock"
    );
    assert_eq!(
        fix.deadline(ws).await.0,
        Some(now - Duration::minutes(1)),
        "uptime alone never extends autostop"
    );
    // The sweep still stops it: an agent merely being up is not usage.
    assert_eq!(
        fix.scheduler()
            .process_one(ws, now)
            .await
            .expect("idle sweep"),
        SweepOutcome::Acted(ScheduledAction::Stop {
            reason: StopReason::Autostop
        }),
        "uptime evidence must not hold autostop"
    );

    fix.finish().await;
}

/// Concurrency: many simultaneous bumps (racing agent reports, several
/// terminal attaches, a user extend) must all succeed and merge monotonically.
/// The final deadline is the maximum target any bump asked for, never an
/// interleaving artifact, and a late request carrying an *older* timestamp
/// can never drag it back.
#[tokio::test]
async fn concurrent_bumps_merge_monotonically() {
    let Some(fix) = Fix::start("usage-concurrent").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("race-tpl", 0, 3_600_000).await;
    let now = base();
    let ws = fix.add_workspace("racers", template_id, now).await;
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        None,
    )
    .await;

    let pool = fix.pool.clone();
    let bumps: Vec<_> = (0..24)
        .map(|i| {
            let pool = pool.clone();
            tokio::spawn(async move {
                let at = now + Duration::seconds(i as i64 * 10);
                let facts = ActivityFacts {
                    workspace_id: ws,
                    agent_id: None,
                    user_id: None,
                };
                usage::record_activity(&pool, at, &facts, ActivitySource::AgentStats)
                    .await
                    .expect("concurrent bump must not fail")
            })
        })
        .collect();
    for bump in bumps {
        bump.await.expect("bump task");
    }
    // The freshest timestamp in the race is `now + 230 s`.
    let expected = now + Duration::seconds(230) + Duration::hours(1);
    let (deadline, reason) = fix.deadline(ws).await;
    assert_eq!(deadline, Some(expected), "max target wins, no artifact");
    assert_eq!(reason.as_deref(), Some("activity"));
    assert_eq!(fix.last_used(ws).await, now + Duration::seconds(230));

    // A straggler with an old timestamp lands after the race: it must not
    // regress anything.
    let outcome = fix.record(now, ws, ActivitySource::Terminal).await;
    assert!(
        !outcome.last_used_bumped,
        "old clock cannot move last_used back"
    );
    assert!(
        !outcome.deadline_bumped,
        "old target cannot move deadline back"
    );
    assert_eq!(fix.deadline(ws).await.0, Some(expected));

    fix.finish().await;
}

/// A one-hour activity window crossing an autostart 30 minutes away uses the
/// full eight-hour workspace TTL from that start: the target is 8h30m away,
/// not the ordinary one-hour activity window. The same policy also retains
/// max-deadline caps and the forward-only monotonicity guard.
#[tokio::test]
async fn activity_bump_crossing_uses_full_ttl_and_preserves_guards() {
    let Some(fix) = Fix::start("usage-autostart-crossing").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("crossing-tpl", 0, 3_600_000).await;
    sqlx::query("UPDATE templates SET default_ttl_ms = $2 WHERE id = $1")
        .bind(template_id)
        .bind(Duration::hours(8).num_milliseconds())
        .execute(&fix.pool)
        .await
        .expect("set template TTL");

    let now = DateTime::parse_from_rfc3339("2026-01-01T08:30:00Z")
        .expect("fixed activity timestamp")
        .with_timezone(&Utc);
    let next_start = now + Duration::minutes(30);
    let crossing = fix
        .add_workspace("crossing", template_id, now - Duration::days(1))
        .await;
    sqlx::query(
        "UPDATE workspaces
         SET autostart_cron = '0 9 * * *', next_start_at = $2
         WHERE id = $1",
    )
    .bind(crossing)
    .bind(next_start)
    .execute(&fix.pool)
    .await
    .expect("set crossing autostart");
    fix.add_build(
        crossing,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        None,
    )
    .await;
    let outcome = fix.record(now, crossing, ActivitySource::Terminal).await;
    assert!(outcome.deadline_bumped);
    assert_eq!(
        outcome.deadline_at,
        Some(now + Duration::hours(8) + Duration::minutes(30)),
        "09:00 autostart plus eight hours is 17:00"
    );
    assert_eq!(fix.deadline(crossing).await.0, outcome.deadline_at);

    let capped = fix
        .add_workspace("capped", template_id, now - Duration::days(1))
        .await;
    sqlx::query(
        "UPDATE workspaces
         SET autostart_cron = '0 9 * * *', next_start_at = $2
         WHERE id = $1",
    )
    .bind(capped)
    .bind(next_start)
    .execute(&fix.pool)
    .await
    .expect("set capped autostart");
    let maximum = now + Duration::hours(2);
    fix.add_build(
        capped,
        version_id,
        1,
        "start",
        "succeeded",
        Some(now - Duration::minutes(1)),
        Some(maximum),
    )
    .await;
    let outcome = fix.record(now, capped, ActivitySource::Terminal).await;
    assert!(outcome.deadline_bumped);
    assert_eq!(outcome.deadline_at, Some(maximum));
    assert_eq!(fix.deadline(capped).await.0, Some(maximum));

    let ahead = fix
        .add_workspace("ahead", template_id, now - Duration::days(1))
        .await;
    sqlx::query(
        "UPDATE workspaces
         SET autostart_cron = '0 9 * * *', next_start_at = $2
         WHERE id = $1",
    )
    .bind(ahead)
    .bind(next_start)
    .execute(&fix.pool)
    .await
    .expect("set ahead autostart");
    let far = now + Duration::hours(12);
    fix.add_build(
        ahead,
        version_id,
        1,
        "start",
        "succeeded",
        Some(far),
        None,
    )
    .await;
    let outcome = fix.record(now, ahead, ActivitySource::Terminal).await;
    assert!(!outcome.deadline_bumped, "the refined target cannot regress");
    assert_eq!(outcome.deadline_at, None);
    assert_eq!(fix.deadline(ahead).await.0, Some(far));

    fix.finish().await;
}
