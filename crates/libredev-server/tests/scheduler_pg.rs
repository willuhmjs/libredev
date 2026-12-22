//! Real-Postgres tests for the workspace schedule engine: the rules matrix
//! executed end-to-end by the sweep against seeded durable rows (autostop,
//! autostart, dormancy with its warning window, autodelete chain, failure
//! cleanup), the single-execution guarantee for concurrent replicas, the
//! active-build no-op, and the manual-start interplay that clears dormancy.
//!
//! Seeding terminalizes jobs the way the schema's generated `status` column
//! expects (`completed_at`/`error` timestamps only). The manual-start step
//! replicates the SQL of the S2 start path
//! (`BuildService::create_build` -> `mark_workspace_started_tx` + start
//! build in one transaction); that path itself is pinned by
//! `workspaces_pg.rs`.

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, DurationRound, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::scheduler::{DbWorkspaceActions, ScheduledAction, Scheduler, SweepOutcome};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Every fixture timeline hangs off this instant, already truncated the way
/// the sweep truncates (to the minute), so seeds and sweeps agree exactly:
/// every seeded or derived timestamp is representable in Postgres'
/// microsecond storage without rounding.
fn base() -> DateTime<Utc> {
    Utc::now()
        .duration_trunc(Duration::minutes(1))
        .expect("in-range clock")
}

struct Fix {
    pg: TestPg,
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
        // The schedule rules require an active owner for autostart.
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed user");
        Some(Self {
            pg,
            fresh,
            pool,
            user_id,
            organization_id,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    /// Template with explicit lifecycle gates (milliseconds; 0 = disabled).
    async fn add_template(
        &self,
        name: &str,
        dormant_after_ms: i64,
        auto_delete_when_dormant_ms: i64,
        failure_ttl_ms: i64,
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
                  default_ttl_ms, dormant_after_ms, auto_delete_when_dormant_ms,
                  failure_ttl_ms)
             VALUES ($1, $2, $3, 'terraform', $4, $5, 0, $6, $7, $8)",
        )
        .bind(template_id)
        .bind(self.organization_id)
        .bind(name)
        .bind(version_id)
        .bind(self.user_id)
        .bind(dormant_after_ms)
        .bind(auto_delete_when_dormant_ms)
        .bind(failure_ttl_ms)
        .execute(&self.pool)
        .await
        .expect("seed template");
        (template_id, version_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_workspace(
        &self,
        name: &str,
        template_id: Uuid,
        autostart_cron: Option<&str>,
        next_start_at: Option<DateTime<Utc>>,
        last_used_at: DateTime<Utc>,
    ) -> Uuid {
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name,
                  autostart_cron, next_start_at, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(template_id)
        .bind(name)
        .bind(autostart_cron)
        .bind(next_start_at)
        .bind(last_used_at)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        workspace_id
    }

    /// One build with its provisioner job terminalized per `job`. `job` is
    /// the suffix spelling from [`Fix::seed_job`]; `failed` marks the error
    /// column.
    #[allow(clippy::too_many_arguments)] // full build-seed surface for one fixture row
    async fn add_build(
        &self,
        workspace_id: Uuid,
        version_id: Uuid,
        build_number: i32,
        transition: &str,
        reason: &str,
        completed_at: Option<DateTime<Utc>>,
        failed: bool,
        deadline_at: Option<DateTime<Utc>>,
    ) {
        let job_id = Uuid::now_v7();
        let (started_at, error) = match (completed_at, failed) {
            (Some(at), true) => (Some(at - Duration::minutes(1)), "apply failed"),
            (Some(at), false) => (Some(at - Duration::minutes(1)), ""),
            (None, _) => (None, ""), // pending: never claimed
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
        let sql = "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, deadline_at)
             VALUES ($1, $2, $3, $4, $5::workspace_transition, $6,
                     $7::build_reason, $8, $9)"
            .to_string();
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(Uuid::now_v7())
            .bind(workspace_id)
            .bind(version_id)
            .bind(build_number)
            .bind(transition)
            .bind(self.user_id)
            .bind(reason)
            .bind(job_id)
            .bind(deadline_at)
            .execute(&self.pool)
            .await
            .expect("seed build");
    }

    fn scheduler(&self, dormant_warn_lead: Option<StdDuration>) -> Arc<Scheduler> {
        let actions = Arc::new(DbWorkspaceActions::new(
            self.pool.clone(),
            "http://schedules.test/",
        ));
        let scheduler = Scheduler::new(self.pool.clone(), actions);
        let scheduler = match dormant_warn_lead {
            Some(lead) => scheduler.with_dormancy_warning(lead),
            None => scheduler,
        };
        Arc::new(scheduler)
    }

    async fn build_rows(&self, workspace_id: Uuid) -> Vec<(i32, String, String, String)> {
        sqlx::query(
            "SELECT b.build_number, b.transition::text AS transition,
                    b.reason::text AS reason, j.initiator_kind
             FROM workspace_builds b
             JOIN provisioner_jobs j ON j.id = b.job_id
             WHERE b.workspace_id = $1
             ORDER BY b.build_number",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .expect("list builds")
        .iter()
        .map(|row| {
            (
                row.try_get::<i32, _>("build_number").expect("number"),
                row.try_get("transition").expect("transition"),
                row.try_get("reason").expect("reason"),
                row.try_get("initiator_kind").expect("kind"),
            )
        })
        .collect()
    }

    async fn workspace_row(&self, workspace_id: Uuid) -> PgRow {
        sqlx::query(
            "SELECT dormant_at, deleting_at, next_start_at, last_used_at
             FROM workspaces WHERE id = $1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("workspace row")
    }

    async fn audit_kind_count(&self, workspace_id: Uuid, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs
             WHERE resource_type = 'workspace' AND resource_id = $1
               AND additional_values -> 'additional_fields' ->> 'kind' = $2",
        )
        .bind(workspace_id.to_string())
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .expect("audit count")
    }
}

/// Autostop: a past `deadline_at` on the latest succeeded start produces
/// exactly one `autostop` stop build, stamped `automation`; the now-active
/// job suppresses every later tick (S2's guard, as a no-op for the sweep).
#[tokio::test]
async fn autostop_deadline_enqueues_one_stop_build() {
    let Some(fix) = Fix::start("sched-autostop").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("autostop-tpl", 0, 0, 0).await;
    let now = base();
    let ws = fix
        .add_workspace("stopped-soon", template_id, None, None, now)
        .await;
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        Some(now - Duration::minutes(1)),
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("sweep 1");
    assert_eq!(report.acted, 1);
    assert_eq!(report.actions, vec!["stop-autostop"]);
    let builds = fix.build_rows(ws).await;
    assert_eq!(builds.len(), 2, "one scheduled stop build appended");
    assert_eq!(builds[1].1, "stop");
    assert_eq!(builds[1].2, "autostop");
    assert_eq!(
        builds[1].3, "automation",
        "jobs are automatic for queue fairness"
    );

    let report = scheduler
        .sweep_once(now + Duration::minutes(1), 10)
        .await
        .expect("sweep 2");
    assert_eq!(report.acted, 0, "the pending stop job blocks stacking");
    assert_eq!(fix.build_rows(ws).await.len(), 2);
    fix.finish().await;
}

/// Autostart: due `next_start_at` over a succeeded stop enqueues a start
/// (`autostart` reason). Without a cron, or with `next_start_at` still
/// NULL (the recompute lane has not run), the workspace must not move.
#[tokio::test]
async fn autostart_requires_cron_and_due_next_start() {
    let Some(fix) = Fix::start("sched-autostart").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("autostart-tpl", 0, 0, 0).await;
    let now = base();

    let due = fix
        .add_workspace(
            "due",
            template_id,
            Some("0 9 * * *"),
            Some(now - Duration::minutes(1)),
            now - Duration::hours(2),
        )
        .await;
    fix.add_build(
        due,
        version_id,
        1,
        "stop",
        "initiator",
        Some(now - Duration::minutes(90)),
        false,
        None,
    )
    .await;

    // next_start_at is due but no cron is stored: never eligible.
    let uncroned = fix
        .add_workspace(
            "uncroned",
            template_id,
            None,
            Some(now - Duration::minutes(1)),
            now - Duration::hours(2),
        )
        .await;
    fix.add_build(
        uncroned,
        version_id,
        1,
        "stop",
        "initiator",
        Some(now - Duration::minutes(90)),
        false,
        None,
    )
    .await;

    // Cron stored but next_start_at not yet computed: skipped (the cron
    // recompute is a separate lane; see HANDOFFS).
    let uncomputed = fix
        .add_workspace("uncomputed", template_id, Some("0 9 * * *"), None, now)
        .await;
    fix.add_build(
        uncomputed,
        version_id,
        1,
        "stop",
        "initiator",
        Some(now - Duration::minutes(90)),
        false,
        None,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("sweep");
    assert_eq!(report.acted, 1);
    assert_eq!(report.actions, vec!["autostart"]);

    let builds = fix.build_rows(due).await;
    assert_eq!(builds.len(), 2);
    assert_eq!(builds[1].1, "start");
    assert_eq!(builds[1].2, "autostart");
    assert_eq!(builds[1].3, "automation");
    assert_eq!(fix.build_rows(uncroned).await.len(), 1);
    assert_eq!(fix.build_rows(uncomputed).await.len(), 1);
    fix.finish().await;
}

/// Dormancy chain: warn inside the lead window (once, deduped via the audit
/// trail), mark dormant at the cutoff (nulling `next_start_at`, seeding
/// `deleting_at = dormant_at + autodelete window`, stop build with reason
/// `dormancy`), then the `autodelete` delete build once `deleting_at`
/// passes. One shared workspace walks the whole timeline.
#[tokio::test]
async fn warn_dormant_then_dormant_then_autodelete() {
    let Some(fix) = Fix::start("sched-dormancy").await else {
        return;
    };
    let hour = 3_600_000_i64;
    let (template_id, version_id) = fix.add_template("dormancy-tpl", hour, hour, 0).await;
    let t0 = base();
    let ws = fix
        .add_workspace(
            "idle",
            template_id,
            Some("0 9 * * *"),
            Some(t0 + Duration::days(1)),
            t0 - Duration::minutes(50),
        )
        .await;
    // Started with no TTL deadline so autostop never competes.
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(t0 - Duration::hours(6)),
        false,
        None,
    )
    .await;

    let scheduler = fix.scheduler(Some(StdDuration::from_mins(15)));

    // 50 minutes idle: inside the 45..60 warning window, twice.
    let report = scheduler.sweep_once(t0, 10).await.expect("warn sweep");
    assert_eq!(report.acted, 1);
    assert_eq!(report.actions, vec!["warn-dormant"]);
    assert_eq!(fix.build_rows(ws).await.len(), 1, "warnings never build");
    let report = scheduler
        .sweep_once(t0 + Duration::minutes(1), 10)
        .await
        .expect("warn sweep 2");
    assert_eq!(report.superseded, 1, "warning dedupes per idle episode");
    assert_eq!(fix.audit_kind_count(ws, "dormancy_warning").await, 1);

    // 65 minutes idle: dormant.
    let t2 = t0 + Duration::minutes(15);
    let report = scheduler.sweep_once(t2, 10).await.expect("dormant sweep");
    assert_eq!(report.actions, vec!["dormant"]);
    let row = fix.workspace_row(ws).await;
    let dormant_at: DateTime<Utc> = row.try_get("dormant_at").expect("dormant_at");
    assert_eq!(dormant_at, t2);
    let deleting_at: DateTime<Utc> = row.try_get("deleting_at").expect("deleting_at");
    assert_eq!(deleting_at, t2 + Duration::hours(1));
    let next_start: Option<DateTime<Utc>> = row.try_get("next_start_at").expect("next_start");
    assert_eq!(next_start, None, "dormancy nulls next_start_at");
    let builds = fix.build_rows(ws).await;
    assert_eq!(builds.len(), 2);
    assert_eq!(
        (builds[1].1.as_str(), builds[1].2.as_str()),
        ("stop", "dormancy")
    );
    assert_eq!(fix.audit_kind_count(ws, "dormancy").await, 1);

    // dormant_at + 1h + a minute: autodelete. First terminalize the
    // dormancy stop job the way the projector lane will (completed_at);
    // without that the active guard makes the delete arm a no-op, which is
    // covered by active_build_blocks_scheduled_enqueue below.
    sqlx::query(
        "UPDATE provisioner_jobs
         SET started_at = $2, completed_at = $3
         WHERE id = (SELECT job_id FROM workspace_builds
                     WHERE workspace_id = $1 AND build_number = 2)",
    )
    .bind(ws)
    .bind(t2)
    .bind(t2 + Duration::minutes(2))
    .execute(&fix.pool)
    .await
    .expect("terminalize dormancy stop");
    let t3 = t2 + Duration::hours(1) + Duration::minutes(1);
    let outcome = scheduler.process_one(ws, t3).await.expect("process delete");
    assert_eq!(outcome, SweepOutcome::Acted(ScheduledAction::Delete));
    let builds = fix.build_rows(ws).await;
    assert_eq!(builds.len(), 3, "one delete build appended");
    assert_eq!(
        (
            builds[2].1.as_str(),
            builds[2].2.as_str(),
            builds[2].3.as_str()
        ),
        ("delete", "autodelete", "automation")
    );
    let row = fix.workspace_row(ws).await;
    let deleting_at: DateTime<Utc> = row.try_get("deleting_at").expect("deleting_at");
    assert_eq!(
        deleting_at,
        t2 + Duration::hours(1),
        "dormancy-time value stands"
    );

    // The delete job is now active: a repeat tick stacks nothing.
    let outcome = scheduler
        .process_one(ws, t3 + Duration::minutes(1))
        .await
        .expect("process again");
    assert_eq!(outcome, SweepOutcome::NoAction);
    assert_eq!(fix.build_rows(ws).await.len(), 3);
    fix.finish().await;
}

/// The delete arm end-to-end with the dormancy stop already terminalized:
/// a dormant workspace whose `deleting_at` passed gets exactly one
/// `autodelete` delete build; the failed-delete 24h backoff is rules-level
/// and covered by the unit matrix.
#[tokio::test]
async fn autodelete_after_deleting_at_expires() {
    let Some(fix) = Fix::start("sched-autodelete").await else {
        return;
    };
    let hour = 3_600_000_i64;
    let (template_id, version_id) = fix.add_template("delete-tpl", hour, hour, 0).await;
    let now = base();
    let ws = fix
        .add_workspace("doomed", template_id, None, None, now - Duration::hours(3))
        .await;
    sqlx::query("UPDATE workspaces SET dormant_at = $2, deleting_at = $3 WHERE id = $1")
        .bind(ws)
        .bind(now - Duration::hours(3))
        .bind(now - Duration::minutes(1))
        .execute(&fix.pool)
        .await
        .expect("mark dormant");
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::hours(10)),
        false,
        None,
    )
    .await;
    fix.add_build(
        ws,
        version_id,
        2,
        "stop",
        "dormancy",
        Some(now - Duration::hours(3)),
        false,
        None,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("sweep");
    assert_eq!(report.actions, vec!["autodelete"]);
    let builds = fix.build_rows(ws).await;
    assert_eq!(builds.len(), 3);
    assert_eq!(
        (builds[2].1.as_str(), builds[2].2.as_str()),
        ("delete", "autodelete")
    );
    let row = fix.workspace_row(ws).await;
    let deleting_at: DateTime<Utc> = row.try_get("deleting_at").expect("deleting_at");
    assert_eq!(
        deleting_at,
        now - Duration::minutes(1),
        "dormancy-time value stands"
    );
    fix.finish().await;
}

/// Failure cleanup: a start that failed longer than `failure_ttl_ms` ago
/// is cleaned up with a `failed_stop` stop build.
#[tokio::test]
async fn failure_cleanup_stops_after_ttl() {
    let Some(fix) = Fix::start("sched-failure").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("failure-tpl", 0, 0, 3_600_000).await;
    let now = base();
    let ws = fix
        .add_workspace("broken", template_id, None, None, now)
        .await;
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(121)),
        true,
        None,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("sweep");
    assert_eq!(report.actions, vec!["stop-failed-cleanup"]);
    let builds = fix.build_rows(ws).await;
    assert_eq!(builds.len(), 2);
    assert_eq!(
        (builds[1].1.as_str(), builds[1].2.as_str()),
        ("stop", "failed_stop")
    );
    fix.finish().await;
}

/// The active-build guard as a *no-op*: `process_one` on a workspace whose
/// latest job is still running (the window where the API would answer 409)
/// never enqueues, and the row is untouched.
#[tokio::test]
async fn active_build_blocks_scheduled_enqueue() {
    let Some(fix) = Fix::start("sched-active").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("active-tpl", 0, 0, 0).await;
    let now = base();
    let ws = fix
        .add_workspace("busy", template_id, None, None, now)
        .await;
    // build 1 start succeeded, deadline past; build 2 stop still pending
    // (someone manual-stopped it this exact minute).
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::hours(2)),
        false,
        Some(now - Duration::minutes(5)),
    )
    .await;
    fix.add_build(ws, version_id, 2, "stop", "dashboard", None, false, None)
        .await;

    let scheduler = fix.scheduler(None);
    let outcome = scheduler.process_one(ws, now).await.expect("process");
    assert_eq!(outcome, SweepOutcome::NoAction);
    assert_eq!(fix.build_rows(ws).await.len(), 2);
    fix.finish().await;
}

/// Two replicas sweeping the same due workspace concurrently must append
/// exactly one stop build (advisory lock + row-lock re-plan; spec 05
/// "multiple servers do not double-build").
#[tokio::test]
async fn concurrent_sweeps_execute_the_action_once() {
    let Some(fix) = Fix::start("sched-concurrent").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("race-tpl", 0, 0, 0).await;
    let now = base();
    let ws = fix
        .add_workspace("raided", template_id, None, None, now)
        .await;
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        Some(now - Duration::minutes(1)),
    )
    .await;

    let replica_a = fix.scheduler(None);
    let replica_b = fix.scheduler(None);
    let (report_a, report_b) =
        tokio::join!(replica_a.sweep_once(now, 10), replica_b.sweep_once(now, 10),);
    let report_a = report_a.expect("sweep a");
    let report_b = report_b.expect("sweep b");
    assert_eq!(
        report_a.acted + report_b.acted,
        1,
        "exactly one replica acts: {report_a:?} / {report_b:?}"
    );
    assert_eq!(fix.build_rows(ws).await.len(), 2, "exactly one stop build");
    fix.finish().await;
}

/// Manual-start interplay: starting a dormant workspace (S2's path clears
/// `dormant_at` atomically with the start build) leaves the stale
/// `deleting_at` behind but must trigger neither autodelete (not dormant
/// anymore) nor autostart (latest transition is now `start`).
#[tokio::test]
async fn manual_start_clearing_dormancy_suppresses_schedule_actions() {
    let Some(fix) = Fix::start("sched-manual-start").await else {
        return;
    };
    let hour = 3_600_000_i64;
    let (template_id, version_id) = fix.add_template("revive-tpl", hour, hour, 0).await;
    let now = base();
    let ws = fix
        .add_workspace(
            "revived",
            template_id,
            Some("0 9 * * *"),
            Some(now - Duration::minutes(1)),
            now - Duration::hours(3),
        )
        .await;
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::hours(12)),
        false,
        None,
    )
    .await;
    fix.add_build(
        ws,
        version_id,
        2,
        "stop",
        "dormancy",
        Some(now - Duration::hours(3)),
        false,
        None,
    )
    .await;
    // The state a dormancy sweep leaves behind (dormant + deleting_at set).
    sqlx::query("UPDATE workspaces SET dormant_at = $2, deleting_at = $3 WHERE id = $1")
        .bind(ws)
        .bind(now - Duration::hours(3))
        .bind(now - Duration::minutes(1))
        .execute(&fix.pool)
        .await
        .expect("mark dormant");

    // The S2 manual-start path, in one transaction: mark_workspace_started_tx
    // (dormant_at = NULL, last_used_at = now) plus the succeeded start build.
    let mut tx = fix.pool.begin().await.expect("begin manual start");
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              started_at, completed_at)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb, $4, $5)",
    )
    .bind(job_id)
    .bind(fix.organization_id)
    .bind(fix.user_id)
    .bind(now - Duration::minutes(10) - Duration::minutes(1))
    .bind(now - Duration::minutes(10))
    .execute(&mut *tx)
    .await
    .expect("seed manual job");
    let sql = "INSERT INTO workspace_builds
                   (id, workspace_id, template_version_id, build_number, transition,
                    initiator_id, reason, job_id)
               VALUES ($1, $2, $3, 3, 'start'::workspace_transition, $4,
                       'dashboard'::build_reason, $5)"
        .to_owned();
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(Uuid::now_v7())
        .bind(ws)
        .bind(version_id)
        .bind(fix.user_id)
        .bind(job_id)
        .execute(&mut *tx)
        .await
        .expect("seed manual build");
    sqlx::query(
        "UPDATE workspaces SET dormant_at = NULL, last_used_at = now(), updated_at = now()
         WHERE id = $1",
    )
    .bind(ws)
    .execute(&mut *tx)
    .await
    .expect("clear dormancy");
    tx.commit().await.expect("commit manual start");

    // Manual start cleared dormancy but left the stale deleting_at behind
    // (mark_workspace_started_tx does not touch it)...
    let row = fix.workspace_row(ws).await;
    assert!(
        row.try_get::<Option<DateTime<Utc>>, _>("dormant_at")
            .expect("dormant_at")
            .is_none(),
        "the start path clears dormant_at"
    );
    assert!(
        row.try_get::<Option<DateTime<Utc>>, _>("deleting_at")
            .expect("deleting_at")
            .is_some(),
        "deleting_at survives; the scheduler must key off dormancy, not it"
    );

    let scheduler = fix.scheduler(None);
    let outcome = scheduler.process_one(ws, now).await.expect("process");
    assert_eq!(
        outcome,
        SweepOutcome::NoAction,
        "no autodelete (dormancy cleared) and no autostart (latest is start)"
    );
    assert_eq!(fix.build_rows(ws).await.len(), 3);
    fix.finish().await;
}
