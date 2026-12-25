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

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, DurationRound, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::scheduler::rules::{StopReason, WorkspaceScheduleRow};
use libredev_server::scheduler::runner::StartOutcome;
use libredev_server::scheduler::{
    DbWorkspaceActions, ScheduledAction, Scheduler, SweepOutcome, WorkspaceActions,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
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

fn action_count(actions: &[&'static str], label: &str) -> usize {
    actions.iter().filter(|action| **action == label).count()
}

/// Ordered IDs with distinct advisory-lock prefixes (the runner keys locks by
/// the first eight UUID bytes), unlike small integer UUIDs that all share zero.
fn ordered_workspace_id(index: u128) -> Uuid {
    Uuid::from_u128(index << 64)
}

/// Stop-only action hook used to measure execution concurrency and to commit
/// a row update from inside a later keyset page. All fixtures expect autostop;
/// any other planned action is a test-setup error.
struct HookActions {
    active: AtomicUsize,
    max_active: AtomicUsize,
    calls: AtomicUsize,
    first_ten: Option<tokio::sync::Barrier>,
    unlock_on_stop: Option<(Uuid, Uuid)>,
}

impl HookActions {
    fn concurrency() -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            first_ten: Some(tokio::sync::Barrier::new(10)),
            unlock_on_stop: None,
        }
    }

    fn unlock_during_stop(trigger_id: Uuid, unlock_id: Uuid) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            first_ten: None,
            unlock_on_stop: Some((trigger_id, unlock_id)),
        }
    }
}

#[async_trait::async_trait]
impl WorkspaceActions for HookActions {
    async fn stop(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        row: &WorkspaceScheduleRow,
        _reason: StopReason,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(active, Ordering::SeqCst);
        if let Some(barrier) = &self.first_ten
            && call <= 10
        {
            // The first page must actually execute ten actions concurrently;
            // the timeout around the sweep turns a serial regression into a
            // failed test rather than a hung suite.
            barrier.wait().await;
        }

        let mut acted = false;
        if let Some((trigger_id, unlock_id)) = self.unlock_on_stop
            && row.id == trigger_id
        {
            sqlx::query("UPDATE workspaces SET lock_autostop = false WHERE id = $1")
                .bind(unlock_id)
                .execute(&mut **tx)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source(
                        "unlock keyset fixture",
                        Box::new(error),
                    )
                })?;
            acted = true;
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(acted)
    }

    async fn start(
        &self,
        _tx: &mut Transaction<'_, Postgres>,
        _row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<StartOutcome, libredev_common::Error> {
        panic!("hook fixture only expects stop actions")
    }

    async fn mark_dormant(
        &self,
        _tx: &mut Transaction<'_, Postgres>,
        _row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        panic!("hook fixture only expects stop actions")
    }

    async fn warn_dormant(
        &self,
        _tx: &mut Transaction<'_, Postgres>,
        _row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        panic!("hook fixture only expects stop actions")
    }

    async fn warn_autostop(
        &self,
        _tx: &mut Transaction<'_, Postgres>,
        _row: &WorkspaceScheduleRow,
        _deadline: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        panic!("hook fixture only expects stop actions")
    }

    async fn delete(
        &self,
        _tx: &mut Transaction<'_, Postgres>,
        _row: &WorkspaceScheduleRow,
        _now: DateTime<Utc>,
    ) -> Result<bool, libredev_common::Error> {
        panic!("hook fixture only expects stop actions")
    }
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

    /// Add another template version, optionally leaving its import pending.
    async fn add_version(&self, template_id: Uuid, name: &str, import_ready: bool) -> Uuid {
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        let completed_at = import_ready.then(Utc::now);
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{}'::jsonb, $4)",
        )
        .bind(import_job_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(completed_at)
        .execute(&self.pool)
        .await
        .expect("seed additional import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("seed-{version_id}"))
        .bind(self.user_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&self.pool)
        .await
        .expect("seed additional source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(self.organization_id)
        .bind(name)
        .bind(self.user_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(&self.pool)
        .await
        .expect("seed additional version");
        version_id
    }

    async fn activate_version(&self, template_id: Uuid, version_id: Uuid) {
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(template_id)
            .bind(version_id)
            .execute(&self.pool)
            .await
            .expect("activate template version");
    }

    async fn set_update_policy(&self, workspace_id: Uuid, policy: &str) {
        sqlx::query(
            "UPDATE workspaces SET update_policy = $2::workspace_update_policy WHERE id = $1",
        )
        .bind(workspace_id)
        .bind(policy)
        .execute(&self.pool)
        .await
        .expect("set workspace update policy");
    }

    async fn set_lock_updates(&self, workspace_id: Uuid, locked: bool) {
        sqlx::query("UPDATE workspaces SET lock_updates = $2 WHERE id = $1")
            .bind(workspace_id)
            .bind(locked)
            .execute(&self.pool)
            .await
            .expect("set workspace update lock");
    }

    /// Seed a succeeded start followed by a succeeded stop, making an
    /// autostart due at `now` on the workspace's current version pin.
    async fn add_stopped_workspace(
        &self,
        name: &str,
        template_id: Uuid,
        version_id: Uuid,
        now: DateTime<Utc>,
    ) -> Uuid {
        let workspace_id = self
            .add_workspace(name, template_id, Some("0 9 * * *"), Some(now), now)
            .await;
        self.add_build(
            workspace_id,
            version_id,
            1,
            "start",
            "initiator",
            Some(now - Duration::minutes(2)),
            false,
            None,
        )
        .await;
        self.add_build(
            workspace_id,
            version_id,
            2,
            "stop",
            "initiator",
            Some(now - Duration::minutes(1)),
            false,
            None,
        )
        .await;
        workspace_id
    }

    async fn latest_build_version(&self, workspace_id: Uuid) -> Uuid {
        sqlx::query_scalar(
            "SELECT template_version_id FROM workspace_builds
             WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("latest build version")
    }

    /// Run one due autostart with a second version available. The returned
    /// ids let each policy test assert the exact version selected by the
    /// shared manual/scheduled resolver.
    async fn run_autostart_policy_case(
        &self,
        name: &str,
        policy: &str,
        locked: bool,
        activate_second: bool,
        second_import_ready: bool,
    ) -> (Uuid, Uuid, Uuid) {
        let (template_id, first_version) = self.add_template(name, 0, 0, 0).await;
        let second_version = self
            .add_version(template_id, "v2", second_import_ready)
            .await;
        if activate_second {
            self.activate_version(template_id, second_version).await;
        }
        let now = base();
        let workspace_id = self
            .add_stopped_workspace(name, template_id, first_version, now)
            .await;
        self.set_update_policy(workspace_id, policy).await;
        self.set_lock_updates(workspace_id, locked).await;
        let outcome = self
            .scheduler(None)
            .process_one(workspace_id, now)
            .await
            .expect("scheduled autostart");
        assert_eq!(outcome, SweepOutcome::Acted(ScheduledAction::Start));
        (workspace_id, first_version, second_version)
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
        self.add_workspace_with_id(
            Uuid::now_v7(),
            name,
            template_id,
            autostart_cron,
            next_start_at,
            last_used_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_workspace_with_id(
        &self,
        workspace_id: Uuid,
        name: &str,
        template_id: Uuid,
        autostart_cron: Option<&str>,
        next_start_at: Option<DateTime<Utc>>,
        last_used_at: DateTime<Utc>,
    ) -> Uuid {
        self.add_workspace_owned_by(
            workspace_id,
            self.user_id,
            name,
            template_id,
            autostart_cron,
            next_start_at,
            last_used_at,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn add_workspace_owned_by(
        &self,
        workspace_id: Uuid,
        owner_id: Uuid,
        name: &str,
        template_id: Uuid,
        autostart_cron: Option<&str>,
        next_start_at: Option<DateTime<Utc>>,
        last_used_at: DateTime<Utc>,
    ) -> Uuid {
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name,
                  autostart_cron, next_start_at, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(owner_id)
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

    async fn set_autostop_lock(&self, workspace_id: Uuid, locked: bool) {
        sqlx::query("UPDATE workspaces SET lock_autostop = $2 WHERE id = $1")
            .bind(workspace_id)
            .bind(locked)
            .execute(&self.pool)
            .await
            .expect("set autostop lock");
    }

    async fn add_due_autostop_with_id(
        &self,
        workspace_id: Uuid,
        name: &str,
        template_id: Uuid,
        version_id: Uuid,
        now: DateTime<Utc>,
        locked: bool,
    ) -> Uuid {
        self.add_workspace_with_id(workspace_id, name, template_id, None, None, now)
            .await;
        self.add_build(
            workspace_id,
            version_id,
            1,
            "start",
            "initiator",
            Some(now - Duration::minutes(30)),
            false,
            Some(now - Duration::minutes(1)),
        )
        .await;
        self.set_autostop_lock(workspace_id, locked).await;
        workspace_id
    }

    async fn add_due_autostart_with_id(
        &self,
        workspace_id: Uuid,
        name: &str,
        template_id: Uuid,
        version_id: Uuid,
        now: DateTime<Utc>,
    ) -> Uuid {
        self.add_workspace_with_id(
            workspace_id,
            name,
            template_id,
            Some("0 9 * * *"),
            Some(now),
            now,
        )
        .await;
        self.add_build(
            workspace_id,
            version_id,
            1,
            "stop",
            "initiator",
            Some(now - Duration::minutes(1)),
            false,
            None,
        )
        .await;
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

    /// Set the template's autostop reminder lead (`templates.autostop_warn_ms`).
    async fn set_autostop_warn(&self, template_id: Uuid, ms: i64) {
        sqlx::query("UPDATE templates SET autostop_warn_ms = $2 WHERE id = $1")
            .bind(template_id)
            .bind(ms)
            .execute(&self.pool)
            .await
            .expect("set autostop lead");
    }

    /// Inbox rows of one kind for `user_id` (the kind is stored in
    /// `inbox_notifications.template_name`).
    async fn inbox_count(&self, user_id: Uuid, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM inbox_notifications
             WHERE user_id = $1 AND template_name = $2",
        )
        .bind(user_id)
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .expect("inbox count")
    }

    /// The `notified_autostop_deadline` ledger stamp on the latest build.
    async fn autostop_notified(&self, workspace_id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar(
            "SELECT notified_autostop_deadline FROM workspace_builds
             WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("reminder ledger")
    }

    /// Move the latest build's deadline (owner activity / TTL extension).
    async fn bump_deadline(&self, workspace_id: Uuid, deadline: DateTime<Utc>) {
        sqlx::query(
            "UPDATE workspace_builds SET deadline_at = $2
             WHERE id = (SELECT id FROM workspace_builds
                         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1)",
        )
        .bind(workspace_id)
        .bind(deadline)
        .execute(&self.pool)
        .await
        .expect("bump deadline");
    }

    /// Opt the user out of one notification kind.
    async fn disable_preference(&self, user_id: Uuid, kind: &str) {
        sqlx::query(
            "INSERT INTO notification_preferences (user_id, template_id, level, disabled)
             SELECT $1, id, 'all', true FROM notification_templates WHERE name = $2",
        )
        .bind(user_id)
        .bind(kind)
        .execute(&self.pool)
        .await
        .expect("disable preference");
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
/// (`autostart` reason). Without a cron the workspace never moves; a missing
/// cursor is initialized strictly in the future rather than firing immediately.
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

    // Cron stored but next_start_at not yet computed: the sweep initializes
    // the cursor, but does not treat maintenance as a due start.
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
    let advanced: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_start_at FROM workspaces WHERE id = $1")
            .bind(due)
            .fetch_one(&fix.pool)
            .await
            .expect("advanced cursor");
    assert!(
        advanced.is_some_and(|next| next > now),
        "a fired cursor advances instead of firing again after the next stop"
    );
    assert_eq!(fix.build_rows(uncroned).await.len(), 1);
    assert_eq!(fix.build_rows(uncomputed).await.len(), 1);
    let recomputed: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_start_at FROM workspaces WHERE id = $1")
            .bind(uncomputed)
            .fetch_one(&fix.pool)
            .await
            .expect("recomputed cursor");
    assert!(recomputed.is_some_and(|next| next > now));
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
    assert_eq!(
        fix.inbox_count(fix.user_id, "workspace-dormant-automatic")
            .await,
        1,
        "the sweeper's dormancy notifies the owner once, naming no person"
    );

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

#[tokio::test]
async fn scheduled_autostart_automatic_upgrade_uses_ready_active_version() {
    let Some(fix) = Fix::start("sched-auto-upgrade").await else {
        return;
    };
    let (workspace_id, _first, second) = fix
        .run_autostart_policy_case("automatic", "automatic", false, true, true)
        .await;
    assert_eq!(fix.latest_build_version(workspace_id).await, second);
    assert_eq!(
        fix.inbox_count(fix.user_id, "workspace-auto-upgraded")
            .await,
        1,
        "an automatic upgrade notifies the owner post-commit"
    );
    fix.finish().await;
}

#[tokio::test]
async fn scheduled_autostart_manual_policy_keeps_the_pinned_version() {
    let Some(fix) = Fix::start("sched-manual-pin").await else {
        return;
    };
    let (workspace_id, first, _second) = fix
        .run_autostart_policy_case("manual", "manual", false, true, true)
        .await;
    assert_eq!(fix.latest_build_version(workspace_id).await, first);
    assert_eq!(
        fix.inbox_count(fix.user_id, "workspace-auto-upgraded")
            .await,
        0,
        "a pinned-policy autostart never claims an upgrade"
    );
    fix.finish().await;
}

#[tokio::test]
async fn scheduled_autostart_defers_an_unready_active_import() {
    let Some(fix) = Fix::start("sched-unready-active").await else {
        return;
    };
    let (workspace_id, first, _second) = fix
        .run_autostart_policy_case("unready", "automatic", false, true, false)
        .await;
    assert_eq!(fix.latest_build_version(workspace_id).await, first);
    fix.finish().await;
}

#[tokio::test]
async fn scheduled_autostart_locked_updates_keep_the_pinned_version() {
    let Some(fix) = Fix::start("sched-locked-updates").await else {
        return;
    };
    let (workspace_id, first, _second) = fix
        .run_autostart_policy_case("locked", "automatic", true, true, true)
        .await;
    assert_eq!(fix.latest_build_version(workspace_id).await, first);
    fix.finish().await;
}

#[tokio::test]
async fn scheduled_autostart_allows_a_locked_noop_pin() {
    let Some(fix) = Fix::start("sched-noop-pin").await else {
        return;
    };
    let (workspace_id, first, _second) = fix
        .run_autostart_policy_case("noop", "automatic", true, false, true)
        .await;
    assert_eq!(fix.latest_build_version(workspace_id).await, first);
    fix.finish().await;
}

#[tokio::test]
async fn scheduled_autostart_writes_and_caps_to_quiet_hours_max_deadline() {
    let Some(fix) = Fix::start("sched-quiet-max-deadline").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("quiet-max", 0, 0, 0).await;
    let now = base();
    let workspace_id = fix
        .add_stopped_workspace("quiet-max", template_id, version_id, now)
        .await;
    sqlx::query(
        "UPDATE templates
         SET autostop_requirement_days_of_week = $2,
             autostop_requirement_weeks = $3
         WHERE id = $1",
    )
    .bind(template_id)
    .bind(1_i16)
    .bind(1_i64)
    .execute(&fix.pool)
    .await
    .expect("set required stop day");
    sqlx::query("UPDATE users SET quiet_hours_schedule = $2 WHERE id = $1")
        .bind(fix.user_id)
        .bind("CRON_TZ=UTC 0 0 * * *")
        .execute(&fix.pool)
        .await
        .expect("set user quiet hours");

    let outcome = fix
        .scheduler(None)
        .process_one(workspace_id, now)
        .await
        .expect("scheduled autostart");
    assert_eq!(outcome, SweepOutcome::Acted(ScheduledAction::Start));
    let row = sqlx::query(
        "SELECT deadline_at, max_deadline_at FROM workspace_builds
         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_one(&fix.pool)
    .await
    .expect("latest scheduled build");
    let deadline: Option<DateTime<Utc>> = row.try_get("deadline_at").expect("deadline");
    let maximum: Option<DateTime<Utc>> = row.try_get("max_deadline_at").expect("maximum");
    let maximum = maximum.expect("quiet-hours maximum was written");
    assert!(maximum > now);
    assert!(deadline.is_some_and(|deadline| deadline <= maximum));
    fix.finish().await;
}

/// Autostop reminder end-to-end: inside the template's lead window the sweep
/// delivers exactly one inbox row per deadline value, stamped into the
/// per-build `notified_autostop_deadline` ledger atomically with the inbox
/// write. A re-sweep is silent, an activity bump past the window is silent,
/// and a later bump back into the window re-arms the reminder.
#[tokio::test]
async fn autostop_reminder_fires_once_per_deadline_and_rearms_on_bump() {
    let Some(fix) = Fix::start("sched-reminder").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("reminder-tpl", 0, 0, 0).await;
    fix.set_autostop_warn(template_id, Duration::minutes(15).num_milliseconds())
        .await;
    let now = base();
    let ws = fix
        .add_workspace("remind-me", template_id, None, None, now)
        .await;
    let deadline = now + Duration::minutes(10);
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        Some(deadline),
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("sweep 1");
    assert_eq!(report.actions, vec!["warn-autostop"]);
    assert_eq!(
        fix.autostop_notified(ws).await,
        Some(deadline),
        "the ledger stamps the exact reminded deadline"
    );
    assert_eq!(fix.inbox_count(fix.user_id, "autostop-reminder").await, 1);
    assert_eq!(
        fix.build_rows(ws).await.len(),
        1,
        "a reminder never enqueues a build"
    );

    // Re-sweep the same window: the ledger suppresses a second reminder.
    let report = scheduler
        .sweep_once(now + Duration::minutes(1), 10)
        .await
        .expect("sweep 2");
    assert_eq!(report.acted, 0, "one reminder per deadline value");
    assert_eq!(fix.inbox_count(fix.user_id, "autostop-reminder").await, 1);

    // Activity pushes the deadline out of the window: quiet, and the stop
    // is nowhere near due.
    fix.bump_deadline(ws, now + Duration::minutes(30)).await;
    let report = scheduler
        .sweep_once(now + Duration::minutes(2), 10)
        .await
        .expect("sweep 3");
    assert_eq!(report.acted, 0);
    assert_eq!(fix.inbox_count(fix.user_id, "autostop-reminder").await, 1);

    // The deadline re-enters the window with a new value: the ledger
    // mismatch re-arms the reminder.
    fix.bump_deadline(ws, now + Duration::minutes(12)).await;
    let report = scheduler
        .sweep_once(now + Duration::minutes(3), 10)
        .await
        .expect("sweep 4");
    assert_eq!(report.actions, vec!["warn-autostop"]);
    assert_eq!(fix.inbox_count(fix.user_id, "autostop-reminder").await, 2);
    assert_eq!(
        fix.autostop_notified(ws).await,
        Some(now + Duration::minutes(12)),
        "the ledger follows the new deadline"
    );
    fix.finish().await;
}

/// The preference gate runs before any ledger write: a disabled
/// `autostop-reminder` kind means no inbox row, and the reminder consumes
/// nothing (the claim transaction rolls back the stamp), so re-enabling the
/// preference can still deliver the reminder for the same deadline.
#[tokio::test]
async fn autostop_reminder_gated_by_preference_consumes_nothing() {
    let Some(fix) = Fix::start("sched-reminder-gate").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("gated-tpl", 0, 0, 0).await;
    fix.set_autostop_warn(template_id, Duration::minutes(15).num_milliseconds())
        .await;
    fix.disable_preference(fix.user_id, "autostop-reminder")
        .await;
    let now = base();
    let ws = fix
        .add_workspace("quiet", template_id, None, None, now)
        .await;
    let deadline = now + Duration::minutes(10);
    fix.add_build(
        ws,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        Some(deadline),
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("sweep 1");
    assert_eq!(report.acted, 0);
    assert_eq!(report.superseded, 1, "the gated reminder is a benign no-op");
    assert_eq!(fix.inbox_count(fix.user_id, "autostop-reminder").await, 0);
    assert_eq!(
        fix.autostop_notified(ws).await,
        None,
        "a gated reminder never burns the ledger stamp"
    );

    // Opt back in: the same deadline still gets its one reminder.
    sqlx::query("DELETE FROM notification_preferences WHERE user_id = $1")
        .bind(fix.user_id)
        .execute(&fix.pool)
        .await
        .expect("re-enable preferences");
    let report = scheduler
        .sweep_once(now + Duration::minutes(1), 10)
        .await
        .expect("sweep 2");
    assert_eq!(report.actions, vec!["warn-autostop"]);
    assert_eq!(fix.inbox_count(fix.user_id, "autostop-reminder").await, 1);
    assert_eq!(fix.autostop_notified(ws).await, Some(deadline));
    fix.finish().await;
}

/// Suspension is a candidate-scan fact, not merely a rule-level flag: a running
/// workspace with no deadline and a locked workspace with a future deadline are
/// both discovered and stopped. Failed, dormant, and already-stopped rows stay
/// out of the suspended-owner autostop path.
#[tokio::test]
async fn suspended_owner_candidate_discovery_stops_running_workspaces() {
    let Some(fix) = Fix::start("sched-suspended-owner").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("suspended-tpl", 0, 0, 0).await;
    let now = base();

    let running = fix
        .add_workspace("running", template_id, None, None, now)
        .await;
    fix.add_build(
        running,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        None,
    )
    .await;

    let locked = fix
        .add_workspace("locked", template_id, None, None, now)
        .await;
    fix.add_build(
        locked,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        Some(now + Duration::days(1)),
    )
    .await;
    sqlx::query("UPDATE workspaces SET lock_autostop = true WHERE id = $1")
        .bind(locked)
        .execute(&fix.pool)
        .await
        .expect("lock autostop");

    let failed = fix
        .add_workspace("failed", template_id, None, None, now)
        .await;
    fix.add_build(
        failed,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        true,
        None,
    )
    .await;

    let dormant = fix
        .add_workspace("dormant", template_id, None, None, now)
        .await;
    fix.add_build(
        dormant,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        None,
    )
    .await;
    sqlx::query("UPDATE workspaces SET dormant_at = $2 WHERE id = $1")
        .bind(dormant)
        .bind(now)
        .execute(&fix.pool)
        .await
        .expect("mark dormant");

    let stopped = fix
        .add_workspace("stopped", template_id, None, None, now)
        .await;
    fix.add_build(
        stopped,
        version_id,
        1,
        "stop",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        None,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let active_report = scheduler.sweep_once(now, 10).await.expect("active sweep");
    assert_eq!(active_report.considered, 0, "no active-owner candidate");
    assert_eq!(active_report.acted, 0);

    sqlx::query("UPDATE users SET status = 'suspended' WHERE id = $1")
        .bind(fix.user_id)
        .execute(&fix.pool)
        .await
        .expect("suspend owner");
    let report = scheduler.sweep_once(now, 10).await.expect("suspended sweep");
    assert_eq!(report.considered, 2, "only the two running starts are candidates");
    assert_eq!(report.acted, 2);
    assert_eq!(report.actions, vec!["stop-autostop", "stop-autostop"]);
    let running_rows = fix.build_rows(running).await;
    let locked_rows = fix.build_rows(locked).await;
    assert_eq!(running_rows.len(), 2);
    assert_eq!(locked_rows.len(), 2);
    assert_eq!(fix.build_rows(failed).await.len(), 1);
    assert_eq!(fix.build_rows(dormant).await.len(), 1);
    assert_eq!(fix.build_rows(stopped).await.len(), 1);
    assert_eq!(running_rows[1].2.as_str(), "autostop");
    assert_eq!(locked_rows[1].2.as_str(), "autostop");
    fix.finish().await;
}

/// Initial scheduled starts use the shared crossing calculation. A workspace
/// TTL wins when user autostop is allowed; when it is disallowed, the template
/// default wins even if a workspace override is present.
#[tokio::test]
async fn initial_start_deadline_crossing_uses_effective_ttl() {
    let Some(fix) = Fix::start("sched-initial-autostart-ttl").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("initial-ttl-tpl", 0, 0, 0).await;
    let now = base();
    sqlx::query("UPDATE templates SET default_ttl_ms = $2 WHERE id = $1")
        .bind(template_id)
        .bind(Duration::hours(48).num_milliseconds())
        .execute(&fix.pool)
        .await
        .expect("set template TTL");

    let workspace_override = fix
        .add_stopped_workspace("workspace-ttl", template_id, version_id, now)
        .await;
    sqlx::query("UPDATE workspaces SET auto_stop_ttl_ms = $2 WHERE id = $1")
        .bind(workspace_override)
        .bind(Duration::hours(72).num_milliseconds())
        .execute(&fix.pool)
        .await
        .expect("set workspace TTL");
    assert_eq!(
        fix.scheduler(None)
            .process_one(workspace_override, now)
            .await
            .expect("scheduled workspace-TTL start"),
        SweepOutcome::Acted(ScheduledAction::Start)
    );
    let row = sqlx::query(
        "SELECT b.deadline_at, w.next_start_at
         FROM workspace_builds b
         JOIN workspaces w ON w.id = b.workspace_id
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC LIMIT 1",
    )
    .bind(workspace_override)
    .fetch_one(&fix.pool)
    .await
    .expect("workspace-TTL start deadline");
    let next = row
        .try_get::<Option<DateTime<Utc>>, _>("next_start_at")
        .expect("next start")
        .expect("advanced autostart cursor");
    let deadline = row
        .try_get::<Option<DateTime<Utc>>, _>("deadline_at")
        .expect("deadline")
        .expect("initial deadline");
    assert_eq!(deadline, next + Duration::hours(72));

    sqlx::query("UPDATE templates SET allow_user_autostop = false WHERE id = $1")
        .bind(template_id)
        .execute(&fix.pool)
        .await
        .expect("disallow user autostop");
    let template_default = fix
        .add_stopped_workspace("template-ttl", template_id, version_id, now)
        .await;
    sqlx::query("UPDATE workspaces SET auto_stop_ttl_ms = $2 WHERE id = $1")
        .bind(template_default)
        .bind(Duration::hours(72).num_milliseconds())
        .execute(&fix.pool)
        .await
        .expect("set ignored workspace TTL");
    assert_eq!(
        fix.scheduler(None)
            .process_one(template_default, now)
            .await
            .expect("scheduled template-TTL start"),
        SweepOutcome::Acted(ScheduledAction::Start)
    );
    let row = sqlx::query(
        "SELECT b.deadline_at, w.next_start_at
         FROM workspace_builds b
         JOIN workspaces w ON w.id = b.workspace_id
         WHERE b.workspace_id = $1
         ORDER BY b.build_number DESC LIMIT 1",
    )
    .bind(template_default)
    .fetch_one(&fix.pool)
    .await
    .expect("template-TTL start deadline");
    let next = row
        .try_get::<Option<DateTime<Utc>>, _>("next_start_at")
        .expect("next start")
        .expect("advanced autostart cursor");
    let deadline = row
        .try_get::<Option<DateTime<Utc>>, _>("deadline_at")
        .expect("deadline")
        .expect("initial deadline");
    assert_eq!(deadline, next + Duration::hours(48));
    fix.finish().await;
}

/// More persistent no-op rows than one page must not hide later due work.
/// Locked ordinary autostops intentionally remain candidates for locked
/// re-planning, making them stable lower-UUID blockers across both sweeps.
#[tokio::test]
async fn keyset_drain_prevents_persistent_noops_from_starving_due_work() {
    let Some(fix) = Fix::start("sched-keyset-starvation").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("keyset-starvation", 0, 0, 0).await;
    let now = base();
    let mut locked = Vec::new();
    for index in 1_u128..=12 {
        let workspace_id = ordered_workspace_id(index);
        fix.add_due_autostop_with_id(
            workspace_id,
            &format!("locked-{index}"),
            template_id,
            version_id,
            now,
            true,
        )
        .await;
        locked.push(workspace_id);
    }
    let first_stop = ordered_workspace_id(100);
    let first_start = ordered_workspace_id(101);
    fix.add_due_autostop_with_id(
        first_stop,
        "first-due-stop",
        template_id,
        version_id,
        now,
        false,
    )
    .await;
    fix.add_due_autostart_with_id(
        first_start,
        "first-due-start",
        template_id,
        version_id,
        now,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("first drain");
    assert_eq!(report.considered, 14, "every keyset page is drained");
    assert_eq!(report.no_action, 12, "the locked rows remain benign no-ops");
    assert_eq!(report.acted, 2);
    assert_eq!(action_count(&report.actions, "stop-autostop"), 1);
    assert_eq!(action_count(&report.actions, "autostart"), 1);
    assert_eq!(report.failed, 0);
    assert_eq!(fix.build_rows(first_stop).await.len(), 2);
    assert_eq!(fix.build_rows(first_start).await.len(), 2);

    // New work above the persistent blockers must also be found by a later
    // sweep; draining is not a one-tick or one-page exemption.
    let later = now + Duration::minutes(1);
    let second_stop = ordered_workspace_id(102);
    let second_start = ordered_workspace_id(103);
    fix.add_due_autostop_with_id(
        second_stop,
        "second-due-stop",
        template_id,
        version_id,
        later,
        false,
    )
    .await;
    fix.add_due_autostart_with_id(
        second_start,
        "second-due-start",
        template_id,
        version_id,
        later,
    )
    .await;
    let report = scheduler.sweep_once(later, 10).await.expect("second drain");
    assert_eq!(report.considered, 14);
    assert_eq!(report.no_action, 12);
    assert_eq!(report.acted, 2);
    assert_eq!(action_count(&report.actions, "stop-autostop"), 1);
    assert_eq!(action_count(&report.actions, "autostart"), 1);
    assert_eq!(report.failed, 0);

    for workspace_id in locked {
        assert_eq!(
            fix.build_rows(workspace_id).await.len(),
            1,
            "lock_autostop still suppresses an ordinary deadline stop"
        );
    }
    for workspace_id in [first_stop, first_start, second_stop, second_start] {
        assert_eq!(
            fix.build_rows(workspace_id).await.len(),
            2,
            "each due workspace acts exactly once"
        );
    }
    fix.finish().await;
}

/// A suspended owner is a security override even behind a full page of
/// ordinary locked no-ops owned by somebody else.
#[tokio::test]
async fn keyset_drain_preserves_locked_replanning_and_suspension_override() {
    let Some(fix) = Fix::start("sched-keyset-suspended").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("keyset-suspended", 0, 0, 0).await;
    let now = base();
    let mut locked = Vec::new();
    for index in 1_u128..=12 {
        let workspace_id = ordered_workspace_id(index);
        fix.add_due_autostop_with_id(
            workspace_id,
            &format!("active-owner-locked-{index}"),
            template_id,
            version_id,
            now,
            true,
        )
        .await;
        locked.push(workspace_id);
    }

    let suspended_owner = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status)
         VALUES ($1, 'suspended', 'suspended@example.com', 'suspended')",
    )
    .bind(suspended_owner)
    .execute(&fix.pool)
    .await
    .expect("seed suspended owner");
    let suspended = ordered_workspace_id(100);
    fix.add_workspace_owned_by(
        suspended,
        suspended_owner,
        "suspended-locked",
        template_id,
        None,
        None,
        now,
    )
    .await;
    fix.add_build(
        suspended,
        version_id,
        1,
        "start",
        "initiator",
        Some(now - Duration::minutes(30)),
        false,
        None,
    )
    .await;
    fix.set_autostop_lock(suspended, true).await;

    let report = fix
        .scheduler(None)
        .sweep_once(now, 10)
        .await
        .expect("drain suspended candidate");
    assert_eq!(report.considered, 13);
    assert_eq!(report.no_action, 12);
    assert_eq!(report.acted, 1);
    assert_eq!(report.actions, vec!["stop-autostop"]);
    for workspace_id in locked {
        assert_eq!(fix.build_rows(workspace_id).await.len(), 1);
    }
    let builds = fix.build_rows(suspended).await;
    assert_eq!(builds.len(), 2);
    assert_eq!(builds[1].2, "autostop");
    fix.finish().await;
}

/// Dormancy's coarse candidate arm must not select an active latest job only
/// to have plan() no-op. The same row becomes eligible once the job succeeds.
#[tokio::test]
async fn active_job_is_not_a_dormancy_candidate() {
    let Some(fix) = Fix::start("sched-active-dormancy").await else {
        return;
    };
    let hour = 3_600_000_i64;
    let (template_id, version_id) = fix.add_template("active-dormancy", hour, 0, 0).await;
    let now = base();
    let workspace_id = ordered_workspace_id(1);
    fix.add_workspace_with_id(
        workspace_id,
        "active-idle",
        template_id,
        None,
        None,
        now - Duration::hours(2),
    )
    .await;
    fix.add_build(
        workspace_id,
        version_id,
        1,
        "start",
        "initiator",
        None,
        false,
        None,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("active sweep");
    assert_eq!(report.considered, 0);
    assert_eq!(report.acted, 0);
    assert_eq!(fix.build_rows(workspace_id).await.len(), 1);
    let row = fix.workspace_row(workspace_id).await;
    assert_eq!(
        row.try_get::<Option<DateTime<Utc>>, _>("dormant_at")
            .expect("dormant_at"),
        None
    );

    sqlx::query(
        "UPDATE provisioner_jobs SET started_at = $2, completed_at = $3
         WHERE id = (SELECT job_id FROM workspace_builds
                     WHERE workspace_id = $1 AND build_number = 1)",
    )
    .bind(workspace_id)
    .bind(now - Duration::hours(2))
    .bind(now - Duration::minutes(1))
    .execute(&fix.pool)
    .await
    .expect("terminalize active start");
    let report = scheduler.sweep_once(now, 10).await.expect("terminal sweep");
    assert_eq!(report.considered, 1);
    assert_eq!(report.actions, vec!["dormant"]);
    assert_eq!(fix.build_rows(workspace_id).await.len(), 2);
    fix.finish().await;
}

/// The candidate scan and plan() share the 24-hour failed-delete backoff.
/// Exactly 24 hours is retry-eligible; the resulting active delete is not a
/// persistent candidate while plan() would no-op.
#[tokio::test]
async fn autodelete_candidate_honors_failed_delete_backoff() {
    let Some(fix) = Fix::start("sched-delete-backoff").await else {
        return;
    };
    let hour = 3_600_000_i64;
    let (template_id, version_id) = fix.add_template("delete-backoff", hour, hour, 0).await;
    let now = base();
    let workspace_id = ordered_workspace_id(1);
    fix.add_workspace_with_id(
        workspace_id,
        "delete-backoff",
        template_id,
        None,
        None,
        now - Duration::hours(3),
    )
    .await;
    sqlx::query("UPDATE workspaces SET dormant_at = $2, deleting_at = $3 WHERE id = $1")
        .bind(workspace_id)
        .bind(now - Duration::hours(3))
        .bind(now - Duration::minutes(1))
        .execute(&fix.pool)
        .await
        .expect("mark dormant");
    fix.add_build(
        workspace_id,
        version_id,
        1,
        "delete",
        "autodelete",
        Some(now - Duration::hours(23)),
        true,
        None,
    )
    .await;

    let scheduler = fix.scheduler(None);
    let report = scheduler.sweep_once(now, 10).await.expect("backoff sweep");
    assert_eq!(report.considered, 0, "23-hour-old failure is not a candidate");
    assert_eq!(report.acted, 0);
    assert_eq!(fix.build_rows(workspace_id).await.len(), 1);

    sqlx::query(
        "UPDATE provisioner_jobs SET started_at = $2, completed_at = $3
         WHERE id = (SELECT job_id FROM workspace_builds
                     WHERE workspace_id = $1 AND build_number = 1)",
    )
    .bind(workspace_id)
    .bind(now - Duration::hours(24) - Duration::minutes(1))
    .bind(now - Duration::hours(24))
    .execute(&fix.pool)
    .await
    .expect("age failed delete to retry boundary");
    let report = scheduler.sweep_once(now, 10).await.expect("retry sweep");
    assert_eq!(report.considered, 1);
    assert_eq!(report.actions, vec!["autodelete"]);
    assert_eq!(fix.build_rows(workspace_id).await.len(), 2);

    let report = scheduler
        .sweep_once(now + Duration::minutes(1), 10)
        .await
        .expect("active delete sweep");
    assert_eq!(report.considered, 0, "active delete is not re-planned as a no-op");
    assert_eq!(fix.build_rows(workspace_id).await.len(), 2);
    fix.finish().await;
}

/// Advancing past the greatest selected ID prevents duplicates even when a
/// later page changes an earlier row. New eligibility behind the cursor is
/// deliberately deferred to, and found by, the next sweep.
#[tokio::test]
async fn keyset_cursor_is_stable_when_a_later_page_updates_an_earlier_row() {
    let Some(fix) = Fix::start("sched-keyset-updates").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("keyset-updates", 0, 0, 0).await;
    let now = base();
    let earlier = ordered_workspace_id(1);
    let trigger = ordered_workspace_id(2);
    fix.add_due_autostop_with_id(
        earlier,
        "initially-locked",
        template_id,
        version_id,
        now,
        true,
    )
    .await;
    fix.add_due_autostop_with_id(
        trigger,
        "unlock-trigger",
        template_id,
        version_id,
        now,
        false,
    )
    .await;

    let actions = Arc::new(HookActions::unlock_during_stop(trigger, earlier));
    let scheduler = Scheduler::new(fix.pool.clone(), actions);
    let report = tokio::time::timeout(
        StdDuration::from_secs(30),
        scheduler.sweep_once(now, 1),
    )
    .await
    .expect("keyset sweep must terminate")
    .expect("keyset sweep");
    assert_eq!(report.considered, 2, "neither ID is selected twice");
    assert_eq!(report.no_action, 1);
    assert_eq!(report.acted, 1, "only the trigger hook acts in this sweep");
    let unlocked: bool = sqlx::query_scalar("SELECT lock_autostop FROM workspaces WHERE id = $1")
        .bind(earlier)
        .fetch_one(&fix.pool)
        .await
        .expect("read updated lock");
    assert!(!unlocked);
    assert_eq!(
        fix.build_rows(earlier).await.len(),
        1,
        "new eligibility behind the cursor waits for the next sweep"
    );
    assert_eq!(fix.build_rows(trigger).await.len(), 1);

    let report = fix
        .scheduler(None)
        .sweep_once(now + Duration::minutes(1), 1)
        .await
        .expect("next sweep");
    assert_eq!(report.considered, 2);
    assert_eq!(report.acted, 2);
    assert_eq!(action_count(&report.actions, "stop-autostop"), 2);
    assert_eq!(fix.build_rows(earlier).await.len(), 2);
    assert_eq!(fix.build_rows(trigger).await.len(), 2);
    fix.finish().await;
}

/// Page draining increases the number of considered rows, not the execution
/// concurrency. The barrier proves ten actions overlap and the high-water
/// mark proves no eleventh action joins them.
#[tokio::test]
async fn keyset_drain_retains_ten_way_execution_concurrency_bound() {
    let Some(fix) = Fix::start("sched-keyset-concurrency").await else {
        return;
    };
    let (template_id, version_id) = fix.add_template("keyset-concurrency", 0, 0, 0).await;
    let now = base();
    for index in 1_u128..=25 {
        fix.add_due_autostop_with_id(
            ordered_workspace_id(index),
            &format!("concurrent-{index}"),
            template_id,
            version_id,
            now,
            false,
        )
        .await;
    }

    let actions = Arc::new(HookActions::concurrency());
    let scheduler = Scheduler::new(fix.pool.clone(), actions.clone());
    let report = tokio::time::timeout(
        StdDuration::from_secs(30),
        scheduler.sweep_once(now, 10),
    )
    .await
    .expect("ten executions must overlap")
    .expect("concurrent drain");
    assert_eq!(report.considered, 25);
    assert_eq!(report.superseded, 25, "the hook rolls every action back");
    assert_eq!(report.acted, 0);
    assert_eq!(report.failed, 0);
    assert_eq!(actions.calls.load(Ordering::SeqCst), 25);
    assert_eq!(actions.max_active.load(Ordering::SeqCst), 10);
    assert_eq!(actions.active.load(Ordering::SeqCst), 0);
    fix.finish().await;
}
