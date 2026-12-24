//! Focused usage-rollup insertion and idempotency coverage.

use chrono::{DateTime, Duration, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::scheduler::Rollup;
use sqlx::PgPool;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    db: FreshDb,
    pool: PgPool,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            return None;
        };
        let db = pg.fresh_db(tag).await.expect("fresh database");
        let pool = db.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("bundled migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("apply migrations");
        Some(Self { _pg: pg, db, pool })
    }

    async fn workspace(&self, name: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        id
    }

    async fn ping(&self, workspace: Uuid, at: DateTime<Utc>) {
        sqlx::query("INSERT INTO workspace_usage_pings (workspace_id, pinged_at) VALUES ($1, $2)")
            .bind(workspace)
            .bind(at)
            .execute(&self.pool)
            .await
            .expect("seed ping");
    }

    async fn totals(&self) -> (i64, i64) {
        sqlx::query_as(
            "SELECT COALESCE(sum(active_ms), 0)::bigint, \
                    COALESCE(sum(ping_count), 0)::bigint FROM usage_rollups",
        )
        .fetch_one(&self.pool)
        .await
        .expect("rollup totals")
    }

    async fn finish(self) {
        self.pool.close().await;
        self.db.destroy().await.expect("destroy database");
    }
}

#[tokio::test]
async fn rollup_inserts_windowed_rows_and_repeat_ticks_do_not_double_count() {
    let Some(fixture) = Fixture::start("insights_rollup").await else {
        return;
    };
    let recent_workspace = fixture.workspace("recent").await;
    let old_workspace = fixture.workspace("old").await;
    let now = Utc::now();
    let now = DateTime::from_timestamp(now.timestamp() - now.timestamp().rem_euclid(60), 0)
        .expect("minute truncation");
    fixture.ping(old_workspace, now - Duration::days(3)).await;
    fixture
        .ping(recent_workspace, now - Duration::hours(2))
        .await;
    fixture
        .ping(
            recent_workspace,
            now - Duration::hours(2) + Duration::minutes(1),
        )
        .await;

    let rollup = Rollup::new(fixture.pool.clone());
    let first = rollup.rollup_once().await.expect("first rollup");
    assert!(matches!(
        first,
        libredev_server::scheduler::RollupOutcome::Ran { .. }
    ));
    assert_eq!(fixture.totals().await, (60_000, 2));
    let old_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM usage_rollups WHERE workspace_id = $1")
            .bind(old_workspace)
            .fetch_one(&fixture.pool)
            .await
            .expect("old workspace rollup count");
    assert_eq!(
        old_rows, 0,
        "pings outside the first window are not inserted"
    );

    // A late ping in the same day extends the existing daily row rather than
    // creating a duplicate primary key. Move the fixture watermark just before
    // that ping to avoid a wall-clock sleep while preserving the window rule.
    let late_ping = now - Duration::hours(2) + Duration::minutes(2);
    fixture.ping(recent_workspace, late_ping).await;
    sqlx::query("UPDATE settings SET value = $1 WHERE key = $2")
        .bind((late_ping - Duration::microseconds(1)).to_rfc3339())
        .bind(libredev_server::scheduler::rollup::WATERMARK_SETTING_KEY)
        .execute(&fixture.pool)
        .await
        .expect("set late-ping watermark");
    rollup.rollup_once().await.expect("late ping rollup");
    assert_eq!(fixture.totals().await, (120_000, 3));

    // Repeating a tick with no new pings must not add the same rows again.
    rollup.rollup_once().await.expect("repeat rollup");
    assert_eq!(fixture.totals().await, (120_000, 3));

    fixture.finish().await;
}
