//! Isolated schema coverage for the build timing stage migration.

use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use uuid::Uuid;

#[tokio::test]
async fn timing_migration_allows_provisioner_defined_stages() {
    let migrations = bundled_migrations().expect("load bundled migrations");
    let selected = migrations
        .into_iter()
        .filter(|migration| {
            matches!(
                migration.version.as_str(),
                "0001_baseline_core" | "0038_build_timings"
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        selected.len(),
        2,
        "baseline and timing migration are present"
    );

    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg
        .fresh_db("build_timings_migration")
        .await
        .expect("fresh db");
    let pool = fresh.pool().await.expect("connect");
    let outcome = migrate(&pool, &selected, MigrateDirection::Up)
        .await
        .expect("apply baseline and timing migrations");
    assert_eq!(outcome.applied.len(), 2);

    // The baseline CHECK rejected this Terraform bridge stage. The timing
    // migration deliberately leaves stage as provisioner-defined text.
    sqlx::query(
        "INSERT INTO provisioner_job_timings
             (job_id, stage, started_at, ended_at)
         VALUES ($1, 'show', now(), now())",
    )
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .expect("show stage is accepted");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM provisioner_job_timings")
        .fetch_one(&pool)
        .await
        .expect("timing count");
    assert_eq!(count, 1);

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}
