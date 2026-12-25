//! Isolated validation for the template browser-only column (0061).
//!
//! The column is a plain defaulted boolean with no FK dependencies, so
//! applying this single bundled migration keeps the test independent of
//! other concurrently developed schema lanes. The schema default is FALSE:
//! a template that predates the column (or never sets it) keeps today's
//! posture of allowing every connection path.

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};

#[tokio::test]
async fn template_browser_only_column_defaults_false() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP: Postgres is unavailable");
        return;
    };
    let fresh: FreshDb = pg
        .fresh_db("template_browser_only_migration")
        .await
        .expect("fresh db");
    let pool = fresh.pool().await.expect("pool");
    let migration = bundled_migrations()
        .expect("bundled migrations")
        .into_iter()
        .find(|migration| migration.version == "0061_template_browser_only")
        .expect("browser-only migration is bundled");
    let outcome = migrate(&pool, &[migration], MigrateDirection::Up)
        .await
        .expect("apply browser-only migration");
    assert_eq!(outcome.applied, vec!["0061_template_browser_only"]);

    // Applying it twice must be a no-op (IF NOT EXISTS posture).
    let migration = bundled_migrations()
        .expect("bundled migrations")
        .into_iter()
        .find(|migration| migration.version == "0061_template_browser_only")
        .expect("browser-only migration is bundled");
    let repeat = migrate(&pool, &[migration], MigrateDirection::Up)
        .await
        .expect("re-apply is idempotent");
    assert!(repeat.applied.is_empty(), "second apply must be empty");

    let default: String = sqlx::query_scalar(
        "SELECT column_default FROM information_schema.columns \
         WHERE table_name = 'templates' AND column_name = 'browser_only'",
    )
    .fetch_one(&pool)
    .await
    .expect("column default");
    assert!(
        default.contains("false"),
        "schema default must be false, got {default}"
    );
    let not_null: bool = sqlx::query_scalar(
        "SELECT is_nullable = 'NO' FROM information_schema.columns \
         WHERE table_name = 'templates' AND column_name = 'browser_only'",
    )
    .fetch_one(&pool)
    .await
    .expect("nullability");
    assert!(not_null, "column must be NOT NULL");

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}
