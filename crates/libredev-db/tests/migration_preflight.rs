//! Real-Postgres proofs for the read-only migration preflight helpers.
//! These tests are intentionally not run by the write-only implementation lane.

use libredev_db::migrate::{
    ADVISORY_LOCK_KEY, MigrateError, Migration, MigrationState, bundled_migrations,
    connected_replica_versions, migrate_dry_run_read_only, migrate_preflight_plan,
    migrate_status_read_only, migration_table_stats, probe_migration_lock,
};
use libredev_db::testutil::{FreshDb, TestPg};

async fn fixture(tag: &str) -> Option<(TestPg, FreshDb, sqlx::PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("connection pool");
    Some((pg, fresh, pool))
}

fn advisory_key() -> i64 {
    let lock = sqlx::postgres::PgAdvisoryLock::new(ADVISORY_LOCK_KEY);
    let sqlx::postgres::PgAdvisoryLockKey::BigInt(key) = lock.key() else {
        panic!("expected a bigint advisory lock key");
    };
    *key
}

#[tokio::test]
async fn read_only_plan_status_and_dry_run_have_zero_writes() {
    let Some((_pg, fresh, pool)) = fixture("preflight_zero_writes").await else {
        return;
    };
    let migrations = vec![
        Migration::new(
            "0001_preflight_users",
            "CREATE TABLE preflight_users (id integer);",
        ),
        Migration::new(
            "0002_preflight_audit",
            "CREATE TABLE preflight_audit (id integer);",
        ),
    ];

    let plan = migrate_preflight_plan(&pool, &migrations)
        .await
        .expect("read-only plan");
    assert_eq!(
        plan.pending
            .iter()
            .map(|migration| migration.version.as_str())
            .collect::<Vec<_>>(),
        ["0001_preflight_users", "0002_preflight_audit"]
    );
    assert!(plan.dirty.is_empty());
    assert!(
        migrate_status_read_only(&pool, &migrations)
            .await
            .expect("read-only status")
            .iter()
            .all(|status| status.state == MigrationState::Pending)
    );
    assert_eq!(
        migrate_dry_run_read_only(&pool, &migrations)
            .await
            .expect("read-only dry run"),
        ["0001_preflight_users", "0002_preflight_audit"]
    );

    let state_table: Option<String> = sqlx::query_scalar(
        "SELECT to_regclass('schema_migrations')::text",
    )
    .fetch_one(&pool)
    .await
    .expect("state table lookup");
    assert_eq!(state_table, None, "preflight created the state table");
    let users_table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('preflight_users')::text")
            .fetch_one(&pool)
            .await
            .expect("migration table lookup");
    assert_eq!(users_table, None, "preflight executed migration SQL");

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn lock_probe_reports_contention_then_releases_and_leaves_no_lock() {
    let Some((_pg, fresh, observer)) = fixture("preflight_lock_probe").await else {
        return;
    };
    let holder = fresh.single_pool().expect("holder pool");
    let key = advisory_key();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(key)
        .execute(&holder)
        .await
        .expect("hold migration lock");

    let contended = probe_migration_lock(&observer)
        .await
        .expect("probe contended lock");
    assert!(!contended.holders.is_empty());

    let unlocked = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .fetch_one(&holder)
        .await
        .expect("release migration lock");
    assert!(unlocked);
    let available = probe_migration_lock(&observer)
        .await
        .expect("probe released lock");
    assert!(available.holders.is_empty());

    // A separate connection proves that the probe itself did not retain the
    // migration lock after either observation.
    let proof = fresh.single_pool().expect("proof pool");
    let acquired = sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&proof)
        .await
        .expect("try lock after preflight");
    assert!(acquired, "preflight retained the migration lock");
    let released = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .fetch_one(&proof)
        .await
        .expect("release proof lock");
    assert!(released);

    holder.close().await;
    observer.close().await;
    proof.close().await;
    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn preflight_preserves_virtual_legacy_alias_without_persisting_it() {
    let Some((_pg, fresh, pool)) = fixture("preflight_alias").await else {
        return;
    };
    let current = bundled_migrations().expect("current migrations");
    let current_migration = current
        .iter()
        .find(|migration| migration.version == "0029_user_appearance")
        .expect("current user appearance migration");
    sqlx::query(
        "CREATE TABLE schema_migrations (
             version text PRIMARY KEY,
             checksum text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         )",
    )
    .execute(&pool)
    .await
    .expect("create state table fixture");
    sqlx::query("INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)")
        .bind("0027_user_appearance")
        .bind(current_migration.checksum_hex())
        .execute(&pool)
        .await
        .expect("record legacy alias fixture");

    let plan = migrate_preflight_plan(&pool, &current)
        .await
        .expect("alias-aware preflight");
    assert!(
        !plan
            .pending
            .iter()
            .any(|migration| migration.version == "0029_user_appearance"),
        "virtual alias was not preserved"
    );
    let status = migrate_status_read_only(&pool, &current)
        .await
        .expect("alias-aware status");
    let current_status = status
        .iter()
        .find(|status| status.version == "0029_user_appearance")
        .expect("current status");
    assert!(matches!(
        current_status.state,
        MigrationState::Applied {
            checksum_matches: true,
            ..
        }
    ));
    let recorded: Vec<String> =
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .expect("recorded versions");
    assert_eq!(recorded, ["0027_user_appearance"]);

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn preflight_rejects_checksum_drift_without_rewriting_state() {
    let Some((_pg, fresh, pool)) = fixture("preflight_drift").await else {
        return;
    };
    sqlx::query(
        "CREATE TABLE schema_migrations (
             version text PRIMARY KEY,
             checksum text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now()
         )",
    )
    .execute(&pool)
    .await
    .expect("create drift fixture");
    sqlx::query("INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)")
        .bind("0001_baseline_core")
        .bind("intentional-drift")
        .execute(&pool)
        .await
        .expect("record drift fixture");

    assert!(matches!(
        migrate_preflight_plan(&pool, &bundled_migrations().expect("current migrations")).await,
        Err(MigrateError::Drift { .. })
    ));
    let checksum: String =
        sqlx::query_scalar("SELECT checksum FROM schema_migrations WHERE version = $1")
            .bind("0001_baseline_core")
            .fetch_one(&pool)
            .await
            .expect("read preserved checksum");
    assert_eq!(checksum, "intentional-drift");

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn preflight_reads_optional_dirty_marker() {
    let Some((_pg, fresh, pool)) = fixture("preflight_dirty").await else {
        return;
    };
    let current = bundled_migrations().expect("current migrations");
    let baseline = current
        .iter()
        .find(|migration| migration.version == "0001_baseline_core")
        .expect("baseline migration");
    sqlx::query(
        "CREATE TABLE schema_migrations (
             version text PRIMARY KEY,
             checksum text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now(),
             dirty boolean NOT NULL DEFAULT false
         )",
    )
    .execute(&pool)
    .await
    .expect("create dirty state fixture");
    sqlx::query(
        "INSERT INTO schema_migrations (version, checksum, dirty) VALUES ($1, $2, true)",
    )
    .bind(&baseline.version)
    .bind(baseline.checksum_hex())
    .execute(&pool)
    .await
    .expect("mark dirty fixture");

    let plan = migrate_preflight_plan(&pool, &current)
        .await
        .expect("dirty preflight plan");
    assert_eq!(plan.dirty, ["0001_baseline_core"]);
    assert!(matches!(
        migrate_dry_run_read_only(&pool, &current).await,
        Err(MigrateError::Dirty { .. })
    ));

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn connected_versions_use_live_replica_rows_and_distinct_versions() {
    let Some((_pg, fresh, pool)) = fixture("preflight_replicas").await else {
        return;
    };
    sqlx::query(
        "CREATE TABLE nodes (
             version text NOT NULL,
             is_replica boolean NOT NULL,
             deleted_at timestamptz,
             stopped_at timestamptz,
             heartbeat_at timestamptz NOT NULL,
             heartbeat_interval interval NOT NULL
         )",
    )
    .execute(&pool)
    .await
    .expect("create nodes fixture");
    sqlx::query(
        "INSERT INTO nodes
             (version, is_replica, deleted_at, stopped_at, heartbeat_at, heartbeat_interval)
         VALUES
             ('0.1.0', true, NULL, NULL, now(), interval '15 seconds'),
             ('0.2.0', true, NULL, NULL, now(), interval '15 seconds'),
             ('0.2.0', true, NULL, NULL, now(), interval '15 seconds'),
             ('0.9.0', true, NULL, NULL, now() - interval '1 hour', interval '15 seconds'),
             ('0.8.0', false, NULL, NULL, now(), interval '15 seconds')",
    )
    .execute(&pool)
    .await
    .expect("insert replica fixtures");

    assert_eq!(
        connected_replica_versions(&pool)
            .await
            .expect("read connected versions"),
        Some(vec!["0.1.0".to_owned(), "0.2.0".to_owned()])
    );

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn table_stats_read_total_size_and_row_estimate() {
    let Some((_pg, fresh, pool)) = fixture("preflight_table_stats").await else {
        return;
    };
    sqlx::query("CREATE TABLE preflight_stats (id integer)")
        .execute(&pool)
        .await
        .expect("create stats table");
    sqlx::query("INSERT INTO preflight_stats (id) VALUES (1), (2), (3)")
        .execute(&pool)
        .await
        .expect("insert stats rows");
    sqlx::query("ANALYZE preflight_stats")
        .execute(&pool)
        .await
        .expect("analyze stats table");

    let stats = migration_table_stats(&pool, "\"preflight_stats\"")
        .await
        .expect("read table stats")
        .expect("table exists");
    assert!(stats.total_bytes > 0);
    assert_eq!(stats.estimated_rows, 3);

    fresh.destroy().await.expect("destroy database");
}
