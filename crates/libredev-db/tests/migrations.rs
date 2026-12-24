//! Migration-runner integration tests against a real Postgres.
//!
//! These skip cleanly only when Docker, the image pull, or Postgres is
//! explicitly unavailable outside CI. Authentication, migration, container,
//! and assertion failures remain test failures.
//!
//! Tests that exercise general runner behavior use explicit inline fixtures.
//! Tests named as bundled-migration checks require the real SQL files; a
//! missing directory and empty, unreadable, invalid, or partially absent
//! required migrations are hard errors.

use libredev_db::migrate::ADVISORY_LOCK_KEY;
use libredev_db::testutil::{FreshDb, RollbackTx, TestPg};
use libredev_db::{
    MigrateDirection, MigrateError, Migration, MigrationState, PoolConfig, bundled_migrations,
    connect, healthcheck, migrate, migrate_dry_run, migrate_status,
};

fn advisory_key(key: &str) -> i64 {
    let lock = sqlx::postgres::PgAdvisoryLock::new(key);
    let sqlx::postgres::PgAdvisoryLockKey::BigInt(key) = lock.key() else {
        panic!("expected a bigint advisory lock key");
    };
    *key
}

async fn assert_migration_lock_available(fresh: &FreshDb) {
    let probe = fresh.single_pool().unwrap();
    let key = advisory_key(ADVISORY_LOCK_KEY);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&probe)
            .await
            .unwrap(),
        "the migration lock must be available after the run"
    );
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(key)
            .fetch_one(&probe)
            .await
            .unwrap()
    );
}

fn fixture_migrations() -> Vec<Migration> {
    vec![
        Migration::new(
            "0001_baseline",
            "CREATE TABLE users (
                 id bigserial PRIMARY KEY,
                 email text NOT NULL UNIQUE,
                 created_at timestamptz NOT NULL DEFAULT now()
             );",
        ),
        Migration::new(
            "0002_display_name",
            "ALTER TABLE users ADD COLUMN display_name text;
             CREATE INDEX users_email_lower_idx ON users (lower(email));",
        ),
    ]
}

/// Required real migrations. The bundled loader rejects partial sets before a
/// database dependency can cause a skip; explicit fixture tests stay separate.
fn required_migrations() -> Vec<Migration> {
    bundled_migrations().expect("load required real migrations")
}

#[tokio::test]
async fn migrate_up_applies_all_pending() {
    let migrations = required_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mup").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert_eq!(
        outcome.applied,
        migrations
            .iter()
            .map(|migration| migration.version.clone())
            .collect::<Vec<_>>()
    );
    assert!(!outcome.is_noop());

    // schema_migrations recorded every version.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, i64::try_from(migrations.len()).unwrap());

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn migrate_up_is_idempotent() {
    let migrations = required_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("midem").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let first = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    let second = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert_eq!(first.applied.len(), migrations.len());
    assert!(second.is_noop(), "re-run applied {:?}", second.applied);

    let statuses = migrate_status(&pool, &migrations).await.unwrap();
    assert!(statuses.iter().all(|s| matches!(
        s.state,
        MigrationState::Applied {
            checksum_matches: true,
            ..
        }
    )));

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn dry_run_lists_pending_without_applying() {
    let migrations = required_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mdry").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let pending = migrate_dry_run(&pool, &migrations).await.unwrap();
    assert_eq!(
        pending,
        migrations
            .iter()
            .map(|m| m.version.clone())
            .collect::<Vec<_>>()
    );
    let statuses = migrate_status(&pool, &migrations).await.unwrap();
    assert!(statuses.iter().all(|s| s.state == MigrationState::Pending));

    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert_eq!(
        migrate_dry_run(&pool, &migrations).await.unwrap(),
        Vec::<String>::new()
    );

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn drift_detection_rejects_modified_applied_file() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mdrift").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let original = fixture_migrations();
    migrate(&pool, &original, MigrateDirection::Up)
        .await
        .unwrap();

    let mut tampered = fixture_migrations();
    tampered[1] = Migration::new(
        "0002_display_name",
        "ALTER TABLE users ADD COLUMN phone text;",
    );
    let err = migrate(&pool, &tampered, MigrateDirection::Up)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("already applied with checksum"),
        "unexpected error: {err}"
    );

    // Drift is a hard error for mutation and dry-run paths. Status reports the
    // mismatch explicitly instead of presenting the applied file as valid.
    assert!(matches!(
        migrate_dry_run(&pool, &tampered).await,
        Err(MigrateError::Drift { .. })
    ));
    assert!(matches!(
        migrate(&pool, &tampered, MigrateDirection::DownToZero).await,
        Err(MigrateError::Drift { .. })
    ));
    let statuses = migrate_status(&pool, &tampered).await.unwrap();
    let drifted = statuses
        .iter()
        .find(|s| s.version == "0002_display_name")
        .unwrap();
    assert!(matches!(
        drifted.state,
        MigrationState::Applied {
            checksum_matches: false,
            ..
        }
    ));

    // Untouched files still validate.
    assert!(
        migrate(&pool, &original, MigrateDirection::Up)
            .await
            .unwrap()
            .is_noop()
    );

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn advisory_lock_serializes_concurrent_runners() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mlock").await.unwrap();
    let gate_key = advisory_key("libredev-db-migrate-test-gate-up-up");
    let migrations = lock_migrations(gate_key);
    let gate = fresh.single_pool().unwrap();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(gate_key)
        .execute(&gate)
        .await
        .unwrap();
    let first_pool = fresh.pool().await.unwrap();
    let second_pool = fresh.pool().await.unwrap();
    let observer = fresh.pool().await.unwrap();

    let first = {
        let pool = first_pool.clone();
        let migrations = migrations.clone();
        tokio::spawn(async move { migrate(&pool, &migrations, MigrateDirection::Up).await })
    };
    let first_pid = wait_for_up_gate(&observer).await;
    let second = {
        let pool = second_pool.clone();
        let migrations = migrations.clone();
        tokio::spawn(async move { migrate(&pool, &migrations, MigrateDirection::Up).await })
    };
    wait_for_runner_blocked(&observer, first_pid).await;

    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(gate_key)
            .fetch_one(&gate)
            .await
            .unwrap()
    );
    let (first_result, second_result) =
        tokio::time::timeout(std::time::Duration::from_secs(10), async move {
            tokio::join!(first, second)
        })
        .await
        .expect("both migration runs should finish");
    let first = first_result.unwrap().unwrap();
    let second = second_result.unwrap().unwrap();
    assert_eq!(
        first.applied,
        migrations
            .iter()
            .map(|migration| migration.version.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        second.is_noop(),
        "the serialized second run must not interleave or reapply: {second:?}"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(&observer)
            .await
            .unwrap(),
        3
    );
    assert_migration_lock_available(&fresh).await;

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn failed_migration_leaves_no_partial_state() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mfail").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let mut migrations = fixture_migrations();
    migrations.push(Migration::new(
        "0003_bad",
        "CREATE TABLE good_table (id int);
         CREATE TABLE users (id int);", // conflicts with 0001
    ));
    let err = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("0003_bad"));

    // The transaction rolled back: neither statement of 0003 persisted and
    // no row was recorded.
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'good_table'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM schema_migrations WHERE version = '0003_bad'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    assert_migration_lock_available(&fresh).await;

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn unified_migrate_down_to_zero_uses_explicit_down_sql() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mdown").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    let migrations = vec![
        Migration::reversible(
            "0001_reversible_base",
            "CREATE TABLE reversible_example (id integer PRIMARY KEY);",
            "DROP TABLE reversible_example;",
        ),
        Migration::reversible(
            "0002_reversible_value",
            "ALTER TABLE reversible_example ADD COLUMN value text;",
            "ALTER TABLE reversible_example DROP COLUMN value;",
        ),
    ];

    let up = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert_eq!(up.applied.len(), 2);
    assert_eq!(up.reverted, Vec::<String>::new());

    let down = migrate(&pool, &migrations, MigrateDirection::DownToZero)
        .await
        .unwrap();
    assert_eq!(
        down.reverted,
        ["0002_reversible_value", "0001_reversible_base"]
    );
    assert_eq!(down.applied, Vec::<String>::new());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'reversible_example'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
    assert!(
        migrate(&pool, &migrations, MigrateDirection::DownToZero)
            .await
            .unwrap()
            .is_noop()
    );

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn forward_only_down_to_zero_fails_without_changing_schema() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mforward").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    let migrations = fixture_migrations();
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    let err = migrate(&pool, &migrations, MigrateDirection::DownToZero)
        .await
        .unwrap_err();
    assert!(matches!(err, MigrateError::DownUnsupported { .. }));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'users'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn down_to_zero_rejects_missing_local_migration_without_changes() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mdownmissing").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    let migrations = vec![
        Migration::reversible(
            "0001_missing_local_base",
            "CREATE TABLE missing_local_example (id integer PRIMARY KEY);",
            "DROP TABLE missing_local_example;",
        ),
        Migration::reversible(
            "0002_missing_local_second",
            "ALTER TABLE missing_local_example ADD COLUMN second_value text;",
            "ALTER TABLE missing_local_example DROP COLUMN second_value;",
        ),
    ];
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    let err = migrate(&pool, &migrations[..1], MigrateDirection::DownToZero)
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        MigrateError::DownMissingLocal(version) if version == "0002_missing_local_second"
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.columns
             WHERE table_name = 'missing_local_example' AND column_name = 'second_value'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert_migration_lock_available(&fresh).await;

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn failed_down_to_zero_rolls_back_earlier_reverts() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mdownatomic").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    let mut migrations = vec![
        Migration::reversible(
            "0001_down_atomic_base",
            "CREATE TABLE down_atomic_example (id integer PRIMARY KEY);",
            "DROP TABLE down_atomic_example;",
        ),
        Migration::reversible(
            "0002_down_atomic_second",
            "ALTER TABLE down_atomic_example ADD COLUMN second_value text;",
            "ALTER TABLE down_atomic_example DROP COLUMN missing_column;",
        ),
        Migration::reversible(
            "0003_down_atomic_third",
            "ALTER TABLE down_atomic_example ADD COLUMN third_value text;",
            "ALTER TABLE down_atomic_example DROP COLUMN third_value;",
        ),
    ];
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    let err = migrate(&pool, &migrations, MigrateDirection::DownToZero)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        MigrateError::Revert { version, .. } if version == "0002_down_atomic_second"
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.columns
             WHERE table_name = 'down_atomic_example'
               AND column_name = ANY($1)"
        )
        .bind(vec!["second_value".to_owned(), "third_value".to_owned()])
        .fetch_one(&pool)
        .await
        .unwrap(),
        2,
        "the successful first revert must roll back with the failed run"
    );
    assert_migration_lock_available(&fresh).await;

    migrations[1].down_sql =
        Some("ALTER TABLE down_atomic_example DROP COLUMN second_value;".to_owned());
    let down = migrate(&pool, &migrations, MigrateDirection::DownToZero)
        .await
        .unwrap();
    assert_eq!(
        down.reverted,
        [
            "0003_down_atomic_third",
            "0002_down_atomic_second",
            "0001_down_atomic_base"
        ]
    );

    fresh.destroy().await.unwrap();
}

type ValidationCase = (&'static str, Vec<Migration>, fn(&MigrateError) -> bool);

fn validation_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://postgres@127.0.0.1:1/postgres")
        .unwrap()
}

#[tokio::test]
async fn inline_validation_is_centralized_across_all_public_paths() {
    let pool = validation_pool();
    let cases: &[ValidationCase] = &[
        ("empty list", vec![], |err| {
            matches!(err, MigrateError::EmptyMigrationList)
        }),
        (
            "duplicate",
            vec![
                Migration::new("0001_duplicate", "SELECT 1;"),
                Migration::new("0001_duplicate", "SELECT 2;"),
            ],
            |err| matches!(err, MigrateError::DuplicateVersion(version) if version == "0001_duplicate"),
        ),
        (
            "non-adjacent duplicate",
            vec![
                Migration::new("0001_duplicate", "SELECT 1;"),
                Migration::new("0002_middle", "SELECT 2;"),
                Migration::new("0001_duplicate", "SELECT 3;"),
            ],
            |err| matches!(err, MigrateError::DuplicateVersion(version) if version == "0001_duplicate"),
        ),
        (
            "unsorted",
            vec![
                Migration::new("0002_second", "SELECT 2;"),
                Migration::new("0001_first", "SELECT 1;"),
            ],
            |err| matches!(err, MigrateError::InvalidOrder { previous, current } if previous == "0002_second" && current == "0001_first"),
        ),
        (
            "empty up SQL",
            vec![Migration::new("0001_empty", "  \n")],
            |err| {
                matches!(
                    err,
                    MigrateError::InvalidMigration {
                        reason: "up SQL is empty",
                        ..
                    }
                )
            },
        ),
        (
            "empty down SQL",
            vec![Migration::reversible("0001_empty", "SELECT 1;", "")],
            |err| {
                matches!(
                    err,
                    MigrateError::InvalidMigration {
                        reason: "down SQL is empty",
                        ..
                    }
                )
            },
        ),
    ];

    for (name, migrations, expected) in cases {
        for direction in [MigrateDirection::Up, MigrateDirection::DownToZero] {
            let err = migrate(&pool, migrations, direction).await.unwrap_err();
            assert!(expected(&err), "{name} up/down returned {err:?}");
        }
        let err = migrate_status(&pool, migrations).await.unwrap_err();
        assert!(expected(&err), "{name} status returned {err:?}");
        let err = migrate_dry_run(&pool, migrations).await.unwrap_err();
        assert!(expected(&err), "{name} dry run returned {err:?}");
    }
}

fn lock_migrations(gate_key: i64) -> Vec<Migration> {
    vec![
        Migration::reversible(
            "0001_lock_base",
            "CREATE TABLE lock_t1 AS SELECT pg_backend_pid() AS pid;",
            "DROP TABLE lock_t1;",
        ),
        Migration::reversible(
            "0002_lock_gate",
            format!(
                "SELECT pg_advisory_lock({gate_key});
                 CREATE TABLE lock_t2 (id int);
                 SELECT pg_advisory_unlock({gate_key});"
            ),
            "DROP TABLE lock_t2;",
        ),
        Migration::reversible(
            "0003_lock_last",
            "CREATE TABLE lock_t3 (id int);",
            "DROP TABLE lock_t3;",
        ),
    ]
}

async fn wait_for_up_gate(observer: &sqlx::PgPool) -> i32 {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let state_table = sqlx::query_scalar::<_, Option<String>>(
                "SELECT to_regclass('schema_migrations')::text",
            )
            .fetch_one(observer)
            .await
            .unwrap();
            if state_table.is_some() {
                let count = sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM schema_migrations WHERE version = '0001_lock_base'",
                )
                .fetch_one(observer)
                .await
                .unwrap();
                if count == 1 {
                    break sqlx::query_scalar::<_, i32>("SELECT pid FROM lock_t1")
                        .fetch_one(observer)
                        .await
                        .unwrap();
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first migration should commit before the gate is released")
}

async fn wait_for_runner_blocked(observer: &sqlx::PgPool, up_pid: i32) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                     SELECT 1 FROM pg_stat_activity
                     WHERE pid <> $1 AND $1 = ANY (pg_blocking_pids(pid))
                 )",
            )
            .bind(up_pid)
            .fetch_one(observer)
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the second runner should wait for the active run");
}

async fn assert_lock_schema_dropped(observer: &sqlx::PgPool) {
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(observer)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = ANY($1)"
        )
        .bind(vec![
            "lock_t1".to_owned(),
            "lock_t2".to_owned(),
            "lock_t3".to_owned()
        ])
        .fetch_one(observer)
        .await
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn migration_lock_prevents_up_down_interleaving() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mrunlock").await.unwrap();
    let gate_key = advisory_key("libredev-db-migrate-test-gate-up-down");
    let migrations = lock_migrations(gate_key);

    let gate = fresh.single_pool().unwrap();
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(gate_key)
        .execute(&gate)
        .await
        .unwrap();
    let up_pool = fresh.pool().await.unwrap();
    let down_pool = fresh.pool().await.unwrap();
    let observer = fresh.pool().await.unwrap();
    let up = {
        let pool = up_pool.clone();
        let migrations = migrations.clone();
        tokio::spawn(async move { migrate(&pool, &migrations, MigrateDirection::Up).await })
    };

    let up_pid = wait_for_up_gate(&observer).await;

    let down = {
        let pool = down_pool.clone();
        let migrations = migrations.clone();
        tokio::spawn(async move { migrate(&pool, &migrations, MigrateDirection::DownToZero).await })
    };
    wait_for_runner_blocked(&observer, up_pid).await;

    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(gate_key)
            .fetch_one(&gate)
            .await
            .unwrap()
    );
    let (up_result, down_result) =
        tokio::time::timeout(std::time::Duration::from_secs(10), async move {
            tokio::join!(up, down)
        })
        .await
        .expect("both migration runs should finish");
    let up = up_result.unwrap().unwrap();
    let down = down_result.unwrap().unwrap();
    assert_eq!(
        up.applied,
        ["0001_lock_base", "0002_lock_gate", "0003_lock_last"]
    );
    assert_eq!(
        down.reverted,
        ["0003_lock_last", "0002_lock_gate", "0001_lock_base"]
    );
    assert_lock_schema_dropped(&observer).await;
    assert_migration_lock_available(&fresh).await;

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn healthcheck_reports_version_and_role() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mhealth").await.unwrap();
    let pool = connect(PoolConfig::new(fresh.url.clone())).await.unwrap();

    let health = healthcheck(&pool).await.unwrap();
    assert!(health.ok);
    let major: u32 = health
        .server_version
        .split('.')
        .next()
        .and_then(|v| v.parse().ok())
        .expect("server version should start with a number");
    assert_eq!(major, 17, "server_version was {health:?}");
    assert_eq!(health.role(), "primary");

    pool.close().await;
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn rollback_tx_fixture_leaves_database_clean() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mrb").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &fixture_migrations(), MigrateDirection::Up)
        .await
        .unwrap();
    drop(pool);

    let single = fresh.single_pool().unwrap();
    let inserted = RollbackTx::with_rollback(&single, |conn| {
        Box::pin(async move {
            sqlx::query("INSERT INTO users (email) VALUES ($1)")
                .bind("ghost@example.com")
                .execute(&mut *conn)
                .await?;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
                .fetch_one(&mut *conn)
                .await?;
            Ok(n)
        })
    })
    .await
    .unwrap();
    assert_eq!(inserted, 1, "row was visible inside the transaction");

    let after = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users")
        .fetch_one(&fresh.single_pool().unwrap())
        .await
        .unwrap();
    assert_eq!(after, 0, "row should have been rolled back");

    fresh.destroy().await.unwrap();
}

// ---------------------------------------------------------------------------
// 0011 quota contract invariants (C04: uptime milliseconds, identity).
// ---------------------------------------------------------------------------

const QUOTA_CONTRACT_VERSION: &str = "0011_quota_contract";

/// The seven unit-contract CHECKs `0011_quota_contract.sql` adds.
const QUOTA_CONTRACT_CHECKS: &[&str] = &[
    "workspace_builds_daily_cost_ms",
    "workspace_resources_daily_cost_ms",
    "quota_policies_allowance_ms",
    "quota_policies_consumed_ms",
    "quota_policies_fence_version",
    "usage_rollups_active_ms",
    "usage_rollups_ping_count",
];

/// The six columns `0011_quota_contract.sql` marks with a unit comment.
const QUOTA_CONTRACT_COMMENTED_COLUMNS: &[(&str, &str)] = &[
    ("groups", "quota_allowance_ms"),
    ("quota_policies", "allowance_ms"),
    ("quota_policies", "consumed_ms"),
    ("usage_rollups", "active_ms"),
    ("workspace_builds", "daily_cost_ms"),
    ("workspace_resources", "daily_cost_ms"),
];

/// Explicit down SQL mirroring `0011_quota_contract.sql`. Shipped SQL files
/// stay forward-only (the file loader carries no down SQL); this mirror lets
/// the runner's explicit-down path prove the contract is reversible and keeps
/// the inverse honest against the real file. None of the commented columns
/// carried a comment pre-contract, so clearing to NULL restores the baseline.
const QUOTA_CONTRACT_DOWN_SQL: &str = "
DROP INDEX IF EXISTS quota_policies_org;
ALTER TABLE workspace_builds DROP CONSTRAINT IF EXISTS workspace_builds_daily_cost_ms;
ALTER TABLE workspace_resources DROP CONSTRAINT IF EXISTS workspace_resources_daily_cost_ms;
ALTER TABLE quota_policies DROP CONSTRAINT IF EXISTS quota_policies_allowance_ms;
ALTER TABLE quota_policies DROP CONSTRAINT IF EXISTS quota_policies_consumed_ms;
ALTER TABLE quota_policies DROP CONSTRAINT IF EXISTS quota_policies_fence_version;
ALTER TABLE usage_rollups DROP CONSTRAINT IF EXISTS usage_rollups_active_ms;
ALTER TABLE usage_rollups DROP CONSTRAINT IF EXISTS usage_rollups_ping_count;
COMMENT ON COLUMN groups.quota_allowance_ms IS NULL;
COMMENT ON COLUMN quota_policies.allowance_ms IS NULL;
COMMENT ON COLUMN quota_policies.consumed_ms IS NULL;
COMMENT ON COLUMN usage_rollups.active_ms IS NULL;
COMMENT ON COLUMN workspace_builds.daily_cost_ms IS NULL;
COMMENT ON COLUMN workspace_resources.daily_cost_ms IS NULL;
";

/// The real forward SQL of the quota contract migration, as bundled.
fn quota_contract_sql() -> String {
    required_migrations()
        .into_iter()
        .find(|migration| migration.version == QUOTA_CONTRACT_VERSION)
        .unwrap_or_else(|| panic!("{QUOTA_CONTRACT_VERSION} must be bundled"))
        .sql
}

fn migrations_without_quota_contract(migrations: &[Migration]) -> Vec<Migration> {
    migrations
        .iter()
        .filter(|migration| migration.version != QUOTA_CONTRACT_VERSION)
        .cloned()
        .collect()
}

async fn quota_check_count(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_constraint WHERE conname = ANY($1)")
        .bind(QUOTA_CONTRACT_CHECKS.to_vec())
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn column_comment(pool: &sqlx::PgPool, table: &str, column: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT col_description($1::regclass, ordinal_position)
         FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Inserts one pre-contract row per quota table with exact millisecond values:
/// the i32 width boundary, a tiny pre-unit value, a consumption that only
/// fits bigint, the daily-uptime rollup, and a group allowance.
async fn insert_contract_shaped_quota_rows(pool: &sqlx::PgPool) {
    sqlx::raw_sql(
        "
        INSERT INTO workspace_builds
            (workspace_id, template_version_id, build_number, transition,
             initiator_id, job_id, daily_cost_ms)
        SELECT gen_random_uuid(), gen_random_uuid(), n, 'start',
               gen_random_uuid(), gen_random_uuid(), cost
        FROM (VALUES (1, 2147483647), (2, 5)) AS v (n, cost);
        INSERT INTO quota_policies (owner_id, organization_id, allowance_ms, consumed_ms)
        VALUES (gen_random_uuid(), gen_random_uuid(), 2678400000, 60000000000);
        INSERT INTO usage_rollups (workspace_id, organization_id, day, active_ms, ping_count)
        VALUES (gen_random_uuid(), gen_random_uuid(), DATE '2026-12-19', 86400000, 3);
        INSERT INTO groups (organization_id, name, quota_allowance_ms)
        VALUES (gen_random_uuid(), 'mqc-devs', 3600000);
        ",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Identity proof on the real schema: applying the contract to a database
/// with pre-contract rows changes no value. 5 stays 5 and 2678400000 stays
/// 2678400000: no millisecond value is relabeled, rescaled, or moved between
/// columns (the C04 no-unit-conversion invariant).
#[tokio::test]
async fn quota_contract_migration_preserves_stored_millisecond_values() {
    let all = required_migrations();
    let pre = migrations_without_quota_contract(&all);
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mqci").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let pre_outcome = migrate(&pool, &pre, MigrateDirection::Up).await.unwrap();
    assert!(
        pre_outcome
            .applied
            .iter()
            .all(|version| version != QUOTA_CONTRACT_VERSION),
        "the pre-contract run must stop below 0011"
    );
    insert_contract_shaped_quota_rows(&pool).await;
    assert_eq!(quota_check_count(&pool).await, 0);

    let outcome = migrate(&pool, &all, MigrateDirection::Up).await.unwrap();
    assert_eq!(outcome.applied, vec![QUOTA_CONTRACT_VERSION.to_owned()]);

    let build_costs: Vec<i64> = sqlx::query_scalar(
        "SELECT daily_cost_ms::bigint FROM workspace_builds ORDER BY build_number",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(build_costs, vec![2_147_483_647, 5]);
    let (allowance, consumed): (i64, i64) =
        sqlx::query_as("SELECT allowance_ms, consumed_ms FROM quota_policies")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(allowance, 2_678_400_000);
    assert_eq!(consumed, 60_000_000_000);
    let (active, pings): (i64, i64) =
        sqlx::query_as("SELECT active_ms, ping_count FROM usage_rollups")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active, 86_400_000);
    assert_eq!(pings, 3);
    let group_allowance: i64 =
        sqlx::query_scalar("SELECT quota_allowance_ms FROM groups WHERE name = 'mqc-devs'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(group_allowance, 3_600_000);

    // The contract is visible: every CHECK landed and every unit comment
    // declares milliseconds.
    assert_eq!(quota_check_count(&pool).await, 7);
    for (table, column) in QUOTA_CONTRACT_COMMENTED_COLUMNS {
        let comment = column_comment(&pool, table, column).await;
        assert!(
            comment
                .as_deref()
                .is_some_and(|comment| comment.contains("millisecond")),
            "{table}.{column} must carry a millisecond unit comment, found {comment:?}"
        );
    }

    fresh.destroy().await.unwrap();
}

/// Ambiguity handling (reject-at-preflight posture): a row holding an
/// out-of-unit negative duration fails the validated CHECKs, so the apply
/// aborts atomically. Nothing is clamped or rescaled, the version is not
/// recorded, and the offending row survives untouched for the operator.
#[tokio::test]
async fn quota_contract_migration_rejects_out_of_unit_rows_and_changes_nothing() {
    let all = required_migrations();
    let pre = migrations_without_quota_contract(&all);
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mqcr").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &pre, MigrateDirection::Up).await.unwrap();

    // Pre-contract shape permits the row; the contract will not.
    sqlx::raw_sql(
        "INSERT INTO workspace_builds
             (workspace_id, template_version_id, build_number, transition,
              initiator_id, job_id, daily_cost_ms)
         VALUES (gen_random_uuid(), gen_random_uuid(), 1, 'start',
                 gen_random_uuid(), gen_random_uuid(), -7);
         INSERT INTO quota_policies (owner_id, organization_id, allowance_ms, consumed_ms)
         VALUES (gen_random_uuid(), gen_random_uuid(), -1, 0);",
    )
    .execute(&pool)
    .await
    .unwrap();

    let err = migrate(&pool, &all, MigrateDirection::Up)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, MigrateError::Apply { version, .. }
            if version.as_str() == QUOTA_CONTRACT_VERSION),
        "unexpected error: {err}"
    );

    // Atomic rollback: no version row, no CHECK, and both offending values
    // preserved verbatim (never silently fixed in place).
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations WHERE version = $1",)
            .bind(QUOTA_CONTRACT_VERSION)
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert_eq!(quota_check_count(&pool).await, 0);
    let costs: Vec<i64> = sqlx::query_scalar("SELECT daily_cost_ms::bigint FROM workspace_builds")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(costs, vec![-7]);
    let allowance: i64 = sqlx::query_scalar("SELECT allowance_ms FROM quota_policies")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(allowance, -1);
    assert_migration_lock_available(&fresh).await;

    fresh.destroy().await.unwrap();
}

/// Minimal pre-contract quota schema, created outside the runner so the
/// applied set is exactly {0011} and `DownToZero` stops after its revert.
async fn create_minimal_pre_contract_schema(pool: &sqlx::PgPool) {
    sqlx::raw_sql(
        "
        CREATE TABLE groups (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            organization_id uuid NOT NULL,
            name text NOT NULL,
            quota_allowance_ms bigint NOT NULL DEFAULT 0,
            CONSTRAINT groups_quota_allowance CHECK (quota_allowance_ms >= 0)
        );
        CREATE TABLE workspace_builds (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            workspace_id uuid NOT NULL,
            template_version_id uuid NOT NULL,
            build_number integer NOT NULL,
            transition text NOT NULL,
            initiator_id uuid NOT NULL,
            job_id uuid NOT NULL,
            daily_cost_ms integer NOT NULL DEFAULT 0
        );
        CREATE TABLE workspace_resources (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            daily_cost_ms integer NOT NULL DEFAULT 0
        );
        CREATE TABLE quota_policies (
            owner_id uuid NOT NULL,
            organization_id uuid NOT NULL,
            allowance_ms bigint NOT NULL DEFAULT 0,
            consumed_ms bigint NOT NULL DEFAULT 0,
            fence_version bigint NOT NULL DEFAULT 0,
            updated_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (owner_id, organization_id)
        );
        CREATE TABLE usage_rollups (
            workspace_id uuid NOT NULL,
            organization_id uuid NOT NULL,
            day date NOT NULL,
            active_ms bigint NOT NULL DEFAULT 0,
            ping_count bigint NOT NULL DEFAULT 0,
            updated_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (workspace_id, day)
        );
        ",
    )
    .execute(pool)
    .await
    .unwrap();
}

/// Reversibility proof: through the runner's explicit-down path the mirrored
/// down SQL restores the pre-contract schema (CHECKs gone, unit comments
/// cleared) with every stored millisecond value unchanged. Runs on a minimal
/// pre-contract fixture so the whole applied set is reversible to zero, per
/// the runner's `DownToZero` contract.
#[tokio::test]
async fn quota_contract_migration_reverses_with_values_unchanged() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mqcv").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    // Minimal pre-contract baseline, created outside the runner so the
    // applied set is exactly {0011} and DownToZero stops after its revert.
    create_minimal_pre_contract_schema(&pool).await;
    insert_contract_shaped_quota_rows(&pool).await;

    let migration = Migration::reversible(
        QUOTA_CONTRACT_VERSION,
        quota_contract_sql(),
        QUOTA_CONTRACT_DOWN_SQL,
    );
    let up = migrate(
        &pool,
        std::slice::from_ref(&migration),
        MigrateDirection::Up,
    )
    .await
    .unwrap();
    assert_eq!(up.applied, vec![QUOTA_CONTRACT_VERSION.to_owned()]);
    assert_eq!(quota_check_count(&pool).await, 7);

    let down = migrate(
        &pool,
        std::slice::from_ref(&migration),
        MigrateDirection::DownToZero,
    )
    .await
    .unwrap();
    assert_eq!(down.reverted, vec![QUOTA_CONTRACT_VERSION.to_owned()]);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );

    // Schema restored...
    assert_eq!(quota_check_count(&pool).await, 0);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('quota_policies_org') IS NULL",)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "the organization read index must be gone after the revert"
    );
    for (table, column) in QUOTA_CONTRACT_COMMENTED_COLUMNS {
        assert!(
            column_comment(&pool, table, column).await.is_none(),
            "{table}.{column} comment must be cleared by the revert"
        );
    }
    // ...and values preserved across the full apply/reverse round trip.
    let build_costs: Vec<i64> = sqlx::query_scalar(
        "SELECT daily_cost_ms::bigint FROM workspace_builds ORDER BY build_number",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(build_costs, vec![2_147_483_647, 5]);
    let (allowance, consumed): (i64, i64) =
        sqlx::query_as("SELECT allowance_ms, consumed_ms FROM quota_policies")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(allowance, 2_678_400_000);
    assert_eq!(consumed, 60_000_000_000);

    fresh.destroy().await.unwrap();
}

// ---------------------------------------------------------------------------
// 0018 generic credit quota migration (schema v2, explicit legacy preservation)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn credit_quota_migration_preserves_legacy_values_and_unknown_costs() {
    const VERSION: &str = "0018_generic_credit_quotas";
    let all = required_migrations();
    let pre: Vec<Migration> = all
        .iter()
        .filter(|migration| migration.version != VERSION)
        .cloned()
        .collect();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mcq2").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &pre, MigrateDirection::Up).await.unwrap();
    insert_contract_shaped_quota_rows(&pool).await;
    sqlx::query(
        "INSERT INTO workspace_resources (job_id, transition, type, name, daily_cost_ms)
         VALUES (gen_random_uuid(), 'start', 'docker_container', 'legacy', 7)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let outcome = migrate(&pool, &all, MigrateDirection::Up).await.unwrap();
    assert_eq!(outcome.applied, vec![VERSION.to_owned()]);

    let builds: Vec<(Option<i64>, Option<i64>, i64, i64)> = sqlx::query_as(
        "SELECT daily_cost_credits, reserved_cost_credits,
                quota_consumed_credits, daily_cost_ms::bigint
         FROM workspace_builds ORDER BY build_number",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        builds,
        vec![(None, None, 0, 2_147_483_647), (None, None, 0, 5),],
        "legacy costs stay unknown/NULL, never converted or relabeled as zero"
    );
    let resource: (Option<i64>, i64) =
        sqlx::query_as("SELECT daily_cost_credits, daily_cost_ms::bigint FROM workspace_resources")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(resource, (None, 7));
    let group: (Option<i64>, i64) = sqlx::query_as(
        "SELECT quota_allowance_credits, quota_allowance_ms FROM groups WHERE name = 'mqc-devs'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(group, (None, 3_600_000));
    let policy: (Option<i64>, i64, i64) =
        sqlx::query_as("SELECT allowance_credits, allowance_ms, consumed_ms FROM quota_policies")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(policy, (None, 2_678_400_000, 60_000_000_000));

    let nullable_legacy_defaults: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
         WHERE table_schema = 'public' AND column_name = 'daily_cost_ms'
           AND table_name IN ('workspace_builds', 'workspace_resources')
           AND is_nullable = 'YES' AND column_default IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(nullable_legacy_defaults, 2);
    let new_build_legacy: Option<i64> = sqlx::query_scalar(
        "INSERT INTO workspace_builds
             (workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES (gen_random_uuid(), gen_random_uuid(), 1, 'start', gen_random_uuid(), gen_random_uuid())
         RETURNING daily_cost_ms",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let new_resource_legacy: Option<i64> = sqlx::query_scalar(
        "INSERT INTO workspace_resources (job_id, transition, type, name)
         VALUES (gen_random_uuid(), 'start', 'docker_container', 'credit-only')
         RETURNING daily_cost_ms",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(new_build_legacy, None);
    assert_eq!(new_resource_legacy, None);

    assert!(
        sqlx::query("UPDATE groups SET quota_allowance_credits = -1")
            .execute(&pool)
            .await
            .is_err(),
        "negative credit allowances must be rejected"
    );
    assert!(
        sqlx::query("UPDATE workspace_builds SET daily_cost_credits = -1")
            .execute(&pool)
            .await
            .is_err(),
        "negative credit costs must be rejected"
    );
    assert!(
        column_comment(&pool, "workspace_builds", "daily_cost_credits")
            .await
            .as_deref()
            .is_some_and(|comment| comment.contains("NULL") && comment.contains("zero")),
        "unknown and zero costs must be documented as distinct"
    );
    assert!(
        column_comment(&pool, "workspace_builds", "daily_cost_ms")
            .await
            .as_deref()
            .is_some_and(|comment| comment.contains("DEPRECATED")),
        "the old unit must be explicitly marked legacy"
    );

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn agent_log_source_attribution_makes_log_tables_logged_and_attributable() {
    let all = required_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mlogsrc").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &all, MigrateDirection::Up).await.unwrap();

    // Durable retention: both agent log/metadata tables are LOGGED, so a
    // crash or postmaster restart keeps committed rows (the audit finding
    // this migration closes). relpersistence 'p' = permanent.
    let persistence: Vec<(String, String)> = sqlx::query_as(
        "SELECT relname, relpersistence::text FROM pg_class \
         WHERE relname IN ('workspace_agent_logs', 'workspace_agent_metadata') \
         ORDER BY relname",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        persistence,
        vec![
            ("workspace_agent_logs".to_owned(), "p".to_owned()),
            ("workspace_agent_metadata".to_owned(), "p".to_owned()),
        ],
        "agent log tables must be LOGGED so committed rows survive a restart"
    );

    // Attribution: a nullable per-row source column plus its partial index.
    let column: Option<String> = sqlx::query_scalar(
        "SELECT data_type FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'workspace_agent_logs' \
           AND column_name = 'log_source_id' AND is_nullable = 'YES'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(column.as_deref(), Some("uuid"));
    let index_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_indexes WHERE tablename = 'workspace_agent_logs' \
           AND indexname = 'workspace_agent_logs_source_idx'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(index_count, 1);

    // Both attributed and unattributed (legacy) rows insert cleanly.
    sqlx::query(
        "INSERT INTO workspace_agent_logs (agent_id, level, output, log_source_id) \
         VALUES (gen_random_uuid(), 'info', 'attributed', gen_random_uuid()), \
                (gen_random_uuid(), 'info', 'legacy unattributed', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let sources: Vec<Option<uuid::Uuid>> =
        sqlx::query_scalar("SELECT log_source_id FROM workspace_agent_logs ORDER BY output")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(sources.len(), 2);
    assert!(sources.iter().any(Option::is_some));
    assert!(sources.iter().any(Option::is_none));

    fresh.destroy().await.unwrap();
}
