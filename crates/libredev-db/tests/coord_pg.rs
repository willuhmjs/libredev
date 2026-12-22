//! Real-Postgres tests for the singleton coordination primitive
//! (`libredev_db::coord`) and migration `0014_ha_realtime`: exactly one
//! winner per guarded window, transaction-scoped locking with no session
//! leakage, the registry key's independence from the migration runner's
//! session lock, and 0014's serialization plus its mirrored down rollback.
//!
//! KNOWN TRAP: `TestPg` drop reaps its container; every helper keeps the
//! handle alive for the duration of the test.

#![allow(clippy::pedantic)]

use std::time::Duration;

use libredev_db::coord::{self, LockSection};
use libredev_db::migrate::ADVISORY_LOCK_KEY;
use libredev_db::testutil::{FreshDb, TestPg};
use libredev_db::{MigrateDirection, bundled_migrations, migrate};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// Exact rollback for `0014_ha_realtime.sql`, mirrored from the file's Down
/// block and re-executed as raw SQL (the runner treats on-disk files as
/// forward-only). Both directions are tested below so the mirror cannot
/// silently drift from the forward migration.
const DOWN_0014: &[&str] = &[
    "DROP INDEX IF EXISTS workspace_agents_last_connected_replica_idx;",
    "ALTER TABLE workspace_agents DROP COLUMN IF EXISTS last_connected_replica_id;",
    "DROP INDEX IF EXISTS nodes_replica_live_idx;",
    "ALTER TABLE nodes DROP COLUMN IF EXISTS is_replica;",
];

async fn start(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP {tag}: Postgres is unavailable");
        return None;
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .connect(&fresh.url)
        .await
        .expect("connect pool");
    Some((pg, fresh, pool))
}

async fn column_exists(pool: &PgPool, table: &str, column: &str) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM information_schema.columns \
          WHERE table_name = $1 AND column_name = $2",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
    .expect("column probe")
        > 0
}

async fn index_exists(pool: &PgPool, index: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_indexes WHERE indexname = $1")
        .bind(index)
        .fetch_one(pool)
        .await
        .expect("index probe")
        > 0
}

/// Concurrent electors for one section: exactly one wins, the loser skips
/// cleanly, and the section becomes winnable again after the winner commits.
#[tokio::test]
async fn singleton_election_has_exactly_one_winner_per_window() {
    let Some((_pg, fresh, pool)) = start("coord_elect").await else {
        return;
    };
    let winner = coord::acquire(&pool, LockSection::MeshShard(3))
        .await
        .expect("first acquire");
    let guard = winner.expect("the first elector wins an uncontended section");

    // A peer electing the same section while the guard holds it must skip.
    let loser = coord::acquire(&pool, LockSection::MeshShard(3))
        .await
        .expect("peer acquire");
    assert!(
        loser.is_none(),
        "the peer must skip while the section is held"
    );

    // A different section is independent.
    let other = coord::acquire(&pool, LockSection::MembershipReap)
        .await
        .expect("other section acquire");
    other
        .expect("sections do not contend with each other")
        .rollback()
        .await
        .expect("rollback");

    guard.commit().await.expect("commit winner work");

    // The window reopens the moment the winning transaction completes.
    let next = coord::acquire(&pool, LockSection::MeshShard(3))
        .await
        .expect("post-commit acquire");
    let second = next.expect("the section is winnable after the winner committed");
    second.rollback().await.expect("rollback");

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// The lock is transaction-scoped: after the guarded transaction finishes
/// (commit or rollback), no session on that connection still holds the key,
/// and the migration runner's session lock is a different key entirely.
#[tokio::test]
async fn advisory_locks_are_transaction_scoped_and_cannot_leak() {
    let Some((_pg, fresh, pool)) = start("coord_scope").await else {
        return;
    };

    for section in [LockSection::Rollup, LockSection::MembershipReap] {
        let mut guard = coord::acquire(&pool, section)
            .await
            .expect("acquire")
            .expect("uncontended acquire wins");
        // Exercise the guarded transaction so the xact lock is actually
        // taken on the backend, then check exclusion from another session:
        // advisory keys are one shared space, so a session probe of the same
        // key must fail while the guard's transaction holds it.
        let work: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&mut **guard.tx())
            .await
            .expect("work on the guarded transaction");
        assert_eq!(work, 1);
        // One dedicated session for every probe: session advisory locks
        // live and die per connection, so probing and unlocking through
        // different pool checkouts would strand a lock on the probe's
        // connection and poison later acquires of the same section.
        let mut probe = pool.acquire().await.expect("probe connection");
        let blocked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(section.key())
            .fetch_one(&mut *probe)
            .await
            .expect("contended session probe");
        assert!(
            !blocked,
            "the section must exclude other sessions ({section:?})"
        );

        guard.rollback().await.expect("rollback releases");
        let free: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(section.key())
            .fetch_one(&mut *probe)
            .await
            .expect("session probe");
        assert!(
            free,
            "the xact lock must not survive its transaction ({section:?})"
        );
        let released: bool = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
            .bind(section.key())
            .fetch_one(&mut *probe)
            .await
            .expect("release probe lock");
        assert!(released, "the owning session unlocks its own probe lock");
        drop(probe);
    }

    // The migration runner's session lock is a distinct key: it is
    // obtainable while a singleton guard holds its section, so the runner
    // and singleton work can never block each other by key collision.
    let migrate_lock = sqlx::postgres::PgAdvisoryLock::new(ADVISORY_LOCK_KEY);
    let sqlx::postgres::PgAdvisoryLockKey::BigInt(migrate_key) = migrate_lock.key() else {
        panic!("expected a bigint advisory lock key");
    };
    let migrate_key = *migrate_key;
    let guard = coord::acquire(&pool, LockSection::Rollup)
        .await
        .expect("acquire")
        .expect("uncontended acquire wins");
    let migrate_free: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(migrate_key)
        .fetch_one(&pool)
        .await
        .expect("migration key probe");
    assert!(
        migrate_free,
        "the registry key must not collide with the migration runner key"
    );
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(migrate_key)
        .execute(&pool)
        .await
        .expect("release migration probe lock");
    guard.rollback().await.expect("rollback");

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// A dead holder cannot strand a section: closing the holder's connection
/// (the crash shape) releases the transaction-scoped lock immediately.
#[tokio::test]
async fn crashed_holder_releases_the_section() {
    let Some((_pg, fresh, pool)) = start("coord_crash").await else {
        return;
    };
    let crasher = PgPoolOptions::new()
        .max_connections(1)
        .connect(&fresh.url)
        .await
        .expect("crasher pool");
    let guard = coord::acquire(&crasher, LockSection::Rollup)
        .await
        .expect("acquire")
        .expect("uncontended acquire wins");
    assert!(
        coord::acquire(&pool, LockSection::Rollup)
            .await
            .expect("peer acquire")
            .is_none(),
        "the live peer skips while the holder is up"
    );

    // Kill the holder's backend mid-transaction, the SIGKILL-replica shape.
    drop(guard);
    crasher.close().await;
    let winner = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(guard) = coord::acquire(&pool, LockSection::Rollup)
                .await
                .expect("retry acquire")
            {
                break guard;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the section reopens after the holder's connection dies");
    winner.rollback().await.expect("rollback");
    drop(crasher);

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// Migration 0014 is applied exactly once when two runner instances race on
/// one database (the concurrent-replica startup shape), and its mirrored
/// down SQL reverts the coordination columns cleanly.
#[tokio::test]
async fn migration_0014_serializes_under_the_runner_and_rolls_back() {
    let Some((_pg, fresh, pool)) = start("coord_migrate").await else {
        return;
    };
    let migrations = bundled_migrations().expect("load migrations");
    let ha = migrations
        .iter()
        .find(|m| m.version == "0014_ha_realtime")
        .expect("0014 is part of the bundled set");

    // Second replica boots against the same schema at the same instant.
    let second = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(30))
        .connect(&fresh.url)
        .await
        .expect("second pool");
    let (first, other) = tokio::join!(
        migrate(&pool, &migrations, MigrateDirection::Up),
        migrate(&second, &migrations, MigrateDirection::Up),
    );
    let first = first.expect("first runner");
    let other = other.expect("second runner serializes, not fails");
    let total = first.applied.len() + other.applied.len();
    assert_eq!(total, migrations.len(), "every version applies once");
    assert!(
        first.applied.iter().all(|v| !other.applied.contains(v)),
        "no version is claimed by both runners"
    );
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&pool)
        .await
        .expect("state rows");
    assert_eq!(recorded, i64::try_from(migrations.len()).expect("length"));
    assert!(
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("idempotent re-run")
            .is_noop(),
        "0014 re-application is a no-op"
    );
    assert!(column_exists(&pool, "nodes", "is_replica").await);
    assert!(column_exists(&pool, "workspace_agents", "last_connected_replica_id").await);
    assert!(index_exists(&pool, "nodes_replica_live_idx").await);

    // The pinned mirror must match the file's Down block statement for
    // statement, then actually revert the columns and indexes.
    let text =
        std::fs::read_to_string(libredev_db::default_migrations_dir().join("0014_ha_realtime.sql"))
            .expect("read 0014");
    for statement in DOWN_0014 {
        assert!(
            text.contains(&format!("--   {statement}")),
            "0014's Down block lost the mirrored statement: {statement}"
        );
    }
    for statement in DOWN_0014 {
        sqlx::query(sqlx::AssertSqlSafe((*statement).to_owned()))
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("down statement failed: {statement}: {error}"));
    }
    assert!(!column_exists(&pool, "nodes", "is_replica").await);
    assert!(!column_exists(&pool, "workspace_agents", "last_connected_replica_id").await);
    assert!(!index_exists(&pool, "nodes_replica_live_idx").await);
    assert!(!index_exists(&pool, "workspace_agents_last_connected_replica_idx").await);

    // The forward file then re-applies cleanly over the reverted schema.
    sqlx::raw_sql(sqlx::AssertSqlSafe(ha.sql.clone()))
        .execute(&pool)
        .await
        .expect("re-apply 0014 forward SQL");
    assert!(column_exists(&pool, "nodes", "is_replica").await);
    assert!(column_exists(&pool, "workspace_agents", "last_connected_replica_id").await);

    second.close().await;
    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}
