//! Migration-only coverage for `0052_prebuild_agent_reinit`: durable
//! prebuild-claim reinit intents. The substrate must apply exactly once under
//! concurrent startup, carry its column/default contract, enforce its
//! one-row-per-claim primary key and status CHECKs (and stay FK/trigger-free
//! per the repository convention), and survive the manual down/reapply cycle
//! the forward-only runner cannot express as SQL.

use libredev_db::testutil::TestPg;
use libredev_db::{FreshDb, MigrateDirection, Migration, bundled_migrations, migrate};
use sqlx::PgPool;
use uuid::Uuid;

const VERSION: &str = "0052_prebuild_agent_reinit";

/// Fresh database migrated through everything *before* 0052, with the 0052
/// migration isolated for pending-apply assertions.
async fn setup(tag: &str) -> Option<(TestPg, FreshDb, PgPool, Migration)> {
    let all = bundled_migrations().expect("load bundled migrations");
    let previous = all
        .iter()
        .filter(|migration| migration.version.as_str() < VERSION)
        .cloned()
        .collect::<Vec<_>>();
    let current = all
        .iter()
        .find(|migration| migration.version == VERSION)
        .expect("0052 migration must be bundled")
        .clone();
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("connection pool");
    migrate(&pool, &previous, MigrateDirection::Up)
        .await
        .expect("apply pre-0052 migrations");
    Some((pg, fresh, pool, current))
}

async fn apply_0052(pool: &PgPool, current: &Migration) {
    let outcome = migrate(pool, std::slice::from_ref(current), MigrateDirection::Up)
        .await
        .expect("apply 0052");
    assert!(outcome.applied.contains(&VERSION.to_owned()));
}

async fn seed_row(pool: &PgPool, workspace_id: Uuid) {
    sqlx::query(
        "INSERT INTO prebuild_claim_reinits
             (workspace_id, build_id, build_number, owner_id)
         VALUES ($1, $2, 2, $3)",
    )
    .bind(workspace_id)
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("seed reinit row");
}

/// Fresh application creates the table with its exact column contract,
/// schema-side defaults, the primary key only (no secondary index, no
/// foreign keys, no triggers), and working defaults for a minimal row.
#[tokio::test]
async fn fresh_application_carries_the_column_contract() {
    let Some((_pg, fresh, pool, current)) = setup("prebuild_reinit_contract").await else {
        return;
    };
    apply_0052(&pool, &current).await;

    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT column_name, data_type, is_nullable, column_default
         FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'prebuild_claim_reinits'
         ORDER BY ordinal_position",
    )
    .fetch_all(&pool)
    .await
    .expect("column contract");
    let contract: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|(name, kind, nullable, _)| (name.as_str(), kind.as_str(), nullable.as_str()))
        .collect();
    assert_eq!(
        contract,
        vec![
            ("workspace_id", "uuid", "NO"),
            ("build_id", "uuid", "NO"),
            ("build_number", "integer", "NO"),
            ("owner_id", "uuid", "NO"),
            ("reason", "text", "NO"),
            ("claimed_at", "timestamp with time zone", "NO"),
            ("emitted_at", "timestamp with time zone", "YES"),
            ("terminal_status", "text", "YES"),
        ],
        "0052 must carry exactly the substrate contract"
    );
    let default = |name: &str| {
        rows.iter()
            .find(|(column, ..)| column == name)
            .and_then(|(_, _, _, default)| default.clone())
            .unwrap_or_default()
    };
    assert_eq!(default("reason"), "'prebuild_claimed'::text");
    assert_eq!(default("claimed_at"), "now()");
    assert_eq!(default("emitted_at"), "");
    assert_eq!(default("terminal_status"), "");

    // Primary key on workspace_id alone; no foreign keys, CHECKs only on
    // top; no secondary index (every reader keys on the primary key).
    let pk: Vec<String> = sqlx::query_scalar(
        "SELECT kcu.column_name
         FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON kcu.constraint_name = tc.constraint_name
          AND kcu.table_schema = tc.table_schema
         WHERE tc.table_schema = 'public'
           AND tc.table_name = 'prebuild_claim_reinits'
           AND tc.constraint_type = 'PRIMARY KEY'",
    )
    .fetch_all(&pool)
    .await
    .expect("primary key");
    assert_eq!(pk, vec!["workspace_id".to_owned()]);
    let foreign_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.table_constraints
         WHERE table_schema = 'public' AND table_name = 'prebuild_claim_reinits'
           AND constraint_type = 'FOREIGN KEY'",
    )
    .fetch_one(&pool)
    .await
    .expect("foreign key count");
    assert_eq!(foreign_keys, 0, "the no-FK convention is load-bearing");
    let checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.check_constraints
         WHERE constraint_schema = 'public'
           AND constraint_name LIKE 'prebuild_claim_reinits_%'",
    )
    .fetch_one(&pool)
    .await
    .expect("check count");
    assert_eq!(checks, 4, "build-number, reason, status, and XOR CHECKs");
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes
         WHERE schemaname = 'public' AND tablename = 'prebuild_claim_reinits'
         ORDER BY indexname",
    )
    .fetch_all(&pool)
    .await
    .expect("indexes");
    assert_eq!(indexes, vec!["prebuild_claim_reinits_pkey".to_owned()]);
    let triggers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relname = 'prebuild_claim_reinits' AND NOT t.tgisinternal",
    )
    .fetch_one(&pool)
    .await
    .expect("trigger count");
    assert_eq!(triggers, 0);
    fresh.destroy().await.expect("destroy database");
}

/// The minimal write (exactly what the claim transaction issues) lands with
/// the schema defaults filled in, and the table stores no supersede flag —
/// supersede derives from the build ledger, never from a stored bit.
#[tokio::test]
async fn minimal_claim_write_lands_defaults_and_no_supersede_flag_exists() {
    let Some((_pg, fresh, pool, current)) = setup("prebuild_reinit_defaults").await else {
        return;
    };
    apply_0052(&pool, &current).await;

    let workspace_id = Uuid::now_v7();
    seed_row(&pool, workspace_id).await;
    let (reason, emitted, terminal): (
        String,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT reason, emitted_at, terminal_status
             FROM prebuild_claim_reinits WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&pool)
    .await
    .expect("read seeded row");
    assert_eq!(reason, "prebuild_claimed");
    assert_eq!(emitted, None, "no event may be seeded at claim time");
    assert_eq!(terminal, None, "a fresh claim is pending");
    let claimed_set: bool = sqlx::query_scalar(
        "SELECT claimed_at IS NOT NULL FROM prebuild_claim_reinits WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&pool)
    .await
    .expect("claimed_at");
    assert!(claimed_set, "the claim transaction stamps now()");

    // Supersede is derived, never stored: no column may exist for it.
    let supersede_columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'prebuild_claim_reinits'
           AND column_name ILIKE '%supersed%'",
    )
    .fetch_one(&pool)
    .await
    .expect("supersede column scan");
    assert_eq!(supersede_columns, 0);
    fresh.destroy().await.expect("destroy database");
}

/// The one-row-per-claim primary key and the status CHECKs refuse every
/// shape the later slices must not be able to write.
#[tokio::test]
async fn constraints_reject_unsupported_rows() {
    let Some((_pg, fresh, pool, current)) = setup("prebuild_reinit_constraints").await else {
        return;
    };
    apply_0052(&pool, &current).await;
    let workspace_id = Uuid::now_v7();
    seed_row(&pool, workspace_id).await;

    let duplicate = sqlx::query(
        "INSERT INTO prebuild_claim_reinits
             (workspace_id, build_id, build_number, owner_id)
         VALUES ($1, $2, 3, $3)",
    )
    .bind(workspace_id)
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await;
    assert!(
        duplicate.is_err(),
        "one row per claimed workspace, enforced"
    );

    let other_reason = sqlx::query(
        "INSERT INTO prebuild_claim_reinits
             (workspace_id, build_id, build_number, owner_id, reason)
         VALUES ($1, $2, 2, $3, 'manual')",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await;
    assert!(other_reason.is_err(), "only the claim reason exists today");

    let bad_status = sqlx::query(
        "UPDATE prebuild_claim_reinits SET terminal_status = 'canceled'
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .execute(&pool)
    .await;
    assert!(
        bad_status.is_err(),
        "fail and cancel share the 'failed' stamp"
    );

    let emit_and_fail = sqlx::query(
        "UPDATE prebuild_claim_reinits
            SET emitted_at = now(), terminal_status = 'failed'
          WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .execute(&pool)
    .await;
    assert!(
        emit_and_fail.is_err(),
        "emission and terminal failure are mutually exclusive"
    );

    let zero_number = sqlx::query(
        "INSERT INTO prebuild_claim_reinits
             (workspace_id, build_id, build_number, owner_id)
         VALUES ($1, $2, 0, $3)",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await;
    assert!(zero_number.is_err(), "build numbers are 1-based");

    let missing_owner = sqlx::query(
        "INSERT INTO prebuild_claim_reinits
             (workspace_id, build_id, build_number)
         VALUES ($1, $2, 2)",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await;
    assert!(missing_owner.is_err(), "the new owner is never optional");
    fresh.destroy().await.expect("destroy database");
}

/// Two replicas racing on startup must apply 0052 exactly once (the
/// runner's advisory lock), and a third run must be a no-op.
#[tokio::test]
async fn concurrent_startup_applies_0052_once() {
    let Some((_pg, fresh, _pool, current)) = setup("prebuild_reinit_concurrent").await else {
        return;
    };
    let first_pool = fresh.pool().await.expect("first startup pool");
    let second_pool = fresh.pool().await.expect("second startup pool");
    let first = {
        let current = current.clone();
        tokio::spawn(async move {
            migrate(
                &first_pool,
                std::slice::from_ref(&current),
                MigrateDirection::Up,
            )
            .await
        })
    };
    let second = {
        let current = current.clone();
        tokio::spawn(async move {
            migrate(
                &second_pool,
                std::slice::from_ref(&current),
                MigrateDirection::Up,
            )
            .await
        })
    };
    let (first, second) = tokio::join!(first, second);
    let first = first.unwrap().unwrap();
    let second = second.unwrap().unwrap();
    assert!(
        (first.applied.len() == 1 && second.is_noop())
            || (second.applied.len() == 1 && first.is_noop()),
        "exactly one runner must apply 0052: {first:?} {second:?}"
    );

    let observer = fresh.pool().await.expect("observer pool");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations WHERE version = $1")
            .bind(VERSION)
            .fetch_one(&observer)
            .await
            .expect("migration count");
    assert_eq!(count, 1);
    let second_run = migrate(
        &observer,
        std::slice::from_ref(&current),
        MigrateDirection::Up,
    )
    .await
    .expect("idempotent 0052 rerun");
    assert!(second_run.is_noop());

    // The table survived exactly once: a duplicate CREATE would have
    // aborted the losing runner's transaction, not double-created rows.
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = 'prebuild_claim_reinits'",
    )
    .fetch_one(&observer)
    .await
    .expect("table count");
    assert_eq!(tables, 1);
    fresh.destroy().await.expect("destroy database");
}

/// 0052 is forward-only. Exercise the equivalent manual revert explicitly
/// (drop table + un-record), then reapply the real migration unchanged and
/// require a clean empty table with the same contract.
#[tokio::test]
async fn manual_down_reapply_0052() {
    let Some((_pg, fresh, pool, current)) = setup("prebuild_reinit_down").await else {
        return;
    };
    apply_0052(&pool, &current).await;
    let workspace_id = Uuid::now_v7();
    seed_row(&pool, workspace_id).await;

    sqlx::raw_sql("DROP TABLE prebuild_claim_reinits;")
        .execute(&pool)
        .await
        .expect("manual 0052 down");
    sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
        .bind(VERSION)
        .execute(&pool)
        .await
        .expect("un-record 0052");
    let gone: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = 'prebuild_claim_reinits'",
    )
    .fetch_one(&pool)
    .await
    .expect("table gone");
    assert_eq!(gone, 0);

    let reapplied = migrate(&pool, std::slice::from_ref(&current), MigrateDirection::Up)
        .await
        .expect("reapply 0052");
    assert!(reapplied.applied.contains(&VERSION.to_owned()));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM prebuild_claim_reinits")
        .fetch_one(&pool)
        .await
        .expect("reapplied table is empty");
    assert_eq!(rows, 0);

    // Defaults and constraints come back identical through the same file
    // (checksum-unchanged reapply), so a claim can commit its intent again.
    seed_row(&pool, workspace_id).await;
    let reason: String =
        sqlx::query_scalar("SELECT reason FROM prebuild_claim_reinits WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&pool)
            .await
            .expect("default after reapply");
    assert_eq!(reason, "prebuild_claimed");
    fresh.destroy().await.expect("destroy database");
}
