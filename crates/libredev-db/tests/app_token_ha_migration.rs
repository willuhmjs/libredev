//! Migration-metadata coverage for the app-token HA seed.
//!
//! This test uses only the migration runner and Postgres. It does not exercise
//! or modify app-token, terminal, or dial-session implementation code.

use libredev_db::testutil::TestPg;
use libredev_db::{FreshDb, MigrateDirection, bundled_migrations, migrate};
use sqlx::AssertSqlSafe;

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

async fn app_key_state(pool: &sqlx::PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT count(*), max(epoch) FROM coordination_state WHERE key = 'app_keys'")
        .fetch_one(pool)
        .await
        .expect("app_keys seed")
}

async fn assert_replay_schema(pool: &sqlx::PgPool) {
    let replay_columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'token_replay_state'
         ORDER BY ordinal_position",
    )
    .fetch_all(pool)
    .await
    .expect("token_replay_state columns");
    assert_eq!(
        replay_columns,
        vec![
            "namespace".to_owned(),
            "jti".to_owned(),
            "subject".to_owned(),
            "expires_at".to_owned(),
            "claimed_at".to_owned(),
        ]
    );
    let replay_primary_key: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint
         WHERE conrelid = 'token_replay_state'::regclass AND contype = 'p'",
    )
    .fetch_one(pool)
    .await
    .expect("token_replay_state primary key");
    assert_eq!(replay_primary_key, "PRIMARY KEY (namespace, jti)");
    let replay_persistence: String = sqlx::query_scalar(
        "SELECT relpersistence::text FROM pg_class WHERE relname = 'token_replay_state'",
    )
    .fetch_one(pool)
    .await
    .expect("token_replay_state persistence");
    assert_eq!(replay_persistence, "p");
    let replay_indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes
         WHERE schemaname = 'public' AND tablename = 'token_replay_state'",
    )
    .fetch_all(pool)
    .await
    .expect("token_replay_state indexes");
    assert!(
        replay_indexes.contains(&"token_replay_state_expires_idx".to_owned()),
        "existing replay expiry index must remain: {replay_indexes:?}"
    );
}

#[tokio::test]
async fn app_token_seed_is_concurrent_idempotent_and_preserves_replay_schema() {
    let migrations = bundled_migrations().expect("load bundled migrations");
    let Some((_pg, fresh, pool)) = fixture("app_token_ha_migration").await else {
        return;
    };
    let first_pool = fresh.pool().await.expect("first startup pool");
    let second_pool = fresh.pool().await.expect("second startup pool");

    // Two startup runners race for the same fresh database. The advisory lock
    // must serialize them so the seed and every other migration apply once.
    let (first, second) = tokio::join!(
        migrate(&first_pool, &migrations, MigrateDirection::Up),
        migrate(&second_pool, &migrations, MigrateDirection::Up)
    );
    let first = first.expect("first startup migration");
    let second = second.expect("second startup migration");
    assert_eq!(
        first.applied.len() + second.applied.len(),
        migrations.len(),
        "concurrent startup must apply the chain exactly once: {first:?} {second:?}"
    );

    let app_key = app_key_state(&pool).await;
    assert_eq!(
        app_key,
        (1, 1),
        "concurrent startup must seed one epoch-1 row"
    );

    // Replaying the seed SQL itself is also harmless, independently of the
    // runner's schema_migrations guard.
    let seed = migrations
        .iter()
        .find(|migration| migration.version == "0048_app_token_ha")
        .expect("0048 app-token HA migration")
        .sql
        .clone();
    sqlx::raw_sql(AssertSqlSafe(seed))
        .execute(&pool)
        .await
        .expect("idempotent app-token seed replay");
    let app_key = app_key_state(&pool).await;
    assert_eq!(app_key, (1, 1));

    // The pre-seeded row makes the first rotation deterministic: 1 -> 2.
    let next_epoch: i64 = sqlx::query_scalar("SELECT bump_coordination_state('app_keys', '')")
        .fetch_one(&pool)
        .await
        .expect("first app-token epoch rotation");
    assert_eq!(next_epoch, 2);

    // 0048 must not add, remove, or retype any part of the existing replay
    // ledger schema. These are the columns and constraints created by 0039.
    assert_replay_schema(&pool).await;

    let second_run = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("idempotent runner rerun");
    assert!(
        second_run.is_noop(),
        "unexpected reapplication: {second_run:?}"
    );

    // Exercise the manual Down mirror and a subsequent runner reapply. The
    // runner is forward-only, so the version row is removed explicitly just as
    // it is for the existing HA down-mirror tests.
    sqlx::raw_sql("DELETE FROM coordination_state WHERE key = 'app_keys';")
        .execute(&pool)
        .await
        .expect("0048 manual Down mirror");
    sqlx::query("DELETE FROM schema_migrations WHERE version = '0048_app_token_ha'")
        .execute(&pool)
        .await
        .expect("un-record 0048");
    let reapplied = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("0048 reapply after manual Down");
    assert!(
        reapplied.applied.contains(&"0048_app_token_ha".to_owned()),
        "0048 must reapply after its Down mirror: {reapplied:?}"
    );
    let app_key = app_key_state(&pool).await;
    assert_eq!(app_key, (1, 1));

    fresh.destroy().await.expect("destroy database");
}
