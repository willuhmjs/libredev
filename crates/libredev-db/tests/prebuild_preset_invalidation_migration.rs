//! Migration-only coverage for preset invalidation and its null semantics.

use libredev_db::testutil::TestPg;
use libredev_db::{FreshDb, MigrateDirection, Migration, bundled_migrations, migrate};
use uuid::Uuid;

const VERSION: &str = "0049_prebuild_preset_invalidation";

async fn setup() -> Option<(TestPg, FreshDb, sqlx::PgPool, Migration, Uuid)> {
    let all = bundled_migrations().expect("load bundled migrations");
    let previous = all
        .iter()
        .filter(|migration| migration.version.as_str() < VERSION)
        .cloned()
        .collect::<Vec<_>>();
    let current = all
        .iter()
        .find(|migration| migration.version == VERSION)
        .expect("0049 migration must be bundled")
        .clone();
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg
        .fresh_db("preset_invalidation")
        .await
        .expect("fresh database");
    let pool = fresh.pool().await.expect("connection pool");
    migrate(&pool, &previous, MigrateDirection::Up)
        .await
        .expect("apply pre-0049 migrations");
    let preset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO template_presets (template_version_id, name)
         VALUES ($1, 'legacy-preset') RETURNING id",
    )
    .bind(Uuid::now_v7())
    .fetch_one(&pool)
    .await
    .expect("legacy preset");
    Some((pg, fresh, pool, current, preset_id))
}

async fn invalidated_is_null(pool: &sqlx::PgPool, preset_id: Uuid) -> bool {
    sqlx::query_scalar("SELECT invalidated_at IS NULL FROM template_presets WHERE id = $1")
        .bind(preset_id)
        .fetch_one(pool)
        .await
        .expect("read invalidated_at")
}

#[tokio::test]
async fn null_semantics_and_manual_down_reapply() {
    let Some((_pg, fresh, pool, current, preset_id)) = setup().await else {
        return;
    };
    migrate(&pool, std::slice::from_ref(&current), MigrateDirection::Up)
        .await
        .expect("apply 0049");
    assert!(invalidated_is_null(&pool, preset_id).await);

    sqlx::query("UPDATE template_presets SET invalidated_at = now() WHERE id = $1")
        .bind(preset_id)
        .execute(&pool)
        .await
        .expect("set invalidation stamp");
    assert!(!invalidated_is_null(&pool, preset_id).await);

    // 0049 is forward-only. Exercise the equivalent manual revert explicitly,
    // then reapply the real migration and require the legacy row to be NULL again.
    sqlx::raw_sql("ALTER TABLE template_presets DROP COLUMN invalidated_at;")
        .execute(&pool)
        .await
        .expect("manual 0049 down");
    sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
        .bind(VERSION)
        .execute(&pool)
        .await
        .expect("un-record 0049");
    let reapplied = migrate(&pool, std::slice::from_ref(&current), MigrateDirection::Up)
        .await
        .expect("reapply 0049");
    assert!(reapplied.applied.contains(&VERSION.to_owned()));
    assert!(invalidated_is_null(&pool, preset_id).await);

    let (data_type, nullable): (String, String) = sqlx::query_as(
        "SELECT data_type, is_nullable FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'template_presets'
           AND column_name = 'invalidated_at'",
    )
    .fetch_one(&pool)
    .await
    .expect("invalidated_at metadata");
    assert_eq!(data_type, "timestamp with time zone");
    assert_eq!(nullable, "YES");
    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn concurrent_startup_applies_0049_once() {
    let Some((_pg, fresh, _pool, current, preset_id)) = setup().await else {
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
        "exactly one runner must apply 0049: {first:?} {second:?}"
    );

    let observer = fresh.pool().await.expect("observer pool");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations WHERE version = $1")
            .bind(VERSION)
            .fetch_one(&observer)
            .await
            .expect("migration count");
    assert_eq!(count, 1);
    assert!(invalidated_is_null(&observer, preset_id).await);
    let second_run = migrate(
        &observer,
        std::slice::from_ref(&current),
        MigrateDirection::Up,
    )
    .await
    .expect("idempotent 0049 rerun");
    assert!(second_run.is_noop());
    fresh.destroy().await.expect("destroy database");
}
