//! Migration-only coverage for `0053_idpsync_settings`.
//!
//! The bundled runner is forward-only, so the Down mirror is exercised by the
//! same manual drop/un-record/reapply pattern used by the other new tables.

use libredev_db::testutil::TestPg;
use libredev_db::{FreshDb, MigrateDirection, Migration, bundled_migrations, migrate};
use sqlx::PgPool;
use uuid::Uuid;

const VERSION: &str = "0053_idpsync_settings";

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
        .expect("0053 IdP-sync migration must be bundled")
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
        .expect("apply pre-0053 migrations");
    Some((pg, fresh, pool, current))
}

async fn apply_current(pool: &PgPool, current: &Migration) {
    let outcome = migrate(pool, std::slice::from_ref(current), MigrateDirection::Up)
        .await
        .expect("apply 0053");
    assert!(outcome.applied.contains(&VERSION.to_owned()));
}

async fn seed_row(pool: &PgPool, organization_id: Uuid, kind: &str) {
    sqlx::query(
        "INSERT INTO idpsync_settings
             (organization_id, kind, document, updated_by)
         VALUES ($1, $2, $3::jsonb, $4)",
    )
    .bind(organization_id)
    .bind(kind)
    .bind(r#"{"v":1}"#)
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("seed settings row");
}

#[tokio::test]
async fn fresh_schema_is_contracted_and_rerun_is_idempotent() {
    let Some((_pg, fresh, pool, current)) = setup("idpsync_settings_contract").await else {
        return;
    };
    apply_current(&pool, &current).await;

    let columns: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT column_name, data_type, is_nullable, column_default
         FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'idpsync_settings'
         ORDER BY ordinal_position",
    )
    .fetch_all(&pool)
    .await
    .expect("column contract");
    let shape: Vec<(&str, &str, &str)> = columns
        .iter()
        .map(|(name, kind, nullable, _)| (name.as_str(), kind.as_str(), nullable.as_str()))
        .collect();
    assert_eq!(
        shape,
        vec![
            ("organization_id", "uuid", "NO"),
            ("kind", "text", "NO"),
            ("document", "jsonb", "NO"),
            ("revision", "bigint", "NO"),
            ("updated_by", "uuid", "NO"),
            ("updated_at", "timestamp with time zone", "NO"),
        ]
    );
    let default = |name: &str| {
        columns
            .iter()
            .find(|(column, ..)| column == name)
            .and_then(|(_, _, _, default)| default.clone())
            .unwrap_or_default()
    };
    assert_eq!(default("revision"), "1");
    assert_eq!(default("updated_at"), "now()");

    let primary_key: Vec<String> = sqlx::query_scalar(
        "SELECT kcu.column_name
         FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON kcu.constraint_catalog = tc.constraint_catalog
          AND kcu.constraint_schema = tc.constraint_schema
          AND kcu.constraint_name = tc.constraint_name
         WHERE tc.table_schema = 'public'
           AND tc.table_name = 'idpsync_settings'
           AND tc.constraint_type = 'PRIMARY KEY'
         ORDER BY kcu.ordinal_position",
    )
    .fetch_all(&pool)
    .await
    .expect("primary key");
    assert_eq!(primary_key, vec!["organization_id", "kind"]);

    let foreign_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.table_constraints
         WHERE table_schema = 'public' AND table_name = 'idpsync_settings'
           AND constraint_type = 'FOREIGN KEY'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(foreign_keys, 0);
    let checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.check_constraints
         WHERE constraint_schema = 'public'
           AND constraint_name LIKE 'idpsync_settings_%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(checks, 3, "kind, revision, and JSON-object checks");
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes
         WHERE schemaname = 'public' AND tablename = 'idpsync_settings'
         ORDER BY indexname",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(indexes, vec!["idpsync_settings_pkey"]);
    let triggers: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_trigger t
         JOIN pg_class c ON c.oid = t.tgrelid
         WHERE c.relname = 'idpsync_settings' AND NOT t.tgisinternal",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(triggers, 0);

    seed_row(&pool, Uuid::nil(), "organization_sync").await;
    seed_row(&pool, Uuid::now_v7(), "group_sync").await;
    assert!(
        sqlx::query(
            "INSERT INTO idpsync_settings (organization_id, kind, document, updated_by)
             VALUES ($1, 'not_a_kind', $2::jsonb, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(r#"{"v":1}"#)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO idpsync_settings (organization_id, kind, document, revision, updated_by)
             VALUES ($1, 'role_sync', $2::jsonb, 0, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(r#"{"v":1}"#)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .is_err()
    );
    assert!(
        sqlx::query(
            "INSERT INTO idpsync_settings (organization_id, kind, document, updated_by)
             VALUES ($1, 'role_sync', $2::jsonb, $3)",
        )
        .bind(Uuid::now_v7())
        .bind("[]")
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .is_err()
    );

    let rerun = migrate(&pool, std::slice::from_ref(&current), MigrateDirection::Up)
        .await
        .expect("idempotent rerun");
    assert!(rerun.is_noop());
    let recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations WHERE version = $1")
            .bind(VERSION)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(recorded, 1);
    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn concurrent_startup_applies_0053_once() {
    let Some((_pg, fresh, _pool, current)) = setup("idpsync_settings_concurrent").await else {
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
        "exactly one runner must apply 0053: {first:?} {second:?}"
    );

    let observer = fresh.pool().await.expect("observer pool");
    let recorded: i64 =
        sqlx::query_scalar("SELECT count(*) FROM schema_migrations WHERE version = $1")
            .bind(VERSION)
            .fetch_one(&observer)
            .await
            .unwrap();
    assert_eq!(recorded, 1);
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = 'idpsync_settings'",
    )
    .fetch_one(&observer)
    .await
    .unwrap();
    assert_eq!(tables, 1);
    assert!(
        migrate(
            &observer,
            std::slice::from_ref(&current),
            MigrateDirection::Up
        )
        .await
        .unwrap()
        .is_noop()
    );
    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn manual_down_reapply_0053() {
    let Some((_pg, fresh, pool, current)) = setup("idpsync_settings_down").await else {
        return;
    };
    apply_current(&pool, &current).await;
    seed_row(&pool, Uuid::nil(), "organization_sync").await;

    sqlx::raw_sql("DROP TABLE idpsync_settings;")
        .execute(&pool)
        .await
        .expect("manual 0053 down");
    sqlx::query("DELETE FROM schema_migrations WHERE version = $1")
        .bind(VERSION)
        .execute(&pool)
        .await
        .expect("un-record 0053");
    let gone: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = 'idpsync_settings'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(gone, 0);

    let reapplied = migrate(&pool, std::slice::from_ref(&current), MigrateDirection::Up)
        .await
        .expect("reapply 0053");
    assert!(reapplied.applied.contains(&VERSION.to_owned()));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM idpsync_settings")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "reapplied table starts empty");
    seed_row(&pool, Uuid::now_v7(), "role_sync").await;
    fresh.destroy().await.expect("destroy database");
}
