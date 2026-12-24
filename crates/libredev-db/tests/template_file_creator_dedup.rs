//! PostgreSQL regressions for the creator-scoped template file key.

use libredev_db::{FreshDb, MigrateDirection, Migration, TestPg, bundled_migrations, migrate};
use uuid::Uuid;

const VERSION: &str = "0030_template_file_creator_dedup";

async fn fixture(tag: &str) -> Option<(TestPg, FreshDb, sqlx::PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool");
    Some((pg, fresh, pool))
}

#[tokio::test]
async fn creator_key_allows_distinct_creators() {
    let Some((_pg, fresh, pool)) = fixture("template-file-creator-key").await else {
        return;
    };
    let migrations = bundled_migrations().expect("load bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("complete migration chain");

    let constraints: Vec<(String, String)> = sqlx::query_as(
        "SELECT conname, pg_get_constraintdef(oid) \
         FROM pg_constraint WHERE conrelid = 'files'::regclass",
    )
    .fetch_all(&pool)
    .await
    .expect("file constraints");
    assert!(
        constraints
            .iter()
            .any(|(name, definition)| name == "files_pkey"
                && definition.contains("PRIMARY KEY (id)")),
        "id primary key: {constraints:?}"
    );
    assert!(
        constraints.iter().any(|(name, definition)| {
            name == "files_hash_kind_created_by_key"
                && definition.contains("UNIQUE (hash, kind, created_by)")
        }),
        "creator-scoped unique key: {constraints:?}"
    );

    let hash = "a".repeat(64);
    let creator_a = Uuid::now_v7();
    let creator_b = Uuid::now_v7();
    for creator in [creator_a, creator_b] {
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(Uuid::now_v7())
        .bind(&hash)
        .bind(creator)
        .bind(b"same bytes".to_vec())
        .execute(&pool)
        .await
        .expect("distinct creator row");
    }
    let duplicate = sqlx::query(
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
         VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
    )
    .bind(Uuid::now_v7())
    .bind(&hash)
    .bind(creator_a)
    .bind(b"same bytes".to_vec())
    .execute(&pool)
    .await;
    assert!(duplicate.is_err(), "same creator/content must conflict");

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM files WHERE hash = $1 AND kind = 0")
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .expect("count rows");
    assert_eq!(rows, 2, "one row per creator");

    pool.close().await;
    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn legacy_rows_are_backfilled_and_merged_with_link_remap() {
    let Some((_pg, fresh, pool)) = fixture("template-file-legacy-dedup").await else {
        return;
    };
    let migrations = bundled_migrations().expect("load bundled migrations");
    let pre: Vec<Migration> = migrations
        .iter()
        .filter(|migration| migration.version != VERSION)
        .cloned()
        .collect();
    migrate(&pool, &pre, MigrateDirection::Up)
        .await
        .expect("pre-0030 migrations");

    // Simulate an older/hand-built files table in which the global key and
    // identity constraints were absent.  The migration must repair these rows
    // without requiring a fresh database.
    for statement in [
        "ALTER TABLE files DROP CONSTRAINT files_pkey",
        "ALTER TABLE files ALTER COLUMN id DROP NOT NULL",
        "ALTER TABLE files ALTER COLUMN created_by DROP NOT NULL",
        "ALTER TABLE files ALTER COLUMN kind DROP NOT NULL",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect("prepare legacy files schema");
    }

    let hash = "b".repeat(64);
    let other_hash = "c".repeat(64);
    let creator_a = Uuid::now_v7();
    let creator_b = Uuid::now_v7();
    let id_a = Uuid::now_v7();
    let id_b = Uuid::now_v7();
    let id_c = Uuid::now_v7();
    for (id, creator) in [(id_a, creator_a), (id_b, creator_a), (id_c, creator_b)] {
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(id)
        .bind(&hash)
        .bind(creator)
        .bind(b"same bytes".to_vec())
        .execute(&pool)
        .await
        .expect("legacy file row");
    }
    sqlx::query(
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
         VALUES (NULL, $1, NULL, 'application/octet-stream', $2, NULL)",
    )
    .bind(&other_hash)
    .bind(b"legacy bytes".to_vec())
    .execute(&pool)
    .await
    .expect("legacy null identity row");

    let version_id = Uuid::now_v7();
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_versions \
             (id, organization_id, name, created_by, import_job_id, source_file_id, module_cache_file_id) \
         VALUES ($1, $2, 'legacy', $3, $4, $5, $5)",
    )
    .bind(version_id)
    .bind(Uuid::now_v7())
    .bind(creator_a)
    .bind(job_id)
    .bind(id_b)
    .execute(&pool)
    .await
    .expect("legacy template version");
    sqlx::query(
        "INSERT INTO provisioner_jobs \
             (id, organization_id, initiator_id, job_type, provisioner, input, state_file_id) \
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb, $4)",
    )
    .bind(job_id)
    .bind(Uuid::now_v7())
    .bind(creator_a)
    .bind(id_b)
    .execute(&pool)
    .await
    .expect("legacy provisioner job");

    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply 0030");
    assert_eq!(outcome.applied, vec![VERSION.to_owned()]);

    let canonical_id: Uuid =
        sqlx::query_scalar("SELECT id FROM files WHERE hash = $1 AND created_by = $2 AND kind = 0")
            .bind(&hash)
            .bind(creator_a)
            .fetch_one(&pool)
            .await
            .expect("canonical creator row");
    let source_file_id: Uuid =
        sqlx::query_scalar("SELECT source_file_id FROM template_versions WHERE id = $1")
            .bind(version_id)
            .fetch_one(&pool)
            .await
            .expect("remapped source link");
    assert_eq!(source_file_id, canonical_id);
    let module_cache_file_id: Uuid =
        sqlx::query_scalar("SELECT module_cache_file_id FROM template_versions WHERE id = $1")
            .bind(version_id)
            .fetch_one(&pool)
            .await
            .expect("remapped module link");
    assert_eq!(module_cache_file_id, canonical_id);
    let state_file_id: Uuid =
        sqlx::query_scalar("SELECT state_file_id FROM provisioner_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&pool)
            .await
            .expect("remapped state link");
    assert_eq!(state_file_id, canonical_id);

    let legacy: (Uuid, Uuid, i32) =
        sqlx::query_as("SELECT id, created_by, kind FROM files WHERE hash = $1")
            .bind(&other_hash)
            .fetch_one(&pool)
            .await
            .expect("backfilled legacy row");
    assert!(!legacy.0.is_nil(), "missing legacy id was backfilled");
    assert!(
        !legacy.1.is_nil() && legacy.1 != creator_a && legacy.1 != creator_b,
        "unknown legacy creator must not inherit the provisioner-system identity"
    );
    assert_eq!(legacy.2, 0);
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM files WHERE hash = $1")
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .expect("remaining logical rows");
    assert_eq!(remaining, 2, "one row per creator after merging duplicates");
    let (total_rows, distinct_ids): (i64, i64) =
        sqlx::query_as("SELECT count(*), count(DISTINCT id) FROM files")
            .fetch_one(&pool)
            .await
            .expect("id uniqueness check");
    assert_eq!(total_rows, distinct_ids, "every file has a unique id");

    pool.close().await;
    fresh.destroy().await.expect("destroy database");
}
