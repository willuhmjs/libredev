#![allow(clippy::pedantic)]

mod pg_support;

use libredev_provisionerd::store::DbStore;
use pg_support::PgContext;
use uuid::Uuid;

const FILE_KIND: i32 = 1;

async fn insert_file_for_creator(ctx: &PgContext, hash: &str, created_by: Uuid, data: &[u8]) {
    sqlx::query(
        "INSERT INTO files (id, hash, kind, created_by, mimetype, data)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::now_v7())
    .bind(hash)
    .bind(FILE_KIND)
    .bind(created_by)
    .bind("application/vnd.libredev.module-archive")
    .bind(data)
    .execute(&ctx.pool)
    .await
    .expect("insert creator file");
}

#[tokio::test]
async fn postgres_file_dedup_same_creator_updates_one_row() {
    let Some(ctx) = PgContext::start("pgfile_same_creator").await else {
        return;
    };
    let sha = vec![7; 32];
    ctx.store
        .put_file(FILE_KIND, &sha, b"first".to_vec())
        .await
        .expect("first system write");
    ctx.store
        .put_file(FILE_KIND, &sha, b"second".to_vec())
        .await
        .expect("same-creator dedup write");

    let rows: Vec<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT created_by, data FROM files WHERE hash = $1 AND kind = $2")
            .bind(hex::encode(&sha))
            .bind(FILE_KIND)
            .fetch_all(&ctx.pool)
            .await
            .expect("read dedup rows");
    assert_eq!(rows.len(), 1, "same creator must deduplicate");
    assert_eq!(rows[0].0, Uuid::nil());
    assert_eq!(rows[0].1.as_slice(), b"second");
    assert_eq!(
        ctx.store.get_file(FILE_KIND, &sha).await.unwrap(),
        Some(b"second".to_vec())
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_file_dedup_different_creators_coexist() {
    let Some(ctx) = PgContext::start("pgfile_different_creator").await else {
        return;
    };
    let sha = vec![8; 32];
    let hash = hex::encode(&sha);
    let other_creator = Uuid::now_v7();
    insert_file_for_creator(&ctx, &hash, other_creator, b"other-creator").await;

    ctx.store
        .put_file(FILE_KIND, &sha, b"system".to_vec())
        .await
        .expect("system write must not collide with another creator");

    let rows: Vec<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT created_by, data FROM files WHERE hash = $1 AND kind = $2")
            .bind(&hash)
            .bind(FILE_KIND)
            .fetch_all(&ctx.pool)
            .await
            .expect("read creator rows");
    assert_eq!(rows.len(), 2, "different creators need separate rows");
    let other = rows
        .iter()
        .find(|(creator, _)| *creator == other_creator)
        .expect("other creator row");
    assert_eq!(
        other.1.as_slice(),
        b"other-creator",
        "other creator data is unchanged"
    );
    let system = rows
        .iter()
        .find(|(creator, _)| *creator == Uuid::nil())
        .expect("system row");
    assert_eq!(system.1.as_slice(), b"system");
    assert_eq!(
        ctx.store.get_file(FILE_KIND, &sha).await.unwrap(),
        Some(b"system".to_vec()),
        "provisioner reads must select the system writer's row"
    );
    ctx.finish().await;
}

#[tokio::test]
async fn postgres_file_system_writer_uses_nil_creator() {
    let Some(ctx) = PgContext::start("pgfile_system_writer").await else {
        return;
    };
    let sha = vec![9; 32];
    ctx.store
        .put_file(FILE_KIND, &sha, b"system-data".to_vec())
        .await
        .expect("system write");

    let created_by: Uuid =
        sqlx::query_scalar("SELECT created_by FROM files WHERE hash = $1 AND kind = $2")
            .bind(hex::encode(&sha))
            .bind(FILE_KIND)
            .fetch_one(&ctx.pool)
            .await
            .expect("read system creator");
    assert_eq!(created_by, Uuid::nil());
    assert_eq!(
        ctx.store.get_file(FILE_KIND, &sha).await.unwrap(),
        Some(b"system-data".to_vec())
    );
    ctx.finish().await;
}
