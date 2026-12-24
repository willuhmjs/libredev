//! Isolated validation for the listening-port registry migration.
//!
//! The table has no FK dependencies, so applying this one bundled migration
//! keeps this test independent of other concurrently developed schema lanes.

use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};

#[tokio::test]
async fn listening_ports_migration_creates_shared_latest_state_table() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP: Postgres is unavailable");
        return;
    };
    let fresh: FreshDb = pg
        .fresh_db("listening_ports_migration")
        .await
        .expect("fresh db");
    let pool = fresh.pool().await.expect("pool");
    let migration = bundled_migrations()
        .expect("bundled migrations")
        .into_iter()
        .find(|migration| migration.version == "0040_agent_listening_ports")
        .expect("listening-port migration is bundled");
    let outcome = migrate(&pool, &[migration], MigrateDirection::Up)
        .await
        .expect("apply listening-port migration");
    assert_eq!(outcome.applied, vec!["0040_agent_listening_ports"]);

    let columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
         WHERE table_name = 'agent_listening_ports' \
           AND column_name IN ('agent_id', 'organization_id', 'workspace_id', 'ports', \
                               'collected_at', 'received_at', 'updated_at')",
    )
    .fetch_one(&pool)
    .await
    .expect("column count");
    assert_eq!(columns, 7);
    let indexes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_indexes \
         WHERE tablename = 'agent_listening_ports' \
           AND indexname IN ('agent_listening_ports_collected_idx', \
                             'agent_listening_ports_workspace_idx')",
    )
    .fetch_one(&pool)
    .await
    .expect("index count");
    assert_eq!(indexes, 2);

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}
