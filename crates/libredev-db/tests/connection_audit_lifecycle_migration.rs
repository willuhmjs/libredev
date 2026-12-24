//! Migration-only coverage for 0054 (connection-audit attribution and
//! destination): the end-user nullability, the `destination` column, the
//! attribution table's shape, manual Down-mirror rollback semantics, and
//! reapply idempotence.

use libredev_db::testutil::TestPg;
use libredev_db::{FreshDb, MigrateDirection, Migration, bundled_migrations, migrate};
use uuid::Uuid;

const VERSION: &str = "0054_connection_audit_lifecycle";

async fn setup() -> Option<(TestPg, FreshDb, sqlx::PgPool, Migration, Uuid, Uuid)> {
    let all = bundled_migrations().expect("load bundled migrations");
    let previous = all
        .iter()
        .filter(|migration| migration.version.as_str() < VERSION)
        .cloned()
        .collect::<Vec<_>>();
    let current = all
        .iter()
        .find(|migration| migration.version == VERSION)
        .expect("0054 migration must be bundled")
        .clone();
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg
        .fresh_db("conn_audit_lifecycle")
        .await
        .expect("fresh database");
    let pool = fresh.pool().await.expect("connection pool");
    migrate(&pool, &previous, MigrateDirection::Up)
        .await
        .expect("apply pre-0054 migrations");
    // A legacy pre-0054 row: NOT NULL user_id still holds, attributed the
    // way the old reporter wrote it.
    let organization = Uuid::now_v7();
    let legacy_user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO connection_logs (organization_id, workspace_id, user_id, method, connect_time) \
         VALUES ($1, $2, $3, 'reconnecting_pty', now())",
    )
    .bind(organization)
    .bind(Uuid::now_v7())
    .bind(legacy_user)
    .execute(&pool)
    .await
    .expect("legacy connection row");
    Some((pg, fresh, pool, current, organization, legacy_user))
}

async fn apply(pool: &sqlx::PgPool, current: &Migration) {
    let outcome = migrate(pool, std::slice::from_ref(current), MigrateDirection::Up)
        .await
        .expect("apply 0054");
    assert!(outcome.applied.contains(&VERSION.to_owned()));
}

#[tokio::test]
async fn nullable_users_destination_and_attribution_shape() {
    let Some((_pg, fresh, pool, current, organization, _legacy_user)) = setup().await else {
        return;
    };
    apply(&pool, &current).await;

    let (nullable,): (String,) = sqlx::query_as(
        "SELECT is_nullable FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'connection_logs' \
            AND column_name = 'user_id'",
    )
    .fetch_one(&pool)
    .await
    .expect("user_id metadata");
    assert_eq!(nullable, "YES", "0054 makes the end user nullable");

    let (destination_type,): (String,) = sqlx::query_as(
        "SELECT data_type FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'connection_logs' \
            AND column_name = 'destination'",
    )
    .fetch_one(&pool)
    .await
    .expect("destination column must exist");
    assert_eq!(destination_type, "text");

    // Unknown end users are representable; destinations persist.
    sqlx::query(
        "INSERT INTO connection_logs (organization_id, workspace_id, user_id, method, \
         connect_time, destination, client_session_id) \
         VALUES ($1, $2, NULL, 'port_forwarding', now(), '127.0.0.1:5432', 'sess-1')",
    )
    .bind(organization)
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .expect("unknown-user row");

    // The attribution table exists with its correlation key, and the
    // refresh-on-reattach upsert works.
    let agent = Uuid::now_v7();
    let (first_user, second_user) = (Uuid::now_v7(), Uuid::now_v7());
    for user in [first_user, second_user] {
        sqlx::query(
            "INSERT INTO connection_log_attributions \
             (agent_id, client_session_id, user_id, organization_id, workspace_id) \
             VALUES ($1, 'sess-1', $2, $3, $4) \
             ON CONFLICT (agent_id, client_session_id) \
               DO UPDATE SET user_id = EXCLUDED.user_id, granted_at = now()",
        )
        .bind(agent)
        .bind(user)
        .bind(organization)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .expect("attribution upsert");
    }
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connection_log_attributions WHERE client_session_id = 'sess-1'",
    )
    .fetch_one(&pool)
    .await
    .expect("attribution count");
    assert_eq!(rows, 1, "one correlation per (agent, session)");
    let attributed: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM connection_log_attributions WHERE agent_id = $1",
    )
    .bind(agent)
    .fetch_one(&pool)
    .await
    .expect("refreshed grant");
    assert_eq!(attributed, second_user, "re-attach refreshes the grant");

    // The partial index covers exactly the unattributed rows.
    let index: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_indexes WHERE tablename = 'connection_logs' \
           AND indexname = 'connection_logs_unattributed_session'",
    )
    .fetch_one(&pool)
    .await
    .expect("index lookup");
    assert_eq!(index, 1);

    fresh.destroy().await.expect("destroy database");
}

#[tokio::test]
async fn down_mirror_rolls_back_and_reapply_is_idempotent() {
    let Some((_pg, fresh, pool, current, organization, legacy_user)) = setup().await else {
        return;
    };
    apply(&pool, &current).await;
    // Idempotence: a second runner through the real migration is a noop,
    // and the raw script itself re-executes cleanly (IF NOT EXISTS).
    let rerun = migrate(&pool, std::slice::from_ref(&current), MigrateDirection::Up)
        .await
        .expect("rerun 0054");
    assert!(rerun.is_noop(), "0054 must not re-apply: {rerun:?}");
    sqlx::raw_sql(include_str!(
        "../migrations/0054_connection_audit_lifecycle.sql"
    ))
    .execute(&pool)
    .await
    .expect("0054 statements must be re-executable");

    // An unknown-user row exists after 0054; the documented Down mirror
    // restores the NOT NULL posture via its placeholder backfill.
    sqlx::query(
        "INSERT INTO connection_logs (organization_id, workspace_id, user_id, method, connect_time) \
         VALUES ($1, $2, NULL, 'tunnel', now())",
    )
    .bind(organization)
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .expect("unknown-user row");
    sqlx::raw_sql(
        "DROP INDEX IF EXISTS connection_logs_unattributed_session;
         DROP TABLE IF EXISTS connection_log_attributions;
         ALTER TABLE connection_logs DROP COLUMN IF EXISTS destination;
         UPDATE connection_logs SET user_id = organization_id WHERE user_id IS NULL;
         ALTER TABLE connection_logs ALTER COLUMN user_id SET NOT NULL;
         DELETE FROM schema_migrations WHERE version = '0054_connection_audit_lifecycle';",
    )
    .execute(&pool)
    .await
    .expect("manual 0054 down mirror");
    let (nullable,): (String,) = sqlx::query_as(
        "SELECT is_nullable FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'connection_logs' \
            AND column_name = 'user_id'",
    )
    .fetch_one(&pool)
    .await
    .expect("user_id metadata after down");
    assert_eq!(nullable, "NO", "down mirror restores NOT NULL");
    let orphan: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
          WHERE table_schema = 'public' AND table_name = 'connection_logs' \
            AND column_name = 'destination'",
    )
    .fetch_one(&pool)
    .await
    .expect("destination metadata after down");
    assert_eq!(orphan, 0, "destination drops with the rollback");

    // Reapplying the real migration after the manual down works, leaves
    // the legacy pre-0054 row untouched, and stays recorded exactly once.
    apply(&pool, &current).await;
    let still_legacy: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM connection_logs WHERE user_id = $1",
    )
    .bind(legacy_user)
    .fetch_one(&pool)
    .await
    .expect("legacy row survives");
    assert_eq!(still_legacy, Some(legacy_user));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations WHERE version = $1")
        .bind(VERSION)
        .fetch_one(&pool)
        .await
        .expect("migration count");
    assert_eq!(count, 1);

    fresh.destroy().await.expect("destroy database");
}
