//! Focused tests for the forward coder-agents schema migration.

use libredev_db::testutil::TestPg;
use libredev_db::{MigrateDirection, Migration, bundled_migrations, migrate};
use uuid::Uuid;

const VERSION: &str = "0050_coder_agents";
const TABLES: &[&str] = &[
    "coder_chats",
    "coder_chat_messages",
    "coder_chat_runs",
    "coder_chat_events",
    "coder_attachments",
    "ai_providers",
    "ai_provider_credentials",
    "user_ai_provider_credentials",
    "mcp_servers",
    "mcp_credentials",
    "mcp_oauth_states",
    "mcp_oauth_tokens",
    "user_skills",
    "organization_skills",
    "organization_skill_settings",
    "user_skill_preferences",
];

fn migration() -> Migration {
    bundled_migrations()
        .expect("load bundled migrations")
        .into_iter()
        .find(|migration| migration.version == VERSION)
        .expect("0050 coder-agents migration must be bundled")
}

async fn apply_all(pool: &sqlx::PgPool) -> Vec<Migration> {
    let migrations = bundled_migrations().expect("load bundled migrations");
    migrate(pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply bundled migrations");
    migrations
}

async fn insert_chat(pool: &sqlx::PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO coder_chats (id, organization_id, owner_id, title, provider_id, model_id)
         VALUES ($1, $2, $3, 'chat', $4, 'model') RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7())
    .fetch_one(pool)
    .await
    .expect("insert chat")
}

async fn insert_message(
    pool: &sqlx::PgPool,
    chat_id: Uuid,
    number: i64,
    deleted: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO coder_chat_messages (chat_id, message_number, role, content, deleted_at)
         VALUES ($1, $2, 'user', 'content', CASE WHEN $3 THEN now() ELSE NULL END)",
    )
    .bind(chat_id)
    .bind(number)
    .bind(deleted)
    .execute(pool)
    .await?;
    Ok(())
}

async fn insert_run(
    pool: &sqlx::PgPool,
    chat_id: Uuid,
    status: &str,
    deleted: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO coder_chat_runs
             (chat_id, message_id, status, provider_id, model_id, idempotency_key, deleted_at)
         VALUES ($1, $2, $3, $4, 'model', $5, CASE WHEN $6 THEN now() ELSE NULL END)",
    )
    .bind(chat_id)
    .bind(Uuid::now_v7())
    .bind(status)
    .bind(Uuid::now_v7())
    .bind(Uuid::now_v7().to_string())
    .bind(deleted)
    .execute(pool)
    .await?;
    Ok(())
}

async fn append_event(pool: &sqlx::PgPool, chat_id: Uuid) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _: Uuid = sqlx::query_scalar("SELECT id FROM coder_chats WHERE id = $1 FOR UPDATE")
        .bind(chat_id)
        .fetch_one(&mut *tx)
        .await?;
    let event_number: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(event_number), 0) + 1 FROM coder_chat_events WHERE chat_id = $1",
    )
    .bind(chat_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO coder_chat_events (chat_id, event_number, kind, payload)
         VALUES ($1, $2, 'status', '{}'::jsonb)",
    )
    .bind(chat_id)
    .bind(event_number)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(event_number)
}

#[tokio::test]
async fn migration_is_next_and_idempotent() {
    let migrations = bundled_migrations().expect("load bundled migrations");
    let versions: Vec<_> = migrations
        .iter()
        .map(|migration| migration.version.as_str())
        .collect();
    assert_eq!(
        versions
            .iter()
            .filter(|version| **version == VERSION)
            .count(),
        1
    );
    let index = versions
        .iter()
        .position(|version| *version == VERSION)
        .unwrap();
    assert_eq!(versions[index - 1], "0049_prebuild_preset_invalidation");

    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_mid").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    let first = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert!(first.applied.iter().any(|version| version == VERSION));
    let second = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert!(
        second.is_noop(),
        "second startup must be a no-op: {second:?}"
    );
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = ANY($1)",
    )
    .bind(TABLES.to_vec())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        count,
        i64::try_from(TABLES.len()).expect("table count fits in i64")
    );
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn schema_has_live_uniqueness_and_ciphertext_only_secrets() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_schema").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    apply_all(&pool).await;

    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name, column_name FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = ANY($1)",
    )
    .bind(vec![
        "ai_provider_credentials",
        "user_ai_provider_credentials",
        "mcp_credentials",
        "mcp_oauth_states",
        "mcp_oauth_tokens",
        "coder_attachments",
    ])
    .fetch_all(&pool)
    .await
    .unwrap();
    for table in [
        "ai_provider_credentials",
        "user_ai_provider_credentials",
        "mcp_credentials",
    ] {
        for column in ["ciphertext", "key_version", "revision"] {
            assert!(
                columns.iter().any(
                    |(candidate_table, candidate_column)| candidate_table == table
                        && candidate_column == column
                ),
                "missing {table}.{column}"
            );
        }
    }
    for (table, column) in columns {
        assert!(
            !matches!(
                column.as_str(),
                "secret"
                    | "plaintext"
                    | "api_key"
                    | "access_token"
                    | "refresh_token"
                    | "headers"
                    | "pkce_verifier"
            ),
            "plaintext secret column found: {table}.{column}"
        );
    }

    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' \
         AND indexname = ANY($1)",
    )
    .bind(vec![
        "coder_chat_runs_one_active",
        "coder_chat_messages_number_live",
        "coder_chat_events_number_live",
        "user_ai_provider_credentials_user_provider_live",
        "user_skills_name_live",
        "organization_skills_name_live",
    ])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(indexes.len(), 6, "missing live unique indexes: {indexes:?}");
    let active_definition: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes \
         WHERE schemaname = 'public' AND indexname = 'coder_chat_runs_one_active'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(active_definition.contains("deleted_at IS NULL"));
    assert!(active_definition.contains("queued") && active_definition.contains("running"));
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn concurrent_startup_applies_0050_once() {
    let all = bundled_migrations().expect("load bundled migrations");
    let current = migration();
    let previous: Vec<Migration> = all
        .iter()
        .filter(|migration| migration.version != VERSION)
        .cloned()
        .collect();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_race").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &previous, MigrateDirection::Up)
        .await
        .unwrap();
    drop(pool);

    let first_pool = fresh.pool().await.unwrap();
    let second_pool = fresh.pool().await.unwrap();
    let first = {
        let migrations = vec![current.clone()];
        tokio::spawn(async move { migrate(&first_pool, &migrations, MigrateDirection::Up).await })
    };
    let second = {
        let migrations = vec![current];
        tokio::spawn(async move { migrate(&second_pool, &migrations, MigrateDirection::Up).await })
    };
    let (first, second) = tokio::join!(first, second);
    let first = first.unwrap().unwrap();
    let second = second.unwrap().unwrap();
    assert!(
        (first.applied.len() == 1 && second.is_noop())
            || (second.applied.len() == 1 && first.is_noop()),
        "exactly one runner should apply 0050: {first:?} {second:?}"
    );
    let observer = fresh.pool().await.unwrap();
    let count =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM schema_migrations WHERE version = $1")
            .bind(VERSION)
            .fetch_one(&observer)
            .await
            .unwrap();
    assert_eq!(count, 1);
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn failed_0050_rolls_back_all_tables() {
    let all = bundled_migrations().expect("load bundled migrations");
    let previous: Vec<Migration> = all
        .iter()
        .filter(|migration| migration.version != VERSION)
        .cloned()
        .collect();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_rollback").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &previous, MigrateDirection::Up)
        .await
        .unwrap();
    let broken = Migration::new(
        VERSION,
        format!(
            "{}\nINSERT INTO table_that_does_not_exist VALUES (1);\n",
            migration().sql
        ),
    );
    let error = migrate(&pool, std::slice::from_ref(&broken), MigrateDirection::Up)
        .await
        .unwrap_err();
    assert!(error.to_string().contains(VERSION));
    let table = sqlx::query_scalar::<_, Option<String>>("SELECT to_regclass('coder_chats')::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(table, None, "failed migration left a partial table");
    let recorded =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM schema_migrations WHERE version = $1")
            .bind(VERSION)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(recorded, 0);
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn live_uniqueness_and_active_run_guards() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_live_guards").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    apply_all(&pool).await;
    let chat_id = insert_chat(&pool).await;

    insert_message(&pool, chat_id, 1, false).await.unwrap();
    assert!(insert_message(&pool, chat_id, 1, false).await.is_err());
    insert_message(&pool, chat_id, 1, true).await.unwrap();

    insert_run(&pool, chat_id, "queued", false).await.unwrap();
    assert!(insert_run(&pool, chat_id, "running", false).await.is_err());
    insert_run(&pool, chat_id, "succeeded", false)
        .await
        .unwrap();
    insert_run(&pool, chat_id, "running", true).await.unwrap();

    let indexes: Vec<(String, String)> = sqlx::query_as(
        "SELECT indexname, indexdef FROM pg_indexes
         WHERE schemaname = 'public' AND indexname = ANY($1)",
    )
    .bind(vec![
        "coder_chat_messages_number_live",
        "coder_chat_runs_one_active",
        "coder_chat_runs_idempotency_live",
        "coder_chat_events_number_live",
        "coder_attachments_content_live",
        "ai_providers_name_live",
        "user_ai_provider_credentials_user_provider_live",
        "mcp_servers_name_live",
        "mcp_oauth_states_single_use_live",
        "mcp_oauth_tokens_user_server_live",
        "user_skills_name_live",
        "organization_skills_name_live",
    ])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        indexes.len(),
        12,
        "missing live unique indexes: {indexes:?}"
    );
    for (name, definition) in indexes {
        assert!(definition.contains("UNIQUE"), "{name} is not unique");
        assert!(
            definition.contains("deleted_at IS NULL"),
            "{name} is not live-row scoped: {definition}"
        );
    }
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn concurrent_event_numbering_is_serialized() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_event_race").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    apply_all(&pool).await;
    let chat_id = insert_chat(&pool).await;
    let first_pool = fresh.pool().await.unwrap();
    let second_pool = fresh.pool().await.unwrap();
    let first = tokio::spawn(async move { append_event(&first_pool, chat_id).await });
    let second = tokio::spawn(async move { append_event(&second_pool, chat_id).await });
    let (first, second) = tokio::join!(first, second);
    let mut numbers = vec![first.unwrap().unwrap(), second.unwrap().unwrap()];
    numbers.sort_unstable();
    assert_eq!(
        numbers,
        vec![1, 2],
        "chat-row lock must serialize numbering"
    );

    let duplicate = sqlx::query(
        "INSERT INTO coder_chat_events (chat_id, event_number, kind, payload)
         VALUES ($1, 1, 'status', '{}'::jsonb)",
    )
    .bind(chat_id)
    .execute(&pool)
    .await;
    assert!(
        duplicate.is_err(),
        "live duplicate event number was accepted"
    );
    sqlx::query(
        "INSERT INTO coder_chat_events (chat_id, event_number, kind, payload, deleted_at)
         VALUES ($1, 1, 'status', '{}'::jsonb, now())",
    )
    .bind(chat_id)
    .execute(&pool)
    .await
    .expect("deleted event rows must not participate in live uniqueness");
    let live_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM coder_chat_events WHERE chat_id = $1 AND deleted_at IS NULL",
    )
    .bind(chat_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_count, 2);
    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn all_tables_and_credential_columns_are_encrypted() {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("ca_schema_audit").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    apply_all(&pool).await;

    let actual_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = ANY($1) ORDER BY table_name",
    )
    .bind(TABLES.to_vec())
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut expected_tables = TABLES.iter().map(ToString::to_string).collect::<Vec<_>>();
    expected_tables.sort();
    assert_eq!(actual_tables, expected_tables);
    assert_eq!(actual_tables.len(), 16);

    let credential_tables = vec![
        "coder_chat_runs",
        "coder_attachments",
        "ai_provider_credentials",
        "user_ai_provider_credentials",
        "mcp_credentials",
        "mcp_oauth_states",
        "mcp_oauth_tokens",
    ];
    let columns: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT table_name, column_name, data_type FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = ANY($1)",
    )
    .bind(credential_tables)
    .fetch_all(&pool)
    .await
    .unwrap();
    for (table, column, data_type) in [
        ("coder_chat_runs", "lease_token_ciphertext", "bytea"),
        ("coder_chat_runs", "lease_key_version", "integer"),
        ("coder_attachments", "ciphertext", "bytea"),
        ("coder_attachments", "key_version", "integer"),
        ("ai_provider_credentials", "ciphertext", "bytea"),
        ("ai_provider_credentials", "key_version", "integer"),
        ("user_ai_provider_credentials", "ciphertext", "bytea"),
        ("user_ai_provider_credentials", "key_version", "integer"),
        ("mcp_credentials", "ciphertext", "bytea"),
        ("mcp_credentials", "key_version", "integer"),
        ("mcp_oauth_states", "pkce_verifier_ciphertext", "bytea"),
        ("mcp_oauth_states", "pkce_key_version", "integer"),
        ("mcp_oauth_tokens", "access_token_ciphertext", "bytea"),
        ("mcp_oauth_tokens", "access_key_version", "integer"),
        ("mcp_oauth_tokens", "refresh_token_ciphertext", "bytea"),
        ("mcp_oauth_tokens", "refresh_key_version", "integer"),
    ] {
        assert!(
            columns
                .iter()
                .any(|(candidate_table, candidate_column, candidate_type)| {
                    candidate_table == table
                        && candidate_column == column
                        && candidate_type == data_type
                }),
            "missing encrypted column {table}.{column} ({data_type})"
        );
    }
    for (table, column, _) in columns {
        assert!(
            !matches!(
                column.as_str(),
                "secret"
                    | "plaintext"
                    | "api_key"
                    | "access_token"
                    | "refresh_token"
                    | "headers"
                    | "pkce_verifier"
            ),
            "plaintext secret column found: {table}.{column}"
        );
    }
    fresh.destroy().await.unwrap();
}
