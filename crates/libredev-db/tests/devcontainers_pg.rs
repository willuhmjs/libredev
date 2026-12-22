//! Real-Postgres tests for migration `0016_devcontainers` (spec 38 section 5):
//! the agent audience column and the child token allowance, the
//! `workspace_devcontainers` container-handle registry (status vocabulary,
//! uniqueness, limit and bootstrap-pair CHECKs), the single-use bootstrap
//! consume statement shape, the reserved `devcontainer` log source row, and
//! the mirrored Down rollback.
//!
//! KNOWN TRAP: `TestPg` drop reaps its container; every helper keeps the
//! handle alive for the duration of the test.

#![allow(clippy::pedantic)]

use libredev_db::testutil::{FreshDb, TestPg};
use libredev_db::{MigrateDirection, bundled_migrations, migrate};
use sqlx::AssertSqlSafe;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// Exact rollback for `0016_devcontainers.sql`, mirrored from the file's Down
/// block and re-executed as raw SQL (the runner treats on-disk files as
/// forward-only). Both directions are tested below so the mirror cannot
/// silently drift from the forward migration.
const DOWN_0016: &[&str] = &[
    "DROP TABLE IF EXISTS workspace_devcontainers;",
    "DROP INDEX IF EXISTS workspace_agents_parent_idx;",
    "ALTER TABLE workspace_agents DROP CONSTRAINT IF EXISTS workspace_agents_audience;",
    "ALTER TABLE workspace_agents DROP COLUMN IF EXISTS audience;",
    "ALTER TABLE workspace_agents DROP CONSTRAINT IF EXISTS agent_token_or_child;",
    "ALTER TABLE workspace_agents ALTER COLUMN auth_token_hash SET NOT NULL;",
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
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    Some((pg, fresh, pool))
}

async fn column_def(pool: &PgPool, table: &str, column: &str) -> Option<(bool, Option<String>)> {
    sqlx::query_as(
        "SELECT is_nullable = 'YES', column_default
         FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
    )
    .bind(table)
    .bind(column)
    .fetch_optional(pool)
    .await
    .expect("column probe")
}

async fn constraint_exists(pool: &PgPool, name: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_constraint WHERE conname = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("constraint probe")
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

/// Insert a `workspace_agents` row. The schema ships no foreign keys, so
/// fixtures only need the NOT NULL agent columns; `token` models a bytea
/// auth_token_hash and `None` a child row before its bootstrap upgrade.
/// All arguments are test-controlled literals (the AssertSqlSafe convention
/// the neighboring harness tests use for fixtures).
async fn insert_agent(
    pool: &PgPool,
    id: &str,
    name: &str,
    token: Option<&str>,
    parent_id: Option<&str>,
) -> Result<(), sqlx::Error> {
    let token = token.map_or("NULL".to_owned(), |hash| format!("'\\x{hash}'::bytea"));
    let parent = parent_id.map_or("NULL".to_owned(), |id| format!("'{id}'::uuid"));
    sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO workspace_agents
           (id, resource_id, name, auth_token_hash, architecture,
            operating_system, parent_id)
         VALUES ('{id}'::uuid,
                 '11111111-1111-4111-8111-111111111111'::uuid,
                 '{name}',
                 {token},
                 'amd64', 'linux',
                 {parent})"
    )))
    .execute(pool)
    .await
    .map(|_| ())
}

/// Every schema object 0016 promises the DC lanes exists after a full
/// migrate: columns with their nullability and defaults, named constraints,
/// the lookup indexes for the spec's query list, and the full column name set
/// the DC-API, DC-BOOT, and DC-TERM lanes code against.
#[tokio::test]
async fn migration_0016_lands_audience_and_the_devcontainer_registry() {
    let Some((_pg, fresh, pool)) = start("dc016_shape").await else {
        return;
    };

    let (nullable, default) = column_def(&pool, "workspace_agents", "audience")
        .await
        .expect("workspace_agents.audience must exist");
    assert!(!nullable, "audience is NOT NULL");
    assert_eq!(default.as_deref(), Some("'workspace'::text"));
    let (nullable, _) = column_def(&pool, "workspace_agents", "auth_token_hash")
        .await
        .expect("auth_token_hash column");
    assert!(nullable, "0016 drops the auth_token_hash NOT NULL");

    for name in [
        "agent_token_or_child",
        "workspace_agents_audience",
        "workspace_devcontainers_status",
        "workspace_devcontainers_limits_positive",
        "workspace_devcontainers_bootstrap_pair",
    ] {
        assert!(
            constraint_exists(&pool, name).await,
            "missing CHECK constraint {name}"
        );
    }
    for index in [
        "workspace_agents_parent_idx",
        "workspace_devcontainers_org",
        "workspace_devcontainers_parent",
        "workspace_devcontainers_parent_name",
        "workspace_devcontainers_workspace",
        "workspace_devcontainers_container",
        "workspace_devcontainers_live_status",
    ] {
        assert!(index_exists(&pool, index).await, "missing index {index}");
    }

    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'workspace_devcontainers'
         ORDER BY column_name",
    )
    .fetch_all(&pool)
    .await
    .expect("column inventory");
    for column in [
        "id",
        "organization_id",
        "workspace_id",
        "parent_agent_id",
        "agent_id",
        "name",
        "workspace_folder",
        "config_path",
        "image",
        "image_digest",
        "config_hash",
        "container_id",
        "status",
        "error",
        "dirty",
        "bootstrap_token_hash",
        "bootstrap_expires_at",
        "cpu_limit_milli",
        "memory_limit_mb",
        "gpu_ids",
        "forward_ports",
        "created_at",
        "updated_at",
    ] {
        assert!(
            columns.iter().any(|found| found == column),
            "workspace_devcontainers.{column} missing: DC lanes code against this name"
        );
    }

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// `agent_token_or_child` and the audience CHECK behave as spec 38 section 5
/// describes: parents keep tokens, children may be tokenless until their
/// bootstrap upgrade, and the audience vocabulary is closed.
#[tokio::test]
async fn agent_rows_follow_the_audience_and_token_rules() {
    let Some((_pg, fresh, pool)) = start("dc016_agents").await else {
        return;
    };
    let parent = "aaaaaaaa-0000-4000-8000-000000000001";
    let child = "aaaaaaaa-0000-4000-8000-000000000002";

    insert_agent(&pool, parent, "parent", Some("68617368"), None)
        .await
        .expect("a parent agent with a token hash inserts");
    insert_agent(&pool, child, "child", None, Some(parent))
        .await
        .expect("a child agent may exist without a token hash (spec 38 section 5 item 1)");

    let error = insert_agent(
        &pool,
        "aaaaaaaa-0000-4000-8000-000000000003",
        "orphan",
        None,
        None,
    )
    .await
    .expect_err("a tokenless row without a parent violates agent_token_or_child");
    assert!(
        error.to_string().contains("agent_token_or_child"),
        "wrong constraint: {error}"
    );

    let audience: String = sqlx::query_scalar(
        "SELECT audience FROM workspace_agents
         WHERE id = 'aaaaaaaa-0000-4000-8000-000000000001'::uuid",
    )
    .fetch_one(&pool)
    .await
    .expect("audience readback");
    assert_eq!(
        audience, "workspace",
        "agents created through the normal build pipeline default to workspace"
    );

    let error = sqlx::query(
        "UPDATE workspace_agents SET audience = 'root'
         WHERE id = 'aaaaaaaa-0000-4000-8000-000000000002'::uuid",
    )
    .execute(&pool)
    .await
    .expect_err("the audience vocabulary is closed");
    assert!(
        error.to_string().contains("workspace_agents_audience"),
        "wrong constraint: {error}"
    );
    sqlx::query(
        "UPDATE workspace_agents SET audience = 'devcontainer_child'
         WHERE id = 'aaaaaaaa-0000-4000-8000-000000000002'::uuid",
    )
    .execute(&pool)
    .await
    .expect("children carry the devcontainer_child audience");

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// The container-handle row holds the spec 38 shape: defaults land, the two
/// uniqueness rules fire, and the status/limit/bootstrap-pair CHECKs refuse
/// invalid controller states.
#[tokio::test]
async fn devcontainer_rows_hold_the_spec_38_shape() {
    let Some((_pg, fresh, pool)) = start("dc016_rows").await else {
        return;
    };
    let insert = |n: u8| {
        format!(
            "INSERT INTO workspace_devcontainers
               (organization_id, workspace_id, parent_agent_id, agent_id,
                name, workspace_folder, config_path, image, config_hash)
             VALUES ('22222222-2222-4222-8222-222222222222',
                     '33333333-3333-4333-8333-333333333333',
                     'aaaaaaaa-0000-4000-8000-00000000000{n}'::uuid,
                     'bbbbbbbb-0000-4000-8000-00000000000{n}'::uuid,
                     'child-{n}', '/home/libredev/app-{n}',
                     '/home/libredev/app-{n}/.devcontainer/devcontainer.json',
                     'docker.io/library/alpine:latest', 'sha256:cafe')"
        )
    };
    sqlx::query(AssertSqlSafe(insert(1)))
        .execute(&pool)
        .await
        .expect("a configured child inserts with no container and no bootstrap");
    let (status, error_text, dirty, arrays): (String, String, bool, String) = sqlx::query_as(
        "SELECT status, error, dirty, gpu_ids::text || forward_ports::text
         FROM workspace_devcontainers
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid",
    )
    .fetch_one(&pool)
    .await
    .expect("row readback");
    assert_eq!(
        (status.as_str(), error_text.as_str(), dirty),
        ("stopped", "", false),
        "apply-time defaults (spec 38 section 5)"
    );
    assert_eq!(arrays, "{}{}", "array columns default to empty");

    let error = sqlx::query(AssertSqlSafe(insert(1)))
        .execute(&pool)
        .await
        .expect_err("one row per child agent (UNIQUE agent_id)");
    assert!(
        error
            .to_string()
            .contains("workspace_devcontainers_agent_id_key"),
        "wrong constraint: {error}"
    );

    // Same parent and folder under a different child agent id: still refused
    // (UNIQUE parent_agent_id, workspace_folder).
    let reused_folder = insert(1).replace(
        "'bbbbbbbb-0000-4000-8000-000000000001'",
        "'bbbbbbbb-0000-4000-8000-000000000009'",
    );
    let error = sqlx::query(AssertSqlSafe(reused_folder))
        .execute(&pool)
        .await
        .expect_err("one child per parent folder");
    assert!(
        error
            .to_string()
            .contains("workspace_devcontainers_parent_agent_id_workspace_folder_key"),
        "wrong constraint: {error}"
    );

    let error = sqlx::query(
        "UPDATE workspace_devcontainers SET status = 'paused'
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid",
    )
    .execute(&pool)
    .await
    .expect_err("status stays on the DevcontainerStatus vocabulary");
    assert!(
        error.to_string().contains("workspace_devcontainers_status"),
        "wrong constraint: {error}"
    );

    let error = sqlx::query(
        "UPDATE workspace_devcontainers SET cpu_limit_milli = 0
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid",
    )
    .execute(&pool)
    .await
    .expect_err("unset limits are NULL, never zero");
    assert!(
        error
            .to_string()
            .contains("workspace_devcontainers_limits_positive"),
        "wrong constraint: {error}"
    );

    let error = sqlx::query(
        "UPDATE workspace_devcontainers SET bootstrap_expires_at = now()
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid",
    )
    .execute(&pool)
    .await
    .expect_err("a bootstrap expiry without its hash is a half mint");
    assert!(
        error
            .to_string()
            .contains("workspace_devcontainers_bootstrap_pair"),
        "wrong constraint: {error}"
    );

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// The section 5 consume statement shape: a single-row UPDATE guarded by
/// `bootstrap_token_hash IS NOT NULL` returns the bound child exactly once,
/// and clearing the pair returns the row to the no-live-bootstrap state.
#[tokio::test]
async fn bootstrap_consume_is_single_use() {
    let Some((_pg, fresh, pool)) = start("dc016_boot").await else {
        return;
    };
    sqlx::query(
        "INSERT INTO workspace_devcontainers
           (organization_id, workspace_id, parent_agent_id, agent_id,
            name, workspace_folder, config_path, image, config_hash,
            bootstrap_token_hash, bootstrap_expires_at)
         VALUES ('22222222-2222-4222-8222-222222222222',
                 '33333333-3333-4333-8333-333333333333',
                 'aaaaaaaa-0000-4000-8000-000000000001',
                 'bbbbbbbb-0000-4000-8000-000000000001',
                 'child-1', '/home/libredev/app',
                 '/home/libredev/app/devcontainer.json',
                 'docker.io/library/alpine:latest', 'sha256:cafe',
                 '\\x01020304', now() + interval '60 seconds')",
    )
    .execute(&pool)
    .await
    .expect("minted bootstrap inserts");

    let consumed: Option<String> = sqlx::query_scalar(
        "UPDATE workspace_devcontainers
         SET bootstrap_token_hash = NULL, bootstrap_expires_at = NULL,
             updated_at = now()
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid
           AND bootstrap_token_hash IS NOT NULL
           AND bootstrap_expires_at > now()
         RETURNING agent_id::text",
    )
    .fetch_optional(&pool)
    .await
    .expect("consume update");
    assert_eq!(
        consumed.as_deref(),
        Some("bbbbbbbb-0000-4000-8000-000000000001"),
        "the first hello consumes the bootstrap and returns the bound child"
    );

    let replay: Option<String> = sqlx::query_scalar(
        "UPDATE workspace_devcontainers
         SET bootstrap_token_hash = NULL, bootstrap_expires_at = NULL
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid
           AND bootstrap_token_hash IS NOT NULL
         RETURNING agent_id::text",
    )
    .fetch_optional(&pool)
    .await
    .expect("replay attempt");
    assert_eq!(
        replay, None,
        "a second upgrade finds no live bootstrap (spec 38 section 4)"
    );

    let (hash_null, expiry_null): (bool, bool) = sqlx::query_as(
        "SELECT bootstrap_token_hash IS NULL, bootstrap_expires_at IS NULL
         FROM workspace_devcontainers
         WHERE agent_id = 'bbbbbbbb-0000-4000-8000-000000000001'::uuid",
    )
    .fetch_one(&pool)
    .await
    .expect("row readback");
    assert!(
        hash_null && expiry_null,
        "consume clears the whole pair, leaving the row upgrade-complete"
    );

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// Spec 38 section 5 item 4: the reserved per-child `devcontainer` log source
/// is an ordinary `workspace_agent_log_sources` row (server-written, fixed
/// UUIDv5 id), so the schema needs no change and the child's own script
/// sources coexist with it.
#[tokio::test]
async fn reserved_devcontainer_log_source_needs_no_schema_change() {
    let Some((_pg, fresh, pool)) = start("dc016_logs").await else {
        return;
    };
    let child = "bbbbbbbb-0000-4000-8000-000000000001";
    // The reserved id is UUIDv5(namespace = the child agent id, name = ASCII
    // "devcontainer-log/v1") per RFC 9562 section 4.3; the literal below is
    // that derivation for this fixture child and pins the id shape the apply
    // transaction must write (the reservation itself, 409 LDC05, is agent-API
    // behavior, not a schema constraint).
    let reserved = "44a8c79b-6ed4-59e5-a756-f090008d9391";
    sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO workspace_agent_log_sources (id, workspace_agent_id, display_name)
         VALUES ('{reserved}'::uuid, '{child}'::uuid, 'devcontainer')"
    )))
    .execute(&pool)
    .await
    .expect("the server-owned reserved source row inserts");
    sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO workspace_agent_log_sources (workspace_agent_id, display_name)
         VALUES ('{child}'::uuid, 'setup')"
    )))
    .execute(&pool)
    .await
    .expect("the child may still register its own script sources (spec 38 section 9)");

    let names: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT display_name FROM workspace_agent_log_sources
         WHERE workspace_agent_id = '{child}'::uuid ORDER BY display_name"
    )))
    .fetch_all(&pool)
    .await
    .expect("source listing");
    assert_eq!(names, vec!["devcontainer".to_owned(), "setup".to_owned()]);

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}

/// 0016's Down block is pinned statement-for-statement, actually reverts the
/// schema, and the forward file re-applies over the reverted schema.
#[tokio::test]
async fn down_0016_mirrors_the_file_and_reapplies_forward() {
    let Some((_pg, fresh, pool)) = start("dc016_down").await else {
        return;
    };
    let text = std::fs::read_to_string(
        libredev_db::default_migrations_dir().join("0016_devcontainers.sql"),
    )
    .expect("read 0016");
    for statement in DOWN_0016 {
        assert!(
            text.contains(&format!("--   {statement}")),
            "0016's Down block lost the mirrored statement: {statement}"
        );
    }
    for statement in DOWN_0016 {
        sqlx::query(AssertSqlSafe((*statement).to_owned()))
            .execute(&pool)
            .await
            .unwrap_or_else(|error| panic!("down statement failed: {statement}: {error}"));
    }
    assert!(
        column_def(&pool, "workspace_agents", "audience")
            .await
            .is_none(),
        "audience is gone"
    );
    let (nullable, _) = column_def(&pool, "workspace_agents", "auth_token_hash")
        .await
        .expect("auth_token_hash column");
    assert!(!nullable, "the baseline NOT NULL is restored");
    assert!(
        !index_exists(&pool, "workspace_agents_parent_idx").await,
        "the parent index is gone"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM information_schema.tables
             WHERE table_schema = 'public' AND table_name = 'workspace_devcontainers'",
        )
        .fetch_one(&pool)
        .await
        .expect("table probe"),
        0,
        "the registry table is gone"
    );

    let migrations = bundled_migrations().expect("load migrations");
    let dc = migrations
        .iter()
        .find(|m| m.version == "0016_devcontainers")
        .expect("0016 is part of the bundled set");
    sqlx::raw_sql(AssertSqlSafe(dc.sql.clone()))
        .execute(&pool)
        .await
        .expect("re-apply 0016 forward SQL");
    assert!(
        column_def(&pool, "workspace_agents", "audience")
            .await
            .is_some(),
        "audience is back"
    );
    assert!(constraint_exists(&pool, "agent_token_or_child").await);
    assert!(index_exists(&pool, "workspace_devcontainers_org").await);

    pool.close().await;
    fresh.destroy().await.expect("drop test database");
}
