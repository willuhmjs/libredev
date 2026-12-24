//! Real-schema integration harness smoke tests.
//!
//! Unlike `migrations.rs` (which also uses explicit inline fixtures for
//! isolated runner behavior), these tests require and apply the real migration
//! files through the shared [`libredev_db::testutil`] harness:
//! key tables and provisionerd columns exist, the files id key and creator-scoped
//! content key reflect the reserved 0030 migration, the 0004 inventory reconcile
//! holds, the 0006 blobs rename landed, the 0008
//! durable-auth `api_keys` shape (`pat` vocabulary, auth columns, soft revoke)
//! holds, the 0011 quota unit contract marks every duration column, and the
//! `uuidv7()` function from `0001` mints RFC 9562 version-7 identifiers.
//!
//! Skips cleanly only when Docker, the image pull, or Postgres is explicitly
//! unavailable outside CI. A missing directory and empty, unreadable, invalid,
//! or partially absent required migrations fail before database resolution.

use std::collections::BTreeSet;

use sqlx::AssertSqlSafe;

use libredev_db::testutil::{RollbackTx, TestPg};
use libredev_db::{MigrateDirection, Migration, bundled_migrations, migrate};

/// Baseline tables every consumer of the schema depends on: a sample from
/// each 0001 domain (identity, templates, workspaces, provisioning) and each
/// 0002 domain (agents' neighbors, mesh, apps, audit, notifications, vault),
/// plus the canonical tables the 0004 inventory reconcile added and the 0006
/// rename of the store table to `files`.
const KEY_TABLES: &[&str] = &[
    "schema_migrations",
    "users",
    "organizations",
    "roles",
    "api_keys",
    "templates",
    "template_versions",
    "workspaces",
    "workspace_builds",
    "workspace_agents",
    "provisioner_jobs",
    "provisioners",
    "provisioner_keys",
    "provisioner_job_logs",
    "nodes",
    "workspace_apps",
    "audit_logs",
    "audit_resources",
    "vault_secrets",
    "files",
    "ssh_keys",
    "oauth2_clients",
    "workspace_secrets",
    "mesh_coordinators",
    "mesh_peers",
    "mesh_subscriptions",
    "workspace_app_statuses",
    "workspace_agent_port_shares",
    "agent_stats",
    "push_subscriptions",
    "inbox_notifications",
];

const PROVISIONERD_COLUMNS: &[&str] = &[
    "provisioner_jobs.initiator_kind",
    "provisioner_jobs.initiator_name",
    "provisioner_jobs.queue_seq",
    "provisioner_jobs.template_source_archive",
    "provisioner_jobs.payload",
    "provisioner_jobs.lease_ttl_ms",
    "provisioner_jobs.log_bytes",
    "provisioner_jobs.logs_overflowed",
    "provisioner_jobs.template_variables",
    "provisioner_jobs.readme",
    "provisioner_jobs.workspace_tags",
    "provisioner_jobs.resolved_values",
    "provisioner_jobs.resolved_values_set",
    "provisioner_jobs.terminal_payload",
    "provisioners.key_id",
    "provisioners.status",
    "provisioners.updated_at",
    "provisioner_job_logs.source",
    "provisioner_job_logs.stage",
    "provisioner_job_logs.created_at_ms",
    "files.kind",
];

const PROVISIONERD_INDEXES: &[&str] = &[
    "provisioner_jobs_queue_seq_key",
    "provisioner_jobs_claim",
    "provisioner_jobs_lease_reaper",
    "provisioners_stale",
];

/// Real migration files are required by the schema harness. The bundled
/// loader rejects a missing directory, invalid files, and absent required
/// versions before any database dependency can cause a skip.
fn real_migrations() -> Vec<Migration> {
    bundled_migrations().expect("load real migrations")
}

async fn assert_provisionerd_schema(pool: &sqlx::PgPool) {
    let columns: BTreeSet<String> = sqlx::query_scalar(
        "SELECT table_name || '.' || column_name
         FROM information_schema.columns
         WHERE table_schema = 'public'
           AND table_name = ANY($1)",
    )
    .bind(vec![
        "provisioner_jobs",
        "provisioners",
        "provisioner_job_logs",
        "files",
    ])
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    for column in PROVISIONERD_COLUMNS {
        assert!(columns.contains(*column), "missing column {column}");
    }

    let files_primary_key: Vec<String> = sqlx::query_scalar(
        "SELECT kcu.column_name
         FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON kcu.constraint_catalog = tc.constraint_catalog
          AND kcu.constraint_schema = tc.constraint_schema
          AND kcu.constraint_name = tc.constraint_name
          AND kcu.table_name = tc.table_name
         WHERE tc.table_schema = 'public'
           AND tc.table_name = 'files'
           AND tc.constraint_type = 'PRIMARY KEY'
         ORDER BY kcu.ordinal_position",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(files_primary_key, vec!["id".to_string()]);

    let indexes: BTreeSet<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes
         WHERE schemaname = 'public' AND indexname = ANY($1)",
    )
    .bind(PROVISIONERD_INDEXES.to_vec())
    .fetch_all(pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    for index in PROVISIONERD_INDEXES {
        assert!(indexes.contains(*index), "missing index {index}");
    }
}

#[tokio::test]
async fn real_migrations_create_the_key_tables() {
    let migrations = real_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("hcore").await.unwrap();
    let pool = fresh.pool().await.unwrap();

    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();
    assert_eq!(outcome.applied.len(), migrations.len());

    let missing: Vec<&&str> = {
        let mut missing = Vec::new();
        for table in KEY_TABLES {
            let found: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_name = $1",
            )
            .bind(*table)
            .fetch_one(&pool)
            .await
            .unwrap();
            if found == 0 {
                missing.push(table);
            }
        }
        missing
    };
    assert!(missing.is_empty(), "baseline tables missing: {missing:?}");
    assert!(
        outcome
            .applied
            .iter()
            .any(|version| version == "0003_provisionerd"),
        "the forward provisionerd migration must be applied"
    );
    assert_provisionerd_schema(&pool).await;

    // RollbackTx fixture: a row written inside the guard is visible in the
    // transaction and gone after it, so per-test data never leaks.
    drop(pool);
    let single = fresh.single_pool().unwrap();
    let inside = RollbackTx::with_rollback(&single, |conn| {
        Box::pin(async move {
            sqlx::query("INSERT INTO users (username) VALUES ($1)")
                .bind("harness-ghost")
                .execute(&mut *conn)
                .await?;
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM users WHERE username = 'harness-ghost'")
                    .fetch_one(&mut *conn)
                    .await?;
            Ok(n)
        })
    })
    .await
    .unwrap();
    assert_eq!(inside, 1, "row is visible inside the rollback fixture");

    let after =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM users WHERE username = 'harness-ghost'")
            .fetch_one(&fresh.single_pool().unwrap())
            .await
            .unwrap();
    assert_eq!(after, 0, "rollback fixture should have rolled the row back");

    fresh.destroy().await.unwrap();
}

#[tokio::test]
async fn uuidv7_mints_version_seven_time_ordered_ids() {
    let migrations = real_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("huuid").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    // uuid text layout: 8-4-V4-Y4-12; position 15 carries the version
    // nibble, position 20 the RFC 9562 variant (8..=b). The 48-bit unix-ms
    // prefix spans the first three groups and must not run backwards.
    let (bad_version, bad_variant, out_of_order): (i64, i64, i64) =
        sqlx::query_as::<_, (i64, i64, i64)>(
            r"
        WITH gen AS (
            SELECT n, uuidv7() AS id
            FROM generate_series(1, 100) AS n
        ),
        parts AS (
            SELECT n,
                   substr(id::text, 15, 1) AS v,
                   substr(id::text, 20, 1) AS variant,
                   substr(id::text, 1, 8) || substr(id::text, 10, 4) AS ms_hex
            FROM gen
        ),
        seq AS (
            SELECT ms_hex, LAG(ms_hex) OVER (ORDER BY n) AS prev_ms FROM parts
        )
        SELECT (SELECT count(*) FROM parts WHERE v <> '7'),
               (SELECT count(*) FROM parts
                 WHERE variant NOT IN ('8', '9', 'a', 'b')),
               (SELECT count(*) FROM seq WHERE prev_ms IS NOT NULL AND ms_hex < prev_ms)
        ",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

    assert_eq!(bad_version, 0, "every id must carry version nibble 7");
    assert_eq!(bad_variant, 0, "every id must carry RFC 9562 variant bits");
    assert_eq!(out_of_order, 0, "unix-ms prefix must be non-decreasing");

    // The default wiring works: a row inserted without an explicit id gets a
    // v7 uuid, which is what the control plane relies on.
    let row_version: String = sqlx::query_scalar(
        "WITH ins AS (
             INSERT INTO organizations (name) VALUES ('harness-org') RETURNING id
         )
         SELECT substr(id::text, 15, 1) FROM ins",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row_version, "7");

    fresh.destroy().await.unwrap();
}

/// Pins the pre-R2 inventory reconcile (spec 36): the canonical renames, the
/// tables 0004 added, the spec-16 wire vocabularies in the replaced CHECK
/// constraints, the seeded audit constants, and the per-owner vault uniques.
#[tokio::test]
async fn reconcile_migration_closes_spec_inventory_gaps() {
    let migrations = real_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("mrecon").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    // Renames freed the canonical names for the spec tables.
    let edges_is_registry: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
         WHERE table_name = 'edges'
           AND column_name = ANY($1)",
    )
    .bind(vec![
        "token_hashed_secret",
        "wildcard_hostname",
        "relay_enabled",
    ])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(edges_is_registry, 3, "edges must be the proxy registry");
    for renamed in ["mesh_node_edges", "audit_resources"] {
        let found: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables
             WHERE table_schema = 'public' AND table_name = $1",
        )
        .bind(renamed)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(found, 1, "renamed table {renamed} must exist");
    }

    // Canonical notification vocabulary: the spec wire values verify, the
    // historical 0002-only values are rejected by the replaced CHECK.
    sqlx::query(
        "INSERT INTO notification_messages (user_id, notification_template_id, method, status)
         VALUES ('11111111-1111-4111-8111-111111111111',
                 '22222222-2222-4222-8222-222222222222', 'inbox', 'leased')",
    )
    .execute(&pool)
    .await
    .expect("canonical method/status vocabulary must insert");
    let stale_rejected = sqlx::query(
        "INSERT INTO notification_messages (user_id, notification_template_id, method, status)
         VALUES ('11111111-1111-4111-8111-111111111111',
                 '22222222-2222-4222-8222-222222222222', 'slack', 'failed')",
    )
    .execute(&pool)
    .await
    .is_err();
    assert!(
        stale_rejected,
        "pre-reconcile status 'failed' must be rejected"
    );

    let seeded_actions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_actions
         WHERE name IN ('write', 'register', 'request_password_reset')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        seeded_actions, 3,
        "spec 16 audit verb constants must be seeded"
    );

    assert_vault_owner_scoped_uniques(&pool).await;

    fresh.destroy().await.unwrap();
}

/// Pins the inventory 36 D2 rename: the store table is `files`, its content
/// key is creator-scoped by the reserved 0030 migration, the dead 0002 duplicate
/// shape is gone, and no `blobs`-named table or primary key index remains.
#[tokio::test]
async fn blobs_table_renamed_to_files_keeping_the_hash_kind_key() {
    let migrations = real_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("rfiles").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    let blobs_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = 'blobs'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(blobs_count, 0, "blobs must no longer exist");
    let files_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name = 'files'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(files_count, 1, "files must exist");

    let file_columns: BTreeSet<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'files'",
    )
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    for column in ["hash", "kind", "created_by", "mimetype", "data"] {
        assert!(
            file_columns.contains(column),
            "renamed files table must carry the blobs column {column}"
        );
    }
    for column in ["storage", "media_type", "size"] {
        assert!(
            !file_columns.contains(column),
            "the dead 0002 files duplicate column {column} must be dropped"
        );
    }

    let pkey_indexes: BTreeSet<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes
         WHERE schemaname = 'public' AND indexname IN ('files_pkey', 'blobs_pkey')",
    )
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    assert!(
        pkey_indexes.contains("files_pkey"),
        "the primary key index must be renamed to files_pkey"
    );
    assert!(
        !pkey_indexes.contains("blobs_pkey"),
        "no blobs_pkey index may remain"
    );

    fresh.destroy().await.unwrap();
}

/// Pins the durable-auth cutover (spec 35 section 4): `api_key_kind` carries
/// the `pat` vocabulary with `personal` retired by the type recreate, the new
/// auth columns exist with spec defaults, the `auth_method` CHECK rejects stale
/// values, a soft revoke round-trips, and the expiry sweep index covers live
/// rows only.
#[tokio::test]
async fn durable_auth_migration_shapes_api_keys() {
    let migrations = real_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("auth08").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT e.enumlabel FROM pg_type t
         JOIN pg_enum e ON e.enumtypid = t.oid
         WHERE t.typname = 'api_key_kind'
         ORDER BY e.enumsortorder",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        kinds,
        ["session", "pat", "provisioner", "oauth_app"],
        "api_key_kind must carry the spec 22 vocabulary after the recreate"
    );

    let columns: BTreeSet<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'api_keys'",
    )
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    for column in [
        "auth_method",
        "amr",
        "absolute_expires_at",
        "last_used_ip",
        "revoked_at",
    ] {
        assert!(columns.contains(column), "missing api_keys column {column}");
    }

    // An existing-shape insert (no 0008 columns listed) still works and takes
    // the spec defaults: password family, empty amr bitfield, NULL times.
    let defaults: (String, i16, bool, bool, bool) = sqlx::query_as(
        r"
        WITH ins AS (
            INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, name, expires_at)
            VALUES ('harnesstat01', 'pat', '77777777-7777-4777-8777-777777777777',
                    '\x41'::bytea, 'harness-pat', now() + interval '1 hour')
            RETURNING auth_method, amr, absolute_expires_at, last_used_ip, revoked_at
        )
        SELECT auth_method, amr,
               absolute_expires_at IS NULL AS abs_null,
               last_used_ip IS NULL AS ip_null,
               revoked_at IS NULL AS revoked_null
        FROM ins",
    )
    .fetch_one(&pool)
    .await
    .expect("an existing-shape pat insert must take the 0008 defaults");
    assert_eq!(defaults.0, "password");
    assert_eq!(defaults.1, 0);
    assert!(
        defaults.2 && defaults.3 && defaults.4,
        "absolute_expires_at, last_used_ip, and revoked_at must default to NULL"
    );

    // Soft revoke round-trip: revoke sets revoked_at, the mint-time columns
    // stay untouched (ip_address keeps the minting IP, spec 35 4.1).
    let revoked: bool = sqlx::query_scalar(
        "UPDATE api_keys SET revoked_at = now()
         WHERE token_id = 'harnesstat01' AND kind = 'pat'
         RETURNING revoked_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("revoked_at must round-trip on a pat row");
    assert!(revoked, "revoke sets revoked_at");

    // Stale vocabulary is rejected: the renamed enum value and non-canonical
    // auth methods fail at the constraint.
    assert!(
        sqlx::query(
            r"INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, expires_at)
              VALUES ('harnessold01', 'personal', '77777777-7777-4777-8777-777777777777',
                      '\x41'::bytea, now())"
        )
        .execute(&pool)
        .await
        .is_err(),
        "the retired personal kind must be rejected"
    );
    assert!(
        sqlx::query(
            r"INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, expires_at, auth_method)
              VALUES ('harnessbad01', 'pat', '77777777-7777-4777-8777-777777777777',
                      '\x41'::bytea, now(), 'api_key')"
        )
        .execute(&pool)
        .await
        .is_err(),
        "auth_method outside password/oidc/passkey/token must be rejected"
    );

    assert_api_keys_sweep_and_comments(&pool).await;

    fresh.destroy().await.unwrap();
}

/// The expiry sweep index covers live rows only and the catalog comments carry
/// the spec 22 token registry plus the seq-prefixed storage convention
/// (spec 35 3.1/4.3/4.4).
async fn assert_api_keys_sweep_and_comments(pool: &sqlx::PgPool) {
    // Expiry sweep index over live rows only (spec 35 4.4).
    let sweep_definition: Option<String> = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes
         WHERE schemaname = 'public' AND indexname = 'api_keys_expiry_sweep'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let sweep_definition = sweep_definition.expect("api_keys_expiry_sweep must exist");
    assert!(
        sweep_definition.contains("expires_at") && sweep_definition.contains("revoked_at IS NULL"),
        "the sweep index must be on (expires_at) WHERE revoked_at IS NULL, got: {sweep_definition}"
    );

    // The stale table comment is corrected and hashed_secret documents the
    // seq-prefixed storage convention (spec 35 3.1/4.3).
    let table_comment: String = sqlx::query_scalar("SELECT obj_description('api_keys'::regclass)")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(
        !table_comment.contains("oat") && table_comment.contains("at, pat, ot, ag, pr, dl"),
        "the api_keys comment must carry the spec 22 registry set, got: {table_comment}"
    );
    let hashed_comment: String = sqlx::query_scalar(
        "SELECT col_description('api_keys'::regclass, a.attnum)
         FROM pg_attribute a
         WHERE a.attrelid = 'api_keys'::regclass AND a.attname = 'hashed_secret'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(
        hashed_comment.contains("seq") && hashed_comment.contains("token_hash"),
        "hashed_secret must document the seq-prefixed keyring convention, got: {hashed_comment}"
    );
}

/// Vault names are unique per owner, reusable across owners of one org, and
/// still unique org-wide for owner-level (NULL owner) secrets.
async fn assert_vault_owner_scoped_uniques(pool: &sqlx::PgPool) {
    let org = "'33333333-3333-4333-8333-333333333333'";
    let owner_one = "'44444444-4444-4444-8444-444444444444'";
    let owner_two = "'55555555-5555-4555-8555-555555555555'";
    let vault_insert = |owner: &str, name: &str| {
        format!(
            "INSERT INTO vault_secrets (organization_id, owner_id, name, encrypted_value, env_name)
             VALUES ({org}, {owner}, '{name}', '\\x41'::bytea, 'LDV_TOKEN')"
        )
    };
    sqlx::query(AssertSqlSafe(vault_insert(owner_one, "shared")))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(AssertSqlSafe(vault_insert(owner_two, "shared")))
        .execute(pool)
        .await
        .expect("two owners of one org may reuse a secret name");
    assert!(
        sqlx::query(AssertSqlSafe(vault_insert(owner_one, "shared")))
            .execute(pool)
            .await
            .is_err(),
        "one owner may not duplicate a secret name"
    );
    sqlx::query(AssertSqlSafe(vault_insert("NULL", "shared")))
        .execute(pool)
        .await
        .unwrap();
    assert!(
        sqlx::query(AssertSqlSafe(vault_insert("NULL", "shared")))
            .execute(pool)
            .await
            .is_err(),
        "org-level secrets stay unique per organization"
    );
}

/// Pins the versioned quota unit contracts (0011 and 0018): legacy unit
/// CHECKs/comments remain intact, and generic credit columns are additive and
/// explicitly separate from deprecated uptime milliseconds.
#[tokio::test]
async fn quota_contract_migration_marks_unit_columns() {
    let migrations = real_migrations();
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        return;
    };
    let fresh = pg.fresh_db("hqc").await.unwrap();
    let pool = fresh.pool().await.unwrap();
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .unwrap();

    let checks: BTreeSet<String> =
        sqlx::query_scalar("SELECT conname FROM pg_constraint WHERE conname = ANY($1)")
            .bind(vec![
                "workspace_builds_daily_cost_ms",
                "workspace_resources_daily_cost_ms",
                "quota_policies_allowance_ms",
                "quota_policies_consumed_ms",
                "quota_policies_fence_version",
                "usage_rollups_active_ms",
                "usage_rollups_ping_count",
                "groups_quota_allowance",
            ])
            .fetch_all(&pool)
            .await
            .unwrap()
            .into_iter()
            .collect();
    for name in [
        "workspace_builds_daily_cost_ms",
        "workspace_resources_daily_cost_ms",
        "quota_policies_allowance_ms",
        "quota_policies_consumed_ms",
        "quota_policies_fence_version",
        "usage_rollups_active_ms",
        "usage_rollups_ping_count",
        "groups_quota_allowance",
    ] {
        assert!(checks.contains(name), "missing unit-contract CHECK {name}");
    }

    let marked: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT c.table_name, c.column_name, c.data_type,
                pg_catalog.col_description(c.table_name::regclass, c.ordinal_position)
         FROM information_schema.columns c
         WHERE c.table_schema = 'public'
           AND (c.table_name, c.column_name) IN
               (('groups', 'quota_allowance_ms'),
                ('quota_policies', 'allowance_ms'),
                ('quota_policies', 'consumed_ms'),
                ('usage_rollups', 'active_ms'),
                ('workspace_builds', 'daily_cost_ms'),
                ('workspace_resources', 'daily_cost_ms'))",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        marked.len(),
        6,
        "every contract column must exist: found {marked:?}"
    );
    for (table, column, data_type, comment) in &marked {
        assert!(
            comment
                .as_deref()
                .is_some_and(|comment| comment.contains("millisecond")),
            "{table}.{column} must carry a millisecond unit comment, found {comment:?}"
        );
        let expected_width = if column == "daily_cost_ms" {
            "integer"
        } else {
            "bigint"
        };
        assert_eq!(
            data_type, expected_width,
            "{table}.{column} width drifted from the mapping table"
        );
    }

    let credit_columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_name, column_name FROM information_schema.columns
         WHERE table_schema = 'public' AND column_name ILIKE '%credit%'
         ORDER BY table_name, column_name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        credit_columns,
        vec![
            ("groups".to_owned(), "quota_allowance_credits".to_owned()),
            ("quota_policies".to_owned(), "allowance_credits".to_owned()),
            (
                "workspace_builds".to_owned(),
                "daily_cost_credits".to_owned()
            ),
            (
                "workspace_builds".to_owned(),
                "quota_consumed_credits".to_owned()
            ),
            (
                "workspace_builds".to_owned(),
                "reserved_cost_credits".to_owned()
            ),
            (
                "workspace_resources".to_owned(),
                "daily_cost_credits".to_owned()
            ),
        ],
        "credit schema v2 must be additive and explicit about each ledger field"
    );

    fresh.destroy().await.unwrap();
}

#[test]
fn migration_load_errors_are_not_hidden_by_database_skips() {
    for (case, missing_version) in [
        ("missing", None),
        ("empty", None),
        ("invalid", None),
        ("partial", Some("0002_baseline_domains")),
    ] {
        let dir = std::env::temp_dir().join(format!(
            "libredev-db-{case}-migrations-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if case != "missing" {
            std::fs::create_dir_all(&dir).unwrap();
        }
        if case == "invalid" {
            std::fs::write(dir.join("0001_invalid.sql"), "  \n").unwrap();
        }
        if case == "partial" {
            let bundled_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
            for entry in std::fs::read_dir(&bundled_dir).unwrap() {
                let path = entry.unwrap().path();
                let is_sql = path.extension().is_some_and(|extension| extension == "sql");
                let is_missing = path
                    .file_name()
                    .is_some_and(|name| name == "0002_baseline_domains.sql");
                if is_sql && !is_missing {
                    std::fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
                }
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "real_migrations_create_the_key_tables",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("LIBREDEV_MIGRATIONS_DIR", &dir)
            .env(
                "LIBREDEV_TEST_PG",
                format!("postgres://user:pass@{addr}/postgres?sslmode=disable"),
            )
            .env_remove("CI")
            .env_remove("DOCKER_HOST")
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{case} migrations were hidden by a database skip: {stdout}{stderr}"
        );
        assert!(
            stderr.contains("load real migrations"),
            "{case} child failed for an unexpected reason: {stderr}"
        );
        if let Some(version) = missing_version {
            assert!(
                stderr.contains(version),
                "{case} child did not identify missing required migration {version}: {stderr}"
            );
        }
    }
}
