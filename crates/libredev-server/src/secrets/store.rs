//! SQL persistence for both secrets tables.
//!
//! Read-path separation is enforced by construction (spec 18 item 12): the
//! metadata queries below project an explicit column list that contains no
//! value column at all, and the value-bearing queries are separate, named
//! for their two sanctioned consumers (build-time injection and the agent
//! manifest). Nothing filters values out after fetching.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use libredev_crypto::envelope::Purpose;

use super::error::SecretsError;
use super::model::{
    CreateVaultSecret, SecretAccess, VaultScope, VaultSecret, WorkspaceSecret,
    WorkspaceSecretSource,
};

/// The complete metadata column list for `vault_secrets`. It intentionally
/// excludes `encrypted_value` and the 0013 `key_version` mirror: a leaked
/// row from this projection cannot even attempt decryption
/// (spec 18 section 1.6). Exposed so projection tests can execute the exact
/// column list the store uses.
pub const VAULT_METADATA_PROJECTION: &str = "id, organization_id, owner_id, workspace_id, name, \
    description, scope, env_name, file_path, enabled, expires_at, created_at, \
    COALESCE(updated_at, created_at) AS updated_at";

/// The complete metadata column list for `workspace_secrets`. Excludes
/// `value` and the 0013 `key_version` mirror; `cleared` reports only whether
/// the value column is NULL.
pub const WORKSPACE_METADATA_PROJECTION: &str = "id, workspace_id, workspace_build_id, name, \
    env_name, file_path, ephemeral, source::text AS source, (value IS NULL) AS cleared, \
    created_at, cleared_at";

/// Rows visible to `access` within one organization: owner-scope vault rows
/// stay private to their owner; workspace- and organization-scope rows are
/// shared with organization members.
const VAULT_VISIBILITY: &str = "organization_id = ANY($1::uuid[]) AND deleted_at IS NULL AND (scope <> 'owner' OR owner_id = $2)";
/// Self-service lifecycle queries never expose shared rows to other members.
const VAULT_OWNER_VISIBILITY: &str = "organization_id = ANY($1::uuid[]) AND deleted_at IS NULL \
    AND owner_id = $2 AND scope = 'owner'";

fn vault_visibility(access: &SecretAccess) -> &'static str {
    if access.owner_only() {
        VAULT_OWNER_VISIBILITY
    } else {
        VAULT_VISIBILITY
    }
}

/// Count and stored-byte total for one owner bucket, encrypted bytes included.
const VAULT_BUDGET_SQL: &str = "SELECT count(*)::bigint AS secret_count, \
    COALESCE(SUM(octet_length(encrypted_value)), 0)::bigint AS stored_bytes, \
    COALESCE(SUM(octet_length(encrypted_value)) FILTER (WHERE env_name <> ''), 0)::bigint AS env_bytes \
    FROM vault_secrets \
    WHERE organization_id = $1 AND deleted_at IS NULL AND owner_id IS NOT DISTINCT FROM $2";

/// Per-owner count/stored-bytes bucket for budget enforcement.
pub(crate) struct VaultBudget {
    pub secret_count: i64,
    pub stored_bytes: i64,
    pub env_bytes: i64,
}

pub(crate) async fn vault_budget(
    conn: &mut PgConnection,
    organization_id: Uuid,
    owner_id: Option<Uuid>,
    exclude_id: Option<Uuid>,
) -> Result<VaultBudget, SecretsError> {
    let sql = match exclude_id {
        None => VAULT_BUDGET_SQL.to_owned(),
        Some(_) => format!("{VAULT_BUDGET_SQL} AND id <> $3"),
    };
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .bind(owner_id);
    if let Some(exclude_id) = exclude_id {
        query = query.bind(exclude_id);
    }
    let row = query.fetch_one(conn).await?;
    Ok(VaultBudget {
        secret_count: row.try_get("secret_count")?,
        stored_bytes: row.try_get("stored_bytes")?,
        env_bytes: row.try_get("env_bytes")?,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "one positional INSERT mirrors the table"
)]
pub(crate) async fn insert_vault(
    conn: &mut PgConnection,
    id: Uuid,
    input: &CreateVaultSecret,
    key_version: i32,
    blob: &[u8],
) -> Result<DateTime<Utc>, SecretsError> {
    // key_version is the spec 18 item 12 mirror column (0013) of the version
    // encoded at the front of the blob. Targets and enabled state are part of
    // the same write so the enabled-target CHECK always sees the final row.
    let row = sqlx::query(
        "INSERT INTO vault_secrets (id, organization_id, owner_id, workspace_id, name, \
            description, scope, encrypted_value, key_version, expires_at, env_name, file_path, \
            enabled) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         RETURNING created_at, COALESCE(updated_at, created_at) AS updated_at",
    )
    .bind(id)
    .bind(input.organization_id)
    .bind(input.owner_id)
    .bind(input.workspace_id)
    .bind(&input.name)
    .bind(&input.description)
    .bind(input.scope.as_str())
    .bind(blob)
    .bind(key_version)
    .bind(input.expires_at)
    .bind(&input.env_name)
    .bind(&input.file_path)
    .bind(input.enabled)
    .fetch_one(conn)
    .await?;
    Ok(row.try_get("created_at")?)
}

fn map_vault_row(row: &sqlx::postgres::PgRow) -> Result<VaultSecret, SecretsError> {
    let scope_text: String = row.try_get("scope")?;
    let scope = VaultScope::parse(&scope_text)
        .ok_or_else(|| SecretsError::Database("unknown vault scope".to_owned()))?;
    Ok(VaultSecret {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        owner_id: row.try_get("owner_id")?,
        workspace_id: row.try_get("workspace_id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        scope,
        env_name: row.try_get("env_name")?,
        file_path: row.try_get("file_path")?,
        enabled: row.try_get("enabled")?,
        expires_at: row.try_get("expires_at")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub(crate) async fn select_vault_metadata(
    conn: &mut PgConnection,
    access: &SecretAccess,
    organization_id: Uuid,
    name: &str,
) -> Result<VaultSecret, SecretsError> {
    let sql = format!(
        "SELECT {VAULT_METADATA_PROJECTION} FROM vault_secrets \
         WHERE {} AND organization_id = $3 AND name = $4",
        vault_visibility(access),
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(access.organization_list())
        .bind(access.actor_id)
        .bind(organization_id)
        .bind(name)
        .fetch_optional(conn)
        .await?
        .ok_or(SecretsError::NotFound)?;
    map_vault_row(&row)
}

pub(crate) async fn list_vault_metadata(
    conn: &mut PgConnection,
    access: &SecretAccess,
    organization_id: Uuid,
) -> Result<Vec<VaultSecret>, SecretsError> {
    let sql = format!(
        "SELECT {VAULT_METADATA_PROJECTION} FROM vault_secrets \
         WHERE {} AND organization_id = $3 ORDER BY created_at, name",
        vault_visibility(access),
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(access.organization_list())
        .bind(access.actor_id)
        .bind(organization_id)
        .fetch_all(conn)
        .await?;
    rows.iter().map(map_vault_row).collect()
}

/// A vault row including its ciphertext, for the decryption read path only.
pub(crate) struct VaultCipherRow {
    pub metadata: VaultSecret,
    pub key_version: i32,
    pub blob: Vec<u8>,
}

pub(crate) async fn select_vault_with_blob(
    conn: &mut PgConnection,
    access: &SecretAccess,
    organization_id: Uuid,
    name: &str,
) -> Result<VaultCipherRow, SecretsError> {
    let sql = format!(
        "SELECT {VAULT_METADATA_PROJECTION}, key_version, encrypted_value FROM vault_secrets \
         WHERE {} AND organization_id = $3 AND name = $4",
        vault_visibility(access),
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(access.organization_list())
        .bind(access.actor_id)
        .bind(organization_id)
        .bind(name)
        .fetch_optional(conn)
        .await?
        .ok_or(SecretsError::NotFound)?;
    Ok(VaultCipherRow {
        metadata: map_vault_row(&row)?,
        key_version: row.try_get("key_version")?,
        blob: row.try_get("encrypted_value")?,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "one positional UPDATE mirrors the table"
)]
pub(crate) async fn update_vault(
    conn: &mut PgConnection,
    access: &SecretAccess,
    organization_id: Uuid,
    name: &str,
    blob: Option<&[u8]>,
    key_version: Option<i32>,
    clear_expiry: bool,
    expires_at: Option<DateTime<Utc>>,
    owner_id: Option<Uuid>,
    workspace_id: Option<Uuid>,
    description: Option<&str>,
    env_name: Option<&str>,
    file_path: Option<&str>,
    enabled: Option<bool>,
) -> Result<(), SecretsError> {
    // A fresh blob always arrives with its mirror version; metadata-only
    // patches leave both the blob and the key_version column untouched.
    let result = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE vault_secrets SET \
            encrypted_value = COALESCE($5, encrypted_value), \
            key_version = COALESCE($10, key_version), \
            expires_at = CASE WHEN $6::boolean THEN NULL ELSE COALESCE($7, expires_at) END, \
            owner_id = COALESCE($8, owner_id), \
            workspace_id = COALESCE($9, workspace_id), \
            description = COALESCE($11, description), \
            env_name = COALESCE($12, env_name), \
            file_path = COALESCE($13, file_path), \
            enabled = COALESCE($14, enabled), \
            updated_at = now() \
         WHERE {} AND organization_id = $3 AND name = $4",
        vault_visibility(access),
    )))
    .bind(access.organization_list())
    .bind(access.actor_id)
    .bind(organization_id)
    .bind(name)
    .bind(blob)
    .bind(clear_expiry)
    .bind(expires_at)
    .bind(owner_id)
    .bind(workspace_id)
    .bind(key_version)
    .bind(description)
    .bind(env_name)
    .bind(file_path)
    .bind(enabled)
    .execute(conn)
    .await?;
    if result.rows_affected() == 0 {
        return Err(SecretsError::NotFound);
    }
    Ok(())
}

pub(crate) async fn delete_vault(
    conn: &mut PgConnection,
    access: &SecretAccess,
    organization_id: Uuid,
    name: &str,
) -> Result<(), SecretsError> {
    let result = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE vault_secrets SET deleted_at = now(), updated_at = now() \
         WHERE {} AND organization_id = $3 AND name = $4",
        vault_visibility(access),
    )))
    .bind(access.organization_list())
    .bind(access.actor_id)
    .bind(organization_id)
    .bind(name)
    .execute(conn)
    .await?;
    if result.rows_affected() == 0 {
        return Err(SecretsError::NotFound);
    }
    Ok(())
}

/// Live, unexpired vault rows eligible to ride into a new build: personal
/// rows of `owner_id`, this workspace's rows, and organization rows.
pub(crate) struct VaultCarryRow {
    pub metadata: VaultSecret,
    pub key_version: i32,
    pub blob: Vec<u8>,
}

pub(crate) async fn select_vault_carry_forward(
    conn: &mut PgConnection,
    organization_id: Uuid,
    owner_id: Uuid,
    workspace_id: Uuid,
) -> Result<Vec<VaultCarryRow>, SecretsError> {
    let sql = format!(
        "SELECT {VAULT_METADATA_PROJECTION}, key_version, encrypted_value FROM vault_secrets \
         WHERE organization_id = $1 AND deleted_at IS NULL AND enabled \
            AND (expires_at IS NULL OR expires_at > now()) \
            AND ((scope = 'owner' AND owner_id = $2) OR scope = 'organization' \
                 OR (scope = 'workspace' AND workspace_id = $3)) \
         ORDER BY created_at, name"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(organization_id)
        .bind(owner_id)
        .bind(workspace_id)
        .fetch_all(conn)
        .await?;
    rows.iter()
        .map(|row| {
            Ok(VaultCarryRow {
                metadata: map_vault_row(row)?,
                key_version: row.try_get("key_version")?,
                blob: row.try_get("encrypted_value")?,
            })
        })
        .collect()
}

/// The organization a live workspace belongs to, gated by caller access.
pub(crate) async fn workspace_organization(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_id: Uuid,
) -> Result<(Uuid, Uuid), SecretsError> {
    let row = sqlx::query(
        "SELECT organization_id, owner_id FROM workspaces \
         WHERE id = $1 AND organization_id = ANY($2::uuid[]) AND deleted_at IS NULL",
    )
    .bind(workspace_id)
    .bind(access.organization_list())
    .fetch_optional(conn)
    .await?
    .ok_or(SecretsError::NotFound)?;
    Ok((row.try_get("organization_id")?, row.try_get("owner_id")?))
}

/// Resolve a workspace and build only when the build actually belongs to that
/// workspace and the caller can access its organization. This prevents a
/// caller from attaching secret rows to an unrelated build id.
pub(crate) async fn workspace_build_organization(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
) -> Result<(Uuid, Uuid), SecretsError> {
    let row = sqlx::query(
        "SELECT w.organization_id, w.owner_id FROM workspaces w \
         JOIN workspace_builds wb ON wb.workspace_id = w.id \
         WHERE w.id = $1 AND wb.id = $2 \
           AND w.organization_id = ANY($3::uuid[]) AND w.deleted_at IS NULL",
    )
    .bind(workspace_id)
    .bind(workspace_build_id)
    .bind(access.organization_list())
    .fetch_optional(conn)
    .await?
    .ok_or(SecretsError::NotFound)?;
    Ok((row.try_get("organization_id")?, row.try_get("owner_id")?))
}

/// Verify that an authenticated agent belongs to the exact build whose
/// decrypted secrets are about to be returned, and that the build belongs to
/// the workspace owner used for vault delivery.
pub(crate) async fn verify_agent_build(
    conn: &mut PgConnection,
    access: &SecretAccess,
    agent_id: Uuid,
    workspace_build_id: Uuid,
) -> Result<(Uuid, Uuid), SecretsError> {
    let row = sqlx::query(
        "SELECT w.id AS workspace_id, w.organization_id FROM workspace_agents a \
         JOIN workspace_resources r ON r.id = a.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id \
         JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
         WHERE a.id = $1 AND wb.id = $2 AND a.deleted_at IS NULL \
           AND w.owner_id = $3 AND w.organization_id = ANY($4::uuid[])",
    )
    .bind(agent_id)
    .bind(workspace_build_id)
    .bind(access.actor_id)
    .bind(access.organization_list())
    .fetch_optional(conn)
    .await?
    .ok_or(SecretsError::NotFound)?;
    Ok((
        row.try_get("workspace_id")?,
        row.try_get("organization_id")?,
    ))
}

pub(crate) async fn find_workspace_secret_id(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, SecretsError> {
    let row = sqlx::query(
        "SELECT id FROM workspace_secrets \
         WHERE workspace_id = $1 AND workspace_build_id = $2 AND name = $3",
    )
    .bind(workspace_id)
    .bind(workspace_build_id)
    .bind(name)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| row.try_get("id")).transpose()?)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one positional INSERT mirrors the table"
)]
pub(crate) async fn insert_workspace_secret(
    conn: &mut PgConnection,
    id: Uuid,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
    name: &str,
    value: &str,
    env_name: &str,
    file_path: &str,
    ephemeral: bool,
    source: WorkspaceSecretSource,
    key_version: i32,
) -> Result<(), SecretsError> {
    sqlx::query(
        "INSERT INTO workspace_secrets (id, workspace_id, workspace_build_id, name, value, \
            env_name, file_path, ephemeral, source, key_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::workspace_secret_source, $10)",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(workspace_build_id)
    .bind(name)
    .bind(value)
    .bind(env_name)
    .bind(file_path)
    .bind(ephemeral)
    .bind(source.as_str())
    .bind(key_version)
    .execute(conn)
    .await?;
    Ok(())
}

/// Insert a carried-forward copy unless the build already has this name.
/// Build-requested secrets are written before carry-forward runs, so the
/// `NOT EXISTS` guard is the mechanical half of "build secrets win"; the
/// semantic delivery policy lives in
/// [`crate::secrets::policy::resolve_delivery`].
#[allow(
    clippy::too_many_arguments,
    reason = "one positional INSERT mirrors the table"
)]
pub(crate) async fn insert_carry_forward_if_absent(
    conn: &mut PgConnection,
    id: Uuid,
    workspace_id: Uuid,
    workspace_build_id: Uuid,
    name: &str,
    value: &str,
    key_version: i32,
    env_name: &str,
    file_path: &str,
) -> Result<bool, SecretsError> {
    let result = sqlx::query(
        "INSERT INTO workspace_secrets (id, workspace_id, workspace_build_id, name, value, \
            env_name, file_path, ephemeral, source, key_version) \
         SELECT $1, $2, $3, $4, $5, $7, $8, false, 'carry_forward'::workspace_secret_source, $6 \
         WHERE NOT EXISTS (SELECT 1 FROM workspace_secrets s \
                           WHERE s.workspace_build_id = $3 AND s.name = $4)",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(workspace_build_id)
    .bind(name)
    .bind(value)
    .bind(key_version)
    .bind(env_name)
    .bind(file_path)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one positional UPDATE mirrors the table"
)]
pub(crate) async fn update_workspace_secret_value(
    conn: &mut PgConnection,
    id: Uuid,
    value: &str,
    key_version: i32,
    env_name: &str,
    file_path: &str,
    ephemeral: bool,
    source: WorkspaceSecretSource,
) -> Result<(), SecretsError> {
    let result = sqlx::query(
        "UPDATE workspace_secrets SET value = $2, key_version = $7, env_name = $3, \
            file_path = $4, ephemeral = $5, source = $6::workspace_secret_source, \
            cleared_at = NULL \
         WHERE id = $1",
    )
    .bind(id)
    .bind(value)
    .bind(env_name)
    .bind(file_path)
    .bind(ephemeral)
    .bind(source.as_str())
    .bind(key_version)
    .execute(conn)
    .await?;
    if result.rows_affected() == 0 {
        return Err(SecretsError::NotFound);
    }
    Ok(())
}

/// Stored (encrypted) byte totals for one build, all rows and env-targeted
/// rows. Counts bytes after encryption, per spec 18 section 1.6.
pub(crate) struct BuildBudget {
    pub total_bytes: i64,
    pub env_bytes: i64,
}

pub(crate) async fn build_budget(
    conn: &mut PgConnection,
    workspace_build_id: Uuid,
    exclude_id: Option<Uuid>,
) -> Result<BuildBudget, SecretsError> {
    let sql = match exclude_id {
        None => "SELECT COALESCE(SUM(octet_length(value)), 0)::bigint AS total_bytes, \
                 COALESCE(SUM(octet_length(value)) FILTER (WHERE env_name <> ''), 0)::bigint AS env_bytes \
                 FROM workspace_secrets WHERE workspace_build_id = $1 AND value IS NOT NULL"
            .to_owned(),
        Some(_) => "SELECT COALESCE(SUM(octet_length(value)), 0)::bigint AS total_bytes, \
                    COALESCE(SUM(octet_length(value)) FILTER (WHERE env_name <> ''), 0)::bigint AS env_bytes \
                    FROM workspace_secrets WHERE workspace_build_id = $1 AND value IS NOT NULL \
                    AND id <> $2"
            .to_owned(),
    };
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(workspace_build_id);
    if let Some(exclude_id) = exclude_id {
        query = query.bind(exclude_id);
    }
    let row = query.fetch_one(conn).await?;
    Ok(BuildBudget {
        total_bytes: row.try_get("total_bytes")?,
        env_bytes: row.try_get("env_bytes")?,
    })
}

fn map_workspace_row(row: &sqlx::postgres::PgRow) -> Result<WorkspaceSecret, SecretsError> {
    let source_text: String = row.try_get("source")?;
    let source = WorkspaceSecretSource::parse(&source_text)
        .ok_or_else(|| SecretsError::Database("unknown workspace secret source".to_owned()))?;
    Ok(WorkspaceSecret {
        id: row.try_get("id")?,
        workspace_id: row.try_get("workspace_id")?,
        workspace_build_id: row.try_get("workspace_build_id")?,
        name: row.try_get("name")?,
        env_name: row.try_get("env_name")?,
        file_path: row.try_get("file_path")?,
        ephemeral: row.try_get("ephemeral")?,
        source,
        cleared: row.try_get("cleared")?,
        created_at: row.try_get("created_at")?,
        cleared_at: row.try_get("cleared_at")?,
    })
}

const WORKSPACE_BUILD_FILTER: &str = "workspace_build_id = $1 AND EXISTS ( \
    SELECT 1 FROM workspace_builds wb \
    JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
    WHERE wb.id = workspace_secrets.workspace_build_id \
      AND wb.workspace_id = workspace_secrets.workspace_id \
      AND w.organization_id = ANY($2::uuid[]))";

pub(crate) async fn list_workspace_metadata(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_build_id: Uuid,
) -> Result<Vec<WorkspaceSecret>, SecretsError> {
    let sql = format!(
        "SELECT {WORKSPACE_METADATA_PROJECTION} FROM workspace_secrets WHERE {WORKSPACE_BUILD_FILTER} \
         ORDER BY created_at, name"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_build_id)
        .bind(access.organization_list())
        .fetch_all(conn)
        .await?;
    rows.iter().map(map_workspace_row).collect()
}

/// A workspace secret row including its ciphertext, for the decryption read
/// path only (build-time injection and the agent manifest).
pub(crate) struct WorkspaceCipherRow {
    pub metadata: WorkspaceSecret,
    pub key_version: i32,
    pub stored: String,
}

pub(crate) async fn select_workspace_values(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_build_id: Uuid,
) -> Result<Vec<WorkspaceCipherRow>, SecretsError> {
    select_workspace_values_impl(conn, access, workspace_build_id, false).await
}

/// Request-origin rows only, for live agent resolution. Carried copies are
/// excluded in SQL so their ciphertext is never decrypted or allowed to
/// resurrect a disabled/deleted vault secret.
pub(crate) async fn select_workspace_request_values(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_build_id: Uuid,
) -> Result<Vec<WorkspaceCipherRow>, SecretsError> {
    select_workspace_values_impl(conn, access, workspace_build_id, true).await
}

async fn select_workspace_values_impl(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_build_id: Uuid,
    request_only: bool,
) -> Result<Vec<WorkspaceCipherRow>, SecretsError> {
    let source_filter = if request_only {
        " AND source = 'request'::workspace_secret_source"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {WORKSPACE_METADATA_PROJECTION}, key_version, value FROM workspace_secrets \
         WHERE {WORKSPACE_BUILD_FILTER} AND value IS NOT NULL{source_filter} \
         ORDER BY created_at, name"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(workspace_build_id)
        .bind(access.organization_list())
        .fetch_all(conn)
        .await?;
    rows.iter()
        .map(|row| {
            Ok(WorkspaceCipherRow {
                metadata: map_workspace_row(row)?,
                key_version: row.try_get("key_version")?,
                stored: row.try_get("value")?,
            })
        })
        .collect()
}

pub(crate) async fn clear_workspace_secrets(
    conn: &mut PgConnection,
    access: &SecretAccess,
    workspace_build_id: Uuid,
) -> Result<u64, SecretsError> {
    let result = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE workspace_secrets SET value = NULL, cleared_at = now() \
         WHERE {WORKSPACE_BUILD_FILTER} AND value IS NOT NULL"
    )))
    .bind(workspace_build_id)
    .bind(access.organization_list())
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Purpose labels imported here keep the crypto dependency in one place.
pub(crate) const VAULT_PURPOSE: Purpose = Purpose::VaultSecret;
/// Purpose for workspace build secret values.
pub(crate) const WORKSPACE_PURPOSE: Purpose = Purpose::WorkspaceSecret;
