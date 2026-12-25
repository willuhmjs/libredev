//! SQL over the migration-0016 schema (`workspace_devcontainers` plus the
//! `workspace_agents.audience` half of the parent/child audience). Column
//! names are the contract pinned by
//! `crates/libredev-db/migrations/0016_devcontainers.sql` and spec 38
//! section 5; every query is static and parameterized (no dynamic SQL).
//!
//! Referential integrity is control-plane-owned (the repo's no-FK
//! convention, recorded in the 0016 header): `delete_child_tx` removes the
//! container-handle row, the child agent row, and the reserved log source in
//! one transaction, and lineage deletes must call the same helpers.
//!
//! The functions named `*_tx` take an `Executor` so the build-apply lane
//! (DC-BOOT) can compose them into its apply transaction, and
//! [`consume_bootstrap_for_agent`] is the single-use upgrade hook the
//! agent-API `POST /hello` handler (DC-AGENT) calls per spec 38 section 4.

use sqlx::{Executor, PgPool, Row};
use uuid::Uuid;

use libredev_types::agents::{Devcontainer, DevcontainerStatus};

/// Database failure envelope; the detail carries the driver message for
/// operators, never for end users (mirrors the users-lane helper).
pub(crate) fn db_err(context: &str, error: &sqlx::Error) -> libredev_common::Error {
    tracing::warn!(%error, context, "devcontainers query failed");
    libredev_common::Error::internal("The request could not be completed.")
        .with_detail(format!("{context}: {error}"))
}

/// Shared SELECT list; column names must match [`DevcontainerRow`]. The
/// bootstrap pair is deliberately excluded: no read path below the agent
/// API may surface credential material (spec 38 section 9).
const COLS: &str = "d.id, d.organization_id, d.workspace_id, d.parent_agent_id, d.agent_id, \
     d.name, d.workspace_folder, d.config_path, d.image, d.image_digest, d.config_hash, \
     d.container_id, d.status, d.error, d.dirty, d.cpu_limit_milli, d.memory_limit_mb, \
     d.forward_ports, d.created_at, d.updated_at";

/// One `workspace_devcontainers` row (0016 column set minus the bootstrap
/// pair, which only [`mint_bootstrap`] and the bootstrap consume touch).
#[derive(sqlx::FromRow, Debug, Clone)]
#[allow(clippy::struct_field_names)] // fields mirror the column names
pub struct DevcontainerRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub workspace_id: Uuid,
    pub parent_agent_id: Uuid,
    pub agent_id: Uuid,
    pub name: String,
    pub workspace_folder: String,
    pub config_path: String,
    pub image: String,
    pub image_digest: Option<String>,
    pub config_hash: String,
    pub container_id: Option<String>,
    pub status: String,
    pub error: String,
    pub dirty: bool,
    pub cpu_limit_milli: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub forward_ports: Vec<i32>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl DevcontainerRow {
    /// Project onto the spec-38 section 18 DTO. Organization, config hash,
    /// limits beyond the requested pair, and any credential material stay
    /// server-side.
    #[must_use]
    pub fn to_dto(&self) -> Devcontainer {
        Devcontainer {
            id: self.id,
            workspace_id: self.workspace_id,
            parent_agent_id: self.parent_agent_id,
            agent_id: self.agent_id,
            name: self.name.clone(),
            workspace_folder: self.workspace_folder.clone(),
            config_path: self.config_path.clone(),
            image: self.image.clone(),
            image_digest: self.image_digest.clone(),
            container_id: self.container_id.clone(),
            status: status_from_str(&self.status),
            error: self.error.clone(),
            dirty: self.dirty,
            forward_ports: self.forward_ports.clone(),
            cpu_limit_milli: self.cpu_limit_milli,
            memory_limit_mb: self.memory_limit_mb,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Decode a stored status onto the wire enum; the 0016 CHECK keeps the
/// column inside the vocabulary, and the `Unknown` fallback absorbs any
/// value a future migration adds before this build learns it.
#[must_use]
pub fn status_from_str(raw: &str) -> DevcontainerStatus {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .unwrap_or(DevcontainerStatus::Unknown)
}

/// The stored spelling of a status (the 0016 CHECK vocabulary).
#[must_use]
pub const fn status_to_str(status: DevcontainerStatus) -> &'static str {
    match status {
        DevcontainerStatus::Starting => "starting",
        DevcontainerStatus::Running => "running",
        DevcontainerStatus::Stopping => "stopping",
        DevcontainerStatus::Stopped => "stopped",
        DevcontainerStatus::Deleting => "deleting",
        // Unknown maps to the CHECK-legal terminal spelling rather than
        // inventing one for a value this build does not know.
        DevcontainerStatus::Error | DevcontainerStatus::Unknown => "error",
    }
}

/// The agent's workspace coordinates: the same join the apps lane uses
/// (agent -> resource -> build -> workspace, pinned to the latest build) so
/// parent facts always describe the currently running lineage.
#[derive(sqlx::FromRow, Debug, Clone, Copy)]
#[allow(clippy::struct_field_names)] // fields mirror the owner-scope column names
pub struct AgentFacts {
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
}

/// Loads the parent agent's workspace facts, or `None` for an unknown,
/// soft-deleted, or non-latest-build agent (existence hiding: callers 404).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn agent_facts(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Option<AgentFacts>, libredev_common::Error> {
    let sql = "SELECT w.id AS workspace_id, w.owner_id, w.organization_id \
         FROM workspace_agents a \
         JOIN workspace_resources r ON r.id = a.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id \
         JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
         WHERE a.id = $1 AND a.deleted_at IS NULL \
           AND wb.build_number = (SELECT MAX(b2.build_number) FROM workspace_builds b2 \
                                  WHERE b2.workspace_id = w.id)";
    sqlx::query_as::<_, AgentFacts>(sql)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:agent_facts", &error))
}

/// Resolve the parent's current lineage and list its children. Unknown or
/// deleted parents produce an empty result (existence hiding); callers that
/// already authorized facts should use [`list_by_parent_in_workspace`] to
/// avoid a second facts lookup.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn list_by_parent(
    db: &PgPool,
    parent_agent_id: Uuid,
    organization_id: Uuid,
) -> Result<Vec<DevcontainerRow>, libredev_common::Error> {
    let Some(facts) = agent_facts(db, parent_agent_id).await? else {
        return Ok(Vec::new());
    };
    list_by_parent_in_workspace(db, parent_agent_id, organization_id, facts.workspace_id).await
}

/// List children pinned to an already-resolved workspace and organization.
/// The SQL also re-checks the parent's latest-build lineage against that
/// workspace. A workspace move therefore cannot turn this into a read of the
/// destination workspace under the caller's old grant, and a reconnect after
/// a move cannot resurrect old-workspace rows under the destination grant.
/// The organization equality is the defense-in-depth re-check spec 38
/// section 10 asks for; drifted rows are invisible rather than listable.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn list_by_parent_in_workspace(
    db: &PgPool,
    parent_agent_id: Uuid,
    organization_id: Uuid,
    workspace_id: Uuid,
) -> Result<Vec<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {COLS} FROM workspace_devcontainers d \
         JOIN workspace_agents a ON a.id = d.parent_agent_id AND a.deleted_at IS NULL \
         JOIN workspace_resources r ON r.id = a.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id AND wb.workspace_id = $3 \
         JOIN workspaces w ON w.id = d.workspace_id AND w.id = $3 \
                        AND w.organization_id = $2 AND w.deleted_at IS NULL \
         WHERE d.parent_agent_id = $1 AND d.organization_id = $2 \
           AND wb.build_number = (SELECT MAX(b2.build_number) FROM workspace_builds b2 \
                                  WHERE b2.workspace_id = $3) \
         ORDER BY d.name, d.created_at"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(parent_agent_id)
        .bind(organization_id)
        .bind(workspace_id)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("devcontainers:list_by_parent_in_workspace", &error))
}

/// One child by id, bound to the parent and organization; anything else is
/// indistinguishable from absence (404 posture, spec 38 section 14:
/// "recreate/delete take the devcontainer id, and the container resolves
/// through the row").
///
/// # Errors
///
/// Propagates storage failures.
pub async fn get_child(
    db: &PgPool,
    id: Uuid,
    parent_agent_id: Uuid,
    organization_id: Uuid,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {COLS} FROM workspace_devcontainers d \
         JOIN workspaces w ON w.id = d.workspace_id AND w.deleted_at IS NULL \
         WHERE d.id = $1 AND d.parent_agent_id = $2 AND d.organization_id = $3"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(id)
        .bind(parent_agent_id)
        .bind(organization_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:get_child", &error))
}

/// Bounded status update (server-only transition surface, spec 38 section 5
/// item 5). The status must be one of the 0016 CHECK values;
/// [`status_to_str`] is the writer. Returns the updated row, or `None` when
/// the id is gone (a racing lineage delete).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn set_status(
    db: &PgPool,
    id: Uuid,
    status: DevcontainerStatus,
    error: &str,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "UPDATE workspace_devcontainers d \
         SET status = $2, error = $3, updated_at = now() WHERE d.id = $1 RETURNING {COLS}"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(id)
        .bind(status_to_str(status))
        .bind(error)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:set_status", &error))
}

/// Record (or clear) the Docker container id alongside a status transition;
/// used by the controller's create/start steps (`container_id` is NULL
/// before the first successful create, spec 38 section 5).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn set_container(
    db: &PgPool,
    id: Uuid,
    container_id: Option<&str>,
    status: DevcontainerStatus,
    error: &str,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "UPDATE workspace_devcontainers d \
         SET container_id = $2, status = $3, error = $4, updated_at = now() \
         WHERE d.id = $1 RETURNING {COLS}"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(id)
        .bind(container_id)
        .bind(status_to_str(status))
        .bind(error)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:set_container", &error))
}

/// Everything the build-apply transaction writes into
/// `workspace_devcontainers` for one configured child (spec 38 section 2:
/// the row exists as soon as the apply sees the `libredev_devcontainer`
/// resource; the controller starts it after the parent's first ready ack).
pub struct NewChild<'a> {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub workspace_id: Uuid,
    pub parent_agent_id: Uuid,
    pub agent_id: Uuid,
    pub name: &'a str,
    pub workspace_folder: &'a str,
    pub config_path: &'a str,
    pub image: &'a str,
    pub config_hash: &'a str,
    pub cpu_limit_milli: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub gpu_ids: Vec<String>,
    pub forward_ports: Vec<i32>,
}

/// Insert one child row inside the caller's apply transaction. The id comes
/// from the caller so the deterministic `subagent_id` idiom of the provider
/// resource can drive it.
///
/// # Errors
///
/// Propagates storage failures (including the 0016 unique violations on
/// `agent_id` and `(parent_agent_id, workspace_folder)`).
pub async fn insert_child_tx<'e, E>(
    executor: E,
    child: &NewChild<'_>,
) -> Result<DevcontainerRow, libredev_common::Error>
where
    E: Executor<'e, Database = sqlx::Postgres>,
{
    let sql = format!(
        "INSERT INTO workspace_devcontainers \
             (id, organization_id, workspace_id, parent_agent_id, agent_id, name, \
              workspace_folder, config_path, image, config_hash, cpu_limit_milli, \
              memory_limit_mb, gpu_ids, forward_ports) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         RETURNING {COLS}"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(child.id)
        .bind(child.organization_id)
        .bind(child.workspace_id)
        .bind(child.parent_agent_id)
        .bind(child.agent_id)
        .bind(child.name)
        .bind(child.workspace_folder)
        .bind(child.config_path)
        .bind(child.image)
        .bind(child.config_hash)
        .bind(child.cpu_limit_milli)
        .bind(child.memory_limit_mb)
        .bind(&child.gpu_ids)
        .bind(&child.forward_ports)
        .fetch_one(executor)
        .await
        .map_err(|error| db_err("devcontainers:insert_child", &error))
}

/// The reserved devcontainer log-source id for one child agent: `UUIDv5` with
/// namespace = the child agent id and name = ASCII `devcontainer-log/v1`
/// (spec 38 section 5 item 4; identical to Postgres
/// `uuid_generate_v5(child_agent_id, 'devcontainer-log/v1')`). The agent API
/// rejects this id and the `devcontainer` display name for agent callers
/// (409 `LDC05`), so both the writing side here and the rejecting side in
/// the agent lane must derive it through this one function.
#[must_use]
pub fn reserved_log_source_id(child_agent_id: Uuid) -> Uuid {
    crate::builds::project::devcontainer_log_source_id(child_agent_id)
}

/// Insert the reserved, server-owned log source for one child (spec 38
/// section 9 family (a)). Idempotent so an apply retry does not fail.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn insert_reserved_log_source_tx<'e, E>(
    executor: E,
    child_agent_id: Uuid,
) -> Result<(), libredev_common::Error>
where
    E: Executor<'e, Database = sqlx::Postgres>,
{
    let sql = "INSERT INTO workspace_agent_log_sources (id, workspace_agent_id, display_name, icon) \
         VALUES ($1, $2, 'devcontainer', '') \
         ON CONFLICT (id) DO NOTHING";
    executor
        .execute(
            sqlx::query(sql)
                .bind(reserved_log_source_id(child_agent_id))
                .bind(child_agent_id),
        )
        .await
        .map(|_| ())
        .map_err(|error| db_err("devcontainers:insert_reserved_log_source", &error))
}

/// Bootstrap lookup and consumption use a strict `expiry > now` boundary.
/// Keep the post-lock freshness check on exactly the same boundary.
pub(crate) fn bootstrap_expiry_is_live(
    expires_at: &chrono::DateTime<chrono::Utc>,
    checked_at: &chrono::DateTime<chrono::Utc>,
) -> bool {
    expires_at > checked_at
}

/// Mint (or re-mint) the single-use bootstrap credential for one child:
/// store the caller-provided hash and the absolute expiry together (the
/// 0016 pair CHECK). The plaintext token never reaches this layer; the
/// controller generated it and injects it through the exec env (spec 38
/// section 4). The final write locks the devcontainer row, joins rotation for
/// durable agent rings, validates the pre-computed hash, and rechecks expiry
/// against the real database clock before commit. Returns `false` for a
/// missing row, stale sequence, or expiry that did not survive those waits so
/// the controller can reject this injection and retry with fresh material.
/// Ephemeral dev/test rings keep their explicit database-protocol exclusion.
///
/// # Errors
///
/// Propagates storage and coordination failures.
pub async fn mint_bootstrap(
    db: &PgPool,
    id: Uuid,
    token_hash: &[u8],
    expires_at: chrono::DateTime<chrono::Utc>,
    keyring: &dyn crate::agents::KeyRing,
) -> Result<bool, libredev_common::Error> {
    let mut tx = db
        .begin()
        .await
        .map_err(|error| db_err("devcontainers:mint_bootstrap:begin", &error))?;
    let found = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM workspace_devcontainers WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| db_err("devcontainers:mint_bootstrap:lock", &error))?
    .is_some();
    if !found {
        tx.rollback()
            .await
            .map_err(|error| db_err("devcontainers:mint_bootstrap:missing", &error))?;
        return Ok(false);
    }
    if keyring.coordinates_with_durable_rotation() {
        crate::authn::rotation::lock_credential_writer(&mut tx)
            .await
            .map_err(|error| {
                libredev_common::Error::internal("The request could not be completed.")
                    .with_detail(format!("devcontainers:mint_bootstrap:rotation: {error}"))
            })?;
        if !crate::authn::rotation::token_hash_is_signing(&mut tx, token_hash)
            .await
            .map_err(|error| {
                libredev_common::Error::internal("The request could not be completed.")
                    .with_detail(format!("devcontainers:mint_bootstrap:sequence: {error}"))
            })?
        {
            tx.rollback()
                .await
                .map_err(|error| db_err("devcontainers:mint_bootstrap:stale", &error))?;
            return Ok(false);
        }
    }
    // `now()` is pinned to this transaction's start and would therefore
    // predate both lock waits. `clock_timestamp()` is the actual post-wait
    // database time and matches the strict boundary used by live lookup.
    let checked_at = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
        "SELECT clock_timestamp()",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| db_err("devcontainers:mint_bootstrap:freshness", &error))?;
    if !bootstrap_expiry_is_live(&expires_at, &checked_at) {
        tx.rollback()
            .await
            .map_err(|error| db_err("devcontainers:mint_bootstrap:expired", &error))?;
        return Ok(false);
    }
    let result = sqlx::query(
        "UPDATE workspace_devcontainers \
         SET bootstrap_token_hash = $2, bootstrap_expires_at = $3, updated_at = now() \
         WHERE id = $1 AND $3 > clock_timestamp()",
    )
    .bind(id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(|error| db_err("devcontainers:mint_bootstrap", &error))?;
    if result.rows_affected() != 1 {
        // The row is locked, so a zero-row update means the second actual-
        // clock check crossed the expiry boundary. Roll back rather than
        // committing a credential that live lookup would immediately reject.
        tx.rollback()
            .await
            .map_err(|error| db_err("devcontainers:mint_bootstrap:expired_write", &error))?;
        return Ok(false);
    }
    tx.commit()
        .await
        .map_err(|error| db_err("devcontainers:mint_bootstrap:commit", &error))?;
    Ok(true)
}

/// The bootstrap credential a presented token matches, before consumption
/// (spec 38 section 4): the agent-API authenticator resolves a child's
/// single-use bootstrap credential to its bound row this way. The caller
/// then restricts the request to `POST /hello`, where
/// [`consume_bootstrap_for_agent`] does the consuming upgrade. The stored
/// hash comes back alongside the row so the upgrade consumes exactly the
/// credential that was presented. More than one match is corruption and
/// reads as no match.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn find_live_bootstrap(
    db: &PgPool,
    token_hashes: &[Vec<u8>],
) -> Result<Option<(DevcontainerRow, Vec<u8>)>, libredev_common::Error> {
    if token_hashes.is_empty() {
        return Ok(None);
    }
    let sql = "SELECT id, bootstrap_token_hash FROM workspace_devcontainers \
         WHERE bootstrap_token_hash IS NOT NULL AND bootstrap_token_hash = ANY($1::bytea[]) \
           AND bootstrap_expires_at > now()";
    let rows = sqlx::query(sql)
        .bind(token_hashes)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("devcontainers:find_live_bootstrap", &error))?;
    let [row] = rows.as_slice() else {
        if rows.len() > 1 {
            tracing::error!(
                count = rows.len(),
                "multiple devcontainer rows share a bootstrap token hash"
            );
        }
        return Ok(None);
    };
    let id: Uuid = row.get("id");
    let hash: Vec<u8> = row.get("bootstrap_token_hash");
    let sql = format!("SELECT {COLS} FROM workspace_devcontainers d WHERE d.id = $1");
    let row = sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:find_live_bootstrap", &error))?;
    Ok(row.map(|row| (row, hash)))
}

/// The bootstrap upgrade hook (spec 38 section 4): consume the presented
/// credential for one child in a single-row update. The row comes back only
/// when the hash matches, a bootstrap is live (`bootstrap_token_hash IS NOT
/// NULL`, so a consumed or never-minted row can never replay), it has not
/// expired, and it is bound to the connecting agent id. The pair is cleared
/// atomically, so the credential is dead even when the upgrade response is
/// lost; the caller then mints the child's build-scoped agent token (the
/// "one child, one live token" replacement is the hello handler's write on
/// `workspace_agents.auth_token_hash`).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn consume_bootstrap_for_agent(
    db: &PgPool,
    token_hash: &[u8],
    agent_id: Uuid,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "UPDATE workspace_devcontainers d \
         SET bootstrap_token_hash = NULL, bootstrap_expires_at = NULL, updated_at = now() \
         WHERE d.bootstrap_token_hash IS NOT NULL AND d.bootstrap_token_hash = $1 \
           AND d.agent_id = $2 AND d.bootstrap_expires_at > now() \
         RETURNING {COLS}"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(token_hash)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:consume_bootstrap", &error))
}

/// Explicit child delete (spec 38 section 3, "child delete"): remove the
/// container-handle row, the child agent row, and the child's log sources in
/// one transaction. Container removal is the caller's job before this runs
/// (stop-first ordering), with the orphan reconcile as the backstop.
/// Returns the deleted row for the audit diff.
///
/// # Errors
///
/// Propagates storage failures; `Ok(None)` when the row is already gone or
/// belongs to another parent/organization (the caller maps that to 404).
pub async fn delete_child_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    parent_agent_id: Uuid,
    organization_id: Uuid,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let select = format!(
        "SELECT {COLS} FROM workspace_devcontainers d \
         JOIN workspaces w ON w.id = d.workspace_id AND w.deleted_at IS NULL \
         WHERE d.id = $1 AND d.parent_agent_id = $2 AND d.organization_id = $3 \
         FOR UPDATE OF d"
    );
    let row = sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(select.clone()))
        .bind(id)
        .bind(parent_agent_id)
        .bind(organization_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| db_err("devcontainers:delete_child:select", &error))?;
    let Some(row) = row else {
        return Ok(None);
    };
    sqlx::query("DELETE FROM workspace_agent_log_sources WHERE workspace_agent_id = $1")
        .bind(row.agent_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("devcontainers:delete_child:logsources", &error))?;
    sqlx::query("DELETE FROM workspace_agents WHERE id = $1 AND parent_id = $2")
        .bind(row.agent_id)
        .bind(row.parent_agent_id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("devcontainers:delete_child:agent", &error))?;
    sqlx::query("DELETE FROM workspace_devcontainers WHERE id = $1")
        .bind(row.id)
        .execute(&mut **tx)
        .await
        .map_err(|error| db_err("devcontainers:delete_child:row", &error))?;
    Ok(Some(row))
}

/// Reconcile scan (spec 38 section 3): the row that claims a container id,
/// for the label/row agreement check on a Docker container list.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn scan_by_container(
    db: &PgPool,
    container_id: &str,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!("SELECT {COLS} FROM workspace_devcontainers d WHERE d.container_id = $1");
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(container_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:scan_by_container", &error))
}

/// The row bound to one child agent id (controller and bootstrap paths
/// resolve the child through its agent; the 0016 `UNIQUE (agent_id)` makes
/// this at most one row).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn get_by_agent(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!("SELECT {COLS} FROM workspace_devcontainers d WHERE d.agent_id = $1");
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:get_by_agent", &error))
}

/// Stamp the create-time resolution facts (parsed `image`, `config_hash`,
/// and the best-effort resolved `image_digest`) alongside a status
/// transition. Never fabricates: the digest is written only when the pull
/// actually resolved one (spec 38 section 6 digest posture).
///
/// # Errors
///
/// Propagates storage failures; `Ok(None)` when the row is gone.
#[allow(clippy::too_many_arguments)]
pub async fn stamp_resolution(
    db: &PgPool,
    id: Uuid,
    image: &str,
    config_hash: &str,
    image_digest: Option<&str>,
    status: DevcontainerStatus,
    error: &str,
) -> Result<Option<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "UPDATE workspace_devcontainers d \
         SET image = $2, config_hash = $3, \
             image_digest = COALESCE($4, d.image_digest), \
             status = $5, error = $6, updated_at = now() \
         WHERE d.id = $1 RETURNING {COLS}"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(id)
        .bind(image)
        .bind(config_hash)
        .bind(image_digest)
        .bind(status_to_str(status))
        .bind(error)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:stamp_resolution", &error))
}

/// The child row's GPU device ids (kept out of [`DevcontainerRow`] because
/// the management DTO never carries them; only the create path reads them
/// for the spec 38 section 6 GPU policy).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn gpu_ids_for(db: &PgPool, id: Uuid) -> Result<Vec<String>, libredev_common::Error> {
    let sql = "SELECT gpu_ids FROM workspace_devcontainers WHERE id = $1";
    let row = sqlx::query(sql)
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:gpu_ids_for", &error))?;
    Ok(row.map_or_else(Vec::new, |row| row.get("gpu_ids")))
}

/// The create-time container cap input (spec 38 section 6:
/// `devcontainers_max_containers_per_workspace`): containers this
/// workspace's children currently claim, excluding the child about to be
/// created (its row may already carry a container id across a recreate).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn count_containers_for_workspace(
    db: &PgPool,
    workspace_id: Uuid,
    exclude_id: Uuid,
) -> Result<i64, libredev_common::Error> {
    let sql = "SELECT COUNT(*)::bigint AS n FROM workspace_devcontainers \
         WHERE workspace_id = $1 AND id <> $2 AND container_id IS NOT NULL \
           AND status <> 'stopped'";
    let row = sqlx::query(sql)
        .bind(workspace_id)
        .bind(exclude_id)
        .fetch_one(db)
        .await
        .map_err(|error| db_err("devcontainers:count_containers", &error))?;
    Ok(row.get("n"))
}

/// Children not yet started: never-created rows (empty `image` placeholder
/// from apply, no container) whose parent agent is currently connected and
/// whose workspace is live (spec 38 section 2: the controller starts a
/// child after the parent's first ready ack). The boot sweep and the
/// periodic reconcile drive these; a row the create path stamped with a
/// real image is deliberately outside the scan so an intentionally stopped
/// child is never resurrected.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn list_startable_children(
    db: &PgPool,
    for_parent: Option<uuid::Uuid>,
    limit: i64,
) -> Result<Vec<DevcontainerRow>, libredev_common::Error> {
    let sql = match for_parent {
        Some(_) => format!(
            "SELECT {COLS} FROM workspace_devcontainers d \
             JOIN workspaces w ON w.id = d.workspace_id AND w.deleted_at IS NULL \
             JOIN workspace_agents p ON p.id = d.parent_agent_id AND p.deleted_at IS NULL \
             WHERE d.image = '' AND d.container_id IS NULL \
               AND d.status IN ('stopped', 'error') \
               AND p.first_connected_at IS NOT NULL AND p.disconnected_at IS NULL \
               AND d.parent_agent_id = $1 \
             ORDER BY d.created_at LIMIT $2"
        ),
        None => format!(
            "SELECT {COLS} FROM workspace_devcontainers d \
             JOIN workspaces w ON w.id = d.workspace_id AND w.deleted_at IS NULL \
             JOIN workspace_agents p ON p.id = d.parent_agent_id AND p.deleted_at IS NULL \
             WHERE d.image = '' AND d.container_id IS NULL \
               AND d.status IN ('stopped', 'error') \
               AND p.first_connected_at IS NOT NULL AND p.disconnected_at IS NULL \
             ORDER BY d.created_at LIMIT $1"
        ),
    };
    let mut query = sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()));
    if let Some(parent) = for_parent {
        query = query.bind(parent);
    }
    query
        .bind(limit)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("devcontainers:list_startable_children", &error))
}

/// Live rows with a claimed container id (reconcile adoption input: rows
/// the controller must re-adopt or mark stopped after a restart, spec 38
/// section 12 "Server restart").
///
/// # Errors
///
/// Propagates storage failures.
pub async fn list_live_rows(
    db: &PgPool,
    limit: i64,
) -> Result<Vec<DevcontainerRow>, libredev_common::Error> {
    let sql = format!(
        "SELECT {COLS} FROM workspace_devcontainers d \
         JOIN workspaces w ON w.id = d.workspace_id AND w.deleted_at IS NULL \
         WHERE d.container_id IS NOT NULL AND d.status <> 'stopped' AND d.status <> 'deleting' \
         ORDER BY d.created_at LIMIT $1"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(limit)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("devcontainers:list_live_rows", &error))
}

/// Whether a child agent row is connected to the control plane right now
/// (the same liveness predicate the build projection uses: connected means
/// it has connected and the heartbeat-lease sweep has not marked it
/// disconnected).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn agent_is_connected(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<bool, libredev_common::Error> {
    let sql = "SELECT (first_connected_at IS NOT NULL AND disconnected_at IS NULL) AS live \
         FROM workspace_agents WHERE id = $1 AND deleted_at IS NULL";
    let row = sqlx::query(sql)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:agent_is_connected", &error))?;
    Ok(row.is_some_and(|row| row.get("live")))
}

/// The child's last connection stamp (supervision attempt reset: an
/// injection whose agent connected since injection time clears the
/// consecutive-failure counter, spec 38 section 3 step 7).
///
/// # Errors
///
/// Propagates storage failures.
pub async fn last_connected_at(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, libredev_common::Error> {
    let sql = "SELECT last_connected_at FROM workspace_agents WHERE id = $1";
    let row = sqlx::query(sql)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("devcontainers:last_connected_at", &error))?;
    Ok(row.and_then(|row| row.get("last_connected_at")))
}

/// Record one line into the child's reserved `devcontainer` log source
/// (spec 38 section 9 family (a): server-written, same storage family as
/// agent-shipped logs; the sequence bookkeeping lives in the
/// [`crate::agents::AgentService`] log-seq map the agent API uses).
///
/// The row is attributed to the child's reserved source id (migration
/// 0047), the reserved source row is ensured so the read side resolves,
/// and the batch publishes the `agent_logs` follow-wake commit-atomically.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn append_reserved_log_line(
    db: &PgPool,
    child_agent_id: Uuid,
    level: &str,
    output: &str,
) -> Result<(), libredev_common::Error> {
    let mut tx = db
        .begin()
        .await
        .map_err(|error| db_err("devcontainers:append_reserved_log_line", &error))?;
    insert_reserved_log_source_tx(&mut *tx, child_agent_id).await?;
    let sql = "INSERT INTO workspace_agent_logs \
         (agent_id, created_at, level, output, log_source_id) \
         VALUES ($1, now(), $2::log_level, $3, $4)";
    sqlx::query(sql)
        .bind(child_agent_id)
        .bind(level)
        .bind(output)
        .bind(reserved_log_source_id(child_agent_id))
        .execute(&mut *tx)
        .await
        .map_err(|error| db_err("devcontainers:append_reserved_log_line", &error))?;
    crate::realtime::wake::publish_in_tx(
        &mut tx,
        &crate::realtime::topic::Topic::agent_logs(child_agent_id),
        b"",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|error| db_err("devcontainers:append_reserved_log_line", &error))?;
    crate::realtime::wake::publish_local(
        &crate::realtime::topic::Topic::agent_logs(child_agent_id),
        b"",
    )
    .await;
    Ok(())
}

/// Reconcile sweep: rows whose container is gone from Docker are marked
/// stopped with the fixed explanation (spec 38 section 3). Bounded to live
/// rows so re-runs are free. Returns the rows flipped, for logging.
///
/// # Errors
///
/// Propagates storage failures.
pub async fn mark_missing_containers_stopped(
    db: &PgPool,
    container_ids: &[String],
) -> Result<Vec<DevcontainerRow>, libredev_common::Error> {
    if container_ids.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "UPDATE workspace_devcontainers d \
         SET status = 'stopped', error = 'container no longer exists', updated_at = now() \
         WHERE d.container_id = ANY($1) AND d.status <> 'stopped' RETURNING {COLS}"
    );
    sqlx::query_as::<_, DevcontainerRow>(sqlx::AssertSqlSafe(sql.clone()))
        .bind(container_ids)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("devcontainers:mark_missing_stopped", &error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_expiry_boundary_is_strictly_in_the_future() {
        let now = chrono::Utc::now();
        let live = now + chrono::Duration::microseconds(1);
        let expired = now - chrono::Duration::microseconds(1);
        assert!(!bootstrap_expiry_is_live(&now, &now));
        assert!(!bootstrap_expiry_is_live(&expired, &now));
        assert!(bootstrap_expiry_is_live(&live, &now));
    }

    #[test]
    fn reserved_log_source_id_is_stable_and_versioned() {
        let child = Uuid::now_v7();
        assert_eq!(reserved_log_source_id(child), reserved_log_source_id(child));
        assert_ne!(
            reserved_log_source_id(child),
            reserved_log_source_id(Uuid::now_v7())
        );
        assert_eq!(reserved_log_source_id(child).get_version_num(), 5);
    }

    #[test]
    fn status_vocabulary_roundtrips_the_0016_check_values() {
        for raw in [
            "starting", "running", "stopping", "stopped", "deleting", "error",
        ] {
            assert_eq!(status_to_str(status_from_str(raw)), raw);
        }
        assert_eq!(status_from_str("teleporting"), DevcontainerStatus::Unknown);
    }
}
