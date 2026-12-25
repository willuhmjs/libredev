//! Shared row types and SQL for the agent control API. All statements are
//! static strings with bind parameters; nothing here composes SQL from
//! request data.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{ApiError, AppState};

/// Everything the agent endpoints join once per request: agent identity plus
/// its workspace, build, template, and owner context.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct AgentContext {
    pub(crate) agent_id: Uuid,
    pub(crate) agent_name: String,
    pub(crate) parent_id: Option<Uuid>,
    pub(crate) directory: String,
    pub(crate) motd_file: String,
    pub(crate) connection_timeout_s: i32,
    pub(crate) workspace_id: Uuid,
    pub(crate) workspace_name: String,
    pub(crate) organization_id: Uuid,
    /// Workspace owner; connection-audit rows attribute to this user.
    pub(crate) owner_id: Uuid,
    pub(crate) owner_username: String,
    pub(crate) template_id: Uuid,
    pub(crate) template_name: String,
    /// Whether workspaces built from this agent's template refuse non-browser
    /// connections (`templates.browser_only`, read live so a saved change
    /// applies at the next connection attempt). See
    /// [`crate::connection_policy`].
    pub(crate) template_browser_only: bool,
    pub(crate) build_id: Uuid,
}

/// Identity join shared by authentication and `GET /manifest`. An agent row
/// without its resource/build/workspace chain reads as unauthorized with the
/// provisioning hint, mirroring the reference 401 ("the provision job may
/// still be running").
pub(crate) const AGENT_CONTEXT_SQL: &str = "
SELECT a.id AS agent_id, a.name AS agent_name,
       a.parent_id, a.directory, a.motd_file, a.connection_timeout_s,
       w.id AS workspace_id, w.name AS workspace_name, w.organization_id, w.owner_id,
       u.username AS owner_username, w.template_id, t.name AS template_name,
       t.browser_only AS template_browser_only,
       wb.id AS build_id
FROM workspace_agents a
JOIN workspace_resources r ON r.id = a.resource_id
JOIN workspace_builds wb ON wb.job_id = r.job_id
JOIN workspaces w ON w.id = wb.workspace_id
JOIN templates t ON t.id = w.template_id
JOIN users u ON u.id = w.owner_id
WHERE a.id = $1 AND a.deleted_at IS NULL";

pub(crate) async fn load_agent_context(
    pool: &PgPool,
    agent_id: Uuid,
) -> Result<Option<AgentContext>, ApiError> {
    sqlx::query_as::<_, AgentContext>(AGENT_CONTEXT_SQL)
        .bind(agent_id)
        .fetch_optional(pool)
        .await
        .map_err(internal)
}

/// Liveness stamp applied at `hello` and every `heartbeat`: the agent is
/// connected now. `first_connected_at` freezes at the initial hello.
pub(crate) async fn touch_liveness(pool: &PgPool, agent_id: Uuid) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE workspace_agents
            SET first_connected_at = COALESCE(first_connected_at, now()),
                last_connected_at = now(),
                disconnected_at = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(agent_id)
    .execute(pool)
    .await
    .map_err(internal)?;
    Ok(())
}

/// Total bytes of stored log output for one agent, the `logs_length` figure
/// and the per-agent overflow basis.
///
/// This SUM is the *live* per-agent signal: it tracks what the agent has
/// stored right now and answers `logs_overflowed` on every append. It is
/// deliberately separate from fleet log retention
/// ([`super::log_retention`]): the overflow flag never deletes history, and
/// the retention sweep never reads byte totals — it deletes by age and
/// liveness/build-supersession rules only. The two signals share no state.
pub(crate) async fn agent_log_bytes(pool: &PgPool, agent_id: Uuid) -> Result<i64, ApiError> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(OCTET_LENGTH(output)), 0)::bigint AS total FROM workspace_agent_logs WHERE agent_id = $1",
    )
    .bind(agent_id)
    .fetch_one(pool)
    .await
    .map_err(internal)?;
    Ok(row.get("total"))
}

/// Historical-log retention candidate scan: at most `agent_batch` agents
/// whose stored logs may age out, evaluated entirely from the durable
/// liveness and build-chain material.
///
/// An agent is a candidate only when all of these hold inside `tx`:
///
/// - it has aged out on its liveness clock: a connected-then-disconnected
///   agent must have `disconnected_at <= cutoff`; a never-connected agent
///   (no `first_connected_at` — it never had a session to log through, and
///   server-written sources like devcontainer children may still have
///   stamped rows) ages from `created_at`;
/// - its build is superseded: through agent → resource → job → build it
///   belongs to its workspace's *latest* build, the newest by
///   `build_number`, its logs stay in full, at any age — they are the
///   current troubleshooting material. Only agents on an older build of
///   that same workspace are returned;
/// - the agent resolves the whole chain: agents whose resource/build chain
///   does not resolve are never candidates (conservative: no workspace
///   latest-build relationship can be proven for them);
/// - at least one log row is already past the cutoff: a drained candidate
///   cannot re-enter the bounded scan and starve the agents behind it, and
///   "eligible agent, all rows recent" contributes zero deletes anyway.
///
/// Row-level age is enforced again by [`purge_agent_logs_tx`], the sweep's
/// next stage.
pub(crate) async fn retention_candidate_agents_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    cutoff: DateTime<Utc>,
    agent_batch: i64,
) -> Result<Vec<Uuid>, ApiError> {
    let rows = sqlx::query_scalar::<_, Uuid>(
        "WITH latest AS (
             SELECT DISTINCT ON (b.workspace_id) b.workspace_id, b.job_id
               FROM workspace_builds b
              ORDER BY b.workspace_id, b.build_number DESC
         ),
         candidates AS (
             SELECT a.id
               FROM workspace_agents a
               JOIN workspace_resources r ON r.id = a.resource_id
               JOIN workspace_builds b ON b.job_id = r.job_id
               JOIN latest l
                 ON l.workspace_id = b.workspace_id
                AND l.job_id <> b.job_id
              WHERE (a.first_connected_at IS NULL AND a.created_at <= $1)
                 OR (a.first_connected_at IS NOT NULL
                     AND a.disconnected_at IS NOT NULL
                     AND a.disconnected_at <= $1)
                AND EXISTS (
                    SELECT 1 FROM workspace_agent_logs l2
                     WHERE l2.agent_id = a.id AND l2.created_at <= $1
                )
              ORDER BY a.id
              LIMIT $2
         )
         SELECT id FROM candidates",
    )
    .bind(cutoff)
    .bind(agent_batch)
    .fetch_all(&mut **tx)
    .await
    .map_err(internal)?;
    Ok(rows)
}

/// Delete at most `row_batch` log rows older than `cutoff` for the given
/// candidate agents, oldest first, by primary key. The `(agent_id, id)`
/// primary key shapes the scan; no per-row content is read or returned.
/// Returns the number of rows deleted.
///
/// Recency (`created_at <= cutoff`) is enforced here, so "preserve recent
/// logs" holds even for a fully eligible agent; and because candidates came
/// from [`retention_candidate_agents_tx`], a workspace's latest-build logs
/// are unreachable by this statement.
pub(crate) async fn purge_agent_logs_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agents: &[Uuid],
    cutoff: DateTime<Utc>,
    row_batch: i64,
) -> Result<u64, ApiError> {
    if agents.is_empty() {
        return Ok(0);
    }
    let result = sqlx::query(
        "WITH victims AS (
             SELECT l.agent_id, l.id
               FROM workspace_agent_logs l
              WHERE l.agent_id = ANY($1::uuid[])
                AND l.created_at <= $2
              ORDER BY l.agent_id, l.id
              LIMIT $3
         )
         DELETE FROM workspace_agent_logs d
           USING victims v
          WHERE d.agent_id = v.agent_id
            AND d.id = v.id",
    )
    .bind(agents)
    .bind(cutoff)
    .bind(row_batch)
    .execute(&mut **tx)
    .await
    .map_err(internal)?;
    Ok(result.rows_affected())
}

/// Bounded re-hash attempts for a mint whose first hash became stale while
/// waiting for the rotation lock. The plaintext token is generated once and
/// only returned after a guarded write commits.
pub(crate) const CREDENTIAL_MINT_ATTEMPTS: usize = 3;

/// Lock one live agent row, then join the durable rotation protocol when the
/// ring requires it. Row -> rotation is the updating-writer lock order;
/// rotation/retirement never take agent row locks, so there is no cycle.
/// Returns false when the agent disappeared or was soft-deleted before lock.
pub(crate) async fn lock_agent_credential_write(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    keyring: &dyn super::KeyRing,
) -> Result<bool, ApiError> {
    let found = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM workspace_agents WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(agent_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(internal)?
    .is_some();
    if found && keyring.coordinates_with_durable_rotation() {
        crate::authn::rotation::lock_credential_writer(&mut **tx)
            .await
            .map_err(internal)?;
    }
    Ok(found)
}

/// Validate an already-computed hash against the durable signing row. The
/// caller must already hold the rotation lock for durable rings. Ephemeral
/// dev/test rings deliberately bypass this database check.
pub(crate) async fn agent_hash_is_signing(
    conn: &mut PgConnection,
    stored_hash: &[u8],
    keyring: &dyn super::KeyRing,
) -> Result<bool, ApiError> {
    if !keyring.coordinates_with_durable_rotation() {
        return Ok(true);
    }
    crate::authn::rotation::token_hash_is_signing(conn, stored_hash)
        .await
        .map_err(internal)
}

/// Error after all stale-sequence re-hash attempts. No plaintext is returned
/// with this error; callers can retry with a converged ring.
pub(crate) fn credential_retry_exhausted() -> ApiError {
    ApiError::from(libredev_common::Error::conflict(
        "The agent credential keyring changed repeatedly during mint; retry the request.",
    ))
}

/// Replace `auth_token_hash` after a successful verification against a
/// non-active keyring sequence (spec 35 section 3.3 sliding re-hash).
/// Best-effort: failures are logged, never fatal. The final write takes the
/// agent row then rotation lock, proves the new hash is still signing, and
/// compare-and-swaps the exact hash that authenticated. Deliberately does NOT
/// touch `auth_token_expires_at`: re-hashing migrates the storage form of the
/// same credential, it never extends the credential's life.
pub(crate) async fn rehash_token_best_effort(
    pool: &PgPool,
    agent_id: Uuid,
    expected_hash: &[u8],
    new_hash: &[u8],
    keyring: &dyn super::KeyRing,
) {
    let result: Result<bool, ApiError> = async {
        let mut tx = pool.begin().await.map_err(internal)?;
        if !lock_agent_credential_write(&mut tx, agent_id, keyring).await? {
            return Ok(false);
        }
        if !agent_hash_is_signing(&mut tx, new_hash, keyring).await? {
            tx.rollback().await.map_err(internal)?;
            return Ok(false);
        }
        let updated = sqlx::query(
            "UPDATE workspace_agents SET auth_token_hash = $2, updated_at = now() \
             WHERE id = $1 AND auth_token_hash = $3 AND deleted_at IS NULL",
        )
        .bind(agent_id)
        .bind(new_hash)
        .bind(expected_hash)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        if updated.rows_affected() != 1 {
            tx.rollback().await.map_err(internal)?;
            return Ok(false);
        }
        tx.commit().await.map_err(internal)?;
        Ok(true)
    }
    .await;
    match result {
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            %agent_id,
            "agent token sliding re-hash was stale or superseded; token still valid"
        ),
        Err(error) => tracing::warn!(
            %agent_id,
            %error,
            "agent token sliding re-hash failed; token still valid"
        ),
    }
}

/// The service's `agent.token_ttl` as a bindable SQL interval, for the
/// `now() + $n::interval` expiry stamps every mint/rotation path applies.
/// Config durations are whole seconds, so the conversion only fails on a
/// duration beyond chrono's range; the fallback keeps the advertised
/// `AgentConfig` default rather than minting an unbounded credential.
pub(crate) fn token_ttl_interval(
    service: &super::AgentService,
) -> chrono::TimeDelta {
    chrono::TimeDelta::from_std(service.token_ttl()).unwrap_or_else(|_| {
        chrono::TimeDelta::from_std(libredev_config::AgentConfig::default().token_ttl)
            .unwrap_or_else(|_| chrono::TimeDelta::seconds(1))
    })
}

/// Server time for `server_time` style responses and applied timestamps.
#[must_use]
pub(crate) fn now() -> DateTime<Utc> {
    Utc::now()
}

pub(crate) fn internal<E: std::fmt::Display>(error: E) -> ApiError {
    ApiError::from(libredev_common::Error::internal_detail(
        "Agent API database failure.",
        error,
    ))
}

pub(crate) fn unavailable() -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(
        "The agent API needs the control-plane database.",
    ))
}

/// The pool from shared state; agent endpoints never run on a pool-less
/// shell.
pub(crate) fn pool(state: &AppState) -> Result<&PgPool, ApiError> {
    state.db.as_ref().ok_or_else(unavailable)
}
