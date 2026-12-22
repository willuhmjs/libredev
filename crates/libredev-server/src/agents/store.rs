//! Shared row types and SQL for the agent control API. All statements are
//! static strings with bind parameters; nothing here composes SQL from
//! request data.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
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

/// Replace `auth_token_hash` after a successful verification against a
/// non-active keyring sequence (spec 35 section 3.3 sliding re-hash).
/// Best-effort: failures are logged, never fatal.
pub(crate) async fn rehash_token_best_effort(pool: &PgPool, agent_id: Uuid, new_hash: &[u8]) {
    let result = sqlx::query(
        "UPDATE workspace_agents SET auth_token_hash = $2, updated_at = now() WHERE id = $1",
    )
    .bind(agent_id)
    .bind(new_hash)
    .execute(pool)
    .await;
    if let Err(error) = result {
        tracing::warn!(%agent_id, %error, "agent token sliding re-hash failed; token still valid");
    }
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
