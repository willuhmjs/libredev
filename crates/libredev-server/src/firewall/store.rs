//! SQL for the agent firewall lane: versioned organization policies, the
//! lazily created network sessions, and the decision trail. Every statement
//! is a static string with bind parameters — nothing composes SQL from
//! request data — and optional filters ride `NULL`-able binds so one static
//! query answers every scope combination.

use chrono::{DateTime, Utc};
use libredev_agent_api::{FirewallAction, FirewallRule};
use serde::Serialize;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::ApiError;

/// Everything the policy reads answer from the joined current version.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PolicyRow {
    pub(crate) id: Uuid,
    pub(crate) organization_id: Uuid,
    pub(crate) enabled: bool,
    pub(crate) default_action: String,
    pub(crate) version: i32,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

/// Published-version history row (rules intentionally not carried).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct VersionRow {
    pub version: i32,
    pub enabled: bool,
    pub default_action: String,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
}

/// One persisted network session as it reads back to the API.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct NetworkSession {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub workspace_id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub confined_process_name: String,
    pub last_sequence_number: i64,
    pub started_at: DateTime<Utc>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Session detail with caller-authorized workspace/agent link metadata.
///
/// The session itself is flattened into the same JSON object as
/// [`NetworkSession`]. The handler clears the name fields when the caller
/// cannot read the workspace; auditors can therefore read the trail without
/// accidentally receiving workspace navigation metadata.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkSessionDetail {
    #[serde(flatten)]
    pub session: NetworkSession,
    pub agent_name: Option<String>,
    pub workspace_name: Option<String>,
    pub workspace_owner: Option<String>,
    pub can_read_workspace: bool,
}

/// Display names joined for one session detail. These are intentionally a
/// separate row model so the existing session list projection stays small.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct SessionLinkRow {
    pub(crate) agent_name: Option<String>,
    pub(crate) workspace_name: Option<String>,
    pub(crate) workspace_owner: Option<String>,
    pub(crate) workspace_owner_id: Option<Uuid>,
}

/// One decision row plus its agent-arrival attributes.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Decision {
    pub sequence_number: i64,
    pub id: Uuid,
    pub session_id: Uuid,
    pub agent_id: Uuid,
    pub workspace_id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub client_sequence_number: i64,
    pub action: String,
    pub protocol: String,
    pub direction: String,
    pub destination: String,
    pub port: Option<i32>,
    pub matched_rule: Option<String>,
    pub policy_version: Option<i32>,
    pub captured_at: DateTime<Utc>,
}

/// Filters for one decision page. `owner` carries the owner/auditor RBAC
/// narrowing (`None` = auditor-wide); `agent`/`session`/`action` are user
/// filters. `after` and `before` are exclusive sequence bounds;
/// rows are always returned in ascending sequence order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DecisionFilter {
    pub(crate) organization: Uuid,
    pub(crate) agent: Option<Uuid>,
    pub(crate) session: Option<Uuid>,
    pub(crate) owner: Option<Uuid>,
    pub(crate) action: Option<&'static str>,
    pub(crate) after: i64,
    pub(crate) before: Option<i64>,
    pub(crate) limit: i64,
}

pub(crate) fn internal(context: &str, error: &impl std::fmt::Display) -> ApiError {
    tracing::warn!(error = %error, context, "agent firewall query failed");
    ApiError::from(
        libredev_common::Error::internal("The request could not be completed.")
            .with_detail(format!("{context}: {error}")),
    )
}

/// True when the organization row exists and is not soft-deleted (the
/// existence check every org-scoped firewall route runs before RBAC, so
/// unknown organizations 404 instead of leaking RBAC posture).
pub(crate) async fn organization_exists(db: &PgPool, id: Uuid) -> Result<bool, ApiError> {
    let row = sqlx::query("SELECT 1 FROM organizations WHERE id = $1 AND deleted_at IS NULL")
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(|error| internal("organization probe", &error))?;
    Ok(row.is_some())
}

/// The live policy row, if the organization ever published one.
pub(crate) async fn current_policy(
    db: &PgPool,
    organization: Uuid,
) -> Result<Option<PolicyRow>, ApiError> {
    sqlx::query_as::<_, PolicyRow>(
        "SELECT id, organization_id, enabled, default_action, version, updated_at
         FROM agent_firewall_policies
         WHERE organization_id = $1 AND deleted_at IS NULL",
    )
    .bind(organization)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("load firewall policy", &error))
}

/// The rules jsonb of the policy's current version, decoded. A version row
/// missing its rules (or holding a non-array) reads as an empty rule set —
/// fail-closed toward the default action, never toward allow.
pub(crate) async fn current_rules(
    db: &PgPool,
    policy_id: Uuid,
    version: i32,
) -> Result<Vec<FirewallRule>, ApiError> {
    let row = sqlx::query(
        "SELECT rules FROM agent_firewall_policy_versions
         WHERE policy_id = $1 AND version = $2",
    )
    .bind(policy_id)
    .bind(version)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("load firewall policy version", &error))?;
    let Some(row) = row else {
        return Ok(Vec::new());
    };
    let stored: serde_json::Value = row.get("rules");
    Ok(serde_json::from_value(stored).unwrap_or_default())
}

/// Publish one new policy version: upsert the organization's live row, then
/// append the immutable history row at `live.version + 1`. Runs in one
/// transaction so a crash never leaves a live version without its rules.
/// Returns the live row after the bump.
pub(crate) async fn publish_version(
    db: &PgPool,
    organization: Uuid,
    enabled: bool,
    default_action: FirewallAction,
    rules: &[FirewallRule],
    actor: Uuid,
) -> Result<PolicyRow, ApiError> {
    let rules_json =
        serde_json::to_value(rules).map_err(|error| internal("encode firewall rules", &error))?;
    let mut tx = db
        .begin()
        .await
        .map_err(|error| internal("begin firewall publish", &error))?;
    let policy_id: Uuid = sqlx::query(
        "INSERT INTO agent_firewall_policies
             (organization_id, enabled, default_action, version, updated_by, updated_at)
         VALUES ($1, $2, $3, 1, $4, now())
         ON CONFLICT (organization_id) WHERE deleted_at IS NULL DO UPDATE
             SET enabled = EXCLUDED.enabled,
                 default_action = EXCLUDED.default_action,
                 version = agent_firewall_policies.version + 1,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = now()
         RETURNING id",
    )
    .bind(organization)
    .bind(enabled)
    .bind(default_action.as_str())
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| internal("upsert firewall policy", &error))?
    .get("id");
    let row = sqlx::query("SELECT version FROM agent_firewall_policies WHERE id = $1")
        .bind(policy_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| internal("read firewall policy version", &error))?;
    let version: i32 = row.get("version");
    sqlx::query(
        "INSERT INTO agent_firewall_policy_versions
             (policy_id, organization_id, version, enabled, default_action, rules, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(policy_id)
    .bind(organization)
    .bind(version)
    .bind(enabled)
    .bind(default_action.as_str())
    .bind(&rules_json)
    .bind(actor)
    .execute(&mut *tx)
    .await
    .map_err(|error| internal("insert firewall policy version", &error))?;
    tx.commit()
        .await
        .map_err(|error| internal("commit firewall publish", &error))?;
    current_policy(db, organization)
        .await
        .map(|policy| policy.expect("policy row was just upserted"))
}

/// Version history, newest first.
pub(crate) async fn list_versions(
    db: &PgPool,
    organization: Uuid,
    limit: i64,
) -> Result<Vec<VersionRow>, ApiError> {
    sqlx::query_as::<_, VersionRow>(
        "SELECT version, enabled, default_action, created_by, created_at
         FROM agent_firewall_policy_versions
         WHERE organization_id = $1
         ORDER BY version DESC
         LIMIT $2",
    )
    .bind(organization)
    .bind(limit)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list firewall policy versions", &error))
}

/// Lazily create the session row on first sight (`INSERT … ON CONFLICT DO
/// NOTHING`, mirroring the reference boundary-session path). Returns false
/// when the id already exists under a *different* agent — a stolen/colliding
/// session id is refused rather than merged into the other agent's trail.
pub(crate) async fn ensure_session(
    db: &PgPool,
    session: Uuid,
    agent_id: Uuid,
    workspace_id: Uuid,
    organization_id: Uuid,
    owner_id: Uuid,
    confined_process_name: &str,
) -> Result<bool, ApiError> {
    sqlx::query(
        "INSERT INTO agent_network_sessions
             (id, agent_id, workspace_id, organization_id, owner_id, confined_process_name)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(session)
    .bind(agent_id)
    .bind(workspace_id)
    .bind(organization_id)
    .bind(owner_id)
    .bind(confined_process_name)
    .execute(db)
    .await
    .map_err(|error| internal("ensure network session", &error))?;
    let owner_agent: Option<Uuid> =
        sqlx::query_scalar("SELECT agent_id FROM agent_network_sessions WHERE id = $1")
            .bind(session)
            .fetch_optional(db)
            .await
            .map_err(|error| internal("read network session owner", &error))?;
    Ok(owner_agent == Some(agent_id))
}

/// Insert one decision idempotent by (session, client sequence). Returns
/// true when the row was newly written, false when it was a replay.
#[allow(clippy::too_many_arguments)] // positional SQL binds
pub(crate) async fn insert_decision(
    db: &PgPool,
    session: Uuid,
    agent_id: Uuid,
    workspace_id: Uuid,
    organization_id: Uuid,
    owner_id: Uuid,
    client_sequence_number: i64,
    action: &str,
    protocol: &str,
    direction: &str,
    destination: &str,
    port: Option<i32>,
    matched_rule: Option<&str>,
    captured_at: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let result = sqlx::query(
        "INSERT INTO agent_network_decisions
             (session_id, agent_id, workspace_id, organization_id, owner_id,
              client_sequence_number, action, protocol, direction, destination,
              port, matched_rule, captured_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (session_id, client_sequence_number) DO NOTHING",
    )
    .bind(session)
    .bind(agent_id)
    .bind(workspace_id)
    .bind(organization_id)
    .bind(owner_id)
    .bind(client_sequence_number)
    .bind(action)
    .bind(protocol)
    .bind(direction)
    .bind(destination)
    .bind(port)
    .bind(matched_rule)
    .bind(captured_at)
    .execute(db)
    .await
    .map_err(|error| internal("insert network decision", &error))?;
    Ok(result.rows_affected() > 0)
}

/// Extend the session's high-water client sequence without ever rewinding
/// it (replays of old batches must not lower the watermark).
pub(crate) async fn bump_session_sequence(
    db: &PgPool,
    session: Uuid,
    highest: i64,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE agent_network_sessions
            SET last_sequence_number = GREATEST(last_sequence_number, $2),
                updated_at = now()
          WHERE id = $1",
    )
    .bind(session)
    .bind(highest)
    .execute(db)
    .await
    .map_err(|error| internal("advance network session", &error))?;
    Ok(())
}

/// Load one session only when it belongs to the path organization and is
/// visible under the caller's owner/auditor scope. The organization and owner
/// predicates are part of the lookup, rather than a post-fetch check, so an
/// unknown id, a foreign-organization id, and another owner's id all answer
/// as not found.
pub(crate) async fn session_by_id(
    db: &PgPool,
    organization: Uuid,
    session: Uuid,
    owner: Option<Uuid>,
) -> Result<Option<(NetworkSession, SessionLinkRow)>, ApiError> {
    let row = sqlx::query(
        "SELECT s.id, s.agent_id, s.workspace_id, s.organization_id, s.owner_id,
                s.confined_process_name, s.last_sequence_number, s.started_at, s.updated_at,
                a.name AS agent_name, w.name AS workspace_name,
                u.username AS workspace_owner, w.owner_id AS workspace_owner_id
         FROM agent_network_sessions s
         LEFT JOIN workspace_agents a
           ON a.id = s.agent_id AND a.deleted_at IS NULL
         LEFT JOIN workspaces w
           ON w.id = s.workspace_id
          AND w.organization_id = s.organization_id
          AND w.deleted_at IS NULL
         LEFT JOIN users u
           ON u.id = w.owner_id AND u.deleted_at IS NULL
         WHERE s.id = $1
           AND s.organization_id = $2
           AND ($3::uuid IS NULL OR s.owner_id = $3)",
    )
    .bind(session)
    .bind(organization)
    .bind(owner)
    .fetch_optional(db)
    .await
    .map_err(|error| internal("load network session", &error))?;
    let Some(row) = row else {
        return Ok(None);
    };
    // Both projections use the same row. Extra joined columns are ignored by
    // sqlx's derived FromRow implementation; keeping the session model as the
    // source of the base DTO prevents list/detail field drift.
    let session = <NetworkSession as sqlx::FromRow<'_, sqlx::postgres::PgRow>>::from_row(&row)
        .map_err(|error| internal("decode network session", &error))?;
    let links = <SessionLinkRow as sqlx::FromRow<'_, sqlx::postgres::PgRow>>::from_row(&row)
        .map_err(|error| internal("decode network session links", &error))?;
    Ok(Some((session, links)))
}

/// One decision page in ascending server-arrival order. `sequence_number` is
/// the cursor the client replays as `after`; `before` optionally caps the
/// upper end of the same ascending window.
pub(crate) async fn read_decisions(
    db: &PgPool,
    filter: DecisionFilter,
) -> Result<Vec<Decision>, ApiError> {
    sqlx::query_as::<_, Decision>(
        "SELECT sequence_number, id, session_id, agent_id, workspace_id, organization_id,
                owner_id, client_sequence_number, action, protocol, direction, destination,
                port, matched_rule, policy_version, captured_at
         FROM agent_network_decisions
         WHERE organization_id = $1
           AND ($2::uuid IS NULL OR agent_id = $2)
           AND ($7::uuid IS NULL OR session_id = $7)
           AND ($3::uuid IS NULL OR owner_id = $3)
           AND ($4::text IS NULL OR action = $4)
           AND sequence_number > $5
           AND ($8::bigint IS NULL OR sequence_number < $8)
         ORDER BY sequence_number ASC
         LIMIT $6",
    )
    .bind(filter.organization)
    .bind(filter.agent)
    .bind(filter.owner)
    .bind(filter.action)
    .bind(filter.after)
    .bind(filter.limit)
    .bind(filter.session)
    .bind(filter.before)
    .fetch_all(db)
    .await
    .map_err(|error| internal("read network decisions", &error))
}

/// Sessions newest first, narrowed to `owner` when the caller is not an
/// auditor (0 = no cap after the owner filter).
pub(crate) async fn list_sessions(
    db: &PgPool,
    organization: Uuid,
    owner: Option<Uuid>,
    agent: Option<Uuid>,
    limit: i64,
) -> Result<Vec<NetworkSession>, ApiError> {
    sqlx::query_as::<_, NetworkSession>(
        "SELECT id, agent_id, workspace_id, organization_id, owner_id,
                confined_process_name, last_sequence_number, started_at, updated_at
         FROM agent_network_sessions
         WHERE organization_id = $1
           AND ($2::uuid IS NULL OR owner_id = $2)
           AND ($3::uuid IS NULL OR agent_id = $3)
         ORDER BY started_at DESC
         LIMIT $4",
    )
    .bind(organization)
    .bind(owner)
    .bind(agent)
    .bind(limit)
    .fetch_all(db)
    .await
    .map_err(|error| internal("list network sessions", &error))
}

/// Bounded delete of decisions whose server-arrival `created_at` predates
/// `cutoff`, oldest arrival first. `sequence_number` is the arrival-ordered
/// primary key (`bigserial`), so the candidate scan walks the PK from the low
/// end and stops at the batch bound — no new index is needed, and the same
/// pass converges a backlog over ticks exactly like the audit-log sweep.
/// Arrival time (`created_at`), not the agent-supplied `captured_at`, is the
/// retention clock: a replayed batch with a skewed capture clock must not age
/// out records the deployment has only just stored.
///
/// Runs inside the retention lane's election transaction (see
/// [`super::retention`]); never call it outside that coordination.
pub(crate) async fn purge_expired_decisions_tx(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    batch_limit: i64,
) -> Result<u64, ApiError> {
    if batch_limit <= 0 {
        return Err(crate::ApiError::from(libredev_common::Error::internal(
            "firewall retention batch limit must be positive",
        )));
    }
    let result = sqlx::query(
        "DELETE FROM agent_network_decisions
          WHERE sequence_number IN (
              SELECT sequence_number
                FROM agent_network_decisions
               WHERE created_at < $1
               ORDER BY sequence_number ASC
               LIMIT $2
          )",
    )
    .bind(cutoff)
    .bind(batch_limit)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("purge network decisions", &error))?;
    Ok(result.rows_affected())
}

/// Bounded delete of sessions started before `cutoff` that carry no decisions
/// at all — "childless" is evaluated against the decision table's current
/// contents, so the caller MUST run [`purge_expired_decisions_tx`] first in
/// the same transaction: decisions die before their session, and a session is
/// only ever removed once its whole trail is gone (or it never reported one).
/// Sessions with any surviving (in-window) decision are kept, preserving the
/// history semantics of every read path that joins decisions to sessions.
pub(crate) async fn purge_childless_sessions_tx(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    batch_limit: i64,
) -> Result<u64, ApiError> {
    if batch_limit <= 0 {
        return Err(crate::ApiError::from(libredev_common::Error::internal(
            "firewall retention batch limit must be positive",
        )));
    }
    let result = sqlx::query(
        "DELETE FROM agent_network_sessions
          WHERE id IN (
              SELECT s.id
                FROM agent_network_sessions s
               WHERE s.started_at < $1
                 AND NOT EXISTS (
                     SELECT 1 FROM agent_network_decisions d
                     WHERE d.session_id = s.id
                 )
               ORDER BY s.started_at ASC, s.id ASC
               LIMIT $2
          )",
    )
    .bind(cutoff)
    .bind(batch_limit)
    .execute(&mut *conn)
    .await
    .map_err(|error| internal("purge childless network sessions", &error))?;
    Ok(result.rows_affected())
}
