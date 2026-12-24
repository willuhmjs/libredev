//! Build-scoped timing aggregation.
//!
//! The three arrays deliberately mirror the build timeline contract: raw
//! provisioner stages, the latest recorded run of each agent script, and one
//! connection interval per agent. All agent/script joins are constrained by
//! the build's job id so a timing from a later rebuild cannot leak into an
//! older build response.

use axum::Router;
use axum::routing::get;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use super::store::BuildRow;
use crate::AppState;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProvisionerTiming {
    pub job_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub stage: String,
    pub source: String,
    pub action: String,
    pub resource: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentScriptTiming {
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub exit_code: Option<i32>,
    pub stage: String,
    pub status: String,
    pub display_name: String,
    pub workspace_agent_id: Uuid,
    pub workspace_agent_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentConnectionTiming {
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub stage: String,
    pub workspace_agent_id: Uuid,
    pub workspace_agent_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildTimings {
    pub provisioner_timings: Vec<ProvisionerTiming>,
    pub agent_script_timings: Vec<AgentScriptTiming>,
    pub agent_connection_timings: Vec<AgentConnectionTiming>,
}

#[derive(sqlx::FromRow)]
struct ProvisionerTimingRow {
    job_id: Uuid,
    started_at: DateTime<Utc>,
    ended_at: DateTime<Utc>,
    stage: String,
    source: String,
    action: String,
    resource: String,
}

#[derive(sqlx::FromRow)]
struct ScriptTimingRow {
    started_at: DateTime<Utc>,
    ended_at: DateTime<Utc>,
    exit_code: Option<i32>,
    stage: String,
    status: String,
    display_name: String,
    workspace_agent_id: Uuid,
    workspace_agent_name: String,
}

#[derive(sqlx::FromRow)]
struct ConnectionTimingRow {
    workspace_agent_id: Uuid,
    workspace_agent_name: String,
    started_at: DateTime<Utc>,
    ended_at: DateTime<Utc>,
}

fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

pub(crate) async fn fetch_build_timings(
    pool: &PgPool,
    build: &BuildRow,
) -> Result<BuildTimings, libredev_common::Error> {
    let provisioner_rows = sqlx::query_as::<_, ProvisionerTimingRow>(
        "SELECT job_id, started_at, ended_at, stage, source, action, resource
           FROM provisioner_job_timings
          WHERE job_id = $1
          ORDER BY started_at, stage, source, action, resource",
    )
    .bind(build.job_id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch provisioner job timings", error))?;

    // A script can be replayed after reconnect. Return its latest run for
    // this build, rather than multiplying timeline rows on every replay.
    let script_rows = sqlx::query_as::<_, ScriptTimingRow>(
        "SELECT DISTINCT ON (t.workspace_agent_script_id)
                t.started_at, t.ended_at, t.exit_code, t.stage, t.status,
                s.display_name, a.id AS workspace_agent_id, a.name AS workspace_agent_name
           FROM workspace_agent_script_timings t
           JOIN workspace_agent_scripts s ON s.id = t.workspace_agent_script_id
           JOIN workspace_agents a ON a.id = s.workspace_agent_id
           JOIN workspace_resources r ON r.id = a.resource_id
           JOIN workspace_builds b ON b.job_id = r.job_id AND b.id = $2
          WHERE r.job_id = $1
          ORDER BY t.workspace_agent_script_id, t.started_at DESC, t.id DESC",
    )
    .bind(build.job_id)
    .bind(build.id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch build agent script timings", error))?;

    let connection_rows = sqlx::query_as::<_, ConnectionTimingRow>(
        "SELECT a.id AS workspace_agent_id, a.name AS workspace_agent_name,
                a.created_at AS started_at, a.first_connected_at AS ended_at
           FROM workspace_agents a
           JOIN workspace_resources r ON r.id = a.resource_id
           JOIN workspace_builds b ON b.job_id = r.job_id AND b.id = $2
          WHERE r.job_id = $1 AND a.first_connected_at IS NOT NULL
          ORDER BY a.created_at, a.id",
    )
    .bind(build.job_id)
    .bind(build.id)
    .fetch_all(pool)
    .await
    .map_err(|error| db_err("fetch build agent connection timings", error))?;

    let mut agent_script_timings = script_rows
        .into_iter()
        .map(|row| AgentScriptTiming {
            started_at: row.started_at,
            ended_at: row.ended_at,
            exit_code: row.exit_code,
            stage: row.stage,
            status: row.status,
            display_name: row.display_name,
            workspace_agent_id: row.workspace_agent_id,
            workspace_agent_name: row.workspace_agent_name,
        })
        .collect::<Vec<_>>();
    agent_script_timings.sort_by(|left, right| {
        left.started_at
            .cmp(&right.started_at)
            .then_with(|| left.workspace_agent_id.cmp(&right.workspace_agent_id))
            .then_with(|| left.display_name.cmp(&right.display_name))
    });

    Ok(BuildTimings {
        provisioner_timings: provisioner_rows
            .into_iter()
            .map(|row| ProvisionerTiming {
                job_id: row.job_id,
                started_at: row.started_at,
                ended_at: row.ended_at,
                stage: row.stage,
                source: row.source,
                action: row.action,
                resource: row.resource,
            })
            .collect(),
        agent_script_timings,
        agent_connection_timings: connection_rows
            .into_iter()
            .map(|row| AgentConnectionTiming {
                started_at: row.started_at,
                ended_at: row.ended_at,
                stage: "connect".to_owned(),
                workspace_agent_id: row.workspace_agent_id,
                workspace_agent_name: row.workspace_agent_name,
            })
            .collect(),
    })
}

/// Timing reads are mounted with the build router. They intentionally remain
/// out of the generated OpenAPI snapshot until that snapshot is regenerated
/// by the central API-surface lane.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/builds/{buildId}/timings",
            get(super::get_build_timings_handler),
        )
        .route(
            "/workspaces/{workspaceId}/timings",
            get(super::get_workspace_timings_handler),
        )
}
