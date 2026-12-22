//! Periodic reports: `POST /script-timings`, `/metadata`, `/app-health`,
//! `/stats`, and `/connections`.
//!
//! Each route is scoped to the authenticated agent; references that belong
//! to another agent are skipped (reports) or read as not-found (apps), so a
//! compromised agent cannot observe or mutate another workspace's rows.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use libredev_agent_api::{
    Ack, AppHealth, AppHealthRequest, ConnectionEventsRequest, MetadataRequest, ScriptStage,
    ScriptStatus, ScriptTimingsRequest, StatsRequest, StatsResponse,
};
use serde_json::json;
use uuid::Uuid;

use crate::{ApiError, ApiResult, AppState};

use super::AgentService;
use super::auth::AuthenticatedAgent;
use super::handlers::json_body;
use super::store::{internal, pool};

use std::sync::Arc;

/// `POST /script-timings`: finished script runs. Idempotent by
/// (`script_id`, `start`): the agent journals timings and replays them after
/// a reconnect, so duplicates must not double-record. Timings for scripts
/// this agent does not own are skipped silently.
pub(super) async fn script_timings(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<ScriptTimingsRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    let mut applied = 0usize;
    for timing in &req.timings {
        let script_id = Uuid::parse_str(&timing.script_id).map_err(|_| {
            ApiError::from(libredev_common::Error::validation(
                "Field `script_id` must be a UUID.",
            ))
        })?;
        let result = sqlx::query(
            "INSERT INTO workspace_agent_script_timings
                    (workspace_agent_script_id, stage, started_at, ended_at, status, exit_code)
             SELECT $1, $2, $3, $4, $5, $6
              WHERE EXISTS (
                  SELECT 1 FROM workspace_agent_scripts
                   WHERE id = $1 AND workspace_agent_id = $7
              )
                AND NOT EXISTS (
                  SELECT 1 FROM workspace_agent_script_timings
                   WHERE workspace_agent_script_id = $1 AND started_at = $3
              )",
        )
        .bind(script_id)
        .bind(stage_name(timing.stage))
        .bind(timing.start)
        .bind(timing.end)
        .bind(status_name(timing.status))
        .bind(timing.exit_code)
        .bind(agent.agent_id())
        .execute(db)
        .await
        .map_err(internal)?;
        applied += usize::try_from(result.rows_affected()).unwrap_or(0);
    }
    tracing::debug!(
        agent_id = %agent.agent_id(),
        received = req.timings.len(),
        applied,
        "script timings recorded"
    );
    Ok(Json(Ack::ok()))
}

/// `POST /metadata`: collector results, latest write wins per key. The
/// stored `collected_at` is server receive time so a skewed agent clock
/// cannot move a key into the future (spec 07 "Metadata"); collector
/// failures are recorded as empty values plus a server-side warning.
pub(super) async fn metadata(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<MetadataRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    for report in &req.metadata {
        if let Some(error) = &report.error {
            tracing::warn!(
                agent_id = %agent.agent_id(),
                key = %report.key,
                error = %error,
                "metadata collector failed"
            );
        }
        sqlx::query(
            "INSERT INTO workspace_agent_metadata
                    (agent_id, key, value, type, sensitive, collected_at)
             VALUES ($1, $2, $3, '', false, now())
             ON CONFLICT (agent_id, key) DO UPDATE
                 SET value = EXCLUDED.value,
                     collected_at = now()",
        )
        .bind(agent.agent_id())
        .bind(&report.key)
        .bind(report.value.clone().unwrap_or_default())
        .execute(db)
        .await
        .map_err(internal)?;
    }
    Ok(Json(Ack::ok()))
}

/// `POST /app-health`: the agent's healthcheck verdicts land on
/// `workspace_apps.health` (spec 16 section 3.3). An unknown app id, or one
/// owned by another agent, reads as not-found. The DTO's `reason` has no
/// column and is only logged (HANDOFFS.md).
pub(super) async fn app_health(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<AppHealthRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    for report in &req.healths {
        let app_id = Uuid::parse_str(&report.app_id).map_err(|_| {
            ApiError::from(libredev_common::Error::validation(
                "Field `app_id` must be a UUID.",
            ))
        })?;
        if let Some(reason) = &report.reason {
            tracing::debug!(
                agent_id = %agent.agent_id(),
                app_id = %app_id,
                reason = %reason,
                "app health reason (no relational home yet)"
            );
        }
        let result = sqlx::query(
            "UPDATE workspace_apps
                SET health = $3, updated_at = now()
              WHERE id = $1 AND agent_id = $2 AND deleted_at IS NULL",
        )
        .bind(app_id)
        .bind(agent.agent_id())
        .bind(health_name(report.health))
        .execute(db)
        .await
        .map_err(internal)?;
        if result.rows_affected() == 0 {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        }
    }
    Ok(Json(Ack::ok()))
}

/// `POST /stats`: one interval of session/resource counters. Session counts
/// and byte counters land in `agent_stats`; CPU and memory samples have no
/// columns yet and are logged only (HANDOFFS.md), as are Prometheus metric
/// samples until the metrics lane defines storage.
pub(super) async fn stats(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    body: Result<Json<StatsRequest>, JsonRejection>,
) -> ApiResult<Json<StatsResponse>> {
    let req = json_body(body)?;
    service.require_epoch(agent.agent_id(), req.epoch)?;
    let context = &agent.context;
    let counters = &req.stats;

    let by_proto =
        serde_json::to_value(&counters.connections_by_protocol).unwrap_or_else(|_| json!({}));
    sqlx::query(
        "INSERT INTO agent_stats
                (user_id, agent_id, workspace_id, template_id, connections,
                 rx_bytes, tx_bytes, connections_by_proto)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(context.owner_id)
    .bind(context.agent_id)
    .bind(context.workspace_id)
    .bind(context.template_id)
    .bind(i16::try_from(counters.session_count).unwrap_or(i16::MAX))
    .bind(i64::try_from(counters.rx_bytes).unwrap_or(i64::MAX))
    .bind(i64::try_from(counters.tx_bytes).unwrap_or(i64::MAX))
    .bind(&by_proto)
    .execute(pool(&state)?)
    .await
    .map_err(internal)?;

    tracing::debug!(
        agent_id = %agent.agent_id(),
        cpu_percent = counters.cpu_percent,
        memory_bytes = counters.memory_bytes,
        metrics = req.metrics.len(),
        "agent stats cpu/memory/metric samples (no relational home yet)"
    );
    Ok(Json(StatsResponse {
        report_interval_ms: service.stats_interval_ms(),
    }))
}

/// `POST /connections`: connection audit events, idempotent by `id`.
/// Connect events insert; anything else closes the matching row. The agent
/// reports `method: "terminal"`, which the `connection_logs` CHECK does not
/// list; it normalizes to `reconnecting_pty`, the DDL spelling for the same
/// terminal session (flagged in HANDOFFS.md). Unknown methods are skipped
/// with a warning: one bad event must not fail the batch or poison the
/// agent's retry queue. `user_id` attributes to the workspace owner because
/// the wire DTO carries no end-user identity (fidelity gap, HANDOFFS.md).
pub(super) async fn connections(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<ConnectionEventsRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    let context = &agent.context;
    for event in &req.events {
        let Some(method) = normalize_method(&event.method) else {
            tracing::warn!(
                agent_id = %agent.agent_id(),
                method = %event.method,
                "skipping connection event with unknown method"
            );
            continue;
        };
        let Ok(event_id) = Uuid::parse_str(&event.id) else {
            tracing::warn!(
                agent_id = %agent.agent_id(),
                id = %event.id,
                "skipping connection event with non-UUID id"
            );
            continue;
        };
        let ip = (!event.ip.is_empty()).then(|| event.ip.clone());
        if event.action == "connect" {
            sqlx::query(
                "INSERT INTO connection_logs
                        (id, organization_id, workspace_id, agent_id, user_id, method, ip,
                         code, connect_time, client_session_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7::inet, $8, $9, $10)
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(event_id)
            .bind(context.organization_id)
            .bind(context.workspace_id)
            .bind(context.agent_id)
            .bind(context.owner_id)
            .bind(method)
            .bind(ip)
            .bind(i32::from(event.status_code))
            .bind(event.timestamp)
            .bind(&event.client_session_id)
            .execute(db)
            .await
            .map_err(internal)?;
        } else {
            let result = sqlx::query(
                "UPDATE connection_logs
                    SET disconnect_time = $3,
                        disconnect_reason = $4,
                        code = $5,
                        rx_bytes = $6,
                        tx_bytes = $7
                  WHERE id = $1 AND agent_id = $2",
            )
            .bind(event_id)
            .bind(context.agent_id)
            .bind(event.timestamp)
            .bind(&event.reason)
            .bind(i32::from(event.status_code))
            .bind(event.rx_bytes.map(i64::try_from).and_then(Result::ok))
            .bind(event.tx_bytes.map(i64::try_from).and_then(Result::ok))
            .execute(db)
            .await
            .map_err(internal)?;
            if result.rows_affected() == 0 {
                tracing::warn!(
                    agent_id = %agent.agent_id(),
                    id = %event.id,
                    "connection close without a recorded connect event"
                );
            }
        }
    }
    Ok(Json(Ack::ok()))
}

/// Map the agent's method vocabulary onto the `connection_logs` CHECK list.
fn normalize_method(method: &str) -> Option<&'static str> {
    match method {
        // The agent's terminal reporter uses its own spelling.
        "terminal" | "reconnecting_pty" => Some("reconnecting_pty"),
        "ssh" => Some("ssh"),
        "workspace_app" => Some("workspace_app"),
        "port_forwarding" => Some("port_forwarding"),
        "tunnel" => Some("tunnel"),
        _ => None,
    }
}

fn stage_name(stage: ScriptStage) -> &'static str {
    match stage {
        ScriptStage::Start => "start",
        ScriptStage::Stop => "stop",
        ScriptStage::Cron => "cron",
    }
}

fn status_name(status: ScriptStatus) -> &'static str {
    match status {
        ScriptStatus::Ok => "ok",
        ScriptStatus::ExitFailure => "exit_failure",
        ScriptStatus::TimedOut => "timed_out",
        ScriptStatus::PipesLeftOpen => "pipes_left_open",
        ScriptStatus::Skipped => "skipped",
        ScriptStatus::Canceled => "canceled",
    }
}

fn health_name(health: AppHealth) -> &'static str {
    match health {
        AppHealth::Disabled => "disabled",
        AppHealth::Initializing => "initializing",
        AppHealth::Healthy => "healthy",
        AppHealth::Unhealthy => "unhealthy",
    }
}
