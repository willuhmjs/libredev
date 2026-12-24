//! Periodic reports: `POST /script-timings`, `/metadata`, `/app-health`,
//! `/stats`, and `/connections`.
//!
//! Each route is scoped to the authenticated agent; references that belong
//! to another agent are skipped (reports) or read as not-found (apps), so a
//! compromised agent cannot observe or mutate another workspace's rows.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use chrono::Utc;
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
/// a reconnect, so duplicates must not double-record. The owned script row is
/// locked during the check so two reconnects cannot both pass `NOT EXISTS`.
/// Timings for scripts this agent does not own are skipped silently.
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
                   FOR UPDATE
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
/// cannot move a key into the future (spec 07 "Metadata"). A collector
/// failure no longer lands as an empty success-looking row: the agent
/// forwards the key's last good value on failure, and the server stores
/// that value plus a sanitized one-line `last_error` (0056) which the
/// read projection surfaces as `AgentMetadataEntry::error`. A successful
/// collection clears the error.
pub(super) async fn metadata(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<MetadataRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    let mut tx = db.begin().await.map_err(internal)?;
    for report in &req.metadata {
        // The message is agent-controlled text: it is sanitized for
        // storage (single line, bounded) before it can reach any reader,
        // and a failure always yields a non-empty error so a blank agent
        // message cannot masquerade as success.
        let last_error = report.error.as_deref().map(|error| {
            tracing::warn!(
                agent_id = %agent.agent_id(),
                key = %report.key,
                error = %error,
                "metadata collector failed"
            );
            sanitize_collector_error(error)
        });
        sqlx::query(
            "INSERT INTO workspace_agent_metadata
                    (agent_id, key, value, type, sensitive, collected_at, last_error)
             VALUES ($1, $2, $3, '', false, now(), $4)
             ON CONFLICT (agent_id, key) DO UPDATE
                 SET value = EXCLUDED.value,
                     collected_at = now(),
                     last_error = EXCLUDED.last_error",
        )
        .bind(agent.agent_id())
        .bind(&report.key)
        .bind(report.value.clone().unwrap_or_default())
        .bind(last_error)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
    }
    if !req.metadata.is_empty() {
        // Metadata-watch wake (spec 21 section 2.1 rule 3): the signal is
        // the whole contract (watchers refetch every key), commit-atomic
        // with the upsert batch.
        crate::realtime::wake::publish_in_tx(
            &mut tx,
            &crate::realtime::topic::Topic::agent_metadata(agent.agent_id()),
            b"",
        )
        .await
        .map_err(internal)?;
    }
    tx.commit().await.map_err(internal)?;
    if !req.metadata.is_empty() {
        // Commit owned here: post-commit local re-wake (wake.rs caveat).
        crate::realtime::wake::publish_local(
            &crate::realtime::topic::Topic::agent_metadata(agent.agent_id()),
            b"",
        )
        .await;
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

/// `POST /stats`: one interval of session/resource counters. Session counts,
/// byte and packet counters, the connection-latency median, the per-protocol
/// map, and the per-app session map all land in `agent_stats` — nothing the
/// agent measured is dropped. The CPU/memory measurements land in
/// `agent_resource_samples` (0056) through `resource_stats::record_sample`,
/// stamped with the token-scoped tenant identity; Prometheus metric samples
/// are still logged only until the metrics lane defines storage. A
/// non-positive latency median means "never measured" and stores NULL rather
/// than fabricating a zero-latency sample.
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
    let apps_session_count =
        serde_json::to_value(&counters.apps_session_count).unwrap_or_else(|_| json!({}));
    // The `latency_ms` column is PG `real` (f32); the truncation is by design.
    #[allow(clippy::cast_possible_truncation)]
    let latency_ms = (counters.connection_median_latency_ms > 0.0)
        .then_some(counters.connection_median_latency_ms as f32);
    sqlx::query(
        "INSERT INTO agent_stats
                (user_id, agent_id, workspace_id, template_id, connections,
                 rx_bytes, tx_bytes, rx_packets, tx_packets, latency_ms,
                 connections_by_proto, apps_session_count)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(context.owner_id)
    .bind(context.agent_id)
    .bind(context.workspace_id)
    .bind(context.template_id)
    .bind(i16::try_from(counters.session_count).unwrap_or(i16::MAX))
    .bind(i64::try_from(counters.rx_bytes).unwrap_or(i64::MAX))
    .bind(i64::try_from(counters.tx_bytes).unwrap_or(i64::MAX))
    .bind(i64::try_from(counters.rx_packets).unwrap_or(i64::MAX))
    .bind(i64::try_from(counters.tx_packets).unwrap_or(i64::MAX))
    .bind(latency_ms)
    .bind(&by_proto)
    .bind(&apps_session_count)
    .execute(pool(&state)?)
    .await
    .map_err(internal)?;

    // Resource samples (0056): this report's CPU/memory measurements land
    // beside the counters with the same token-scoped tenant identity
    // (owner/agent/workspace/template) and the server clock. An
    // unmeasurable CPU reading is refused inside the store with a warning —
    // it must never fail the report whose counters already landed, and it
    // is never clamped into a fabricated zero.
    let sample_identity = super::resource_stats::ResourceSampleIdentity {
        user_id: context.owner_id,
        agent_id: context.agent_id,
        workspace_id: context.workspace_id,
        template_id: context.template_id,
    };
    super::resource_stats::record_sample(
        pool(&state)?,
        &sample_identity,
        counters.cpu_percent,
        counters.memory_bytes,
    )
    .await
    .map_err(internal)?;

    // Usage accounting (the libredev analog of the Coder stats reporter,
    // `coderd/workspacestats/reporter.go`): a report carrying live sessions
    // extends the autostop deadline and the dormancy clock; a report without
    // only appends uptime evidence for the usage rollups. Every id comes from
    // the token-scoped agent context, so a report can never steer a bump into
    // another workspace.
    let facts = crate::workspaces::usage::ActivityFacts {
        workspace_id: context.workspace_id,
        agent_id: Some(context.agent_id),
        user_id: Some(context.owner_id),
    };
    if crate::workspaces::usage::stats_have_sessions(
        counters.session_count,
        &counters.apps_session_count,
        &counters.connections_by_protocol,
    ) {
        crate::workspaces::usage::record_activity(
            pool(&state)?,
            Utc::now(),
            &facts,
            crate::workspaces::usage::ActivitySource::AgentStats,
        )
        .await
        .map_err(internal)?;
    } else {
        crate::workspaces::usage::record_uptime_ping(
            pool(&state)?,
            Utc::now(),
            &facts,
            crate::workspaces::usage::ActivitySource::AgentStats,
        )
        .await
        .map_err(internal)?;
    }

    // Prometheus-style metric samples still have no relational home: the
    // metrics lane owns their storage. CPU/memory samples landed in
    // `agent_resource_samples` above, so only the metrics count is logged.
    if !req.metrics.is_empty() {
        tracing::debug!(
            agent_id = %agent.agent_id(),
            metrics = req.metrics.len(),
            "agent stats metric samples (no relational home yet)"
        );
    }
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
/// agent's retry queue.
///
/// End-user attribution: the wire DTO carries no end-user identity and the
/// reporter must not guess one, so `user_id` is resolved server-side only —
/// a join against `connection_log_attributions` (0054), the record the
/// terminal WebSocket layer writes from its own authenticated session when
/// a user attaches an agent terminal. Events whose session no server attach
/// has claimed (port forwards, tunnels, cross-replica terminal races) land
/// with `user_id IS NULL`: an unknown end user, visible to audit scopes
/// only, never back-filled with the workspace owner.
///
/// `app_name` is persisted as `destination`: agent-reported audit content
/// (app slug or `host:port` forward target), projected and redacted at read
/// time, never an authorization input.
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
        let destination = (!event.app_name.is_empty()).then(|| event.app_name.clone());
        if event.action == "connect" {
            sqlx::query(
                "INSERT INTO connection_logs
                        (id, organization_id, workspace_id, agent_id, user_id, method, ip,
                         code, connect_time, client_session_id, destination)
                 VALUES ($1, $2, $3, $4,
                         (SELECT a.user_id FROM connection_log_attributions a
                           WHERE a.agent_id = $4 AND a.client_session_id = $10),
                         $5, $6::inet, $7, $8, $10, $9)
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(event_id)
            .bind(context.organization_id)
            .bind(context.workspace_id)
            .bind(context.agent_id)
            .bind(method)
            .bind(ip)
            .bind(i32::from(event.status_code))
            .bind(event.timestamp)
            .bind(destination)
            .bind(&event.client_session_id)
            .execute(db)
            .await
            .map_err(internal)?;
        } else {
            // The close also self-heals attribution: if the authenticated
            // attach grant landed after the connect row (replica skew), the
            // row still gets its real end user, and a destination reported
            // only on the close is kept rather than dropped. Both remain
            // null when no server-side grant has ever claimed the session.
            let result = sqlx::query(
                "UPDATE connection_logs
                    SET disconnect_time = $3,
                        disconnect_reason = $4,
                        code = $5,
                        rx_bytes = $6,
                        tx_bytes = $7,
                        user_id = COALESCE(
                            user_id,
                            (SELECT a.user_id FROM connection_log_attributions a
                              WHERE a.agent_id = connection_logs.agent_id
                                AND a.client_session_id = connection_logs.client_session_id)
                        ),
                        destination = COALESCE($8, destination)
                  WHERE id = $1 AND agent_id = $2",
            )
            .bind(event_id)
            .bind(context.agent_id)
            .bind(event.timestamp)
            .bind(&event.reason)
            .bind(i32::from(event.status_code))
            .bind(event.rx_bytes.map(i64::try_from).and_then(Result::ok))
            .bind(event.tx_bytes.map(i64::try_from).and_then(Result::ok))
            .bind(destination)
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

/// Storage bound for one sanitized collector error. Comfortably inside the
/// 1024-character CHECK `0056` puts on `workspace_agent_metadata.last_error`,
/// so a sanitizer change cannot silently start tripping the constraint.
const MAX_COLLECTOR_ERROR_CHARS: usize = 512;

/// Sanitize one agent-reported metadata collector error for durable storage
/// and read-time projection. The message is agent-controlled text: control
/// characters (newlines included) collapse to spaces, runs of whitespace
/// collapse, an over-long message is truncated to a bound with an explicit
/// ellipsis, and a blank-but-present failure still reads as a failure via a
/// stable placeholder — a reported failure is never allowed to store an
/// empty (success-looking) error.
fn sanitize_collector_error(error: &str) -> String {
    let flattened: String = error
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return "collector failed".to_owned();
    }
    if collapsed.chars().count() <= MAX_COLLECTOR_ERROR_CHARS {
        return collapsed;
    }
    // Keep room for the ellipsis inside the bound.
    let truncated: String = collapsed.chars().take(MAX_COLLECTOR_ERROR_CHARS - 1).collect();
    format!("{truncated}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_error_sanitizer_flattens_control_characters() {
        let sanitized = sanitize_collector_error("exit 7\n\tat /bin/sh\u{0}: line\t\t3");
        assert_eq!(sanitized, "exit 7 at /bin/sh : line 3", "{sanitized}");
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\t'));
        assert!(!sanitized.chars().any(char::is_control));
    }

    #[test]
    fn collector_error_sanitizer_keeps_plain_messages_verbatim() {
        assert_eq!(
            sanitize_collector_error("collector exited with ExitFailure"),
            "collector exited with ExitFailure"
        );
    }

    #[test]
    fn collector_error_sanitizer_truncates_to_the_storage_bound() {
        let long = "x".repeat(MAX_COLLECTOR_ERROR_CHARS * 3);
        let sanitized = sanitize_collector_error(&long);
        assert_eq!(sanitized.chars().count(), MAX_COLLECTOR_ERROR_CHARS);
        assert!(sanitized.ends_with('…'), "truncation is visible");
        assert!(sanitized.starts_with('x'));
    }

    #[test]
    fn blank_failure_message_still_reads_as_failure() {
        // `Some("")` / whitespace-only errors mean "the collector failed"
        // with no usable text; storing "" would project as success.
        assert_eq!(sanitize_collector_error(""), "collector failed");
        assert_eq!(sanitize_collector_error(" \n\t "), "collector failed");
    }
}
