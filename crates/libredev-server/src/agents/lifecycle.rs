//! `POST /lifecycle`: monotone lifecycle reporting with same-transaction
//! audit (spec 07 "Lifecycle reporting", spec 22 section 3.8).
//!
//! The agent reports state transitions with an idempotency key. Transitions
//! may only move forward in the order `created -> starting ->
//! (start_timeout | start_error | ready) -> shutting_down ->
//! (shutdown_timeout | shutdown_error | off)`; terminal siblings share a rank
//! so they stay interchangeable. A rejected downgrade is acknowledged with
//! `ok: false` plus the currently applied state rather than 409: the client
//! maps every 409 to `stale_epoch` and would redial, which is the wrong
//! repair for a stale lifecycle report.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use libredev_agent_api::{AgentLifecycle, LifecycleRequest, LifecycleResponse};
use serde_json::json;
use sqlx::Row;

use crate::audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType};
use crate::{ApiError, ApiResult, AppState};

use super::AgentService;
use super::auth::AuthenticatedAgent;
use super::handlers::json_body;
use super::store::{internal, pool};

use std::sync::Arc;

/// Route entry point.
pub(super) async fn lifecycle(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    body: Result<Json<LifecycleRequest>, JsonRejection>,
) -> ApiResult<Json<LifecycleResponse>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    let agent_id = agent.agent_id();
    let context = &agent.context;

    if service.lifecycle_key_seen(agent_id, &req.idempotency_key) {
        let current = current_state(db, agent_id).await?;
        return Ok(Json(LifecycleResponse {
            ok: true,
            applied_state: current,
        }));
    }

    let mut tx = db.begin().await.map_err(internal)?;
    let row = sqlx::query(
        "SELECT lifecycle_state::text AS lifecycle_state FROM workspace_agents
          WHERE id = $1 AND deleted_at IS NULL
          FOR UPDATE",
    )
    .bind(agent_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(internal)?;
    let Some(row) = row else {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    };
    let current = parse_state(row.get::<String, _>("lifecycle_state"));

    if req.state.rank() < current.rank() {
        // No mutation; a stale report is acknowledged honestly so the
        // agent's drain loop stops retrying it.
        tx.commit().await.map_err(internal)?;
        service.mark_lifecycle_key(agent_id, req.idempotency_key);
        tracing::warn!(
            %agent_id,
            reported = ?req.state,
            applied = ?current,
            "rejected out-of-order lifecycle report"
        );
        return Ok(Json(LifecycleResponse {
            ok: false,
            applied_state: current,
        }));
    }

    let changed = req.state != current;
    let mut event = None;
    if changed {
        sqlx::query(
            "UPDATE workspace_agents
                SET lifecycle_state = ($2::text)::agent_lifecycle_state,
                    started_at = CASE WHEN $2::text = 'starting'
                        THEN COALESCE(started_at, now()) ELSE started_at END,
                    ready_at = CASE WHEN $2::text = 'ready'
                        THEN COALESCE(ready_at, now()) ELSE ready_at END,
                    disconnected_at = CASE WHEN $2::text = 'off'
                        THEN COALESCE(disconnected_at, now()) ELSE disconnected_at END,
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(agent_id)
        .bind(state_name(req.state))
        .execute(&mut *tx)
        .await
        .map_err(internal)?;

        let write_event = AuditEvent::background(
            AuditAction::Write,
            AuditResource::new(AuditResourceType::WorkspaceAgent, agent_id.to_string())
                .with_target(format!("{}/{}", context.workspace_name, context.agent_name)),
        )
        .with_organization(context.organization_id)
        .with_actor_id(context.owner_id)
        .with_is_agent(true)
        .with_diff(
            &json!({ "lifecycle": state_name(current) }),
            &json!({ "lifecycle": state_name(req.state) }),
        );
        let audit_in_tx = state
            .audit
            .record_tx_or_record(&mut tx, &write_event)
            .await
            .map_err(|error| {
                ApiError::from(libredev_common::Error::internal_detail(
                    "Agent API audit write failed.",
                    error,
                ))
            })?;
        // The fallback path already recorded and exported the event; only the
        // transaction-joined path needs the post-commit delivery step.
        event = audit_in_tx.then_some(write_event);
    }

    tx.commit().await.map_err(internal)?;
    if let Some(event) = event {
        // Durable assemblies own delivery through the export outbox; this is
        // the fallback export for assemblies without one.
        state.audit.export_after_commit(&event).await;
    }
    if changed && req.state == AgentLifecycle::Ready {
        // Spec 38 section 3 start-on-ready ordering: the parent's first
        // `ready` report kicks the controller to start its placeholder
        // children without waiting for the 10-minute sweep.
        crate::devcontainers::notify_parent_ready(agent_id);
    }
    service.mark_lifecycle_key(agent_id, req.idempotency_key);
    Ok(Json(LifecycleResponse {
        ok: true,
        applied_state: req.state,
    }))
}

async fn current_state(
    db: &sqlx::PgPool,
    agent_id: uuid::Uuid,
) -> Result<AgentLifecycle, ApiError> {
    let row = sqlx::query(
        "SELECT lifecycle_state::text AS lifecycle_state FROM workspace_agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_optional(db)
    .await
    .map_err(internal)?
    .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    Ok(parse_state(row.get("lifecycle_state")))
}

/// `agent_lifecycle_state` values are the DTO's `snake_case` spellings.
fn parse_state(raw: String) -> AgentLifecycle {
    match raw.as_str() {
        "starting" => AgentLifecycle::Starting,
        "start_timeout" => AgentLifecycle::StartTimeout,
        "start_error" => AgentLifecycle::StartError,
        "ready" => AgentLifecycle::Ready,
        "shutting_down" => AgentLifecycle::ShuttingDown,
        "shutdown_timeout" => AgentLifecycle::ShutdownTimeout,
        "shutdown_error" => AgentLifecycle::ShutdownError,
        "off" => AgentLifecycle::Off,
        _ => AgentLifecycle::Created,
    }
}

/// The `snake_case` spelling shared by the SQL enum and the wire contract.
fn state_name(state: AgentLifecycle) -> &'static str {
    match state {
        AgentLifecycle::Created => "created",
        AgentLifecycle::Starting => "starting",
        AgentLifecycle::StartTimeout => "start_timeout",
        AgentLifecycle::StartError => "start_error",
        AgentLifecycle::Ready => "ready",
        AgentLifecycle::ShuttingDown => "shutting_down",
        AgentLifecycle::ShutdownTimeout => "shutdown_timeout",
        AgentLifecycle::ShutdownError => "shutdown_error",
        AgentLifecycle::Off => "off",
    }
}
