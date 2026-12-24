//! Log-source registry and log shipping (`GET`/`POST /log-sources`,
//! `POST /logs/{source_id}`).
//!
//! Batches are an idempotent append keyed by the per-source sequence the
//! agent maintains in its own journal. The ack is fixed: `accepted ==
//! seq_len` and `next_seq == seq_from + seq_len`, because the agent's
//! `validate_ack` treats any other shape as a protocol violation and stops
//! shipping logs. Divergent sequences (replay overlap after a server restart
//! that lost the in-memory high-water, or a gap) are stored and warned about
//! rather than rejected: duplicate lines are the honest failure of an
//! at-least-once log pipe, while a 400 would stall the journal forever.
//! Since migration 0047 the storage table is LOGGED, so rows also survive a
//! crash/restart; the in-memory high-water is still per-process, which is
//! exactly the overlap this warn-and-store path covers.
//!
//! `logs_overflowed` mirrors the reference server's stored-bytes cap: once
//! the agent's stored log total passes the configured limit the agent stops
//! enqueueing new output (spec 07 "Script logs"). That cap is a live,
//! per-agent write-pressure signal and nothing more: it never deletes
//! history. Fleet-wide historical cleanup is a separate, explicitly opt-in
//! mechanism ([`super::log_retention`]) driven by age, liveness, and
//! build-supersession rules — never by these byte totals. The append path
//! keeps returning the true stored total even when retention is enabled, so
//! the overflow signal stays honest as a purge shrinks the basis; and an
//! agent over the cap is still never purged *because of* the cap.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use chrono::Utc;
use libredev_agent_api::{
    LogBatchRequest, LogBatchResponse, LogLevel, LogSource, LogSourcesResponse,
};
use sqlx::{QueryBuilder, Row};
use uuid::Uuid;

use crate::{ApiError, ApiResult, AppState};

use super::AgentService;
use super::auth::AuthenticatedAgent;
use super::handlers::json_body;
use super::store::{agent_log_bytes, internal, pool};

use std::sync::Arc;

/// `GET /log-sources`.
pub(super) async fn list_sources(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
) -> ApiResult<Json<LogSourcesResponse>> {
    let rows = sqlx::query(
        "SELECT id::text AS id, display_name, icon FROM workspace_agent_log_sources
          WHERE workspace_agent_id = $1
          ORDER BY created_at, display_name",
    )
    .bind(agent.agent_id())
    .fetch_all(pool(&state)?)
    .await
    .map_err(internal)?;
    let sources = rows
        .into_iter()
        .map(|row| LogSource {
            id: row.get("id"),
            display_name: row.get("display_name"),
            icon: row.get("icon"),
        })
        .collect();
    Ok(Json(LogSourcesResponse { sources }))
}

/// `POST /log-sources`: the agent generates source ids, so registration is
/// an idempotent upsert by id. An id already owned by a different agent
/// reads as not-found, the same existence-hiding shape as other
/// cross-agent references.
pub(super) async fn create_source(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    body: Result<Json<LogSource>, JsonRejection>,
) -> ApiResult<Json<LogSource>> {
    let req = json_body(body)?;
    let source_id = parse_uuid(&req.id, "id")?;
    let db = pool(&state)?;

    // The `devcontainer` log source is server-owned for devcontainer
    // children (spec 38 sections 5 and 9): registering the reserved id or
    // duplicating the reserved display name from the agent API is
    // 409 LDC05.
    if source_id == crate::devcontainers::store::reserved_log_source_id(agent.agent_id())
        || req.display_name == crate::devcontainers::labels::RESERVED_DEVCONTAINER_LOG_SOURCE_NAME
    {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "LDC05: the `devcontainer` log source is written by the server and cannot be \
             registered from the agent API",
        )));
    }

    let result = sqlx::query(
        "INSERT INTO workspace_agent_log_sources (id, workspace_agent_id, display_name, icon)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (id) DO UPDATE
             SET display_name = EXCLUDED.display_name,
                 icon = EXCLUDED.icon
           WHERE workspace_agent_log_sources.workspace_agent_id = $2",
    )
    .bind(source_id)
    .bind(agent.agent_id())
    .bind(&req.display_name)
    .bind(&req.icon)
    .execute(db)
    .await
    .map_err(internal)?;

    if result.rows_affected() == 0 {
        // The conflicting row belongs to another agent; the upsert guard
        // refused to overwrite it.
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    Ok(Json(req))
}

/// `POST /logs/{source_id}`.
pub(super) async fn append_logs(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    Path(source_id): Path<String>,
    body: Result<Json<LogBatchRequest>, JsonRejection>,
) -> ApiResult<Json<LogBatchResponse>> {
    let req = json_body(body)?;
    let source_id = parse_uuid(&source_id, "source_id")?;
    let db = pool(&state)?;
    let agent_id = agent.agent_id();

    // Reserved-source writes are the controller's alone (spec 38 section 9);
    // an agent shipping to the reserved id is 409 LDC05. The not-found
    // answer for unowned sources stays below: only the reservation gets the
    // distinct code.
    if source_id == crate::devcontainers::store::reserved_log_source_id(agent_id) {
        return Err(ApiError::from(libredev_common::Error::conflict(
            "LDC05: the `devcontainer` log source is written by the server and cannot be \
             appended from the agent API",
        )));
    }

    let owned = sqlx::query(
        "SELECT 1 FROM workspace_agent_log_sources WHERE id = $1 AND workspace_agent_id = $2",
    )
    .bind(source_id)
    .bind(agent_id)
    .fetch_optional(db)
    .await
    .map_err(internal)?;
    if owned.is_none() {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }

    let expected = service.expected_log_seq(agent_id, source_id);
    if req.seq_from != expected {
        tracing::warn!(
            %agent_id,
            %source_id,
            seq_from = req.seq_from,
            expected,
            "log batch sequence diverged from the server high-water; storing as received"
        );
    }
    if req.logs.len() as u64 != req.seq_len {
        tracing::warn!(
            %agent_id,
            %source_id,
            lines = req.logs.len(),
            seq_len = req.seq_len,
            "log batch line count does not match seq_len"
        );
    }

    let mut tx = db.begin().await.map_err(internal)?;

    if !req.logs.is_empty() {
        let mut builder = QueryBuilder::new(
            "INSERT INTO workspace_agent_logs \
             (agent_id, created_at, level, output, log_source_id) ",
        );
        builder.push_values(req.logs.iter(), |mut values, entry| {
            values
                .push_bind(agent_id)
                .push_bind(entry.created_at)
                .push_bind(level_name(entry.level))
                .push_unseparated("::log_level")
                .push_bind(&entry.output)
                .push_bind(source_id);
        });
        builder.build().execute(&mut *tx).await.map_err(internal)?;
    }

    // Follow-wake (spec 21 section 2.1 rule 3): commit-atomic NOTIFY plus
    // local fanout ride the insert transaction, so a follower never
    // subscribes into a gap between commit and wake. Payload is the
    // created-at floor the topic contract carries; watchers refetch by
    // row-id cursor regardless (rule 1).
    if !req.logs.is_empty() {
        let payload = serde_json::json!({ "created_after": Utc::now().to_rfc3339() })
            .to_string()
            .into_bytes();
        crate::realtime::wake::publish_in_tx(
            &mut tx,
            &crate::realtime::topic::Topic::agent_logs(agent_id),
            &payload,
        )
        .await
        .map_err(internal)?;
    }

    tx.commit().await.map_err(internal)?;
    if !req.logs.is_empty() {
        // This call owns the commit: re-wake locally afterwards so local
        // followers see the batch even without the PgListen backend
        // (wake.rs ordering caveat).
        crate::realtime::wake::publish_local(
            &crate::realtime::topic::Topic::agent_logs(agent_id),
            b"",
        )
        .await;
    }

    service.advance_log_seq(
        agent_id,
        source_id,
        req.seq_from.saturating_add(req.seq_len),
    );

    let logs_length = agent_log_bytes(db, agent_id).await?;
    // Live per-agent overflow basis, deliberately independent of fleet
    // retention (`log_retention`): this byte total answers `logs_overflowed`
    // only, and no retention state feeds the comparison.
    Ok(Json(LogBatchResponse {
        accepted: req.seq_len,
        next_seq: req.seq_from.saturating_add(req.seq_len),
        logs_length,
        logs_overflowed: logs_length > service.max_agent_log_bytes(),
    }))
}

fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "trace",
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

fn parse_uuid(raw: &str, field: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|error| {
        ApiError::from(
            libredev_common::Error::validation(format!("Field `{field}` must be a UUID."))
                .with_detail(error),
        )
    })
}
