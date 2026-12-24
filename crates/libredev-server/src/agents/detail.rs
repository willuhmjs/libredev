//! Authorized agent detail read and the reported-metadata live watch.
//!
//! `GET /agents/{agent_id}` answers the "what is this agent" question with
//! the exact projection `GET /builds/{buildId}/resources` embeds (the
//! shared `builds::store::fetch_agent_view` projector), so the two surfaces
//! cannot drift, plus the detail-only `resource_stats` view: the agent's
//! current CPU/memory sample and a bounded recent history from
//! `agent_resource_samples` (0056), read through this route's own
//! workspace-read gate — no new public route. `GET /agents/{agent_id}/metadata/watch` is the SSE twin of
//! the agent's reported metadata, closing the loop the metadata batcher
//! opened: `POST /agent/metadata` publishes the `agent_metadata` wake, and
//! this route refetches on every wake (coder's `watchWorkspaceAgentMetadata`
//! shape: subscribe-before-fetch, coalesced full re-reads, no fabricated
//! event history).
//!
//! Both routes ride the same workspace gate as the startup-log and
//! devcontainer reads — `devcontainers::store::agent_facts` (unknown,
//! deleted, or non-latest-build agents are 404) plus a `workspace/read`
//! RBAC check — and the watch re-runs that gate on every pass so a
//! workspace move or removal ends the stream with a terminal `resync`.
//!
//! Latest-state contract: every frame carries the full current metadata
//! set (sensitive values masked exactly as the resources fan-out masks
//! them). The SSE `id` is a state signature, not an event sequence, and
//! reconnects always replay the current set, so a lost wake converges at
//! the next backup poll instead of requiring replay.

use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::response::sse::Event;
use axum::routing::get;
use chrono::SecondsFormat;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::realtime::{
    CloseSignal, StreamKind,
    sse::{self, SseStream, SseWriter},
    ws,
};
use crate::{ApiError, ApiResult, AppState};

use super::store::internal;

/// SSE event name carrying the complete current metadata set.
pub const AGENT_METADATA_WATCH_EVENT: &str = "agent-metadata";

/// The agent detail, metadata-watch, and runtime debug-log proxy routes
/// (paths relative to `/api/v1`). The debug-log tree rides the same gate
/// as the detail read, so it is mounted beside it over the shared
/// process-wide proxy service (see [`crate::agents::debug_proxy`]).
#[must_use]
pub fn agent_detail_routes() -> Router<AppState> {
    Router::new()
        .route("/agents/{agent_id}", get(agent_detail))
        .route("/agents/{agent_id}/metadata/watch", get(metadata_watch))
        .merge(super::debug_proxy::routes_with(
            super::debug_proxy::AgentDebugProxy::shared(),
        ))
}

/// `GET /agents/{agent_id}`: the agent's full projection — connection and
/// lifecycle state, apps, log sources, scripts, reported metadata, log
/// totals, and the tenant-scoped CPU/memory resource-sample view
/// (current + bounded recent history, 0056) — for any caller holding
/// workspace read. The resource projection is detail-only: it rides the
/// same existence-hiding 404 and workspace-read gate, so it can never be
/// read for an agent the caller cannot already see in full.
async fn agent_detail(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
) -> ApiResult<axum::Json<libredev_types::agents::Agent>> {
    auth.require_scope("read")?;
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Agent detail requires a database connection.",
        ))
    })?;
    require_workspace_read(&pool, &authz, agent_id).await?;
    let mut agent = crate::builds::store::fetch_agent_view(
        &pool,
        agent_id,
        state.config.agent.disconnect_grace,
    )
    .await
    .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    // Projected after the gate passes (and after the 404): the agent is
    // authorized-visible, and the sample read is agent-scoped at the
    // storage layer, so no cross-tenant row is reachable through it.
    agent.resource_stats = Some(
        super::resource_stats::fetch_agent_resource_stats(&pool, agent_id)
            .await
            .map_err(internal)?,
    );
    Ok(axum::Json(agent))
}

/// `GET /agents/{agent_id}/metadata/watch`: SSE stream of the agent's
/// reported metadata, refetched on every `agent_metadata` wake.
async fn metadata_watch(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
    // Read for documentation parity with the other watches: the
    // latest-state contract always replays the current set, so the header
    // never gates correctness.
    _headers: HeaderMap,
) -> ApiResult<Response> {
    auth.require_scope("read")?;
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Agent metadata requires a database connection.",
        ))
    })?;
    let resource = require_workspace_read(&pool, &authz, agent_id).await?;
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, auth.user.id)
    else {
        return Ok(ws::capacity_response("agent metadata SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    // Subscribe before the first fetch (coder parity): a report landing
    // during connection setup causes a re-read, not a silent absorption.
    let (wake_tx, wake_rx) = mpsc::channel::<()>(1);
    let subscription = state
        .realtime
        .pubsub()
        .subscribe(
            &crate::realtime::topic::Topic::agent_metadata(agent_id),
            crate::realtime::pubsub::handler(move |_event| {
                let wake_tx = wake_tx.clone();
                async move {
                    wake_tx.try_send(()).ok();
                }
            }),
        )
        .await
        .map_err(ApiError::from)?;
    let sse::SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        // The permit lives exactly as long as the pump task (the stream).
        let _permit = permit;
        watch_pump(
            pool,
            agent_id,
            writer,
            subscription,
            wake_rx,
            close,
            options.backup_poll_interval.min(Duration::from_secs(10)),
            authz,
            resource,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

/// The shared gate: agent facts (existence-hiding 404) plus workspace read,
/// returning the checked resource so streams can detect a workspace move.
pub(crate) async fn require_workspace_read(
    pool: &sqlx::PgPool,
    authz: &Authorizer,
    agent_id: Uuid,
) -> ApiResult<Resource> {
    let facts = crate::devcontainers::store::agent_facts(pool, agent_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(facts.workspace_id)
        .with_owner(facts.owner_id)
        .in_org(facts.organization_id);
    authz.require(Action::Read, &resource)?;
    Ok(resource)
}

/// Pump the metadata projection until the client or server goes away.
/// Every pass re-checks the gate (a workspace move or revocation is a
/// terminal resync, the next connection authorizes afresh), refetches the
/// full set, and emits only when the projection changed — wakes coalesce.
#[allow(clippy::too_many_arguments)]
async fn watch_pump(
    pool: sqlx::PgPool,
    agent_id: Uuid,
    mut writer: SseWriter,
    // Held for the pump's lifetime: dropping it unsubscribes.
    _subscription: crate::realtime::pubsub::Subscription,
    mut wake_rx: mpsc::Receiver<()>,
    mut close: CloseSignal,
    backup_poll: Duration,
    authz: Authorizer,
    resource: Resource,
) {
    let mut previous: Option<Vec<libredev_types::agents::AgentMetadataEntry>> = None;
    let mut backup = tokio::time::interval(backup_poll.max(Duration::from_millis(50)));
    backup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut wake_open = true;
    loop {
        // A stream is not a permanent grant.
        let facts = match crate::devcontainers::store::agent_facts(&pool, agent_id).await {
            Ok(Some(facts)) => facts,
            Ok(None) => {
                writer
                    .resync_and_close(sse::resync_reason::WORKSPACE_CHANGED)
                    .await;
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "agent metadata watch fact lookup failed");
                writer.resync_and_close(sse::resync_reason::BACKEND).await;
                return;
            }
        };
        let current_resource = Resource::new(resources::WORKSPACE)
            .with_id(facts.workspace_id)
            .with_owner(facts.owner_id)
            .in_org(facts.organization_id);
        if current_resource.id != resource.id
            || !authz.decision(Action::Read, &current_resource).is_allow()
        {
            writer
                .resync_and_close(sse::resync_reason::WORKSPACE_CHANGED)
                .await;
            return;
        }

        let entries = match crate::builds::store::fetch_agent_metadata(&pool, agent_id).await {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(%error, "agent metadata watch projection failed");
                writer.resync_and_close(sse::resync_reason::BACKEND).await;
                return;
            }
        };
        if previous.as_ref() != Some(&entries) {
            let event = Event::default()
                .event(AGENT_METADATA_WATCH_EVENT)
                .id(metadata_cursor(&entries))
                .json_data(&entries);
            let event = match event {
                Ok(event) => event,
                Err(error) => {
                    tracing::warn!(%error, "agent metadata watch payload did not serialize");
                    writer.resync_and_close(sse::resync_reason::BACKEND).await;
                    return;
                }
            };
            if !writer.send(event).await {
                return;
            }
            previous = Some(entries);
        }

        tokio::select! {
            () = close.wait_closing() => {
                writer.resync_and_close(sse::resync_reason::DRAIN).await;
                return;
            }
            woken = wake_rx.recv(), if wake_open => {
                if woken.is_none() {
                    // Hub gone: park this leg, the backup poll keeps the
                    // stream honest until the pump ends.
                    wake_open = false;
                }
            }
            _ = backup.tick() => {}
        }
    }
}

/// A cursor for the current metadata set, not a fabricated event sequence
/// (listening-ports convention): the newest collection timestamp at
/// nanosecond resolution plus the key count, or `none` for the honest
/// never-reported state. Reconnect always replays the full set, so equal
/// cursors are harmless.
fn metadata_cursor(entries: &[libredev_types::agents::AgentMetadataEntry]) -> String {
    match entries.iter().filter_map(|e| e.collected_at).max() {
        Some(newest) => format!(
            "{}:{}",
            newest.to_rfc3339_opts(SecondsFormat::Nanos, true),
            entries.len()
        ),
        None if entries.is_empty() => "none".to_owned(),
        None => format!("no-time:{}", entries.len()),
    }
}
