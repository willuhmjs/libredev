//! Route table and the connection-lifecycle handlers (`hello`, `startup`,
//! `heartbeat`, `close`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::routing::{get, post};
use axum::{
    Router,
    extract::{Extension, State},
};
use libredev_agent_api::{
    Ack, CloseRequest, HeartbeatRequest, HeartbeatResponse, HelloRequest, HelloResponse,
    StartupRequest,
};
use libredev_agent_token::AgentToken;
use serde_json::json;

use crate::{ApiError, ApiResult, AppState};

use super::lifecycle;

use super::auth::AuthenticatedAgent;
use super::store::{internal, now, pool, touch_liveness};
use super::{AgentService, manifest};
use std::sync::Arc;

/// All agent control routes relative to `/api/v1`.
pub(crate) fn agent_api_routes() -> Router<AppState> {
    Router::new()
        .route("/hello", post(hello))
        .route("/manifest", get(manifest::manifest))
        .route("/startup", post(startup))
        .route("/heartbeat", post(heartbeat))
        .route("/lifecycle", post(lifecycle::lifecycle))
        .route(
            "/log-sources",
            get(super::logs::list_sources).post(super::logs::create_source),
        )
        .route("/logs/{source_id}", post(super::logs::append_logs))
        .route("/script-timings", post(super::reports::script_timings))
        .route("/metadata", post(super::reports::metadata))
        .route("/app-health", post(super::reports::app_health))
        .route("/stats", post(super::reports::stats))
        .route("/connections", post(super::reports::connections))
        .route("/secrets/ack", post(manifest::secrets_ack))
        .route("/close", post(close))
}

/// Map axum's JSON rejection onto the spec-17 envelope.
pub(super) fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> ApiResult<T> {
    body.map(|Json(value)| value)
        .map_err(|error| ApiError::from(bad_json(&error)))
}

fn bad_json(error: &JsonRejection) -> libredev_common::Error {
    libredev_common::Error::validation("Request body must be a valid agent API JSON document.")
        .with_detail(error.body_text())
}

/// `POST /hello`: open a connection epoch, stamp liveness, and hand back
/// tuning parameters (spec 07 epoch protocol). A `resume` claim is accepted
/// but not yet honored: mesh resume belongs to spec 08's coordinator, and
/// there is no registration ledger to reclaim here.
async fn hello(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    body: Result<Json<HelloRequest>, JsonRejection>,
) -> ApiResult<Json<HelloResponse>> {
    let req = json_body(body)?;
    let db = pool(&state)?;
    if req.resume.is_some() {
        tracing::debug!(
            agent_id = %agent.agent_id(),
            "hello carried a mesh resume claim; epoch resume is deferred to the spec 08 coordinator"
        );
    }

    // Devcontainer bootstrap upgrade (spec 38 section 4): a request that
    // authenticated with a child's single-use bootstrap credential uses
    // this hello as the upgrade. The credential is consumed first, so it
    // is dead even when the response never arrives; the child's permanent
    // token replaces any prior hash on the agent row (one child, one live
    // token). A replayed or expired credential is a 401: the child then
    // waits for a supervision re-injection with a fresh bootstrap.
    let rotated_token = match agent.bootstrap.as_ref() {
        Some(bootstrap) => {
            let token = AgentToken::generate().map_err(|error| {
                ApiError::from(libredev_common::Error::internal(error.to_string()))
            })?;
            let stored_hash = service.keyring.hash(&token).map_err(|error| {
                ApiError::from(libredev_common::Error::internal(error.to_string()))
            })?;
            let consumed = crate::devcontainers::store::consume_bootstrap_for_agent(
                db,
                &bootstrap.token_hash,
                agent.agent_id(),
            )
            .await
            .map_err(internal)?;
            if consumed.is_none() {
                return Err(ApiError::from(libredev_common::Error::unauthorized(
                    "The devcontainer bootstrap credential has already been consumed or has \
                     expired; the controller will re-inject a fresh one",
                )));
            }
            sqlx::query(
                "UPDATE workspace_agents SET auth_token_hash = $2, updated_at = now() \
                 WHERE id = $1",
            )
            .bind(agent.agent_id())
            .bind(&stored_hash)
            .execute(db)
            .await
            .map_err(internal)?;
            tracing::info!(agent_id = %agent.agent_id(), "devcontainer bootstrap upgraded");
            Some(token.as_str())
        }
        None => None,
    };

    // Hello carries the runtime facts the agent row records.
    sqlx::query(
        "UPDATE workspace_agents
            SET architecture = $2, operating_system = $3,
                first_connected_at = COALESCE(first_connected_at, now()),
                last_connected_at = now(),
                disconnected_at = NULL,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(agent.agent_id())
    .bind(&req.arch)
    .bind(&req.os)
    .execute(db)
    .await
    .map_err(internal)?;
    let (epoch, session_id) = service.begin_epoch(agent.agent_id());

    Ok(Json(HelloResponse {
        epoch,
        session_id,
        server_time: now(),
        heartbeat_interval_ms: service.heartbeat_interval_ms(),
        stats_interval_ms: service.stats_interval_ms(),
        log_limits: service.log_limits().clone(),
        features: Vec::new(),
        // The agent treats this as opaque bootstrap material; mesh
        // registration itself rides the spec 08 coordinate endpoint. The
        // committed agent runtime never reads the field (flagged in the
        // handoff report).
        mesh: mesh_bootstrap(&state),
        // Token rotation otherwise stays unimplemented: lifetime is the
        // build lifetime (spec 07 "Token lifetime is the build lifetime"),
        // and the 60s grace-window bookkeeping is deferred with it. The
        // bootstrap upgrade above is the one shipped rotation.
        rotated_token,
    }))
}

/// `POST /startup`: version + expanded directory land on the agent row
/// before anything user-visible runs (spec 07 "Connection / handshake").
async fn startup(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    body: Result<Json<StartupRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    service.require_epoch(agent.agent_id(), req.epoch)?;
    if !req.subsystems.is_empty() {
        tracing::debug!(
            agent_id = %agent.agent_id(),
            subsystems = ?req.subsystems,
            "agent startup subsystems (no relational home yet)"
        );
    }
    sqlx::query(
        "UPDATE workspace_agents
            SET version = $2,
                directory = CASE WHEN $3 <> '' THEN $3 ELSE directory END,
                api_version = '1.0',
                updated_at = now()
          WHERE id = $1",
    )
    .bind(agent.agent_id())
    .bind(&req.version)
    .bind(&req.expanded_directory)
    .execute(pool(&state)?)
    .await
    .map_err(internal)?;
    Ok(Json(Ack::ok()))
}

/// `POST /heartbeat`: lease renewal (liveness) plus the control push
/// channel. Stale epochs conflict so a zombie agent cannot keep itself
/// looking alive (spec 07 "Heartbeat").
async fn heartbeat(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    body: Result<Json<HeartbeatRequest>, JsonRejection>,
) -> ApiResult<Json<HeartbeatResponse>> {
    let req = json_body(body)?;
    service.require_epoch(agent.agent_id(), req.epoch)?;
    touch_liveness(pool(&state)?, agent.agent_id()).await?;
    let (control, control_payload) = service
        .take_control(agent.agent_id())
        .unwrap_or((libredev_agent_api::HeartbeatControl::None, None));
    Ok(Json(HeartbeatResponse {
        next_interval_ms: service.heartbeat_interval_ms(),
        control,
        control_payload,
    }))
}

/// `POST /close`: intentional exit flips the agent to disconnected
/// immediately instead of waiting for lease expiry (spec 07 shutdown step
/// ordering; client announces `{epoch, exit_code, reason}` last).
async fn close(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<AgentService>>,
    agent: AuthenticatedAgent,
    body: Result<Json<CloseRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req = json_body(body)?;
    service.require_epoch(agent.agent_id(), req.epoch)?;
    sqlx::query(
        "UPDATE workspace_agents SET disconnected_at = now(), updated_at = now() WHERE id = $1",
    )
    .bind(agent.agent_id())
    .execute(pool(&state)?)
    .await
    .map_err(internal)?;
    tracing::info!(
        agent_id = %agent.agent_id(),
        exit_code = req.exit_code,
        reason = %req.reason,
        "agent closed its connection epoch"
    );
    service.end_epoch(agent.agent_id());
    Ok(Json(Ack::ok()))
}

/// Hello's `mesh` section: discovery hints only (spec 08). Shape is the
/// server's own proposal because the committed agent client never parses
/// this field; the durable shape decision belongs to spec 08 integration.
fn mesh_bootstrap(state: &AppState) -> Option<serde_json::Value> {
    let mesh_enabled = state.config.mesh.enable || state.config.relay.enable;
    if !mesh_enabled {
        return None;
    }
    Some(json!({
        "coordinate_path": "/api/v1/mesh/coordinate",
        "relay_token_path": "/api/v1/mesh/relay-token",
        "relay_ws_path": "/api/v1/relay/ws",
        "relay_url": state.config.relay.url.as_ref().map(ToString::to_string),
        "force_websockets": state.config.relay.force_websockets,
    }))
}
