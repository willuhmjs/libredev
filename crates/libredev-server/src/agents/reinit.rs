//! Agent-authenticated durable prebuild-claim reinit SSE stream.
//!
//! `GET /api/v1/agent/reinit?wait=true` derives every resource coordinate from
//! [`AuthenticatedAgent`]. A fresh workspace/agent/read scope check runs before
//! the reinit table is read, and the claim build must be either the agent's
//! current build or the immediate successor of the build that authenticated
//! the stream. No path, query, cursor, or wake payload can select another
//! workspace, owner, agent, or build.
//!
//! The handler subscribes to `Topic::prebuild_reinit(workspace_id)` before its
//! initial durable read. Payloads and `Event::Dropped` are only wake hints:
//! every pass re-authorizes the agent and re-reads the row. This preserves
//! commit visibility, downtime replay, cross-replica NOTIFY delivery, and
//! backup-poll recovery without trusting identity payloads as event state.

use std::time::Duration;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::response::sse::Event as SseEvent;
use axum::routing::get;
use axum::Router;
use chrono::{DateTime, Utc};
use libredev_types::auth::RbacResource;
use libredev_types::prebuild_reinit::{
    PREBUILD_REINIT_EVENT_MAX_BYTES, PREBUILD_REINIT_REASON, PrebuildReinitEvent,
    PrebuildReinitQuery,
};
use sqlx::PgPool;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::authorization::{Action, Resource, Scope, resources};
use crate::prebuilds::reinit::ReinitRecord;
use crate::realtime::pubsub::{Subscription, Subscriber as _, handler};
use crate::realtime::stream::new_backup_tick;
use crate::realtime::sse::{self, SseStream, SseWriter};
use crate::realtime::{CloseSignal, StreamKind, StreamPermit, Topic, ws};
use crate::{ApiError, ApiResult, AppState};

use super::AuthenticatedAgent;

const INVALID_CURSOR_RESYNC: &str = "invalid-cursor";

/// Routes relative to the `/api/v1/agent` nest in [`super::agent_routes`].
pub(crate) fn reinit_routes() -> Router<AppState> {
    Router::new().route("/reinit", get(reinit))
}

/// The token-derived, stream-lifetime identity binding. In particular, the
/// owner is deliberately not pinned: a claim changes it atomically with the
/// intent row, and the event owner comes from that row rather than this bind.
#[derive(Clone, PartialEq, Eq)]
struct Binding {
    agent_id: Uuid,
    workspace_id: Uuid,
    organization_id: Uuid,
    build_id: Uuid,
    /// Filled from the same fresh read that authorizes the initial request.
    /// Zero is never a valid ledger number and fails derivation closed.
    build_number: i32,
    /// Stored verifier hash, never plaintext and never serialized/logged.
    /// Comparing it per pass makes credential rotation end an existing stream.
    credential_hash: Vec<u8>,
}

impl std::fmt::Debug for Binding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Binding")
            .field("agent_id", &self.agent_id)
            .field("workspace_id", &self.workspace_id)
            .field("organization_id", &self.organization_id)
            .field("build_id", &self.build_id)
            .field("build_number", &self.build_number)
            .finish_non_exhaustive()
    }
}

impl Binding {
    fn from_agent(agent: &AuthenticatedAgent) -> Self {
        Self {
            agent_id: agent.context.agent_id,
            workspace_id: agent.context.workspace_id,
            organization_id: agent.context.organization_id,
            build_id: agent.context.build_id,
            build_number: 0,
            credential_hash: Vec::new(),
        }
    }

    fn with_initial_build(mut self, read: &AgentRead) -> Self {
        debug_assert_eq!(self.build_id, read.build_id);
        self.build_number = read.build_number;
        self.credential_hash = read.auth_token_hash.clone();
        self
    }
}

/// Fresh agent -> resource -> build -> workspace read facts. This query does
/// not touch `prebuild_claim_reinits`, so authorization failures cannot reveal
/// whether a reinit intent or emission exists.
#[derive(Clone, PartialEq, Eq, sqlx::FromRow)]
struct AgentRead {
    agent_id: Uuid,
    workspace_id: Uuid,
    organization_id: Uuid,
    owner_id: Uuid,
    build_id: Uuid,
    build_number: i32,
    auth_token_hash: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimBuildState {
    workspace_id: Uuid,
    build_number: i32,
    transition: String,
    job_status: String,
}

#[derive(Debug, Clone)]
struct ReinitState {
    is_prebuild: bool,
    is_prebuild_claim: bool,
    latest_build_number: Option<i32>,
    superseded: bool,
    record: Option<ReinitRecord>,
    claim_build: Option<ClaimBuildState>,
}

#[derive(Debug, sqlx::FromRow)]
struct ReinitStateRow {
    is_prebuild: bool,
    is_prebuild_claim: bool,
    latest_build_number: Option<i32>,
    superseded: bool,
    reinit_workspace_id: Option<Uuid>,
    reinit_build_id: Option<Uuid>,
    reinit_build_number: Option<i32>,
    reinit_owner_id: Option<Uuid>,
    reinit_reason: Option<String>,
    reinit_claimed_at: Option<DateTime<Utc>>,
    reinit_emitted_at: Option<DateTime<Utc>>,
    reinit_terminal_status: Option<String>,
    claim_workspace_id: Option<Uuid>,
    claim_build_number: Option<i32>,
    claim_transition: Option<String>,
    claim_job_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Emission {
    build_id: Uuid,
    event: PrebuildReinitEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictReason {
    ClaimBuildFailed,
    AlreadyHandled,
    NotPrebuilt,
}

impl ConflictReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ClaimBuildFailed => "claim_build_failed",
            Self::AlreadyHandled => "already_handled",
            Self::NotPrebuilt => "not_prebuilt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WaitOutcome {
    Wait,
    Event(Emission),
    Conflict(ConflictReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PumpStep {
    Continue,
    Close,
}

/// `GET /reinit`: strict query, agent authentication, derived read RBAC, then
/// subscribe-before-durable-check. `wait=false` deliberately skips only the
/// initial durable read/seed; its wakes still drive real authoritative reads.
async fn reinit(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    headers: HeaderMap,
    query: Result<Query<PrebuildReinitQuery>, QueryRejection>,
) -> ApiResult<Response> {
    // Agent extraction precedes query extraction, so anonymous and non-agent
    // member credentials receive 401 rather than a query/content oracle.
    let Query(query) = query.map_err(|_| invalid_query())?;
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let pool = state.db.clone().ok_or_else(unavailable)?;
    let binding = Binding::from_agent(&agent);

    // Authentication alone is not enough: re-prove the live workspace/agent
    // read scope and exact initial build before parsing state or reading the
    // reinit row. No caller supplied coordinate participates in this gate.
    let initial_read = load_agent_read(&pool, &binding).await?;
    if initial_read.build_id != binding.build_id {
        return Err(agent_read_denied());
    }
    let binding = binding.with_initial_build(&initial_read);
    if !authorize_read(&binding, &initial_read) {
        return Err(agent_read_denied());
    }
    let resume = parse_resume_cursor(&headers)?;

    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, binding.agent_id)
    else {
        return Ok(ws::capacity_response("agent reinit SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    let (wake_tx, wake_rx) = mpsc::channel(options.wake_relay_capacity.max(1));
    // Both queues are bounded. The callback never awaits a full relay and
    // never inspects payload bytes; overflow/lost wakes recover by backup poll.
    let subscription = state
        .realtime
        .pubsub()
        .subscribe_with_capacity(
            &Topic::prebuild_reinit(binding.workspace_id),
            handler(move |_event| {
                let wake_tx = wake_tx.clone();
                async move {
                    wake_tx.try_send(()).ok();
                }
            }),
            options.wake_relay_capacity.max(2),
        )
        .await
        .map_err(ApiError::from)?;

    // Required subscribe-before-check ordering. A claim/emission committing
    // during this read leaves a buffered hint; the row remains authoritative.
    let initial = if query.wait {
        let outcome = load_authorized_outcome(&pool, &binding).await?;
        validate_initial_outcome(&outcome, resume)?;
        Some(outcome)
    } else {
        None
    };

    let SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        reinit_pump(
            pool,
            binding,
            writer,
            permit,
            subscription,
            wake_rx,
            close,
            options.backup_poll_interval,
            query.wait,
            resume,
            initial,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

/// Load fresh read facts without looking at reinit existence or event state.
async fn load_agent_read(pool: &PgPool, binding: &Binding) -> ApiResult<AgentRead> {
    sqlx::query_as::<_, AgentRead>(
        "SELECT a.id AS agent_id, a.auth_token_hash,
                w.id AS workspace_id, w.organization_id, w.owner_id,
                wb.id AS build_id, wb.build_number
           FROM workspace_agents a
           JOIN workspace_resources r ON r.id = a.resource_id
           JOIN workspace_builds wb ON wb.job_id = r.job_id
           JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL
          WHERE a.id = $1 AND a.deleted_at IS NULL
            AND w.id = $2 AND w.organization_id = $3
            AND (a.auth_token_expires_at IS NULL OR a.auth_token_expires_at > now())",
    )
    .bind(binding.agent_id)
    .bind(binding.workspace_id)
    .bind(binding.organization_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "agent reinit read authorization query failed");
        unavailable()
    })?
    .ok_or_else(agent_read_denied)
}

/// Evaluate the implicit, least-privilege RBAC scope carried by an agent
/// credential. It grants read only on the token-derived workspace and agent;
/// there is no user-session fallback and no caller-selected resource address.
fn authorize_read(binding: &Binding, read: &AgentRead) -> bool {
    if read.agent_id != binding.agent_id
        || read.workspace_id != binding.workspace_id
        || read.organization_id != binding.organization_id
        || read.auth_token_hash != binding.credential_hash
    {
        return false;
    }
    let scope = Scope {
        name: "agent-reinit".to_owned(),
        allow: vec![
            (resources::WORKSPACE.to_owned(), Action::Read.as_str().to_owned()),
            (
                RbacResource::WORKSPACE_AGENT.to_owned(),
                Action::Read.as_str().to_owned(),
            ),
        ],
        resources: vec![binding.workspace_id, binding.agent_id],
        any_resource: false,
    };
    let workspace = Resource::new(resources::WORKSPACE)
        .with_id(read.workspace_id)
        .with_owner(read.owner_id)
        .in_org(read.organization_id);
    let agent = Resource::new(RbacResource::WORKSPACE_AGENT)
        .with_id(read.agent_id)
        .with_owner(read.owner_id)
        .in_org(read.organization_id);
    scope.permits(
        &workspace.resource_type,
        Action::Read,
        workspace.scope_address(),
    ) && scope.permits(&agent.resource_type, Action::Read, agent.scope_address())
}

/// Re-authorize first, then perform the single authoritative durable read and
/// pure outcome derivation. Event construction happens only after both gates.
async fn load_authorized_outcome(pool: &PgPool, binding: &Binding) -> ApiResult<WaitOutcome> {
    let read = load_agent_read(pool, binding).await?;
    if !authorize_read(binding, &read) {
        return Err(agent_read_denied());
    }
    let state = load_reinit_state(pool, binding.workspace_id).await?;
    derive_wait_outcome(&state, binding, &read)
}

/// Join workspace flags, the reinit row, its exact claim build/job, latest
/// build number, and derived supersede in one read. `emitted_at` and
/// `terminal_status`, not NOTIFY bytes or a terminal job alone, drive replay.
async fn load_reinit_state(pool: &PgPool, workspace_id: Uuid) -> ApiResult<ReinitState> {
    let row = sqlx::query_as::<_, ReinitStateRow>(
        "SELECT w.is_prebuild, w.is_prebuild_claim,
                (SELECT max(b2.build_number) FROM workspace_builds b2
                  WHERE b2.workspace_id = w.id) AS latest_build_number,
                EXISTS (SELECT 1 FROM workspace_builds later
                         WHERE later.workspace_id = w.id
                           AND later.build_number > r.build_number) AS superseded,
                r.workspace_id AS reinit_workspace_id,
                r.build_id AS reinit_build_id,
                r.build_number AS reinit_build_number,
                r.owner_id AS reinit_owner_id,
                r.reason AS reinit_reason,
                r.claimed_at AS reinit_claimed_at,
                r.emitted_at AS reinit_emitted_at,
                r.terminal_status AS reinit_terminal_status,
                b.workspace_id AS claim_workspace_id,
                b.build_number AS claim_build_number,
                b.transition::text AS claim_transition,
                j.status::text AS claim_job_status
           FROM workspaces w
           LEFT JOIN prebuild_claim_reinits r ON r.workspace_id = w.id
           LEFT JOIN workspace_builds b
             ON b.id = r.build_id AND b.workspace_id = w.id
           LEFT JOIN provisioner_jobs j ON j.id = b.job_id
          WHERE w.id = $1 AND w.deleted_at IS NULL",
    )
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::warn!(%error, "agent reinit durable state query failed");
        unavailable()
    })?
    .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;

    let record = match row.reinit_workspace_id {
        Some(workspace_id) => Some(ReinitRecord {
            workspace_id,
            build_id: required(row.reinit_build_id)?,
            build_number: required(row.reinit_build_number)?,
            owner_id: required(row.reinit_owner_id)?,
            reason: required(row.reinit_reason)?,
            claimed_at: required(row.reinit_claimed_at)?,
            emitted_at: row.reinit_emitted_at,
            terminal_status: row.reinit_terminal_status,
        }),
        None => None,
    };
    let claim_build = if record.is_some() {
        Some(ClaimBuildState {
            workspace_id: required(row.claim_workspace_id)?,
            build_number: required(row.claim_build_number)?,
            transition: required(row.claim_transition)?,
            job_status: required(row.claim_job_status)?,
        })
    } else {
        None
    };
    Ok(ReinitState {
        is_prebuild: row.is_prebuild,
        is_prebuild_claim: row.is_prebuild_claim,
        latest_build_number: row.latest_build_number,
        superseded: row.superseded,
        record,
        claim_build,
    })
}

fn required<T>(value: Option<T>) -> ApiResult<T> {
    value.ok_or_else(unavailable)
}

/// Pure state machine shared by initial replay and every wake-driven pass.
fn derive_wait_outcome(
    state: &ReinitState,
    binding: &Binding,
    read: &AgentRead,
) -> ApiResult<WaitOutcome> {
    if (state.is_prebuild && state.is_prebuild_claim) || binding.build_number <= 0 {
        return Err(unavailable());
    }
    if let Some(record) = &state.record {
        let claim = state.claim_build.as_ref().ok_or_else(unavailable)?;
        if record.workspace_id != binding.workspace_id
            || claim.workspace_id != binding.workspace_id
            || claim.build_number != record.build_number
            || claim.transition != "start"
            || read.workspace_id != binding.workspace_id
        {
            return Err(unavailable());
        }

        // The original authenticated build must itself be the claim or its
        // immediate predecessor. A multi-build jump cannot become authorized
        // merely because the agent later lands on the claim build.
        let binding_is_claim = binding.build_id == record.build_id
            && binding.build_number == record.build_number;
        let binding_is_predecessor =
            binding.build_number.checked_add(1) == Some(record.build_number);
        if !binding_is_claim && !binding_is_predecessor {
            return Ok(WaitOutcome::Conflict(ConflictReason::AlreadyHandled));
        }
        // A later ledger row supersedes both pending and already-emitted
        // intents. Current/build-transition binding is checked before any event.
        if state.superseded || read.build_number > record.build_number {
            return Ok(WaitOutcome::Conflict(ConflictReason::AlreadyHandled));
        }
        let current_claim_build =
            read.build_id == record.build_id && read.build_number == record.build_number;
        let immediate_predecessor = binding_is_predecessor
            && read.build_id == binding.build_id
            && read.build_number == binding.build_number;
        if !current_claim_build && !immediate_predecessor {
            return Ok(WaitOutcome::Conflict(ConflictReason::AlreadyHandled));
        }
        if record.terminal_status.as_deref() == Some("failed") {
            return Ok(WaitOutcome::Conflict(ConflictReason::ClaimBuildFailed));
        }
        if record.emitted_at.is_some() {
            // Emission and job success commit together. Treat any other shape
            // as unavailable rather than manufacturing an event from a wake.
            if claim.job_status != "succeeded" || record.reason != PREBUILD_REINIT_REASON {
                return Err(unavailable());
            }
            return Ok(WaitOutcome::Event(Emission {
                build_id: record.build_id,
                event: PrebuildReinitEvent {
                    workspace_id: record.workspace_id,
                    owner_id: record.owner_id,
                    reason: record.reason.clone(),
                },
            }));
        }
        return Ok(WaitOutcome::Wait);
    }

    if !state.is_prebuild && !state.is_prebuild_claim {
        return Ok(WaitOutcome::Conflict(ConflictReason::NotPrebuilt));
    }
    // With no intent row, an unexpected agent build transition cannot be
    // repaired by this stream. Legacy claims have no backfill or future emit.
    if read.build_id != binding.build_id || read.build_number != binding.build_number {
        return Ok(WaitOutcome::Conflict(ConflictReason::AlreadyHandled));
    }
    if state.is_prebuild {
        return Ok(if state.latest_build_number == Some(read.build_number) {
            WaitOutcome::Wait
        } else {
            WaitOutcome::Conflict(ConflictReason::AlreadyHandled)
        });
    }
    // Plan-compatible pre-0052 shape: build #1 may still be waiting; any
    // later ledger row is already handled and must not wait forever.
    Ok(if state.latest_build_number == Some(1) && read.build_number == 1 {
        WaitOutcome::Wait
    } else {
        WaitOutcome::Conflict(ConflictReason::AlreadyHandled)
    })
}

/// Initial HTTP status/cursor contract. A cursor naming the emitted claim
/// build replays that same identity exactly once (at-least-once recovery for
/// a crash before the agent marker was written). A foreign cursor on an
/// emitted outcome, or any cursor on a waiting outcome, fails closed with 400;
/// an independent terminal durable conflict keeps its documented 409. Duplicate
/// suppression uses build identity, never a seq.
fn validate_initial_outcome(outcome: &WaitOutcome, resume: Option<Uuid>) -> ApiResult<()> {
    match outcome {
        WaitOutcome::Conflict(reason) => Err(conflict(*reason)),
        WaitOutcome::Wait if resume.is_some() => Err(invalid_cursor()),
        WaitOutcome::Wait => Ok(()),
        WaitOutcome::Event(emission) => match resume {
            None => Ok(()),
            Some(cursor) if cursor == emission.build_id => Ok(()),
            Some(_) => Err(invalid_cursor()),
        },
    }
}

/// Parse exactly one canonical, non-nil claim-build UUID. Invalid input never
/// falls back to full replay (which could turn a tampered cursor into data
/// disclosure). The header remains bounded to the canonical 36-byte form.
fn parse_resume_cursor(headers: &HeaderMap) -> ApiResult<Option<Uuid>> {
    let mut values = headers.get_all("Last-Event-ID").iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(invalid_cursor());
    }
    let raw = value.to_str().map_err(|_| invalid_cursor())?;
    if raw.len() != 36 {
        return Err(invalid_cursor());
    }
    let cursor = Uuid::parse_str(raw).map_err(|_| invalid_cursor())?;
    if cursor.is_nil() || cursor.to_string() != raw {
        return Err(invalid_cursor());
    }
    Ok(Some(cursor))
}

/// Serialize once for the fixed message-size check, then use the shared SSE
/// framing helper. The body has exactly the shared DTO's three row fields;
/// build identity exists only in `id:` and no payload sequence is invented.
fn event_frame(emission: &Emission) -> ApiResult<SseEvent> {
    let bytes = serde_json::to_vec(&emission.event).map_err(|error| {
        tracing::warn!(%error, "agent reinit event did not serialize");
        unavailable()
    })?;
    if bytes.len() > PREBUILD_REINIT_EVENT_MAX_BYTES {
        tracing::warn!(bytes = bytes.len(), "agent reinit event exceeded its fixed bound");
        return Err(unavailable());
    }
    sse::framed_event(emission.build_id.to_string(), &emission.event).map_err(|error| {
        tracing::warn!(%error, "agent reinit SSE framing failed");
        unavailable()
    })
}

/// Apply one derived outcome to the bounded writer. HTTP status cannot change
/// after a 200 SSE response, so a mid-stream terminal conflict is an honest
/// terminal `resync` with the same reason; the immediate reconnect receives
/// the actual 409 from `validate_initial_outcome`.
async fn apply_outcome(
    outcome: WaitOutcome,
    writer: &mut SseWriter,
    cursor: &mut Option<Uuid>,
    delivered: &mut bool,
    wait: bool,
) -> PumpStep {
    match outcome {
        WaitOutcome::Wait => {
            if cursor.is_some() && !*delivered {
                writer.resync_and_close(INVALID_CURSOR_RESYNC).await;
                PumpStep::Close
            } else {
                PumpStep::Continue
            }
        }
        WaitOutcome::Conflict(reason) => {
            writer.resync_and_close(reason.as_str()).await;
            PumpStep::Close
        }
        WaitOutcome::Event(emission) => {
            if *delivered && *cursor == Some(emission.build_id) {
                // wait=false remains listen-until-disconnect, but duplicate
                // local/HA hints can never duplicate the durable event.
                return PumpStep::Continue;
            }
            if cursor.is_some() && *cursor != Some(emission.build_id) {
                writer.resync_and_close(INVALID_CURSOR_RESYNC).await;
                return PumpStep::Close;
            }
            // No cursor, or a matching resume cursor: emit this same build
            // identity once. A matching resume is intentional at-least-once
            // replay, not a duplicate within this connection.
            let frame = match event_frame(&emission) {
                Ok(frame) => frame,
                Err(_) => {
                    writer.resync_and_close(sse::resync_reason::BACKEND).await;
                    return PumpStep::Close;
                }
            };
            if !writer.send(frame).await {
                return PumpStep::Close;
            }
            *cursor = Some(emission.build_id);
            *delivered = true;
            if wait {
                PumpStep::Close
            } else {
                PumpStep::Continue
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reinit_pump(
    pool: PgPool,
    binding: Binding,
    mut writer: SseWriter,
    // Held for the pump/stream lifetime: dropping either releases its cap or
    // unsubscribes the topic. No detached route stub or untracked task exists.
    _permit: StreamPermit,
    _subscription: Subscription,
    mut wake_rx: mpsc::Receiver<()>,
    mut close: CloseSignal,
    backup_poll: Duration,
    wait: bool,
    resume: Option<Uuid>,
    initial: Option<WaitOutcome>,
) {
    let mut cursor = resume;
    let mut delivered = false;
    if let Some(outcome) = initial
        && apply_outcome(outcome, &mut writer, &mut cursor, &mut delivered, wait).await
            == PumpStep::Close
    {
        return;
    }

    let mut backup = new_backup_tick(backup_poll.max(Duration::from_millis(10)));
    let mut wake_open = true;
    loop {
        tokio::select! {
            biased;
            () = close.wait_closing() => {
                writer.resync_and_close(sse::resync_reason::DRAIN).await;
                return;
            }
            () = writer.wait_disconnected() => return,
            wake = wake_rx.recv(), if wake_open => {
                if wake.is_none() {
                    // Hub gone: disable this leg; the durable backup poll and
                    // disconnect/drain legs remain live and honest.
                    wake_open = false;
                    continue;
                }
            }
            _ = backup.tick() => {}
        }

        let outcome = match load_authorized_outcome(&pool, &binding).await {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!(%error, "agent reinit authorized re-query failed");
                let reason = match error.status() {
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                        sse::resync_reason::WORKSPACE_CHANGED
                    }
                    _ => sse::resync_reason::BACKEND,
                };
                writer.resync_and_close(reason).await;
                return;
            }
        };
        if apply_outcome(outcome, &mut writer, &mut cursor, &mut delivered, wait).await
            == PumpStep::Close
        {
            return;
        }
    }
}

fn invalid_query() -> ApiError {
    ApiError::from(libredev_common::Error::validation(
        "Invalid reinit query; expected exactly one boolean wait field.",
    ))
}

fn invalid_cursor() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("invalid_cursor")
            .with_validation("Last-Event-ID", "expected one canonical claim build UUID"),
    )
}

fn conflict(reason: ConflictReason) -> ApiError {
    ApiError::from(libredev_common::Error::conflict(reason.as_str()))
}

fn agent_read_denied() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "agent_reinit_forbidden",
    ))
}

fn unavailable() -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(
        "reinit_state_unavailable",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use libredev_types::prebuild_reinit::PREBUILD_REINIT_CHANGE;

    fn binding_and_read() -> (Binding, AgentRead) {
        let agent_id = Uuid::now_v7();
        let workspace_id = Uuid::now_v7();
        let organization_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let owner_id = Uuid::now_v7();
        let credential_hash = vec![7; 36];
        (
            Binding {
                agent_id,
                workspace_id,
                organization_id,
                build_id,
                build_number: 1,
                credential_hash: credential_hash.clone(),
            },
            AgentRead {
                agent_id,
                workspace_id,
                organization_id,
                owner_id,
                build_id,
                build_number: 1,
                auth_token_hash: credential_hash,
            },
        )
    }

    fn claimed_state() -> (ReinitState, Binding, AgentRead) {
        let (binding, read) = binding_and_read();
        let build_id = Uuid::now_v7();
        let state = ReinitState {
            is_prebuild: false,
            is_prebuild_claim: true,
            latest_build_number: Some(2),
            superseded: false,
            record: Some(ReinitRecord {
                workspace_id: binding.workspace_id,
                build_id,
                build_number: 2,
                owner_id: Uuid::now_v7(),
                reason: PREBUILD_REINIT_REASON.to_owned(),
                claimed_at: Utc::now(),
                emitted_at: None,
                terminal_status: None,
            }),
            claim_build: Some(ClaimBuildState {
                workspace_id: binding.workspace_id,
                build_number: 2,
                transition: "start".to_owned(),
                job_status: "pending".to_owned(),
            }),
        };
        (state, binding, read)
    }

    fn emitted_state() -> (ReinitState, Binding, AgentRead) {
        let (mut state, binding, read) = claimed_state();
        let record = state.record.as_mut().expect("claim record");
        record.emitted_at = Some(Utc::now());
        state
            .claim_build
            .as_mut()
            .expect("claim build")
            .job_status = "succeeded".to_owned();
        (state, binding, read)
    }

    fn emitted_outcome() -> Emission {
        let (state, binding, read) = emitted_state();
        match derive_wait_outcome(&state, &binding, &read).expect("emitted outcome") {
            WaitOutcome::Event(emission) => emission,
            other => panic!("expected event, got {other:?}"),
        }
    }

    #[test]
    fn workspace_agent_read_scope_rejects_cross_identity_and_organization() {
        let (binding, read) = binding_and_read();
        assert!(authorize_read(&binding, &read));
        let mut other_agent = read.clone();
        other_agent.agent_id = Uuid::now_v7();
        assert!(!authorize_read(&binding, &other_agent), "other agent");
        let mut other_workspace = read.clone();
        other_workspace.workspace_id = Uuid::now_v7();
        assert!(
            !authorize_read(&binding, &other_workspace),
            "other workspace"
        );
        let mut other_organization = read.clone();
        other_organization.organization_id = Uuid::now_v7();
        assert!(
            !authorize_read(&binding, &other_organization),
            "other organization"
        );
        let mut rotated_credential = read.clone();
        rotated_credential.auth_token_hash = vec![8; 36];
        assert!(
            !authorize_read(&binding, &rotated_credential),
            "rotated credential verifier"
        );
        let debug = format!("{binding:?}");
        assert!(!debug.contains("credential_hash"));
        assert!(!debug.contains("auth_token_hash"));
    }

    #[test]
    fn durable_state_machine_covers_wait_replay_failure_supersede_and_legacy() {
        let (binding, read) = binding_and_read();
        let warm = ReinitState {
            is_prebuild: true,
            is_prebuild_claim: false,
            latest_build_number: Some(1),
            superseded: false,
            record: None,
            claim_build: None,
        };
        assert_eq!(
            derive_wait_outcome(&warm, &binding, &read).expect("warm"),
            WaitOutcome::Wait
        );
        let ordinary = ReinitState {
            is_prebuild: false,
            ..warm.clone()
        };
        assert_eq!(
            derive_wait_outcome(&ordinary, &binding, &read).expect("ordinary"),
            WaitOutcome::Conflict(ConflictReason::NotPrebuilt)
        );
        let legacy = ReinitState {
            is_prebuild: false,
            is_prebuild_claim: true,
            latest_build_number: Some(2),
            superseded: false,
            record: None,
            claim_build: None,
        };
        assert_eq!(
            derive_wait_outcome(&legacy, &binding, &read).expect("legacy"),
            WaitOutcome::Conflict(ConflictReason::AlreadyHandled)
        );

        let (pending, binding, read) = claimed_state();
        assert_eq!(
            derive_wait_outcome(&pending, &binding, &read).expect("pending"),
            WaitOutcome::Wait
        );
        let (emitted, binding, read) = emitted_state();
        let WaitOutcome::Event(emission) =
            derive_wait_outcome(&emitted, &binding, &read).expect("emitted")
        else {
            panic!("emitted row must replay");
        };
        let record = emitted.record.as_ref().expect("record");
        assert_eq!(emission.build_id, record.build_id);
        assert_eq!(emission.event.workspace_id, record.workspace_id);
        assert_eq!(emission.event.owner_id, record.owner_id);
        assert_eq!(emission.event.reason, PREBUILD_REINIT_REASON);

        let (mut failed, binding, read) = claimed_state();
        failed
            .record
            .as_mut()
            .expect("record")
            .terminal_status = Some("failed".to_owned());
        assert_eq!(
            derive_wait_outcome(&failed, &binding, &read).expect("failed"),
            WaitOutcome::Conflict(ConflictReason::ClaimBuildFailed)
        );
        let (mut superseded, binding, read) = emitted_state();
        superseded.superseded = true;
        assert_eq!(
            derive_wait_outcome(&superseded, &binding, &read).expect("superseded"),
            WaitOutcome::Conflict(ConflictReason::AlreadyHandled)
        );

        let (emitted, binding, mut read) = emitted_state();
        read.build_number = 3;
        read.build_id = Uuid::now_v7();
        assert_eq!(
            derive_wait_outcome(&emitted, &binding, &read).expect("later agent build"),
            WaitOutcome::Conflict(ConflictReason::AlreadyHandled)
        );
        // The intended claim projection moves the same authorized agent from
        // the immediate predecessor onto the claim build and remains valid.
        let (emitted, binding, mut read) = emitted_state();
        read.build_id = emitted.record.as_ref().expect("record").build_id;
        read.build_number = 2;
        assert!(matches!(
            derive_wait_outcome(&emitted, &binding, &read).expect("claim projection"),
            WaitOutcome::Event(_)
        ));
        let (mut emitted, binding, mut read) = emitted_state();
        emitted
            .record
            .as_mut()
            .expect("record")
            .build_number = 4;
        emitted
            .claim_build
            .as_mut()
            .expect("claim build")
            .build_number = 4;
        emitted.latest_build_number = Some(4);
        read.build_id = emitted.record.as_ref().expect("record").build_id;
        read.build_number = 4;
        assert_eq!(
            derive_wait_outcome(&emitted, &binding, &read).expect("non-adjacent build"),
            WaitOutcome::Conflict(ConflictReason::AlreadyHandled)
        );
        let (mut inconsistent, binding, read) = emitted_state();
        inconsistent
            .claim_build
            .as_mut()
            .expect("claim build")
            .job_status = "pending".to_owned();
        assert_eq!(
            derive_wait_outcome(&inconsistent, &binding, &read)
                .expect_err("emit without commit-visible success")
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn resume_cursor_is_canonical_and_matching_resume_replays_same_identity() {
        let emission = emitted_outcome();
        let mut headers = HeaderMap::new();
        headers.insert(
            "Last-Event-ID",
            HeaderValue::from_str(&emission.build_id.to_string()).expect("cursor"),
        );
        assert_eq!(
            parse_resume_cursor(&headers).expect("valid cursor"),
            Some(emission.build_id)
        );
        let outcome = WaitOutcome::Event(emission.clone());
        assert!(
            validate_initial_outcome(&outcome, Some(emission.build_id)).is_ok(),
            "matching resume must replay after a pre-marker crash"
        );
        assert_eq!(
            validate_initial_outcome(&outcome, Some(Uuid::now_v7()))
                .expect_err("foreign cursor")
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            validate_initial_outcome(&WaitOutcome::Wait, Some(emission.build_id))
                .expect_err("cursor cannot invent pending replay")
                .status(),
            StatusCode::BAD_REQUEST
        );

        let malformed = vec![
            String::new(),
            "not-a-uuid".to_owned(),
            "00000000-0000-0000-0000-000000000000".to_owned(),
            emission.build_id.to_string().to_uppercase(),
            "x".repeat(255),
        ];
        for raw in &malformed {
            let mut headers = HeaderMap::new();
            headers.insert(
                "Last-Event-ID",
                HeaderValue::from_str(raw).expect("header value"),
            );
            assert_eq!(
                parse_resume_cursor(&headers)
                    .expect_err("malformed/tampered cursor")
                    .status(),
                StatusCode::BAD_REQUEST,
                "accepted {raw:?}"
            );
        }
        let mut duplicate = HeaderMap::new();
        duplicate.append(
            "Last-Event-ID",
            HeaderValue::from_str(&emission.build_id.to_string()).expect("first"),
        );
        duplicate.append(
            "Last-Event-ID",
            HeaderValue::from_str(&emission.build_id.to_string()).expect("second"),
        );
        assert_eq!(
            parse_resume_cursor(&duplicate)
                .expect_err("duplicate cursor")
                .status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn matching_resume_emits_one_frame_and_an_immediate_duplicate_emits_none() {
        let emission = emitted_outcome();
        let SseStream { writer, mut rx } = SseStream::new(4);
        let mut writer = writer;
        let mut cursor = Some(emission.build_id);
        let mut delivered = false;
        let step = apply_outcome(
            WaitOutcome::Event(emission.clone()),
            &mut writer,
            &mut cursor,
            &mut delivered,
            true,
        )
        .await;
        assert_eq!(step, PumpStep::Close);
        assert!(delivered);
        assert_eq!(cursor, Some(emission.build_id));
        let frame = rx.recv().await.expect("one resume frame");
        assert!(format!("{frame:?}").contains(&emission.build_id.to_string()));

        let step = apply_outcome(
            WaitOutcome::Event(emission),
            &mut writer,
            &mut cursor,
            &mut delivered,
            false,
        )
        .await;
        assert_eq!(step, PumpStep::Continue);
        assert!(rx.try_recv().is_err(), "duplicate produced a frame");
        drop(writer);
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn event_frames_are_bounded_and_contain_no_invented_sequence_or_secrets() {
        let emission = emitted_outcome();
        let frame = event_frame(&emission).expect("bounded event frame");
        let debug = format!("{frame:?}");
        assert!(debug.contains(&emission.build_id.to_string()));
        let bytes = serde_json::to_vec(&emission.event).expect("event JSON");
        assert!(bytes.len() <= PREBUILD_REINIT_EVENT_MAX_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("event object");
        assert_eq!(value.as_object().expect("object").len(), 3);
        for forbidden in [
            "build_id",
            "seq",
            "token",
            "plaintext",
            "ciphertext",
            "secret",
            "status",
            "error",
        ] {
            assert!(value.get(forbidden).is_none(), "leaked {forbidden}");
        }

        let oversized = Emission {
            build_id: emission.build_id,
            event: PrebuildReinitEvent {
                workspace_id: emission.event.workspace_id,
                owner_id: emission.event.owner_id,
                reason: "x".repeat(PREBUILD_REINIT_EVENT_MAX_BYTES),
            },
        };
        assert_eq!(
            event_frame(&oversized)
                .expect_err("oversized frame must not reach the channel")
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Pin the distinct wake contract too: it has only identity + fixed
        // change, while the authorized SSE row projection has owner + reason.
        let wake = libredev_types::prebuild_reinit::PrebuildReinitWake::new(
            emission.event.workspace_id,
            emission.build_id,
        );
        let wake = serde_json::to_value(wake).expect("wake JSON");
        assert_eq!(wake.as_object().expect("wake object").len(), 3);
        assert_eq!(wake["change"], PREBUILD_REINIT_CHANGE);
        assert!(wake.get("owner_id").is_none());
        assert!(wake.get("reason").is_none());
        assert!(wake.get("seq").is_none());
    }
}
