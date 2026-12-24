//! Fleet build-update stream (deployment-wide workspace monitoring).
//!
//! `GET /api/v1/admin/fleet-build-updates` (+ the `-ws` twin) watches the
//! global build-update lane — [`Topic::workspace_updates_all()`], the topic
//! every mutation site already dual-publishes to through [`super::wake`] —
//! and answers with one frame per build, refetched from the database. This
//! is a LibreDev-only admin route; it deliberately shares nothing with
//! Coder's per-workspace event route or DTOs.
//!
//! Guard (deployment-wide workspace read, site scope only): the handler
//! and every pump round require `Action::Read` on the bare
//! [`Resource::new(resources::WORKSPACE)`] type set — no id, no
//! organization, no `any_org`. The authorization engine fires site-level
//! grants only against that shape: an organization-level `workspace:read`
//! grant needs a concrete (or `any_org`) organization on the resource, and
//! org-member/user-level grants need an owner, so an ordinary workspace
//! member — or an organization administrator — is refused (403) exactly as
//! the engine's level matrix dictates. Token scopes intersect as always: a
//! PAT pinned to concrete resource ids answers the unaddressed type-set
//! question with "no" and cannot open this stream.
//!
//! Contract (mirrors the [`super::stream`] conventions; spec 21 sections
//! 2.1-2.2, 2.6):
//!
//! - Wakes are routing signals only (rule 1). Each wake payload's
//!   `build_id` is re-fetched through [`store::fetch_build`]; the frame's
//!   workspace name, build number, transition, and job status all come
//!   from the re-queried join row, never from the wake body. A wake whose
//!   payload names no build (a workspace-row change) arms a scan pass
//!   instead of producing a frame directly.
//! - Frame shape: data is the build's [`store::BuildView`] — the same
//!   projection `GET /builds/{id}` serves (minus the resources fan-out).
//!   The WS envelope names the frame `update`; SSE rides the default
//!   `message` event name like every other lane here.
//! - Cursor: the frame `id:` is the build id (UUIDv7). A
//!   `Last-Event-ID`/`?lastEventId=` resume re-anchors to that build's
//!   job-touch keyset position and replays strictly after it; an
//!   unresolvable cursor falls back to the fresh-connect baseline.
//! - Backfill/backstop scan: builds ordered by
//!   `(provisioner_jobs.updated_at, build id)` — the keyset the pump
//!   tracks. The job row moves on every status transition, so the scan
//!   catches both new builds and updates to older ones (lost wakes
//!   included). The cursor advances only after a round's rows were all
//!   delivered, so a mid-round failure rescans (at-least-once; the
//!   per-build watermark dedups, so replays are cheap). A fresh connect
//!   baselines at the newest existing row, so only post-open changes
//!   stream: callers read current state through the normal list endpoints
//!   and treat the stream as the delta from that read.
//! - Bounded subscription: the wake relay holds at most
//!   [`FLEET_UPDATE_BUFFER`] events. Relay overflow sets a flag the pump
//!   answers with the terminal `stream-overflow` resync; a pubsub
//!   `Dropped` signal (queue overflow or backend reset, spec 21 section
//!   2.1: never treat it as data) answers with `listener-reset`. The
//!   writer's own overflow is already terminal in the shared sink.
//! - Drain closes the stream with the terminal `connection-drain` resync;
//!   the backup poll re-runs the scan so a lost publish delays a frame by
//!   at most one tick (spec 21 section 2.6); the pre-commit reprobe ladder
//!   ([`POST_COMMIT_REPROBES`]) catches wakes that raced their
//!   transaction's commit; authorization re-runs every round, so a revoked
//!   fleet grant ends the stream with a terminal `fleet-changed` resync.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::builds::store::{self, BuildRow};
use crate::{ApiError, AppState};

use super::pubsub::{Event, Subscription, handler};
use super::registry::{CloseSignal, StreamKind};
use super::sse::{self, SseStream};
use super::stream::{POST_COMMIT_REPROBES, Sink, SseSink, WsSink, new_backup_tick};
use super::topic::Topic;
use super::ws;

/// WS envelope name of one fleet build frame (SSE keeps the default
/// `message` name like the other streams in this crate).
pub const FLEET_UPDATE_EVENT: &str = "update";

/// Hard bound on the pump's wake relay: at most this many undelivered wake
/// events buffer between the pubsub subscription and the pump. Overflow is
/// unrecoverable for the connection (terminal `stream-overflow` resync),
/// the spec-21 rule-2 convention: bounded queues never block publishers
/// and never lag silently.
pub const FLEET_UPDATE_BUFFER: usize = 256;

/// Rows fetched per backfill/backup scan pass. A resume gap beyond one
/// page loops (page after page) until drained, so a long-disconnected
/// client's catch-up is complete, not truncated.
pub const FLEET_BACKFILL_LIMIT: i64 = 100;

/// Terminal resync reason for "the deployment-wide permission moved":
/// revoked mid-stream (the client refetches; reopening answers 403 until
/// the grant returns). Behaviour is identical to the other reasons.
pub const FLEET_CHANGED_RESYNC_REASON: &str = "fleet-changed";

/// The deployment-wide workspace-read check (module docs): the bare
/// type-set resource fires for site-level grants only.
fn fleet_watch_resource() -> Resource {
    Resource::new(resources::WORKSPACE)
}

/// A position in the fleet touch keyset: a `provisioner_jobs.updated_at`
/// and the build id sharing that instant (the tie-breaker the scan orders
/// by, and a UUIDv7 so id order is time order).
type TouchCursor = (DateTime<Utc>, Uuid);

/// The oldest possible keyset position (everything is after it).
const TOUCH_ORIGIN: TouchCursor = (DateTime::<Utc>::UNIX_EPOCH, Uuid::nil());

/// The `build_id` a workspace build wake names (`wake::workspace_build`
/// vocabulary). Workspace-row wakes (`change: workspace-status`) carry no
/// build id and read as `None`: they arm the scan, never a frame.
fn wake_build_id(payload: &[u8]) -> Option<Uuid> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    value.get("build_id")?.as_str()?.parse().ok()
}

/// The pump's per-build watermark: the DB facts a frame would repeat. A
/// refetch that moved nothing emits nothing (wake storms stay cheap).
#[derive(Clone, PartialEq, Eq)]
struct FleetStamp {
    build_number: i32,
    updated_at: DateTime<Utc>,
    job_status: String,
}

impl FleetStamp {
    fn of(row: &BuildRow) -> Self {
        Self {
            build_number: row.build_number,
            updated_at: row.updated_at,
            job_status: row.job_status.clone(),
        }
    }
}

/// The newest job-touch row: the fresh-connect baseline cursor. Empty
/// deployments baseline at the origin, so everything ever built streams.
async fn touch_head(pool: &PgPool) -> Result<TouchCursor, libredev_common::Error> {
    let head = sqlx::query_as::<_, TouchCursor>(
        "SELECT j.updated_at, b.id
         FROM workspace_builds b
         JOIN provisioner_jobs j ON j.id = b.job_id
         ORDER BY j.updated_at DESC, b.id DESC
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| libredev_common::Error::from_source("fleet touch head", Box::new(error)))?;
    Ok(head.unwrap_or(TOUCH_ORIGIN))
}

/// Re-anchor a resume cursor (a build id from `Last-Event-ID`) to its
/// keyset position. `None` means the build is gone or the id is stale;
/// the caller falls back to the fresh baseline.
async fn reanchor_cursor(pool: &PgPool, cursor: Uuid) -> Option<TouchCursor> {
    sqlx::query_as::<_, TouchCursor>(
        "SELECT j.updated_at, b.id
         FROM workspace_builds b
         JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.id = $1",
    )
    .bind(cursor)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// The next round the wait produced.
enum FleetRound {
    /// A wake arrived (carried into the next round's drain).
    Wake(Event),
    /// The backup poll fired: re-run the touch scan.
    Backup,
    /// A close flag fired: drain-close and stop.
    Closed,
}

/// Shared select for the fleet pump: wakes drive live rounds, the backup
/// tick drives scans (a lost publish delays a frame by at most one tick),
/// and a close flag ends the stream. Once the wake relay is gone (hub
/// shutdown) only the backup poll drives rounds.
async fn fleet_wait_for_query(
    wake_rx: &mut mpsc::Receiver<Event>,
    wake_closed: &mut bool,
    backup_tick: &mut tokio::time::Interval,
    close: &mut CloseSignal,
) -> FleetRound {
    loop {
        tokio::select! {
            biased;
            () = close.wait_closing() => return FleetRound::Closed,
            wake = wake_rx.recv(), if !*wake_closed => {
                match wake {
                    Some(event) => return FleetRound::Wake(event),
                    None => *wake_closed = true,
                }
            }
            () = backup_tick.tick() => return FleetRound::Backup,
        }
    }
}

/// Why a relay drain ended: keep going, or answer with a terminal reason.
enum FleetDrain {
    Clean,
    Resync(&'static str),
}

/// Drain the bounded relay into pending build ids. `carry` is the wake the
/// wait consumed before this round. Terminal conditions: the relay
/// overflowed (wakes were dropped before reaching the pump), a `Dropped`
/// signal (the consumer missed events, spec 21 section 2.1), or the
/// pending set itself exceeding the bound.
fn fleet_drain(
    carry: Option<Event>,
    wake_rx: &mut mpsc::Receiver<Event>,
    relay_overflowed: &AtomicBool,
    pending: &mut Vec<Uuid>,
    scan_armed: &mut bool,
) -> FleetDrain {
    if relay_overflowed.load(Ordering::Relaxed) {
        return FleetDrain::Resync(sse::resync_reason::OVERFLOW);
    }
    let mut carried = carry.into_iter();
    loop {
        let event = match carried.next().or_else(|| wake_rx.try_recv().ok()) {
            Some(event) => event,
            None => break,
        };
        let Event::Payload { payload, .. } = event else {
            // `Dropped` means "you missed events" and must never be
            // treated as data: same terminal contract as writer overflow.
            return FleetDrain::Resync(sse::resync_reason::BACKEND);
        };
        match wake_build_id(&payload) {
            Some(build_id) => pending.push(build_id),
            // A workspace-row wake names no build: the scan is the only
            // honest way to see what moved.
            None => *scan_armed = true,
        }
        if pending.len() > FLEET_UPDATE_BUFFER {
            return FleetDrain::Resync(sse::resync_reason::OVERFLOW);
        }
    }
    FleetDrain::Clean
}

/// Emit one refetched build unless its watermark already matches. The
/// result is `(stream_alive, frame_sent)`: stop pumping when the stream
/// died; the reprobe ladder exits when a frame went out.
async fn emit_fleet_row(
    sink: &mut impl Sink,
    watermarks: &mut HashMap<Uuid, FleetStamp>,
    row: &BuildRow,
) -> (bool, bool) {
    let stamp = FleetStamp::of(row);
    if watermarks.get(&row.id) == Some(&stamp) {
        return (true, false);
    }
    let Ok(payload) = serde_json::to_value(row.to_view()) else {
        tracing::error!(build_id = %row.id, "fleet build view did not serialize");
        return (true, false);
    };
    if !sink
        .send_event(&row.id.to_string(), FLEET_UPDATE_EVENT, &payload)
        .await
    {
        return (false, false);
    }
    watermarks.insert(row.id, stamp);
    (true, true)
}

/// Emit a candidate batch oldest-build-first (UUIDv7: byte order is
/// creation order, so "newest frame last" holds). Returns
/// `(stream_alive, any_frame_sent)`.
async fn emit_rows(
    sink: &mut impl Sink,
    watermarks: &mut HashMap<Uuid, FleetStamp>,
    rows: &HashMap<Uuid, BuildRow>,
) -> (bool, bool) {
    let mut ids: Vec<Uuid> = rows.keys().copied().collect();
    ids.sort_unstable();
    let mut any = false;
    for id in ids {
        let Some(row) = rows.get(&id) else {
            continue;
        };
        let (alive, sent) = emit_fleet_row(sink, watermarks, row).await;
        if !alive {
            return (false, sent);
        }
        any |= sent;
    }
    (true, any)
}

/// Refetch the builds one wake round named (shared by the round and the
/// pre-commit reprobe ladder). `false` means the database failed and the
/// round must not consider itself complete.
async fn refetch_named(
    pool: &PgPool,
    build_ids: &[Uuid],
    rows: &mut HashMap<Uuid, BuildRow>,
) -> bool {
    let mut seen: HashSet<Uuid> = HashSet::new();
    for build_id in build_ids {
        if !seen.insert(*build_id) || rows.contains_key(build_id) {
            continue;
        }
        match store::fetch_build(pool, *build_id).await {
            Ok(Some(row)) => {
                rows.insert(row.id, row);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, build_id = %build_id, "fleet build refetch failed");
                return false;
            }
        }
    }
    true
}

/// The fleet pump; the module docs carry the contract. Rounds:
/// re-authorize, drain the bounded relay (overflow and `Dropped` are
/// terminal), run the touch scan when armed (first pass, backup tick, or
/// a workspace-row wake), refetch the builds the wakes named, emit changed
/// frames, then wait for the next wake, the backup tick, or a close flag.
/// A wake round that refetched and emitted nothing walks the pre-commit
/// reprobe ladder, because the in-process fanout fires before the
/// mutation's transaction commits.
#[allow(clippy::too_many_arguments)] // pump wiring: state, sink, wake plumbing
async fn fleet_update_pump(
    state: AppState,
    auth: AuthContext,
    pool: PgPool,
    mut sink: impl Sink,
    _subscription: Subscription,
    mut wake_rx: mpsc::Receiver<Event>,
    relay_overflowed: Arc<AtomicBool>,
    mut close: CloseSignal,
    resume: Option<Uuid>,
    baseline: TouchCursor,
    backup_poll: Duration,
) {
    let mut watermarks: HashMap<Uuid, FleetStamp> = HashMap::new();
    let mut wake_closed = false;
    let mut backup_tick = new_backup_tick(backup_poll);
    let mut touch_cursor = match resume {
        Some(build_id) => reanchor_cursor(&pool, build_id).await.unwrap_or(baseline),
        None => baseline,
    };
    let mut carry: Option<Event> = None;
    // The first pass always scans: the baseline is a real position, and a
    // build touched between the handler's head read and the pump's start
    // must stream (the subscribe-before-query ordering already captured
    // its wake for the named path).
    let mut scan_armed = true;
    loop {
        // Per-round re-authorization: deployment-wide read revoked
        // mid-stream ends the stream (the grant lookup rides the
        // resolver's process cache, so this stays cheap).
        match Authorizer::from_context(&state, &auth).await {
            Ok(authorizer)
                if authorizer
                    .require(Action::Read, &fleet_watch_resource())
                    .is_ok() => {}
            Ok(_) => {
                sink.resync(FLEET_CHANGED_RESYNC_REASON).await;
                return;
            }
            Err(_) => {
                sink.resync(sse::resync_reason::BACKEND).await;
                return;
            }
        }
        if close.is_closing() {
            sink.drain_close().await;
            return;
        }

        let mut pending: Vec<Uuid> = Vec::new();
        let handed = carry.take();
        if let FleetDrain::Resync(reason) = fleet_drain(
            handed,
            &mut wake_rx,
            &relay_overflowed,
            &mut pending,
            &mut scan_armed,
        ) {
            sink.resync(reason).await;
            return;
        }
        let scan_now = scan_armed;
        scan_armed = false;
        let wake_ids = pending.clone();

        let mut rows: HashMap<Uuid, BuildRow> = HashMap::new();
        let mut round_ok = true;
        // The scan cursor advances page by page into a local; the stream
        // cursor only moves once every page of the round was delivered.
        let mut scan_cursor = touch_cursor;
        if scan_now {
            loop {
                match store::fleet_builds_touched_after(
                    &pool,
                    scan_cursor.0,
                    scan_cursor.1,
                    FLEET_BACKFILL_LIMIT,
                )
                .await
                {
                    Ok(page) => {
                        let drained =
                            i64::try_from(page.len()).unwrap_or(i64::MAX) < FLEET_BACKFILL_LIMIT;
                        for (touch_at, row) in page {
                            scan_cursor = (touch_at, row.id);
                            rows.insert(row.id, row);
                        }
                        if drained {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "fleet build scan failed");
                        round_ok = false;
                        break;
                    }
                }
                // A wake landing mid-catch-up is next round's business.
                if let Ok(event) = wake_rx.try_recv() {
                    carry = Some(event);
                    break;
                }
            }
        }
        if round_ok && !refetch_named(&pool, &wake_ids, &mut rows).await {
            round_ok = false;
        }
        if round_ok {
            let (alive, emitted) = emit_rows(&mut sink, &mut watermarks, &rows).await;
            if !alive {
                return;
            }
            if scan_now {
                // Every scan row was delivered (or deduped against an
                // already-delivered watermark): the round is complete.
                touch_cursor = scan_cursor;
            }
            // A wake round that saw nothing may have read pre-commit
            // state (the in-process fanout fires before the mutation's
            // commit): re-probe the named builds down the ladder. A
            // rolled-back mutation costs the ladder; a wake landing
            // mid-ladder re-arms the round loop instead.
            if !emitted && !wake_ids.is_empty() {
                let mut ladder = POST_COMMIT_REPROBES.iter();
                'reprobe: loop {
                    let Some(&delay) = ladder.next() else {
                        break 'reprobe;
                    };
                    tokio::select! {
                        biased;
                        () = close.wait_closing() => {
                            sink.drain_close().await;
                            return;
                        }
                        wake = wake_rx.recv(), if !wake_closed => {
                            match wake {
                                Some(event) => carry = Some(event),
                                None => wake_closed = true,
                            }
                            break 'reprobe;
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                    let mut retry: HashMap<Uuid, BuildRow> = HashMap::new();
                    if !refetch_named(&pool, &wake_ids, &mut retry).await {
                        break 'reprobe;
                    }
                    let (alive, emitted) = emit_rows(&mut sink, &mut watermarks, &retry).await;
                    if !alive {
                        return;
                    }
                    if emitted {
                        break 'reprobe;
                    }
                }
            }
        }

        match fleet_wait_for_query(&mut wake_rx, &mut wake_closed, &mut backup_tick, &mut close)
            .await
        {
            FleetRound::Wake(event) => carry = Some(event),
            FleetRound::Backup => scan_armed = true,
            FleetRound::Closed => {
                sink.drain_close().await;
                return;
            }
        }
    }
}

/// Subscribe the fleet lane's bounded wake relay: every global-lane event
/// rides a [`FLEET_UPDATE_BUFFER`]-slot channel; overflow flags the pump
/// (terminal `stream-overflow` resync) rather than blocking the publisher.
/// Subscribe-before-query, as every stream in this crate does (spec 21
/// section 2.2 ordering).
async fn subscribe_fleet_wakes(
    state: &AppState,
) -> Result<(Subscription, mpsc::Receiver<Event>, Arc<AtomicBool>), ApiError> {
    let (wake_tx, wake_rx) = mpsc::channel::<Event>(FLEET_UPDATE_BUFFER);
    let relay_overflowed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&relay_overflowed);
    let subscription = state
        .realtime
        .pubsub()
        .subscribe(
            &Topic::workspace_updates_all(),
            handler(move |event| {
                let wake_tx = wake_tx.clone();
                let flag = Arc::clone(&flag);
                async move {
                    if wake_tx.try_send(event).is_err() {
                        flag.store(true, Ordering::Relaxed);
                    }
                }
            }),
        )
        .await
        .map_err(ApiError::from)?;
    Ok((subscription, wake_rx, relay_overflowed))
}

/// `GET /admin/fleet-build-updates`: the deployment-wide build-update
/// stream (module docs carry the guard, frame, cursor, and resync
/// contracts). 403 for anything short of site-scope workspace read;
/// 503 (with `Retry-After`) under drain or at the per-user stream cap.
pub async fn fleet_build_updates_sse(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthContext,
) -> Result<Response, ApiError> {
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Database is not reachable.",
        ))
    })?;
    let authorizer = Authorizer::from_context(&state, &auth).await?;
    authorizer.require(Action::Read, &fleet_watch_resource())?;
    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, auth.user.id)
    else {
        return Ok(ws::capacity_response("SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    let (subscription, wake_rx, relay_overflowed) = subscribe_fleet_wakes(&state).await?;
    let resume = sse::last_event_id(&headers).and_then(|value| value.parse().ok());
    // Baseline captured before the response goes out (and so before the
    // pump task is even polled): a touch landing between the client's
    // list read and the stream's start must still read as new, not be
    // absorbed into the baseline.
    let baseline = touch_head(&pool).await.map_err(ApiError::from)?;
    let SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        // The permit lives exactly as long as the pump task (the stream).
        let _permit = permit;
        fleet_update_pump(
            state,
            auth,
            pool,
            SseSink { writer },
            subscription,
            wake_rx,
            relay_overflowed,
            close,
            resume,
            baseline,
            options.backup_poll_interval,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

/// `GET /admin/fleet-build-updates-ws`: the WebSocket twin. Every guard
/// (drain, Origin, session, the fleet RBAC gate, cap) answers with plain
/// HTTP before the 101; the resume cursor rides `?lastEventId=`.
pub async fn fleet_build_updates_ws(State(state): State<AppState>, request: Request) -> Response {
    match fleet_build_updates_ws_inner(state, request).await {
        Ok(response) | Err(response) => response,
    }
}

async fn fleet_build_updates_ws_inner(
    state: AppState,
    request: Request,
) -> Result<Response, Response> {
    let mut parts = ws::split_request(request);
    let auth = ws::guard_upgrade(&state, &mut parts).await?;
    let pool = state.db.clone().ok_or_else(ws::no_pool_response)?;
    let authorizer = Authorizer::from_context(&state, &auth)
        .await
        .map_err(ApiError::into_response)?;
    authorizer
        .require(Action::Read, &fleet_watch_resource())
        .map_err(ApiError::into_response)?;
    let resume = ws::resume_cursor(&parts);
    let guarded = ws::admit_upgrade(&state, parts, auth.user.id).await?;
    let ws::GuardedUpgrade {
        upgrade,
        permit,
        close,
        outbound,
        outbound_rx,
    } = guarded;
    let options = state.realtime.options().clone();
    let (subscription, wake_rx, relay_overflowed) = subscribe_fleet_wakes(&state)
        .await
        .map_err(IntoResponse::into_response)?;
    let baseline = touch_head(&pool)
        .await
        .map_err(|error| ApiError::from(error).into_response())?;
    let pump = tokio::spawn(fleet_update_pump(
        state,
        auth,
        pool,
        WsSink {
            outbound,
            write_timeout: options.write_timeout,
        },
        subscription,
        wake_rx,
        relay_overflowed,
        close.clone(),
        resume,
        baseline,
        options.backup_poll_interval,
    ));
    Ok(upgrade.on_upgrade(move |socket| async move {
        ws::run_socket(
            socket,
            outbound_rx,
            close,
            permit,
            options.heartbeat_interval,
            options.write_timeout,
            options.ws_writer_capacity,
        )
        .await;
        pump.abort();
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use chrono::TimeZone;
    use libredev_types::builds::{BuildReason, Transition};

    fn fleet_event(payload: &str) -> Event {
        Event::Payload {
            topic: Topic::workspace_updates_all(),
            payload: Bytes::from(payload.to_owned()),
        }
    }

    fn build_wake(build_id: Uuid) -> Event {
        fleet_event(
            &serde_json::json!({
                "workspace_id": Uuid::new_v4().to_string(),
                "build_id": build_id.to_string(),
                "build_number": 1,
            })
            .to_string(),
        )
    }

    fn status_wake() -> Event {
        fleet_event(
            &serde_json::json!({
                "workspace_id": Uuid::new_v4().to_string(),
                "change": "workspace-status",
            })
            .to_string(),
        )
    }

    #[test]
    fn wake_vocabulary_is_parsed_by_the_fleet_consume_side() {
        let build_id = Uuid::new_v4();
        let payload = crate::realtime::wake::workspace_build(Uuid::new_v4(), build_id, 7);
        assert_eq!(wake_build_id(&payload), Some(build_id));
        // A workspace-row wake names no build (it arms the scan instead).
        let status = crate::realtime::wake::workspace_status(Uuid::new_v4());
        assert_eq!(wake_build_id(&status), None);
        // Garbage and empty payloads name no build either: they arm the
        // scan rather than fabricate a frame.
        assert_eq!(wake_build_id(b"not json"), None);
        assert_eq!(wake_build_id(b""), None);
    }

    #[test]
    fn fleet_guard_is_the_bare_type_set_question() {
        // The site-only semantics of the stream's gate depend on this
        // shape carrying no id, organization, or `any_org` flag (see the
        // engine's level matrix: org grants need an org address, member
        // grants an owner). `authorization::engine`'s own tests cover the
        // matrix; this pins the resource this route asks.
        let resource = fleet_watch_resource();
        assert_eq!(resource.resource_type, resources::WORKSPACE);
        assert_eq!(resource.id, None);
        assert_eq!(resource.organization, None);
        assert_eq!(resource.owner, None);
        assert!(!resource.any_org);
    }

    #[test]
    fn clean_drain_collects_build_ids_and_arms_scans() {
        let (tx, mut rx) = mpsc::channel::<Event>(FLEET_UPDATE_BUFFER);
        let overflowed = AtomicBool::new(false);
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        tx.try_send(build_wake(first)).expect("relay has room");
        tx.try_send(status_wake()).expect("relay has room");
        tx.try_send(build_wake(second)).expect("relay has room");
        let carried = rx.try_recv().expect("the wait hands one forward");
        let mut pending = Vec::new();
        let mut scan_armed = false;
        assert!(matches!(
            fleet_drain(
                Some(carried),
                &mut rx,
                &overflowed,
                &mut pending,
                &mut scan_armed
            ),
            FleetDrain::Clean
        ));
        assert_eq!(pending, vec![first, second]);
        // The status wake armed a scan; build wakes never do.
        assert!(scan_armed);
        // The relay is drained.
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn relay_overflow_answers_terminal_stream_overflow() {
        let (_tx, mut rx) = mpsc::channel::<Event>(FLEET_UPDATE_BUFFER);
        let overflowed = AtomicBool::new(true);
        let mut pending = Vec::new();
        let mut scan_armed = false;
        assert!(matches!(
            fleet_drain(None, &mut rx, &overflowed, &mut pending, &mut scan_armed),
            FleetDrain::Resync(sse::resync_reason::OVERFLOW)
        ));
    }

    #[test]
    fn dropped_signal_answers_terminal_listener_reset() {
        // Spec 21 section 2.1: `Dropped` is never data.
        let (tx, mut rx) = mpsc::channel::<Event>(FLEET_UPDATE_BUFFER);
        let overflowed = AtomicBool::new(false);
        tx.try_send(Event::Dropped {
            topic: Topic::workspace_updates_all(),
        })
        .expect("relay has room");
        let mut pending = Vec::new();
        let mut scan_armed = false;
        assert!(matches!(
            fleet_drain(None, &mut rx, &overflowed, &mut pending, &mut scan_armed),
            FleetDrain::Resync(sse::resync_reason::BACKEND)
        ));
    }

    #[test]
    fn pending_beyond_the_bound_answers_terminal_overflow() {
        let (tx, mut rx) = mpsc::channel::<Event>(FLEET_UPDATE_BUFFER);
        let overflowed = AtomicBool::new(false);
        let mut pending: Vec<Uuid> = (0..FLEET_UPDATE_BUFFER as u64)
            .map(|_| {
                let event = build_wake(Uuid::new_v4());
                tx.try_send(event).expect("relay has room");
                Uuid::new_v4()
            })
            .collect();
        // One wake over the bound crosses the line.
        let extra = Uuid::new_v4();
        tx.try_send(build_wake(extra)).expect("relay has room");
        let mut scan_armed = false;
        assert!(matches!(
            fleet_drain(None, &mut rx, &overflowed, &mut pending, &mut scan_armed),
            FleetDrain::Resync(sse::resync_reason::OVERFLOW)
        ));
    }

    fn test_row(id: Uuid, number: i32, updated_at: DateTime<Utc>, job_status: &str) -> BuildRow {
        BuildRow {
            id,
            workspace_id: Uuid::new_v4(),
            workspace_name: "gpu-lab".to_owned(),
            workspace_owner_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            template_version_id: Uuid::new_v4(),
            template_version_name: "v1".to_owned(),
            build_number: number,
            transition: Transition::Start.to_string(),
            reason: BuildReason::Initiator.to_string(),
            initiator_id: Uuid::new_v4(),
            daily_cost_credits: None,
            daily_cost_ms: None,
            deadline_at: None,
            max_deadline_at: None,
            created_at: updated_at,
            updated_at,
            job_id: Uuid::new_v4(),
            job_status: job_status.to_owned(),
            job_error: String::new(),
            job_error_code: String::new(),
            job_created_at: updated_at,
            job_started_at: None,
            job_completed_at: None,
            job_canceled_at: None,
            has_external_agent: false,
        }
    }

    #[test]
    fn watermark_moves_only_when_a_refetched_fact_moves() {
        let id = Uuid::new_v4();
        let t0 = Utc.with_ymd_and_hms(2026, 12, 23, 10, 0, 0).expect("t0");
        let first = FleetStamp::of(&test_row(id, 3, t0, "running"));
        // The same DB facts refetch to the same watermark (no re-emit).
        let same = FleetStamp::of(&test_row(id, 3, t0, "running"));
        assert_eq!(first, same);
        // Any displayed fact moving (job status, build number, row
        // touch) moves the watermark (the round emits again).
        let moved = FleetStamp::of(&test_row(id, 3, t0, "succeeded"));
        assert_ne!(first, moved);
        let bumped = FleetStamp::of(&test_row(id, 4, t0, "running"));
        assert_ne!(first, bumped);
        let touched = FleetStamp::of(&test_row(
            id,
            3,
            t0 + chrono::Duration::seconds(1),
            "running",
        ));
        assert_ne!(first, touched);
    }

    #[test]
    fn frame_cursor_is_the_build_id_as_the_resume_scheme_promises() {
        // The SSE `id:`/WS `id` is the build id string; `Last-Event-ID`
        // parses back into it exactly (the pump re-anchors from there).
        let id = Uuid::new_v4();
        let framed =
            sse::framed_event(id.to_string(), &serde_json::json!({"id": id})).expect("serializes");
        let rendered = format!("{framed:?}");
        assert!(rendered.contains(&id.to_string()));
        assert_eq!(id.to_string().parse::<Uuid>().expect("roundtrip"), id);
    }

    #[test]
    fn touch_origin_precedes_every_real_keyset_position() {
        // The scan is `WHERE (j.updated_at, b.id) > (cursor)`; the origin
        // must be strictly below anything the scan can return.
        let now = (Utc::now(), Uuid::now_v7());
        assert!(now > TOUCH_ORIGIN);
        assert!(TOUCH_ORIGIN.0 < now.0);
    }
}
