//! The mounted realtime streams (spec 21 sections 2.2/2.3), tying the
//! pubsub spine to real resources:
//!
//! | Route                                     | Transport | Resource                      |
//! |-------------------------------------------|-----------|-------------------------------|
//! | `GET /workspaces/{id}/events`             | SSE       | build/status events           |
//! | `GET /workspaces/{id}/events-ws`          | WebSocket | same events, WS twin          |
//! | `GET /notifications/stream`               | SSE       | inbox notification deliveries |
//! | `GET /notifications/stream-ws`            | WebSocket | same events, WS twin          |
//!
//! Cursor schemes (the exact-`Last-Event-ID` contract):
//!
//! - **Workspace events**: the cursor is the build id (`UUIDv7`,
//!   time-sortable). Event order matches build order, and a build's status
//!   updates re-emit under its own id, so resume replays the cursor build
//!   inclusive (its latest state) plus everything newer: at-least-once
//!   with client-side replace-by-id, never a skipped build.
//! - **Notifications**: the cursor is the `inbox_notifications` id
//!   (`UUIDv7`; id order is time order). Delivered rows never change ids, so
//!   resume replays strictly newer rows: exact delivery. A first connect
//!   without a cursor baselines at the newest existing id, so only new
//!   deliveries stream.
//!
//! Both streams follow the subscribe-before-query rule (spec 21 section
//! 2.2): the pubsub wake subscription is established before the initial
//! database read, so events landing during the read are caught by the
//! wake, not lost. Wakes are coalesced; a backup poll (spec 2.6)
//! guarantees liveness even if a `NOTIFY` is lost, and the `Dropped`
//! signal costs nothing extra because every wake re-derives state from the
//! database rather than trusting payload bytes (spec 2.1 rule 1).
//!
//! Wake topics (spec 21 section 2.1, conformed): each workspace stream
//! subscribes to the per-owner `workspace_owner:<owner_id>` channel (the
//! UI-watch topic; owner-scoping is the spec's answer to per-workspace
//! channel cardinality, section 1.2). Producers publish on that channel
//! plus the global `workspace_updates:all` dashboard channel (see
//! [`super::wake`]); every wake drives a per-workspace refetch, so the
//! payload carries no trustable state.
//!
//! The workspace pump's watermark tracks the newest build *and* the
//! workspace row itself. A change visible only in the workspace row
//! (dormancy, delete scheduling) cannot be expressed as a
//! [`libredev_types::workspaces::WorkspaceEvent`] without inventing a
//! build, which the contract forbids; the pump therefore ends the stream
//! with a terminal `event: resync` (reason `workspace-changed`) so the
//! client refetches and re-establishes in seconds instead of waiting for
//! the backup poll.

use std::future::Future;

use axum::extract::{Path, Request, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Row as _};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::authn::AuthContext;
use crate::builds::store::BuildRow;
use crate::builds::store::fetch_builds_for_workspace;
use crate::workspaces::require_workspace_access;
use crate::workspaces::store::fetch_workspace;
use crate::{ApiError, AppState};

use super::RealtimeHub;
use super::pubsub::{Subscription, handler};
use super::registry::{CloseSignal, StreamKind};
use super::sse::{self, SseStream, SseWriter};
use super::topic::Topic;
use super::ws::{self, Outbound};

/// Rows fetched per notification backfill pass (generous; a resume gap
/// that exceeds this loops until drained).
const INBOX_PAGE_LIMIT: i64 = 500;

/// Re-probe ladder after a no-op wake pass (see `workspace_event_pump`):
/// `publish_in_tx` fans the in-process wake out *before* the caller's
/// transaction commits, so the first refetch a wake triggers can read
/// pre-commit state. The ladder re-probes at escalating delays so a
/// committing transaction is caught no matter how long the commit takes
/// under load; the budget (7.75 s) stays under the backup poll, and a
/// rolled-back mutation costs only the ladder.
const POST_COMMIT_REPROBES: &[std::time::Duration] = &[
    std::time::Duration::from_millis(250),
    std::time::Duration::from_millis(1_000),
    std::time::Duration::from_millis(2_000),
    std::time::Duration::from_millis(4_500),
];

/// One event on the notification stream: the delivered inbox row as the
/// client needs it to update the unread badge and drawer. Lives here (not
/// in `libredev-types`) because it is the realtime projection of the row,
/// not the inbox API's [`libredev_types::notifications::InboxNotification`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationStreamEvent {
    pub id: Uuid,
    /// Notification kind (stored as `template_name`, spec 14).
    pub template_name: String,
    pub title: String,
    pub content: String,
    pub read_at: Option<DateTime<Utc>>,
    pub archived_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl NotificationStreamEvent {
    /// The stream cursor this event carries (SSE `id:`, WS frame `id`).
    #[must_use]
    pub fn cursor(&self) -> String {
        self.id.to_string()
    }
}

/// Inbox rows strictly after `after`, oldest-first: the notification
/// resume/backfill query. `after = Uuid::nil()` covers everything (all ids
/// are v7, which sort above nil). Soft-deleted rows appear with their
/// current state: they were live when the event fired, and clients
/// reconcile by `archived_at`/`read_at`.
async fn fetch_inbox_after(
    pool: &PgPool,
    user_id: Uuid,
    after: Uuid,
    limit: i64,
) -> Result<Vec<NotificationStreamEvent>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, template_name, title, content, read_at, archived_at, created_at
         FROM inbox_notifications
         WHERE user_id = $1 AND id > $2
         ORDER BY id ASC
         LIMIT $3",
    )
    .bind(user_id)
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| NotificationStreamEvent {
            id: row.get("id"),
            template_name: row.get("template_name"),
            title: row.get("title"),
            content: row.get("content"),
            read_at: row.get("read_at"),
            archived_at: row.get("archived_at"),
            created_at: row.get("created_at"),
        })
        .collect())
}

/// Newest existing inbox id (`None` on an empty inbox): the baseline cursor
/// for a first connect with no `Last-Event-ID`.
async fn fetch_inbox_head(pool: &PgPool, user_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT max(id) FROM inbox_notifications WHERE user_id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
}

/// The transport-neutral view of one stream, so each pump body is written
/// once and serves both SSE and its WebSocket twin. A `false` return means
/// "this stream is over, stop pumping".
trait Sink: Send + 'static {
    /// Emit one event under `cursor` (exact-resume contract: the client's
    /// resume cursor advances to it). `name` labels the WS envelope; SSE
    /// keeps the default `message` event name.
    fn send_event(
        &mut self,
        cursor: &str,
        name: &'static str,
        payload: &Value,
    ) -> impl Future<Output = bool> + Send;

    /// End the stream with the terminal `resync` frame (`reason` from
    /// [`super::sse::resync_reason`]): the client must refetch and
    /// re-establish. Used for the non-error case where the cursor-able
    /// contract cannot express a change the pump observed (workspace
    /// status without a build), and for backend-continuity failures.
    fn resync(&mut self, reason: &str) -> impl Future<Output = ()> + Send;

    /// Finish the stream because the server is draining. SSE emits the
    /// terminal `resync` frame before closing; for WS the socket task owns
    /// the close handshake, so this is only the pump's cue to stop.
    fn drain_close(&mut self) -> impl Future<Output = ()> + Send;
}

/// SSE side of [`Sink`].
struct SseSink {
    writer: SseWriter,
}

impl Sink for SseSink {
    async fn send_event(&mut self, cursor: &str, _name: &'static str, payload: &Value) -> bool {
        match sse::framed_event(cursor, payload) {
            Ok(event) => self.writer.send(event).await,
            Err(error) => {
                tracing::error!(%error, "realtime payload did not serialize; ending stream");
                self.writer
                    .resync_and_close(sse::resync_reason::BACKEND)
                    .await;
                false
            }
        }
    }

    async fn resync(&mut self, reason: &str) {
        self.writer.resync_and_close(reason).await;
    }

    async fn drain_close(&mut self) {
        self.writer
            .resync_and_close(sse::resync_reason::DRAIN)
            .await;
    }
}

/// WebSocket side of [`Sink`]. Overflow waits (bounded) for the socket
/// task to drain the terminal `resync` through; the socket task then
/// notices the full queue and closes the connection itself.
struct WsSink {
    outbound: mpsc::Sender<Outbound>,
    write_timeout: std::time::Duration,
}

impl Sink for WsSink {
    async fn send_event(&mut self, cursor: &str, name: &'static str, payload: &Value) -> bool {
        let frame = Outbound::Frame(ws::envelope(cursor, name, payload));
        match self.outbound.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                let resync = Outbound::Frame(ws::resync_envelope(sse::resync_reason::OVERFLOW));
                let outbound = self.outbound.clone();
                let sent = tokio::time::timeout(self.write_timeout, outbound.send(resync))
                    .await
                    .is_ok_and(|sent| sent.is_ok());
                if !sent {
                    tracing::debug!("realtime websocket overflow resync undeliverable");
                }
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    async fn resync(&mut self, reason: &str) {
        // Same overtake pattern as overflow above: wait (bounded) for the
        // socket task to make room, then the dropped sender ends the run.
        let resync = Outbound::Frame(ws::resync_envelope(reason));
        let outbound = self.outbound.clone();
        let sent = tokio::time::timeout(self.write_timeout, outbound.send(resync))
            .await
            .is_ok_and(|sent| sent.is_ok());
        if !sent {
            tracing::debug!("realtime websocket resync undeliverable");
        }
    }

    async fn drain_close(&mut self) {
        // The socket task sends the terminal resync and the 1001 close;
        // dropping our sender ends its select cleanly.
    }
}

/// Subscribe a wake relay: pubsub deliveries (including `Dropped`) push a
/// single `()` onto a shallow channel; the pump coalesces and re-queries.
/// Overflowing the relay drops wakes, which only delays a re-query by at
/// most one backup-poll tick (spec 21 section 2.6).
async fn subscribe_wakes(
    hub: &RealtimeHub,
    topic: &Topic,
    wake_tx: mpsc::Sender<()>,
) -> Result<Subscription, ApiError> {
    hub.pubsub()
        .subscribe(
            topic,
            handler(move |_event| {
                let wake_tx = wake_tx.clone();
                async move {
                    wake_tx.try_send(()).ok();
                }
            }),
        )
        .await
        .map_err(ApiError::from)
}

/// Shared select for both pumps: a wake or backup-poll tick triggers a
/// re-query (returns `true`); a close flag ends the stream (returns
/// `false`, after the sink's drain close). Once every wake subscription
/// is gone (hub shutdown) the wake leg sleeps and only the backup poll
/// drives queries.
async fn wait_for_query(
    wake_rx: &mut mpsc::Receiver<()>,
    wake_closed: &mut bool,
    backup_tick: &mut tokio::time::Interval,
    close: &mut CloseSignal,
    sink: &mut impl Sink,
) -> bool {
    loop {
        tokio::select! {
            biased;
            () = close.wait_closing() => {
                sink.drain_close().await;
                return false;
            }
            wake = wake_rx.recv(), if !*wake_closed => {
                match wake {
                    Some(()) => return true,
                    None => *wake_closed = true,
                }
            }
            _ = backup_tick.tick() => return true,
        }
    }
}

fn new_backup_tick(interval: std::time::Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.reset();
    tick
}

/// The pump's per-build watermark: `build_number`, the newest seen
/// `updated_at`, and the joined job status. Job status moves the derived
/// workspace status (`crate::workspaces::convert_workspace_status`)
/// without touching `workspace_builds.updated_at`, so it belongs in the
/// signature; in-place status updates of the latest build then re-emit
/// while unchanged builds never do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildStamp {
    number: i32,
    updated_at: DateTime<Utc>,
    job_status: String,
}

/// The pump's workspace-row watermark: the lifecycle columns a status
/// transition moves (dormancy stamping, delete scheduling) plus delete
/// visibility. This is the fix for the pump's former status-blindness: a
/// transition that touches only `workspaces` changes this signature even
/// though no build row moves. `updated_at` is deliberately excluded:
/// build-completion bookkeeping (deadline recalcs, touches) moves it
/// without any client-visible lifecycle change, and a stamp that moved
/// alongside an already-delivered build would force spurious terminal
/// resyncs on every resume that races one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceStamp {
    dormant_at: Option<DateTime<Utc>>,
    deleting_at: Option<DateTime<Utc>>,
    deleted: bool,
}

fn build_stamp(row: &BuildRow) -> BuildStamp {
    BuildStamp {
        number: row.build_number,
        updated_at: row.updated_at,
        job_status: row.job_status.clone(),
    }
}

/// Whether `row` is a build event the client has not seen: a newer build,
/// or an in-place transition of the newest build (later `updated_at` or a
/// job status move).
fn build_changed(seen: Option<&BuildStamp>, row: &BuildRow) -> bool {
    let current = build_stamp(row);
    match seen {
        None => true,
        Some(seen) => {
            current.number > seen.number
                || (current.number == seen.number
                    && (current.updated_at > seen.updated_at
                        || current.job_status != seen.job_status))
        }
    }
}

/// Whether the workspace lifecycle signature moved. An unseen baseline
/// (`None`, e.g. after a failed probe) is never "changed": the next
/// observation just baselines rather than forcing a resync.
fn workspace_changed(seen: Option<&WorkspaceStamp>, fresh: &WorkspaceStamp) -> bool {
    seen.is_some_and(|seen| seen != fresh)
}

/// Minimal lifecycle signature of the workspace row (no display joins):
/// the per-pass status probe. `Ok(None)` only for a hard-deleted row.
async fn fetch_workspace_stamp(
    pool: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceStamp>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT dormant_at, deleting_at, deleted_at IS NOT NULL AS deleted
         FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| WorkspaceStamp {
        dormant_at: row.get("dormant_at"),
        deleting_at: row.get("deleting_at"),
        deleted: row.get("deleted"),
    }))
}

/// Emit one build row as a workspace event. Returns `false` when the sink
/// closed and the pump must stop.
async fn emit_build(
    sink: &mut impl Sink,
    row: &BuildRow,
    watermark: &mut Option<BuildStamp>,
) -> bool {
    let Ok(payload) = serde_json::to_value(row.to_event()) else {
        tracing::error!("workspace event did not serialize");
        return true;
    };
    if !sink
        .send_event(&row.id.to_string(), "workspace", &payload)
        .await
    {
        return false;
    }
    *watermark = Some(build_stamp(row));
    true
}

/// The workspace events pump: initial replay (from the resume cursor,
/// inclusive of the cursor build), then wake-driven re-queries. The whole
/// build list is refetched per wake: build counts per workspace are small,
/// and a state-based re-query makes lost wakes and `Dropped` signals free
/// (there is nothing to miss in a wake payload). A workspace-row change
/// that produced no build event ends the stream with a terminal `resync`
/// (the event contract carries builds, not workspace state; module docs).
/// `workspace_stamp` is the caller-captured lifecycle baseline: handlers
/// probe it before answering, so a mutation that commits between the
/// response and the pump's first poll still reads as a change.
#[allow(clippy::too_many_arguments)] // pump wiring: pool, sink, wake plumbing
async fn workspace_event_pump(
    pool: PgPool,
    workspace_id: Uuid,
    mut sink: impl Sink,
    _subscription: Subscription,
    mut wake_rx: mpsc::Receiver<()>,
    mut close: CloseSignal,
    resume: Option<Uuid>,
    backup_poll: std::time::Duration,
    mut workspace_stamp: Option<WorkspaceStamp>,
) {
    let mut watermark: Option<BuildStamp> = None;
    // Initial replay, after subscribing and before any wake-driven pass
    // (spec 21 section 2.2).
    let rows = match fetch_builds_for_workspace(&pool, workspace_id).await {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(%error, %workspace_id, "workspace event backfill failed");
            // Without the initial state the stream cannot prove
            // continuity; the terminal resync tells the client to retry.
            sink.resync(sse::resync_reason::BACKEND).await;
            return;
        }
    };
    // Rows are newest-first; replay oldest-first. With a resume cursor,
    // start at the cursor build inclusive (current state re-emitted) so a
    // client that disconnected mid-update never misses it; a cursor the
    // workspace no longer has (or never had) replays everything, which is
    // a safe superset under replace-by-id.
    let min_number: Option<i32> = resume.and_then(|cursor| {
        rows.iter()
            .find(|row| row.id == cursor)
            .map(|row| row.build_number)
    });
    for row in rows.iter().rev() {
        if min_number.is_some_and(|number| row.build_number < number) {
            continue;
        }
        if !emit_build(&mut sink, row, &mut watermark).await {
            return;
        }
    }
    let mut wake_closed = false;
    let mut backup_tick = new_backup_tick(backup_poll);
    loop {
        if !wait_for_query(
            &mut wake_rx,
            &mut wake_closed,
            &mut backup_tick,
            &mut close,
            &mut sink,
        )
        .await
        {
            return;
        }
        // Coalesced re-query: keep scanning while wakes pile up behind us.
        // A pass that reports nothing re-probes on the post-commit ladder
        // (`wake`'s ordering caveat: the in-process fanout fires *before*
        // the producing transaction commits, so the first refetch can
        // read pre-commit state). After the ladder is spent the pump
        // waits on wakes and the backup poll again.
        let mut reprobe_ladder = POST_COMMIT_REPROBES.iter();
        loop {
            let rows = match fetch_builds_for_workspace(&pool, workspace_id).await {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(%error, %workspace_id, "workspace event re-query failed");
                    break;
                }
            };
            let mut emitted = false;
            for row in rows.iter().rev() {
                if build_changed(watermark.as_ref(), row) {
                    if !emit_build(&mut sink, row, &mut watermark).await {
                        return;
                    }
                    emitted = true;
                }
            }
            let nothing_to_report = match fetch_workspace_stamp(&pool, workspace_id).await {
                Ok(Some(stamp)) => {
                    let changed = workspace_changed(workspace_stamp.as_ref(), &stamp);
                    workspace_stamp = Some(stamp.clone());
                    if stamp.deleted {
                        // The watched resource is gone; connect-time RBAC
                        // would 404 the next stream, so end this one.
                        sink.resync(sse::resync_reason::WORKSPACE_CHANGED).await;
                        return;
                    }
                    if changed && !emitted {
                        // Status-only change with no build to emit: the
                        // build-id cursor contract cannot carry it, so the
                        // honest signal is a terminal resync (the client
                        // refetches in seconds, not at the next poll).
                        sink.resync(sse::resync_reason::WORKSPACE_CHANGED).await;
                        return;
                    }
                    !emitted && !changed
                }
                Ok(None) => {
                    sink.resync(sse::resync_reason::WORKSPACE_CHANGED).await;
                    return;
                }
                Err(error) => {
                    tracing::warn!(%error, %workspace_id, "workspace state probe failed");
                    true
                }
            };
            if wake_rx.try_recv().is_ok() {
                continue;
            }
            if !nothing_to_report {
                break;
            }
            // Nothing moved, but a pre-commit wake means the mutation may
            // still be in flight: re-probe down the ladder. A rolled-back
            // mutation costs only the ladder; a durable backend that
            // delivers post-commit never lands here. A wake landing during
            // a ladder sleep announces a new mutation, so it re-arms the
            // ladder and re-probes immediately instead of waiting it out.
            match reprobe_ladder.next() {
                Some(&delay) => {
                    tokio::select! {
                        biased;
                        () = close.wait_closing() => {
                            sink.drain_close().await;
                            return;
                        }
                        wake = wake_rx.recv(), if !wake_closed => {
                            if wake.is_none() {
                                wake_closed = true;
                            }
                            reprobe_ladder = POST_COMMIT_REPROBES.iter();
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                }
                None => break,
            }
        }
    }
}

/// The notifications pump: baseline (or exact resume from the cursor),
/// then wake-driven backfill of rows with newer ids. Delivery is ordered
/// and at-least-once; the cursor advances only after a successful send, so
/// a reconnect resumes exactly where the client's view stopped.
#[allow(clippy::too_many_arguments)] // pump wiring: pool, sink, wake plumbing
async fn notification_pump(
    pool: PgPool,
    user_id: Uuid,
    mut sink: impl Sink,
    _subscription: Subscription,
    mut wake_rx: mpsc::Receiver<()>,
    mut close: CloseSignal,
    resume: Option<Uuid>,
    backup_poll: std::time::Duration,
    // First-connect baseline captured by the handler before it answered,
    // so a delivery that lands between the response and the pump's first
    // poll is delivered, not absorbed into the baseline.
    baseline: Option<Uuid>,
) {
    // Resume from the client's cursor; a first connect starts at the
    // handler-captured newest row so only new deliveries stream. A
    // baseline of `None` (empty inbox) means "everything is new" via the
    // nil sentinel.
    let mut cursor = match resume {
        Some(cursor) => cursor,
        None => baseline.unwrap_or(Uuid::nil()),
    };
    let mut wake_closed = false;
    let mut backup_tick = new_backup_tick(backup_poll);
    loop {
        if !wait_for_query(
            &mut wake_rx,
            &mut wake_closed,
            &mut backup_tick,
            &mut close,
            &mut sink,
        )
        .await
        {
            return;
        }
        loop {
            let rows = match fetch_inbox_after(&pool, user_id, cursor, INBOX_PAGE_LIMIT).await {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(%error, %user_id, "notification re-query failed");
                    break;
                }
            };
            if rows.is_empty() {
                break;
            }
            let drained = i64::try_from(rows.len()).unwrap_or(i64::MAX) < INBOX_PAGE_LIMIT;
            for event in &rows {
                let Ok(payload) = serde_json::to_value(event) else {
                    tracing::error!("notification event did not serialize");
                    continue;
                };
                if !sink
                    .send_event(&event.cursor(), "notification", &payload)
                    .await
                {
                    return;
                }
                cursor = event.id;
            }
            if drained || wake_rx.try_recv().is_err() {
                break;
            }
        }
    }
}

/// The database is a hard prerequisite for these streams; report the same
/// honest 503 as the health surfaces.
fn no_pool() -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(
        "Database is not reachable.",
    ))
}

/// `GET /workspaces/{workspaceId}/events`: build/status events for one
/// workspace, `Last-Event-ID` resumable (module docs carry the cursor
/// scheme). RBAC mirrors `GET /workspaces/{id}`: owner, org member, or
/// platform owner; anything else is a 404.
pub async fn workspace_events_sse(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthContext,
    Path(workspace_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let pool = state.db.clone().ok_or_else(no_pool)?;
    let row = fetch_workspace(&pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    require_workspace_access(&pool, &auth, &row).await?;
    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, auth.user.id)
    else {
        return Ok(ws::capacity_response("SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    let (wake_tx, wake_rx) = mpsc::channel(options.wake_relay_capacity.max(4));
    // Subscribe before the initial query (spec 21 section 2.2 ordering).
    // Producers publish workspace wakes on the owner channel (spec 21
    // section 2.1); the workspace's owner is fixed for the stream's life.
    let subscription = subscribe_wakes(
        &state.realtime,
        &Topic::workspace_owner(row.owner_id),
        wake_tx,
    )
    .await?;
    // Lifecycle baseline captured before the response goes out (and so
    // before the pump task is even polled): a mutation that commits
    // between the client seeing 200 and the pump's first poll must still
    // read as a change, not be swallowed into the baseline.
    let workspace_stamp = fetch_workspace_stamp(&pool, workspace_id)
        .await
        .ok()
        .flatten();
    let resume = sse::last_event_id(&headers).and_then(|value| value.parse().ok());
    let SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        // The permit lives exactly as long as the pump task (the stream).
        let _permit = permit;
        workspace_event_pump(
            pool,
            workspace_id,
            SseSink { writer },
            subscription,
            wake_rx,
            close,
            resume,
            options.backup_poll_interval,
            workspace_stamp,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

/// `GET /notifications/stream`: the caller's own inbox deliveries
/// (unread-badge scale: one wake per row, state refetched from the
/// database). Always self-scoped; no authorization beyond the session.
pub async fn notifications_stream_sse(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: AuthContext,
) -> Result<Response, ApiError> {
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let pool = state.db.clone().ok_or_else(no_pool)?;
    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, auth.user.id)
    else {
        return Ok(ws::capacity_response("SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    let (wake_tx, wake_rx) = mpsc::channel(options.wake_relay_capacity.max(4));
    let subscription =
        subscribe_wakes(&state.realtime, &Topic::notification(auth.user.id), wake_tx).await?;
    let resume = sse::last_event_id(&headers).and_then(|value| value.parse().ok());
    // First-connect baseline captured before the response goes out; see
    // the pump's contract.
    let baseline = match resume {
        Some(_) => None,
        None => fetch_inbox_head(&pool, auth.user.id).await.ok().flatten(),
    };
    let SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        // The permit lives exactly as long as the pump task (the stream).
        let _permit = permit;
        notification_pump(
            pool,
            auth.user.id,
            SseSink { writer },
            subscription,
            wake_rx,
            close,
            resume,
            options.backup_poll_interval,
            baseline,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

// A response-shaped gate rejection cannot flow through `ApiError`
// (`Retry-After` would be lost), so the SSE handlers answer caps and drain
// with the shared 503 responses directly.

/// `GET /workspaces/{workspaceId}/events-ws`: the WebSocket twin. Every
/// guard (drain, Origin, session, RBAC, cap) answers with plain HTTP
/// before the 101; the resume cursor rides `?lastEventId=`.
pub async fn workspace_events_ws(
    State(state): State<AppState>,
    Path(workspace_id): Path<Uuid>,
    request: Request,
) -> Response {
    match workspace_events_ws_inner(state, workspace_id, request).await {
        Ok(response) | Err(response) => response,
    }
}

async fn workspace_events_ws_inner(
    state: AppState,
    workspace_id: Uuid,
    request: Request,
) -> Result<Response, Response> {
    let mut parts = ws::split_request(request);
    let auth = ws::guard_upgrade(&state, &mut parts).await?;
    let pool = state.db.clone().ok_or_else(ws::no_pool_response)?;
    let row = fetch_workspace(&pool, workspace_id)
        .await
        .map_err(|error| ApiError::from(error).into_response())?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()).into_response())?;
    require_workspace_access(&pool, &auth, &row)
        .await
        .map_err(|error| ApiError::from(error).into_response())?;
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
    let (wake_tx, wake_rx) = mpsc::channel(options.wake_relay_capacity.max(4));
    // Owner channel per spec 21 section 2.1 (see the SSE handler above).
    let subscription = subscribe_wakes(
        &state.realtime,
        &Topic::workspace_owner(row.owner_id),
        wake_tx,
    )
    .await
    .map_err(axum::response::IntoResponse::into_response)?;
    // Lifecycle baseline before the upgrade completes; see the SSE twin.
    let workspace_stamp = fetch_workspace_stamp(&pool, workspace_id)
        .await
        .ok()
        .flatten();
    let pump = tokio::spawn(workspace_event_pump(
        pool,
        workspace_id,
        WsSink {
            outbound,
            write_timeout: options.write_timeout,
        },
        subscription,
        wake_rx,
        close.clone(),
        resume,
        options.backup_poll_interval,
        workspace_stamp,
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

/// `GET /notifications/stream-ws`: the WebSocket twin of the notification
/// stream (same guards minus RBAC: always self-scoped).
pub async fn notifications_stream_ws(State(state): State<AppState>, request: Request) -> Response {
    match notifications_stream_ws_inner(state, request).await {
        Ok(response) | Err(response) => response,
    }
}

async fn notifications_stream_ws_inner(
    state: AppState,
    request: Request,
) -> Result<Response, Response> {
    let mut parts = ws::split_request(request);
    let auth = ws::guard_upgrade(&state, &mut parts).await?;
    let pool = state.db.clone().ok_or_else(ws::no_pool_response)?;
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
    let (wake_tx, wake_rx) = mpsc::channel(options.wake_relay_capacity.max(4));
    let subscription =
        subscribe_wakes(&state.realtime, &Topic::notification(auth.user.id), wake_tx)
            .await
            .map_err(axum::response::IntoResponse::into_response)?;
    // First-connect baseline before the upgrade completes; see the SSE twin.
    let baseline = match resume {
        Some(_) => None,
        None => fetch_inbox_head(&pool, auth.user.id).await.ok().flatten(),
    };
    let pump = tokio::spawn(notification_pump(
        pool,
        auth.user.id,
        WsSink {
            outbound,
            write_timeout: options.write_timeout,
        },
        subscription,
        wake_rx,
        close.clone(),
        resume,
        options.backup_poll_interval,
        baseline,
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

    #[test]
    fn notification_cursor_is_the_row_id() {
        let event = NotificationStreamEvent {
            id: Uuid::now_v7(),
            template_name: "build_completed".to_owned(),
            title: "t".to_owned(),
            content: "c".to_owned(),
            read_at: None,
            archived_at: None,
            created_at: Utc::now(),
        };
        assert_eq!(event.cursor(), event.id.to_string());
    }

    fn build_row(number: i32, updated_at: DateTime<Utc>, job_status: &str) -> BuildRow {
        BuildRow {
            id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            workspace_name: "ws".to_owned(),
            workspace_owner_id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            template_version_id: Uuid::now_v7(),
            template_version_name: "v1".to_owned(),
            build_number: number,
            transition: "start".to_owned(),
            reason: "initiator".to_owned(),
            initiator_id: Uuid::now_v7(),
            daily_cost_ms: 0,
            deadline_at: None,
            max_deadline_at: None,
            created_at: updated_at,
            updated_at,
            job_id: Uuid::now_v7(),
            job_status: job_status.to_owned(),
            job_error: String::new(),
            job_error_code: String::new(),
            job_created_at: updated_at,
            job_started_at: None,
            job_completed_at: None,
            job_canceled_at: None,
        }
    }

    #[test]
    fn build_changed_detects_new_and_in_place_transitions() {
        let base = Utc::now();
        let later = base + chrono::Duration::seconds(1);
        let running = build_row(3, base, "running");

        // Nothing seen yet: everything is an event.
        assert!(build_changed(None, &running));
        // Same row, same stamp: no event (the wake was a no-op or a
        // coalesced duplicate).
        let seen = build_stamp(&running);
        assert!(!build_changed(Some(&seen), &running));
        // In-place `updated_at` bump (terminal projection on the row).
        assert!(build_changed(Some(&seen), &build_row(3, later, "running")));
        // Job status moved without the build row timestamp (the exact
        // gap that made the old pump job-status blind).
        assert!(build_changed(Some(&seen), &build_row(3, base, "succeeded")));
        // A newer build number is an event even with an older timestamp.
        assert!(build_changed(Some(&seen), &build_row(4, base, "queued")));
        // Older rows (replay supersets) never re-fire.
        assert!(!build_changed(Some(&seen), &build_row(2, base, "failed")));
    }

    #[test]
    fn workspace_changed_detects_lifecycle_moves() {
        let now = Utc::now();
        let baseline = WorkspaceStamp {
            dormant_at: None,
            deleting_at: None,
            deleted: false,
        };
        // Unseen baseline just baselines (no spurious resync after a
        // failed probe).
        assert!(!workspace_changed(None, &baseline));
        assert!(!workspace_changed(Some(&baseline), &baseline.clone()));
        // Dormancy transition (the scheduler runner's marker).
        let dormant = WorkspaceStamp {
            dormant_at: Some(now),
            ..baseline.clone()
        };
        assert!(workspace_changed(Some(&baseline), &dormant));
        // Started clears dormancy; delete scheduling moves `deleting_at`;
        // soft delete flips visibility.
        let deleted = WorkspaceStamp {
            dormant_at: None,
            deleting_at: Some(now),
            deleted: true,
        };
        assert!(workspace_changed(Some(&baseline), &deleted));
    }
}
