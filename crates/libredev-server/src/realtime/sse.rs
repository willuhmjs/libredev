//! Server-sent event conventions (spec 21 section 2.2).
//!
//! Contract shared by every `text/event-stream` route:
//!
//! - Headers: `Cache-Control: no-cache, no-transform` and
//!   `X-Accel-Buffering: no` (nginx must not buffer; buffering turns a
//!   heartbeat stream into a stalled one).
//! - A comment heartbeat every [`super::HEARTBEAT_INTERVAL`] keeps proxies
//!   from closing idle streams and lets the server notice dead sockets.
//! - Every data event carries an `id:` cursor. On reconnect the client
//!   sends `Last-Event-ID` (header or `EventSource` resume); the handler
//!   replays from that cursor **exactly** (each stream's cursor scheme is
//!   documented in [`super::stream`]).
//! - Overflow of the bounded writer queue is unrecoverable for that
//!   connection: the stream emits the terminal `event: resync` frame and
//!   closes (spec 2.1 rule 2: bounded queues never block publishers; the
//!   consumer full-resyncs instead of lagging forever). The same terminal
//!   frame ends streams on drain.
//! - `retry: 3000` asks reconnecting clients to wait three seconds.

use std::convert::Infallible;

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::{
    IntoResponse,
    sse::{Event, KeepAlive, Sse},
};
use futures_util::{StreamExt, stream};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::RETRY_AFTER_SECS;

/// SSE reconnect hint emitted once at stream open (`retry:` field).
const RETRY_MS: u64 = 3000;

/// Terminal event name every client must handle: this stream will not
/// resume; re-query the resource and open a fresh stream.
pub const RESYNC_EVENT: &str = "resync";

/// Reasons the server sends a terminal `resync` (clients may log them;
/// behaviour is identical).
pub mod resync_reason {
    /// The bounded writer queue overflowed: the client is too slow.
    pub const OVERFLOW: &str = "stream-overflow";
    /// The server is draining for shutdown.
    pub const DRAIN: &str = "connection-drain";
    /// The pubsub backend reset and the stream cannot prove continuity.
    pub const BACKEND: &str = "listener-reset";
    /// The watched resource changed in a way the cursor-able event
    /// contract cannot express (a workspace status change with no build
    /// to emit; see `stream::workspace_event_pump`). Behaviour is
    /// identical to the other reasons: refetch, then re-establish.
    pub const WORKSPACE_CHANGED: &str = "workspace-changed";
}

/// The terminal `resync` frame: `data` carries the reason plus a
/// `retry_after` hint matching this module's 503 shape, so a client that
/// treats the close as an error still paces itself.
pub fn resync_frame(reason: &str) -> Event {
    Event::default()
        .event(RESYNC_EVENT)
        .json_data(serde_json::json!({
            "reason": reason,
            "retry_after": RETRY_AFTER_SECS,
        }))
        .unwrap_or_else(|error| unreachable!("static resync payload serializes: {error}"))
}

/// One data event with its cursor as the SSE `id:` field (the exact-resume
/// contract). The JSON body is the same DTO the WebSocket twin sends.
///
/// # Errors
///
/// Returns the serialization error for non-serializable payloads (DTOs
/// always serialize).
pub fn framed_event(
    cursor: impl Into<String>,
    data: &impl serde::Serialize,
) -> Result<Event, axum::Error> {
    Event::default().id(cursor.into()).json_data(data)
}

/// The `Last-Event-ID` request header (raw cursor; each stream validates it
/// and falls back to a full replay when unparseable).
#[must_use]
pub fn last_event_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("Last-Event-ID")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 255)
}

/// The `lastEventId` query parameter: the WebSocket twin (and any client
/// that cannot set headers) resumes through it.
#[must_use]
pub fn last_event_id_query(query: Option<&str>) -> Option<String> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "lastEventId")
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty() && value.len() <= 255)
}

/// One stream's writer/response pair. Created together so the bounded
/// channel exists exactly once: the handler answers with `into_response`,
/// the pump task pumps through `writer`.
pub(crate) struct SseStream {
    pub(crate) writer: SseWriter,
    pub(crate) rx: mpsc::Receiver<Event>,
}

impl SseStream {
    /// Create the bounded writer pair (`capacity` comes from
    /// [`super::RealtimeOptions::sse_writer_capacity`]). The pump task
    /// watches the drain close flag itself; the writer needs no signal.
    pub(crate) fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(4));
        Self {
            writer: SseWriter { tx, closed: false },
            rx,
        }
    }
}

/// Build the SSE response from the pump's channel: headers, the `retry:`
/// preamble, and the heartbeat. Split from [`SseStream`] so handlers can
/// move the writer into the pump task first.
pub(crate) fn response_from(
    rx: mpsc::Receiver<Event>,
    heartbeat: std::time::Duration,
) -> axum::response::Response {
    let preamble = stream::iter(vec![Ok::<_, Infallible>(
        Event::default().retry(std::time::Duration::from_millis(RETRY_MS)),
    )]);
    let events = ReceiverStream::new(rx).map(Ok::<_, Infallible>);
    let sse = Sse::new(preamble.chain(events))
        .keep_alive(KeepAlive::new().interval(heartbeat).text("ping"));
    let mut response = sse.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    // nginx (and friends) must not buffer: buffering delays every event
    // until a buffer fills, breaking both liveness and backpressure.
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

/// The sending half of one SSE stream, owned by the pump task.
///
/// [`SseWriter::send`] never blocks (spec 21 section 2.1 rule 2): the queue
/// is bounded, and overflow turns into the terminal `resync` frame followed
/// by channel close. After that every call fails, which is the pump's cue
/// to stop.
pub struct SseWriter {
    tx: mpsc::Sender<Event>,
    closed: bool,
}

impl SseWriter {
    /// Push one event without ever blocking. `true` means queued; `false`
    /// means the stream ended (client gone, this call overflowed, or a
    /// close flag fired). The pump must stop on `false`.
    pub(crate) async fn send(&mut self, event: Event) -> bool {
        self.deliver(event).await
    }

    /// Resolve when the response receiver has gone away. Stream pumps can
    /// select on this alongside wakes so an idle disconnected client does not
    /// leave its subscription and permit behind until the next data event.
    pub(crate) async fn wait_disconnected(&self) {
        self.tx.closed().await;
    }

    /// Emit the terminal `resync` and end the stream.
    pub(crate) async fn resync_and_close(&mut self, reason: &str) {
        if self.closed {
            return;
        }
        self.closed = true;
        // The terminal frame rides the queue the client is draining: on
        // the overflow path the queue is full, so wait (bounded by the
        // write budget) for the consumer to free a slot. A consumer
        // wedged past the budget loses the frame, not the contract:
        // stream end alone also tells the client to re-query and
        // reconnect.
        let frame = resync_frame(reason);
        let tx = self.tx.clone();
        let sent = tokio::time::timeout(super::WRITE_TIMEOUT, tx.send(frame))
            .await
            .is_ok_and(|sent| sent.is_ok());
        if !sent {
            tracing::debug!("realtime sse terminal resync undeliverable; closing anyway");
        }
        self.disconnect();
    }

    async fn deliver(&mut self, event: Event) -> bool {
        if self.closed {
            return false;
        }
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Overflow is terminal: dropping the newest event would
                // pretend continuity the stream no longer has (spec 2.1).
                self.resync_and_close(resync_reason::OVERFLOW).await;
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.closed = true;
                false
            }
        }
    }

    fn disconnect(&mut self) {
        // Swapping in a dead sender ends the response stream. The
        // CloseSignal stays so the pump can still observe drain flags.
        let (tx, _rx) = mpsc::channel(1);
        let _ = std::mem::replace(&mut self.tx, tx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// axum's `Event` exposes no field getters, so frame assertions read
    /// its `Debug` rendering; the wire bytes are asserted end-to-end in
    /// `tests/realtime_ha.rs`.
    fn debug_of(event: &Event) -> String {
        format!("{event:?}")
    }

    #[tokio::test]
    async fn overflow_is_terminal_and_emits_resync() {
        let SseStream { writer, mut rx } = SseStream::new(4);
        let mut writer = writer;
        for i in 0..4 {
            let event = Event::default().id(i.to_string()).data("x");
            assert!(writer.send(event).await, "queue has room");
        }
        // Consume from here on: the terminal frame must overtake the
        // full queue, not be swallowed by the overflow.
        let frames = tokio::spawn(async move {
            let mut names = Vec::new();
            while let Some(event) = rx.recv().await {
                names.push(debug_of(&event));
            }
            names
        });
        assert!(
            !writer.send(Event::default().data("overflow")).await,
            "the fifth send overflows and ends the stream"
        );
        assert!(writer.closed, "overflow must end the stream");
        let frames = frames.await.expect("drain task");
        assert_eq!(frames.len(), 5, "four queued frames plus the resync");
        assert!(frames[4].contains("resync"), "final frame is the resync");
    }

    #[tokio::test]
    async fn explicit_close_sends_resync_once() {
        let SseStream { writer, mut rx } = SseStream::new(8);
        let mut writer = writer;
        writer.resync_and_close(resync_reason::DRAIN).await;
        assert!(writer.closed);
        assert!(!writer.send(Event::default().data("x")).await);
        let mut last = String::new();
        while let Some(event) = rx.recv().await {
            last = debug_of(&event);
        }
        assert!(last.contains("resync"));
        assert!(last.contains(resync_reason::DRAIN));
    }

    #[test]
    fn resume_cursors_parse_from_header_and_query() {
        let mut headers = HeaderMap::new();
        headers.insert("Last-Event-ID", "0193abc".parse().expect("header"));
        assert_eq!(last_event_id(&headers), Some("0193abc"));
        assert_eq!(last_event_id(&HeaderMap::new()), None);
        assert_eq!(
            last_event_id_query(Some("workspaceId=x&lastEventId=0193abc")),
            Some("0193abc".to_owned())
        );
        assert_eq!(last_event_id_query(Some("lastEventId=")), None);
        assert_eq!(last_event_id_query(None), None);
    }

    #[test]
    fn framed_event_carries_cursor_as_id() {
        let event = framed_event("cur-1", &serde_json::json!({"a": 1})).expect("frames");
        assert!(debug_of(&event).contains("cur-1"));
    }
}
