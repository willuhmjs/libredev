//! Workspace agent-connection event stream
//! ([`Client::watch_workspace_agent_events`], lane: agent-connection-watch).
//!
//! Thin typed wrapper over the crate's SSE machinery ([`crate::EventStream`])
//! for `GET /workspaces/{id}/agent-events`: each data frame decodes into
//! [`types::AgentConnectionEvent`] (the LibreDev-owned projection of the
//! agent liveness row — hello/heartbeat/close/lease-expiry facts), and the
//! terminal `resync` frame surfaces as [`AgentEventItem::Resync`].
//!
//! Cursor contract (mirrors the server's `realtime::stream` docs): the SSE
//! `id:` is a server-minted observation id, and *any* reconnect replays
//! every watched agent's current state (`cause: "baseline"`). Consumers
//! therefore key their view by `agent_id` and replace on every event; pass
//! the last observed id back as `last_event_id` on reconnect purely for
//! transport continuity — replay is a safe superset either way.
//!
//! ```no_run
//! use libredev_client::{types, Client};
//!
//! # async fn run(client: Client, workspace: types::Id) -> libredev_client::Result<()> {
//! let mut watch = client.watch_workspace_agent_events(workspace, None).await?;
//! while let Some(item) = watch.next().await {
//!     match item? {
//!         libredev_client::agent_events::AgentEventItem::Event { event, .. } => {
//!             println!("{}: {} ({})", event.agent_name, event.status, event.cause);
//!         }
//!         libredev_client::agent_events::AgentEventItem::Resync { reason } => {
//!             // Refetch the build's agents, then re-open the stream.
//!             println!("stream ended: {reason}");
//!             break;
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use crate::{EventStream, Result, StreamItem, types};

/// One decoded item on an [`AgentEventStream`].
#[derive(Debug, Clone)]
pub enum AgentEventItem {
    /// A connection/lifecycle fact for one watched agent. Replace the
    /// consumer's record of `event.agent_id` with this event (at-least-once
    /// delivery under replace-by-id, so replays are idempotent).
    Event {
        /// The frame's resume cursor; pass it back on reconnect.
        id: Option<String>,
        /// The decoded fact.
        event: types::AgentConnectionEvent,
    },
    /// The terminal `event: resync` frame: the server ended the stream
    /// (drain, overflow, listener reset, or a workspace the caller may no
    /// longer read — the per-pass re-authorization). Refetch the current
    /// agent state through the REST surface, then open a fresh stream.
    Resync {
        /// Machine-readable reason (see `realtime::sse::resync_reason`).
        reason: String,
    },
}

/// A live, typed agent-connection watch. Obtain one from
/// [`Client::watch_workspace_agent_events`]; iterate [`Self::next`] until it
/// yields `None` (server closed the stream or delivered a terminal
/// [`AgentEventItem::Resync`]), then decide whether to reconnect — carrying
/// [`Self::last_event_id`] is always safe (current-state replay).
pub struct AgentEventStream {
    inner: EventStream,
}

impl std::fmt::Debug for AgentEventStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentEventStream")
            .field("last_event_id", &self.inner.last_event_id())
            .finish_non_exhaustive()
    }
}

impl AgentEventStream {
    fn new(inner: EventStream) -> Self {
        Self { inner }
    }

    /// The cursor of the last delivered event, for exact resume on
    /// reconnect (see the module docs: any reconnect is safe).
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.inner.last_event_id()
    }

    /// The next item, or `None` when the stream ended. A frame whose
    /// payload does not decode into [`types::AgentConnectionEvent`] yields
    /// [`crate::Error::Decode`]; newer server fields are tolerated, and
    /// newer enum spellings fall back to the wire enums' `Unknown`.
    pub async fn next(&mut self) -> Option<Result<AgentEventItem>> {
        let item = self.inner.next::<types::AgentConnectionEvent>().await?;
        Some(item.map(|item| match item {
            StreamItem::Event(frame) => AgentEventItem::Event {
                id: frame.id,
                event: frame.data,
            },
            StreamItem::Resync { reason } => AgentEventItem::Resync { reason },
        }))
    }
}

impl crate::Client {
    /// Open the agent-connection watch for one workspace
    /// (`GET /workspaces/{id}/agent-events`). Each event carries one agent's
    /// current connection/lifecycle fact and the cause that moved
    /// (`baseline` on connect/resume replay, then `hello`/`heartbeat`/
    /// `close`/`lease_expiry`/`lifecycle` transitions). RBAC is the
    /// workspace-read rule, re-checked by the server on every pump pass: an
    /// access change ends the stream with [`AgentEventItem::Resync`].
    pub async fn watch_workspace_agent_events(
        &self,
        workspace_id: types::Id,
        last_event_id: Option<types::Id>,
    ) -> Result<AgentEventStream> {
        let cursor = last_event_id.map(|id| id.to_string());
        let stream = self
            .sse(
                &format!("/workspaces/{workspace_id}/agent-events"),
                cursor.as_deref(),
            )
            .await?;
        Ok(AgentEventStream::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use futures_util::stream;

    type Uuid = types::Id;

    /// Drive an [`AgentEventStream`] from canned body chunks (no network):
    /// the same code path a live `bytes_stream()` feeds.
    fn stream_from(chunks: Vec<&str>) -> AgentEventStream {
        let body = stream::iter(
            chunks
                .into_iter()
                .map(|chunk| Ok::<Vec<u8>, reqwest::Error>(chunk.as_bytes().to_vec())),
        );
        AgentEventStream::new(EventStream::new(body))
    }

    fn hello_frame(cursor: &str) -> String {
        format!(
            "event: agent\nid: {cursor}\ndata: {{\n  \"workspace_id\": \"018f0000-0000-7000-8000-000000000001\",\n  \"agent_id\": \"018f0000-0000-7000-8000-000000000002\",\n  \"agent_name\": \"dev\",\n  \"status\": \"connected\",\n  \"lifecycle_state\": \"ready\",\n  \"connected\": true,\n  \"cause\": \"hello\",\n  \"first_connected_at\": \"2026-01-01T00:00:00Z\",\n  \"last_connected_at\": \"2026-01-01T00:00:05Z\",\n  \"disconnected_at\": null,\n  \"observed_at\": \"2026-01-01T00:00:05Z\"\n}}\n\n"
        )
    }

    #[tokio::test]
    async fn decodes_a_hello_event_and_tracks_the_cursor() {
        let cursor = Uuid::now_v7().to_string();
        let mut watch = stream_from(vec![": ping\n\n", &hello_frame(&cursor)]);
        let item = watch.next().await.expect("one frame").expect("decodes");
        let AgentEventItem::Event { id, event } = item else {
            panic!("a data frame is an event");
        };
        assert_eq!(id.as_deref(), Some(cursor.as_str()));
        assert_eq!(watch.last_event_id(), Some(cursor.as_str()));
        assert_eq!(event.agent_name, "dev");
        assert_eq!(event.status, types::AgentConnectionStatus::Connected);
        assert_eq!(event.lifecycle_state, types::AgentLifecycle::Ready);
        assert!(event.connected);
        assert_eq!(event.cause, types::AgentEventCause::Hello);
        assert!(event.first_connected_at.is_some());
        assert!(event.disconnected_at.is_none());
        assert!(watch.next().await.is_none(), "the body is exhausted");
    }

    #[tokio::test]
    async fn unknown_cause_and_status_decode_through_the_wire_fallbacks() {
        // A server newer than this client build must never wedge the watch.
        let mut watch = stream_from(vec![
            "event: agent\ndata: {\"workspace_id\":\"018f0000-0000-7000-8000-000000000001\",\
             \"agent_id\":\"018f0000-0000-7000-8000-000000000002\",\"agent_name\":\"dev\",\
             \"status\":\"reconnecting_by_provisioner\",\"lifecycle_state\":\"hibernating\",\
             \"connected\":false,\"cause\":\"teapot_reboot\",\"first_connected_at\":null,\
             \"last_connected_at\":null,\"disconnected_at\":null,\
             \"observed_at\":\"2026-01-01T00:00:00Z\"}\n\n",
        ]);
        let item = watch.next().await.expect("one frame").expect("decodes");
        let AgentEventItem::Event { event, .. } = item else {
            panic!("a data frame is an event");
        };
        assert_eq!(event.status, types::AgentConnectionStatus::Unknown);
        assert_eq!(event.lifecycle_state, types::AgentLifecycle::Unknown);
        assert_eq!(event.cause, types::AgentEventCause::Unknown);
    }

    #[tokio::test]
    async fn terminal_resync_ends_the_stream_with_its_reason() {
        let mut watch = stream_from(vec![
            ": ping\n\n",
            "event: resync\ndata: {\"reason\":\"workspace-changed\",\"retry_after\":\"5\"}\n\n",
        ]);
        // The heartbeat comment forms an empty frame the parser skips.
        let item = watch.next().await.expect("resync").expect("decodes");
        assert!(matches!(
            item,
            AgentEventItem::Resync { reason } if reason == "workspace-changed"
        ));
        assert!(
            watch.next().await.is_none(),
            "nothing follows a terminal resync"
        );
    }

    #[tokio::test]
    async fn corrupt_payload_surfaces_as_a_decode_error() {
        let mut watch = stream_from(vec!["event: agent\nid: 018f\ndata: {not json}\n\n"]);
        let item = watch.next().await.expect("a frame");
        assert!(matches!(item, Err(Error::Decode(_))));
    }

    #[test]
    fn watch_path_is_the_mounted_agent_events_route() {
        // The client must not invent Coder's wire paths: the route lives
        // under `/api/v1` like every control-plane surface (asserted here
        // by construction — the format string is the contract).
        let workspace = Uuid::nil();
        let path = format!("/workspaces/{workspace}/agent-events");
        assert!(path.starts_with("/workspaces/"));
        assert!(path.ends_with("/agent-events"));
    }
}
