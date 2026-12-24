//! Fleet build-update stream ([`Client::watch_fleet_build_updates`]).
//!
//! Thin typed wrapper over the crate's SSE machinery ([`crate::EventStream`])
//! for `GET /admin/fleet-build-updates`: the deployment-wide build lane
//! an operator monitors. Each data frame decodes into [`FleetBuildUpdate`]
//! — the server-refetched projection of one build (workspace name, build
//! number, transition, and job status come from the database row behind
//! the wake, never from the wake itself) — and the terminal `resync`
//! frame surfaces as [`FleetItem::Resync`].
//!
//! Cursor contract (mirrors the server's `realtime::fleet_updates` docs):
//! the SSE `id:` is the build id (UUIDv7). Reconnect carries it back as
//! `last_event_id`; the server replays strictly after that build's
//! keyset position. Delivery is at-least-once and consumers key their
//! view by build id (replace-on-each-event), so replays are idempotent.
//! A fresh connect (no cursor) streams only post-open changes: fetch the
//! current fleet state through the list surface first, then treat frames
//! as the delta from that read. A terminal `resync` means refetch the
//! fleet state and re-open (the reasons are the shared
//! `realtime::sse::resync_reason` set plus `fleet-changed` for a revoked
//! deployment-wide grant).
//!
//! Requires site-scope workspace read: anything less answers the open
//! with `403` ([`crate::Error::Api`]).
//!
//! ```no_run
//! use libredev_client::Client;
//!
//! # async fn run(client: Client) -> libredev_client::Result<()> {
//! let mut watch = client.watch_fleet_build_updates(None).await?;
//! let mut seen: std::collections::HashMap<_, libredev_client::fleet_updates::FleetBuildUpdate> =
//!     Default::default();
//! while let Some(item) = watch.next().await {
//!     match item? {
//!         libredev_client::fleet_updates::FleetItem::Update(update) => {
//!             println!(
//!                 "{} #{}: {} ({})",
//!                 update.workspace_name, update.build_number, update.transition, update.job.status
//!             );
//!             seen.insert(update.id, update);
//!         }
//!         libredev_client::fleet_updates::FleetItem::Resync { reason } => {
//!             // Refetch the fleet state, then re-open the stream.
//!             println!("stream ended: {reason}");
//!             break;
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::{EventStream, Result, StreamItem, types};
use crate::types::Id as Uuid;

/// The path this module consumes, kept as one constant so the loadtest
/// consumer and tests share the exact contract.
pub const FLEET_BUILD_UPDATES_PATH: &str = "/admin/fleet-build-updates";

/// The embedded provisioner-job summary of a [`FleetBuildUpdate`] (the
/// server's build-view `job` object; display-only fields absent).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FleetBuildJob {
    pub id: Uuid,
    pub status: types::JobStatus,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub completed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub canceled_at: Option<DateTime<Utc>>,
}

/// One fleet build frame: the server-refetched build projection for one
/// workspace at the instant the wake fired. Every display field the
/// monitoring consumer needs (workspace name, build number, transition,
/// job status) was read from the database row; the wake payload is never
/// trusted. Unknown fields (the richer build-view fields this client does
/// not model yet) are ignored, and newer wire-enum spellings decode
/// through the `Unknown` fallbacks.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct FleetBuildUpdate {
    /// The build id — also the frame cursor (`Last-Event-ID` on resume).
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub build_number: i32,
    pub transition: types::Transition,
    #[serde(default)]
    pub reason: Option<types::BuildReason>,
    pub job: FleetBuildJob,
    #[serde(default)]
    pub status: Option<types::WorkspaceStatus>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One decoded item on a [`FleetUpdateStream`].
#[derive(Debug, Clone)]
pub enum FleetItem {
    /// One build moved. Replace the consumer's record of `update.id` with
    /// this frame (at-least-once under replace-by-build-id, so replays
    /// are idempotent).
    Update(FleetBuildUpdate),
    /// The terminal `event: resync` frame: the server ended the stream
    /// (writer overflow, relay overflow, drain, listener reset, or the
    /// deployment-wide grant revoked — `fleet-changed`). Refetch the
    /// fleet state through the REST surface, then open a fresh stream.
    Resync {
        /// Machine-readable reason (see `realtime::sse::resync_reason`
        /// and `realtime::fleet_updates::FLEET_CHANGED_RESYNC_REASON`).
        reason: String,
    },
}

/// A live, typed fleet build-update stream. Obtain one from
/// [`Client::watch_fleet_build_updates`]; iterate [`Self::next`] until it
/// yields `None` (server closed the stream or delivered a terminal
/// [`FleetItem::Resync`]), then refetch and decide whether to reconnect —
/// carrying [`Self::last_event_id`] resumes strictly after that build.
pub struct FleetUpdateStream {
    inner: EventStream,
}

impl std::fmt::Debug for FleetUpdateStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FleetUpdateStream")
            .field("last_event_id", &self.inner.last_event_id())
            .finish_non_exhaustive()
    }
}

impl FleetUpdateStream {
    fn new(inner: EventStream) -> Self {
        Self { inner }
    }

    /// The cursor of the last delivered frame (the build id), for exact
    /// resume on reconnect.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.inner.last_event_id()
    }

    /// The next item, or `None` when the stream ended. A frame whose
    /// payload does not decode into [`FleetBuildUpdate`] yields
    /// [`crate::Error::Decode`]; newer server fields are tolerated.
    pub async fn next(&mut self) -> Option<Result<FleetItem>> {
        let item = self.inner.next::<FleetBuildUpdate>().await?;
        Some(item.map(|item| match item {
            StreamItem::Event(frame) => FleetItem::Update(frame.data),
            StreamItem::Resync { reason } => FleetItem::Resync { reason },
        }))
    }
}

impl crate::Client {
    /// Open the deployment-wide fleet build-update stream
    /// (`GET /admin/fleet-build-updates`). Requires site-scope workspace
    /// read; ordinary members and organization-only administrators get a
    /// `403` through [`crate::Error::Api`] on open. `last_event_id` is
    /// the last delivered build id (see the module docs for the resume
    /// and baseline semantics).
    pub async fn watch_fleet_build_updates(
        &self,
        last_event_id: Option<Uuid>,
    ) -> Result<FleetUpdateStream> {
        let cursor = last_event_id.map(|id| id.to_string());
        let stream = self
            .sse(FLEET_BUILD_UPDATES_PATH, cursor.as_deref())
            .await?;
        Ok(FleetUpdateStream::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use futures_util::stream;

    /// Drive a [`FleetUpdateStream`] from canned body chunks (no network):
    /// the same code path a live `bytes_stream()` feeds.
    fn stream_from(chunks: Vec<&str>) -> FleetUpdateStream {
        let body = stream::iter(
            chunks
                .into_iter()
                .map(|chunk| Ok::<Vec<u8>, reqwest::Error>(chunk.as_bytes().to_vec())),
        );
        FleetUpdateStream::new(EventStream::new(body))
    }

    fn update_frame(cursor: &str) -> String {
        format!(
            "id: {cursor}\ndata: {{\n  \"id\": \"{cursor}\",\n  \"workspace_id\": \"018f0000-0000-7000-8000-000000000001\",\n  \"workspace_name\": \"gpu-lab\",\n  \"template_version_id\": \"018f0000-0000-7000-8000-000000000005\",\n  \"template_version_name\": \"v3\",\n  \"build_number\": 7,\n  \"transition\": \"start\",\n  \"reason\": \"initiator\",\n  \"initiator_id\": \"018f0000-0000-7000-8000-000000000009\",\n  \"job\": {{\"id\": \"018f0000-0000-7000-8000-00000000000a\", \"status\": \"running\", \"created_at\": \"2026-12-23T10:00:00Z\"}},\n  \"status\": \"running\",\n  \"daily_cost_credits\": 4,\n  \"daily_cost_ms\": null,\n  \"has_external_agent\": false,\n  \"created_at\": \"2026-12-23T10:00:00Z\",\n  \"updated_at\": \"2026-12-23T10:00:05Z\"\n}}\n\n"
        )
    }

    #[tokio::test]
    async fn decodes_a_refetched_build_and_tracks_the_cursor() {
        let cursor = Uuid::now_v7().to_string();
        let mut watch = stream_from(vec![": ping\n\n", &update_frame(&cursor)]);
        let item = watch.next().await.expect("one frame").expect("decodes");
        let FleetItem::Update(update) = item else {
            panic!("a data frame is an update");
        };
        // The frame cursor is the build id and round-trips for resume.
        assert_eq!(watch.last_event_id(), Some(cursor.as_str()));
        assert_eq!(update.id.to_string(), cursor);
        // Every display fact the fleet monitor needs is DB-refetched
        // state, typed against the shared wire enums.
        assert_eq!(update.workspace_name, "gpu-lab");
        assert_eq!(update.build_number, 7);
        assert_eq!(update.transition, types::Transition::Start);
        assert_eq!(update.job.status, types::JobStatus::Running);
        assert_eq!(update.status, Some(types::WorkspaceStatus::Running));
        assert_eq!(update.reason, Some(types::BuildReason::Initiator));
        assert!(update.job.completed_at.is_none());
        assert!(watch.next().await.is_none(), "the body is exhausted");
    }

    #[tokio::test]
    async fn newer_spellings_and_unknown_fields_decode_without_wedging() {
        // A server newer than this client build: unknown top-level fields
        // are ignored, unknown enum spellings hit the `Unknown` fallbacks.
        let mut watch = stream_from(vec![
            "data: {\"id\":\"018f0000-0000-7000-8000-000000000002\",\
             \"workspace_id\":\"018f0000-0000-7000-8000-000000000001\",\
             \"workspace_name\":\"lab\",\"build_number\":1,\
             \"transition\":\"warp\",\"reason\":\"quantum_flux\",\
             \"job\":{\"id\":\"018f0000-0000-7000-8000-000000000003\",\
             \"status\":\"transcended\",\"created_at\":\"2026-12-23T10:00:00Z\"},\
             \"status\":\"ascended\",\"future_field\":{\"nested\":true},\
             \"created_at\":\"2026-12-23T10:00:00Z\",\
             \"updated_at\":\"2026-12-23T10:00:00Z\"}\n\n",
        ]);
        let item = watch.next().await.expect("one frame").expect("decodes");
        let FleetItem::Update(update) = item else {
            panic!("a data frame is an update");
        };
        assert_eq!(update.transition, types::Transition::Unknown);
        assert_eq!(update.job.status, types::JobStatus::Unknown);
        assert_eq!(update.status, Some(types::WorkspaceStatus::Unknown));
    }

    #[tokio::test]
    async fn terminal_resync_ends_the_stream_with_its_reason() {
        for reason in ["stream-overflow", "connection-drain", "fleet-changed"] {
            let mut watch = stream_from(vec![
                ": ping\n\n",
                &format!("event: resync\ndata: {{\"reason\":\"{reason}\",\"retry_after\":\"5\"}}\n\n"),
            ]);
            let item = watch.next().await.expect("resync").expect("decodes");
            assert!(
                matches!(&item, FleetItem::Resync { reason: got } if got == reason),
                "reason {reason} must survive: {item:?}"
            );
            assert!(
                watch.next().await.is_none(),
                "nothing follows a terminal resync"
            );
        }
    }

    #[tokio::test]
    async fn corrupt_payload_surfaces_as_a_decode_error() {
        let mut watch = stream_from(vec!["id: 018f\ndata: {not json}\n\n"]);
        let item = watch.next().await.expect("a frame");
        assert!(matches!(item, Err(Error::Decode(_))));
    }

    #[test]
    fn path_is_the_mounted_libredev_admin_route() {
        // Not a Coder wire path: the fleet lane lives under the admin
        // namespace this repo mounts in `realtime::routes`.
        assert_eq!(FLEET_BUILD_UPDATES_PATH, "/admin/fleet-build-updates");
    }
}
