//! Realtime transport (spec 21 sections 2.1-2.6): the pubsub spine, SSE and
//! WebSocket stream conventions, connection accounting for drain, and the
//! health section that reports them.
//!
//! Layout:
//!
//! - [`topic`]: the validated topic grammar (spec 21 section 2.1 v1 table).
//!   Topics are built only through constructors; the wire channel is a
//!   `^[a-z0-9_:.-]{1,255}$` string safe to embed in `LISTEN`.
//! - [`pubsub`]: the `Publisher`/`Subscriber`/`Pubsub` traits, the bounded
//!   per-subscriber queue with the `Dropped` signal, the in-memory backend,
//!   and the Postgres `LISTEN`/`NOTIFY` backend (dedicated listener
//!   connection, auto-reconnect with full resync, 8 KiB publish cap, RTT
//!   probe).
//! - [`registry`]: live SSE/WS stream accounting behind the
//!   [`crate::shutdown::ConnectionRegistry`] drain contract, with the per-
//!   replica and per-user connection caps of spec 21 section 2.4.
//! - [`sse`]: the SSE conventions (spec 21 section 2.2): subscribe-before-
//!   query, `Last-Event-ID` exact resume for cursor-able streams, the
//!   terminal `event: resync` close, headers, and the 15 s heartbeat.
//! - [`ws`]: the guarded WebSocket upgrade (spec 21 section 2.3): drain,
//!   Origin, session auth, RBAC, and the connection cap are all answered
//!   with plain HTTP status codes **before** the 101 response; one writer
//!   task with a bounded buffer serves each accepted socket.
//! - [`stream`]: the mounted routes tying the machinery to real resources.
//! - [`wake`]: the producer-side seam every mutation site publishes
//!   through (transactional `pg_notify` plus in-process hub fanout).
//! - [`coordination`]: the trait seam where the R5.3-B coordination lane
//!   (advisory-lock singletons, replica membership, shard ownership) hooks
//!   in. The default stub runs everything on one replica.
//!
//! [`RealtimeHub`] is the state handle (mounted on [`crate::AppState`]):
//! it owns the pubsub backend, the stream registry, and the options. Boot
//! selects the backend with [`RealtimeHub::connect_pg`] (durable) or
//! [`RealtimeHub::in_memory`] (tests, state-only routers).

pub mod coordination;
pub mod fleet_updates;
pub mod pubsub;
pub mod registry;
pub mod sse;
pub mod stream;
pub mod topic;
pub mod wake;
pub mod ws;

use std::sync::Arc;
use std::time::Duration;

use axum::{Router, routing::get};
use sqlx::PgPool;

use crate::{
    AppState,
    health::{Message, SectionReport, Severity},
    shutdown::ConnectionRegistry,
};

pub use coordination::{Coordination, NoopCoordination, SingletonJob};
pub use pubsub::{
    COLOSSAL_PAYLOAD_BYTES, Event, MAX_PAYLOAD_BYTES, Publisher, Pubsub, PubsubHealth,
    SUBSCRIBER_QUEUE_CAPACITY, Subscriber, Subscription,
};
pub use registry::{AtCapacity, CloseSignal, StreamKind, StreamPermit, StreamRegistry};
pub use topic::Topic;

/// Heartbeat / WS-ping interval (spec 21 sections 2.2/2.3: 15 s, Coder's
/// value so proxies with fixed idle budgets stay honest).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Per-event write budget before a stream is considered wedged and closed
/// (spec 21 section 2.4: Coder's 10 s WS sender write timeout).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Backup re-query interval while wakes are missing (spec 21 section 2.6's
/// "backup poll guarantees liveness if a publish is lost", applied to
/// streams: a lost NOTIFY delays an update by at most one tick, never
/// drops it).
pub const BACKUP_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// RTT probe cadence and timeout for the pubsub listener (spec 21 section
/// 2.1 rule 5; Coder's `latency.go` values).
pub const PROBE_INTERVAL: Duration = Duration::from_secs(10);
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Retry-After body carried on every 503 this module emits for connection
/// pressure (spec 21 section 2.4: reject new upgrades, never kill existing;
/// five seconds is the terminal lane's existing convention).
pub const RETRY_AFTER_SECS: &str = "5";

/// Knobs of the realtime spine. Defaults are the spec-21 section 2.4
/// values; tests construct tighter variants directly.
#[derive(Debug, Clone)]
pub struct RealtimeOptions {
    /// Global live WebSocket connections per replica (spec 2.4
    /// `ws.max_connections`, default 4096).
    pub ws_max_connections: usize,
    /// Live WebSocket connections per user (spec 2.4
    /// `ws.max_connections_per_user`, default 64).
    pub ws_max_connections_per_user: usize,
    /// Live SSE streams per user (spec 2.4 `sse.max_streams_per_user`,
    /// default 32). SSE has no global cap in the spec; the DB connection
    /// budget is the real limit (spec 2.4 closing paragraph).
    pub sse_max_streams_per_user: usize,
    /// Bounded writer queue per SSE stream (spec 2.4: 64 control/watch
    /// events).
    pub sse_writer_capacity: usize,
    /// Bounded writer queue per WebSocket (spec 2.4: 64 for state-update
    /// streams; byte streams use 256 and live in the terminal/mesh lanes).
    pub ws_writer_capacity: usize,
    /// Wake relay depth between a pubsub subscription handler and its
    /// stream pump task. Wakes are coalesced by the pump, so shallow is
    /// correct; overflow surfaces as `Dropped` and triggers a resync.
    pub wake_relay_capacity: usize,
    /// Heartbeat/ping interval (spec 2.2/2.3, default 15 s).
    pub heartbeat_interval: Duration,
    /// Per-event write timeout (spec 2.4, default 10 s).
    pub write_timeout: Duration,
    /// Backup poll for streams riding wake-only topics (default 30 s).
    pub backup_poll_interval: Duration,
}

impl Default for RealtimeOptions {
    fn default() -> Self {
        Self {
            ws_max_connections: 4096,
            ws_max_connections_per_user: 64,
            sse_max_streams_per_user: 32,
            sse_writer_capacity: 64,
            ws_writer_capacity: 64,
            wake_relay_capacity: 16,
            heartbeat_interval: HEARTBEAT_INTERVAL,
            write_timeout: WRITE_TIMEOUT,
            backup_poll_interval: BACKUP_POLL_INTERVAL,
        }
    }
}

/// The realtime spine handle: pubsub backend plus connection accounting.
/// Cheap to clone (all `Arc`); one instance per server process.
#[derive(Clone)]
pub struct RealtimeHub {
    pubsub: Arc<dyn Pubsub>,
    registry: Arc<StreamRegistry>,
    options: Arc<RealtimeOptions>,
}

impl RealtimeHub {
    /// In-memory backend: local fanout only, no cross-replica delivery.
    /// Correct for tests and state-only routers (spec 21 section 2.1 rule 3
    /// mirrors Coder's `pubsub_memory.go` for exactly this case). The
    /// backend registers into the process-wide wake registry ([`wake`]),
    /// so mutation code reaches this hub's subscribers without any boot or
    /// [`crate::AppState`] wiring.
    #[must_use]
    pub fn in_memory(options: RealtimeOptions) -> Self {
        let pubsub: Arc<dyn Pubsub> =
            pubsub::InMemoryPubsub::new(options.wake_relay_capacity.max(1));
        wake::register_backend(&pubsub);
        Self {
            pubsub,
            registry: Arc::new(StreamRegistry::new(&options)),
            options: Arc::new(options),
        }
    }

    /// Postgres `LISTEN`/`NOTIFY` backend (spec 21 section 2.1 rule 3): one
    /// dedicated listener connection from `pool`, background supervisor
    /// with reconnect, re-`LISTEN`, and `Dropped` resync on every (re)connect
    /// after the first. Publish rides the normal pool.
    ///
    /// # Errors
    ///
    /// Returns an internal error when the initial listener connection (or
    /// its initial `LISTEN` set) cannot be established; the supervisor
    /// self-heals from later disconnects on its own.
    pub async fn connect_pg(
        pool: PgPool,
        options: RealtimeOptions,
    ) -> Result<Self, libredev_common::Error> {
        let pubsub: Arc<dyn Pubsub> =
            pubsub::PgListenPubsub::connect(pool, options.wake_relay_capacity.max(1)).await?;
        wake::register_backend(&pubsub);
        Ok(Self {
            pubsub,
            registry: Arc::new(StreamRegistry::new(&options)),
            options: Arc::new(options),
        })
    }

    /// From an already-constructed backend (tests, or a future Redis
    /// backend implementing the same traits). Registers the backend in the
    /// process-wide wake registry like the other constructors.
    #[must_use]
    pub fn with_pubsub(
        pubsub: Arc<dyn Pubsub>,
        registry: Arc<StreamRegistry>,
        options: RealtimeOptions,
    ) -> Self {
        wake::register_backend(&pubsub);
        Self {
            pubsub,
            registry,
            options: Arc::new(options),
        }
    }

    /// The pubsub handle for publishers elsewhere in the server.
    #[must_use]
    pub fn pubsub(&self) -> Arc<dyn Pubsub> {
        Arc::clone(&self.pubsub)
    }

    /// The live-stream registry (drain, caps, counters).
    #[must_use]
    pub fn registry(&self) -> Arc<StreamRegistry> {
        Arc::clone(&self.registry)
    }

    /// The realtime knobs.
    #[must_use]
    pub fn options(&self) -> &RealtimeOptions {
        &self.options
    }

    /// The `realtime` section of `/api/v1/health` (spec 21 section 2.1
    /// rule 5: warning while the listener is disconnected; counters for
    /// subscribers and drops).
    #[must_use]
    pub fn health_section(&self) -> SectionReport {
        let health = self.pubsub.health();
        let mut warnings = Vec::new();
        if !health.listener_connected {
            warnings.push(Message {
                code: crate::health::CODE_REALTIME_DISCONNECTED,
                message: format!(
                    "pubsub backend {} has no live listener connection",
                    health.backend
                ),
            });
        }
        let detail = serde_json::json!({
            "backend": health.backend,
            "listener_connected": health.listener_connected,
            "subscribers": health.subscribers,
            "published": health.published,
            "delivered": health.delivered,
            "dropped": health.dropped,
            "oversized_rejected": health.oversized_rejected,
            "colossal": health.colossal,
            "reconnects": health.reconnects,
            "probe_rtt_ms": health.probe_rtt_ms,
            "ws_connections": self.registry.live_ws(),
            "sse_streams": self.registry.live_sse(),
        });
        SectionReport {
            severity: if warnings.is_empty() {
                Severity::Ok
            } else {
                Severity::Warning
            },
            warnings,
            dismissed: false,
            detail,
        }
    }
}

#[async_trait::async_trait]
impl ConnectionRegistry for RealtimeHub {
    fn close_all(&self) {
        self.registry.close_all();
    }

    fn force_close(&self) {
        self.registry.force_close();
    }

    fn live(&self) -> usize {
        self.registry.live()
    }

    async fn wait_idle(&self) {
        self.registry.wait_idle().await;
    }
}

/// Realtime stream routes (paths relative to `/api/v1`), merged into
/// [`crate::router::api_router_with_auth`]. SSE is the stable public
/// contract; the `*-ws` twins exist for the UI on HTTP/1.1 proxies
/// (spec 21 section 2.2 closing note).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{workspaceId}/events",
            get(stream::workspace_events_sse),
        )
        .route(
            "/workspaces/{workspaceId}/events-ws",
            get(stream::workspace_events_ws),
        )
        .route(
            "/workspaces/{workspaceId}/agent-events",
            get(stream::workspace_agent_events_sse),
        )
        .route(
            "/workspaces/{workspaceId}/agent-events-ws",
            get(stream::workspace_agent_events_ws),
        )
        .route(
            "/notifications/stream",
            get(stream::notifications_stream_sse),
        )
        .route(
            "/notifications/stream-ws",
            get(stream::notifications_stream_ws),
        )
        // Deployment-wide fleet build updates (LibreDev admin route; the
        // site-scope workspace-read guard lives in the handler).
        .route(
            "/admin/fleet-build-updates",
            get(fleet_updates::fleet_build_updates_sse),
        )
        .route(
            "/admin/fleet-build-updates-ws",
            get(fleet_updates::fleet_build_updates_ws),
        )
}
