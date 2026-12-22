//! The pubsub spine (spec 21 section 2.1): traits, the bounded
//! per-subscriber queue with the `Dropped` signal, an in-memory backend,
//! and the Postgres `LISTEN`/`NOTIFY` backend.
//!
//! Rules copied from Coder and decided by the spec:
//!
//! 1. Wakes carry no data; watchers refetch. Only `notification:*` carries
//!    a JSON body (idempotent delivery).
//! 2. Every subscriber gets a bounded queue (default 1024, half Coder's
//!    2048: Rust messages are cheap). On overflow the newest message is
//!    dropped and the last queued slot becomes `Event::Dropped`, so the
//!    consumer learns it missed events and must resynchronize rather than
//!    silently diverge (`MsgQueue` semantics, Coder `pubsub.go:75-195`).
//! 3. The backend is a trait object chosen at boot. `PgListenPubsub` runs
//!    one dedicated listener connection; on every (re)connect after the
//!    first it re-`LISTEN`s the full topic set and injects `Dropped` to
//!    every subscriber, because NOTIFYs sent while disconnected are lost.
//!    Publish goes through the normal pool with `SELECT pg_notify($1, $2)`
//!    (the bind-parameter restriction applies to `LISTEN` statements, not
//!    to the `pg_notify` function); [`publish_in_tx`] lets a writer
//!    piggyback the NOTIFY on the transaction that mutated the row, so
//!    watchers can never read pre-commit state. Alongside it,
//!    [`Publisher::publish_local`] delivers the same wake to this
//!    process's subscribers without touching Postgres, which is what keeps
//!    a single-process deployment (in-memory backend, no `LISTEN` loop)
//!    emitting; see [`super::wake`] for the helper that pairs the two.
//! 4. Publish enforces the Postgres NOTIFY payload cap (8000 bytes);
//!    oversized publishes are rejected at the call site with a countable,
//!    typed failure. Publishes above the colossal threshold (7600 B) are
//!    counted so batching bugs stay visible.
//! 5. A self-RTT probe topic round-trips every 10 s with a 5 s timeout; a
//!    lost probe treats the listener connection as wedged and forces a
//!    reconnect. Counters feed `/api/v1/health` (see
//!    [`crate::realtime::RealtimeHub::health_section`]).

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use sqlx::{Executor, PgPool, Postgres};
use tokio::sync::{Notify, mpsc};

use super::{
    PROBE_INTERVAL, PROBE_TIMEOUT,
    topic::{Topic, TopicError},
};

/// Hard publish cap. Postgres caps a NOTIFY payload at 8000 bytes (it is
/// the wire-message limit, not 8 KiB = 8192); enforcing the real number
/// here means a publish this crate accepts is a publish Postgres accepts.
pub const MAX_PAYLOAD_BYTES: usize = 8000;

/// "Colossal" threshold for the metric (spec 21 section 1.1: > 7.6 KB is
/// 95% of the limit; Coder counts these separately, `pubsub.go:611-624`).
pub const COLOSSAL_PAYLOAD_BYTES: usize = 7600;

/// Default bounded queue per subscription (spec 21 section 2.1 rule 2:
/// 1024, half Coder's 2048).
pub const SUBSCRIBER_QUEUE_CAPACITY: usize = 1024;

/// Maximum listener reconnect backoff.
const RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// One delivery to a subscriber: either a message on its topic, or the
/// `Dropped` signal meaning "you missed at least one event on this topic,
/// re-query from the database" (spec 21 section 2.1: the handler MUST
/// treat `Dropped` as a resync, never as data).
#[derive(Debug, Clone)]
pub enum Event {
    /// A message payload. Wakes may carry an empty payload; watchers
    /// refetch rather than trust the body (rule 1).
    Payload { topic: Topic, payload: Bytes },
    /// Overflow or backend resync: the consumer missed events.
    Dropped { topic: Topic },
}

impl Event {
    /// The topic this event belongs to.
    #[must_use]
    pub fn topic(&self) -> &Topic {
        match self {
            Self::Payload { topic, .. } | Self::Dropped { topic } => topic,
        }
    }
}

/// Subscriber callback. Runs on its own task, sequentially per
/// subscription; a handler that blocks only delays its own queue (which is
/// bounded, hence `Dropped`, hence resync).
pub type Handler = Arc<dyn Fn(Event) -> BoxFuture<'static, ()> + Send + Sync + 'static>;

/// Wrap a plain async closure into a [`Handler`].
#[must_use]
pub fn handler<F, Fut>(f: F) -> Handler
where
    F: Fn(Event) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    Arc::new(move |event| Box::pin(f(event)))
}

/// Fire-and-forget publish side (spec 21 section 2.1 trait shape).
#[async_trait]
pub trait Publisher: Send + Sync + 'static {
    /// Publish one message. Errors are for logging/metrics; callers do not
    /// retry (a lost wake is recovered by the watchers' backup poll).
    ///
    /// # Errors
    ///
    /// Returns `ENTITY_TOO_LARGE` when `payload` exceeds
    /// [`MAX_PAYLOAD_BYTES`], `VALIDATION_ERROR` for non-UTF-8 payloads, or
    /// an internal error for backend failures.
    async fn publish(&self, topic: &Topic, payload: &[u8]) -> Result<(), libredev_common::Error>;

    /// In-process-only fanout: hand the payload to this backend's local
    /// subscriber queues without leaving the process (no `NOTIFY` is issued
    /// and the `published` counter stays honest, because nothing was
    /// published to the backend). Used by the wake helpers
    /// ([`super::wake`]) so single-process deployments wake local watchers
    /// even when no `LISTEN` loop is connected; cross-replica delivery
    /// remains [`Publisher::publish`] / [`publish_in_tx`]'s job.
    ///
    /// The default is the plain publish (in-memory backends already are
    /// local-only). `PgListenPubsub` overrides it to deliver through the
    /// router directly.
    async fn publish_local(
        &self,
        topic: &Topic,
        payload: &[u8],
    ) -> Result<(), libredev_common::Error> {
        self.publish(topic, payload).await
    }
}

/// Subscription side.
#[async_trait]
pub trait Subscriber: Send + Sync + 'static {
    /// Subscribe `handler` to `topic` with the default queue bound. The
    /// handler is invoked from connect time onward, including with
    /// [`Event::Dropped`] signals.
    ///
    /// # Errors
    ///
    /// Returns an internal error when the backend cannot accept the
    /// subscription.
    async fn subscribe(
        &self,
        topic: &Topic,
        handler: Handler,
    ) -> Result<Subscription, libredev_common::Error> {
        self.subscribe_with_capacity(topic, handler, SUBSCRIBER_QUEUE_CAPACITY)
            .await
    }

    /// [`Subscriber::subscribe`] with an explicit queue bound (tests use
    /// tight bounds to force the overflow path).
    ///
    /// # Errors
    ///
    /// As [`Subscriber::subscribe`].
    async fn subscribe_with_capacity(
        &self,
        topic: &Topic,
        handler: Handler,
        capacity: usize,
    ) -> Result<Subscription, libredev_common::Error>;
}

/// Snapshot of pubsub health for the realtime health section.
#[derive(Debug, Clone)]
pub struct PubsubHealth {
    /// Backend name (`"memory"`, `"pg-listen"`).
    pub backend: &'static str,
    /// Whether delivery is currently reachable (in-memory always true).
    pub listener_connected: bool,
    /// Live subscriber count.
    pub subscribers: u64,
    /// Publish calls accepted.
    pub published: u64,
    /// Payloads handed to subscriber queues.
    pub delivered: u64,
    /// Messages dropped by bounded queues plus `Dropped` signals injected
    /// on backend resync.
    pub dropped: u64,
    /// Publishes rejected by the payload cap.
    pub oversized_rejected: u64,
    /// Publishes accepted above [`COLOSSAL_PAYLOAD_BYTES`].
    pub colossal: u64,
    /// Listener reconnects since boot.
    pub reconnects: u64,
    /// Last successful probe round trip in milliseconds.
    pub probe_rtt_ms: Option<u64>,
}

/// Pubsub = publisher + subscriber + health (spec 21 section 2.1).
pub trait Pubsub: Publisher + Subscriber {
    /// Health snapshot feeding `/api/v1/health`.
    fn health(&self) -> PubsubHealth;
}

/// Shared counters across backends.
#[derive(Debug, Default)]
struct Counters {
    published: AtomicU64,
    delivered: AtomicU64,
    dropped: AtomicU64,
    oversized_rejected: AtomicU64,
    colossal: AtomicU64,
    reconnects: AtomicU64,
}

/// A subscription queue: bounded FIFO with Coder's `MsgQueue` overflow
/// semantics. The consumer side is [`Queue::recv`]; the producer side is
/// [`Queue::push`].
struct Queue {
    capacity: usize,
    inner: Mutex<QueueInner>,
    wake: Notify,
}

#[derive(Default)]
struct QueueInner {
    queue: VecDeque<Event>,
    closed: bool,
}

impl Queue {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(2),
            inner: Mutex::new(QueueInner::default()),
            wake: Notify::new(),
        }
    }

    /// Queue an event; returns `false` when the queue is closed. On
    /// overflow the incoming (newest) message is dropped and the last
    /// queued slot becomes `Event::Dropped` (replacing whatever was there,
    /// exactly Coder's behavior), so the consumer learns to resync.
    fn push(&self, event: Event, dropped: &AtomicU64) -> bool {
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closed {
                return false;
            }
            if inner.queue.len() >= self.capacity {
                dropped.fetch_add(1, Ordering::Relaxed);
                if let Some(last) = inner.queue.back_mut()
                    && !matches!(last, Event::Dropped { .. })
                {
                    *last = Event::Dropped {
                        topic: event.topic().clone(),
                    };
                }
                return true;
            }
            inner.queue.push_back(event);
        }
        self.wake.notify_one();
        true
    }

    /// Queue a `Dropped` marker (backend resync injection). Never evicts
    /// real events and never double-stacks: a no-op when the tail is
    /// already `Dropped`.
    fn push_dropped(&self, topic: &Topic) {
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.closed {
                return;
            }
            if inner.queue.len() >= self.capacity {
                if let Some(last) = inner.queue.back_mut()
                    && !matches!(last, Event::Dropped { .. })
                {
                    *last = Event::Dropped {
                        topic: topic.clone(),
                    };
                }
                return;
            }
            if matches!(inner.queue.back(), Some(Event::Dropped { .. })) {
                return;
            }
            inner.queue.push_back(Event::Dropped {
                topic: topic.clone(),
            });
        }
        self.wake.notify_one();
    }

    async fn recv(&self) -> Option<Event> {
        loop {
            // Arm before checking: a wake that lands between the check and
            // the await still wakes this waiter (Notify permit semantics).
            let notified = self.wake.notified();
            {
                let mut inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(event) = inner.queue.pop_front() {
                    return Some(event);
                }
                if inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    fn close(&self) {
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inner.closed = true;
        }
        self.wake.notify_waiters();
    }
}

/// Registration bookkeeping shared by both backends: channel -> subscriber
/// queues, plus the counters.
type SubscriberMap = Mutex<HashMap<String, Vec<(u64, Arc<Queue>)>>>;

struct Router {
    next_id: AtomicU64,
    subs: SubscriberMap,
    counters: Counters,
    /// Queue depth used when a backend has no explicit per-subscription
    /// depth from options (default [`SUBSCRIBER_QUEUE_CAPACITY`]).
    default_capacity: usize,
}

impl Router {
    fn new(default_capacity: usize) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            subs: Mutex::new(HashMap::new()),
            counters: Counters::default(),
            default_capacity,
        }
    }

    fn register(self: &Arc<Self>, topic: &Topic, capacity: usize) -> (u64, Arc<Queue>) {
        let queue = Arc::new(Queue::new(if capacity == 0 {
            self.default_capacity
        } else {
            capacity
        }));
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(topic.as_str().to_owned())
            .or_default()
            .push((id, Arc::clone(&queue)));
        (id, queue)
    }

    fn remove(&self, topic: &Topic, id: u64) {
        let mut subs = self
            .subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = topic.as_str().to_owned();
        if let Some(entries) = subs.get_mut(&key) {
            entries.retain(|(entry_id, _)| *entry_id != id);
            if entries.is_empty() {
                subs.remove(&key);
            }
        }
    }

    fn subscriber_count(&self) -> u64 {
        self.subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(Vec::len)
            .sum::<usize>() as u64
    }

    fn topics(&self) -> Vec<String> {
        self.subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Hand a payload to every queue on this topic. Unparsable channels
    /// (never produced by this crate's listener) are ignored.
    fn deliver(&self, channel: &str, payload: Bytes) {
        let Ok(topic) = Topic::parse(channel) else {
            return;
        };
        let queues: Vec<Arc<Queue>> = self
            .subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(channel)
            .map_or_default(|entries| entries.iter().map(|(_, q)| Arc::clone(q)).collect());
        for queue in queues {
            let event = Event::Payload {
                topic: topic.clone(),
                payload: payload.clone(),
            };
            if queue.push(event, &self.counters.dropped) {
                self.counters.delivered.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Inject `Dropped` to every queue (backend resync: NOTIFYs delivered
    /// while the listener was down are gone forever).
    fn broadcast_dropped(&self) {
        let snapshot: Vec<(String, Arc<Queue>)> = self
            .subs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .flat_map(|(channel, entries)| {
                entries
                    .iter()
                    .map(move |(_, queue)| (channel.clone(), Arc::clone(queue)))
            })
            .collect();
        for (channel, queue) in snapshot {
            if let Ok(topic) = Topic::parse(&channel) {
                queue.push_dropped(&topic);
            }
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// RAII subscription handle: dropping it unsubscribes (spec 21 section
/// 2.1: "cancel handle; Drop = unsubscribe").
pub struct Subscription {
    topic: Topic,
    id: u64,
    queue: Arc<Queue>,
    router: Arc<Router>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Subscription")
            .field("topic", &self.topic)
            .finish_non_exhaustive()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.queue.close();
        self.router.remove(&self.topic, self.id);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Register a queue and spawn the per-subscription handler task.
fn spawn_handler(
    router: &Arc<Router>,
    topic: &Topic,
    capacity: usize,
    handler: Handler,
) -> Subscription {
    let (id, queue) = router.register(topic, capacity);
    let task_queue = Arc::clone(&queue);
    let task = tokio::spawn(async move {
        while let Some(event) = task_queue.recv().await {
            handler(event).await;
        }
    });
    Subscription {
        topic: topic.clone(),
        id,
        queue,
        router: Arc::clone(router),
        task: Some(task),
    }
}

/// In-memory backend: local-process fanout only (spec 21 section 2.1 rule
/// 3; mirrors Coder's `pubsub_memory.go` for tests and single-node use).
pub struct InMemoryPubsub {
    router: Arc<Router>,
}

impl InMemoryPubsub {
    /// New backend with the given default queue depth.
    #[must_use]
    pub fn new(default_capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            router: Arc::new(Router::new(default_capacity.max(SUBSCRIBER_QUEUE_CAPACITY))),
        })
    }
}

#[async_trait]
impl Publisher for InMemoryPubsub {
    async fn publish(&self, topic: &Topic, payload: &[u8]) -> Result<(), libredev_common::Error> {
        check_payload(&self.router, payload)?;
        self.router
            .counters
            .published
            .fetch_add(1, Ordering::Relaxed);
        self.router
            .deliver(topic.as_str(), Bytes::copy_from_slice(payload));
        Ok(())
    }
}

#[async_trait]
impl Subscriber for InMemoryPubsub {
    async fn subscribe_with_capacity(
        &self,
        topic: &Topic,
        handler: Handler,
        capacity: usize,
    ) -> Result<Subscription, libredev_common::Error> {
        Ok(spawn_handler(&self.router, topic, capacity, handler))
    }
}

impl Pubsub for InMemoryPubsub {
    fn health(&self) -> PubsubHealth {
        let counters = &self.router.counters;
        PubsubHealth {
            backend: "memory",
            listener_connected: true,
            subscribers: self.router.subscriber_count(),
            published: counters.published.load(Ordering::Relaxed),
            delivered: counters.delivered.load(Ordering::Relaxed),
            dropped: counters.dropped.load(Ordering::Relaxed),
            oversized_rejected: counters.oversized_rejected.load(Ordering::Relaxed),
            colossal: counters.colossal.load(Ordering::Relaxed),
            reconnects: 0,
            probe_rtt_ms: None,
        }
    }
}

/// Publish on an existing transaction so the NOTIFY commits with the row
/// mutation (spec 21 section 2.1 rule 3: watchers can never read
/// pre-commit state).
///
/// # Errors
///
/// As [`Publisher::publish`].
pub async fn publish_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    topic: &Topic,
    payload: &[u8],
) -> Result<(), libredev_common::Error> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(libredev_common::Error::entity_too_large(
            MAX_PAYLOAD_BYTES as u64,
        ));
    }
    let payload = utf8_payload(payload)?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(topic.as_str())
        .bind(payload)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(notify_error)
}

/// Publish through any executor (connection, transaction, pool), for
/// callers holding their own connection.
///
/// # Errors
///
/// As [`Publisher::publish`].
pub async fn publish_on<'e, E>(
    exec: E,
    topic: &Topic,
    payload: &[u8],
) -> Result<(), libredev_common::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(libredev_common::Error::entity_too_large(
            MAX_PAYLOAD_BYTES as u64,
        ));
    }
    let payload = utf8_payload(payload)?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(topic.as_str())
        .bind(payload)
        .execute(exec)
        .await
        .map(|_| ())
        .map_err(notify_error)
}

fn utf8_payload(payload: &[u8]) -> Result<&str, libredev_common::Error> {
    std::str::from_utf8(payload)
        .map_err(|_| libredev_common::Error::validation("pubsub payload must be valid UTF-8"))
}

fn notify_error(error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source("publish pubsub notification", Box::new(error))
}

/// Postgres `LISTEN`/`NOTIFY` backend (spec 21 section 2.1 rule 3).
pub struct PgListenPubsub {
    pool: PgPool,
    router: Arc<Router>,
    connected: Arc<AtomicBool>,
    probe_rtt_ms: Arc<AtomicU64>,
    commands: mpsc::UnboundedSender<String>,
    supervisor: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for PgListenPubsub {
    fn drop(&mut self) {
        if let Some(task) = self
            .supervisor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

impl PgListenPubsub {
    /// Connect the dedicated listener and spawn the supervisor. The
    /// supervisor owns `LISTEN` for every registered topic, reconnects
    /// with backoff, and injects `Dropped` to all subscribers whenever the
    /// listener (re)connects after the first establishment.
    ///
    /// # Errors
    ///
    /// Internal error when the initial connection or initial `LISTEN` set
    /// fails.
    pub async fn connect(
        pool: PgPool,
        default_capacity: usize,
    ) -> Result<Arc<Self>, libredev_common::Error> {
        let router = Arc::new(Router::new(default_capacity.max(SUBSCRIBER_QUEUE_CAPACITY)));
        let connected = Arc::new(AtomicBool::new(false));
        let probe_rtt_ms = Arc::new(AtomicU64::new(0));
        let (commands_tx, commands_rx) = mpsc::unbounded_channel();
        // Establish the first connection synchronously so boot fails fast
        // on a bad DSN rather than silently serving with a dead listener.
        let mut listener = sqlx::postgres::PgListener::connect_with(&pool)
            .await
            .map_err(|error| {
                libredev_common::Error::from_source("connect pubsub listener", Box::new(error))
            })?;
        let mut channels = router.topics();
        channels.push(Topic::probe().as_str().to_owned());
        listen_all(&mut listener, &channels).await?;
        connected.store(true, Ordering::Relaxed);
        let supervisor = tokio::spawn(run_supervisor(
            pool.clone(),
            Arc::clone(&router),
            Arc::clone(&connected),
            Arc::clone(&probe_rtt_ms),
            commands_rx,
            listener,
        ));
        Ok(Arc::new(Self {
            pool,
            router,
            connected,
            probe_rtt_ms,
            commands: commands_tx,
            supervisor: Mutex::new(Some(supervisor)),
        }))
    }
}

async fn listen_all(
    listener: &mut sqlx::postgres::PgListener,
    channels: &[String],
) -> Result<(), libredev_common::Error> {
    for channel in channels {
        listener.listen(channel).await.map_err(|error| {
            libredev_common::Error::from_source("listen pubsub topic", Box::new(error))
        })?;
    }
    Ok(())
}

/// The listener supervisor: owns the `PgListener`, the probe loop, and
/// the reconnect/backoff state machine. One connection for the whole
/// process (spec 21 section 2.1: single dedicated LISTEN connection).
async fn run_supervisor(
    pool: PgPool,
    router: Arc<Router>,
    connected: Arc<AtomicBool>,
    probe_rtt_ms: Arc<AtomicU64>,
    mut commands: mpsc::UnboundedReceiver<String>,
    mut listener: sqlx::postgres::PgListener,
) {
    let mut backoff = Duration::from_millis(250);
    let mut probe_tick = tokio::time::interval(PROBE_INTERVAL);
    probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first tick of an interval fires immediately; skip it so the
    // first probe lands one full cadence after boot.
    probe_tick.reset();
    loop {
        let mut probe_sent_at: Option<Instant> = None;
        let mut watchdog = tokio::time::interval(PROBE_TIMEOUT);
        watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The lost-connection state machine: the inner loop runs while the
        // connection is healthy; any exit path drops to the reconnect leg.
        loop {
            tokio::select! {
                channel = commands.recv() => {
                    let Some(channel) = channel else { return };
                    if listener.listen(&channel).await.is_err() {
                        break;
                    }
                }
                _ = probe_tick.tick() => {
                    // Probe payload is opaque to the probe receiver: the
                    // RTT is measured send-to-receipt on this loop alone.
                    if probe_publish(&pool).await.is_ok() {
                        probe_sent_at = Some(Instant::now());
                    }
                }
                notification = listener.recv() => {
                    match notification {
                        Ok(notification) => {
                            if notification.channel() == Topic::probe().as_str() {
                                if let Some(sent_at) = probe_sent_at.take() {
                                    probe_rtt_ms.store(
                                        u64::try_from(sent_at.elapsed().as_millis()).unwrap_or(u64::MAX),
                                        Ordering::Relaxed,
                                    );
                                }
                            } else {
                                router.deliver(
                                    notification.channel(),
                                    Bytes::from(notification.payload().to_owned()),
                                );
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "pubsub listener connection failed");
                            break;
                        }
                    }
                }
                _ = watchdog.tick() => {
                    if probe_sent_at.is_some_and(|sent_at| sent_at.elapsed() >= PROBE_TIMEOUT) {
                        tracing::warn!("pubsub probe timed out; forcing listener reconnect");
                        break;
                    }
                }
            }
        }
        // Connection lost or probe wedged: mark down and tell every
        // subscriber to resync (NOTIFYs missed while disconnected are
        // gone; consumers must re-query).
        connected.store(false, Ordering::Relaxed);
        router.broadcast_dropped();
        loop {
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(RECONNECT_MAX_BACKOFF);
            match sqlx::postgres::PgListener::connect_with(&pool).await {
                Ok(mut fresh) => {
                    let mut channels = router.topics();
                    channels.push(Topic::probe().as_str().to_owned());
                    if listen_all(&mut fresh, &channels).await.is_ok() {
                        listener = fresh;
                        connected.store(true, Ordering::Relaxed);
                        router.counters.reconnects.fetch_add(1, Ordering::Relaxed);
                        // Reconnect = drop signal (spec 21 section 1.1):
                        // every subscriber re-queries from the database.
                        router.broadcast_dropped();
                        backoff = Duration::from_millis(250);
                        break;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "pubsub listener reconnect failed");
                }
            }
        }
    }
}

async fn probe_publish(pool: &PgPool) -> Result<(), libredev_common::Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(Topic::probe().as_str().to_owned())
        .bind("1")
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(notify_error)
}

#[async_trait]
impl Publisher for PgListenPubsub {
    async fn publish(&self, topic: &Topic, payload: &[u8]) -> Result<(), libredev_common::Error> {
        check_payload(&self.router, payload)?;
        self.router
            .counters
            .published
            .fetch_add(1, Ordering::Relaxed);
        publish_on(&self.pool, topic, payload).await
    }

    /// Local wake only: hand the payload to this process's subscriber
    /// queues without a `NOTIFY`. Cross-replica watchers still get the
    /// wake from the transactional `pg_notify` (see [`publish_in_tx`]);
    /// duplicating it here would just double the NOTIFY volume.
    async fn publish_local(
        &self,
        topic: &Topic,
        payload: &[u8],
    ) -> Result<(), libredev_common::Error> {
        self.router
            .deliver(topic.as_str(), Bytes::copy_from_slice(payload));
        Ok(())
    }
}

#[async_trait]
impl Subscriber for PgListenPubsub {
    async fn subscribe_with_capacity(
        &self,
        topic: &Topic,
        handler: Handler,
        capacity: usize,
    ) -> Result<Subscription, libredev_common::Error> {
        // Register first (so deliveries cannot slip between LISTEN and
        // registration), then ask the supervisor to LISTEN. A failed
        // command send means the supervisor is gone; the reconnect leg
        // re-LISTENs the full registered set regardless.
        let subscription = spawn_handler(&self.router, topic, capacity, handler);
        let _ = self.commands.send(topic.as_str().to_owned());
        Ok(subscription)
    }
}

impl Pubsub for PgListenPubsub {
    fn health(&self) -> PubsubHealth {
        let counters = &self.router.counters;
        let rtt = self.probe_rtt_ms.load(Ordering::Relaxed);
        PubsubHealth {
            backend: "pg-listen",
            listener_connected: self.connected.load(Ordering::Relaxed),
            subscribers: self.router.subscriber_count(),
            published: counters.published.load(Ordering::Relaxed),
            delivered: counters.delivered.load(Ordering::Relaxed),
            dropped: counters.dropped.load(Ordering::Relaxed),
            oversized_rejected: counters.oversized_rejected.load(Ordering::Relaxed),
            colossal: counters.colossal.load(Ordering::Relaxed),
            reconnects: counters.reconnects.load(Ordering::Relaxed),
            probe_rtt_ms: (rtt > 0).then_some(rtt),
        }
    }
}

fn check_payload(router: &Router, payload: &[u8]) -> Result<(), libredev_common::Error> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        router
            .counters
            .oversized_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Err(libredev_common::Error::entity_too_large(
            MAX_PAYLOAD_BYTES as u64,
        ));
    }
    if payload.len() > COLOSSAL_PAYLOAD_BYTES {
        router.counters.colossal.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

/// Silence an unused-import warning when `TopicError` is only referenced
/// in doc links on some feature combinations.
const _: Option<TopicError> = None;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicUsize;
    use uuid::Uuid;

    #[tokio::test(start_paused = true)]
    async fn overflow_drops_newest_and_signals_dropped() {
        let pubsub = InMemoryPubsub::new(SUBSCRIBER_QUEUE_CAPACITY);
        let topic = Topic::notification(Uuid::now_v7());
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let _sub = pubsub
            .subscribe_with_capacity(
                &topic,
                handler(move |event| {
                    let sink = Arc::clone(&sink);
                    async move {
                        sink.lock()
                            .unwrap()
                            .push(matches!(event, Event::Dropped { .. }));
                    }
                }),
                4,
            )
            .await
            .expect("subscribe");
        for i in 0..10_u8 {
            pubsub
                .publish(&topic, &[i])
                .await
                .expect("publish within cap");
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        let flags = seen.lock().unwrap().clone();
        assert!(
            flags.iter().any(|dropped| *dropped),
            "Dropped must be visible"
        );
        assert!(pubsub.health().dropped >= 6, "overflow counted");
    }

    #[tokio::test]
    async fn oversized_publish_is_rejected_and_counted() {
        let pubsub = InMemoryPubsub::new(SUBSCRIBER_QUEUE_CAPACITY);
        let topic = Topic::agent_metadata_batch();
        let error = pubsub
            .publish(&topic, &vec![0_u8; MAX_PAYLOAD_BYTES + 1])
            .await
            .expect_err("oversize rejected at publish");
        assert_eq!(error.code(), libredev_common::Code::EntityTooLarge);
        assert_eq!(pubsub.health().oversized_rejected, 1);
        // At the cap: accepted, and counted as colossal.
        pubsub
            .publish(&topic, &vec![b'a'; MAX_PAYLOAD_BYTES])
            .await
            .expect("at-cap accepted");
        assert_eq!(pubsub.health().colossal, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn drop_unsubscribes() {
        let pubsub = InMemoryPubsub::new(SUBSCRIBER_QUEUE_CAPACITY);
        let topic = Topic::job_logs(Uuid::now_v7());
        let hits = Arc::new(AtomicUsize::new(0));
        let sink = Arc::clone(&hits);
        let sub = pubsub
            .subscribe(
                &topic,
                handler(move |_| {
                    let sink = Arc::clone(&sink);
                    async move {
                        sink.fetch_add(1, Ordering::Relaxed);
                    }
                }),
            )
            .await
            .expect("subscribe");
        pubsub.publish(&topic, b"wake").await.expect("publish");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        drop(sub);
        pubsub.publish(&topic, b"wake").await.expect("publish");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(hits.load(Ordering::Relaxed), 1, "unsubscribed after Drop");
    }

    #[tokio::test]
    async fn publish_without_subscribers_is_free() {
        let pubsub = InMemoryPubsub::new(SUBSCRIBER_QUEUE_CAPACITY);
        pubsub
            .publish(&Topic::probe(), b"1")
            .await
            .expect("publish with zero subscribers succeeds");
        assert_eq!(pubsub.health().delivered, 0);
    }

    #[tokio::test]
    async fn publish_local_reaches_subscribers_without_the_backend() {
        // The memory backend's local publish is its plain publish; the
        // contract that matters is that local delivery needs no backend
        // round trip (the pg override is exercised pg-gated in
        // tests/realtime_ha.rs via the wake helpers).
        let pubsub = InMemoryPubsub::new(SUBSCRIBER_QUEUE_CAPACITY);
        let topic = Topic::workspace_owner(Uuid::now_v7());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let sink = handler(move |event: Event| {
            let tx = tx.clone();
            async move {
                if let Event::Payload { payload, .. } = event {
                    tx.send(payload.to_vec()).ok();
                }
            }
        });
        let _sub = pubsub.subscribe(&topic, sink).await.expect("subscribe");
        pubsub
            .publish_local(&topic, b"wake")
            .await
            .expect("local publish");
        let payload = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("delivered without a backend")
            .expect("channel open");
        assert_eq!(payload, b"wake");
        assert_eq!(pubsub.health().published, 1, "memory publish counts once");
    }
}
