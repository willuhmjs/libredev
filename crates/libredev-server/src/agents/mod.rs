//! Workspace-agent control API: the `/api/v1/agent/*` surface the in-
//! workspace agent calls with its build-scoped `ldv_ag_` token (spec 07
//! "Agent-facing API surface"; decision F1, plain JSON, no parallel RPC).
//!
//! Sixteen client operations over seventeen routes (spec 02 "Agents
//! (control)"): `hello`, `manifest`, `startup`, `heartbeat`, `lifecycle`,
//! `GET`/`POST /log-sources`, `POST /logs/{source_id}`, `script-timings`,
//! `metadata`, `app-health`, `stats`, `connections`, `secrets/ack`, `close`,
//! and durable prebuild-claim `GET /reinit` SSE. `GET /stream` (spec 07's SSE
//! row) is not served here: the committed agent client drives ordinary
//! server-initiated work through the heartbeat `control` field, which
//! [`AgentService::push_control`] feeds.
//!
//! Route-shape authorization: the token selects the acting agent, so every
//! statement is scoped by [`AuthenticatedAgent::agent_id`] and cross-agent
//! references read as not-found.
//!
//! Epoch protocol (spec 07 "Boundary rules"): `hello` bumps a per-agent
//! connection epoch; the epoch-carrying reports (`startup`, `heartbeat`,
//! `stats`, `close`) are rejected with `409 stale_epoch` on mismatch. 409 is
//! reserved for exactly that meaning because the client maps every 409 to
//! `ApiError::StaleEpoch`. The epoch table is in-memory by design: a control
//! plane restart forces redial-and-`hello`, matching the UNLOGGED liveness
//! tables.

mod auth;
pub mod debug_proxy;
pub mod local_api_dial;
mod detail;
// CLI dotfiles lifecycle ingestion lane (reports/dotfiles-lifecycle-ingestion.md):
// owns `agents/dotfiles.rs` and the `/dotfiles-state` route registration.
mod dotfiles;
mod handlers;
mod instance_identity;
mod keyring;
mod lifecycle;
pub mod log_retention;
mod logs;
mod manifest;
mod reports;
mod reinit;
mod resource_stats;
mod startup_logs;
mod store;

pub(crate) use store::load_agent_context;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libredev_agent_api::{HeartbeatControl, LogLimits};
use uuid::Uuid;

pub use auth::{AGENT_TOKEN_LOOKUP_SQL, AuthenticatedAgent};
pub use detail::agent_detail_routes;
pub use instance_identity::{
    AgentIdentityToken, AwsInstanceIdentityToken, AwsInstanceIdentityVerifier,
    AzureInstanceIdentityToken, AzureInstanceIdentityVerifier, GoogleInstanceIdentityToken,
    GoogleInstanceIdentityVerifier, IdentityReject, IdentityVerifiers,
    InstanceIdentityExchangeResponse, InstanceIdentityService, RealAwsVerifier, RealAzureVerifier,
    RealGoogleVerifier,
};
pub use keyring::{DurableAgentKeyRing, EphemeralKeyRing, KeyRing, RingEntry};
pub use startup_logs::startup_log_routes;

pub(crate) use handlers::agent_api_routes;

/// `hello`-negotiated heartbeat cadence (spec 07 "Heartbeat": server-
/// provided, default 20s).
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: i64 = 20_000;
/// `hello`-negotiated stats cadence.
pub const DEFAULT_STATS_INTERVAL_MS: i64 = 60_000;
/// Per-agent stored-log byte cap tripping `logs_overflowed`. Mirrors the
/// reference database's `max_logs_length` default until a site setting lands
/// (spec 07 "Uncovered": server-side enforcement was never read end to end).
pub const DEFAULT_MAX_AGENT_LOG_BYTES: i64 = 1_000_000;

/// Upper bound on remembered lifecycle idempotency keys per agent.
const LIFECYCLE_KEY_MEMORY: usize = 256;
/// Upper bound on queued heartbeat control instructions per agent.
const CONTROL_QUEUE_DEPTH: usize = 8;

#[derive(Debug)]
struct EpochRecord {
    epoch: u64,
}

#[derive(Debug, Default)]
struct AppliedKeys {
    keys: HashSet<String>,
    order: VecDeque<String>,
}

impl AppliedKeys {
    fn contains(&self, key: &str) -> bool {
        self.keys.contains(key)
    }

    fn insert(&mut self, key: String) {
        if !self.keys.insert(key.clone()) {
            return;
        }
        self.order.push_back(key);
        if self.order.len() > LIFECYCLE_KEY_MEMORY
            && let Some(evicted) = self.order.pop_front()
        {
            self.keys.remove(&evicted);
        }
    }
}

/// Mounted dependencies of the agent control API: the injectable token
/// keyring plus the per-connection state that deliberately lives outside
/// relational schema (connection epochs, queued heartbeat control values,
/// Per-agent heartbeat control frames with their optional payload.
type ControlQueues = Mutex<BTreeMap<Uuid, VecDeque<(HeartbeatControl, Option<serde_json::Value>)>>>;

/// per-source log sequence numbers, lifecycle idempotency keys).
#[derive(Debug)]
pub struct AgentService {
    /// Token-hash keyring seam (spec 35 section 3).
    pub keyring: Arc<dyn KeyRing>,
    /// Lifetime stamped onto freshly minted/rotated agent credentials
    /// (`agent.token_ttl`, migration 0060 `auth_token_expires_at`).
    /// Minting paths consult this; authentication refuses expired rows.
    token_ttl: Duration,
    epochs: Mutex<BTreeMap<Uuid, EpochRecord>>,
    control: ControlQueues,
    log_seq: Mutex<BTreeMap<(Uuid, Uuid), u64>>,
    applied: Mutex<BTreeMap<Uuid, AppliedKeys>>,
    heartbeat_interval_ms: i64,
    stats_interval_ms: i64,
    limits: LogLimits,
    max_agent_log_bytes: i64,
}

impl AgentService {
    /// Construct with the given keyring and spec defaults.
    #[must_use]
    pub fn new(keyring: Arc<dyn KeyRing>) -> Self {
        Self {
            keyring,
            token_ttl: libredev_config::AgentConfig::default().token_ttl,
            epochs: Mutex::new(BTreeMap::new()),
            control: Mutex::new(BTreeMap::new()),
            log_seq: Mutex::new(BTreeMap::new()),
            applied: Mutex::new(BTreeMap::new()),
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            stats_interval_ms: DEFAULT_STATS_INTERVAL_MS,
            limits: LogLimits::default(),
            max_agent_log_bytes: DEFAULT_MAX_AGENT_LOG_BYTES,
        }
    }

    /// Stamp the deployment's `agent.token_ttl` onto every credential this
    /// service mints (bootstrap upgrade, instance-id exchange). The boot
    /// assembly passes `Deployment::agent.token_ttl`; the default matches
    /// `AgentConfig::default()` so unconfigured assemblies keep the
    /// advertised meta value honest.
    #[must_use]
    pub fn with_token_ttl(mut self, token_ttl: Duration) -> Self {
        self.token_ttl = token_ttl;
        self
    }

    /// The credential lifetime new minting/rotation stamps. Handlers bind
    /// it as a `::interval` parameter (`chrono::TimeDelta::from_std`), so
    /// the UPDATE statements stay static strings.
    #[must_use]
    pub fn token_ttl(&self) -> Duration {
        self.token_ttl
    }

    /// Override the negotiated heartbeat/stats cadence.
    #[must_use]
    pub fn with_intervals(mut self, heartbeat_interval_ms: i64, stats_interval_ms: i64) -> Self {
        self.heartbeat_interval_ms = heartbeat_interval_ms.max(100);
        self.stats_interval_ms = stats_interval_ms.max(100);
        self
    }

    /// Override the `hello`-negotiated log limits.
    #[must_use]
    pub fn with_log_limits(mut self, limits: LogLimits) -> Self {
        self.limits = limits;
        self
    }

    /// `hello`: end any previous epoch and mint the next one. Monotone per
    /// agent for the process lifetime; a server restart resets to 1 and the
    /// agent's next report fails the epoch check, forcing a fresh `hello`.
    pub(crate) fn begin_epoch(&self, agent: Uuid) -> (u64, String) {
        let session_id = Uuid::now_v7().to_string();
        let mut epochs = self.lock(&self.epochs);
        let epoch = epochs.get(&agent).map_or(1, |record| record.epoch + 1);
        epochs.insert(agent, EpochRecord { epoch });
        drop(epochs);
        // A new epoch starts a clean control queue: stale instructions for a
        // dead connection must not replay into the live one.
        self.lock(&self.control).remove(&agent);
        (epoch, session_id)
    }

    /// `409 stale_epoch` unless the report carries the live epoch (spec 07
    /// "Boundary rules"). Reserved 409 semantics: the agent client maps
    /// every 409 to a redial.
    pub(crate) fn require_epoch(&self, agent: Uuid, epoch: u64) -> Result<(), crate::ApiError> {
        let live = self.lock(&self.epochs).get(&agent).map(|r| r.epoch);
        if live == Some(epoch) {
            return Ok(());
        }
        let detail = match live {
            Some(live) => format!("reported epoch {epoch}, live epoch {live}"),
            None => format!(
                "reported epoch {epoch}, but no epoch is open (server restarted? \
                 the agent must re-hello)"
            ),
        };
        Err(crate::ApiError::from(
            libredev_common::Error::conflict(
                "stale_epoch: the control plane started a newer connection epoch",
            )
            .with_detail(detail),
        ))
    }

    /// `POST /close`: retire the epoch so late retries from the same
    /// connection conflict.
    pub(crate) fn end_epoch(&self, agent: Uuid) {
        self.lock(&self.epochs).remove(&agent);
        self.lock(&self.control).remove(&agent);
    }

    /// Queue a server-initiated instruction delivered on the next
    /// heartbeat. Control-plane modules (drain, manifest change, mesh
    /// refresh) reach the agent exclusively through this channel.
    pub fn push_control(
        &self,
        agent: Uuid,
        control: HeartbeatControl,
        payload: Option<serde_json::Value>,
    ) {
        let mut queues = self.lock(&self.control);
        let queue = queues.entry(agent).or_default();
        if queue.len() >= CONTROL_QUEUE_DEPTH {
            queue.pop_front();
        }
        queue.push_back((control, payload));
    }

    /// Live epoch for an agent, if any (observability and tests).
    #[must_use]
    pub fn current_epoch(&self, agent: Uuid) -> Option<u64> {
        self.lock(&self.epochs).get(&agent).map(|r| r.epoch)
    }

    /// True when the agent has ever been seen this process (tests).
    #[must_use]
    pub fn epoch_open(&self, agent: Uuid) -> bool {
        self.current_epoch(agent).is_some()
    }

    pub(crate) fn heartbeat_interval_ms(&self) -> i64 {
        self.heartbeat_interval_ms
    }

    pub(crate) fn stats_interval_ms(&self) -> i64 {
        self.stats_interval_ms
    }

    pub(crate) fn log_limits(&self) -> &LogLimits {
        &self.limits
    }

    pub(crate) fn max_agent_log_bytes(&self) -> i64 {
        self.max_agent_log_bytes
    }

    /// Take the next queued heartbeat control value (`None` when idle).
    pub(crate) fn take_control(
        &self,
        agent: Uuid,
    ) -> Option<(HeartbeatControl, Option<serde_json::Value>)> {
        let mut queues = self.lock(&self.control);
        let queue = queues.get_mut(&agent)?;
        let next = queue.pop_front();
        if queue.is_empty() {
            queues.remove(&agent);
        }
        next
    }

    /// Highest exclusive sequence the server has durably accepted for one
    /// log source (replay dedup basis).
    pub(crate) fn expected_log_seq(&self, agent: Uuid, source: Uuid) -> u64 {
        self.lock(&self.log_seq)
            .get(&(agent, source))
            .copied()
            .unwrap_or(0)
    }

    /// Advance the per-source high-water sequence.
    pub(crate) fn advance_log_seq(&self, agent: Uuid, source: Uuid, next: u64) {
        let mut seqs = self.lock(&self.log_seq);
        let entry = seqs.entry((agent, source)).or_insert(0);
        *entry = (*entry).max(next);
    }

    /// True when this idempotency key was already applied for the agent.
    pub(crate) fn lifecycle_key_seen(&self, agent: Uuid, key: &str) -> bool {
        self.lock(&self.applied)
            .get(&agent)
            .is_some_and(|a| a.contains(key))
    }

    /// Remember an applied lifecycle idempotency key.
    pub(crate) fn mark_lifecycle_key(&self, agent: Uuid, key: String) {
        self.lock(&self.applied)
            .entry(agent)
            .or_default()
            .insert(key);
    }

    /// Forget everything about an agent (tests, hard delete paths).
    pub fn reset(&self, agent: Uuid) {
        self.lock(&self.epochs).remove(&agent);
        self.lock(&self.control).remove(&agent);
        self.lock(&self.applied).remove(&agent);
        let mut seqs = self.lock(&self.log_seq);
        seqs.retain(|(a, _), _| *a != agent);
    }

    #[allow(clippy::unused_self)] // method-call syntax at every service call site
    fn lock<'m, T>(&self, mutex: &'m Mutex<T>) -> std::sync::MutexGuard<'m, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The agent control routes, mounted at `/agent/*` relative to `/api/v1`.
/// `service` carries the token keyring seam; the boot assembly passes a
/// [`DurableAgentKeyRing`] over the durable `encryption_keys` ring, so every
/// credential this nest mints verifies through the shared live view
/// (spec 35 section 6 P5). The public cloud instance-identity exchange
/// routes (`/agent/exchange/{aws,azure,google}-instance-identity`) share the
/// nest, the keyring, and the service's `agent.token_ttl` through their own
/// service handle.
pub fn agent_routes(service: Arc<AgentService>) -> axum::Router<crate::AppState> {
    agent_routes_with_verifiers(service, Arc::new(IdentityVerifiers::production()))
}

/// Same mount as [`agent_routes`] but with injected provider verifiers;
/// tests drive the exchange routes against fakes through this seam.
pub fn agent_routes_with_verifiers(
    service: Arc<AgentService>,
    verifiers: Arc<IdentityVerifiers>,
) -> axum::Router<crate::AppState> {
    let identity = Arc::new(
        InstanceIdentityService::with_verifiers(service.keyring.clone(), verifiers)
            .with_token_ttl(service.token_ttl()),
    );
    axum::Router::new().nest(
        "/agent",
        agent_api_routes()
            .merge(instance_identity::instance_identity_routes(identity))
            .merge(reinit::reinit_routes())
            .layer(tower_http::add_extension::AddExtensionLayer::new(service)),
    )
}

/// Convenience assembly with the ephemeral dev ring: matches today's
/// router.rs signature while durable keyring resolution is pending.
pub fn agent_routes_default() -> axum::Router<crate::AppState> {
    agent_routes(Arc::new(AgentService::new(Arc::new(
        EphemeralKeyRing::dev(),
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_ttl_defaults_to_the_advertised_config_and_builder_overrides() {
        let service = AgentService::new(Arc::new(EphemeralKeyRing::dev()));
        assert_eq!(
            service.token_ttl(),
            libredev_config::AgentConfig::default().token_ttl,
            "an unconfigured service must match the value /api/v1/config advertises"
        );
        let service = service.with_token_ttl(Duration::from_secs(5));
        assert_eq!(service.token_ttl(), Duration::from_secs(5));
    }

    #[test]
    fn epochs_are_monotone_and_replacing_drops_queued_control() {
        let service = AgentService::new(Arc::new(EphemeralKeyRing::dev()));
        let agent = Uuid::new_v4();
        let (first, _) = service.begin_epoch(agent);
        service.push_control(agent, HeartbeatControl::Shutdown, None);
        let (second, _) = service.begin_epoch(agent);
        assert_eq!((first, second), (1, 2));
        assert!(
            service.take_control(agent).is_none(),
            "a new epoch must not inherit queued control"
        );
        assert!(service.require_epoch(agent, second).is_ok());
        assert!(service.require_epoch(agent, first).is_err());
        service.end_epoch(agent);
        assert!(service.require_epoch(agent, second).is_err());
    }

    #[test]
    fn lifecycle_key_memory_evicts_oldest() {
        let mut applied = AppliedKeys::default();
        for index in 0..(LIFECYCLE_KEY_MEMORY + 5) {
            applied.insert(format!("key-{index}"));
        }
        assert!(!applied.contains("key-0"));
        assert!(applied.contains(&format!("key-{}", LIFECYCLE_KEY_MEMORY + 4)));
    }
}
