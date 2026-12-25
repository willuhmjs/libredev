//! The devcontainer controller (spec 38 sections 1, 3, 6, 7, 12): the
//! [`DevcontainerExecutor`] implementation that talks to the Docker Engine
//! over the hand-rolled unix-socket client, plus reconcile sweeps, daemon
//! gating, and child agent-exec supervision.
//!
//! Scope discipline:
//!
//! - Every verb starts at the daemon gate ([`DockerController::daemon_gate`]):
//!   a dead daemon raises the LDC01 shape (503 naming the socket path in
//!   the detail) and freezes management to one backoff ping per 30s so no
//!   retry storm hits a recovering daemon (spec 38 section 12).
//! - Policy is checked before the daemon is ever asked (registry allow/deny
//!   to LDC03, caps/GPU/container counts to LDC06), and the row records
//!   only facts the daemon or the config actually produced: parsed `image`,
//!   `config_hash`, and a best-effort `image_digest` resolved from the pull
//!   stream, never a fabricated digest (spec 38 section 6).
//! - The child's reserved `devcontainer` log source is the single sink for
//!   lifecycle output and supervision notes (spec 38 section 9 family (a));
//!   writes reuse the agent API's sequence bookkeeping so one monotonic
//!   counter per source covers the agent-shipped and server-written
//!   families alike.
//! - Locking: child transitions serialize on one in-process per-child
//!   mutex. Spec 38 section 12 sketches one advisory lock per workspace;
//!   single-replica v1 (spec 08) makes the in-process lock equivalent for
//!   the transitions this lane drives. The recorded deviation stands: a
//!   DB advisory lock is the multi-replica follow-up.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sqlx::PgPool;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use libredev_agent_api::HeartbeatControl;
use libredev_agent_token::AgentToken;
use libredev_types::DevcontainerStatus;

use crate::ApiError;
use crate::AppState;
use crate::agents::AgentService;
use crate::audit::AuditEvent;

use super::config::{self, ParsedConfig};
use super::docker::{
    self, AGENT_BINARY_PATH, ContainerSpec, DockerClient, DockerError, ExecCreateRequest,
    HostConfig, UnixTransport,
};
use super::labels;
use super::mux::MuxDecoder;
use super::store::{self, DevcontainerRow};
use super::{DevcontainerExecutor, error_detail};

/// Reconnect window for one bootstrap credential (spec 38 section 12: the
/// credential is absolute-expiry 60s).
pub const BOOTSTRAP_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Maximum fresh token/hash/expiry attempts in one injection. Exhaustion
/// withholds plaintext and leaves the later supervision backoff in control.
const BOOTSTRAP_MINT_ATTEMPTS: usize = 3;
/// Control-plane drain window before `docker stop` (spec 38 section 12:
/// `control: shutdown` with a 15s total deadline).
pub const DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);
/// `docker stop` grace (spec 38 section 3 deletion ordering: 10s).
pub const DOCKER_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(10);
/// Re-injection backoff for supervision (spec 38 section 3 step 7: 5s).
pub const SUPERVISION_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);
/// Liveness poll cadence while a supervised child is connected.
pub const SUPERVISION_POLL: std::time::Duration = std::time::Duration::from_secs(5);
/// Consecutive failed injections before parking with LDC04.
pub const SUPERVISION_MAX_ATTEMPTS: u32 = 10;
/// Management freeze window while the daemon is down; one probe per window
/// (spec 38 section 12).
pub const DAEMON_FREEZE: std::time::Duration = std::time::Duration::from_secs(30);
/// Reconcile sweep cadence (spec 38 section 3: every 10 minutes and at
/// server start).
pub const RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);
/// Drain liveness poll cadence.
const DRAIN_POLL: std::time::Duration = std::time::Duration::from_millis(250);
/// Bounds for waiting out the daemon's name release after a remove of a
/// killed container (the DELETE answers before the name store lets go).
const NAME_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const NAME_RELEASE_POLL: std::time::Duration = std::time::Duration::from_millis(200);
/// Upper bound on rows one sweep pass touches; the backlog drains across
/// passes (and the sweep re-runs every 10 minutes).
const SWEEP_BATCH: i64 = 256;
/// One log line flushes early once it reaches this size.
const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
/// Tail of lifecycle command output parked into the row error.
const LIFECYCLE_TAIL_BYTES: usize = 4 * 1024;
/// Environment variable naming the host path of the release agent binary
/// the controller uploads (spec 38 section 3 step 5). The spec's config
/// table (section 6) carries no binary-path field, so the release artifact
/// location is an operator-supplied environment input.
pub const AGENT_BINARY_ENV: &str = "LIBREDEV_DEVCONTAINERS_AGENT_BINARY";

/// Deployment knobs the controller acts on (spec 38 sections 6 and 7).
#[derive(Debug, Clone)]
pub struct ControllerConfig {
    /// `devcontainers_docker_host`; empty defers to `DOCKER_HOST` then the
    /// default socket (DECISION-B).
    pub docker_host: String,
    /// `devcontainers_registry_allowlist` (empty means deny everything).
    pub registry_allowlist: Vec<String>,
    /// `devcontainers_registry_denylist` (wins over the allowlist).
    pub registry_denylist: Vec<String>,
    /// `devcontainers_max_containers_per_workspace`.
    pub max_containers_per_workspace: i32,
    /// `devcontainers_gpu_enabled`.
    pub gpu_enabled: bool,
    /// `devcontainers_child_cpu_default_milli` (0 = unset).
    pub child_cpu_default_milli: i32,
    /// `devcontainers_child_cpu_max_milli` (0 = unlimited).
    pub child_cpu_max_milli: i32,
    /// `devcontainers_child_memory_default_mb` (0 = unset).
    pub child_memory_default_mb: i32,
    /// `devcontainers_child_memory_max_mb` (0 = unlimited).
    pub child_memory_max_mb: i32,
    /// Host path of the release `libredev_agent` binary the controller
    /// uploads into children (spec 38 section 3 step 5). `None` fails
    /// create with a clear deployment-config message.
    pub agent_binary: Option<PathBuf>,
}

impl ControllerConfig {
    /// Project the deployment config onto the controller surface, including
    /// the agent-binary path (`devcontainers_agent_binary`, whose env knob is
    /// [`AGENT_BINARY_ENV`]).
    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        let config = &state.config;
        Self {
            docker_host: config.devcontainers_docker_host.clone(),
            registry_allowlist: config.devcontainers_registry_allowlist.clone(),
            registry_denylist: config.devcontainers_registry_denylist.clone(),
            max_containers_per_workspace: config.devcontainers_max_containers_per_workspace,
            gpu_enabled: config.devcontainers_gpu_enabled,
            child_cpu_default_milli: config.devcontainers_child_cpu_default_milli,
            child_cpu_max_milli: config.devcontainers_child_cpu_max_milli,
            child_memory_default_mb: config.devcontainers_child_memory_default_mb,
            child_memory_max_mb: config.devcontainers_child_memory_max_mb,
            agent_binary: config
                .devcontainers_agent_binary
                .as_deref()
                .map(PathBuf::from),
        }
    }
}

/// The controller: one per replica, installed with
/// [`super::install_executor`] at boot and backgrounded with
/// [`DockerController::spawn_background`] (spec 38 section 12: safe to run
/// on one replica at a time).
#[derive(Clone)]
pub struct DockerController {
    inner: Arc<Inner>,
}

struct Inner {
    db: PgPool,
    /// Durable audit sink: the first container start writes the spec 38
    /// section 13 `create` event with the server as actor.
    audit: Arc<crate::audit::AuditRecorder>,
    docker: DockerClient,
    agents: Arc<AgentService>,
    access_url: String,
    config: ControllerConfig,
    /// The socket path resolved at boot, carried into every LDC01 message
    /// (spec 38 section 12: the detail must name the socket to mount).
    socket_path: String,
    daemon_down: AtomicBool,
    /// Instant of the last daemon probe outcome (freeze-window anchor).
    last_daemon_check: std::sync::Mutex<std::time::Instant>,
    /// Live supervision tokens by child agent id.
    children: std::sync::Mutex<BTreeMap<Uuid, CancellationToken>>,
    /// One transition lock per child (lifecycle verbs vs supervision).
    child_locks: std::sync::Mutex<BTreeMap<Uuid, Arc<AsyncMutex<()>>>>,
}

struct FreshBootstrap {
    token: AgentToken,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Run a bounded series of independent mint attempts. `Ok(None)` from one
/// attempt drops that attempt's plaintext and asks for completely fresh
/// material; only `Ok(Some(value))` escapes the retry boundary.
async fn retry_fresh_bootstrap<T, E, F, Fut>(
    max_attempts: usize,
    mut attempt: F,
) -> Result<Option<T>, E>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<Option<T>, E>>,
{
    for attempt_index in 0..max_attempts {
        if let Some(fresh) = attempt(attempt_index).await? {
            return Ok(Some(fresh));
        }
    }
    Ok(None)
}

/// Generate and hash outside the database locks, but never return plaintext
/// unless the guarded store write commits with a still-live absolute expiry.
/// A lock wait that consumes one expiry therefore causes a fresh token, hash,
/// and expiry on the next attempt instead of an immediately dead injection.
async fn mint_bootstrap_with_retry(
    db: &PgPool,
    id: Uuid,
    keyring: &dyn crate::agents::KeyRing,
    ttl: std::time::Duration,
    max_attempts: usize,
) -> Result<Option<FreshBootstrap>, libredev_common::Error> {
    let ttl = chrono::Duration::from_std(ttl)
        .map_err(|error| libredev_common::Error::internal(error.to_string()))?;
    retry_fresh_bootstrap(max_attempts, move |_| async move {
        let token = AgentToken::generate()
            .map_err(|error| libredev_common::Error::internal(error.to_string()))?;
        let token_hash = keyring
            .hash(&token)
            .map_err(|error| libredev_common::Error::internal(error.to_string()))?;
        let expires_at = chrono::Utc::now() + ttl;
        let minted = store::mint_bootstrap(db, id, &token_hash, expires_at, keyring).await?;
        let fresh = minted.then_some(FreshBootstrap { token, expires_at });
        Ok::<Option<FreshBootstrap>, libredev_common::Error>(fresh)
    })
    .await
}

impl DockerController {
    /// Build the controller over the resolved unix socket. A non-unix
    /// endpoint is refused here, at boot (spec 38 section 14: unix sockets
    /// only), not at first use.
    ///
    /// # Errors
    ///
    /// Returns the LDC01-class failure for an unresolvable socket path.
    pub fn new(
        db: PgPool,
        audit: Arc<crate::audit::AuditRecorder>,
        agents: Arc<AgentService>,
        access_url: String,
        config: ControllerConfig,
    ) -> Result<Self, ApiError> {
        let configured =
            (!config.docker_host.trim().is_empty()).then_some(config.docker_host.as_str());
        let client = UnixTransport::client_from_environment(configured).map_err(|error| {
            ApiError::from(
                libredev_common::Error::unavailable(
                    "LDC01: devcontainers_docker_host must be a unix socket path",
                )
                .with_detail(error.to_string()),
            )
        })?;
        let socket_path =
            docker::resolve_socket_path(configured, std::env::var("DOCKER_HOST").ok().as_deref())
                .map_or_else(
                    |_| docker::DEFAULT_DOCKER_SOCKET.to_owned(),
                    |path| path.display().to_string(),
                );
        Ok(Self::with_client(
            db,
            audit,
            agents,
            access_url,
            config,
            client,
            socket_path,
        ))
    }

    /// Test seam: drive the controller over any transport.
    #[must_use]
    pub fn with_client(
        db: PgPool,
        audit: Arc<crate::audit::AuditRecorder>,
        agents: Arc<AgentService>,
        access_url: String,
        config: ControllerConfig,
        docker: DockerClient,
        socket_path: String,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                db,
                audit,
                docker,
                agents,
                access_url,
                config,
                socket_path,
                daemon_down: AtomicBool::new(false),
                last_daemon_check: std::sync::Mutex::new(std::time::Instant::now()),
                children: std::sync::Mutex::new(BTreeMap::new()),
                child_locks: std::sync::Mutex::new(BTreeMap::new()),
            }),
        }
    }

    /// Reload the row after the child lock is held. Lifecycle handlers read
    /// the row before queueing behind the lock, so a create that was still
    /// running when they arrived may have recorded a different (or first)
    /// `container_id` in the meantime; drain, stop, and remove must target
    /// the current container, not the snapshot. If the row is gone (removed
    /// while queued), the caller proceeds with the stale copy and the docker
    /// layer's missing-tolerant steps settle it.
    async fn fresh_row(&self, row: &DevcontainerRow) -> DevcontainerRow {
        match store::get_child(
            &self.inner.db,
            row.id,
            row.parent_agent_id,
            row.organization_id,
        )
        .await
        {
            Ok(Some(fresh)) => fresh,
            Ok(None) => row.clone(),
            Err(error) => {
                tracing::warn!(%error, devcontainer = %row.id, "lifecycle row reload failed; using the queued snapshot");
                row.clone()
            }
        }
    }

    fn child_lock(&self, child_agent_id: Uuid) -> Arc<AsyncMutex<()>> {
        let mut locks = self.inner.child_locks.lock().expect("child locks lock");
        locks
            .entry(child_agent_id)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Install this controller into the process-wide executor slot.
    /// Returns `false` when one is already installed (first wins).
    #[must_use]
    pub fn install(&self) -> bool {
        super::install_executor(Arc::new(Self {
            inner: Arc::clone(&self.inner),
        }))
    }

    /// Boot the background work: the immediate boot reconcile plus the
    /// 10-minute sweep (spec 38 section 3), and the 30s daemon ping that
    /// maintains the frozen-management posture and logs recovery (spec 38
    /// section 12; the health-section report itself belongs to the health
    /// lane).
    pub fn spawn_background(self: &Arc<Self>, tasks: &mut Vec<JoinHandle<()>>) {
        let sweeper = Arc::clone(&self.inner);
        let sweeper = DockerController { inner: sweeper };
        tasks.push(tokio::spawn(async move {
            loop {
                sweeper.reconcile().await;
                tokio::time::sleep(RECONCILE_INTERVAL).await;
            }
        }));
        let prober = DockerController {
            inner: Arc::clone(&self.inner),
        };
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(DAEMON_FREEZE).await;
                let _ = prober.daemon_gate().await;
            }
        }));
    }

    /// The daemon gate: cheap while frozen, probing once per freeze window
    /// (spec 38 section 12). A reachable daemon clears the frozen state.
    ///
    /// # Errors
    ///
    /// 503-class LDC01 naming the socket path whenever the daemon is not
    /// currently usable.
    pub async fn daemon_gate(&self) -> Result<(), ApiError> {
        let now = std::time::Instant::now();
        let frozen = {
            let last = self.inner.last_daemon_check.lock().expect("daemon lock");
            self.inner.daemon_down.load(Ordering::SeqCst)
                && now.duration_since(*last) < DAEMON_FREEZE
        };
        if frozen {
            return Err(self.ldc01());
        }
        let reachable = self
            .inner
            .docker
            .ping()
            .await
            .map_err(|error| self.map_daemon_error(&error, "ping"))?;
        *self.inner.last_daemon_check.lock().expect("daemon lock") = now;
        if !reachable {
            self.inner.daemon_down.store(true, Ordering::SeqCst);
            return Err(self.ldc01());
        }
        if self.inner.daemon_down.swap(false, Ordering::SeqCst) {
            tracing::info!(
                socket = %self.inner.socket_path,
                "docker daemon recovered; devcontainer management resumes"
            );
        }
        Ok(())
    }

    /// The full reconcile pass: orphan reap, adoption, missing-container
    /// sweep, and startable children (spec 38 section 3 "Orphan reaping"
    /// plus section 12 "Server restart").
    pub async fn reconcile(&self) {
        if let Err(error) = self.daemon_gate().await {
            tracing::warn!(
                error = %error.error.message(),
                "devcontainer reconcile skipped: the daemon is unavailable"
            );
            return;
        }
        let listed = match self
            .inner
            .docker
            .list_containers(&[format!(
                "{}={}",
                labels::LABEL_DEVCONTAINER,
                labels::LABEL_DEVCONTAINER_VALUE
            )])
            .await
        {
            Ok(listed) => listed,
            Err(error) => {
                let mapped = self.map_daemon_error(&error, "container list");
                tracing::warn!(error = %mapped.error.message(), "devcontainer reconcile listing failed");
                return;
            }
        };
        let rows = match store::list_live_rows(&self.inner.db, SWEEP_BATCH).await {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error, "devcontainer reconcile row scan failed");
                return;
            }
        };

        // Containers the server no longer has a live row for are reaped,
        // audit-free, logged at warn (spec 38 section 3: "covers a server
        // crash between create and insert").
        let mut adopted: Vec<DevcontainerRow> = Vec::new();
        for entry in &listed {
            let Some(child_agent) = labels_child_agent(&entry.labels) else {
                tracing::warn!(
                    container = %entry.id,
                    "devcontainer-labelled container with an unreadable child label; leaving it alone"
                );
                continue;
            };
            let row = match store::get_by_agent(&self.inner.db, child_agent).await {
                Ok(Some(row)) => row,
                Ok(None) => {
                    tracing::warn!(
                        container = %entry.id,
                        %child_agent,
                        "reaping orphan devcontainer container: no live row"
                    );
                    self.force_reap(&entry.id).await;
                    continue;
                }
                Err(error) => {
                    tracing::warn!(%error, "devcontainer orphan scan failed");
                    continue;
                }
            };
            // Labels and the row must agree before any operation (spec 38
            // section 14); disagreement is operator-visible corruption, not
            // something to guess at.
            let agrees = entry
                .labels
                .get(labels::LABEL_WORKSPACE_ID)
                .map(String::as_str)
                == Some(row.workspace_id.to_string().as_str())
                && entry
                    .labels
                    .get(labels::LABEL_PARENT_AGENT)
                    .map(String::as_str)
                    == Some(row.parent_agent_id.to_string().as_str())
                && entry
                    .labels
                    .get(labels::LABEL_CHILD_AGENT)
                    .map(String::as_str)
                    == Some(row.agent_id.to_string().as_str());
            if !agrees {
                tracing::error!(
                    container = %entry.id,
                    devcontainer = %row.id,
                    "container labels disagree with the row; refusing to manage it"
                );
                continue;
            }
            let claims_it = row
                .container_id
                .as_deref()
                .is_some_and(|claimed| container_matches(claimed, &entry.id));
            if claims_it {
                if entry.is_running() {
                    adopted.push(row.clone());
                }
            } else {
                // The row claims another (or no) container: this one is a
                // leftover of a crashed create/recreate.
                tracing::warn!(
                    container = %entry.id,
                    devcontainer = %row.id,
                    "reaping stale devcontainer container: the row claims a different id"
                );
                self.force_reap(&entry.id).await;
            }
        }

        // Live rows whose container is gone flip `stopped` with the fixed
        // explanation (spec 38 section 3).
        let missing: Vec<String> = rows
            .iter()
            .filter(|row| {
                row.container_id.as_deref().is_some_and(|claimed| {
                    !listed.iter().any(|e| container_matches(claimed, &e.id))
                })
            })
            .filter_map(|row| row.container_id.clone())
            .collect();
        for id in &missing {
            if let Some(row) = rows
                .iter()
                .find(|r| r.container_id.as_deref() == Some(id.as_str()))
            {
                self.stop_supervisor(row.agent_id);
            }
        }
        if !missing.is_empty()
            && let Err(error) =
                store::mark_missing_containers_stopped(&self.inner.db, &missing).await
        {
            tracing::warn!(%error, "devcontainer missing-container sweep failed");
        }

        // Adoption: live containers with a live row and no supervisor
        // re-enter supervision; an adopted child whose agent died during
        // the outage is re-injected by the supervisor (spec 38 section 12
        // "Server restart").
        for row in adopted {
            if row.status == super::store::status_to_str(DevcontainerStatus::Stopped)
                || row.status == super::store::status_to_str(DevcontainerStatus::Deleting)
            {
                continue;
            }
            let has_supervisor = self
                .inner
                .children
                .lock()
                .expect("children lock")
                .contains_key(&row.agent_id);
            if !has_supervisor {
                tracing::info!(devcontainer = %row.id, "adopting live devcontainer at reconcile");
                self.spawn_supervisor(row, true);
            }
        }

        // Children that never started (apply placeholders whose parent is
        // connected): the parent-ready kick (spec 38 section 3 start-on-ready
        // ordering) drives the normal path; this sweep is its safety net on
        // boot and every 10 minutes.
        self.start_startable(None).await;
    }

    /// Create every startable child, optionally scoped to one parent agent
    /// (the `ready`-report kick passes a parent, the sweep passes `None`).
    async fn start_startable(&self, for_parent: Option<uuid::Uuid>) {
        let startable =
            match store::list_startable_children(&self.inner.db, for_parent, SWEEP_BATCH).await {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(%error, "devcontainer startable scan failed");
                    return;
                }
            };
        for row in startable {
            if self.inner.daemon_down.load(Ordering::SeqCst) {
                break;
            }
            let lock = self.child_lock(row.agent_id);
            let _guard = lock.lock().await;
            if let Err(error) = self.create_child(&row).await {
                let message = error_detail(&error);
                tracing::warn!(devcontainer = %row.id, %message, "devcontainer start failed");
                if let Err(status_error) =
                    store::set_status(&self.inner.db, row.id, DevcontainerStatus::Error, &message)
                        .await
                {
                    tracing::warn!(%status_error, "devcontainer error status write failed");
                }
                self.log_line(row.agent_id, "error", &message).await;
            }
        }
    }

    fn ldc01(&self) -> ApiError {
        ApiError::from(
            libredev_common::Error::unavailable(format!(
                "LDC01: the Docker socket at {} is not responding; mount it or set \
                 devcontainers_docker_host",
                self.inner.socket_path
            ))
            .with_detail("the devcontainer daemon probe failed; management retries every 30s"),
        )
    }

    fn map_daemon_error(&self, error: &DockerError, what: &str) -> ApiError {
        if error.is_daemon_unreachable() {
            self.inner.daemon_down.store(true, Ordering::SeqCst);
            *self.inner.last_daemon_check.lock().expect("daemon lock") = std::time::Instant::now();
            return self.ldc01();
        }
        tracing::warn!(%error, what, "docker daemon refused a devcontainer request");
        ApiError::from(
            libredev_common::Error::internal(format!(
                "LDC02: the Docker daemon refused the {what} request"
            ))
            .with_detail(error.to_string()),
        )
    }

    /// Reserved-source write through the shared monotonic counter (spec 38
    /// section 9: "the same (`source_id`, `seq_from`) dedupe protocol ... from
    /// a server-side monotonic counter").
    async fn log_line(&self, child_agent_id: Uuid, level: &str, output: &str) {
        if child_agent_id.is_nil() {
            return;
        }
        let source = store::reserved_log_source_id(child_agent_id);
        if let Err(error) =
            store::append_reserved_log_line(&self.inner.db, child_agent_id, level, output).await
        {
            tracing::warn!(%child_agent_id, %error, "devcontainer reserved-log write failed");
            return;
        }
        let next = self.inner.agents.expected_log_seq(child_agent_id, source) + 1;
        self.inner
            .agents
            .advance_log_seq(child_agent_id, source, next);
    }

    /// Resolve the parent agent's container through the template label
    /// (`libredev.workspace_id`, the contract of
    /// `examples/templates/docker-devcontainer/main.tf`).
    async fn parent_container(&self, row: &DevcontainerRow) -> Result<String, ApiError> {
        let filter = format!("{}={}", labels::PARENT_LABEL_WORKSPACE_ID, row.workspace_id);
        let listed = self
            .inner
            .docker
            .list_containers(&[filter])
            .await
            .map_err(|error| self.map_daemon_error(&error, "parent lookup"))?;
        listed
            .iter()
            .find(|entry| entry.is_running())
            .or(listed.first())
            .map(|entry| entry.id.clone())
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::internal(format!(
                    "LDC02: no container carries the workspace label for {}",
                    row.workspace_id
                )))
            })
    }

    /// The parent's network wiring: the network the parent runs on (children
    /// join it as siblings, spec 38 section 3 step 3) and the parent's extra
    /// host mappings. `/etc/hosts` is per-container even inside a shared
    /// network namespace, so without the copied mappings the child cannot
    /// resolve the host-gateway name the parent's dial URL uses (observed
    /// live: the child agent dialed forever and never connected). Absent
    /// values keep the daemon defaults.
    async fn parent_network(&self, parent_id: &str) -> (Option<String>, Option<Vec<String>>) {
        let Ok(inspect) = self.inner.docker.inspect_container(parent_id).await else {
            return (None, None);
        };
        let mode = (!inspect.host_config.network_mode.is_empty())
            .then_some(inspect.host_config.network_mode);
        let extra_hosts = (!inspect.host_config.extra_hosts.is_empty())
            .then_some(inspect.host_config.extra_hosts);
        (mode, extra_hosts)
    }

    /// Step 1 of the create sequence: the config bytes from the parent
    /// container. Parse failures surface as LDC07 in [`Self::create_child`].
    async fn read_config(
        &self,
        row: &DevcontainerRow,
        parent_id: &str,
    ) -> Result<Vec<u8>, ApiError> {
        let archive = match self
            .inner
            .docker
            .download_archive(parent_id, &row.config_path)
            .await
        {
            Ok(archive) => archive,
            Err(error) if error.api_status() == Some(404) => {
                return Err(ApiError::from(libredev_common::Error::validation(format!(
                    "LDC07: devcontainer.json not found at {} in the parent container",
                    row.config_path
                ))));
            }
            Err(error) => return Err(self.map_daemon_error(&error, "archive download")),
        };
        config::tar_single_file(&archive).map_err(|error| {
            ApiError::from(
                libredev_common::Error::validation(
                    "LDC07: the devcontainer config archive could not be read",
                )
                .with_detail(error),
            )
        })
    }

    /// Registry gate (spec 38 section 6): denylist wins, an empty allowlist
    /// denies everything; the daemon is never contacted for a refused pull.
    fn check_registry(&self, reference: &str) -> Result<(), ApiError> {
        docker::registry_policy(
            reference,
            &self.inner.config.registry_allowlist,
            &self.inner.config.registry_denylist,
        )
        .map_err(|violation| {
            ApiError::from(libredev_common::Error::forbidden(format!(
                "LDC03: registry {} is not permitted for image {}",
                violation.registry, violation.reference
            )))
        })
    }

    /// Spec 38 section 7: requested-or-default limits checked against the
    /// deployment caps. Over-cap fails naming the knob; values are never
    /// silently clamped. Returns `(cpu_milli, memory_mb, gpu_ids)`.
    async fn resolve_limits(
        &self,
        row: &DevcontainerRow,
    ) -> Result<(Option<i64>, Option<i64>, Vec<String>), ApiError> {
        let config = &self.inner.config;
        let cpu = row
            .cpu_limit_milli
            .map(i64::from)
            .or((config.child_cpu_default_milli > 0)
                .then(|| i64::from(config.child_cpu_default_milli)));
        if let Some(cpu) = cpu
            && config.child_cpu_max_milli > 0
            && cpu > i64::from(config.child_cpu_max_milli)
        {
            return Err(too_large(
                "cpu_limit_milli",
                cpu,
                "devcontainers_child_cpu_max_milli",
                i64::from(config.child_cpu_max_milli),
            ));
        }
        let memory = row
            .memory_limit_mb
            .map(i64::from)
            .or((config.child_memory_default_mb > 0)
                .then(|| i64::from(config.child_memory_default_mb)));
        if let Some(memory) = memory
            && config.child_memory_max_mb > 0
            && memory > i64::from(config.child_memory_max_mb)
        {
            return Err(too_large(
                "memory_limit_mb",
                memory,
                "devcontainers_child_memory_max_mb",
                i64::from(config.child_memory_max_mb),
            ));
        }
        let gpu_ids = store::gpu_ids_for(&self.inner.db, row.id)
            .await
            .map_err(ApiError::from)?;
        if !gpu_ids.is_empty() && !config.gpu_enabled {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "LDC06: the child requests GPUs but devcontainers_gpu_enabled is false",
            )));
        }
        Ok((cpu, memory, gpu_ids))
    }

    /// The full create sequence for one row (spec 38 section 3 steps 1-7),
    /// assuming the per-child lock is held and the daemon gate passed. The
    /// supervisor's opening iteration is step 7.
    async fn create_child(&self, row: &DevcontainerRow) -> Result<(), ApiError> {
        let parent_id = self.parent_container(row).await?;
        let (network, extra_hosts) = self.parent_network(&parent_id).await;

        let config_bytes = self.read_config(row, &parent_id).await?;
        let hash = config::config_hash(&config_bytes);
        let parsed = config::parse_devcontainer_json(&config_bytes).map_err(|error| {
            ApiError::from(libredev_common::Error::validation(error.to_string()))
        })?;

        self.check_registry(&parsed.image)?;
        let pull = self
            .inner
            .docker
            .pull_image(&parsed.image)
            .await
            .map_err(|error| self.map_daemon_error(&error, "pull"))?;
        // A pull of an already-current image reports no digest: keep the
        // recorded truth, and never invent one (spec 38 section 6).
        let digest = pull.or_else(|| row.image_digest.clone());

        let (cpu, memory, gpu_ids) = self.resolve_limits(row).await?;
        let live = store::count_containers_for_workspace(&self.inner.db, row.workspace_id, row.id)
            .await
            .map_err(ApiError::from)?;
        if live >= i64::from(self.inner.config.max_containers_per_workspace) {
            return Err(ApiError::from(libredev_common::Error::forbidden(format!(
                "LDC06: the workspace already runs {live} devcontainer(s); \
                 devcontainers_max_containers_per_workspace is {}",
                self.inner.config.max_containers_per_workspace
            ))));
        }

        store::stamp_resolution(
            &self.inner.db,
            row.id,
            &parsed.image,
            &hash,
            digest.as_deref(),
            DevcontainerStatus::Starting,
            "",
        )
        .await
        .map_err(ApiError::from)?;
        self.log_line(
            row.agent_id,
            "info",
            &format!("pull complete: {}", parsed.image),
        )
        .await;

        let env: Vec<String> = parsed
            .container_env
            .iter()
            .filter(|(name, _)| !docker::is_container_bound_scrubbed(name))
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let spec = ContainerSpec {
            image: parsed.image.clone(),
            // The devcontainer CLI keeps children alive the same way:
            // override the image CMD with `sleep infinity` (a bare shell
            // CMD exits immediately without a TTY, killing the child
            // before its first exec). v1 does not model `command` or
            // `overrideCommand`, so the override is unconditional.
            cmd: vec!["sleep".to_owned(), "infinity".to_owned()],
            env,
            labels: labels::devcontainer_labels(
                row.workspace_id,
                row.parent_agent_id,
                row.agent_id,
            ),
            user: parsed.remote_user.clone(),
            host_config: HostConfig {
                network_mode: network,
                extra_hosts,
                ..docker::host_config_limits(cpu.map(i64::cast_unsigned), memory, &gpu_ids)
            },
        };
        let name = labels::child_container_name(row.agent_id);
        let created = match self.inner.docker.create_container(&name, &spec).await {
            Ok(created) => created,
            Err(error) if error.api_status() == Some(409) => {
                // The deterministic name belongs to a container this row
                // owns but lost track of: a removal that never landed (the
                // stop had to kill at its grace timeout) or a create that
                // crashed after the daemon call. Inspect the holder and
                // reap only if its labels verifiably name THIS child
                // (workspace, parent, child all agree — spec 38 section 14
                // fail-closed), then retry the create once.
                let reclaimable = match self.inner.docker.inspect_container(&name).await {
                    Ok(holder) => {
                        let agrees = |key: &str, value: uuid::Uuid| {
                            holder.config.labels.get(key).map(String::as_str)
                                == Some(value.to_string().as_str())
                        };
                        agrees(labels::LABEL_WORKSPACE_ID, row.workspace_id)
                            && agrees(labels::LABEL_PARENT_AGENT, row.parent_agent_id)
                            && agrees(labels::LABEL_CHILD_AGENT, row.agent_id)
                            && holder
                                .config
                                .labels
                                .get(labels::LABEL_DEVCONTAINER)
                                .map(String::as_str)
                                == Some(labels::LABEL_DEVCONTAINER_VALUE)
                    }
                    _ => false,
                };
                if !reclaimable {
                    return Err(self.map_daemon_error(&error, "container create"));
                }
                tracing::warn!(
                    devcontainer = %row.id,
                    "reaping the container that holds this child's name; retrying create"
                );
                self.force_reap(&name).await;
                if !self.wait_name_free(&name).await {
                    return Err(self.map_daemon_error(
                        &error,
                        "container create (name holder would not release)",
                    ));
                }
                self.inner
                    .docker
                    .create_container(&name, &spec)
                    .await
                    .map_err(|error| self.map_daemon_error(&error, "container create"))?
            }
            Err(error) => return Err(self.map_daemon_error(&error, "container create")),
        };
        store::set_container(
            &self.inner.db,
            row.id,
            Some(created.as_str()),
            DevcontainerStatus::Starting,
            "",
        )
        .await
        .map_err(ApiError::from)?;
        self.log_line(
            row.agent_id,
            "info",
            &format!("container created: {created}"),
        )
        .await;

        self.inner
            .docker
            .start_container(&created)
            .await
            .map_err(|error| self.map_daemon_error(&error, "container start"))?;
        self.log_line(row.agent_id, "info", "container started")
            .await;

        // Spec 38 section 13: the child's first container start is a
        // `create` audit with the server as actor (background event, no
        // user). Recorded the moment the container runs: the audit names
        // the start, so a later soft lifecycle failure (row parked error,
        // container still live) never loses it. A recorder failure warns
        // instead of unwinding a live container, mirroring the audit-free
        // reconcile posture (section 3).
        let create_event = AuditEvent::background(
            crate::audit::AuditAction::Create,
            super::audit_resource(row).with_target(row.name.clone()),
        )
        .with_organization(row.organization_id)
        .with_additional(serde_json::json!({
            "kind": "devcontainer_create",
            "workspace_id": row.workspace_id.to_string(),
            "parent_agent_id": row.parent_agent_id.to_string(),
            "agent_id": row.agent_id.to_string(),
            "image": parsed.image,
            "image_digest": digest,
            "container_id": created.as_str(),
            "status_from": row.status,
            "status_to": store::status_to_str(DevcontainerStatus::Starting),
        }));
        if let Err(error) = self.inner.audit.record(&create_event).await {
            tracing::warn!(devcontainer = %row.id, %error, "devcontainer create audit failed");
        }

        // Step 5: upload the release agent binary.
        let binary_path = self.inner.config.agent_binary.as_ref().ok_or_else(|| {
            ApiError::from(libredev_common::Error::internal(format!(
                "LDC02: the server has no agent binary configured for devcontainer children; \
                 set {AGENT_BINARY_ENV} to the release libredev_agent path"
            )))
        })?;
        let binary = std::fs::read(binary_path).map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal(format!(
                    "LDC02: the configured agent binary {} could not be read",
                    binary_path.display()
                ))
                .with_detail(error.to_string()),
            )
        })?;
        let (upload_root, _entry) = config::agent_upload_layout(AGENT_BINARY_PATH);
        self.inner
            .docker
            .upload_archive(&created, &upload_root, &config::tar_agent_binary(&binary))
            .await
            .map_err(|error| self.map_daemon_error(&error, "agent upload"))?;
        self.log_line(row.agent_id, "info", "agent binary uploaded")
            .await;

        // Step 6: lifecycle commands, soft-failure posture: a failing
        // command parks the row error with the output tail but the create
        // sequence continues (spec 38 section 3 step 6).
        let mut lifecycle_error = String::new();
        for command in [
            parsed.post_start_command.as_deref(),
            parsed.post_create_command.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            match self
                .run_lifecycle_exec(row.agent_id, &created, command, &parsed)
                .await
            {
                Ok(Some(tail)) => lifecycle_error = tail,
                Ok(None) => {}
                Err(error) => return Err(error),
            }
        }

        let final_status = if lifecycle_error.is_empty() {
            DevcontainerStatus::Running
        } else {
            DevcontainerStatus::Error
        };
        store::set_container(
            &self.inner.db,
            row.id,
            Some(created.as_str()),
            final_status,
            &lifecycle_error,
        )
        .await
        .map_err(ApiError::from)?;
        if !lifecycle_error.is_empty() {
            tracing::warn!(
                devcontainer = %row.id,
                error = %lifecycle_error,
                "devcontainer lifecycle command failed; row parked error with the container live"
            );
        }

        // Step 7: the supervisor opens by injecting the child agent exec
        // and keeps it running (fresh child: no initial backoff).
        self.spawn_supervisor(row.clone(), false);
        Ok(())
    }

    /// Run one lifecycle command in its own exec with the config's
    /// `containerEnv` (scrubbed of container-bound names) and
    /// `remoteUser`, streaming output to the reserved source.
    /// `Ok(Some(tail))` is the soft-failure result: the command ran and
    /// exited non-zero (spec 38 section 3 step 6).
    async fn run_lifecycle_exec(
        &self,
        child_agent_id: Uuid,
        container: &str,
        command: &str,
        parsed: &ParsedConfig,
    ) -> Result<Option<String>, ApiError> {
        self.log_line(child_agent_id, "info", &format!("lifecycle: {command}"))
            .await;
        let request = ExecCreateRequest {
            container: container.to_owned(),
            attach_stdin: false,
            attach_stdout: true,
            attach_stderr: true,
            tty: false,
            cmd: vec!["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()],
            env: parsed
                .container_env
                .iter()
                .filter(|(name, _)| !docker::is_container_bound_scrubbed(name))
                .map(|(name, value)| format!("{name}={value}"))
                .collect(),
            user: parsed.remote_user.clone(),
        };
        let exec_id = self
            .inner
            .docker
            .exec_create(&request)
            .await
            .map_err(|error| self.map_daemon_error(&error, "lifecycle exec"))?;
        let stream = self
            .inner
            .docker
            .exec_start_stream(&exec_id)
            .await
            .map_err(|error| self.map_daemon_error(&error, "lifecycle exec start"))?;
        let output = self
            .pump_exec_stream(stream, child_agent_id, None, true)
            .await;
        let exit_code = self
            .inner
            .docker
            .exec_inspect(&exec_id)
            .await
            .map_or(-1, |inspect| inspect.exit_code);
        if exit_code == 0 {
            self.log_line(
                child_agent_id,
                "info",
                &format!("lifecycle complete: {command} (exit 0)"),
            )
            .await;
            return Ok(None);
        }
        let tail = bounded_tail(&output);
        Ok(Some(format!(
            "lifecycle command {command:?} exited with code {exit_code}: {tail}"
        )))
    }

    /// Drain a connected child before a stop: `control: shutdown` on the
    /// heartbeat channel plus a bounded wait for the child's terminal
    /// lifecycle (spec 38 section 12: 15s total). A child not connected to
    /// this process has nothing to drain; the daemon stop covers it.
    async fn drain_child(&self, row: &DevcontainerRow) {
        let connected = self.inner.agents.epoch_open(row.agent_id)
            || store::agent_is_connected(&self.inner.db, row.agent_id)
                .await
                .unwrap_or(false);
        if !connected {
            return;
        }
        self.log_line(row.agent_id, "info", "drain: control shutdown issued")
            .await;
        self.inner
            .agents
            .push_control(row.agent_id, HeartbeatControl::Shutdown, None);
        let deadline = std::time::Instant::now() + DRAIN_DEADLINE;
        while std::time::Instant::now() < deadline {
            if !self.inner.agents.epoch_open(row.agent_id)
                && !store::agent_is_connected(&self.inner.db, row.agent_id)
                    .await
                    .unwrap_or(false)
            {
                return;
            }
            tokio::time::sleep(DRAIN_POLL).await;
        }
        tracing::info!(
            devcontainer = %row.id,
            "drain deadline reached; falling back to the daemon stop"
        );
        self.log_line(
            row.agent_id,
            "warn",
            "drain deadline reached; stopping the container",
        )
        .await;
    }

    /// Stop and remove one container without any row bookkeeping (orphan
    /// reap; spec 38 section 3: audit-free, logged at warn).
    async fn force_reap(&self, container: &str) {
        // Stop best-effort; ensure_stopped's verified kill covers the
        // grace-timeout case. A remove issued while the container is
        // still dying stalls the daemon's remove path permanently (the
        // name then never releases), so nothing removes until stopped
        // is confirmed.
        if let Err(error) = self
            .inner
            .docker
            .stop_container(container, DOCKER_STOP_GRACE)
            .await
        {
            tracing::warn!(container, error = %error, "orphan devcontainer stop failed");
        }
        if let Err(error) = self.ensure_stopped(container).await {
            tracing::warn!(
                container,
                ?error,
                "orphan devcontainer stop verification failed"
            );
        }
        if let Err(error) = self
            .inner
            .docker
            // Force: soft removes defer behind attached streams (the
            // recreate wedge above); stop+verify already happened, so
            // force cannot kill anything the verification missed - it
            // only guarantees the name actually releases.
            .remove_container(container, true, true, true)
            .await
        {
            tracing::warn!(container, error = %error, "orphan devcontainer removal failed");
        }
    }

    /// Wait until the daemon stops answering for `name` (404 on inspect).
    /// A DELETE returns 204 while the container's teardown is still
    /// running when it had to be killed at the stop timeout: the name
    /// stays registered for a moment after the remove succeeded, and a
    /// create issued in that window 409s against the still-listed holder
    /// (observed live: remove 204, create 409 eleven milliseconds later).
    /// Returns whether the name actually went free.
    async fn wait_name_free(&self, name: &str) -> bool {
        let deadline = std::time::Instant::now() + NAME_RELEASE_WAIT;
        loop {
            match self.inner.docker.inspect_container(name).await {
                Err(error) if error.api_status() == Some(404) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
            if std::time::Instant::now() >= deadline {
                if let Ok(holder) = self.inner.docker.inspect_container(name).await {
                    tracing::warn!(
                        container = name,
                        holder_id = %holder.id,
                        holder_status = %holder.state.status,
                        holder_running = holder.state.running,
                        "name holder still registered after the release wait"
                    );
                }
                return false;
            }
            tokio::time::sleep(NAME_RELEASE_POLL).await;
        }
    }

    fn stop_supervisor(&self, child_agent_id: Uuid) {
        if let Some(cancel) = self
            .inner
            .children
            .lock()
            .expect("children lock")
            .remove(&child_agent_id)
        {
            cancel.cancel();
        }
    }

    /// Poll the daemon until `id` reports stopped (or gone), killing a
    /// still-running container once. The observed kill-to-stopped window
    /// runs past ten seconds, so the budget is generous; a timeout fails
    /// closed instead of removing a live container.
    async fn ensure_stopped(&self, id: &str) -> Result<(), ApiError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut killed = false;
        loop {
            match self.inner.docker.inspect_container(id).await {
                Err(error) if error.api_status() == Some(404) => return Ok(()),
                Err(error) => {
                    return Err(self.map_daemon_error(&error, "container inspect"));
                }
                Ok(state) => {
                    if !state.state.running {
                        return Ok(());
                    }
                    if !killed {
                        killed = true;
                        tracing::warn!(
                            container = id,
                            "still running after stop; killing and verifying \
                             stopped before removal"
                        );
                        self.inner
                            .docker
                            .kill_container(id)
                            .await
                            .map_err(|error| self.map_daemon_error(&error, "kill"))?;
                    }
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(ApiError::from(libredev_common::Error::internal(
                    "LDC02: the container would not stop; refusing to remove it while live"
                        .to_owned(),
                )));
            }
            tokio::time::sleep(NAME_RELEASE_POLL).await;
        }
    }

    fn spawn_supervisor(&self, row: DevcontainerRow, adopted: bool) {
        let cancel = CancellationToken::new();
        let previous = self
            .inner
            .children
            .lock()
            .expect("children lock")
            .insert(row.agent_id, cancel.clone());
        if let Some(previous) = previous {
            previous.cancel();
        }
        let me = self.clone();
        tokio::spawn(async move {
            supervise_child(me, row.agent_id, adopted, cancel).await;
        });
    }

    /// Read the exec stream until EOF (or cancellation), demuxing the
    /// Docker frame headers and appending complete lines to the reserved
    /// source. `keep_output` retains the raw bytes for tailing (lifecycle
    /// commands); supervision passes `false` so a long-lived agent stream
    /// does not accumulate memory.
    async fn pump_exec_stream(
        &self,
        mut stream: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        child_agent_id: Uuid,
        cancel: Option<&CancellationToken>,
        keep_output: bool,
    ) -> Vec<u8> {
        let never = CancellationToken::new();
        let cancel = cancel.unwrap_or(&never);
        let mut collected = Vec::new();
        let mut decoder = MuxDecoder::new();
        let mut line = Vec::new();
        let mut chunk = vec![0u8; 8 * 1024];
        loop {
            let read = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                result = stream.read(&mut chunk) => result,
            };
            let Ok(n) = read else { break };
            if n == 0 {
                break;
            }
            if keep_output {
                collected.extend_from_slice(&chunk[..n]);
            }
            let frames = match decoder.push(&chunk[..n]) {
                Ok(frames) => frames,
                Err(error) => {
                    tracing::warn!(%error, "devcontainer exec stream framing failed; stopping the pump");
                    break;
                }
            };
            for frame in frames {
                for byte in &frame.payload {
                    if *byte == b'\n' || line.len() >= MAX_LOG_LINE_BYTES {
                        let text = String::from_utf8_lossy(&line);
                        if !text.trim().is_empty() {
                            self.log_line(child_agent_id, "info", text.trim_end()).await;
                        }
                        line.clear();
                    } else {
                        line.push(*byte);
                    }
                }
            }
        }
        if !line.is_empty() {
            let text = String::from_utf8_lossy(&line);
            if !text.trim().is_empty() {
                self.log_line(child_agent_id, "info", text.trim_end()).await;
            }
        }
        collected
    }

    /// Read the parent agent's own `LIBREDEV_AGENT_URL` from its process
    /// environment (PID 1 in the workspace-image shape: the agent itself).
    /// The templates rewrite loopback control-plane URLs to the host gateway
    /// when they build the agent's env (see `templates/docker-local`), so
    /// this process env is the only address proven reachable from the
    /// parent's network namespace, which is the namespace children join.
    /// A probe that finds nothing (different init, absent shell, daemon
    /// blip) returns `None` and the caller falls back to the access URL.
    async fn parent_dial_url(&self, parent_id: &str) -> Option<String> {
        let script = format!(
            "tr '\\0' '\\n' < /proc/1/environ | sed -n 's/^{}=//p'",
            docker::ENV_URL
        );
        let request = ExecCreateRequest {
            container: parent_id.to_owned(),
            attach_stdin: false,
            attach_stdout: true,
            attach_stderr: false,
            tty: false,
            cmd: vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
            env: Vec::new(),
            user: None,
        };
        let exec_id = match self.inner.docker.exec_create(&request).await {
            Ok(exec_id) => exec_id,
            Err(error) => {
                tracing::warn!(%error, container = %parent_id,
                    "dial-URL probe exec create failed; child will dial the access URL");
                return None;
            }
        };
        let mut stream = match self.inner.docker.exec_start_stream(&exec_id).await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%error, container = %parent_id,
                    "dial-URL probe exec start failed; child will dial the access URL");
                return None;
            }
        };
        let Ok(raw) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut raw = Vec::new();
            let mut chunk = vec![0_u8; 2048];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if raw.len() >= 8 * 1024 {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, bytes = raw.len(),
                            "dial-URL probe stream errored mid-read");
                        break;
                    }
                }
            }
            raw
        })
        .await
        else {
            tracing::warn!(container = %parent_id,
                "dial-URL probe timed out; child will dial the access URL");
            return None;
        };
        let parsed = parse_dial_url_probe(&raw);
        if parsed.is_none() {
            let preview = String::from_utf8_lossy(&raw[..raw.len().min(96)]).to_string();
            tracing::warn!(bytes = raw.len(), %preview, container = %parent_id,
                "dial-URL probe produced no usable URL; child will dial the access URL");
        }
        parsed
    }

    /// One supervision injection: a fresh bootstrap credential (re-minted
    /// every attempt, spec 38 section 4 "never by re-accepting an old
    /// bootstrap") plus the agent exec, pumped until it exits.
    async fn inject_agent(&self, row: &DevcontainerRow, cancel: &CancellationToken) {
        let agent_id = row.agent_id;
        let Some(container) = row.container_id.as_deref() else {
            return;
        };
        // The injection env is the config's containerEnv plus exactly the
        // two bootstrap variables (spec 38 section 4), so the config is
        // re-read per injection; a config that stopped parsing is itself a
        // supervision event, not a silent fallback.
        let parent = match self.parent_container(row).await {
            Ok(parent) => Some(parent),
            Err(error) => {
                self.log_line(agent_id, "error", &error_detail(&error))
                    .await;
                None
            }
        };
        let parsed = if let Some(parent) = parent.as_deref() {
            match self.read_config(row, parent).await {
                Ok(bytes) => match config::parse_devcontainer_json(&bytes) {
                    Ok(parsed) => Some(parsed),
                    Err(error) => {
                        self.log_line(
                            agent_id,
                            "error",
                            &error_detail(&ApiError::from(libredev_common::Error::validation(
                                error.to_string(),
                            ))),
                        )
                        .await;
                        None
                    }
                },
                Err(error) => {
                    self.log_line(agent_id, "error", &error_detail(&error))
                        .await;
                    None
                }
            }
        } else {
            None
        };
        let (container_env, remote_user) = parsed.map_or_else(
            || (Vec::new(), None),
            |parsed| (parsed.container_env, parsed.remote_user),
        );

        // The child agent's dial URL is the endpoint the PARENT agent
        // itself dials (spec 38 section 4's URL variable). Children join
        // the parent's network namespace, where the deployment's
        // browser-facing access URL is frequently unreachable (a localhost
        // access URL inside the parent is not the control plane; observed
        // live: the child ran, dialed http://localhost:3001 forever, and
        // never connected).
        let dial_url = match parent.as_deref() {
            Some(parent) => self
                .parent_dial_url(parent)
                .await
                .unwrap_or_else(|| loopback_gateway_url(&self.inner.access_url)),
            None => loopback_gateway_url(&self.inner.access_url),
        };

        // Mesh membership rides the injection: the child advertises its own
        // address on the shared workspace network so the server can dial
        // its container terminal back (spec 37). Inspection failure is not
        // fatal; the child simply stays off the mesh.
        let child_inspect = self.inner.docker.inspect_container(container).await.ok();

        // Mint after the dial-URL probe and inspection so their waits cannot
        // consume the bootstrap TTL before plaintext reaches the exec env.
        let bootstrap = match mint_bootstrap_with_retry(
            &self.inner.db,
            row.id,
            self.inner.agents.keyring.as_ref(),
            BOOTSTRAP_TTL,
            BOOTSTRAP_MINT_ATTEMPTS,
        )
        .await
        {
            Ok(Some(bootstrap)) => bootstrap,
            Ok(None) => {
                // Every rejected attempt rolled back and dropped its plaintext.
                // Supervision retries later with another independently minted token.
                tracing::warn!(
                    attempts = BOOTSTRAP_MINT_ATTEMPTS,
                    "bootstrap mint rejected; no plaintext will be injected"
                );
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "bootstrap mint failed; no plaintext will be injected");
                return;
            }
        };
        let FreshBootstrap { token, expires_at } = bootstrap;
        if !store::bootstrap_expiry_is_live(&expires_at, &chrono::Utc::now()) {
            tracing::warn!("bootstrap expired before injection; no plaintext will be injected");
            return;
        }

        let request = ExecCreateRequest {
            container: container.to_owned(),
            attach_stdin: false,
            attach_stdout: true,
            attach_stderr: true,
            tty: false,
            cmd: vec![AGENT_BINARY_PATH.to_owned(), "agent".to_owned()],
            env: child_inspect.map_or_else(
                || docker::exec_bootstrap_env(&container_env, &dial_url, &token.as_str()),
                |inspect| {
                    docker::with_child_mesh_env(
                        docker::exec_bootstrap_env(&container_env, &dial_url, &token.as_str()),
                        &inspect,
                    )
                },
            ),
            user: remote_user,
        };
        let exec_id = match self.inner.docker.exec_create(&request).await {
            Ok(exec_id) => exec_id,
            Err(error) => {
                let mapped = self.map_daemon_error(&error, "agent exec create");
                self.log_line(agent_id, "warn", &error_detail(&mapped))
                    .await;
                return;
            }
        };
        let stream = match self.inner.docker.exec_start_stream(&exec_id).await {
            Ok(stream) => stream,
            Err(error) => {
                let mapped = self.map_daemon_error(&error, "agent exec start");
                self.log_line(agent_id, "warn", &error_detail(&mapped))
                    .await;
                return;
            }
        };
        self.log_line(agent_id, "info", "child agent exec started")
            .await;
        self.pump_exec_stream(stream, agent_id, Some(cancel), false)
            .await;
        let exit_code = self
            .inner
            .docker
            .exec_inspect(&exec_id)
            .await
            .map_or(-1, |inspect| inspect.exit_code);
        self.log_line(
            agent_id,
            "info",
            &format!("child agent exec exited with code {exit_code}"),
        )
        .await;
    }
}

/// Supervise one child's agent exec (spec 38 section 3 step 7): keep the
/// exec running while the container lives, re-inject with a fresh
/// bootstrap after a 5s backoff, park `LDC04` after 10 consecutive failed
/// injections, and exit cleanly when the row or the container goes away.
async fn supervise_child(
    controller: DockerController,
    agent_id: Uuid,
    adopted: bool,
    cancel: CancellationToken,
) {
    let db = controller.inner.db.clone();
    let mut attempts: u32 = 0;
    // A fresh child injects immediately; an adopted child waits for its
    // liveness verdict (its exec predates this process).
    let mut first = !adopted;
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let row = match store::get_by_agent(&db, agent_id).await {
            Ok(Some(row)) => row,
            Ok(None) => break, // row deleted: the delete path already owns the container
            Err(error) => {
                tracing::warn!(%error, "supervision row reload failed");
                sleep_or_cancel(&cancel, SUPERVISION_POLL).await;
                continue;
            }
        };
        let Some(container) = row.container_id.clone() else {
            break;
        };
        match controller.inner.docker.inspect_container(&container).await {
            Ok(inspect) if inspect.state.running => {}
            Ok(_) => {
                tracing::debug!(%container, "supervision stopping: the container is not running");
                break;
            }
            Err(error) if error.api_status() == Some(404) => {
                let _ =
                    store::mark_missing_containers_stopped(&db, std::slice::from_ref(&container))
                        .await;
                break;
            }
            Err(error) => {
                controller.map_daemon_error(&error, "supervision inspect");
                sleep_or_cancel(&cancel, DAEMON_FREEZE).await;
                continue;
            }
        }
        let connected = controller.inner.agents.epoch_open(agent_id)
            || store::agent_is_connected(&db, agent_id)
                .await
                .unwrap_or(false);
        if connected {
            // The child is live on this control plane: an adopted exec is
            // healthy and a supervised exec's stream is still open in the
            // inject call above. Wait.
            sleep_or_cancel(&cancel, SUPERVISION_POLL).await;
            continue;
        }
        if !first && attempts >= SUPERVISION_MAX_ATTEMPTS {
            let message = "LDC04: the child agent failed 10 consecutive injections; inspect \
                           the devcontainer log source and recreate"
                .to_owned();
            tracing::warn!(%agent_id, %message, "devcontainer supervision parked");
            controller.log_line(agent_id, "error", &message).await;
            if let Err(error) =
                store::set_status(&db, row.id, DevcontainerStatus::Error, &message).await
            {
                tracing::warn!(%error, "devcontainer error status write failed");
            }
            break;
        }
        if !first {
            sleep_or_cancel(&cancel, SUPERVISION_BACKOFF).await;
            if cancel.is_cancelled() {
                break;
            }
        }
        let injected_at = chrono::Utc::now();
        controller.inject_agent(&row, &cancel).await;
        first = false;
        // An injection whose agent connected clears the consecutive
        // counter; otherwise the streak grows toward LDC04.
        attempts = match store::last_connected_at(&db, agent_id).await {
            Ok(Some(seen)) if seen > injected_at => 0,
            _ => attempts.saturating_add(1),
        };
    }
    let mut children = controller.inner.children.lock().expect("children lock");
    if children.get(&agent_id) == Some(&cancel) {
        children.remove(&agent_id);
    }
}

async fn sleep_or_cancel(cancel: &CancellationToken, duration: std::time::Duration) {
    tokio::select! {
        () = tokio::time::sleep(duration) => {}
        () = cancel.cancelled() => {}
    }
}

/// Decode the dial-URL probe's exec output: one demuxed stdout line naming
/// an http(s) URL, or `None`. Anything else (empty output, an error text
/// from a missing file, a non-URL line) is not a dial target.
fn parse_dial_url_probe(bytes: &[u8]) -> Option<String> {
    let url = String::from_utf8_lossy(&docker::demux_stream(bytes, false).stdout)
        .trim()
        .to_owned();
    (url.starts_with("http://") || url.starts_with("https://")).then_some(url)
}

/// The probe's deterministic mirror (spec 38 section 4): the parent's own
/// template rewrites loopback URLs to `host.docker.internal` before the
/// agent dials, children share the parent's network namespace, and create
/// copies the parent's host-gateway mapping into the child, so a loopback
/// access URL is only reachable from a child under the gateway name.
/// Non-loopback URLs route from anywhere and pass through untouched.
fn loopback_gateway_url(access_url: &str) -> String {
    let Ok(mut url) = url::Url::parse(access_url) else {
        return access_url.to_owned();
    };
    let loopback = matches!(
        url.host_str(),
        Some("localhost" | "localhost.localdomain" | "0.0.0.0")
    ) || url.host_str().is_some_and(|host| {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        bare.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if loopback && url.set_host(Some("host.docker.internal")).is_err() {
        return access_url.to_owned();
    }
    url.to_string()
}

fn too_large(field: &str, requested: i64, knob: &str, cap: i64) -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(format!(
        "LDC06: requested {field} {requested} exceeds {knob} ({cap})"
    )))
}

/// Docker accepts any unambiguous id prefix; the row stores the id the
/// create call returned, so compare with a 12-hex-character floor.
fn container_matches(row_claim: &str, listed_id: &str) -> bool {
    let common = row_claim.len().min(listed_id.len());
    common >= 12 && row_claim[..common] == listed_id[..common]
}

fn labels_child_agent(labels: &BTreeMap<String, String>) -> Option<Uuid> {
    labels
        .get(labels::LABEL_CHILD_AGENT)
        .and_then(|value| Uuid::parse_str(value).ok())
}

fn bounded_tail(bytes: &[u8]) -> String {
    let start = bytes.len().saturating_sub(LIFECYCLE_TAIL_BYTES);
    String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
}

#[async_trait::async_trait]
impl DevcontainerExecutor for DockerController {
    async fn on_parent_ready(&self, parent_agent_id: uuid::Uuid) {
        if let Err(error) = self.daemon_gate().await {
            // Warn (not debug): this is the one path where a frozen daemon
            // silently strands a brand-new child until the next sweep.
            tracing::warn!(
                %parent_agent_id,
                error = %error.error.message(),
                "devcontainer ready-kick skipped: the daemon is unavailable"
            );
            return;
        }
        self.start_startable(Some(parent_agent_id)).await;
    }

    async fn recreate(&self, row: &DevcontainerRow) -> Result<(), ApiError> {
        let lock = self.child_lock(row.agent_id);
        let _guard = lock.lock().await;
        let row = &self.fresh_row(row).await;
        self.stop_supervisor(row.agent_id);
        self.daemon_gate().await?;
        if let Some(container) = row.container_id.as_deref() {
            self.drain_child(row).await;
            // Stop, and VERIFY the daemon reports stopped, before any
            // remove is issued. A remove that races a still-dying
            // container enters the daemon's remove path, can stall
            // there permanently ("removal already in progress" forever
            // after), and the deterministic child name then never
            // releases - every later create against it 409s. Observed:
            // SIGKILL at T, container `die` at T+10.2s.
            if let Err(error) = self
                .inner
                .docker
                .stop_container(container, DOCKER_STOP_GRACE)
                .await
            {
                if error.api_status() != Some(404) {
                    // The stop call can time out mid-kill; the container
                    // is then still going down. Confirm, killing once.
                    self.ensure_stopped(container).await?;
                }
            } else {
                self.ensure_stopped(container).await?;
            }
            match self.inner.docker.inspect_container(container).await {
                Err(error) if error.api_status() == Some(404) => {}
                Err(error) => {
                    return Err(self.map_daemon_error(&error, "container inspect"));
                }
                Ok(state) => {
                    debug_assert!(!state.state.running, "ensure_stopped just verified this");
                    self.inner
                        .docker
                        // Force remove after a VERIFIED stop (the order
                        // is the safety, not the flag): a soft remove of
                        // a container our exec streams ever touched can
                        // be deferred by the daemon until every attach
                        // releases - observed to never complete, name
                        // included. `docker rm -f` (force) deregisters
                        // the name immediately and is exactly what the
                        // lane purges use to clear these by hand.
                        .remove_container(container, true, true, true)
                        .await
                        .map_err(|error| self.map_daemon_error(&error, "remove"))?;
                }
            }
            // The create below reuses the deterministic name: wait for the
            // daemon to release it (a killed container's remove returns
            // before the name store lets go, and the create then 409s).
            self.wait_name_free(&labels::child_container_name(row.agent_id))
                .await;
        }
        self.create_child(row).await
    }

    async fn stop(&self, row: &DevcontainerRow) -> Result<(), ApiError> {
        let lock = self.child_lock(row.agent_id);
        let _guard = lock.lock().await;
        let row = &self.fresh_row(row).await;
        self.stop_supervisor(row.agent_id);
        let Some(container) = row.container_id.as_deref() else {
            return Ok(());
        };
        self.daemon_gate().await?;
        self.drain_child(row).await;
        self.inner
            .docker
            .stop_container(container, DOCKER_STOP_GRACE)
            .await
            .map_err(|error| self.map_daemon_error(&error, "stop"))
    }

    async fn remove(&self, row: &DevcontainerRow) -> Result<(), ApiError> {
        let lock = self.child_lock(row.agent_id);
        let _guard = lock.lock().await;
        let row = &self.fresh_row(row).await;
        self.stop_supervisor(row.agent_id);
        let Some(container) = row.container_id.as_deref() else {
            return Ok(());
        };
        self.daemon_gate().await?;
        self.drain_child(row).await;
        self.inner
            .docker
            .stop_container(container, DOCKER_STOP_GRACE)
            .await
            .map_err(|error| self.map_daemon_error(&error, "stop"))?;
        self.inner
            .docker
            .remove_container(container, true, true, true)
            .await
            .map_err(|error| self.map_daemon_error(&error, "remove"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bootstrap_retry_bound_drops_every_rejected_plaintext() {
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let result = retry_fresh_bootstrap(BOOTSTRAP_MINT_ATTEMPTS, {
            let attempts = Arc::clone(&attempts);
            move |index| {
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.lock().expect("attempt log").push(index);
                    Ok::<Option<String>, ()>(None)
                }
            }
        })
        .await;
        assert_eq!(result, Ok(None));
        assert_eq!(
            attempts.lock().expect("attempt log").as_slice(),
            &[0, 1, 2],
            "exhaustion makes exactly three fresh attempts and returns no plaintext"
        );
    }

    #[tokio::test]
    async fn bootstrap_retry_returns_only_the_fresh_successful_attempt() {
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let result = retry_fresh_bootstrap(BOOTSTRAP_MINT_ATTEMPTS, {
            let attempts = Arc::clone(&attempts);
            move |index| {
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.lock().expect("attempt log").push(index);
                    Ok::<Option<String>, ()>(
                        (index == 2).then(|| format!("fresh-plaintext-{index}")),
                    )
                }
            }
        })
        .await;
        assert_eq!(result, Ok(Some("fresh-plaintext-2".to_owned())));
        assert_eq!(attempts.lock().expect("attempt log").as_slice(), &[0, 1, 2]);
    }

    #[tokio::test]
    async fn bootstrap_retry_normal_first_attempt_does_not_regenerate() {
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let result = retry_fresh_bootstrap(BOOTSTRAP_MINT_ATTEMPTS, {
            let attempts = Arc::clone(&attempts);
            move |index| {
                let attempts = Arc::clone(&attempts);
                async move {
                    attempts.lock().expect("attempt log").push(index);
                    Ok::<Option<String>, ()>(Some("first-plaintext".to_owned()))
                }
            }
        })
        .await;
        assert_eq!(result, Ok(Some("first-plaintext".to_owned())));
        assert_eq!(attempts.lock().expect("attempt log").as_slice(), &[0]);
    }

    #[test]
    fn dial_url_probe_parses_demuxed_stdout_only() {
        use crate::devcontainers::mux::{MuxStream, encode_frame};

        let good = encode_frame(MuxStream::Stdout, b"http://host.docker.internal:3001/\n");
        assert_eq!(
            parse_dial_url_probe(&good).as_deref(),
            Some("http://host.docker.internal:3001/")
        );
        // Empty output, stderr-only errors, and non-URL lines are no dial target.
        assert_eq!(parse_dial_url_probe(&[]), None);
        assert_eq!(
            parse_dial_url_probe(&encode_frame(MuxStream::Stderr, b"boom\n")),
            None
        );
        assert_eq!(
            parse_dial_url_probe(&encode_frame(MuxStream::Stdout, b"nope\n")).as_deref(),
            None
        );
    }

    #[test]
    fn loopback_access_urls_dial_the_gateway_name() {
        assert_eq!(
            loopback_gateway_url("http://localhost:3001/"),
            "http://host.docker.internal:3001/"
        );
        assert_eq!(
            loopback_gateway_url("http://127.0.0.1:3001/base"),
            "http://host.docker.internal:3001/base"
        );
        assert_eq!(
            loopback_gateway_url("http://[::1]:3001/"),
            "http://host.docker.internal:3001/"
        );
        // Routable hosts already reach the control plane from any netns.
        assert_eq!(
            loopback_gateway_url("https://app.example.com/"),
            "https://app.example.com/"
        );
        assert_eq!(loopback_gateway_url("not a url"), "not a url");
    }

    #[test]
    fn container_ids_match_on_unambiguous_prefixes() {
        let full = "a".repeat(64);
        assert!(container_matches(&full, &full));
        assert!(container_matches(&full[..12], &full));
        assert!(container_matches(&full, &full[..12]));
        // Below the twelve-character floor nothing matches; a different
        // twelve-character prefix never matches.
        assert!(!container_matches(&full[..11], &full));
        let other = "b".repeat(64);
        assert!(!container_matches(&full, &other));
    }

    #[test]
    fn bounded_tail_keeps_the_last_four_kib() {
        let bytes = vec![b'x'; LIFECYCLE_TAIL_BYTES + 1000];
        assert_eq!(bounded_tail(&bytes).len(), LIFECYCLE_TAIL_BYTES);
        assert_eq!(bounded_tail(b"  noisy  "), "noisy");
        assert_eq!(bounded_tail(&[]), "");
    }

    #[test]
    fn child_label_must_be_a_uuid() {
        let id = Uuid::now_v7();
        let mut labels = BTreeMap::new();
        assert_eq!(labels_child_agent(&labels), None);
        labels.insert(
            labels::LABEL_CHILD_AGENT.to_owned(),
            "not-a-uuid".to_owned(),
        );
        assert_eq!(labels_child_agent(&labels), None);
        labels.insert(labels::LABEL_CHILD_AGENT.to_owned(), id.to_string());
        assert_eq!(labels_child_agent(&labels), Some(id));
    }
}
