//! `libredev-server`: the control-plane HTTP server shell.
//!
//! This crate owns the axum router skeleton, middleware chain, health and
//! readiness endpoints, metrics, and the graceful-shutdown sequence. Feature
//! handlers from domain modules mount into [`router::api_router`] and
//! [`router::base_router`].
//!
//! Layout:
//!
//! - [`router`]: `base_router` (health, system, fallback) plus `api_router`
//!   (the `/api/v1` merge point for domain routes).
//! - [`boot`]: the server assembly root (specs 19/35): migration policy,
//!   the root-key refusal rules, service construction, and the background
//!   sweepers every durable deployment needs.
//! - [`middleware`]: request id, tracing/access log, real client IP,
//!   security headers, CORS, CSRF matcher slot, per-caller rate limit, and
//!   the HTTP metrics middleware.
//! - [`health`]: `/healthz`, `/readyz`, and the sectioned `/api/v1/health`
//!   report (spec 17 section 2.2), plus the dedicated ops health listener.
//! - [`metrics`]: the split ops listeners of decision F7 (health 9120,
//!   metrics 9121), the process collectors, and [`metrics::OpsStop`].
//! - [`shutdown`]: drain state, the WebSocket `ConnectionRegistry` drain
//!   contract, and the bounded shutdown sequence (spec 17 section 2.6,
//!   spec 21 section 2.5).
//! - [`ops`]: the boot-time operations seam: config-warning logging and
//!   feature-gated tracing init (spec 17 sections 2.4/2.5/2.9).
//!
//! The wire error contract is the spec-17 envelope produced by
//! `libredev_common::Error`; [`ApiError`] is the axum-facing wrapper that
//! injects the request id.

pub mod agents;
pub mod apps;
pub mod audit;
pub mod authn;
pub mod authorization;
pub mod backfill;
pub mod boot;
pub mod builds;
pub mod devcontainers;
pub mod embedded;
pub mod health;
pub mod mesh;
pub mod metrics;
pub mod mfa;
pub mod middleware;
mod net;
pub mod notify;
pub mod oauth2;
pub mod oidc;
pub mod ops;
pub mod prebuilds;
pub mod provisionerd_host;
pub mod quotas;
pub mod realtime;
pub mod router;
pub mod scheduler;
pub mod secrets;
pub mod shutdown;
mod ssh;
pub mod templates;
pub mod terminal;
pub mod terminal_auth;
pub mod terminal_mesh;
pub mod users;
pub mod workspaces;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use http::StatusCode;
use sqlx::PgPool;
use tokio::net::TcpListener;

use crate::{
    middleware::{Metrics, MetricsHandle},
    shutdown::{ConnectionRegistry, DrainState, NoopRegistry},
};

// Build identity for `/api/v1/buildinfo`, the `libredev_build_info` gauge,
// and health reports lives in `libredev_common::buildinfo::BuildInfo`
// (spec 17 sections 1.2/2.8): the single compile-time source shared with
// `libredev version`. The `/buildinfo` route enriches it with the runtime
// access URL (see `router::buildinfo`).

/// The axum-facing error wrapper. Handlers return `Result<T, ApiError>`; the
/// conversion from `libredev_common::Error` is free, and the request-id
/// middleware stamps the envelope's `request_id` on the way out when the
/// handler had none at hand (spec 17 section 2.1).
#[derive(Debug)]
pub struct ApiError {
    /// The cross-crate error carrying message, detail, code, validations.
    pub error: libredev_common::Error,
    /// Request id to echo in the envelope; filled by middleware when absent.
    pub request_id: Option<String>,
}

impl ApiError {
    /// Wrap with an explicit request id (handlers holding the extractor).
    #[must_use]
    pub fn with_request_id(error: libredev_common::Error, request_id: impl Into<String>) -> Self {
        Self {
            error,
            request_id: Some(request_id.into()),
        }
    }

    /// The stable envelope code as a string.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.error.code().as_str()
    }

    /// The HTTP status for this error.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// The rendered envelope for `request_id` (used by the stamping
    /// middleware and tests).
    #[must_use]
    pub fn envelope_json(&self, request_id: &str) -> String {
        self.error.envelope(request_id).to_json()
    }

    /// Response extension marker telling the request-id middleware to stamp
    /// the envelope with the request's id.
    #[must_use]
    pub fn needs_request_id(&self) -> bool {
        self.request_id.is_none()
    }
}

impl From<libredev_common::Error> for ApiError {
    fn from(error: libredev_common::Error) -> Self {
        Self {
            error,
            request_id: None,
        }
    }
}

/// Marker inserted into response extensions by [`ApiError`]'s
/// [`axum::response::IntoResponse`] so the request-id middleware can rewrite
/// the body with the real request id.
#[derive(Debug, Clone)]
pub struct PendingEnvelope(pub libredev_common::Envelope);

impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let stamp_pending = self.request_id.is_none();
        let envelope = self
            .error
            .envelope(self.request_id.as_deref().unwrap_or(""));
        let bytes = envelope.to_json_vec();
        let mut builder = axum::http::Response::builder()
            .status(self.status())
            .header(
                http::header::CONTENT_TYPE,
                "application/json; charset=utf-8",
            );
        if let Some(delay) = self.error.retry_after() {
            builder = builder.header(
                http::header::RETRY_AFTER,
                delay.as_secs().max(1).to_string(),
            );
        }
        let mut response = builder
            .body(axum::body::Body::from(bytes.clone()))
            .unwrap_or_else(|_| axum::http::Response::new(axum::body::Body::from(bytes)));
        if stamp_pending {
            response.extensions_mut().insert(PendingEnvelope(envelope));
        }
        response
    }
}

/// Convenience alias for handler results.
pub type ApiResult<T> = Result<T, ApiError>;

/// Knobs that are server-crate concerns rather than deployment fields. These
/// arrive from the CLI or tests; anything operator-facing that belongs in the
/// config file lives in `libredev_config::Deployment` instead.
#[derive(Debug, Clone)]
pub struct ServerOptions {
    /// Per-caller requests per minute (spec 17 section 1.9 API rate limit,
    /// default 512/min). Zero disables the limiter.
    pub rate_limit_per_minute: u32,
    /// Whether the dedicated metrics listener binds (spec 17 section 2.3
    /// `--metrics-enable`, default off).
    pub metrics_enable: bool,
    /// Grace given to in-flight requests and WebSocket connections before
    /// force-close. Default 25s (spec 21 section 2.5).
    pub ws_drain_grace: Duration,
    /// Hard cap on the shutdown sequence. Default 30s (spec 21 section 2.5),
    /// aligning with the k8s terminationGracePeriod default.
    pub shutdown_timeout: Duration,
    /// TLS material override for tests; `None` uses `deployment.tls`.
    /// Paths are (cert chain PEM, key PEM).
    pub tls_paths: Option<(PathBuf, PathBuf)>,
    /// Serve dashboard-hosted path-form app traffic
    /// (`/@{user}/{workspace}.apps/{slug}/*`): coder's sub-path app
    /// routing, default off. Off is coder's `--app-base-url`-unset
    /// posture; enabling it forces path opens to the workspace owner.
    pub path_apps_enable: bool,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            rate_limit_per_minute: 512,
            metrics_enable: false,
            ws_drain_grace: Duration::from_secs(25),
            shutdown_timeout: Duration::from_secs(30),
            tls_paths: None,
            path_apps_enable: false,
        }
    }
}

/// Shared state cloned into every request. Cheap to clone: everything is
/// `Arc`-managed.
#[derive(Clone)]
pub struct AppState {
    /// Merged deployment configuration.
    pub config: Arc<libredev_config::Deployment>,
    /// Database pool. `None` until the pool is connected; `/readyz` and the
    /// db health section report accordingly.
    pub db: Option<PgPool>,
    /// Server-crate knobs.
    pub options: Arc<ServerOptions>,
    /// Prometheus collectors for this process.
    pub metrics: MetricsHandle,
    /// Readiness flag flipped by the drain sequence (spec 17 section 2.6:
    /// `/readyz` goes 503 at the first signal).
    pub drain: DrainState,
    /// Cached readiness verdict served by `/readyz`; the background
    /// [`health::ReadinessProber`] started by
    /// [`serve_with_graceful_shutdown`] keeps it fresh (spec 17 section 2.2).
    pub readiness: Arc<health::ReadinessCache>,
    /// Compatibility notices carried from config resolution, logged once at
    /// startup by [`serve`] (spec 17 section 2.5: the config engine stays
    /// silent, the process that owns the subscriber records).
    pub config_warnings: Arc<[libredev_config::ConfigWarning]>,
    /// Live WebSocket/SSE connections for drain accounting. The noop default
    /// keeps shutdown a no-op.
    pub connections: Arc<dyn ConnectionRegistry>,
    /// Terminal dial, authorization, tickets, and connection accounting.
    pub terminal: Arc<terminal::TerminalService>,
    /// Dial-JWT signing key published at `/.well-known/libredev-dial-keys`
    /// (spec 37). `None` until boot installs the terminal dial plane, which
    /// keeps the root route unmounted for state-only routers.
    pub dial_minter: Option<Arc<terminal_auth::DialMinter>>,
    /// Token-key rotation counters (spec 35 P5). `base_router` publishes
    /// the handle as a request extension so the admin state view reports
    /// live re-hash counts.
    pub rotation_metrics: Option<Arc<crate::authn::rotation::RotationMetrics>>,
    /// Mesh section of `/api/v1/health`. The default reports the mesh as not
    /// connected.
    pub mesh: Arc<dyn health::MeshProbe>,
    /// Mesh coordination HTTP surface (spec 08, ledger A14): the connected
    /// coordinator and the relay-token mint seam. The unwired default makes
    /// the mesh routes answer the crate's honest 503 shape.
    pub mesh_service: Arc<mesh::MeshService>,
    /// Authentication service (credential store, sessions, token hashing).
    /// The default is the in-memory development store; [`boot::assemble`]
    /// replaces it with the durable construction (spec 35 refusal policy).
    pub auth: authn::AuthService,
    /// Agent control-plane service: token verification ring and heartbeat
    /// state. The default ring is process-random (dev only); durable
    /// assemblies get the root-key ring from [`boot::assemble`].
    pub agents: Arc<agents::AgentService>,
    /// Workspace/vault secrets service (envelope encryption). `None` until
    /// a database and a deployment root key exist.
    pub secrets: Option<Arc<secrets::SecretsService>>,
    /// Passkey/TOTP/MFA service slot. `None` keeps [`authn`]'s stub answers.
    pub mfa: Option<mfa::MfaService>,
    /// Devcontainer controller override (spec 38). `None` takes the
    /// process-wide installation from [`devcontainers::install_executor`];
    /// tests set a per-state executor.
    pub devcontainer_executor: Option<Arc<dyn crate::devcontainers::DevcontainerExecutor>>,
    /// Durable audit recording and post-commit export.
    pub audit: Arc<audit::AuditRecorder>,
    /// App-proxy dial seam: how an approved app request reaches the
    /// agent. The default refuses honestly until boot mounts the mesh
    /// dial side ([`apps::MeshAppDialBackend`]).
    pub app_dial: Arc<dyn apps::AppDialBackend>,
    /// Per-caller request budget shared by the API middleware chain and
    /// the app proxy surface (one budget per caller, spec 17 section 1.9).
    pub rate_limiter: middleware::RateLimiter,
    /// Realtime spine (spec 21): pubsub backend, live-stream registry, and
    /// stream options. The in-memory default serves state-only routers;
    /// durable assemblies install the Postgres `LISTEN`/`NOTIFY` hub via
    /// [`AppState::with_realtime`], which also folds the hub into the
    /// drain registry.
    pub realtime: realtime::RealtimeHub,
}

impl AppState {
    /// Build state from a deployment config with default options and no pool.
    #[must_use]
    pub fn new(config: libredev_config::Deployment) -> Self {
        Self::with_options(
            config,
            ServerOptions::default(),
            None,
            Arc::new(NoopRegistry),
        )
    }

    /// Full constructor.
    #[must_use]
    pub fn with_options(
        config: libredev_config::Deployment,
        options: ServerOptions,
        db: Option<PgPool>,
        connections: Arc<dyn ConnectionRegistry>,
    ) -> Self {
        let config = Arc::new(config);
        let audit_store: Arc<dyn audit::AuditStore> = match &db {
            Some(pool) => Arc::new(audit::SqlAuditStore::new(pool.clone())),
            None => Arc::new(audit::InMemoryStore::new()),
        };
        let terminal = Arc::new(terminal::TerminalService::default());
        // Drain registry chain: whatever the caller passed, plus the
        // terminal lane's live connections, plus the realtime streams.
        let realtime = realtime::RealtimeHub::in_memory(realtime::RealtimeOptions::default());
        let connections = Arc::new(terminal::CompositeRegistry::new(
            Arc::new(terminal::CompositeRegistry::new(
                connections,
                terminal.connection_registry(),
            )),
            Arc::new(realtime.clone()),
        ));
        let rate_limit_per_minute = options.rate_limit_per_minute;
        let drain = DrainState::default();
        let readiness = Arc::new(health::ReadinessCache::new(
            drain.clone(),
            Arc::new(libredev_common::shutdown::SystemClock::default()),
        ));
        Self {
            config: Arc::clone(&config),
            db,
            metrics: Metrics::default().into_handle(),
            options: Arc::new(options),
            drain,
            readiness,
            config_warnings: Arc::from(Vec::new()),
            connections,
            terminal,
            dial_minter: None,
            rotation_metrics: None,
            mesh: Arc::new(health::UnwiredMesh),
            mesh_service: Arc::new(mesh::MeshService::unwired()),
            auth: authn::AuthService::from_config(&config),
            agents: Arc::new(agents::AgentService::new(Arc::new(
                agents::EphemeralKeyRing::dev(),
            ))),
            secrets: None,
            mfa: None,
            devcontainer_executor: None,
            audit: Arc::new(audit::AuditRecorder::new(audit_store)),
            app_dial: Arc::new(apps::UnavailableAppDialBackend),
            rate_limiter: middleware::RateLimiter::per_minute(rate_limit_per_minute),
            realtime,
        }
    }

    /// Replace the authentication service (durable store, hashed-credential
    /// configuration). This is the [`boot`] lane's seam, not a knob for
    /// request handlers.
    #[must_use]
    pub fn with_auth(mut self, auth: authn::AuthService) -> Self {
        self.auth = auth;
        self
    }

    /// Install the realtime spine (spec 21). The durable assembly calls this
    /// with the hub from [`realtime::RealtimeHub::connect_pg`]; the hub's
    /// streams join the drain registry chain. The default in-memory hub
    /// keeps serving until then (it never has live streams, so its drain
    /// slots are inert).
    #[must_use]
    pub fn with_realtime(mut self, realtime: realtime::RealtimeHub) -> Self {
        self.connections = Arc::new(terminal::CompositeRegistry::new(
            self.connections.clone(),
            Arc::new(realtime.clone()),
        ));
        self.realtime = realtime;
        self
    }

    /// Rebuild the readiness cache over an injected monotonic clock (the
    /// common `FixedClock` in tests), preserving the drain flag. The prober
    /// staleness math and the test then share one time source.
    #[must_use]
    pub fn with_readiness_clock(
        mut self,
        clock: Arc<dyn libredev_common::shutdown::Clock>,
    ) -> Self {
        self.readiness = Arc::new(health::ReadinessCache::new(self.drain.clone(), clock));
        self
    }

    /// Attach the compatibility warnings from config resolution for
    /// [`serve`] to log at startup.
    #[must_use]
    pub fn with_config_warnings(mut self, warnings: Vec<libredev_config::ConfigWarning>) -> Self {
        self.config_warnings = Arc::from(warnings);
        self
    }

    /// Mount the app-proxy dial backend (boot wires the mesh dial side;
    /// the default and tests keep the honest refusal backend).
    #[must_use]
    pub fn with_app_dial(mut self, app_dial: Arc<dyn apps::AppDialBackend>) -> Self {
        self.app_dial = app_dial;
        self
    }

    /// Replace the audit recorder, including its store and exporters.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<audit::AuditRecorder>) -> Self {
        self.audit = audit;
        self
    }

    /// Replace the mesh health probe.
    #[must_use]
    pub fn with_mesh(mut self, mesh: Arc<dyn health::MeshProbe>) -> Self {
        self.mesh = mesh;
        self
    }

    /// Connect the mesh coordinator and relay-token minter behind the
    /// spec-08 mesh routes.
    #[must_use]
    pub fn with_mesh_service(mut self, mesh_service: Arc<mesh::MeshService>) -> Self {
        self.mesh_service = mesh_service;
        self
    }

    /// Replace the terminal dependencies and include their live connections
    /// in the existing graceful-drain registry.
    #[must_use]
    pub fn with_terminal(mut self, terminal: Arc<terminal::TerminalService>) -> Self {
        self.connections = Arc::new(terminal::CompositeRegistry::new(
            self.connections.clone(),
            terminal.connection_registry(),
        ));
        self.terminal = terminal;
        self
    }

    /// Publish the dial-JWT minter (spec 37): its JWKS is served at the
    /// router root and `MeshPtyDial` grants verify against it.
    #[must_use]
    pub fn with_dial_minter(mut self, minter: Arc<terminal_auth::DialMinter>) -> Self {
        self.dial_minter = Some(minter);
        self
    }

    /// Publish the rotation metrics handle to the admin state view.
    #[must_use]
    pub fn with_rotation_metrics(
        mut self,
        metrics: Arc<crate::authn::rotation::RotationMetrics>,
    ) -> Self {
        self.rotation_metrics = Some(metrics);
        self
    }

    /// The median database latency threshold used by the health report
    /// (`--health-check-threshold-database`, default 15ms per spec 17).
    pub const DB_LATENCY_THRESHOLD: Duration = Duration::from_millis(15);
}

/// Anything that can go wrong while binding or serving.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The listener could not bind.
    #[error("failed to bind {}: {source}", .addr)]
    Bind {
        /// Address that failed.
        addr: SocketAddr,
        /// Underlying IO error.
        source: std::io::Error,
    },
    /// TLS was configured but its material could not be loaded.
    #[error("tls configuration invalid: {0}")]
    Tls(String),
    /// The serving loop returned an IO error.
    #[error("serve error: {0}")]
    Serve(#[from] std::io::Error),
}

/// Outcome of a completed [`serve`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeOutcome {
    /// SIGINT: normal graceful exit.
    Interrupt,
    /// SIGTERM: drain in-flight work, then exit.
    Terminate,
    /// Shutdown completed without a signal (e.g. the test hook).
    Programmatic,
}

/// Serve the router on an already-bound listener until the SIGTERM/SIGINT
/// drain sequence completes (spec 17 section 2.6). TLS terminates on the same
/// listener when the deployment configures it. Binds `config.http_address`
/// yourself with [`bind_listener`] first, or pass any listener in tests.
///
/// Also starts the dedicated ops listeners of decision F7 (spec 17 section
/// 2): the health probe listener always, the metrics listener when
/// `config.metrics.enable` or [`ServerOptions::metrics_enable`] is set. If
/// either ops listener cannot bind or dies, the main listener drains:
/// an instance that cannot answer its own probes leaves the pool instead
/// of keeping traffic.
///
/// # Errors
///
/// Returns [`ServeError::Tls`] when configured TLS material is invalid and
/// [`ServeError::Serve`] when the serving loop fails.
pub async fn serve(state: AppState, listener: TcpListener) -> Result<ServeOutcome, ServeError> {
    // Config resolution is log-free by design; this process owns the
    // subscriber, so the compatibility notices land here (spec 17 section 2.5).
    ops::log_config_warnings(&state.config_warnings);
    let ops_stop = metrics::OpsStop::new();
    let (ops_failed_tx, ops_failed_rx) = tokio::sync::oneshot::channel();
    let health_spec = metrics::OpsListenerSpec {
        name: "health",
        addr: state.config.health.address,
        token: None,
    };
    let metrics_spec = (state.options.metrics_enable || state.config.metrics.enable).then(|| {
        metrics::OpsListenerSpec {
            name: "metrics",
            addr: state.config.metrics.address,
            token: None,
        }
    });
    let ops_task = {
        let ops_state = state.clone();
        let drain = state.drain.clone();
        let stop_handle = ops_stop.clone();
        tokio::spawn(async move {
            if let Err(error) =
                metrics::serve_ops_listeners(ops_state, health_spec, metrics_spec, stop_handle)
                    .await
            {
                tracing::error!(%error, "ops listeners failed; draining the main listener");
                drain.mark_draining();
                let _ = ops_failed_tx.send(());
            }
        })
    };
    let signal = shutdown::signal(&state.drain);
    let result = serve_with_graceful_shutdown(state.clone(), listener, async move {
        tokio::select! {
            () = signal => {}
            // Resolves when the ops listeners die (their sender also fires
            // the drain marker) or when the ops task exits abnormally and
            // drops the sender.
            _ = ops_failed_rx => {}
        }
    })
    .await;
    ops_stop.stop();
    let _ = ops_task.await;
    result?;
    Ok(match state.drain.signal() {
        Some(shutdown::ShutdownSignal::Terminate) => ServeOutcome::Terminate,
        Some(shutdown::ShutdownSignal::Interrupt) => ServeOutcome::Interrupt,
        None => ServeOutcome::Programmatic,
    })
}

/// Bind the deployment's `http_address`.
///
/// # Errors
///
/// Returns [`ServeError::Bind`] when the address cannot be bound.
pub async fn bind_listener(addr: SocketAddr) -> Result<TcpListener, ServeError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| ServeError::Bind { addr, source })
}

/// Serve on an already-bound listener with an externally supplied shutdown
/// future. This is the seam tests (and the CLI's own signal handling) use;
/// [`serve`] is the production wrapper around it.
///
/// # Errors
///
/// Returns [`ServeError::Tls`] when configured TLS material is invalid and
/// [`ServeError::Serve`] when the serving loop fails.
pub async fn serve_with_graceful_shutdown<F: std::future::Future<Output = ()> + Send + 'static>(
    state: AppState,
    listener: TcpListener,
    graceful: F,
) -> Result<(), ServeError> {
    let app = router::base_router(state.clone());
    let tls = resolve_tls(&state)?;
    // Cached readiness (spec 17 section 2.2): one awaited probe so the
    // first served request already has a verdict, then the background loop
    // that keeps `/readyz` answering without touching the database. The
    // loop dies with this function, like everything else serving.
    let prober = health::ReadinessProber::new(
        state.db.clone(),
        state.drain.clone(),
        Arc::clone(&state.readiness),
    );
    prober.probe_once().await;
    let probe_task = prober.spawn(health::READINESS_PROBE_INTERVAL);
    let graceful = shutdown::drive(state.clone(), graceful);
    let result = match tls {
        None => {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(graceful)
            .await
        }
        Some(acceptor) => {
            // `tap_io` opts the listener into axum's blanket
            // `Connected<IncomingStream<TapIo<..>>>` impl, keeping
            // `ConnectInfo<SocketAddr>` (and therefore real-IP resolution)
            // working over the TLS listener; the tap itself does nothing.
            use axum::serve::ListenerExt;
            let listener = shutdown::RustlsListener::new(listener, acceptor).tap_io(|_| ());
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(graceful)
            .await
        }
    };
    probe_task.abort();
    result.map_err(ServeError::Serve)
}

/// Resolve TLS material from options or deployment config, if configured.
fn resolve_tls(state: &AppState) -> Result<Option<shutdown::TlsAcceptor>, ServeError> {
    let paths = state.options.tls_paths.clone().or_else(|| {
        state
            .config
            .tls
            .as_ref()
            .map(|t| (t.cert_file.clone(), t.key_file.clone()))
    });
    let policy = state
        .config
        .tls
        .as_ref()
        .map_or(libredev_config::TlsClientAuth::default(), |t| t.client_auth);
    let client_ca = state
        .config
        .tls
        .as_ref()
        .and_then(|t| t.client_ca_file.as_deref());
    paths
        .map(|(cert, key)| {
            shutdown::load_tls_acceptor_with_client_auth(&cert, &key, policy, client_ca)
                .map_err(|e| ServeError::Tls(e.to_string()))
        })
        .transpose()
}
