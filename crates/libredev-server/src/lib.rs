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

pub mod acl;
pub mod agents;
pub mod apps;
pub mod audit;
pub mod authn;
pub mod authorization;
pub mod backfill;
pub mod boot;
pub mod builds;
pub mod coder_agents;
pub mod connectionlog;
/// Browser-only workspace-connection policy (deployment-wide and per-template
/// refusal of non-browser SSH/terminal/port-forward connections).
pub mod connection_policy;
// Runtime profile collection lane (reports/runtime-profile-collection.md):
// the `/debug/profile*` adapter; route merging into the debug tree lives
// in `router::debug_routes`.
pub mod debug;
pub mod devcontainers;
pub mod embedded;
pub mod external_auth;
pub mod firewall;
pub mod git_ssh;
pub mod github_auth;
pub mod ha;
pub mod health;
pub mod listening_ports;
pub mod mesh;
pub mod meta;
pub mod metrics;
pub mod mfa;
pub mod middleware;
mod net;
pub mod notify;
pub mod oauth2;
pub mod oidc;
pub mod ops;
pub mod portforward;
pub mod ports_stream;
pub mod prebuilds;
pub mod provisionerd_host;
pub mod provisioners;
pub mod quotas;
pub mod realtime;
pub mod router;
pub mod scheduler;
pub mod scim;
pub mod secrets;
pub mod sharing_policy;
pub mod shutdown;
mod ssh;
pub mod templates;
pub mod terminal;
pub mod terminal_auth;
pub mod terminal_mesh;
pub mod users;
pub mod webpush;
pub mod workspace_proxy;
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

/// Build the webhook audit exporter from deployment configuration
/// (`[audit.webhook]`). Retry, batching, and network policy pass through to
/// the exporter's own in-request retry loop; the zero-safety clamps guard
/// hand-assembled configs because `Deployment::validate` is not on the
/// `AppState` construction path. The result is registered as an additional
/// exporter on the recorder, and the single boot dispatcher fans out through
/// the recorder's exporter list, so adding a webhook never spawns another
/// dispatcher and keeps outbox-backed at-least-once delivery.
#[must_use]
pub fn audit_webhook_exporter(
    webhook: &libredev_config::AuditWebhookConfig,
) -> audit::WebhookAuditor {
    audit::WebhookAuditor::from_url(webhook.endpoint.reveal(), webhook.signing_key.reveal())
        .with_config(audit::WebhookConfig {
            batch_size: webhook.batch_size.max(1),
            max_attempts: webhook.max_attempts.max(1),
            initial_backoff: webhook.initial_backoff,
            allow_private_networks: webhook.allow_private_networks,
        })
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
    /// Deployment-shared app grant/sign-in key ring. Boot installs a root-derived
    /// ring with rotation/grace; state-only test harnesses get an ephemeral ring.
    pub app_tokens: apps::AppTokenRing,
    /// This replica's mesh-coordinator election (HA lane,
    /// [`crate::ha::leader`]). `Some` on mesh-enabled boot paths: the handle
    /// keeps the election task alive for the process lifetime, and its term
    /// bit answers leader-only questions. `None` for mesh-disabled state.
    pub ha_leader: Option<Arc<crate::ha::leader::LeaderHandle>>,
    /// Token-key rotation counters (spec 35 P5). `base_router` publishes
    /// the handle as a request extension so the admin state view reports
    /// live re-hash counts.
    pub rotation_metrics: Option<Arc<crate::authn::rotation::RotationMetrics>>,
    /// Boot-validated additive CSP policy
    /// (`reports/additive-csp-policy-configuration.md`). `base_router`
    /// installs it as a request extension only when present, so the default
    /// (state-only or empty-config) deployment emits the byte-identical
    /// baseline header. Boot parses and pre-composes the list; invalid input
    /// refuses the boot (`boot::BootError::Csp`), never a logged warning.
    pub csp_additions: Option<crate::middleware::csp::AdditiveCspPolicy>,
    /// Deployment envelope keyring for the rotation lane's at-rest wrapping
    /// of `encryption_keys` rows (spec 35 section 2.4). Boot installs the
    /// root-key keyring ([`boot`]); `None` keeps the legacy plain-base64url
    /// write format and refuses to read wrapped rows (fail closed).
    pub rotation_keyring: Option<Arc<libredev_crypto::envelope::Keyring>>,
    /// Live `token_hash` keyring view (spec 35 section 6 P5). Boot loads it
    /// from the durable ring and hands it to every `TokenHasher` consumer
    /// and to the rotation service, so rotation/retirement adopt without a
    /// restart; `None` leaves consumers on their construction-time snapshot.
    pub token_ring: Option<Arc<crate::authn::tokens::SharedTokenRing>>,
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
    /// External Git OAuth service. `None` when no providers are configured.
    pub external_auth: Option<Arc<external_auth::ExternalAuthService>>,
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
    /// Report cache behind [`AppState::health_service`]: `GET /api/v1/health`
    /// answers from it while the stored build is younger than the
    /// configured `health.check_refresh` (spec 17 section 2.2; a `force`
    /// query bypasses it). Clone-shared so every request and the boot prober
    /// see one cache; [`AppState::with_health_clock`] re-times it.
    pub health_reports: Arc<health::HealthReportCache>,
    /// Live workspace-proxy region snapshot feeding the relay-map and
    /// `/regions` composition (spec 22 proxies; see [`workspace_proxy`]).
    /// The default is empty — a deployment without proxies serves exactly
    /// the embedded map — and the CRUD/plane surfaces swap it after every
    /// registration mutation while a boot sweeper keeps replicas honest.
    pub workspace_proxies: Arc<workspace_proxy::store::RegionSnapshot>,
    /// Credential-free runtime PostgreSQL authentication metadata composed
    /// at the boot boundary (`reports/rds-production-metadata-integration.md`).
    /// [`boot::assemble_with`] installs the closed mode string plus the
    /// connector refresh window — the same closed mapping
    /// [`boot::connect_pool`] uses to select the runtime pool path — and the
    /// `deployment/config` projection carries it for support consumers.
    /// `None` (state-only fixtures, or a deployment without a connected
    /// pool) keeps the options absent so the CLI reports `unavailable`
    /// rather than inventing a mode or a window.
    pub postgres_authentication: Option<libredev_db::SupportBundleMetadata>,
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
        // Adopt the closed static experiment policy with the same config
        // snapshot used by request projections. Boot repeats this at the
        // durable assembly boundary; direct state fixtures get the same gates.
        crate::realtime::wake::configure_experiments(&config.experiments);
        libredev_notify::store::configure_fleet_notifications(
            config.experiments.fleet_notifications,
        );
        let audit_store: Arc<dyn audit::AuditStore> = match &db {
            Some(pool) => Arc::new(audit::SqlAuditStore::new(pool.clone())),
            None => Arc::new(audit::InMemoryStore::new()),
        };
        // Durable assemblies attach the export outbox so every transactional
        // recording also queues its export atomically; boot spawns the
        // dispatcher that drains it. In-memory assemblies keep the classic
        // post-commit export path.
        let mut recorder = audit::AuditRecorder::new(audit_store);
        if let Some(pool) = &db {
            recorder = recorder.with_outbox(Arc::new(audit::AuditOutbox::new(pool.clone())));
        }
        // Sink wiring from deployment config: stdout JSON lines are the
        // default and can be suppressed; `[audit.webhook]` adds a second
        // signed-HTTP exporter. The boot dispatcher fans out over the
        // recorder's exporter list, so configuration never spawns a second
        // dispatcher and webhook delivery keeps outbox retry semantics.
        if config.audit.disable_stdout {
            recorder = recorder.without_exporters();
        }
        if let Some(webhook) = &config.audit.webhook {
            recorder = recorder.with_exporter(Arc::new(audit_webhook_exporter(webhook)));
        }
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
            app_tokens: apps::AppTokenRing::generate(),
            ha_leader: None,
            rotation_metrics: None,
            // Boot installs the validated additive CSP projection after the
            // state exists; state-only fixtures keep the byte-identical
            // baseline header.
            csp_additions: None,
            rotation_keyring: None,
            token_ring: None,
            mesh: Arc::new(health::UnwiredMesh),
            mesh_service: Arc::new(mesh::MeshService::unwired()),
            auth: authn::AuthService::from_config(&config),
            agents: Arc::new(
                agents::AgentService::new(Arc::new(agents::EphemeralKeyRing::dev()))
                    .with_token_ttl(config.agent.token_ttl),
            ),
            secrets: None,
            external_auth: None,
            mfa: None,
            devcontainer_executor: None,
            audit: Arc::new(recorder),
            app_dial: Arc::new(apps::UnavailableAppDialBackend),
            rate_limiter: middleware::RateLimiter::per_minute(rate_limit_per_minute),
            realtime,
            health_reports: Arc::new(health::HealthReportCache::with_system_clock()),
            workspace_proxies: Arc::new(workspace_proxy::store::RegionSnapshot::default()),
            // Boot installs the credential-free runtime PostgreSQL
            // authentication projection; state-only fixtures keep `None` so
            // the deployment-config view carries no authentication-mode or
            // refresh-window option and support consumers report
            // `unavailable` honestly.
            postgres_authentication: None,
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

    /// Install the app-token ring used by both API minting and proxy
    /// verification. The ring is clone-shared so rotation listeners update
    /// every request handler in this replica.
    #[must_use]
    pub fn with_app_tokens(mut self, app_tokens: apps::AppTokenRing) -> Self {
        self.app_tokens = app_tokens;
        self
    }

    /// Install the external Git OAuth service (boot and focused test harnesses).
    #[must_use]
    pub fn with_external_auth(mut self, service: Arc<external_auth::ExternalAuthService>) -> Self {
        self.external_auth = Some(service);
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

    /// Re-time the health report cache over an injected monotonic clock so
    /// cache-expiry tests and the cache's freshness math share one time
    /// source (mirrors [`Self::with_readiness_clock`]). Discards any stored
    /// report.
    #[must_use]
    pub fn with_health_clock(mut self, clock: Arc<dyn libredev_common::shutdown::Clock>) -> Self {
        self.health_reports = Arc::new(health::HealthReportCache::new(clock));
        self
    }

    /// The configured health service for this state's current dependencies
    /// (pool, mesh probe, realtime hub) and deployment settings
    /// (`health.check_threshold_database`, `health.check_refresh`): the
    /// report handler derives one per request so later `with_*` swaps are
    /// never stale, while the cache `Arc` keeps answers shared. When the
    /// deployment configures an `access_url`, the service additionally
    /// carries the active `websocket`/`access_url` probes over it (the
    /// health-scoped tickets verify through the same pool, so every
    /// replica can redeem what any replica minted).
    #[must_use]
    pub fn health_service(&self) -> health::HealthService {
        let service = health::HealthService::new(
            self.db.clone(),
            Arc::clone(&self.mesh),
            Some(self.realtime.clone()),
            libredev_common::buildinfo::BuildInfo::current().version,
            self.config.health.check_threshold_database,
            self.config.health.check_refresh,
            Arc::clone(&self.health_reports),
        );
        match &self.config.access_url {
            Some(access_url) => service.with_access_probes(health::AccessProbes {
                access_url: access_url.clone(),
                tickets: health::default_ticket_store(self.db.as_ref()),
                policy: health::ProbePolicy::default(),
            }),
            None => service,
        }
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

    /// Install the mesh-coordinator election (HA boot paths only).
    #[must_use]
    pub fn with_ha_leader(mut self, leader: Arc<crate::ha::leader::LeaderHandle>) -> Self {
        self.ha_leader = Some(leader);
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

    /// Install the deployment envelope keyring for the rotation lane's
    /// at-rest row wrapping (durable boot: `boot::assemble_with` passes the
    /// same root-key keyring it builds for the secrets service;
    /// reports/token-rotation-boot-compatibility.md). State-only assemblies
    /// leave it unset: rotations then keep the legacy write format and
    /// cannot read envelope rows.
    #[must_use]
    pub fn with_rotation_keyring(
        mut self,
        keyring: Arc<libredev_crypto::envelope::Keyring>,
    ) -> Self {
        self.rotation_keyring = Some(keyring);
        self
    }

    /// Install the live `token_hash` ring view shared by every
    /// `TokenHasher` consumer and the rotation service. Durable boot builds
    /// it through `boot::load_shared_token_ring` (seed + dual-format,
    /// fail-closed load) before constructing any consumer, and starts the
    /// epoch listener via `authn::rotation::spawn_ring_listener`; state-only
    /// assemblies leave it unset and keep construction-time snapshots.
    #[must_use]
    pub fn with_token_ring(mut self, ring: Arc<crate::authn::tokens::SharedTokenRing>) -> Self {
        self.token_ring = Some(ring);
        self
    }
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
    /// An opt-in metrics collector could not be attached or its required
    /// database source is unavailable. This refuses startup instead of
    /// exporting a permanently empty or misleading family.
    #[error("metrics collector attachment failed: {0}")]
    MetricsCollector(#[from] metrics::collectors::CollectorError),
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
/// of keeping traffic. Before either ops listener starts, the independent
/// `metrics.collect_*` switches attach their existing collectors and
/// refreshers; a required source that is unavailable refuses the serve call.
///
/// # Errors
///
/// Returns [`ServeError::Tls`] when configured TLS material is invalid,
/// [`ServeError::MetricsCollector`] when an enabled collector cannot be
/// attached or probed, and [`ServeError::Serve`] when the serving loop fails.
pub async fn serve(state: AppState, listener: TcpListener) -> Result<ServeOutcome, ServeError> {
    serve_with_optional_redirect(state, listener, None).await
}

/// Serve TLS (or plain HTTP) on `listener` and a redirect-only plain HTTP
/// listener on `redirect_listener`. The second listener never falls through to
/// application routing for non-exempt requests.
///
/// # Errors
///
/// Returns the same TLS, collector-attachment, bind, and serving errors as
/// [`serve`].
pub async fn serve_with_redirect_listener(
    state: AppState,
    listener: TcpListener,
    redirect_listener: TcpListener,
) -> Result<ServeOutcome, ServeError> {
    serve_with_optional_redirect(state, listener, Some(redirect_listener)).await
}

/// Attach the opt-in collectors before either ops listener starts. Keeping
/// this as a small serve-boundary seam lets focused tests inject the existing
/// source traits while production always supplies `AppState::db` and therefore
/// exercises the real `pg_stat_statements` probe.
async fn attach_ops_metrics_collectors(
    state: &AppState,
    stop: &metrics::OpsStop,
    sources: metrics::collectors::CollectorSources,
) -> Result<Option<metrics::collectors::MetricsCollectorAttachment>, ServeError> {
    let probe_pool = sources.pool.clone();
    attach_ops_metrics_collectors_with_probe(state, stop, sources, move || async move {
        match probe_pool {
            Some(pool) => metrics::collectors::probe_db_queries_source(&pool).await,
            None => Err(metrics::collectors::CollectorError::MissingDatabase {
                collector: metrics::collectors::COLLECTOR_DB_QUERIES,
            }),
        }
    })
    .await
}

/// The probe-injectable form of the serve boundary. Production uses the real
/// probe above; tests can script failure without a database. The original
/// collector entry points remain the only installation and refresh
/// implementation.
async fn attach_ops_metrics_collectors_with_probe<F, Fut>(
    state: &AppState,
    stop: &metrics::OpsStop,
    sources: metrics::collectors::CollectorSources,
    probe: F,
) -> Result<Option<metrics::collectors::MetricsCollectorAttachment>, ServeError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<
        Output = Result<(), metrics::collectors::CollectorError>,
    >,
{
    if state.config.metrics.collect_db_queries && sources.db_queries.is_none() {
        probe().await?;
    }
    let Some(collectors) = metrics::collectors::MetricsCollectors::install(
        &state.metrics,
        &state.config.metrics,
        sources,
    )? else {
        return Ok(None);
    };
    let refreshers = collectors.spawn_refreshers(stop);
    Ok(Some(metrics::collectors::MetricsCollectorAttachment::new(
        collectors,
        refreshers,
    )))
}

async fn serve_with_optional_redirect(
    state: AppState,
    listener: TcpListener,
    redirect_listener: Option<TcpListener>,
) -> Result<ServeOutcome, ServeError> {
    // Config resolution is log-free by design; this process owns the
    // subscriber, so the compatibility notices land here (spec 17 section 2.5).
    ops::log_config_warnings(&state.config_warnings);
    let ops_stop = metrics::OpsStop::new();
    // Collection switches are independent of the metrics-listener switch:
    // each collect_* flag installs only its existing collector, while
    // metrics.enable / ServerOptions::metrics_enable below controls exposure.
    // Attachment precedes both ops listeners so probe/install failures refuse
    // startup before a scrape can observe a partially configured exporter.
    let collector_attachment = attach_ops_metrics_collectors(
        &state,
        &ops_stop,
        metrics::collectors::CollectorSources::new(state.db.clone()),
    )
    .await?;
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
    let result = serve_with_graceful_shutdown_and_redirect(
        state.clone(),
        listener,
        redirect_listener,
        async move {
            tokio::select! {
                () = signal => {}
                // Resolves when the ops listeners die (their sender also fires
                // the drain marker) or when the ops task exits abnormally and
                // drops the sender.
                _ = ops_failed_rx => {}
            }
        },
    )
    .await;
    // Stop listeners and refreshers through the same ops signal, then join
    // every owned task before returning. In particular, a refresh blocked on
    // Postgres is cancelled by OpsStop rather than detached or awaited forever.
    ops_stop.stop();
    if let Some(attachment) = collector_attachment {
        attachment.join().await;
    }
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
    serve_with_graceful_shutdown_and_redirect(state, listener, None, graceful).await
}

async fn serve_with_graceful_shutdown_and_redirect<F>(
    state: AppState,
    listener: TcpListener,
    redirect_listener: Option<TcpListener>,
    graceful: F,
) -> Result<(), ServeError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let app = router::base_router(state.clone());
    let tls = resolve_tls(&state)?;
    let timeouts = middleware::timeouts::HttpTimeouts::from_config(&state.config.http);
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
    let result = if let Some(redirect_listener) = redirect_listener {
        // Drive the existing bounded drain exactly once, then fan its completion
        // out to both listeners. Each listener retains its own connection tasks.
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel(1);
        tokio::spawn(async move {
            graceful.await;
            let _ = shutdown_tx.send(());
        });
        let primary = serve_one_listener(
            app.clone(),
            listener,
            tls.clone(),
            timeouts.clone(),
            false,
            wait_for_broadcast(shutdown_rx.clone()),
        );
        let redirect = serve_one_listener(
            app,
            redirect_listener,
            None,
            timeouts,
            true,
            wait_for_broadcast(shutdown_rx),
        );
        tokio::try_join!(primary, redirect).map(|_| ())
    } else {
        serve_one_listener(app, listener, tls, timeouts, false, graceful).await
    };
    probe_task.abort();
    result.map_err(ServeError::Serve)
}

async fn serve_one_listener<F>(
    app: axum::Router,
    listener: TcpListener,
    tls: Option<shutdown::TlsAcceptor>,
    timeouts: middleware::timeouts::HttpTimeouts,
    redirect_only: bool,
    graceful: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    match tls {
        None => {
            middleware::timeouts::serve_listener(
                listener,
                app,
                timeouts,
                redirect_only,
                graceful,
            )
            .await
        }
        Some(acceptor) => {
            // Preserve the existing rustls certificate, ALPN, and client-auth
            // acceptor. The timeout wrapper sits above the completed TLS stream.
            use axum::serve::ListenerExt;
            let listener = shutdown::RustlsListener::new(listener, acceptor).tap_io(|_| ());
            // This extension is installed only after the TLS handshake and is
            // therefore not spoofable by a plain-HTTP forwarding header.
            let app = app.layer(axum::Extension(
                crate::middleware::security_headers::HttpsRequest,
            ));
            middleware::timeouts::serve_listener(
                listener,
                app,
                timeouts,
                redirect_only,
                graceful,
            )
            .await
        }
    }
}

async fn wait_for_broadcast(mut receiver: tokio::sync::broadcast::Receiver<()>) {
    let _ = receiver.recv().await;
}

/// Resolve TLS material from options or deployment config, if configured.
/// The `tls.min_version` floor rides into the acceptor alongside the client
/// auth policy; absent TLS config, both keep their defaults (TLS 1.2 floor,
/// no client certificates).
fn resolve_tls(state: &AppState) -> Result<Option<shutdown::TlsAcceptor>, ServeError> {
    let paths = state.options.tls_paths.clone().or_else(|| {
        state
            .config
            .tls
            .as_ref()
            .map(|t| (t.cert_file.clone(), t.key_file.clone()))
    });
    let min_version = state
        .config
        .tls
        .as_ref()
        .map_or(libredev_config::TlsMinVersion::default(), |t| t.min_version);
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
            shutdown::load_tls_acceptor_with_client_auth(
                &cert,
                &key,
                min_version,
                policy,
                client_ca,
            )
            .map_err(|e| ServeError::Tls(e.to_string()))
        })
        .transpose()
}

#[cfg(test)]
mod tls_min_version_wiring_tests {
    //! `resolve_tls` must carry `tls.min_version` into the acceptor: the
    //! configured floor — not rustls' provider default — decides what the
    //! served acceptor negotiates, while certificate trust and the
    //! `http/1.1` ALPN stay intact across floors.

    use super::*;

    use rustls::ProtocolVersion;
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    /// Mint a throwaway CA plus a `localhost` server identity into `dir`;
    /// returns (cert path, key path, CA PEM).
    fn mint_server(dir: &tempfile::TempDir) -> (PathBuf, PathBuf, String) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("ca key");
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["libredev-wire-ca".to_owned()]).expect("ca params");
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "libredev-wire-ca");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("self-signed ca");
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("server key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &issuer).expect("server cert");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).expect("write cert pem");
        std::fs::write(&key_path, key.serialize_pem()).expect("write key pem");
        (cert_path, key_path, ca.pem())
    }

    fn state_with(
        cert: PathBuf,
        key: PathBuf,
        min_version: libredev_config::TlsMinVersion,
    ) -> AppState {
        let mut config = libredev_config::Deployment::default();
        config.tls = Some(libredev_config::TlsConfig {
            cert_file: cert,
            key_file: key,
            min_version,
            ..libredev_config::TlsConfig::default()
        });
        AppState::with_options(
            config,
            ServerOptions::default(),
            None,
            Arc::new(NoopRegistry),
        )
    }

    /// Client pinned to exactly the given protocol versions.
    fn client(
        trust_pem: &str,
        versions: &'static [&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(trust_pem.as_bytes())) {
            roots.add(cert.expect("der")).expect("root");
        }
        let provider: Arc<rustls::crypto::CryptoProvider> =
            rustls::crypto::aws_lc_rs::default_provider().into();
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    /// One in-memory TLS exchange against the acceptor that `resolve_tls`
    /// built from this deployment; the client returns what it negotiated.
    async fn probe(
        state: &AppState,
        config: rustls::ClientConfig,
    ) -> Result<(Option<ProtocolVersion>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
        let acceptor = resolve_tls(state)?.expect("tls configured");
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (server_side, client_side) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::join!(
                acceptor.accept(server_io),
                TlsConnector::from(Arc::new(config))
                    .connect(ServerName::try_from("localhost")?.to_owned(), client_io),
            ),
        )
        .await
        .expect("handshake must not hang")?;
        let _ = server_side; // failures at the floor surface on the client side
        let tls = client_side?;
        Ok((
            tls.get_ref().1.protocol_version(),
            tls.get_ref().1.alpn_protocol().unwrap_or(&[]).to_vec(),
        ))
    }

    #[tokio::test]
    async fn configured_tls13_floor_flows_into_the_acceptor() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let (cert, key, ca) = mint_server(&dir);

        let state = state_with(
            cert.clone(),
            key.clone(),
            libredev_config::TlsMinVersion::Tls13,
        );
        let (version, alpn) = probe(&state, client(&ca, &[&rustls::version::TLS13]))
            .await
            .expect("TLS 1.3 negotiates at the tls13 floor");
        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        // The certificate material and ALPN ride the explicit version set
        // unchanged.
        assert_eq!(alpn, b"http/1.1");
        assert!(
            probe(&state, client(&ca, &[&rustls::version::TLS12]))
                .await
                .is_err(),
            "TLS 1.2 must be refused at the tls13 floor"
        );

        // The config default (`tls12`) keeps serving TLS 1.2: byte-for-byte
        // the pre-lane behavior for unconfigured deployments.
        let state = state_with(cert, key, libredev_config::TlsMinVersion::default());
        let (version, alpn) = probe(&state, client(&ca, &[&rustls::version::TLS12]))
            .await
            .expect("TLS 1.2 negotiates at the default tls12 floor");
        assert_eq!(version, Some(ProtocolVersion::TLSv1_2));
        assert_eq!(alpn, b"http/1.1");
    }
}

#[cfg(test)]
mod audit_exporter_wiring_tests {
    use super::*;

    fn webhook_config() -> libredev_config::AuditWebhookConfig {
        libredev_config::AuditWebhookConfig {
            endpoint: libredev_config::SecretString::new("http://127.0.0.1:43199/hook"),
            signing_key: libredev_config::SecretString::new("wired-signing-secret"),
            batch_size: 25,
            max_attempts: 4,
            initial_backoff: Duration::from_millis(250),
            allow_private_networks: true,
        }
    }

    fn state_with(audit: libredev_config::AuditConfig) -> AppState {
        let mut config = libredev_config::Deployment::default();
        config.audit = audit;
        AppState::with_options(
            config,
            ServerOptions::default(),
            None,
            Arc::new(NoopRegistry),
        )
    }

    #[test]
    fn deployment_config_selects_the_audit_export_sinks() {
        // Unconfigured: the JSON-lines stdout exporter, unchanged behavior.
        let exporters = state_with(libredev_config::AuditConfig::default())
            .audit
            .exporters();
        assert_eq!(exporters.len(), 1, "stdout only by default");
        assert_eq!(exporters[0].name(), "stdout");

        // A webhook section adds a second sink and never replaces stdout.
        let state = state_with(libredev_config::AuditConfig {
            webhook: Some(webhook_config()),
            ..libredev_config::AuditConfig::default()
        });
        let exporters = state.audit.exporters();
        assert_eq!(exporters.len(), 2, "webhook joins the stdout fan-out");
        assert_eq!(exporters[0].name(), "stdout");
        assert_eq!(exporters[1].name(), "webhook");
        let webhook = format!("{:?}", audit_webhook_exporter(&webhook_config()));
        assert!(webhook.contains("WebhookAuditor"), "{webhook}");
        assert!(webhook.contains("http://127.0.0.1:43199/hook"), "{webhook}");
        assert!(webhook.contains("batch_size: 25"), "{webhook}");
        assert!(webhook.contains("max_attempts: 4"), "{webhook}");
        assert!(
            webhook.contains("allow_private_networks: true"),
            "{webhook}"
        );
        assert!(
            !webhook.contains("wired-signing-secret"),
            "exporter Debug leaked the signing key"
        );
        assert!(
            !format!("{:?}", state.config).contains("wired-signing-secret"),
            "config Debug leaked the signing key"
        );

        // `disable_stdout` suppresses only the stdout sink.
        let exporters = state_with(libredev_config::AuditConfig {
            disable_stdout: true,
            webhook: Some(webhook_config()),
        })
        .audit
        .exporters();
        assert_eq!(exporters.len(), 1, "stdout suppressed, webhook remains");
        assert_eq!(exporters[0].name(), "webhook");
    }

    #[test]
    fn webhook_exporter_construction_clamps_zero_retry_fields() {
        // `Deployment::validate` rejects zeros, but the exporter must stay
        // usable for hand-assembled configurations.
        let exporter = audit_webhook_exporter(&libredev_config::AuditWebhookConfig {
            batch_size: 0,
            max_attempts: 0,
            ..webhook_config()
        });
        let rendered = format!("{exporter:?}");
        assert!(rendered.contains("batch_size: 1"), "{rendered}");
        assert!(rendered.contains("max_attempts: 1"), "{rendered}");
        assert!(
            !rendered.contains("wired-signing-secret"),
            "exporter Debug leaked the signing key"
        );
    }
}

#[cfg(test)]
mod metrics_collector_serve_tests {
    //! Focused tests for the exact serve-boundary attachment helper. The
    //! production call supplies `CollectorSources::new(state.db.clone())`;
    //! these tests inject the existing source traits so no database or live
    //! listener is needed.

    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use libredev_config::MetricsConfig;
    use crate::metrics::collectors::{
        AGENT_CONNECTION_COUNT, COLLECTOR_AGENT_STATS, COLLECTOR_DB_QUERIES,
        COLLECTOR_WORKSPACE_STATS, CollectorSources, DbQueryStatsSource, ProjectionSource,
        QueryStatSample, WORKSPACE_COUNT,
    };

    struct FakeDbSource;

    #[async_trait]
    impl DbQueryStatsSource for FakeDbSource {
        async fn sample(&self) -> Result<Vec<QueryStatSample>, String> {
            Ok(vec![QueryStatSample {
                query_id: Some(7),
                calls: 1,
                total_exec_micros: 1_000,
            }])
        }
    }

    struct FakeProjection;

    #[async_trait]
    impl ProjectionSource for FakeProjection {
        async fn agent_projection(
            &self,
            _to: DateTime<Utc>,
        ) -> Result<metrics::collectors::AgentProjection, String> {
            Ok(metrics::collectors::AgentProjection {
                connections: vec![("ssh".to_owned(), 1)],
                latency_p50_ms: None,
                latency_p95_ms: None,
                app_sessions: Vec::new(),
                app_data_invalid: false,
            })
        }

        async fn workspace_projection(
            &self,
        ) -> Result<metrics::collectors::WorkspaceProjection, String> {
            Ok(metrics::collectors::WorkspaceProjection {
                status_counts: vec![("running".to_owned(), 1)],
                usage_today: Vec::new(),
            })
        }
    }

    fn sources() -> CollectorSources {
        CollectorSources::default()
            .with_db_source(Arc::new(FakeDbSource))
            .with_projection_source(Arc::new(FakeProjection))
    }

    fn state(metrics: MetricsConfig) -> AppState {
        let mut config = libredev_config::Deployment::default();
        config.metrics = metrics;
        AppState::new(config)
    }

    async fn wait_for_family(state: &AppState, family: &str) -> String {
        tokio::time::timeout(Duration::from_secs(1), async {
            let sample_prefix = format!("{family}{{");
            loop {
                let rendered = state.metrics.render();
                if rendered.contains(&sample_prefix) {
                    return rendered;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("serve attachment never refreshed {family}"))
    }

    #[tokio::test]
    async fn serve_boundary_maps_each_flag_to_only_its_existing_collector() {
        let cases = [
            (
                MetricsConfig {
                    collect_db_queries: true,
                    refresh_interval: Duration::from_secs(90),
                    ..MetricsConfig::default()
                },
                vec![COLLECTOR_DB_QUERIES],
                "libredev_db_query_executions",
            ),
            (
                MetricsConfig {
                    collect_agent_stats: true,
                    refresh_interval: Duration::from_secs(90),
                    ..MetricsConfig::default()
                },
                vec![COLLECTOR_AGENT_STATS],
                AGENT_CONNECTION_COUNT,
            ),
            (
                MetricsConfig {
                    collect_workspace_stats: true,
                    refresh_interval: Duration::from_secs(90),
                    ..MetricsConfig::default()
                },
                vec![COLLECTOR_WORKSPACE_STATS],
                WORKSPACE_COUNT,
            ),
        ];

        for (config, expected_enabled, expected_family) in cases {
            let state = state(config);
            let stop = metrics::OpsStop::new();
            let attachment = attach_ops_metrics_collectors(&state, &stop, sources())
                .await
                .expect("serve-boundary attachment")
                .expect("one switch enabled");
            assert_eq!(attachment.enabled(), expected_enabled);
            assert_eq!(attachment.refresh_interval(), Duration::from_secs(90));
            assert_eq!(attachment.refresher_count(), 1);

            let rendered = wait_for_family(&state, expected_family).await;
            for disabled_family in [
                "libredev_db_query_executions",
                AGENT_CONNECTION_COUNT,
                WORKSPACE_COUNT,
            ] {
                if disabled_family != expected_family {
                    assert!(
                        !rendered.contains(disabled_family),
                        "disabled switch exported {disabled_family}: {rendered}"
                    );
                }
            }
            stop.stop();
            attachment.join().await;
        }
    }

    #[tokio::test]
    async fn serve_boundary_default_disabled_is_byte_for_byte_unchanged() {
        // The listener switch alone must not opt into any database work or
        // collector family; all three collection switches retain their shipped
        // false defaults.
        let state = state(MetricsConfig {
            enable: true,
            ..MetricsConfig::default()
        });
        let before = state.metrics.render();
        let stop = metrics::OpsStop::new();
        let attachment = attach_ops_metrics_collectors(
            &state,
            &stop,
            CollectorSources::default(),
        )
        .await
        .expect("default-disabled attachment is not an error");
        assert!(attachment.is_none());
        assert_eq!(state.metrics.render(), before);
        stop.stop();
    }

    #[tokio::test]
    async fn serve_entry_point_missing_database_is_an_honest_startup_error() {
        let state = state(MetricsConfig {
            collect_db_queries: true,
            ..MetricsConfig::default()
        });
        let handle = state.metrics.clone();
        let before = handle.render();
        // Attachment fails before serve installs signal handlers or starts
        // either ops listener, so this actual entry-point test returns at the
        // refusal rather than entering a serving loop.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral main listener");
        let error = serve(state, listener)
            .await
            .expect_err("enabled db collection without a pool must refuse serve");
        assert!(matches!(
            error,
            ServeError::MetricsCollector(
                metrics::collectors::CollectorError::MissingDatabase {
                    collector: COLLECTOR_DB_QUERIES
                }
            )
        ));
        assert_eq!(handle.render(), before);
    }

    #[tokio::test]
    async fn serve_boundary_probe_failure_is_loud_and_has_no_side_effects() {
        let state = state(MetricsConfig {
            collect_db_queries: true,
            ..MetricsConfig::default()
        });
        let before = state.metrics.render();
        let stop = metrics::OpsStop::new();
        let error = attach_ops_metrics_collectors_with_probe(
            &state,
            &stop,
            CollectorSources::default(),
            || async {
                Err(metrics::collectors::CollectorError::DbSourceUnavailable(
                    "scripted pg_stat_statements probe failure".to_owned(),
                ))
            },
        )
        .await
        .expect_err("an unavailable required source must refuse serve");
        assert!(matches!(
            error,
            ServeError::MetricsCollector(
                metrics::collectors::CollectorError::DbSourceUnavailable(message)
            ) if message.contains("scripted pg_stat_statements probe failure")
        ));
        assert_eq!(state.metrics.render(), before);
        stop.stop();
    }

    #[tokio::test]
    async fn serve_boundary_disabled_switches_do_not_even_probe() {
        let state = state(MetricsConfig::default());
        let before = state.metrics.render();
        let stop = metrics::OpsStop::new();
        let probed = Arc::new(AtomicBool::new(false));
        let probe_flag = Arc::clone(&probed);
        let attachment = attach_ops_metrics_collectors_with_probe(
            &state,
            &stop,
            CollectorSources::default(),
            move || async move {
                probe_flag.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect("default-disabled attachment");
        assert!(attachment.is_none());
        assert!(!probed.load(Ordering::SeqCst));
        assert_eq!(state.metrics.render(), before);
        stop.stop();
    }
}
