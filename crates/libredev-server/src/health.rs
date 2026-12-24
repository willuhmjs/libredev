//! Health and readiness endpoints (spec 17 section 2.2).
//!
//! - `GET /healthz`: constant `OK`, no auth, no allocations beyond the body.
//! - `GET /readyz`: **cached** readiness ([`ReadinessCache`]). A background
//!   prober ([`ReadinessProber`]) runs the inline [`readiness`] check on an
//!   interval; the handler answers from the cache without touching the
//!   database. The drain flag is consulted first (immediate 503), and a
//!   cached verdict older than [`READINESS_TTL`] is treated as stale
//!   (503) rather than trusted.
//! - `GET /api/v1/health`: canonical sectioned report with stable codes,
//!   served through the configured [`HealthService`]: the database latency
//!   threshold comes from `health.check_threshold_database`, reports are
//!   cached for `health.check_refresh` (a `?force=true` query rebuilds),
//!   and persisted dismissed (muted) sections from `GET`/`PUT
//!   /api/v1/debug/health/settings` are marked on every response.
//! - [`serve_health_listener`]: the dedicated container-probe listener
//!   (decision F7, default 127.0.0.1:9120) serving `/healthz`, `/readyz`
//!   (its own cached prober over the pool-handle variant [`readiness`]),
//!   and an unauthenticated `/api/v1/health` whose body is produced by the
//!   same configured [`HealthService`] (its own cache, same configured
//!   threshold and refresh) as the authenticated route.
//!
//! # Stable health codes (spec 17 section 2.2 code table)
//!
//! | Code      | Section     | Meaning                                        |
//! |-----------|-------------|------------------------------------------------|
//! | `LDB01`   | database    | ping failed / no database connection           |
//! | `LDB02`   | database    | median ping latency over the threshold         |
//! | `LMESH01` | wireguard   | connected peers do not match expected replicas |
//! | `LMESH02` | wireguard   | embedded relay self-test failed                |
//! | `LPD01`   | provisioners| registry unreadable or no daemon ever joined   |
//! | `LPD02`   | provisioners| daemon build version differs from this server  |
//! | `LPD03`   | provisioners| daemon API version below the supported major   |
//! | `LWS01`   | websocket   | dial failed (DNS/TCP/TLS) through the access URL |
//! | `LWS02`   | websocket   | WS handshake or an echo round timed out        |
//! | `LWS03`   | websocket   | echo mismatch (frame type or content)          |
//! | `LWS04`   | websocket   | upgrade refused (HTTP status) or socket dropped |
//! | `LWS05`   | websocket   | target refused by the outbound network policy  |
//! | `LWS06`   | websocket   | health-scoped credential could not be minted   |
//! | `LAU01`   | access_url  | `/healthz` dial failed (DNS/TCP/TLS/read)      |
//! | `LAU02`   | access_url  | `/healthz` request timed out                   |
//! | `LAU03`   | access_url  | `/healthz` answered a non-200 status           |
//! | `LAU04`   | access_url  | target refused by the outbound network policy  |
//!
//! Codes are append-only wire contract: a code, once shipped, never changes
//! meaning, and consumers (CLI, dashboards) key on them, not on messages.
//!
//! # Access-surface probes (the `websocket` and `access_url` sections)
//!
//! Both sections are active probes of the operator-configured
//! `access_url` (the externally reachable deployment URL) and are emitted
//! only while one is configured — with no access URL there is no probe
//! target, and the sections are omitted exactly like the unwired mesh
//! (the dismissal machinery tolerates a valid-but-unmounted section).
//!
//! - `websocket`: opens a WebSocket against this deployment's own debug
//!   echo endpoint (`GET /api/v1/debug/ws/echo`) *through* the access URL,
//!   runs [`WS_ECHO_ROUNDS`] text/binary echo rounds, and reports the
//!   round RTTs. The probe authenticates with a minted health-scoped
//!   ticket ([`TICKET_PREFIX`] credential, [`TICKET_TTL`], consumed on
//!   redeem) — never a user's PAT or session: the ticket is verified only
//!   by the echo route itself and grants nothing else.
//! - `access_url`: one bounded `GET {access_url}/healthz` recording reachability,
//!   HTTP status, and a size-capped response body.
//!
//! Both dials use the shared [`crate::net::validated_dial`] SSRF guard:
//! the URL's addresses are policy-checked once and pinned to the actual
//! connection (DNS-rebinding-safe), and only the operator-configured URL
//! itself is ever dialed (no user input in the target). Because access
//! URLs are routinely loopback/private on single-node installs, the policy
//! run allows private ranges (like the per-provider `allow_private_networks`
//! opt-ins) while the always-blocked ranges (link-local, metadata,
//! multicast, …) stay blocked either way.
//!
//! # Debug WebSocket echo endpoint
//!
//! `GET /api/v1/debug/ws/echo` (mounted by [`debug_routes`]): pre-upgrade
//! gates answer plain HTTP — drain (503 + `Retry-After`), Origin
//! (403, same policy as the realtime streams), then either a valid
//! health-scoped ticket (401 on failure) or a session with the deployment
//! read grant (401/403); finally the realtime stream registry's
//! WebSocket caps admit or shed with 503 + `Retry-After`. Post-upgrade the
//! socket echoes text and binary frames verbatim with bounded frames
//! ([`ECHO_MAX_MESSAGE_BYTES`]), first-frame/idle/session deadlines, and
//! per-write budgets, and honors the registry drain close signal (1001).

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{
        FromRequestParts, Query, Request, State,
        ws::{CloseFrame, Message as WsMessage, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use libredev_common::shutdown::{Clock, SystemClock};
pub use libredev_types::HealthReport;
use libredev_types::{
    HealthMessage, HealthSection, HealthSectionReport, HealthSettings, HealthSeverity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    authn::{AuthService, require_session},
    authorization::{
        guard::Authorizer,
        model::{Action, Resource},
    },
    metrics::{self, OpsError},
    shutdown::DrainState,
};

/// Section health severity, ordered so `max()` yields the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Section is healthy.
    Ok,
    /// Degraded but serving.
    Warning,
    /// Section is failing.
    Error,
}

impl From<Severity> for HealthSeverity {
    fn from(severity: Severity) -> Self {
        match severity {
            Severity::Ok => Self::Ok,
            Severity::Warning => Self::Warning,
            Severity::Error => Self::Error,
        }
    }
}

/// One stable-code warning or error (spec 17 code table).
#[derive(Debug, Clone, Serialize)]
pub struct Message {
    /// Stable code, e.g. `LDB01`; docs anchor per code.
    pub code: &'static str,
    /// Human-readable summary.
    pub message: String,
}

/// `LDB01`: database ping failed.
pub const CODE_DB_PING_FAILED: &str = "LDB01";
/// `LDB02`: median ping latency over threshold.
pub const CODE_DB_LATENCY_HIGH: &str = "LDB02";
/// `LMESH01`: connected peers do not match the expected replica count.
pub const CODE_MESH_PEERS: &str = "LMESH01";
/// `LMESH02`: embedded relay self-test failed.
pub const CODE_MESH_RELAY: &str = "LMESH02";
/// `LRTS01`: the realtime pubsub listener has no live connection, so
/// cross-replica fanout is degraded (streams still serve from the database
/// via their backup poll; spec 21 section 2.1 rule 5).
pub const CODE_REALTIME_DISCONNECTED: &str = "LRTS01";

/// Per-section report: every section embeds severity + warnings plus detail.
#[derive(Debug, Clone, Serialize)]
pub struct SectionReport {
    /// Worst severity across the section's checks.
    pub severity: Severity,
    /// Stable-code messages (empty when healthy).
    pub warnings: Vec<Message>,
    /// Whether an operator dismissed this section.
    pub dismissed: bool,
    /// Section-specific detail.
    #[serde(flatten)]
    pub detail: serde_json::Value,
}

impl SectionReport {
    fn into_wire(self, section: HealthSection) -> HealthSectionReport {
        HealthSectionReport {
            section,
            severity: self.severity.into(),
            error: None,
            warnings: self
                .warnings
                .into_iter()
                .map(|warning| HealthMessage {
                    code: warning.code.to_owned(),
                    message: warning.message,
                })
                .collect(),
            dismissed: self.dismissed,
            detail: self.detail,
        }
    }
}

/// Mesh health probe registered through [`crate::AppState`].
#[async_trait::async_trait]
pub trait MeshProbe: Send + Sync + 'static {
    /// Produce the mesh section.
    async fn probe(&self) -> SectionReport;

    /// Whether this probe measures the current mesh transport.
    /// Placeholder probes return `false` so their section is omitted.
    fn is_transport_probe(&self) -> bool {
        true
    }
}

/// Placeholder for a mesh transport that has not been wired up.
pub struct UnwiredMesh;

#[async_trait::async_trait]
impl MeshProbe for UnwiredMesh {
    async fn probe(&self) -> SectionReport {
        SectionReport {
            severity: Severity::Warning,
            warnings: vec![Message {
                code: CODE_MESH_PEERS,
                message: "mesh coordinator is not connected".to_owned(),
            }],
            dismissed: false,
            detail: serde_json::json!({ "connected_peers": 0, "expected_peers": 1 }),
        }
    }

    fn is_transport_probe(&self) -> bool {
        false
    }
}

/// Report age and single-flight build slot behind [`HealthService`]. The
/// cached body is the last built [`HealthReport`]; freshness is judged on
/// the injected monotonic clock against the configured `check_refresh`.
/// Concurrent misses coalesce on the build mutex: the first request probes,
/// the rest take its result (mirrors the reference implementation's
/// single-flight health group).
pub struct HealthReportCache {
    clock: Arc<dyn Clock>,
    cached: std::sync::Mutex<Option<CachedReport>>,
    build: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
struct CachedReport {
    /// [`Clock`] reading (nanos) at the moment the report was built.
    at_nanos: u64,
    report: HealthReport,
}

impl HealthReportCache {
    /// An empty cache timed on the injected monotonic clock.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            cached: std::sync::Mutex::new(None),
            build: tokio::sync::Mutex::new(()),
        }
    }

    /// A cache timed on the system clock (production default).
    #[must_use]
    pub fn with_system_clock() -> Self {
        Self::new(Arc::new(SystemClock::default()))
    }

    /// The stored report while younger than `refresh`; `force` skips this.
    fn fresh(&self, refresh: Duration) -> Option<HealthReport> {
        let guard = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cached = guard.as_ref()?;
        let age = self
            .clock
            .now()
            .saturating_sub(Duration::from_nanos(cached.at_nanos));
        (age < refresh).then(|| cached.report.clone())
    }

    fn store(&self, report: HealthReport) {
        let nanos = u64::try_from(self.clock.now().as_nanos()).unwrap_or(u64::MAX);
        *self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedReport {
            at_nanos: nanos,
            report,
        });
    }
}

/// The configured health service: database latency threshold, report cache
/// lifetime, and every probe dependency in one cheap-to-clone value.
/// [`AppState::health_service`] derives it per request so later `with_*`
/// swaps (mesh probe, realtime hub, pool) are always current; the ops
/// health listener owns one over its own handles. Dismissed-section
/// marking is deliberately NOT part of the cached body — it is applied at
/// serve time so unmuting lands on the next request without invalidating
/// probe results (the reference implementation hydrates dismissals the
/// same way for the same reason).
#[derive(Clone)]
pub struct HealthService {
    db: Option<sqlx::PgPool>,
    mesh: Arc<dyn MeshProbe>,
    realtime: Option<crate::realtime::RealtimeHub>,
    version: String,
    db_latency_threshold: Duration,
    refresh: Duration,
    cache: Arc<HealthReportCache>,
    /// Active access-surface probes ([`AccessProbes`]). `None` omits the
    /// `websocket` and `access_url` sections (no configured target); the
    /// authenticated route and the ops listener set them whenever the
    /// deployment configures an `access_url`.
    probes: Option<AccessProbes>,
}

impl HealthService {
    #[must_use]
    pub fn new(
        db: Option<sqlx::PgPool>,
        mesh: Arc<dyn MeshProbe>,
        realtime: Option<crate::realtime::RealtimeHub>,
        version: String,
        db_latency_threshold: Duration,
        refresh: Duration,
        cache: Arc<HealthReportCache>,
    ) -> Self {
        Self {
            db,
            mesh,
            realtime,
            version,
            db_latency_threshold,
            refresh,
            cache,
            probes: None,
        }
    }

    /// Attach the active access-surface probes: every cache-miss build then
    /// runs the echo rounds and the `/healthz` dial against `probes`'
    /// configured access URL and appends the `websocket` and `access_url`
    /// sections before recomputing the aggregate severity.
    #[must_use]
    pub fn with_access_probes(mut self, probes: AccessProbes) -> Self {
        self.probes = Some(probes);
        self
    }

    /// The pool the probes read through (settings reads reuse it).
    #[must_use]
    pub fn db(&self) -> Option<&sqlx::PgPool> {
        self.db.as_ref()
    }

    /// The report to serve: the cached build while it is younger than the
    /// configured refresh (unless `force`), otherwise a fresh build. A
    /// concurrent rebuild after lock acquisition is reused rather than
    /// duplicated, so `force`-heavy callers still pay at most one probe
    /// per in-flight build.
    pub async fn report(&self, force: bool) -> HealthReport {
        if !force && let Some(report) = self.cache.fresh(self.refresh) {
            return report;
        }
        let _build = self.cache.build.lock().await;
        if !force && let Some(report) = self.cache.fresh(self.refresh) {
            return report;
        }
        let mut report = build_report_with_realtime(
            self.db.as_ref(),
            self.mesh.as_ref(),
            &self.version,
            self.realtime.as_ref(),
            self.db_latency_threshold,
        )
        .await;
        if let Some(probes) = &self.probes {
            // Both dials are independent and each hard-bounded; running
            // them concurrently keeps a wedged listener at paying its own
            // deadline instead of doubling the report's latency.
            let (websocket, access) = tokio::join!(
                tokio::time::timeout(probes.policy.overall, websocket_probe(probes)),
                tokio::time::timeout(probes.policy.overall, access_url_probe(probes)),
            );
            let websocket = websocket
                .unwrap_or_else(|_| websocket_failure(ProbeFailure::timeout("probe budget", None)));
            let access = access.unwrap_or_else(|_| access_url_failure(access_timeout()));
            report
                .sections
                .push(websocket.into_wire(HealthSection::Websocket));
            report
                .sections
                .push(access.into_wire(HealthSection::AccessUrl));
            report.severity = aggregate_severity(&report.sections);
        }
        self.cache.store(report.clone());
        report
    }
}

/// `GET /healthz`: process is up. Constant body, no dependencies.
pub async fn healthz() -> &'static str {
    "OK"
}

/// How long a probe result may be served before it counts as stale
/// ([`ReadinessCache::check`]). Probes run every [`READINESS_PROBE_INTERVAL`],
/// so a healthy deployment always answers from a result far younger than
/// this bound; a dead prober degrades `/readyz` to 503 instead of lying.
pub const READINESS_TTL: Duration = Duration::from_secs(10);

/// Interval between background readiness probes.
pub const READINESS_PROBE_INTERVAL: Duration = Duration::from_secs(1);

const PROBE_PENDING_MESSAGE: &str = "Server is not ready: readiness probe pending.";
const STALE_MESSAGE: &str = "Server is not ready: readiness probe result is stale.";

/// The last probed readiness verdict, servable without touching the
/// database (spec 17 section 2.2: the probe loop owns the cost, the handler
/// answers from cache). Clone-shared through [`AppState::readiness`] and the
/// ops health listener.
pub struct ReadinessCache {
    drain: DrainState,
    ready: AtomicBool,
    /// Failure detail of the last failed probe; `None` while healthy.
    reason: std::sync::Mutex<Option<Arc<str>>>,
    /// The [`Clock`] reading at the last completed probe (nanos).
    last_update: AtomicU64,
    clock: Arc<dyn Clock>,
}

impl ReadinessCache {
    /// A cache starting not-ready ("probe pending") until the first probe
    /// lands, over the injected monotonic `clock`.
    #[must_use]
    pub fn new(drain: DrainState, clock: Arc<dyn Clock>) -> Self {
        Self {
            drain,
            ready: AtomicBool::new(false),
            reason: std::sync::Mutex::new(None),
            last_update: AtomicU64::new(0),
            clock,
        }
    }

    /// The current answer for `/readyz`: the drain flag wins immediately,
    /// otherwise the cached verdict while fresh, and 503 once it is stale.
    ///
    /// # Errors
    ///
    /// `SERVICE_UNAVAILABLE` while draining, while the cache is stale or
    /// pending, or when the last probe failed (with that probe's reason).
    pub fn check(&self) -> Result<&'static str, libredev_common::Error> {
        if !self.drain.is_ready() {
            return Err(libredev_common::Error::unavailable("Server is draining."));
        }
        if self.age() > READINESS_TTL {
            return Err(libredev_common::Error::unavailable(STALE_MESSAGE));
        }
        if self.ready.load(Ordering::Relaxed) {
            return Ok("OK");
        }
        let reason = self
            .reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| PROBE_PENDING_MESSAGE.into());
        Err(libredev_common::Error::unavailable(reason.to_string()))
    }

    /// Record one probe outcome and restart the staleness clock.
    pub fn store(&self, outcome: Result<&'static str, libredev_common::Error>) {
        match outcome {
            Ok(_) => {
                self.ready.store(true, Ordering::Relaxed);
                *self
                    .reason
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            }
            Err(error) => {
                self.ready.store(false, Ordering::Relaxed);
                let reason: Arc<str> = error.message().into();
                *self
                    .reason
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
            }
        }
        let nanos = u64::try_from(self.clock.now().as_nanos()).unwrap_or(u64::MAX);
        self.last_update.store(nanos, Ordering::Relaxed);
    }

    /// Age of the stored verdict on the injected clock.
    #[must_use]
    pub fn age(&self) -> Duration {
        let last = Duration::from_nanos(self.last_update.load(Ordering::Relaxed));
        self.clock.now().saturating_sub(last)
    }
}

/// Runs [`readiness`] in the background and publishes each outcome into a
/// [`ReadinessCache`]; handlers never pay for the database ping.
pub struct ReadinessProber {
    db: Option<sqlx::PgPool>,
    drain: DrainState,
    cache: Arc<ReadinessCache>,
}

impl ReadinessProber {
    #[must_use]
    pub fn new(db: Option<sqlx::PgPool>, drain: DrainState, cache: Arc<ReadinessCache>) -> Self {
        Self { db, drain, cache }
    }

    /// Run one probe now and publish its outcome.
    pub async fn probe_once(&self) {
        let outcome = readiness(self.db.as_ref(), &self.drain).await;
        self.cache.store(outcome);
    }

    /// Spawn the interval loop (sleep first: the caller owns the initial
    /// probe so it can await it before serving starts). The handle is the
    /// caller's to abort when the server exits.
    #[must_use = "the JoinHandle is the only way to stop the probe loop"]
    pub fn spawn(self, interval: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                self.probe_once().await;
            }
        })
    }
}

/// `GET /readyz`: 200 `OK` when serving is safe, 503 with the error
/// envelope otherwise. Answers from [`AppState::readiness`], the cached
/// verdict kept fresh by the background [`ReadinessProber`].
///
/// # Errors
///
/// [`ApiError`] with `SERVICE_UNAVAILABLE` while draining, while the cache
/// is stale or pending, or when the last background probe failed.
pub async fn readyz(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    state.readiness.check().map_err(ApiError::from)
}

/// DB-ping readiness with the pool handle as parameter (spec 17 section
/// 2.2): `OK` unless draining, or when no pool answers a ping within 2s.
/// The single probe body both [`ReadinessProber`] loops run (main router
/// cache and ops health listener cache), so both answer the identical
/// contract.
///
/// # Errors
///
/// `SERVICE_UNAVAILABLE` while draining, without a pool, or when the pool
/// ping fails or times out.
pub async fn readiness(
    db: Option<&sqlx::PgPool>,
    drain: &DrainState,
) -> Result<&'static str, libredev_common::Error> {
    if !drain.is_ready() {
        return Err(libredev_common::Error::unavailable("Server is draining."));
    }
    match db {
        None => Err(libredev_common::Error::unavailable(
            "Server is not ready: no database connection.",
        )),
        Some(pool) => {
            let ping = tokio::time::timeout(
                Duration::from_secs(2),
                sqlx::query("SELECT 1").execute(pool),
            )
            .await;
            match ping {
                Ok(Ok(_)) => Ok("OK"),
                Ok(Err(source)) => Err(libredev_common::Error::from_source(
                    "Server is not ready: database unreachable.",
                    Box::new(source),
                )),
                Err(_elapsed) => Err(libredev_common::Error::unavailable(
                    "Server is not ready: database ping timed out.",
                )),
            }
        }
    }
}

/// `GET /api/v1/health`: authenticated sectioned report (spec 17 section
/// 2.2), served through the deployment-configured [`HealthService`]: the
/// cached report answers while it is younger than `health.check_refresh`
/// unless `?force=true` demands a rebuild, and the persisted dismissed
/// (muted) sections are marked on the way out.
///
/// # Errors
///
/// Returns the authentication error from [`require_session`] before running
/// any health probe when the request has no valid session.
pub async fn health_report(
    State(state): State<AppState>,
    auth: AuthService,
    Query(query): Query<HealthReportQuery>,
    request: Request,
) -> Result<Json<HealthReport>, ApiError> {
    let (parts, _) = request.into_parts();
    require_session(&auth, &parts).await?;
    let service = state.health_service();
    let mut report = service.report(query.forced()).await;
    apply_dismissals(&mut report, &dismissed_sections(service.db()).await);
    Ok(Json(report))
}

/// Query half of [`health_report`]. `force` must read exactly `true` to
/// bypass the cache; anything else (including a malformed value) keeps the
/// cached answer, matching the reference implementation's strict compare.
#[derive(Debug, Default, Deserialize)]
pub struct HealthReportQuery {
    /// `"true"` forces a fresh build instead of the cached report.
    #[serde(default)]
    pub force: Option<String>,
}

impl HealthReportQuery {
    #[must_use]
    pub fn forced(&self) -> bool {
        self.force.as_deref() == Some("true")
    }
}

/// The single source of the sectioned report shape: the authenticated
/// handler above and the unauthenticated ops listener both serialize this,
/// so the CLI `server healthcheck` parses either byte-for-byte (modulo the
/// `time` stamp). `db_latency_threshold` is the deployment-configured
/// `health.check_threshold_database` bound behind `LDB02`.
pub async fn build_report(
    db: Option<&sqlx::PgPool>,
    mesh: &dyn MeshProbe,
    server_version: &str,
    db_latency_threshold: Duration,
) -> HealthReport {
    build_report_with_realtime(db, mesh, server_version, None, db_latency_threshold).await
}

/// [`build_report`] with the realtime section (spec 21 section 2.1 rule 5):
/// `Some(hub)` appends the `realtime` section (listener state, counters,
/// live stream counts); `None` keeps the pre-spec-21 shape for callers
/// without a hub (ops listener, tests).
pub async fn build_report_with_realtime(
    db: Option<&sqlx::PgPool>,
    mesh: &dyn MeshProbe,
    server_version: &str,
    realtime: Option<&crate::realtime::RealtimeHub>,
    db_latency_threshold: Duration,
) -> HealthReport {
    let mut sections = vec![
        database_section(db, db_latency_threshold)
            .await
            .into_wire(HealthSection::Database),
    ];
    if mesh.is_transport_probe() {
        sections.push(mesh.probe().await.into_wire(HealthSection::Wireguard));
    }
    // Daemon registry section (spec 17 section 2.2): daemons registered,
    // version match, API version not deprecated (LPD01..LPD03).
    if let Some(pool) = db {
        sections.push(
            crate::provisionerd_host::provisioners_section(pool, server_version)
                .await
                .into_wire(HealthSection::Provisioners),
        );
    }
    // Realtime spine section (spec 21 section 2.1/2.4).
    if let Some(hub) = realtime {
        sections.push(hub.health_section().into_wire(HealthSection::Realtime));
    }
    let severity = aggregate_severity(&sections);
    HealthReport {
        time: chrono::Utc::now(),
        severity,
        server_version: server_version.to_owned(),
        sections,
    }
}

/// The report's declared severity: the worst across the emitted sections
/// (shared by the base build and the probe-appended build so the
/// aggregate can never disagree with the section list).
fn aggregate_severity(sections: &[HealthSectionReport]) -> HealthSeverity {
    sections
        .iter()
        .map(|section| section.severity)
        .max_by_key(|severity| match severity {
            HealthSeverity::Ok => 0,
            HealthSeverity::Warning => 1,
            HealthSeverity::Error => 2,
            HealthSeverity::Unknown => 3,
        })
        .unwrap_or(HealthSeverity::Ok)
}

fn database_failure(message: &str, threshold: Duration) -> SectionReport {
    SectionReport {
        severity: Severity::Error,
        warnings: vec![Message {
            code: CODE_DB_PING_FAILED,
            message: message.to_owned(),
        }],
        dismissed: false,
        detail: serde_json::json!({
            "reachable": false,
            "latency_ms": null,
            "threshold_ms": threshold.as_millis(),
        }),
    }
}

/// Database section: `SELECT 1` median latency over 5 samples against the
/// configured threshold; failure is `LDB01`, high latency is `LDB02`.
async fn database_section(pool: Option<&sqlx::PgPool>, threshold: Duration) -> SectionReport {
    let Some(pool) = pool else {
        return database_failure("no database connection configured", threshold);
    };
    let mut samples: Vec<u128> = Vec::with_capacity(5);
    for _ in 0..5 {
        let started = std::time::Instant::now();
        if sqlx::query("SELECT 1").execute(pool).await.is_err() {
            return database_failure("database ping failed", threshold);
        }
        samples.push(started.elapsed().as_millis());
    }
    database_report(&samples, threshold)
}

/// The pure latency verdict over collected samples (milliseconds): sorted
/// median against `threshold`, so the stable-code math is unit-testable
/// without a pool.
fn database_report(samples: &[u128], threshold: Duration) -> SectionReport {
    debug_assert!(!samples.is_empty(), "latency samples must not be empty");
    let mut samples = samples.to_vec();
    samples.sort_unstable();
    let median_ms = samples[samples.len() / 2];
    let high = median_ms > threshold.as_millis();
    SectionReport {
        severity: if high {
            Severity::Warning
        } else {
            Severity::Ok
        },
        warnings: if high {
            vec![Message {
                code: CODE_DB_LATENCY_HIGH,
                message: format!(
                    "median ping latency {median_ms}ms exceeds {}ms threshold",
                    threshold.as_millis()
                ),
            }]
        } else {
            Vec::new()
        },
        dismissed: false,
        detail: serde_json::json!({
            "reachable": true,
            "latency_ms": median_ms,
            "threshold_ms": threshold.as_millis(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Dismissed (muted) sections: persisted settings + per-request marking.
// ---------------------------------------------------------------------------

/// `settings`-table key holding the health settings document, the same KV
/// surface the OAuth2 provider switches and insight rollup window use.
pub const SETTINGS_KEY: &str = "health_settings";

/// Authorization funnel target for the settings surface. Deployment
/// infrastructure, not an org-owned row; deliberately a local constant for
/// the same reason the replica and rotation surfaces document theirs.
const DEPLOYMENT_RESOURCE: &str = "deployment";

/// Read the persisted health settings; an absent row is the all-visible
/// default. A malformed stored document is a server fault here — refusing
/// is honest, guessing what the operator muted is not.
///
/// # Errors
/// [`ApiError`] `INTERNAL` on storage failure or a malformed document.
pub async fn read_settings(db: &sqlx::PgPool) -> Result<HealthSettings, ApiError> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
        .bind(SETTINGS_KEY)
        .fetch_optional(db)
        .await
        .map_err(|source| {
            ApiError::from(libredev_common::Error::from_source(
                "read health settings",
                Box::new(source),
            ))
        })?;
    let Some(raw) = raw else {
        return Ok(HealthSettings::default());
    };
    serde_json::from_str(&raw).map_err(|source| {
        ApiError::from(libredev_common::Error::from_source(
            "decode health settings",
            Box::new(source),
        ))
    })
}

/// Persist the full settings document (one write per PUT: the list is a
/// replace, never a merge).
///
/// # Errors
/// [`ApiError`] `INTERNAL` when the row cannot be written.
pub async fn write_settings(db: &sqlx::PgPool, settings: &HealthSettings) -> Result<(), ApiError> {
    let value = serde_json::to_string(settings).map_err(|source| {
        ApiError::from(libredev_common::Error::from_source(
            "encode health settings",
            Box::new(source),
        ))
    })?;
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(SETTINGS_KEY)
    .bind(value)
    .execute(db)
    .await
    .map_err(|source| {
        ApiError::from(libredev_common::Error::from_source(
            "write health settings",
            Box::new(source),
        ))
    })?;
    Ok(())
}

/// The dismissed sections to mark on a report. Fail-open by design: no
/// database or an unreadable document answers "nothing muted", so a
/// settings fault can never hide a live warning from the report.
async fn dismissed_sections(db: Option<&sqlx::PgPool>) -> Vec<HealthSection> {
    let Some(db) = db else {
        return Vec::new();
    };
    match read_settings(db).await {
        Ok(settings) => settings.dismissed_sections,
        Err(error) => {
            tracing::debug!(
                error = %error.error,
                "health settings unreadable; serving all sections visible"
            );
            Vec::new()
        }
    }
}

/// Mark the dismissed sections on a built report. Marking is display-only:
/// severities and warnings stay as probed, so the mute is reversible
/// without a rebuild and the report body shape never changes.
fn apply_dismissals(report: &mut HealthReport, dismissed: &[HealthSection]) {
    if dismissed.is_empty() {
        return;
    }
    for section in &mut report.sections {
        if dismissed.contains(&section.section) {
            section.dismissed = true;
        }
    }
}

/// Write-side validation: `unknown` wire values (the `wire_enum` fallback
/// for vocabulary newer than this build) and duplicates are rejected; the
/// stored document only ever holds valid, distinct sections.
fn validate_settings(settings: &HealthSettings) -> Result<(), ApiError> {
    let mut seen = Vec::with_capacity(settings.dismissed_sections.len());
    for section in &settings.dismissed_sections {
        if *section == HealthSection::Unknown {
            return Err(ApiError::from(libredev_common::Error::validation(
                "dismissed_sections contains an unknown health section.",
            )));
        }
        if seen.contains(section) {
            return Err(ApiError::from(libredev_common::Error::validation(
                "dismissed_sections contains duplicate sections.",
            )));
        }
        seen.push(*section);
    }
    Ok(())
}

/// The operator debug surface merged under `/api/v1` by `router.rs`:
/// the persisted health mute settings (spec 17 section 2.2 dismissal,
/// mirroring the reference implementation's `/debug/health/settings`) and
/// the WebSocket echo endpoint the `websocket` health section probes
/// ([`debug_ws_echo`]). Authentication and deployment RBAC run inside the
/// handlers, so the inventory `TRACE` mount probe still answers 405.
pub fn debug_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/debug/health/settings",
            get(get_health_settings).put(put_health_settings),
        )
        .route("/debug/ws/echo", get(debug_ws_echo))
}

/// `GET /api/v1/debug/health/settings`: the current mute list. Deployment
/// read grant (the same site-scoped funnel as `GET /replicas`).
async fn get_health_settings(
    State(state): State<AppState>,
    authorizer: Authorizer,
) -> Result<Json<HealthSettings>, ApiError> {
    authorizer.require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))?;
    let db = settings_pool(&state)?;
    read_settings(&db).await.map(Json)
}

/// `PUT /api/v1/debug/health/settings`: replace the mute list. Deployment
/// update grant; the write is a full replace so unmuting is just omitting
/// the section.
async fn put_health_settings(
    State(state): State<AppState>,
    authorizer: Authorizer,
    Json(settings): Json<HealthSettings>,
) -> Result<Json<HealthSettings>, ApiError> {
    authorizer.require(Action::Update, &Resource::new(DEPLOYMENT_RESOURCE))?;
    validate_settings(&settings)?;
    let db = settings_pool(&state)?;
    write_settings(&db, &settings).await?;
    Ok(Json(settings))
}

fn settings_pool(state: &AppState) -> Result<sqlx::PgPool, ApiError> {
    state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Health settings require the database.",
        ))
    })
}

/// Dependencies of the ops health listener, cheap to clone into handlers.
#[derive(Clone)]
struct ListenerState {
    service: HealthService,
    token: Option<Arc<str>>,
    readiness: Arc<ReadinessCache>,
}

/// The second, dedicated container-probe listener (decision F7: health on
/// 9120; `health.address` / `LIBREDEV_HEALTHCHECK_ADDRESS`, default
/// `127.0.0.1:9120`). Routes:
///
/// - `GET /healthz`: the same constant `OK` as the main router.
/// - `GET /readyz`: the cached variant of [`readiness`] against the pool
///   handle passed here, probed by this listener's own [`ReadinessProber`];
///   flips 503 the moment the shared [`DrainState`] begins draining, before
///   any listener closes (spec 17 section 2.6).
/// - `GET /api/v1/health`: the full sectioned report served **without a
///   session**, because the loopback bind is itself the boundary. The body
///   comes from the same configured [`HealthService`] the authenticated
///   route drives (this listener owns its own report cache, the configured
///   `health.check_threshold_database` threshold and `health.check_refresh`
///   cache lifetime, and the persisted dismissed-section marking), including
///   the active `websocket`/`access_url` probe sections whenever the
///   deployment configures an `access_url`, so it
///   satisfies the CLI `server healthcheck` contract exactly (top-level
///   `time`/`severity`/`server_version`/`sections`, a `database` section
///   with boolean `reachable`, declared severity equal to the worst
///   section).
///
/// Auth: loopback binds are auth-free (the shipped default). A non-loopback
/// bind is refused with [`OpsError::PublicBind`] unless `token` is given;
/// with a token, `/api/v1/health` requires `Authorization: Bearer <token>`
/// while `/healthz` and `/readyz` stay open (Kubernetes `httpGet` probes
/// cannot send credentials, and those bodies reveal nothing beyond process
/// up/down).
///
/// # Errors
///
/// [`OpsError::PublicBind`] for an unguarded public bind, and
/// [`OpsError::Serve`] when the serving loop fails.
#[expect(
    clippy::too_many_arguments,
    reason = "the ops listener owns its full dependency set explicitly"
)]
pub async fn serve_health_listener<F>(
    listener: TcpListener,
    db: Option<sqlx::PgPool>,
    drain: DrainState,
    mesh: Arc<dyn MeshProbe>,
    realtime: Option<crate::realtime::RealtimeHub>,
    access_url: Option<Url>,
    token: Option<Arc<str>>,
    health: libredev_config::HealthConfig,
    graceful: F,
) -> Result<(), OpsError>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let addr = listener.local_addr().map_err(|source| OpsError::Serve {
        listener: "health",
        source,
    })?;
    metrics::guard_ops_bind("health", addr, token.as_deref())?;
    // Cached readiness, same contract as the main router: one awaited probe
    // so the first served request has a verdict, then the interval loop.
    let readiness = Arc::new(ReadinessCache::new(
        drain.clone(),
        Arc::new(SystemClock::default()),
    ));
    let prober = ReadinessProber::new(db.clone(), drain, Arc::clone(&readiness));
    prober.probe_once().await;
    let probe_task = prober.spawn(READINESS_PROBE_INTERVAL);
    // Reports are cached on this listener's own clock and slot: container
    // probes hammering the ops port must not re-run five pings per request
    // either (the same configured refresh the authenticated route serves).
    let service = HealthService::new(
        db.clone(),
        mesh,
        realtime,
        libredev_common::buildinfo::BuildInfo::current().version,
        health.check_threshold_database,
        health.check_refresh,
        Arc::new(HealthReportCache::with_system_clock()),
    );
    let service = match access_url {
        Some(access_url) => service.with_access_probes(AccessProbes {
            access_url,
            tickets: default_ticket_store(db.as_ref()),
            policy: ProbePolicy::default(),
        }),
        None => service,
    };
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(listener_readyz))
        .route("/api/v1/health", get(listener_health))
        .with_state(ListenerState {
            service,
            token,
            readiness,
        });
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(graceful)
        .await;
    probe_task.abort();
    result.map_err(|source| OpsError::Serve {
        listener: "health",
        source,
    })
}

async fn listener_readyz(State(state): State<ListenerState>) -> Result<&'static str, ApiError> {
    state.readiness.check().map_err(ApiError::from)
}

async fn listener_health(
    State(state): State<ListenerState>,
    headers: HeaderMap,
) -> Result<Json<HealthReport>, ApiError> {
    if let Some(token) = &state.token
        && !metrics::bearer_ok(&headers, token)
    {
        return Err(metrics::unauthorized_ops());
    }
    let mut report = state.service.report(false).await;
    apply_dismissals(&mut report, &dismissed_sections(state.service.db()).await);
    Ok(Json(report))
}

// ---------------------------------------------------------------------------
// Access-surface probes (`websocket` + `access_url`) and the debug echo
// endpoint they exercise. See the module docs for the wire contract.
// ---------------------------------------------------------------------------

/// `LWS01`: the websocket echo dial through the access URL failed
/// (DNS, TCP, or TLS — the connection never came up).
pub const CODE_WS_DIAL_FAILED: &str = "LWS01";
/// `LWS02`: a websocket handshake or echo round blew its deadline.
pub const CODE_WS_TIMEOUT: &str = "LWS02";
/// `LWS03`: the echoed frame did not match the sent one (type or content).
pub const CODE_WS_ECHO_MISMATCH: &str = "LWS03";
/// `LWS04`: the upgrade was refused with an HTTP status, or the socket
/// dropped mid-session.
pub const CODE_WS_REFUSED: &str = "LWS04";
/// `LWS05`: the access-URL target was refused by the outbound network
/// policy ([`crate::net`] always-blocked address, non-dialable scheme).
pub const CODE_WS_POLICY_BLOCKED: &str = "LWS05";
/// `LWS06`: the probe's health-scoped credential could not be minted
/// (ticket storage unreadable/unwritable). Warning: nothing was dialed.
pub const CODE_WS_NO_TICKET: &str = "LWS06";
/// `LAU01`: the access-URL `/healthz` dial failed (DNS, TCP, TLS, or the
/// response body could not be read).
pub const CODE_AU_DIAL_FAILED: &str = "LAU01";
/// `LAU02`: the access-URL `/healthz` request timed out.
pub const CODE_AU_TIMEOUT: &str = "LAU02";
/// `LAU03`: the access-URL `/healthz` answered a status other than 200.
pub const CODE_AU_STATUS: &str = "LAU03";
/// `LAU04`: the access-URL target was refused by the outbound network
/// policy.
pub const CODE_AU_POLICY_BLOCKED: &str = "LAU04";

/// Echo rounds per `websocket` probe run (text/binary alternating, so both
/// frame kinds are verified on every report build).
pub const WS_ECHO_ROUNDS: usize = 3;
/// Hard per-frame bound on the debug echo socket (both directions). An
/// oversized frame is refused by the transport (close 1009), never echoed.
pub const ECHO_MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Response-body cap recorded by the `access_url` section.
pub const ACCESS_BODY_CAP: usize = 4 * 1024;
/// The path the `access_url` section probes (the always-mounted constant-
/// `OK` route, [`healthz`]) at the access URL's own origin.
pub const ACCESS_HEALTHZ_PATH: &str = "/healthz";
/// The path the `websocket` section probes through the access URL.
pub const WS_ECHO_PATH: &str = "/api/v1/debug/ws/echo";
/// Credential prefix of health-scoped echo tickets. Distinct from every
/// registered `ldv_` token type on purpose: the bearer pipeline rejects
/// `ldvh_` values as malformed tokens, so a ticket is only ever accepted
/// by the echo route's own [`redeem_ticket`] path.
pub const TICKET_PREFIX: &str = "ldvh_";
/// Lifetime of a minted ticket. One report build uses one ticket for its
/// whole connection; anything older than the TTL is refused and swept.
pub const TICKET_TTL: Duration = Duration::from_secs(30);

/// Deadline for the client's first data frame after the echo upgrade
/// (the "handshake" half of the endpoint's message timeouts).
pub const ECHO_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-frame idle deadline between echoed frames on the echo socket.
pub const ECHO_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Total lifetime cap of one echo socket regardless of activity.
pub const ECHO_SESSION_CAP: Duration = Duration::from_secs(300);
/// Per-write budget on the echo socket (shared wedged-client rule with the
/// realtime streams' contract, sized down for the tiny echo frames).
pub const ECHO_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Client-side deadlines of one access-surface probe run. Production uses
/// [`ProbePolicy::default`]; tests shorten the deadlines so timeout
/// coverage runs against stalled local servers in milliseconds, not
/// seconds.
#[derive(Debug, Clone)]
pub struct ProbePolicy {
    /// Per-address TCP connect budget.
    pub dial: Duration,
    /// TLS + WebSocket handshake budget.
    pub handshake: Duration,
    /// Per-round send and receive budget.
    pub round: Duration,
    /// Whole-request budget of the `/healthz` dial.
    pub http: Duration,
    /// Backstop on one probe section's build (kills the whole future and
    /// reports a timeout verdict so the report always answers).
    pub overall: Duration,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            dial: Duration::from_secs(3),
            handshake: Duration::from_secs(10),
            round: Duration::from_secs(5),
            http: Duration::from_secs(8),
            overall: Duration::from_secs(30),
        }
    }
}

/// Everything the two access-surface probes need, cheap to clone into the
/// report build.
#[derive(Clone)]
pub struct AccessProbes {
    /// The operator-configured deployment URL — the only dial target.
    pub access_url: Url,
    /// Health-scoped ticket store shared with the echo route's redeem side.
    pub tickets: Arc<dyn HealthTicketStore>,
    /// Probe deadlines.
    pub policy: ProbePolicy,
}

/// A stage-tagged probe failure; renders into the section's `error` detail
/// object with its stable code. `detail` is always sanitized.
#[derive(Debug)]
pub struct ProbeFailure {
    code: &'static str,
    stage: String,
    round: Option<usize>,
    status: Option<u16>,
    detail: Option<String>,
}

impl ProbeFailure {
    fn new(code: &'static str, stage: &str, detail: Option<String>) -> Self {
        Self {
            code,
            stage: stage.to_owned(),
            round: None,
            status: None,
            detail,
        }
    }

    fn timeout(stage: &str, round: Option<usize>) -> Self {
        Self {
            code: CODE_WS_TIMEOUT,
            stage: match round {
                Some(round) => format!("round {round} {stage}"),
                None => stage.to_owned(),
            },
            round,
            status: None,
            detail: None,
        }
    }

    fn refused(status: Option<u16>, stage: &str, detail: Option<String>) -> Self {
        Self {
            code: CODE_WS_REFUSED,
            stage: stage.to_owned(),
            round: None,
            status,
            detail,
        }
    }

    /// The human-readable warning message for this failure (the `code` is
    /// the stable half of the contract; messages may be reworded).
    fn message(&self) -> String {
        match self.code {
            CODE_WS_DIAL_FAILED => "websocket echo dial through the access URL failed".to_owned(),
            CODE_WS_TIMEOUT => format!("websocket {} timed out", self.stage),
            CODE_WS_ECHO_MISMATCH => "websocket echo round returned the wrong frame".to_owned(),
            CODE_WS_REFUSED => match self.status {
                Some(status) => format!("websocket upgrade was refused with HTTP {status}"),
                None => "websocket connection dropped mid-session".to_owned(),
            },
            CODE_WS_POLICY_BLOCKED | CODE_AU_POLICY_BLOCKED => {
                "target refused by the outbound network policy".to_owned()
            }
            CODE_WS_NO_TICKET => "health-scoped probe credential could not be minted".to_owned(),
            CODE_AU_DIAL_FAILED => "access URL /healthz dial failed".to_owned(),
            CODE_AU_TIMEOUT => "access URL /healthz request timed out".to_owned(),
            CODE_AU_STATUS => format!(
                "access URL /healthz answered {} instead of 200",
                self.status.unwrap_or(0)
            ),
            other => format!("access probe failure {other}"),
        }
    }

    fn error_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.code,
            "stage": self.stage,
            "round": self.round,
            "status": self.status,
            "detail": self.detail,
        })
    }
}

/// Collapse control characters and repeated whitespace, then truncate at
/// `max` characters on a char boundary. Failure strings from socket and
/// HTTP layers ride into the health report verbatim otherwise; probes
/// never place the ticket (or any credential) into these strings, and the
/// sanitizer is applied to every transport-supplied message on top.
fn sanitize_detail(raw: &str, max: usize) -> String {
    let collapsed = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let collapsed = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max {
        return collapsed;
    }
    let cut: String = collapsed.chars().take(max).collect();
    format!("{}…", cut.trim_end())
}

/// Turn a [`crate::net::validated_dial`] rejection into a failure: the
/// guard's "resolved address … is blocked" surface is a policy refusal,
/// everything else (DNS, empty answers) is a dial failure. The match is on
/// the guard's own message, documented at its definition.
fn dial_or_blocked(reason: &str, blocked_code: &'static str) -> ProbeFailure {
    if reason.contains("is blocked") {
        return ProbeFailure::new(blocked_code, "policy", Some(sanitize_detail(reason, 180)));
    }
    ProbeFailure::new(
        if blocked_code == CODE_WS_POLICY_BLOCKED {
            CODE_WS_DIAL_FAILED
        } else {
            CODE_AU_DIAL_FAILED
        },
        "dns",
        Some(sanitize_detail(reason, 180)),
    )
}

// ---------------------------------------------------------------------------
// Health-scoped echo tickets (`ldvh_` credentials).
// ---------------------------------------------------------------------------

/// Settings-table key prefix of persisted tickets. The `settings` KV is
/// the shared deployment mechanism this lane is allowed to ride (same one
/// as the mute settings above), so tickets verify on every replica without
/// touching the authn credential store or its scope catalog.
const TICKET_SETTINGS_PREFIX: &str = "ldvh_ticket_";

/// One minted ticket: the raw bearer credential plus its store key half.
#[derive(Debug, Clone)]
pub struct HealthTicket {
    raw: String,
    id: String,
}

impl HealthTicket {
    /// The value to send as `Authorization: Bearer <raw>`.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }
}

impl std::fmt::Display for HealthTicket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HealthTicket")
            .field("raw", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredTicket {
    v: u8,
    /// Hex SHA-256 of the secret (secrets are 256-bit full-entropy, so a
    /// plain digest is the right storage shape; no password hashing).
    hash: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Mint `(ticket, hash, expiry)` for a requested TTL: a random 8-byte hex
/// id (store key) and a 256-bit secret, joined into the `ldvh_` bearer
/// form.
async fn mint_ticket(
    ttl: Duration,
) -> Result<(HealthTicket, String, chrono::DateTime<chrono::Utc>), String> {
    let mut id_bytes = [0u8; 8];
    crate::authn::tokens::rand_bytes(&mut id_bytes).map_err(|error| error.to_string())?;
    let id = hex::encode(id_bytes);
    let secret = crate::authn::tokens::random_base64url::<32>().map_err(|e| e.to_string())?;
    let hash = sha256_hex(&secret);
    let ttl = chrono::Duration::from_std(ttl).map_err(|e| e.to_string())?;
    let expires_at = chrono::Utc::now() + ttl;
    Ok((
        HealthTicket {
            raw: format!("{TICKET_PREFIX}{id}_{secret}"),
            id,
        },
        hash,
        expires_at,
    ))
}

/// Split a presented bearer into `(id, secret)`; shape-checked, cheap, and
/// deliberately strict so malformed values never reach the store.
#[must_use]
pub fn parse_health_ticket(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix(TICKET_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if secret.len() != 43
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some((id, secret))
}

/// The redeem seam: verify-and-consume one ticket.
#[async_trait::async_trait]
pub trait HealthTicketStore: Send + Sync + 'static {
    /// Mint and persist one ticket.
    ///
    /// # Errors
    /// Human-readable storage failure (never contains the secret).
    async fn issue(&self, ttl: Duration) -> Result<HealthTicket, String>;

    /// Verify the secret against the stored digest and consume the ticket.
    /// Unknown ids, expired rows, and wrong secrets are all the same
    /// refusal; a consumed ticket never redeems (best-effort single-use,
    /// TTL-bounded regardless).
    ///
    /// # Errors
    /// Uniform human-readable refusal (never distinguishes why).
    async fn redeem(&self, id: &str, secret: &str) -> Result<(), String>;
}

const TICKET_REFUSAL: &str = "health ticket is unknown, expired, or already used";

/// Process-local store for state-only assemblies (no database): the probe
/// and the echo route run in one process, so sharing one map is exactly
/// as strong as the durable path. Durably booted replicas use
/// [`PgTicketStore`] and see each other's tickets through the shared
/// settings table.
#[derive(Default)]
pub struct MemoryTicketStore {
    inner: std::sync::Mutex<std::collections::HashMap<String, StoredTicket>>,
}

impl MemoryTicketStore {
    fn with_system_clock() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<MemoryTicketStore>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(|| Arc::new(Self::default())))
    }
}

#[async_trait::async_trait]
impl HealthTicketStore for MemoryTicketStore {
    async fn issue(&self, ttl: Duration) -> Result<HealthTicket, String> {
        let (ticket, hash, expires_at) = mint_ticket(ttl).await?;
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = chrono::Utc::now();
        guard.retain(|_, stored| stored.expires_at > now);
        guard.insert(
            ticket.id.clone(),
            StoredTicket {
                v: 1,
                hash,
                expires_at,
            },
        );
        Ok(ticket)
    }

    async fn redeem(&self, id: &str, secret: &str) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(stored) = guard.get(id) else {
            return Err(TICKET_REFUSAL.to_owned());
        };
        if stored.expires_at <= chrono::Utc::now() {
            guard.remove(id);
            return Err(TICKET_REFUSAL.to_owned());
        }
        verify_ticket_secret(stored, secret)?;
        guard.remove(id);
        Ok(())
    }
}

/// Durable store on the shared `settings` KV: one row per live ticket under
/// `ldvh_ticket_<id>`, consumed by `redeem` and swept on every `issue`.
pub struct PgTicketStore {
    pool: sqlx::PgPool,
}

#[async_trait::async_trait]
impl HealthTicketStore for PgTicketStore {
    async fn issue(&self, ttl: Duration) -> Result<HealthTicket, String> {
        let (ticket, hash, expires_at) = mint_ticket(ttl).await?;
        let value = serde_json::to_string(&StoredTicket {
            v: 1,
            hash,
            expires_at,
        })
        .map_err(|error| error.to_string())?;
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(format!("{TICKET_SETTINGS_PREFIX}{}", ticket.id))
        .bind(value)
        .execute(&self.pool)
        .await
        .map_err(|error| error.to_string())?;
        // Opportunistic sweep of anything a crashed replica left behind;
        // failures here never block the mint (rows are TTL-refused anyway).
        let sweep = sqlx::query(
            "DELETE FROM settings WHERE key LIKE 'ldvh\\_ticket\\_%' \
             AND updated_at < now() - interval '5 minutes'",
        )
        .execute(&self.pool)
        .await;
        if let Err(error) = sweep {
            tracing::debug!(%error, "health ticket sweep failed");
        }
        Ok(ticket)
    }

    async fn redeem(&self, id: &str, secret: &str) -> Result<(), String> {
        let key = format!("{TICKET_SETTINGS_PREFIX}{id}");
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let raw: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = $1 FOR UPDATE")
                .bind(&key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|error| error.to_string())?;
        let Some(raw) = raw else {
            return Err(TICKET_REFUSAL.to_owned());
        };
        let stored: StoredTicket =
            serde_json::from_str(&raw).map_err(|_| TICKET_REFUSAL.to_owned())?;
        if stored.expires_at <= chrono::Utc::now() {
            // Expired rows are refuse-and-remove under the same row lock.
            sqlx::query("DELETE FROM settings WHERE key = $1")
                .bind(&key)
                .execute(&mut *tx)
                .await
                .map_err(|error| error.to_string())?;
            tx.commit().await.map_err(|error| error.to_string())?;
            return Err(TICKET_REFUSAL.to_owned());
        }
        verify_ticket_secret(&stored, secret)?;
        sqlx::query("DELETE FROM settings WHERE key = $1")
            .bind(&key)
            .execute(&mut *tx)
            .await
            .map_err(|error| error.to_string())?;
        tx.commit().await.map_err(|error| error.to_string())?;
        Ok(())
    }
}

/// Constant-time digest comparison; `subtle` keeps the comparison
/// branch-free.
fn verify_ticket_secret(stored: &StoredTicket, secret: &str) -> Result<(), String> {
    use subtle::ConstantTimeEq as _;
    let Ok(stored_bytes) = hex::decode(&stored.hash) else {
        return Err(TICKET_REFUSAL.to_owned());
    };
    let presented = Sha256::digest(secret.as_bytes());
    if presented.as_slice().ct_eq(&stored_bytes).into() {
        Ok(())
    } else {
        Err(TICKET_REFUSAL.to_owned())
    }
}

/// The store this process should use: durable settings rows with a pool,
/// the shared process-local map without one (state-only assemblies).
#[must_use]
pub fn default_ticket_store(db: Option<&sqlx::PgPool>) -> Arc<dyn HealthTicketStore> {
    match db {
        Some(pool) => Arc::new(PgTicketStore { pool: pool.clone() }),
        None => MemoryTicketStore::with_system_clock(),
    }
}

/// The echo route's credential check: parse and consume a presented
/// bearer ticket. Errors are the uniform refusal string.
pub async fn redeem_ticket(store: &Arc<dyn HealthTicketStore>, raw: &str) -> Result<(), String> {
    let (id, secret) = parse_health_ticket(raw).ok_or_else(|| TICKET_REFUSAL.to_owned())?;
    store.redeem(id, secret).await
}

// ---------------------------------------------------------------------------
// The `websocket` section: active echo rounds through the access URL.
// ---------------------------------------------------------------------------

/// Build the echo target for one access URL: the fixed
/// [`WS_ECHO_PATH`] at the configured URL's own origin with the mapped
/// WebSocket scheme. Anything but `http`/`https`/`ws`/`wss` is refused.
fn echo_target(access_url: &Url) -> Result<Url, String> {
    let secure = match access_url.scheme() {
        "https" | "wss" => true,
        "http" | "ws" => false,
        other => return Err(format!("URL scheme {other} is not dialable")),
    };
    let host = access_url
        .host_str()
        .ok_or_else(|| "URL has no host".to_owned())?;
    let port = access_url
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });
    Url::parse(&format!(
        "{}://{}:{}{WS_ECHO_PATH}",
        if secure { "wss" } else { "ws" },
        host,
        port
    ))
    .map_err(|error| error.to_string())
}

/// One round's frame: text on even rounds, binary on odd ones. The nonce
/// pins the content so a cached/proxied echo from another run mismatches.
fn echo_frame(nonce: &str, round: usize) -> tokio_tungstenite::tungstenite::Message {
    use tokio_tungstenite::tungstenite::Message as ClientMessage;
    if round % 2 == 0 {
        ClientMessage::Text(format!("libredev-health-echo:{nonce}:{round}:text").into())
    } else {
        ClientMessage::Binary(
            format!("libredev-health-echo:{nonce}:{round}:bin\u{0}bin")
                .into_bytes()
                .into(),
        )
    }
}

/// Frame-kind label for mismatch messages.
fn frame_kind(message: &tokio_tungstenite::tungstenite::Message) -> &'static str {
    use tokio_tungstenite::tungstenite::Message as ClientMessage;
    match message {
        ClientMessage::Text(_) => "text",
        ClientMessage::Binary(_) => "binary",
        ClientMessage::Ping(_) => "ping",
        ClientMessage::Pong(_) => "pong",
        ClientMessage::Close(_) => "close",
        _ => "frame",
    }
}

async fn websocket_probe(probes: &AccessProbes) -> SectionReport {
    match run_ws_rounds(probes).await {
        Ok(round_ms) => SectionReport {
            severity: Severity::Ok,
            warnings: Vec::new(),
            dismissed: false,
            detail: serde_json::json!({
                "configured": true,
                "reachable": true,
                "upgraded": true,
                "rounds_planned": WS_ECHO_ROUNDS,
                "rounds_completed": round_ms.len(),
                "round_rtt_ms": round_ms,
                "max_message_bytes": ECHO_MAX_MESSAGE_BYTES,
            }),
        },
        Err(failure) => websocket_failure(failure),
    }
}

/// The failure rendering (also the deadline-backstop verdict from
/// [`HealthService::report`]).
fn websocket_failure(failure: ProbeFailure) -> SectionReport {
    let reachable = !matches!(
        failure.code,
        CODE_WS_DIAL_FAILED | CODE_WS_POLICY_BLOCKED | CODE_WS_NO_TICKET
    );
    SectionReport {
        severity: if failure.code == CODE_WS_NO_TICKET {
            Severity::Warning
        } else {
            Severity::Error
        },
        warnings: vec![Message {
            code: failure.code,
            message: failure.message(),
        }],
        dismissed: false,
        detail: serde_json::json!({
            "configured": true,
            "reachable": reachable,
            "upgraded": matches!(failure.code, CODE_WS_ECHO_MISMATCH | CODE_WS_REFUSED),
            "rounds_completed": failure.round.unwrap_or(0),
            "max_message_bytes": ECHO_MAX_MESSAGE_BYTES,
            "failure": failure.error_json(),
        }),
    }
}

async fn run_ws_rounds(probes: &AccessProbes) -> Result<Vec<u128>, ProbeFailure> {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::{Error as WsError, Message as ClientMessage};

    let nonce = crate::authn::tokens::random_base64url::<12>()
        .map_err(|error| ProbeFailure::new(CODE_WS_NO_TICKET, "mint", Some(error.to_string())))?;
    let ticket = probes.tickets.issue(TICKET_TTL).await.map_err(|reason| {
        ProbeFailure::new(
            CODE_WS_NO_TICKET,
            "mint",
            Some(sanitize_detail(&reason, 180)),
        )
    })?;
    let target = echo_target(&probes.access_url).map_err(|reason| {
        ProbeFailure::new(
            CODE_WS_POLICY_BLOCKED,
            "policy",
            Some(sanitize_detail(&reason, 180)),
        )
    })?;
    // One validated resolve, pinned to the connect below (private ranges
    // allowed: access URLs are routinely loopback/private; the
    // always-blocked ranges stay blocked — see the module docs).
    let dial = crate::net::validated_dial(&target, true)
        .await
        .map_err(|reason| dial_or_blocked(&reason, CODE_WS_POLICY_BLOCKED))?;
    let secure = target.scheme() == "wss";
    let tcp = dial_pinned(&dial, probes.policy.dial).await?;
    let stream = if secure {
        let domain = dial
            .host()
            .map(str::to_owned)
            .or_else(|| target.host_str().map(str::to_owned))
            .unwrap_or_default();
        dial_tls(domain, tcp, probes.policy.handshake).await?
    } else {
        tokio_tungstenite::MaybeTlsStream::Plain(tcp)
    };
    let mut request = target.as_str().into_client_request().map_err(|error| {
        ProbeFailure::new(CODE_WS_DIAL_FAILED, "request", Some(error.to_string()))
    })?;
    request.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", ticket.raw()))
            .unwrap_or_else(|_| HeaderValue::from_static("Bearer ")),
    );
    let handshake = tokio::time::timeout(
        probes.policy.handshake,
        tokio_tungstenite::client_async(request, stream),
    )
    .await;
    let (mut ws, _response) = match handshake {
        Err(_elapsed) => {
            return Err(ProbeFailure::timeout("handshake", None));
        }
        Ok(Err(error)) => {
            return Err(match error {
                WsError::Http(response) => {
                    ProbeFailure::refused(Some(response.status().as_u16()), "handshake", None)
                }
                other => ProbeFailure::new(
                    CODE_WS_DIAL_FAILED,
                    "handshake",
                    Some(sanitize_detail(&other.to_string(), 180)),
                ),
            });
        }
        Ok(Ok((ws, response))) => {
            // `client_async` only resolves on a 101; the response is kept
            // for its headers if diagnostics ever need them.
            (ws, response)
        }
    };
    let mut round_ms = Vec::with_capacity(WS_ECHO_ROUNDS);
    for round in 0..WS_ECHO_ROUNDS {
        let sent = echo_frame(&nonce, round);
        let started = std::time::Instant::now();
        match tokio::time::timeout(probes.policy.round, ws.send(sent.clone())).await {
            Err(_elapsed) => return Err(ProbeFailure::timeout("send", Some(round))),
            Ok(Err(error)) => {
                return Err(ProbeFailure::refused(
                    None,
                    "socket",
                    Some(sanitize_detail(&error.to_string(), 180)),
                ));
            }
            Ok(Ok(())) => {}
        }
        let received = match tokio::time::timeout(probes.policy.round, ws.next()).await {
            Err(_elapsed) => return Err(ProbeFailure::timeout("receive", Some(round))),
            Ok(None) | Ok(Some(Err(_))) => {
                return Err(ProbeFailure::refused(
                    None,
                    "socket",
                    Some(sanitize_detail(
                        &format!("socket closed in round {round}"),
                        180,
                    )),
                ));
            }
            Ok(Some(Ok(message))) => message,
        };
        if frame_kind(&sent) != frame_kind(&received) {
            return Err(mismatch(round, frame_kind(&sent), frame_kind(&received)));
        }
        let echo_ok = match (&sent, &received) {
            (ClientMessage::Text(sent), ClientMessage::Text(received)) => sent == received,
            (ClientMessage::Binary(sent), ClientMessage::Binary(received)) => sent == received,
            _ => false,
        };
        if !echo_ok {
            let got = format!("{} with different content", frame_kind(&received));
            return Err(mismatch(round, frame_kind(&sent), &got));
        }
        round_ms.push(started.elapsed().as_millis().min(u128::from(u64::MAX)));
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), ws.close(None)).await;
    Ok(round_ms)
}

fn mismatch(round: usize, expected: &str, got: &str) -> ProbeFailure {
    ProbeFailure {
        code: CODE_WS_ECHO_MISMATCH,
        stage: format!("round {round}"),
        round: Some(round),
        status: None,
        detail: Some(sanitize_detail(
            &format!("expected {expected} echo, got {got}"),
            180,
        )),
    }
}

/// Try every validated address in order under one per-address budget;
/// all-failure reports the last error.
async fn dial_pinned(
    dial: &crate::net::ValidatedDial,
    per_address: Duration,
) -> Result<tokio::net::TcpStream, ProbeFailure> {
    let mut last = String::from("no addresses");
    for address in dial.addresses() {
        match tokio::time::timeout(per_address, tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = format!("connect {address} failed: {error}"),
            Err(_elapsed) => last = format!("connect {address} timed out"),
        }
    }
    Err(ProbeFailure::new(
        CODE_WS_DIAL_FAILED,
        "tcp",
        Some(sanitize_detail(&last, 180)),
    ))
}

/// TLS-wrap a pinned TCP connection with SNI + certificate verification
/// against the *original* host (the pin never changes the identity), then
/// hand the encrypted stream to the plain WebSocket handshake.
async fn dial_tls(
    host: String,
    tcp: tokio::net::TcpStream,
    budget: Duration,
) -> Result<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>, ProbeFailure> {
    let server_name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|error| {
        ProbeFailure::new(
            CODE_WS_DIAL_FAILED,
            "tls",
            Some(sanitize_detail(&error.to_string(), 180)),
        )
    })?;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider: std::sync::Arc<rustls::crypto::CryptoProvider> =
        rustls::crypto::aws_lc_rs::default_provider().into();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            Ok::<_, rustls::Error>(builder.with_root_certificates(roots).with_no_client_auth())
        })
        .map_err(|error| {
            ProbeFailure::new(
                CODE_WS_DIAL_FAILED,
                "tls",
                Some(sanitize_detail(&error.to_string(), 180)),
            )
        })?;
    match tokio::time::timeout(
        budget,
        tokio_rustls::TlsConnector::from(std::sync::Arc::new(config)).connect(server_name, tcp),
    )
    .await
    {
        Err(_elapsed) => Err(ProbeFailure::timeout("tls", None)),
        Ok(Err(error)) => Err(ProbeFailure::new(
            CODE_WS_DIAL_FAILED,
            "tls",
            Some(sanitize_detail(&error.to_string(), 180)),
        )),
        Ok(Ok(tls)) => Ok(tokio_tungstenite::MaybeTlsStream::Rustls(tls)),
    }
}

// ---------------------------------------------------------------------------
// The `access_url` section: one bounded `/healthz` dial.
// ---------------------------------------------------------------------------

/// The `/healthz` target for one access URL: the configured URL's own
/// origin with the fixed probe path. Non-HTTP(S) schemes are refused.
fn healthz_target(access_url: &Url) -> Result<Url, String> {
    let mut target = access_url.clone();
    if !matches!(target.scheme(), "http" | "https") {
        return Err(format!("URL scheme {} is not dialable", target.scheme()));
    }
    if target.host_str().is_none() {
        return Err("URL has no host".to_owned());
    }
    target.set_path(ACCESS_HEALTHZ_PATH);
    target.set_query(None);
    target.set_fragment(None);
    Ok(target)
}

async fn access_url_probe(probes: &AccessProbes) -> SectionReport {
    match run_healthz(probes).await {
        Ok(outcome) => SectionReport {
            severity: Severity::Ok,
            warnings: Vec::new(),
            dismissed: false,
            detail: serde_json::json!({
                "configured": true,
                "reachable": true,
                "status": outcome.status,
                "latency_ms": outcome.latency_ms,
                "body_bytes": outcome.body_bytes,
                "body": outcome.body,
                "body_truncated": outcome.truncated,
            }),
        },
        Err(failure) => access_url_failure(failure),
    }
}

/// The failure rendering (also the deadline-backstop verdict).
fn access_url_failure(failure: ProbeFailure) -> SectionReport {
    SectionReport {
        severity: Severity::Error,
        warnings: vec![Message {
            code: failure.code,
            message: failure.message(),
        }],
        dismissed: false,
        detail: serde_json::json!({
            "configured": true,
            // A response status at all means the connection came up.
            "reachable": failure.status.is_some(),
            "status": failure.status,
            "failure": failure.error_json(),
        }),
    }
}

struct HealthzOutcome {
    status: u16,
    latency_ms: u128,
    body_bytes: usize,
    body: String,
    truncated: bool,
}

async fn run_healthz(probes: &AccessProbes) -> Result<HealthzOutcome, ProbeFailure> {
    let target = healthz_target(&probes.access_url).map_err(|reason| {
        ProbeFailure::new(
            CODE_AU_POLICY_BLOCKED,
            "policy",
            Some(sanitize_detail(&reason, 180)),
        )
    })?;
    let dial = crate::net::validated_dial(&target, true)
        .await
        .map_err(|reason| dial_or_blocked(&reason, CODE_AU_POLICY_BLOCKED))?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(probes.policy.dial)
        .timeout(probes.policy.http);
    // Pin the connect to the validated addresses (same rule as the audit
    // webhook): the policy check and the dialed socket are one decision.
    if let Some(host) = dial.host() {
        if let Some(address) = dial.addresses().first() {
            builder = builder.resolve(host, *address);
        }
    }
    let client = builder
        .build()
        .map_err(|error| dial_or_blocked(&error.to_string(), CODE_AU_POLICY_BLOCKED))?;
    let started = std::time::Instant::now();
    let response = match client.get(target.clone()).send().await {
        Err(error) if error.is_timeout() => {
            return Err(access_timeout());
        }
        Err(error) => {
            return Err(ProbeFailure::new(
                CODE_AU_DIAL_FAILED,
                "dial",
                Some(sanitize_detail(&error.to_string(), 180)),
            ));
        }
        Ok(response) => response,
    };
    let status = response.status().as_u16();
    let latency_ms = started.elapsed().as_millis();
    // Read the body under the cap without buffering anything beyond it.
    let mut response = response;
    let mut bytes: Vec<u8> = Vec::new();
    let mut truncated = false;
    loop {
        match response.chunk().await {
            Err(error) => {
                return Err(ProbeFailure::new(
                    CODE_AU_DIAL_FAILED,
                    "body",
                    Some(sanitize_detail(&error.to_string(), 180)),
                ));
            }
            Ok(None) => break,
            Ok(Some(chunk)) => {
                let remaining = ACCESS_BODY_CAP.saturating_sub(bytes.len());
                if chunk.len() > remaining {
                    bytes.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                bytes.extend_from_slice(&chunk);
                if bytes.len() >= ACCESS_BODY_CAP {
                    truncated = true;
                    break;
                }
            }
        }
    }
    let body_bytes = bytes.len();
    let body = sanitize_detail(&String::from_utf8_lossy(&bytes), ACCESS_BODY_CAP);
    if status != 200 {
        let mut failure = ProbeFailure::new(
            CODE_AU_STATUS,
            "status",
            Some(sanitize_detail(&format!("{target} answered {status}"), 180)),
        );
        failure.status = Some(status);
        return Err(failure);
    }
    Ok(HealthzOutcome {
        status,
        latency_ms,
        body_bytes,
        body,
        truncated,
    })
}

fn access_timeout() -> ProbeFailure {
    ProbeFailure {
        code: CODE_AU_TIMEOUT,
        stage: "request".to_owned(),
        round: None,
        status: None,
        detail: None,
    }
}

// ---------------------------------------------------------------------------
// The debug echo endpoint itself.
// ---------------------------------------------------------------------------

/// The Bearer value of a request's `Authorization` header, if any.
fn bearer_value(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

/// `GET /api/v1/debug/ws/echo`: the WebSocket echo the `websocket` health
/// section probes. Every gate answers with plain HTTP before the 101
/// (same ordering discipline as the realtime streams):
///
/// 1. drain: 503 + `Retry-After` (new debug sockets go elsewhere);
/// 2. Origin: 403 unless it matches the wildcard domain, the access URL,
///    or the request Host (browsers-only header; its absence passes);
/// 3. credential: an `ldvh_` health-scoped ticket redeems against the
///    ticket store (uniform 401), otherwise a session with the
///    deployment read grant (401/403) for operator-initiated checks;
/// 4. caps: the realtime registry's WebSocket admission, shedding with
///    503 + `Retry-After` rather than evicting live streams.
///
/// Post-upgrade the socket echoes text/binary frames verbatim under
/// [`ECHO_MAX_MESSAGE_BYTES`], with first-frame, idle, and session
/// deadlines, a per-write budget, and drain honoring (1001). Control
/// frames stay at the protocol layer; ping/pong keep the socket alive.
pub async fn debug_ws_echo(State(state): State<AppState>, request: Request) -> Response {
    match ws_echo_inner(state, request).await {
        Ok(response) | Err(response) => response,
    }
}

async fn ws_echo_inner(state: AppState, request: Request) -> Result<Response, Response> {
    let (mut parts, _body) = request.into_parts();
    if state.drain.is_draining() {
        return Err(crate::realtime::ws::draining_response());
    }
    if !crate::terminal::origin_allowed(&parts.headers, &state.config) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "WebSocket origin is not allowed.",
        ))
        .into_response());
    }
    let registry_user = match bearer_value(&parts.headers) {
        Some(raw) if raw.starts_with(TICKET_PREFIX) => {
            redeem_ticket(&default_ticket_store(state.db.as_ref()), raw)
                .await
                .map_err(|_| {
                    ApiError::from(libredev_common::Error::unauthorized(
                        "Invalid or expired health check token.",
                    ))
                    .into_response()
                })?;
            // Tickets name no user: they account under the nil principal
            // so the per-user cap measures humans, not probes.
            Uuid::nil()
        }
        _ => {
            let auth_service = parts
                .extensions
                .get::<AuthService>()
                .cloned()
                .ok_or_else(|| {
                    ApiError::from(libredev_common::Error::internal(
                        "Authentication service is not mounted.",
                    ))
                    .into_response()
                })?;
            let auth = require_session(&auth_service, &mut parts)
                .await
                .map_err(|error| error.into_response())?;
            Authorizer::from_context(&state, &auth)
                .await
                .map_err(|error| error.into_response())?
                .require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))
                .map_err(|error| error.into_response())?;
            auth.user.id
        }
    };
    let permit = state
        .realtime
        .registry()
        .register(crate::realtime::StreamKind::Websocket, registry_user)
        .map_err(|_| crate::realtime::ws::capacity_response("debug WebSocket connection"))?;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    let close = state.realtime.registry().close_signal();
    Ok(upgrade
        .max_message_size(ECHO_MAX_MESSAGE_BYTES)
        .max_frame_size(ECHO_MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| run_echo_socket(socket, close, permit)))
}

async fn run_echo_socket(
    mut socket: WebSocket,
    mut close: crate::realtime::CloseSignal,
    permit: crate::realtime::StreamPermit,
) {
    let session_deadline = tokio::time::Instant::now() + ECHO_SESSION_CAP;
    let mut idle = ECHO_FIRST_FRAME_TIMEOUT;
    // The force flag needs its own receiver: `select!` polls both waits
    // concurrently (same split the realtime socket runs on).
    let mut forced = close.clone();
    loop {
        let remaining = session_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = echo_close(&mut socket, 1000, "session cap reached").await;
            break;
        }
        let budget = idle.min(remaining);
        tokio::select! {
            biased;
            () = forced.wait_forced() => break,
            () = close.wait_closing() => {
                let _ = echo_close(&mut socket, 1001, "server draining").await;
                break;
            }
            received = tokio::time::timeout(budget, socket.recv()) => {
                match received {
                    Err(_elapsed) => {
                        let _ = echo_close(&mut socket, 1000, "idle timeout").await;
                        break;
                    }
                    Ok(None) => break,
                    // Oversized or malformed frames: the transport has
                    // already refused them (1009); drop the socket.
                    Ok(Some(Err(_))) => break,
                    Ok(Some(Ok(WsMessage::Text(text)))) => {
                        if !echo_send(&mut socket, WsMessage::Text(text)).await {
                            break;
                        }
                        idle = ECHO_IDLE_TIMEOUT;
                    }
                    Ok(Some(Ok(WsMessage::Binary(binary)))
                        ) => {
                        if !echo_send(&mut socket, WsMessage::Binary(binary)).await {
                            break;
                        }
                        idle = ECHO_IDLE_TIMEOUT;
                    }
                    Ok(Some(Ok(WsMessage::Close(frame)))) => {
                        // Echo the close so the peer's handshake finishes.
                        let _ = tokio::time::timeout(
                            ECHO_WRITE_TIMEOUT,
                            socket.send(WsMessage::Close(frame)),
                        )
                        .await;
                        break;
                    }
                    // Ping/Pong: tungstenite answers pongs at the protocol
                    // layer (same rule the realtime socket runs on).
                    Ok(Some(Ok(WsMessage::Ping(payload)))) => drop(payload),
                    Ok(Some(Ok(WsMessage::Pong(_)))) => {}
                }
            }
        }
    }
    // The permit outlives the socket by construction (dropped here, after
    // the transport is gone): drain sees the slot free exactly when the
    // connection is.
    drop(permit);
}

/// One write with the per-write budget; false = tear the socket down.
async fn echo_send(socket: &mut WebSocket, message: WsMessage) -> bool {
    matches!(
        tokio::time::timeout(ECHO_WRITE_TIMEOUT, socket.send(message)).await,
        Ok(Ok(()))
    )
}

async fn echo_close(socket: &mut WebSocket, code: u16, reason: &str) -> bool {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    echo_send(socket, WsMessage::Close(Some(frame))).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shutdown::ShutdownSignal;
    use libredev_common::shutdown::FixedClock;

    fn cache_with(clock: Arc<FixedClock>) -> (ReadinessCache, DrainState) {
        let drain = DrainState::new();
        let cache = ReadinessCache::new(drain.clone(), clock);
        (cache, drain)
    }

    #[test]
    fn pending_probe_reads_as_not_ready() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let (cache, _drain) = cache_with(clock);
        let error = cache.check().expect_err("no probe has run yet");
        assert_eq!(error.code(), libredev_common::Code::Unavailable);
        assert_eq!(error.message(), PROBE_PENDING_MESSAGE);
    }

    #[test]
    fn verdict_goes_fresh_then_stale_then_fresh() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let (cache, _drain) = cache_with(Arc::clone(&clock));

        cache.store(Ok("OK"));
        assert_eq!(cache.check().expect("cached verdict is ready"), "OK");
        assert!(cache.age() <= READINESS_TTL);

        let _ = clock.advance(READINESS_TTL + Duration::from_millis(1));
        let error = cache.check().expect_err("a stale verdict must not pass");
        assert_eq!(error.message(), STALE_MESSAGE);

        // The next background probe republishes freshness on the same clock.
        cache.store(Ok("OK"));
        assert_eq!(cache.check().expect("cached verdict is ready"), "OK");
    }

    #[test]
    fn failed_probe_reason_is_served_until_a_probe_succeeds() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let (cache, _drain) = cache_with(Arc::clone(&clock));

        cache.store(Err(libredev_common::Error::unavailable(
            "Server is not ready: no database connection.",
        )));
        let error = cache.check().expect_err("failed probe");
        assert_eq!(
            error.message(),
            "Server is not ready: no database connection."
        );

        cache.store(Ok("OK"));
        assert_eq!(cache.check().expect("cached verdict is ready"), "OK");
    }

    #[test]
    fn drain_flag_wins_immediately_even_over_a_fresh_verdict() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let (cache, drain) = cache_with(Arc::clone(&clock));
        cache.store(Ok("OK"));
        assert_eq!(cache.check().expect("cached verdict is ready"), "OK");

        drain.begin(ShutdownSignal::Terminate);
        let error = cache
            .check()
            .expect_err("draining beats any cached verdict");
        assert_eq!(error.message(), "Server is draining.");

        // Staleness cannot mask the drain reason either.
        let _ = clock.advance(READINESS_TTL * 2);
        let error = cache.check().expect_err("still draining");
        assert_eq!(error.message(), "Server is draining.");
    }

    fn report_with(sections: &[(HealthSection, Severity)]) -> HealthReport {
        HealthReport {
            time: chrono::Utc::now(),
            severity: HealthSeverity::Ok,
            server_version: "test".to_owned(),
            sections: sections
                .iter()
                .map(|(section, severity)| {
                    SectionReport {
                        severity: *severity,
                        warnings: Vec::new(),
                        dismissed: false,
                        detail: serde_json::json!({}),
                    }
                    .into_wire(*section)
                })
                .collect(),
        }
    }

    #[test]
    fn latency_verdict_uses_the_configured_threshold() {
        // Samples in probe order; the sorted median (25 ms) decides.
        let samples: &[u128] = &[30, 22, 31, 20, 25];

        let over = database_report(samples, Duration::from_millis(15));
        assert_eq!(over.severity, Severity::Warning);
        assert_eq!(over.warnings[0].code, CODE_DB_LATENCY_HIGH);
        assert!(
            over.warnings[0]
                .message
                .contains("25ms exceeds 15ms threshold"),
            "message: {}",
            over.warnings[0].message
        );
        assert_eq!(over.detail["threshold_ms"], serde_json::json!(15));

        // A relaxed deployment threshold clears the same samples.
        let under = database_report(samples, Duration::from_millis(200));
        assert_eq!(under.severity, Severity::Ok);
        assert!(under.warnings.is_empty());
        assert_eq!(under.detail["threshold_ms"], serde_json::json!(200));

        // The bound is strict: median equal to the threshold is healthy.
        let exact = database_report(&[10, 15, 15, 15, 90], Duration::from_millis(15));
        assert_eq!(exact.severity, Severity::Ok);
    }

    #[test]
    fn failure_detail_carries_the_configured_threshold() {
        let failure = database_failure(
            "no database connection configured",
            Duration::from_millis(250),
        );
        assert_eq!(failure.warnings[0].code, CODE_DB_PING_FAILED);
        assert_eq!(failure.detail["threshold_ms"], serde_json::json!(250));
        assert_eq!(failure.detail["latency_ms"], serde_json::Value::Null);
    }

    #[test]
    fn report_cache_serves_within_refresh_and_expires() {
        let clock = Arc::new(FixedClock::new(Duration::from_secs(0)));
        let cache = HealthReportCache::new(Arc::clone(&clock) as Arc<dyn Clock>);
        let refresh = Duration::from_secs(600);

        assert!(cache.fresh(refresh).is_none(), "empty cache misses");
        cache.store(report_with(&[(HealthSection::Database, Severity::Ok)]));
        let hit = cache.fresh(refresh).expect("stored report is fresh");
        assert_eq!(hit.server_version, "test");

        // One microsecond short of the refresh still serves; at the window
        // it misses. (`FixedClock` advances on micros, so the boundary is
        // microsecond-granular, not nanosecond.)
        let _ = clock.advance(refresh - Duration::from_micros(1));
        assert!(cache.fresh(refresh).is_some());
        let _ = clock.advance(Duration::from_micros(1));
        assert!(cache.fresh(refresh).is_none(), "expired cache misses");
    }

    #[test]
    fn dismissals_mark_only_the_listed_sections_and_stay_decorative() {
        let mut report = report_with(&[
            (HealthSection::Database, Severity::Error),
            (HealthSection::Realtime, Severity::Warning),
        ]);
        report.severity = HealthSeverity::Error;

        apply_dismissals(&mut report, &[HealthSection::Database]);
        assert!(report.sections[0].dismissed);
        assert!(!report.sections[1].dismissed);
        // Marking never rewrites probe verdicts: severity and warnings
        // survive exactly as built, so unmuting restores the full answer.
        assert_eq!(report.sections[0].severity, HealthSeverity::Error);
        assert_eq!(report.severity, HealthSeverity::Error);

        // An empty mute list is a no-op, and a valid but unmounted section
        // in the list simply matches nothing.
        let mut second = report_with(&[
            (HealthSection::Database, Severity::Ok),
            (HealthSection::Realtime, Severity::Warning),
        ]);
        apply_dismissals(&mut second, &[]);
        assert!(!second.sections[0].dismissed);
        apply_dismissals(&mut second, &[HealthSection::AccessUrl]);
        assert!(!second.sections[0].dismissed);
        assert!(!second.sections[1].dismissed);
    }

    #[test]
    fn settings_validation_rejects_unknown_and_duplicate_sections() {
        assert!(
            validate_settings(&HealthSettings::default()).is_ok(),
            "empty list is valid"
        );
        assert!(
            validate_settings(&HealthSettings {
                dismissed_sections: vec![HealthSection::Database, HealthSection::Realtime],
            })
            .is_ok()
        );

        let unknown = validate_settings(&HealthSettings {
            dismissed_sections: vec![HealthSection::Unknown],
        })
        .expect_err("unknown wire values never persist");
        assert_eq!(
            unknown.error.code(),
            libredev_common::Code::ValidationFailed,
            "unknown section must be a 4xx"
        );

        let duplicate = validate_settings(&HealthSettings {
            dismissed_sections: vec![HealthSection::Database, HealthSection::Database],
        })
        .expect_err("duplicates must be rejected");
        assert_eq!(
            duplicate.error.code(),
            libredev_common::Code::ValidationFailed
        );
    }

    #[test]
    fn force_query_requires_the_exact_true_literal() {
        assert!(
            HealthReportQuery {
                force: Some("true".to_owned())
            }
            .forced()
        );
        for value in ["1", "TRUE", "yes", "false", ""] {
            assert!(
                !HealthReportQuery {
                    force: Some(value.to_owned())
                }
                .forced(),
                "{value:?} must not force"
            );
        }
        assert!(!HealthReportQuery::default().forced());
    }

    // ----- access-surface probes: tickets, targets, sanitizer, verdicts ----

    #[test]
    fn parse_health_ticket_accepts_only_the_ticket_bearer_form() {
        let raw = "ldvh_0123456789abcdef_".to_owned() + &"a".repeat(43);
        let (id, secret) = parse_health_ticket(&raw).expect("valid ticket");
        assert_eq!(id, "0123456789abcdef");
        assert_eq!(secret, &"a".repeat(43));
        let long_secret = "a".repeat(42) + "_";
        assert!(parse_health_ticket(&format!("ldvh_0123456789abcdef_{long_secret}")).is_some());
        for rejected in [
            "ldvk_0123456789abcdef_".to_owned() + &"a".repeat(43),
            "ldv_0123456789abcdef_".to_owned() + &"a".repeat(43),
            "ldvh_zzzzzzzzzzzzzzzz_".to_owned() + &"a".repeat(43),
            "ldvh_0123456789abcde_".to_owned() + &"a".repeat(43),
            "ldvh_0123456789abcdef01_".to_owned() + &"a".repeat(43),
            "ldvh_0123456789abcdef_".to_owned() + &"a".repeat(42),
            "ldvh_0123456789abcdef_".to_owned() + &"a".repeat(42) + "!",
            "ldvh_0123456789abcdef".to_owned(),
            "ldvh_".to_owned(),
        ] {
            assert!(
                parse_health_ticket(&rejected).is_none(),
                "{rejected:?} must not parse"
            );
        }
    }

    #[tokio::test]
    async fn memory_tickets_are_single_use_and_expiry_bounded() {
        let store = MemoryTicketStore::default();
        let ticket = store.issue(TICKET_TTL).await.expect("issue");
        let (id, secret) = parse_health_ticket(ticket.raw()).expect("issued form parses");
        store.redeem(id, secret).await.expect("first redeem");
        store
            .redeem(id, secret)
            .await
            .expect_err("a redeemed ticket never redeems");
        let stale = store.issue(Duration::ZERO).await.expect("issue stale");
        let (id, secret) = parse_health_ticket(stale.raw()).expect("issued form parses");
        store.redeem(id, secret).await.expect_err("expiry refuses");
        let other = store.issue(TICKET_TTL).await.expect("issue");
        let (id, _) = parse_health_ticket(other.raw()).expect("issued form parses");
        let wrong = "z".repeat(43);
        store
            .redeem(&id, &wrong)
            .await
            .expect_err("wrong secret refuses");
        store
            .redeem("0000000000000000", &wrong)
            .await
            .expect_err("unknown id refuses");
    }

    #[test]
    fn probe_targets_map_the_access_url_origin_onto_the_two_probe_paths() {
        let target = echo_target(&Url::parse("http://127.0.0.1:8080/base?q=1").expect("url"))
            .expect("http is dialable");
        assert_eq!(target.as_str(), "ws://127.0.0.1:8080/api/v1/debug/ws/echo");
        let target = echo_target(&Url::parse("https://libre.dev:8443/x").expect("url"))
            .expect("https is dialable");
        assert_eq!(target.as_str(), "wss://libre.dev:8443/api/v1/debug/ws/echo");
        let healthz = healthz_target(&Url::parse("https://libre.dev/x?y=1#f").expect("url"))
            .expect("https is dialable");
        assert_eq!(healthz.as_str(), "https://libre.dev/healthz");
        let healthz = healthz_target(&Url::parse("http://127.0.0.1:9").expect("url"))
            .expect("http is dialable");
        assert_eq!(healthz.as_str(), "http://127.0.0.1:9/healthz");
        assert!(echo_target(&Url::parse("ftp://libre.dev").expect("url")).is_err());
        assert!(healthz_target(&Url::parse("ftp://libre.dev").expect("url")).is_err());
        assert!(healthz_target(&Url::parse("ws://libre.dev").expect("url")).is_err());
    }

    #[test]
    fn sanitize_detail_collapses_and_cuts_on_char_boundaries() {
        assert_eq!(
            sanitize_detail("line one\nline\ttwo\0end", 100),
            "line one line two end"
        );
        assert_eq!(sanitize_detail("  spaced   out ", 100), "spaced out");
        assert_eq!(sanitize_detail("ααααα", 3), "ααα…");
        assert_eq!(sanitize_detail("exact", 5), "exact");
        let long = sanitize_detail(&"x".repeat(500), 40);
        assert!(long.chars().count() <= 41);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn dial_refusals_split_policy_blocks_from_dial_failures() {
        let blocked = dial_or_blocked(
            "resolved address 169.254.169.254 is blocked by the outbound policy",
            CODE_WS_POLICY_BLOCKED,
        );
        assert_eq!(blocked.code, CODE_WS_POLICY_BLOCKED);
        assert_eq!(blocked.stage, "policy");
        let dns = dial_or_blocked("dns lookup failed", CODE_WS_POLICY_BLOCKED);
        assert_eq!(dns.code, CODE_WS_DIAL_FAILED);
        let blocked = dial_or_blocked(
            "resolved address 10.0.0.1 is blocked",
            CODE_AU_POLICY_BLOCKED,
        );
        assert_eq!(blocked.code, CODE_AU_POLICY_BLOCKED);
        let dns = dial_or_blocked("no records", CODE_AU_POLICY_BLOCKED);
        assert_eq!(dns.code, CODE_AU_DIAL_FAILED);
    }

    #[test]
    fn probe_failures_render_stable_codes_and_section_shapes() {
        let timeout = websocket_failure(ProbeFailure::timeout("handshake", None));
        assert_eq!(timeout.severity, Severity::Error);
        assert_eq!(timeout.warnings[0].code, CODE_WS_TIMEOUT);
        assert_eq!(timeout.detail["failure"]["code"], CODE_WS_TIMEOUT);
        assert_eq!(timeout.detail["failure"]["stage"], "handshake");
        assert_eq!(timeout.detail["reachable"], true); // TCP came up, the handshake did not
        assert_eq!(timeout.detail["upgraded"], false);

        let round = websocket_failure(ProbeFailure::timeout("receive", Some(1)));
        assert_eq!(round.detail["failure"]["stage"], "round 1 receive");

        let mismatch = websocket_failure(mismatch(0, "text", "binary"));
        assert_eq!(mismatch.warnings[0].code, CODE_WS_ECHO_MISMATCH);
        assert_eq!(mismatch.detail["upgraded"], true);
        assert_eq!(mismatch.detail["rounds_completed"], 0);

        let refused = websocket_failure(ProbeFailure::refused(Some(404), "handshake", None));
        assert_eq!(refused.warnings[0].code, CODE_WS_REFUSED);
        assert_eq!(refused.detail["failure"]["status"], 404);

        let mint = websocket_failure(ProbeFailure::new(CODE_WS_NO_TICKET, "mint", None));
        assert_eq!(mint.severity, Severity::Warning);
        assert_eq!(mint.warnings[0].code, CODE_WS_NO_TICKET);

        let mut status = ProbeFailure::new(CODE_AU_STATUS, "status", None);
        status.status = Some(503);
        let status = access_url_failure(status);
        assert_eq!(status.severity, Severity::Error);
        assert_eq!(status.warnings[0].code, CODE_AU_STATUS);
        assert_eq!(status.detail["reachable"], true);
        assert_eq!(status.detail["status"], 503);

        let timeout = access_url_failure(access_timeout());
        assert_eq!(timeout.warnings[0].code, CODE_AU_TIMEOUT);
        assert_eq!(timeout.detail["reachable"], false);
        assert_eq!(timeout.detail["status"], serde_json::Value::Null);
    }

    #[test]
    fn ticket_credentials_never_appear_in_display() {
        let raw = "ldvh_0123456789abcdef_".to_owned() + &"a".repeat(43);
        let id = {
            let (id, _) = parse_health_ticket(&raw).expect("parses");
            id.to_owned()
        };
        let shown = HealthTicket { raw, id }.to_string();
        assert!(shown.contains("redacted"));
        assert!(!shown.contains(&"a".repeat(43)));
    }
}
