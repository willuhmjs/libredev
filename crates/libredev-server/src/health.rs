//! Health and readiness endpoints (spec 17 section 2.2).
//!
//! - `GET /healthz`: constant `OK`, no auth, no allocations beyond the body.
//! - `GET /readyz`: **cached** readiness ([`ReadinessCache`]). A background
//!   prober ([`ReadinessProber`]) runs the inline [`readiness`] check on an
//!   interval; the handler answers from the cache without touching the
//!   database. The drain flag is consulted first (immediate 503), and a
//!   cached verdict older than [`READINESS_TTL`] is treated as stale
//!   (503) rather than trusted.
//! - `GET /api/v1/health`: canonical sectioned report with stable codes.
//!   Database health comes from the real pool; wireguard health is emitted
//!   only by a probe that measures the current mesh transport.
//! - [`serve_health_listener`]: the dedicated container-probe listener
//!   (decision F7, default 127.0.0.1:9120) serving `/healthz`, `/readyz`
//!   (its own cached prober over the pool-handle variant [`readiness`]),
//!   and an unauthenticated `/api/v1/health` whose body is produced by the
//!   same [`build_report`] as the authenticated route.
//!
//! # Stable health codes (spec 17 section 2.2 code table)
//!
//! | Code     | Section     | Meaning                                        |
//! |----------|-------------|------------------------------------------------|
//! | `LDB01`  | database    | ping failed / no database connection           |
//! | `LDB02`  | database    | median ping latency over the threshold         |
//! | `LMESH01`| wireguard   | connected peers do not match expected replicas |
//! | `LMESH02`| wireguard   | embedded relay self-test failed                |
//! | `LPD01`  | provisioners| registry unreadable or no daemon ever joined   |
//! | `LPD02`  | provisioners| daemon build version differs from this server  |
//! | `LPD03`  | provisioners| daemon API version below the supported major   |
//!
//! Codes are append-only wire contract: a code, once shipped, never changes
//! meaning, and consumers (CLI, dashboards) key on them, not on messages.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::HeaderMap,
    routing::get,
};
use libredev_common::shutdown::{Clock, SystemClock};
pub use libredev_types::HealthReport;
use libredev_types::{HealthMessage, HealthSection, HealthSectionReport, HealthSeverity};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::{
    ApiError, AppState,
    authn::{AuthService, require_session},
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

/// `GET /api/v1/health`: authenticated sectioned report (spec 17 section 2.2).
///
/// # Errors
///
/// Returns the authentication error from [`require_session`] before running
/// any health probe when the request has no valid session.
pub async fn health_report(
    State(state): State<AppState>,
    auth: AuthService,
    request: Request,
) -> Result<Json<HealthReport>, ApiError> {
    let (parts, _) = request.into_parts();
    require_session(&auth, &parts).await?;
    Ok(Json(
        build_report_with_realtime(
            state.db.as_ref(),
            state.mesh.as_ref(),
            &libredev_common::buildinfo::BuildInfo::current().version,
            Some(&state.realtime),
        )
        .await,
    ))
}

/// The single source of the sectioned report shape: the authenticated
/// handler above and the unauthenticated ops listener both serialize this,
/// so the CLI `server healthcheck` parses either byte-for-byte (modulo the
/// `time` stamp).
pub async fn build_report(
    db: Option<&sqlx::PgPool>,
    mesh: &dyn MeshProbe,
    server_version: &str,
) -> HealthReport {
    build_report_with_realtime(db, mesh, server_version, None).await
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
) -> HealthReport {
    let mut sections = vec![
        database_section(db)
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
    let severity = sections
        .iter()
        .map(|section| section.severity)
        .max_by_key(|severity| match severity {
            HealthSeverity::Ok => 0,
            HealthSeverity::Warning => 1,
            HealthSeverity::Error => 2,
            HealthSeverity::Unknown => 3,
        })
        .unwrap_or(HealthSeverity::Ok);
    HealthReport {
        time: chrono::Utc::now(),
        severity,
        server_version: server_version.to_owned(),
        sections,
    }
}

fn database_failure(message: &str) -> SectionReport {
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
            "threshold_ms": AppState::DB_LATENCY_THRESHOLD.as_millis(),
        }),
    }
}

/// Database section: `SELECT 1` median latency over 5 samples against the
/// 15ms threshold; failure is `LDB01`, high latency is `LDB02`.
async fn database_section(pool: Option<&sqlx::PgPool>) -> SectionReport {
    let Some(pool) = pool else {
        return database_failure("no database connection configured");
    };
    let mut samples: Vec<u128> = Vec::with_capacity(5);
    for _ in 0..5 {
        let started = std::time::Instant::now();
        if sqlx::query("SELECT 1").execute(pool).await.is_err() {
            return database_failure("database ping failed");
        }
        samples.push(started.elapsed().as_millis());
    }
    samples.sort_unstable();
    let median_ms = samples[samples.len() / 2];
    let threshold = AppState::DB_LATENCY_THRESHOLD;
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

/// Dependencies of the ops health listener, cheap to clone into handlers.
#[derive(Clone)]
struct ListenerState {
    db: Option<sqlx::PgPool>,
    mesh: Arc<dyn MeshProbe>,
    realtime: Option<crate::realtime::RealtimeHub>,
    version: String,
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
///   comes from [`build_report`], the same constructor the authenticated
///   route serializes, so it satisfies the CLI `server healthcheck`
///   contract exactly (top-level `time`/`severity`/`server_version`/
///   `sections`, a `database` section with boolean `reachable`, declared
///   severity equal to the worst section).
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
pub async fn serve_health_listener<F>(
    listener: TcpListener,
    db: Option<sqlx::PgPool>,
    drain: DrainState,
    mesh: Arc<dyn MeshProbe>,
    realtime: Option<crate::realtime::RealtimeHub>,
    token: Option<Arc<str>>,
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
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(listener_readyz))
        .route("/api/v1/health", get(listener_health))
        .with_state(ListenerState {
            db,
            mesh,
            realtime,
            version: libredev_common::buildinfo::BuildInfo::current().version,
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
    Ok(Json(
        build_report_with_realtime(
            state.db.as_ref(),
            state.mesh.as_ref(),
            &state.version,
            state.realtime.as_ref(),
        )
        .await,
    ))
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
}
