//! Authenticated runtime profile collection (the `/debug/profile*` tree).
//!
//! # Routes (mounted by [`routes`] under `/api/v1`)
//!
//! - `GET /api/v1/debug/profile`: the [`ProfileCatalog`] — the effective
//!   profile allow-list, the duration window (default
//!   [`DEFAULT_PROFILE_DURATION_MS`], maximum [`MAX_PROFILE_DURATION_MS`]),
//!   the archive ceiling ([`MAX_PROFILE_ARCHIVE_BYTES`]), and whether a
//!   profiler backend is enabled at all.
//! - `GET /api/v1/debug/profile/{profile}`: run one collection and answer
//!   the raw archive bytes (`application/octet-stream` unless the backend
//!   declares its own content type, `Content-Disposition: attachment`,
//!   `Cache-Control: no-store`). Query: `duration_ms` (integer millis;
//!   timed profiles default to 10 s, everything above 60 s or ≤ 0 is a
//!   validation envelope).
//!
//! # Authorization boundary
//!
//! Both routes ride the same deployment-debug funnel as the health mute
//! settings ([`crate::health::debug_routes`]): session authentication plus
//! a grant on the `deployment` resource — `Read` to browse the catalog,
//! `Update` to actually run a collector (profiling is an operational act
//! on the deployment, not a report read). Anonymous requests are refused
//! `401` before any profiler state is touched; granted-but-not-operator
//! principals get the canonical `403`.
//!
//! # Backend seam and the honest default
//!
//! Collection is a trait seam ([`ProfileSource`]): the build wires a
//! native profiler by handing [`ProfileService::new`] an implementation;
//! without one the process-wide default ([`ProfileService::shared`], used
//! by [`routes`]) is [`DisabledProfileSource`], which answers
//! `503 UNAVAILABLE` and says so in the catalog (`profiler_enabled =
//! false`). Nothing here spawns a side-channel HTTP profiler or reads
//! process internals directly, so no unauthenticated profiler can exist:
//! every byte leaves through the authorized route above. Go-specific
//! `expvar`/`cmdline`/`goroutine` families are deliberately not
//! reproduced — [`ProfileKind::ALLOWED`] is the only vocabulary, and
//! everything else answers `404`.
//!
//! # Single-flight, cancellation, and size bounds
//!
//! One collection runs at a time per process: a second request while a
//! slot is held answers `409 CONFLICT` instead of queueing (two CPU
//! profilers would corrupt each other's samples, and queueing turns a
//! debug button into an unbounded work queue). The slot is released by an
//! RAII guard, so a client that disconnects mid-collection — axum drops
//! the handler future, which drops the backend future (the backend's own
//! cancellation signal: sampling threads must stop when its future is
//! dropped) — frees the slot exactly once either way. A watchdog budget
//! (requested duration + grace) additionally cancels a wedged backend so
//! the single slot cannot be held forever. Archives above
//! [`MAX_PROFILE_ARCHIVE_BYTES`] are refused whole (`413`), never
//! truncated: a partial profile is unparseable, and a truncated 200
//! would lie about the bytes.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use libredev_types::profiling::{
    DEFAULT_PROFILE_DURATION_MS, MAX_PROFILE_ARCHIVE_BYTES, MAX_PROFILE_DURATION_MS,
    ProfileCatalog, ProfileDescriptor, ProfileKind, profile_archive_filename,
};

use crate::{
    ApiError, AppState,
    authorization::{
        guard::Authorizer,
        model::{Action, Resource},
    },
};

/// Authorization funnel target, the same site-scoped `deployment` resource
/// the debug health settings use. Deliberately a local constant for the
/// same documented reason as [`crate::health`]'s copy.
const DEPLOYMENT_RESOURCE: &str = "deployment";

/// Extra collection budget granted on top of the requested sampling window
/// before the watchdog cancels a backend that ignores its duration. The
/// window itself is the backend's job to honor; this only guarantees the
/// single-flight slot always frees.
pub const COLLECTION_GRACE: Duration = Duration::from_secs(30);

/// One collected archive. `content_type` is the backend's declared media
/// type when it has one (e.g. a gzip-compressed pprof stream); `None`
/// serves `application/octet-stream`.
#[derive(Debug, Clone)]
pub struct ProfilePayload {
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
}

impl ProfilePayload {
    /// Octet-stream payload helper (the common "opaque archive" shape).
    #[must_use]
    pub fn opaque(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            content_type: None,
        }
    }
}

/// Backend seam. Implementations must be cancellation-safe: dropping the
/// `collect` future (client disconnect or watchdog timeout) must stop all
/// sampling they started, because the handler drops this future on both
/// paths and re-arms the single-flight slot.
#[async_trait::async_trait]
pub trait ProfileSource: Send + Sync + 'static {
    /// Whether collections can run at all (`false` short-circuits every
    /// request with `503` and reports `profiler_enabled = false`).
    fn is_enabled(&self) -> bool;

    /// Produce one archive. `duration` is `Some` only for timed kinds
    /// (already resolved and bounded by the route); snapshot kinds get
    /// `None`. The error string is operator-facing after sanitizing — it
    /// must never carry credentials, only why the collection failed.
    ///
    /// # Errors
    /// Human-readable backend failure (sanitized before it reaches the
    /// client).
    async fn collect(
        &self,
        kind: ProfileKind,
        duration: Option<Duration>,
    ) -> Result<ProfilePayload, String>;
}

/// The default backend when no native profiler was compiled in: nothing
/// is exposed, nothing runs, and every collect answers an honest `503`.
pub struct DisabledProfileSource;

impl ProfileSource for DisabledProfileSource {
    fn is_enabled(&self) -> bool {
        false
    }

    async fn collect(
        &self,
        _kind: ProfileKind,
        _duration: Option<Duration>,
    ) -> Result<ProfilePayload, String> {
        Err("no runtime profiler backend is compiled into this build".to_owned())
    }
}

/// Why a collection refused, mapped to the spec 17 envelope by
/// [`CollectionError::into_api_error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectionError {
    /// No backend is compiled in / enabled.
    Disabled,
    /// Another collection holds the single-flight slot (`409`).
    InProgress,
    /// The backend reported it cannot serve right now (`503`).
    Unavailable(String),
    /// The backend failed or blew its watchdog budget (`503`).
    Failed(String),
    /// The archive exceeded the size ceiling (`413`).
    TooLarge {
        /// Produced archive size in bytes.
        bytes: usize,
    },
}

impl CollectionError {
    /// The spec 17 envelope for this refusal. Reasons are sanitized detail
    /// at most; the stable half of the contract is the status/code.
    #[must_use]
    pub fn into_api_error(self) -> ApiError {
        let error = match self {
            Self::Disabled => libredev_common::Error::unavailable(
                "The runtime profiler backend is not enabled in this build.",
            ),
            Self::InProgress => libredev_common::Error::conflict(
                "A profile collection is already running; retry when it completes.",
            ),
            Self::Unavailable(reason) => libredev_common::Error::unavailable(format!(
                "Profile collection is unavailable: {}",
                sanitize_detail(&reason, 180)
            )),
            Self::Failed(reason) => libredev_common::Error::unavailable(format!(
                "Profile collection failed: {}",
                sanitize_detail(&reason, 180)
            )),
            Self::TooLarge { .. } => libredev_common::Error::entity_too_large(
                u64::try_from(MAX_PROFILE_ARCHIVE_BYTES).unwrap_or(u64::MAX),
            ),
        };
        ApiError::from(error)
    }
}

/// The single-flight collector: the backend plus one busy bit. Cheap to
/// clone behind an [`Arc`]; the busy bit is shared so every mount of
/// [`routes_with`] contends the same slot.
pub struct ProfileService {
    source: Arc<dyn ProfileSource>,
    active: AtomicBool,
    grace: Duration,
}

impl ProfileService {
    /// Wrap a backend with the production watchdog grace
    /// ([`COLLECTION_GRACE`]).
    #[must_use]
    pub fn new(source: Arc<dyn ProfileSource>) -> Self {
        Self::with_grace(source, COLLECTION_GRACE)
    }

    /// Wrap a backend with an explicit watchdog grace (tests shorten it so
    /// a wedged backend is observable in milliseconds).
    #[must_use]
    pub fn with_grace(source: Arc<dyn ProfileSource>, grace: Duration) -> Self {
        Self {
            source,
            active: AtomicBool::new(false),
            grace,
        }
    }

    /// The process-wide service used by [`routes`]: the honest disabled
    /// default unless a build wires a backend before first use.
    #[must_use]
    pub fn shared() -> Arc<Self> {
        static SHARED: OnceLock<Arc<ProfileService>> = OnceLock::new();
        Arc::clone(SHARED.get_or_init(|| Arc::new(Self::new(Arc::new(DisabledProfileSource)))))
    }

    /// The catalog as this service answers it right now.
    #[must_use]
    pub fn catalog(&self) -> ProfileCatalog {
        ProfileCatalog {
            profiler_enabled: self.source.is_enabled(),
            profiles: ProfileKind::ALLOWED
                .iter()
                .map(|kind| ProfileDescriptor {
                    kind: *kind,
                    description: kind.description().to_owned(),
                    supports_duration: kind.supports_duration(),
                })
                .collect(),
            default_duration_ms: DEFAULT_PROFILE_DURATION_MS,
            max_duration_ms: MAX_PROFILE_DURATION_MS,
            max_archive_bytes: MAX_PROFILE_ARCHIVE_BYTES,
        }
    }

    /// Whether the single slot is currently held (observability/tests; the
    /// authoritative check is inside [`Self::collect`]).
    #[must_use]
    pub fn is_collecting(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Run one collection: enabled-check, single-flight claim, watchdog,
    /// and size bound, in that order. The slot frees via RAII on every
    /// exit path, including this future being dropped (client
    /// cancellation).
    ///
    /// # Errors
    /// [`CollectionError`] for each refusal documented on the variants.
    pub async fn collect(
        &self,
        kind: ProfileKind,
        duration: Option<Duration>,
    ) -> Result<ProfilePayload, CollectionError> {
        if !self.source.is_enabled() {
            return Err(CollectionError::Disabled);
        }
        if self.active.swap(true, Ordering::AcqRel) {
            return Err(CollectionError::InProgress);
        }
        let _slot = SlotGuard {
            active: &self.active,
        };
        let budget = duration
            .unwrap_or(Duration::ZERO)
            .saturating_add(self.grace);
        let payload = match tokio::time::timeout(budget, self.source.collect(kind, duration)).await
        {
            Err(_elapsed) => {
                return Err(CollectionError::Failed(
                    "the profiler backend exceeded its collection budget and was cancelled"
                        .to_owned(),
                ));
            }
            Ok(Err(reason)) => return Err(CollectionError::Failed(reason)),
            Ok(Ok(payload)) => payload,
        };
        if payload.bytes.len() > usize::try_from(MAX_PROFILE_ARCHIVE_BYTES).unwrap_or(usize::MAX) {
            tracing::warn!(
                profile = kind.wire_name().unwrap_or("unknown"),
                bytes = payload.bytes.len(),
                limit = MAX_PROFILE_ARCHIVE_BYTES,
                "profile archive exceeded the size ceiling and was refused"
            );
            return Err(CollectionError::TooLarge {
                bytes: payload.bytes.len(),
            });
        }
        Ok(payload)
    }
}

/// Frees the single-flight slot on every drop path: success, failure,
/// timeout, or the handler future being cancelled mid-collection.
struct SlotGuard<'a> {
    active: &'a AtomicBool,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

/// Collapse control characters and repeated whitespace, then truncate on a
/// char boundary. Mirrors [`crate::health`]s probe sanitizer so backend
/// failure strings ride into the envelope the same way.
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

/// `GET /debug/profile`: the allow-list, limits, and backend state.
async fn profile_catalog(
    authorizer: Authorizer,
    Extension(service): Extension<Arc<ProfileService>>,
) -> Result<Json<ProfileCatalog>, ApiError> {
    authorizer.require(Action::Read, &Resource::new(DEPLOYMENT_RESOURCE))?;
    Ok(Json(service.catalog()))
}

/// Query half of [`collect_profile`]. `duration_ms` stays a string so
/// malformed values reach the envelope below instead of axum's plain-text
/// query rejection (same strictness rule as `?force` on the report).
#[derive(Debug, Default, serde::Deserialize)]
pub struct ProfileQuery {
    /// Sampling window in milliseconds (timed profiles only).
    #[serde(default)]
    pub duration_ms: Option<String>,
}

/// `GET /debug/profile/{profile}`: run one bounded collection. Order: RBAC
/// (never leak deployment state to the unauthenticated), drain, allowlist,
/// duration window, then the single-flight collect.
async fn collect_profile(
    State(state): State<AppState>,
    authorizer: Authorizer,
    Extension(service): Extension<Arc<ProfileService>>,
    Path(raw_kind): Path<String>,
    Query(query): Query<ProfileQuery>,
) -> Result<Response, ApiError> {
    authorizer.require(Action::Update, &Resource::new(DEPLOYMENT_RESOURCE))?;
    if state.drain.is_draining() {
        return Err(ApiError::from(libredev_common::Error::unavailable(
            "Server is draining.",
        )));
    }
    let kind = ProfileKind::from_wire(&raw_kind).ok_or_else(libredev_common::Error::not_found)?;
    let duration = resolve_duration(kind, query.duration_ms.as_deref())?;
    let payload = service
        .collect(kind, duration)
        .await
        .map_err(CollectionError::into_api_error)?;
    Ok(archive_response(kind, payload))
}

/// Resolve the duration window for one kind: absent means the server
/// default (timed) or no window (snapshot); explicit values are bounded
/// before anything is claimed.
fn resolve_duration(kind: ProfileKind, raw: Option<&str>) -> Result<Option<Duration>, ApiError> {
    let Some(raw) = raw else {
        return Ok(kind
            .supports_duration()
            .then(|| Duration::from_millis(DEFAULT_PROFILE_DURATION_MS as u64)));
    };
    if !kind.supports_duration() {
        return Err(ApiError::from(libredev_common::Error::validation(format!(
            "The {} profile is a point-in-time snapshot; duration_ms does not apply.",
            kind.wire_name().unwrap_or("unknown")
        ))));
    }
    let millis: i64 = raw.parse().map_err(|_| {
        ApiError::from(libredev_common::Error::validation(
            "duration_ms must be a whole number of milliseconds.",
        ))
    })?;
    if millis <= 0 {
        return Err(ApiError::from(libredev_common::Error::validation(
            "duration_ms must be greater than zero.",
        )));
    }
    if millis > MAX_PROFILE_DURATION_MS {
        return Err(ApiError::from(libredev_common::Error::validation(format!(
            "duration_ms must not exceed {MAX_PROFILE_DURATION_MS}."
        ))));
    }
    Ok(Some(Duration::from_millis(
        u64::try_from(millis).unwrap_or(u64::MAX),
    )))
}

/// The raw-archive response: backend (or octet-stream) content type, a
/// stable attachment filename, and `no-store` — profile bodies contain
/// symbols and allocation data and must never cache or proxy.
fn archive_response(kind: ProfileKind, payload: ProfilePayload) -> Response {
    let mut headers = HeaderMap::new();
    let content_type = payload
        .content_type
        .as_deref()
        .and_then(|value| HeaderValue::from_str(value).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=\"{}\"",
            profile_archive_filename(kind)
        ))
        .unwrap_or_else(|| HeaderValue::from_static("attachment")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (headers, axum::body::Body::from(payload.bytes)).into_response()
}

/// The debug profile tree with the process-wide service (disabled backend
/// unless a build wired one). Merged into `/api/v1` by
/// [`crate::router::debug_routes`].
#[must_use]
pub fn routes() -> Router<AppState> {
    routes_with(ProfileService::shared())
}

/// The same tree over an explicit service — the seam tests (and a future
/// boot that wires a native backend per state) use.
#[must_use]
pub fn routes_with(service: Arc<ProfileService>) -> Router<AppState> {
    Router::new()
        .route("/debug/profile", get(profile_catalog))
        .route("/debug/profile/{profile}", get(collect_profile))
        .layer(axum::Extension(service))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, Role},
        tokens::TokenHasher,
    };
    use crate::health::UnwiredMesh;
    use crate::router::api_router_with_auth;
    use axum::{
        Router,
        body::Body,
        http::{Method, Request, StatusCode, header},
        response::Response,
    };
    use tower::ServiceExt;

    // ----- pure request validation ------------------------------------------

    #[test]
    fn profile_path_values_are_the_explicit_allowlist() {
        for kind in ProfileKind::ALLOWED {
            assert_eq!(
                ProfileKind::from_wire(kind.wire_name().expect("wire name")),
                Some(kind)
            );
        }
        for rejected in [
            "goroutine",
            "block",
            "mutex",
            "trace",
            "expvar",
            "cmdline",
            "CPU",
            "",
        ] {
            assert_eq!(
                ProfileKind::from_wire(rejected),
                None,
                "{rejected:?} is outside the allowlist"
            );
        }
    }

    fn duration(ms: u64) -> Option<Duration> {
        Some(Duration::from_millis(ms))
    }

    #[test]
    fn timed_profiles_default_to_ten_seconds() {
        assert_eq!(
            resolve_duration(ProfileKind::Cpu, None).expect("default"),
            duration(DEFAULT_PROFILE_DURATION_MS as u64)
        );
        assert_eq!(
            resolve_duration(ProfileKind::Wall, None).expect("default"),
            duration(DEFAULT_PROFILE_DURATION_MS as u64)
        );
    }

    #[test]
    fn snapshots_take_no_window() {
        assert_eq!(
            resolve_duration(ProfileKind::Heap, None).expect("absent is fine"),
            None
        );
        let error = resolve_duration(ProfileKind::Heap, Some("1000"))
            .expect_err("a duration on a snapshot is a client error");
        assert_eq!(error.error.code(), libredev_common::Code::ValidationFailed);
    }

    #[test]
    fn duration_window_accepts_max_and_rejects_overflow_zero_and_garbage() {
        assert_eq!(
            resolve_duration(ProfileKind::Cpu, Some("60000")).expect("max is inclusive"),
            duration(60_000)
        );
        assert_eq!(
            resolve_duration(ProfileKind::Cpu, Some("250")).expect("explicit"),
            duration(250)
        );
        for rejected in ["60001", "3600000", "0", "-5", "abc", "10s", "1.5", ""] {
            let error = resolve_duration(ProfileKind::Cpu, Some(rejected))
                .expect_err("{rejected} must be refused");
            assert_eq!(
                error.error.code(),
                libredev_common::Code::ValidationFailed,
                "{rejected:?} must be a 4xx"
            );
        }
        // The overflow refusal names the ceiling so callers can self-fix.
        let overflow = resolve_duration(ProfileKind::Cpu, Some("60001")).expect_err("overflow");
        assert!(
            overflow.error.message().contains("60000"),
            "message: {}",
            overflow.error.message()
        );
    }

    // ----- single-flight, cancellation, watchdog, and size bounds ------------

    struct EchoSource;

    impl ProfileSource for EchoSource {
        fn is_enabled(&self) -> bool {
            true
        }

        async fn collect(
            &self,
            kind: ProfileKind,
            duration: Option<Duration>,
        ) -> Result<ProfilePayload, String> {
            // Deterministic, kind- and duration-pinned bytes so tests can
            // assert byte-for-byte fidelity end to end.
            let mut bytes = format!(
                "profile:{}:{}",
                kind.wire_name().unwrap_or("?"),
                duration.map_or(0, |d| d.as_millis())
            )
            .into_bytes();
            bytes.extend_from_slice(&[0x00, 0xff, 0x10, 0x7f]);
            Ok(ProfilePayload {
                bytes,
                content_type: Some("application/gzip".to_owned()),
            })
        }
    }

    struct BlockingSource {
        started: std::sync::atomic::AtomicBool,
        gate: tokio::sync::Semaphore,
    }

    impl BlockingSource {
        fn new() -> Self {
            Self {
                started: std::sync::atomic::AtomicBool::new(false),
                gate: tokio::sync::Semaphore::new(0),
            }
        }

        fn release(&self) {
            self.gate.add_permits(8);
        }
    }

    impl ProfileSource for BlockingSource {
        fn is_enabled(&self) -> bool {
            true
        }

        async fn collect(
            &self,
            _kind: ProfileKind,
            _duration: Option<Duration>,
        ) -> Result<ProfilePayload, String> {
            self.started
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let _permit = self.gate.acquire().await.expect("gate closed");
            Ok(ProfilePayload::opaque(b"late".to_vec()))
        }
    }

    struct OversizedSource;

    impl ProfileSource for OversizedSource {
        fn is_enabled(&self) -> bool {
            true
        }

        async fn collect(
            &self,
            _kind: ProfileKind,
            _duration: Option<Duration>,
        ) -> Result<ProfilePayload, String> {
            let over = usize::try_from(MAX_PROFILE_ARCHIVE_BYTES).expect("fits") + 1;
            Ok(ProfilePayload::opaque(vec![0xa5; over]))
        }
    }

    struct WedgedSource;

    impl ProfileSource for WedgedSource {
        fn is_enabled(&self) -> bool {
            true
        }

        async fn collect(
            &self,
            _kind: ProfileKind,
            _duration: Option<Duration>,
        ) -> Result<ProfilePayload, String> {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Ok(ProfilePayload::opaque(Vec::new()))
        }
    }

    fn service_with(source: impl ProfileSource) -> Arc<ProfileService> {
        Arc::new(ProfileService::with_grace(
            Arc::new(source),
            Duration::from_millis(20),
        ))
    }

    #[tokio::test]
    async fn disabled_backends_refuse_everything_before_claiming_the_slot() {
        let service = ProfileService::new(Arc::new(DisabledProfileSource));
        let error = service
            .collect(ProfileKind::Cpu, duration(100))
            .await
            .expect_err("no backend");
        assert_eq!(error, CollectionError::Disabled);
        assert!(!service.is_collecting());
        assert!(!service.catalog().profiler_enabled);
        let api = error.into_api_error();
        assert_eq!(api.error.code(), libredev_common::Code::Unavailable);
    }

    #[tokio::test]
    async fn collections_are_single_flight_until_the_slot_frees() {
        let source = Arc::new(BlockingSource::new());
        let service = Arc::new(ProfileService::with_grace(
            Arc::clone(&source) as Arc<dyn ProfileSource>,
            Duration::from_secs(30),
        ));

        let running = {
            let service = Arc::clone(&service);
            tokio::spawn(async move { service.collect(ProfileKind::Cpu, duration(100)).await })
        };
        while !source.started.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        assert!(service.is_collecting());
        let second = service
            .collect(ProfileKind::Heap, None)
            .await
            .expect_err("the second caller must not queue");
        assert_eq!(second, CollectionError::InProgress);
        let api = second.into_api_error();
        assert_eq!(api.error.code(), libredev_common::Code::Conflict);

        source.release();
        running.await.expect("task").expect("first completes");
        assert!(!service.is_collecting(), "the slot freed on completion");
        let third = service
            .collect(ProfileKind::Cpu, duration(100))
            .await
            .expect("after release the slot is open again");
        assert_eq!(third.bytes, b"late");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_collection_frees_the_slot_and_never_reports_running() {
        let source = Arc::new(BlockingSource::new());
        let service = Arc::new(ProfileService::with_grace(
            Arc::clone(&source) as Arc<dyn ProfileSource>,
            Duration::from_secs(3600),
        ));
        let running = {
            let service = Arc::clone(&service);
            tokio::spawn(async move { service.collect(ProfileKind::Cpu, duration(100)).await })
        };
        while !source.started.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        running.abort();
        let outcome = running.await.expect_err("aborted");
        assert!(
            outcome.is_cancelled(),
            "the collection died from cancellation"
        );
        // The RAII slot guard ran on the cancel drop path.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while service.is_collecting() && deadline.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!service.is_collecting(), "cancel must free the slot");
        source.release();
        service
            .collect(ProfileKind::Cpu, duration(100))
            .await
            .expect("collections resume after a cancellation");
    }

    #[tokio::test(start_paused = true)]
    async fn a_wedged_backend_is_cancelled_by_the_watchdog_and_frees_the_slot() {
        let service = service_with(WedgedSource);
        let error = service
            .collect(ProfileKind::Cpu, duration(50))
            .await
            .expect_err("the watchdog fires at duration + grace (20 ms grace)");
        assert!(matches!(error, CollectionError::Failed(_)));
        assert!(!service.is_collecting());
    }

    #[tokio::test]
    async fn oversized_archives_are_refused_whole_not_truncated() {
        let service = service_with(OversizedSource);
        let error = service
            .collect(ProfileKind::Heap, None)
            .await
            .expect_err("the ceiling is hard");
        let expected = usize::try_from(MAX_PROFILE_ARCHIVE_BYTES).expect("fits") + 1;
        assert_eq!(error, CollectionError::TooLarge { bytes: expected });
        let api = error.into_api_error();
        assert_eq!(
            api.error.code(),
            libredev_common::Code::EntityTooLarge,
            "the refusal is 413 and no bytes are served"
        );
        assert!(!service.is_collecting());
    }

    #[test]
    fn backend_failures_are_sanitized_into_the_envelope() {
        let error =
            CollectionError::Failed("line one\n\tline two\u{0}\nrest".to_owned()).into_api_error();
        let message = error.error.message();
        assert!(message.starts_with("Profile collection failed: "));
        assert!(!message.contains('\n') && !message.contains('\u{0}'));
        assert!(message.contains("line one line two rest"), "{message}");
        let long = CollectionError::Unavailable("x".repeat(500)).into_api_error();
        assert!(
            long.error.message().chars().count() < 240,
            "detail is capped"
        );
    }

    #[test]
    fn archive_responses_are_no_store_attachments_carrying_the_declared_type() {
        let payload = ProfilePayload {
            bytes: vec![0x1f, 0x8b, 0x00, 0xff],
            content_type: Some("application/gzip".to_owned()),
        };
        let response = archive_response(ProfileKind::Cpu, payload.clone()).into_response();
        let headers = response.headers();
        assert_eq!(headers[header::CONTENT_TYPE], "application/gzip");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"libredev-cpu-profile.bin\""
        );
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        // A junk content type falls back to octet-stream instead of a 500.
        let junk = ProfilePayload {
            bytes: Vec::new(),
            content_type: Some("not a media type\r\n".to_owned()),
        };
        let fallback = archive_response(ProfileKind::Heap, junk).into_response();
        assert_eq!(
            fallback.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
    }

    #[test]
    fn catalog_lists_the_allowlist_with_the_shared_limits() {
        let catalog = ProfileService::new(Arc::new(EchoSource)).catalog();
        assert!(catalog.profiler_enabled);
        assert_eq!(catalog.profiles.len(), ProfileKind::ALLOWED.len());
        assert_eq!(catalog.default_duration_ms, DEFAULT_PROFILE_DURATION_MS);
        assert_eq!(catalog.max_duration_ms, MAX_PROFILE_DURATION_MS);
        assert_eq!(catalog.max_archive_bytes, MAX_PROFILE_ARCHIVE_BYTES);
        assert_eq!(catalog.profiles[0].kind, ProfileKind::Cpu);
        assert!(catalog.profiles[0].supports_duration);
        assert!(!catalog.profiles[2].supports_duration);
    }

    // ----- mounted-route behavior (authn, RBAC, wire contract) ---------------

    struct Fixture {
        state: AppState,
        store: Arc<InMemoryAuthStore>,
        auth: AuthService,
        token: String,
        service: Arc<ProfileService>,
    }

    impl Fixture {
        async fn new(source: impl ProfileSource) -> Self {
            let config = libredev_config::Deployment::default();
            let store = Arc::new(InMemoryAuthStore::new());
            let auth = AuthService::with_hashers(
                Arc::clone(&store) as Arc<dyn AuthStore>,
                &config,
                PasswordHasher::new(Argon2Params::test_default()),
                TokenHasher::test_default(),
            );
            let user = store
                .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Owner)
                .await
                .expect("create owner");
            let issued = auth
                .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
                .await
                .expect("issue session");
            let mut state = AppState::new(config);
            state.db = None;
            let state = state.with_mesh(Arc::new(UnwiredMesh));
            Self {
                state,
                store,
                auth,
                token: issued.token,
                service: Arc::new(ProfileService::new(Arc::new(source))),
            }
        }

        async fn member_token(&self) -> String {
            let member = self
                .store
                .create_user(
                    "member@example.com",
                    "member",
                    "not-a-password-hash",
                    Role::Member,
                )
                .await
                .expect("create member");
            self.auth
                .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
                .await
                .expect("issue member session")
                .token
        }

        /// The profile tree over this fixture's fake service, wrapped in
        /// just enough of the real stack (nest + `AuthService` extension)
        /// for the [`Authorizer`] funnel to run. Merging this onto
        /// `api_router_with_auth` would overlap the `debug_routes()`
        /// paths, so the fake-service assertions use the isolated tree.
        fn app(&self) -> Router {
            Router::new()
                .nest(
                    "/api/v1",
                    routes_with(Arc::clone(&self.service))
                        .layer(axum::Extension(self.auth.clone())),
                )
                .with_state(self.state.clone())
        }

        /// The real router tree: `debug_routes()` merged into `/api/v1`
        /// exactly as the server mounts it, driving the process-wide
        /// shared (disabled-backend) service.
        fn mounted_app(&self) -> Router {
            Router::new()
                .nest(
                    "/api/v1",
                    api_router_with_auth(&self.state, self.auth.clone()),
                )
                .with_state(self.state.clone())
        }

        async fn get(&self, uri: &str, token: Option<&str>) -> Response {
            self.request(self.app(), uri, token).await
        }

        async fn request(&self, app: Router, uri: &str, token: Option<&str>) -> Response {
            let mut builder = Request::builder().method(Method::GET).uri(uri);
            if let Some(token) = token {
                builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let request = builder.body(Body::empty()).expect("request");
            app.oneshot(request).await.expect("mounted response")
        }
    }

    const CATALOG_URI: &str = "/api/v1/debug/profile";
    const CPU_URI: &str = "/api/v1/debug/profile/cpu";

    #[tokio::test]
    async fn profile_routes_refuse_anonymous_callers_before_any_profiler_state() {
        let fixture = Fixture::new(DisabledProfileSource).await;
        for uri in [CATALOG_URI, CPU_URI] {
            let response = fixture.get(uri, None).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{uri} must authenticate before touching the collector"
            );
        }
        // The shared service was never claimed by the refused requests.
        assert!(!ProfileService::shared().is_collecting());
    }

    #[tokio::test]
    async fn profile_routes_deny_principals_without_the_deployment_grant() {
        let fixture = Fixture::new(EchoSource).await;
        let member = fixture.member_token().await;

        let response = fixture.get(CATALOG_URI, Some(&member)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let envelope: serde_json::Value = serde_json::from_slice(&body).expect("envelope");
        assert_eq!(envelope["code"], "FORBIDDEN");

        let response = fixture.get(CPU_URI, Some(&member)).await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "collection needs the deployment Update grant"
        );
    }

    #[tokio::test]
    async fn router_debug_routes_mounts_the_profile_tree_on_the_shared_service() {
        // Proves `crate::router::debug_routes()` wiring: the paths exist
        // inside the real `/api/v1` tree, authenticate first, and the
        // default build serves the honest disabled catalog from the
        // process-wide shared service.
        let fixture = Fixture::new(EchoSource).await;
        let app = fixture.mounted_app();

        let anonymous = fixture.request(app.clone(), CATALOG_URI, None).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let anonymous = fixture.request(app, CPU_URI, None).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let response = fixture
            .request(fixture.mounted_app(), CATALOG_URI, Some(&fixture.token))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let catalog: ProfileCatalog = serde_json::from_slice(&body).expect("catalog");
        assert!(!catalog.profiler_enabled, "a stock build ships no backend");
    }

    #[tokio::test]
    async fn mounted_catalog_lists_allowlist_limits_and_backend_state() {
        let fixture = Fixture::new(EchoSource).await;
        let response = fixture.get(CATALOG_URI, Some(&fixture.token)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let catalog: ProfileCatalog = serde_json::from_slice(&body).expect("catalog");
        assert!(catalog.profiler_enabled);
        let kinds: Vec<_> = catalog
            .profiles
            .iter()
            .filter_map(|p| p.kind.wire_name())
            .collect();
        assert_eq!(kinds, ["cpu", "wall", "heap", "alloc"]);
        assert_eq!(catalog.max_duration_ms, MAX_PROFILE_DURATION_MS);
    }

    #[tokio::test]
    async fn mounted_collection_serves_raw_archive_bytes_byte_for_byte() {
        let fixture = Fixture::new(EchoSource).await;
        let response = fixture.get(CPU_URI, Some(&fixture.token)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers[header::CONTENT_TYPE], "application/gzip");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"libredev-cpu-profile.bin\""
        );
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("archive body");
        // The default 10 s window reached the backend, and the declared
        // bytes arrive with no JSON envelope around them (NUL/0xFF kept).
        assert_eq!(bytes.as_ref(), b"profile:cpu:10000\x00\xff\x10\x7f");
    }

    #[tokio::test]
    async fn mounted_duration_query_reaches_the_backend_and_bounds_refuse() {
        let fixture = Fixture::new(EchoSource).await;
        let response = fixture
            .get(
                "/api/v1/debug/profile/wall?duration_ms=2500",
                Some(&fixture.token),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("archive body");
        assert_eq!(bytes.as_ref(), b"profile:wall:2500\x00\xff\x10\x7f");

        // The maximum window is accepted and forwarded verbatim.
        let response = fixture
            .get(
                "/api/v1/debug/profile/cpu?duration_ms=60000",
                Some(&fixture.token),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("archive body");
        assert_eq!(bytes.as_ref(), b"profile:cpu:60000\x00\xff\x10\x7f");

        // Overflow answers the validation envelope before any slot claim.
        let overflow = fixture
            .get(
                "/api/v1/debug/profile/cpu?duration_ms=60001",
                Some(&fixture.token),
            )
            .await;
        assert_eq!(overflow.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(overflow.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let envelope: serde_json::Value = serde_json::from_slice(&body).expect("envelope");
        assert_eq!(envelope["code"], "VALIDATION_FAILED");
        assert!(
            !fixture.service.is_collecting(),
            "refusals never claim the slot"
        );
    }

    #[tokio::test]
    async fn mounted_unknown_profiles_answer_not_found_and_snapshots_reject_windows() {
        let fixture = Fixture::new(EchoSource).await;
        for rejected in ["goroutine", "expvar", "cmdline", "trace"] {
            let response = fixture
                .get(
                    &format!("/api/v1/debug/profile/{rejected}"),
                    Some(&fixture.token),
                )
                .await;
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "{rejected} is outside the allowlist"
            );
        }
        let response = fixture
            .get(
                "/api/v1/debug/profile/heap?duration_ms=5000",
                Some(&fixture.token),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn mounted_disabled_backend_answers_service_unavailable() {
        // An operator session against a build with no backend: the honest
        // refusal is 503 with the stable envelope, never a phantom 200.
        let fixture = Fixture::new(DisabledProfileSource).await;
        let response = fixture.get(CPU_URI, Some(&fixture.token)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let envelope: serde_json::Value = serde_json::from_slice(&body).expect("envelope");
        assert_eq!(envelope["code"], "UNAVAILABLE");
        assert!(
            !fixture.service.is_collecting(),
            "the refusal never claimed the slot"
        );

        let catalog = fixture.get(CATALOG_URI, Some(&fixture.token)).await;
        assert_eq!(catalog.status(), StatusCode::OK);
        let body = axum::body::to_bytes(catalog.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let catalog: ProfileCatalog = serde_json::from_slice(&body).expect("catalog");
        assert!(
            !catalog.profiler_enabled,
            "the catalog says what the collect already proved"
        );
    }
}
