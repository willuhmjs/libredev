//! [`sqlx::PgPool`] bootstrap and the database healthcheck.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool, Row};

use crate::aws_iam::{
    ConnectionCredentials, CredentialConnector, CredentialError, PostgresAuthMode, RdsToken,
    REDACTED,
};

#[derive(Debug, thiserror::Error)]
pub enum PoolError {
    #[error("LIBREDEV_PG_CONNECTION_URL must be set")]
    MissingUrl,

    #[error(
        "AWS IAM RDS authentication requires the refreshing connector; \
         the stock SQLx pool cannot refresh a token per reconnect"
    )]
    AwsIamRdsRequiresConnector,

    #[error(
        "`connect_refreshing` drives the AWS IAM RDS refresh path; password mode keeps \
         its existing `connect` path (the URL credentials are the password behavior)"
    )]
    RefreshingAdapterAwsOnly,

    #[error("database connection deadline of {0:?} elapsed")]
    ConnectTimeout(Duration),

    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error(transparent)]
    Connector(#[from] ConnectorError),

    #[error(
        "postgres.max_idle_conns ({max_idle}) exceeds postgres.max_open_conns \
         ({max_connections}): the idle bound must not exceed the maximum number \
         of open connections"
    )]
    InvalidIdleBound { max_idle: u32, max_connections: u32 },
}

/// Runtime task handle retained by a managed pool.
///
/// This is SQLx's runtime-neutral handle. The shutdown implementation polls
/// the Tokio inner handle directly so task panic/cancellation is reported as a
/// value instead of being turned into a panic by SQLx's convenience `Future`
/// implementation. This crate selects SQLx's `runtime-tokio` feature.
pub(crate) type TaskHandle = sqlx::__rt::JoinHandle<()>;

/// The result of explicitly closing the SQLx pool itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolCloseStatus {
    /// The `Pool::close` future completed within the shutdown budget.
    ///
    /// This covers SQLx's idle connections and checked-out *pool* connections;
    /// it does not include direct connections, LISTEN supervisors, or other
    /// independently owned background work.
    Completed,
    /// The close future had not completed when the shutdown budget expired.
    /// The pool was nevertheless marked closed synchronously, so new pool
    /// acquisitions are refused; graceful drainage is not confirmed.
    TimedOut,
}

/// Terminal state observed while joining one owned background task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedTaskStatus {
    /// The task returned normally.
    Joined,
    /// The task panicked. The join error is classified without re-panicking in
    /// the shutdown caller.
    Panicked,
    /// The task was cancelled. `abort_requested` records whether this shutdown
    /// requested the abort; cancellation can also originate elsewhere.
    Cancelled,
    /// No terminal join result was observed before the shutdown budget expired.
    JoinTimedOut,
    /// SQLx returned a handle for a runtime other than the Tokio runtime selected
    /// by this crate. The generic SQLx await is deliberately not used because it
    /// can panic on join failure.
    UnsupportedRuntime,
}

/// Shutdown evidence for one task owned by a [`ManagedPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedTaskShutdown {
    pub status: ManagedTaskStatus,
    /// Whether this shutdown called `abort` while the task had no observed
    /// terminal result. Abort is a forced fallback, not the normal stop path.
    pub abort_requested: bool,
}

/// Complete, scoped outcome of [`ManagedPool::shutdown`].
///
/// This report describes only the SQLx pool close and the idle-reaper/AWS
/// rotation tasks retained by the owner. It is not evidence that arbitrary
/// queries, direct connections, LISTEN consumers, or application supervisors
/// were cancelled or drained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "inspect the scoped close/join outcome before claiming shutdown"]
pub struct ManagedPoolShutdown {
    pub pool_close: PoolCloseStatus,
    pub idle_reaper: Option<ManagedTaskShutdown>,
    pub token_rotation: Option<ManagedTaskShutdown>,
    /// Whether the single caller-supplied budget expired during the normal
    /// close/join wait, even if a final non-blocking poll subsequently observed
    /// a terminal task result.
    pub deadline_exceeded: bool,
}

impl ManagedPoolShutdown {
    /// Whether close completed and every spawned owned task joined normally,
    /// without a deadline, abort, panic, cancellation, or unsupported runtime.
    ///
    /// This is deliberately named `is_clean`, not `is_drained`: application
    /// owners outside this primitive remain the composition root's responsibility.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        fn task_clean(task: &Option<ManagedTaskShutdown>) -> bool {
            task.as_ref().is_none_or(|task| {
                task.status == ManagedTaskStatus::Joined && !task.abort_requested
            })
        }

        !self.deadline_exceeded
            && self.pool_close == PoolCloseStatus::Completed
            && task_clean(&self.idle_reaper)
            && task_clean(&self.token_rotation)
    }

    /// Whether the forced fallback requested abort for either owned task.
    #[must_use]
    pub fn forced_abort_requested(&self) -> bool {
        self.idle_reaper
            .iter()
            .chain(self.token_rotation.iter())
            .any(|task| task.abort_requested)
    }

    /// Whether any part of the bounded shutdown timed out.
    #[must_use]
    pub fn timed_out(&self) -> bool {
        self.deadline_exceeded
            || self.pool_close == PoolCloseStatus::TimedOut
            || self
                .idle_reaper
                .iter()
                .chain(self.token_rotation.iter())
                .any(|task| task.status == ManagedTaskStatus::JoinTimedOut)
    }
}

/// A pool plus every background task spawned by its managed constructor.
///
/// The owner is intentionally not cloned and has no closing `Drop`
/// implementation. Use [`Self::pool`] to clone the SQLx handle for application
/// state while retaining this owner at the composition root, then consume the
/// owner with [`Self::shutdown`] during explicit shutdown.
#[must_use = "retain this owner and call shutdown explicitly; dropping it detaches tasks without closing"]
pub struct ManagedPool {
    pool: PgPool,
    idle_reaper: Option<TaskHandle>,
    token_rotation: Option<TaskHandle>,
}

impl ManagedPool {
    /// Access the SQLx pool without giving up ownership of the task handles.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Explicitly close the pool and stop/join its owned background tasks within
    /// one caller-supplied remaining budget.
    ///
    /// Calling `Pool::close` marks the pool closed and wakes `close_event`
    /// listeners synchronously, before the first await. The close future, idle
    /// reaper join, and AWS token-rotation join are then polled concurrently
    /// under `remaining`. Thus the normal reaper/rotation stop is the pool close
    /// event, not abort. A completing close waits for SQLx's idle and
    /// checked-out pool connections; it does not cancel queries running on them.
    ///
    /// If the budget expires, unfinished owned tasks are aborted as a forced
    /// fallback and receive one non-blocking final join poll. The returned
    /// report distinguishes a confirmed terminal result from `JoinTimedOut`;
    /// no unbounded post-deadline await is hidden here. Task panic and
    /// cancellation are data in the report rather than panics in the caller.
    ///
    /// This does **not** drain or cancel direct connections, arbitrary queries,
    /// LISTEN consumers, or other server/CLI background owners. Those must be
    /// stopped by their own composition root before relying on pool close.
    pub async fn shutdown(self, remaining: Duration) -> ManagedPoolShutdown {
        let Self {
            pool,
            idle_reaper,
            token_rotation,
        } = self;
        let mut idle_reaper = OwnedTask::new(idle_reaper);
        let mut token_rotation = OwnedTask::new(token_rotation);

        // SQLx marks the pool closed when close() is called, before its returned
        // future is polled. Keeping that future here lets us poll graceful drain
        // concurrently with both task joins under the same budget.
        let mut close = Box::pin(pool.close());
        let mut pool_close = None;
        let deadline_exceeded = sqlx::__rt::timeout(
            remaining,
            std::future::poll_fn(|context| {
                let mut pending = false;
                if pool_close.is_none() {
                    match Future::poll(close.as_mut(), context) {
                        Poll::Ready(()) => {
                            pool_close = Some(PoolCloseStatus::Completed);
                        }
                        Poll::Pending => pending = true,
                    }
                }
                pending |= idle_reaper.poll(context);
                pending |= token_rotation.poll(context);
                if pending {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            }),
        )
        .await
        .is_err();

        if deadline_exceeded {
            idle_reaper.abort();
            token_rotation.abort();

            // The normal wait consumed the budget. Do not start another timed
            // wait: one synchronous poll records results that are already ready
            // (including abort completion), while anything still pending is
            // reported honestly as timed out below.
            let waker = std::task::Waker::from(std::sync::Arc::new(NoopWake));
            let mut context = Context::from_waker(&waker);
            if pool_close.is_none()
                && let Poll::Ready(()) = Future::poll(close.as_mut(), &mut context)
            {
                pool_close = Some(PoolCloseStatus::Completed);
            }
            let _ = idle_reaper.poll(&mut context);
            let _ = token_rotation.poll(&mut context);
        }

        ManagedPoolShutdown {
            pool_close: pool_close.unwrap_or(PoolCloseStatus::TimedOut),
            idle_reaper: idle_reaper.finish(),
            token_rotation: token_rotation.finish(),
            deadline_exceeded,
        }
    }

    /// Return the bare pool for an unmanaged constructor. Dropping SQLx task
    /// handles detaches rather than aborts them, and this never closes the pool;
    /// this preserves the existing unmanaged API's behavior.
    fn into_unmanaged(self) -> PgPool {
        let Self {
            pool,
            idle_reaper,
            token_rotation,
        } = self;
        drop(idle_reaper);
        drop(token_rotation);
        pool
    }
}

impl fmt::Debug for ManagedPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedPool")
            .field("is_closed", &self.pool.is_closed())
            .field("idle_reaper_retained", &self.idle_reaper.is_some())
            .field("token_rotation_retained", &self.token_rotation.is_some())
            .finish_non_exhaustive()
    }
}

/// Mutable join state kept outside the timeout future so partial results survive
/// deadline expiry and forced abort.
struct OwnedTask {
    handle: Option<TaskHandle>,
    outcome: Option<ManagedTaskShutdown>,
    spawned: bool,
    abort_requested: bool,
}

impl OwnedTask {
    fn new(handle: Option<TaskHandle>) -> Self {
        Self {
            spawned: handle.is_some(),
            handle,
            outcome: None,
            abort_requested: false,
        }
    }

    /// Poll once, returning `true` only while this spawned task is still pending.
    fn poll(&mut self, context: &mut Context<'_>) -> bool {
        if !self.spawned || self.outcome.is_some() {
            return false;
        }
        let result = {
            let handle = self
                .handle
                .as_mut()
                .expect("a spawned task retains its handle until a terminal join result");
            poll_task_handle(handle, context)
        };
        match result {
            Poll::Pending => true,
            Poll::Ready(status) => {
                self.handle = None;
                self.outcome = Some(ManagedTaskShutdown {
                    status,
                    abort_requested: self.abort_requested,
                });
                false
            }
        }
    }

    fn abort(&mut self) {
        if self.spawned && self.outcome.is_none()
            && let Some(handle) = self.handle.as_ref()
        {
            self.abort_requested |= abort_task_handle(handle);
        }
    }

    fn finish(self) -> Option<ManagedTaskShutdown> {
        if !self.spawned {
            return None;
        }
        Some(self.outcome.unwrap_or(ManagedTaskShutdown {
            status: ManagedTaskStatus::JoinTimedOut,
            abort_requested: self.abort_requested,
        }))
    }
}

fn poll_task_handle(
    handle: &mut TaskHandle,
    context: &mut Context<'_>,
) -> Poll<ManagedTaskStatus> {
    match handle {
        sqlx::__rt::JoinHandle::Tokio(handle) => match Future::poll(Pin::new(handle), context) {
            Poll::Ready(Ok(())) => Poll::Ready(ManagedTaskStatus::Joined),
            Poll::Ready(Err(error)) if error.is_cancelled() => {
                Poll::Ready(ManagedTaskStatus::Cancelled)
            }
            Poll::Ready(Err(_)) => Poll::Ready(ManagedTaskStatus::Panicked),
            Poll::Pending => Poll::Pending,
        },
        _ => Poll::Ready(ManagedTaskStatus::UnsupportedRuntime),
    }
}

fn abort_task_handle(handle: &TaskHandle) -> bool {
    match handle {
        sqlx::__rt::JoinHandle::Tokio(handle) => {
            handle.abort();
            true
        }
        _ => false,
    }
}

struct NoopWake;

impl std::task::Wake for NoopWake {
    fn wake(self: std::sync::Arc<Self>) {}
}

/// Retry limits for the initial connection and connectivity probe.
#[derive(Debug, Clone)]
pub struct PoolRetryConfig {
    /// Total connection attempts, including the first attempt. Values below
    /// one are treated as one.
    pub max_attempts: u32,
    /// Delay before the first retry.
    pub initial_backoff: Duration,
    /// Upper bound for every retry delay.
    pub max_backoff: Duration,
    /// Total time budget for all attempts, probes, and retry delays.
    pub max_duration: Duration,
}

impl Default for PoolRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
            max_duration: Duration::from_secs(10),
        }
    }
}

/// Tunables for the shared application pool. Defaults suit a single server
/// replica; the CLI surfaces the hot ones as flags/env.
#[derive(Clone)]
pub struct PoolConfig {
    /// `postgres://` (or `postgresql://`) connection URL.
    pub url: String,
    /// Authentication mode. The default is password-compatible; AWS IAM RDS
    /// requires the separate refreshing connector described below.
    pub auth_mode: PostgresAuthMode,
    pub max_connections: u32,
    pub min_connections: u32,
    /// Maximum pooled idle connections (`postgres.max_idle_conns`).
    /// `None` (the default) preserves the pre-lane surface: SQLx's
    /// `PoolOptions` has no maximum-idle setting (verified against sqlx
    /// 0.9.1), so a `Some(bound)` is enforced by the bounded reaper in
    /// [`crate::idle_reaper`], not by an option on the SQLx pool.
    pub max_idle_connections: Option<u32>,
    /// How often the idle reaper samples the pool and closes excess idle
    /// connections. Only consulted when `max_idle_connections` is `Some`.
    pub idle_reap_interval: Duration,
    /// How long a checkout waits for a free connection before failing.
    pub acquire_timeout: Duration,
    pub idle_timeout: Duration,
    /// Connections are recycled after this age (bounds stale server params
    /// after a failover).
    pub max_lifetime: Duration,
    pub retry: PoolRetryConfig,
}

impl fmt::Debug for PoolConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PoolConfig")
            // The URL is credential-bearing in password mode and must never
            // become a diagnostic channel for an RDS token either.
            .field("url", &REDACTED)
            .field("auth_mode", &self.auth_mode)
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("max_idle_connections", &self.max_idle_connections)
            .field("idle_reap_interval", &self.idle_reap_interval)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime", &self.max_lifetime)
            .field("retry", &self.retry)
            .finish()
    }
}

impl PoolConfig {
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            auth_mode: PostgresAuthMode::Password,
            max_connections: 10,
            min_connections: 1,
            max_idle_connections: None,
            idle_reap_interval: Duration::from_secs(15),
            acquire_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            max_lifetime: Duration::from_mins(30),
            retry: PoolRetryConfig::default(),
        }
    }

    /// Rejects AWS IAM RDS mode in the stock SQLx constructor: its single
    /// stored `PgConnectOptions` cannot refresh a token for each reconnect.
    /// Use [`RefreshingConnectionConnector`] with a SQLx factory instead.
    ///
    /// Also rejects an idle bound that cannot be honored: the idle ceiling
    /// must never exceed the open ceiling. Checked by [`connect`] before any
    /// network attempt and by server boot so an inverted deployment pair
    /// (`postgres.max_idle_conns` > `postgres.max_open_conns`) refuses the
    /// boot instead of silently degrading.
    pub fn validate(&self) -> Result<(), PoolError> {
        if self.auth_mode == PostgresAuthMode::AwsIamRds {
            // SQLx 0.9 stores one PgConnectOptions (and its password) in the
            // pool. Refuse this path rather than authenticating every
            // reconnect with one stale token or silently using the URL password.
            return Err(PoolError::AwsIamRdsRequiresConnector);
        }
        self.validate_bounds()
    }

    /// Validate pool bounds independently of the authentication-mode constructor.
    ///
    /// The refreshing SQLx adapter uses this method so it can retain the idle
    /// bound checks without calling the stock AWS-mode refusal in `validate`.
    pub fn validate_bounds(&self) -> Result<(), PoolError> {
        if let Some(max_idle) = self.max_idle_connections {
            if max_idle > self.max_connections {
                return Err(PoolError::InvalidIdleBound {
                    max_idle,
                    max_connections: self.max_connections,
                });
            }
        }
        Ok(())
    }

    /// The `min_connections` floor actually handed to SQLx. Clamped to the
    /// idle bound when one is set: an unclamped floor above the bound would
    /// make SQLx's maintenance task reconnect exactly what the idle reaper
    /// closes, spinning on churn forever. This clamp is a consistency guard,
    /// not a substitute for the bound — the bound itself is enforced by the
    /// reaper.
    #[must_use]
    pub fn effective_min_connections(&self) -> u32 {
        match self.max_idle_connections {
            Some(max_idle) => self.min_connections.min(max_idle),
            None => self.min_connections,
        }
    }
}

/// Result future returned by a [`ConnectionFactory`].
pub type ConnectorFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ConnectorError>> + Send + 'a>>;

/// Secret-safe failure from a connection factory or credential refresh.
///
/// Factory errors are intentionally opaque about credentials. A factory must
/// not format a token into an error; callers can diagnose the safe category
/// without risking a credential disclosure through `Display` or `Debug`.
/// The `Sqlx` variant carries the driver error so pool callers keep the
/// existing retry classification (`is_retryable`) when a factory connects
/// through SQLx; driver errors carry server text, never connector credentials.
#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    #[error(transparent)]
    Credentials(#[from] CredentialError),
    #[error("PostgreSQL connection factory failed")]
    ConnectionFailed,
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

/// Connection-creation seam used by [`RefreshingConnectionConnector`].
///
/// Implement this for the SQLx integration lane. Each invocation receives a
/// new [`ConnectionCredentials`] value; an AWS factory must use its token for
/// that attempt and must never place it in a URL. Password factories can ignore
/// the absence of a token and retain their existing URL behavior.
pub trait ConnectionFactory: Send + Sync + 'static {
    type Connection: Send + 'static;

    fn connect<'a>(
        &'a self,
        credentials: ConnectionCredentials,
    ) -> ConnectorFuture<'a, Self::Connection>;
}

/// A connector that refreshes credentials at every connection lifecycle edge.
///
/// This is the pool/connector seam, independent of a particular SQLx pool
/// type. `connect` and `reconnect` always request fresh AWS credentials;
/// `refresh_if_needed` requests a replacement when the current token enters
/// its refresh window. No token is cached here.
pub struct RefreshingConnectionConnector<F> {
    credentials: CredentialConnector,
    factory: F,
}

impl<F> RefreshingConnectionConnector<F>
where
    F: ConnectionFactory,
{
    #[must_use]
    pub fn new(credentials: CredentialConnector, factory: F) -> Self {
        Self { credentials, factory }
    }

    #[must_use]
    pub fn credential_connector(&self) -> &CredentialConnector {
        &self.credentials
    }

    /// Open a new connection with freshly selected credentials.
    pub async fn connect(&self) -> Result<F::Connection, ConnectorError> {
        self.connect_at(SystemTime::now()).await
    }

    /// Deterministic form of [`Self::connect`].
    pub async fn connect_at(&self, now: SystemTime) -> Result<F::Connection, ConnectorError> {
        let credentials = self.credentials.for_new_connection_at(now).await?;
        self.factory.connect(credentials).await
    }

    /// Reconnect with fresh credentials, never the preceding connection's
    /// token.
    pub async fn reconnect(&self) -> Result<F::Connection, ConnectorError> {
        self.reconnect_at(SystemTime::now()).await
    }

    /// Deterministic form of [`Self::reconnect`].
    pub async fn reconnect_at(&self, now: SystemTime) -> Result<F::Connection, ConnectorError> {
        let credentials = self.credentials.for_reconnect_at(now).await?;
        self.factory.connect(credentials).await
    }

    /// Deterministic form of [`Self::connect`] that also hands back the
    /// credentials used.
    ///
    /// A pool adapter cannot learn the token expiry through [`Self::connect`]
    /// (the credentials move into the factory), but it needs the expiry to
    /// clamp connection lifetimes and to time option rotation. The returned
    /// credentials keep the secret-safe `Debug`/`Display` of
    /// [`ConnectionCredentials`].
    pub async fn connect_with_credentials_at(
        &self,
        now: SystemTime,
    ) -> Result<(F::Connection, ConnectionCredentials), ConnectorError> {
        let credentials = self.credentials.for_new_connection_at(now).await?;
        let connection = self.factory.connect(credentials.clone()).await?;
        Ok((connection, credentials))
    }

    #[must_use]
    pub fn factory(&self) -> &F {
        &self.factory
    }

    /// Replace a connection when its token is expired or entering the refresh
    /// window. `Ok(None)` means no replacement is needed.
    pub async fn refresh_if_needed(
        &self,
        current: &RdsToken,
        now: SystemTime,
    ) -> Result<Option<F::Connection>, ConnectorError> {
        let Some(credentials) = self
            .credentials
            .refresh_if_needed_at(current, now)
            .await?
        else {
            return Ok(None);
        };
        self.factory.connect(credentials).await.map(Some)
    }
}

impl<F> fmt::Debug for RefreshingConnectionConnector<F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefreshingConnectionConnector")
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

/// The SQLx connection factory for [`connect_refreshing`].
///
/// Every connect attempt builds a fresh clone of the base [`PgConnectOptions`].
/// An AWS IAM token becomes the password of *that attempt's options only* —
/// it never enters the URL, an error, a log, or this type's `Debug` (the base
/// options are credential-free by construction in AWS mode; configuration
/// validation refuses a URL password alongside `awsiamrds`). A password
/// credential (no token) keeps the base options untouched, so the existing
/// URL behavior is preserved.
#[derive(Debug, Clone)]
pub struct SqlxPgConnectionFactory {
    base: PgConnectOptions,
}

impl SqlxPgConnectionFactory {
    /// Wrap base options (parsed from a credential-free URL in AWS mode).
    #[must_use]
    pub const fn new(base: PgConnectOptions) -> Self {
        Self { base }
    }

    /// Parse the base options from a connection URL.
    ///
    /// # Errors
    ///
    /// Returns [`PoolError::Sqlx`] with the SQLx configuration error (which
    /// never echoes URL secrets) when the URL is not a PostgreSQL URL.
    pub fn from_url(url: &str) -> Result<Self, PoolError> {
        Ok(Self::new(url.parse::<PgConnectOptions>()?))
    }

    /// Build the options for one connection attempt.
    ///
    /// This is the only place a token leaves [`RdsToken`]: the returned
    /// options are consumed by a single [`PgConnection::connect_with`] call
    /// and the pool's rotation task may hand an equivalent value to
    /// [`sqlx::Pool::set_connect_options`]. Never log the result and never
    /// format it into an error.
    #[must_use]
    pub fn options_for(&self, credentials: &ConnectionCredentials) -> PgConnectOptions {
        match credentials.aws_iam_token() {
            Some(token) => self.base.clone().password(token.expose_secret()),
            None => self.base.clone(),
        }
    }
}

impl ConnectionFactory for SqlxPgConnectionFactory {
    type Connection = PgConnection;

    fn connect<'a>(
        &'a self,
        credentials: ConnectionCredentials,
    ) -> ConnectorFuture<'a, Self::Connection> {
        Box::pin(async move {
            let options = self.options_for(&credentials);
            PgConnection::connect_with(&options)
                .await
                .map_err(ConnectorError::Sqlx)
        })
    }
}

/// Shortest pause between rotation attempts. When the signer fails, the task
/// keeps retrying on this cadence instead of busy-looping, and never drops to
/// the URL password (there is none in AWS mode).
const ROTATION_MIN_TICK: Duration = Duration::from_secs(1);

/// Bootstrap the shared pool for the AWS IAM RDS mode through the refreshing
/// connector.
///
/// The stock [`connect`] intentionally refuses this mode: SQLx stores one
/// `PgConnectOptions` per pool, so a single stored token would authenticate
/// every later reconnect with a stale credential. This adapter uses the
/// dynamic connect-options seam instead and keeps the connector in charge of
/// the credential lifecycle:
///
/// 1. The initial probe goes through
///    [`RefreshingConnectionConnector::connect_with_credentials_at`] under
///    the same retry policy as [`connect`], so the probe authenticates with a
///    freshly generated token.
/// 2. The pool is built with that probe token's options, and a background
///    rotation task replaces the pool's stored options via
///    [`sqlx::Pool::set_connect_options`] every time the current token enters
///    its refresh window. Every subsequent physical connection — lazy opens,
///    minimum-connection maintenance, post-lifetime reconnects — therefore
///    authenticates with a token outside its refresh window; no single
///    options value is reused across reconnects.
/// 3. `max_lifetime` is clamped inside the probe token's usable window (see
///    [`clamped_max_lifetime`]), so connections retire while rotation is
///    still active.
///
/// Bounds are validated with [`PoolConfig::validate_bounds`] — never the
/// stock `validate`, which intentionally refuses AWS mode — and the
/// idle-bound reaper is spawned exactly as in [`connect`].
///
/// This unmanaged form returns only the bare pool and detaches the background
/// handles. Use [`connect_refreshing_managed`] when the composition root needs
/// to retain and explicitly join them.
///
/// # Errors
///
/// [`PoolError::RefreshingAdapterAwsOnly`] for a password-mode connector
/// (password mode keeps the [`connect`] path); [`PoolError::InvalidIdleBound`]
/// before any I/O; connector/signer failures as
/// [`PoolError::Connector`]; probe and URL failures like [`connect`].
pub async fn connect_refreshing(
    config: PoolConfig,
    connector: CredentialConnector,
) -> Result<PgPool, PoolError> {
    connect_refreshing_managed(config, connector)
        .await
        .map(ManagedPool::into_unmanaged)
}

/// Managed form of [`connect_refreshing`]. In addition to the pool, the returned
/// owner retains the idle-reaper and AWS token-rotation join handles for an
/// explicit bounded [`ManagedPool::shutdown`].
///
/// Validation, probing, retry, credential handling, and pool options are exactly
/// the same as the unmanaged constructor.
pub async fn connect_refreshing_managed(
    config: PoolConfig,
    connector: CredentialConnector,
) -> Result<ManagedPool, PoolError> {
    if connector.mode() != PostgresAuthMode::AwsIamRds {
        return Err(PoolError::RefreshingAdapterAwsOnly);
    }
    connector
        .validate()
        .map_err(|error| PoolError::Connector(error.into()))?;
    config.validate_bounds()?;
    let factory = SqlxPgConnectionFactory::from_url(&config.url)?;
    let refreshing = RefreshingConnectionConnector::new(connector, factory);
    connect_refreshing_with_retry(&config, &refreshing).await
}

async fn connect_refreshing_with_retry(
    config: &PoolConfig,
    refreshing: &RefreshingConnectionConnector<SqlxPgConnectionFactory>,
) -> Result<ManagedPool, PoolError> {
    let max_attempts = config.retry.max_attempts.max(1);
    let max_backoff = config.retry.max_backoff;
    let max_duration = config.retry.max_duration;
    let mut backoff = config.retry.initial_backoff.min(max_backoff);
    let started = Instant::now();

    for attempt in 1..=max_attempts {
        let remaining = max_duration.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(PoolError::ConnectTimeout(max_duration));
        }

        let probe = async {
            let (mut connection, credentials) =
                refreshing.connect_with_credentials_at(SystemTime::now()).await?;
            sqlx::query("SELECT 1").execute(&mut connection).await?;
            connection.close().await?;
            Ok::<_, ConnectorError>(credentials)
        };

        match sqlx::__rt::timeout(remaining, probe).await {
            Ok(Ok(credentials)) => {
                let options = refreshing.factory().options_for(&credentials);
                let refresh_before = connector_refresh_before(refreshing.credential_connector());
                let max_lifetime = credentials
                    .aws_iam_token()
                    .map_or(config.max_lifetime, |token| {
                        clamped_max_lifetime(config.max_lifetime, token, refresh_before, SystemTime::now())
                    });
                let pool = PgPoolOptions::new()
                    .max_connections(config.max_connections)
                    .min_connections(config.effective_min_connections())
                    .acquire_timeout(config.acquire_timeout)
                    .idle_timeout(config.idle_timeout)
                    .max_lifetime(max_lifetime)
                    .test_before_acquire(true)
                    .connect_lazy_with(options);
                let idle_reaper = config.max_idle_connections.map(|max_idle| {
                    crate::idle_reaper::spawn(
                        pool.clone(),
                        max_idle,
                        config.idle_reap_interval,
                    )
                });
                let token_rotation = credentials.aws_iam_token().map(|token| {
                    spawn_token_rotation(
                        pool.clone(),
                        refreshing.credential_connector().clone(),
                        refreshing.factory().clone(),
                        token.clone(),
                    )
                });
                return Ok(ManagedPool {
                    pool,
                    idle_reaper,
                    token_rotation,
                });
            }
            Ok(Err(ConnectorError::Sqlx(err))) if is_retryable(&err) && attempt != max_attempts => {
                let remaining = max_duration.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(PoolError::ConnectTimeout(max_duration));
                }
                tracing::warn!(
                    attempt,
                    max_attempts,
                    backoff_ms = backoff.as_millis(),
                    %err,
                    "database bootstrap (awsiamrds) failed; retrying"
                );
                if backoff >= remaining {
                    sqlx::__rt::sleep(remaining).await;
                    return Err(PoolError::ConnectTimeout(max_duration));
                }
                sqlx::__rt::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
            // Driver failures that exhausted attempts or are permanently
            // classified surface as the stock SQLx error shape.
            Ok(Err(ConnectorError::Sqlx(err))) => return Err(PoolError::Sqlx(err)),
            // Credential and signer failures are configuration/authentication
            // errors: same as the stock path, they return immediately
            // instead of burning retry budget, and `ConnectorError`'s
            // `Display` is operator-safe (never a token).
            Ok(Err(err)) => return Err(PoolError::Connector(err)),
            Err(_) => return Err(PoolError::ConnectTimeout(max_duration)),
        }
    }

    unreachable!("the final attempt either succeeds or returns an error")
}

/// The connector's refresh window, read through the credential-free support
/// projection (the only public accessor for it).
fn connector_refresh_before(connector: &CredentialConnector) -> Duration {
    Duration::from_secs(connector.support_bundle_metadata().refresh_before_seconds)
}

/// Pool `max_lifetime` clamped inside the token's usable window.
///
/// A connection authenticates once, at connect; the danger is the pool
/// opening connections from option sets that are about to rotate. Clamping
/// the connection lifetime so it always ends before the current token enters
/// its refresh window guarantees the rotation task replaces the stored
/// options while its managed connections are still alive. The one-second
/// floor keeps SQLx from rejecting a zero lifetime on a token that is already
/// about to expire; the rotation task replaces it on the next tick.
fn clamped_max_lifetime(
    configured: Duration,
    token: &RdsToken,
    refresh_before: Duration,
    now: SystemTime,
) -> Duration {
    let usable = token
        .expires_at()
        .duration_since(now)
        .unwrap_or(Duration::ZERO)
        .saturating_sub(refresh_before)
        .max(Duration::from_secs(1));
    configured.min(usable)
}

/// How long the rotation task sleeps before re-checking `token`.
fn rotation_wait(token: &RdsToken, refresh_before: Duration, now: SystemTime) -> Duration {
    token
        .expires_at()
        .checked_sub(refresh_before)
        .and_then(|deadline| deadline.duration_since(now).ok())
        .unwrap_or(Duration::ZERO)
        .max(ROTATION_MIN_TICK)
}

/// Replace the pool's stored connect options before the current token enters
/// its refresh window (see [`connect_refreshing`]).
///
/// The task exits when the pool closes, driven by the same `close_event` seam
/// the idle reaper uses. Its handle is retained by [`ManagedPool`] and joined
/// during managed shutdown; the unmanaged constructor detaches it as before.
/// Signer failures keep the previous options (they are still inside the window
/// if the wake was early) and retry on the rotation tick; `ConnectorError`'s
/// `Display` carries no credentials.
fn spawn_token_rotation(
    pool: PgPool,
    credentials: CredentialConnector,
    factory: SqlxPgConnectionFactory,
    current: RdsToken,
) -> TaskHandle {
    sqlx::__rt::spawn(async move {
        let refresh_before = connector_refresh_before(&credentials);
        let mut current = current;
        loop {
            let wait = rotation_wait(&current, refresh_before, SystemTime::now());
            if sqlx::__rt::timeout(wait, pool.close_event()).await.is_ok() {
                break;
            }
            match credentials
                .refresh_if_needed_at(&current, SystemTime::now())
                .await
            {
                Ok(Some(next)) => {
                    let Some(token) = next.aws_iam_token().cloned() else {
                        continue;
                    };
                    pool.set_connect_options(factory.options_for(&next));
                    current = token;
                    tracing::debug!("rotated database pool connect options to a fresh IAM token");
                }
                Ok(None) => {
                    // Clock skew or a deadline that rounded early: retry on
                    // the rotation tick instead of busy-looping.
                    sqlx::__rt::sleep(ROTATION_MIN_TICK).await;
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "RDS IAM token rotation failed; keeping the previous connect options"
                    );
                    sqlx::__rt::sleep(ROTATION_MIN_TICK).await;
                }
            }
        }
    })
}

/// Connects using `LIBREDEV_PG_CONNECTION_URL` and the default pool settings.
pub async fn bootstrap_pool() -> Result<PgPool, PoolError> {
    let url = std::env::var("LIBREDEV_PG_CONNECTION_URL").map_err(|_| PoolError::MissingUrl)?;
    connect(PoolConfig::new(url)).await
}

/// Probes connectivity with a direct connection before constructing a lazy
/// pool. One deadline covers every direct attempt, probe, and retry delay;
/// configuration, authentication, and authorization errors return immediately.
///
/// AWS IAM RDS mode is rejected by [`PoolConfig::validate`] in this stock
/// SQLx constructor. Use [`RefreshingConnectionConnector`] with a SQLx
/// connection factory for that mode; falling back to the URL password here
/// would violate the selected authentication mode.
///
/// The idle bound (`max_idle_connections`) fails fast through
/// [`PoolConfig::validate`] before any socket is opened. SQLx has no
/// maximum-idle option, so a configured bound is carried into the bounded
/// idle reaper spawned on the finished pool.
///
/// This unmanaged form returns only the bare pool and detaches the reaper
/// handle. Use [`connect_managed`] for explicit bounded close and task join.
pub async fn connect(config: PoolConfig) -> Result<PgPool, PoolError> {
    connect_managed(config)
        .await
        .map(ManagedPool::into_unmanaged)
}

/// Managed form of [`connect`]. The returned owner retains the SQLx pool and
/// the optional idle-reaper join handle so the composition root can explicitly
/// close and join them with [`ManagedPool::shutdown`].
///
/// The unmanaged [`connect`] signature and detach-on-drop behavior remain
/// unchanged for existing callers.
pub async fn connect_managed(config: PoolConfig) -> Result<ManagedPool, PoolError> {
    config.validate()?;
    if let Some(max_idle) = config.max_idle_connections {
        if config.min_connections > max_idle {
            tracing::debug!(
                min_connections = config.min_connections,
                max_idle_connections = max_idle,
                "clamping pool min_connections to the idle bound"
            );
        }
    }
    let options = config.url.parse::<PgConnectOptions>()?;
    connect_with_retry_policy(&config, options).await
}

async fn connect_with_retry_policy(
    config: &PoolConfig,
    options: PgConnectOptions,
) -> Result<ManagedPool, PoolError> {
    let max_attempts = config.retry.max_attempts.max(1);
    let max_backoff = config.retry.max_backoff;
    let max_duration = config.retry.max_duration;
    let mut backoff = config.retry.initial_backoff.min(max_backoff);
    let started = Instant::now();

    for attempt in 1..=max_attempts {
        let remaining = max_duration.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(PoolError::ConnectTimeout(max_duration));
        }

        match sqlx::__rt::timeout(remaining, probe_connection(&options)).await {
            Ok(Ok(())) => {
                let pool = PgPoolOptions::new()
                    .max_connections(config.max_connections)
                    .min_connections(config.effective_min_connections())
                    .acquire_timeout(config.acquire_timeout)
                    .idle_timeout(config.idle_timeout)
                    .max_lifetime(config.max_lifetime)
                    .test_before_acquire(true)
                    .connect_lazy_with(options);
                let idle_reaper = config.max_idle_connections.map(|max_idle| {
                    crate::idle_reaper::spawn(
                        pool.clone(),
                        max_idle,
                        config.idle_reap_interval,
                    )
                });
                return Ok(ManagedPool {
                    pool,
                    idle_reaper,
                    token_rotation: None,
                });
            }
            Ok(Err(err)) if !is_retryable(&err) || attempt == max_attempts => {
                return Err(PoolError::Sqlx(err));
            }
            Ok(Err(err)) => {
                let remaining = max_duration.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(PoolError::ConnectTimeout(max_duration));
                }
                tracing::warn!(
                    attempt,
                    max_attempts,
                    backoff_ms = backoff.as_millis(),
                    %err,
                    "database bootstrap failed; retrying"
                );
                if backoff >= remaining {
                    sqlx::__rt::sleep(remaining).await;
                    return Err(PoolError::ConnectTimeout(max_duration));
                }
                sqlx::__rt::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
            Err(_) => return Err(PoolError::ConnectTimeout(max_duration)),
        }
    }

    unreachable!("the final attempt either succeeds or returns an error")
}

async fn probe_connection(options: &PgConnectOptions) -> Result<(), sqlx::Error> {
    let mut conn = PgConnection::connect_with(options).await?;
    sqlx::query("SELECT 1").execute(&mut conn).await?;
    conn.close().await
}

// Retry only the explicitly allowlisted connection failure (08006) or the two
// startup and capacity errors for which SQLx itself supplies transient
// connect-phase semantics (53300 and 57P03). Other class 08 codes, including
// protocol violation 08P01, and arbitrary driver-specific transient flags do
// not justify another attempt.
pub(crate) fn is_retryable(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Io(err) => is_transient_io_error(err),
        sqlx::Error::Database(db) => match db.code().as_deref() {
            Some("08006") => true,
            Some("53300" | "57P03") => db.is_transient_in_connect_phase(),
            _ => false,
        },
        _ => false,
    }
}

pub(crate) fn is_transient_io_error(err: &std::io::Error) -> bool {
    is_unambiguous_network_io_error(err)
        || matches!(
            err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::UnexpectedEof
        )
}

pub(crate) fn is_unambiguous_network_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
    )
}

/// A pool pinned to a single connection. Used by the transaction-rollback
/// test fixture so a transaction opened by a test cannot interleave with
/// other work on the same database. Connections are opened lazily, so this
/// only validates the URL, it does not touch the network.
pub fn single_connection_pool(url: &str) -> Result<PgPool, PoolError> {
    Ok(PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_lazy(url)?)
}

/// Result of [`healthcheck`], mapped into the `db` section of the ops
/// healthcheck endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbHealth {
    /// `SELECT 1` succeeded.
    pub ok: bool,
    /// `server_version` GUC (for example, `17.2`).
    pub server_version: String,
    /// `pg_is_in_recovery()`: true when connected to a standby/replica.
    pub in_recovery: bool,
    /// Round-trip time of the probe query.
    pub latency: Duration,
}

impl DbHealth {
    /// Node role as seen from this connection.
    #[must_use]
    pub fn role(&self) -> &'static str {
        if self.in_recovery {
            "replica"
        } else {
            "primary"
        }
    }
}

/// Probes the database: reachability, server version, and whether this
/// connection landed on a replica (write traffic would fail there).
pub async fn healthcheck(pool: &PgPool) -> Result<DbHealth, PoolError> {
    let started = Instant::now();
    let row = sqlx::query("SELECT version(), pg_is_in_recovery()")
        .fetch_one(pool)
        .await?;
    let latency = started.elapsed();
    let full_version: String = row.get(0);
    let in_recovery: bool = row.get(1);
    Ok(DbHealth {
        ok: true,
        server_version: parse_server_version(&full_version),
        in_recovery,
        latency,
    })
}

/// Extracts the numeric version from `PostgreSQL 17.2 on aarch64-apple-darwin...`.
fn parse_server_version(version_string: &str) -> String {
    version_string
        .strip_prefix("PostgreSQL ")
        .unwrap_or(version_string)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Debug)]
    struct FakeDbError {
        code: &'static str,
        transient: bool,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("database failure")
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &'static str {
            "database failure"
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn is_transient_in_connect_phase(&self) -> bool {
            self.transient
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    fn db_error(code: &'static str, transient: bool) -> sqlx::Error {
        sqlx::Error::Database(Box::new(FakeDbError { code, transient }))
    }

    #[test]
    fn retryable_errors_are_limited_to_transient_connection_classes() {
        for transient in [false, true] {
            assert!(is_retryable(&db_error("08006", transient)));
        }
        for code in ["53300", "57P03"] {
            assert!(is_retryable(&db_error(code, true)), "{code}");
            assert!(
                !is_retryable(&db_error(code, false)),
                "{code} without SQLx transient flag"
            );
        }
        for code in [
            "08000", "08001", "08003", "08004", "08007", "08P01", "28P01", "23505", "40001",
            "40P01", "55P03", "custom",
        ] {
            for transient in [false, true] {
                assert!(
                    !is_retryable(&db_error(code, transient)),
                    "{code} with transient={transient}"
                );
            }
        }

        for kind in [
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            assert!(is_retryable(&sqlx::Error::Io(std::io::Error::new(
                kind,
                "test transport failure"
            ))));
        }
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::InvalidInput,
        ] {
            assert!(!is_retryable(&sqlx::Error::Io(std::io::Error::new(
                kind,
                "test permanent failure"
            ))));
        }
        assert!(!is_retryable(&sqlx::Error::PoolTimedOut));
        assert!(!is_retryable(&sqlx::Error::Configuration("bad URL".into())));
    }

    #[test]
    fn parse_server_version_variants() {
        assert_eq!(
            parse_server_version(
                "PostgreSQL 17.2 (Debian 17.2-1.pgdg130+1) on aarch64-unknown-linux-gnu"
            ),
            "17.2"
        );
        assert_eq!(
            parse_server_version("PostgreSQL 16.4 on x86_64-pc-linux-gnu"),
            "16.4"
        );
        assert_eq!(parse_server_version("17.1"), "17.1");
        assert_eq!(parse_server_version(""), "");
    }

    #[test]
    fn role_reflects_recovery() {
        let mut health = DbHealth {
            ok: true,
            server_version: "17.2".to_owned(),
            in_recovery: false,
            latency: Duration::ZERO,
        };
        assert_eq!(health.role(), "primary");
        health.in_recovery = true;
        assert_eq!(health.role(), "replica");
    }

    async fn tcp_server(hold_connections: bool) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "postgres://user:pass@{}/postgres?sslmode=disable",
            listener.local_addr().unwrap()
        );
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                server_attempts.fetch_add(1, Ordering::SeqCst);
                if hold_connections {
                    held.push(socket);
                }
            }
        });
        (url, attempts)
    }

    async fn sqlstate_error_server(
        code: &'static str,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "postgres://user:wrong@{}/postgres?sslmode=disable",
            listener.local_addr().unwrap()
        );
        let attempts = Arc::new(AtomicUsize::new(0));
        let server_attempts = Arc::clone(&attempts);
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                server_attempts.fetch_add(1, Ordering::SeqCst);
                let mut length = [0; 4];
                if socket.read_exact(&mut length).await.is_err() {
                    continue;
                }
                let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
                assert!((4..=4096).contains(&length));
                let mut startup = vec![0; length - 4];
                if socket.read_exact(&mut startup).await.is_err() {
                    continue;
                }

                let mut payload = Vec::new();
                for (field, value) in [(b'S', &b"FATAL\0"[..]), (b'V', &b"FATAL\0"[..])] {
                    payload.push(field);
                    payload.extend_from_slice(value);
                }
                for (field, value) in [
                    (b'C', code.as_bytes()),
                    (b'M', b"permanent database failure".as_slice()),
                ] {
                    payload.push(field);
                    payload.extend_from_slice(value);
                    payload.push(0);
                }
                payload.push(0);
                socket.write_all(b"E").await.unwrap();
                socket
                    .write_all(&u32::try_from(payload.len() + 4).unwrap().to_be_bytes())
                    .await
                    .unwrap();
                socket.write_all(&payload).await.unwrap();
            }
        });
        (url, attempts, server)
    }

    fn pool_config(url: String, retry: PoolRetryConfig) -> PoolConfig {
        PoolConfig {
            acquire_timeout: Duration::from_millis(50),
            retry,
            ..PoolConfig::new(url)
        }
    }

    fn lazy_lifecycle_pool() -> PgPool {
        // No connection is opened by these lifecycle fixtures. In particular,
        // post-close acquisition fails locally rather than contacting localhost.
        PgPool::connect_lazy("postgres://postgres@localhost/postgres")
            .expect("lazy lifecycle pool URL should parse")
    }

    fn assert_unmanaged_connect_signature<F, Fut>(_: F)
    where
        F: FnOnce(PoolConfig) -> Fut,
        Fut: Future<Output = Result<PgPool, PoolError>>,
    {
    }

    fn assert_unmanaged_refreshing_signature<F, Fut>(_: F)
    where
        F: FnOnce(PoolConfig, CredentialConnector) -> Fut,
        Fut: Future<Output = Result<PgPool, PoolError>>,
    {
    }

    #[test]
    fn unmanaged_connect_signatures_and_detached_conversion_remain_compatible() {
        // Compile-time contract checks: existing callers still see the original
        // arguments and PgPool output, not ManagedPool.
        assert_unmanaged_connect_signature(connect);
        assert_unmanaged_refreshing_signature(connect_refreshing);

        let pool = lazy_lifecycle_pool();
        let managed = ManagedPool {
            pool: pool.clone(),
            idle_reaper: None,
            token_rotation: None,
        };
        let unmanaged = managed.into_unmanaged();
        assert!(
            !unmanaged.is_closed(),
            "choosing the unmanaged surface must not implicitly close the pool"
        );
    }

    #[tokio::test]
    async fn managed_owner_retains_reaper_and_explicit_close_joins_it() {
        let pool = lazy_lifecycle_pool();
        let reaper = crate::idle_reaper::spawn(
            pool.clone(),
            0,
            Duration::from_secs(60),
        );
        let owner = ManagedPool {
            pool: pool.clone(),
            idle_reaper: Some(reaper),
            token_rotation: None,
        };
        assert!(owner.idle_reaper.is_some());

        // Keep a separate strong PgPool clone: completion must come from the
        // explicit close, not from dropping the last pool handle.
        let report = tokio::time::timeout(
            Duration::from_secs(5),
            owner.shutdown(Duration::from_secs(1)),
        )
        .await
        .expect("managed shutdown must retain its own bounded outcome");

        assert!(report.is_clean(), "unexpected shutdown report: {report:?}");
        assert_eq!(report.pool_close, PoolCloseStatus::Completed);
        assert_eq!(
            report.idle_reaper,
            Some(ManagedTaskShutdown {
                status: ManagedTaskStatus::Joined,
                abort_requested: false,
            })
        );
        assert_eq!(report.token_rotation, None);
        assert!(pool.is_closed());
        match tokio::time::timeout(Duration::from_secs(1), pool.acquire()).await {
            Ok(Err(sqlx::Error::PoolClosed)) => {}
            Ok(Err(error)) => panic!("unexpected post-close acquire error: {error}"),
            Ok(Ok(_)) => panic!("a closed managed pool allowed a new acquisition"),
            Err(_) => panic!("post-close acquisition was not refused promptly"),
        }
    }

    #[tokio::test]
    async fn managed_shutdown_timeout_uses_forced_abort_and_reports_join_outcome() {
        let pool = lazy_lifecycle_pool();
        let pending = sqlx::__rt::spawn(std::future::pending::<()>());
        let owner = ManagedPool {
            pool,
            idle_reaper: Some(pending),
            token_rotation: None,
        };

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            owner.shutdown(Duration::from_millis(10)),
        )
        .await
        .expect("forced shutdown must not exceed its outer test guard");

        assert!(report.deadline_exceeded);
        assert!(report.timed_out());
        assert!(report.forced_abort_requested());
        assert!(!report.is_clean());
        assert_eq!(report.pool_close, PoolCloseStatus::Completed);
        let task = report
            .idle_reaper
            .expect("the pending task should have a shutdown report");
        assert!(task.abort_requested);
        assert!(
            matches!(
                task.status,
                ManagedTaskStatus::Cancelled | ManagedTaskStatus::JoinTimedOut
            ),
            "abort must be reported as confirmed cancellation or an honest join timeout: {task:?}"
        );
    }

    #[tokio::test]
    async fn managed_shutdown_reports_owned_task_panic_without_repanicking() {
        let pool = lazy_lifecycle_pool();
        let panicked = sqlx::__rt::spawn(async {
            panic!("intentional managed-lifecycle test panic");
        });
        let owner = ManagedPool {
            pool,
            idle_reaper: Some(panicked),
            token_rotation: None,
        };

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            owner.shutdown(Duration::from_secs(1)),
        )
        .await
        .expect("panic reporting must not hang shutdown");
        assert_eq!(report.pool_close, PoolCloseStatus::Completed);
        assert_eq!(
            report.idle_reaper,
            Some(ManagedTaskShutdown {
                status: ManagedTaskStatus::Panicked,
                abort_requested: false,
            })
        );
        assert!(!report.deadline_exceeded);
        assert!(!report.forced_abort_requested());
        assert!(!report.is_clean());
    }

    #[test]
    fn default_config_has_no_idle_bound() {
        // Pre-lane surface: an unconfigured bound stays unenforced so the
        // SQLx option set is byte-identical to before the reaper existed.
        let config = PoolConfig::new("postgres://localhost/none");
        assert_eq!(config.max_idle_connections, None);
        assert_eq!(config.effective_min_connections(), config.min_connections);
        assert_eq!(config.idle_reap_interval, Duration::from_secs(15));
        config
            .validate()
            .expect("defaults are internally consistent");
    }

    #[test]
    fn validate_rejects_idle_bound_above_max_open() {
        let mut config = PoolConfig::new("postgres://localhost/none");
        config.max_connections = 10;

        config.max_idle_connections = Some(11);
        assert!(matches!(
            config.validate(),
            Err(PoolError::InvalidIdleBound {
                max_idle: 11,
                max_connections: 10
            })
        ));

        // Equal ceilings and any smaller bound are coherent.
        for bound in [0, 1, 5, 10] {
            config.max_idle_connections = Some(bound);
            config
                .validate()
                .unwrap_or_else(|err| panic!("bound {bound}: {err}"));
        }

        // No bound: nothing to validate.
        config.max_idle_connections = None;
        config.validate().expect("unbounded idle set is valid");
    }

    #[test]
    fn min_connections_clamps_to_the_idle_bound() {
        // The clamp keeps SQLx's maintenance task from reconnecting what the
        // reaper closes; without an idle bound the floor passes through.
        let mut config = PoolConfig::new("postgres://localhost/none");
        config.min_connections = 4;
        assert_eq!(config.effective_min_connections(), 4);
        config.max_idle_connections = Some(4);
        assert_eq!(config.effective_min_connections(), 4);
        config.max_idle_connections = Some(1);
        assert_eq!(config.effective_min_connections(), 1);
        config.max_idle_connections = Some(0);
        assert_eq!(config.effective_min_connections(), 0);
    }

    #[tokio::test]
    async fn connect_rejects_invalid_idle_bound_before_any_io() {
        // An inverted pair must fail as a configuration error even though
        // the URL is unroutable and would otherwise burn retry budget, and
        // the bound check precedes even URL parsing.
        let mut config = pool_config(
            "not a postgres URL".to_owned(),
            PoolRetryConfig {
                max_attempts: 5,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );
        config.max_connections = 3;
        config.max_idle_connections = Some(4);
        let result = connect(config).await;
        assert!(matches!(
            result,
            Err(PoolError::InvalidIdleBound {
                max_idle: 4,
                max_connections: 3
            })
        ));
    }

    #[tokio::test]
    async fn managed_connect_rejects_invalid_idle_bound_before_any_io() {
        let mut config = pool_config(
            "not a postgres URL".to_owned(),
            PoolRetryConfig {
                max_attempts: 1,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );
        config.max_connections = 3;
        config.max_idle_connections = Some(4);

        assert!(matches!(
            connect_managed(config).await,
            Err(PoolError::InvalidIdleBound {
                max_idle: 4,
                max_connections: 3
            })
        ));
    }

    #[tokio::test]
    async fn connect_bounds_actual_connection_attempts() {
        let (url, attempts) = tcp_server(false).await;
        let config = pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 3,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                max_duration: Duration::from_secs(2),
            },
        );

        let result = tokio::time::timeout(Duration::from_secs(5), connect(config))
            .await
            .expect("connection attempts should be bounded");

        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn connect_deadline_interrupts_unresponsive_attempt() {
        let (url, attempts) = tcp_server(true).await;
        let max_duration = Duration::from_millis(100);
        let config = pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 5,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                max_duration,
            },
        );

        let result = tokio::time::timeout(Duration::from_secs(2), connect(config))
            .await
            .expect("the connection deadline should interrupt a stuck attempt");

        assert!(matches!(
            result,
            Err(PoolError::ConnectTimeout(limit)) if limit == max_duration
        ));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn connect_deadline_and_max_backoff_bound_retry_delay() {
        let (url, attempts) = tcp_server(false).await;
        let max_duration = Duration::from_millis(250);
        let config = pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 100,
                initial_backoff: Duration::from_secs(5),
                max_backoff: Duration::from_millis(20),
                max_duration,
            },
        );

        let result = tokio::time::timeout(Duration::from_secs(2), connect(config))
            .await
            .expect("the connection deadline should include retry delays");

        assert!(matches!(
            result,
            Err(PoolError::ConnectTimeout(limit)) if limit == max_duration
        ));
        assert!(
            attempts.load(Ordering::SeqCst) >= 2,
            "max_backoff should cap the initial delay"
        );
    }

    #[tokio::test]
    async fn connect_permanent_sqlstate_failures_have_one_attempt_and_no_backoff() {
        for code in ["28P01", "08P01"] {
            let (url, attempts, server) = sqlstate_error_server(code).await;
            let backoff = Duration::from_secs(5);
            let config = pool_config(
                url,
                PoolRetryConfig {
                    max_attempts: 3,
                    initial_backoff: backoff,
                    max_backoff: backoff,
                    max_duration: Duration::from_secs(60),
                },
            );
            let started = tokio::time::Instant::now();

            let result = tokio::time::timeout(Duration::from_secs(1), connect(config))
                .await
                .expect("a permanent SQLSTATE failure must return before the first backoff");

            match result {
                Err(PoolError::Sqlx(sqlx::Error::Database(err))) => {
                    assert_eq!(err.code().as_deref(), Some(code));
                }
                Err(err) => panic!("unexpected error: {err}"),
                Ok(_) => panic!("a permanent {code} failure unexpectedly connected"),
            }
            assert_eq!(attempts.load(Ordering::SeqCst), 1, "SQLSTATE {code}");
            assert!(started.elapsed() < Duration::from_secs(1));

            server.abort();
        }
    }

    #[tokio::test]
    async fn connect_rejects_missing_socket_before_backoff() {
        let socket_dir =
            std::env::temp_dir().join(format!("libredev-db-missing-socket-{}", std::process::id()));
        let url = format!(
            "postgres://user@{}/postgres?sslmode=disable",
            socket_dir.to_string_lossy().replace('/', "%2F")
        );
        let backoff = Duration::from_secs(5);
        let config = pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 3,
                initial_backoff: backoff,
                max_backoff: backoff,
                max_duration: Duration::from_secs(60),
            },
        );
        let started = tokio::time::Instant::now();

        let result = tokio::time::timeout(Duration::from_secs(1), connect(config))
            .await
            .expect("a missing socket must return before the first backoff");

        assert!(matches!(
            result,
            Err(PoolError::Sqlx(sqlx::Error::Io(err)))
                if err.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn connect_rejects_invalid_url_before_retrying() {
        let config = pool_config(
            "not a postgres URL".to_owned(),
            PoolRetryConfig {
                max_attempts: 5,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );

        let result = connect(config).await;

        assert!(matches!(
            result,
            Err(PoolError::Sqlx(sqlx::Error::Configuration(_)))
        ));
    }

    // --- AWS IAM RDS refreshing-adapter registration ---------------------

    use crate::aws_iam::{RdsTokenError, RdsTokenRequest, RdsTokenSigner, TokenFuture};

    /// Signer test double: counts every invocation, hands out one uniquely
    /// valued token per successful call, or fails without any payload (the
    /// honest `SignerFailed` shape). Failed invocations count too so retry
    /// tests can distinguish one attempt from no attempt.
    struct RecordingSigner {
        calls: AtomicUsize,
        fail: bool,
    }

    impl RecordingSigner {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: true,
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl RdsTokenSigner for RecordingSigner {
        fn sign<'a>(&'a self, _request: &'a RdsTokenRequest) -> TokenFuture<'a> {
            Box::pin(async move {
                let attempt = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if self.fail {
                    return Err(RdsTokenError::SignerFailed);
                }
                Ok(RdsToken::new(
                    format!("token-{attempt}"),
                    SystemTime::now() + Duration::from_secs(900),
                ))
            })
        }
    }

    fn aws_connector(signer: RecordingSigner) -> CredentialConnector {
        CredentialConnector::aws_iam(
            RdsTokenRequest::new("us-east-1", "db.internal", 5432, "iam_user"),
            std::sync::Arc::new(signer),
        )
    }

    fn aws_pool_config(url: String, retry: PoolRetryConfig) -> PoolConfig {
        PoolConfig {
            auth_mode: PostgresAuthMode::AwsIamRds,
            retry,
            ..PoolConfig::new(url)
        }
    }

    #[tokio::test]
    async fn stock_connect_still_refuses_the_aws_pool_config() {
        // The registered adapter must not have weakened the stock refusal:
        // a single stored PgConnectOptions cannot refresh tokens, so the
        // plain `connect` path keeps rejecting AWS mode.
        let config = aws_pool_config(
            "postgres://iam_user@db.internal/app".to_owned(),
            PoolRetryConfig {
                max_attempts: 1,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );
        assert!(matches!(
            connect(config).await,
            Err(PoolError::AwsIamRdsRequiresConnector)
        ));
    }

    #[tokio::test]
    async fn connect_refreshing_refuses_password_mode_and_inverted_bounds_before_io() {
        // Password mode keeps its existing `connect` path; routing it
        // through the rotation machinery is a configuration mistake.
        let signer = std::sync::Arc::new(RecordingSigner::new());
        let signer_calls = std::sync::Arc::clone(&signer);
        let password_connector = CredentialConnector::password();
        let config = aws_pool_config(
            "postgres://iam_user@unreachable.invalid/app".to_owned(),
            PoolRetryConfig {
                max_attempts: 1,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );
        assert!(matches!(
            connect_refreshing(config.clone(), password_connector).await,
            Err(PoolError::RefreshingAdapterAwsOnly)
        ));
        assert_eq!(signer_calls.calls(), 0, "refusal must not sign tokens");

        // An inverted idle bound is a configuration refusal before any I/O,
        // through `validate_bounds` (not the AWS-refusing `validate`).
        let mut config = aws_pool_config(
            "not a postgres URL".to_owned(),
            PoolRetryConfig {
                max_attempts: 5,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );
        config.max_connections = 3;
        config.max_idle_connections = Some(4);
        assert!(matches!(
            connect_refreshing(config, aws_connector(RecordingSigner::new())).await,
            Err(PoolError::InvalidIdleBound {
                max_idle: 4,
                max_connections: 3
            })
        ));
    }

    #[tokio::test]
    async fn managed_connect_refreshing_rejects_invalid_bounds_before_signing_or_io() {
        let signer = std::sync::Arc::new(RecordingSigner::new());
        let mut config = aws_pool_config(
            "not a postgres URL".to_owned(),
            PoolRetryConfig {
                max_attempts: 1,
                max_duration: Duration::from_millis(10),
                ..PoolRetryConfig::default()
            },
        );
        config.max_connections = 3;
        config.max_idle_connections = Some(4);

        assert!(matches!(
            connect_refreshing_managed(
                config,
                aws_connector_from(std::sync::Arc::clone(&signer)),
            )
            .await,
            Err(PoolError::InvalidIdleBound {
                max_idle: 4,
                max_connections: 3
            })
        ));
        assert_eq!(signer.calls(), 0, "validation must precede signing and I/O");
    }

    #[tokio::test]
    async fn aws_probe_generates_a_fresh_token_for_every_attempt() {
        // Each connection attempt must receive its own generated token:
        // signer calls track connection attempts one-for-one.
        let (url, attempts) = tcp_server(false).await;
        let signer = std::sync::Arc::new(RecordingSigner::new());
        let signer_shared = std::sync::Arc::clone(&signer);
        let config = aws_pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 3,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                max_duration: Duration::from_secs(2),
            },
        );
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            connect_refreshing(config, aws_connector_from(signer_shared)),
        )
        .await
        .expect("attempts must be bounded");
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(signer.calls(), 3, "one fresh token per attempt");
    }

    fn aws_connector_from(signer: std::sync::Arc<RecordingSigner>) -> CredentialConnector {
        CredentialConnector::aws_iam(
            RdsTokenRequest::new("us-east-1", "db.internal", 5432, "iam_user"),
            signer,
        )
    }

    #[tokio::test]
    async fn managed_owner_retains_and_joins_aws_rotation_without_network() {
        let pool = lazy_lifecycle_pool();
        let signer = std::sync::Arc::new(RecordingSigner::new());
        let connector = aws_connector_from(std::sync::Arc::clone(&signer));
        let factory = SqlxPgConnectionFactory::from_url(
            "postgres://iam_user@db.internal/app?sslmode=disable",
        )
        .expect("credential-free AWS factory URL should parse");
        let token = RdsToken::new(
            "lifecycle-test-token",
            SystemTime::now() + Duration::from_secs(900),
        );
        let rotation = spawn_token_rotation(pool.clone(), connector, factory, token);
        let owner = ManagedPool {
            pool,
            idle_reaper: None,
            token_rotation: Some(rotation),
        };
        assert!(owner.token_rotation.is_some());

        let report = tokio::time::timeout(
            Duration::from_secs(5),
            owner.shutdown(Duration::from_secs(1)),
        )
        .await
        .expect("AWS rotation close/join must be bounded");
        assert!(report.is_clean(), "unexpected shutdown report: {report:?}");
        assert_eq!(
            report.token_rotation,
            Some(ManagedTaskShutdown {
                status: ManagedTaskStatus::Joined,
                abort_requested: false,
            })
        );
        assert_eq!(
            signer.calls(),
            0,
            "a far-from-expiry token should only wait for close_event; no signer or network call is needed"
        );
    }

    #[tokio::test]
    async fn aws_probe_permanent_sqlstate_has_one_attempt_and_no_retry() {
        let (url, attempts, server) = sqlstate_error_server("28P01").await;
        let signer = std::sync::Arc::new(RecordingSigner::new());
        let config = aws_pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 5,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                max_duration: Duration::from_secs(10),
            },
        );
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connect_refreshing(config, aws_connector_from(signer.clone())),
        )
        .await
        .expect("a permanent authentication failure must return promptly");
        match result {
            Err(PoolError::Sqlx(sqlx::Error::Database(err))) => {
                assert_eq!(err.code().as_deref(), Some("28P01"));
            }
            Err(err) => panic!("unexpected error: {err}"),
            Ok(_) => panic!("a permanent 28P01 failure unexpectedly connected"),
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(signer.calls(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn aws_signer_failure_returns_immediately_without_retry_budget() {
        let (url, attempts) = tcp_server(false).await;
        let signer = std::sync::Arc::new(RecordingSigner::failing());
        let config = aws_pool_config(
            url,
            PoolRetryConfig {
                max_attempts: 5,
                initial_backoff: Duration::ZERO,
                max_backoff: Duration::ZERO,
                max_duration: Duration::from_secs(10),
            },
        );
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connect_refreshing(config, aws_connector_from(signer.clone())),
        )
        .await
        .expect("a signer failure must return promptly");
        assert!(matches!(
            result,
            Err(PoolError::Connector(ConnectorError::Credentials(
                CredentialError::Token(RdsTokenError::SignerFailed)
            )))
        ));
        // No socket even needs to be opened: credential errors precede I/O.
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        assert_eq!(signer.calls(), 1, "credential errors are not retried");
        // The error string must never carry token material.
        let text = format!("{}", result.unwrap_err());
        assert!(!text.contains("token-"), "error leaked: {text}");
    }

    #[test]
    fn factory_hands_each_attempt_its_own_options_without_touching_the_base() {
        let factory = SqlxPgConnectionFactory::new(
            "postgres://iam_user@db.internal:5432/app?sslmode=disable"
                .parse::<PgConnectOptions>()
                .expect("credential-free base URL"),
        );
        let base_debug = format!("{:?}", factory.base);
        assert!(!base_debug.contains("token"), "base is credential-free");

        let token = RdsToken::new("super-secret-token", SystemTime::now() + Duration::from_secs(900));
        let _attempt = factory.options_for(&ConnectionCredentials::AwsIamRds(token));
        // The base options are never mutated by an attempt, and password
        // credentials keep the base behavior byte-for-byte.
        assert_eq!(format!("{:?}", factory.base), base_debug);
        let password_options = factory.options_for(&ConnectionCredentials::Password);
        assert_eq!(format!("{password_options:?}"), base_debug);
    }

    #[test]
    fn clamped_max_lifetime_stays_inside_the_refresh_window() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let window = Duration::from_secs(30);
        let token = RdsToken::new("t", now + Duration::from_secs(900));
        // A 30-minute configured lifetime clamps to the token window minus
        // the refresh margin: 900 - 30 seconds.
        assert_eq!(
            clamped_max_lifetime(Duration::from_mins(30), &token, window, now),
            Duration::from_secs(870)
        );
        // Shorter configured lifetimes pass through untouched.
        assert_eq!(
            clamped_max_lifetime(Duration::from_secs(60), &token, window, now),
            Duration::from_secs(60)
        );
        // A token already inside the window keeps a live pool: the one-second
        // floor makes SQLx recycle immediately and rotation replaces options.
        let dying = RdsToken::new("t", now + Duration::from_secs(5));
        assert_eq!(
            clamped_max_lifetime(Duration::from_mins(30), &dying, window, now),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn rotation_wait_targets_the_refresh_deadline() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let window = Duration::from_secs(30);
        let token = RdsToken::new("t", now + Duration::from_secs(900));
        assert_eq!(
            rotation_wait(&token, window, now),
            Duration::from_secs(870),
            "wake exactly when the token enters its refresh window"
        );
        // Already expired: floor at the rotation tick, never a busy loop.
        let expired = RdsToken::new("t", now - Duration::from_secs(10));
        assert_eq!(rotation_wait(&expired, window, now), ROTATION_MIN_TICK);
    }

    #[test]
    fn aws_support_projection_stays_credential_free() {
        let connector = aws_connector(RecordingSigner::new());
        let metadata = connector.support_bundle_metadata();
        assert_eq!(metadata.authentication_mode, "awsiamrds");
        assert!(!format!("{metadata:?}").contains("token-"));
    }
}
