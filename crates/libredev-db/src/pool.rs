//! [`sqlx::PgPool`] bootstrap and the database healthcheck.

use std::time::{Duration, Instant};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool, Row};

#[derive(Debug, thiserror::Error)]
pub enum PoolError {
    #[error("LIBREDEV_PG_CONNECTION_URL must be set")]
    MissingUrl,

    #[error("database connection deadline of {0:?} elapsed")]
    ConnectTimeout(Duration),

    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error(
        "postgres.max_idle_conns ({max_idle}) exceeds postgres.max_open_conns \
         ({max_connections}): the idle bound must not exceed the maximum number \
         of open connections"
    )]
    InvalidIdleBound { max_idle: u32, max_connections: u32 },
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
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// `postgres://` (or `postgresql://`) connection URL.
    pub url: String,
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

impl PoolConfig {
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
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

    /// Rejects an idle bound that cannot be honored: the idle ceiling must
    /// never exceed the open ceiling. Checked by [`connect`] before any
    /// network attempt and by server boot so an inverted deployment pair
    /// (`postgres.max_idle_conns` > `postgres.max_open_conns`) refuses the
    /// boot instead of silently degrading.
    pub fn validate(&self) -> Result<(), PoolError> {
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

/// Connects using `LIBREDEV_PG_CONNECTION_URL` and the default pool settings.
pub async fn bootstrap_pool() -> Result<PgPool, PoolError> {
    let url = std::env::var("LIBREDEV_PG_CONNECTION_URL").map_err(|_| PoolError::MissingUrl)?;
    connect(PoolConfig::new(url)).await
}

/// Probes connectivity with a direct connection before constructing a lazy
/// pool. One deadline covers every direct attempt, probe, and retry delay;
/// configuration, authentication, and authorization errors return immediately.
///
/// The idle bound (`max_idle_connections`) fails fast through
/// [`PoolConfig::validate`] before any socket is opened. SQLx has no
/// maximum-idle option, so a configured bound is carried into the bounded
/// idle reaper spawned on the finished pool.
pub async fn connect(config: PoolConfig) -> Result<PgPool, PoolError> {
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
) -> Result<PgPool, PoolError> {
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
                if let Some(max_idle) = config.max_idle_connections {
                    crate::idle_reaper::spawn(pool.clone(), max_idle, config.idle_reap_interval);
                }
                return Ok(pool);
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
}
