//! Postgres test harness shared by workspace integration tests.
//!
//! Resolution order:
//!
//! 1. If `LIBREDEV_TEST_PG` is set, it is used as an admin connection URL
//!    (env takes priority; no container is started).
//! 2. Otherwise a `postgres:17-alpine` testcontainers container is started.
//! 3. Tests call [`TestPg::start_or_skip`] and return early only when Docker,
//!    the image pull, or Postgres is explicitly classified as unavailable
//!    outside CI. Invalid URLs, authentication failures, container failures,
//!    and all later migration or assertion failures remain hard errors.
//!
//! Each test gets its own database cloned from `template1`
//! ([`TestPg::create_database`]) so tests are isolated and can run in
//! parallel. [`RollbackTx`] wraps a dedicated one-connection pool in a
//! transaction that is rolled back, leaving the database untouched.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::bollard::errors::Error as BollardError;
use testcontainers::core::IntoContainerPort;
use testcontainers::core::client::{ClientError, docker_client_instance};
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::postgres::Postgres;

use crate::pool::{is_retryable, is_unambiguous_network_io_error, single_connection_pool};

const POSTGRES_IMAGE_TAG: &str = "17-alpine";

/// Boxed future returned by [`RollbackTx::with_rollback`] closures.
pub type BoxedTxFuture<'e, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, sqlx::Error>> + Send + 'e>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The only conditions that permit a database-dependent test to skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestPgSkipReason {
    DockerUnavailable,
    ImagePullUnavailable,
    PostgresUnavailable,
}

impl std::fmt::Display for TestPgSkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DockerUnavailable => f.write_str("Docker is unavailable"),
            Self::ImagePullUnavailable => f.write_str("the Postgres image pull is unavailable"),
            Self::PostgresUnavailable => f.write_str("Postgres is unavailable"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TestPgError {
    #[error("invalid LIBREDEV_TEST_PG admin URL: {0}")]
    BadUrl(String),

    #[error("Postgres authentication failed: {0}")]
    Authentication(String),

    #[error("database test dependency unavailable: {0}")]
    Unavailable(TestPgSkipReason),

    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),

    #[error("could not start a postgres container: {0}")]
    Container(String),

    #[error("invalid test database name {0}: use [a-z0-9_] only")]
    BadDbName(String),
}

/// A shared Postgres backing store (env-provided server or private
/// container) that hands out isolated per-test databases.
pub struct TestPg {
    admin_url: String,
    _container: Option<ContainerAsync<Postgres>>,
}

impl TestPg {
    /// Starts or reuses a Postgres. `Ok(None)` is returned only for explicitly
    /// classified dependency or network unavailability outside CI. Configuration,
    /// authentication, container, and CI dependency failures are returned to
    /// the test and must not be converted into a skip.
    pub async fn start_or_skip() -> Result<Option<Self>, TestPgError> {
        let skip_allowed = std::env::var_os("CI").is_none();
        match Self::start_inner(env_admin_url()?).await {
            Ok(pg) => Ok(Some(pg)),
            Err(TestPgError::Unavailable(reason)) if skip_allowed => {
                let msg = format!("{reason}, skipping database test");
                tracing::warn!("{msg}");
                eprintln!("{msg}");
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Env URL first, container fallback. Every error is preserved for the
    /// caller to classify; use [`TestPg::start_or_skip`] for the narrow skip
    /// policy shared by database tests.
    pub async fn start() -> Result<Self, TestPgError> {
        Self::start_inner(env_admin_url()?).await
    }

    async fn start_inner(admin_url: Option<String>) -> Result<Self, TestPgError> {
        if let Some(url) = admin_url {
            let this = Self {
                admin_url: url,
                _container: None,
            };
            this.ping_admin().await.map_err(classify_admin_error)?;
            tracing::debug!("using LIBREDEV_TEST_PG for test postgres");
            return Ok(this);
        }

        let explicit_docker_host = std::env::var_os("DOCKER_HOST").is_some();
        docker_client_instance()
            .await
            .map_err(|err| classify_docker_initialization_error(&err, explicit_docker_host))?;
        let container = Postgres::default()
            .with_tag(POSTGRES_IMAGE_TAG)
            .start()
            .await
            .map_err(|err| classify_container_error(&err))?;
        let port = container
            .get_host_port_ipv4(5432.tcp())
            .await
            .map_err(|err| TestPgError::Container(err.to_string()))?;
        let host = container
            .get_host()
            .await
            .map_err(|err| TestPgError::Container(err.to_string()))?;
        let admin_url = format!("postgres://postgres:postgres@{host}:{port}/postgres");
        let this = Self {
            admin_url,
            _container: Some(container),
        };
        this.ping_admin().await.map_err(|err| {
            TestPgError::Container(format!("Postgres startup check failed: {err}"))
        })?;
        Ok(this)
    }

    async fn ping_admin(&self) -> Result<(), sqlx::Error> {
        // A direct connection preserves the original authentication or I/O
        // error instead of hiding it behind a pool acquisition timeout.
        let mut conn = PgConnection::connect(&self.admin_url).await?;
        sqlx::query("SELECT 1").execute(&mut conn).await?;
        conn.close().await
    }

    #[must_use]
    pub fn admin_url(&self) -> &str {
        &self.admin_url
    }

    /// Creates a database cloned from `template1` and returns the connection
    /// URL for it. The name is quoted after validation, so only lowercase
    /// identifiers are accepted.
    pub async fn create_database(&self, name: &str) -> Result<String, TestPgError> {
        validate_db_name(name)?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .connect(&self.admin_url)
            .await?;
        sqlx::query(AssertSqlSafe(format!(
            "CREATE DATABASE \"{name}\" TEMPLATE template1"
        )))
        .execute(&pool)
        .await?;
        pool.close().await;
        Ok(database_url(&self.admin_url, name))
    }

    /// Creates a uniquely named database for one test. Pass a short tag
    /// naming the test; the returned [`FreshDb`] URL is pool-able.
    pub async fn fresh_db(&self, tag: &str) -> Result<FreshDb, TestPgError> {
        let name = unique_db_name(tag);
        let url = self.create_database(&name).await?;
        Ok(FreshDb {
            name,
            url,
            admin_url: self.admin_url.clone(),
        })
    }
}

/// A throwaway database created by [`TestPg::fresh_db`]. Call
/// [`FreshDb::destroy`] to drop it; otherwise it remains on the backing
/// store (harmless for containers, which are torn down wholesale, but env
/// servers accumulate them). Cleanup is explicit because database drops
/// cannot be awaited from `Drop`.
pub struct FreshDb {
    pub name: String,
    pub url: String,
    admin_url: String,
}

impl FreshDb {
    /// A regular pool for the fresh database.
    pub async fn pool(&self) -> Result<sqlx::PgPool, sqlx::Error> {
        PgPoolOptions::new()
            .max_connections(5)
            .connect(&self.url)
            .await
    }

    /// A one-connection pool over the fresh database (for [`RollbackTx`]).
    pub fn single_pool(&self) -> Result<sqlx::PgPool, crate::pool::PoolError> {
        single_connection_pool(&self.url)
    }

    /// Terminates lingering connections and drops the database.
    pub async fn destroy(&self) -> Result<(), sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.admin_url)
            .await?;
        let name = &self.name;
        sqlx::query(AssertSqlSafe(format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}' AND pid <> pg_backend_pid()"
        )))
        .execute(&pool)
        .await?;
        sqlx::query(AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
        )))
        .execute(&pool)
        .await?;
        pool.close().await;
        Ok(())
    }
}

/// A `RollbackTx` guard: an open transaction on a dedicated pool that is
/// expected to be rolled back when the test finishes. Any committed-looking
/// intent is impossible through [`RollbackTx::conn`]; dropping the guard
/// returns the connection to the pool, where `sqlx` issues an implicit
/// rollback before reuse. Call [`RollbackTx::rollback`] to await completion.
pub struct RollbackTx<'p> {
    tx: Option<sqlx::Transaction<'p, sqlx::Postgres>>,
}

impl<'p> RollbackTx<'p> {
    /// Opens a transaction on a dedicated one-connection pool. The classic
    /// pattern is [`FreshDb::single_pool`] so no other test can observe or
    /// contend on the database.
    pub async fn start(pool: &'p sqlx::PgPool) -> Result<Self, sqlx::Error> {
        let tx = pool.begin().await?;
        Ok(Self { tx: Some(tx) })
    }

    /// Runs work inside the transaction and rolls back afterwards, even when
    /// `f` fails. The boxed-future shape lets the closure capture the
    /// borrowed connection.
    pub async fn with_rollback<T>(
        pool: &'p sqlx::PgPool,
        f: impl for<'e> FnOnce(&'e mut sqlx::PgConnection) -> BoxedTxFuture<'e, T>,
    ) -> Result<T, sqlx::Error> {
        let mut guard = Self::start(pool).await?;
        let result = f(guard.conn()).await;
        guard.rollback().await?;
        result
    }

    #[must_use]
    pub fn conn(&mut self) -> &mut sqlx::PgConnection {
        // `tx` is only taken in `rollback`, which consumes self.
        self.tx
            .as_mut()
            .expect("transaction is open until rollback")
    }

    /// Explicitly rolls back and releases the connection.
    pub async fn rollback(mut self) -> Result<(), sqlx::Error> {
        if let Some(tx) = self.tx.take() {
            return tx.rollback().await;
        }
        Ok(())
    }
}

fn env_admin_url() -> Result<Option<String>, TestPgError> {
    let Some(url) = std::env::var_os("LIBREDEV_TEST_PG") else {
        return Ok(None);
    };
    let url = url
        .into_string()
        .map_err(|_| TestPgError::BadUrl("LIBREDEV_TEST_PG must be valid UTF-8".to_owned()))?;
    if url.trim().is_empty() {
        return Err(TestPgError::BadUrl(
            "LIBREDEV_TEST_PG must not be empty".to_owned(),
        ));
    }
    Ok(Some(url))
}

fn classify_admin_error(err: sqlx::Error) -> TestPgError {
    if let sqlx::Error::Database(db) = &err {
        let code = db.code();
        if code.as_deref().is_some_and(is_authentication_sqlstate) {
            return TestPgError::Authentication(db.message().to_owned());
        }
        // A server that answers the startup handshake at ERROR severity is a
        // present dependency; only FATAL startup refusals such as 57P03
        // "database system is starting up" may become a skip.
        let refused_by_live_server = db
            .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
            .is_some_and(|pg| pg.severity() == sqlx::postgres::PgSeverity::Error);
        if is_retryable(&err) && !refused_by_live_server {
            return TestPgError::Unavailable(TestPgSkipReason::PostgresUnavailable);
        }
    }

    match err {
        sqlx::Error::Io(source) => {
            if is_unambiguous_network_io_error(&source) {
                TestPgError::Unavailable(TestPgSkipReason::PostgresUnavailable)
            } else {
                TestPgError::Sqlx(sqlx::Error::Io(source))
            }
        }
        sqlx::Error::Configuration(_) | sqlx::Error::Tls(_) => TestPgError::BadUrl(err.to_string()),
        _ => TestPgError::Sqlx(err),
    }
}

fn is_authentication_sqlstate(code: &str) -> bool {
    matches!(code, "28000" | "28P01")
}

fn classify_docker_initialization_error(
    err: &ClientError,
    explicit_docker_host: bool,
) -> TestPgError {
    match err {
        ClientError::Init(_) if explicit_docker_host => TestPgError::Container(err.to_string()),
        ClientError::Init(BollardError::SocketNotFoundError(_)) => {
            TestPgError::Unavailable(TestPgSkipReason::DockerUnavailable)
        }
        ClientError::Init(source) if docker_network_unavailable(source) => {
            TestPgError::Unavailable(TestPgSkipReason::DockerUnavailable)
        }
        _ => TestPgError::Container(err.to_string()),
    }
}

fn classify_container_error(err: &testcontainers::TestcontainersError) -> TestPgError {
    match err {
        testcontainers::TestcontainersError::Client(ClientError::PullImage {
            err: source, ..
        }) if docker_network_unavailable(source) => {
            TestPgError::Unavailable(TestPgSkipReason::ImagePullUnavailable)
        }
        _ => TestPgError::Container(err.to_string()),
    }
}

fn docker_network_unavailable(err: &BollardError) -> bool {
    match err {
        BollardError::HyperLegacyError { err } => error_chain_contains_network_io(err),
        BollardError::IOError { err } => is_unambiguous_network_io_error(err),
        BollardError::HyperResponseError { err } => error_chain_contains_network_io(err),
        _ => false,
    }
}

fn error_chain_contains_network_io(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(error) = current {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(is_unambiguous_network_io_error)
        {
            return true;
        }
        current = std::error::Error::source(error);
    }
    false
}

fn validate_db_name(name: &str) -> Result<(), TestPgError> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(TestPgError::BadDbName(name.to_owned()));
    }
    Ok(())
}

fn unique_db_name(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() % 1_000_000);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed) % 1000;
    format!(
        "t_{}_{}_{}_{seq}",
        sanitize_tag(tag),
        std::process::id(),
        nanos
    )
}

fn sanitize_tag(tag: &str) -> String {
    let cleaned: String = tag
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches('_').chars().take(20).collect()
}

/// Replaces the database component of an admin URL, preserving credentials
/// and query parameters, so per-test URLs work against both env servers and
/// containers.
fn database_url(admin_url: &str, db: &str) -> String {
    match url_components(admin_url) {
        Some((prefix, _old, suffix)) => format!("{prefix}{db}{suffix}"),
        None => format!("{admin_url}?options=dbname%3D{db}"),
    }
}

/// Splits `scheme://creds@host:port/DB?query` into `(through-slash, DB,
/// ?query)` if the URL carries a path component.
fn url_components(url: &str) -> Option<(String, String, String)> {
    let scheme_end = url.find("://")?;
    let (scheme, rest) = url.split_at(scheme_end + 3);
    let (authority, path_and_query) = {
        let i = rest.find('/')?;
        (&rest[..i], &rest[i + 1..])
    };
    let (db, suffix) = match path_and_query.find('?') {
        Some(i) => (&path_and_query[..i], &path_and_query[i..]),
        None => (path_and_query, ""),
    };
    Some((
        format!("{scheme}{authority}/"),
        db.to_owned(),
        suffix.to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_error(source: ClientError) -> testcontainers::TestcontainersError {
        testcontainers::TestcontainersError::Client(source)
    }

    fn io_source(kind: std::io::ErrorKind) -> BollardError {
        BollardError::IOError {
            err: std::io::Error::new(kind, "test transport failure"),
        }
    }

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
    fn admin_skips_are_limited_to_network_unavailability() {
        let err = classify_admin_error(sqlx::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "test connection failure",
        )));
        assert!(matches!(
            err,
            TestPgError::Unavailable(TestPgSkipReason::PostgresUnavailable)
        ));

        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let err = classify_admin_error(sqlx::Error::Io(std::io::Error::new(
                kind,
                "test permanent or ambiguous failure",
            )));
            assert!(matches!(err, TestPgError::Sqlx(_)), "{kind:?}");
        }

        assert!(matches!(
            classify_admin_error(sqlx::Error::PoolTimedOut),
            TestPgError::Sqlx(_)
        ));
        let err = classify_admin_error(sqlx::Error::Configuration("bad URL".into()));
        assert!(matches!(err, TestPgError::BadUrl(_)));
    }

    #[test]
    fn database_errors_distinguish_authentication_transient_and_permanent_failures() {
        for code in ["28P01", "28000"] {
            for transient in [false, true] {
                assert!(matches!(
                    classify_admin_error(db_error(code, transient)),
                    TestPgError::Authentication(_)
                ));
            }
        }
        for (code, transient) in [("57P03", true), ("53300", true)] {
            assert!(matches!(
                classify_admin_error(db_error(code, transient)),
                TestPgError::Unavailable(TestPgSkipReason::PostgresUnavailable)
            ));
        }
        for transient in [false, true] {
            assert!(matches!(
                classify_admin_error(db_error("08006", transient)),
                TestPgError::Unavailable(TestPgSkipReason::PostgresUnavailable)
            ));
        }
        for code in ["08000", "08004", "08007", "08P01", "23505", "custom"] {
            for transient in [false, true] {
                assert!(
                    matches!(
                        classify_admin_error(db_error(code, transient)),
                        TestPgError::Sqlx(_)
                    ),
                    "{code} with transient={transient}"
                );
            }
        }
        for code in ["53300", "57P03"] {
            assert!(matches!(
                classify_admin_error(db_error(code, false)),
                TestPgError::Sqlx(_)
            ));
        }
    }

    const SKIP_POLICY_CHILD: &str = "LIBREDEV_DB_SKIP_POLICY_CHILD";
    const SKIP_POLICY_TEST: &str =
        "testutil::tests::dependency_skip_policy_is_narrow_and_ci_never_skips";

    fn unused_local_addr() -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    fn sqlstate_error_url(code: &str, severity: &str) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let code = code.to_owned();
        let severity = severity.to_owned();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let length = usize::try_from(u32::from_be_bytes(length)).unwrap();
            assert!((4..=4096).contains(&length));
            let mut startup = vec![0; length - 4];
            stream.read_exact(&mut startup).unwrap();

            let severity = format!("{severity}\0");
            let mut payload = Vec::new();
            for (field, value) in [(b'S', severity.as_str()), (b'V', severity.as_str())] {
                payload.push(field);
                payload.extend_from_slice(value.as_bytes());
            }
            for (field, value) in [
                (b'C', code.as_bytes()),
                (b'M', b"database reported a startup failure".as_slice()),
            ] {
                payload.push(field);
                payload.extend_from_slice(value);
                payload.push(0);
            }
            payload.push(0);
            stream.write_all(b"E").unwrap();
            stream
                .write_all(&u32::try_from(payload.len() + 4).unwrap().to_be_bytes())
                .unwrap();
            stream.write_all(&payload).unwrap();
        });
        (
            format!("postgres://user:wrong@{addr}/postgres?sslmode=disable"),
            server,
        )
    }

    /// Expected wire severity and SQLSTATE for each socket-backed child case.
    fn expected_database_error(case: &str) -> (sqlx::postgres::PgSeverity, &'static str) {
        match case {
            "protocol-local" => (sqlx::postgres::PgSeverity::Fatal, "08P01"),
            "arbitrary-local" => (sqlx::postgres::PgSeverity::Fatal, "ZZZ99"),
            "error-transient-local" => (sqlx::postgres::PgSeverity::Error, "57P03"),
            "error-auth-local" => (sqlx::postgres::PgSeverity::Error, "28P01"),
            _ => unreachable!("only socket cases call this"),
        }
    }

    /// Asserts that a matrix child saw exactly the classification prescribed
    /// by its case name.
    fn check_skip_policy_child(case: &str, result: Result<Option<TestPg>, TestPgError>) {
        match (result, case) {
            (Ok(None), "explicit-local")
            | (Err(TestPgError::Unavailable(_)), "explicit-ci")
            | (Err(TestPgError::Container(_)), "docker-local" | "docker-ci")
            | (Err(TestPgError::Authentication(_)), "auth-local" | "error-auth-local")
            | (Err(TestPgError::BadUrl(_)), "empty-local") => {}
            (Err(TestPgError::Sqlx(sqlx::Error::Io(err))), "socket-local")
                if err.kind() == std::io::ErrorKind::NotFound => {}
            (
                Err(TestPgError::Sqlx(sqlx::Error::Database(err))),
                "protocol-local" | "arbitrary-local" | "error-transient-local",
            ) => {
                let (severity, code) = expected_database_error(case);
                let pg = err
                    .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
                    .expect("expected a Postgres database error");
                assert_eq!(pg.severity(), severity);
                assert_eq!(err.code().as_deref(), Some(code));
            }
            (Ok(None), _) => panic!("{case} dependency failure was skipped"),
            (Err(TestPgError::Unavailable(_)), _) => {
                panic!("{case} failure received the broad unavailable classification");
            }
            (Err(err), _) => panic!("{case} returned the wrong error: {err}"),
            (Ok(Some(_)), _) => panic!("{case} dependency unexpectedly started"),
        }
    }

    #[test]
    fn dependency_skip_policy_is_narrow_and_ci_never_skips() {
        if let Ok(case) = std::env::var(SKIP_POLICY_CHILD) {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(TestPg::start_or_skip());
            check_skip_policy_child(&case, result);
            return;
        }

        for case in [
            "explicit-local",
            "explicit-ci",
            "empty-local",
            "docker-local",
            "docker-ci",
            "socket-local",
            "auth-local",
            "protocol-local",
            "arbitrary-local",
            "error-transient-local",
            "error-auth-local",
        ] {
            let addr = unused_local_addr();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    SKIP_POLICY_TEST,
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SKIP_POLICY_CHILD, case)
                .env_remove("LIBREDEV_TEST_PG")
                .env_remove("DOCKER_HOST")
                .env_remove("CI");
            let mut error_server = None;
            let sqlstate = match case {
                "explicit-local" | "explicit-ci" => {
                    command.env(
                        "LIBREDEV_TEST_PG",
                        format!("postgres://user:pass@{addr}/postgres?sslmode=disable"),
                    );
                    None
                }
                "empty-local" => {
                    command.env("LIBREDEV_TEST_PG", "");
                    command.env("DOCKER_HOST", format!("tcp://{addr}"));
                    None
                }
                "docker-local" | "docker-ci" => {
                    command.env("DOCKER_HOST", format!("tcp://{addr}"));
                    None
                }
                "socket-local" => {
                    let socket_dir = std::env::temp_dir()
                        .join(format!("libredev-db-missing-socket-{}", std::process::id()));
                    command.env(
                        "LIBREDEV_TEST_PG",
                        format!(
                            "postgres://user@{}/postgres?sslmode=disable",
                            socket_dir.to_string_lossy().replace('/', "%2F")
                        ),
                    );
                    None
                }
                "auth-local" => Some(("28P01", "FATAL")),
                "protocol-local" => Some(("08P01", "FATAL")),
                "arbitrary-local" => Some(("ZZZ99", "FATAL")),
                "error-transient-local" => Some(("57P03", "ERROR")),
                "error-auth-local" => Some(("28P01", "ERROR")),
                _ => unreachable!("unknown child case"),
            };
            if let Some((code, severity)) = sqlstate {
                let (url, server) = sqlstate_error_url(code, severity);
                command.env("LIBREDEV_TEST_PG", url);
                error_server = Some(server);
            }
            if case.ends_with("-ci") {
                command.env("CI", "1");
            }
            let output = command.output().unwrap();
            if let Some(server) = error_server {
                server.join().unwrap();
            }
            assert!(
                output.status.success(),
                "{case} child policy test failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn image_pull_skips_only_positive_network_failures() {
        for kind in [
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::NetworkUnreachable,
        ] {
            let err = client_error(ClientError::PullImage {
                descriptor: "postgres:17-alpine".to_owned(),
                err: io_source(kind),
            });
            assert!(matches!(
                classify_container_error(&err),
                TestPgError::Unavailable(TestPgSkipReason::ImagePullUnavailable)
            ));
        }

        for status_code in [408, 429, 500, 503, 401, 404] {
            let err = client_error(ClientError::PullImage {
                descriptor: "postgres:17-alpine".to_owned(),
                err: BollardError::DockerResponseServerError {
                    status_code,
                    message: "registry or mirror rejected the request".to_owned(),
                },
            });
            assert!(
                matches!(classify_container_error(&err), TestPgError::Container(_)),
                "HTTP {status_code}"
            );
        }

        for source in [
            BollardError::RequestTimeoutError,
            io_source(std::io::ErrorKind::TimedOut),
            io_source(std::io::ErrorKind::NotFound),
        ] {
            let err = client_error(ClientError::PullImage {
                descriptor: "postgres:17-alpine".to_owned(),
                err: source,
            });
            assert!(matches!(
                classify_container_error(&err),
                TestPgError::Container(_)
            ));
        }
    }

    #[test]
    fn docker_skip_is_limited_to_default_socket_absence_and_network_preflight() {
        let err = ClientError::Init(io_source(std::io::ErrorKind::ConnectionRefused));
        assert!(matches!(
            classify_docker_initialization_error(&err, false),
            TestPgError::Unavailable(TestPgSkipReason::DockerUnavailable)
        ));
        assert!(matches!(
            classify_docker_initialization_error(&err, true),
            TestPgError::Container(_)
        ));

        let err = ClientError::Init(BollardError::SocketNotFoundError(
            "/var/run/docker.sock".to_owned(),
        ));
        assert!(matches!(
            classify_docker_initialization_error(&err, false),
            TestPgError::Unavailable(TestPgSkipReason::DockerUnavailable)
        ));
        assert!(matches!(
            classify_docker_initialization_error(&err, true),
            TestPgError::Container(_)
        ));

        for source in [
            io_source(std::io::ErrorKind::InvalidInput),
            io_source(std::io::ErrorKind::NotFound),
            BollardError::RequestTimeoutError,
            BollardError::DockerResponseServerError {
                status_code: 500,
                message: "daemon configuration failure".to_owned(),
            },
        ] {
            let err = ClientError::Init(source);
            assert!(matches!(
                classify_docker_initialization_error(&err, false),
                TestPgError::Container(_)
            ));
        }

        for source in [
            ClientError::CreateContainer(io_source(std::io::ErrorKind::ConnectionRefused)),
            ClientError::StartContainer(io_source(std::io::ErrorKind::ConnectionRefused)),
        ] {
            let err = client_error(source);
            assert!(matches!(
                classify_container_error(&err),
                TestPgError::Container(_)
            ));
        }
    }

    #[test]
    fn postgres_startup_wait_failures_are_hard_errors() {
        use testcontainers::core::error::WaitContainerError;

        for source in [
            WaitContainerError::StartupTimeout,
            WaitContainerError::Unhealthy,
            WaitContainerError::StateUnavailable,
            WaitContainerError::UnexpectedExitCode {
                expected: 0,
                actual: Some(1),
            },
        ] {
            let err = testcontainers::TestcontainersError::WaitContainer(source);
            assert!(matches!(
                classify_container_error(&err),
                TestPgError::Container(_)
            ));
        }
    }

    #[test]
    fn database_url_preserves_credentials_and_query() {
        assert_eq!(
            database_url(
                "postgres://user:pass@localhost:5432/postgres?sslmode=disable",
                "fresh_db"
            ),
            "postgres://user:pass@localhost:5432/fresh_db?sslmode=disable"
        );
    }
}
