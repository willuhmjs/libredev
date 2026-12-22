//! Cluster fixtures: real Postgres (`libredev_db::TestPg`, kept alive for
//! the whole test) plus the server, either spawned as the REAL `libredev
//! server` binary ([`cli_server_invocation`], what golden leg 1 runs) or
//! booted in-process on an ephemeral loopback port through the single
//! production assembly path ([`start_cluster`], what legs 2-4 keep, since
//! they read the pool handle and the assembled `AppState` directly).
//!
//! Committed entrypoint chain used by the in-process fixture:
//!
//! - `libredev_server::boot::assemble_with` -
//!   `crates/libredev-server/src/boot.rs:200`; the same path the CLI server
//!   verb runs (`connect_pool` -> `assemble_with` -> bind -> serve), so the
//!   harness exercises production assembly instead of a hand-rolled
//!   `AppState` (startup migrations, root-key fan-out into the agent
//!   keyring / token hasher / secrets keyring, mesh wiring, sweepers).
//! - `libredev_server::bind_listener` - `lib.rs`.
//! - `libredev_server::serve_with_graceful_shutdown` - `lib.rs`; the crate's
//!   own doc calls this the seam tests use. It assembles
//!   `router::base_router`, which nests `api_router` with the live domain
//!   routers (authn bootstrap, workspaces, builds, templates, agents,
//!   terminal, mesh).
//!
//! The spawned path runs the delivered binary end to end
//! (`crates/libredev-cli/src/lib.rs` `server_start`: `guard_root_key_policy`
//! -> `boot::connect_pool` -> `boot::assemble_with` -> `bind_listener` ->
//! `serve`), proven separately by
//! `crates/libredev-cli/tests/server.rs::spawned_binary_boots_bootstraps_and_drains`.
//! The binary resolves its whole boot from an explicit env matrix (see
//! [`cli_server_invocation`]): fresh `TestPg` database with the startup
//! migrations run by the binary itself, the same deterministic 64-hex root
//! key the fixture uses, probed-free loopback ports for both the public and
//! the ops listener, and the `LIBREDEV_SETUP_TOKEN`-configured first-run
//! token (the catalog binding `initial_setup.setup_token`; decision C11
//! also generates a stderr-printed one-time token when none is configured,
//! and every harness configures one so it presents a known value).
//!
//! Deployment choices that keep the fixture faithful: a fixed 64-hex
//! `secret_key` (the durable boot path of `boot::decide_boot`, deterministic
//! across legs, never `--dangerous-ephemeral-auth`) and `postgres.url` set
//! to the fresh database (`Deployment::validate` requires it;
//! `libredev-config/src/lib.rs:2697`). The admin is created through the
//! real `POST /api/v1/bootstrap` first-account API (decision F7: no seeded
//! admin). The auth store is the durable `PgAuthStore`
//! (`boot::PG_AUTH_STORE_WIRED == true`), so the bootstrap owner, its org,
//! owner role, and membership land in the fixture database itself.
//!
//! Ops ports: nothing here binds the fixed health (:9120) / metrics (:9121)
//! listeners. `serve()` (the binary path) always binds the dedicated health
//! ops listener, so the spawned leg remaps it to a probed-free port through
//! `LIBREDEV_HEALTHCHECK_ADDRESS`; the metrics listener stays off
//! (`metrics.enable` defaults to false). The in-process path never binds an
//! ops listener at all (`serve_with_graceful_shutdown` serves the public
//! listener alone). Every leg uses ephemeral loopback ports and
//! `/api/v1/*` paths.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use libredev_db::{FreshDb, TestPg};
use libredev_server::{
    AppState, ServeError, ServerOptions, bind_listener, boot, serve_with_graceful_shutdown,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

use super::{ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_USERNAME, FixtureDir, HarnessError, HarnessResult};

/// Upper bound on waiting for the in-process server to answer `/healthz`.
const READINESS_TIMEOUT: Duration = Duration::from_secs(20);
/// Upper bound on the graceful drain (`ServerOptions::shutdown_timeout`
/// defaults to 30s, spec 21 section 2.5).
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(35);
/// Upper bound from spawning the binary to a live `/healthz`: unlike the
/// in-process fixture (where `assemble_with` returns post-migration), the
/// spawned binary runs the full startup migration set against an empty
/// database before it binds anything.
const SPAWN_READINESS_TIMEOUT: Duration = Duration::from_secs(90);
/// Upper bound for the dedicated ops health listener to answer after the
/// main listener does (`serve()` spawns it concurrently).
const OPS_READINESS_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound on the spawned binary's graceful drain after SIGTERM
/// (`ServerOptions::shutdown_timeout` defaults to 30s).
const SPAWN_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(60);
/// First-run setup token the spawned leg CONFIGURES
/// (`LIBREDEV_SETUP_TOKEN` -> `initial_setup.setup_token`) and presents to
/// `POST /api/v1/bootstrap`, proving the token gate is wired end to end.
const SETUP_TOKEN: &str = "golden-path-setup-token-2026";

/// A live golden-path cluster. Dropping without [`TestCluster::stop`] leaves
/// the container to `TestPg`'s teardown and aborts nothing, so tests should
/// call `stop` explicitly to also drop the fresh database.
pub struct TestCluster {
    /// `http://127.0.0.1:<port>` base for every fixture call.
    pub base_url: String,
    /// Session token minted by the real bootstrap/login path.
    pub admin_token: String,
    pub http: reqwest::Client,
    /// The assembled state the router actually serves with. Legs read
    /// services off it (for example `state.agents.keyring`, the verification
    /// ring mounted at boot) so fixtures never duplicate a key constant.
    pub state: AppState,
    pool: PgPool,
    fresh: FreshDb,
    // Keeping the TestPg alive keeps the testcontainers postgres:17-alpine
    // container (or the LIBREDEV_TEST_PG admin URL validation) alive for the
    // entire leg, per the TestPg convention in
    // `crates/libredev-db/src/testutil.rs`. The field is never read; its
    // Drop is the point.
    #[allow(dead_code)]
    pg: TestPg,
    assembly: Option<boot::ServerAssembly>,
    shutdown: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<Result<(), ServeError>>>,
}

impl TestCluster {
    /// Postgres pool over the migrated fixture database (the same handle the
    /// server's `AppState.db` clones).
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Drives the committed graceful-shutdown future, stops the assembly's
    /// background sweepers, then drops the fixture database. The `TestPg`
    /// backing store is torn down when the value is dropped.
    pub async fn stop(mut self) -> HarnessResult<()> {
        if let Some(sender) = self.shutdown.take() {
            let _ = sender.send(());
        }
        if let Some(server) = self.server.take() {
            match tokio::time::timeout(SHUTDOWN_TIMEOUT, server).await {
                Ok(joined) => {
                    joined
                        .map_err(|error| HarnessError::Other(format!("server task: {error}")))??;
                }
                Err(_) => {
                    return Err(HarnessError::Other(
                        "server did not finish the bounded drain sequence in time".to_owned(),
                    ));
                }
            }
        }
        if let Some(mut assembly) = self.assembly.take() {
            assembly.abort_sweepers();
        }
        self.pool.close().await;
        self.fresh.destroy().await?;
        Ok(())
    }
}

/// GET `/api/v1/health` (sectioned report) with a bearer token; shared by
/// both cluster surfaces.
async fn health_report_at(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
) -> HarnessResult<Value> {
    let response = http
        .get(format!("{base_url}/api/v1/health"))
        .bearer_auth(token)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    if !status.is_success() {
        return Err(HarnessError::Other(format!(
            "GET /api/v1/health answered {status}: {body}"
        )));
    }
    Ok(body)
}

/// Honest mount probe against either cluster surface (see
/// `SpawnedServer::route_mounted`).
async fn route_mounted_at(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    method: reqwest::Method,
    path: &str,
) -> HarnessResult<bool> {
    let response = http
        .request(method, format!("{base_url}{path}"))
        .bearer_auth(token)
        .send()
        .await?;
    Ok(response.status() != reqwest::StatusCode::NOT_FOUND)
}

/// Boot sequence: fresh database -> `boot::assemble_with` (the production
/// assembly, including startup migrations and the root-key fan-out) ->
/// `serve_with_graceful_shutdown` on a loopback:0 listener -> `/healthz`
/// readiness -> `POST /api/v1/bootstrap` first admin.
pub async fn start_cluster(tag: &str) -> HarnessResult<TestCluster> {
    let pg = TestPg::start().await?;
    let fresh = pg.fresh_db(tag).await?;
    let pool = fresh.pool().await?;

    let mut deployment = libredev_config::Deployment::default();
    // `validate()` requires the URL even though the pool is handed over
    // directly; keeping both pointed at the fresh database mirrors what
    // `boot::connect_pool` would produce from the same deployment.
    deployment.postgres.url = Some(libredev_config::SecretString::new(fresh.url.clone()));
    // Durable boot path with deterministic key material (never the
    // --dangerous-ephemeral-auth escape hatch): every key surface (agent
    // keyring, token hasher, secrets envelope) fans out from this root.
    deployment.secret_key = Some(
        libredev_config::SecretKey::parse(&"ab".repeat(32))
            .expect("64 hex characters are a valid root key"),
    );
    deployment.mesh.enable = true;
    // Decision C11: bootstrap requires the applicable token. Configure the
    // fixture's own token (same value the spawned leg passes via
    // `LIBREDEV_SETUP_TOKEN`) instead of depending on the stderr-printed
    // one-time token; in-process fixtures read the configured value from
    // their own Deployment.
    deployment.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));

    // Rate limiting off for the fixture (ServerOptions documents "zero
    // disables the limiter"); the metrics listener stays off so the run
    // never touches the 9121 ops port.
    let options = ServerOptions {
        rate_limit_per_minute: 0,
        ..ServerOptions::default()
    };
    let assembly = boot::assemble_with(deployment, pool.clone(), options).await?;
    let state = assembly.state.clone();

    let bind: std::net::SocketAddr = "127.0.0.1:0"
        .parse()
        .map_err(|error| HarnessError::Other(format!("bind address: {error}")))?;
    let listener: TcpListener = bind_listener(bind).await?;
    let addr = listener.local_addr()?;
    let (sender, released) = oneshot::channel::<()>();
    let serve_state = state.clone();
    let server = tokio::spawn(async move {
        serve_with_graceful_shutdown(serve_state, listener, async move {
            let _ = released.await;
        })
        .await
    });

    let base_url = format!("http://{addr}");
    let http = reqwest::Client::new();
    wait_for_healthz(&http, &base_url).await?;

    // Real first-account path (spec 23 section 1.4 libredev translation:
    // POST /api/v1/bootstrap returns the user plus a session token; the
    // auth store is durable, so owner/org/role rows live in Postgres).
    let response = http
        .post(format!("{base_url}/api/v1/bootstrap"))
        .json(&json!({
            "setup_token": SETUP_TOKEN,
            "email": ADMIN_EMAIL,
            "username": ADMIN_USERNAME,
            "password": ADMIN_PASSWORD,
        }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    if status != reqwest::StatusCode::CREATED {
        return Err(HarnessError::Other(format!(
            "POST /api/v1/bootstrap answered {status}: {body}"
        )));
    }
    let admin_token = body["session_token"]
        .as_str()
        .ok_or_else(|| HarnessError::Other(format!("bootstrap response lacks token: {body}")))?
        .to_owned();

    Ok(TestCluster {
        base_url,
        admin_token,
        http,
        state,
        pool,
        fresh,
        pg,
        assembly: Some(assembly),
        shutdown: Some(sender),
        server: Some(server),
    })
}

/// Polls the static liveness probe (`GET /healthz`; no auth, no DB) until it
/// answers 200 or the readiness deadline expires.
async fn wait_for_healthz(http: &reqwest::Client, base_url: &str) -> HarnessResult<()> {
    let deadline = tokio::time::Instant::now() + READINESS_TIMEOUT;
    loop {
        match http.get(format!("{base_url}/healthz")).send().await {
            Ok(response) if response.status().is_success() => return Ok(()),
            Ok(_) | Err(_) if tokio::time::Instant::now() >= deadline => {
                return Err(HarnessError::Other(format!(
                    "server did not become live on {base_url} within {}s",
                    READINESS_TIMEOUT.as_secs()
                )));
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// Locates the `libredev` server binary: `LIBREDEV_TEST_SERVER_BIN` (what
/// `scripts/gate-golden.sh` exports) first, then the workspace build output.
/// `CARGO_BIN_EXE_*` is not usable here: `libredev-cli` is not a
/// dev-dependency of this test target.
pub fn server_binary() -> HarnessResult<PathBuf> {
    if let Some(path) = std::env::var_os("LIBREDEV_TEST_SERVER_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(HarnessError::Other(format!(
            "LIBREDEV_TEST_SERVER_BIN points at a missing file ({}); build \
             `cargo build -p libredev-cli --bin libredev` (scripts/gate-golden.sh does)",
            path.display()
        )));
    }
    super::find_built_binary("libredev").ok_or_else(|| {
        HarnessError::Other(
            "libredev server binary not built; run scripts/gate-golden.sh".to_owned(),
        )
    })
}

/// Asks the OS for two DISTINCT currently-free loopback ports (public and
/// ops listener). Both probe listeners are held simultaneously before
/// release so the two ports cannot collide; legs never bind the fixed ops
/// ports, and the drop-then-spawn race is the standard accepted cost of the
/// probe.
async fn probe_free_loopback_ports() -> HarnessResult<(u16, u16)> {
    let first = TcpListener::bind("127.0.0.1:0").await?;
    let second = TcpListener::bind("127.0.0.1:0").await?;
    let ports = (first.local_addr()?.port(), second.local_addr()?.port());
    drop((first, second));
    Ok(ports)
}

/// The real `libredev server` child process, booted against a fresh `TestPg`
/// database and bootstrapped through the public API. Dropping without
/// [`SpawnedServer::stop`] kills the child (best effort), so a leg that
/// panics mid-assertion never leaks a bound port onto the host.
pub struct SpawnedServer {
    /// `http://127.0.0.1:<probed>` base for every leg call.
    pub base_url: String,
    /// Session token minted by the real bootstrap API.
    pub admin_token: String,
    pub http: reqwest::Client,
    child: std::process::Child,
    log_path: PathBuf,
    /// Scratch dir holding the child's log and isolated config dir; its
    /// lifetime must cover the child's.
    #[allow(dead_code)]
    scratch: FixtureDir,
    fresh: FreshDb,
    /// Kept alive for the leg, per the `TestPg` convention; Drop is the point.
    #[allow(dead_code)]
    pg: TestPg,
}

impl SpawnedServer {
    /// GET `/api/v1/health` as the bootstrap admin (sectioned report).
    pub async fn health_report(&self) -> HarnessResult<Value> {
        health_report_at(&self.http, &self.base_url, &self.admin_token).await
    }

    /// Honest mount probe (see [`TestCluster::route_mounted`]).
    pub async fn route_mounted(&self, method: reqwest::Method, path: &str) -> HarnessResult<bool> {
        route_mounted_at(&self.http, &self.base_url, &self.admin_token, method, path).await
    }

    /// The child's captured stdout and stderr (boot announcements plus
    /// tracing).
    pub fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_else(|error| {
            format!(
                "<server log {} unreadable: {error}>",
                self.log_path.display()
            )
        })
    }

    /// Dumps the captured log into test output (failure paths call this so
    /// child-side diagnostics are never lost).
    pub fn surface_log(&self) {
        eprintln!(
            "golden-path server log ({}):\n{}",
            self.log_path.display(),
            self.read_log()
        );
    }

    /// SIGTERM, bounded wait for the graceful drain (spec 11 maps a drained
    /// service stop to exit 0), then drops the fixture database. The
    /// `TestPg` backing store is torn down when the value is dropped.
    ///
    /// SIGTERM goes through the POSIX `kill` utility because
    /// `libredev-server` carries no `libc`/`nix` dev-dependency.
    pub async fn stop(mut self) -> HarnessResult<()> {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill")
            .args(["-TERM", pid.as_str()])
            .status()?;
        let deadline = tokio::time::Instant::now() + SPAWN_SHUTDOWN_TIMEOUT;
        let status = loop {
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.surface_log();
                return Err(HarnessError::Other(format!(
                    "spawned server never finished the graceful drain after \
                     SIGTERM (waited {}s)",
                    SPAWN_SHUTDOWN_TIMEOUT.as_secs()
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        self.surface_log();
        if !sent.success() {
            return Err(HarnessError::Other(format!(
                "`kill -TERM {pid}` reported failure: {sent}"
            )));
        }
        if !status.success() {
            return Err(HarnessError::Other(format!(
                "spawned server exited {status} after SIGTERM; spec 11 maps a \
                 drained service stop to exit 0"
            )));
        }
        self.fresh.destroy().await?;
        Ok(())
    }
}

impl Drop for SpawnedServer {
    fn drop(&mut self) {
        // Best-effort: never leak the child (or its ephemeral binds).
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The golden loop starts with one `libredev server` command (spec 23
/// section 1.2): spawn the BUILT binary against a fresh `TestPg` database and
/// return the live handle. The CLI-SERVER proof in
/// `crates/libredev-cli/tests/server.rs` (same env discipline) established
/// this flow end to end; the seam formerly gated by `Blocked` is gone.
///
/// Spawn env matrix (a clean process env; nothing else leaks in):
/// `LIBREDEV_PG_CONNECTION_URL` (fresh, unmigrated database; the binary
/// runs the startup migrations itself), `LIBREDEV_SECRET_KEY` (the same
/// deterministic root key as the in-process fixture), `LIBREDEV_HTTP_ADDRESS`
/// and `LIBREDEV_HEALTHCHECK_ADDRESS` (probed-free loopback ports; legs
/// never bind :9120/:9121), `LIBREDEV_SETUP_TOKEN` (the configured
/// first-run token the bootstrap must present),
/// `LIBREDEV_DANGEROUS_DISABLE_RATE_LIMITS` (fixture parity with
/// `ServerOptions::rate_limit_per_minute == 0`), `LIBREDEV_CONFIG_DIR`
/// (isolated; no ambient config file), `RUST_LOG=info`.
pub async fn cli_server_invocation(tag: &str) -> HarnessResult<SpawnedServer> {
    let binary = server_binary()?;
    let pg = TestPg::start().await?;
    let fresh = pg.fresh_db(tag).await?;

    let scratch = FixtureDir::new("server")?;
    let config_dir = scratch.path().join("config");
    std::fs::create_dir_all(&config_dir)?;
    let log_path = scratch.path().join("server.log");
    let log = std::fs::File::create(&log_path)?;
    let log_err = log.try_clone()?;
    let (http_port, health_port) = probe_free_loopback_ports().await?;
    let http_addr = format!("127.0.0.1:{http_port}");
    let health_addr = format!("127.0.0.1:{health_port}");

    let mut command = Command::new(&binary);
    command.env_clear();
    for key in ["PATH", "HOME", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
        .env("LIBREDEV_CONFIG_DIR", &config_dir)
        .env("LIBREDEV_PG_CONNECTION_URL", &fresh.url)
        .env("LIBREDEV_SECRET_KEY", "ab".repeat(32))
        .env("LIBREDEV_HTTP_ADDRESS", &http_addr)
        .env("LIBREDEV_HEALTHCHECK_ADDRESS", &health_addr)
        .env("LIBREDEV_SETUP_TOKEN", SETUP_TOKEN)
        .env("LIBREDEV_DANGEROUS_DISABLE_RATE_LIMITS", "true")
        .env("RUST_LOG", "info")
        .arg("server")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    let child = command.spawn()?;

    let mut server = SpawnedServer {
        base_url: format!("http://{http_addr}"),
        admin_token: String::new(),
        http: reqwest::Client::new(),
        child,
        log_path,
        scratch,
        fresh,
        pg,
    };

    // Readiness with an early-exit check: the binary must migrate the
    // fresh database before it binds, so this window covers the whole boot.
    let deadline = tokio::time::Instant::now() + SPAWN_READINESS_TIMEOUT;
    loop {
        if let Some(status) = server.child.try_wait()? {
            server.surface_log();
            return Err(HarnessError::Other(format!(
                "`libredev server` exited (status {status}) before answering \
                 GET {}/healthz",
                server.base_url
            )));
        }
        let live = matches!(
            server
                .http
                .get(format!("{}/healthz", server.base_url))
                .send()
                .await,
            Ok(response) if response.status().is_success()
        );
        if live {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            server.surface_log();
            return Err(HarnessError::Other(format!(
                "`libredev server` never answered GET {}/healthz within {}s",
                server.base_url,
                SPAWN_READINESS_TIMEOUT.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The dedicated ops health listener must answer on the REMAPPED address:
    // proof that `serve()` bound it through `LIBREDEV_HEALTHCHECK_ADDRESS`
    // without touching the fixed :9120 port.
    let ops_url = format!("http://{health_addr}/healthz");
    let ops_deadline = tokio::time::Instant::now() + OPS_READINESS_TIMEOUT;
    loop {
        if matches!(
            server.http.get(&ops_url).send().await,
            Ok(response) if response.status().is_success()
        ) {
            break;
        }
        if tokio::time::Instant::now() >= ops_deadline {
            server.surface_log();
            return Err(HarnessError::Other(format!(
                "ops listener never answered GET {ops_url} within {}s",
                OPS_READINESS_TIMEOUT.as_secs()
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The startup announcements (written before `serve()` accepted a
    // connection, line-flushed to the log) must name the actual binds.
    let log_text = server.read_log();
    let announcements = [
        "applied ".to_owned(),
        format!("is listening on http://{http_addr}"),
        format!("health probes: http://{health_addr}/"),
    ];
    for announcement in &announcements {
        if !log_text.contains(announcement.as_str()) {
            server.surface_log();
            return Err(HarnessError::Other(format!(
                "server log lacks the startup announcement {announcement:?}"
            )));
        }
    }

    // Real first-account path with the CONFIGURED setup token (decision F7:
    // no seeded admin; the token binding is catalog option
    // `initial_setup.setup_token`).
    let response = server
        .http
        .post(format!("{}/api/v1/bootstrap", server.base_url))
        .json(&json!({
            "setup_token": SETUP_TOKEN,
            "email": ADMIN_EMAIL,
            "username": ADMIN_USERNAME,
            "password": ADMIN_PASSWORD,
        }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    if status != reqwest::StatusCode::CREATED {
        server.surface_log();
        return Err(HarnessError::Other(format!(
            "POST /api/v1/bootstrap answered {status}: {body}"
        )));
    }
    let admin_token = body["session_token"]
        .as_str()
        .ok_or_else(|| HarnessError::Other(format!("bootstrap response lacks token: {body}")))?;
    admin_token.clone_into(&mut server.admin_token);
    Ok(server)
}

/// The cluster leg body (called from `tests/golden_path.rs`): start the REAL
/// `libredev server` binary against a fresh database, prove the health
/// report and the mounted domain routes for real, end to end through the
/// delivered command the spec-23 loop begins with.
pub async fn leg_server_boot() -> HarnessResult<()> {
    let cluster = cli_server_invocation("golden_boot").await?;
    let result: HarnessResult<()> = async {
        // The sectioned report must show a reachable database over the real
        // TestPg pool (spec 17 section 2.2).
        let report = cluster.health_report().await?;
        let sections = report["sections"].as_array().ok_or_else(|| {
            HarnessError::Other(format!("health report lacks sections: {report}"))
        })?;
        let database = sections
            .iter()
            .find(|section| section["section"] == json!("database"))
            .cloned()
            .ok_or_else(|| HarnessError::Other(format!("no database section: {report}")))?;
        if database["reachable"] != json!(true) {
            return Err(HarnessError::Other(format!(
                "database section unreachable through the booted pool: {database}"
            )));
        }

        // The domain routers are mounted by the real boot assembly (spec 23
        // section 3.2 step 3): templates and workspaces answer for the
        // admin session, and the agent control API demands a credential
        // instead of 404ing (a 401 is proof of the mounted auth middleware).
        for path in ["/api/v1/templates", "/api/v1/workspaces"] {
            if !cluster.route_mounted(reqwest::Method::GET, path).await? {
                return Err(HarnessError::Other(format!(
                    "GET {path} answers the router fallback 404; the spawned \
                     binary's base_router must mount the domain routers its boot \
                     assembly builds services for"
                )));
            }
        }
        if !cluster
            .route_mounted(reqwest::Method::POST, "/api/v1/agent/hello")
            .await?
        {
            return Err(HarnessError::Other(
                "POST /api/v1/agent/hello answers the fallback 404; router.rs \
                 agent_routes(state) merged at api_router must keep its mount"
                    .to_owned(),
            ));
        }
        Ok(())
    }
    .await;
    cluster.stop().await?;
    result
}
