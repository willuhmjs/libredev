//! Agent leg: a workspace agent that authenticates against the booted
//! server for real, plus the spawn seam for the real `libredev_agent`
//! binary.
//!
//! What this leg executes for real against [`TestCluster`] (nothing here
//! mocks the server):
//!
//! - Token minting through `libredev_agent_token::AgentToken::generate`,
//!   the same provider-side mint shape the agents lane hands out.
//! - Storage seeding through the full `organization -> user -> template ->
//!   template_version -> provisioner job -> workspace -> build job -> build
//!   -> resource -> agent` chain (ported from `tests/agents_api.rs`; a
//!   standalone `workspace_agents` row is not enough because
//!   `load_agent_context` joins resource -> build -> workspace -> template
//!   -> users and 401s on a missing link).
//! - The stored hash comes from the mounted service's own verification
//!   ring (`cluster.state.agents.keyring`, the boot-seeded
//!   `EphemeralKeyRing` fanned out from the deployment root key), so the
//!   auth path `AgentToken::parse` -> `keyring.lookup_hashes` -> exact
//!   `auth_token_hash` index lookup -> `load_agent_context` exercises
//!   end-to-end. `authn::tokens::TokenHasher` is NOT the agent verifier;
//!   hashing rows with it authenticates nothing.
//! - `POST /api/v1/agent/hello` over HTTP with the bearer token, asserting
//!   200 and the `first_connected_at` / `last_connected_at` liveness stamp
//!   the hello handler writes.
//! - [`AgentMeshNode`]: the terminal leg's simulated destination node. It
//!   joins the deployment's own coordinator exactly the way
//!   `crates/libredev-agent/src/mesh_attach.rs` does for the real binary
//!   (node id == agent id, destination hello, `UpsertSelf` with a loopback
//!   endpoint, `ReadyForHandshake` tunnel acks, scripted `terminal.v1` host
//!   behind a `DialHost` accept loop), so the server-side dial chain runs
//!   complete; only the PTY itself is scripted.
//!
//! The remaining seam is starting the real agent *binary*: the binary
//! lookup plus the bootstrap env contract are implemented below, but the
//! cross-crate token-format assertion cannot link yet (see
//! [`assert_agent_token_format_agreement`]).

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use libredev_agent_api::{HelloRequest, TerminalControl, TerminalInit};
use libredev_agent_token::AgentToken;
use libredev_mesh::{
    Node, TcpStreamListener,
    coordinator::{ConnectionHandle, FrameOutcome},
    dial::{
        AllowAllDials, DialError, DialHandler, DialHost, IncomingDial, MeshStream, StreamListener,
        TERMINAL_SERVICE,
    },
    protocol as pb,
};
use libredev_mesh_proto::{
    FRAME_CONTROL, FRAME_HELLO, FRAME_HELLO_ACK, FRAME_INIT, FRAME_INPUT, FRAME_OUTPUT,
    dial::{
        AUDIENCE, DIAL_KEYS_PATH, DialExpectations, DialScope, HelloDial, JtiSet, Jwks,
        verify_dial_jwt,
    },
};
use libredev_server::agents::KeyRing;
use sqlx::PgPool;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

use super::{Blocked, FixtureDir, HarnessError, HarnessResult, cluster::TestCluster};

/// Poll cadence for the database-side observation of agent progress.
const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Patience for one agent step (hello landing, heartbeat landing).
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// A seeded agent row plus its build-scoped plaintext token (the harness is
/// the only holder; the server stores only the hash, mirroring how the
/// provider hands the token to the workspace at apply time).
#[derive(Debug, Clone)]
pub struct AgentSeed {
    pub agent_id: Uuid,
    pub workspace_id: Uuid,
    pub token: String,
}

/// Seeds the full agent context chain and one `workspace_agents` row,
/// minting the token through `libredev-agent-token` and storing the hash
/// computed by `keyring`, which must be the ring the running server
/// verifies with (`TestCluster::state.agents.keyring`).
pub async fn seed_agent(pool: &PgPool, keyring: &dyn KeyRing) -> HarnessResult<AgentSeed> {
    let token = AgentToken::generate()
        .map_err(|error| HarnessError::Other(format!("mint agent token: {error}")))?;
    let hash = keyring
        .hash(&token)
        .map_err(|error| HarnessError::Other(format!("hash agent token: {error}")))?;

    // Static chain statements ported from tests/agents_api.rs::seed_chain;
    // load_agent_context walks resource -> build(job_id) -> workspace ->
    // template -> users, so every link must exist.
    let org = Uuid::now_v7();
    let user = Uuid::now_v7();
    let template = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    let version = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    let build_job = Uuid::now_v7();
    let build = Uuid::now_v7();
    let resource = Uuid::now_v7();
    let agent_id = Uuid::now_v7();

    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'golden-org')")
        .bind(org)
        .execute(pool)
        .await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status)
         VALUES ($1, 'golden-owner', 'owner@golden-path.test', 'owner', 'active')",
    )
    .bind(user)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, 'golden-template', 'terraform', $3)",
    )
    .bind(template)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(org)
    .bind(user)
    .bind(import_job)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
         VALUES ($1, $2, $3, $4, 'golden-ws')",
    )
    .bind(workspace)
    .bind(org)
    .bind(user)
    .bind(template)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(build_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(version)
    .bind(user)
    .bind(build_job)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name)
         VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource)
    .bind(build_job)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, architecture, operating_system)
         VALUES ($1, $2, 'golden-main', $3, 'unknown', 'linux')",
    )
    .bind(agent_id)
    .bind(resource)
    .bind(&hash)
    .execute(pool)
    .await?;

    Ok(AgentSeed {
        agent_id,
        workspace_id: workspace,
        token: token.as_str().clone(),
    })
}

/// Locates the agent binary: `LIBREDEV_TEST_AGENT_BIN` first, then the
/// workspace build output. The bin target is `libredev_agent`
/// (`crates/libredev-agent/Cargo.toml` `[[bin]]`); `CARGO_BIN_EXE_*` is not
/// usable because `libredev-agent` is not a dev-dependency of this test
/// target.
pub fn agent_binary() -> Result<PathBuf, Blocked> {
    if let Some(path) = std::env::var_os("LIBREDEV_TEST_AGENT_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(Blocked(
            "agent lane: LIBREDEV_TEST_AGENT_BIN points at a missing file; build \
             `cargo build -p libredev-agent --bin libredev_agent` (scripts/gate-golden.sh does)",
        ));
    }
    super::find_built_binary("libredev_agent").ok_or(Blocked(
        "agent lane: libredev_agent binary not built; run scripts/gate-golden.sh",
    ))
}

/// Cross-crate agreement proof for the token format: the agent binary's
/// validator (`crates/libredev-agent/src/config.rs` `canonical_agent_token`)
/// must accept exactly what the server's `authn::tokens::parse` accepts
/// (prefix `ldv_ag_`, 12-character base62 id, 43-character base64url secret
/// decoding to 32 bytes), so every harness-seeded `AgentToken::generate`
/// token passes both parsers. The boot wave wired `libredev-agent` as a
/// dev-dependency; a rejection here is canonical-format drift between the
/// crates and fails the leg outright.
pub fn assert_agent_token_format_agreement(token: &str) {
    assert!(
        libredev_agent::config::canonical_agent_token(token),
        "libredev-agent rejected the canonical agent token the server seeded: \
         format drift between libredev-agent/src/config.rs and \
         libredev-server authn::tokens::parse"
    );
}

/// Proves the mounted agent API authenticates the seeded token:
/// `POST /api/v1/agent/hello` with the bearer credential must answer 200
/// and the hello handler must stamp the row's liveness columns.
///
/// This used to be a 404-vs-mounted probe; the agent router is mounted by
/// the boot assembly now, so anything other than 200 is a real failure:
/// 404 means the BOOT mount regressed, 401 means this harness hashed the
/// row with a ring other than the mounted `state.agents.keyring`.
pub async fn assert_agent_auth_chain(cluster: &TestCluster, seed: &AgentSeed) -> HarnessResult<()> {
    let hello = HelloRequest {
        agent_version: "golden-path-harness".to_owned(),
        os: "linux".to_owned(),
        arch: "amd64".to_owned(),
        pid: std::process::id(),
        boot_id: Uuid::new_v4().to_string(),
        hostname: "golden-agent".to_owned(),
        capabilities: Vec::new(),
        resume: None,
    };
    let response = cluster
        .http
        .post(format!("{}/api/v1/agent/hello", cluster.base_url))
        .bearer_auth(&seed.token)
        .json(&hello)
        .send()
        .await?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        let body = response.text().await.unwrap_or_default();
        let explanation = match status {
            reqwest::StatusCode::NOT_FOUND => {
                "BOOT regression: /api/v1/agent/hello answers the fallback 404; \
                 router.rs must keep merging agent_routes(state)"
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                "harness misalignment: the seeded auth_token_hash does not match \
                 the mounted ring; seed through cluster.state.agents.keyring"
            }
            _ => "unexpected answer from the mounted agent API",
        };
        return Err(HarnessError::Other(format!(
            "{explanation}: {status} {body}"
        )));
    }
    // The hello handler stamps first_connected_at/last_connected_at in the
    // same UPDATE that recorded architecture/os (spec 07 epoch protocol).
    wait_agent_hello(cluster.pool(), seed.agent_id).await?;
    Ok(())
}

/// The running child plus its on-disk log (surfaced on failure paths).
pub struct AgentProcess {
    child: std::process::Child,
    log_path: PathBuf,
    /// Scratch state dir kept alive for the child's lifetime; dropped with
    /// the process handle.
    #[allow(dead_code)]
    scratch: FixtureDir,
}

impl AgentProcess {
    /// Spawns `libredev_agent` with the spec 23 section 2 two-variable
    /// bootstrap contract plus the loopback/insecure flags the fixture
    /// needs. Stdout/stderr land in `<scratch>/agent.log`.
    pub fn spawn(binary: &Path, cluster: &TestCluster, seed: &AgentSeed) -> HarnessResult<Self> {
        let scratch = FixtureDir::new("agent_state")?;
        let log_path = scratch.path().join("agent.log");
        let log = std::fs::File::create(&log_path)?;
        let log_err = log.try_clone()?;
        let child = std::process::Command::new(binary)
            .env("LIBREDEV_AGENT_URL", &cluster.base_url)
            .env("LIBREDEV_AGENT_TOKEN", &seed.token)
            .env("LIBREDEV_AGENT_ALLOW_INSECURE", "1")
            .env("LIBREDEV_AGENT_STATE_DIR", scratch.path())
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()?;
        Ok(Self {
            child,
            log_path,
            scratch,
        })
    }

    /// Dumps the captured agent log into test output (called on failures so
    /// child-side diagnostics are never lost).
    pub fn surface_log(&self) {
        match std::fs::read_to_string(&self.log_path) {
            Ok(text) => eprintln!(
                "golden-path agent log ({}):\n{text}",
                self.log_path.display()
            ),
            Err(error) => eprintln!("golden-path agent log unreadable: {error}"),
        }
    }

    /// Stops the child and returns its exit status string for assertions.
    pub fn stop(mut self) -> HarnessResult<String> {
        let _ = self.child.kill();
        let status = self.child.wait()?;
        self.surface_log();
        Ok(format!("{status}"))
    }
}

impl Drop for AgentProcess {
    fn drop(&mut self) {
        // Best-effort: never leak the child past the test process.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One row of the liveness view the DB gives this harness.
#[derive(Debug, sqlx::FromRow)]
struct AgentRow {
    first_connected_at: Option<DateTime<Utc>>,
    last_connected_at: Option<DateTime<Utc>>,
    lifecycle_state: String,
}

async fn fetch_agent_row(pool: &PgPool, agent_id: Uuid) -> HarnessResult<AgentRow> {
    Ok(sqlx::query_as::<_, AgentRow>(
        "SELECT first_connected_at, last_connected_at, lifecycle_state::text AS \
         lifecycle_state FROM workspace_agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_one(pool)
    .await?)
}

/// Waits until the agent's first authenticated touch landed
/// (`first_connected_at`, stamped by the hello/heartbeat liveness writes).
pub async fn wait_agent_hello(pool: &PgPool, agent_id: Uuid) -> HarnessResult<DateTime<Utc>> {
    let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
    loop {
        let row = fetch_agent_row(pool, agent_id).await?;
        if let Some(first) = row.first_connected_at {
            return Ok(first);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(HarnessError::Other(format!(
                "agent {agent_id} never reached the server: {row:?}"
            )));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Waits for a heartbeat after `hello_at` (`last_connected_at` strictly
/// newer, or a lifecycle state past `created`). Hello and heartbeat stamp
/// the same liveness columns today, so this probe accepts either signal;
/// the strict signal is the `agent_stats` table (0004 migration).
pub async fn wait_agent_heartbeat(
    pool: &PgPool,
    agent_id: Uuid,
    hello_at: DateTime<Utc>,
) -> HarnessResult<()> {
    let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
    loop {
        let row = fetch_agent_row(pool, agent_id).await?;
        let advanced = row.last_connected_at.is_some_and(|last| last > hello_at)
            || row.lifecycle_state != "created";
        if advanced {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(HarnessError::Other(format!(
                "agent {agent_id} hello landed but no heartbeat advanced the row: {row:?}"
            )));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// The agent leg body (called from `tests/golden_path.rs`). The server-side
/// auth chain runs for real; the leg stops at the honest cross-crate seam
/// before spawning the child, which is the last thing standing between this
/// leg and the full `hello -> manifest -> heartbeat` observation below.
pub async fn leg_agent_bootstrap() -> HarnessResult<()> {
    let cluster = super::cluster::start_cluster("golden_agent").await?;
    let result: HarnessResult<()> = async {
        // Mint + seed through the ring the running server verifies with.
        let seed = seed_agent(cluster.pool(), cluster.state.agents.keyring.as_ref()).await?;

        // Real proof: the mounted agent API authenticates this token and
        // the hello lands on the row.
        assert_agent_auth_chain(&cluster, &seed).await?;

        // Seam: the real binary. Lookup and spawn are implemented; the
        // format-agreement assertion must become a direct cross-crate call.
        let binary = agent_binary()?;
        assert_agent_token_format_agreement(&seed.token);

        // Loop the spec pins, executed once the seam above is a real check:
        // hello -> manifest -> heartbeat, observed through the DB rows.
        let agent = AgentProcess::spawn(&binary, &cluster, &seed)?;
        let hello_at = wait_agent_hello(cluster.pool(), seed.agent_id)
            .await
            .inspect_err(|_| agent.surface_log())?;
        wait_agent_heartbeat(cluster.pool(), seed.agent_id, hello_at)
            .await
            .inspect_err(|_| agent.surface_log())?;
        agent.stop()?;
        Ok(())
    }
    .await;
    cluster.stop().await?;
    result
}

/// The single scripted interaction the terminal leg runs (spec 23 section
/// 4): the line the browser sends and the line a `/bin/sh` session of this
/// shape evaluates it to. The simulated destination asserts the first and
/// replays the second; real shell evaluation belongs to the compose-only
/// real-binary posture (spawn the real `libredev_agent` with
/// `LIBREDEV_AGENT_MESH=1` instead of [`AgentMeshNode`]).
pub const ECHO_INPUT: &[u8] = b"echo libredev-$((6*7))\n";
pub const ECHO_OUTPUT: &[u8] = b"libredev-42\r\n";

/// The harness-side simulated agent mesh node for the terminal leg: a real
/// destination node on the deployment's coordinator (node id == agent id)
/// whose `terminal.v1` host is scripted. It mirrors the real attach loop in
/// `crates/libredev-agent/src/mesh_attach.rs` minus the WebSocket transport
/// (the coordinator is in this process, so the harness speaks to it through
/// `Coordinator::try_connect_for`, the same seam the mounted coordinate
/// route uses). Everything the server does per spec 37 - ticket, workspace
/// RBAC, liveness-gated grant mint, `DialGateway` coordination, direct TCP
/// dial, HELLO grant presentation, stream relay - runs unmodified.
pub struct AgentMeshNode {
    handle: ConnectionHandle,
    tunnel_acks: JoinHandle<()>,
    dial_host: JoinHandle<Result<(), DialError>>,
    sessions: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl AgentMeshNode {
    /// Joins `cluster`'s coordinator as `seed`'s destination node and
    /// starts the scripted terminal host for browser session `session`.
    /// Returns only after `UpsertSelf` was accepted, so a server dial that
    /// starts after this point always finds a live destination advertising
    /// a reachable loopback endpoint (no sleeps, no polling).
    pub async fn spawn(
        cluster: &TestCluster,
        seed: &AgentSeed,
        session: Uuid,
    ) -> HarnessResult<Self> {
        let coordinator = cluster
            .state
            .mesh_service
            .coordinator()
            .ok_or_else(|| HarnessError::Other("cluster booted with mesh.enable off".to_owned()))?
            .clone();
        let identity = Node::generate_for(seed.agent_id)
            .map_err(|error| HarnessError::Other(format!("mesh identity: {error}")))?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = listener.local_addr()?.to_string();

        let handle = coordinator
            .try_connect_for(seed.agent_id)
            .map_err(|error| HarnessError::Other(format!("mesh connect: {error}")))?;
        let outcome = handle
            .hello(&identity, None, 0, true)
            .await
            .map_err(|error| HarnessError::Other(format!("mesh hello: {error}")))?;
        if !matches!(outcome, FrameOutcome::Accepted) {
            return Err(HarnessError::Other(format!(
                "coordinator rejected the destination hello: {outcome:?}"
            )));
        }
        let init = timeout(STEP_TIMEOUT, handle.recv())
            .await
            .map_err(|_| HarnessError::Other("mesh hello was never answered".to_owned()))?
            .map_err(|error| HarnessError::Other(format!("mesh hello ack: {error}")))?;
        match init.msg {
            Some(pb::coord_response::Msg::Init(init))
                if init.node_id == seed.agent_id.to_string() => {}
            other => {
                return Err(HarnessError::Other(format!(
                    "expected the Init binding this agent's node id, got {other:?}"
                )));
            }
        }
        let outcome = handle
            .send_request(&pb::CoordRequest {
                msg: Some(pb::coord_request::Msg::UpsertSelf(pb::Node {
                    node_pub: identity.public_key().as_bytes().to_vec(),
                    endpoints: vec![endpoint],
                    allow_direct: true,
                    ..pb::Node::default()
                })),
            })
            .await
            .map_err(|error| HarnessError::Other(format!("mesh upsert-self: {error}")))?;
        if !matches!(outcome, FrameOutcome::Accepted) {
            return Err(HarnessError::Other(format!(
                "coordinator rejected UpsertSelf: {outcome:?}"
            )));
        }

        let ack_handle = handle.clone();
        let tunnel_acks = tokio::spawn(async move {
            loop {
                let Ok(response) = ack_handle.recv().await else {
                    return;
                };
                // The real agent acks exactly this message (mesh_attach.rs
                // handle_response): a UPSERT whose reason is "tunnel" names
                // a source waiting for READY_FOR_HANDSHAKE before the
                // coordinator releases the dial.
                let Some(pb::coord_response::Msg::PeerUpdate(update)) = response.msg else {
                    continue;
                };
                if update.kind == pb::peer_update::Kind::Upsert as i32
                    && update.reason == "tunnel"
                    && let Ok(source) = Uuid::parse_str(&update.node_id)
                {
                    let _ = ack_handle
                        .send_request(&pb::CoordRequest {
                            msg: Some(pb::coord_request::Msg::ReadyForHandshake(
                                source.as_bytes().to_vec(),
                            )),
                        })
                        .await;
                }
            }
        });

        let sessions = Arc::new(Mutex::new(Vec::new()));
        let host = Arc::new(ScriptedTerminalHost {
            agent_id: seed.agent_id,
            workspace_id: seed.workspace_id,
            session,
            jwks_url: format!("{}{}", cluster.base_url, DIAL_KEYS_PATH),
            jtis: Arc::new(JtiSet::new(8)),
            sessions: Arc::clone(&sessions),
        });
        let dial_host = Arc::new(
            DialHost::new(seed.agent_id, host as Arc<dyn DialHandler>)
                // The scripted host performs the real HELLO grant verification.
                .with_authorizer(Arc::new(AllowAllDials)),
        )
        .spawn(Arc::new(TcpStreamListener::new(listener)) as Arc<dyn StreamListener>);

        Ok(Self {
            handle,
            tunnel_acks,
            dial_host,
            sessions,
        })
    }

    /// Joining the scripted host tasks surfaces any wire assertion the
    /// simulated destination tripped, and requires that the server actually
    /// dialed (an empty session list means the mesh chain never reached the
    /// destination).
    pub async fn drain_host_sessions(&self) {
        let sessions = std::mem::take(&mut *self.sessions.lock().expect("host session lock"));
        assert!(
            !sessions.is_empty(),
            "the server never dialed the harness agent over the mesh"
        );
        for session in sessions {
            timeout(STEP_TIMEOUT, session)
                .await
                .expect("scripted host session finishes within the deadline")
                .expect("scripted host session spoke the protocol without tripping an assert");
        }
    }

    /// Best-effort teardown mirroring the real agent's goodbye: `DeleteSelf`
    /// (which closes the connection and reports DISCONNECTED to
    /// subscribers), then stop the dial accept loop.
    pub async fn shutdown(self) {
        let _ = timeout(
            STEP_TIMEOUT,
            self.handle.send_request(&pb::CoordRequest {
                msg: Some(pb::coord_request::Msg::DeleteSelf(pb::DeleteSelf {
                    reason: "golden harness finished".to_owned(),
                })),
            }),
        )
        .await;
        let _ = self.handle.close().await;
        self.tunnel_acks.abort();
        self.dial_host.abort();
    }
}

/// Destination-side `terminal.v1` host. Each accepted dial runs the spec-23
/// echo script as a tracked task (the same surfacing pattern
/// `tests/terminal_mesh.rs` uses) so wire assertions fail the leg instead
/// of dying inside the `DialHost` accept loop.
struct ScriptedTerminalHost {
    agent_id: Uuid,
    workspace_id: Uuid,
    session: Uuid,
    jwks_url: String,
    jtis: Arc<JtiSet>,
    sessions: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

#[async_trait]
impl DialHandler for ScriptedTerminalHost {
    fn handles(&self, service: &str) -> bool {
        service == TERMINAL_SERVICE
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        let agent_id = self.agent_id;
        let workspace_id = self.workspace_id;
        let session = self.session;
        let jwks_url = self.jwks_url.clone();
        let jtis = Arc::clone(&self.jtis);
        let handle = tokio::spawn(async move {
            run_echo_script(
                agent_id,
                workspace_id,
                session,
                &jwks_url,
                &jtis,
                dial.stream,
            )
            .await;
        });
        self.sessions
            .lock()
            .expect("host session lock")
            .push(handle);
        Ok(())
    }
}

/// One session of the scripted destination, speaking the wire protocol
/// documented in `crates/libredev-agent/src/mesh.rs` with a codec written
/// independently of the adapter's, so a shared bug cannot pass.
async fn run_echo_script(
    agent_id: Uuid,
    workspace_id: Uuid,
    session: Uuid,
    jwks_url: &str,
    jtis: &JtiSet,
    mut stream: MeshStream,
) {
    // HELLO: the folded one-time grant, verified exactly as the real agent
    // verifies it - published JWKS over HTTP, expectations bound to this
    // agent, single-use `jti`.
    let (kind, payload) = read_host_frame(&mut stream)
        .await
        .expect("HELLO inside the deadline");
    assert_eq!(kind, FRAME_HELLO, "the server greets with HELLO");
    let hello: HelloDial = serde_json::from_slice(&payload).expect("HELLO json");
    assert_eq!(hello.agent_id, agent_id, "HELLO names this agent");
    assert!(
        !hello.subject.is_nil(),
        "HELLO names the authenticated user"
    );
    let jwks: Jwks = reqwest::Client::new()
        .get(jwks_url)
        .send()
        .await
        .expect("fetch published dial keys")
        .json()
        .await
        .expect("decode published dial keys");
    let claims = verify_dial_jwt(
        &hello.jwt,
        &jwks,
        &DialExpectations::new(hello.subject, DialScope::terminal(agent_id, workspace_id)),
        Utc::now(),
    )
    .expect("the folded grant verifies against the published keys");
    assert_eq!(claims.aud, AUDIENCE, "audience is the dial audience");
    assert_eq!(claims.sub, hello.subject, "the grant is bound to this user");
    assert_eq!(
        claims.scope.agent_id, agent_id,
        "the grant is bound to this agent"
    );
    assert_eq!(claims.scope.workspace_id, workspace_id);
    assert!(!claims.jti.is_empty(), "the grant is single-use");
    assert!(
        jtis.accept(&claims.jti),
        "the grant has not been presented before"
    );
    write_host_frame(&mut stream, FRAME_HELLO_ACK, br#"{"ok":true}"#).await;

    // INIT: the session the browser asked for, with the shell pinned by
    // the leg's query parameters.
    let (kind, payload) = read_host_frame(&mut stream)
        .await
        .expect("INIT inside the deadline");
    assert_eq!(kind, FRAME_INIT, "the server opens the session with INIT");
    let init: TerminalInit = serde_json::from_slice(&payload).expect("INIT json");
    assert_eq!(init.session, session, "INIT carries the browser session");
    assert_eq!((init.cols, init.rows), (80, 24), "INIT carries the size");
    assert_eq!(
        init.shell.as_deref(),
        Some("/bin/sh"),
        "the leg forces /bin/sh through the shell parameter"
    );

    let ready = serde_json::to_vec(&TerminalControl::Ready { session }).expect("ready json");
    write_host_frame(&mut stream, FRAME_CONTROL, &ready).await;

    // INPUT -> OUTPUT: the scripted /bin/sh evaluation, then a clean exit.
    let (kind, payload) = read_host_frame(&mut stream)
        .await
        .expect("INPUT inside the deadline");
    assert_eq!(kind, FRAME_INPUT);
    assert_eq!(
        payload, ECHO_INPUT,
        "the browser input survives the relay intact"
    );
    write_host_frame(&mut stream, FRAME_OUTPUT, ECHO_OUTPUT).await;
    let exit = serde_json::to_vec(&TerminalControl::Exit { code: Some(0) }).expect("exit json");
    write_host_frame(&mut stream, FRAME_CONTROL, &exit).await;

    // The adapter hangs up after the exit; never outlive the dial.
    let mut scratch = [0_u8; 64];
    loop {
        match timeout(STEP_TIMEOUT, stream.read(&mut scratch)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(_)) => {}
        }
    }
}

/// Reads one `type:u8 | length:u32be | payload` frame with a per-step
/// deadline; `None` is EOF, timeout, or a truncated header.
async fn read_host_frame<S>(stream: &mut S) -> Option<(u8, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let kind = timeout(STEP_TIMEOUT, stream.read_u8()).await.ok()?.ok()?;
    let length = timeout(STEP_TIMEOUT, stream.read_u32()).await.ok()?.ok()?;
    let mut payload = vec![0_u8; usize::try_from(length).expect("length fits usize")];
    timeout(STEP_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .ok()?
        .ok()?;
    Some((kind, payload))
}

async fn write_host_frame<S>(stream: &mut S, kind: u8, payload: &[u8])
where
    S: AsyncWrite + Unpin,
{
    let result = timeout(STEP_TIMEOUT, async {
        stream.write_u8(kind).await?;
        stream
            .write_u32(u32::try_from(payload.len()).expect("payload fits u32"))
            .await?;
        stream.write_all(payload).await?;
        stream.flush().await
    })
    .await
    .expect("host frame write inside the deadline");
    result.expect("host frame write");
}
