//! Server boot assembly: the one place that turns a [`Deployment`] and a
//! connected pool into a serve-ready [`AppState`] (specs 19, 35, 17, 08).
//!
//! Responsibilities, in assembly order:
//!
//! 1. **Migrations** (spec 19 packaging): startup migrates up unless
//!    `--migrate-never` says a Helm hook Job already owns schema changes.
//! 2. **Root-key decision** (spec 35 sections 2 and 5.3): without a
//!    deployment root key the assembly refuses to boot unless the operator
//!    explicitly opted into `--dangerous-ephemeral-auth`, and that mode
//!    warns loudly on every start.
//! 3. **Key fan-out**: one 32-byte process root key seeds every credential
//!    surface so tokens minted by one component verify in another: the
//!    `token_hash` ring behind [`crate::authn::tokens::TokenHasher`], the
//!    agent token ring behind [`crate::agents::EphemeralKeyRing`], the
//!    envelope keyring behind [`crate::secrets::SecretsService`], and the
//!    build projector's agent token hashing.
//! 4. **Service composition**: auth, agents, secrets, MFA, mesh probe and
//!    routes, plus the background sweepers (build projection every 5s,
//!    workspace schedules every tick).
//!
//! Open seams are marked `SEAM(` in code and listed in the lane report; the
//! durable [`crate::authn`] store (P3) and the relay-token Ed25519 minter
//! (mesh lane) are the load-bearing ones.

use std::{sync::Arc, time::Duration};

use libredev_config::Deployment;
use libredev_crypto::{
    envelope::Keyring,
    ring::{FEATURE_TOKEN_HASH, FIRST_SEQUENCE, KeyEntry, KeyRing, first_boot_ring},
};
use libredev_mesh::store::PeerStore as _;
use sqlx::PgPool;

use crate::{
    AppState, ServeError, ServerOptions,
    agents::{AgentService, EphemeralKeyRing, RingEntry},
    authn::{
        AuthService, InMemoryAuthStore, StoreHandle,
        passwords::{Argon2Params, PasswordHasher},
        pg_store::PgAuthStore,
        rotation::RotationMetrics,
        tokens::TokenHasher,
    },
    builds::{BuildProjector, PepperedAgentTokenHasher},
    health::{CODE_MESH_PEERS, MeshProbe, Message, SectionReport, Severity, UnwiredMesh},
    mesh::{MeshDialSide, MeshService, UnconfiguredRelayTokenMinter},
    mfa::{
        EnvelopeSecretBox, MfaService, MfaSettings, MfaStore, PlaintextBox, RequiredFactor,
        SecretBox,
        store::{InMemoryMfaStore, PgMfaStore},
        webauthn::WebauthnRs,
    },
    scheduler::{DEFAULT_BATCH, DEFAULT_TICK, DbWorkspaceActions, Scheduler},
    secrets::{DeliveryPolicy, SecretsBudgets, SecretsService},
    terminal, terminal_auth, terminal_mesh,
};

/// Build-projection sweep interval (spec 06: workspace builds converge on
/// their workspaces promptly after completion).
pub const BUILD_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Jobs per build-projection sweep.
pub const BUILD_SWEEP_BATCH: i64 = 50;

/// Fixed prefix of the one-time setup token line printed to STDERR on a
/// tokenless first boot (decision C11). The line is machine-greppable:
/// operators and tests match this prefix and take the rest of the line.
pub const ONE_TIME_SETUP_TOKEN_PREFIX: &str = "libredev one-time setup token: ";

/// Anything that can go wrong while assembling the server.
#[derive(Debug, thiserror::Error)]
pub enum BootError {
    /// The deployment configuration failed validation.
    #[error(transparent)]
    Config(#[from] libredev_config::ConfigError),
    /// No database URL to connect (spec 19: the server is Postgres-backed).
    #[error("postgres.url is not configured; the server cannot boot without a database")]
    MissingDatabaseUrl,
    /// The pool could not be connected.
    #[error(transparent)]
    Pool(#[from] libredev_db::PoolError),
    /// Startup migrations failed.
    #[error(transparent)]
    Migration(#[from] libredev_db::MigrateError),
    /// Spec 35 section 5.3: a database-backed deployment without a root key
    /// must not start with process-random credentials unless the operator
    /// said so explicitly.
    #[error(
        "refusing to boot a durable deployment without a root key: pass \
         --secret-key-file or set LIBREDEV_SECRET_KEY / LIBREDEV_SECRET_KEY_FILE, \
         or accept throwaway in-memory credentials with --dangerous-ephemeral-auth \
         (spec 35 section 5.3)"
    )]
    RootKeyRequired,
    /// The operating-system RNG failed; every key below depends on it.
    #[error("operating-system entropy is required to derive deployment keys")]
    Entropy,
    /// The mesh coordinator could not be created.
    #[error(transparent)]
    Mesh(#[from] libredev_mesh::Error),
    /// The passkey backend rejected the relying-party settings.
    #[error(transparent)]
    Passkey(#[from] libredev_common::Error),
    /// The durable credential store could not seed or load its ring
    /// (spec 35 section 5.2).
    #[error("durable auth store: {0}")]
    AuthStore(String),
    /// The daemon-plane gRPC listener could not bind (spec 06).
    #[error(transparent)]
    DaemonListener(#[from] ServeError),
    /// The embedded provisioner daemon plane failed to start (spec 06).
    #[error(transparent)]
    DaemonPlane(#[from] crate::provisionerd_host::DaemonHostError),
    /// The devcontainer controller rejected its daemon endpoint while
    /// `devcontainers_enabled` (spec 38 sections 6 and 14: unix sockets
    /// only; a malformed `devcontainers_docker_host` refuses boot).
    #[error("devcontainer controller: {0}")]
    Devcontainers(String),
}

/// What the root-key refusal rule (spec 35 section 2 + 5.3) decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootDecision {
    /// A root key exists: durable key derivation.
    Durable,
    /// No root key, but `--dangerous-ephemeral-auth` was set: start with
    /// process-random keys and warn loudly (spec 35 section 5.3 allows this
    /// only as an explicit dev escape hatch).
    EphemeralDevMode,
    /// No root key and no opt-in: refuse.
    RefuseWithoutRootKey,
}

/// The pure refusal rule, factored out so the matrix is table-testable.
#[must_use]
pub const fn decide_boot(secret_key_present: bool, dangerous_ephemeral_auth: bool) -> BootDecision {
    if secret_key_present {
        BootDecision::Durable
    } else if dangerous_ephemeral_auth {
        BootDecision::EphemeralDevMode
    } else {
        BootDecision::RefuseWithoutRootKey
    }
}

/// Whether [`authn::pg_store::PgAuthStore`](crate::authn) is mounted as the
/// durable credential store. P4 flipped this: `assemble_with` now seeds and
/// loads the token-hash ring through `PgAuthStore::connect_durable`.
pub const PG_AUTH_STORE_WIRED: bool = true;

/// Which credential store the assembly selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreSelection {
    /// `PgAuthStore::connect_durable` over the shared pool.
    PgDurable,
    /// The in-memory store; credentials die with the process.
    InMemoryPendingSeam,
}

/// Pure store selection so the seam state is testable without a database.
#[must_use]
pub const fn decide_store(pg_store_wired: bool) -> StoreSelection {
    if pg_store_wired {
        StoreSelection::PgDurable
    } else {
        StoreSelection::InMemoryPendingSeam
    }
}

/// Whether [`mfa::store::PgMfaStore`](crate::mfa::store::PgMfaStore) is the
/// durable passkey/TOTP/recovery store. R6-A flipped this: passkeys, TOTP
/// seeds (envelope-sealed, 0015 key-version mirror), and recovery codes now
/// live in the 0001 baseline tables whenever a database is configured.
pub const PG_MFA_STORE_WIRED: bool = true;

/// Pure MFA backend selection: Postgres when the durable store is wired AND
/// a database exists; the in-memory store (with plaintext seeds) only
/// otherwise, mirroring [`decide_store`].
#[must_use]
pub const fn decide_mfa_store(pg_store_wired: bool, database_configured: bool) -> StoreSelection {
    if pg_store_wired && database_configured {
        StoreSelection::PgDurable
    } else {
        StoreSelection::InMemoryPendingSeam
    }
}

/// The MFA persistence backends [`build_mfa_store`] selected: which branch
/// won, the [`MfaStore`](crate::mfa::MfaStore), and the matching
/// [`SecretBox`](crate::mfa::SecretBox) (envelope-sealed seeds exactly when
/// the store is durable).
pub struct MfaBackends {
    /// The branch [`decide_mfa_store`] took.
    pub selection: StoreSelection,
    /// Passkey / TOTP / recovery-code persistence.
    pub store: Arc<dyn MfaStore>,
    /// At-rest protection for TOTP seeds.
    pub secret_box: Arc<dyn SecretBox>,
}

/// Select and build the MFA backends (spec 10 surface, spec 18 section 4).
///
/// Durable branch: [`PgMfaStore`](crate::mfa::store::PgMfaStore) over the
/// shared pool plus [`EnvelopeSecretBox`](crate::mfa::EnvelopeSecretBox) over
/// the deployment envelope keyring (single-version at [`FIRST_SEQUENCE`] off
/// the root key, byte-identical material to the
/// [`SecretsService`](crate::secrets::SecretsService) keyring). A root key is
/// mandatory in durable boots (spec 35 refusal), so the plaintext box here
/// only guards a deployment assembled without one (dev escape hatch), and it
/// warns. Unwired/no-database branch: the process-local store with plaintext
/// seeds, warned like the authn in-memory seam.
#[must_use]
pub fn build_mfa_store(db: Option<&PgPool>, root: Option<&[u8; 32]>) -> MfaBackends {
    let selection = decide_mfa_store(PG_MFA_STORE_WIRED, db.is_some());
    match selection {
        StoreSelection::PgDurable => {
            let store: Arc<dyn MfaStore> = Arc::new(PgMfaStore::new(
                db.expect("decide_mfa_store proved the pool present")
                    .clone(),
            ));
            let secret_box: Arc<dyn SecretBox> = if let Some(root) = root {
                Arc::new(EnvelopeSecretBox::new(Arc::new(Keyring::new(
                    FIRST_SEQUENCE,
                    *root,
                ))))
            } else {
                tracing::warn!(
                    "mfa TOTP seeds fall back to plaintext: no deployment root key is \
                     configured (spec 18 section 4)"
                );
                Arc::new(PlaintextBox)
            };
            MfaBackends {
                selection,
                store,
                secret_box,
            }
        }
        StoreSelection::InMemoryPendingSeam => {
            tracing::warn!(
                "mfa store is the in-memory seam: passkeys, TOTP seeds, and recovery codes do \
                 NOT survive restart"
            );
            MfaBackends {
                selection,
                store: Arc::new(InMemoryMfaStore::new()),
                secret_box: Arc::new(PlaintextBox),
            }
        }
    }
}

/// The assembled, serve-ready bundle. Hand [`ServerAssembly::state`] to
/// [`crate::bind_listener`] + [`crate::serve`]; the sweepers run until
/// [`ServerAssembly::abort_sweepers`] or process exit.
pub struct ServerAssembly {
    /// Everything the router needs.
    pub state: AppState,
    /// Startup migration outcome, or `None` when `--migrate-never` skipped
    /// startup migrations (spec 19).
    pub migrations: Option<libredev_db::MigrateOutcome>,
    sweeper_tasks: Vec<tokio::task::JoinHandle<()>>,
    daemon_plane: Option<crate::provisionerd_host::DaemonPlane>,
}

impl ServerAssembly {
    /// Address the in-process daemon plane listens on, when the configured
    /// PSK started one (the golden harness points provisionerd here).
    #[must_use]
    pub fn daemon_addr(&self) -> Option<std::net::SocketAddr> {
        self.daemon_plane
            .as_ref()
            .map(crate::provisionerd_host::DaemonPlane::local_addr)
    }

    /// Stop the background sweepers (shutdown path and tests).
    pub fn abort_sweepers(&mut self) {
        for task in self.sweeper_tasks.drain(..) {
            task.abort();
        }
        // Cancel the daemon accept loop. Production drains should also await
        // `DaemonPlane::shutdown`; tests rely on runtime teardown for the
        // join (tracked with the shutdown-mount wiring).
        if let Some(plane) = &self.daemon_plane {
            plane.stop_handle().stop();
        }
    }
}

/// The 32-byte root material this process boots with.
#[derive(Clone)]
pub struct DeploymentKeys {
    root: [u8; 32],
    ephemeral: bool,
}

impl std::fmt::Debug for DeploymentKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeploymentKeys")
            .finish_non_exhaustive()
    }
}

impl DeploymentKeys {
    /// The root key bytes. Never log or serialize the result.
    #[must_use]
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// Whether these keys die with the process.
    #[must_use]
    pub const fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }
}

/// Assemble the server for `deployment` on an existing pool, with default
/// server options.
///
/// # Errors
///
/// See [`BootError`]; notably [`BootError::RootKeyRequired`] enforces the
/// spec-35 refusal policy, and migration failures abort boot (spec 19: the
/// server never serves a half-migrated schema).
pub async fn assemble(deployment: Deployment, db: PgPool) -> Result<ServerAssembly, BootError> {
    assemble_with(deployment, db, ServerOptions::default()).await
}

/// [`assemble`] with explicit [`ServerOptions`] (rate limits, metrics, TLS
/// overrides; the CLI server verb passes its flags through here).
///
/// # Errors
///
/// See [`assemble`].
pub async fn assemble_with(
    deployment: Deployment,
    db: PgPool,
    options: ServerOptions,
) -> Result<ServerAssembly, BootError> {
    deployment.validate()?;

    let migrations = if deployment.migrate_never {
        tracing::info!(
            "startup migrations skipped (--migrate-never); the schema is owned by an \
             external migration job (spec 19 packaging)"
        );
        None
    } else {
        let migrations = libredev_db::bundled_migrations()?;
        let outcome =
            libredev_db::migrate(&db, &migrations, libredev_db::MigrateDirection::Up).await?;
        if outcome.applied.is_empty() {
            tracing::info!("database schema already current; no migrations applied");
        } else {
            tracing::info!(
                count = outcome.applied.len(),
                versions = %outcome.applied.join(","),
                "applied startup migrations"
            );
        }
        Some(outcome)
    };

    let keys = resolve_keys(&deployment)?;
    let tokens = TokenHasher::with_ring(durable_token_ring(keys.root()));
    // Rotation metrics (spec 35 P5): create the process metrics handle first
    // and install the rotation collectors into it. The state later adopts
    // this same handle, so the counters export from the ops listener and the
    // durable store's verification outcomes feed the re-hash family.
    let metrics = crate::middleware::Metrics::default().into_handle();
    let rotation_metrics = Arc::new(
        RotationMetrics::install(metrics.registry())
            .map_err(|error| BootError::AuthStore(error.to_string()))?,
    );
    let store = build_auth_store(&db, keys.root(), &rotation_metrics).await?;
    // Decision C11: tokenless first boot mints a one-time setup token,
    // prints it once to stderr, and hands only its digest to the auth
    // service; a configured token short-circuits this entirely.
    let one_time_setup_token = one_time_setup_token(&store, &deployment).await?;
    let auth = AuthService::with_generated_setup_token(
        store,
        &deployment,
        PasswordHasher::new(Argon2Params::default()),
        tokens,
        one_time_setup_token.as_deref(),
    );

    let agent_keyring = Arc::new(EphemeralKeyRing::new(
        vec![RingEntry {
            seq: FIRST_SEQUENCE,
            root_key: *keys.root(),
            deletes_at: None,
        }],
        FIRST_SEQUENCE,
    ));
    let agents = Arc::new(AgentService::new(agent_keyring.clone()));

    let secrets = Arc::new(SecretsService::new(
        db.clone(),
        Keyring::new(FIRST_SEQUENCE, *keys.root()),
        SecretsBudgets::default(),
        DeliveryPolicy::default(),
    ));

    let (mesh_probe, mesh_service) = build_mesh(&deployment)?;
    let mfa = build_mfa(&deployment, &auth, Some(&db), &keys)?;

    let mut state = AppState::with_options(
        deployment,
        options,
        Some(db.clone()),
        Arc::new(crate::shutdown::NoopRegistry),
    )
    .with_auth(auth)
    .with_rotation_metrics(rotation_metrics);
    // The state adopts the handle the rotation collectors were installed
    // into, keeping one registry for the whole process (F7 ops listener).
    state.metrics = metrics;
    state.agents = agents;
    state.secrets = Some(secrets);
    state.mfa = mfa;
    state.mesh = mesh_probe;
    // Terminal dial transport (spec 37): join the coordinator as the
    // deployment's own dialing mesh node before the terminal mount below.
    // A failed join is logged, not fatal: mesh coordination and ticket
    // issuance stay up, and the terminal transport keeps its honest
    // `UnavailablePtyDial` refusal (fail closed).
    let mut mesh_dial: Option<MeshDialSide> = None;
    let mut mesh_dial_task: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(service) = mesh_service {
        if let Some(coordinator) = service.coordinator() {
            match crate::mesh::build_mesh_dial_side(coordinator, keys.root()).await {
                Ok((side, task)) => {
                    mesh_dial = Some(side);
                    mesh_dial_task = Some(task);
                }
                Err(error) => tracing::error!(
                    "{error}: terminal dials stay on the unavailable transport; mesh \
                     coordination and ticket issuance are unaffected"
                ),
            }
        }
        state = state.with_mesh_service(service);
    }

    let mut sweeper_tasks = Vec::new();
    if let Some(task) = mesh_dial_task {
        sweeper_tasks.push(task);
    }
    let projector = Arc::new(BuildProjector::new(
        db.clone(),
        Arc::new(PepperedAgentTokenHasher::new(agent_keyring)),
    ));
    sweeper_tasks.push(projector.spawn_sweeper(BUILD_SWEEP_INTERVAL, BUILD_SWEEP_BATCH));
    let access_url = state.config.access_url.as_ref().map_or_else(
        || format!("http://{}", state.config.http_address),
        |url| url.as_str().to_owned(),
    );
    // Terminal dial plane (spec 37): tickets authorize on the workspace
    // `connect` rule over the projected agent rows, the ephemeral dial key
    // is published at the router root, and with `mesh.enable` the transport
    // is the server's own mesh node ([`MeshDialSide`]): the dial stream
    // opens first, then the shared [`terminal_auth::DialMinter`] mints the
    // one-time grant that `MeshPtyDial` presents inside the terminal HELLO.
    // Without a joined dial node (mesh disabled, or a failed coordinator
    // join) the transport stays the honest `UnavailablePtyDial` refusal.
    let dial_minter = Arc::new(terminal_auth::DialMinter::new(access_url.clone()));
    let dial_store = Arc::new(terminal_auth::SqlAgentStore::new(db.clone()));
    let pty_dial: Arc<dyn terminal::PtyDial> = match &mesh_dial {
        Some(side) => {
            let grants: Arc<dyn terminal_auth::DialAgentStore> =
                Arc::clone(&dial_store) as Arc<dyn terminal_auth::DialAgentStore>;
            Arc::new(terminal_mesh::MeshPtyDial::from_dialer(
                side.dialer(),
                Arc::new(terminal_auth::MeshDialGrants::new(
                    grants,
                    Arc::clone(&dial_minter),
                )),
            ))
        }
        None => Arc::new(terminal::UnavailablePtyDial),
    };
    state = state
        .with_terminal(Arc::new(
            terminal::TerminalService::builder()
                .transport(pty_dial)
                .authorizer(Arc::new(terminal::RbacTerminalAuthorizer::new(
                    dial_store,
                    crate::authorization::Authz::new(db.clone()),
                )))
                // Spec 38 section 13: every container attach is a
                // connection-log event with real end-user attribution.
                .connection_log(Arc::new(terminal::SqlTerminalConnectionLog::new(
                    db.clone(),
                )))
                .build(),
        ))
        .with_dial_minter(dial_minter);
    // App-proxy transport (spec 09): the same joined dial node carries
    // workspace-app streams, presenting the app-scoped service name
    // unchanged. Without a dial node the proxy answers honestly offline.
    state = state.with_app_dial(match &mesh_dial {
        Some(side) => Arc::new(crate::apps::MeshAppDialBackend::new(side.dialer())),
        None => Arc::new(crate::apps::UnavailableAppDialBackend),
    });
    // Prebuild pool reconciler (R4.1): members converge one sweep
    // transaction per tick behind a deployment-wide advisory lock; pool
    // CRUD and claims ride the API, this task only reconciles.
    let prebuilds = Arc::new(crate::prebuilds::reconciler::PrebuildReconciler::new(
        db.clone(),
        access_url.clone(),
    ));
    sweeper_tasks.push(prebuilds.spawn_sweeper());
    // Devcontainer controller (spec 38): fail-closed by default, inert
    // unless `devcontainers_enabled`. The controller serves the workspace
    // API's lifecycle verbs and owns the child supervision loops; its boot
    // reconcile, 10-minute sweep, and daemon ping join the sweeper set so
    // shutdown aborts them with the rest (section 12: containers survive
    // the sweep; supervision dies with the process). A malformed
    // `devcontainers_docker_host` refuses boot; a missing socket does not,
    // requests just freeze with LDC01 until the daemon answers.
    if state.config.devcontainers_enabled {
        let controller = crate::devcontainers::executor::DockerController::new(
            db.clone(),
            Arc::clone(&state.audit),
            Arc::clone(&state.agents),
            access_url.clone(),
            crate::devcontainers::executor::ControllerConfig::from_state(&state),
        )
        .map_err(|error| BootError::Devcontainers(error.error.to_string()))?;
        let controller = Arc::new(controller);
        state.devcontainer_executor =
            Some(Arc::clone(&controller) as Arc<dyn crate::devcontainers::DevcontainerExecutor>);
        if controller.install() {
            controller.spawn_background(&mut sweeper_tasks);
        } else {
            tracing::warn!(
                "a devcontainer executor is already installed in this process; \
                 background reconcile loops were not started twice"
            );
        }
    }
    let scheduler = Arc::new(Scheduler::new(
        db.clone(),
        Arc::new(DbWorkspaceActions::new(db.clone(), access_url)),
    ));
    sweeper_tasks.push(scheduler.spawn_sweeper(DEFAULT_TICK, DEFAULT_BATCH));

    // HA coordination plane (spec 21 sections 2.5/2.6) plus the secret
    // rewrap sweep (spec 18 key rotation). Every pass elects a single
    // runner through the transaction-scoped advisory locks in
    // libredev-db coord, so all replicas spawn them and exactly one wins
    // each tick.
    let telemetry: Arc<dyn crate::scheduler::coordination::CoordinationTelemetry> = Arc::new(
        crate::scheduler::coordination::CoordinationMetrics::install(&state.metrics)
            .map_err(|error| BootError::AuthStore(error.to_string()))?,
    );
    // This replica's identity is a fresh boot id; the heartbeat plus the
    // bounded reap converges crashed replicas without persistent state.
    let mut membership = crate::scheduler::NodeMembership::new(
        db.clone(),
        uuid::Uuid::now_v7(),
        std::env::var("HOSTNAME").unwrap_or_else(|_| "local".to_owned()),
        libredev_common::buildinfo::BuildInfo::current().short_string(),
    )
    .with_telemetry(Arc::clone(&telemetry));
    if let Some(relay_url) = state.config.relay.url.as_ref() {
        membership = membership.with_relay_address(relay_url.to_string());
    }
    sweeper_tasks.push(Arc::new(membership).spawn_loop());
    sweeper_tasks.push(
        Arc::new(crate::scheduler::rollup::Rollup::new(db.clone()).with_telemetry(telemetry))
            .spawn_sweeper(crate::scheduler::rollup::DEFAULT_TICK),
    );
    sweeper_tasks.push(
        Arc::new(crate::secrets::SecretRewrapper::new(
            db.clone(),
            crate::oidc::store::envelope_keyring(&state.config),
        ))
        .spawn_sweeper(crate::secrets::rewrap::DEFAULT_TICK),
    );
    // Durable realtime transport (spec 21 section 2.1): pg LISTEN/NOTIFY
    // across replicas; the in-memory default stays for test harnesses
    // that build AppState without this boot path.
    state = state.with_realtime(
        crate::realtime::RealtimeHub::connect_pg(
            db.clone(),
            crate::realtime::RealtimeOptions::default(),
        )
        .await?,
    );

    // Daemon plane (spec 06): with a PSK configured, the provisioner gRPC
    // listener runs inside this process. Binding happens here so a bind
    // failure aborts boot like the other listeners; daemons are required
    // for real workspace builds.
    let daemon_plane = match state.config.provisioner.psk.as_ref() {
        Some(psk) => Some(
            crate::provisionerd_host::spawn_psk_plane(
                crate::bind_listener(state.config.provisioner.daemon_address)
                    .await
                    .map_err(BootError::DaemonListener)?,
                db,
                psk.reveal(),
                libredev_provisionerd::ServiceConfig {
                    heartbeat_interval: std::time::Duration::from_secs(60),
                    stale_after: libredev_provisionerd::DEFAULT_STALE_INTERVAL,
                    backup_poll: std::time::Duration::from_secs(30),
                    lease_ttl: libredev_provisionerd::DEFAULT_LEASE_TTL,
                    reaper_interval: std::time::Duration::from_secs(15),
                    default_organization: None,
                },
            )
            .await
            .map_err(BootError::DaemonPlane)?,
        ),
        None => None,
    };

    Ok(ServerAssembly {
        state,
        migrations,
        sweeper_tasks,
        daemon_plane,
    })
}

/// Connect the deployment's Postgres pool (spec 19: the CLI server verb
/// sequence is `connect_pool` -> migrations in [`assemble`] -> bind ->
/// [`crate::serve`]).
///
/// # Errors
///
/// [`BootError::MissingDatabaseUrl`] when unconfigured, [`BootError::Pool`]
/// when the connection/retry budget fails.
pub async fn connect_pool(deployment: &Deployment) -> Result<PgPool, BootError> {
    let Some(url) = deployment.postgres.url.as_ref() else {
        return Err(BootError::MissingDatabaseUrl);
    };
    let mut config = libredev_db::PoolConfig::new(url.reveal());
    config.max_connections = deployment.postgres.max_open_conns;
    Ok(libredev_db::connect(config).await?)
}

/// Resolve the process root key under the refusal policy, warning loudly in
/// ephemeral mode (spec 35 section 5.3 wants the warning on every start).
fn resolve_keys(deployment: &Deployment) -> Result<DeploymentKeys, BootError> {
    match decide_boot(
        deployment.secret_key.is_some(),
        deployment.dangerous_ephemeral_auth,
    ) {
        BootDecision::Durable => Ok(DeploymentKeys {
            root: *deployment
                .secret_key
                .as_ref()
                .expect("decide_boot proved the key present")
                .reveal(),
            ephemeral: false,
        }),
        BootDecision::EphemeralDevMode => {
            let root = libredev_crypto::rng::random::<32>().map_err(|_| BootError::Entropy)?;
            tracing::warn!(
                "EPHEMERAL CREDENTIAL MODE (--dangerous-ephemeral-auth, no deployment root \
                 key): password hashes, API/agent tokens, browser sessions, and envelope \
                 keys are process-random. Nothing verifies across a restart, a second \
                 replica cannot validate this one's credentials, and encrypted secrets are \
                 unrecoverable. Development only, never production (spec 35 sections 2, 5.3)."
            );
            Ok(DeploymentKeys {
                root,
                ephemeral: true,
            })
        }
        BootDecision::RefuseWithoutRootKey => Err(BootError::RootKeyRequired),
    }
}

/// The `token_hash` ring for this boot. Deterministic first-boot derivation
/// from the root key (spec 35 section 4.5: concurrent first boots converge).
/// `SEAM(P4)`: swap for `PgAuthStore::load_token_hash_ring` once the durable
/// store lands, so rotated sequences keep verifying after rotation.
fn durable_token_ring(root: &[u8; 32]) -> KeyRing {
    let ring = first_boot_ring(root, std::time::SystemTime::now());
    // The first-boot ring is by construction valid; the assertion keeps the
    // seed constants and the ring constructor honest to each other.
    debug_assert!(
        KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, FIRST_SEQUENCE, *root)]).is_ok(),
        "single-entry rings cannot conflict"
    );
    ring
}

/// Decision C11: the one-time setup token for this boot, if any.
///
/// On a first boot (no accounts under the durable store's emptiness
/// predicate, `deleted_at IS NULL AND NOT is_system`) with initial setup
/// enabled and no configured `initial_setup.setup_token`, mint a 256-bit
/// random token, print it exactly once to STDERR on the fixed
/// [`ONE_TIME_SETUP_TOKEN_PREFIX`] line, and return the plaintext so the
/// caller can seed the auth service (which keeps only a digest). Never
/// stdout, never tracing: the token is a credential, and the log pipeline
/// may fan out or persist it. Returns `None` (no print) when a token is
/// configured, initial setup is disabled, or accounts already exist; a
/// later bootstrap against non-empty state answers 409 regardless, which
/// is the one-time consumption point.
async fn one_time_setup_token(
    store: &StoreHandle,
    deployment: &Deployment,
) -> Result<Option<String>, BootError> {
    if !deployment.initial_setup.password_enabled || deployment.initial_setup.setup_token.is_some()
    {
        return Ok(None);
    }
    let accounts = store
        .count_users()
        .await
        .map_err(|error| BootError::AuthStore(format!("setup token gate: {error}")))?;
    if accounts != 0 {
        return Ok(None);
    }
    let token = crate::authn::tokens::random_base64url::<32>().map_err(|_| BootError::Entropy)?;
    eprintln!("{ONE_TIME_SETUP_TOKEN_PREFIX}{token}");
    Ok(Some(token))
}

/// Build the credential store for this boot.
///
/// Durable credential store for the assembly: `PgAuthStore::connect_durable`
/// seeds the `token_hash` encryption-keys ring from the deployment root key
/// and loads it back, so hashes verify across restarts (spec 35 sections 4.5
/// and 5.3).
async fn build_auth_store(
    db: &PgPool,
    root: &[u8; 32],
    rotation_metrics: &Arc<RotationMetrics>,
) -> Result<StoreHandle, BootError> {
    match decide_store(PG_AUTH_STORE_WIRED) {
        StoreSelection::PgDurable => PgAuthStore::connect_durable(db.clone(), root)
            .await
            .map(|store| -> StoreHandle {
                let metrics = Arc::clone(rotation_metrics);
                Arc::new(store.with_rehash_observer(move |outcome| metrics.observe(outcome)))
            })
            .map_err(|error| BootError::AuthStore(error.to_string())),
        StoreSelection::InMemoryPendingSeam => {
            tracing::warn!(
                "credential store is the in-memory seam: users, sessions, and tokens do NOT \
                 survive restart even though a database is configured"
            );
            Ok(Arc::new(InMemoryAuthStore::new()))
        }
    }
}

/// Mesh probe and route service per the spec-08 gate.
///
/// `SEAM(mesh lane)`: peer state lives in the coordinator's in-memory store
/// (durable `PeerStore` pending), the coordination policy is
/// `AllowAllPolicy` (authorization pending), and relay-token minting stays
/// unconfigured (Ed25519 minter pending), so `/api/v1/mesh/relay-token`
/// answers the honest 503.
/// Mesh runtime parts: the probe surface plus the coordinator service when
/// mesh is enabled.
type MeshAssembly = (Arc<dyn MeshProbe>, Option<Arc<MeshService>>);

fn build_mesh(deployment: &Deployment) -> Result<MeshAssembly, BootError> {
    if !deployment.mesh.enable {
        return Ok((Arc::new(UnwiredMesh), None));
    }
    let coordinator =
        libredev_mesh::Coordinator::try_new(libredev_mesh::store::InMemoryStore::new())?;
    let service = Arc::new(MeshService::wired(
        coordinator,
        Arc::new(UnconfiguredRelayTokenMinter),
    ));
    tracing::info!(
        "mesh coordinator wired (in-memory peer store, allow-all policy, unconfigured \
         relay-token minter): relay-token requests answer 503 until the mesh lane's \
         signing key lands (spec 08)"
    );
    Ok((
        Arc::new(WiredMeshProbe(Arc::clone(&service))),
        Some(service),
    ))
}

/// Health probe over the wired coordinator: connected peers from the store,
/// warning while the replica expects peers it does not have.
struct WiredMeshProbe(Arc<MeshService>);

#[async_trait::async_trait]
impl MeshProbe for WiredMeshProbe {
    async fn probe(&self) -> SectionReport {
        let Some(coordinator) = self.0.coordinator() else {
            return UnwiredMesh.probe().await;
        };
        let connected = coordinator.store().list().await.len();
        let (severity, warnings) = if connected == 0 {
            (
                Severity::Warning,
                vec![Message {
                    code: CODE_MESH_PEERS,
                    message: "mesh coordinator is up but has no connected peers".to_owned(),
                }],
            )
        } else {
            (Severity::Ok, Vec::new())
        };
        SectionReport {
            severity,
            warnings,
            dismissed: false,
            detail: serde_json::json!({
                "connected_peers": connected,
                "expected_peers": 1,
            }),
        }
    }
}

/// Passkey/MFA service.
///
/// Durable since R6-A: [`build_mfa_store`] selects [`PgMfaStore`] over the
/// shared pool plus the envelope seed box when a database is configured
/// (always true on this boot path), falling back to the in-memory store and
/// the plaintext box only for database-less harnesses. The ceremony store and
/// used-code memory stay process-local by design (short-lived state).
fn build_mfa(
    deployment: &Deployment,
    auth: &AuthService,
    db: Option<&PgPool>,
    keys: &DeploymentKeys,
) -> Result<Option<MfaService>, BootError> {
    let origin = deployment
        .access_url
        .as_ref()
        .or(deployment.wildcard_access_url.as_ref());
    let policy = match deployment.mfa.require_mfa {
        libredev_config::RequireMfa::Off => None,
        libredev_config::RequireMfa::Oidc => Some(RequiredFactor::Oidc),
        libredev_config::RequireMfa::Passkey => Some(RequiredFactor::Passkey),
        libredev_config::RequireMfa::Totp => Some(RequiredFactor::Totp),
    };
    let settings = match origin {
        Some(url) => MfaSettings {
            rp_id: url
                .host_str()
                .unwrap_or("localhost")
                .trim_start_matches("*.")
                .to_owned(),
            rp_origin: format!("{}://{}", url.scheme(), url.authority()),
            rp_name: "libredev".to_owned(),
            require_mfa: policy,
            passkey_only_when_enrolled: deployment.mfa.passkey_only_when_enrolled,
            ..MfaSettings::default()
        },
        None => MfaSettings {
            require_mfa: policy,
            passkey_only_when_enrolled: deployment.mfa.passkey_only_when_enrolled,
            ..MfaSettings::default()
        },
    };
    let backend = WebauthnRs::new(&settings)?;
    let backends = build_mfa_store(db, Some(keys.root()));
    let service = MfaService::new(auth.clone(), backends.store, Arc::new(backend), settings)
        .with_secret_box(backends.secret_box);
    Ok(Some(service))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_decision_matrix_matches_the_spec_35_refusal_rule() {
        // A root key always wins: durable, regardless of the flag.
        assert_eq!(
            decide_boot(true, false),
            BootDecision::Durable,
            "root key without the flag boots durably"
        );
        assert_eq!(
            decide_boot(true, true),
            BootDecision::Durable,
            "the flag cannot demote a real root key into ephemeral mode"
        );
        // No key + explicit opt-in: ephemeral dev mode.
        assert_eq!(
            decide_boot(false, true),
            BootDecision::EphemeralDevMode,
            "--dangerous-ephemeral-auth is the only way to boot without a key"
        );
        // No key, no opt-in: refuse.
        assert_eq!(
            decide_boot(false, false),
            BootDecision::RefuseWithoutRootKey,
            "a durable deployment without a key must refuse to boot"
        );
    }

    #[test]
    // the pin IS the constant's value
    #[allow(clippy::assertions_on_constants)]
    fn store_selection_is_pinned_to_pg_durable() {
        // P4 landed: authn::pg_store::PgAuthStore is declared and boot
        // assembly connects it durably; this pin keeps the seam flipped.
        assert!(
            PG_AUTH_STORE_WIRED,
            "PgAuthStore is the durable credential store (P4 landed)"
        );
        assert_eq!(decide_store(PG_AUTH_STORE_WIRED), StoreSelection::PgDurable);
        assert_eq!(decide_store(false), StoreSelection::InMemoryPendingSeam);
    }

    #[test]
    // the pin IS the constant's value
    #[allow(clippy::assertions_on_constants)]
    fn mfa_store_selection_is_pinned_to_pg_durable() {
        // R6-A landed: PgMfaStore is the durable passkey/TOTP/recovery
        // store whenever a database exists; the in-memory branch is the
        // database-less dev fallback only.
        assert!(
            PG_MFA_STORE_WIRED,
            "PgMfaStore is the durable mfa store (R6-A landed)"
        );
        assert_eq!(
            decide_mfa_store(PG_MFA_STORE_WIRED, true),
            StoreSelection::PgDurable
        );
        assert_eq!(
            decide_mfa_store(PG_MFA_STORE_WIRED, false),
            StoreSelection::InMemoryPendingSeam,
            "no database means no durable mfa surface"
        );
        assert_eq!(
            decide_mfa_store(false, true),
            StoreSelection::InMemoryPendingSeam,
            "an unwired store must not claim durability"
        );
    }

    #[tokio::test]
    async fn build_mfa_store_without_a_database_falls_back_to_memory() {
        let backends = build_mfa_store(None, Some(&[7u8; 32]));
        assert_eq!(backends.selection, StoreSelection::InMemoryPendingSeam);
        // The fallback pair is self-consistent: plaintext seeds round-trip.
        let user = uuid::Uuid::now_v7();
        let sealed = backends.secret_box.seal("JBSWY3DPEHPK3PXP").expect("seal");
        backends
            .store
            .stage_totp(user, &sealed)
            .await
            .expect("stage");
        let row = backends
            .store
            .security(user)
            .await
            .expect("read")
            .expect("row");
        assert_eq!(
            backends.secret_box.open(&row.totp_secret).expect("open"),
            "JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn first_boot_ring_is_deterministic_from_the_root_key() {
        let root = [7u8; 32];
        let left = durable_token_ring(&root);
        let right = first_boot_ring(&root, std::time::SystemTime::now());
        // Sample AFTER both seeds: durable_token_ring reads its own clock, so
        // probing at an earlier instant could find its entry not yet live.
        let now = std::time::SystemTime::now();
        let active = |ring: &KeyRing| {
            ring.active_entry(FEATURE_TOKEN_HASH, now)
                .map(|entry| (*entry.secret(), entry.sequence()))
        };
        assert_eq!(
            active(&left).expect("a seeded ring has an active entry"),
            active(&right).expect("a seeded ring has an active entry"),
            "the same root key must derive the same first-boot sequence"
        );
    }

    #[tokio::test]
    async fn one_time_setup_token_follows_the_decision_c11_matrix() {
        let store: StoreHandle = Arc::new(InMemoryAuthStore::new());

        // A configured token short-circuits generation (operator-managed
        // installs keep byte-compatible configured-token behavior).
        let mut configured = Deployment::default();
        configured.initial_setup.setup_token =
            Some(libredev_config::SecretString::new("operator-token"));
        assert_eq!(
            one_time_setup_token(&store, &configured)
                .await
                .expect("configured boot"),
            None
        );

        // Initial setup disabled: no token, nothing to bootstrap into.
        let mut disabled = Deployment::default();
        disabled.initial_setup.password_enabled = false;
        assert_eq!(
            one_time_setup_token(&store, &disabled)
                .await
                .expect("disabled boot"),
            None
        );

        // Unconfigured tokenless first boot: a fresh 256-bit base64url
        // token (43 URL-safe unpadded characters) per boot.
        let token = one_time_setup_token(&store, &Deployment::default())
            .await
            .expect("empty boot")
            .expect("tokenless first boot must generate a one-time token");
        assert_eq!(token.len(), 43, "32 random bytes base64url without padding");
        let again = one_time_setup_token(&store, &Deployment::default())
            .await
            .expect("still empty")
            .expect("still tokenless");
        assert_ne!(again, token, "each boot must mint a fresh token");

        // Non-empty state: no token; the bootstrap 409 gate owns the
        // (already consumed) setup window.
        store
            .create_first_owner("owner@example.com", "owner", "hash-placeholder")
            .await
            .expect("first owner");
        assert_eq!(
            one_time_setup_token(&store, &Deployment::default())
                .await
                .expect("non-empty boot"),
            None
        );
    }
}
