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
//! 3. **Key fan-out**: the legacy 32-byte process root key seeds the unchanged
//!    credential surfaces so tokens minted by one component verify in another:
//!    the `token_hash` ring behind [`crate::authn::tokens::TokenHasher`], the
//!    agent token ring resolved from the SAME durable view through
//!    [`crate::agents::DurableAgentKeyRing`], and the build projector's agent
//!    token hashing. A separately assembled versioned envelope ring is shared
//!    by [`crate::secrets::SecretsService`], OIDC, and rewrap; without explicit
//!    active/retained config it remains the legacy root's single-version v1
//!    ring. The `token_hash` ring is
//!    special: boot loads the FULL durable ring (legacy base64url rows and
//!    `env1.` envelope rows both decode, unknown formats refuse boot —
//!    spec 35 sections 2.4/4.5) into one
//!    [`crate::authn::tokens::SharedTokenRing`], installs it before any
//!    consumer is constructed, and the commit-bound epoch listener adopts
//!    rotations/retirements without a restart (spec 35 section 6 P5,
//!    `reports/token-rotation-boot-compatibility.md`).
//! 4. **Service composition**: auth, agents, secrets, MFA, mesh probe and
//!    routes, plus the background sweepers (build projection every 5s,
//!    workspace schedules every tick).
//!
//! Open seams are marked `SEAM(` in code and listed in the lane report; the
//! durable [`crate::authn`] store (P3) and the relay-token Ed25519 minter
//! (mesh lane) are the load-bearing ones.

use std::{sync::Arc, time::Duration};

use libredev_config::Deployment;
use libredev_crypto::{envelope::Keyring, ring::FIRST_SEQUENCE};
use libredev_mesh::store::PeerStore as _;
use sqlx::PgPool;

use crate::{
    AppState, ServeError, ServerOptions,
    agents::{AgentService, DurableAgentKeyRing},
    authn::{
        AuthService, InMemoryAuthStore, StoreHandle,
        passwords::{Argon2Params, PasswordHasher},
        pg_store::PgAuthStore,
        rotation::{self, MeteredAuthStore, RotationMetrics},
        tokens::{SharedTokenRing, TokenHasher},
    },
    builds::{BuildProjector, PepperedAgentTokenHasher},
    health::{CODE_MESH_PEERS, MeshProbe, Message, SectionReport, Severity, UnwiredMesh},
    mesh::MeshService,
    mfa::{
        EnvelopeSecretBox, MfaService, MfaSettings, MfaStore, PlaintextBox, RequiredFactor,
        SecretBox,
        store::{InMemoryMfaStore, PgMfaStore},
        webauthn::WebauthnRs,
    },
    scheduler::{DEFAULT_BATCH, DEFAULT_TICK, DbWorkspaceActions, Scheduler},
    secrets::{DeliveryPolicy, FilePathPolicy, SecretsBudgets, SecretsService},
    terminal, terminal_auth, terminal_mesh,
};

/// Build-projection sweep interval (spec 06: workspace builds converge on
/// their workspaces promptly after completion).
pub const BUILD_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Jobs per build-projection sweep.
pub const BUILD_SWEEP_BATCH: i64 = 50;

/// Audit and connection-log retention sweep interval.
pub const AUDIT_RETENTION_SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// Expired-API-key purge sweep interval (identity-lifecycle lane). The
/// sweep itself is opt-in through `retention.expired_api_keys_grace`; this
/// only bounds how soon after the grace window a key is collected.
pub const KEY_PURGE_SWEEP_INTERVAL: Duration = Duration::from_secs(3_600);

/// Audit export-outbox dispatch interval. Committed mutations queue their
/// export on the mutation transaction; this loop drains the queue with
/// at-least-once, in-order delivery to the configured exporters.
pub const AUDIT_DISPATCH_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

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
    /// The shared secrets/OIDC envelope keyring is invalid or incomplete.
    #[error(transparent)]
    EnvelopeKeyring(#[from] crate::secrets::EnvelopeKeyringError),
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
    /// External Git provider configuration failed validation. The nested
    /// error is secret-free and never contains OAuth credentials.
    #[error("external auth configuration: {0}")]
    ExternalAuth(String),
    /// Notification transport configuration could not be constructed.
    #[error("notification transport configuration: {0}")]
    Notification(String),
    /// Postgres authentication mode could not be mapped to the db lane's
    /// closed set, or the `awsiamrds` mode is missing the credential-free
    /// URL parts the RDS signer needs
    /// (`reports/aws-rds-iam-postgresql-authentication.md`). The message is
    /// credential-free; it never echoes configuration values.
    #[error("postgres authentication configuration: {0}")]
    PostgresAuth(String),
    /// The additive CSP list is malformed, names an unsupported directive or
    /// source, or composes into a baseline that forbids the addition. This
    /// refuses the boot: an invalid additive policy is never a
    /// logged-and-continued warning (`reports/additive-csp-policy-configuration.md`).
    #[error("additive CSP configuration: {0}")]
    Csp(#[from] crate::middleware::csp::CspError),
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
/// durable credential store. P4 flipped this; the boot-compatibility lane
/// then moved `assemble_with` from `PgAuthStore::connect_durable` (legacy
/// row format only) to the live-ring construction: seed + dual-format load
/// through `boot::load_shared_token_ring`, store through
/// [`MeteredAuthStore::new_shared`] on the shared ring handle.
pub const PG_AUTH_STORE_WIRED: bool = true;

/// Which credential store the assembly selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreSelection {
    /// The durable store over the shared pool: `PgAuthStore` (wrapped by
    /// `MeteredAuthStore`) reading through the boot-loaded
    /// [`crate::authn::tokens::SharedTokenRing`].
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

/// Pure boot selection of the secrets service's deployment-wide file-path
/// delivery policy from `disable_user_secret_file_path`. The flag defaults
/// to false, so the default boot keeps [`FilePathPolicy::Allowed`]; setting
/// the flag (flag, env, or TOML) selects [`FilePathPolicy::Blocked`].
///
/// Blocking is a delivery-time suppression only: env targets still deliver,
/// stored `file_path` values are never rewritten (the policy renders them
/// empty per candidate), and a later boot with the flag back to its default
/// resumes delivery for the same stored paths.
#[must_use]
pub const fn decide_file_path_policy(disable_user_secret_file_path: bool) -> FilePathPolicy {
    if disable_user_secret_file_path {
        FilePathPolicy::Blocked
    } else {
        FilePathPolicy::Allowed
    }
}

/// Pure boot mapping of the deployment's `[provisioner]` job-timeout knobs
/// onto the timeout detector's [`JobTimeouts`](libredev_provisionerd::JobTimeouts)
/// (config-root handoff, `reports/provisioner-job-timeout-reaper.md`).
///
/// The values pass through verbatim: the config defaults are byte-identical
/// to the detector's conservative built-ins (30 min / 10 min / 64), so an
/// unconfigured deployment boots exactly the built-in behavior; a zeroed
/// duration disables only that arm and a zero batch limit turns the
/// detector off, and those zeroed arms must reach the detector untouched
/// (`JobTimeouts::enabled` is the detector's own arbiter). Only the
/// duration type converts: whole-second `std::time::Duration` to
/// `chrono::TimeDelta`, clamping anything beyond chrono's range to the
/// maximum delta (a window no job ages out of) rather than failing boot.
#[must_use]
pub fn job_timeouts_from_config(
    provisioner: &libredev_config::ProvisionerConfig,
) -> libredev_provisionerd::JobTimeouts {
    libredev_provisionerd::JobTimeouts {
        hung_after: time_delta_from_duration(provisioner.hung_after),
        pending_after: time_delta_from_duration(provisioner.pending_after),
        batch_limit: provisioner.batch_limit,
    }
}

/// Whole-second duration conversion ([`job_timeouts_from_config`]).
#[must_use]
fn time_delta_from_duration(value: Duration) -> chrono::TimeDelta {
    i64::try_from(value.as_secs())
        .ok()
        .and_then(chrono::TimeDelta::try_seconds)
        .unwrap_or(chrono::TimeDelta::MAX)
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
/// its existing single-version ring at [`FIRST_SEQUENCE`] off the legacy root
/// key. The secrets/OIDC shared ring may be explicitly versioned; this MFA
/// box is deliberately unchanged in this lane. A root key is mandatory in
/// durable boots (spec 35 refusal), so the plaintext box here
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
    notification_shutdown: Option<tokio::sync::watch::Sender<bool>>,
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

    /// Number of background tasks registered for shutdown.
    #[must_use]
    pub fn sweeper_count(&self) -> usize {
        self.sweeper_tasks.len()
    }

    /// Stop the background sweepers (shutdown path and tests).
    pub fn abort_sweepers(&mut self) {
        if let Some(shutdown) = self.notification_shutdown.take() {
            let _ = shutdown.send(true);
        }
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
    // Additive CSP registration (reports/additive-csp-policy-configuration.
    // md): parse and compose once at the boot boundary. A malformed list or
    // a composition the baseline forbids refuses the boot; an empty list
    // composes to the byte-identical baselines and installs no request
    // extension, so the default header stays exactly as before.
    let additive_csp =
        crate::middleware::csp::AdditiveCspPolicy::new(&deployment.http.additional_csp_policy)
            .map_err(BootError::Csp)?;
    if !additive_csp.is_empty() {
        crate::middleware::csp::compose_csp(
            crate::middleware::security_headers::CSP,
            &additive_csp,
            crate::middleware::csp::ResponseClass::Dashboard,
        )
        .map_err(BootError::Csp)?;
        // The embedded web surface composes additions into its hash-extended
        // baseline at request time; validate the same grammar now so boot —
        // not the first HTML response — reports an unusable combination.
        crate::embedded::csp_with_inline_hashes_and_additions(b"", &additive_csp)
            .map_err(BootError::Csp)?;
    }
    // Adopt the closed static experiment policy at the replica boot boundary.
    // Request projections use the same deployment snapshot; subsequent
    // publishes and notification stores observe this process-local policy.
    crate::realtime::wake::configure_experiments(&deployment.experiments);
    libredev_notify::store::configure_fleet_notifications(
        deployment.experiments.fleet_notifications,
    );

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
    // Assemble the deployment envelope ring once. Durable boots share this
    // exact Arc with SecretsService, PgOidcStore, and the rewrap worker below.
    // Ephemeral mode keeps None for OIDC/rewrap; only the pre-existing
    // process-random SecretsService fallback is constructed for that mode.
    let shared_envelope_keyring = crate::secrets::deployment_envelope_keyring(&deployment)?;
    let secrets_keyring = shared_envelope_keyring.clone().unwrap_or_else(|| {
        Arc::new(Keyring::new(FIRST_SEQUENCE, *keys.root()))
    });
    // Rotation metrics (spec 35 P5): create the process metrics handle first
    // and install the rotation collectors into it. The state later adopts
    // this same handle, so the counters export from the ops listener and the
    // durable store's verification outcomes feed the re-hash family.
    let metrics = crate::middleware::Metrics::default().into_handle();
    let rotation_metrics = Arc::new(
        RotationMetrics::install(metrics.registry())
            .map_err(|error| BootError::AuthStore(error.to_string()))?,
    );
    // The authn rotation lane's own legacy-root envelope keyring for at-rest
    // wrapping of `encryption_keys` rows (spec 35 section 2.4). It is distinct
    // from the explicitly versioned secrets/OIDC ring assembled above; this
    // lane does not alter authn/rotation key selection. The ring unlocks
    // `env1.` row reads at boot and is installed on the state so admin
    // rotations write envelope rows too.
    let token_keyring = Arc::new(Keyring::new(FIRST_SEQUENCE, *keys.root()));
    // Boot ring load (spec 35 sections 4.5 + 2.4): first-boot seed, then the
    // FULL durable ring through the rotation lane's dual-format loader —
    // legacy plain-base64url and `env1.` envelope rows both decode, unknown
    // or unauthenticated formats refuse boot instead of building a partial
    // ring (reports/token-rotation-boot-compatibility.md).
    let token_ring = load_shared_token_ring(&db, keys.root(), &token_keyring).await?;
    // The shared ring is installed BEFORE any consumer is constructed: every
    // clone of this hasher (the OAuth2 provider shape, `auth.tokens().clone()`)
    // and the daemon plane's `Arc<TokenHasher>` read through the one handle,
    // so rotation and retirement adopt with zero reconstruction.
    let tokens = TokenHasher::with_shared_ring(Arc::clone(&token_ring));
    // The daemon plane verifies scoped provisioner-key secrets against the
    // same durable ring, so a secret hashed at key-mint time verifies on
    // the gRPC bearer byte-for-byte.
    let daemon_token_hasher = Arc::new(tokens.clone());
    let store = build_auth_store(&db, &token_ring, &rotation_metrics).await?;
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

    // The agent credential ring is NOT a second key hierarchy: it is the
    // SAME durable `token_hash` view the authn hashers read and the rotation
    // lane publishes into (spec 35 sections 3.2/6 P5). Minting, sliding
    // re-hash, and build projection share this handle, so a rotation adopts
    // everywhere without reconstruction and retiring a sequence can neither
    // leave agent credentials valid on cleared material nor mint new ones
    // under it. `agent.token_ttl` rides the service so every credential
    // this process mints carries the advertised expiry (migration 0060).
    let agent_keyring = Arc::new(DurableAgentKeyRing::new(Arc::clone(&token_ring)));
    let agents = Arc::new(
        AgentService::new(agent_keyring.clone()).with_token_ttl(deployment.agent.token_ttl),
    );

    // The file-path kill switch is read once here at boot: the resolved
    // config flag selects the delivery policy the service carries for its
    // lifetime. Env delivery is untouched by the selection, stored file
    // paths survive a block untouched, and a boot with the flag off again
    // (the default) resumes file delivery for those stored paths.
    let secrets = Arc::new(SecretsService::new_shared(
        db.clone(),
        secrets_keyring,
        SecretsBudgets::default(),
        DeliveryPolicy {
            file_path: decide_file_path_policy(deployment.disable_user_secret_file_path),
        },
    ));
    let external_auth = if deployment.external_auth.is_empty() {
        None
    } else {
        Some(Arc::new(
            crate::external_auth::ExternalAuthService::new(
                &deployment.external_auth,
                db.clone(),
                Arc::new(Keyring::new(FIRST_SEQUENCE, *keys.root())),
                deployment.access_url.clone(),
            )
            .map_err(|error| BootError::ExternalAuth(error.to_string()))?,
        ))
    };

    let (mesh_probe, mesh_service, mesh_runtime) = build_mesh(&deployment, &db, keys.root())?;
    let mfa = build_mfa(&deployment, &auth, Some(&db), &keys)?;

    let mut state = AppState::with_options(
        deployment,
        options,
        Some(db.clone()),
        Arc::new(crate::shutdown::NoopRegistry),
    )
    .with_auth(auth)
    .with_rotation_metrics(rotation_metrics)
    // The rotation admin surface (router-mounted routes) plans, writes, and
    // publishes through these slots: the envelope keyring makes rotations
    // write `env1.` rows (spec 35 section 2.4), the live ring makes the
    // mutation adopt into every consumer hasher on commit (section 6 P5).
    .with_rotation_keyring(Arc::clone(&token_keyring))
    .with_token_ring(Arc::clone(&token_ring));
    // Install the boot-validated additive CSP projection. Empty lists stay
    // `None` so `base_router` mounts no extension and the emitted header is
    // byte-identical to the pre-lane default.
    state.csp_additions = (!additive_csp.is_empty()).then_some(additive_csp);
    // Install the credential-free runtime PostgreSQL authentication
    // projection for the `deployment/config` support surface
    // (`reports/rds-production-metadata-integration.md`). This assembly only
    // exists after `connect_pool` already adopted the same closed mode for
    // the runtime connector, so the projection describes the path this
    // process actually took; no request-handling code re-derives it from
    // mutable local configuration.
    state.postgres_authentication = postgres_support_metadata(state.config.as_ref());
    // App grant/sign-in keys use a purpose-separated deployment derivation,
    // not the dial key ring. The shared epoch and listener mirror the dial
    // lane's rotation/grace convention without sharing key material.
    let app_tokens = match crate::ha::app_keys::current_epoch(&db).await {
        Ok(epoch) => {
            let ring = crate::apps::AppTokenRing::from_root(keys.root(), epoch);
            if let Err(error) =
                crate::ha::app_keys::spawn_rotation_listener(db.clone(), *keys.root(), ring.clone())
                    .await
            {
                tracing::warn!(
                    %error,
                    epoch,
                    "app-key rotation listener could not start; the boot ring remains active"
                );
            }
            ring
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "shared app-key epoch unreadable; using root-derived epoch 1 without rotation"
            );
            crate::apps::AppTokenRing::from_root(keys.root(), 1)
        }
    };
    state = state.with_app_tokens(app_tokens);
    // The state adopts the handle the rotation collectors were installed
    // into, keeping one registry for the whole process (F7 ops listener).
    state.metrics = metrics;
    state.agents = agents;
    state.secrets = Some(secrets);
    state.external_auth = external_auth.clone();
    state.mfa = mfa;
    state.mesh = mesh_probe;
    // The dial transport slots stay empty until this replica wins the
    // mesh-coordinator election (HA lane, spec 21 section 2.6): the
    // deployment's dial node identity is derived from the shared root key,
    // so exactly one replica may hold it on the mesh at a time. The leader
    // task below installs the real transports; until then (and on followers)
    // the terminal transport keeps its honest `UnavailablePtyDial` refusal
    // and the app backend its honest refusal (fail closed).
    if let Some(service) = mesh_service {
        state = state.with_mesh_service(service);
    }

    let mut sweeper_tasks = Vec::new();

    // Durable notification dispatcher. Enqueue paths remain available while
    // paused; the dispatcher checks the persisted gate before leasing and each
    // channel checks it again immediately before transport I/O.
    let notify_store = libredev_notify::Store::new(db.clone());
    let mut notify_dispatcher = libredev_notify::Dispatcher::new(
        notify_store.clone(),
        libredev_notify::DispatcherConfig::default(),
    )
    .with_channel(std::sync::Arc::new(libredev_notify::InboxChannel::new(
        notify_store.clone(),
    )));
    if let Some(smtp) = &state.config.smtp {
        let channel_config = libredev_notify::SmtpChannelConfig {
            host: smtp.host.clone(),
            port: smtp.port,
            username: smtp.username.clone(),
            password: smtp
                .password
                .as_ref()
                .map(|password| password.reveal().to_owned()),
            from: smtp.from.clone(),
            start_tls: smtp.start_tls,
            tls_server_name: smtp.tls_server_name.clone(),
            ca_file: smtp.ca_file.clone(),
        };
        // STARTTLS client-certificate pair (reports/smtp-client-certificate-
        // authentication.md): both halves load together or the pair validates
        // to a refusal; PEM content is read here and never passes through
        // config `Debug`/TOML/audit surfaces. `MtlsError` is a static,
        // credential-free message.
        let client_identity = libredev_notify::SmtpClientCertificatePair::from_optional_files(
            smtp.client_cert_file.as_deref(),
            smtp.client_key_file.as_deref(),
        )
        .map_err(|error| BootError::Notification(error.to_string()))?;
        let channel = match client_identity {
            Some(pair) => {
                pair.validate()
                    .map_err(|error| BootError::Notification(error.to_string()))?;
                libredev_notify::SmtpChannel::new_with_client_identity(
                    notify_store.clone(),
                    channel_config,
                    pair,
                )
            }
            None => libredev_notify::SmtpChannel::new(notify_store.clone(), channel_config),
        };
        notify_dispatcher = notify_dispatcher.with_channel(std::sync::Arc::new(channel));
    }
    if let Some(webhook) = &state.config.webhook {
        let endpoint = url::Url::parse(webhook.endpoint.reveal())
            .map_err(|error| BootError::Notification(error.to_string()))?;
        notify_dispatcher = notify_dispatcher.with_channel(std::sync::Arc::new(
            libredev_notify::WebhookChannel::new(notify_store, endpoint),
        ));
    }
    let (notification_shutdown, notification_shutdown_rx) = tokio::sync::watch::channel(false);
    sweeper_tasks.push(tokio::spawn(
        notify_dispatcher.run(notification_shutdown_rx),
    ));

    // Weekly failed-workspace-build digest (reports/weekly-failed-build-digest.md):
    // a SEPARATE HA-elected digest worker, not another immediate event. Every
    // replica runs the task; only the holder of the
    // `leader:weekly-failed-build-digest` session election generates, and the
    // per-template weekly cadence comes from the durable 0057 anchor, not the
    // clock. It rides the dispatcher's shutdown watch (a second subscriber):
    // the immediate dispatcher loop above is untouched.
    sweeper_tasks.push(crate::notify::spawn_weekly_failed_build_digest(
        db.clone(),
        notification_shutdown.subscribe(),
    ));

    // Workspace-proxy region snapshot convergence (spec 22): the CRUD and
    // registration-plane handlers refresh this replica's snapshot inline,
    // but a proxy that dies or a write that lands on another replica only
    // becomes visible here — every replica re-reads the live set each sweep
    // so a lapsed TTL drops the region from every relay map in the fleet.
    sweeper_tasks.push(crate::workspace_proxy::store::spawn_snapshot_sweeper(
        db.clone(),
        Arc::clone(&state.workspace_proxies),
    ));

    // The projector shares the agent keyring handle (same durable ring) and
    // the deployment's `agent.token_ttl`, so plan-projected credentials mint
    // under the signing sequence with the advertised expiry.
    let projector = Arc::new(
        BuildProjector::new(
            db.clone(),
            Arc::new(PepperedAgentTokenHasher::new(agent_keyring)),
        )
        .with_token_ttl(state.config.agent.token_ttl),
    );
    sweeper_tasks.push(projector.spawn_sweeper(BUILD_SWEEP_INTERVAL, BUILD_SWEEP_BATCH));
    if state.config.retention.enabled() {
        sweeper_tasks.push(
            Arc::new(crate::audit::AuditPurger::new(
                crate::audit::SqlAuditStore::new(db.clone()),
                state.config.retention,
            ))
            .spawn_sweeper(AUDIT_RETENTION_SWEEP_INTERVAL),
        );
    }
    // Expired-credential collection (identity lifecycle): hard-deletes API
    // keys only after `expires_at` plus the configured grace. Opted in
    // separately from log retention — a zero grace never registers this
    // worker, and revoked rows are never in its scope.
    if state.config.retention.expired_api_keys_enabled() {
        sweeper_tasks.push(
            Arc::new(crate::audit::retention::ExpiredKeyPurger::new(
                crate::audit::SqlAuditStore::new(db.clone()),
                state.config.retention,
            ))
            .spawn_sweeper(KEY_PURGE_SWEEP_INTERVAL),
        );
    }
    // Inactive-account dormancy marking (identity lifecycle): off until an
    // operator sets `activity.inactive_after`; cadence is the configured
    // sweep interval (config validation floors it at one minute). The HA
    // election inside the sweeper keeps it a singleton across replicas.
    if state.config.activity.enabled() {
        sweeper_tasks.push(
            Arc::new(crate::scheduler::DormancySweeper::new(
                db.clone(),
                state.config.activity,
            ))
            .spawn_sweeper(state.config.activity.sweep_interval),
        );
    }
    // Durable audit export lane: mutating handlers queue their export on the
    // mutation transaction; this sweeper drains the queue through the
    // recorder's exporter fan-out. Claims lease rows behind SKIP LOCKED, so
    // every replica may run the loop and each row still dispatches exactly
    // once per attempt.
    if let Some(dispatcher) = state.audit.dispatcher() {
        sweeper_tasks.push(Arc::new(dispatcher).spawn_sweeper(AUDIT_DISPATCH_SWEEP_INTERVAL));
    }
    let access_url = state.config.access_url.as_ref().map_or_else(
        || format!("http://{}", state.config.http_address),
        |url| url.as_str().to_owned(),
    );
    // Terminal dial plane (spec 37): tickets authorize on the workspace
    // `connect` rule over the projected agent rows, the ephemeral dial key
    // is published at the router root, and with `mesh.enable` the transport
    // is the server's own mesh node ([`MeshDialSide`]): the shared
    // [`terminal_auth::DialAuthorizer`] rechecks the end user's workspace
    // `connect` grant and mints a one-time credential before subscription.
    // `MeshPtyDial` presents it in both the outer dial request and HELLO.
    // Without a joined dial node (mesh disabled, or a failed coordinator
    // join) the transport stays the honest `UnavailablePtyDial` refusal.
    // Dial signing keys (HA lane): with the 0039 coordination row present
    // the minter is pinned to the deployment's shared key ring, derived from
    // (root key, `coordination_state('dial_keys')` epoch) - identical on
    // every replica, rotatable by bumping the epoch (the rotation listener
    // keeps all replicas in step and publishes the previous epoch during its
    // grace). Without the row (pre-0039 database) the minter stays on its
    // ephemeral key and logs the degradation.
    let dial_minter: Arc<terminal_auth::DialMinter> = match crate::ha::dial_keys::current_epoch(&db)
        .await
    {
        Ok(epoch) => {
            let minter = crate::ha::dial_keys::build_minter(
                access_url.clone(),
                keys.root(),
                epoch,
                Some(std::sync::Arc::new(crate::ha::replay::DialMintLedger::new(
                    db.clone(),
                ))),
            );
            if let Err(error) = crate::ha::dial_keys::spawn_rotation_listener(
                db.clone(),
                *keys.root(),
                Arc::clone(&minter),
            )
            .await
            {
                tracing::warn!(
                    %error,
                    epoch,
                    "dial-key rotation listener could not start; keys stay pinned at                          the boot epoch until a restart"
                );
            }
            minter
        }
        Err(error) => {
            tracing::warn!(
                %error,
                "shared dial-key epoch unreadable; using the per-process ephemeral dial                      key (single-replica posture)"
            );
            Arc::new(terminal_auth::DialMinter::new(access_url.clone()))
        }
    };
    let dial_store = Arc::new(terminal_auth::SqlAgentStore::new(db.clone()));
    let grant_store: Arc<dyn terminal_auth::DialAgentStore> = dial_store.clone();
    let dial_authorizer = terminal_auth::DialAuthorizer::new(
        crate::authorization::Authz::new(db.clone()),
        grant_store,
        Arc::clone(&dial_minter),
    );
    // The transport follows the mesh-coordinator leadership: it delegates to
    // the real `MeshPtyDial` while this replica leads, refuses honestly
    // otherwise (HA lane; the leader task swaps the slot below).
    let pty_dial: Arc<dyn terminal::PtyDial> = match &mesh_runtime {
        Some(runtime) => Arc::new(crate::ha::mesh_runtime::RuntimePtyDial::new(Arc::clone(
            runtime,
        ))),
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
    // App/SSH/TCP transport: the existing proxy resolution runs first, then
    // this backend independently rechecks workspace `connect` and liveness,
    // mints an exact service/port grant, and presents it to the agent. Future
    // CLI TCP forwarding uses the same backend directly, never a public share.
    state = state.with_app_dial(match &mesh_runtime {
        Some(runtime) => Arc::new(crate::ha::mesh_runtime::RuntimeAppDial::new(Arc::clone(
            runtime,
        ))),
        None => Arc::new(crate::apps::UnavailableAppDialBackend),
    });
    // Agent-local diagnostic reads use their own workspace-read grant path,
    // never the connect-scoped app backend above. Install the runtime wrapper
    // once at composition root; while no leader/agent-local service is
    // available it delegates to the honest unwired 503, not a test fallback.
    if let Some(runtime) = &mesh_runtime {
        let installed = crate::agents::debug_proxy::AgentDebugProxy::set_shared(Arc::new(
            crate::ha::mesh_runtime::RuntimeAgentLocalApiDial::new(Arc::clone(runtime)),
        ));
        if !installed {
            tracing::warn!(
                "agent local-API dial provider was already installed; keeping the first provider"
            );
        }
    }
    // Prebuild pool reconciler (R4.1): members converge one sweep
    // transaction per tick behind a deployment-wide advisory lock; pool
    // CRUD and claims ride the API, this task only reconciles.
    let parameter_keyring = state.secrets.as_ref().map(|secrets| secrets.keyring());
    let prebuilds = Arc::new(
        crate::prebuilds::reconciler::PrebuildReconciler::new(db.clone(), access_url.clone())
            .with_parameter_keyring(parameter_keyring.clone()),
    );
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
        Arc::new(
            DbWorkspaceActions::new(db.clone(), access_url)
                .with_parameter_keyring(parameter_keyring),
        ),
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
    .with_telemetry(Arc::clone(&telemetry))
    // Ghost-agent closing uses the advertised `agent.disconnect_grace`
    // window, not the replica heartbeat constants (gate 64 finding B):
    // silent connection losses close inside the same window the status
    // projection applies.
    .with_disconnect_grace(state.config.agent.disconnect_grace);
    if let Some(relay_url) = state.config.relay.url.as_ref() {
        membership = membership.with_relay_address(relay_url.to_string());
    }
    sweeper_tasks.push(Arc::new(membership).spawn_loop());

    // Mesh-coordinator leadership (HA lane, spec 21 section 2.6): exactly
    // one replica runs the coordinator and the deployment's dial node,
    // because both hold the root-derived identity `mesh_server_node_id(root)
    // ` - identical on every replica. The election is a session advisory
    // lock (live connection = live term) fenced by a `coordination_leaders`
    // row; winning installs the coordinator (shared Postgres peer store,
    // root-derived resume tokens) and swaps the runtime dial transports in;
    // losing tears both back down. A single-replica deployment wins
    // immediately and behaves exactly as the old unconditional wiring.
    if let Some(runtime) = mesh_runtime {
        let leader = crate::ha::leader::LeaderHandle::spawn(
            db.clone(),
            libredev_db::coord::LockSection::MeshCoordinatorLeader,
            uuid::Uuid::now_v7(),
            crate::ha::leader::LEADER_POLL,
            {
                let service = Arc::clone(&state.mesh_service);
                let pool = db.clone();
                let root = *keys.root();
                let authorizer = dial_authorizer.clone();
                std::sync::Arc::new(move |term| {
                    let (service, runtime, pool, authorizer) = (
                        Arc::clone(&service),
                        Arc::clone(&runtime),
                        pool.clone(),
                        authorizer.clone(),
                    );
                    Box::pin(async move {
                        match term {
                            Some(fencing_token) => {
                                match assemble_mesh_leader(
                                    &pool, &root, &service, &runtime, authorizer,
                                )
                                .await
                                {
                                    Ok(()) => tracing::info!(
                                        fencing_token,
                                        "mesh coordinator leadership assumed"
                                    ),
                                    Err(error) => tracing::error!(
                                        %error,
                                        fencing_token,
                                        "mesh coordinator assembly failed; dial transports                                          stay on their honest refusals until the next term"
                                    ),
                                }
                            }
                            None => {
                                runtime.clear().await;
                                service.remove_coordinator();
                                tracing::info!("mesh coordinator leadership released");
                            }
                        }
                    })
                })
            },
        );
        state = state.with_ha_leader(std::sync::Arc::new(leader));
    }

    // Cross-replica role-cache invalidation (HA lane): adopt the shared
    // `role_cache` epoch bumped by the 0039 write triggers. A listener
    // failure degrades to the existing 60s TTL backstop, never to boot
    // failure.
    match crate::ha::cache_sync::spawn_role_cache_sync(db.clone()).await {
        Ok(epoch) => tracing::info!(epoch, "role-cache shared epoch listener started"),
        Err(error) => tracing::warn!(
            %error,
            "role-cache epoch listener unavailable; role-cache invalidation stays local              with the 60s TTL backstop"
        ),
    }

    // Cross-replica VAPID rotation invalidation (Web Push lane): every
    // durable VAPID identity replacement bumps the shared `vapid_keys`
    // epoch and notifies `libredev_vapid_keys` inside its transaction; this
    // listener adopts the epoch so no replica keeps signing pushes with key
    // material a committed rotation invalidated. A listener failure
    // degrades to the refresh-bounded reload backstop, never to boot
    // failure.
    match crate::ha::vapid_keys::spawn_vapid_key_sync(db.clone()).await {
        Ok(epoch) => tracing::info!(epoch, "VAPID rotation epoch listener started"),
        Err(error) => tracing::warn!(
            %error,
            "VAPID rotation listener unavailable; cached Web Push identities converge \
             through the reload backstop instead of live adoption"
        ),
    }

    // Token-hash keyring epoch listener (spec 35 section 6 P5): the
    // rotation/retirement transaction notifies `libredev_token_hash_keyring`
    // with commit-bound delivery, and this supervisor reloads the durable
    // ring on every notification, resyncs on every (re)connect (closing the
    // missed-notify window), and re-reads the epoch on a periodic backstop.
    // The boot ring is already loaded, so a listener failure degrades to
    // "no live adoption until restart" — never a boot failure; the
    // fail-closed posture lives in the ring load itself.
    match rotation::spawn_ring_listener(
        db.clone(),
        Some(Arc::clone(&token_keyring)),
        Arc::clone(&token_ring),
        rotation::DEFAULT_RING_BACKSTOP,
    )
    .await
    {
        Ok(task) => {
            tracing::info!("token-hash keyring epoch listener started");
            sweeper_tasks.push(task);
        }
        Err(error) => tracing::warn!(
            %error,
            "token-hash keyring listener could not start; this replica keeps its boot ring \
             until restart (rotations still land durably for every other replica)"
        ),
    }

    // Shared replay ledger hygiene: expired one-time-use token rows are
    // replay-proof garbage; a slow local sweep (no lock - deletes are
    // idempotent across replicas) keeps the table bounded.
    sweeper_tasks.push(tokio::spawn({
        let pool = db.clone();
        async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                match crate::ha::replay::prune(&pool, chrono::Utc::now().timestamp()).await {
                    Ok(0) | Err(sqlx::Error::RowNotFound) => {}
                    Ok(removed) => {
                        tracing::debug!(removed, "pruned expired replay ledger rows");
                    }
                    Err(error) => {
                        tracing::debug!(%error, "replay ledger prune pass failed");
                    }
                }
            }
        }
    }));
    sweeper_tasks.push(
        Arc::new(crate::scheduler::rollup::Rollup::new(db.clone()).with_telemetry(telemetry))
            .spawn_sweeper(crate::scheduler::rollup::DEFAULT_TICK),
    );
    // The same guarded pass also rewraps retired OIDC access/refresh envelopes
    // through the OIDC store's crypto seam; no second election or cadence is
    // needed. This is the exact Arc installed in SecretsService and selected by
    // the OIDC handler, so new writes and rewrap cannot choose different active
    // versions. Ephemeral mode supplies None and keeps the established skip.
    sweeper_tasks.push(
        Arc::new(crate::secrets::SecretRewrapper::new(
            db.clone(),
            shared_envelope_keyring,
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
    // for real workspace builds. External tokens are resolved only after a
    // job is claimed, for its current workspace owner and exact requirements.
    let external_auth_resolver: Option<Arc<dyn libredev_provisionerd::ExternalAuthResolver>> =
        external_auth.map(|service| {
            Arc::new(crate::external_auth::ProvisionerExternalAuth::new(
                service,
                db.clone(),
            )) as Arc<dyn libredev_provisionerd::ExternalAuthResolver>
        });
    let daemon_plane = match state.config.provisioner.psk.as_ref() {
        Some(psk) => Some(
            crate::provisionerd_host::spawn_psk_plane_with_external_auth_and_job_timeouts(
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
                external_auth_resolver,
                daemon_token_hasher,
                job_timeouts_from_config(&state.config.provisioner),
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
        notification_shutdown: Some(notification_shutdown),
        daemon_plane,
    })
}

/// Map the deployment's Postgres settings onto a
/// [`libredev_db::PoolConfig`] (pure, so the carry and the refusal matrix
/// are testable without a database).
///
/// Carries both ceilings: `postgres.max_open_conns` bounds the SQLx pool
/// directly, `postgres.max_idle_conns` becomes the pool's idle bound
/// enforced by the idle-connection reaper (SQLx has no maximum-idle
/// option). An idle bound above the open ceiling cannot be honored and
/// refuses the deployment here, before any connection attempt.
///
/// # Errors
///
/// [`BootError::Pool`] carrying [`libredev_db::PoolError::InvalidIdleBound`]
/// when `postgres.max_idle_conns` exceeds `postgres.max_open_conns`.
pub fn pool_config(deployment: &Deployment) -> Result<libredev_db::PoolConfig, BootError> {
    let Some(url) = deployment.postgres.url.as_ref() else {
        return Err(BootError::MissingDatabaseUrl);
    };
    let mut config = libredev_db::PoolConfig::new(url.reveal());
    config.max_connections = deployment.postgres.max_open_conns;
    config.max_idle_connections = Some(deployment.postgres.max_idle_conns);
    config.validate()?;
    Ok(config)
}

/// Connect the deployment's Postgres pool (spec 19: the CLI server verb
/// sequence is `connect_pool` -> migrations in [`assemble`] -> bind ->
/// [`crate::serve`]).
///
/// The authentication mode selects the path
/// (`reports/aws-rds-iam-postgresql-authentication.md`): the default
/// `password` mode keeps the existing [`pool_config`] +
/// [`libredev_db::connect`] behavior untouched; `awsiamrds` mode derives the
/// signer inputs from the credential-free URL and boots the refreshing
/// adapter, which refuses the stock single-token pool path.
///
/// # Errors
///
/// [`BootError::MissingDatabaseUrl`] when unconfigured, [`BootError::Pool`]
/// when the idle/max-open relationship is invalid (no connection is
/// attempted in that case) or the connection/retry budget fails,
/// [`BootError::PostgresAuth`] when `awsiamrds` mode lacks the URL or region
/// parts the signer needs.
pub async fn connect_pool(deployment: &Deployment) -> Result<PgPool, BootError> {
    use std::str::FromStr as _;

    let mode = libredev_db::PostgresAuthMode::from_str(
        deployment
            .postgres
            .authentication_mode
            .as_deref()
            .unwrap_or("password"),
    )
    .map_err(|error| BootError::PostgresAuth(error.to_string()))?;
    if mode == libredev_db::PostgresAuthMode::Password {
        let config = pool_config(deployment)?;
        return Ok(libredev_db::connect(config).await?);
    }
    let (config, connector) = aws_iam_pool_setup(deployment)?;
    Ok(libredev_db::connect_refreshing(config, connector).await?)
}

/// Project the credential-free [`libredev_db::SupportBundleMetadata`] for the
/// runtime PostgreSQL connector this deployment selects (`gate 100`,
/// `reports/rds-production-metadata-integration.md`).
///
/// This is the same closed mode mapping [`connect_pool`] uses to choose the
/// runtime path: boot refuses an unknown mode string before the pool is ever
/// connected (`BootError::PostgresAuth`), so a deployment that reaches the
/// serve boundary always maps to exactly one of the closed `password` /
/// `awsiamrds` values. The refresh window is read through the public
/// `CredentialConnector` support-metadata seam — the gate-95 pool lane
/// constructs its connector with exactly that default window (AWS mode never
/// overrides it in [`aws_iam_pool_setup`]) — so the projection cannot drift
/// from the connector's own reported window.
///
/// `None` (nothing is invented, nothing is echoed) whenever the deployment
/// never connects a runtime pool (`postgres.url` unset) or carries a mode
/// string the closed parser refuses — a defensive branch for callers other
/// than a booted assembly, since boot itself already refused that config.
#[must_use]
pub fn postgres_support_metadata(
    deployment: &Deployment,
) -> Option<libredev_db::SupportBundleMetadata> {
    use std::str::FromStr as _;

    deployment.postgres.url.as_ref()?;
    let mode = libredev_db::PostgresAuthMode::from_str(
        deployment
            .postgres
            .authentication_mode
            .as_deref()
            .unwrap_or("password"),
    )
    .ok()?;
    let connector_default = libredev_db::CredentialConnector::password().support_bundle_metadata();
    Some(libredev_db::SupportBundleMetadata {
        authentication_mode: mode.as_str(),
        refresh_before_seconds: connector_default.refresh_before_seconds,
    })
}

/// Derive the AWS IAM RDS pool inputs from the credential-free deployment
/// URL (`postgres.url` must carry the IAM database username and no password;
/// [`libredev_config`] validation enforces both, and the checks here are the
/// defensive re-derivation). Errors name the missing part, never the URL
/// value.
fn aws_iam_pool_setup(
    deployment: &Deployment,
) -> Result<
    (
        libredev_db::PoolConfig,
        libredev_db::CredentialConnector,
    ),
    BootError,
> {
    use libredev_db::{PostgresAuthMode, RdsTokenRequest};

    let Some(url) = deployment.postgres.url.as_ref() else {
        return Err(BootError::MissingDatabaseUrl);
    };
    let url = url.reveal();
    let parsed = url::Url::parse(url)
        .map_err(|_| BootError::PostgresAuth("postgres.url is not parseable".to_owned()))?;
    let hostname = parsed
        .host_str()
        .ok_or_else(|| {
            BootError::PostgresAuth("postgres.url must include a host in awsiamrds mode".to_owned())
        })?
        .to_owned();
    let username = parsed.username().to_owned();
    if username.is_empty() {
        return Err(BootError::PostgresAuth(
            "postgres.url must include the IAM database username in awsiamrds mode".to_owned(),
        ));
    }
    let region = deployment
        .postgres
        .aws_region
        .as_deref()
        .map(str::trim)
        .filter(|region| !region.is_empty())
        .ok_or_else(|| {
            BootError::PostgresAuth("postgres.aws_region is required in awsiamrds mode".to_owned())
        })?
        .to_owned();
    let mut config = libredev_db::PoolConfig::new(url);
    config.auth_mode = PostgresAuthMode::AwsIamRds;
    config.max_connections = deployment.postgres.max_open_conns;
    config.max_idle_connections = Some(deployment.postgres.max_idle_conns);
    // `validate_bounds`, never the stock `validate`: the latter intentionally
    // refuses AWS mode for the single-stored-options pool this mode must not
    // use (the refreshing adapter owns the credential lifecycle instead).
    config.validate_bounds()?;
    let request = RdsTokenRequest::new(region, hostname, parsed.port().unwrap_or(5432), username);
    let connector = libredev_db::CredentialConnector::aws_iam(
        request,
        Arc::new(AwsCliRdsTokenSigner),
    );
    Ok((config, connector))
}

/// Production [`libredev_db::RdsTokenSigner`] for the composition layer:
/// shells out to the official AWS CLI (`rds generate-db-auth-token`), the
/// same credential chain the CLI resolves (instance role, profile, or the
/// `AWS_*` environment). The workspace carries no AWS SDK dependency, and
/// this adapter keeps one out of the binary while never touching credentials
/// in-process.
///
/// The token arrives as the CLI's stdout (a presigned `host:port/?...` URL);
/// it is wrapped into an [`libredev_db::RdsToken`] with its own expiry
/// (`X-Amz-Date` plus `X-Amz-Expires`). Failure mapping is the honest closed
/// set: any CLI, parse, or expiry problem becomes
/// [`libredev_db::RdsTokenError::SignerFailed`], and neither CLI arguments,
/// stdout, nor stderr is ever logged or embedded in an error — CLI output can
/// contain the signed token.
///
/// The binary is the `aws` on `PATH` by fixed name: LibreDev carries no
/// `LIBREDEV_`-prefixed override for it (unregistered `LIBREDEV_*` variables
/// refuse the boot), and the CLI's own configuration (profile, role
/// assumption, partition endpoints) rides its standard `AWS_*` environment.
struct AwsCliRdsTokenSigner;

impl libredev_db::RdsTokenSigner for AwsCliRdsTokenSigner {
    fn sign<'a>(
        &'a self,
        request: &'a libredev_db::RdsTokenRequest,
    ) -> libredev_db::TokenFuture<'a> {
        Box::pin(async move {
            use libredev_db::RdsTokenError;

            let request = request.clone();
            let output = tokio::task::spawn_blocking(move || {
                std::process::Command::new("aws")
                    .arg("rds")
                    .arg("generate-db-auth-token")
                    .arg("--region")
                    .arg(&request.region)
                    .arg("--hostname")
                    .arg(&request.hostname)
                    .arg("--port")
                    .arg(request.port.to_string())
                    .arg("--username")
                    .arg(&request.username)
                    .arg("--output")
                    .arg("text")
                    .output()
            })
            .await
            .map_err(|_| RdsTokenError::SignerFailed)?
            .map_err(|_| RdsTokenError::SignerFailed)?;
            if !output.status.success() {
                return Err(RdsTokenError::SignerFailed);
            }
            let token = String::from_utf8(output.stdout)
                .map_err(|_| RdsTokenError::SignerFailed)?
                .trim()
                .to_owned();
            if token.is_empty() {
                return Err(RdsTokenError::EmptyToken);
            }
            // The token is `host:port/?<presigned query>`; parse it as a URL
            // to read its own expiry claims.
            let expires_at = rds_token_expiry(&token).ok_or(RdsTokenError::SignerFailed)?;
            Ok(libredev_db::RdsToken::new(token, expires_at))
        })
    }
}

/// Expiry of an AWS CLI `generate-db-auth-token` presigned token, read from
/// its own `X-Amz-Date` plus `X-Amz-Expires` claims. `None` for any token
/// shape problem; the input token is never echoed.
fn rds_token_expiry(token: &str) -> Option<std::time::SystemTime> {
    let parsed = format!("https://{token}")
        .parse::<url::Url>()
        .ok()?;
    let mut signed_at: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut expires_in: Option<u64> = None;
    for (name, value) in parsed.query_pairs() {
        match &*name {
            "X-Amz-Date" => {
                signed_at = chrono::DateTime::parse_from_str(&value, "%Y%m%dT%H%M%SZ")
                    .map(|at| at.with_timezone(&chrono::Utc))
                    .ok();
            }
            "X-Amz-Expires" => expires_in = value.parse::<u64>().ok(),
            _ => {}
        }
    }
    let expires_at =
        <chrono::DateTime<chrono::Utc> as Into<std::time::SystemTime>>::into(signed_at?)
            + std::time::Duration::from_secs(expires_in?);
    Some(expires_at)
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

/// Boot ring load for the durable auth plane (spec 35 sections 4.5 + 2.4):
/// idempotently seed the deterministic `(token_hash, FIRST_SEQUENCE)` row
/// (legacy plain format, parallel first boots converge on one row), then
/// load the FULL durable ring into the shared live view through the
/// rotation lane's dual-format loader. The load is fail closed: an unknown
/// or misbound row format — or an `env1.` row this process cannot unlock —
/// refuses boot rather than installing a partial ring.
///
/// The returned handle is THE consumer handle: every `TokenHasher` is built
/// through [`TokenHasher::with_shared_ring`] on it, and the epoch listener
/// (`rotation::spawn_ring_listener`) adopts rotations and retirements
/// through it (spec 35 section 6 P5).
///
/// # Errors
///
/// Seed/load database failures and unknown row formats surface as
/// [`BootError::AuthStore`].
pub async fn load_shared_token_ring(
    db: &PgPool,
    root: &[u8; 32],
    keyring: &Keyring,
) -> Result<Arc<SharedTokenRing>, BootError> {
    PgAuthStore::seed_token_hash_ring(db, root)
        .await
        .map_err(|error| BootError::AuthStore(format!("token_hash ring seed: {error}")))?;
    rotation::load_into_shared(db, Some(keyring))
        .await
        .map_err(|error| BootError::AuthStore(format!("token_hash ring load: {error}")))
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
/// Durable credential store for the assembly: the first-boot seed and the
/// dual-format ring load already ran in [`load_shared_token_ring`]; the
/// store itself is the rotation lane's live-ring construction
/// (`MeteredAuthStore::new_shared`, spec 35 sections 3.3 + 6 P5): the inner
/// `PgAuthStore` verifies and slides through the shared ring handle, so
/// rotated and retired sequences adopt without store reconstruction, and
/// the re-hash observer feeds the same verification outcomes into the
/// rotation counter family.
async fn build_auth_store(
    db: &PgPool,
    token_ring: &Arc<SharedTokenRing>,
    rotation_metrics: &Arc<RotationMetrics>,
) -> Result<StoreHandle, BootError> {
    match decide_store(PG_AUTH_STORE_WIRED) {
        StoreSelection::PgDurable => {
            let metrics = Arc::clone(rotation_metrics);
            let store = MeteredAuthStore::new_shared(
                db.clone(),
                Arc::clone(token_ring),
                Arc::clone(rotation_metrics),
            )
            .with_rehash_observer(move |outcome| metrics.observe(outcome));
            Ok(Arc::new(store) as StoreHandle)
        }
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
/// (durable `PeerStore` pending), and relay-token minting stays unconfigured
/// (Ed25519 minter pending), so `/api/v1/mesh/relay-token` answers the honest
/// 503. Subscription authorization is wired to the trusted control-plane node
/// and live agent rows; it is not an allow-all default.
/// Mesh runtime parts: the probe surface plus the coordinator service when
/// mesh is enabled.
type MeshAssembly = (
    Arc<dyn MeshProbe>,
    Option<Arc<MeshService>>,
    Option<Arc<crate::ha::mesh_runtime::MeshRuntime>>,
);

/// Assemble this replica's leader-only mesh machinery: shared peer store
/// (falling back to in-memory when the durable store is unreachable), the
/// control-plane subscription policy, root-derived resume tokens (so resume
/// state survives failover), and the deployment dial node whose transports
/// swap into [`crate::ha::mesh_runtime::MeshRuntime`].
#[allow(clippy::too_many_lines)] // linear assembly with per-step degradation logs
async fn assemble_mesh_leader(
    pool: &sqlx::PgPool,
    root: &[u8; 32],
    service: &MeshService,
    runtime: &crate::ha::mesh_runtime::MeshRuntime,
    authorizer: terminal_auth::DialAuthorizer,
) -> Result<(), String> {
    let store = std::sync::Arc::new(
        crate::ha::peers::PgPeerStore::connect(pool.clone())
            .await
            .map_err(|error| format!("shared mesh peer store unavailable: {error}"))?,
    );
    let agents: Arc<dyn terminal_auth::DialAgentStore> =
        Arc::new(terminal_auth::SqlAgentStore::new(pool.clone()));
    let policy = crate::mesh::ControlPlaneCoordinationPolicy::new(
        crate::mesh::mesh_server_node_id(root),
        agents,
    );
    let coordinator = libredev_mesh::Coordinator::with_parts(
        store,
        policy,
        crate::ha::dial_keys::mesh_tokens(root),
    );
    let (side, dial_node_task) = crate::mesh::build_mesh_dial_side(&coordinator, root).await?;
    // Session-bound mints (spec 37): both transports resolve the agent's
    // live coordination session nonce from this very coordinator - the one
    // installed for the coordinate WebSocket route a few lines below - so
    // every minted grant can only authenticate on the session the agent is
    // currently serving.
    let pty: Arc<dyn terminal::PtyDial> = Arc::new(terminal_mesh::MeshPtyDial::from_dialer(
        side.dialer(),
        Arc::new(terminal_auth::MeshDialGrants::with_coordinator(
            authorizer.clone(),
            coordinator.clone(),
        )),
    ));
    let app: Arc<dyn crate::apps::AppDialBackend> = Arc::new(crate::apps::MeshAppDialBackend::new(
        side.dialer(),
        authorizer.clone(),
        coordinator.clone(),
    ));
    let agent_local: Arc<dyn crate::agents::debug_proxy::AgentLocalApiDial> = Arc::new(
        crate::agents::local_api_dial::MeshAgentLocalApiDial::new(
            side.dialer(),
            authorizer,
            coordinator.clone(),
        ),
    );
    service.install_coordinator(coordinator);
    runtime.install(pty, app, agent_local, dial_node_task);
    Ok(())
}

fn build_mesh(
    deployment: &Deployment,
    db: &PgPool,
    root: &[u8; 32],
) -> Result<MeshAssembly, BootError> {
    let _ = db;
    if !deployment.mesh.enable {
        return Ok((Arc::new(UnwiredMesh), None, None));
    }
    // HA boot shape: the service starts WITHOUT a coordinator (the leader
    // task installs one exactly here when this replica wins the
    // mesh-coordinator election) but WITH the real, deployment-shared
    // relay-token minter: the admission key is derived from the root, so
    // every replica can mint tokens relays accept, leader or not.
    let service = Arc::new(MeshService::pending(Arc::new(
        crate::mesh::SeedRelayTokenMinter::new(crate::ha::dial_keys::mesh_tokens(root)),
    )));
    tracing::info!(
        "mesh coordinator pending leadership (shared peer store and dial node attach on the \
         election win; relay-token minter is the root-derived shared key)"
    );
    Ok((
        Arc::new(WiredMeshProbe(Arc::clone(&service))),
        Some(service),
        Some(Arc::new(crate::ha::mesh_runtime::MeshRuntime::new())),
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
    fn pool_config_carries_both_ceilings_and_refuses_inverted_bounds() {
        use libredev_db::PoolError;

        let mut deployment = Deployment::default();
        // No URL: the classic pre-lane refusal is untouched, and it still
        // outranks every bounds question.
        assert!(matches!(
            pool_config(&deployment),
            Err(BootError::MissingDatabaseUrl)
        ));

        deployment.postgres.url = Some(libredev_config::SecretString::new(
            "postgres://db.internal/none",
        ));

        // The default deployment (25 open / 5 idle) carries both ceilings
        // onto the pool config verbatim: max_open_conns bounds the SQLx
        // pool, max_idle_conns becomes the reaper-enforced idle bound.
        let config = pool_config(&deployment).expect("default bounds are coherent");
        assert_eq!(config.max_connections, 25);
        assert_eq!(config.max_idle_connections, Some(5));

        // Equal ceilings remain coherent.
        deployment.postgres.max_open_conns = 5;
        pool_config(&deployment).expect("idle bound equal to the open ceiling");

        // Inverted pair (idle 5 > open 4): boot refuses, before any
        // connection attempt.
        deployment.postgres.max_open_conns = 4;
        assert!(matches!(
            pool_config(&deployment),
            Err(BootError::Pool(PoolError::InvalidIdleBound {
                max_idle: 5,
                max_connections: 4
            }))
        ));

        // A zero-idle deployment boots: the reaper simply keeps no idle
        // connections, and the SQLx minimum clamps to the bound so its
        // maintenance task never fights the reaper.
        deployment.postgres.max_idle_conns = 0;
        let config = pool_config(&deployment).expect("zero idle is coherent with any open ceiling");
        assert_eq!(config.max_idle_connections, Some(0));
        assert_eq!(config.effective_min_connections(), 0);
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

    #[test]
    fn file_path_policy_boot_selection_follows_the_config_flag() {
        // The flag maps directly onto the delivery policy enum: default off
        // keeps delivery Allowed (the pre-switch boot behavior), on blocks.
        assert_eq!(
            decide_file_path_policy(false),
            FilePathPolicy::Allowed,
            "the default (flag off) must keep file-path delivery allowed"
        );
        assert_eq!(
            decide_file_path_policy(true),
            FilePathPolicy::Blocked,
            "the flag must select the deployment-wide block"
        );
        assert_eq!(
            decide_file_path_policy(Deployment::default().disable_user_secret_file_path),
            FilePathPolicy::Allowed,
            "a default deployment boots exactly the historical Allowed policy"
        );
    }

    /// One env+file user secret and one env-only user secret sharing no
    /// targets: the shape boot hands the secrets service on every delivery.
    fn policy_probe_candidates() -> Vec<crate::secrets::DeliveryCandidate> {
        use crate::secrets::{CandidateOrigin, DeliveryCandidate, SecretText};
        vec![
            DeliveryCandidate {
                id: uuid::Uuid::now_v7(),
                origin: CandidateOrigin::User,
                name: "deploy-token".to_owned(),
                env_name: String::new(),
                file_path: "~/secrets/deploy-token".to_owned(),
                enabled: true,
                value: Some(SecretText::new("file-value")),
            },
            DeliveryCandidate {
                id: uuid::Uuid::now_v7(),
                origin: CandidateOrigin::User,
                name: "api-key".to_owned(),
                env_name: "API_KEY".to_owned(),
                file_path: String::new(),
                enabled: true,
                value: Some(SecretText::new("env-value")),
            },
        ]
    }

    #[test]
    fn blocked_file_path_policy_suppresses_files_without_rewriting_stored_paths() {
        use crate::secrets::resolve_delivery;
        let candidates = policy_probe_candidates();
        let blocked = DeliveryPolicy {
            file_path: decide_file_path_policy(true),
        };

        let resolved = resolve_delivery(&candidates, &blocked);
        assert_eq!(resolved.len(), 2);
        // The file target is suppressed at delivery time only.
        assert_eq!(resolved[0].delivered_file_path, None);
        assert_eq!(
            resolved[0].file_replaced_by, None,
            "a blocked target is suppressed, never claimed by anyone"
        );
        // Env delivery is entirely unaffected by the block.
        assert_eq!(resolved[1].delivered_env_name.as_deref(), Some("API_KEY"));
        assert!(resolved[1].delivered(), "env-only secrets still deliver");

        // Stored candidate state survives the blocked resolution byte-for-
        // byte: the policy renders deliveries empty and never rewrites the
        // stored `file_path` (no destructive rewrite at boot or delivery).
        assert_eq!(candidates[0].file_path, "~/secrets/deploy-token");
        assert_eq!(candidates[1].file_path, "");
    }

    #[test]
    fn re_enabling_file_paths_resumes_delivery_for_the_unchanged_stored_paths() {
        use crate::secrets::resolve_delivery;
        let candidates = policy_probe_candidates();
        let allowed = DeliveryPolicy {
            file_path: decide_file_path_policy(false),
        };
        let blocked = DeliveryPolicy {
            file_path: decide_file_path_policy(true),
        };

        let before = resolve_delivery(&candidates, &allowed);
        assert_eq!(
            before[0].delivered_file_path.as_deref(),
            Some("~/secrets/deploy-token")
        );

        // One boot blocked, the next boot back at the default flag value.
        let _during = resolve_delivery(&candidates, &blocked);
        let after = resolve_delivery(&candidates, &allowed);

        assert_eq!(
            after[0].delivered_file_path, before[0].delivered_file_path,
            "re-enabling must resume delivery for the same stored path"
        );
        assert_eq!(after[0].delivered_env_name, before[0].delivered_env_name);
        assert_eq!(after[1].delivered_env_name, before[1].delivered_env_name);
    }

    #[tokio::test]
    async fn disable_password_auth_leaves_the_first_run_bootstrap_untouched() {
        // The runtime password kill switch is read by the enforcement lane
        // only: first-run bootstrap policy (the C11 matrix) is byte-identical
        // with the flag on or off.
        let mut deployment = Deployment::default();
        deployment.disable_password_auth = true;
        assert!(
            deployment.initial_setup.password_enabled,
            "the kill switch must never alter initial_setup.password_enabled"
        );

        // Tokenless first boot with the switch on still mints the one-time
        // setup token exactly like the default deployment does.
        let store: StoreHandle = Arc::new(InMemoryAuthStore::new());
        let token = one_time_setup_token(&store, &deployment)
            .await
            .expect("first boot with the kill switch on");
        assert!(
            token.is_some(),
            "the kill switch must not suppress first-run bootstrap"
        );
    }

    // Job-timeout boot mapping (config-root handoff for
    // reports/provisioner-job-timeout-reaper.md): the `[provisioner]` knobs
    // reach `JobTimeouts` exactly as configured — conservative built-in
    // defaults when unconfigured, zeroed arms disabled verbatim, oversized
    // windows clamped instead of failing boot.
    #[test]
    fn unconfigured_job_timeouts_boot_the_detector_built_in_defaults() {
        // An unconfigured deployment must boot byte-identical to the
        // detector's own defaults: unconfigured is not disabled.
        use libredev_provisionerd::store::{
            DEFAULT_HUNG_AFTER, DEFAULT_PENDING_AFTER, DEFAULT_TIMEOUT_BATCH_LIMIT,
        };
        let timeouts = job_timeouts_from_config(&Deployment::default().provisioner);
        assert_eq!(timeouts, libredev_provisionerd::JobTimeouts::default());
        assert_eq!(timeouts.hung_after, DEFAULT_HUNG_AFTER);
        assert_eq!(timeouts.pending_after, DEFAULT_PENDING_AFTER);
        assert_eq!(timeouts.batch_limit, DEFAULT_TIMEOUT_BATCH_LIMIT);
        assert!(timeouts.enabled(), "the detector runs by default");
    }

    #[test]
    fn job_timeouts_map_config_values_verbatim() {
        let mut deployment = Deployment::default();
        deployment.provisioner.hung_after = Duration::from_secs(45 * 60);
        deployment.provisioner.pending_after = Duration::from_secs(300);
        deployment.provisioner.batch_limit = 128;
        let timeouts = job_timeouts_from_config(&deployment.provisioner);
        assert_eq!(timeouts.hung_after, chrono::TimeDelta::minutes(45));
        assert_eq!(timeouts.pending_after, chrono::TimeDelta::seconds(300));
        assert_eq!(timeouts.batch_limit, 128);
        assert!(timeouts.enabled());
    }

    #[test]
    fn zeroed_job_timeout_arms_reach_the_detector_disabled() {
        // Fully zeroed: the mapped value is the detector's own DISABLED
        // constant, so nothing on the boot side can resurrect a pass.
        let mut deployment = Deployment::default();
        deployment.provisioner.hung_after = Duration::ZERO;
        deployment.provisioner.pending_after = Duration::ZERO;
        deployment.provisioner.batch_limit = 0;
        assert_eq!(
            job_timeouts_from_config(&deployment.provisioner),
            libredev_provisionerd::JobTimeouts::DISABLED
        );
        assert!(!job_timeouts_from_config(&deployment.provisioner).enabled());

        // One zeroed arm disables only that arm: the pending arm still runs.
        let mut hung_off = Deployment::default();
        hung_off.provisioner.hung_after = Duration::ZERO;
        let timeouts = job_timeouts_from_config(&hung_off.provisioner);
        assert_eq!(timeouts.hung_after, chrono::TimeDelta::zero());
        assert_eq!(
            timeouts.pending_after,
            chrono::TimeDelta::minutes(10),
            "disabling the hung arm must not touch the pending arm"
        );
        assert!(timeouts.enabled());

        // A zero batch limit turns the whole detector off even with the
        // duration arms left positive.
        let mut batch_off = Deployment::default();
        batch_off.provisioner.batch_limit = 0;
        let timeouts = job_timeouts_from_config(&batch_off.provisioner);
        assert!(timeouts.hung_after > chrono::TimeDelta::zero());
        assert!(!timeouts.enabled(), "a zeroed batch limit disables all");
    }

    #[test]
    fn oversized_job_timeout_durations_clamp_instead_of_failing_boot() {
        // Whole-second windows beyond chrono's delta range clamp to the
        // maximum delta (a window no job ages out of) rather than panicking
        // or aborting boot; in-range windows convert exactly.
        let mut deployment = Deployment::default();
        deployment.provisioner.hung_after = Duration::from_secs(u64::MAX);
        deployment.provisioner.pending_after = Duration::from_secs(4_000_000_000);
        let timeouts = job_timeouts_from_config(&deployment.provisioner);
        assert_eq!(timeouts.hung_after, chrono::TimeDelta::MAX);
        assert_eq!(
            timeouts.pending_after,
            chrono::TimeDelta::try_seconds(4_000_000_000).expect("in-range window"),
        );
        assert!(timeouts.enabled());
    }

    // --- Gate 86 deployment-security-config registration ------------------

    #[test]
    fn aws_iam_pool_setup_requires_the_credential_free_url_parts() {
        // No URL at all: the classic refusal, ahead of every other question.
        let deployment = Deployment::default();
        assert!(matches!(
            aws_iam_pool_setup(&deployment),
            Err(BootError::MissingDatabaseUrl)
        ));

        // Missing username: the IAM database user must come from the URL.
        let mut deployment = Deployment::default();
        deployment.postgres.url =
            Some(libredev_config::SecretString::new("postgres://db.internal/app"));
        deployment.postgres.aws_region = Some("us-east-1".to_owned());
        assert!(matches!(
            aws_iam_pool_setup(&deployment),
            Err(BootError::PostgresAuth(_))
        ));

        // Missing region: an honest credential-free refusal, no I/O.
        let mut deployment = Deployment::default();
        deployment.postgres.url =
            Some(libredev_config::SecretString::new("postgres://iam@db.internal/app"));
        assert!(matches!(
            aws_iam_pool_setup(&deployment),
            Err(BootError::PostgresAuth(_))
        ));
    }

    #[test]
    fn aws_iam_pool_setup_carries_bounds_and_refuses_inverted_pairs() {
        use libredev_db::PoolError;

        let mut deployment = Deployment::default();
        deployment.postgres.url = Some(libredev_config::SecretString::new(
            "postgres://iam@db-readonly.eu-west-1.rds.amazonaws.com:5432/app",
        ));
        deployment.postgres.aws_region = Some("eu-west-1".to_owned());
        deployment.postgres.max_open_conns = 7;
        deployment.postgres.max_idle_conns = 3;
        let (config, connector) = aws_iam_pool_setup(&deployment)
            .expect("a credential-free URL with a region passes the setup");
        assert_eq!(config.max_connections, 7);
        assert_eq!(config.max_idle_connections, Some(3));
        // The adapter drives AWS mode through `validate_bounds`, never the
        // stock `validate` (which intentionally refuses this mode).
        assert_eq!(
            connector.support_bundle_metadata().authentication_mode,
            "awsiamrds"
        );
        assert!(config.validate().is_err(), "stock validate must still refuse");
        config
            .validate_bounds()
            .expect("bounds are coherent in the adapter path");

        // An inverted pair is refused before any token is generated.
        deployment.postgres.max_idle_conns = 9;
        assert!(matches!(
            aws_iam_pool_setup(&deployment),
            Err(BootError::Pool(PoolError::InvalidIdleBound { .. }))
        ));
    }

    #[test]
    fn password_mode_still_routes_through_the_stock_pool_config() {
        // The AWS branch must not have disturbed the password path:
        // `pool_config` keeps its URL requirement and bound checks.
        let mut deployment = Deployment::default();
        assert!(matches!(
            pool_config(&deployment),
            Err(BootError::MissingDatabaseUrl)
        ));
        deployment.postgres.url =
            Some(libredev_config::SecretString::new("postgres://db.internal/none"));
        deployment.postgres.authentication_mode = Some("password".to_owned());
        pool_config(&deployment).expect("password mode is the untouched classic path");
    }

    // --- Gate 100 runtime support-metadata projection ----------------------

    #[test]
    fn postgres_support_metadata_projects_the_closed_runtime_mode() {
        // Unset mode is the boot default: the password pool path, with the
        // connector's actual default window (never an invented number).
        let mut deployment = Deployment::default();
        deployment.postgres.url =
            Some(libredev_config::SecretString::new("postgres://db.internal/app"));
        let expected_window = libredev_db::CredentialConnector::password()
            .support_bundle_metadata()
            .refresh_before_seconds;
        let metadata = postgres_support_metadata(&deployment).expect("password mode projects");
        assert_eq!(metadata.authentication_mode, "password");
        assert_eq!(metadata.refresh_before_seconds, expected_window);

        // An explicit `password` projects identically.
        deployment.postgres.authentication_mode = Some("password".to_owned());
        assert_eq!(postgres_support_metadata(&deployment), Some(metadata));

        // `awsiamrds` projects the closed AWS mode string with the actual
        // connector window the refreshing adapter is constructed with.
        deployment.postgres.url = Some(libredev_config::SecretString::new(
            "postgres://iam@db-readonly.eu-west-1.rds.amazonaws.com:5432/app",
        ));
        deployment.postgres.authentication_mode = Some("awsiamrds".to_owned());
        deployment.postgres.aws_region = Some("eu-west-1".to_owned());
        let metadata = postgres_support_metadata(&deployment).expect("awsiamrds mode projects");
        assert_eq!(metadata.authentication_mode, "awsiamrds");
        assert_eq!(metadata.refresh_before_seconds, expected_window);
        // The projection matches what the constructed connector itself
        // reports, so the deployment view cannot drift from the connector.
        let (_, connector) = aws_iam_pool_setup(&deployment).expect("setup");
        assert_eq!(connector.support_bundle_metadata(), metadata);
    }

    #[test]
    fn postgres_support_metadata_invents_nothing_for_absent_or_unknown_input() {
        // No URL at all: no runtime pool is ever connected, so no mode or
        // window is projected (the CLI reports unavailable, not a default).
        assert_eq!(postgres_support_metadata(&Deployment::default()), None);
        let mut deployment = Deployment::default();
        deployment.postgres.authentication_mode = Some("awsiamrds".to_owned());
        deployment.postgres.aws_region = Some("eu-west-1".to_owned());
        assert_eq!(postgres_support_metadata(&deployment), None);

        // An unknown mode is refused without echoing it: the metadata never
        // carries credential-shaped text. Boot refuses to serve this config
        // anyway; this branch only proves the projection cannot leak.
        let mut deployment = Deployment::default();
        deployment.postgres.url = Some(libredev_config::SecretString::new(
            "postgres://iam:secret@db.internal/app",
        ));
        deployment.postgres.authentication_mode =
            Some("postgresql://user:token-secret@db.internal".to_owned());
        assert_eq!(postgres_support_metadata(&deployment), None);
    }

    #[test]
    fn rds_token_expiry_reads_the_presigned_claims() {
        // A synthetic CLI token: 2026-01-01T12:00:00Z + 900 seconds.
        let token = "mydb.abc123.eu-west-1.rds.amazonaws.com:5432/?DBUser=iam\
                     &X-Amz-Algorithm=AWS4-HMAC-SHA256\
                     &X-Amz-Credential=AKIA/20260101/eu-west-1/rds/aws4_request\
                     &X-Amz-Date=20260101T120000Z&X-Amz-Expires=900\
                     &X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeef";
        let expires = rds_token_expiry(token).expect("claims parse");
        assert_eq!(
            expires,
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_767_269_700)
        );

        // Claim-less or malformed tokens answer `None`; the signer maps that
        // to `SignerFailed` without echoing the (token-bearing) input.
        assert!(rds_token_expiry("host:5432/").is_none());
        assert!(rds_token_expiry("not a url at all").is_none());
        assert!(
            rds_token_expiry("host:5432/?X-Amz-Date=nonsense&X-Amz-Expires=900").is_none()
        );
    }

    #[test]
    fn additive_csp_boot_validation_accepts_origin_widening_only() {
        use crate::middleware::csp::{AdditiveCspPolicy, ResponseClass, compose_csp};
        use crate::middleware::security_headers::CSP;

        // The exact sequence `assemble_with` runs after `validate`.
        let empty = AdditiveCspPolicy::new(Vec::<String>::new()).expect("empty parses");
        assert!(empty.is_empty());
        assert_eq!(
            compose_csp(CSP, &empty, ResponseClass::Dashboard).expect("empty composes"),
            CSP,
            "an empty additive list keeps the header byte-identical"
        );

        let widening = AdditiveCspPolicy::new(["script-src https://cdn.example.com"])
            .expect("a plain origin parses");
        let composed = compose_csp(CSP, &widening, ResponseClass::Dashboard).expect("composes");
        assert!(composed.contains("https://cdn.example.com"));
        crate::embedded::csp_with_inline_hashes_and_additions(b"", &widening)
            .expect("the embedded baseline accepts the same additions");

        // `frame-src 'none'` in the baseline cannot be replaced by an
        // addition: boot must surface the refusal, matching the boot arm
        // `BootError::Csp` (never a logged-and-continued warning).
        let forbidden = AdditiveCspPolicy::new(["frame-src https://evil.example.com"])
            .expect("the entry itself parses");
        assert!(compose_csp(CSP, &forbidden, ResponseClass::Dashboard).is_err());
        assert!(AdditiveCspPolicy::new(["script-src 'unsafe-inline'"]).is_err());
        assert!(AdditiveCspPolicy::new(["mystery-src https://x.example"]).is_err());
    }
}
