//! Server-side host for the provisioner daemon plane (spec 06 "Deployment
//! shapes").
//!
//! The daemon plane is the tonic `DaemonService` from `libredev-provisionerd`
//! served by the server process itself on a dedicated TCP listener. Hosting
//! it here closes the queue loop in one binary: `builds::enqueue` inserts the
//! `provisioner_jobs` row and a transaction-scoped
//! `pg_notify('provisioner_job_posted')`, the [`PgStore`] built by
//! [`spawn_psk_plane`] translates that notification into an in-process wake
//! the acquirer consumes within milliseconds (no polling gap), a connected
//! daemon claims and runs the job, and the `terminal_payload` the service
//! writes is consumed by the build projector sweeper (`boot.rs`) to finalize
//! the build row.
//!
//! Auth resolves in two tiers: a bearer exactly matching the configured
//! `provisioner.psk` authenticates as the deployment-wide preshared key
//! (constant-time in both id and secret), and every other well-formed
//! `ldv_pr_<id12>_<secret43>` token is resolved against the
//! `provisioner_keys` table by [`ScopedKeyAuth`] — org, key id, and fixed
//! tag restrictions come from the row, and revocation is row deletion
//! (re-checked per RPC and at claim time). Session tokens (`ldv_at_`) still
//! have no durable resolver here; that lane owns its own lookup.
//! [`PskHostAuth::with_fallback`] is the seam this wiring rides.
//!
//! Draining: [`DaemonPlane::stop_handle`] hands out a cheap stop switch that
//! closes the listener and stops new RPCs; the serve task then waits for
//! in-flight RPCs (daemons finish claimed jobs) up to the grace duration
//! passed to [`DaemonPlane::shutdown`], after which the task is aborted and
//! open streams die with a transport error.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub use keys_auth::ScopedKeyAuth;

mod keys_auth;

use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1::provisioner_daemon_server::ProvisionerDaemonServer;
use libredev_provisionerd::auth::{AuthProvider, RawToken, TokenFlavor};
use libredev_provisionerd::service::{DaemonService, ServiceConfig};
use libredev_provisionerd::store::{DbStore, JobTimeouts, PgStore, StoreError};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;

use crate::health::{Message, SectionReport, Severity};

/// Anything that prevents the daemon plane from starting or stopping cleanly.
#[derive(Debug, thiserror::Error)]
pub enum DaemonHostError {
    /// The bound listener could not report its local address.
    #[error("daemon plane listener: {source}")]
    Bind { source: std::io::Error },
    /// The configured PSK is not a well-formed provisioner token.
    #[error("provisioner.psk is not a valid provisioner token: {0}")]
    Token(#[from] libredev_provisionerd::auth::AuthError),
    /// `PgStore` could not establish its LISTEN subscription.
    #[error("daemon plane store: {0}")]
    Store(#[from] StoreError),
    /// The tonic serve loop failed.
    #[error("daemon plane serve: {0}")]
    Serve(#[from] tonic::transport::Error),
    /// The serve task panicked or was cancelled from outside.
    #[error("daemon plane task: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// [`AuthProvider`] that denies every token; the default fallback of
/// [`PskHostAuth`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAuth;

#[async_trait::async_trait]
impl AuthProvider for DenyAuth {
    async fn resolve(&self, _token: &RawToken) -> Option<TokenFlavor> {
        None
    }
}

/// PSK-only [`AuthProvider`]: the exact configured token resolves to
/// [`TokenFlavor::PreShared`]; everything else is asked of `fallback`,
/// which denies by default.
///
/// A non-matching token resolves through `fallback` so a later scoped-key
/// provider sees credentials the PSK does not own; the comparison itself is
/// constant-time in both id and secret.
#[derive(Clone)]
pub struct PskHostAuth<F = DenyAuth> {
    psk: RawToken,
    fallback: F,
}

impl PskHostAuth<DenyAuth> {
    /// Parses the deployment PSK; it must be a complete
    /// `ldv_pr_<id12>_<secret43>` token (spec 06 "Auth metadata"), not just
    /// the secret part.
    ///
    /// # Errors
    ///
    /// [`DaemonHostError::Token`] when `psk` does not parse as a provisioner
    /// token (wrong prefix, malformed id or secret).
    pub fn new(psk: &str) -> Result<Self, DaemonHostError> {
        Ok(Self {
            psk: RawToken::parse(psk)?,
            fallback: DenyAuth,
        })
    }
}

impl<F: AuthProvider> PskHostAuth<F> {
    /// Routes tokens that are not the PSK to `fallback` instead of denying
    /// them outright.
    #[must_use]
    pub fn with_fallback<G: AuthProvider>(self, fallback: G) -> PskHostAuth<G> {
        PskHostAuth {
            psk: self.psk,
            fallback,
        }
    }
}

#[async_trait::async_trait]
impl<F: AuthProvider> AuthProvider for PskHostAuth<F> {
    async fn resolve(&self, token: &RawToken) -> Option<TokenFlavor> {
        let id_ok: bool = self.psk.id.as_bytes().ct_eq(token.id.as_bytes()).into();
        let secret_ok: bool = self
            .psk
            .secret
            .as_bytes()
            .ct_eq(token.secret.as_bytes())
            .into();
        if id_ok && secret_ok {
            return Some(TokenFlavor::PreShared);
        }
        self.fallback.resolve(token).await
    }
}

/// Handle to the running daemon-plane listener. Keep it alive for the plane's
/// lifetime; [`DaemonPlane::shutdown`] stops the background loops (claim wake
/// loop, lease reaper) and the serve task.
pub struct DaemonPlane {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    serve: JoinHandle<Result<(), tonic::transport::Error>>,
    background: Vec<JoinHandle<()>>,
}

/// Cheap, cloneable stop switch for a [`DaemonPlane`], so the drain sequence
/// can close the daemon plane without moving the plane itself.
#[derive(Clone, Debug)]
pub struct DaemonPlaneHandle {
    local_addr: SocketAddr,
    shutdown: CancellationToken,
}

impl DaemonPlaneHandle {
    /// Stops accepting new RPCs and signals the serve task to wait for
    /// in-flight streams to finish (spec 06: daemons complete claimed jobs).
    pub fn stop(&self) {
        self.shutdown.cancel();
    }

    /// Address the daemon plane listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl DaemonPlane {
    /// Address the daemon plane listens on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop switch for the drain sequence; stopping alone does not await the
    /// serve task, pair it with [`DaemonPlane::shutdown`] (or move the plane)
    /// for the join.
    #[must_use]
    pub fn stop_handle(&self) -> DaemonPlaneHandle {
        DaemonPlaneHandle {
            local_addr: self.local_addr,
            shutdown: self.shutdown.clone(),
        }
    }

    /// Drains the plane: closes the listener, waits up to `grace` for
    /// in-flight RPCs, aborts the serve task if the grace expires, then
    /// aborts the background loops.
    ///
    /// # Errors
    ///
    /// [`DaemonHostError::Serve`] when the serve loop failed,
    /// [`DaemonHostError::Join`] when the serve task panicked (a task aborted
    /// after the grace period is an expected outcome, not an error).
    pub async fn shutdown(self, grace: Duration) -> Result<(), DaemonHostError> {
        let Self {
            shutdown,
            mut serve,
            background,
            ..
        } = self;
        shutdown.cancel();
        if let Ok(joined) = tokio::time::timeout(grace, &mut serve).await {
            joined??;
        } else {
            serve.abort();
            let _ = serve.await;
        }
        for task in background {
            task.abort();
        }
        Ok(())
    }
}

/// Serves the daemon plane on `listener` over `store` + `auth` and starts the
/// background loops, returning once the listener is live.
///
/// The returned [`DaemonPlane`] owns the tasks started by
/// [`DaemonService::start_background`] (the domain claim loop that consumes
/// store wakes, and the lease reaper). `run_server` in the provisionerd crate
/// drops those handles and is TLS-only, so the host wires tonic directly to
/// keep ownership and support a plain loopback listener.
///
/// # Errors
///
/// [`DaemonHostError::Bind`] when the listener cannot report its address.
#[allow(clippy::unused_async)] // boot awaits this seam; the sync conversion is tracked
pub async fn spawn_daemon_plane<S: DbStore, A: AuthProvider>(
    listener: TcpListener,
    store: Arc<S>,
    auth: Arc<A>,
    config: ServiceConfig,
) -> Result<DaemonPlane, DaemonHostError> {
    spawn_daemon_plane_with_external_auth(listener, store, auth, config, None).await
}

/// Variant that resolves external Git tokens immediately before job delivery.
/// Existing embedders use [`spawn_daemon_plane`] and retain an empty resolver.
///
/// The job timeout detector keeps the built-in defaults
/// ([`JobTimeouts::default()`]); hosts with operator-tuned thresholds (the
/// server boot path maps `[provisioner]` config onto them) use
/// [`spawn_daemon_plane_with_external_auth_and_job_timeouts`].
pub async fn spawn_daemon_plane_with_external_auth<S: DbStore, A: AuthProvider>(
    listener: TcpListener,
    store: Arc<S>,
    auth: Arc<A>,
    config: ServiceConfig,
    external_auth: Option<Arc<dyn libredev_provisionerd::ExternalAuthResolver>>,
) -> Result<DaemonPlane, DaemonHostError> {
    spawn_daemon_plane_with_external_auth_and_job_timeouts(
        listener,
        store,
        auth,
        config,
        external_auth,
        JobTimeouts::default(),
    )
    .await
}

/// Variant with an explicit [`JobTimeouts`] for the hung/daemonless job
/// timeout detector (config-root handoff,
/// `reports/provisioner-job-timeout-reaper.md`). The thresholds attach
/// through [`DaemonService::with_job_timeouts`], so zeroed arms and a
/// non-positive batch limit reach the detector unchanged and disable
/// exactly the arms they document.
pub async fn spawn_daemon_plane_with_external_auth_and_job_timeouts<S: DbStore, A: AuthProvider>(
    listener: TcpListener,
    store: Arc<S>,
    auth: Arc<A>,
    config: ServiceConfig,
    external_auth: Option<Arc<dyn libredev_provisionerd::ExternalAuthResolver>>,
    job_timeouts: JobTimeouts,
) -> Result<DaemonPlane, DaemonHostError> {
    let local_addr = listener
        .local_addr()
        .map_err(|source| DaemonHostError::Bind { source })?;
    let shutdown = CancellationToken::new();
    let service = DaemonService::new(store, auth, config)
        .with_drain(shutdown.clone())
        .with_job_timeouts(job_timeouts);
    if let Some(resolver) = external_auth {
        service.set_external_auth_resolver(resolver);
    }
    let background = service.start_background();
    let serve_signal = shutdown.clone();
    let serve = tokio::spawn(async move {
        Server::builder()
            .add_service(ProvisionerDaemonServer::new(service))
            .serve_with_incoming_shutdown(
                tokio_stream::wrappers::TcpListenerStream::new(listener),
                async move { serve_signal.cancelled().await },
            )
            .await
    });
    Ok(DaemonPlane {
        local_addr,
        shutdown,
        serve,
        background,
    })
}

/// Production wiring: [`PgStore`] on the server's pool plus
/// [`PskHostAuth`] on the deployment PSK, denying every non-PSK token.
///
/// `PgStore::new` establishes the `LISTEN` bridge before returning, which is
/// what forwards `provisioner_job_posted` notifications from
/// `builds::enqueue` into acquirer wakes; without a host-constructed
/// `PgStore` the plane would only see new jobs on the backup-poll interval.
///
/// # Errors
///
/// Propagates [`DaemonHostError::Token`] (malformed PSK),
/// [`DaemonHostError::Store`] (`LISTEN` setup failed), and
/// [`DaemonHostError::Bind`] from the parts.
pub async fn spawn_psk_plane(
    listener: TcpListener,
    pool: sqlx::PgPool,
    psk: &str,
    config: ServiceConfig,
    key_tokens: Arc<crate::authn::tokens::TokenHasher>,
) -> Result<DaemonPlane, DaemonHostError> {
    spawn_psk_plane_with_external_auth(listener, pool, psk, config, None, key_tokens).await
}

/// PSK plane with claim-time external Git credential resolution.
///
/// `key_tokens` is the deployment's durable `token_hash` ring: the same
/// hasher the auth service uses, so a secret hashed at key-mint time
/// verifies here byte-for-byte.
pub async fn spawn_psk_plane_with_external_auth(
    listener: TcpListener,
    pool: sqlx::PgPool,
    psk: &str,
    config: ServiceConfig,
    external_auth: Option<Arc<dyn libredev_provisionerd::ExternalAuthResolver>>,
    key_tokens: Arc<crate::authn::tokens::TokenHasher>,
) -> Result<DaemonPlane, DaemonHostError> {
    spawn_psk_plane_with_external_auth_and_job_timeouts(
        listener,
        pool,
        psk,
        config,
        external_auth,
        key_tokens,
        JobTimeouts::default(),
    )
    .await
}

/// PSK plane with claim-time external Git credential resolution and an
/// explicit [`JobTimeouts`] for the hung/daemonless job timeout detector
/// (the server boot path maps `[provisioner]` config onto it;
/// `reports/provisioner-job-timeout-reaper.md`).
pub async fn spawn_psk_plane_with_external_auth_and_job_timeouts(
    listener: TcpListener,
    pool: sqlx::PgPool,
    psk: &str,
    config: ServiceConfig,
    external_auth: Option<Arc<dyn libredev_provisionerd::ExternalAuthResolver>>,
    key_tokens: Arc<crate::authn::tokens::TokenHasher>,
    job_timeouts: JobTimeouts,
) -> Result<DaemonPlane, DaemonHostError> {
    let scoped = ScopedKeyAuth::new(pool.clone(), key_tokens);
    let store = Arc::new(PgStore::new(pool).await?);
    let auth = Arc::new(PskHostAuth::new(psk)?.with_fallback(scoped));
    spawn_daemon_plane_with_external_auth_and_job_timeouts(
        listener,
        store,
        auth,
        config,
        external_auth,
        job_timeouts,
    )
    .await
}

/// `LPD01`: the registry is unreadable or no provisioner daemon has ever
/// connected (spec 17 section 2.2, "daemons registered").
pub const CODE_PROVISIONERS_UNREGISTERED: &str = "LPD01";
/// `LPD02`: a daemon reports a build version other than this server's
/// (spec 17 section 2.2, "version match").
pub const CODE_PROVISIONERS_VERSION: &str = "LPD02";
/// `LPD03`: a daemon's recorded API version is below the supported major
/// (spec 17 section 2.2, "API version not deprecated").
pub const CODE_PROVISIONERS_API_DEPRECATED: &str = "LPD03";

/// Wire major this server serves. Mirrors the provisionerd reject check;
/// handoff asks that crate to export its constant so the two cannot drift.
const SUPPORTED_API_MAJOR: u32 = 1;

/// Builds the `provisioners` section of the sectioned health report
/// (spec 17 section 2.2) from the live `provisioners` registry.
///
/// A daemon counts as online while its stored `status` is not `offline` and
/// it has ever been seen; an unparseable `api_version` is treated as
/// deprecated so a registry written by an older or damaged deployment fails
/// loudly instead of silently.
pub async fn provisioners_section(pool: &sqlx::PgPool, server_version: &str) -> SectionReport {
    let rows = sqlx::query_as::<_, (String, String, String, Option<DateTime<Utc>>, String)>(
        "SELECT name, version, api_version, last_seen_at, status \
         FROM provisioners ORDER BY name",
    )
    .fetch_all(pool)
    .await;
    let daemons = match rows {
        Ok(daemons) => daemons,
        Err(source) => {
            return SectionReport {
                severity: Severity::Error,
                warnings: vec![Message {
                    code: CODE_PROVISIONERS_UNREGISTERED,
                    message: format!("provisioner registry unreadable: {source}"),
                }],
                dismissed: false,
                detail: serde_json::json!({ "registered": null, "online": null }),
            };
        }
    };
    let mut warnings = Vec::new();
    if daemons.is_empty() {
        warnings.push(Message {
            code: CODE_PROVISIONERS_UNREGISTERED,
            message: "no provisioner daemon has ever connected to this server".to_owned(),
        });
    }
    let mut online = 0usize;
    let mut mismatched: Vec<String> = Vec::new();
    let mut deprecated: Vec<String> = Vec::new();
    for (name, version, api_version, last_seen_at, status) in &daemons {
        if last_seen_at.is_some() && status != "offline" {
            online += 1;
        }
        if !version.is_empty() && version != server_version {
            mismatched.push(format!("{name}={version}"));
        }
        let major = api_version
            .split('.')
            .next()
            .and_then(|major| major.parse::<u32>().ok())
            .unwrap_or(0);
        if major < SUPPORTED_API_MAJOR {
            deprecated.push(format!("{name}={api_version}"));
        }
    }
    if !mismatched.is_empty() {
        warnings.push(Message {
            code: CODE_PROVISIONERS_VERSION,
            message: format!(
                "daemons built from another version are connected: {} (server is {server_version})",
                mismatched.join(", ")
            ),
        });
    }
    if !deprecated.is_empty() {
        warnings.push(Message {
            code: CODE_PROVISIONERS_API_DEPRECATED,
            message: format!(
                "daemons on a deprecated API version: {joined}; the server speaks major {SUPPORTED_API_MAJOR}",
                joined = deprecated.join(", ")
            ),
        });
    }
    SectionReport {
        severity: if !deprecated.is_empty() {
            Severity::Error
        } else if !warnings.is_empty() {
            Severity::Warning
        } else {
            Severity::Ok
        },
        warnings,
        dismissed: false,
        detail: serde_json::json!({
            "registered": daemons.len(),
            "online": online,
            "daemons": daemons
                .iter()
                .map(|(name, version, api_version, last_seen_at, status)| serde_json::json!({
                    "name": name,
                    "version": version,
                    "api_version": api_version,
                    "status": status,
                    "last_seen_at": last_seen_at,
                }))
                .collect::<Vec<_>>(),
        }),
    }
}
