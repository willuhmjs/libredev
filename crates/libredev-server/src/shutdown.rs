//! Graceful shutdown (spec 17 section 2.6, spec 21 section 2.5), built on
//! the common bounded-drain skeleton ([`libredev_common::shutdown::Drain`]:
//! [`Phase`] legs over an injectable [`Clock`] with a hard budget).
//!
//! Signal model: SIGINT/SIGTERM both start the same bounded drain; `/readyz`
//! flips 503 at the first signal so load balancers pull the replica before
//! the listener closes. The drain sequence:
//!
//! 1. Mark not-ready and stop new work (the drain flag gates new WebSocket
//!    upgrades and readiness).
//! 2. Stop accepting new connections and let in-flight HTTP finish (the
//!    `with_graceful_shutdown` future resolving).
//! 3. After the work window ([`ServerOptions::ws_drain_grace`], default 25s)
//!    tell the [`ConnectionRegistry`] to close sockets with a going-away
//!    close code.
//! 4. A hard cap ([`ServerOptions::shutdown_timeout`], default 30s) force
//!    closes and stops waiting regardless.
//!
//! Later rounds prepend/append legs (job acquisition stop, pubsub flush,
//! tracing flush, pool close) around [`drive`].

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use libredev_common::shutdown::{Clock, Drain, Phase, SystemClock};
use tokio::net::{TcpListener, TcpStream};

/// Which stop signal started the drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownSignal {
    /// Normal interrupt (ctrl-C).
    Interrupt,
    /// Service stop request: drain in-flight work.
    Terminate,
}

/// Readiness and drain bookkeeping shared by `/readyz`, the upgrade gate,
/// and the shutdown sequence.
#[derive(Clone, Default)]
pub struct DrainState {
    draining: Arc<AtomicBool>,
    signal: Arc<std::sync::OnceLock<ShutdownSignal>>,
}

impl DrainState {
    /// A fresh, serving state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `/readyz` may answer 200.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        !self.draining.load(Ordering::Relaxed)
    }

    /// Whether the drain sequence has started.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    /// Record the stop signal (first writer wins) and mark not-ready.
    pub fn begin(&self, signal: ShutdownSignal) {
        self.signal.set(signal).ok();
        self.draining.store(true, Ordering::Relaxed);
    }

    /// Mark not-ready without a signal (tests, programmatic stop).
    pub fn mark_draining(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }

    /// The signal that started the drain, if any.
    #[must_use]
    pub fn signal(&self) -> Option<ShutdownSignal> {
        self.signal.get().copied()
    }
}

/// Live WebSocket/SSE connection bookkeeping for drain accounting (spec 21
/// section 2.3/2.5). Terminal and mesh/relay mounts register their real
/// registries on [`crate::AppState`]; the server shell only drains.
#[async_trait::async_trait]
pub trait ConnectionRegistry: Send + Sync + 'static {
    /// Send close frames (1001 going-away) to every open connection and end
    /// resumable streams with their final event.
    fn close_all(&self);

    /// Force-close everything regardless of client acknowledgement.
    fn force_close(&self);

    /// Current live connection count.
    fn live(&self) -> usize;

    /// Resolve once every tracked connection has exited.
    async fn wait_idle(&self);
}

/// Registry for deployments with no socket-carrying routes mounted yet.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopRegistry;

#[async_trait::async_trait]
impl ConnectionRegistry for NoopRegistry {
    fn close_all(&self) {}
    fn force_close(&self) {}
    fn live(&self) -> usize {
        0
    }
    async fn wait_idle(&self) {}
}

/// Outcome of the connection drain step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    /// Connections finished on their own within the work window.
    Idle,
    /// Close frames were sent at the grace deadline and everyone left.
    ClosedGracefully,
    /// The hard timeout fired before the registry emptied.
    Forced,
}

/// Drain WebSocket/SSE connections: wait out the work window, close with a
/// going-away frame, then hold the line until the hard cap force-closes.
/// Each leg runs through the common [`Drain`] skeleton on the production
/// wall clock; see [`drain_connections_with_clock`] for the injectable-clock
/// variant tests use to prove the ordering without sleeping.
pub async fn drain_connections(
    registry: &Arc<dyn ConnectionRegistry>,
    work_window: Duration,
    hard_cap: Duration,
) -> DrainOutcome {
    drain_connections_with_clock(
        registry,
        work_window,
        hard_cap,
        Arc::new(SystemClock::default()),
    )
    .await
}

/// [`drain_connections`] over an injected monotonic clock (spec 17 section
/// 2.6: the bounds must be testable without sleeping). The legs, in order:
///
/// 1. `DrainInFlight` phase, grace `work_window`: everyone may leave on
///    their own ([`DrainOutcome::Idle`]).
/// 2. `close_all` (going-away frames), then a second `DrainInFlight` leg
///    for what the clients acknowledge ([`DrainOutcome::ClosedGracefully`]).
/// 3. `ForceClose` phase via [`Drain::run_force`]: never skipped, even once
///    the hard budget is spent, because closing is what guarantees exit.
pub async fn drain_connections_with_clock(
    registry: &Arc<dyn ConnectionRegistry>,
    work_window: Duration,
    hard_cap: Duration,
    clock: Arc<dyn Clock>,
) -> DrainOutcome {
    let drain = Drain::new(hard_cap, clock);
    let idle = registry.wait_idle();
    tokio::pin!(idle);
    if drain
        .run_phase(Phase::DrainInFlight, work_window, &mut idle)
        .await
        .is_some()
    {
        return DrainOutcome::Idle;
    }
    registry.close_all();
    let left = hard_cap.saturating_sub(work_window);
    if drain
        .run_phase(Phase::DrainInFlight, left, &mut idle)
        .await
        .is_some()
    {
        return DrainOutcome::ClosedGracefully;
    }
    drain
        .run_force(left.max(Duration::from_millis(1)), async {
            registry.force_close();
        })
        .await;
    DrainOutcome::Forced
}

/// Resolve when SIGINT or SIGTERM arrives, recording the drain state first.
/// SIGQUIT and other signals are the platform supervisor's problem (an
/// immediate stop, nothing to run here).
pub fn signal(drain: &DrainState) -> impl std::future::Future<Output = ()> + Send + 'static {
    let drain = drain.clone();
    async move {
        let sig = wait_for_stop_signal().await;
        drain.begin(sig);
    }
}

#[cfg(unix)]
async fn wait_for_stop_signal() -> ShutdownSignal {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler installs");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler installs");
    tokio::select! {
        Some(()) = term.recv() => ShutdownSignal::Terminate,
        Some(()) = int.recv() => ShutdownSignal::Interrupt,
    }
}

#[cfg(not(unix))]
async fn wait_for_stop_signal() -> ShutdownSignal {
    let _ = tokio::signal::ctrl_c().await;
    ShutdownSignal::Interrupt
}

/// The `with_graceful_shutdown` future for [`crate::serve_with_graceful_shutdown`].
///
/// Flow: await the stop signal (which flips [`DrainState`] first, so
/// `/readyz` answers 503 while the listener is still up), run the
/// [`Phase::StopAccepting`] leg (the flip is the work; bounded through the
/// common [`Drain`] for phase-trace symmetry), then the bounded connection
/// drain (work window, going-away closes, hard cap, force). Resolving this
/// future is what makes hyper stop accepting new connections; in-flight
/// requests finish, sockets exit on the registry's close/force-close
/// schedule.
pub async fn drive<F: std::future::Future<Output = ()> + Send + 'static>(
    state: crate::AppState,
    signal: F,
) {
    signal.await;
    if !state.drain.is_draining() {
        state.drain.mark_draining();
    }
    tracing::info!("shutdown: marked not-ready, draining connections");
    let clock = Arc::new(SystemClock::default());
    let stop_accepting = Drain::new(
        state.options.shutdown_timeout,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    stop_accepting
        .run_phase(
            Phase::StopAccepting,
            state.options.shutdown_timeout,
            async {},
        )
        .await;
    let outcome = drain_connections_with_clock(
        &state.connections,
        state.options.ws_drain_grace,
        state.options.shutdown_timeout,
        clock,
    )
    .await;
    tracing::info!(?outcome, "shutdown: connection drain finished");
}

pub use tokio_rustls::TlsAcceptor;

/// The rustls protocol versions an acceptor built for `tls.min_version`
/// offers: `tls12` (the spec 17 section 2.7 default) allows TLS 1.2 and
/// TLS 1.3; `tls13` allows TLS 1.3 only. Selected explicitly rather than
/// through rustls' "safe default" set so the floor is config-driven, not
/// provider-driven.
#[must_use]
pub const fn rustls_versions_for_min(
    min_version: libredev_config::TlsMinVersion,
) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match min_version {
        libredev_config::TlsMinVersion::Tls12 => {
            &[&rustls::version::TLS12, &rustls::version::TLS13]
        }
        libredev_config::TlsMinVersion::Tls13 => &[&rustls::version::TLS13],
    }
}

/// Load a PEM certificate chain and private key into a rustls acceptor with
/// the default `tls.min_version` (`tls12`: TLS 1.2+, spec 17 section 2.7) and
/// client authentication disabled (the default `tls.client_auth = none`
/// posture). rustls defaults otherwise.
///
/// # Errors
///
/// Returns [`TlsSetupError`] when the PEM files cannot be read, hold no
/// private key, or are rejected by rustls.
pub fn load_tls_acceptor(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<TlsAcceptor, TlsSetupError> {
    load_tls_acceptor_with_client_auth(
        cert_path,
        key_path,
        libredev_config::TlsMinVersion::default(),
        libredev_config::TlsClientAuth::None,
        None,
    )
}

/// Load a PEM certificate chain and private key into a rustls acceptor that
/// enforces the `tls.min_version` floor and applies the `tls.client_auth`
/// policy to connecting clients.
///
/// Version selection ([`rustls_versions_for_min`]): `tls12` negotiates TLS
/// 1.2 or TLS 1.3, `tls13` negotiates TLS 1.3 only. The protocol-version
/// choice is the only thing `min_version` touches; certificate material, the
/// client verifier below, and the `http/1.1` ALPN advertisement are
/// identical across floors.
///
/// Policy mapping (per-value semantics in [`libredev_config::TlsClientAuth`]):
///
/// - `none`: no client certificate is requested.
/// - `request` / `require-any`: a certificate is requested (optionally or
///   mandatorily) and any presented certificate is accepted without issuer
///   verification; the handshake signature binding is still checked, so a
///   presented certificate proves possession of its private key.
/// - `verify-if-given` / `require-and-verify`: presented certificates must
///   chain to `client_ca_file`; the latter also rejects clients that present
///   nothing. Both require `client_ca_file`.
///
/// # Errors
///
/// Returns [`TlsSetupError`] when the PEM files cannot be read, hold no
/// private key, hold no CA certificate, are rejected by rustls, or when a
/// verifying policy is configured without a client CA bundle.
pub fn load_tls_acceptor_with_client_auth(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    min_version: libredev_config::TlsMinVersion,
    client_auth: libredev_config::TlsClientAuth,
    client_ca_file: Option<&std::path::Path>,
) -> Result<TlsAcceptor, TlsSetupError> {
    let cert_chain = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(
        cert_path,
    )?))
    .collect::<Result<Vec<_>, _>>()?;
    let mut key_file = std::io::BufReader::new(std::fs::File::open(key_path)?);
    let key = rustls_pemfile::private_key(&mut key_file)?.ok_or(TlsSetupError::NoKey)?;
    let provider: Arc<rustls::crypto::CryptoProvider> =
        rustls::crypto::aws_lc_rs::default_provider().into();
    let verifier = build_client_verifier(client_auth, client_ca_file, &provider)?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls_versions_for_min(min_version))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)?;
    // HTTP/1.1 over ALPN; h2 rides the mesh side of the house.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn build_client_verifier(
    client_auth: libredev_config::TlsClientAuth,
    client_ca_file: Option<&std::path::Path>,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, TlsSetupError> {
    use rustls::server::danger::ClientCertVerifier;
    let unverified = |mandatory: bool| -> Arc<dyn ClientCertVerifier> {
        Arc::new(AnyClientCertVerifier {
            mandatory,
            supported_algs: provider.signature_verification_algorithms,
        })
    };
    match client_auth {
        libredev_config::TlsClientAuth::None => {
            Ok(Arc::new(rustls::server::NoClientAuth) as Arc<dyn ClientCertVerifier>)
        }
        libredev_config::TlsClientAuth::Request => Ok(unverified(false)),
        libredev_config::TlsClientAuth::RequireAny => Ok(unverified(true)),
        verify @ (libredev_config::TlsClientAuth::VerifyIfGiven
        | libredev_config::TlsClientAuth::RequireAndVerify) => {
            let ca_file = client_ca_file
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or_else(|| TlsSetupError::MissingClientCa {
                    policy: verify.as_str().to_owned(),
                })?;
            let roots = Arc::new(load_client_root_store(ca_file)?);
            let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
                roots,
                Arc::clone(provider),
            );
            let verifier = match verify {
                libredev_config::TlsClientAuth::VerifyIfGiven => {
                    builder.allow_unauthenticated().build()?
                }
                _ => builder.build()?,
            };
            Ok(verifier)
        }
    }
}

/// Parse a PEM bundle into client roots, refusing a bundle without any
/// certificate: a verifier with no trust anchors would reject every client.
fn load_client_root_store(path: &std::path::Path) -> Result<rustls::RootCertStore, TlsSetupError> {
    let mut store = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(path)?)) {
        store.add(cert?)?;
        added += 1;
    }
    if added == 0 {
        return Err(TlsSetupError::NoClientCas {
            path: path.to_path_buf(),
        });
    }
    Ok(store)
}

/// Client verifier for the non-verifying policies (`request`, `require-any`).
///
/// rustls 0.23 removed the `AllowAny*` verifiers, so issuer checking is the
/// only thing dropped: the `CertificateVerify` signature is still validated
/// against the presented certificate, which is what authenticates the key
/// possession for these policies. rustls' own webpki verifier delegates the
/// same way via [`rustls::crypto::verify_tls12_signature`] and friends.
#[derive(Debug)]
struct AnyClientCertVerifier {
    mandatory: bool,
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::server::danger::ClientCertVerifier for AnyClientCertVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Why TLS setup failed.
#[derive(Debug, thiserror::Error)]
pub enum TlsSetupError {
    /// Reading or parsing the PEM files failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The certificate/key combination was rejected by rustls.
    #[error("invalid tls material: {0}")]
    Rustls(#[from] rustls::Error),
    /// The key file held no usable private key.
    #[error("no private key found")]
    NoKey,
    /// A verifying `tls.client_auth` policy was configured without
    /// `tls.client_ca_file`; config validation rejects this combination,
    /// and the acceptor fails closed if it is reached anyway.
    #[error("tls.client_ca_file is required when tls.client_auth is {policy}")]
    MissingClientCa {
        /// Offending policy value.
        policy: String,
    },
    /// The client CA file held no parsable certificates.
    #[error("no CA certificates found in {}", path.display())]
    NoClientCas {
        /// Path that held no certificates.
        path: std::path::PathBuf,
    },
    /// The client verifier could not be built (malformed CA bundle).
    #[error("invalid client CA configuration: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
}

/// A [`tokio`] TCP listener that terminates rustls on every accepted socket,
/// plugging into `axum::serve` (the pattern from axum's tls-rustls example).
pub struct RustlsListener {
    listener: TcpListener,
    acceptor: Arc<TlsAcceptor>,
}

impl RustlsListener {
    /// Wrap an already-bound TCP listener.
    #[must_use]
    pub fn new(listener: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            listener,
            acceptor: Arc::new(acceptor),
        }
    }
}

impl axum::serve::Listener for RustlsListener {
    type Io = tokio_rustls::server::TlsStream<TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.listener.accept().await {
                Ok((stream, addr)) => match self.acceptor.accept(stream).await {
                    Ok(tls) => return (tls, addr),
                    Err(error) => {
                        // Handshake failures (scans, expired certs) are
                        // common noise; count and continue.
                        tracing::debug!(%error, %addr, "tls handshake failed");
                    }
                },
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    tracing::warn!(%error, "tcp accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::sync::Notify;

    struct MockRegistry {
        closed: AtomicBool,
        forced: AtomicBool,
        live: AtomicUsize,
        idle: Notify,
    }

    impl MockRegistry {
        fn busy(live: usize) -> Arc<Self> {
            Arc::new(Self {
                closed: AtomicBool::new(false),
                forced: AtomicBool::new(false),
                live: AtomicUsize::new(live),
                idle: Notify::new(),
            })
        }
        fn drain_to_zero(self: &Arc<Self>) {
            self.live.store(0, Ordering::Relaxed);
            self.idle.notify_waiters();
        }
    }

    #[async_trait::async_trait]
    impl ConnectionRegistry for MockRegistry {
        fn close_all(&self) {
            self.closed.store(true, Ordering::Relaxed);
        }
        fn force_close(&self) {
            self.forced.store(true, Ordering::Relaxed);
            self.live.store(0, Ordering::Relaxed);
            self.idle.notify_waiters();
        }
        fn live(&self) -> usize {
            self.live.load(Ordering::Relaxed)
        }
        async fn wait_idle(&self) {
            loop {
                let notified = self.idle.notified();
                if self.live() == 0 {
                    return;
                }
                notified.await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connections_that_exit_early_finish_the_drain() {
        let mock = MockRegistry::busy(3);
        mock.drain_to_zero();
        let registry: Arc<dyn ConnectionRegistry> = mock.clone();
        let outcome =
            drain_connections(&registry, Duration::from_secs(25), Duration::from_secs(30)).await;
        assert_eq!(outcome, DrainOutcome::Idle);
        assert!(!mock.closed.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn close_frames_are_sent_only_at_the_grace_deadline() {
        let mock = MockRegistry::busy(2);
        let registry: Arc<dyn ConnectionRegistry> = mock.clone();
        let drain = tokio::spawn(async move {
            drain_connections(&registry, Duration::from_secs(25), Duration::from_secs(30)).await
        });
        // Let the drain task reach its select and arm the grace timer before
        // moving the paused clock; otherwise its sleep starts at t=24s.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(24)).await;
        tokio::task::yield_now().await;
        assert!(
            !mock.closed.load(Ordering::Relaxed),
            "no close before grace"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(mock.closed.load(Ordering::Relaxed), "close at grace");
        mock.drain_to_zero();
        assert_eq!(drain.await.unwrap(), DrainOutcome::ClosedGracefully);
        assert!(!mock.forced.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn the_hard_cap_force_closes_stuck_connections() {
        let mock = MockRegistry::busy(1);
        let registry: Arc<dyn ConnectionRegistry> = mock.clone();
        let outcome = tokio::time::timeout(
            Duration::from_secs(60),
            drain_connections(&registry, Duration::from_secs(25), Duration::from_secs(30)),
        )
        .await
        .expect("drain must not exceed the hard cap");
        assert_eq!(outcome, DrainOutcome::Forced);
        assert!(mock.forced.load(Ordering::Relaxed));
    }

    /// Spent-budget proof on the common skeleton (spec 17 section 2.6): with
    /// the hard budget exhausted mid-drain on the injected clock, the second
    /// waiting leg is refused outright (under paused time any real wait would
    /// hang this test forever), yet the close and force legs still run.
    #[tokio::test(start_paused = true)]
    async fn operations_spent_budget_skips_waiting_legs_and_still_forces() {
        let mock = MockRegistry::busy(3);
        let registry: Arc<dyn ConnectionRegistry> = mock.clone();
        let clock = Arc::new(libredev_common::shutdown::FixedClock::new(Duration::ZERO));
        // Exhaust the hard budget while the first leg waits. The drain task
        // has already read the clock (zero) when arming its first bound, so
        // the exhaustion lands on the second leg.
        let advancer = {
            let clock = Arc::clone(&clock);
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                let _ = clock.advance(Duration::from_secs(31));
            })
        };
        let outcome = drain_connections_with_clock(
            &registry,
            Duration::from_secs(25),
            Duration::from_secs(30),
            clock,
        )
        .await;
        advancer.await.expect("budget advancer");
        assert_eq!(outcome, DrainOutcome::Forced);
        assert!(
            mock.closed.load(Ordering::Relaxed),
            "going-away closes run even with a spent budget"
        );
        assert!(
            mock.forced.load(Ordering::Relaxed),
            "the force leg must never be skipped"
        );
    }

    #[test]
    fn drain_state_records_the_first_signal_and_flips_ready() {
        let drain = DrainState::new();
        assert!(drain.is_ready());
        drain.begin(ShutdownSignal::Terminate);
        drain.begin(ShutdownSignal::Interrupt);
        assert_eq!(drain.signal(), Some(ShutdownSignal::Terminate));
        assert!(!drain.is_ready());
        assert!(drain.is_draining());
    }
}
