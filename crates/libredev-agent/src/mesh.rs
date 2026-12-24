//! Agent-side mesh acceptance path (spec 08 `08-mesh-relay.md`).
//!
//! Spec 08 keeps mesh membership itself (`WireGuard` keys, coordinate streams,
//! relay dialing) inside `libredev-mesh`. What the agent owns is the
//! destination half: once the control plane has authorized a tunnel toward
//! this agent, an incoming connection must present a valid one-time dial
//! grant (spec 37), carry exactly one terminal request, and only then reach
//! [`crate::ptyhost::PtyHost`]. This module implements that acceptance path on
//! any ordered, bidirectional byte stream; [`crate::mesh_attach`] establishes
//! the real stream (bound listener served through the mesh dial host, plus
//! the coordinating WebSocket session) and in-process duplexes serve tests.
//!
//! Keep the module default-off: [`MeshAcceptor::new`] without an explicit
//! [`MeshAcceptorConfig`] returns [`MeshError::Unavailable`], matching the
//! supervisor warning that production mesh dialing is unavailable.
//!
//! # Wire contract
//!
//! Every message is one frame: `type:u8 | length:u32be | payload[length]`,
//! bounded by [`MAX_FRAME_BYTES`]. The frame-type byte values, the cap, and
//! the codec live in `libredev-mesh-proto` (re-exported here, shared with the
//! server's terminal adapter, and pinned by that crate's unit tests); the
//! table below documents this module's direction and payload semantics on top
//! of that envelope. Unknown frame types and protocol-order violations are
//! errors that refuse the connection.
//!
//! | type | name          | direction | payload |
//! |------|---------------|-----------|---------|
//! | 0x01 | `HELLO`       | peer -> agent | `dial::HelloDial` JSON (`{"agent_id":"...","jwt":"..."}`, spec 37) |
//! | 0x02 | `HELLO_ACK`   | agent -> peer | `{"ok":true}` |
//! | 0x03 | `HELLO_NACK`  | agent -> peer | `{"ok":false,"reason":"..."}`, then the agent closes |
//! | 0x04 | `INIT`        | peer -> agent | `TerminalInit` JSON document |
//! | 0x05 | `INPUT`       | peer -> agent | raw terminal bytes |
//! | 0x06 | `RESIZE`      | peer -> agent | `TerminalControl::Resize` JSON |
//! | 0x07 | `CONTROL`     | agent -> peer | `TerminalControl::Ready` or `TerminalControl::Exit` JSON |
//! | 0x08 | `OUTPUT`      | agent -> peer | raw terminal bytes |
//!
//! The `HELLO` grant is a one-time dial JWT (spec 37, Option A): the agent
//! verifies it with [`DialVerifier`] against the server's published JWKS
//! (cached briefly, refreshed on an unknown key id), pinning the algorithm,
//! audience, its own agent id as `sub`, and rejecting a `jti` it already
//! accepted. The plaintext agent token is never presented on this stream;
//! [`ActiveToken`] remains the supervisor's rotation guard for the API
//! credential and no longer authenticates mesh handshakes.
//!
//! # Failure posture
//!
//! Every ambiguous state refuses the session before any PTY is touched: a
//! malformed hello, a grant with a bad signature, an expired or replayed
//! grant, a grant bound to another agent, EOF, a timeout, or garbage
//! mid-handshake, and shutdown while draining. The attach callback
//! ([`AttachSender`], typed against [`crate::ptyhost::PtyHost::attach`]) is
//! invoked only after a successful handshake, so refusal can never leak a
//! terminal into an unauthenticated stream.

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use libredev_agent_api::{Ack, TERMINAL_INIT_MAX_BYTES, TerminalControl, TerminalInit};
use libredev_mesh_proto::dial::{
    DIAL_KEYS_PATH, DialClaims, DialExpectations, DialJwtError, DialScope, HelloDial, JtiSet, Jwks,
    verify_dial_jwt,
};
pub use libredev_mesh_proto::{
    FRAME_CONTROL, FRAME_HELLO, FRAME_HELLO_ACK, FRAME_HELLO_NACK, FRAME_INIT, FRAME_INPUT,
    FRAME_OUTPUT, FRAME_RESIZE, MAX_FRAME_BYTES,
};
use libredev_mesh_proto::{FrameError, read_frame, write_frame};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    net::TcpListener,
    sync::{Notify, watch},
    task::JoinHandle,
    time::{Duration, Instant, timeout_at},
};

use crate::{
    config::canonical_agent_token,
    ptyhost::{PtyError, PtyEvent, PtyHost, PtyStream},
};
use uuid::Uuid;

/// Crate-local result alias so every fallible path speaks [`MeshError`].
pub type Result<T> = std::result::Result<T, MeshError>;

/// Mesh acceptance paths are opt-in; nothing in this module activates without
/// explicit configuration.
pub const MESH_DEFAULT_DISABLED: bool = true;

/// Bounded wait for live mesh sessions during participant close.
const CLOSE_DRAIN: Duration = Duration::from_secs(5);
/// Backoff after a listener accept failure so a persistent error cannot spin.
const ACCEPT_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Mesh failures. Every variant refuses or ends the session; none of them
/// carries token material.
#[derive(Debug, thiserror::Error)]
pub enum MeshError {
    /// The module's honest default: the runtime mesh acceptor was constructed
    /// without explicit configuration.
    #[error("mesh acceptor is not configured; production mesh dialing is unavailable")]
    Unavailable,
    #[error("agent token is missing")]
    MissingToken,
    #[error("agent token is not canonical or is no longer the active credential")]
    TokenRejected,
    #[error("agent token rotation is in flight; authentication is ambiguous until it settles")]
    TokenRotating,
    #[error("mesh transport closed during the handshake")]
    HandshakeClosed,
    #[error("mesh handshake timed out")]
    HandshakeTimeout,
    #[error("mesh frame is invalid: {0}")]
    Frame(String),
    #[error("mesh transport failed: {0}")]
    Transport(String),
    #[error("mesh acceptor is draining")]
    Draining,
    #[error("mesh session limit reached")]
    SessionLimit,
    /// The `HELLO` dial grant failed verification. The detail is the
    /// verification failure text, which starts with the machine-readable
    /// reason token (`bad-signature`, `expired`, `replayed`, `unknown-key`,
    /// ...) spec 37 requires in `HELLO_NACK`, and never carries grant
    /// material.
    #[error("dial grant rejected: {0}")]
    DialRejected(String),
    #[error("terminal request refused: {0}")]
    Attach(#[from] PtyError),
}

impl From<FrameError> for MeshError {
    /// Map a shared-codec failure onto this module's error. Transport
    /// failures stay transport failures; framing violations (truncation,
    /// oversized frames) refuse the session as frame errors, matching the
    /// pre-shared-codec text.
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Transport(transport) => Self::Transport(transport.to_string()),
            // `FrameError` is `#[non_exhaustive]`; any future framing
            // failure still refuses the session as a frame problem.
            other => Self::Frame(other.reason()),
        }
    }
}

/// The live agent API credential shared between the supervisor's rotation
/// path and [`crate::api`]. It no longer authenticates mesh handshakes
/// (spec 37 replaced that with [`DialVerifier`] grants); the type stays
/// because rotation adoption still runs through it.
///
/// Cloning shares one state. The stored token is never displayed, mirroring
/// [`crate::config::AgentConfig`]'s redacted `Debug`.
#[derive(Clone)]
pub struct ActiveToken {
    inner: Arc<Mutex<TokenState>>,
}

#[derive(Debug, Default)]
struct TokenState {
    /// The single credential that may authenticate right now. `None` means
    /// the agent holds no credential and every verification fails closed.
    current: Option<String>,
    /// Set while a rotation is in flight; verification refuses everything
    /// until the rotation commits or aborts.
    rotating: bool,
}

impl ActiveToken {
    /// Guard holding no credential. Every [`Self::verify`] refuses until a
    /// rotation commits.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TokenState::default())),
        }
    }

    /// Guard for the current canonical bootstrap credential.
    ///
    /// Returns [`MeshError::TokenRejected`] when `token` is not canonical,
    /// which mirrors [`crate::config::ConfigError::InvalidToken`] failing the
    /// bootstrap contract rather than silently accepting a malformed secret.
    pub fn new(token: &str) -> Result<Self> {
        let guard = Self::empty();
        guard.install(token)?;
        Ok(guard)
    }

    /// Whether a credential is currently installed.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.state().current.is_some()
    }

    /// Whether a rotation is in flight.
    #[must_use]
    pub fn is_rotating(&self) -> bool {
        self.state().rotating
    }

    /// Verify a credential presented by a mesh peer.
    ///
    /// Succeeds only when `presented` is canonical, the agent currently holds
    /// a credential, no rotation is in flight, and `presented` equals that
    /// credential (constant-time comparison). Post-rotation the previous
    /// token fails with [`MeshError::TokenRejected`], mirroring
    /// [`HttpAgentApi::replace_token`] where the replacement is the only
    /// credential that authenticates afterwards.
    ///
    /// [`HttpAgentApi::replace_token`]: crate::api::HttpAgentApi::replace_token
    pub fn verify(&self, presented: &str) -> Result<()> {
        if presented.is_empty() {
            return Err(MeshError::MissingToken);
        }
        if !canonical_agent_token(presented) {
            return Err(MeshError::TokenRejected);
        }
        let state = self.state();
        if state.rotating {
            return Err(MeshError::TokenRotating);
        }
        match state.current.as_deref() {
            None => Err(MeshError::MissingToken),
            Some(current) if constant_time_eq(current.as_bytes(), presented.as_bytes()) => Ok(()),
            Some(_) => Err(MeshError::TokenRejected),
        }
    }

    /// Begin an in-flight rotation. Every [`Self::verify`] refuses with
    /// [`MeshError::TokenRotating`] until the guard commits or aborts, so a
    /// handshake that overlaps a rotation is refused rather than guessed.
    ///
    /// Callers serialize rotations; the supervisor's credential adoption is
    /// the only expected writer.
    #[must_use]
    pub fn begin_rotation(&self) -> Rotation<'_> {
        self.state().rotating = true;
        Rotation {
            token: self,
            settled: false,
        }
    }

    fn install(&self, token: &str) -> Result<()> {
        if !canonical_agent_token(token) {
            return Err(MeshError::TokenRejected);
        }
        self.state().current = Some(token.to_owned());
        Ok(())
    }

    fn settle(&self) {
        self.state().rotating = false;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, TokenState> {
        self.inner.lock().expect("mesh token lock poisoned")
    }
}

impl std::fmt::Debug for ActiveToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        formatter
            .debug_struct("ActiveToken")
            .field("configured", &state.current.is_some())
            .field("rotating", &state.rotating)
            .finish()
    }
}

/// Guard that keeps verification fail-closed while a token rotation is in
/// flight. Dropping the unsettled guard aborts the rotation: the previous
/// credential becomes verifiable again, and the candidate never becomes
/// active, which mirrors [`crate::api`] where adoption that cannot persist
/// restores the previous credential.
#[derive(Debug)]
pub struct Rotation<'a> {
    token: &'a ActiveToken,
    settled: bool,
}

impl Rotation<'_> {
    /// Install `token` as the only credential that authenticates from now on.
    /// A non-canonical candidate is refused and leaves the rotation settled
    /// with the previous credential intact.
    pub fn commit(mut self, token: &str) -> Result<()> {
        let installed = self.token.install(token);
        self.settled = true;
        self.token.settle();
        installed
    }

    /// Abandon the rotation; the previous credential stays active.
    pub fn abort(mut self) {
        self.settled = true;
        self.token.settle();
    }
}

impl Drop for Rotation<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.token.settle();
        }
    }
}

/// Byte-slice equality that does not branch on the first differing byte.
/// Length equality is still disclosed, which is acceptable for fixed-shape
/// `ldv_ag_` credentials.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = 0_u8;
    for (l, r) in left.iter().zip(right.iter()) {
        difference |= l ^ r;
    }
    left.len() == right.len() && difference == 0
}

/// An ordered, bidirectional byte stream already established over (or in
/// place of) the mesh: a WireGuard-latched TCP connection to the agent's mesh
/// address, a relay-forwarded session, or an in-process duplex. A WebSocket
/// peer adapts by implementing [`tokio::io::AsyncRead`] /
/// [`tokio::io::AsyncWrite`] over its message pair; the acceptor only needs
/// the byte stream.
pub trait MeshStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T> MeshStream for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

/// Boxed future returned by the attach callback ([`AttachSender`]).
#[allow(clippy::type_complexity)]
pub type AttachFuture =
    Pin<Box<dyn Future<Output = std::result::Result<PtyStream, PtyError>> + Send>>;

/// Terminal attach callback typed against [`PtyHost::attach`]. The acceptor
/// invokes it only after the credential handshake succeeded; refusal paths
/// never construct a terminal. Use [`pty_attach`] for the standard adapter.
#[allow(clippy::type_complexity)]
pub type AttachSender = dyn Fn(TerminalInit) -> AttachFuture + Send + Sync + 'static;

/// Adapt a [`PtyHost`] to the [`AttachSender`] callback type.
#[must_use]
pub fn pty_attach(host: PtyHost) -> Arc<AttachSender> {
    let make = move |init: TerminalInit| {
        let host = host.clone();
        let stream: AttachFuture = Box::pin(async move { host.attach(init).await });
        stream
    };
    Arc::new(make)
}

/// Source of the server dial JWKS used to verify `HELLO` grants (spec 37
/// Option A step 3). Kept as a seam so tests inject a static key set and
/// production fetches over HTTPS without the acceptor knowing the
/// difference.
#[async_trait::async_trait]
pub trait DialKeySource: Send + Sync + 'static {
    /// Fetch the current key set.
    ///
    /// # Errors
    ///
    /// Any fetch/parse failure; the verifier treats it as "cannot verify"
    /// and refuses, never as "allow".
    async fn fetch(&self) -> Result<Jwks>;
}

/// Production key source: `GET {server_base}/.well-known/libredev-dial-keys`
/// over HTTPS. `server_base` accepts `http(s)://` or `ws(s)://` forms (the
/// agent config's server URL); WebSocket schemes map to their HTTP
/// counterparts. Public keys only; no credential is sent.
#[derive(Debug, Clone)]
pub struct HttpJwksSource {
    client: reqwest::Client,
    url: String,
}

impl HttpJwksSource {
    #[must_use]
    pub fn new(server_base: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            url: dial_keys_url(server_base),
        }
    }

    /// The absolute JWKS URL this source reads (tests and diagnostics).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }
}

/// Map the agent's server URL onto the absolute dial-keys URL, preserving a
/// path prefix (`https://host/libredev` -> `https://host/libredev/...`).
#[must_use]
pub fn dial_keys_url(server_base: &str) -> String {
    let base = server_base.trim().trim_end_matches('/');
    let base = base
        .strip_prefix("ws://")
        .map(|rest| format!("http://{rest}"))
        .or_else(|| {
            base.strip_prefix("wss://")
                .map(|rest| format!("https://{rest}"))
        })
        .unwrap_or_else(|| base.to_owned());
    format!("{base}{DIAL_KEYS_PATH}")
}

#[async_trait::async_trait]
impl DialKeySource for HttpJwksSource {
    async fn fetch(&self) -> Result<Jwks> {
        let response =
            self.client.get(&self.url).send().await.map_err(|error| {
                MeshError::Transport(format!("dial keys fetch failed: {error}"))
            })?;
        if !response.status().is_success() {
            return Err(MeshError::Transport(format!(
                "dial keys fetch failed: http {}",
                response.status()
            )));
        }
        response
            .json::<Jwks>()
            .await
            .map_err(|error| MeshError::Transport(format!("dial keys unparsable: {error}")))
    }
}

/// A fixed key set; tests and embedded topologies hand the server's public
/// key over directly.
#[derive(Debug, Clone)]
pub struct StaticJwks(pub Jwks);

#[async_trait::async_trait]
impl DialKeySource for StaticJwks {
    async fn fetch(&self) -> Result<Jwks> {
        Ok(self.0.clone())
    }
}

/// Verifies `HELLO` dial grants for exactly one agent (spec 37 Option A).
///
/// Verification is fail-closed at every step: the grant must pin `ES256`,
/// carry the terminal-dial audience, be signed by a published key, be bound
/// to *this* agent's id, carry a non-empty nonce, not be expired, and use a
/// `jti` this process has never accepted. The JWKS is cached for
/// [`DialVerifier::DEFAULT_KEY_TTL`] and refreshed exactly once when a token
/// names an unknown key id, which is what makes a server restart (new
/// ephemeral key) survivable within seconds.
#[derive(Clone)]
pub struct DialVerifier {
    inner: Arc<VerifierInner>,
}

struct VerifierInner {
    source: Arc<dyn DialKeySource>,
    key_ttl: std::time::Duration,
    keys: Mutex<Option<CachedKeys>>,
    issuer: Mutex<Option<String>>,
    /// Bound by [`MeshAcceptor::bind_dial_identity`] once the manifest
    /// `agent_id` is known; unbound means "refuse everything".
    identity: Mutex<Option<Uuid>>,
    /// Manifest workspace that every accepted grant must name.
    workspace: Mutex<Option<Uuid>>,
    /// Coordination session nonce every grant must carry; `None` (before
    /// the first attach, the fail-closed default) refuses every grant.
    expected_nonce: Mutex<Option<String>>,
    jtis: JtiSet,
}

struct CachedKeys {
    jwks: Jwks,
    fetched: Instant,
}

impl std::fmt::Debug for DialVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DialVerifier")
            .field("identity", &self.identity())
            .finish_non_exhaustive()
    }
}

/// The advertised issuer outranks the URL-pinned one when present: the key
/// document arrives from the same origin the agent already trusts to vouch
/// for grant signatures, and it names the deployment's canonical `iss` even
/// when this agent reaches the control plane through an aliased base URL
/// (docker host-gateway rewrites, alias-fronted deployments). Absent the
/// advertisement (older servers), the pinned base URL governs.
fn pin_advertised_issuer(mut expected: DialExpectations, jwks: &Jwks) -> DialExpectations {
    if let Some(advertised) = jwks.issuer.as_deref().filter(|value| !value.is_empty()) {
        expected.issuer = Some(advertised.to_owned());
    }
    expected
}

impl DialVerifier {
    /// How long published keys are trusted before a refetch. Short enough
    /// that a restarted server's fresh key is usable quickly, long enough
    /// to keep steady-state dials fetch-free.
    pub const DEFAULT_KEY_TTL: std::time::Duration = std::time::Duration::from_secs(30);

    #[must_use]
    pub fn new(source: Arc<dyn DialKeySource>) -> Self {
        Self {
            inner: Arc::new(VerifierInner {
                source,
                key_ttl: Self::DEFAULT_KEY_TTL,
                keys: Mutex::new(None),
                issuer: Mutex::new(None),
                identity: Mutex::new(None),
                workspace: Mutex::new(None),
                expected_nonce: Mutex::new(None),
                jtis: JtiSet::new(4096),
            }),
        }
    }

    /// Pin the expected `iss` (the deployment's canonical access URL). With
    /// `None` the issuer claim is decoded but not pinned, for deployments
    /// whose dial path and API path present different hostnames.
    pub fn set_issuer(&self, issuer: Option<String>) {
        *self.inner.issuer.lock().expect("dial issuer lock poisoned") =
            issuer.filter(|value| !value.is_empty());
    }

    /// The bound agent id, once known.
    #[must_use]
    pub fn identity(&self) -> Option<Uuid> {
        *self
            .inner
            .identity
            .lock()
            .expect("dial identity lock poisoned")
    }

    /// Bind (or rebind, across epochs) the manifest agent and workspace that
    /// every grant must name. The attach loop calls this before serving.
    pub fn bind_identity(&self, agent_id: Uuid, workspace_id: Uuid) {
        *self
            .inner
            .identity
            .lock()
            .expect("dial identity lock poisoned") = Some(agent_id);
        *self
            .inner
            .workspace
            .lock()
            .expect("dial workspace lock poisoned") = Some(workspace_id);
    }

    /// The bound manifest workspace, once known.
    #[must_use]
    pub fn workspace(&self) -> Option<Uuid> {
        *self
            .inner
            .workspace
            .lock()
            .expect("dial workspace lock poisoned")
    }

    /// Require grants to carry this coordination session nonce. `None`
    /// unbinds the session: because every grant must prove it was minted
    /// against the session this verifier is currently serving, an unbound
    /// verifier refuses everything (spec 37 session binding, fail closed).
    /// Production binding goes through [`Self::bind_session`]; the attach
    /// loop calls it per coordinate session and never unbinds afterwards.
    pub fn set_expected_nonce(&self, nonce: Option<String>) {
        *self
            .inner
            .expected_nonce
            .lock()
            .expect("dial nonce lock poisoned") = nonce.filter(|value| !value.is_empty());
    }

    /// Bind grant verification to one coordination session: from now on
    /// every accepted grant must carry exactly `hex(session_nonce)` as its
    /// `nonce`, so grants minted for (or captured from) any other session —
    /// an earlier connection, a resume, or a post-failover rejoin — are
    /// refused with `bad-nonce` before they can consume a `jti` or attach
    /// a terminal. The agent generates the nonce itself when dialing the
    /// coordinate WebSocket, so binding it here cannot be spoofed by the
    /// network position the grant arrives through.
    pub fn bind_session(&self, session_nonce: &[u8; 32]) {
        self.set_expected_nonce(Some(libredev_mesh::ws::encode_session_nonce(session_nonce)));
    }

    fn expectations(&self, subject: Uuid, scope: DialScope) -> DialExpectations {
        DialExpectations {
            issuer: self
                .inner
                .issuer
                .lock()
                .expect("dial issuer lock poisoned")
                .clone(),
            subject,
            scope,
            nonce: self
                .inner
                .expected_nonce
                .lock()
                .expect("dial nonce lock poisoned")
                .clone(),
        }
    }

    fn scoped_expectations(&self, hello: &HelloDial, scope: DialScope) -> Result<DialExpectations> {
        let agent_id = self
            .identity()
            .ok_or_else(|| MeshError::DialRejected("dial identity unbound".to_owned()))?;
        let workspace_id = self
            .workspace()
            .ok_or_else(|| MeshError::DialRejected("dial workspace unbound".to_owned()))?;
        if hello.agent_id != agent_id || scope.agent_id != agent_id {
            return Err(MeshError::DialRejected(DialJwtError::BadAgent.to_string()));
        }
        if scope.workspace_id != workspace_id {
            return Err(MeshError::DialRejected(
                DialJwtError::BadWorkspace.to_string(),
            ));
        }
        // Spec 37 session binding, fail closed: a grant must carry the nonce
        // of the coordination session this agent is serving right now. While
        // no session is bound (before the first attach) nothing
        // authenticates, rather than falling back to the empty-check-only
        // posture that let cross-session replays through.
        let nonce = self
            .inner
            .expected_nonce
            .lock()
            .expect("dial nonce lock poisoned")
            .clone()
            .ok_or_else(|| MeshError::DialRejected("bad-nonce: dial session unbound".to_owned()))?;
        let mut expected = self.expectations(hello.subject, scope);
        expected.nonce = Some(nonce);
        Ok(expected)
    }

    /// Verify a terminal grant in the outer request without consuming its
    /// `jti`; HELLO performs the consuming check before PTY attachment.
    pub async fn verify_dial_preview(&self, hello: &HelloDial) -> Result<DialClaims> {
        let scope = DialScope::terminal(
            hello.agent_id,
            self.workspace()
                .ok_or_else(|| MeshError::DialRejected("dial workspace unbound".to_owned()))?,
        );
        self.verify_dial_preview_scoped(hello, scope).await
    }

    /// Verify an exact app/TCP/terminal request scope without consuming the
    /// grant. The scope is also checked against the manifest-bound identities.
    pub async fn verify_dial_preview_scoped(
        &self,
        hello: &HelloDial,
        scope: DialScope,
    ) -> Result<DialClaims> {
        let expected = self.scoped_expectations(hello, scope)?;
        self.verify_with_expectations(hello, expected, false).await
    }

    /// Verify and consume an app/TCP grant at outer dial acceptance. These
    /// streams have no terminal HELLO, so this is their replay barrier.
    pub async fn verify_dial_acceptance_scoped(
        &self,
        hello: &HelloDial,
        scope: DialScope,
    ) -> Result<DialClaims> {
        let expected = self.scoped_expectations(hello, scope)?;
        self.verify_with_expectations(hello, expected, true).await
    }

    /// Full terminal HELLO verification, including atomic `jti` consumption.
    pub async fn verify_dial(&self, hello: &HelloDial) -> Result<DialClaims> {
        let scope = DialScope::terminal(
            hello.agent_id,
            self.workspace()
                .ok_or_else(|| MeshError::DialRejected("dial workspace unbound".to_owned()))?,
        );
        let expected = self.scoped_expectations(hello, scope)?;
        self.verify_with_expectations(hello, expected, true).await
    }

    async fn verify_with_expectations(
        &self,
        hello: &HelloDial,
        expected: DialExpectations,
        consume: bool,
    ) -> Result<DialClaims> {
        let jwks = self.keys(false).await?;
        let expected = pin_advertised_issuer(expected, &jwks);
        let claims = match verify_dial_jwt(&hello.jwt, &jwks, &expected, chrono::Utc::now()) {
            Ok(claims) => claims,
            // A restart rotates the ephemeral key; one forced refetch makes
            // the new key available without waiting out the cache TTL.
            Err(DialJwtError::UnknownKey(_)) => {
                let jwks = self.keys(true).await?;
                let expected = pin_advertised_issuer(expected, &jwks);
                verify_dial_jwt(&hello.jwt, &jwks, &expected, chrono::Utc::now())
                    .map_err(|error| MeshError::DialRejected(error.to_string()))?
            }
            Err(error) => return Err(MeshError::DialRejected(error.to_string())),
        };
        if claims.scope.agent_id != hello.agent_id {
            return Err(MeshError::DialRejected(DialJwtError::BadAgent.to_string()));
        }
        if claims.sub != hello.subject {
            return Err(MeshError::DialRejected(
                DialJwtError::BadSubject.to_string(),
            ));
        }
        let fresh = if consume {
            self.inner.jtis.accept(&claims.jti)
        } else {
            !self.inner.jtis.contains(&claims.jti)
        };
        if !fresh {
            return Err(MeshError::DialRejected(DialJwtError::Replayed.to_string()));
        }
        Ok(claims)
    }

    async fn keys(&self, force_refresh: bool) -> Result<Jwks> {
        {
            let guard = self.inner.keys.lock().expect("dial keys lock poisoned");
            if let Some(cached) = guard.as_ref()
                && !force_refresh
                && cached.fetched.elapsed() < self.inner.key_ttl
            {
                return Ok(cached.jwks.clone());
            }
        }
        let jwks = self.inner.source.fetch().await?;
        *self.inner.keys.lock().expect("dial keys lock poisoned") = Some(CachedKeys {
            jwks: jwks.clone(),
            fetched: Instant::now(),
        });
        Ok(jwks)
    }
}

/// Explicit construction input for [`MeshAcceptor`]; its absence is the
/// module's default-off switch.
#[derive(Clone, Debug)]
pub struct MeshAcceptorConfig {
    /// Grant verifier every handshake must pass (spec 37).
    pub verifier: Arc<DialVerifier>,
    /// Total budget for the `HELLO` plus `INIT` handshake.
    pub handshake_timeout: Duration,
    /// Concurrent sessions accepted before refusals.
    pub max_sessions: usize,
}

impl MeshAcceptorConfig {
    /// Default handshake budget; generous enough for a relayed first RTT.
    pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    /// Default concurrent terminal sessions.
    pub const DEFAULT_MAX_SESSIONS: usize = 32;

    /// Configuration with the given verifier and default timing bounds.
    #[must_use]
    pub fn new(verifier: Arc<DialVerifier>) -> Self {
        Self {
            verifier,
            handshake_timeout: Self::DEFAULT_HANDSHAKE_TIMEOUT,
            max_sessions: Self::DEFAULT_MAX_SESSIONS,
        }
    }
}

/// Cloneable handle that authenticates mesh connections and turns each
/// accepted request into a terminal session through the caller's
/// [`AttachSender`].
///
/// The orchestrator wires this module as follows: construct with explicit
/// [`MeshAcceptorConfig`] (absent configuration yields
/// [`MeshError::Unavailable`]), pass the stream source through
/// [`Self::serve`] or [`Self::accept_connection`], bind the manifest agent
/// id through [`Self::bind_dial_identity`] before serving, and forward
/// `HeartbeatControl::MeshRefresh` to [`Self::request_mesh_refresh`].
#[derive(Clone)]
pub struct MeshAcceptor {
    inner: Arc<AcceptorInner>,
}

struct AcceptorInner {
    verifier: Arc<DialVerifier>,
    attach: Arc<AttachSender>,
    handshake_timeout: Duration,
    max_sessions: usize,
    draining: AtomicBool,
    live: AtomicUsize,
    refresh: watch::Sender<u64>,
    idle: Notify,
    shutdown: Arc<Notify>,
}

impl std::fmt::Debug for MeshAcceptor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshAcceptor")
            .field("live_sessions", &self.live_session_count())
            .field("draining", &self.is_draining())
            .field("verifier", &self.inner.verifier)
            .finish()
    }
}

impl MeshAcceptor {
    /// Build the runtime acceptor. `Some(config)` enables the acceptance
    /// path; `None` is the module default and fails with the honest
    /// [`MeshError::Unavailable`] instead of silently refusing at runtime.
    pub fn new(config: Option<MeshAcceptorConfig>, attach: Arc<AttachSender>) -> Result<Self> {
        let Some(config) = config else {
            return Err(MeshError::Unavailable);
        };
        Ok(Self {
            inner: Arc::new(AcceptorInner {
                verifier: config.verifier,
                attach,
                handshake_timeout: config.handshake_timeout,
                max_sessions: config.max_sessions.max(1),
                draining: AtomicBool::new(false),
                live: AtomicUsize::new(0),
                refresh: watch::channel(0).0,
                idle: Notify::new(),
                shutdown: Arc::new(Notify::new()),
            }),
        })
    }

    /// The grant verifier shared by every handshake this acceptor serves.
    #[must_use]
    pub fn dial_verifier(&self) -> &Arc<DialVerifier> {
        &self.inner.verifier
    }

    /// Bind the manifest `agent_id` that dial grants must name as `sub`.
    /// Until this is called the verifier refuses every grant, so a mesh
    /// identity that was never established cannot authenticate dials.
    pub fn bind_dial_identity(&self, agent_id: Uuid, workspace_id: Uuid) {
        self.inner.verifier.bind_identity(agent_id, workspace_id);
    }

    /// Signal that mesh endpoints must be re-established. This is the seam
    /// for the supervisor's `HeartbeatControl::MeshRefresh` in the later
    /// integration pass: the refresh loop observes
    /// [`Self::wait_for_mesh_refresh`] or [`Self::subscribe_mesh_refresh`].
    pub fn request_mesh_refresh(&self) {
        self.inner
            .refresh
            .send_modify(|count| *count = count.wrapping_add(1));
        tracing::info!("mesh refresh requested; mesh endpoints must be re-established");
    }

    /// Current refresh count, monotone per acceptor lifetime.
    #[must_use]
    pub fn mesh_refresh_count(&self) -> u64 {
        *self.inner.refresh.borrow()
    }

    /// Refresh counter watch; each [`Self::request_mesh_refresh`] publishes
    /// a new value.
    #[must_use]
    pub fn subscribe_mesh_refresh(&self) -> watch::Receiver<u64> {
        self.inner.refresh.subscribe()
    }

    /// Resolve on the next [`Self::request_mesh_refresh`] after this call.
    pub async fn wait_for_mesh_refresh(&self) {
        let mut receiver = self.inner.refresh.subscribe();
        let _ = receiver.changed().await;
    }

    /// Live session count.
    #[must_use]
    pub fn live_session_count(&self) -> usize {
        self.inner.live.load(Ordering::Acquire)
    }

    /// Whether the acceptor stopped accepting new sessions.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.inner.draining.load(Ordering::Acquire)
    }

    /// Refuse new handshakes and detach live pumps. Idempotent.
    pub fn stop_accepting(&self) {
        self.inner.draining.store(true, Ordering::Release);
        self.inner.shutdown.notify_waiters();
    }

    /// Stop accepting and wait (bounded by [`CLOSE_DRAIN`]) for live sessions
    /// to detach. The PTY host itself is drained by the shutdown sequence.
    pub async fn close(&self) {
        self.stop_accepting();
        let idle = async {
            loop {
                let notified = self.inner.idle.notified();
                if self.inner.live.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        if tokio::time::timeout(CLOSE_DRAIN, idle).await.is_err() {
            tracing::warn!(
                live = self.live_session_count(),
                "mesh sessions outlived the close drain"
            );
        }
    }

    /// Accept loop over a stream source. The listener is normally bound to
    /// the agent's mesh address once the integration pass brings the mesh
    /// stack up. Returns when `stop` becomes true or its sender is dropped.
    pub async fn serve(self, listener: TcpListener, mut stop: watch::Receiver<bool>) {
        if *stop.borrow_and_update() {
            return;
        }
        loop {
            // A select branch may not touch `stop` in its handler: the
            // branch future keeps the receiver borrowed while handlers run.
            let accepted = tokio::select! {
                biased;
                () = Self::wait_for_stop(&mut stop) => break,
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, _peer)) => {
                    let acceptor = self.clone();
                    tokio::spawn(async move {
                        if let Err(error) = acceptor.accept_connection(stream).await {
                            tracing::debug!(%error, "mesh session ended");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!(%error, "mesh listener accept failed");
                    tokio::time::sleep(ACCEPT_RETRY_BACKOFF).await;
                }
            }
        }
    }

    /// Resolve when `stop` flips to true or its sender is dropped; a flip
    /// back to false keeps the loop running.
    async fn wait_for_stop(stop: &mut watch::Receiver<bool>) {
        loop {
            match stop.changed().await {
                Ok(()) => {
                    if *stop.borrow_and_update() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    /// Run one acceptance pass on `connection`: authenticate, read the
    /// terminal request, hand the session to the attach callback, then pump
    /// frames until either side ends the session. Every refusal sends a
    /// `HELLO_NACK` (best effort) and returns the typed error.
    pub async fn accept_connection<S: MeshStream>(&self, connection: S) -> Result<()> {
        let (reader, mut writer) = tokio::io::split(connection);
        let mut reader = BufReader::new(reader);
        if self.is_draining() {
            return Err(reject(&mut writer, MeshError::Draining).await);
        }
        if self.live_session_count() >= self.inner.max_sessions {
            return Err(reject(&mut writer, MeshError::SessionLimit).await);
        }

        let deadline = Instant::now() + self.inner.handshake_timeout;
        let payload = Self::handshake_frame(&mut reader, &mut writer, deadline, FRAME_HELLO).await;
        let hello = match payload {
            Ok(payload) => match serde_json::from_slice::<HelloDial>(&payload) {
                Ok(hello) => hello,
                Err(error) => {
                    return Err(reject(
                        &mut writer,
                        MeshError::Frame(format!("malformed hello: {error}")),
                    )
                    .await);
                }
            },
            Err(error) => return Err(error),
        };
        if let Err(error) = self.inner.verifier.verify_dial(&hello).await {
            return Err(reject(&mut writer, error).await);
        }
        write_frame(
            &mut writer,
            FRAME_HELLO_ACK,
            &serde_json::to_vec(&Ack::ok()).expect("ack is serializable"),
        )
        .await?;

        let payload = Self::handshake_frame(&mut reader, &mut writer, deadline, FRAME_INIT).await?;
        if payload.len() > TERMINAL_INIT_MAX_BYTES {
            return Err(reject(
                &mut writer,
                MeshError::Frame("terminal init exceeds the frame limit".to_owned()),
            )
            .await);
        }
        let init: TerminalInit = match serde_json::from_slice(&payload) {
            Ok(init) => init,
            Err(error) => {
                return Err(reject(
                    &mut writer,
                    MeshError::Frame(format!("malformed terminal init: {error}")),
                )
                .await);
            }
        };

        // Authentication succeeded; the terminal host is reached exactly here.
        let pty = match (self.inner.attach)(init).await {
            Ok(pty) => pty,
            Err(error) => return Err(reject(&mut writer, MeshError::Attach(error)).await),
        };

        let _live = LiveGuard::new(self.clone());
        let attach = Arc::clone(&self.inner.attach);
        let shutdown = Arc::clone(&self.inner.shutdown);
        let pump: JoinHandle<Result<()>> = tokio::spawn(async move {
            let result = Self::run_session(&attach, &mut reader, &mut writer, pty, &shutdown).await;
            if let Err(error) = &result {
                // Best effort: tell the peer why the session closed.
                let _ = write_frame(&mut writer, FRAME_HELLO_NACK, &nack_payload(error)).await;
            }
            result
        });
        match pump.await {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "mesh session pump failed");
                Err(MeshError::Transport("terminal pump task failed".to_owned()))
            }
        }
    }

    /// Read one handshake frame under the shared deadline, refusing (nack)
    /// on EOF, truncation, timeout, or a frame-type violation.
    async fn handshake_frame<R, W>(
        reader: &mut R,
        writer: &mut W,
        deadline: Instant,
        expect: u8,
    ) -> Result<Vec<u8>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        let frame = match timeout_at(deadline, read_frame(reader)).await {
            Err(_elapsed) => Err(MeshError::HandshakeTimeout),
            Ok(Ok(None)) => Err(MeshError::HandshakeClosed),
            Ok(Err(error)) => Err(MeshError::from(error)),
            Ok(Ok(Some((kind, payload)))) if kind == expect => Ok(payload),
            Ok(Ok(Some((kind, _)))) => Err(MeshError::Frame(format!(
                "expected frame type {expect}, received {kind}"
            ))),
        };
        if let Err(error) = &frame {
            refuse(writer, error).await;
        }
        frame
    }

    /// Pump frames between the mesh connection and the attached terminal
    /// until the process exits, the peer disconnects, or the acceptor shuts
    /// down. A repeat `INIT` re-attaches through the callback, which lets a
    /// reconnecting peer replay the bounded output ring, mirroring
    /// [`PtyHost::attach`] replacement semantics.
    async fn run_session<R, W>(
        attach: &Arc<AttachSender>,
        reader: &mut BufReader<R>,
        writer: &mut W,
        mut pty: PtyStream,
        shutdown: &Arc<Notify>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // A select branch may only construct a tag: borrowing `pty` or
        // `reader` inside a handler would alias the futures another branch
        // is still polling, so every effect runs after the select completes.
        enum Step {
            Frame(u8, Vec<u8>),
            FrameError(MeshError),
            Closed,
            Event(Option<PtyEvent>),
            Shutdown,
        }
        let shutdown = shutdown.notified();
        tokio::pin!(shutdown);
        send_ready(writer, &pty).await?;
        loop {
            let step = tokio::select! {
                frame = read_frame(reader) => match frame {
                    Ok(Some((kind, payload))) => Step::Frame(kind, payload),
                    Ok(None) => Step::Closed,
                    Err(error) => Step::FrameError(MeshError::from(error)),
                },
                event = pty.recv() => Step::Event(event),
                () = &mut shutdown => Step::Shutdown,
            };
            match step {
                Step::Frame(kind, payload) => match kind {
                    FRAME_INPUT => pty.write(&payload).await?,
                    FRAME_RESIZE => {
                        let control: TerminalControl =
                            serde_json::from_slice(&payload).map_err(|error| {
                                MeshError::Frame(format!("malformed resize: {error}"))
                            })?;
                        match control {
                            TerminalControl::Resize { cols, rows } => {
                                pty.resize(cols, rows).await?;
                            }
                            _ => {
                                return Err(MeshError::Frame(
                                    "resize frame must carry a resize control".to_owned(),
                                ));
                            }
                        }
                    }
                    FRAME_INIT => {
                        if payload.len() > TERMINAL_INIT_MAX_BYTES {
                            return Err(MeshError::Frame(
                                "terminal init exceeds the frame limit".to_owned(),
                            ));
                        }
                        let init: TerminalInit =
                            serde_json::from_slice(&payload).map_err(|error| {
                                MeshError::Frame(format!("malformed terminal init: {error}"))
                            })?;
                        // The newer attachment replaces the older live one
                        // once the previous stream is dropped on reassignment.
                        pty = attach(init).await.map_err(MeshError::Attach)?;
                        send_ready(writer, &pty).await?;
                    }
                    other => {
                        return Err(MeshError::Frame(format!(
                            "unexpected peer frame type {other}"
                        )));
                    }
                },
                Step::FrameError(error) => return Err(error),
                Step::Closed | Step::Event(None) | Step::Shutdown => return Ok(()),
                Step::Event(Some(PtyEvent::Output(bytes))) => {
                    for chunk in bytes.chunks(MAX_FRAME_BYTES) {
                        write_frame(writer, FRAME_OUTPUT, chunk).await?;
                    }
                }
                Step::Event(Some(PtyEvent::Exit { code })) => {
                    let control = TerminalControl::Exit { code };
                    write_frame(
                        writer,
                        FRAME_CONTROL,
                        &serde_json::to_vec(&control).expect("exit control is serializable"),
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
    }
}

/// Counts one live session between attach and pump completion.
struct LiveGuard {
    acceptor: MeshAcceptor,
}

impl LiveGuard {
    fn new(acceptor: MeshAcceptor) -> Self {
        acceptor.inner.live.fetch_add(1, Ordering::AcqRel);
        Self { acceptor }
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        if self.acceptor.inner.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.acceptor.inner.idle.notify_waiters();
        }
    }
}

/// Handle the mesh participates in during the shutdown sequence. Built
/// without an acceptor it stays inactive, keeping the close sequence a
/// no-op, exactly as before the acceptance path existed.
#[derive(Debug, Default)]
pub struct MeshParticipant {
    acceptor: Option<MeshAcceptor>,
}

impl MeshParticipant {
    /// Inactive participant (module default; nothing accepts or publishes).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Participant that drains `acceptor` as part of the close sequence.
    #[must_use]
    pub fn with_acceptor(acceptor: MeshAcceptor) -> Self {
        Self {
            acceptor: Some(acceptor),
        }
    }

    #[must_use]
    pub fn acceptor(&self) -> Option<&MeshAcceptor> {
        self.acceptor.as_ref()
    }

    /// Publish a mesh disconnect: live session hosts have not drained yet,
    /// so stop accepting new mesh sessions first.
    pub fn publish_disconnect(&self) {
        if let Some(acceptor) = &self.acceptor {
            acceptor.stop_accepting();
        }
    }

    /// Tear the mesh stack down: wait for live session pumps, bounded.
    pub async fn close(&self) {
        if let Some(acceptor) = &self.acceptor {
            acceptor.close().await;
        }
    }
}

/// Encoded refusal payload. The reason is derived from [`MeshError`]'s
/// display text, which never embeds credential material.
#[derive(serde::Serialize)]
struct NackPayload {
    ok: bool,
    reason: String,
}

fn nack_payload(error: &MeshError) -> Vec<u8> {
    serde_json::to_vec(&NackPayload {
        ok: false,
        reason: error.to_string(),
    })
    .unwrap_or_else(|_| br#"{"ok":false,"reason":"refused"}"#.to_vec())
}

/// Best-effort refusal frame; a peer that cannot read it simply sees a
/// closed connection, which is the same fail-closed outcome.
async fn refuse<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W, error: &MeshError) {
    let _ = write_frame(writer, FRAME_HELLO_NACK, &nack_payload(error)).await;
}

/// Refusal helper for the handshake body: sends the nack and returns the
/// error so every rejection site is one expression.
async fn reject<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W, error: MeshError) -> MeshError {
    refuse(writer, &error).await;
    error
}

/// Send one `Ready` control frame announcing the attached session.
async fn send_ready<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W, pty: &PtyStream) -> Result<()> {
    let control = TerminalControl::Ready {
        session: pty.session(),
    };
    write_frame(
        writer,
        FRAME_CONTROL,
        &serde_json::to_vec(&control).expect("ready control is serializable"),
    )
    .await
    .map_err(MeshError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptyhost::{PtyHostConfig, TrustedCommand};
    use libredev_mesh_proto::dial::{DIAL_TTL_MAX, DialSigningKey};
    use std::sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex, split},
        net::TcpStream,
        sync::watch,
    };
    use uuid::Uuid;

    const VALID_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
    const OTHER_TOKEN: &str = "ldv_ag_cccccccccccc_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";

    /// The ephemeral dial key shared by every test fixture; the verifier
    /// publishes exactly this key set, standing in for the server's JWKS.
    fn signer() -> &'static DialSigningKey {
        static KEY: OnceLock<DialSigningKey> = OnceLock::new();
        KEY.get_or_init(DialSigningKey::generate)
    }

    /// A different key; grants signed with it must read `bad-signature` or
    /// `unknown-key` against the fixture's published set.
    fn foreign_signer() -> &'static DialSigningKey {
        static KEY: OnceLock<DialSigningKey> = OnceLock::new();
        KEY.get_or_init(DialSigningKey::generate)
    }

    fn test_agent() -> Uuid {
        Uuid::parse_str("7d0e1f2c-0000-4000-8000-0000000000aa").expect("test uuid")
    }

    fn test_workspace() -> Uuid {
        Uuid::parse_str("7d0e1f2c-0000-4000-8000-0000000000bb").expect("test uuid")
    }

    fn test_subject() -> Uuid {
        Uuid::parse_str("7d0e1f2c-0000-4000-8000-0000000000cc").expect("test uuid")
    }

    /// The coordination session nonce the fixture verifier serves. Real
    /// agents generate this per attach and bind it through
    /// [`DialVerifier::bind_session`]; grants must carry its hex.
    fn session_nonce() -> [u8; 32] {
        [7_u8; 32]
    }

    fn session_nonce_hex() -> String {
        libredev_mesh::ws::encode_session_nonce(&session_nonce())
    }

    /// A different session nonce, standing in for a reconnect/resume/failover
    /// rejoin; grants bound to it must not authenticate on `session_nonce`.
    fn other_session_nonce() -> [u8; 32] {
        [9_u8; 32]
    }

    fn other_session_nonce_hex() -> String {
        libredev_mesh::ws::encode_session_nonce(&other_session_nonce())
    }

    /// Mint a fresh, single-use terminal grant for `agent_id` with the
    /// fixture key, bound to the fixture's live coordination session.
    fn grant(agent_id: Uuid) -> String {
        grant_with_nonce(agent_id, &session_nonce_hex())
    }

    /// Mint a terminal grant with an explicit nonce (rejection tests for
    /// foreign-session replays).
    fn grant_with_nonce(agent_id: Uuid, nonce: &str) -> String {
        grant_at(agent_id, nonce, chrono::Utc::now())
    }

    fn grant_at(agent_id: Uuid, nonce: &str, now: chrono::DateTime<chrono::Utc>) -> String {
        signer()
            .sign_dial(
                "https://dial.test",
                test_subject(),
                DialScope::terminal(agent_id, test_workspace()),
                nonce,
                Uuid::new_v4(),
                now,
                DIAL_TTL_MAX,
            )
            .expect("test grant signs")
    }

    /// A verifier wired to the fixture key set, bound to `test_agent` and
    /// serving `session_nonce()` as its live coordination session.
    fn dial_verifier() -> Arc<DialVerifier> {
        let verifier = DialVerifier::new(Arc::new(StaticJwks(signer().jwks())));
        verifier.bind_identity(test_agent(), test_workspace());
        verifier.bind_session(&session_nonce());
        Arc::new(verifier)
    }

    struct Fixture {
        host: PtyHost,
        acceptor: MeshAcceptor,
        attaches: Arc<AtomicUsize>,
    }

    /// Acceptor over a counting attach callback backed by a real PTY host
    /// with trusted `echo` and `cat` apps.
    fn fixture(verifier: Arc<DialVerifier>) -> Fixture {
        let mut config = PtyHostConfig {
            login_shell: "/bin/sh".to_owned(),
            allowed_shells: vec!["/bin/sh".to_owned()],
            ..PtyHostConfig::default()
        };
        config.apps.insert(
            "echo".to_owned(),
            TrustedCommand::executable("/bin/echo", vec!["hello-from-mesh".to_owned()]),
        );
        config.apps.insert(
            "cat".to_owned(),
            TrustedCommand::executable("/bin/cat", Vec::new()),
        );
        config.attach_timeout = Duration::from_secs(5);
        let host = PtyHost::with_config(config);
        let attaches = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&attaches);
        let attach_host = host.clone();
        let attach: Arc<AttachSender> = Arc::new(move |init: TerminalInit| {
            count.fetch_add(1, Ordering::SeqCst);
            let host = attach_host.clone();
            let stream: AttachFuture = Box::pin(async move { host.attach(init).await });
            stream
        });
        let acceptor = MeshAcceptor::new(Some(MeshAcceptorConfig::new(verifier)), attach)
            .expect("explicit config must build");
        Fixture {
            host,
            acceptor,
            attaches,
        }
    }

    struct Peer<R, W> {
        reader: BufReader<R>,
        writer: W,
    }

    type DuplexPeer = Peer<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

    fn pair(acceptor: &MeshAcceptor) -> (DuplexPeer, JoinHandle<Result<()>>) {
        let (client, agent_side) = duplex(64 * 1024);
        let (read, write) = split(client);
        let acceptor = acceptor.clone();
        let session = tokio::spawn(async move { acceptor.accept_connection(agent_side).await });
        (
            Peer {
                reader: BufReader::new(read),
                writer: write,
            },
            session,
        )
    }

    impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Peer<R, W> {
        async fn hello(&mut self, jwt: &str) {
            let payload = serde_json::to_vec(&HelloDial {
                agent_id: test_agent(),
                subject: test_subject(),
                jwt: jwt.to_owned(),
            })
            .expect("hello is serializable");
            write_frame(&mut self.writer, FRAME_HELLO, &payload)
                .await
                .expect("hello reaches the agent");
        }

        async fn hello_raw(&mut self, payload: &str) {
            write_frame(&mut self.writer, FRAME_HELLO, payload.as_bytes())
                .await
                .expect("raw hello reaches the agent");
        }

        async fn init(&mut self, init: &TerminalInit) {
            let payload = serde_json::to_vec(init).expect("init is serializable");
            write_frame(&mut self.writer, FRAME_INIT, &payload)
                .await
                .expect("init reaches the agent");
        }

        async fn input(&mut self, bytes: &[u8]) {
            write_frame(&mut self.writer, FRAME_INPUT, bytes)
                .await
                .expect("input reaches the agent");
        }

        async fn resize(&mut self, cols: u16, rows: u16) {
            let payload = serde_json::to_vec(&TerminalControl::Resize { cols, rows })
                .expect("resize is serializable");
            write_frame(&mut self.writer, FRAME_RESIZE, &payload)
                .await
                .expect("resize reaches the agent");
        }

        async fn frame(&mut self) -> (u8, Vec<u8>) {
            tokio::time::timeout(Duration::from_secs(10), read_frame(&mut self.reader))
                .await
                .expect("agent responds in time")
                .expect("agent frame is valid")
                .expect("agent closed the stream unexpectedly")
        }

        async fn expect_ack(&mut self) {
            let (kind, payload) = self.frame().await;
            assert_eq!(kind, FRAME_HELLO_ACK);
            assert!(
                serde_json::from_slice::<Ack>(&payload)
                    .expect("ack json")
                    .ok
            );
        }

        async fn expect_ready(&mut self, session: Uuid) {
            let (kind, payload) = self.frame().await;
            assert_eq!(kind, FRAME_CONTROL);
            assert_eq!(
                serde_json::from_slice::<TerminalControl>(&payload).expect("control json"),
                TerminalControl::Ready { session }
            );
        }

        async fn expect_nack(&mut self) -> String {
            let (kind, payload) = self.frame().await;
            assert_eq!(kind, FRAME_HELLO_NACK);
            let value: serde_json::Value = serde_json::from_slice(&payload).expect("nack json");
            assert_eq!(value["ok"], serde_json::Value::Bool(false));
            value["reason"].as_str().unwrap_or_default().to_owned()
        }

        async fn attach_and_collect_output(&mut self, init: &TerminalInit, needle: &[u8]) {
            self.init(init).await;
            self.expect_ready(init.session).await;
            let mut output = Vec::new();
            loop {
                let (kind, payload) = self.frame().await;
                match kind {
                    FRAME_OUTPUT => {
                        output.extend_from_slice(&payload);
                        if output.windows(needle.len()).any(|w| w == needle) {
                            return;
                        }
                    }
                    FRAME_CONTROL => {
                        panic!("terminal exited before producing output: {payload:?}");
                    }
                    other => panic!("unexpected agent frame type {other}"),
                }
            }
        }
    }

    fn echo_init() -> TerminalInit {
        TerminalInit {
            app: Some("echo".to_owned()),
            ..TerminalInit::new(Uuid::new_v4(), 80, 24)
        }
    }

    #[tokio::test]
    async fn constructing_without_config_reports_unavailable() {
        let error = MeshAcceptor::new(None, pty_attach(PtyHost::new()))
            .expect_err("the module must stay default-off");
        assert!(matches!(error, MeshError::Unavailable));
        assert!(error.to_string().contains("unavailable"));
    }

    #[tokio::test]
    async fn authenticates_attaches_and_streams_output() {
        let fx = fixture(dial_verifier());
        let init = echo_init();
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        peer.expect_ack().await;
        peer.attach_and_collect_output(&init, b"hello-from-mesh")
            .await;
        let (kind, payload) = peer.frame().await;
        assert_eq!(kind, FRAME_CONTROL);
        assert!(
            matches!(
                serde_json::from_slice::<TerminalControl>(&payload).expect("exit json"),
                TerminalControl::Exit { .. }
            ),
            "echo must deliver an exit control"
        );
        assert!(session.await.expect("pump task").is_ok());
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 1);
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn forwards_input_and_resize_to_the_pty() {
        let fx = fixture(dial_verifier());
        let init = TerminalInit {
            app: Some("cat".to_owned()),
            ..TerminalInit::new(Uuid::new_v4(), 80, 24)
        };
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        peer.expect_ack().await;
        peer.init(&init).await;
        peer.expect_ready(init.session).await;
        peer.resize(100, 30).await;
        peer.input(b"mesh-ping\n").await;
        let mut output = Vec::new();
        while !output
            .windows(b"mesh-ping".len())
            .any(|w| w == b"mesh-ping")
        {
            let (kind, payload) = peer.frame().await;
            assert_eq!(kind, FRAME_OUTPUT, "cat must keep running");
            output.extend_from_slice(&payload);
        }
        // Peer disconnect ends the pump cleanly; the PTY session itself
        // survives for the host's retention window.
        drop(peer);
        assert!(session.await.expect("pump task").is_ok());
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn forged_and_malformed_grants_are_refused_without_touching_the_terminal() {
        let fx = fixture(dial_verifier());
        // Signed by a key the published set does not know (or, once
        // refreshed, cannot verify): the named-reason path.
        let forged = foreign_signer()
            .sign_dial(
                "https://dial.test",
                test_subject(),
                DialScope::terminal(test_agent(), test_workspace()),
                "n",
                Uuid::new_v4(),
                chrono::Utc::now(),
                DIAL_TTL_MAX,
            )
            .expect("foreign grant signs");
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&forged).await;
        let reason = peer.expect_nack().await;
        assert!(
            reason.contains("bad-signature") || reason.contains("unknown-key"),
            "a foreign grant must name its verification failure: {reason}"
        );
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        // Garbage where a hello belongs.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello_raw("not-a-hello").await;
        peer.expect_nack().await;
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::Frame(_)
        ));
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unbound_identity_and_empty_grant_refuse() {
        // A verifier nobody bound the manifest id to authenticates nothing.
        let unbound = Arc::new(DialVerifier::new(Arc::new(StaticJwks(signer().jwks()))));
        let fx = fixture(Arc::clone(&unbound));
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("unbound"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));

        let fx = fixture(dial_verifier());
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello("").await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("malformed"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn expired_and_foreign_agent_grants_are_refused() {
        let fx = fixture(dial_verifier());
        // A grant minted a minute ago: past expiry plus skew. It carries the
        // live session nonce so the check order (nonce before expiry) cannot
        // mask the expired verdict.
        let expired = grant_at(
            test_agent(),
            &session_nonce_hex(),
            chrono::Utc::now() - chrono::Duration::seconds(120),
        );
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&expired).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("expired"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));

        // A grant bound to another agent id must not authenticate this one.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(Uuid::new_v4())).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("bad-agent"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_grant_authenticates_exactly_one_session() {
        let fx = fixture(dial_verifier());
        let jwt = grant(test_agent());

        // First use: acked, and the terminal actually streams.
        let init = echo_init();
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&jwt).await;
        peer.expect_ack().await;
        peer.attach_and_collect_output(&init, b"hello-from-mesh")
            .await;
        assert!(session.await.expect("pump task").is_ok());

        // Replay of the same jti: refused, even though the grant would
        // still be inside its expiry window.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&jwt).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("replayed"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 1);
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn grants_must_carry_the_live_session_nonce() {
        let fx = fixture(dial_verifier());
        // A grant bound to a different coordination session never
        // authenticates here, even while fresh and unaccepted.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant_with_nonce(test_agent(), &other_session_nonce_hex()))
            .await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("bad-nonce"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        // The same scope carrying the live session's nonce works normally.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        peer.expect_ack().await;
        peer.attach_and_collect_output(&echo_init(), b"hello-from-mesh")
            .await;
        assert!(session.await.expect("pump task").is_ok());
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 1);
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn cross_session_replay_before_first_acceptance_is_refused() {
        // Threat model: a grant minted against live coordination session N1
        // is intercepted before anyone presents it, then replayed while the
        // agent serves session N2 (reconnect, resume, or HA-failover rejoin).
        let verifier = dial_verifier();
        let fx = fixture(Arc::clone(&verifier));
        // Minted against the live session; the attacker intercepts it before
        // first acceptance, so the jti ledger has never seen it.
        let captured = grant(test_agent());
        // The agent rejoins: the attach loop dials a fresh coordinate
        // connection with a new session nonce and binds the verifier to it.
        verifier.bind_session(&other_session_nonce());
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&captured).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("bad-nonce"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        assert_eq!(
            fx.attaches.load(Ordering::SeqCst),
            0,
            "a foreign-session grant never reaches the terminal"
        );
        // A grant minted fresh for the new session still works, and once
        // consumed the jti ledger keeps it out even within its session.
        let fresh = grant_with_nonce(test_agent(), &other_session_nonce_hex());
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&fresh).await;
        peer.expect_ack().await;
        peer.attach_and_collect_output(&echo_init(), b"hello-from-mesh")
            .await;
        assert!(session.await.expect("pump task").is_ok());
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&fresh).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("replayed"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn accepted_grants_do_not_survive_the_session_they_authenticated_on() {
        let verifier = dial_verifier();
        let fx = fixture(Arc::clone(&verifier));
        let jwt = grant(test_agent());
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&jwt).await;
        peer.expect_ack().await;
        peer.attach_and_collect_output(&echo_init(), b"hello-from-mesh")
            .await;
        assert!(session.await.expect("pump task").is_ok());
        // Rejoin onto a new session nonce: the consumed grant is refused
        // again, fail-closed, with an honest reason (session binding denies
        // it even before the jti ledger does).
        verifier.bind_session(&[3_u8; 32]);
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&jwt).await;
        let reason = peer.expect_nack().await;
        assert!(
            reason.contains("bad-nonce") || reason.contains("replayed"),
            "reason was {reason}"
        );
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 1);
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn unbound_session_refuses_even_fresh_grants() {
        // Between coordination sessions (before the first attach) nothing
        // authenticates: the old non-empty-nonce-only posture is gone.
        let verifier = Arc::new(DialVerifier::new(Arc::new(StaticJwks(signer().jwks()))));
        verifier.bind_identity(test_agent(), test_workspace());
        let fx = fixture(verifier);
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        let reason = peer.expect_nack().await;
        assert!(reason.contains("session unbound"), "reason was {reason}");
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::DialRejected(_)
        ));
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn transport_disconnect_mid_handshake_refuses_before_attach() {
        let fx = fixture(dial_verifier());
        // EOF after a complete hello: the init request never arrives.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        peer.expect_ack().await;
        drop(peer);
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::HandshakeClosed
        ));

        // A truncated frame is never treated as a complete message.
        let (mut peer, session) = pair(&fx.acceptor);
        peer.writer
            .write_all(&[FRAME_HELLO, 0, 0, 0, 4])
            .await
            .expect("partial header reaches the agent");
        peer.writer.flush().await.expect("flush partial header");
        drop(peer);
        let error = session.await.expect("task").unwrap_err();
        assert!(
            matches!(error, MeshError::HandshakeClosed | MeshError::Frame(_)),
            "truncated handshakes refuse, got {error:?}"
        );
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn handshake_timeout_refuses_peers_that_stall() {
        let mut config = MeshAcceptorConfig::new(dial_verifier());
        config.handshake_timeout = Duration::from_millis(100);
        let attach = pty_attach(PtyHost::new());
        let acceptor = MeshAcceptor::new(Some(config), attach).expect("configured acceptor");
        let (client, agent_side) = duplex(1024);
        let (read, write) = split(client);
        let task = {
            let acceptor = acceptor.clone();
            tokio::spawn(async move { acceptor.accept_connection(agent_side).await })
        };
        let mut peer = Peer {
            reader: BufReader::new(read),
            writer: write,
        };
        let reason = peer.expect_nack().await;
        assert!(reason.contains("timed out"), "reason was {reason}");
        assert!(matches!(
            task.await.expect("task").unwrap_err(),
            MeshError::HandshakeTimeout
        ));
    }

    #[tokio::test]
    async fn untrusted_terminal_requests_are_refused_after_authentication() {
        let fx = fixture(dial_verifier());
        let (mut peer, session) = pair(&fx.acceptor);
        peer.hello(&grant(test_agent())).await;
        peer.expect_ack().await;
        let init = TerminalInit {
            shell: Some("/bin/sh -c 'echo no'".to_owned()),
            ..TerminalInit::new(Uuid::new_v4(), 80, 24)
        };
        peer.init(&init).await;
        peer.expect_nack().await;
        let error = session.await.expect("task").unwrap_err();
        assert!(
            matches!(error, MeshError::Attach(PtyError::ShellNotAllowed)),
            "the host policy must reach the peer, got {error:?}"
        );
        assert_eq!(fx.attaches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn draining_refuses_new_sessions() {
        let fx = fixture(dial_verifier());
        fx.acceptor.close().await;
        assert!(fx.acceptor.is_draining());
        let (mut peer, session) = pair(&fx.acceptor);
        let reason = peer.expect_nack().await;
        assert!(reason.contains("draining"), "reason was {reason}");
        drop(peer);
        assert!(matches!(
            session.await.expect("task").unwrap_err(),
            MeshError::Draining
        ));
    }

    #[tokio::test]
    async fn mesh_refresh_signals_the_integration_loop() {
        let fx = fixture(dial_verifier());
        let mut receiver = fx.acceptor.subscribe_mesh_refresh();
        assert_eq!(fx.acceptor.mesh_refresh_count(), 0);
        fx.acceptor.request_mesh_refresh();
        receiver.changed().await.expect("refresh published");
        assert_eq!(*receiver.borrow_and_update(), 1);

        let acceptor = fx.acceptor.clone();
        let waiter = tokio::spawn(async move { acceptor.wait_for_mesh_refresh().await });
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        fx.acceptor.request_mesh_refresh();
        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("wait_for_mesh_refresh resolves")
            .expect("waiter task");
        assert_eq!(fx.acceptor.mesh_refresh_count(), 2);
    }

    #[tokio::test]
    async fn serve_loops_over_a_listener_until_stopped() {
        let fx = fixture(dial_verifier());
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener");
        let address = listener.local_addr().expect("listener address");
        let (stop_tx, stop_rx) = watch::channel(false);
        let acceptor = fx.acceptor.clone();
        let server = tokio::spawn(async move { acceptor.serve(listener, stop_rx).await });

        let stream = TcpStream::connect(address).await.expect("connect");
        let (read, write) = split(stream);
        let mut peer = Peer {
            reader: BufReader::new(read),
            writer: write,
        };
        let init = echo_init();
        peer.hello(&grant(test_agent())).await;
        peer.expect_ack().await;
        peer.attach_and_collect_output(&init, b"hello-from-mesh")
            .await;

        drop(stop_tx);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("serve loop exits on stop")
            .expect("serve task");
        fx.host.drain(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn participant_without_an_acceptor_keeps_shutdown_steps_inert() {
        let participant = MeshParticipant::new();
        assert!(participant.acceptor().is_none());
        participant.publish_disconnect();
        participant.close().await;
    }

    #[tokio::test]
    async fn participant_publishes_disconnect_to_its_acceptor() {
        let fx = fixture(dial_verifier());
        let participant = MeshParticipant::with_acceptor(fx.acceptor.clone());
        assert!(participant.acceptor().is_some());
        participant.publish_disconnect();
        assert!(fx.acceptor.is_draining());
        participant.close().await;
    }

    #[test]
    fn active_token_verification_matrix() {
        let token = ActiveToken::new(VALID_TOKEN).expect("canonical token");
        assert!(token.verify(VALID_TOKEN).is_ok());
        assert!(matches!(
            token.verify(OTHER_TOKEN),
            Err(MeshError::TokenRejected)
        ));
        assert!(matches!(token.verify(""), Err(MeshError::MissingToken)));
        assert!(matches!(
            token.verify("ldv_ag_short_x"),
            Err(MeshError::TokenRejected)
        ));
        assert!(matches!(
            ActiveToken::new("nope"),
            Err(MeshError::TokenRejected)
        ));
        assert!(!token.is_rotating());

        let empty = ActiveToken::empty();
        assert!(!empty.is_configured());
        assert!(matches!(
            empty.verify(VALID_TOKEN),
            Err(MeshError::MissingToken)
        ));
        let rotation = empty.begin_rotation();
        assert!(matches!(
            empty.verify(VALID_TOKEN),
            Err(MeshError::TokenRotating)
        ));
        assert!(matches!(
            rotation.commit("garbage"),
            Err(MeshError::TokenRejected)
        ));
        assert!(empty.verify(VALID_TOKEN).is_err());
        // An unsettled, abandoned guard aborts: the candidate never activates.
        let guard = ActiveToken::empty();
        let rotation = guard.begin_rotation();
        drop(rotation);
        assert!(!guard.is_rotating());
    }
}
