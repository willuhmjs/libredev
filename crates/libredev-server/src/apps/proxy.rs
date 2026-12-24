//! The proxy seam: everything the wildcard-domain front-proxy needs to
//! turn an approved request into a dial target (spec 09 "Request flow").
//!
//! The proxy lane owns the byte pump and TLS termination at
//! `*.{wildcard_domain}`. This module owns:
//!
//! * **Resolution**: host labels ([`crate::apps::subdomain`]) plus
//!   [`store::resolve_by_slug`] / [`store::resolve_port_share`] produce the
//!   dial coordinates and the caller's sharing verdict.
//! * **The dial seam** ([`AppDialBackend`]): the trait the boot wave wires
//!   to the mesh dialer, mirroring
//!   [`crate::terminal_mesh`] with an app-scoped service name.
//! * **The grant contract**: the cookie name ([`APP_GRANT_COOKIE`]) and the
//!   verifier ([`crate::apps::verify_app_grant`]) the proxy enforces.
//!
//! ## Proxy request algorithm (contract for the proxy lane)
//!
//! 1. Parse the leftmost host label with
//!    [`crate::apps::subdomain::parse_app_host`]. No parse → 404 (the host
//!    is not an app host).
//! 2. Validate the grant cookie if present ([`crate::apps::verify_app_grant`],
//!    bound to the exact host). A valid grant's `sub` is the viewer.
//! 3. Slug-shaped label: resolve via the store and apply
//!    [`ResolvedApp::access`]. `Granted` → dial the agent with
//!    [`dial_service_name`] for the app's own port. `Denied` → send the
//!    viewer through the sign-in hop (`GET /api/v1/apps/auth-redirect`)
//!    and re-enter at step 2. `Offline` → 502. `NotThisApp` (port label
//!    pointing elsewhere) → continue at step 4.
//! 4. Port-shaped label (or `NotThisApp`): resolve via the port-share
//!    table and enforce the share level against the viewer
//!    (`owner` → workspace owner; `organization` → org member;
//!    `authenticated` → any identified viewer; `public` → anyone). No
//!    share row → 404; level unsatisfied → sign-in hop or 403. This is only
//!    the proxy precheck, not mesh authorization by itself.
//! 5. Resolve an active authenticated subject, require workspace `connect`,
//!    mint a scoped dial grant, then [`AppDialBackend::dial_upstream_for_user`]
//!    and pump. Anonymous and share-only opens without `connect` deny.

use async_trait::async_trait;
use uuid::Uuid;

use libredev_mesh::dial::{DialError, DialRejectCode, MeshStream};
use libredev_mesh_proto::dial::DialScope;

use crate::authn::store::{Role, UserRecord};
use crate::terminal_auth::DialAuthorizer;

pub use crate::apps::store::{AppRow, ResolvedApp};

/// Service-name prefix for app dials, mirroring
/// [`libredev_mesh::dial::TERMINAL_SERVICE`]. The full service name binds
/// the exact host and port so a dial can never be re-pointed at another
/// upstream: `app.v1:{host}:{port}`.
pub const DIAL_SERVICE_PREFIX: &str = "app.v1";

/// The cookie carrying a proxy-facing grant on app hosts.
pub const APP_GRANT_COOKIE: &str = "libredev_app_token";

/// Lowest port an agent may listen on and a proxy may dial for an app or
/// port share (coder's `AgentMinimumListeningPort`): ports below this are
/// reserved service ports and rejected before resolution, so a
/// hand-built host label can never aim the proxy at them.
pub const AGENT_MIN_LISTENING_PORT: u16 = 9;

/// The service name an app dial presents to the agent for `host` and
/// `port`. The host is lowercased: DNS names are case-insensitive and the
/// grant host claim is compared case-insensitively, so the service name
/// must not smuggle case distinctions.
#[must_use]
pub fn dial_service_name(host: &str, port: u16) -> String {
    format!("{DIAL_SERVICE_PREFIX}:{}:{port}", host.to_ascii_lowercase())
}

/// The port an app's registered URL dials, mirroring `Url::port_or_known_default`:
/// an explicit port wins, otherwise the known default for `http`/`https`/
/// `ws`/`wss`, otherwise no port. A URL with no scheme separator or an
/// unparseable explicit port has no dialable port; the caller treats that
/// as "not a dialable app". (The server crate has no `url` dependency, so
/// the extraction is done here on the authority section.)
#[must_use]
pub fn app_url_port(url: &str) -> Option<u16> {
    let scheme_end = url.find("://")?;
    let scheme = url[..scheme_end].to_ascii_lowercase();
    let rest = &url[scheme_end + 3..];
    let authority = rest.find(['/', '?', '#']).map_or(rest, |end| &rest[..end]);
    // Anything before the last `@` is userinfo; the port follows the host.
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    // No host means nothing to dial, even when the scheme has a default port.
    if hostport.is_empty() {
        return None;
    }
    let explicit = if hostport.starts_with('[') {
        // IPv6 literal: `[::1]:8443`.
        let (_, tail) = hostport.split_once(']')?;
        tail.strip_prefix(':')
    } else {
        hostport.rsplit_once(':').map(|(_, port)| port)
    };
    if let Some(port) = explicit {
        return port.parse::<u16>().ok().filter(|port| *port > 0);
    }
    match scheme.as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

impl ResolvedRef<'_> {
    /// The dial coordinates for this grant: agent id plus the service name
    /// to present ([`AppDialBackend::dial_upstream`] takes them as given).
    /// `host` is the wildcard host the request arrived on.
    #[must_use]
    pub fn dial_target(&self, host: &str, port: u16) -> (Uuid, String) {
        (self.row.agent_id, dial_service_name(host, port))
    }
}

/// The verdict of matching a request against a resolved subdomain app
/// ([`ResolvedApp::access`]).
#[derive(Debug)]
pub enum AppAccess<'a> {
    /// The request is admitted: dial the agent behind `row`.
    Granted(ResolvedRef<'a>),
    /// The caller's identity does not satisfy the app's sharing level (and
    /// no share admits them). The proxy should send the viewer through the
    /// sign-in hop or answer 403.
    Denied,
    /// The request does not belong to this app (the host label names a
    /// port the app's URL does not expose, or the app has no dialable
    /// URL): continue with port-share resolution.
    NotThisApp,
    /// The app's agent is not connected right now; 502 territory.
    Offline,
}

/// A granted request's dial coordinates: the app row (agent id, URL) plus
/// the viewer identity the grant was minted for.
#[derive(Debug)]
pub struct ResolvedRef<'a> {
    /// The viewer the access verdict was computed for (`None` only for
    /// public apps reached anonymously).
    pub viewer: Option<Uuid>,
    /// The resolved app row.
    pub row: &'a AppRow,
}

impl ResolvedApp {
    /// Match a request (identified by optional `viewer` and an optional
    /// requested port from the host label) against this resolved app.
    ///
    /// Sharing is checked before liveness: an unauthorized caller learns
    /// nothing about whether the agent is up. A port label that does not
    /// match the app's own URL port is not this app's request; port
    /// access beyond the app's own port goes through the port-share table.
    #[must_use]
    pub fn access(&self, viewer: Option<Uuid>, requested_port: Option<u16>) -> AppAccess<'_> {
        if !self.can_read {
            return AppAccess::Denied;
        }
        if let Some(port) = requested_port {
            let app_port = app_url_port(&self.app.url);
            if app_port != Some(port) {
                return AppAccess::NotThisApp;
            }
        }
        if !self.app.agent_live {
            return AppAccess::Offline;
        }
        AppAccess::Granted(ResolvedRef {
            viewer,
            row: &self.app,
        })
    }
}

/// Establishes the mesh stream to an agent for an approved app request.
/// The boot wave implements this over
/// [`libredev_mesh::dial::Dialer::dial`] exactly like
/// [`crate::terminal_mesh`] wires the terminal service; until it does,
/// [`UnavailableAppDialBackend`] answers honestly. `service` is built by
/// [`dial_service_name`]; the backend must present it unchanged.
#[async_trait]
pub trait AppDialBackend: Send + Sync + 'static {
    /// Dial `service` on `agent_id`. The returned stream is a duplex byte
    /// pipe: the proxy pumps it to the client connection.
    ///
    /// # Errors
    ///
    /// Propagates the mesh [`DialError`] with honest kind distinctions
    /// (unavailable versus refused versus timeout), which the proxy maps
    /// onto 502/504.
    async fn dial_upstream(&self, agent_id: Uuid, service: &str) -> Result<MeshStream, DialError>;

    /// Dial for an authenticated user after minting and presenting a scoped
    /// grant. `token_scope` is the bearer credential's resource allow-list
    /// ceiling (see [`crate::authn::middleware::AuthContext::authorization_scope`]);
    /// it caps the mint on top of the role decision, `None` when the
    /// request's credential carries no allow-list. Backends without
    /// scoped-grant support must refuse rather than falling back to an
    /// unscoped dial.
    async fn dial_upstream_for_user(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _workspace_id: Uuid,
        _agent_id: Uuid,
        _service: &str,
    ) -> Result<MeshStream, DialError> {
        Err(DialError::refused(
            DialRejectCode::NotPermitted,
            "app dial backend does not support scoped user grants",
        ))
    }
}

/// The unwired default: every dial fails `unavailable` with a pointer to
/// the wiring contract.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableAppDialBackend;

#[async_trait]
impl AppDialBackend for UnavailableAppDialBackend {
    async fn dial_upstream(
        &self,
        _agent_id: Uuid,
        _service: &str,
    ) -> Result<MeshStream, DialError> {
        Err(DialError::unavailable(
            "no app dial backend is wired (see crates/libredev-server/src/apps/HANDOFFS.md)",
        ))
    }

    async fn dial_upstream_for_user(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _workspace_id: Uuid,
        _agent_id: Uuid,
        _service: &str,
    ) -> Result<MeshStream, DialError> {
        self.dial_upstream(_agent_id, _service).await
    }
}

/// Production backend: every app, SSH, or future TCP-forward dial mints a
/// scoped grant after workspace `connect` RBAC/ownership/admin and liveness
/// checks. The agent independently verifies the same scope before loopback.
///
/// Mints are session-bound: the grant's nonce is the agent's live
/// coordination session nonce (the same value the agents' coordinate
/// WebSocket proved and the agent's verifier is bound to), so a grant
/// intercepted before first acceptance cannot authenticate on any other
/// session. With no live coordination session the dial fails closed - no
/// unbound nonce is ever signed.
#[derive(Clone)]
pub struct MeshAppDialBackend {
    dialer: libredev_mesh::dial::Dialer,
    authorizer: DialAuthorizer,
    coordinator: libredev_mesh::Coordinator,
}

impl MeshAppDialBackend {
    /// Wrap the deployment's dial side and shared scoped-grant authorizer,
    /// plus the coordinator the agents are attached to (the leader's, the
    /// one [`libredev_mesh::Coordinator::node_session_nonce`] answers for).
    #[must_use]
    pub fn new(
        dialer: libredev_mesh::dial::Dialer,
        authorizer: DialAuthorizer,
        coordinator: libredev_mesh::Coordinator,
    ) -> Self {
        Self {
            dialer,
            authorizer,
            coordinator,
        }
    }

    /// Dial an exact request service under a possibly wider signed port range.
    /// This is the future CLI TCP-forward entry point; it requires workspace
    /// `connect` directly and never consults a public port-share row.
    /// `token_scope` is the bearer credential's resource allow-list ceiling.
    pub async fn dial_scoped_for_user(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        scope: DialScope,
        request_service: &str,
    ) -> Result<MeshStream, DialError> {
        let requested = DialScope::for_service(scope.agent_id, scope.workspace_id, request_service)
            .map_err(|error| DialError::refused(DialRejectCode::NotPermitted, error.to_string()))?;
        scope
            .check_allows(&requested)
            .map_err(|error| DialError::refused(DialRejectCode::NotPermitted, error.to_string()))?;
        let agent_id = scope.agent_id;
        // Session-bind the mint: with no live coordination session there is
        // no honest channel to present a grant on, and a random nonce would
        // be refused by every session-bound agent anyway. Fail closed here,
        // honestly unavailable rather than silently minted.
        let nonce = self
            .coordinator
            .node_session_nonce(agent_id)
            .map(|nonce| libredev_mesh::ws::encode_session_nonce(&nonce))
            .ok_or_else(|| {
                DialError::unavailable(
                    "the requested agent is not connected (no live coordination session)",
                )
            })?;
        let ticket = self
            .authorizer
            .authorize_and_mint_scoped(user.id, user.role == Role::Owner, scope, token_scope, nonce)
            .await
            .map_err(|error| DialError::refused(DialRejectCode::NotPermitted, error.to_string()))?;
        self.dialer
            .dial_with_grant(agent_id, request_service, user.id, ticket.jwt)
            .await
    }
}

#[async_trait]
impl AppDialBackend for MeshAppDialBackend {
    async fn dial_upstream(
        &self,
        _agent_id: Uuid,
        _service: &str,
    ) -> Result<MeshStream, DialError> {
        Err(DialError::refused(
            DialRejectCode::NotPermitted,
            "app dials require an authenticated user and scoped grant",
        ))
    }

    async fn dial_upstream_for_user(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace_id: Uuid,
        agent_id: Uuid,
        service: &str,
    ) -> Result<MeshStream, DialError> {
        let scope = DialScope::for_service(agent_id, workspace_id, service)
            .map_err(|error| DialError::refused(DialRejectCode::NotPermitted, error.to_string()))?;
        self.dial_scoped_for_user(user, token_scope, scope, service)
            .await
    }
}
