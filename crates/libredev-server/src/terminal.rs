//! Authenticated reconnecting terminal `WebSockets`.
//!
//! Browser binary messages carry raw PTY bytes. Text messages carry
//! [`TerminalControl`] JSON. The dial trait is the boundary between this
//! protocol and the mesh transport, and the loopback implementation exposes
//! the same frames to an in-process terminal host.
//!
//! A terminal targets a workspace agent. When the request carries the
//! `container` selector, it targets one devcontainer child of that agent
//! instead (spec 38 section 10): the selector is resolved server-side to a
//! child row owned by the parent, the workspace `connect` action stays on
//! the parent, and the dial targets the child. With no selector the agent
//! terminal is byte-identical to its pre-spec-38 shape.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    Router,
    extract::{
        FromRequestParts, Path, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use libredev_agent_api::{TerminalControl, TerminalInit, encode_terminal_init};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Notify, mpsc, watch},
    task::AbortHandle,
    time::Instant,
};
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    authn::{
        AuthContext, AuthService,
        middleware::require_session,
        service::token_error,
        store::{Role, UserRecord},
        tokens,
    },
    middleware::csrf::{SESSION_COOKIE, TOKEN_ECHO_HEADER},
    shutdown::ConnectionRegistry,
};

/// Largest browser message accepted by the terminal endpoint.
pub const MAX_INBOUND_BYTES: usize = 1024 * 1024;
/// Largest JSON control message accepted from a browser.
pub const MAX_CONTROL_BYTES: usize = 16 * 1024;
/// Maximum terminal input sustained by one browser connection.
pub const MAX_INPUT_BYTES_PER_SECOND: u32 = 1024 * 1024;
/// Lifetime of a one-time terminal ticket.
pub const TERMINAL_TICKET_TTL: Duration = Duration::from_secs(60);
/// Close code used when the terminal process exits.
pub const TERMINAL_EXIT_CLOSE_CODE: u16 = 4000;

const WRITER_QUEUE: usize = 256;
const DIAL_QUEUE: usize = 256;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(15);
const PONG_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT_CHUNK: usize = 64 * 1024;
const MAX_DIMENSION: u16 = 1000;
const MAX_TICKETS: usize = 4096;
const MAX_CONNECTIONS: usize = 4096;
const MAX_CONNECTIONS_PER_USER: usize = 64;
const AUTH_PROTOCOL: &str = "libredev-auth.v1";

/// Commands sent from the control plane to one terminal host stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyCommand {
    /// The little-endian length-prefixed [`TerminalInit`] document.
    Init(Vec<u8>),
    /// Raw bytes from the browser.
    Input(Vec<u8>),
    /// A kernel PTY resize.
    Resize { cols: u16, rows: u16 },
}

/// Events received from one terminal host stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PtyEvent {
    /// The host attached the requested session.
    Ready { session: Uuid },
    /// Raw PTY output.
    Output(Vec<u8>),
    /// The terminal process exited.
    Exit { code: Option<i32> },
}

/// The control-plane side of a dialed terminal stream.
pub struct PtyConnection {
    /// Commands to write to the terminal host.
    pub commands: mpsc::Sender<PtyCommand>,
    /// Events read from the terminal host.
    pub events: mpsc::Receiver<PtyEvent>,
}

/// One request accepted by a [`LoopbackPtyDial`].
pub struct LoopbackDial {
    /// Target agent identity.
    pub agent_id: Uuid,
    /// Commands sent by the control plane.
    pub commands: mpsc::Receiver<PtyCommand>,
    /// Events sent to the control plane.
    pub events: mpsc::Sender<PtyEvent>,
}

/// Failure to establish a terminal host stream.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[error("{message}")]
pub struct PtyDialError {
    message: String,
}

impl PtyDialError {
    /// Construct a dial failure suitable for logs and internal error detail.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Construct the standard unavailable-transport failure.
    #[must_use]
    pub fn unavailable() -> Self {
        Self::new("terminal mesh dial is not configured")
    }
}

/// Dial one agent's terminal host.
#[async_trait]
pub trait PtyDial: Send + Sync + 'static {
    /// Establish a framed stream to the agent.
    ///
    /// # Errors
    ///
    /// Returns an error when the agent or mesh transport is unavailable.
    async fn dial(&self, agent_id: Uuid) -> Result<PtyConnection, PtyDialError>;

    /// Establish a terminal for an authenticated end user. Transports with
    /// user-scoped grant minting override this; the default preserves the
    /// existing in-process/test transport contract. `token_scope` carries
    /// the redeeming credential's resource allow-list (when any) so the
    /// dial mint enforces the same ceiling the ticket gate applied.
    async fn dial_for_user(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<PtyConnection, PtyDialError> {
        let _ = (user, token_scope);
        self.dial(agent_id).await
    }
}

/// Production default while no mesh dial adapter is installed.
#[derive(Debug, Default)]
pub struct UnavailablePtyDial;

#[async_trait]
impl PtyDial for UnavailablePtyDial {
    async fn dial(&self, _agent_id: Uuid) -> Result<PtyConnection, PtyDialError> {
        Err(PtyDialError::unavailable())
    }
}

/// In-process dial used by terminal hosts and integration tests.
#[derive(Clone, Debug)]
pub struct LoopbackPtyDial {
    requests: mpsc::Sender<LoopbackDial>,
}

impl LoopbackPtyDial {
    /// Create a dial and the receiver on which a loopback host accepts calls.
    #[must_use]
    pub fn pair(capacity: usize) -> (Self, mpsc::Receiver<LoopbackDial>) {
        let (requests, receiver) = mpsc::channel(capacity.max(1));
        (Self { requests }, receiver)
    }
}

#[async_trait]
impl PtyDial for LoopbackPtyDial {
    async fn dial(&self, agent_id: Uuid) -> Result<PtyConnection, PtyDialError> {
        let (command_tx, commands) = mpsc::channel(DIAL_QUEUE);
        let (events, event_rx) = mpsc::channel(DIAL_QUEUE);
        self.requests
            .try_send(LoopbackDial {
                agent_id,
                commands,
                events,
            })
            .map_err(|_| PtyDialError::new("loopback terminal host is not accepting dials"))?;
        Ok(PtyConnection {
            commands: command_tx,
            events: event_rx,
        })
    }
}

/// Workspace grant returned by the authorization boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalGrant {
    /// Workspace containing the target agent.
    pub workspace_id: Uuid,
}

/// Authorization boundary for the workspace `connect` action.
#[async_trait]
pub trait TerminalAuthorizer: Send + Sync + 'static {
    /// Authorize a user to connect to an agent's workspace terminal.
    /// `token_scope` is the bearer credential's resource allow-list (see
    /// [`crate::authn::middleware::AuthContext::authorization_scope`]): a
    /// ceiling over the role decision, `None` when the credential carries
    /// no allow-list.
    ///
    /// # Errors
    ///
    /// Returns an HTTP error, normally 403, when the action is not granted.
    async fn authorize_connect(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError>;

    /// Authorize a container terminal connect (spec 38 section 10 item 2):
    /// the caller must pass the existing workspace `connect` action on the
    /// parent agent, and the `container` selector must resolve to a child
    /// owned by that parent in the same organization. The returned target
    /// is the resolved child agent; the dial never targets the parent for
    /// a container terminal. The default is fail-closed: an authorizer
    /// without a child store refuses every container connect with the
    /// hidden 404, and plain agent terminals keep using
    /// [`TerminalAuthorizer::authorize_connect`].
    ///
    /// # Errors
    ///
    /// 403 when the parent `connect` is denied, 404 for an unknown or
    /// foreign `container` value (`LDC20`), 409 for an ambiguous selector.
    async fn authorize_container_connect(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _parent_agent_id: Uuid,
        _container: &str,
    ) -> Result<TerminalConnect, ApiError> {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

/// Outcome of an authorized container terminal connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalConnect {
    /// Workspace grant evaluated on the parent agent.
    pub grant: TerminalGrant,
    /// Organization owning the workspace of the parent and the child.
    pub organization_id: Uuid,
    /// The agent the dial must target: the resolved child agent id.
    pub target_agent_id: Uuid,
}

/// Safe default that denies every terminal connection.
#[derive(Debug, Default)]
pub struct DenyTerminalAuthorizer;

#[async_trait]
impl TerminalAuthorizer for DenyTerminalAuthorizer {
    async fn authorize_connect(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace connect permission is required.",
        )))
    }

    async fn authorize_container_connect(
        &self,
        _user: &UserRecord,
        _token_scope: Option<crate::authorization::model::Scope>,
        _parent_agent_id: Uuid,
        _container: &str,
    ) -> Result<TerminalConnect, ApiError> {
        Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace connect permission is required.",
        )))
    }
}

/// Workspace ownership facts needed to evaluate the terminal `connect`
/// action for one agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentWorkspace {
    /// Workspace containing the agent.
    pub workspace_id: Uuid,
    /// Organization that owns the workspace (organization-scoped RBAC).
    pub organization_id: Uuid,
    /// User whose owned workspaces grant `connect` without any wider role.
    pub owner_id: Uuid,
}

/// Workspace ownership lookup behind [`RbacTerminalAuthorizer`]. Production
/// wires this to the organization-scoped workspace store; implementations
/// must fail closed for unknown agents.
#[async_trait]
pub trait WorkspaceDirectory: Send + Sync + 'static {
    /// Resolve the workspace owning `agent_id`.
    ///
    /// # Errors
    ///
    /// Returns a 404-shaped error for an unknown agent so terminal routes
    /// never leak which agent ids exist.
    async fn workspace_for_agent(&self, agent_id: Uuid) -> Result<AgentWorkspace, ApiError>;

    /// Resolve a terminal `container` selector to one devcontainer child of
    /// `parent_agent_id` (spec 38 section 10 item 1): by child agent id, or
    /// by child name unique among that parent's rows. Implementations
    /// answer the hidden 404 for unknown or foreign selectors and 409 for
    /// ambiguous ones. The default is fail-closed: a directory without a
    /// child store resolves no container, which only disables container
    /// terminals; agent terminals go through
    /// [`WorkspaceDirectory::workspace_for_agent`] unchanged.
    async fn resolve_container(
        &self,
        _parent_agent_id: Uuid,
        _container: &str,
    ) -> Result<ResolvedContainer, ApiError> {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

/// Fail-closed directory that knows no agents.
#[derive(Debug, Default)]
pub struct NoWorkspaceDirectory;

#[async_trait]
impl WorkspaceDirectory for NoWorkspaceDirectory {
    async fn workspace_for_agent(&self, _agent_id: Uuid) -> Result<AgentWorkspace, ApiError> {
        Err(ApiError::from(libredev_common::Error::not_found()))
    }
}

/// A devcontainer child agent resolved from a terminal `container`
/// selector. The ownership coordinates let the authorizer re-check that the
/// child is an owned row of the parent's own workspace and organization
/// (spec 38 section 10 item 2), defense-in-depth over the cascade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedContainer {
    /// Child agent id; the dial target for the terminal.
    pub agent_id: Uuid,
    /// Child agent name.
    pub name: String,
    /// Workspace owning the child.
    pub workspace_id: Uuid,
    /// Organization owning the child's workspace.
    pub organization_id: Uuid,
}

/// Workspace `connect` authorization: deployment owners and workspace owners
/// connect via the authn role model, every other principal through the
/// database role funnel (the same `Action::Connect` evaluation the
/// dial-ticket minter performs in `terminal_auth`), and everything else
/// receives the canonical forbidden error.
pub struct RbacTerminalAuthorizer {
    directory: Arc<dyn WorkspaceDirectory>,
    authz: crate::authorization::Authz,
}

impl std::fmt::Debug for RbacTerminalAuthorizer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RbacTerminalAuthorizer")
            .finish_non_exhaustive()
    }
}

impl RbacTerminalAuthorizer {
    /// Bind the authorizer to a workspace ownership lookup plus the role
    /// resolver backing database-granted `connect` (use
    /// [`crate::authorization::Authz::unwired`] to keep only the legacy
    /// ownership paths, as no-database fixtures do).
    #[must_use]
    pub fn new(directory: Arc<dyn WorkspaceDirectory>, authz: crate::authorization::Authz) -> Self {
        Self { directory, authz }
    }
}

#[async_trait]
impl TerminalAuthorizer for RbacTerminalAuthorizer {
    async fn authorize_connect(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        let workspace = self.directory.workspace_for_agent(agent_id).await?;
        self.evaluate_connect(user, token_scope, &workspace).await?;
        Ok(TerminalGrant {
            workspace_id: workspace.workspace_id,
        })
    }

    async fn authorize_container_connect(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        parent_agent_id: Uuid,
        container: &str,
    ) -> Result<TerminalConnect, ApiError> {
        let workspace = self.directory.workspace_for_agent(parent_agent_id).await?;
        // The parent `connect` action is the gate, evaluated before the
        // selector is resolved so a denied caller learns nothing about
        // which container values exist.
        self.evaluate_connect(user, token_scope, &workspace).await?;
        let child = self
            .directory
            .resolve_container(parent_agent_id, container)
            .await?;
        // Defense-in-depth ownership re-check (spec 38 section 10 item 2):
        // the child must be an owned row of the parent's own workspace and
        // organization. A non-owned child is indistinguishable from an
        // unknown one: the same hidden 404 (`LDC20`).
        if child.workspace_id != workspace.workspace_id
            || child.organization_id != workspace.organization_id
        {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        }
        Ok(TerminalConnect {
            grant: TerminalGrant {
                workspace_id: workspace.workspace_id,
            },
            organization_id: workspace.organization_id,
            target_agent_id: child.agent_id,
        })
    }
}

impl RbacTerminalAuthorizer {
    /// Evaluate the workspace `connect` action for one ownership fact set.
    /// `token_scope` is the bearer credential's resource allow-list: a
    /// ceiling evaluated before every role path, so an allow-listed token
    /// cannot reach a workspace outside its list even through the
    /// deployment- or workspace-owner floors.
    async fn evaluate_connect(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        workspace: &AgentWorkspace,
    ) -> Result<(), ApiError> {
        if let Some(token_scope) = &token_scope {
            if !token_scope.permits(
                crate::authorization::resources::WORKSPACE,
                crate::authorization::Action::Connect,
                Some(workspace.workspace_id),
            ) {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "Workspace connect permission is required.",
                )));
            }
        }
        // The deployment-owner shortcut honors
        // `disable_owner_role_workspace_execution`: with the flag set the
        // owner role no longer executes in FOREIGN workspaces through this
        // floor (the funnel below resolves with `deployment_owner = false`,
        // so a policy-disabled owner reaches a foreign workspace only
        // through a real role grant or ACL share). The workspace-owner floor
        // is independent of the flag: owners always keep their own rows.
        let owner_role_exec_disabled =
            crate::authorization::resolve::owner_role_workspace_execution_disabled();
        if (!owner_role_exec_disabled && user.role == Role::Owner) || workspace.owner_id == user.id {
            return Ok(());
        }
        // Database-bound roles (organization administrators, granted
        // auditors) connect through the shared funnel; the resource shape
        // matches the dial minter's exactly so both ends agree.
        let resource =
            crate::authorization::Resource::new(crate::authorization::resources::WORKSPACE)
                .with_id(workspace.workspace_id)
                .with_owner(workspace.owner_id)
                .in_org(workspace.organization_id);
        let decision = self
            .authz
            .check_user(
                user.id,
                false,
                crate::authorization::Action::Connect,
                &resource,
            )
            .await
            .map_err(crate::authorization::ResolveError::into_api_error)?;
        if decision.is_allow() {
            return Ok(());
        }
        Err(ApiError::from(libredev_common::Error::forbidden(
            "Workspace connect permission is required.",
        )))
    }
}

/// Response from the terminal ticket endpoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalTicketResponse {
    /// Opaque one-time credential accepted only by the terminal WebSocket.
    pub ticket: String,
    /// UTC expiry time.
    pub expires_at: DateTime<Utc>,
    /// Lifetime in seconds.
    pub expires_in_seconds: u64,
}

/// Browser-presented `container` and `container_user` query parameters that
/// turn an agent terminal into a devcontainer terminal (spec 38 section 10).
/// A request carries no selection when both fields are absent, and then the
/// agent terminal behaves exactly as before spec 38. The `container` value
/// is resolved server-side and never reaches the transport as a raw string.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TerminalSelection {
    /// `container`: child agent id, or child name unique among the
    /// parent's children.
    pub container: Option<String>,
    /// `container_user`: requested in-container user switch, pattern
    /// `[a-z0-9._-]{1,32}`. Validation is server-side; enforcement is the
    /// target agent's PTY host (a non-uid-0 agent answers the structured
    /// refusal surfaced as `LDC21`).
    pub container_user: Option<String>,
}

impl TerminalSelection {
    /// Whether the request presents neither selector.
    fn is_empty(&self) -> bool {
        self.container.is_none() && self.container_user.is_none()
    }
}

/// Facts describing one authorized terminal attach, plain or container.
/// The identity here is server-side authenticated (the WebSocket's user),
/// which is exactly what makes it the only trusted source for attributing
/// agent-reported `connection_logs` rows. The organization is derived from
/// the workspace row, not carried, so neither attach path has to plumb it.
#[derive(Clone, Copy, Debug)]
pub struct TerminalAttachFacts {
    /// Workspace of the target agent.
    pub workspace_id: Uuid,
    /// Agent the terminal dialed (the container child when selected).
    pub agent_id: Uuid,
    /// End user who opened the terminal.
    pub user_id: Uuid,
    /// Terminal session id carried on the WebSocket.
    pub session: Uuid,
}

/// Facts describing one authorized container terminal attach. Spec 38
/// section 13: a terminal attach is not an audit row; it is a connection-log
/// event that records the child agent id and the requested user.
#[derive(Clone, Copy, Debug)]
pub struct ContainerAttachFacts<'a> {
    /// Organization owning the workspace.
    pub organization_id: Uuid,
    /// Workspace of the parent and the child.
    pub workspace_id: Uuid,
    /// Parent agent the request addressed.
    pub parent_agent_id: Uuid,
    /// Resolved child agent the terminal dialed.
    pub agent_id: Uuid,
    /// End user who opened the terminal.
    pub user_id: Uuid,
    /// The `container` selector as presented.
    pub container: &'a str,
    /// The requested `container_user` switch, when present.
    pub container_user: Option<&'a str>,
    /// Terminal session id carried on the WebSocket.
    pub session: Uuid,
}

impl ContainerAttachFacts<'_> {
    /// The plain attach facts carried by a container attach.
    #[must_use]
    pub fn as_attach(&self) -> TerminalAttachFacts {
        TerminalAttachFacts {
            workspace_id: self.workspace_id,
            agent_id: self.agent_id,
            user_id: self.user_id,
            session: self.session,
        }
    }
}

/// Connection-log seam for terminal attaches. Recording happens after the
/// attach is authorized and dialed, so implementations must never fail the
/// terminal; a recording failure is logged, not surfaced.
#[async_trait]
pub trait TerminalConnectionLog: Send + Sync + 'static {
    /// Record one container terminal attach. Implementations that attribute
    /// end users should delegate to [`Self::record_attach`] rather than
    /// write a second `connection_logs` row: the agent's own PTY lifecycle
    /// report is the authoritative row, and the attach supplies its
    /// end-user attribution.
    async fn log_container_attach(&self, facts: &ContainerAttachFacts<'_>);

    /// Correlate an authorized terminal attach (any kind) with the
    /// agent-reported connection rows for its session, so `user_id` on
    /// those rows reflects this authenticated end user. Default no-op for
    /// stores without an attribution surface.
    async fn record_attach(&self, facts: &TerminalAttachFacts) {
        let _ = facts;
    }
}

/// Default that touches no database: records attaches as structured log
/// lines so unwired deployments still leave an operator-visible trail.
#[derive(Debug, Default)]
pub struct NoTerminalConnectionLog;

#[async_trait]
impl TerminalConnectionLog for NoTerminalConnectionLog {
    async fn log_container_attach(&self, facts: &ContainerAttachFacts<'_>) {
        tracing::info!(
            workspace_id = %facts.workspace_id,
            parent_agent_id = %facts.parent_agent_id,
            agent_id = %facts.agent_id,
            user_id = %facts.user_id,
            container = facts.container,
            container_user = facts.container_user.unwrap_or(""),
            session = %facts.session,
            "container terminal attached"
        );
    }

    async fn record_attach(&self, facts: &TerminalAttachFacts) {
        tracing::info!(
            workspace_id = %facts.workspace_id,
            agent_id = %facts.agent_id,
            user_id = %facts.user_id,
            session = %facts.session,
            "terminal attached"
        );
    }
}

/// Rolling window an attach attribution stays correlatable with late
/// agent-reported events. Terminal sessions outliving this window attribute
/// as unknown rather than inheriting a stale grant.
const ATTACH_ATTRIBUTION_RETENTION: Duration = Duration::from_secs(60 * 60 * 24);

/// Production connection-log writer: the attach path is the attribution
/// authority, not a row writer. `record_attach` stores the
/// authenticated `(agent, session) -> user` correlation in
/// `connection_log_attributions` (which the agent reporter reads when it
/// inserts the PTY/forward rows) and back-fills already-landed unattributed
/// rows for the same session — re-attaches therefore repair rows that
/// raced ahead of the grant. It no longer inserts its own
/// `reconnecting_pty` row: the agent-side PTY lifecycle report owns that
/// row, and a second server-side row per attach was a duplicate. The
/// requested `container_user` has no `connection_logs` column yet; until
/// the schema grows one it is recorded on the structured log line.
#[derive(Debug)]
pub struct SqlTerminalConnectionLog {
    pool: sqlx::PgPool,
}

impl SqlTerminalConnectionLog {
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl TerminalConnectionLog for SqlTerminalConnectionLog {
    async fn log_container_attach(&self, facts: &ContainerAttachFacts<'_>) {
        tracing::info!(
            agent_id = %facts.agent_id,
            user_id = %facts.user_id,
            container = facts.container,
            container_user = facts.container_user.unwrap_or(""),
            "container terminal connection logged"
        );
        self.record_attach(&facts.as_attach()).await;
    }

    async fn record_attach(&self, facts: &TerminalAttachFacts) {
        // The workspace row supplies the organization: attach paths that
        // never loaded it (plain terminals) cannot get it wrong, and an
        // unknown workspace silently records nothing (best-effort seam).
        let result = sqlx::query(
            "INSERT INTO connection_log_attributions \
             (agent_id, client_session_id, user_id, organization_id, workspace_id) \
             SELECT $1, $2, $3, w.organization_id, w.id FROM workspaces w \
             WHERE w.id = $4 \
             ON CONFLICT (agent_id, client_session_id) DO UPDATE \
               SET user_id = EXCLUDED.user_id, \
                   organization_id = EXCLUDED.organization_id, \
                   workspace_id = EXCLUDED.workspace_id, \
                   granted_at = now()",
        )
        .bind(facts.agent_id)
        .bind(facts.session.to_string())
        .bind(facts.user_id)
        .bind(facts.workspace_id)
        .execute(&self.pool)
        .await;
        if let Err(error) = result {
            tracing::warn!(
                error = %error,
                agent_id = %facts.agent_id,
                session = %facts.session,
                "terminal attach attribution insert failed"
            );
        }
        // Repair rows that landed before this (re-)attach supplied the
        // correlation. Only unattributed rows for this exact agent+session
        // match; the partial index from 0054 keeps the scan proportional.
        let repair = sqlx::query(
            "UPDATE connection_logs SET user_id = $1 \
              WHERE agent_id = $2 AND client_session_id = $3 AND user_id IS NULL",
        )
        .bind(facts.user_id)
        .bind(facts.agent_id)
        .bind(facts.session.to_string())
        .execute(&self.pool)
        .await;
        if let Err(error) = repair {
            tracing::warn!(
                error = %error,
                agent_id = %facts.agent_id,
                session = %facts.session,
                "terminal attach attribution repair failed"
            );
        }
        // Opportunistic TTL sweep: one indexed range delete per attach
        // keeps the table bounded without a background worker.
        let sweep = sqlx::query(
            "DELETE FROM connection_log_attributions \
              WHERE granted_at < now() - make_interval(secs => $1)",
        )
        .bind(f64::try_from(ATTACH_ATTRIBUTION_RETENTION.as_secs()).unwrap_or(86_400.0))
        .execute(&self.pool)
        .await;
        if let Err(error) = sweep {
            tracing::debug!(error = %error, "terminal attach attribution sweep failed");
        }
    }
}

#[derive(Clone)]
struct TicketEntry {
    user: UserRecord,
    user_id: Uuid,
    agent_id: Uuid,
    /// Agent the redeemed WebSocket must dial: the resolved container child
    /// for container tickets, the path agent otherwise.
    target_agent_id: Uuid,
    /// Selectors the ticket was minted with; redemption must present the
    /// same selection (or none).
    selection: Option<TerminalSelection>,
    workspace_id: Uuid,
    /// The minting credential's resource allow-list, carried through to
    /// redemption so the re-authorization and dial mint keep enforcing the
    /// issuing token's ceiling (the WebSocket itself presents no bearer).
    token_scope: Option<crate::authorization::model::Scope>,
    expires_at: Instant,
}

#[derive(Default)]
struct TicketStore {
    entries: HashMap<String, TicketEntry>,
}

/// Shared terminal dependencies and one-time ticket state.
pub struct TerminalService {
    dial: Arc<dyn PtyDial>,
    authorizer: Arc<dyn TerminalAuthorizer>,
    connection_log: Arc<dyn TerminalConnectionLog>,
    tickets: Mutex<TicketStore>,
    registry: Arc<TerminalConnectionRegistry>,
}

impl std::fmt::Debug for TerminalService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TerminalService")
            .field("live_connections", &self.registry.live())
            .finish_non_exhaustive()
    }
}

impl Default for TerminalService {
    fn default() -> Self {
        Self::new(
            Arc::new(UnavailablePtyDial),
            Arc::new(DenyTerminalAuthorizer),
        )
    }
}

impl TerminalService {
    /// Construct a service with explicit dial and authorization boundaries.
    #[must_use]
    pub fn new(dial: Arc<dyn PtyDial>, authorizer: Arc<dyn TerminalAuthorizer>) -> Self {
        Self {
            dial,
            authorizer,
            connection_log: Arc::new(NoTerminalConnectionLog),
            tickets: Mutex::new(TicketStore::default()),
            registry: Arc::new(TerminalConnectionRegistry::default()),
        }
    }

    /// Construct the service with the production dial transport installed
    /// and the fail-closed [`DenyTerminalAuthorizer`] kept as the
    /// authorization boundary. This is the injection seam for the mesh dial:
    /// mount the result with `AppState::with_terminal`, then replace the
    /// authorizer with a real [`TerminalAuthorizer`] before terminal routes
    /// can mint tickets. Without both, the service stays fail-closed.
    #[must_use]
    pub fn with_transport(dial: Arc<dyn PtyDial>) -> Self {
        Self::builder().transport(dial).build()
    }

    /// Builder seam: assembles a service boundary by boundary. Unset
    /// boundaries keep their fail-closed defaults ([`UnavailablePtyDial`]
    /// and [`DenyTerminalAuthorizer`]).
    #[must_use]
    pub fn builder() -> TerminalServiceBuilder {
        TerminalServiceBuilder::default()
    }

    /// Authenticate authorization and mint a one-time terminal-only ticket
    /// bound to `user.id`. The bound identity is enforced at redemption when
    /// the WebSocket also presents a session credential, and the ticket is
    /// consumed on first redemption attempt (success or refusal).
    ///
    /// # Errors
    ///
    /// Returns an authorization, entropy, or capacity error.
    ///
    /// # Panics
    ///
    /// Panics if the terminal ticket lock is poisoned.
    pub async fn issue_ticket(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalTicketResponse, ApiError> {
        self.issue_ticket_with_selection(user, token_scope, agent_id, None)
            .await
    }

    /// Mint a terminal ticket for a request that presented the `container`
    /// and/or `container_user` selectors (spec 38 section 10). The resolved
    /// dial target and the presented selectors bind to the ticket, so a
    /// redemption cannot switch either one. With `selection` absent this is
    /// the plain agent ticket path.
    ///
    /// # Errors
    ///
    /// Returns an authorization, entropy, or capacity error; container
    /// selectors add the 404/409 resolution outcomes.
    ///
    /// # Panics
    ///
    /// Panics if the terminal ticket lock is poisoned.
    pub async fn issue_ticket_with_selection(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
        selection: Option<TerminalSelection>,
    ) -> Result<TerminalTicketResponse, ApiError> {
        let selection = selection.filter(|selection| !selection.is_empty());
        let (grant, target_agent_id) = if let Some(container) = selection
            .as_ref()
            .and_then(|selection| selection.container.as_deref())
        {
            let connect = self
                .authorizer
                .authorize_container_connect(user, token_scope.clone(), agent_id, container)
                .await?;
            (connect.grant, connect.target_agent_id)
        } else {
            (
                self.authorizer
                    .authorize_connect(user, token_scope.clone(), agent_id)
                    .await?,
                agent_id,
            )
        };
        let (_, _, ticket) = tokens::mint("dl").map_err(token_error)?;
        let key = ticket_key(&ticket);
        let now = Instant::now();
        let mut store = self.tickets.lock().expect("terminal ticket lock poisoned");
        store.entries.retain(|_, entry| entry.expires_at > now);
        if store.entries.len() >= MAX_TICKETS {
            return Err(ApiError::from(libredev_common::Error::unavailable(
                "Too many pending terminal tickets.",
            )));
        }
        store.entries.insert(
            key,
            TicketEntry {
                user: user.clone(),
                user_id: user.id,
                agent_id,
                target_agent_id,
                selection,
                workspace_id: grant.workspace_id,
                token_scope,
                expires_at: now + TERMINAL_TICKET_TTL,
            },
        );
        Ok(TerminalTicketResponse {
            ticket,
            expires_at: Utc::now() + chrono::Duration::seconds(60),
            expires_in_seconds: TERMINAL_TICKET_TTL.as_secs(),
        })
    }

    fn consume_ticket(&self, raw: &str) -> Result<TicketEntry, ApiError> {
        let key = ticket_key(raw);
        let entry = self
            .tickets
            .lock()
            .expect("terminal ticket lock poisoned")
            .entries
            .remove(&key)
            .ok_or_else(unauthorized)?;
        if entry.expires_at <= Instant::now() {
            return Err(unauthorized());
        }
        Ok(entry)
    }

    pub(crate) fn connection_registry(&self) -> Arc<TerminalConnectionRegistry> {
        self.registry.clone()
    }

    /// Authorize a workspace connection through the same boundary used by
    /// terminal tickets and `WebSockets`. `token_scope` is the bearer
    /// credential's resource allow-list ceiling.
    pub(crate) async fn authorize_connect(
        &self,
        user: &UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<TerminalGrant, ApiError> {
        self.authorizer
            .authorize_connect(user, token_scope, agent_id)
            .await
    }

    /// Acquire a slot in the existing terminal connection registry.
    pub(crate) fn acquire_connection(
        &self,
        user_id: Uuid,
    ) -> Result<TerminalConnectionPermit, Response> {
        self.registry
            .try_acquire(user_id)
            .map_err(|()| connection_limit_response())
    }

    /// Associate a running connection task with its permit for force-drain.
    pub(crate) fn arm_connection(&self, permit: &TerminalConnectionPermit, abort: AbortHandle) {
        self.registry.arm(permit.id, abort);
    }
}

/// Fluent constructor for [`TerminalService`]. Every boundary is optional
/// and defaults to its fail-closed implementation, so a partially wired
/// deployment can never dial or mint tickets.
#[derive(Default)]
pub struct TerminalServiceBuilder {
    dial: Option<Arc<dyn PtyDial>>,
    authorizer: Option<Arc<dyn TerminalAuthorizer>>,
    connection_log: Option<Arc<dyn TerminalConnectionLog>>,
}

impl TerminalServiceBuilder {
    /// Inject the dial transport (mesh adapter in production, loopback or a
    /// recording fake in tests).
    #[must_use]
    pub fn transport(mut self, dial: Arc<dyn PtyDial>) -> Self {
        self.dial = Some(dial);
        self
    }

    /// Inject the workspace `connect` authorizer.
    #[must_use]
    pub fn authorizer(mut self, authorizer: Arc<dyn TerminalAuthorizer>) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Inject the container terminal connection log (production wires
    /// [`SqlTerminalConnectionLog`]; the default records structured log
    /// lines only).
    #[must_use]
    pub fn connection_log(mut self, connection_log: Arc<dyn TerminalConnectionLog>) -> Self {
        self.connection_log = Some(connection_log);
        self
    }

    /// Assemble the service, defaulting unset boundaries to
    /// [`UnavailablePtyDial`] and [`DenyTerminalAuthorizer`].
    #[must_use]
    pub fn build(self) -> TerminalService {
        TerminalService {
            dial: self.dial.unwrap_or_else(|| Arc::new(UnavailablePtyDial)),
            authorizer: self
                .authorizer
                .unwrap_or_else(|| Arc::new(DenyTerminalAuthorizer)),
            connection_log: self
                .connection_log
                .unwrap_or_else(|| Arc::new(NoTerminalConnectionLog)),
            tickets: Mutex::new(TicketStore::default()),
            registry: Arc::new(TerminalConnectionRegistry::default()),
        }
    }
}

fn ticket_key(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Mount the terminal ticket and WebSocket routes.
pub fn terminal_routes() -> Router<AppState> {
    Router::new()
        .route("/agents/{agent_id}/terminal/ticket", post(issue_ticket))
        .route("/agents/{agent_id}/terminal", get(terminal_websocket))
}

/// The optional `container` and `container_user` selectors presented to the
/// ticket endpoint. Unknown query parameters are ignored: the ticket POST
/// only ever defines these two.
struct TicketQuery {
    selection: Option<TerminalSelection>,
}

impl FromRequestParts<AppState> for TicketQuery {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(
            parse_ticket_query(parts.uri.query()).map(|selection| Self { selection }),
        )
    }
}

fn parse_ticket_query(raw: Option<&str>) -> Result<Option<TerminalSelection>, ApiError> {
    let mut container = None;
    let mut container_user = None;
    for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "container" => {
                if container.is_some() {
                    return Err(validation("Duplicate terminal container parameter."));
                }
                container = Some(value.into_owned());
            }
            "container_user" => {
                if container_user.is_some() {
                    return Err(validation("Duplicate terminal container user parameter."));
                }
                container_user = Some(value.into_owned());
            }
            _ => {}
        }
    }
    let selection = TerminalSelection {
        container: validate_container(container)?,
        container_user: validate_container_user(container_user)?,
    };
    Ok((!selection.is_empty()).then_some(selection))
}

async fn issue_ticket(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    auth: AuthContext,
    query: TicketQuery,
) -> Response {
    match issue_ticket_inner(&state, &agent_id, &auth, query.selection).await {
        Ok(ticket) => {
            let mut response = axum::Json(ticket).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => error.into_response(),
    }
}

async fn issue_ticket_inner(
    state: &AppState,
    raw_agent_id: &str,
    auth: &AuthContext,
    selection: Option<TerminalSelection>,
) -> Result<TerminalTicketResponse, ApiError> {
    // Opening a terminal is a connection-plane action: every bearer token
    // must carry `connection:use` (session tokens hold `libredev:all` and
    // pass), and its resource allow-list is carried through the ticket so
    // redemption and the dial mint enforce the same ceiling.
    auth.require_scope("connection:use")?;
    let agent_id = parse_agent_id(raw_agent_id)?;
    // Browser-only connection policy: a non-browser credential (bearer PAT,
    // token echo header) never obtains a terminal ticket when the deployment
    // or the agent's template is browser-only; the dashboard mints tickets
    // with its cookie session and is unaffected. Gating at issuance is
    // sufficient — the WebSocket rides the ticket, so a non-browser client
    // cannot reach redemption at all.
    crate::connection_policy::refuse_non_browser(state, auth, agent_id).await?;
    state
        .terminal
        .issue_ticket_with_selection(&auth.user, auth.authorization_scope(), agent_id, selection)
        .await
}

async fn terminal_websocket(
    State(state): State<AppState>,
    Path(raw_agent_id): Path<String>,
    request: axum::extract::Request,
) -> Response {
    match terminal_websocket_inner(state, &raw_agent_id, request).await {
        Ok(response) | Err(response) => response,
    }
}

async fn terminal_websocket_inner(
    state: AppState,
    raw_agent_id: &str,
    request: axum::extract::Request,
) -> Result<Response, Response> {
    let (mut parts, _) = request.into_parts();
    let auth_service = parts
        .extensions
        .get::<AuthService>()
        .cloned()
        .ok_or_else(|| internal_error("Authentication service is not mounted.").into_response())?;
    let presented_ticket = query_value(parts.uri.query(), "ticket").map_err(api_response)?;
    let ticket = match presented_ticket.as_deref() {
        Some(raw) => Some(state.terminal.consume_ticket(raw).map_err(api_response)?),
        None => None,
    };
    // A terminal ticket is the browser's only credential for a cross-origin
    // WebSocket (browsers cannot set headers), so it stands alone when no
    // ambient session is presented. When a session credential is also sent
    // (e.g. a same-site cookie), the redeeming principal must match the
    // principal the ticket was minted for; otherwise a leaked ticket URL
    // would let another signed-in user open the victim's terminal.
    let ambient = if presents_session_credential(&parts) {
        let context = require_session(&auth_service, &parts)
            .await
            .map_err(api_response)?;
        // A credential presented directly at the redemption entry (not via
        // a ticket) is itself connection-plane traffic and must carry
        // `connection:use`; session cookies hold `libredev:all` and pass.
        context
            .require_scope("connection:use")
            .map_err(api_response)?;
        Some(context)
    } else {
        None
    };
    // An ambient bearer credential (rare on this route; normally the
    // session cookie) carries its own allow-list on top of the ticket's.
    let ambient_scope = ambient
        .as_ref()
        .and_then(|context| context.authorization_scope());
    let user = match (&ticket, ambient) {
        (Some(entry), Some(context)) if context.user.id != entry.user_id => {
            // The ticket was already consumed above; a mismatched principal
            // must never fall back to the ticket's bound identity.
            return Err(unauthorized().into_response());
        }
        (Some(entry), _) => entry.user.clone(),
        (None, Some(context)) => context.user,
        (None, None) => return Err(unauthorized().into_response()),
    };
    let agent_id = parse_agent_id(raw_agent_id).map_err(api_response)?;
    let query = TerminalQuery::parse(parts.uri.query()).map_err(api_response)?;
    if let Some(entry) = &ticket
        && entry.agent_id != agent_id
    {
        return Err(unauthorized().into_response());
    }
    if !origin_allowed(&parts.headers, &state.config) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "Terminal origin is not allowed.",
        ))
        .into_response());
    }
    let selection = query.selection.clone();
    // Re-authorization at redemption runs under the ticket's mint-time
    // allow-list ceiling (the ticket, not a bearer, is this route's usual
    // credential), so a ticket minted by a resource-scoped token can never
    // be redeemed against another workspace.
    let ticket_scope = ticket.as_ref().and_then(|entry| entry.token_scope.clone());
    let (grant, target_agent_id, container_organization_id) = if let Some(container) = selection
        .as_ref()
        .and_then(|selection| selection.container.as_deref())
    {
        let connect = state
            .terminal
            .authorizer
            .authorize_container_connect(&user, ticket_scope.clone(), agent_id, container)
            .await
            .map_err(api_response)?;
        (
            connect.grant,
            connect.target_agent_id,
            Some(connect.organization_id),
        )
    } else {
        (
            state
                .terminal
                .authorizer
                .authorize_connect(&user, ticket_scope.clone(), agent_id)
                .await
                .map_err(api_response)?,
            agent_id,
            None,
        )
    };
    if let Some(entry) = &ticket
        && (entry.workspace_id != grant.workspace_id
            || entry.target_agent_id != target_agent_id
            || entry.selection != selection)
    {
        return Err(unauthorized().into_response());
    }
    // An ambient bearer token's allow-list caps this dial too.
    if let Some(ambient_scope) = &ambient_scope {
        if !ambient_scope.permits(
            crate::authorization::resources::WORKSPACE,
            crate::authorization::Action::Connect,
            Some(grant.workspace_id),
        ) {
            return Err(unauthorized().into_response());
        }
    }
    let dial_scope = ticket_scope.or(ambient_scope);
    let init = query.init().map_err(api_response)?;
    let init_frame = encode_terminal_init(&init).map_err(|error| {
        ApiError::from(libredev_common::Error::validation(error.to_string())).into_response()
    })?;
    let permit = state
        .terminal
        .registry
        .try_acquire(user.id)
        .map_err(|()| connection_limit_response())?;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(IntoResponse::into_response)?;
    let connection = state
        .terminal
        .dial
        .dial_for_user(&user, dial_scope, target_agent_id)
        .await
        .map_err(|error| {
            ApiError::from(
                libredev_common::Error::unavailable("Terminal is unavailable.").with_detail(error),
            )
            .into_response()
        })?;
    let container = selection
        .as_ref()
        .and_then(|selection| selection.container.as_deref());
    if let Some((organization_id, container)) = container_organization_id.zip(container) {
        // Spec 38 section 13: a terminal attach is a connection-log event
        // recording the child agent id and the requested user, not an
        // audit row. The implementation records the end-user attribution
        // for the agent-reported row rather than a second row. Recording
        // failures never fail the attach.
        let facts = ContainerAttachFacts {
            organization_id,
            workspace_id: grant.workspace_id,
            parent_agent_id: agent_id,
            agent_id: target_agent_id,
            user_id: user.id,
            container,
            container_user: selection
                .as_ref()
                .and_then(|selection| selection.container_user.as_deref()),
            session: init.session,
        };
        state
            .terminal
            .connection_log
            .log_container_attach(&facts)
            .await;
    } else {
        // Every authorized attach is the attribution source for the
        // agent-reported PTY row of this session (0054): the correlation
        // must exist before the agent's connect event lands, so it is
        // written here at the server's own authenticated boundary.
        state
            .terminal
            .connection_log
            .record_attach(&TerminalAttachFacts {
                workspace_id: grant.workspace_id,
                agent_id: target_agent_id,
                user_id: user.id,
                session: init.session,
            })
            .await;
    }
    // Usage accounting: an authorized terminal attach (or container attach)
    // is live usage — it extends the workspace's autostop deadline and
    // dormancy clock so actively-worked-on sessions are never stopped as
    // idle. The workspace id comes from the authorized grant. Best-effort:
    // a degraded usage path never fails the already-authorized session.
    crate::workspaces::usage::bump_best_effort(
        state.db.as_ref(),
        crate::workspaces::usage::ActivityFacts {
            workspace_id: grant.workspace_id,
            agent_id: Some(target_agent_id),
            user_id: Some(user.id),
        },
        crate::workspaces::usage::ActivitySource::Terminal,
    )
    .await;
    let service = state.terminal.clone();
    Ok(upgrade
        .protocols([AUTH_PROTOCOL])
        .max_message_size(MAX_INBOUND_BYTES)
        .max_frame_size(MAX_INBOUND_BYTES)
        .max_write_buffer_size(2 * MAX_INBOUND_BYTES)
        .on_upgrade(move |socket| async move {
            let permit = Arc::new(permit);
            let task = tokio::spawn(run_connection(
                socket,
                connection,
                init,
                init_frame,
                permit.clone(),
            ));
            service.registry.arm(permit.id, task.abort_handle());
            let _ = task.await;
        }))
}

#[derive(Debug)]
struct TerminalQuery {
    session: Uuid,
    cols: u16,
    rows: u16,
    shell: Option<String>,
    app: Option<String>,
    selection: Option<TerminalSelection>,
}

impl TerminalQuery {
    fn parse(raw: Option<&str>) -> Result<Self, ApiError> {
        if raw.is_some_and(|query| query.len() > MAX_CONTROL_BYTES) {
            return Err(validation("Terminal query is too large."));
        }
        let mut values: HashMap<String, String> = HashMap::new();
        for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            if !matches!(
                key.as_ref(),
                "session"
                    | "cols"
                    | "rows"
                    | "shell"
                    | "app"
                    | "ticket"
                    | "container"
                    | "container_user"
            ) {
                return Err(validation("Unknown terminal query parameter."));
            }
            if values
                .insert(key.into_owned(), value.into_owned())
                .is_some()
            {
                return Err(validation("Duplicate terminal query parameter."));
            }
        }
        let session = values
            .get("session")
            .ok_or_else(|| validation("Terminal session is required."))?
            .parse()
            .map_err(|_| validation("Terminal session must be a UUID."))?;
        let cols = dimension(&values, "cols", 80)?;
        let rows = dimension(&values, "rows", 24)?;
        let shell = selector(&values, "shell")?;
        let app = selector(&values, "app")?;
        if shell.is_some() && app.is_some() {
            return Err(validation("Choose either a shell or an app, not both."));
        }
        let selection = TerminalSelection {
            container: validate_container(values.get("container").cloned())?,
            container_user: validate_container_user(values.get("container_user").cloned())?,
        };
        Ok(Self {
            session,
            cols,
            rows,
            shell,
            app,
            selection: (!selection.is_empty()).then_some(selection),
        })
    }

    fn init(&self) -> Result<TerminalInit, ApiError> {
        validate_dimensions(self.cols, self.rows)?;
        Ok(TerminalInit {
            session: self.session,
            cols: self.cols,
            rows: self.rows,
            shell: self.shell.clone(),
            app: self.app.clone(),
            // The `container_user` switch rides the init frame as `user`
            // (spec 38 section 10 item 4). Enforcement is the target agent
            // (uid 0 or the `user-switch-unavailable` refusal, `LDC21`);
            // the server only validated the pattern. The field is skipped
            // when unset, so selector-free frames serialize unchanged.
            user: self
                .selection
                .as_ref()
                .and_then(|selection| selection.container_user.clone()),
        })
    }
}

fn dimension(values: &HashMap<String, String>, key: &str, default: u16) -> Result<u16, ApiError> {
    let Some(raw) = values.get(key) else {
        return Ok(default);
    };
    let value = raw
        .parse::<u16>()
        .map_err(|_| validation("Terminal dimensions must be integers."))?;
    validate_dimensions(
        if key == "cols" { value } else { 1 },
        if key == "rows" { value } else { 1 },
    )?;
    Ok(value)
}

fn selector(values: &HashMap<String, String>, key: &str) -> Result<Option<String>, ApiError> {
    let Some(value) = values.get(key) else {
        return Ok(None);
    };
    if value.is_empty()
        || value.len() > 256
        || value.contains('\0')
        || value.chars().any(char::is_whitespace)
    {
        return Err(validation("Terminal shell and app selectors are invalid."));
    }
    Ok(Some(value.clone()))
}

/// Validate the shape of a `container` selector: a non-empty opaque value
/// that is resolved server-side to a child agent id or unique child name.
/// Whether it resolves at all is authorization's answer (404 `LDC20`), not
/// the query parser's.
fn validate_container(value: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_empty()
        || value.len() > 256
        || value.contains('\0')
        || value.contains(char::is_whitespace)
    {
        return Err(validation("Terminal container selectors are invalid."));
    }
    Ok(Some(value))
}

/// Enforce the `container_user` pattern `[a-z0-9._-]{1,32}` (spec 38
/// section 10 item 4). Anything else is `VALIDATION_FAILED`; enforcement of
/// the switch itself is the target agent's job.
fn validate_container_user(value: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let valid = value.len() <= 32
        && !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        });
    if !valid {
        return Err(validation("Terminal container users are invalid."));
    }
    Ok(Some(value))
}

fn validate_dimensions(cols: u16, rows: u16) -> Result<(), ApiError> {
    if cols == 0 || rows == 0 || cols > MAX_DIMENSION || rows > MAX_DIMENSION {
        return Err(validation(
            "Terminal dimensions must be between 1 and 1000.",
        ));
    }
    Ok(())
}

fn query_value(raw: Option<&str>, name: &str) -> Result<Option<String>, ApiError> {
    let mut found = None;
    for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        if key == name {
            if found.is_some() {
                return Err(validation("Duplicate terminal ticket."));
            }
            found = Some(value.into_owned());
        }
    }
    Ok(found)
}

pub(crate) fn parse_agent_id(raw: &str) -> Result<Uuid, ApiError> {
    raw.parse()
        .map_err(|_| validation("Agent id must be a UUID."))
}

pub(crate) fn origin_allowed(
    headers: &axum::http::HeaderMap,
    config: &libredev_config::Deployment,
) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Some(origin_url) = origin
        .to_str()
        .ok()
        .and_then(|value| url::Url::parse(value).ok())
    else {
        return false;
    };
    if !matches!(origin_url.scheme(), "http" | "https") {
        return false;
    }
    if config
        .wildcard_domain
        .as_deref()
        .is_some_and(|domain| crate::middleware::cors::origin_matches(origin, domain))
    {
        return true;
    }
    if let Some(access_url) = &config.access_url
        && same_url_origin(&origin_url, access_url)
    {
        return true;
    }
    headers
        .get(header::HOST)
        .is_some_and(|host| same_host_origin(&origin_url, host))
}

fn same_url_origin(left: &url::Url, right: &url::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str().map(str::to_lowercase) == right.host_str().map(str::to_lowercase)
        && left.port_or_known_default() == right.port_or_known_default()
}

fn same_host_origin(origin: &url::Url, host: &HeaderValue) -> bool {
    let Ok(host) = host.to_str() else {
        return false;
    };
    let Ok(authority) = url::Url::parse(&format!("http://{host}")) else {
        return false;
    };
    if origin.host_str().map(str::to_lowercase) != authority.host_str().map(str::to_lowercase) {
        return false;
    }
    match (origin.port(), authority.port()) {
        (Some(origin_port), Some(host_port)) => origin_port == host_port,
        (Some(origin_port), None) => {
            let default_port = if origin.scheme() == "https" { 443 } else { 80 };
            origin_port == default_port
        }
        (None, Some(host_port)) => origin.port_or_known_default() == Some(host_port),
        (None, None) => true,
    }
}

/// Whether the request presents ambient session credentials (bearer, token
/// echo header, or session cookie), mirroring the sources authn's
/// `require_session` accepts. Terminal tickets are the only accepted
/// credential when this is false.
fn presents_session_credential(parts: &axum::http::request::Parts) -> bool {
    if parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split_once(' ').is_some_and(|(scheme, secret)| {
                scheme.eq_ignore_ascii_case("bearer") && !secret.is_empty()
            })
        })
    {
        return true;
    }
    if parts
        .headers
        .get(axum::http::HeaderName::from_static(TOKEN_ECHO_HEADER))
        .is_some_and(|value| !value.as_bytes().is_empty())
    {
        return true;
    }
    parts
        .headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .any(|pair| {
            pair.split_once('=')
                .is_some_and(|(key, value)| key == SESSION_COOKIE && !value.is_empty())
        })
}

async fn run_connection(
    socket: WebSocket,
    mut connection: PtyConnection,
    init: TerminalInit,
    init_frame: Vec<u8>,
    permit: Arc<TerminalConnectionPermit>,
) {
    let (writer, mut reader) = socket.split();
    let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE);
    let mut writer_task = AbortOnDrop(tokio::spawn(write_messages(writer, writer_rx)));
    if send_command(&connection.commands, PtyCommand::Init(init_frame))
        .await
        .is_err()
    {
        return;
    }
    let result = pump_messages(
        &mut reader,
        &mut connection,
        &writer_tx,
        &permit,
        init.session,
    )
    .await;
    drop(writer_tx);
    if result == PumpOutcome::Failed {
        writer_task.0.abort();
    }
    let _ = tokio::time::timeout(WRITE_TIMEOUT, &mut writer_task.0).await;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PumpOutcome {
    Closed,
    Failed,
}

async fn pump_messages(
    reader: &mut futures_util::stream::SplitStream<WebSocket>,
    connection: &mut PtyConnection,
    writer: &mpsc::Sender<Message>,
    permit: &TerminalConnectionPermit,
    session: Uuid,
) -> PumpOutcome {
    let mut close = permit.close.clone();
    let mut ping = tokio::time::interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    let mut last_pong = Instant::now();
    let mut input_rate = InputRate::default();
    loop {
        if last_pong.elapsed() >= PONG_TIMEOUT {
            return send_close(writer, 1008, "pong timeout").await;
        }
        tokio::select! {
            changed = close.changed() => {
                if changed.is_err() {
                    return PumpOutcome::Closed;
                }
                let signal = *close.borrow_and_update();
                match signal {
                    CloseSignal::None => {}
                    CloseSignal::Graceful => return send_close(writer, 1001, "server shutting down").await,
                    CloseSignal::Force => return PumpOutcome::Failed,
                }
            }
            () = writer.closed() => return PumpOutcome::Failed,
            _ = ping.tick() => {
                if enqueue(writer, Message::Ping(Vec::new().into())).await.is_err() {
                    return PumpOutcome::Failed;
                }
            }
            message = reader.next() => {
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        if !input_rate.accept(bytes.len()) {
                            return send_close(writer, 1008, "terminal input rate exceeded").await;
                        }
                        if send_command(&connection.commands, PtyCommand::Input(bytes.to_vec())).await.is_err() {
                            return send_close(writer, 1011, "terminal host unavailable").await;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if let Err(outcome) = handle_control_text(&text, connection, writer).await {
                            return outcome;
                        }
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        if enqueue(writer, Message::Pong(bytes)).await.is_err() {
                            return PumpOutcome::Failed;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => last_pong = Instant::now(),
                    Some(Ok(Message::Close(frame))) => {
                        let _ = enqueue(writer, Message::Close(frame)).await;
                        return PumpOutcome::Closed;
                    }
                    Some(Err(_)) | None => return PumpOutcome::Closed,
                }
            }
            event = connection.events.recv() => {
                match event {
                    Some(PtyEvent::Ready { session: ready_session }) if ready_session == session => {
                        let control = TerminalControl::Ready { session };
                        match control_message(&control) {
                            Ok(message) => {
                                if enqueue(writer, message).await.is_err() {
                                    return PumpOutcome::Failed;
                                }
                            }
                            Err(_) => return PumpOutcome::Failed,
                        }
                    }
                    Some(PtyEvent::Ready { .. }) => {
                        return send_close(writer, 1008, "terminal session mismatch").await;
                    }
                    Some(PtyEvent::Output(bytes)) => {
                        for chunk in bytes.chunks(MAX_OUTPUT_CHUNK) {
                            if enqueue(writer, Message::Binary(chunk.to_vec().into())).await.is_err() {
                                return PumpOutcome::Failed;
                            }
                        }
                    }
                    Some(PtyEvent::Exit { code }) => {
                        let control = TerminalControl::Exit { code };
                        match control_message(&control) {
                            Ok(message) => {
                                if enqueue(writer, message).await.is_err() {
                                    return PumpOutcome::Failed;
                                }
                            }
                            Err(_) => return PumpOutcome::Failed,
                        }
                        let reason = code.map_or_else(String::new, |code| code.to_string());
                        return send_close(writer, TERMINAL_EXIT_CLOSE_CODE, &reason).await;
                    }
                    None => return send_close(writer, 1011, "terminal stream ended").await,
                }
            }
        }
    }
}

async fn handle_control_text(
    text: &str,
    connection: &PtyConnection,
    writer: &mpsc::Sender<Message>,
) -> Result<(), PumpOutcome> {
    if text.len() > MAX_CONTROL_BYTES {
        return Err(send_close(writer, 1009, "control frame too large").await);
    }
    let Ok(control) = serde_json::from_str::<TerminalControl>(text) else {
        return Err(send_close(writer, 1008, "invalid control frame").await);
    };
    match control {
        TerminalControl::Resize { cols, rows } => {
            if validate_dimensions(cols, rows).is_err() {
                return Err(send_close(writer, 1008, "invalid terminal dimensions").await);
            }
            if send_command(&connection.commands, PtyCommand::Resize { cols, rows })
                .await
                .is_err()
            {
                return Err(send_close(writer, 1011, "terminal host unavailable").await);
            }
        }
        TerminalControl::Ready { .. } | TerminalControl::Exit { .. } => {
            return Err(send_close(writer, 1008, "control frame is server-only").await);
        }
    }
    Ok(())
}

fn control_message(control: &TerminalControl) -> Result<Message, serde_json::Error> {
    serde_json::to_string(control).map(|text| Message::Text(text.into()))
}

async fn enqueue(writer: &mpsc::Sender<Message>, message: Message) -> Result<(), ()> {
    match tokio::time::timeout(WRITE_TIMEOUT, writer.send(message)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

async fn send_command(commands: &mpsc::Sender<PtyCommand>, command: PtyCommand) -> Result<(), ()> {
    match tokio::time::timeout(WRITE_TIMEOUT, commands.send(command)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

async fn send_close(writer: &mpsc::Sender<Message>, code: u16, reason: &str) -> PumpOutcome {
    let frame = CloseFrame {
        code,
        reason: reason.to_owned().into(),
    };
    if enqueue(writer, Message::Close(Some(frame))).await.is_err() {
        PumpOutcome::Failed
    } else {
        PumpOutcome::Closed
    }
}

async fn write_messages(
    mut writer: futures_util::stream::SplitSink<WebSocket, Message>,
    mut messages: mpsc::Receiver<Message>,
) {
    while let Some(message) = messages.recv().await {
        match tokio::time::timeout(WRITE_TIMEOUT, writer.send(message)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return,
        }
    }
    let _ = writer.close().await;
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
struct InputRate {
    allowance: f64,
    updated: Instant,
}

impl Default for InputRate {
    fn default() -> Self {
        Self {
            allowance: f64::from(MAX_INPUT_BYTES_PER_SECOND),
            updated: Instant::now(),
        }
    }
}

impl InputRate {
    fn accept(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        let refill =
            now.duration_since(self.updated).as_secs_f64() * f64::from(MAX_INPUT_BYTES_PER_SECOND);
        self.allowance = (self.allowance + refill).min(f64::from(MAX_INPUT_BYTES_PER_SECOND));
        self.updated = now;
        let bytes = f64::from(u32::try_from(bytes).unwrap_or(u32::MAX));
        if bytes > self.allowance {
            return false;
        }
        self.allowance -= bytes;
        true
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CloseSignal {
    #[default]
    None,
    Graceful,
    Force,
}

struct ConnectionEntry {
    close: watch::Sender<CloseSignal>,
    abort: Option<AbortHandle>,
}

#[derive(Default)]
struct RegistryState {
    next_id: u64,
    connections: HashMap<u64, ConnectionEntry>,
    per_user: HashMap<Uuid, usize>,
}

/// Live terminal connection accounting and drain signals.
pub struct TerminalConnectionRegistry {
    state: Mutex<RegistryState>,
    idle: Notify,
}

impl std::fmt::Debug for TerminalConnectionRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TerminalConnectionRegistry")
            .field("live", &self.live())
            .finish()
    }
}

impl Default for TerminalConnectionRegistry {
    fn default() -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
            idle: Notify::new(),
        }
    }
}

impl TerminalConnectionRegistry {
    fn try_acquire(self: &Arc<Self>, user_id: Uuid) -> Result<TerminalConnectionPermit, ()> {
        let (close, receiver) = watch::channel(CloseSignal::None);
        let mut state = self.state.lock().expect("terminal registry lock poisoned");
        let user_connections = state.per_user.get(&user_id).copied().unwrap_or(0);
        if state.connections.len() >= MAX_CONNECTIONS
            || user_connections >= MAX_CONNECTIONS_PER_USER
        {
            return Err(());
        }
        state.next_id = state.next_id.wrapping_add(1);
        let id = state.next_id;
        state
            .connections
            .insert(id, ConnectionEntry { close, abort: None });
        state.per_user.insert(user_id, user_connections + 1);
        drop(state);
        Ok(TerminalConnectionPermit {
            id,
            user_id,
            registry: self.clone(),
            close: receiver,
        })
    }

    fn arm(&self, id: u64, abort: AbortHandle) {
        if let Some(entry) = self
            .state
            .lock()
            .expect("terminal registry lock poisoned")
            .connections
            .get_mut(&id)
        {
            entry.abort = Some(abort);
        }
    }

    fn remove(&self, id: u64, user_id: Uuid) {
        let mut state = self.state.lock().expect("terminal registry lock poisoned");
        state.connections.remove(&id);
        if let Some(count) = state.per_user.get_mut(&user_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_user.remove(&user_id);
            }
        }
        drop(state);
        self.idle.notify_waiters();
    }
}

#[async_trait]
impl ConnectionRegistry for TerminalConnectionRegistry {
    fn close_all(&self) {
        let state = self.state.lock().expect("terminal registry lock poisoned");
        for entry in state.connections.values() {
            entry.close.send_if_modified(|signal| {
                if *signal == CloseSignal::None {
                    *signal = CloseSignal::Graceful;
                    true
                } else {
                    false
                }
            });
        }
    }

    fn force_close(&self) {
        let abort = {
            let state = self.state.lock().expect("terminal registry lock poisoned");
            state
                .connections
                .values()
                .map(|entry| {
                    entry.close.send_replace(CloseSignal::Force);
                    entry.abort.clone()
                })
                .collect::<Vec<_>>()
        };
        for handle in abort.into_iter().flatten() {
            handle.abort();
        }
    }

    fn live(&self) -> usize {
        self.state
            .lock()
            .expect("terminal registry lock poisoned")
            .connections
            .len()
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

pub(crate) struct TerminalConnectionPermit {
    id: u64,
    user_id: Uuid,
    registry: Arc<TerminalConnectionRegistry>,
    close: watch::Receiver<CloseSignal>,
}

impl TerminalConnectionPermit {
    pub(crate) fn close_signal(&self) -> watch::Receiver<CloseSignal> {
        self.close.clone()
    }
}

impl Drop for TerminalConnectionPermit {
    fn drop(&mut self) {
        self.registry.remove(self.id, self.user_id);
    }
}

pub(crate) struct CompositeRegistry {
    first: Arc<dyn ConnectionRegistry>,
    second: Arc<dyn ConnectionRegistry>,
}

impl CompositeRegistry {
    pub(crate) fn new(
        first: Arc<dyn ConnectionRegistry>,
        second: Arc<dyn ConnectionRegistry>,
    ) -> Self {
        Self { first, second }
    }
}

#[async_trait]
impl ConnectionRegistry for CompositeRegistry {
    fn close_all(&self) {
        self.first.close_all();
        self.second.close_all();
    }

    fn force_close(&self) {
        self.first.force_close();
        self.second.force_close();
    }

    fn live(&self) -> usize {
        self.first.live().saturating_add(self.second.live())
    }

    async fn wait_idle(&self) {
        tokio::join!(self.first.wait_idle(), self.second.wait_idle());
    }
}

fn connection_limit_response() -> Response {
    let mut response = ApiError::from(libredev_common::Error::unavailable(
        "Too many terminal connections.",
    ))
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    response
}

fn unauthorized() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "Authentication required.",
    ))
}

fn validation(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::validation(message))
}

fn internal_error(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::internal(message))
}

fn api_response(error: ApiError) -> Response {
    error.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::{InMemoryAuthStore, store::Role};
    use axum::http::StatusCode;

    async fn user() -> UserRecord {
        let store = InMemoryAuthStore::new();
        crate::authn::AuthStore::create_user(
            &store,
            "ada@example.com",
            "ada",
            "not-a-password-hash",
            Role::Owner,
        )
        .await
        .expect("create user")
    }

    #[tokio::test(start_paused = true)]
    async fn tickets_are_single_use_and_expire() {
        struct Allow;
        #[async_trait]
        impl TerminalAuthorizer for Allow {
            async fn authorize_connect(
                &self,
                _user: &UserRecord,
                _token_scope: Option<crate::authorization::model::Scope>,
                _agent_id: Uuid,
            ) -> Result<TerminalGrant, ApiError> {
                Ok(TerminalGrant {
                    workspace_id: Uuid::nil(),
                })
            }
        }
        let service = TerminalService::new(Arc::new(UnavailablePtyDial), Arc::new(Allow));
        let user = user().await;
        let agent_id = Uuid::new_v4();
        let issued = service
            .issue_ticket(&user, None, agent_id)
            .await
            .expect("ticket");
        assert!(issued.ticket.starts_with("ldv_dl_"));
        assert_eq!(issued.expires_in_seconds, 60);
        let consumed = service.consume_ticket(&issued.ticket).expect("first use");
        assert_eq!(consumed.agent_id, agent_id);
        assert!(service.consume_ticket(&issued.ticket).is_err());

        let expiring = service
            .issue_ticket(&user, None, agent_id)
            .await
            .expect("ticket");
        tokio::time::advance(TERMINAL_TICKET_TTL + Duration::from_secs(1)).await;
        assert!(service.consume_ticket(&expiring.ticket).is_err());
    }

    async fn member() -> UserRecord {
        let store = InMemoryAuthStore::new();
        crate::authn::AuthStore::create_user(
            &store,
            "bob@example.com",
            "bob",
            "not-a-password-hash",
            Role::Member,
        )
        .await
        .expect("create member")
    }

    fn directory() -> Arc<dyn WorkspaceDirectory> {
        struct Fixed {
            agent_id: Uuid,
            workspace: AgentWorkspace,
        }
        #[async_trait]
        impl WorkspaceDirectory for Fixed {
            async fn workspace_for_agent(
                &self,
                agent_id: Uuid,
            ) -> Result<AgentWorkspace, ApiError> {
                if agent_id == self.agent_id {
                    Ok(self.workspace)
                } else {
                    Err(ApiError::from(libredev_common::Error::not_found()))
                }
            }
        }
        let agent_id = Uuid::max();
        Arc::new(Fixed {
            workspace: AgentWorkspace {
                workspace_id: Uuid::new_v4(),
                organization_id: Uuid::new_v4(),
                owner_id: Uuid::max(),
            },
            agent_id,
        })
    }

    #[tokio::test]
    async fn rbac_authorizer_grants_workspace_owner_and_role_owner() {
        let authorizer =
            RbacTerminalAuthorizer::new(directory(), crate::authorization::Authz::unwired());
        let workspace = authorizer
            .directory
            .workspace_for_agent(Uuid::max())
            .await
            .expect("workspace");
        let member = member().await;
        let owner = user().await;

        // The workspace owner connects even without the deployment role.
        let mut resident = member.clone();
        resident.id = workspace.owner_id;
        assert_eq!(
            authorizer
                .authorize_connect(&resident, None, Uuid::max())
                .await
                .expect("workspace owner connect")
                .workspace_id,
            workspace.workspace_id
        );
        // The deployment owner role connects in any organization.
        assert_eq!(
            authorizer
                .authorize_connect(&owner, None, Uuid::max())
                .await
                .expect("role owner connect")
                .workspace_id,
            workspace.workspace_id
        );
        // Everyone else gets the canonical forbidden error.
        assert_eq!(
            authorizer
                .authorize_connect(&member, None, Uuid::max())
                .await
                .expect_err("member without grant must be denied")
                .status(),
            StatusCode::FORBIDDEN
        );
        // Unknown agents are hidden, and so is every agent in the deny default.
        assert_eq!(
            authorizer
                .authorize_connect(&owner, None, Uuid::nil())
                .await
                .expect_err("unknown agent must be hidden")
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            DenyTerminalAuthorizer
                .authorize_connect(&owner, None, Uuid::max())
                .await
                .expect_err("deny default must reject")
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn builder_defaults_stay_fail_closed() {
        let service = TerminalService::builder().build();
        assert_eq!(
            service
                .issue_ticket(&user().await, None, Uuid::new_v4())
                .await
                .expect_err("default authorizer must deny")
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            UnavailablePtyDial
                .dial(Uuid::new_v4())
                .await
                .err()
                .expect("default transport must refuse"),
            PtyDialError::unavailable()
        );
        // Installing only the transport keeps authorization fail-closed.
        let transport_only = TerminalService::with_transport(Arc::new(UnavailablePtyDial));
        assert_eq!(
            transport_only
                .issue_ticket(&user().await, None, Uuid::new_v4())
                .await
                .expect_err("transport alone must not mint tickets")
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn query_rejects_arbitrary_commands_and_bad_dimensions() {
        let session = Uuid::new_v4();
        let error = TerminalQuery::parse(Some(&format!("session={session}&command=rm")))
            .expect_err("arbitrary command must fail");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            TerminalQuery::parse(Some(&format!("session={session}&cols=0")))
                .expect_err("zero columns must fail")
                .status(),
            StatusCode::BAD_REQUEST
        );
        let query = TerminalQuery::parse(Some(&format!("session={session}&app=code")))
            .expect("valid app query");
        assert_eq!(query.init().expect("init").app.as_deref(), Some("code"));
    }

    #[tokio::test(start_paused = true)]
    async fn input_rate_has_a_bounded_burst() {
        let mut rate = InputRate::default();
        assert!(rate.accept(MAX_INPUT_BYTES_PER_SECOND as usize));
        assert!(!rate.accept(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(rate.accept(1));
    }

    #[tokio::test]
    async fn registry_composes_and_releases_permits() {
        let registry = Arc::new(TerminalConnectionRegistry::default());
        let permit = registry.try_acquire(Uuid::new_v4()).expect("permit");
        assert_eq!(registry.live(), 1);
        registry.close_all();
        assert_eq!(*permit.close.borrow(), CloseSignal::Graceful);
        drop(permit);
        registry.wait_idle().await;
        assert_eq!(registry.live(), 0);
    }

    #[test]
    fn query_parses_container_selectors_and_validates_the_switch() {
        let session = Uuid::new_v4();
        let query = TerminalQuery::parse(Some(&format!(
            "session={session}&container=my-app&container_user=dev_1"
        )))
        .expect("container query");
        let selection = query.selection.as_ref().expect("selection");
        assert_eq!(selection.container.as_deref(), Some("my-app"));
        assert_eq!(selection.container_user.as_deref(), Some("dev_1"));
        // The selector never reaches the agent init frame.
        let init = query.init().expect("init");
        assert_eq!(init.session, session);
        // `container_user` must match `[a-z0-9._-]{1,32}`.
        for invalid in [
            "Dev".to_owned(),
            "dev%20user".to_owned(),
            "dev!name".to_owned(),
            "u".repeat(33),
            String::new(),
        ] {
            let error =
                TerminalQuery::parse(Some(&format!("session={session}&container_user={invalid}")))
                    .expect_err("invalid container user switch must fail");
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        }
        let error = TerminalQuery::parse(Some(&format!("session={session}&container=")))
            .expect_err("empty container selector must fail");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        // A selector-free query keeps the pre-spec-38 agent terminal shape.
        assert!(
            TerminalQuery::parse(Some(&format!("session={session}")))
                .expect("plain query")
                .selection
                .is_none()
        );
    }

    #[test]
    fn ticket_query_selectors_are_validated_and_deduplicated() {
        assert!(parse_ticket_query(None).expect("no query").is_none());
        assert!(
            parse_ticket_query(Some("cache=1"))
                .expect("unknown parameters are ignored")
                .is_none()
        );
        let selection = parse_ticket_query(Some("container=c&container_user=u1"))
            .expect("selectors")
            .expect("selection");
        assert_eq!(selection.container.as_deref(), Some("c"));
        assert_eq!(selection.container_user.as_deref(), Some("u1"));
        // A `container_user` without `container` is a switch against the
        // path agent itself (spec 38 section 11: child-direct terminals
        // need no container parameter).
        let switch_only = parse_ticket_query(Some("container_user=root1"))
            .expect("switch only")
            .expect("selection");
        assert!(switch_only.container.is_none());
        for duplicate in [
            "container=a&container=b",
            "container_user=a&container_user=b",
        ] {
            let error = parse_ticket_query(Some(duplicate)).expect_err("duplicate selector");
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        }
        let error = parse_ticket_query(Some("container_user=Bad")).expect_err("invalid switch");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    /// Directory with one parent, one owned child, one child in a foreign
    /// workspace, and one duplicate-name pair. `resolve_container` mirrors
    /// the SQL semantics: id or case-insensitive name match among the
    /// parent's children.
    struct ContainerDirectory {
        parent: Uuid,
        workspace: AgentWorkspace,
        children: Vec<ResolvedContainer>,
    }

    #[async_trait]
    impl WorkspaceDirectory for ContainerDirectory {
        async fn workspace_for_agent(&self, agent_id: Uuid) -> Result<AgentWorkspace, ApiError> {
            if agent_id == self.parent {
                Ok(self.workspace)
            } else {
                Err(ApiError::from(libredev_common::Error::not_found()))
            }
        }

        async fn resolve_container(
            &self,
            parent_agent_id: Uuid,
            container: &str,
        ) -> Result<ResolvedContainer, ApiError> {
            if parent_agent_id != self.parent {
                return Err(ApiError::from(libredev_common::Error::not_found()));
            }
            let selector_id = container.parse::<Uuid>().ok();
            let matches: Vec<&ResolvedContainer> = self
                .children
                .iter()
                .filter(|child| {
                    Some(child.agent_id) == selector_id
                        || child.name.eq_ignore_ascii_case(container)
                })
                .collect();
            match matches.as_slice() {
                [child] => Ok((*child).clone()),
                [] => Err(ApiError::from(libredev_common::Error::not_found())),
                _ => Err(ApiError::from(libredev_common::Error::conflict(
                    "Terminal container selector is ambiguous.",
                ))),
            }
        }
    }

    fn container_workspace() -> AgentWorkspace {
        AgentWorkspace {
            workspace_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            owner_id: Uuid::max(),
        }
    }

    fn owned_child(workspace: AgentWorkspace) -> ResolvedContainer {
        ResolvedContainer {
            agent_id: Uuid::new_v4(),
            name: "build".to_owned(),
            workspace_id: workspace.workspace_id,
            organization_id: workspace.organization_id,
        }
    }

    fn rbac_with_children(
        workspace: AgentWorkspace,
        children: Vec<ResolvedContainer>,
    ) -> (Uuid, RbacTerminalAuthorizer) {
        let parent = Uuid::new_v4();
        let authorizer = RbacTerminalAuthorizer::new(
            Arc::new(ContainerDirectory {
                parent,
                workspace,
                children,
            }),
            crate::authorization::Authz::unwired(),
        );
        (parent, authorizer)
    }

    #[tokio::test]
    async fn container_connect_resolves_by_name_or_id_and_targets_the_child() {
        let workspace = container_workspace();
        let build = owned_child(workspace);
        let (parent, authorizer) = rbac_with_children(workspace, vec![build.clone()]);
        let owner = user().await;
        let connect = authorizer
            .authorize_container_connect(&owner, None, parent, "build")
            .await
            .expect("owned child by name");
        assert_eq!(connect.target_agent_id, build.agent_id);
        assert_eq!(connect.grant.workspace_id, workspace.workspace_id);
        assert_eq!(connect.organization_id, workspace.organization_id);
        // Case-insensitive names and child agent ids both resolve.
        let by_case = authorizer
            .authorize_container_connect(&owner, None, parent, "BUILD")
            .await
            .expect("case-insensitive name");
        assert_eq!(by_case.target_agent_id, build.agent_id);
        let mut resident = member().await;
        resident.id = workspace.owner_id;
        let by_id = authorizer
            .authorize_container_connect(&resident, None, parent, &build.agent_id.to_string())
            .await
            .expect("workspace owner resolves by child id");
        assert_eq!(by_id.target_agent_id, build.agent_id);
    }

    #[tokio::test]
    async fn container_connect_hides_unknown_and_foreign_and_conflicts_on_ambiguous() {
        let workspace = container_workspace();
        let foreign = ResolvedContainer {
            agent_id: Uuid::new_v4(),
            name: "foreign".to_owned(),
            workspace_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
        };
        let mut dup_a = owned_child(workspace);
        dup_a.name = "dup".to_owned();
        let mut dup_b = dup_a.clone();
        dup_b.agent_id = Uuid::new_v4();
        let (parent, authorizer) = rbac_with_children(workspace, vec![foreign, dup_a, dup_b]);
        let owner = user().await;
        assert_eq!(
            authorizer
                .authorize_container_connect(&owner, None, parent, "nope")
                .await
                .expect_err("unknown selector must be hidden")
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authorizer
                .authorize_container_connect(&owner, None, parent, "foreign")
                .await
                .expect_err("foreign child must be hidden as LDC20")
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authorizer
                .authorize_container_connect(&owner, None, parent, "dup")
                .await
                .expect_err("ambiguous selector must conflict")
                .status(),
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn container_connect_denies_before_resolution_and_fails_closed() {
        let workspace = container_workspace();
        let build = owned_child(workspace);
        let (parent, authorizer) = rbac_with_children(workspace, vec![build]);
        // A member without any grant is denied the parent `connect` before
        // the selector is resolved, so denial reveals nothing about it.
        assert_eq!(
            authorizer
                .authorize_container_connect(&member().await, None, parent, "build")
                .await
                .expect_err("member without grant must be denied")
                .status(),
            StatusCode::FORBIDDEN
        );
        // A directory without a child store (the trait default) resolves no
        // container, and the deny default refuses container connects too.
        let unwired =
            RbacTerminalAuthorizer::new(directory(), crate::authorization::Authz::unwired());
        assert_eq!(
            unwired
                .authorize_container_connect(&user().await, None, Uuid::max(), "build")
                .await
                .expect_err("unwired child store must fail closed")
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            DenyTerminalAuthorizer
                .authorize_container_connect(&user().await, None, Uuid::max(), "build")
                .await
                .expect_err("deny default must refuse container connects")
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn container_tickets_bind_the_resolved_child_and_selector() {
        struct ContainerAllow {
            workspace: AgentWorkspace,
            child: Uuid,
        }
        #[async_trait]
        impl TerminalAuthorizer for ContainerAllow {
            async fn authorize_connect(
                &self,
                _user: &UserRecord,
                _token_scope: Option<crate::authorization::model::Scope>,
                _agent_id: Uuid,
            ) -> Result<TerminalGrant, ApiError> {
                Ok(TerminalGrant {
                    workspace_id: self.workspace.workspace_id,
                })
            }

            async fn authorize_container_connect(
                &self,
                _user: &UserRecord,
                _token_scope: Option<crate::authorization::model::Scope>,
                _parent_agent_id: Uuid,
                _container: &str,
            ) -> Result<TerminalConnect, ApiError> {
                Ok(TerminalConnect {
                    grant: TerminalGrant {
                        workspace_id: self.workspace.workspace_id,
                    },
                    organization_id: self.workspace.organization_id,
                    target_agent_id: self.child,
                })
            }
        }
        let workspace = container_workspace();
        let child = Uuid::new_v4();
        let service = TerminalService::new(
            Arc::new(UnavailablePtyDial),
            Arc::new(ContainerAllow { workspace, child }),
        );
        let user = user().await;
        let parent = Uuid::new_v4();
        let issued = service
            .issue_ticket_with_selection(
                &user,
                None,
                parent,
                Some(TerminalSelection {
                    container: Some("build".to_owned()),
                    container_user: Some("dev_1".to_owned()),
                }),
            )
            .await
            .expect("container ticket");
        let entry = service.consume_ticket(&issued.ticket).expect("entry");
        assert_eq!(entry.agent_id, parent);
        assert_eq!(entry.target_agent_id, child);
        assert_eq!(entry.workspace_id, workspace.workspace_id);
        let bound = entry.selection.expect("bound selection");
        assert_eq!(bound.container.as_deref(), Some("build"));
        assert_eq!(bound.container_user.as_deref(), Some("dev_1"));
        // An all-empty selection degrades to the plain agent ticket path.
        let plain = service
            .issue_ticket_with_selection(&user, None, parent, Some(TerminalSelection::default()))
            .await
            .expect("plain ticket");
        let entry = service.consume_ticket(&plain.ticket).expect("entry");
        assert_eq!(entry.target_agent_id, parent);
        assert!(entry.selection.is_none());
    }
}
