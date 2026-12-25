//! Mint-side authorization for scoped mesh dial grants.
//!
//! The old model authenticated the terminal dial with the long-lived agent
//! token inside the mesh HELLO, coupling terminal access to the agent-token
//! rotation cycle. Spec 37 replaces that with a **dial authorization**: the
//! server mints a short-lived, single-use JWT bound to one dial attempt, the
//! dialing server instance presents it inside the already mesh-authenticated
//! terminal stream, and the agent verifies it against the server's JWKS
//! before accepting. The plaintext `ldv_ag_` token no longer crosses the
//! stream, and terminal access stops being coupled to agent-token rotation:
//! liveness is checked at mint time instead.
//!
//! Design (spec 37 Option A steps 1-3, spec 18 items 7-8):
//!
//! - **Mint-time RBAC**: [`DialAuthorizer::authorize_and_mint`] preserves the
//!   deployment/workspace-owner path and evaluates the `connect` action for
//!   every other caller through the canonical engine
//!   ([`crate::authorization::Authz::check_user`]) *before* any JWT is
//!   signed. A denied caller never produces a grant, so a leaked route
//!   ordering cannot mint credentials for an unauthorized user.
//! - **Ephemeral signing key**: an in-memory P-256 keypair generated at
//!   startup (spec 18 item 1: zero persistent server secrets). The public
//!   half is published at [`DIAL_KEYS_PATH`](libredev_mesh_proto::dial::DIAL_KEYS_PATH)
//!   ([`dial_keys_routes`]).
//! - **One-time use**: every JWT carries a fresh random `jti`;
//!   [`DialMinter`] records issued `jti`s in a bounded in-process set and
//!   the agent side rejects a `jti` it has already accepted
//!   ([`libredev_mesh_proto::dial::JtiSet`]).
//! - **Claims**: `iss` = the server's canonical `access_url`, `aud` =
//!   [`AUDIENCE`](libredev_mesh_proto::dial::AUDIENCE), `sub` = the
//!   authenticated end user, and a [`DialScope`] binding workspace/agent,
//!   service/host, and allowed loopback ports. `nonce` binds the grant to
//!   the agent's live coordination session (see the nonce note on
//!   [`DialAuthorizer::authorize_and_mint`]), and
//!   `exp` is at most `DIAL_TTL_MAX` (10s) after `iat`.
//!
//! Multi-server note: both the `jti` record and the signing key are
//! per-process, matching spec 08's "v1 is single-replica" scope. A
//! multi-replica deployment must move the key and JWKS behind shared state
//! (or aggregate per-instance JWKS) and share the used-`jti` set; the seams
//! here are deliberately narrow for that follow-up.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use chrono::Duration;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;
use crate::authorization::{Action as DialAction, Authz, Resource, resources};
use crate::terminal_mesh::{DialGrantSource, DialMintError, DialTicket};

pub use libredev_mesh_proto::dial::{
    DIAL_KEYS_PATH, DIAL_TTL_MAX, DialScope, DialSigningKey, Jwks,
};
#[cfg(test)]
use libredev_mesh_proto::dial::{HelloDial, verify_dial_jwt};

/// Everything needed to mint dial JWTs: the signing key (rotatable in
/// place for the shared HA key ring, [`crate::ha::dial_keys`]), the issuer,
/// the TTL, and the bounded in-process `jti` record. Cheap to clone
/// (`Arc` inner).
pub struct DialMinter {
    key: std::sync::RwLock<Arc<DialSigningKey>>,
    previous: std::sync::RwLock<Option<Arc<DialSigningKey>>>,
    issuer: String,
    ttl: Duration,
    issued: Arc<Mutex<HashSet<Uuid>>>,
    issued_limit: usize,
    /// Optional durable mirror of the `jti` record (shared HA ledger).
    recorder: Option<Arc<dyn MintRecorder>>,
}

// `#[derive(Clone)]` cannot clone through the key `RwLock`s; the semantic
// clone shares the issued set (same mint lineage) and snapshots the keys.
impl Clone for DialMinter {
    fn clone(&self) -> Self {
        Self {
            key: std::sync::RwLock::new(self.current_key()),
            previous: std::sync::RwLock::new(self.grace_key()),
            issuer: self.issuer.clone(),
            ttl: self.ttl,
            issued: Arc::clone(&self.issued),
            issued_limit: self.issued_limit,
            recorder: self.recorder.clone(),
        }
    }
}

/// Durable best-effort mirror of [`DialMinter`]'s in-process `jti` record.
/// The HA lane implements this over `token_replay_state`
/// ([`crate::ha::replay`]) so issued grants are visible to the whole
/// deployment; recording is fire-and-forget from the synchronous mint path.
#[async_trait::async_trait]
pub trait MintRecorder: Send + Sync + 'static {
    /// Mirror a minted grant id that expires (skew-inclusive) at
    /// `expires_at_unix` (seconds). Implementations must not fail the mint.
    async fn record(&self, jti: Uuid, expires_at_unix: i64);
}

impl std::fmt::Debug for DialMinter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DialMinter")
            .field("issuer", &self.issuer)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl DialMinter {
    /// Generate a fresh ephemeral key. `issuer` should be the deployment's
    /// canonical `access_url` (spec 37: `iss = server access_url`).
    #[must_use]
    pub fn new(issuer: impl Into<String>) -> Self {
        Self::with_ttl(issuer, DIAL_TTL_MAX)
    }

    /// As [`DialMinter::new`], with a TTL clamped to [`DIAL_TTL_MAX`]: spec
    /// 37 fixes dial grants at ten seconds, and a longer mint TTL would
    /// widen the replay window without any benefit.
    #[must_use]
    pub fn with_ttl(issuer: impl Into<String>, ttl: Duration) -> Self {
        Self {
            key: std::sync::RwLock::new(Arc::new(DialSigningKey::generate())),
            previous: std::sync::RwLock::new(None),
            issuer: issuer.into(),
            ttl,
            issued: Arc::new(Mutex::new(HashSet::new())),
            issued_limit: 4096,
            recorder: None,
        }
    }

    /// A minter pinned to a specific signing key, optionally keeping a
    /// previous key in the published JWKS (grace window). This is the HA
    /// path: [`crate::ha::dial_keys`] derives the deployment's shared key
    /// from (root, `coordination_state('dial_keys')`) and rebuilds it here,
    /// so every replica mints and publishes identical grants.
    #[must_use]
    pub fn with_keys(
        issuer: impl Into<String>,
        ttl: Duration,
        current: Arc<DialSigningKey>,
        previous: Option<Arc<DialSigningKey>>,
    ) -> Self {
        Self {
            key: std::sync::RwLock::new(current),
            previous: std::sync::RwLock::new(previous),
            issuer: issuer.into(),
            ttl,
            issued: Arc::new(Mutex::new(HashSet::new())),
            issued_limit: 4096,
            recorder: None,
        }
    }

    /// Attach the durable `jti` mirror (HA shared ledger); minting is
    /// unchanged otherwise.
    #[must_use]
    pub fn with_recorder(mut self, recorder: Arc<dyn MintRecorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// Swap in a rotated key: the outgoing key moves to the grace slot and
    /// keeps verifying through its published JWKS entry until the next
    /// rotation replaces it. Grants minted before the rotation still verify
    /// (the agent fetches this document); grants minted after use the new
    /// kid.
    pub fn rotate(&self, next: Arc<DialSigningKey>) {
        if let Ok(mut previous) = self.previous.write() {
            *previous = Some(self.current_key());
        }
        if let Ok(mut key) = self.key.write() {
            *key = next;
        }
    }

    /// Swap in a rotated key with an explicit grace key (the outgoing
    /// epoch's key stays published; any older slot is dropped - older
    /// grants are long expired by spec 37's short TTL).
    pub fn rotate_with_grace(&self, next: Arc<DialSigningKey>, grace: Arc<DialSigningKey>) {
        if let Ok(mut previous) = self.previous.write() {
            *previous = Some(grace);
        }
        if let Ok(mut key) = self.key.write() {
            *key = next;
        }
    }

    /// The grace (previous-epoch) key still published in the JWKS.
    #[must_use]
    pub fn grace_key(&self) -> Option<Arc<DialSigningKey>> {
        let read = || match self.previous.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        read()
    }

    /// The key minting happens on right now.
    #[must_use]
    pub fn current_key(&self) -> Arc<DialSigningKey> {
        match self.key.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// The public JWKS the agent verifies against, published at
    /// [`DIAL_KEYS_PATH`](libredev_mesh_proto::dial::DIAL_KEYS_PATH).
    /// Carries the same issuer string [`DialMinter::mint`] signs with, so
    /// agents pin the canonical value even when they reach this deployment
    /// through an aliased base URL. Includes the grace key when one is
    /// held, so a rotation never orphans a just-minted grant.
    #[must_use]
    pub fn jwks(&self) -> Jwks {
        let mut document = self.current_key().jwks();
        document.issuer = Some(self.issuer.clone());
        if let Some(previous) = self.grace_key() {
            document = document.merge(&previous.jwks());
        }
        document
    }

    /// Sign a single-use grant for an authenticated subject and an explicit
    /// resource/service scope. The `jti` is recorded before the ticket is
    /// returned; the agent independently enforces replay at acceptance.
    pub fn mint(
        &self,
        subject: Uuid,
        scope: DialScope,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        let jti = Uuid::new_v4();
        let now = chrono::Utc::now();
        let jwt = self
            .current_key()
            .sign_dial(&self.issuer, subject, scope, nonce, jti, now, self.ttl)
            .map_err(|error| {
                DialMintError::internal(format!("dial grant could not be signed: {error}"))
            })?;
        self.remember(jti);
        let expires_at = now + self.ttl.min(DIAL_TTL_MAX);
        if let Some(recorder) = &self.recorder {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let recorder = Arc::clone(recorder);
                let expires_at_unix = expires_at.timestamp();
                handle.spawn(async move { recorder.record(jti, expires_at_unix).await });
            }
        }
        Ok(DialTicket {
            jwt,
            subject,
            expires_at,
        })
    }

    fn remember(&self, jti: Uuid) {
        let mut guard = match self.issued.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Bounded like a cache: a minted grant is only replayable within its
        // ~10s life, so evicting the whole set under pressure costs at most
        // a theoretical window far below any practical one.
        if guard.len() >= self.issued_limit {
            guard.clear();
        }
        guard.insert(jti);
    }
}

/// The agent facts a dial mint needs: the RBAC coordinates (workspace,
/// organization, owner) and whether the agent is connected now. Kept local
/// to this module on purpose: the agents module (`crate::agents::store`) is
/// shared with the agent-auth lane, and the terminal dial must not break
/// when that module evolves.
#[derive(Debug, Clone, Copy)]
pub struct AgentDialFacts {
    pub workspace_id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    /// `true` when the agent has connected and has not been marked
    /// disconnected (`first_connected_at` set, `disconnected_at` clear),
    /// mirroring the liveness stamp in `agents::store::touch_liveness`.
    pub live: bool,
}

/// The agent-liveness + RBAC-coordinates read, over its own join so the
/// dial path is independent of the agents module. A missing (or deleted)
/// agent reads as absent, not as an error.
#[async_trait::async_trait]
pub trait DialAgentStore: std::fmt::Debug + Send + Sync {
    /// # Errors
    ///
    /// Database availability only.
    async fn dial_facts(&self, agent_id: Uuid) -> Result<Option<AgentDialFacts>, ApiError>;
}

/// Production store: one parameterized query over the same join shape as
/// `agents::store::AGENT_CONTEXT_SQL`, plus the liveness columns.
#[derive(Debug)]
pub struct SqlAgentStore {
    pool: PgPool,
}

impl SqlAgentStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// `first_connected_at IS NOT NULL AND disconnected_at IS NULL`: connected
/// at least once, not currently disconnected.
const DIAL_FACTS_SQL: &str = "
SELECT wb.workspace_id, w.owner_id, w.organization_id,
       (a.first_connected_at IS NOT NULL AND a.disconnected_at IS NULL) AS live
FROM workspace_agents a
JOIN workspace_resources r ON r.id = a.resource_id
JOIN workspace_builds wb ON wb.job_id = r.job_id
JOIN workspaces w ON w.id = wb.workspace_id
WHERE a.id = $1 AND a.deleted_at IS NULL";

/// Resolve a terminal `container` selector to one child of the parent
/// agent: child agent id or child name (case-insensitive) unique among the
/// parent's rows (spec 38 section 10 item 1). Children hang off the same
/// resource join as any agent, so the returned ownership coordinates come
/// from the child's own rows for the defense-in-depth re-check.
const CONTAINER_CHILD_SQL: &str = "
SELECT c.id, c.name, wb.workspace_id, w.organization_id
FROM workspace_agents c
JOIN workspace_resources r ON r.id = c.resource_id
JOIN workspace_builds wb ON wb.job_id = r.job_id
JOIN workspaces w ON w.id = wb.workspace_id
WHERE c.parent_id = $1 AND c.deleted_at IS NULL
  AND (LOWER(c.name) = LOWER($2) OR c.id = $3::uuid)";

#[async_trait::async_trait]
impl DialAgentStore for SqlAgentStore {
    async fn dial_facts(&self, agent_id: Uuid) -> Result<Option<AgentDialFacts>, ApiError> {
        let row = sqlx::query(DIAL_FACTS_SQL)
            .bind(agent_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal_error)?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(AgentDialFacts {
            workspace_id: row.try_get("workspace_id").map_err(internal_error)?,
            organization_id: row.try_get("organization_id").map_err(internal_error)?,
            owner_id: row.try_get("owner_id").map_err(internal_error)?,
            live: row.try_get("live").map_err(internal_error)?,
        }))
    }
}

fn internal_error(error: sqlx::Error) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("Agent lookup is unavailable.")
            .with_detail(error.to_string()),
    )
}

/// Ticket-side workspace lookup for `RbacTerminalAuthorizer`: the same
/// projected facts, so the ticket gate and the dial mint can never disagree
/// on owner or liveness. Unknown agents stay 404-shaped.
#[async_trait::async_trait]
impl crate::terminal::WorkspaceDirectory for SqlAgentStore {
    async fn workspace_for_agent(
        &self,
        agent_id: Uuid,
    ) -> Result<crate::terminal::AgentWorkspace, ApiError> {
        self.dial_facts(agent_id)
            .await
            .map(|facts| {
                facts.map(|facts| crate::terminal::AgentWorkspace {
                    workspace_id: facts.workspace_id,
                    organization_id: facts.organization_id,
                    owner_id: facts.owner_id,
                })
            })
            .and_then(|workspace| {
                workspace.ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))
            })
    }

    /// Resolve the terminal `container` selector against the parent's child
    /// rows (spec 38 section 10 item 1). Unknown or foreign selectors get
    /// the hidden 404 (`LDC20`); a selector that matches more than one child
    /// is a 409.
    ///
    /// 0016 dependency: `workspace_agents.parent_id` and `name` exist in the
    /// 0001 baseline and 0016 (DC-DB) adds the parent index, so the query
    /// runs on current schema; it can only ever match rows once migration
    /// 0016 (which drops the `auth_token_hash NOT NULL` requirement so a
    /// child row can exist before its bootstrap upgrade) and the devcontainer
    /// build apply write children with `parent_id` set on the parent's
    /// resource. Before that lands this always answers the hidden 404, which
    /// is the correct fail-closed posture.
    async fn resolve_container(
        &self,
        parent_agent_id: Uuid,
        container: &str,
    ) -> Result<crate::terminal::ResolvedContainer, ApiError> {
        let selector_id = container.parse::<Uuid>().ok();
        let rows = sqlx::query(CONTAINER_CHILD_SQL)
            .bind(parent_agent_id)
            .bind(container)
            .bind(selector_id)
            .fetch_all(&self.pool)
            .await
            .map_err(internal_error)?;
        let [row] = rows.as_slice() else {
            return Err(if rows.is_empty() {
                ApiError::from(libredev_common::Error::not_found())
            } else {
                ApiError::from(libredev_common::Error::conflict(
                    "Terminal container selector is ambiguous.",
                ))
            });
        };
        Ok(crate::terminal::ResolvedContainer {
            agent_id: row.try_get("id").map_err(internal_error)?,
            name: row.try_get("name").map_err(internal_error)?,
            workspace_id: row.try_get("workspace_id").map_err(internal_error)?,
            organization_id: row.try_get("organization_id").map_err(internal_error)?,
        })
    }
}

/// Mint-time dial authorization (spec 37 Option A step 1): RBAC first,
/// liveness second, mint last, each step able to produce no JWT at all.
#[derive(Clone)]
pub struct DialAuthorizer {
    authz: Authz,
    store: Arc<dyn DialAgentStore>,
    minter: Arc<DialMinter>,
}

impl std::fmt::Debug for DialAuthorizer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DialAuthorizer")
            .field("minter", &self.minter)
            .finish_non_exhaustive()
    }
}

impl DialAuthorizer {
    #[must_use]
    pub fn new(authz: Authz, store: Arc<dyn DialAgentStore>, minter: Arc<DialMinter>) -> Self {
        Self {
            authz,
            store,
            minter,
        }
    }

    /// The JWKS endpoint handler shares the minter's public key.
    #[must_use]
    pub fn minter(&self) -> &Arc<DialMinter> {
        &self.minter
    }

    /// Evaluate `connect` on the agent's workspace for `user_id` and, only
    /// if allowed and the agent is live, mint the dial grant.
    ///
    /// `token_scope` is the bearer credential's resource allow-list
    /// ([`crate::authn::middleware::AuthContext::authorization_scope`]): a
    /// ceiling the mint must satisfy *in addition* to the role decision, so
    /// an allow-listed token can never mint a grant for a workspace outside
    /// its list, not even through the owner paths. `None` means the
    /// credential carries no allow-list (a session token, or an internal
    /// call with no bearer at all).
    ///
    /// `nonce` must be the coordination session nonce of the agent's live
    /// coordinate connection ([`libredev_mesh::Coordinator::node_session_nonce`],
    /// hex-encoded via [`libredev_mesh::ws::encode_session_nonce`]): the
    /// agent's verifier is bound to exactly that value for the session it
    /// serves, so a grant carrying anything else - including an old
    /// session's value after a reconnect, resume, or failover rejoin - is
    /// refused with `bad-nonce`. Production wiring (`MeshDialGrants`,
    /// `MeshAppDialBackend`) resolves the live nonce and fails the mint
    /// closed when the agent has no live coordination session; a random
    /// value would sign a grant no honest session accepts.
    ///
    /// # Errors
    ///
    /// [`DialMintError`] 403 when RBAC denies, 503 when the agent is
    /// missing or not connected now, 500 on store failures. A denial never
    /// signs a JWT.
    #[allow(clippy::too_many_arguments)] // one authorization call site shapes every parameter
    pub async fn authorize_and_mint(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        agent_id: Uuid,
        token_scope: Option<crate::authorization::model::Scope>,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        self.authorize_inner(
            user_id,
            deployment_owner,
            agent_id,
            None,
            DialAction::Connect,
            token_scope,
            nonce,
        )
        .await
    }

    /// Authorize and mint an app, SSH, terminal, or future TCP-forward grant.
    /// The requested workspace must equal the agent's authoritative workspace;
    /// callers cannot substitute an unrelated workspace or agent in the JWT.
    /// `token_scope` is the bearer credential's resource allow-list ceiling
    /// (see [`DialAuthorizer::authorize_and_mint`]).
    #[allow(clippy::too_many_arguments)] // one authorization call site shapes every parameter
    pub async fn authorize_and_mint_scoped(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        scope: DialScope,
        token_scope: Option<crate::authorization::model::Scope>,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        self.authorize_and_mint_scoped_action(
            user_id,
            deployment_owner,
            scope,
            DialAction::Connect,
            token_scope,
            nonce,
        )
        .await
    }

    /// Authorize a read-only diagnostic stream and mint its exact scoped
    /// grant. This is deliberately separate from the connect-scoped app/SSH/
    /// TCP path: a caller with only workspace `connect` cannot use it, while a
    /// workspace-`read` caller (including an owner with a read-scoped token)
    /// can. The agent and workspace/agent identities are still bound exactly.
    #[allow(clippy::too_many_arguments)] // one authorization call site shapes every parameter
    pub async fn authorize_and_mint_scoped_read(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        scope: DialScope,
        token_scope: Option<crate::authorization::model::Scope>,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        self.authorize_and_mint_scoped_action(
            user_id,
            deployment_owner,
            scope,
            DialAction::Read,
            token_scope,
            nonce,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // one authorization call site shapes every parameter
    async fn authorize_and_mint_scoped_action(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        scope: DialScope,
        action: DialAction,
        token_scope: Option<crate::authorization::model::Scope>,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        self.authorize_inner(
            user_id,
            deployment_owner,
            scope.agent_id,
            Some(scope),
            action,
            token_scope,
            nonce,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // one authorization call site shapes every parameter
    async fn authorize_inner(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        agent_id: Uuid,
        requested_scope: Option<DialScope>,
        action: Action,
        token_scope: Option<crate::authorization::model::Scope>,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        if user_id.is_nil() {
            return Err(DialMintError::forbidden(
                "An authenticated subject is required for a dial grant.",
            ));
        }
        let facts = self
            .store
            .dial_facts(agent_id)
            .await
            .map_err(|error| DialMintError::internal(error.error.message().to_owned()))?
            .ok_or_else(DialMintError::agent_gone)?;
        let scope =
            requested_scope.unwrap_or_else(|| DialScope::terminal(agent_id, facts.workspace_id));
        if scope.agent_id != agent_id || scope.workspace_id != facts.workspace_id {
            return Err(DialMintError::forbidden(
                "Dial grant workspace or agent does not match the target agent.",
            ));
        }
        scope
            .validate()
            .map_err(|error| DialMintError::forbidden(error.to_string()))?;
        let resource = Resource::new(resources::WORKSPACE)
            .with_id(facts.workspace_id)
            .with_owner(facts.owner_id)
            .in_org(facts.organization_id);
        // The bearer token's resource allow-list is a ceiling, evaluated
        // before the role decision so it caps every path: an allow-listed
        // token mints for nothing outside its list, not even through the
        // deployment- or workspace-owner floors.
        if let Some(token_scope) = &token_scope
            && !token_scope.permits(
                resources::WORKSPACE,
                action,
                Some(facts.workspace_id),
            )
        {
            return Err(DialMintError::forbidden(format!(
                "Workspace {} permission is required (token-scope).",
                action.as_str()
            )));
        }
        // Match the route's action exactly: deployment and workspace owners
        // have the legacy owner path; every other caller needs the requested
        // workspace action (`connect` for interactive dials, `read` for this
        // diagnostic read) in their own organization.
        // `disable_owner_role_workspace_execution` removes only the
        // CONNECT half of the deployment-owner bypass: the owner role mints
        // no interactive dial grant for a FOREIGN workspace unless a real
        // role grant or ACL share allows it. Diagnostic `read` mints and the
        // workspace-owner's own-row bypass stay untouched — the setting
        // removes owner-role execution, not owner reads or ownership.
        let owner_role_exec_disabled =
            crate::authorization::resolve::owner_role_workspace_execution_disabled();
        let owner_bypass = deployment_owner
            && !(owner_role_exec_disabled && action == DialAction::Connect);
        if !owner_bypass && user_id != facts.owner_id {
            let decision = self
                .authz
                .check_user(
                    user_id,
                    false,
                    action,
                    &resource,
                )
                .await
                .map_err(|error| DialMintError::internal(error.to_string()))?;
            if !decision.is_allow() {
                return Err(DialMintError::forbidden(format!(
                    "Workspace {} permission is required ({}).",
                    action.as_str(),
                    decision.reason_code()
                )));
            }
        }
        if !facts.live {
            return Err(DialMintError::agent_gone());
        }
        self.minter.mint(user_id, scope, nonce)
    }
}

/// User-scoped grant source for the PTY-WebSocket dial path. The route checks
/// `TerminalAuthorizer` and this adapter independently rechecks the same
/// workspace RBAC immediately before minting. The legacy user-less method is
/// deliberately refused so another caller cannot bypass end-user
/// authorization by invoking `PtyDial::dial` directly.
///
/// Every mint is bound to the agent's live coordination session nonce
/// ([`libredev_mesh::Coordinator::node_session_nonce`]): the agent refuses
/// grants carrying any other nonce, so a grant intercepted before first
/// acceptance cannot be replayed on a different session (reconnect, resume,
/// or failover rejoin all re-key the nonce). Minting therefore fails closed
/// when the agent has no live coordination session on the coordinator this
/// deployment dials through.
#[derive(Clone)]
pub struct MeshDialGrants {
    authorizer: DialAuthorizer,
    coordinator: Option<libredev_mesh::Coordinator>,
}

impl std::fmt::Debug for MeshDialGrants {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshDialGrants")
            .field("authorizer", &self.authorizer)
            .field("session_bound", &self.coordinator.is_some())
            .finish_non_exhaustive()
    }
}

impl MeshDialGrants {
    /// Unbound construction: no coordination session source, so every mint
    /// is honestly refused. Tests and callers that only exercise RBAC
    /// outcomes through [`DialAuthorizer`] directly should prefer that;
    /// production must use [`MeshDialGrants::with_coordinator`].
    #[must_use]
    pub fn new(authorizer: DialAuthorizer) -> Self {
        Self {
            authorizer,
            coordinator: None,
        }
    }

    /// Production constructor: mints bind to live coordination sessions on
    /// `coordinator` - the same instance the agent coordination WebSocket
    /// connections attach to (the mesh-coordinator leader's, installed by
    /// the HA leader task alongside these transports).
    #[must_use]
    pub fn with_coordinator(
        authorizer: DialAuthorizer,
        coordinator: libredev_mesh::Coordinator,
    ) -> Self {
        Self {
            authorizer,
            coordinator: Some(coordinator),
        }
    }
}

#[async_trait::async_trait]
impl DialGrantSource for MeshDialGrants {
    async fn grant_for(&self, _agent_id: Uuid) -> Result<DialTicket, DialMintError> {
        Err(DialMintError::forbidden(
            "Terminal dial grants require an authenticated user and workspace authorization.",
        ))
    }

    async fn grant_for_user(
        &self,
        user: &crate::authn::store::UserRecord,
        token_scope: Option<crate::authorization::model::Scope>,
        agent_id: Uuid,
    ) -> Result<DialTicket, DialMintError> {
        // Resolve the live session nonce first: an agent the coordinator is
        // not currently serving could not present a grant honestly anyway,
        // and minting an unbound nonce would silently reopen the
        // cross-session replay hole the agent's check closes.
        let nonce = match &self.coordinator {
            Some(coordinator) => coordinator
                .node_session_nonce(agent_id)
                .map(|nonce| libredev_mesh::ws::encode_session_nonce(&nonce))
                .ok_or_else(DialMintError::agent_gone)?,
            None => {
                return Err(DialMintError::internal(
                    "the dial grant source is not wired to a coordination session source",
                ));
            }
        };
        self.authorizer
            .authorize_and_mint(
                user.id,
                user.role == crate::authn::store::Role::Owner,
                agent_id,
                token_scope,
                nonce,
            )
            .await
    }
}

/// Merge the dial JWKS routes into the deployment router. The path is
/// absolute, so merge at the router root; it must stay outside the
/// authentication layer (the agent fetches public keys without a session).
/// BOOT-owned wiring, same discipline as the terminal routes.
pub fn dial_keys_routes(minter: Arc<DialMinter>) -> axum::Router<AppState> {
    axum::Router::new().route(
        DIAL_KEYS_PATH,
        axum::routing::get(move || jwks_handler(Arc::clone(&minter))),
    )
}

/// `GET /.well-known/libredev-dial-keys`: the current ephemeral public key.
/// `no-store`: the key lives for the process life, and caching a rotating
/// key would silently break verifies during a rolling restart (mirrors the
/// mesh relay JWKS posture in `mesh.rs`).
#[allow(clippy::unused_async)] // route registration goes through the async Handler form
async fn jwks_handler(minter: Arc<DialMinter>) -> axum::response::Response {
    use axum::{http::StatusCode, response::IntoResponse};
    match serde_json::to_string(&minter.jwks()) {
        Ok(body) => (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/json"),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(error) => ApiError::from(
            libredev_common::Error::internal("Dial keys are unavailable.")
                .with_detail(error.to_string()),
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use chrono::Utc;

    use super::*;
    use crate::authn::store::{AuthMethod, Role, UserRecord, UserStatus};
    use crate::authorization::{Action, Actor, Decision, Grant, Level, evaluate};
    use libredev_mesh_proto::dial::{AUDIENCE, DialExpectations};

    fn minter() -> Arc<DialMinter> {
        Arc::new(DialMinter::new("https://libre.example.ts.net"))
    }

    fn test_subject() -> Uuid {
        Uuid::parse_str("9f6e8f0c-0000-4000-8000-000000000001").expect("test subject")
    }

    fn test_workspace() -> Uuid {
        Uuid::parse_str("9f6e8f0c-0000-4000-8000-000000000002").expect("test workspace")
    }

    fn test_scope(agent_id: Uuid) -> DialScope {
        DialScope::terminal(agent_id, test_workspace())
    }

    fn expectations(agent_id: Uuid) -> DialExpectations {
        DialExpectations::terminal(test_subject(), agent_id, test_workspace())
    }

    fn user(id: Uuid, role: Role) -> UserRecord {
        UserRecord {
            id,
            email: "mesh@example.com".to_owned(),
            username: "mesh".to_owned(),
            hashed_password: "not-a-password-hash".to_owned(),
            login_type: AuthMethod::Password,
            role,
            status: UserStatus::Active,
            created_at: Utc::now(),
            hashed_otp: None,
            otp_expires_at: None,
        }
    }

    /// A static fake store over one agent row.
    #[derive(Debug)]
    struct FakeStore {
        facts: Option<AgentDialFacts>,
    }

    #[async_trait::async_trait]
    impl DialAgentStore for FakeStore {
        async fn dial_facts(&self, _agent_id: Uuid) -> Result<Option<AgentDialFacts>, ApiError> {
            Ok(self.facts)
        }
    }

    fn facts(live: bool) -> AgentDialFacts {
        AgentDialFacts {
            workspace_id: Uuid::new_v4(),
            organization_id: Uuid::new_v4(),
            owner_id: Uuid::new_v4(),
            live,
        }
    }

    fn store_with(live: bool) -> Arc<dyn DialAgentStore> {
        Arc::new(FakeStore {
            facts: Some(facts(live)),
        })
    }

    /// A coordinator with `agent` registered as a live destination over a
    /// coordinate connection proved with `session_nonce`, plus the canonical
    /// hex encoding the mint and the agent verifier both use.
    async fn session_coordinator(
        agent: Uuid,
        session_nonce: [u8; 32],
    ) -> (libredev_mesh::Coordinator, String) {
        let coordinator = libredev_mesh::Coordinator::with_policy(
            libredev_mesh::InMemoryStore::new(),
            libredev_mesh::coordinator::AllowAllPolicy,
        );
        join_agent_session(&coordinator, agent, session_nonce).await;
        let hex = libredev_mesh::ws::encode_session_nonce(&session_nonce);
        (coordinator, hex)
    }

    /// (Re)attach `agent` to `coordinator` with a fresh session nonce,
    /// mirroring an agent reconnect, resume, or failover rejoin.
    async fn join_agent_session(
        coordinator: &libredev_mesh::Coordinator,
        agent: Uuid,
        session_nonce: [u8; 32],
    ) {
        let node = libredev_mesh::Node::from_secrets_for(agent, [1_u8; 32], [2_u8; 32]);
        let handle = coordinator.connect_for(agent, session_nonce);
        handle
            .hello(&node, None, 0, true)
            .await
            .expect("agent hello registers the live node");
    }

    /// Decode a minted ticket's session nonce the way an agent bound to
    /// `expected_nonce` would accept it: full verify with the nonce pinned.
    fn ticket_nonce(
        minter: &DialMinter,
        ticket: &DialTicket,
        subject: Uuid,
        agent: Uuid,
        workspace: Uuid,
    ) -> String {
        let claims = verify_dial_jwt(
            &ticket.jwt,
            &minter.jwks(),
            &DialExpectations::new(subject, DialScope::terminal(agent, workspace)),
            Utc::now(),
        )
        .expect("ticket verifies");
        claims.nonce
    }

    #[test]
    fn mint_then_verify_round_trip_with_the_published_jwks() {
        let minter = minter();
        let agent_id = Uuid::new_v4();
        let ticket = minter
            .mint(test_subject(), test_scope(agent_id), "nonce-1")
            .expect("mint signs the grant");
        let claims = verify_dial_jwt(
            &ticket.jwt,
            &minter.jwks(),
            &expectations(agent_id),
            Utc::now(),
        )
        .expect("a fresh grant verifies against the published keys");
        assert_eq!(claims.iss, "https://libre.example.ts.net");
        assert_eq!(claims.aud, AUDIENCE);
        assert_eq!(claims.sub, test_subject());
        assert_eq!(claims.scope.agent_id, agent_id);
        assert_eq!(claims.scope.workspace_id, test_workspace());
        assert_eq!(claims.nonce, "nonce-1");
        assert!(claims.exp - claims.iat <= DIAL_TTL_MAX.num_seconds());
        // The wire envelope is the struct spec 37 describes.
        let hello = serde_json::to_vec(&HelloDial {
            agent_id,
            subject: test_subject(),
            jwt: ticket.jwt.clone(),
        })
        .expect("hello encodes");
        let parsed: HelloDial = serde_json::from_slice(&hello).expect("hello decodes");
        assert_eq!(parsed.jwt, ticket.jwt);
    }

    #[test]
    fn mint_ttl_is_capped_at_ten_seconds() {
        let minter = DialMinter::with_ttl("https://x.test", Duration::hours(1));
        let ticket = minter
            .mint(test_subject(), test_scope(Uuid::new_v4()), "n")
            .expect("capped mint");
        assert!(ticket.expires_at - Utc::now() <= DIAL_TTL_MAX + Duration::seconds(1));
    }

    #[test]
    fn expired_grants_are_rejected_and_unique_jtis_are_minted() {
        let key = DialSigningKey::generate();
        let agent_id = Uuid::new_v4();
        let expired = key
            .sign_dial(
                "iss",
                test_subject(),
                test_scope(agent_id),
                "n",
                Uuid::new_v4(),
                Utc::now() - Duration::seconds(120),
                DIAL_TTL_MAX,
            )
            .expect("expired grant signs");
        let error = verify_dial_jwt(&expired, &key.jwks(), &expectations(agent_id), Utc::now())
            .expect_err("120s past a 10s grant (beyond the skew allowance) must be rejected");
        assert!(error.to_string().contains("expired"), "{error}");

        // Every mint carries a distinct one-time identifier.
        let minter = minter();
        let mut jtis = HashSet::new();
        for _ in 0..16 {
            let ticket = minter
                .mint(test_subject(), test_scope(agent_id), "n")
                .expect("mint");
            let claims = verify_dial_jwt(
                &ticket.jwt,
                &minter.jwks(),
                &expectations(agent_id),
                Utc::now(),
            )
            .expect("verify");
            assert!(jtis.insert(claims.jti.clone()), "jti must be unique");
        }
    }

    #[tokio::test]
    async fn rbac_denial_produces_no_mint() {
        // No db pool, non-owner actor: the engine resolves no grants, so
        // every check denies. The dial authorizer must surface that as 403
        // *without* signing anything.
        let minter = minter();
        let authorizer =
            DialAuthorizer::new(Authz::unwired(), store_with(true), Arc::clone(&minter));
        let error = authorizer
            .authorize_and_mint(Uuid::new_v4(), false, Uuid::new_v4(), None, "nonce")
            .await
            .expect_err("an actor with no grants cannot mint");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        // Sanity: the same minter happily mints when called directly, so
        // the denial above was the RBAC gate, not a broken minter.
        assert!(
            minter
                .mint(test_subject(), test_scope(Uuid::new_v4()), "nonce")
                .is_ok()
        );
    }

    #[tokio::test]
    async fn workspace_owner_mints_but_a_cross_user_caller_is_denied() {
        let facts = facts(true);
        let owner = facts.owner_id;
        let agent = Uuid::new_v4();
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: Some(facts) }),
            minter(),
        );

        let (coordinator, session_hex) = session_coordinator(agent, [7_u8; 32]).await;
        let grants = MeshDialGrants::with_coordinator(authorizer.clone(), coordinator);
        let ticket = grants
            .grant_for_user(&user(owner, Role::Member), None, agent)
            .await
            .expect("the workspace owner keeps the legitimate terminal flow");
        let claims = verify_dial_jwt(
            &ticket.jwt,
            &authorizer.minter().jwks(),
            &DialExpectations::new(owner, DialScope::terminal(agent, facts.workspace_id)),
            Utc::now(),
        )
        .expect("owner grant verifies");
        assert_eq!(claims.sub, owner);
        assert_eq!(claims.scope.agent_id, agent);
        assert_eq!(claims.scope.workspace_id, facts.workspace_id);
        assert_eq!(ticket.subject, owner);
        assert_eq!(
            claims.nonce, session_hex,
            "the mint is bound to the agent's live coordination session"
        );

        let error = grants
            .grant_for_user(&user(Uuid::new_v4(), Role::Member), None, agent)
            .await
            .expect_err("a different user has no cross-user/cross-org grant");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn mesh_grants_follow_the_agent_session_across_rejoin() {
        let facts = facts(true);
        let owner = facts.owner_id;
        let agent = Uuid::new_v4();
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: Some(facts) }),
            minter(),
        );
        let (coordinator, first_hex) = session_coordinator(agent, [7_u8; 32]).await;
        let grants = MeshDialGrants::with_coordinator(authorizer.clone(), coordinator.clone());
        let first = grants
            .grant_for_user(&user(owner, Role::Member), None, agent)
            .await
            .expect("first-session mint");
        assert_eq!(
            ticket_nonce(
                authorizer.minter(),
                &first,
                owner,
                agent,
                facts.workspace_id
            ),
            first_hex,
            "the mint carries the live session nonce"
        );
        // Agent rejoin: a new coordinate connection with a new session nonce
        // (resume and failover rejoin re-key the session the same way).
        join_agent_session(&coordinator, agent, [9_u8; 32]).await;
        let second = grants
            .grant_for_user(&user(owner, Role::Member), None, agent)
            .await
            .expect("rejoined mint");
        let second_hex = ticket_nonce(
            authorizer.minter(),
            &second,
            owner,
            agent,
            facts.workspace_id,
        );
        assert_eq!(
            second_hex,
            libredev_mesh::ws::encode_session_nonce(&[9_u8; 32])
        );
        assert_ne!(
            first_hex, second_hex,
            "a grant captured from the old session can no longer be minted-equivalent \
             on the rejoined one"
        );
    }

    #[tokio::test]
    async fn mesh_grant_mints_fail_closed_without_a_live_coordination_session() {
        let facts = facts(true);
        let owner = facts.owner_id;
        let agent = Uuid::new_v4();
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: Some(facts) }),
            minter(),
        );
        // Coordinator up, agent has no live coordinate connection: honest
        // 503, no JWT with a random nonce is ever signed.
        let coordinator = libredev_mesh::Coordinator::with_policy(
            libredev_mesh::InMemoryStore::new(),
            libredev_mesh::coordinator::AllowAllPolicy,
        );
        let grants = MeshDialGrants::with_coordinator(authorizer.clone(), coordinator);
        let error = grants
            .grant_for_user(&user(owner, Role::Member), None, agent)
            .await
            .expect_err("minting requires a live coordination session");
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        // Misconfigured deployment (no session source wired at all): the
        // mint refuses rather than signing an unbound grant.
        let grants = MeshDialGrants::new(authorizer);
        let error = grants
            .grant_for_user(&user(owner, Role::Member), None, agent)
            .await
            .expect_err("an unwired session source must not sign unbound grants");
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn scoped_app_mint_checks_subject_workspace_admin_and_liveness() {
        let facts = facts(true);
        let owner = facts.owner_id;
        let agent = Uuid::new_v4();
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: Some(facts) }),
            minter(),
        );
        let scope = DialScope::for_service(agent, facts.workspace_id, "app.v1:localhost:8080")
            .expect("app scope");

        let owner_ticket = authorizer
            .authorize_and_mint_scoped(owner, false, scope.clone(), None, "owner-app")
            .await
            .expect("workspace owner may open an app");
        let claims = verify_dial_jwt(
            &owner_ticket.jwt,
            &authorizer.minter().jwks(),
            &DialExpectations::new(owner, scope.clone()),
            Utc::now(),
        )
        .expect("owner app grant verifies");
        assert_eq!(claims.sub, owner);
        assert_eq!(claims.scope.agent_id, agent);
        assert_eq!(claims.scope.workspace_id, facts.workspace_id);
        assert_eq!(claims.scope.service, "app.v1");
        assert_eq!(claims.scope.host, "localhost");
        assert_eq!(claims.scope.port_min, 8080);
        assert_eq!(claims.scope.port_max, 8080);

        let admin = Uuid::new_v4();
        authorizer
            .authorize_and_mint_scoped(admin, true, scope.clone(), None, "admin-app")
            .await
            .expect("deployment admin may open an app");

        let error = authorizer
            .authorize_and_mint_scoped(Uuid::new_v4(), false, scope.clone(), None, "foreign-app")
            .await
            .expect_err("cross-user app mint must deny");
        assert_eq!(error.0, StatusCode::FORBIDDEN);

        let wrong_workspace =
            DialScope::for_service(agent, Uuid::new_v4(), "app.v1:localhost:8080")
                .expect("wrong workspace scope");
        let error = authorizer
            .authorize_and_mint_scoped(owner, false, wrong_workspace, None, "wrong-workspace")
            .await
            .expect_err("an unrelated workspace must not be substituted");
        assert_eq!(error.0, StatusCode::FORBIDDEN);

        let dead = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore {
                facts: Some(AgentDialFacts {
                    live: false,
                    ..facts
                }),
            }),
            minter(),
        );
        let error = dead
            .authorize_and_mint_scoped(admin, true, scope, None, "dead-app")
            .await
            .expect_err("a dead agent must not receive an app grant");
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn user_less_mesh_grant_path_fails_closed() {
        let grants = MeshDialGrants::new(DialAuthorizer::new(
            Authz::unwired(),
            store_with(true),
            minter(),
        ));
        let error = grants
            .grant_for(Uuid::new_v4())
            .await
            .expect_err("a user-less caller must not mint a production grant");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert!(error.1.contains("authenticated user"));
    }

    #[tokio::test]
    async fn dead_agent_produces_no_mint() {
        let minter = minter();
        // Deployment-owner short-circuit: unwired Authz grants the owner a
        // site-wide allow, so the only thing left that can deny is liveness.
        let authorizer =
            DialAuthorizer::new(Authz::unwired(), store_with(false), Arc::clone(&minter));
        let error = authorizer
            .authorize_and_mint(Uuid::new_v4(), true, Uuid::new_v4(), None, "nonce")
            .await
            .expect_err("a disconnected agent must not receive a grant");
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            minter
                .mint(test_subject(), test_scope(Uuid::new_v4()), "n")
                .is_ok()
        );
    }

    #[tokio::test]
    async fn unknown_agent_produces_no_mint() {
        let minter = minter();
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: None }),
            Arc::clone(&minter),
        );
        let error = authorizer
            .authorize_and_mint(Uuid::new_v4(), true, Uuid::new_v4(), None, "nonce")
            .await
            .expect_err("a deleted agent must not receive a grant");
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn owner_grant_allows_workspace_connect_in_the_engine() {
        // Guards the resource construction in `authorize_and_mint`: the
        // deployment-owner path through the same engine and same shaped
        // resource must allow, or the denial tests above prove nothing.
        let actor = Actor::user(Uuid::new_v4());
        let grants = vec![Grant::allow(Level::Site, "*", "*", None)];
        let resource = Resource::new(resources::WORKSPACE)
            .with_id(Uuid::new_v4())
            .with_owner(actor.id)
            .in_org(Uuid::new_v4());
        let decision = evaluate(&actor, &grants, Action::Connect, &resource);
        assert!(matches!(decision, Decision::Allow), "{decision:?}");
    }

    /// A workspace-`connect` allow-list pinned to exactly one workspace id,
    /// the shape `TokenRecord::authorization_scope` produces for a
    /// `connection:use` PAT carrying one `resource:<uuid>` entry.
    fn allow_list_scope(workspace_id: Uuid) -> crate::authorization::model::Scope {
        crate::authorization::model::Scope {
            name: "test-allowlist".to_owned(),
            allow: vec![(resources::WORKSPACE.to_owned(), "connect".to_owned())],
            resources: vec![workspace_id],
            any_resource: false,
        }
    }

    #[test]
    fn workspace_read_and_connect_grants_are_distinct() {
        let actor = Actor::user(Uuid::new_v4());
        let resource = Resource::new(resources::WORKSPACE)
            .with_id(Uuid::new_v4())
            .with_owner(actor.id)
            .in_org(Uuid::new_v4());
        let read = vec![Grant::allow(
            Level::Site,
            resources::WORKSPACE,
            Action::Read.as_str(),
            None,
        )];
        assert!(matches!(evaluate(&actor, &read, Action::Read, &resource), Decision::Allow));
        assert!(matches!(evaluate(&actor, &read, Action::Connect, &resource), Decision::Deny(_)));
        let connect = vec![Grant::allow(
            Level::Site,
            resources::WORKSPACE,
            Action::Connect.as_str(),
            None,
        )];
        assert!(matches!(evaluate(&actor, &connect, Action::Connect, &resource), Decision::Allow));
        assert!(matches!(evaluate(&actor, &connect, Action::Read, &resource), Decision::Deny(_)));
    }

    #[tokio::test]
    async fn diagnostic_read_mint_requires_read_and_preserves_isolation() {
        let agent = Uuid::new_v4();
        let facts = facts(true);
        let owner = facts.owner_id;
        let workspace = facts.workspace_id;
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: Some(facts) }),
            minter(),
        );
        let scope = DialScope::agent_local_api(agent, workspace);
        let read_scope = crate::authorization::model::Scope {
            name: "read-only".to_owned(),
            allow: vec![(resources::WORKSPACE.to_owned(), "read".to_owned())],
            resources: vec![workspace],
            any_resource: false,
        };
        let ticket = authorizer
            .authorize_and_mint_scoped_read(owner, false, scope.clone(), Some(read_scope), "read")
            .await
            .expect("workspace read permits the diagnostic grant");
        let claims = verify_dial_jwt(
            &ticket.jwt,
            &authorizer.minter().jwks(),
            &DialExpectations::new(owner, scope.clone()),
            Utc::now(),
        )
        .expect("grant verifies");
        assert_eq!(claims.scope, scope);

        let connect_only = crate::authorization::model::Scope {
            name: "connect-only".to_owned(),
            allow: vec![(resources::WORKSPACE.to_owned(), "connect".to_owned())],
            resources: vec![workspace],
            any_resource: false,
        };
        let error = authorizer
            .authorize_and_mint_scoped_read(owner, false, scope.clone(), Some(connect_only), "connect")
            .await
            .expect_err("connect-only credential cannot mint a read grant");
        assert_eq!(error.0, StatusCode::FORBIDDEN);

        let error = authorizer
            .authorize_and_mint_scoped_read(Uuid::new_v4(), false, scope.clone(), None, "stranger")
            .await
            .expect_err("another user has no owner/org isolation bypass");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        let error = authorizer
            .authorize_and_mint_scoped_read(
                owner,
                false,
                DialScope::agent_local_api(agent, Uuid::new_v4()),
                None,
                "wrong-workspace",
            )
            .await
            .expect_err("the authoritative workspace cannot be substituted");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn token_scope_ceiling_blocks_mints_outside_the_allow_list() {
        let agent = Uuid::new_v4();
        let facts = facts(true);
        let owner = facts.owner_id;
        let listed = facts.workspace_id;
        let authorizer = DialAuthorizer::new(
            Authz::unwired(),
            Arc::new(FakeStore { facts: Some(facts) }),
            minter(),
        );

        // The allow-listed workspace still mints for its owner.
        authorizer
            .authorize_and_mint(
                owner,
                false,
                agent,
                Some(allow_list_scope(listed)),
                "listed",
            )
            .await
            .expect("the allow-listed workspace mints");

        // A foreign workspace denies on the workspace-owner path.
        let error = authorizer
            .authorize_and_mint(
                owner,
                false,
                agent,
                Some(allow_list_scope(Uuid::new_v4())),
                "foreign",
            )
            .await
            .expect_err("an allow-list over another workspace must deny");
        assert_eq!(error.0, StatusCode::FORBIDDEN);

        // …and on the deployment-owner fast path.
        let error = authorizer
            .authorize_and_mint(
                Uuid::new_v4(),
                true,
                agent,
                Some(allow_list_scope(Uuid::new_v4())),
                "root",
            )
            .await
            .expect_err("the deployment-owner path is not scope-free either");
        assert_eq!(error.0, StatusCode::FORBIDDEN);

        // The scoped (app/SSH/TCP) mint path is capped the same way.
        let app_scope =
            DialScope::for_service(agent, listed, "app.v1:localhost:8080").expect("app scope");
        let error = authorizer
            .authorize_and_mint_scoped(
                owner,
                false,
                app_scope,
                Some(allow_list_scope(Uuid::new_v4())),
                "app",
            )
            .await
            .expect_err("a scoped mint outside the allow-list must deny");
        assert_eq!(error.0, StatusCode::FORBIDDEN);

        // A token whose scope names never cover `workspace:connect` mints
        // nothing even for its own allow-listed workspace (read-only PAT).
        let read_only = crate::authorization::model::Scope {
            allow: vec![("*".to_owned(), "read".to_owned())],
            ..allow_list_scope(listed)
        };
        let error = authorizer
            .authorize_and_mint(owner, false, agent, Some(read_only), "read-only")
            .await
            .expect_err("a read-only allow-list cannot mint a connect grant");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
    }
}
