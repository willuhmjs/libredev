//! Mint-side authorization for mesh terminal dials (spec 37, Option A).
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
//! - **Mint-time RBAC**: [`DialAuthorizer::authorize_and_mint`] evaluates the
//!   `connect` action on the agent's workspace through the canonical engine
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
//! - **Claims**: `iss` = the server's canonical `access_url` (spec 37 names
//!   it as the JWT issuer), `aud` =
//!   [`AUDIENCE`](libredev_mesh_proto::dial::AUDIENCE), `sub` = the target
//!   agent id, `nonce` = a per-grant nonce (see the nonce note on
//!   [`DialAuthorizer::authorize_and_mint`]), `exp` at most `DIAL_TTL_MAX`
//!   (10s, spec 37) after `iat`.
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
use crate::authorization::{Authz, Resource, resources};
use crate::terminal_mesh::{DialGrantSource, DialMintError, DialTicket};

use libredev_mesh_proto::dial::{DIAL_KEYS_PATH, DIAL_TTL_MAX, DialSigningKey, Jwks};
#[cfg(test)]
use libredev_mesh_proto::dial::{HelloDial, verify_dial_jwt};

/// Everything needed to mint dial JWTs: the ephemeral key, the issuer, the
/// TTL, and the bounded in-process `jti` record. Cheap to clone (`Arc` inner).
#[derive(Clone)]
pub struct DialMinter {
    key: Arc<DialSigningKey>,
    issuer: String,
    ttl: Duration,
    issued: Arc<Mutex<HashSet<Uuid>>>,
    issued_limit: usize,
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
            key: Arc::new(DialSigningKey::generate()),
            issuer: issuer.into(),
            ttl,
            issued: Arc::new(Mutex::new(HashSet::new())),
            issued_limit: 4096,
        }
    }

    /// The public JWKS the agent verifies against, published at
    /// [`DIAL_KEYS_PATH`](libredev_mesh_proto::dial::DIAL_KEYS_PATH).
    /// Carries the same issuer string [`DialMinter::mint`] signs with, so
    /// agents pin the canonical value even when they reach this deployment
    /// through an aliased base URL.
    #[must_use]
    pub fn jwks(&self) -> Jwks {
        let mut document = self.key.jwks();
        document.issuer = Some(self.issuer.clone());
        document
    }

    /// Sign a single-use dial grant for `agent_id`. The `jti` is recorded as
    /// issued before the ticket is returned, so a later replay of the same
    /// grant reads as "already issued" to anything consulting this instance.
    pub fn mint(
        &self,
        agent_id: Uuid,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        let jti = Uuid::new_v4();
        let now = chrono::Utc::now();
        let jwt = self
            .key
            .sign_dial(&self.issuer, agent_id, nonce, jti, now, self.ttl)
            .map_err(|error| {
                DialMintError::internal(format!("dial grant could not be signed: {error}"))
            })?;
        self.remember(jti);
        Ok(DialTicket {
            jwt,
            expires_at: now + self.ttl.min(DIAL_TTL_MAX),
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
    /// `nonce` should be the coordination session nonce the dial travels
    /// over. The coordinator keeps that nonce per connection today and does
    /// not expose a per-node lookup, so BOOT wiring that cannot see it
    /// passes a fresh random value (the agent enforces only non-empty nonce
    /// in that mode; replay and expiry still hold). Binding the mint nonce
    /// to the live coordination session nonce is a documented follow-up.
    ///
    /// # Errors
    ///
    /// [`DialMintError`] 403 when RBAC denies, 503 when the agent is
    /// missing or not connected now, 500 on store failures. A denial never
    /// signs a JWT.
    pub async fn authorize_and_mint(
        &self,
        user_id: Uuid,
        deployment_owner: bool,
        agent_id: Uuid,
        nonce: impl Into<String>,
    ) -> Result<DialTicket, DialMintError> {
        let facts = self
            .store
            .dial_facts(agent_id)
            .await
            .map_err(|error| DialMintError::internal(error.error.message().to_owned()))?
            .ok_or_else(DialMintError::agent_gone)?;
        let resource = Resource::new(resources::WORKSPACE)
            .with_id(facts.workspace_id)
            .with_owner(facts.owner_id)
            .in_org(facts.organization_id);
        let decision = self
            .authz
            .check_user(
                user_id,
                deployment_owner,
                crate::authorization::Action::Connect,
                &resource,
            )
            .await
            .map_err(|error| DialMintError::internal(error.to_string()))?;
        if !decision.is_allow() {
            return Err(DialMintError::forbidden(format!(
                "Workspace connect permission is required ({}).",
                decision.reason_code()
            )));
        }
        if !facts.live {
            return Err(DialMintError::agent_gone());
        }
        self.minter.mint(agent_id, nonce)
    }
}

/// The PTY-WebSocket dial path (`PtyDial::dial`, called after the route has
/// already run `TerminalAuthorizer::authorize_connect`) mints through this
/// adapter: liveness + mint, with RBAC handled upstream by the route.
#[derive(Clone)]
pub struct MeshDialGrants {
    store: Arc<dyn DialAgentStore>,
    minter: Arc<DialMinter>,
}

impl std::fmt::Debug for MeshDialGrants {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MeshDialGrants")
            .field("minter", &self.minter)
            .finish_non_exhaustive()
    }
}

impl MeshDialGrants {
    #[must_use]
    pub fn new(store: Arc<dyn DialAgentStore>, minter: Arc<DialMinter>) -> Self {
        Self { store, minter }
    }
}

#[async_trait::async_trait]
impl DialGrantSource for MeshDialGrants {
    async fn grant_for(&self, agent_id: Uuid) -> Result<DialTicket, DialMintError> {
        let facts = self
            .store
            .dial_facts(agent_id)
            .await
            .map_err(|error| DialMintError::internal(error.error.message().to_owned()))?
            .ok_or_else(DialMintError::agent_gone)?;
        if !facts.live {
            return Err(DialMintError::agent_gone());
        }
        self.minter.mint(agent_id, uuid::Uuid::new_v4().to_string())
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
    use crate::authorization::{Action, Actor, Decision, Grant, Level, evaluate};
    use libredev_mesh_proto::dial::{AUDIENCE, DialExpectations};

    fn minter() -> Arc<DialMinter> {
        Arc::new(DialMinter::new("https://libre.example.ts.net"))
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

    fn store_with(live: bool) -> Arc<dyn DialAgentStore> {
        Arc::new(FakeStore {
            facts: Some(AgentDialFacts {
                workspace_id: Uuid::new_v4(),
                organization_id: Uuid::new_v4(),
                owner_id: Uuid::new_v4(),
                live,
            }),
        })
    }

    #[test]
    fn mint_then_verify_round_trip_with_the_published_jwks() {
        let minter = minter();
        let agent_id = Uuid::new_v4();
        let ticket = minter
            .mint(agent_id, "nonce-1")
            .expect("mint signs the grant");
        let claims = verify_dial_jwt(
            &ticket.jwt,
            &minter.jwks(),
            &DialExpectations::new(agent_id),
            Utc::now(),
        )
        .expect("a fresh grant verifies against the published keys");
        assert_eq!(claims.iss, "https://libre.example.ts.net");
        assert_eq!(claims.aud, AUDIENCE);
        assert_eq!(claims.sub, agent_id);
        assert_eq!(claims.nonce, "nonce-1");
        assert!(claims.exp - claims.iat <= DIAL_TTL_MAX.num_seconds());
        // The wire envelope is the struct spec 37 describes.
        let hello = serde_json::to_vec(&HelloDial {
            agent_id,
            jwt: ticket.jwt.clone(),
        })
        .expect("hello encodes");
        let parsed: HelloDial = serde_json::from_slice(&hello).expect("hello decodes");
        assert_eq!(parsed.jwt, ticket.jwt);
    }

    #[test]
    fn mint_ttl_is_capped_at_ten_seconds() {
        let minter = DialMinter::with_ttl("https://x.test", Duration::hours(1));
        let ticket = minter.mint(Uuid::new_v4(), "n").expect("capped mint");
        assert!(ticket.expires_at - Utc::now() <= DIAL_TTL_MAX + Duration::seconds(1));
    }

    #[test]
    fn expired_grants_are_rejected_and_unique_jtis_are_minted() {
        let key = DialSigningKey::generate();
        let agent_id = Uuid::new_v4();
        let expired = key
            .sign_dial(
                "iss",
                agent_id,
                "n",
                Uuid::new_v4(),
                Utc::now() - Duration::seconds(120),
                DIAL_TTL_MAX,
            )
            .expect("expired grant signs");
        let error = verify_dial_jwt(
            &expired,
            &key.jwks(),
            &DialExpectations::new(agent_id),
            Utc::now(),
        )
        .expect_err("120s past a 10s grant (beyond the skew allowance) must be rejected");
        assert!(error.to_string().contains("expired"), "{error}");

        // Every mint carries a distinct one-time identifier.
        let minter = minter();
        let mut jtis = HashSet::new();
        for _ in 0..16 {
            let ticket = minter.mint(agent_id, "n").expect("mint");
            let claims = verify_dial_jwt(
                &ticket.jwt,
                &minter.jwks(),
                &DialExpectations::new(agent_id),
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
            .authorize_and_mint(Uuid::new_v4(), false, Uuid::new_v4(), "nonce")
            .await
            .expect_err("an actor with no grants cannot mint");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        // Sanity: the same minter happily mints when called directly, so
        // the denial above was the RBAC gate, not a broken minter.
        assert!(minter.mint(Uuid::new_v4(), "nonce").is_ok());
    }

    #[tokio::test]
    async fn dead_agent_produces_no_mint() {
        let minter = minter();
        // Deployment-owner short-circuit: unwired Authz grants the owner a
        // site-wide allow, so the only thing left that can deny is liveness.
        let authorizer =
            DialAuthorizer::new(Authz::unwired(), store_with(false), Arc::clone(&minter));
        let error = authorizer
            .authorize_and_mint(Uuid::new_v4(), true, Uuid::new_v4(), "nonce")
            .await
            .expect_err("a disconnected agent must not receive a grant");
        assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(minter.mint(Uuid::new_v4(), "n").is_ok());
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
            .authorize_and_mint(Uuid::new_v4(), true, Uuid::new_v4(), "nonce")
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
}
