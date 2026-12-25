//! Agent-token authentication for `/api/v1/agent/*` (spec 07 "Agent-facing
//! API surface", spec 26 T4, spec 35 section 3).
//!
//! `Authorization: Bearer ldv_ag_<id12>_<secret43>` parses through
//! `libredev-agent-token` and resolves the agent by exact hash lookup: the
//! ring's live sequences each produce a candidate `seq || HMAC` value, and
//! `workspace_agents.auth_token_hash` is matched against them, and the row
//! must also be live on its `auth_token_expires_at` clock (the
//! `agent.token_ttl` expiry, migration 0060). Soft-deleted agents (revoked
//! tokens), tokens whose sequence was retired, and tokens past their expiry
//! are uniformly 401; nothing distinguishes a wrong token from a revoked or
//! expired one, so credential state never leaks.

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, header},
};
use libredev_agent_token::{AgentToken, TokenError};
use sqlx::Row;

use crate::{ApiError, AppState};

use super::AgentService;
use super::store::{AgentContext, internal, load_agent_context, pool, rehash_token_best_effort};

/// Authenticated agent plus its joined workspace context. Every route acts
/// only on resources belonging to `context.agent_id`: the token itself is
/// the scope, and cross-agent references read as not-found.
#[derive(Debug, Clone)]
pub struct AuthenticatedAgent {
    /// Agent identity and workspace/build/owner context.
    pub(crate) context: AgentContext,
    /// True when the credential is a devcontainer bootstrap token
    /// (spec 38 section 4). Bootstrap credentials authenticate `POST /hello`
    /// only; the hello handler consumes the credential and rotates the
    /// child onto its permanent agent token. The stored hash is the
    /// candidate matched at lookup time, which
    /// [`crate::devcontainers::store::consume_bootstrap_for_agent`]
    /// consumes.
    pub(crate) bootstrap: Option<BootstrapCredential>,
}

/// The consumed-at-hello half of a bootstrap authentication: the matched
/// stored hash of the presented credential.
#[derive(Debug, Clone)]
pub struct BootstrapCredential {
    /// Stored `seq || HMAC` hash matching `workspace_devcontainers
    /// .bootstrap_token_hash` for this child.
    pub(crate) token_hash: Vec<u8>,
}

impl AuthenticatedAgent {
    /// The workspace agent this credential belongs to.
    #[must_use]
    pub fn agent_id(&self) -> uuid::Uuid {
        self.context.agent_id
    }

    /// Whether this request authenticated with a bootstrap credential that
    /// has not been consumed yet.
    #[must_use]
    pub fn bootstrap_pending(&self) -> bool {
        self.bootstrap.is_some()
    }
}

/// The credential lookup every agent request runs: exact-hash match across
/// the ring's live sequences, soft-deletion excluded, and the mint-time
/// `auth_token_expires_at` expiry honored (the `agent.token_ttl` contract,
/// migration 0060). `$1` carries the candidate `seq || HMAC` hashes; the
/// expiry clock runs on the database (server) time, never a client hint.
/// Exported so the agent-credential gate can pin the predicate against
/// real rows without duplicating the statement text.
pub const AGENT_TOKEN_LOOKUP_SQL: &str =
    "SELECT id, auth_token_hash FROM workspace_agents
      WHERE auth_token_hash = ANY($1::bytea[]) AND deleted_at IS NULL
        AND (auth_token_expires_at IS NULL OR auth_token_expires_at > now())";

impl FromRequestParts<AppState> for AuthenticatedAgent {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let service = parts
            .extensions
            .get::<std::sync::Arc<AgentService>>()
            .cloned()
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::internal(
                    "Agent API service is not mounted.",
                ))
            })?;
        let pool = pool(state)?;
        let raw = bearer_token(&parts.headers).ok_or_else(unauthorized)?;
        let token = match AgentToken::parse(raw) {
            Ok(token) => token,
            Err(TokenError::InvalidFormat | TokenError::UnknownType) => {
                return Err(unauthorized());
            }
            Err(error) => return Err(internal(error)),
        };

        // Exact-hash lookup across live keyring sequences: no row scan, and
        // retired sequences contribute no candidate (spec 35 section 3.2).
        // `auth_token_expires_at` is the `agent.token_ttl` expiry stamped at
        // mint time (migration 0060): an expired credential misses the
        // lookup like any other bad credential, so expiry state never leaks
        // through the 401. NULL rows (pre-migration material, bootstrap-
        // reserved child rows) keep verifying until their next mint.
        let candidates = service.keyring.lookup_hashes(&token).map_err(internal)?;
        let hashes: Vec<Vec<u8>> = candidates.iter().map(|(_, hash)| hash.clone()).collect();
        let rows = sqlx::query(AGENT_TOKEN_LOOKUP_SQL)
        .bind(&hashes)
        .fetch_all(pool)
        .await
        .map_err(internal)?;

        let row = match rows.as_slice() {
            [row] => row,
            [] => {
                // Devcontainer bootstrap fallback (spec 38 section 4): a
                // child's first credential is the single-use bootstrap
                // token, matched against
                // `workspace_devcontainers.bootstrap_token_hash`. It
                // authenticates `POST /hello` and nothing else, because
                // consuming it there is what upgrades the child to its
                // permanent agent token; everywhere else the same 401 as
                // any bad credential answers.
                if !parts.uri.path().ends_with("/hello") {
                    return Err(unauthorized());
                }
                let Some((child, stored_hash)) =
                    crate::devcontainers::store::find_live_bootstrap(pool, &hashes)
                        .await
                        .map_err(internal)?
                else {
                    return Err(unauthorized());
                };
                let Some(context) = load_agent_context(pool, child.agent_id).await? else {
                    // The credential is valid but the build chain is not
                    // visible; same posture as a normal token's 401.
                    return Err(unauthorized());
                };
                return Ok(Self {
                    context,
                    bootstrap: Some(BootstrapCredential {
                        token_hash: stored_hash,
                    }),
                });
            }
            many => {
                // Two agents sharing a token is corruption, not a client
                // problem; fail closed without revealing which rows matched.
                tracing::error!(
                    count = many.len(),
                    "multiple workspace_agents share an auth_token_hash"
                );
                return Err(unauthorized());
            }
        };
        let agent_id: uuid::Uuid = row.get("id");

        // Sliding re-hash (spec 35 section 3.3): a match under a non-active
        // sequence rewrites the row under the active one, best effort.
        let stored_hash: Vec<u8> = row.get("auth_token_hash");
        let matched_seq = stored_hash
            .get(..4)
            .map(|prefix| u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]));
        if matched_seq.is_some_and(|seq| seq != service.keyring.active_seq())
            && let Ok(current) = service.keyring.hash(&token)
        {
            rehash_token_best_effort(
                pool,
                agent_id,
                &stored_hash,
                &current,
                service.keyring.as_ref(),
            )
            .await;
        }

        let Some(context) = load_agent_context(pool, agent_id).await? else {
            // The credential is valid but the build chain is not visible:
            // the reference answers this with 401 and a provisioning hint.
            return Err(ApiError::from(
                libredev_common::Error::unauthorized(
                    "This agent token is not attached to a readable workspace build.",
                )
                .with_detail("the agent's provision job may still be running; retry shortly"),
            ));
        };
        Ok(Self {
            context,
            bootstrap: None,
        })
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())?;
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn unauthorized() -> ApiError {
    ApiError::from(libredev_common::Error::unauthorized(
        "A valid agent token is required.",
    ))
}
