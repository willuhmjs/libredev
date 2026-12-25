//! The three public exchange routes plus the shared instance-id exchange.
//!
//! Routes mount under the `/api/v1/agent` nest but deliberately do not use
//! the [`crate::agents::AuthenticatedAgent`] extractor — the caller has no
//! token yet; the signed cloud identity is the credential (spec-07 route
//! family extended per the reference lane's public exchange endpoints).
//!
//! Shared flow after a verifier returns an instance id (reference parity,
//! adapted to this schema and credential model):
//!
//! 1. Look up live agents whose projected `workspace_agent_instances` row
//!    carries the instance id. None: the fixed existence-hiding 404.
//! 2. Bind to `agent_name` when the caller sent one (404 when no match);
//!    when several agents share the instance and no name was sent, answer
//!    409 listing the names — the reference does this because the caller
//!    has already *proven* cloud instance identity, so the names are not a
//!    disclosure to this caller.
//! 3. The agent must belong to its workspace's latest build. A recycled
//!    instance id must never mint a token for a retired build.
//! 4. Mint a fresh agent token, store only its keyring hash
//!    (`auth_token_hash`), and return the plaintext exactly once. The
//!    exchange is therefore also a rotation: a previously handed-out token
//!    stops verifying the moment a second exchange succeeds.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::routing::post;
use axum::{Extension, Router};
use libredev_agent_token::AgentToken;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::{ApiError, ApiResult, AppState};

use super::super::handlers::json_body;
use super::super::store::{
    CREDENTIAL_MINT_ATTEMPTS, agent_hash_is_signing, credential_retry_exhausted, internal,
    lock_agent_credential_write, pool,
};
use super::InstanceIdentityService;
use super::{AwsInstanceIdentityVerifier, AzureInstanceIdentityVerifier};
use super::{GoogleInstanceIdentityVerifier, IdentityReject, IdentityVerifiers};

/// `POST /exchange/aws-instance-identity` request body.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsInstanceIdentityToken {
    /// Base64 raw RSA PKCS#1 v1.5 signature over `document`.
    pub signature: String,
    /// The exact identity-document JSON bytes the signature covers.
    pub document: String,
    /// Disambiguates when several agents share one instance id.
    #[serde(default)]
    pub agent_name: Option<String>,
}

/// `POST /exchange/azure-instance-identity` request body.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureInstanceIdentityToken {
    /// Base64 DER PKCS#7 `SignedData` envelope from IMDS.
    pub signature: String,
    #[serde(default)]
    pub agent_name: Option<String>,
}

/// `POST /exchange/google-instance-identity` request body.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleInstanceIdentityToken {
    /// Compact JWS from the GCE identity endpoint.
    pub json_web_token: String,
    #[serde(default)]
    pub agent_name: Option<String>,
}

/// Signed identity proofs are bearer-usable until they expire, so the
/// request shapes redact the credential material in `Debug` exactly like
/// the exchanged token does; lengths are kept for log triage.
macro_rules! redact_credential_debug {
    ($ty:ty, $field:ident) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter
                    .debug_struct(stringify!($ty))
                    .field(
                        stringify!($field),
                        &format_args!("<redacted len={}>", self.$field.len()),
                    )
                    .field("agent_name", &self.agent_name)
                    .finish()
            }
        }
    };
}

redact_credential_debug!(AwsInstanceIdentityToken, signature);
redact_credential_debug!(AzureInstanceIdentityToken, signature);
redact_credential_debug!(GoogleInstanceIdentityToken, json_web_token);

/// The exchanged agent token. The plaintext appears exactly once, in this
/// response body; `Debug` is redacted so tracing or logs cannot leak it.
#[derive(Serialize)]
pub struct InstanceIdentityExchangeResponse {
    /// Fresh `ldv_ag_...` session token for the bound agent.
    pub session_token: String,
}

impl std::fmt::Debug for InstanceIdentityExchangeResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InstanceIdentityExchangeResponse")
            .field("session_token", &"<redacted>")
            .finish()
    }
}

/// Alias kept for symmetry with the other request shapes.
pub type AgentIdentityToken = GoogleInstanceIdentityToken;

/// The exchange routes, merged into the `/agent` nest. The service rides an
/// extension exactly like the control API's `AgentService`.
pub(crate) fn instance_identity_routes(service: Arc<InstanceIdentityService>) -> Router<AppState> {
    Router::new()
        .route("/exchange/aws-instance-identity", post(exchange_aws))
        .route("/exchange/azure-instance-identity", post(exchange_azure))
        .route("/exchange/google-instance-identity", post(exchange_google))
        .layer(tower_http::add_extension::AddExtensionLayer::new(service))
}

async fn exchange_aws(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<InstanceIdentityService>>,
    body: Result<Json<AwsInstanceIdentityToken>, JsonRejection>,
) -> ApiResult<Json<InstanceIdentityExchangeResponse>> {
    let request = json_body(body)?;
    let instance_id = match service
        .verifiers
        .aws
        .validate(&request.document, &request.signature)
    {
        Ok(instance_id) => instance_id,
        Err(rejection) => return Err(rejection_to_api("AWS", &rejection)),
    };
    exchange(state, service, &instance_id, request.agent_name.as_deref()).await
}

async fn exchange_azure(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<InstanceIdentityService>>,
    body: Result<Json<AzureInstanceIdentityToken>, JsonRejection>,
) -> ApiResult<Json<InstanceIdentityExchangeResponse>> {
    let request = json_body(body)?;
    let instance_id = match service.verifiers.azure.validate(&request.signature) {
        Ok(instance_id) => instance_id,
        Err(rejection) => return Err(rejection_to_api("Azure", &rejection)),
    };
    exchange(state, service, &instance_id, request.agent_name.as_deref()).await
}

async fn exchange_google(
    State(state): State<AppState>,
    Extension(service): Extension<Arc<InstanceIdentityService>>,
    body: Result<Json<GoogleInstanceIdentityToken>, JsonRejection>,
) -> ApiResult<Json<InstanceIdentityExchangeResponse>> {
    let request = json_body(body)?;
    let instance_id = match service
        .verifiers
        .google
        .validate(&request.json_web_token)
        .await
    {
        Ok(instance_id) => instance_id,
        Err(rejection) => return Err(rejection_to_api("GCP", &rejection)),
    };
    exchange(state, service, &instance_id, request.agent_name.as_deref()).await
}

/// Rejections answer the reference's posture: full detail to the log, a
/// generic credential-shaped response to the caller (verification failures
/// can carry fragments of certificate plumbing; they are not for the wire).
fn rejection_to_api(provider: &str, rejection: &IdentityReject) -> ApiError {
    match rejection {
        IdentityReject::Invalid(detail) => {
            tracing::warn!(provider, %detail, "cloud instance identity validation failed");
            ApiError::from(libredev_common::Error::unauthorized(format!(
                "Invalid {provider} instance identity."
            )))
        }
        IdentityReject::NotConfigured(detail) => {
            tracing::warn!(provider, %detail, "cloud instance identity is not configured");
            ApiError::from(libredev_common::Error::unavailable(format!(
                "{provider} instance identity exchange is not configured on this deployment."
            )))
        }
    }
}

/// One candidate agent row per live agent registered on the instance.
#[derive(Debug, sqlx::FromRow)]
struct InstanceAgentRow {
    agent_id: Uuid,
    agent_name: String,
    build_id: Uuid,
    workspace_id: Uuid,
}

const INSTANCE_AGENTS_SQL: &str = "
SELECT DISTINCT ON (a.id) a.id AS agent_id, a.name AS agent_name,
       wb.id AS build_id, w.id AS workspace_id
  FROM workspace_agent_instances i
  JOIN workspace_agents a ON a.id = i.agent_id AND a.deleted_at IS NULL
  JOIN workspace_resources r ON r.id = a.resource_id
  JOIN workspace_builds wb ON wb.job_id = r.job_id
  JOIN workspaces w ON w.id = wb.workspace_id
 WHERE i.instance_id = $1 AND i.deleted_at IS NULL
 ORDER BY a.id, a.name";

const LATEST_BUILD_SQL: &str = "
SELECT wb.id FROM workspace_builds wb
 WHERE wb.workspace_id = $1
 ORDER BY wb.build_number DESC
 LIMIT 1";

/// Shared post-validation flow: bind the instance id to exactly one agent
/// on the workspace's latest build, rotate its token, and answer once.
async fn exchange(
    state: AppState,
    service: Arc<InstanceIdentityService>,
    instance_id: &str,
    agent_name: Option<&str>,
) -> ApiResult<Json<InstanceIdentityExchangeResponse>> {
    let db = pool(&state)?;
    let rows = sqlx::query_as::<_, InstanceAgentRow>(INSTANCE_AGENTS_SQL)
        .bind(instance_id)
        .fetch_all(db)
        .await
        .map_err(internal)?;
    if rows.is_empty() {
        // Existence-hiding 404 per the repo's fixed-`not_found` contract;
        // the requested instance id is echoed to the log, not the wire.
        tracing::debug!(instance_id, "no agent registered for exchanged instance id");
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    let agent_name = agent_name.map(str::trim).filter(|name| !name.is_empty());
    let selected = if let Some(name) = agent_name {
        match rows.iter().find(|row| row.agent_name == name) {
            Some(row) => row,
            None => {
                tracing::debug!(
                    instance_id,
                    agent_name = name,
                    "no agent matches requested name"
                );
                return Err(ApiError::from(libredev_common::Error::not_found()));
            }
        }
    } else if rows.len() == 1 {
        &rows[0]
    } else {
        // Reference parity: proven-identity callers get the candidate names
        // so operators can set LIBREDEV_AGENT_NAME and retry.
        let mut names: Vec<&str> = rows.iter().map(|row| row.agent_name.as_str()).collect();
        names.sort_unstable();
        return Err(ApiError::from(libredev_common::Error::conflict(format!(
            "Multiple agents are registered for this instance. Set LIBREDEV_AGENT_NAME to one \
             of [{}] and retry.",
            names.join(", ")
        ))));
    };

    // Instance-id recycling must not outlive the build that registered it:
    // only the workspace's latest build may exchange.
    let latest: Option<Uuid> = sqlx::query(LATEST_BUILD_SQL)
        .bind(selected.workspace_id)
        .fetch_optional(db)
        .await
        .map_err(internal)?
        .map(|row| row.get("id"));
    if latest != Some(selected.build_id) {
        return Err(ApiError::from(libredev_common::Error::validation(
            "Resource found for this instance, but it is not registered on the latest build.",
        )));
    }

    // Mint/rotate: hashing stays outside the coordination lock, but every
    // final write locks the agent row, takes the rotation lock, and proves the
    // hash still carries the durable signing sequence. A rotation/retirement
    // while this request waited therefore causes a re-hash/retry, never a
    // successful response carrying a credential whose material was cleared.
    let token = AgentToken::generate()
        .map_err(|error| internal(format!("cannot mint agent token: {error}")))?;
    for attempt in 1..=CREDENTIAL_MINT_ATTEMPTS {
        let stored_hash = service
            .keyring
            .hash(&token)
            .map_err(|error| internal(format!("cannot hash agent token: {error}")))?;
        let mut tx = db.begin().await.map_err(internal)?;
        if !lock_agent_credential_write(&mut tx, selected.agent_id, service.keyring.as_ref())
            .await?
        {
            return Err(ApiError::from(libredev_common::Error::not_found()));
        }
        if !agent_hash_is_signing(&mut tx, &stored_hash, service.keyring.as_ref()).await? {
            tx.rollback().await.map_err(internal)?;
            if attempt == CREDENTIAL_MINT_ATTEMPTS {
                return Err(credential_retry_exhausted());
            }
            continue;
        }
        let updated = sqlx::query(
            "UPDATE workspace_agents SET auth_token_hash = $2, updated_at = now(), \
                    auth_token_expires_at = now() + $3::interval \
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(selected.agent_id)
        .bind(&stored_hash)
        .bind(
            chrono::TimeDelta::from_std(service.token_ttl)
                .unwrap_or_else(|_| chrono::TimeDelta::seconds(1)),
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        if updated.rows_affected() != 1 {
            return Err(internal("agent credential row changed during exchange"));
        }
        tx.commit().await.map_err(internal)?;
        tracing::info!(
            agent_id = %selected.agent_id,
            build_id = %selected.build_id,
            "agent token exchanged via cloud instance identity"
        );
        return Ok(Json(InstanceIdentityExchangeResponse {
            session_token: token.as_str(),
        }));
    }
    Err(credential_retry_exhausted())
}

/// Compile-time seam documentation: the handlers only ever touch the
/// verifier trait objects through `IdentityVerifiers`.
const _: fn(&IdentityVerifiers) = |verifiers: &IdentityVerifiers| {
    let _: &Arc<dyn AwsInstanceIdentityVerifier> = &verifiers.aws;
    let _: &Arc<dyn AzureInstanceIdentityVerifier> = &verifiers.azure;
    let _: &Arc<dyn GoogleInstanceIdentityVerifier> = &verifiers.google;
};
