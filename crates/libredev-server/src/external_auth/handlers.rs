//! HTTP surface for external Git authentication.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ApiError, AppState,
    agents::AuthenticatedAgent,
    authn::{AuthContext, store::Role},
    authorization::{Action, Authorizer, Resource, resources},
};
use libredev_types::ExternalAuthRequirement;

use super::{ExternalAuthError, ExternalAuthService, sanitize_return_path, validate_provider_id};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/external-auth", get(list))
        .route("/external-auth/{provider_id}", get(status).delete(unlink))
        .route("/external-auth/{provider_id}/authorize", get(authorize))
        .route("/external-auth/{provider_id}/callback", get(callback))
        .route(
            "/external-auth/{provider_id}/access-token",
            get(access_token),
        )
        .route("/versions/{version_id}/external-auth", get(template_status))
        .route(
            "/templateversions/{version_id}/external-auth",
            get(template_status),
        )
        // Device-flow lanes live in their own router (see `device.rs`) and
        // are merged here so they share this surface's no-store posture.
        .merge(super::device::device_routes())
        .layer(from_fn(no_store))
}

pub(crate) async fn no_store(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn service(state: &AppState) -> Result<Arc<ExternalAuthService>, ApiError> {
    state.external_auth.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "External Git authentication is not configured on this deployment.",
        ))
    })
}

/// The owner-scoped user/external-link resource: external Git links are
/// personal rows hanging off the caller's own `user` row, so the check is
/// addressed by the OWNER's user id and carries the owner attachment. The
/// resolve-layer self-service floor carries ordinary members on their own
/// row; a credential pinned to a resource allow-list must name the owner's
/// user id to reach the link (an unrelated workspace- or template-pinned
/// PAT fails closed at the scope intersection).
fn external_link_resource(owner: Uuid) -> Resource {
    Resource::new(resources::USER)
        .with_id(owner)
        .with_owner(owner)
        .in_any_org()
}

/// Engine ceiling for every general-user external-Git route. The handler's
/// credential gate (`require_scope`) admits the narrow personal literals;
/// this then evaluates the caller's own user/external-link resource through
/// the authorization engine, whose actor carries `auth.authorization_scope()`
/// — so the role floor is intersected with the credential's derived scope.
/// The scope NAME alone is never the decision: an empty or generic scope
/// denies, a `connection:use`-only PAT never reaches the personal-read
/// check, and an allow-listed PAT must address the owner's user id.
/// Self-addressed by construction — every route acts on `auth.user.id`.
pub(crate) async fn authorize_external_link(
    state: &AppState,
    auth: &AuthContext,
    action: Action,
) -> Result<(), ApiError> {
    let authorizer = Authorizer::from_context(state, auth).await?;
    authorizer.require(action, &external_link_resource(auth.user.id))
}

/// Request for the agent-only credential route. There is deliberately no
/// owner, workspace, build, agent, or organization field: all of those come
/// from `AuthenticatedAgent`. Unknown fields are rejected rather than ignored
/// so a caller cannot smuggle an owner selector into a future handler change.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentCredentialRequest {
    url: String,
}

/// Agent-only response. Its Debug implementation redacts both possible
/// credential forms; the wire response contains at most one of them.
#[derive(Clone, Serialize)]
pub(crate) struct AgentExternalAuthResponse {
    pub provider_id: String,
    pub authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub optional: bool,
}

impl std::fmt::Debug for AgentExternalAuthResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentExternalAuthResponse")
            .field("provider_id", &self.provider_id)
            .field("authenticated", &self.authenticated)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("login_url", &self.login_url.as_ref().map(|_| "<redacted>"))
            .field("expires_at", &self.expires_at)
            .field("optional", &self.optional)
            .finish()
    }
}

/// `POST /agent/external-auth/{provider_id}`.
///
/// The provider must be declared by the immutable template version attached
/// to this exact agent/build. The SQL below repeats the complete agent,
/// resource, build, workspace, owner, and organization chain. No request field
/// can select a different owner or build. Host validation remains in
/// `ExternalAuthService::access_token`, before link lookup, so an unlinked
/// response cannot bypass the provider's Git origin/regex policy.
pub(crate) async fn agent_credential(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
    Path(provider_id): Path<String>,
    body: Result<Json<AgentCredentialRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(request) = body.map_err(|_| {
        ApiError::from(libredev_common::Error::validation(
            "Request body must be a JSON object containing only a Git URL.",
        ))
    })?;
    validate_provider_id(&provider_id)?;
    let requirements = agent_requirements(&state, &agent).await?;
    let requirement = requirements
        .iter()
        .find(|requirement| requirement.id == provider_id)
        .ok_or_else(not_found)?;

    // `access_token` checks the provider and the Git URL origin before looking
    // up the link. Unauthorized here means missing, expired, or no longer
    // usable credentials; return a local reconnect path rather than an OAuth
    // provider URL containing state or any token material.
    let response = match service(&state)?
        .access_token(agent.context.owner_id, &provider_id, &request.url)
        .await
    {
        Ok(token) => AgentExternalAuthResponse {
            provider_id,
            authenticated: true,
            access_token: Some(token.access_token),
            login_url: None,
            expires_at: token.expires_at,
            optional: requirement.optional,
        },
        Err(ExternalAuthError::Unauthorized(_)) => AgentExternalAuthResponse {
            provider_id: provider_id.clone(),
            authenticated: false,
            access_token: None,
            login_url: Some(sanitize_return_path(Some(&format!(
                "/api/v1/external-auth/{provider_id}/authorize"
            )))?),
            expires_at: None,
            optional: requirement.optional,
        },
        Err(error) => return Err(error.into()),
    };
    Ok((
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Json(response),
    )
        .into_response())
}

async fn agent_requirements(
    state: &AppState,
    agent: &AuthenticatedAgent,
) -> Result<Vec<ExternalAuthRequirement>, ApiError> {
    let context = &agent.context;
    let raw = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT tv.external_auth_providers
         FROM workspace_agents a
         JOIN workspace_resources r ON r.id = a.resource_id
         JOIN workspace_builds wb ON wb.job_id = r.job_id AND wb.id = $2
         JOIN workspaces w ON w.id = wb.workspace_id AND w.id = $3
         JOIN template_versions tv ON tv.id = wb.template_version_id
         WHERE a.id = $1 AND a.deleted_at IS NULL
           AND w.deleted_at IS NULL AND w.owner_id = $4
           AND w.organization_id = $5",
    )
    .bind(context.agent_id)
    .bind(context.build_id)
    .bind(context.workspace_id)
    .bind(context.owner_id)
    .bind(context.organization_id)
    .fetch_optional(state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The agent external-auth API requires a database connection.",
        ))
    })?)
    .await
    .map_err(|_| ExternalAuthError::Internal)?
    .ok_or_else(not_found)?;
    serde_json::from_value(raw).map_err(|_| ExternalAuthError::Internal.into())
}

async fn list(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<libredev_types::ListExternalAuthResponse>, ApiError> {
    // Personal read: the narrow `read_personal` literal plus the engine's
    // owner-scoped ReadPersonal decision on the caller's user/external-link
    // resource. A generic `read` PAT fails at the credential gate; an
    // allow-listed PAT must additionally address the owner's user id.
    auth.require_scope("read_personal")?;
    authorize_external_link(&state, &auth, Action::ReadPersonal).await?;
    Ok(Json(service(&state)?.list(auth.user.id).await?))
}

async fn status(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
) -> Result<Json<libredev_types::ExternalAuthStatus>, ApiError> {
    auth.require_scope("read_personal")?;
    authorize_external_link(&state, &auth, Action::ReadPersonal).await?;
    Ok(Json(
        service(&state)?.status(auth.user.id, &provider_id).await?,
    ))
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    redirect: Option<String>,
}

async fn authorize(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Response, ApiError> {
    // Starting an OAuth handshake writes OAuth state bound to the caller:
    // personal-update authority (gate + engine), not plain read.
    auth.require_scope("update_personal")?;
    authorize_external_link(&state, &auth, Action::UpdatePersonal).await?;
    let url = service(&state)?
        .begin(auth.user.id, &provider_id, query.redirect.as_deref())
        .await?;
    redirect(StatusCode::FOUND, url.as_str())
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    // This is a safe-method callback. The random, single-use, user-bound state
    // (not a CSRF cookie) is the proof that this browser started the flow.
    // Completing it persists the caller's link, so it carries the same
    // personal-update authority as `authorize`.
    auth.require_scope("update_personal")?;
    authorize_external_link(&state, &auth, Action::UpdatePersonal).await?;
    let location = service(&state)?
        .complete(
            auth.user.id,
            &provider_id,
            query.code.as_deref(),
            query.state.as_deref(),
            query.error.as_deref(),
        )
        .await?;
    redirect(StatusCode::TEMPORARY_REDIRECT, &location)
}

async fn unlink(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
) -> Result<Json<libredev_types::DeleteExternalAuthResponse>, ApiError> {
    // Removing one's own link is a personal mutation, not a workspace
    // connection: the `connection:use` literal is replaced by the narrow
    // personal-write gate plus the engine's owner-scoped decision.
    auth.require_scope("update_personal")?;
    authorize_external_link(&state, &auth, Action::UpdatePersonal).await?;
    Ok(Json(
        service(&state)?.unlink(auth.user.id, &provider_id).await?,
    ))
}

#[derive(Debug, Deserialize)]
struct AccessTokenQuery {
    url: Option<String>,
}

async fn access_token(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(provider_id): Path<String>,
    Query(query): Query<AccessTokenQuery>,
) -> Result<Json<libredev_types::AccessTokenResponse>, ApiError> {
    // The `connection:use` credential literal stays the entry gate for raw
    // token release, but the scope NAME alone is insufficient: releasing a
    // Git credential also requires the engine's owner-scoped personal-READ
    // decision on the caller's user/external-link resource, intersected
    // with the credential's derived scope. A `connection:use`-only PAT, and
    // a wildcard PAT pinned to any resource other than the owner's user id,
    // retrieve nothing.
    auth.require_scope("connection:use")?;
    authorize_external_link(&state, &auth, Action::ReadPersonal).await?;
    let url = query.url.ok_or_else(|| {
        ApiError::from(libredev_common::Error::validation(
            "A Git URL is required so the provider host policy can be enforced.",
        ))
    })?;
    Ok(Json(
        service(&state)?
            .access_token(auth.user.id, &provider_id, &url)
            .await?,
    ))
}

fn unconfigured_template_requirement(
    requirement: &ExternalAuthRequirement,
) -> Result<libredev_types::TemplateVersionExternalAuth, ApiError> {
    validate_provider_id(&requirement.id)?;
    Ok(libredev_types::TemplateVersionExternalAuth {
        id: requirement.id.clone(),
        provider_type: "unknown".to_owned(),
        display_name: requirement.id.clone(),
        display_icon: String::new(),
        authenticate_url: String::new(),
        authenticated: false,
        optional: requirement.optional,
        configured: false,
        expires_at: None,
        validate_error: "This provider is not configured. Ask the template author or an administrator to configure it.".to_owned(),
    })
}

/// Template-status-only projection for a boot with no external-auth service
/// or provider map. Requirement IDs still come from the exact authorized
/// version row; no other external-auth route relaxes its intentional 503.
async fn zero_provider_template_status(
    state: &AppState,
    version_id: Uuid,
) -> Result<Vec<libredev_types::TemplateVersionExternalAuth>, ApiError> {
    let pool = state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template external auth requires a database connection.",
        ))
    })?;
    let raw = sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT v.external_auth_providers FROM template_versions v
         JOIN templates t ON t.id = v.template_id
           AND t.deleted_at IS NULL AND t.organization_id = v.organization_id
         WHERE v.id = $1",
    )
    .bind(version_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ExternalAuthError::Internal)?
    .ok_or_else(not_found)?;
    let requirements: Vec<ExternalAuthRequirement> =
        serde_json::from_value(raw).map_err(|_| ExternalAuthError::Internal)?;
    requirements
        .iter()
        .map(unconfigured_template_requirement)
        .collect()
}

async fn template_status(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(raw_version): Path<String>,
) -> Result<Json<Vec<libredev_types::TemplateVersionExternalAuth>>, ApiError> {
    auth.require_scope("read")?;
    let version_id = Uuid::parse_str(&raw_version).map_err(|_| not_found())?;
    authorize_template(&state, &auth, version_id).await?;
    if let Some(external_auth) = state.external_auth.clone()
        && !external_auth.providers.is_empty()
    {
        return Ok(Json(
            external_auth
                .template_status(auth.user.id, version_id)
                .await?,
        ));
    }
    Ok(Json(zero_provider_template_status(&state, version_id).await?))
}

async fn authorize_template(
    state: &AppState,
    auth: &AuthContext,
    version_id: Uuid,
) -> Result<(), ApiError> {
    let pool = state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Template external auth requires a database connection.",
        ))
    })?;
    let resource = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT t.id, t.organization_id FROM template_versions v
         JOIN templates t ON t.id = v.template_id
           AND t.deleted_at IS NULL AND t.organization_id = v.organization_id
         WHERE v.id = $1",
    )
    .bind(version_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ExternalAuthError::Internal)?;
    let Some((template_id, organization_id)) = resource else {
        return Err(not_found());
    };
    let resource = Resource::new(resources::TEMPLATE)
        .with_id(template_id)
        .in_org(organization_id);
    // The organization membership check remains the visibility boundary. The
    // credential scope additionally constrains the concrete template row,
    // including for deployment owners with a restricted PAT.
    if let Some(scope) = auth.authorization_scope()
        && !scope.permits(&resource.resource_type, Action::Read, resource.id)
    {
        return Err(not_found());
    }
    if auth.user.role == Role::Owner {
        return Ok(());
    }
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organization_members WHERE user_id = $1 AND organization_id = $2)",
    )
    .bind(auth.user.id)
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(|_| ExternalAuthError::Internal)?;
    if member { Ok(()) } else { Err(not_found()) }
}

fn redirect(status: StatusCode, location: &str) -> Result<Response, ApiError> {
    let location = HeaderValue::from_str(location).map_err(|_| {
        ApiError::from(libredev_common::Error::internal(
            "Could not construct the external auth redirect.",
        ))
    })?;
    let mut response = StatusCode::into_response(status);
    response.headers_mut().insert(header::LOCATION, location);
    Ok(response)
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}
