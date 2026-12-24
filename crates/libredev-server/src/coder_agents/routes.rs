//! Real AI-provider metadata and encrypted-credential HTTP routes.
//!
//! Paths are relative to `/api/v1`; the server router mounts them below
//! `/coder-agents/v1` and `/me`. No outbound AI request is made here. HTTP
//! handlers never decrypt credentials: only [`CredentialBroker`] opens sealed
//! rows for a future runtime adapter.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{StatusCode, request::Parts},
    routing::{get, post, put},
};
use libredev_crypto::envelope::Keyring;
use libredev_types::coder_agents::{
    AiProvider, AiProviderCredentialSummary, CoderAgentPage, CreateAiProvider, CredentialWrite,
    UpdateAiProvider, UserAiProviderCredentialSummary,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::{
        middleware::AuthContext,
        store::{
            RESOURCE_ALLOW_PREFIX, SCOPE_CODER_AGENTS_CREATE, SCOPE_READ_PERSONAL,
            SCOPE_UPDATE_PERSONAL,
        },
    },
    authorization::{
        Action, Resource, ResourceFacts, ResourceProbe, SqlResourceProbe, evaluate,
        resolve::ResolvedActor, resources,
    },
};

use super::{
    CoderAgentStore, CredentialBroker, CredentialBrokerError, ProviderWrite, SqlCoderAgentStore,
    StoreError, authorize_create, resolve_coder_agents_actor, store::validate_provider_config,
};

/// Request-scoped dependencies for the provider routes. Tests may inject the
/// same store/broker with a Postgres pool for the real RBAC probe; production
/// constructs them from `AppState` without any network client.
#[derive(Clone)]
pub struct ProviderRouteService {
    pool: PgPool,
    store: Arc<dyn CoderAgentStore>,
    broker: Arc<CredentialBroker>,
}

impl ProviderRouteService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        store: Arc<dyn CoderAgentStore>,
        broker: Arc<CredentialBroker>,
    ) -> Self {
        Self {
            pool,
            store,
            broker,
        }
    }

    fn from_state(state: &AppState) -> ApiResult<Self> {
        let pool = state
            .db
            .clone()
            .ok_or_else(|| unavailable("Coder Agents providers require a database connection."))?;
        let store: Arc<dyn CoderAgentStore> = Arc::new(SqlCoderAgentStore::new(pool.clone()));
        // A root key present in configuration is durable even if the
        // dangerous-ephemeral flag was also supplied; boot makes that choice.
        // With no root key this is an honest refusal, never an ephemeral key.
        let keyring = state.config.secret_key.as_ref().map(|key| {
            state.secrets.as_ref().map_or_else(
                || {
                    Arc::new(Keyring::new(
                        libredev_crypto::ring::FIRST_SEQUENCE,
                        *key.reveal(),
                    ))
                },
                |secrets| secrets.keyring(),
            )
        });
        let broker = Arc::new(CredentialBroker::new_shared(store.clone(), keyring));
        Ok(Self {
            pool,
            store,
            broker,
        })
    }
}

/// Mount the provider and self-service personal-key surface. The exact DTO
/// and query handoff is intentionally left to the surface owner; these are
/// the implemented server routes, not placeholder operations.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/coder-agents/v1/ai/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/coder-agents/v1/ai/providers/{provider_id}",
            get(get_provider)
                .patch(update_provider)
                .delete(delete_provider),
        )
        .route(
            "/coder-agents/v1/ai/providers/{provider_id}/credentials",
            post(create_provider_credential),
        )
        .route(
            "/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}",
            put(rotate_provider_credential).delete(delete_provider_credential),
        )
        .route(
            "/me/ai-provider-credentials",
            get(list_personal_credentials),
        )
        .route(
            "/me/ai-provider-credentials/{provider_id}",
            put(put_personal_credential).delete(delete_personal_credential),
        )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderListQuery {
    organization_id: Uuid,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionQuery {
    expected_revision: u64,
}

fn not_found() -> ApiError {
    ApiError::from(libredev_common::Error::not_found())
}

fn forbidden() -> ApiError {
    ApiError::from(libredev_common::Error::forbidden(
        "You do not have permission to perform this operation.",
    ))
}

fn unavailable(message: &'static str) -> ApiError {
    ApiError::from(libredev_common::Error::unavailable(message))
}

fn internal() -> ApiError {
    ApiError::from(libredev_common::Error::internal("Internal server error."))
}

fn validation(detail: &'static str) -> ApiError {
    ApiError::from(libredev_common::Error::validation("Invalid request.").with_detail(detail))
}

fn conflict(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::conflict(message))
}

fn revision_conflict(expected: u64, actual: u64) -> ApiError {
    conflict(format!(
        "Revision conflict: expected {expected}, found {actual}."
    ))
}

fn map_store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::NotFound | StoreError::Isolation => not_found(),
        StoreError::RevisionConflict { expected, actual } => revision_conflict(expected, actual),
        StoreError::Invalid(_) => validation("Invalid coder-agents input."),
        StoreError::Conflict(_) => conflict("Coder-agents resource already exists."),
        StoreError::ActiveRun | StoreError::Internal(_) => internal(),
    }
}

fn map_broker_error(error: CredentialBrokerError) -> ApiError {
    match error {
        CredentialBrokerError::NotFound => not_found(),
        CredentialBrokerError::Unavailable => {
            unavailable("AI-provider credentials are unavailable.")
        }
        CredentialBrokerError::Invalid => validation("Invalid credential input."),
        CredentialBrokerError::RevisionConflict { expected, actual } => {
            revision_conflict(expected, actual)
        }
        CredentialBrokerError::Conflict => conflict("AI-provider credential conflict."),
        CredentialBrokerError::Crypto => {
            unavailable("AI-provider credential could not be decrypted.")
        }
        CredentialBrokerError::StoreUnavailable => internal(),
    }
}

fn parse_id(raw: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

fn service(
    state: &AppState,
    extension: Option<Extension<ProviderRouteService>>,
) -> ApiResult<ProviderRouteService> {
    if let Some(Extension(service)) = extension {
        return Ok(service);
    }
    ProviderRouteService::from_state(state)
}

fn provider_resource(provider_id: Uuid, facts: &ResourceFacts) -> Resource {
    let mut resource = Resource::new(resources::AI_PROVIDER)
        .with_id(provider_id)
        .with_acl(facts.acl.clone());
    if let Some(owner) = facts.owner {
        resource = resource.with_owner(owner);
    }
    if let Some(organization) = facts.organization {
        resource = resource.in_org(organization);
    }
    resource
}

async fn provider_facts(
    service: &ProviderRouteService,
    provider_id: Uuid,
) -> ApiResult<ResourceFacts> {
    SqlResourceProbe::new(service.pool.clone())
        .probe(resources::AI_PROVIDER, provider_id)
        .await
        .map_err(|_| internal())?
        .ok_or_else(not_found)
}

async fn load_provider(
    service: &ProviderRouteService,
    provider_id: Uuid,
) -> ApiResult<(AiProvider, ResourceFacts)> {
    let facts = provider_facts(service, provider_id).await?;
    let organization_id = facts.organization.ok_or_else(not_found)?;
    let provider = service
        .store
        .get_provider(organization_id, provider_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(not_found)?;
    Ok((provider, facts))
}

async fn resolved(service: &ProviderRouteService, auth: &AuthContext) -> ApiResult<ResolvedActor> {
    if has_raw_resource_allowlist(auth) && auth.token.allowed_resources().is_empty() {
        // A malformed resource entry is not an unrestricted token. Fail
        // closed instead of allowing the engine to treat it as any-resource.
        return Err(forbidden());
    }
    resolve_coder_agents_actor(&service.pool, auth).await
}

fn allowed(resolved: &ResolvedActor, resource: &Resource, action: Action) -> bool {
    evaluate(&resolved.actor, &resolved.grants, action, resource).is_allow()
}

/// Mutation denials are 403 only when the caller can already read the row;
/// otherwise the same 404 is returned as for an unknown/cross-tenant row.
async fn authorize_provider(
    service: &ProviderRouteService,
    auth: &AuthContext,
    provider_id: Uuid,
    actions: &[Action],
) -> ApiResult<(AiProvider, Resource, ResolvedActor)> {
    let (provider, facts) = load_provider(service, provider_id).await?;
    let resource = provider_resource(provider_id, &facts);
    let resolved = resolved(service, auth).await?;
    let can_read = allowed(&resolved, &resource, Action::Read);
    for action in actions {
        if !allowed(&resolved, &resource, *action) {
            if *action == Action::Read || !can_read {
                return Err(not_found());
            }
            return Err(forbidden());
        }
    }
    Ok((provider, resource, resolved))
}

fn project_provider(
    mut provider: AiProvider,
    resolved: &ResolvedActor,
    resource: &Resource,
) -> AiProvider {
    if !allowed(resolved, resource, Action::ReadSecret) {
        // Credential metadata is a separate authority. Read-only provider
        // readers still get the model/configuration projection, never labels
        // or rotation metadata unless they also hold ReadSecret.
        provider.credentials.clear();
    }
    provider
}

fn check_revision(expected: u64, actual: u64) -> ApiResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(revision_conflict(expected, actual))
    }
}

fn has_raw_resource_allowlist(auth: &AuthContext) -> bool {
    auth.token
        .scopes
        .iter()
        .any(|scope| scope.starts_with(RESOURCE_ALLOW_PREFIX))
}

fn refuse_restricted_create(auth: &AuthContext) -> ApiResult<()> {
    if has_raw_resource_allowlist(auth) {
        Err(forbidden())
    } else {
        Ok(())
    }
}

fn personal_resource(auth: &AuthContext, provider_id: Uuid) -> Resource {
    // The resolve layer's existing self-service floor covers USER resources.
    // Bind the provider ID as the row address so a personal PAT's provider
    // allow-list constrains exactly the same personal-key rows.
    Resource::new(resources::USER)
        .with_id(provider_id)
        .with_owner(auth.user.id)
        .in_any_org()
}

fn require_personal_action(
    resolved: &ResolvedActor,
    auth: &AuthContext,
    provider_id: Uuid,
    action: Action,
) -> ApiResult<()> {
    let resource = personal_resource(auth, provider_id);
    if allowed(resolved, &resource, action) {
        return Ok(());
    }
    if action == Action::UpdatePersonal && allowed(resolved, &resource, Action::ReadPersonal) {
        Err(forbidden())
    } else {
        Err(not_found())
    }
}

fn personal_resource_allowed(auth: &AuthContext, provider_id: Uuid) -> bool {
    let allowed = auth.token.allowed_resources();
    if has_raw_resource_allowlist(auth) {
        allowed.contains(&provider_id)
    } else {
        allowed.is_empty() || allowed.contains(&provider_id)
    }
}

fn personal_membership(resolved: &ResolvedActor, organization_id: Uuid) -> ApiResult<()> {
    if resolved.actor.is_member_of(organization_id) || resolved.actor.deployment_owner {
        Ok(())
    } else {
        Err(not_found())
    }
}

/// Audit only stable IDs and revision metadata. No request body, secret,
/// ciphertext, URL userinfo, or provider response is ever placed in an event.
#[allow(clippy::too_many_arguments)]
async fn record_audit(
    state: &AppState,
    parts: &Parts,
    auth: &AuthContext,
    action: AuditAction,
    resource_type: &str,
    resource_id: Uuid,
    organization_id: Uuid,
    provider_id: Uuid,
    credential_id: Option<Uuid>,
    revision: u64,
) {
    let mut resource = AuditResource::new(
        AuditResourceType::Other(resource_type.to_owned()),
        resource_id.to_string(),
    );
    resource.organization_id = Some(organization_id);
    let event = AuditEvent::from_auth(parts, auth, action, resource)
        .with_organization(organization_id)
        .with_actor_id(auth.user.id)
        .with_additional(json!({
            "provider_id": provider_id,
            "credential_id": credential_id,
            "revision": revision,
        }));
    if state.audit.record(&event).await.is_err() {
        // Do not interpolate the recorder error: database/export errors are
        // not a safe place for request or credential material.
        tracing::warn!("coder-agents audit recording failed");
    }
}

async fn list_providers(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    query: Result<Query<ProviderListQuery>, QueryRejection>,
) -> ApiResult<Json<CoderAgentPage<AiProvider>>> {
    let service = service(&state, extension)?;
    let Query(query) = query.map_err(|_| validation("Invalid organization collection query."))?;
    if query.cursor.is_some() {
        return Err(validation(
            "Cursor pagination is not supported for this collection.",
        ));
    }
    let resolved = resolved(&service, &auth).await?;
    if !resolved.actor.is_member_of(query.organization_id) && !resolved.actor.deployment_owner {
        return Err(not_found());
    }
    let providers = service
        .store
        .list_providers(query.organization_id)
        .await
        .map_err(map_store_error)?;
    let mut visible = Vec::new();
    for provider in providers {
        let facts = match provider_facts(&service, provider.id).await {
            Ok(facts) => facts,
            Err(error) if error.status() == StatusCode::NOT_FOUND => continue,
            Err(error) => return Err(error),
        };
        let resource = provider_resource(provider.id, &facts);
        if allowed(&resolved, &resource, Action::Read) {
            visible.push(project_provider(provider, &resolved, &resource));
        }
    }
    Ok(Json(CoderAgentPage {
        schema_version: 1,
        items: visible,
        next_cursor: None,
    }))
}

async fn create_provider(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Json(body): Json<CreateAiProvider>,
) -> ApiResult<(StatusCode, Json<AiProvider>)> {
    let service = service(&state, extension)?;
    refuse_restricted_create(&auth)?;
    validate_provider_config(
        &body.name,
        body.provider_type,
        &body.base_url,
        &body.model_allowlist,
    )
    .map_err(map_store_error)?;
    authorize_create(
        &service.pool,
        &auth,
        resources::AI_PROVIDER,
        Some(body.organization_id),
        SCOPE_CODER_AGENTS_CREATE,
    )
    .await?;
    let provider = service
        .store
        .write_provider(
            body.organization_id,
            auth.user.id,
            ProviderWrite::Create(body.clone()),
        )
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Create,
        resources::AI_PROVIDER,
        provider.id,
        provider.organization_id,
        provider.id,
        None,
        provider.revision,
    )
    .await;
    Ok((StatusCode::CREATED, Json(provider)))
}

async fn get_provider(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    Path(raw): Path<String>,
) -> ApiResult<Json<AiProvider>> {
    let service = service(&state, extension)?;
    let provider_id = parse_id(&raw)?;
    let (provider, resource, resolved) =
        authorize_provider(&service, &auth, provider_id, &[Action::Read]).await?;
    Ok(Json(project_provider(provider, &resolved, &resource)))
}

async fn update_provider(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    Json(body): Json<UpdateAiProvider>,
) -> ApiResult<Json<AiProvider>> {
    let service = service(&state, extension)?;
    let provider_id = parse_id(&raw)?;
    let (_, resource, resolved) =
        authorize_provider(&service, &auth, provider_id, &[Action::Update]).await?;
    let provider = service
        .store
        .write_provider(
            resource
                .organization
                .expect("provider resource has an organization"),
            auth.user.id,
            ProviderWrite::Update {
                id: provider_id,
                patch: body,
                acl: None,
            },
        )
        .await
        .map_err(map_store_error)?;
    let provider = project_provider(provider, &resolved, &resource);
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Write,
        resources::AI_PROVIDER,
        provider.id,
        provider.organization_id,
        provider.id,
        None,
        provider.revision,
    )
    .await;
    Ok(Json(provider))
}

async fn delete_provider(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> ApiResult<Json<AiProvider>> {
    let service = service(&state, extension)?;
    let Query(query) = query.map_err(|_| validation("Invalid revision query."))?;
    let provider_id = parse_id(&raw)?;
    let (_, resource, resolved) =
        authorize_provider(&service, &auth, provider_id, &[Action::Delete]).await?;
    let provider = service
        .store
        .write_provider(
            resource
                .organization
                .expect("provider resource has an organization"),
            auth.user.id,
            ProviderWrite::Delete {
                id: provider_id,
                expected_revision: query.expected_revision,
            },
        )
        .await
        .map_err(map_store_error)?;
    let provider = project_provider(provider, &resolved, &resource);
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Delete,
        resources::AI_PROVIDER,
        provider.id,
        provider.organization_id,
        provider.id,
        None,
        provider.revision,
    )
    .await;
    Ok(Json(provider))
}

async fn create_provider_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    body: Result<Json<CredentialWrite>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<AiProviderCredentialSummary>)> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid credential JSON."))?;
    let provider_id = parse_id(&raw)?;
    let (provider, _, _) = authorize_provider(
        &service,
        &auth,
        provider_id,
        &[Action::Update, Action::ReadSecret],
    )
    .await?;
    if body.expected_revision != 0 {
        return Err(revision_conflict(body.expected_revision, 0));
    }
    let record = service
        .broker
        .put_organization_credential(provider.organization_id, provider_id, None, body)
        .await
        .map_err(map_broker_error)?;
    let summary = record.provider_summary();
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Create,
        "ai_provider_credential",
        record.id,
        provider.organization_id,
        provider_id,
        Some(record.id),
        summary.revision,
    )
    .await;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn rotate_provider_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path((raw_provider, raw_credential)): Path<(String, String)>,
    body: Result<Json<CredentialWrite>, JsonRejection>,
) -> ApiResult<Json<AiProviderCredentialSummary>> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid credential JSON."))?;
    let provider_id = parse_id(&raw_provider)?;
    let credential_id = parse_id(&raw_credential)?;
    let (provider, _, _) = authorize_provider(
        &service,
        &auth,
        provider_id,
        &[Action::Update, Action::ReadSecret],
    )
    .await?;
    let current = provider
        .credentials
        .iter()
        .find(|credential| credential.id == credential_id)
        .ok_or_else(not_found)?;
    check_revision(body.expected_revision, current.revision)?;
    let record = service
        .broker
        .put_organization_credential(
            provider.organization_id,
            provider_id,
            Some(credential_id),
            body,
        )
        .await
        .map_err(map_broker_error)?;
    let summary = record.provider_summary();
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Write,
        "ai_provider_credential",
        record.id,
        provider.organization_id,
        provider_id,
        Some(record.id),
        summary.revision,
    )
    .await;
    Ok(Json(summary))
}

async fn delete_provider_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path((raw_provider, raw_credential)): Path<(String, String)>,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> ApiResult<Json<AiProviderCredentialSummary>> {
    let service = service(&state, extension)?;
    let Query(query) = query.map_err(|_| validation("Invalid revision query."))?;
    let provider_id = parse_id(&raw_provider)?;
    let credential_id = parse_id(&raw_credential)?;
    let (provider, _, _) = authorize_provider(
        &service,
        &auth,
        provider_id,
        &[Action::Update, Action::ReadSecret],
    )
    .await?;
    let current = provider
        .credentials
        .iter()
        .find(|credential| credential.id == credential_id)
        .ok_or_else(not_found)?;
    check_revision(query.expected_revision, current.revision)?;
    let record = service
        .store
        .delete_provider_credential(
            provider.organization_id,
            provider_id,
            credential_id,
            query.expected_revision,
        )
        .await
        .map_err(map_store_error)?;
    let summary = record.provider_summary();
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Delete,
        "ai_provider_credential",
        record.id,
        provider.organization_id,
        provider_id,
        Some(record.id),
        summary.revision,
    )
    .await;
    Ok(Json(summary))
}

async fn list_personal_credentials(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
) -> ApiResult<Json<CoderAgentPage<UserAiProviderCredentialSummary>>> {
    let service = service(&state, extension)?;
    auth.require_scope(SCOPE_READ_PERSONAL)?;
    let resolved = resolved(&service, &auth).await?;
    let credentials = service
        .store
        .list_user_provider_credentials(auth.user.id)
        .await
        .map_err(map_store_error)?
        .into_iter()
        .filter(|credential| {
            personal_resource_allowed(&auth, credential.provider_id)
                && allowed(
                    &resolved,
                    &personal_resource(&auth, credential.provider_id),
                    Action::ReadPersonal,
                )
        })
        .collect();
    Ok(Json(CoderAgentPage {
        schema_version: 1,
        items: credentials,
        next_cursor: None,
    }))
}

async fn put_personal_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    body: Result<Json<CredentialWrite>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<UserAiProviderCredentialSummary>)> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid credential JSON."))?;
    let provider_id = parse_id(&raw)?;
    let (provider, _) = load_provider(&service, provider_id).await?;
    let resolved = resolved(&service, &auth).await?;
    personal_membership(&resolved, provider.organization_id)?;
    auth.require_scope(SCOPE_UPDATE_PERSONAL)?;
    let existing = service
        .store
        .get_user_provider_credential(auth.user.id, provider.organization_id, provider_id)
        .await
        .map_err(map_store_error)?;
    if existing.is_none() && body.expected_revision != 0 {
        return Err(revision_conflict(body.expected_revision, 0));
    }
    let (status, record) = if let Some(current) = existing {
        if !personal_resource_allowed(&auth, provider_id) {
            return Err(not_found());
        }
        require_personal_action(&resolved, &auth, provider_id, Action::UpdatePersonal)?;
        check_revision(body.expected_revision, current.revision.cast_unsigned())?;
        let record = service
            .broker
            .put_personal_credential_at(
                auth.user.id,
                provider.organization_id,
                provider_id,
                Some(current.id),
                body,
            )
            .await
            .map_err(map_broker_error)?;
        (StatusCode::OK, record)
    } else {
        require_personal_action(&resolved, &auth, provider_id, Action::UpdatePersonal)?;
        refuse_restricted_create(&auth)?;
        authorize_create(
            &service.pool,
            &auth,
            resources::AI_PROVIDER,
            Some(provider.organization_id),
            SCOPE_CODER_AGENTS_CREATE,
        )
        .await?;
        let record = service
            .broker
            .put_personal_credential_at(
                auth.user.id,
                provider.organization_id,
                provider_id,
                None,
                body,
            )
            .await
            .map_err(map_broker_error)?;
        (StatusCode::CREATED, record)
    };
    let summary = record.user_summary();
    record_audit(
        &state,
        &parts,
        &auth,
        if status == StatusCode::CREATED {
            AuditAction::Create
        } else {
            AuditAction::Write
        },
        "user_ai_provider_credential",
        record.id,
        provider.organization_id,
        provider_id,
        Some(record.id),
        summary.revision,
    )
    .await;
    Ok((status, Json(summary)))
}

async fn delete_personal_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ProviderRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> ApiResult<Json<UserAiProviderCredentialSummary>> {
    let service = service(&state, extension)?;
    let Query(query) = query.map_err(|_| validation("Invalid revision query."))?;
    let provider_id = parse_id(&raw)?;
    let (provider, _) = load_provider(&service, provider_id).await?;
    auth.require_scope(SCOPE_UPDATE_PERSONAL)?;
    let resolved = resolved(&service, &auth).await?;
    require_personal_action(&resolved, &auth, provider_id, Action::UpdatePersonal)?;
    if !personal_resource_allowed(&auth, provider_id) {
        return Err(not_found());
    }
    let current = service
        .store
        .get_user_provider_credential(auth.user.id, provider.organization_id, provider_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(not_found)?;
    check_revision(query.expected_revision, current.revision.cast_unsigned())?;
    let record = service
        .store
        .delete_user_provider_credential(
            auth.user.id,
            provider.organization_id,
            provider_id,
            query.expected_revision,
        )
        .await
        .map_err(map_store_error)?;
    let summary = record.user_summary();
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Delete,
        "user_ai_provider_credential",
        record.id,
        provider.organization_id,
        provider_id,
        Some(record.id),
        summary.revision,
    )
    .await;
    Ok(Json(summary))
}
