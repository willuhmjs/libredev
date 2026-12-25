//! Chat CRUD, bounded message history, and chat ACL HTTP routes.
//!
//! Paths are relative to `/api/v1`. Every handler authenticates through
//! `AuthContext`, resolves current organization/owner/ACL facts, and intersects
//! the result with the request credential's scope. Linked workspaces retain
//! their own read/update boundary; a chat share never widens workspace access.
//! This module makes no outbound AI request and mounts no run, replay,
//! attachment, MCP, or skill operation.

use std::sync::{Arc, OnceLock};

use axum::{
    Extension, Json, Router,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{StatusCode, request::Parts},
    routing::{get, patch},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use libredev_types::coder_agents::{
    AclMutationGrant, Chat, ChatAclMutation, ChatAclView, ChatMessage, CoderAgentPage, CreateChat,
    CreateChatMessage, UpdateChat, UpdateChatMessage,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    acl::{PrincipalKind, principal_is_eligible},
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::{
        middleware::AuthContext,
        store::{RESOURCE_ALLOW_PREFIX, SCOPE_CODER_AGENTS_CREATE},
    },
    authorization::{
        Action, Resource, ResourceFacts, ResourceProbe, SqlResourceProbe, evaluate,
        model::{Grant, Level},
        resolve::ResolvedActor,
        resources,
    },
};

use super::{
    ChatCursor, CoderAgentStore, SqlCoderAgentStore, StoreError, authorize_create,
    resolve_coder_agents_actor,
    store::{
        validate_chat_acl, validate_chat_create, validate_chat_message_create,
        validate_chat_message_update, validate_chat_update, validate_model_selection,
    },
};

const DEFAULT_PAGE_SIZE: usize = 50;
const MAX_PAGE_SIZE: usize = 100;
const SCAN_BATCH_SIZE: usize = 100;

const CHAT_CURSOR_VERSION: u8 = 1;
const CHAT_CURSOR_PAYLOAD_BYTES: usize = 62;
const MESSAGE_CURSOR_PAYLOAD_BYTES: usize = 41;
const CURSOR_SIGNATURE_BYTES: usize = 32;
const CHAT_CURSOR_BYTES: usize = CHAT_CURSOR_PAYLOAD_BYTES + CURSOR_SIGNATURE_BYTES;
const MESSAGE_CURSOR_BYTES: usize = MESSAGE_CURSOR_PAYLOAD_BYTES + CURSOR_SIGNATURE_BYTES;
const CHAT_CURSOR_MAC_DOMAIN: &[u8] = b"libredev/coder-agents/chat-list-cursor/v1";
const MESSAGE_CURSOR_MAC_DOMAIN: &[u8] = b"libredev/coder-agents/message-list-cursor/v1";
const CURSOR_KEY_DOMAIN: &[u8] = b"libredev/coder-agents/chat-cursor-key/v1";

type CursorHmac = Hmac<Sha256>;

/// Request-scoped dependencies for chat routes. Tests can inject the same
/// store with a Postgres pool for the authoritative RBAC probes.
#[derive(Clone)]
pub struct ChatRouteService {
    pool: PgPool,
    store: Arc<dyn CoderAgentStore>,
    cursor_key: [u8; 32],
}

impl ChatRouteService {
    #[must_use]
    pub fn new(pool: PgPool, store: Arc<dyn CoderAgentStore>) -> Self {
        Self {
            pool,
            store,
            cursor_key: ephemeral_cursor_key(),
        }
    }

    fn from_state(state: &AppState) -> ApiResult<Self> {
        let pool = state
            .db
            .clone()
            .ok_or_else(|| unavailable("Coder Agents chats require a database connection."))?;
        let store: Arc<dyn CoderAgentStore> = Arc::new(SqlCoderAgentStore::new(pool.clone()));
        let cursor_key = state.config.secret_key.as_ref().map_or_else(
            ephemeral_cursor_key,
            |key| derive_cursor_key(key.reveal()),
        );
        Ok(Self {
            pool,
            store,
            cursor_key,
        })
    }
}

fn ephemeral_cursor_key() -> [u8; 32] {
    // Keyless development has no durable root. Cursors remain authenticated
    // within this process and honestly expire when the process restarts.
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    *KEY.get_or_init(|| {
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).expect("operating-system entropy");
        key
    })
}

fn derive_cursor_key(root_key: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CURSOR_KEY_DOMAIN);
    hash.update(root_key);
    hash.finalize().into()
}

fn cursor_mac(key: &[u8; 32], domain: &[u8], payload: &[u8]) -> CursorHmac {
    let mut mac = <CursorHmac as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(domain);
    mac.update(payload);
    mac
}

/// Mount only the slice-5 chat surface. Static `by-workspace` is registered
/// before the wildcard chat route; unsupported run/replay/attachment paths are
/// deliberately absent rather than stubbed.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/coder-agents/v1/chats",
            get(list_chats).post(create_chat),
        )
        .route(
            "/coder-agents/v1/chats/by-workspace",
            get(list_workspace_chats),
        )
        .route(
            "/coder-agents/v1/chats/{chat_id}",
            get(get_chat).patch(update_chat).delete(delete_chat),
        )
        .route(
            "/coder-agents/v1/chats/{chat_id}/acl",
            get(get_chat_acl).patch(update_chat_acl),
        )
        .route(
            "/coder-agents/v1/chats/{chat_id}/messages",
            get(list_chat_messages).post(create_chat_message),
        )
        .route(
            "/coder-agents/v1/chats/{chat_id}/messages/{message_id}",
            patch(update_chat_message),
        )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatListQuery {
    organization_id: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceChatListQuery {
    organization_id: String,
    workspace_id: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageListQuery {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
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
        StoreError::Invalid(_) => validation("Invalid coder-agents chat input."),
        StoreError::Conflict(_) => conflict("Coder-agents chat operation conflicts with current state."),
        StoreError::ActiveRun => conflict("An active run prevents this message edit."),
        StoreError::Internal(_) => internal(),
    }
}

fn parse_id(raw: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

fn page_limit(raw: Option<u32>) -> ApiResult<usize> {
    let limit = raw.map_or(DEFAULT_PAGE_SIZE, |value| {
        usize::try_from(value).unwrap_or(usize::MAX)
    });
    if limit == 0 || limit > MAX_PAGE_SIZE {
        Err(validation("List limit must be between 1 and 100."))
    } else {
        Ok(limit)
    }
}

fn check_revision(expected: u64, actual: u64) -> ApiResult<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(revision_conflict(expected, actual))
    }
}

fn service(
    state: &AppState,
    extension: Option<Extension<ChatRouteService>>,
) -> ApiResult<ChatRouteService> {
    if let Some(Extension(service)) = extension {
        return Ok(service);
    }
    ChatRouteService::from_state(state)
}

fn invalid_chat_cursor() -> ApiError {
    validation("Invalid chat pagination cursor.")
}

fn invalid_message_cursor() -> ApiError {
    validation("Invalid message pagination cursor.")
}

fn encode_chat_cursor(
    key: &[u8; 32],
    organization_id: Uuid,
    workspace_id: Option<Uuid>,
    cursor: ChatCursor,
) -> String {
    // version || organization || workspace-flag || workspace || seconds ||
    // nanoseconds || chat UUID. The nil workspace UUID is used with flag zero.
    let mut payload = Vec::with_capacity(CHAT_CURSOR_PAYLOAD_BYTES);
    payload.push(CHAT_CURSOR_VERSION);
    payload.extend_from_slice(organization_id.as_bytes());
    payload.push(u8::from(workspace_id.is_some()));
    payload.extend_from_slice(workspace_id.unwrap_or_else(Uuid::nil).as_bytes());
    payload.extend_from_slice(&cursor.created_at.timestamp().to_be_bytes());
    payload.extend_from_slice(&cursor.created_at.timestamp_subsec_nanos().to_be_bytes());
    payload.extend_from_slice(cursor.id.as_bytes());
    let signature = cursor_mac(key, CHAT_CURSOR_MAC_DOMAIN, &payload)
        .finalize()
        .into_bytes();
    let mut bytes = Vec::with_capacity(CHAT_CURSOR_BYTES);
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&signature);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_chat_cursor(
    key: &[u8; 32],
    organization_id: Uuid,
    workspace_id: Option<Uuid>,
    raw: &str,
) -> ApiResult<ChatCursor> {
    if raw.is_empty() || raw.len() > 160 {
        return Err(invalid_chat_cursor());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| invalid_chat_cursor())?;
    if bytes.len() != CHAT_CURSOR_BYTES || URL_SAFE_NO_PAD.encode(&bytes) != raw {
        return Err(invalid_chat_cursor());
    }
    let (payload, signature) = bytes.split_at(CHAT_CURSOR_PAYLOAD_BYTES);
    cursor_mac(key, CHAT_CURSOR_MAC_DOMAIN, payload)
        .verify_slice(signature)
        .map_err(|_| invalid_chat_cursor())?;
    if payload[0] != CHAT_CURSOR_VERSION {
        return Err(invalid_chat_cursor());
    }
    let cursor_organization = Uuid::from_bytes(
        payload[1..17]
            .try_into()
            .expect("chat cursor contains an organization UUID"),
    );
    if cursor_organization != organization_id {
        return Err(invalid_chat_cursor());
    }
    let cursor_workspace = match payload[17] {
        0 if payload[18..34].iter().all(|byte| *byte == 0) => None,
        1 => {
            let id = Uuid::from_bytes(
                payload[18..34]
                    .try_into()
                    .expect("chat cursor contains a workspace UUID"),
            );
            if id == Uuid::nil() {
                return Err(invalid_chat_cursor());
            }
            Some(id)
        }
        _ => return Err(invalid_chat_cursor()),
    };
    if cursor_workspace != workspace_id {
        return Err(invalid_chat_cursor());
    }
    let seconds = i64::from_be_bytes(
        payload[34..42]
            .try_into()
            .expect("chat cursor contains timestamp seconds"),
    );
    let nanoseconds = u32::from_be_bytes(
        payload[42..46]
            .try_into()
            .expect("chat cursor contains timestamp nanoseconds"),
    );
    let created_at = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, nanoseconds)
        .ok_or_else(invalid_chat_cursor)?;
    let id = Uuid::from_bytes(
        payload[46..62]
            .try_into()
            .expect("chat cursor contains a chat UUID"),
    );
    Ok(ChatCursor { created_at, id })
}

fn encode_message_cursor(
    key: &[u8; 32],
    organization_id: Uuid,
    chat_id: Uuid,
    message_number: u64,
) -> String {
    let mut payload = Vec::with_capacity(MESSAGE_CURSOR_PAYLOAD_BYTES);
    payload.push(CHAT_CURSOR_VERSION);
    payload.extend_from_slice(organization_id.as_bytes());
    payload.extend_from_slice(chat_id.as_bytes());
    payload.extend_from_slice(&message_number.to_be_bytes());
    let signature = cursor_mac(key, MESSAGE_CURSOR_MAC_DOMAIN, &payload)
        .finalize()
        .into_bytes();
    let mut bytes = Vec::with_capacity(MESSAGE_CURSOR_BYTES);
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&signature);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_message_cursor(
    key: &[u8; 32],
    organization_id: Uuid,
    chat_id: Uuid,
    raw: &str,
) -> ApiResult<u64> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(invalid_message_cursor());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| invalid_message_cursor())?;
    if bytes.len() != MESSAGE_CURSOR_BYTES || URL_SAFE_NO_PAD.encode(&bytes) != raw {
        return Err(invalid_message_cursor());
    }
    let (payload, signature) = bytes.split_at(MESSAGE_CURSOR_PAYLOAD_BYTES);
    cursor_mac(key, MESSAGE_CURSOR_MAC_DOMAIN, payload)
        .verify_slice(signature)
        .map_err(|_| invalid_message_cursor())?;
    if payload[0] != CHAT_CURSOR_VERSION {
        return Err(invalid_message_cursor());
    }
    let cursor_organization = Uuid::from_bytes(
        payload[1..17]
            .try_into()
            .expect("message cursor contains an organization UUID"),
    );
    let cursor_chat = Uuid::from_bytes(
        payload[17..33]
            .try_into()
            .expect("message cursor contains a chat UUID"),
    );
    if cursor_organization != organization_id || cursor_chat != chat_id {
        return Err(invalid_message_cursor());
    }
    let message_number = u64::from_be_bytes(
        payload[33..41]
            .try_into()
            .expect("message cursor contains a message number"),
    );
    if message_number == 0 {
        return Err(invalid_message_cursor());
    }
    Ok(message_number)
}

async fn resolve_organization(service: &ChatRouteService, raw: &str) -> ApiResult<Uuid> {
    // UUIDs take precedence and never fall back to slug lookup.
    if let Ok(organization_id) = Uuid::parse_str(raw) {
        return sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM organizations WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(organization_id)
        .fetch_optional(&service.pool)
        .await
        .map_err(|_| internal())?
        .ok_or_else(not_found);
    }
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(validation(
            "organization_id must be a UUID or 1-64 ASCII letters, digits, '-' or '_'.",
        ));
    }
    let matches = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM organizations \
         WHERE lower(name) = lower($1) AND deleted_at IS NULL LIMIT 2",
    )
    .bind(raw)
    .fetch_all(&service.pool)
    .await
    .map_err(|_| internal())?;
    match matches.as_slice() {
        [] => Err(not_found()),
        [organization_id] => Ok(*organization_id),
        _ => Err(conflict("Organization slug is ambiguous.")),
    }
}

fn resource_from_facts(resource_type: &str, id: Uuid, facts: &ResourceFacts) -> Resource {
    let mut resource = Resource::new(resource_type)
        .with_id(id)
        .with_acl(facts.acl.clone());
    if let Some(owner) = facts.owner {
        resource = resource.with_owner(owner);
    }
    if let Some(organization) = facts.organization {
        resource = resource.in_org(organization);
    }
    resource
}

async fn probe_facts(
    service: &ChatRouteService,
    resource_type: &str,
    id: Uuid,
) -> ApiResult<ResourceFacts> {
    SqlResourceProbe::new(service.pool.clone())
        .probe(resource_type, id)
        .await
        .map_err(|_| internal())?
        .ok_or_else(not_found)
}

async fn ensure_live_organization(
    service: &ChatRouteService,
    organization_id: Uuid,
) -> ApiResult<()> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM organizations WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(organization_id)
    .fetch_optional(&service.pool)
    .await
    .map_err(|_| internal())?
    .ok_or_else(not_found)?;
    Ok(())
}

async fn load_chat(service: &ChatRouteService, chat_id: Uuid) -> ApiResult<(Chat, ResourceFacts)> {
    let facts = probe_facts(service, resources::CODER_CHAT, chat_id).await?;
    let organization_id = facts.organization.ok_or_else(not_found)?;
    ensure_live_organization(service, organization_id).await?;
    let chat = service
        .store
        .get_chat(organization_id, chat_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(not_found)?;
    if facts.owner != Some(chat.owner_id) || facts.organization != Some(chat.organization_id) {
        return Err(not_found());
    }
    Ok((chat, facts))
}

async fn load_provider(
    service: &ChatRouteService,
    organization_id: Uuid,
    provider_id: Uuid,
) -> ApiResult<(libredev_types::coder_agents::AiProvider, Resource)> {
    let facts = probe_facts(service, resources::AI_PROVIDER, provider_id).await?;
    if facts.organization != Some(organization_id) {
        return Err(not_found());
    }
    ensure_live_organization(service, organization_id).await?;
    let provider = service
        .store
        .get_provider(organization_id, provider_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(not_found)?;
    if facts.owner != Some(provider.owner_id) {
        return Err(not_found());
    }
    let resource = resource_from_facts(resources::AI_PROVIDER, provider_id, &facts);
    Ok((provider, resource))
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

async fn resolved(service: &ChatRouteService, auth: &AuthContext) -> ApiResult<ResolvedActor> {
    if has_raw_resource_allowlist(auth) && auth.token.allowed_resources().is_empty() {
        return Err(forbidden());
    }
    let mut resolved = resolve_coder_agents_actor(&service.pool, auth).await?;
    // Chat links do not replace the workspace owner floor or its explicit
    // denies. The same request scope constrains both resource families.
    resolved.grants.push(Grant::allow(
        Level::User,
        resources::WORKSPACE,
        "*",
        None,
    ));
    Ok(resolved)
}

fn allowed(resolved: &ResolvedActor, resource: &Resource, action: Action) -> bool {
    evaluate(&resolved.actor, &resolved.grants, action, resource).is_allow()
}

fn require_membership(resolved: &ResolvedActor, organization_id: Uuid) -> ApiResult<()> {
    if resolved.actor.is_member_of(organization_id) || resolved.actor.deployment_owner {
        Ok(())
    } else {
        Err(not_found())
    }
}

async fn workspace_for_chat(
    service: &ChatRouteService,
    chat: &Chat,
) -> ApiResult<Option<Resource>> {
    let Some(workspace_id) = chat.workspace_id else {
        return Ok(None);
    };
    let facts = probe_facts(service, resources::WORKSPACE, workspace_id).await?;
    if facts.organization != Some(chat.organization_id) {
        return Err(not_found());
    }
    Ok(Some(resource_from_facts(
        resources::WORKSPACE,
        workspace_id,
        &facts,
    )))
}

async fn chat_read_allowed(
    service: &ChatRouteService,
    resolved: &ResolvedActor,
    chat: &Chat,
    facts: &ResourceFacts,
) -> ApiResult<bool> {
    let resource = resource_from_facts(resources::CODER_CHAT, chat.id, facts);
    if !allowed(resolved, &resource, Action::Read) {
        return Ok(false);
    }
    let workspace = match workspace_for_chat(service, chat).await {
        Ok(workspace) => workspace,
        Err(error) if error.status() == StatusCode::NOT_FOUND => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(workspace.is_none_or(|workspace| allowed(resolved, &workspace, Action::Read)))
}

struct ChatAccess {
    chat: Chat,
    resource: Resource,
    resolved: ResolvedActor,
}

/// Action denial hides existence unless the caller can already read both the
/// chat and its linked workspace. As in the provider routes, a held write
/// action is sufficient for that write; read is not silently added as a second
/// prerequisite. Readable-but-ungranted mutations answer 403, all other
/// denials answer 404.
async fn authorize_chat(
    service: &ChatRouteService,
    auth: &AuthContext,
    chat_id: Uuid,
    action: Action,
) -> ApiResult<ChatAccess> {
    let (chat, facts) = load_chat(service, chat_id).await?;
    let resolved = resolved(service, auth).await?;
    // Owner floors and ACL entries never substitute for a current tenant
    // membership. This check is repeated on every by-ID request so membership
    // removal revokes history and mutation access immediately.
    if !resolved.actor.is_member_of(chat.organization_id) && !resolved.actor.deployment_owner {
        return Err(not_found());
    }
    let resource = resource_from_facts(resources::CODER_CHAT, chat_id, &facts);
    let workspace = workspace_for_chat(service, &chat).await?;
    let can_read = allowed(&resolved, &resource, Action::Read)
        && workspace
            .as_ref()
            .is_none_or(|workspace| allowed(&resolved, workspace, Action::Read));
    let workspace_action = if action == Action::Read {
        Action::Read
    } else {
        Action::Update
    };
    let action_allowed = allowed(&resolved, &resource, action)
        && workspace.as_ref().is_none_or(|workspace| {
            allowed(&resolved, workspace, workspace_action)
        });
    if action_allowed {
        return Ok(ChatAccess {
            chat,
            resource,
            resolved,
        });
    }
    if action != Action::Read && can_read {
        return Err(forbidden());
    }
    Err(not_found())
}

async fn require_workspace(
    service: &ChatRouteService,
    resolved: &ResolvedActor,
    organization_id: Uuid,
    workspace_id: Uuid,
    action: Action,
) -> ApiResult<Resource> {
    let facts = probe_facts(service, resources::WORKSPACE, workspace_id).await?;
    if facts.organization != Some(organization_id) {
        return Err(not_found());
    }
    ensure_live_organization(service, organization_id).await?;
    let resource = resource_from_facts(resources::WORKSPACE, workspace_id, &facts);
    if allowed(resolved, &resource, action) {
        return Ok(resource);
    }
    if action != Action::Read && allowed(resolved, &resource, Action::Read) {
        return Err(forbidden());
    }
    Err(not_found())
}

async fn require_provider_selection(
    service: &ChatRouteService,
    resolved: &ResolvedActor,
    organization_id: Uuid,
    provider_id: Uuid,
    model_id: &str,
) -> ApiResult<()> {
    let (provider, resource) = load_provider(service, organization_id, provider_id).await?;
    if !allowed(resolved, &resource, Action::Read) {
        return Err(not_found());
    }
    validate_model_selection(provider.enabled, &provider.model_allowlist, model_id)
        .map_err(map_store_error)
}

#[allow(clippy::too_many_arguments)]
async fn record_audit(
    state: &AppState,
    parts: &Parts,
    auth: &AuthContext,
    action: AuditAction,
    chat_id: Uuid,
    organization_id: Uuid,
    workspace_id: Option<Uuid>,
    message_id: Option<Uuid>,
    revision: u64,
) {
    let mut resource = AuditResource::new(
        AuditResourceType::Other(resources::CODER_CHAT.to_owned()),
        chat_id.to_string(),
    );
    resource.organization_id = Some(organization_id);
    let event = AuditEvent::from_auth(parts, auth, action, resource)
        .with_organization(organization_id)
        .with_actor_id(auth.user.id)
        .with_additional(json!({
            "chat_id": chat_id,
            "workspace_id": workspace_id,
            "message_id": message_id,
            "revision": revision,
        }));
    if state.audit.record(&event).await.is_err() {
        tracing::warn!("coder-agents chat audit recording failed");
    }
}

async fn chat_page(
    service: &ChatRouteService,
    resolved: &ResolvedActor,
    organization_id: Uuid,
    workspace_id: Option<Uuid>,
    mut after: Option<ChatCursor>,
    limit: usize,
) -> ApiResult<CoderAgentPage<Chat>> {
    let mut visible = Vec::with_capacity(limit);
    let mut next_cursor = None;
    'scan: loop {
        let rows = service
            .store
            .list_chats_batch(organization_id, workspace_id, after, SCAN_BATCH_SIZE)
            .await
            .map_err(map_store_error)?;
        let Some(last) = rows.last() else {
            break;
        };
        let scanned = ChatCursor::from(last);
        let batch_len = rows.len();
        for chat in rows {
            let facts = match probe_facts(service, resources::CODER_CHAT, chat.id).await {
                Ok(facts) => facts,
                Err(error) if error.status() == StatusCode::NOT_FOUND => continue,
                Err(error) => return Err(error),
            };
            if facts.organization != Some(organization_id)
                || !chat_read_allowed(service, resolved, &chat, &facts).await?
            {
                continue;
            }
            if visible.len() == limit {
                next_cursor = visible.last().map(|chat: &Chat| {
                    encode_chat_cursor(
                        &service.cursor_key,
                        organization_id,
                        workspace_id,
                        ChatCursor::from(chat),
                    )
                });
                break 'scan;
            }
            visible.push(chat);
        }
        if batch_len < SCAN_BATCH_SIZE {
            break;
        }
        after = Some(scanned);
    }
    Ok(CoderAgentPage {
        schema_version: 1,
        items: visible,
        next_cursor,
    })
}

async fn list_chats(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    query: Result<Query<ChatListQuery>, QueryRejection>,
) -> ApiResult<Json<CoderAgentPage<Chat>>> {
    let service = service(&state, extension)?;
    let Query(query) = query.map_err(|_| validation("Invalid chat collection query."))?;
    let limit = page_limit(query.limit)?;
    let organization_id = resolve_organization(&service, &query.organization_id).await?;
    let resolved = resolved(&service, &auth).await?;
    require_membership(&resolved, organization_id)?;
    let after = query
        .cursor
        .as_deref()
        .map(|raw| decode_chat_cursor(&service.cursor_key, organization_id, None, raw))
        .transpose()?;
    Ok(Json(
        chat_page(&service, &resolved, organization_id, None, after, limit).await?,
    ))
}

async fn list_workspace_chats(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    query: Result<Query<WorkspaceChatListQuery>, QueryRejection>,
) -> ApiResult<Json<CoderAgentPage<Chat>>> {
    let service = service(&state, extension)?;
    let Query(query) = query.map_err(|_| validation("Invalid workspace chat query."))?;
    let limit = page_limit(query.limit)?;
    let organization_id = resolve_organization(&service, &query.organization_id).await?;
    let resolved = resolved(&service, &auth).await?;
    require_membership(&resolved, organization_id)?;
    let workspace_id = Uuid::parse_str(&query.workspace_id)
        .ok()
        .filter(|id| *id != Uuid::nil())
        .ok_or_else(|| validation("workspace_id must be a non-nil UUID."))?;
    require_workspace(
        &service,
        &resolved,
        organization_id,
        workspace_id,
        Action::Read,
    )
    .await?;
    // Membership and workspace readability are established before cursor
    // details are examined, matching the provider collection's hiding rule.
    let after = query
        .cursor
        .as_deref()
        .map(|raw| {
            decode_chat_cursor(
                &service.cursor_key,
                organization_id,
                Some(workspace_id),
                raw,
            )
        })
        .transpose()?;
    Ok(Json(
        chat_page(
            &service,
            &resolved,
            organization_id,
            Some(workspace_id),
            after,
            limit,
        )
        .await?,
    ))
}

async fn create_chat(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    parts: Parts,
    body: Result<Json<CreateChat>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Chat>)> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid chat JSON."))?;
    refuse_restricted_create(&auth)?;
    validate_chat_create(&body).map_err(map_store_error)?;
    authorize_create(
        &service.pool,
        &auth,
        resources::CODER_CHAT,
        Some(body.organization_id),
        SCOPE_CODER_AGENTS_CREATE,
    )
    .await?;
    let resolved = resolved(&service, &auth).await?;
    require_provider_selection(
        &service,
        &resolved,
        body.organization_id,
        body.provider_id,
        &body.model_id,
    )
    .await?;
    if let Some(workspace_id) = body.workspace_id {
        require_workspace(
            &service,
            &resolved,
            body.organization_id,
            workspace_id,
            Action::Update,
        )
        .await?;
    }
    let chat = service
        .store
        .create_chat(auth.user.id, &body)
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Create,
        chat.id,
        chat.organization_id,
        chat.workspace_id,
        None,
        chat.revision,
    )
    .await;
    Ok((StatusCode::CREATED, Json(chat)))
}

async fn get_chat(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    Path(raw): Path<String>,
) -> ApiResult<Json<Chat>> {
    let service = service(&state, extension)?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Read).await?;
    Ok(Json(access.chat))
}

async fn update_chat(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    body: Result<Json<UpdateChat>, JsonRejection>,
) -> ApiResult<Json<Chat>> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid chat update JSON."))?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Update).await?;
    validate_chat_update(&body).map_err(map_store_error)?;
    check_revision(body.expected_revision, access.chat.revision)?;
    if body.provider_id.is_some() || body.model_id.is_some() {
        require_provider_selection(
            &service,
            &access.resolved,
            access.chat.organization_id,
            body.provider_id.unwrap_or(access.chat.provider_id),
            body.model_id.as_deref().unwrap_or(&access.chat.model_id),
        )
        .await?;
    }
    let chat = service
        .store
        .update_chat(access.chat.organization_id, chat_id, &body)
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Write,
        chat.id,
        chat.organization_id,
        chat.workspace_id,
        None,
        chat.revision,
    )
    .await;
    Ok(Json(chat))
}

async fn delete_chat(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    query: Result<Query<RevisionQuery>, QueryRejection>,
) -> ApiResult<Json<Chat>> {
    let service = service(&state, extension)?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Delete).await?;
    let Query(query) = query.map_err(|_| validation("Invalid revision query."))?;
    let chat = service
        .store
        .delete_chat(
            access.chat.organization_id,
            chat_id,
            query.expected_revision,
        )
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Delete,
        chat.id,
        chat.organization_id,
        chat.workspace_id,
        None,
        chat.revision,
    )
    .await;
    Ok(Json(chat))
}

async fn get_chat_acl(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    Path(raw): Path<String>,
) -> ApiResult<Json<ChatAclView>> {
    let service = service(&state, extension)?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Read).await?;
    let acl = service
        .store
        .get_chat_acl(access.chat.organization_id, chat_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(not_found)?;
    Ok(Json(acl))
}

fn acl_principal_validation() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid sharing request.").with_validation(
            "principal_id",
            "the target is not an eligible sharing principal for this chat's organization",
        ),
    )
}

async fn validate_acl_replacement(
    service: &ChatRouteService,
    access: &ChatAccess,
    body: &ChatAclMutation,
) -> ApiResult<()> {
    for (kind, grants) in [
        (PrincipalKind::User, &body.acl.user_grants),
        (PrincipalKind::Group, &body.acl.group_grants),
    ] {
        for grant in grants {
            validate_grant_escalation(access, grant)?;
            if !principal_is_eligible(
                &service.pool,
                kind,
                grant.principal_id,
                access.chat.organization_id,
            )
            .await?
            {
                return Err(acl_principal_validation());
            }
        }
    }
    Ok(())
}

fn validate_grant_escalation(access: &ChatAccess, grant: &AclMutationGrant) -> ApiResult<()> {
    for raw in &grant.actions {
        let action = raw
            .parse::<Action>()
            .map_err(|_| validation("Invalid chat ACL action."))?;
        if !allowed(&access.resolved, &access.resource, action) {
            return Err(forbidden());
        }
    }
    Ok(())
}

async fn update_chat_acl(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    body: Result<Json<ChatAclMutation>, JsonRejection>,
) -> ApiResult<Json<ChatAclView>> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid chat ACL JSON."))?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Share).await?;
    validate_chat_acl(&body).map_err(map_store_error)?;
    check_revision(body.expected_revision, access.chat.revision)?;
    validate_acl_replacement(&service, &access, &body).await?;
    let acl = service
        .store
        .set_chat_acl(access.chat.organization_id, chat_id, &body)
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Write,
        chat_id,
        access.chat.organization_id,
        access.chat.workspace_id,
        None,
        acl.revision,
    )
    .await;
    Ok(Json(acl))
}

async fn list_chat_messages(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    Path(raw): Path<String>,
    query: Result<Query<MessageListQuery>, QueryRejection>,
) -> ApiResult<Json<CoderAgentPage<ChatMessage>>> {
    let service = service(&state, extension)?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Read).await?;
    let Query(query) = query.map_err(|_| validation("Invalid message collection query."))?;
    let limit = page_limit(query.limit)?;
    let after = query
        .cursor
        .as_deref()
        .map(|raw| {
            decode_message_cursor(
                &service.cursor_key,
                access.chat.organization_id,
                chat_id,
                raw,
            )
        })
        .transpose()?;
    let mut items = service
        .store
        .list_messages_batch(
            access.chat.organization_id,
            chat_id,
            after,
            limit + 1,
        )
        .await
        .map_err(map_store_error)?;
    let has_more = items.len() > limit;
    items.truncate(limit);
    let next_cursor = if has_more {
        items.last().map(|message| {
            encode_message_cursor(
                &service.cursor_key,
                access.chat.organization_id,
                chat_id,
                message.message_number,
            )
        })
    } else {
        None
    };
    Ok(Json(CoderAgentPage {
        schema_version: 1,
        items,
        next_cursor,
    }))
}

async fn create_chat_message(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    parts: Parts,
    Path(raw): Path<String>,
    body: Result<Json<CreateChatMessage>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<ChatMessage>)> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid message JSON."))?;
    let chat_id = parse_id(&raw)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Update).await?;
    validate_chat_message_create(&body).map_err(map_store_error)?;
    let (message, _event) = service
        .store
        .create_message(
            auth.user.id,
            access.chat.organization_id,
            chat_id,
            &body,
        )
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Create,
        chat_id,
        access.chat.organization_id,
        access.chat.workspace_id,
        Some(message.id),
        message.revision,
    )
    .await;
    Ok((StatusCode::CREATED, Json(message)))
}

async fn update_chat_message(
    State(state): State<AppState>,
    auth: AuthContext,
    extension: Option<Extension<ChatRouteService>>,
    parts: Parts,
    Path((raw_chat, raw_message)): Path<(String, String)>,
    body: Result<Json<UpdateChatMessage>, JsonRejection>,
) -> ApiResult<Json<ChatMessage>> {
    let service = service(&state, extension)?;
    let Json(body) = body.map_err(|_| validation("Invalid message update JSON."))?;
    let chat_id = parse_id(&raw_chat)?;
    let message_id = parse_id(&raw_message)?;
    let access = authorize_chat(&service, &auth, chat_id, Action::Update).await?;
    validate_chat_message_update(&body).map_err(map_store_error)?;
    let (message, _event) = service
        .store
        .update_message(
            auth.user.id,
            access.chat.organization_id,
            chat_id,
            message_id,
            &body,
        )
        .await
        .map_err(map_store_error)?;
    record_audit(
        &state,
        &parts,
        &auth,
        AuditAction::Write,
        chat_id,
        access.chat.organization_id,
        access.chat.workspace_id,
        Some(message.id),
        message.revision,
    )
    .await;
    Ok(Json(message))
}
