//! In-memory test implementation of [`CoderAgentStore`].
//!
//! A single mutex supplies the same serialization point as the Postgres chat
//! row lock for message/event numbering and all revision-checked writes.

#![allow(clippy::assigning_clones)]

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Mutex, MutexGuard},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use libredev_types::coder_agents::{
    AiProvider, AttachmentUploadReceipt, Chat, ChatAclView, ChatAttachment, ChatEventFrame,
    ChatEventKind, ChatMessage, ChatRun, ChatRunStatus, CreateChat, CreateChatMessage, McpServer,
    OrganizationSkill, SkillPreference, SkillSettings, UpdateChat, UpdateChatMessage,
    UpdateSkillPreference, UpdateSkillSettings, UserAiProviderCredentialSummary, UserSkill,
};
use serde_json::{Value, json};
use sha2::Digest;
use uuid::Uuid;

use super::security::{
    McpCredentialInput, OAuthStateWriteResult, SealedAttachment, SealedLease, SealedMcpCredential,
    SealedOAuthState, SealedOAuthToken,
};
#[allow(clippy::wildcard_imports)]
use super::store::*;

#[derive(Default)]
struct MemoryState {
    chats: HashMap<Uuid, ChatRow>,
    messages: HashMap<Uuid, MessageRow>,
    runs: HashMap<Uuid, RunRow>,
    events: HashMap<Uuid, EventRow>,
    attachments: HashMap<Uuid, AttachmentRow>,
    providers: HashMap<Uuid, ProviderRow>,
    provider_credentials: HashMap<Uuid, ProviderCredentialRow>,
    user_provider_credentials: HashMap<Uuid, UserProviderCredentialRow>,
    mcp_servers: HashMap<Uuid, McpServerRow>,
    mcp_credentials: HashMap<Uuid, McpCredentialRow>,
    oauth_states: HashMap<Uuid, OAuthStateRow>,
    oauth_tokens: HashMap<(Uuid, Uuid), OAuthTokenRow>,
    user_skills: HashMap<Uuid, UserSkillRow>,
    organization_skills: HashMap<Uuid, OrganizationSkillRow>,
    skill_settings: HashMap<Uuid, SkillSettingsRow>,
    skill_preferences: HashMap<(Uuid, Uuid), SkillPreferenceRow>,
    organizations: BTreeSet<Uuid>,
    workspaces: HashMap<Uuid, Uuid>,
    memberships: BTreeSet<(Uuid, Uuid)>,
}

/// Process-lifetime store for unit tests and in-memory deployments.
#[derive(Default)]
pub struct InMemoryCoderAgentStore {
    inner: Mutex<MemoryState>,
    keyring: Option<std::sync::Arc<libredev_crypto::envelope::Keyring>>,
}

impl InMemoryCoderAgentStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an in-memory store with a shared durable keyring.
    #[must_use]
    pub fn new_shared(keyring: Option<std::sync::Arc<libredev_crypto::envelope::Keyring>>) -> Self {
        Self {
            inner: Mutex::new(MemoryState::default()),
            keyring,
        }
    }

    /// Construct an in-memory store with an owned durable keyring.
    #[must_use]
    pub fn with_keyring(keyring: libredev_crypto::envelope::Keyring) -> Self {
        Self::new_shared(Some(std::sync::Arc::new(keyring)))
    }

    fn keyring(&self) -> Result<&std::sync::Arc<libredev_crypto::envelope::Keyring>, StoreError> {
        super::security::require_keyring(&self.keyring)
    }

    /// Seed an organization row for membership and settings tests.
    pub fn seed_organization(&self, id: Uuid) {
        self.lock().organizations.insert(id);
    }

    /// Seed a workspace and its organization for chat-reference tests.
    pub fn seed_workspace(&self, id: Uuid, organization_id: Uuid) {
        self.lock().workspaces.insert(id, organization_id);
    }

    /// Seed a current organization membership.
    pub fn seed_membership(&self, user_id: Uuid, organization_id: Uuid) {
        self.lock().memberships.insert((user_id, organization_id));
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for InMemoryCoderAgentStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryCoderAgentStore")
    }
}

#[allow(clippy::ref_option)]
fn live(deleted_at: &Option<DateTime<Utc>>) -> bool {
    deleted_at.is_none()
}

fn lock_chat(
    state: &MemoryState,
    organization_id: Uuid,
    chat_id: Uuid,
) -> Result<ChatRow, StoreError> {
    state
        .chats
        .get(&chat_id)
        .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
        .cloned()
        .ok_or(StoreError::NotFound)
}

fn ensure_membership(
    state: &MemoryState,
    user_id: Uuid,
    organization_id: Uuid,
) -> Result<(), StoreError> {
    if state.memberships.contains(&(user_id, organization_id)) {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}

fn ensure_org_owner(
    state: &MemoryState,
    organization_id: Uuid,
    owner_id: Uuid,
) -> Result<(), StoreError> {
    if !state.organizations.contains(&organization_id) {
        return Err(StoreError::NotFound);
    }
    ensure_membership(state, owner_id, organization_id)
}

fn ensure_provider(
    state: &MemoryState,
    organization_id: Uuid,
    provider_id: Uuid,
) -> Result<ProviderRow, StoreError> {
    state
        .providers
        .get(&provider_id)
        .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
        .cloned()
        .ok_or(StoreError::Isolation)
}

fn ensure_workspace(
    state: &MemoryState,
    organization_id: Uuid,
    workspace_id: Uuid,
) -> Result<(), StoreError> {
    if state.workspaces.get(&workspace_id) == Some(&organization_id) {
        Ok(())
    } else {
        Err(StoreError::Isolation)
    }
}

fn ensure_server_membership(
    state: &MemoryState,
    user_id: Uuid,
    server_id: Uuid,
) -> Result<(), StoreError> {
    let server = state
        .mcp_servers
        .get(&server_id)
        .filter(|row| live(&row.deleted_at))
        .ok_or(StoreError::NotFound)?;
    ensure_membership(state, user_id, server.organization_id)
}

fn next_message_number(state: &MemoryState, chat_id: Uuid) -> i64 {
    state
        .messages
        .values()
        .filter(|row| row.chat_id == chat_id)
        .map(|row| row.message_number)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

fn next_event_number(state: &MemoryState, chat_id: Uuid) -> i64 {
    state
        .events
        .values()
        .filter(|row| row.chat_id == chat_id)
        .map(|row| row.event_number)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

fn insert_event(
    state: &mut MemoryState,
    chat_id: Uuid,
    message_id: Option<Uuid>,
    run_id: Option<Uuid>,
    kind: ChatEventKind,
    payload: Value,
) -> Result<EventRow, StoreError> {
    let now = Utc::now();
    let payload = super::security::sanitize_event_payload(kind, &payload)?;
    let row = EventRow {
        id: Uuid::now_v7(),
        chat_id,
        event_number: next_event_number(state, chat_id),
        message_id,
        run_id,
        kind: event_kind(kind)?.to_owned(),
        payload,
        created_at: now,
        deleted_at: None,
    };
    state.events.insert(row.id, row.clone());
    Ok(row)
}

fn ensure_message_references(
    state: &MemoryState,
    actor_id: Uuid,
    organization_id: Uuid,
    chat_id: Uuid,
    input: &CreateChatMessage,
) -> Result<(), StoreError> {
    if input.attachment_ids.iter().any(|id| {
        state.attachments.get(id).is_none_or(|row| {
            row.chat_id != chat_id
                || row.organization_id != organization_id
                || !live(&row.deleted_at)
        })
    }) {
        return Err(StoreError::Isolation);
    }
    lock_chat(state, organization_id, chat_id)?;
    if input.skill_ids.iter().any(|id| {
        let organization_match = state
            .organization_skills
            .get(id)
            .is_some_and(|row| row.organization_id == organization_id && live(&row.deleted_at));
        let personal_match = state
            .user_skills
            .get(id)
            .is_some_and(|row| row.user_id == actor_id && live(&row.deleted_at));
        !organization_match && !personal_match
    }) {
        return Err(StoreError::Isolation);
    }
    Ok(())
}

fn ensure_organization_skill_ids(
    state: &MemoryState,
    organization_id: Uuid,
    skill_ids: &[Uuid],
) -> Result<(), StoreError> {
    if skill_ids.iter().all(|id| {
        state
            .organization_skills
            .get(id)
            .is_some_and(|row| row.organization_id == organization_id && live(&row.deleted_at))
    }) {
        Ok(())
    } else {
        Err(StoreError::Isolation)
    }
}

fn ensure_preference_skill_ids(
    state: &MemoryState,
    user_id: Uuid,
    organization_id: Uuid,
    skill_ids: &[Uuid],
) -> Result<(), StoreError> {
    if skill_ids.iter().all(|id| {
        let organization_match = state
            .organization_skills
            .get(id)
            .is_some_and(|row| row.organization_id == organization_id && live(&row.deleted_at));
        let personal_match = state
            .user_skills
            .get(id)
            .is_some_and(|row| row.user_id == user_id && live(&row.deleted_at));
        organization_match || personal_match
    }) {
        Ok(())
    } else {
        Err(StoreError::Isolation)
    }
}

fn provider_dto(state: &MemoryState, row: &ProviderRow) -> AiProvider {
    let mut dto = row.to_dto();
    dto.credentials = state
        .provider_credentials
        .values()
        .filter(|credential| credential.provider_id == row.id && live(&credential.deleted_at))
        .map(ProviderCredentialRow::to_summary)
        .collect();
    dto
}

fn ensure_provider_name(
    state: &MemoryState,
    organization_id: Uuid,
    name: &str,
    exclude: Option<Uuid>,
) -> Result<(), StoreError> {
    if state.providers.values().any(|row| {
        Some(row.id) != exclude
            && row.organization_id == organization_id
            && live(&row.deleted_at)
            && row.name.to_lowercase() == name.to_lowercase()
    }) {
        Err(StoreError::Conflict(
            "provider name already exists".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn ensure_mcp_name(
    state: &MemoryState,
    organization_id: Uuid,
    name: &str,
    exclude: Option<Uuid>,
) -> Result<(), StoreError> {
    if state.mcp_servers.values().any(|row| {
        Some(row.id) != exclude
            && row.organization_id == organization_id
            && live(&row.deleted_at)
            && row.name.to_lowercase() == name.to_lowercase()
    }) {
        Err(StoreError::Conflict(
            "MCP server name already exists".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn ensure_user_skill_name(
    state: &MemoryState,
    user_id: Uuid,
    name: &str,
    exclude: Option<Uuid>,
) -> Result<(), StoreError> {
    if state.user_skills.values().any(|row| {
        Some(row.id) != exclude
            && row.user_id == user_id
            && live(&row.deleted_at)
            && row.name.to_lowercase() == name.to_lowercase()
    }) {
        Err(StoreError::Conflict("skill name already exists".to_owned()))
    } else {
        Ok(())
    }
}

fn ensure_organization_skill_name(
    state: &MemoryState,
    organization_id: Uuid,
    name: &str,
    exclude: Option<Uuid>,
) -> Result<(), StoreError> {
    if state.organization_skills.values().any(|row| {
        Some(row.id) != exclude
            && row.organization_id == organization_id
            && live(&row.deleted_at)
            && row.name.to_lowercase() == name.to_lowercase()
    }) {
        Err(StoreError::Conflict("skill name already exists".to_owned()))
    } else {
        Ok(())
    }
}

#[async_trait]
impl CoderAgentStore for InMemoryCoderAgentStore {
    async fn create_chat(&self, owner_id: Uuid, input: &CreateChat) -> Result<Chat, StoreError> {
        validate_chat_create(input)?;
        let mut state = self.lock();
        ensure_org_owner(&state, input.organization_id, owner_id)?;
        let provider = ensure_provider(&state, input.organization_id, input.provider_id)?;
        validate_model_selection(provider.enabled, &provider.model_allowlist, &input.model_id)?;
        if let Some(workspace_id) = input.workspace_id {
            ensure_workspace(&state, input.organization_id, workspace_id)?;
        }
        let now = Utc::now();
        let row = ChatRow {
            id: Uuid::now_v7(),
            organization_id: input.organization_id,
            owner_id,
            workspace_id: input.workspace_id,
            title: input.title.clone(),
            provider_id: input.provider_id,
            model_id: input.model_id.clone(),
            status: "active".to_owned(),
            revision: 1,
            user_acl: json!({}),
            group_acl: json!({}),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        state.chats.insert(row.id, row.clone());
        Ok(row.to_dto())
    }

    async fn get_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Option<Chat>, StoreError> {
        Ok(self
            .lock()
            .chats
            .get(&chat_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .map(ChatRow::to_dto))
    }

    async fn list_chats_batch(
        &self,
        organization_id: Uuid,
        workspace_id: Option<Uuid>,
        after: Option<ChatCursor>,
        limit: usize,
    ) -> Result<Vec<Chat>, StoreError> {
        validate_chat_batch_limit(limit)?;
        let state = self.lock();
        let mut rows: Vec<ChatRow> = state
            .chats
            .values()
            .filter(|row| {
                row.organization_id == organization_id
                    && workspace_id.is_none_or(|id| row.workspace_id == Some(id))
                    && live(&row.deleted_at)
                    && after.is_none_or(|after| {
                        (row.created_at, row.id) > (after.created_at, after.id)
                    })
            })
            .cloned()
            .collect();
        rows.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        rows.truncate(limit);
        Ok(rows.iter().map(ChatRow::to_dto).collect())
    }

    async fn get_chat_acl(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Option<ChatAclView>, StoreError> {
        Ok(self
            .lock()
            .chats
            .get(&chat_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .map(ChatRow::to_acl_dto))
    }

    async fn update_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        patch: &UpdateChat,
    ) -> Result<Chat, StoreError> {
        validate_chat_update(patch)?;
        db_revision(patch.expected_revision)?;
        let mut state = self.lock();
        let mut row = lock_chat(&state, organization_id, chat_id)?;
        check_revision(patch.expected_revision, row.revision)?;
        if patch.provider_id.is_some() || patch.model_id.is_some() {
            let provider_id = patch.provider_id.unwrap_or(row.provider_id);
            let model_id = patch.model_id.as_deref().unwrap_or(&row.model_id);
            let provider = ensure_provider(&state, organization_id, provider_id)?;
            validate_model_selection(provider.enabled, &provider.model_allowlist, model_id)?;
        }
        if let Some(title) = &patch.title {
            row.title = title.clone();
        }
        if let Some(status) = patch.status {
            row.status = match status {
                libredev_types::coder_agents::ChatStatus::Active => "active".to_owned(),
                libredev_types::coder_agents::ChatStatus::Archived => "archived".to_owned(),
                libredev_types::coder_agents::ChatStatus::Unknown => {
                    return Err(StoreError::Invalid("unknown chat status".to_owned()));
                }
            };
        }
        if let Some(provider_id) = patch.provider_id {
            row.provider_id = provider_id;
        }
        if let Some(model_id) = &patch.model_id {
            row.model_id = model_id.clone();
        }
        row.revision = next_revision(row.revision)?;
        row.updated_at = Utc::now();
        state.chats.insert(row.id, row.clone());
        Ok(row.to_dto())
    }

    async fn delete_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        expected_revision: u64,
    ) -> Result<Chat, StoreError> {
        db_revision(expected_revision)?;
        let mut state = self.lock();
        let mut row = lock_chat(&state, organization_id, chat_id)?;
        check_revision(expected_revision, row.revision)?;
        row.revision = next_revision(row.revision)?;
        row.deleted_at = Some(Utc::now());
        row.updated_at = Utc::now();
        state.chats.insert(row.id, row.clone());
        Ok(row.to_dto())
    }

    async fn set_chat_acl(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: &libredev_types::coder_agents::ChatAclMutation,
    ) -> Result<ChatAclView, StoreError> {
        validate_chat_acl(input)?;
        db_revision(input.expected_revision)?;
        let mut state = self.lock();
        let mut row = lock_chat(&state, organization_id, chat_id)?;
        check_revision(input.expected_revision, row.revision)?;
        (row.user_acl, row.group_acl) = acl_value(&input.acl);
        row.revision = next_revision(row.revision)?;
        row.updated_at = Utc::now();
        state.chats.insert(row.id, row.clone());
        Ok(row.to_acl_dto())
    }

    async fn create_message(
        &self,
        actor_id: Uuid,
        organization_id: Uuid,
        chat_id: Uuid,
        input: &CreateChatMessage,
    ) -> Result<(ChatMessage, ChatEventFrame), StoreError> {
        validate_chat_message_create(input)?;
        let mut state = self.lock();
        let _chat = lock_chat(&state, organization_id, chat_id)?;
        ensure_membership(&state, actor_id, organization_id)?;
        ensure_message_references(&state, actor_id, organization_id, chat_id, input)?;
        let now = Utc::now();
        let message = MessageRow {
            id: Uuid::now_v7(),
            chat_id,
            message_number: next_message_number(&state, chat_id),
            role: "user".to_owned(),
            content: input.content.clone(),
            attachment_ids: input.attachment_ids.clone(),
            skill_ids: input.skill_ids.clone(),
            run_id: None,
            revision: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        state.messages.insert(message.id, message.clone());
        let event = insert_event(
            &mut state,
            chat_id,
            Some(message.id),
            None,
            ChatEventKind::Message,
            json!({"message_id": message.id, "message_number": message.message_number}),
        )?;
        Ok((message.to_dto(), event.to_dto()?))
    }

    async fn update_message(
        &self,
        actor_id: Uuid,
        organization_id: Uuid,
        chat_id: Uuid,
        message_id: Uuid,
        patch: &UpdateChatMessage,
    ) -> Result<(ChatMessage, ChatEventFrame), StoreError> {
        validate_chat_message_update(patch)?;
        db_revision(patch.expected_revision)?;
        let mut state = self.lock();
        let _chat = lock_chat(&state, organization_id, chat_id)?;
        ensure_membership(&state, actor_id, organization_id)?;
        let mut message = state
            .messages
            .get(&message_id)
            .filter(|row| row.chat_id == chat_id && live(&row.deleted_at))
            .cloned()
            .ok_or(StoreError::NotFound)?;
        if message.role != "user" {
            return Err(StoreError::Conflict(
                "only user messages can be edited".to_owned(),
            ));
        }
        check_revision(patch.expected_revision, message.revision)?;
        if state.runs.values().any(|row| {
            row.chat_id == chat_id
                && live(&row.deleted_at)
                && matches!(row.status.as_str(), "queued" | "running")
        }) {
            return Err(StoreError::ActiveRun);
        }
        let references = CreateChatMessage {
            schema_version: 1,
            content: patch
                .content
                .clone()
                .unwrap_or_else(|| message.content.clone()),
            attachment_ids: patch
                .attachment_ids
                .clone()
                .unwrap_or_else(|| message.attachment_ids.clone()),
            skill_ids: patch
                .skill_ids
                .clone()
                .unwrap_or_else(|| message.skill_ids.clone()),
        };
        validate_chat_message_create(&references)?;
        ensure_message_references(&state, actor_id, organization_id, chat_id, &references)?;
        message.content = references.content;
        message.attachment_ids = references.attachment_ids;
        message.skill_ids = references.skill_ids;
        message.revision = next_revision(message.revision)?;
        message.updated_at = Utc::now();
        state.messages.insert(message.id, message.clone());
        let event = insert_event(
            &mut state,
            chat_id,
            Some(message.id),
            message.run_id,
            ChatEventKind::Message,
            json!({"message_id": message.id, "message_number": message.message_number,
                   "revision": message.revision}),
        )?;
        Ok((message.to_dto(), event.to_dto()?))
    }

    async fn list_messages(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Vec<ChatMessage>, StoreError> {
        let state = self.lock();
        if lock_chat(&state, organization_id, chat_id).is_err() {
            return Ok(Vec::new());
        }
        let mut rows: Vec<_> = state
            .messages
            .values()
            .filter(|row| row.chat_id == chat_id && live(&row.deleted_at))
            .cloned()
            .collect();
        rows.sort_by_key(|row| row.message_number);
        Ok(rows.iter().map(MessageRow::to_dto).collect())
    }

    async fn list_messages_batch(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, StoreError> {
        validate_chat_batch_limit(limit)?;
        let after = after.map(db_revision).transpose()?;
        let state = self.lock();
        lock_chat(&state, organization_id, chat_id)?;
        let mut rows: Vec<MessageRow> = state
            .messages
            .values()
            .filter(|row| {
                row.chat_id == chat_id
                    && live(&row.deleted_at)
                    && after.is_none_or(|after| row.message_number > after)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|row| row.message_number);
        rows.truncate(limit);
        Ok(rows.iter().map(MessageRow::to_dto).collect())
    }

    async fn create_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewChatRun,
    ) -> Result<(ChatRun, ChatEventFrame), StoreError> {
        if input.attempts < 0 {
            return Err(StoreError::Invalid(
                "attempts cannot be negative".to_owned(),
            ));
        }
        super::security::validate_lease_owner(input.lease_owner.as_deref())?;
        let status = run_status(input.status, true)?;
        let keyring = self.keyring()?;
        let run_id = Uuid::now_v7();
        let lease_token = super::security::random_token()?;
        let (lease_key_version, lease_ciphertext) = super::security::seal(
            keyring,
            "coder_chat_runs",
            run_id,
            libredev_crypto::envelope::Purpose::CoderAgentLeaseToken,
            lease_token.as_str().as_bytes(),
        )?;
        let mut state = self.lock();
        let _chat = lock_chat(&state, organization_id, chat_id)?;
        if !state
            .messages
            .get(&input.message_id)
            .is_some_and(|row| row.chat_id == chat_id && live(&row.deleted_at))
        {
            return Err(StoreError::NotFound);
        }
        ensure_provider(&state, organization_id, input.provider_id)?;
        if state.runs.values().any(|row| {
            row.chat_id == chat_id
                && live(&row.deleted_at)
                && matches!(row.status.as_str(), "queued" | "running")
        }) {
            return Err(StoreError::ActiveRun);
        }
        if state.runs.values().any(|row| {
            row.chat_id == chat_id
                && row.idempotency_key == input.idempotency_key
                && live(&row.deleted_at)
        }) {
            return Err(StoreError::Conflict(
                "idempotency key already exists".to_owned(),
            ));
        }
        let now = Utc::now();
        let run = RunRow {
            id: run_id,
            chat_id,
            message_id: input.message_id,
            status: status.to_owned(),
            provider_id: input.provider_id,
            model_id: input.model_id,
            idempotency_key: input.idempotency_key,
            attempts: input.attempts,
            lease_owner: input.lease_owner,
            lease_token_ciphertext: Some(lease_ciphertext),
            lease_key_version: Some(lease_key_version),
            lease_expires_at: input.lease_expires_at,
            error_code: None,
            created_at: now,
            started_at: (status == "running").then_some(now),
            completed_at: None,
            updated_at: now,
            deleted_at: None,
        };
        state.runs.insert(run.id, run.clone());
        let event = insert_event(
            &mut state,
            chat_id,
            Some(input.message_id),
            Some(run.id),
            ChatEventKind::Status,
            json!({"run_id": run.id, "status": run.status}),
        )?;
        Ok((run.to_dto()?, event.to_dto()?))
    }

    async fn get_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<Option<ChatRun>, StoreError> {
        let state = self.lock();
        if lock_chat(&state, organization_id, chat_id).is_err() {
            return Ok(None);
        }
        Ok(state
            .runs
            .get(&run_id)
            .filter(|row| row.chat_id == chat_id && live(&row.deleted_at))
            .map(RunRow::to_dto)
            .transpose()?)
    }

    async fn lease_for_runtime(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<Option<SealedLease>, StoreError> {
        let state = self.lock();
        if lock_chat(&state, organization_id, chat_id).is_err() {
            return Ok(None);
        }
        state
            .runs
            .get(&run_id)
            .filter(|row| row.chat_id == chat_id && live(&row.deleted_at))
            .cloned()
            .map(SealedLease::new)
            .transpose()
    }

    async fn finish_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
        status: ChatRunStatus,
        error_code: Option<String>,
    ) -> Result<ChatRun, StoreError> {
        let status = run_status(status, false)?;
        if let Some(code) = error_code.as_deref() {
            super::security::validate_error_code(code)?;
        }
        let mut state = self.lock();
        let _chat = lock_chat(&state, organization_id, chat_id)?;
        let mut row = state
            .runs
            .get(&run_id)
            .filter(|row| row.chat_id == chat_id && live(&row.deleted_at))
            .cloned()
            .ok_or(StoreError::NotFound)?;
        row.status = status.to_owned();
        row.error_code = error_code;
        row.completed_at = Some(Utc::now());
        row.lease_owner = None;
        row.lease_token_ciphertext = None;
        row.lease_key_version = None;
        row.lease_expires_at = None;
        row.updated_at = Utc::now();
        state.runs.insert(row.id, row.clone());
        insert_event(
            &mut state,
            chat_id,
            Some(row.message_id),
            Some(row.id),
            ChatEventKind::Status,
            json!({"run_id": row.id, "status": row.status}),
        )?;
        Ok(row.to_dto()?)
    }

    async fn append_event(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewChatEvent,
    ) -> Result<ChatEventFrame, StoreError> {
        let mut state = self.lock();
        let _chat = lock_chat(&state, organization_id, chat_id)?;
        if input.message_id.is_some_and(|id| {
            state
                .messages
                .get(&id)
                .is_none_or(|row| row.chat_id != chat_id || !live(&row.deleted_at))
        }) {
            return Err(StoreError::NotFound);
        }
        if input.run_id.is_some_and(|id| {
            state
                .runs
                .get(&id)
                .is_none_or(|row| row.chat_id != chat_id || !live(&row.deleted_at))
        }) {
            return Err(StoreError::NotFound);
        }
        let row = insert_event(
            &mut state,
            chat_id,
            input.message_id,
            input.run_id,
            input.kind,
            input.payload,
        )?;
        Ok(row.to_dto()?)
    }

    async fn list_events(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        after: Option<i64>,
    ) -> Result<Vec<ChatEventFrame>, StoreError> {
        let state = self.lock();
        if lock_chat(&state, organization_id, chat_id).is_err() {
            return Ok(Vec::new());
        }
        let mut rows: Vec<_> = state
            .events
            .values()
            .filter(|row| {
                row.chat_id == chat_id
                    && live(&row.deleted_at)
                    && after.is_none_or(|after| row.event_number > after)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|row| row.event_number);
        rows.iter().map(EventRow::to_dto).collect()
    }

    async fn create_attachment(
        &self,
        actor_id: Uuid,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewAttachment,
    ) -> Result<AttachmentUploadReceipt, StoreError> {
        if input.filename.is_empty() || input.media_type.is_empty() || input.content.is_empty() {
            return Err(StoreError::Invalid(
                "attachment filename, media type, and content are required".to_owned(),
            ));
        }
        let keyring = self.keyring()?;
        let attachment_id = Uuid::now_v7();
        let content = input.content.as_bytes();
        let sha256 = hex::encode(sha2::Sha256::digest(content));
        let size_bytes = i64::try_from(content.len())
            .map_err(|_| StoreError::Invalid("attachment is too large".to_owned()))?;
        let (key_version, ciphertext) = super::security::seal(
            keyring,
            "coder_attachments",
            attachment_id,
            libredev_crypto::envelope::Purpose::CoderAgentAttachment,
            content,
        )?;
        let mut state = self.lock();
        let _chat = lock_chat(&state, organization_id, chat_id)?;
        ensure_membership(&state, actor_id, organization_id)?;
        if let Some(row) = state.attachments.values().find(|row| {
            row.chat_id == chat_id
                && row.owner_id == actor_id
                && row.sha256 == sha256
                && live(&row.deleted_at)
        }) {
            return Ok(AttachmentUploadReceipt {
                schema_version: 1,
                attachment: row.to_dto(),
                duplicate: true,
            });
        }
        let now = Utc::now();
        let row = AttachmentRow {
            id: attachment_id,
            chat_id,
            organization_id,
            owner_id: actor_id,
            filename: input.filename,
            media_type: input.media_type,
            sha256,
            size_bytes,
            ciphertext,
            key_version,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        state.attachments.insert(row.id, row.clone());
        Ok(AttachmentUploadReceipt {
            schema_version: 1,
            attachment: row.to_dto(),
            duplicate: false,
        })
    }

    async fn get_attachment(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<ChatAttachment>, StoreError> {
        let state = self.lock();
        if lock_chat(&state, organization_id, chat_id).is_err() {
            return Ok(None);
        }
        Ok(state
            .attachments
            .get(&attachment_id)
            .filter(|row| {
                row.chat_id == chat_id
                    && row.organization_id == organization_id
                    && live(&row.deleted_at)
            })
            .map(AttachmentRow::to_dto))
    }

    async fn attachment_for_runtime(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<SealedAttachment>, StoreError> {
        let state = self.lock();
        if lock_chat(&state, organization_id, chat_id).is_err() {
            return Ok(None);
        }
        Ok(state
            .attachments
            .get(&attachment_id)
            .filter(|row| {
                row.chat_id == chat_id
                    && row.organization_id == organization_id
                    && live(&row.deleted_at)
            })
            .cloned()
            .map(SealedAttachment::new))
    }

    async fn write_provider(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: ProviderWrite,
    ) -> Result<AiProvider, StoreError> {
        let mut state = self.lock();
        let row = match write {
            ProviderWrite::Create(input) => {
                if input.organization_id != organization_id {
                    return Err(StoreError::Isolation);
                }
                validate_provider_config(
                    &input.name,
                    input.provider_type,
                    &input.base_url,
                    &input.model_allowlist,
                )?;
                ensure_org_owner(&state, organization_id, owner_id)?;
                ensure_provider_name(&state, organization_id, &input.name, None)?;
                let now = Utc::now();
                let row = ProviderRow {
                    id: Uuid::now_v7(),
                    organization_id,
                    owner_id,
                    name: input.name,
                    provider_type: match input.provider_type {
                        libredev_types::coder_agents::AiProviderType::OpenaiCompatible => {
                            "openai_compatible".to_owned()
                        }
                        libredev_types::coder_agents::AiProviderType::Anthropic => {
                            "anthropic".to_owned()
                        }
                        libredev_types::coder_agents::AiProviderType::Unknown => {
                            return Err(StoreError::Invalid("unknown provider type".to_owned()));
                        }
                    },
                    base_url: input.base_url,
                    enabled: input.enabled,
                    model_allowlist: input.model_allowlist,
                    revision: 1,
                    user_acl: json!({}),
                    group_acl: json!({}),
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.providers.insert(row.id, row.clone());
                row
            }
            ProviderWrite::Update { id, patch, acl } => {
                let mut row = state
                    .providers
                    .get(&id)
                    .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(patch.expected_revision, row.revision)?;
                if let Some(name) = &patch.name {
                    row.name = name.clone();
                }
                ensure_provider_name(&state, organization_id, &row.name, Some(id))?;
                if let Some(base_url) = &patch.base_url {
                    row.base_url = base_url.clone();
                }
                if let Some(enabled) = patch.enabled {
                    row.enabled = enabled;
                }
                if let Some(models) = &patch.model_allowlist {
                    row.model_allowlist = models.clone();
                }
                validate_provider_config(
                    &row.name,
                    wire_enum(&row.provider_type),
                    &row.base_url,
                    &row.model_allowlist,
                )?;
                if let Some(acl) = acl {
                    (row.user_acl, row.group_acl) = acl_value(&acl);
                }
                row.revision = next_revision(row.revision)?;
                row.updated_at = Utc::now();
                state.providers.insert(id, row.clone());
                row
            }
            ProviderWrite::Delete {
                id,
                expected_revision,
            } => {
                let mut row = state
                    .providers
                    .get(&id)
                    .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(expected_revision, row.revision)?;
                row.revision = next_revision(row.revision)?;
                row.deleted_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.providers.insert(id, row.clone());
                row
            }
        };
        Ok(provider_dto(&state, &row))
    }

    async fn get_provider(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<AiProvider>, StoreError> {
        let state = self.lock();
        Ok(state
            .providers
            .get(&provider_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .map(|row| provider_dto(&state, row)))
    }

    async fn list_providers(&self, organization_id: Uuid) -> Result<Vec<AiProvider>, StoreError> {
        let state = self.lock();
        let mut rows: Vec<ProviderRow> = state
            .providers
            .values()
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .cloned()
            .collect();
        rows.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(rows.iter().map(|row| provider_dto(&state, row)).collect())
    }

    async fn list_providers_batch(
        &self,
        organization_id: Uuid,
        after: Option<ProviderCursor>,
        limit: usize,
    ) -> Result<Vec<AiProvider>, StoreError> {
        validate_provider_batch_limit(limit)?;
        let state = self.lock();
        let mut rows: Vec<ProviderRow> = state
            .providers
            .values()
            .filter(|row| {
                row.organization_id == organization_id
                    && live(&row.deleted_at)
                    && after.is_none_or(|after| {
                        (row.created_at, row.id) > (after.created_at, after.id)
                    })
            })
            .cloned()
            .collect();
        rows.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        rows.truncate(limit);
        Ok(rows.iter().map(|row| provider_dto(&state, row)).collect())
    }

    async fn put_provider_credential(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Option<Uuid>,
        expected_revision: u64,
        input: EncryptedCredential,
    ) -> Result<CredentialRecord, StoreError> {
        validate_provider_credential_metadata(&input.kind, &input.label)?;
        if input.key_version <= 0 || input.ciphertext.is_empty() {
            return Err(StoreError::Invalid(
                "encrypted credential is required".to_owned(),
            ));
        }
        let mut state = self.lock();
        state
            .providers
            .get(&provider_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .ok_or(StoreError::NotFound)?;
        let row = match credential_id {
            None => {
                if expected_revision != 0 {
                    return Err(StoreError::Invalid(
                        "new credentials must use expected_revision zero".to_owned(),
                    ));
                }
                let now = Utc::now();
                let row = ProviderCredentialRow {
                    id: input.row_id.unwrap_or_else(Uuid::now_v7),
                    provider_id,
                    kind: input.kind,
                    label: input.label,
                    ciphertext: input.ciphertext,
                    key_version: input.key_version,
                    revision: 1,
                    rotated_at: None,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.provider_credentials.insert(row.id, row.clone());
                row
            }
            Some(id) => {
                if input.row_id.is_some_and(|row_id| row_id != id) {
                    return Err(StoreError::Invalid(
                        "encrypted credential row ID does not match rotation target".to_owned(),
                    ));
                }
                let mut row = state
                    .provider_credentials
                    .get(&id)
                    .filter(|row| row.provider_id == provider_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(expected_revision, row.revision)?;
                row.kind = input.kind;
                row.label = input.label;
                row.ciphertext = input.ciphertext;
                row.key_version = input.key_version;
                row.revision = next_revision(row.revision)?;
                row.rotated_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.provider_credentials.insert(id, row.clone());
                row
            }
        };
        Ok(row.to_record())
    }

    async fn put_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        expected_revision: u64,
        input: EncryptedCredential,
    ) -> Result<CredentialRecord, StoreError> {
        validate_provider_credential_metadata(&input.kind, &input.label)?;
        if input.key_version <= 0 || input.ciphertext.is_empty() {
            return Err(StoreError::Invalid(
                "encrypted credential is required".to_owned(),
            ));
        }
        let mut state = self.lock();
        state
            .providers
            .get(&provider_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .ok_or(StoreError::NotFound)?;
        ensure_membership(&state, user_id, organization_id)?;
        let existing = state
            .user_provider_credentials
            .values()
            .find(|row| {
                row.user_id == user_id && row.provider_id == provider_id && live(&row.deleted_at)
            })
            .cloned();
        let row = match existing {
            None => {
                if expected_revision != 0 {
                    return Err(StoreError::RevisionConflict {
                        expected: expected_revision,
                        actual: 0,
                    });
                }
                let now = Utc::now();
                let row = UserProviderCredentialRow {
                    id: input.row_id.unwrap_or_else(Uuid::now_v7),
                    user_id,
                    provider_id,
                    kind: input.kind,
                    label: input.label,
                    ciphertext: input.ciphertext,
                    key_version: input.key_version,
                    revision: 1,
                    rotated_at: None,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.user_provider_credentials.insert(row.id, row.clone());
                row
            }
            Some(mut row) => {
                if input.row_id.is_some_and(|row_id| row_id != row.id) {
                    return Err(StoreError::Invalid(
                        "encrypted credential row ID does not match rotation target".to_owned(),
                    ));
                }
                check_revision(expected_revision, row.revision)?;
                row.kind = input.kind;
                row.label = input.label;
                row.ciphertext = input.ciphertext;
                row.key_version = input.key_version;
                row.revision = next_revision(row.revision)?;
                row.rotated_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.user_provider_credentials.insert(row.id, row.clone());
                row
            }
        };
        Ok(row.to_record())
    }

    async fn list_user_provider_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<UserAiProviderCredentialSummary>, StoreError> {
        let state = self.lock();
        let mut rows: Vec<UserProviderCredentialRow> = state
            .user_provider_credentials
            .values()
            .filter(|row| {
                row.user_id == user_id
                    && live(&row.deleted_at)
                    && state
                        .providers
                        .get(&row.provider_id)
                        .is_some_and(|provider| live(&provider.deleted_at))
            })
            .cloned()
            .collect();
        rows.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(rows
            .iter()
            .map(UserProviderCredentialRow::to_summary)
            .collect())
    }

    async fn get_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        let state = self.lock();
        let row = state
            .user_provider_credentials
            .values()
            .find(|row| {
                row.user_id == user_id
                    && row.provider_id == provider_id
                    && live(&row.deleted_at)
                    && state
                        .providers
                        .get(&provider_id)
                        .is_some_and(|provider| provider.organization_id == organization_id)
            })
            .cloned();
        Ok(row.map(|row| row.to_record()))
    }

    async fn is_organization_member(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<bool, StoreError> {
        Ok(self
            .lock()
            .memberships
            .contains(&(user_id, organization_id)))
    }

    async fn provider_credential_for_runtime(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SealedCredential>, StoreError> {
        let state = self.lock();
        if !state.providers.get(&provider_id).is_some_and(|provider| {
            provider.organization_id == organization_id && live(&provider.deleted_at)
        }) {
            return Ok(None);
        }
        let mut rows: Vec<ProviderCredentialRow> = state
            .provider_credentials
            .values()
            .filter(|row| row.provider_id == provider_id && live(&row.deleted_at))
            .cloned()
            .collect();
        rows.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(rows
            .into_iter()
            .next()
            .map(ProviderCredentialRow::into_sealed))
    }

    async fn user_provider_credential_for_runtime(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SealedCredential>, StoreError> {
        let state = self.lock();
        if !state.providers.get(&provider_id).is_some_and(|provider| {
            provider.organization_id == organization_id && live(&provider.deleted_at)
        }) {
            return Ok(None);
        }
        let row = state
            .user_provider_credentials
            .values()
            .find(|row| {
                row.user_id == user_id && row.provider_id == provider_id && live(&row.deleted_at)
            })
            .cloned();
        Ok(row.map(UserProviderCredentialRow::into_sealed))
    }

    async fn write_mcp_server(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: McpServerWrite,
    ) -> Result<McpServer, StoreError> {
        let mut state = self.lock();
        let row = match write {
            McpServerWrite::Create(input) => {
                if input.organization_id != organization_id {
                    return Err(StoreError::Isolation);
                }
                ensure_org_owner(&state, organization_id, owner_id)?;
                if input.transport != libredev_types::coder_agents::McpTransport::StreamableHttp {
                    return Err(StoreError::Invalid("unsupported MCP transport".to_owned()));
                }
                if input.timeout_ms.is_some_and(|timeout| timeout <= 0) {
                    return Err(StoreError::Invalid(
                        "timeout_ms must be positive".to_owned(),
                    ));
                }
                ensure_mcp_name(&state, organization_id, &input.name, None)?;
                let now = Utc::now();
                let row = McpServerRow {
                    id: Uuid::now_v7(),
                    organization_id,
                    owner_id,
                    name: input.name,
                    url: input.url,
                    transport: "streamable_http".to_owned(),
                    enabled: input.enabled,
                    timeout_ms: input.timeout_ms.unwrap_or(30_000),
                    revision: 1,
                    user_acl: json!({}),
                    group_acl: json!({}),
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.mcp_servers.insert(row.id, row.clone());
                row
            }
            McpServerWrite::Update { id, patch, acl } => {
                let mut row = state
                    .mcp_servers
                    .get(&id)
                    .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(patch.expected_revision, row.revision)?;
                if let Some(name) = &patch.name {
                    row.name = name.clone();
                }
                ensure_mcp_name(&state, organization_id, &row.name, Some(id))?;
                if let Some(url) = &patch.url {
                    row.url = url.clone();
                }
                if let Some(enabled) = patch.enabled {
                    row.enabled = enabled;
                }
                if let Some(timeout) = patch.timeout_ms {
                    if timeout <= 0 {
                        return Err(StoreError::Invalid(
                            "timeout_ms must be positive".to_owned(),
                        ));
                    }
                    row.timeout_ms = timeout;
                }
                if let Some(acl) = acl {
                    (row.user_acl, row.group_acl) = acl_value(&acl);
                }
                row.revision = next_revision(row.revision)?;
                row.updated_at = Utc::now();
                state.mcp_servers.insert(id, row.clone());
                row
            }
            McpServerWrite::Delete {
                id,
                expected_revision,
            } => {
                let mut row = state
                    .mcp_servers
                    .get(&id)
                    .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(expected_revision, row.revision)?;
                row.revision = next_revision(row.revision)?;
                row.deleted_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.mcp_servers.insert(id, row.clone());
                row
            }
        };
        Ok(row.to_dto())
    }

    async fn get_mcp_server(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<McpServer>, StoreError> {
        Ok(self
            .lock()
            .mcp_servers
            .get(&server_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .map(McpServerRow::to_dto))
    }

    async fn put_mcp_credential(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Option<Uuid>,
        expected_revision: u64,
        input: McpCredentialInput,
    ) -> Result<CredentialRecord, StoreError> {
        let headers = super::security::normalize_mcp_headers(input.headers.as_str())?;
        let keyring = self.keyring()?;
        let row_id = credential_id.unwrap_or_else(Uuid::now_v7);
        let (key_version, ciphertext) = super::security::seal(
            keyring,
            "mcp_credentials",
            row_id,
            libredev_crypto::envelope::Purpose::CoderAgentMcpCredential,
            headers.as_bytes(),
        )?;
        let mut state = self.lock();
        state
            .mcp_servers
            .get(&server_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .ok_or(StoreError::NotFound)?;
        let row = match credential_id {
            None => {
                if expected_revision != 0 {
                    return Err(StoreError::Invalid(
                        "new credentials must use expected_revision zero".to_owned(),
                    ));
                }
                let now = Utc::now();
                let row = McpCredentialRow {
                    id: row_id,
                    server_id,
                    kind: "static_headers".to_owned(),
                    label: input.label,
                    ciphertext,
                    key_version,
                    revision: 1,
                    rotated_at: None,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.mcp_credentials.insert(row.id, row.clone());
                row
            }
            Some(id) => {
                let mut row = state
                    .mcp_credentials
                    .get(&id)
                    .filter(|row| row.server_id == server_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                if row.id != row_id {
                    return Err(StoreError::Invalid(
                        "credential row ID does not match rotation target".to_owned(),
                    ));
                }
                check_revision(expected_revision, row.revision)?;
                row.label = input.label;
                row.ciphertext = ciphertext;
                row.key_version = key_version;
                row.revision = next_revision(row.revision)?;
                row.rotated_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.mcp_credentials.insert(id, row.clone());
                row
            }
        };
        Ok(row.to_record())
    }

    async fn mcp_credential_for_runtime(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
    ) -> Result<Option<SealedMcpCredential>, StoreError> {
        let state = self.lock();
        state
            .mcp_servers
            .get(&server_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .ok_or(StoreError::NotFound)?;
        Ok(state
            .mcp_credentials
            .get(&credential_id)
            .filter(|row| row.server_id == server_id && live(&row.deleted_at))
            .cloned()
            .map(SealedMcpCredential::new))
    }

    async fn put_oauth_state(
        &self,
        input: NewOAuthState,
    ) -> Result<OAuthStateWriteResult, StoreError> {
        super::security::validate_redirect_uri(&input.redirect_uri)?;
        let keyring = self.keyring()?;
        let row_id = Uuid::now_v7();
        let raw_state = super::security::random_token()?;
        let pkce_verifier = super::security::random_token()?;
        let state_hash = super::security::hash_state(raw_state.as_str())?;
        let (pkce_key_version, pkce_ciphertext) = super::security::seal(
            keyring,
            "mcp_oauth_states",
            row_id,
            libredev_crypto::envelope::Purpose::CoderAgentPkceVerifier,
            pkce_verifier.as_str().as_bytes(),
        )?;
        let mut state = self.lock();
        ensure_server_membership(&state, input.user_id, input.server_id)?;
        if state.oauth_states.values().any(|row| {
            row.user_id == input.user_id
                && row.server_id == input.server_id
                && row.state_hash == state_hash
                && live(&row.deleted_at)
        }) {
            return Err(StoreError::Conflict(
                "OAuth state already exists".to_owned(),
            ));
        }
        let now = Utc::now();
        let row = OAuthStateRow {
            id: row_id,
            user_id: input.user_id,
            server_id: input.server_id,
            state_hash,
            pkce_verifier_ciphertext: pkce_ciphertext,
            pkce_key_version,
            redirect_uri: input.redirect_uri,
            expires_at: input.expires_at,
            consumed_at: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        state.oauth_states.insert(row.id, row.clone());
        Ok(OAuthStateWriteResult {
            record: row.to_record(),
            state: raw_state,
        })
    }

    async fn consume_oauth_state(
        &self,
        user_id: Uuid,
        server_id: Uuid,
        raw_state: &str,
    ) -> Result<Option<OAuthStateRecord>, StoreError> {
        let state_hash = super::security::hash_state(raw_state)?;
        let mut state = self.lock();
        ensure_server_membership(&state, user_id, server_id)?;
        let row = state
            .oauth_states
            .values()
            .find(|row| {
                row.user_id == user_id
                    && row.server_id == server_id
                    && row.state_hash == state_hash
                    && live(&row.deleted_at)
                    && row.consumed_at.is_none()
                    && row.expires_at > Utc::now()
            })
            .cloned();
        let Some(mut row) = row else {
            return Ok(None);
        };
        row.consumed_at = Some(Utc::now());
        row.updated_at = Utc::now();
        state.oauth_states.insert(row.id, row.clone());
        Ok(Some(row.to_record()))
    }

    async fn oauth_state_for_runtime(
        &self,
        user_id: Uuid,
        server_id: Uuid,
        raw_state: &str,
    ) -> Result<Option<SealedOAuthState>, StoreError> {
        let state_hash = super::security::hash_state(raw_state)?;
        let state = self.lock();
        ensure_server_membership(&state, user_id, server_id)?;
        Ok(state
            .oauth_states
            .values()
            .find(|row| {
                row.user_id == user_id
                    && row.server_id == server_id
                    && row.state_hash == state_hash
                    && live(&row.deleted_at)
                    && row.consumed_at.is_none()
                    && row.expires_at > Utc::now()
            })
            .cloned()
            .map(SealedOAuthState::new))
    }

    async fn put_oauth_token(&self, input: NewOAuthToken) -> Result<OAuthTokenRecord, StoreError> {
        super::security::validate_secret(input.access_token.as_str())?;
        if let Some(refresh) = input.refresh_token.as_ref() {
            super::security::validate_secret(refresh.as_str())?;
        }
        let keyring = self.keyring()?;
        let mut state = self.lock();
        ensure_server_membership(&state, input.user_id, input.server_id)?;
        let key = (input.user_id, input.server_id);
        let existing = state
            .oauth_tokens
            .get(&key)
            .filter(|row| live(&row.deleted_at))
            .cloned();
        let row_id = existing
            .as_ref()
            .map(|row| row.id)
            .unwrap_or_else(Uuid::now_v7);
        let (access_key_version, access_ciphertext) = super::security::seal(
            keyring,
            "mcp_oauth_tokens",
            row_id,
            libredev_crypto::envelope::Purpose::CoderAgentOAuthAccessToken,
            input.access_token.as_str().as_bytes(),
        )?;
        let (refresh_key_version, refresh_ciphertext) = match input.refresh_token {
            Some(refresh) => {
                let (version, ciphertext) = super::security::seal(
                    keyring,
                    "mcp_oauth_tokens",
                    row_id,
                    libredev_crypto::envelope::Purpose::CoderAgentOAuthRefreshToken,
                    refresh.as_str().as_bytes(),
                )?;
                (Some(version), Some(ciphertext))
            }
            None => (None, None),
        };
        let row = if let Some(mut row) = existing {
            row.access_token_ciphertext = access_ciphertext;
            row.access_key_version = access_key_version;
            row.refresh_token_ciphertext = refresh_ciphertext;
            row.refresh_key_version = refresh_key_version;
            row.expires_at = input.expires_at;
            row.updated_at = Utc::now();
            row.deleted_at = None;
            row
        } else {
            let now = Utc::now();
            OAuthTokenRow {
                id: row_id,
                user_id: input.user_id,
                server_id: input.server_id,
                access_token_ciphertext: access_ciphertext,
                access_key_version,
                refresh_token_ciphertext: refresh_ciphertext,
                refresh_key_version,
                expires_at: input.expires_at,
                created_at: now,
                updated_at: now,
                deleted_at: None,
            }
        };
        state.oauth_tokens.insert(key, row.clone());
        Ok(row.to_record())
    }

    async fn get_oauth_token(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<OAuthTokenRecord>, StoreError> {
        Ok(self
            .lock()
            .oauth_tokens
            .get(&(user_id, server_id))
            .filter(|row| live(&row.deleted_at))
            .map(OAuthTokenRow::to_record))
    }

    async fn oauth_token_for_runtime(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<SealedOAuthToken>, StoreError> {
        let state = self.lock();
        ensure_server_membership(&state, user_id, server_id)?;
        Ok(state
            .oauth_tokens
            .get(&(user_id, server_id))
            .filter(|row| live(&row.deleted_at))
            .cloned()
            .map(SealedOAuthToken::new))
    }

    async fn delete_oauth_token(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<OAuthTokenRecord>, StoreError> {
        let mut state = self.lock();
        let key = (user_id, server_id);
        let Some(mut row) = state.oauth_tokens.get(&key).cloned() else {
            return Ok(None);
        };
        if !live(&row.deleted_at) {
            return Ok(None);
        }
        row.deleted_at = Some(Utc::now());
        row.updated_at = Utc::now();
        state.oauth_tokens.insert(key, row.clone());
        Ok(Some(row.to_record()))
    }

    async fn write_user_skill(
        &self,
        user_id: Uuid,
        write: UserSkillWrite,
    ) -> Result<UserSkill, StoreError> {
        let mut state = self.lock();
        let row = match write {
            UserSkillWrite::Create(input) => {
                validate_skill_text(&input.name, &input.description, &input.content)?;
                ensure_user_skill_name(&state, user_id, &input.name, None)?;
                let now = Utc::now();
                let row = UserSkillRow {
                    id: Uuid::now_v7(),
                    user_id,
                    name: input.name,
                    description: input.description,
                    content: input.content,
                    revision: 1,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.user_skills.insert(row.id, row.clone());
                row
            }
            UserSkillWrite::Update { id, patch } => {
                let mut row = state
                    .user_skills
                    .get(&id)
                    .filter(|row| row.user_id == user_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(patch.expected_revision, row.revision)?;
                if let Some(name) = &patch.name {
                    row.name = name.clone();
                }
                ensure_user_skill_name(&state, user_id, &row.name, Some(id))?;
                if let Some(description) = &patch.description {
                    row.description = description.clone();
                }
                if let Some(content) = &patch.content {
                    row.content = content.clone();
                }
                validate_skill_text(&row.name, &row.description, &row.content)?;
                row.revision = next_revision(row.revision)?;
                row.updated_at = Utc::now();
                state.user_skills.insert(id, row.clone());
                row
            }
            UserSkillWrite::Delete {
                id,
                expected_revision,
            } => {
                let mut row = state
                    .user_skills
                    .get(&id)
                    .filter(|row| row.user_id == user_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(expected_revision, row.revision)?;
                row.revision = next_revision(row.revision)?;
                row.deleted_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.user_skills.insert(id, row.clone());
                row
            }
        };
        Ok(row.to_dto())
    }

    async fn write_organization_skill(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: OrganizationSkillWrite,
    ) -> Result<OrganizationSkill, StoreError> {
        let mut state = self.lock();
        let row = match write {
            OrganizationSkillWrite::Create(input) => {
                if input.organization_id != organization_id {
                    return Err(StoreError::Isolation);
                }
                ensure_org_owner(&state, organization_id, owner_id)?;
                validate_skill_text(&input.name, &input.description, &input.content)?;
                ensure_organization_skill_name(&state, organization_id, &input.name, None)?;
                let now = Utc::now();
                let row = OrganizationSkillRow {
                    id: Uuid::now_v7(),
                    organization_id,
                    owner_id,
                    name: input.name,
                    description: input.description,
                    content: input.content,
                    revision: 1,
                    user_acl: json!({}),
                    group_acl: json!({}),
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                };
                state.organization_skills.insert(row.id, row.clone());
                row
            }
            OrganizationSkillWrite::Update { id, patch, acl } => {
                let mut row = state
                    .organization_skills
                    .get(&id)
                    .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(patch.expected_revision, row.revision)?;
                if let Some(name) = &patch.name {
                    row.name = name.clone();
                }
                ensure_organization_skill_name(&state, organization_id, &row.name, Some(id))?;
                if let Some(description) = &patch.description {
                    row.description = description.clone();
                }
                if let Some(content) = &patch.content {
                    row.content = content.clone();
                }
                validate_skill_text(&row.name, &row.description, &row.content)?;
                if let Some(acl) = acl {
                    (row.user_acl, row.group_acl) = acl_value(&acl);
                }
                row.revision = next_revision(row.revision)?;
                row.updated_at = Utc::now();
                state.organization_skills.insert(id, row.clone());
                row
            }
            OrganizationSkillWrite::Delete {
                id,
                expected_revision,
            } => {
                let mut row = state
                    .organization_skills
                    .get(&id)
                    .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
                    .cloned()
                    .ok_or(StoreError::NotFound)?;
                check_revision(expected_revision, row.revision)?;
                row.revision = next_revision(row.revision)?;
                row.deleted_at = Some(Utc::now());
                row.updated_at = Utc::now();
                state.organization_skills.insert(id, row.clone());
                row
            }
        };
        Ok(row.to_dto())
    }

    async fn upsert_skill_settings(
        &self,
        organization_id: Uuid,
        input: &UpdateSkillSettings,
    ) -> Result<SkillSettings, StoreError> {
        validate_instructions(&input.default_instructions)?;
        let mut state = self.lock();
        if !state.organizations.contains(&organization_id) {
            return Err(StoreError::NotFound);
        }
        ensure_organization_skill_ids(&state, organization_id, &input.enabled_skill_ids)?;
        let existing = state.skill_settings.get(&organization_id).cloned();
        let row = match existing {
            Some(mut row) if live(&row.deleted_at) => {
                check_revision(input.expected_revision, row.revision)?;
                row.enabled_skill_ids = input.enabled_skill_ids.clone();
                row.default_instructions = input.default_instructions.clone();
                row.revision = next_revision(row.revision)?;
                row.updated_at = Utc::now();
                row
            }
            _ => {
                if input.expected_revision != 0 {
                    return Err(StoreError::RevisionConflict {
                        expected: input.expected_revision,
                        actual: 0,
                    });
                }
                let now = Utc::now();
                SkillSettingsRow {
                    organization_id,
                    enabled_skill_ids: input.enabled_skill_ids.clone(),
                    default_instructions: input.default_instructions.clone(),
                    revision: 1,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                }
            }
        };
        state.skill_settings.insert(organization_id, row.clone());
        Ok(row.to_dto())
    }

    async fn upsert_user_skill_preference(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        input: &UpdateSkillPreference,
    ) -> Result<SkillPreference, StoreError> {
        validate_instructions(&input.instructions)?;
        let mut state = self.lock();
        if !state.organizations.contains(&organization_id) {
            return Err(StoreError::NotFound);
        }
        ensure_membership(&state, user_id, organization_id)?;
        ensure_preference_skill_ids(&state, user_id, organization_id, &input.enabled_skill_ids)?;
        let key = (user_id, organization_id);
        let existing = state.skill_preferences.get(&key).cloned();
        let row = match existing {
            Some(mut row) if live(&row.deleted_at) => {
                check_revision(input.expected_revision, row.revision)?;
                row.enabled_skill_ids = input.enabled_skill_ids.clone();
                row.instructions = input.instructions.clone();
                row.revision = next_revision(row.revision)?;
                row.updated_at = Utc::now();
                row
            }
            _ => {
                if input.expected_revision != 0 {
                    return Err(StoreError::RevisionConflict {
                        expected: input.expected_revision,
                        actual: 0,
                    });
                }
                let now = Utc::now();
                SkillPreferenceRow {
                    user_id,
                    organization_id,
                    enabled_skill_ids: input.enabled_skill_ids.clone(),
                    instructions: input.instructions.clone(),
                    revision: 1,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                }
            }
        };
        state.skill_preferences.insert(key, row.clone());
        Ok(row.to_dto())
    }

    async fn delete_provider_credential(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError> {
        let mut state = self.lock();
        state
            .providers
            .get(&provider_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .ok_or(StoreError::NotFound)?;
        let mut row = state
            .provider_credentials
            .get(&credential_id)
            .filter(|row| row.provider_id == provider_id && live(&row.deleted_at))
            .cloned()
            .ok_or(StoreError::NotFound)?;
        check_revision(expected_revision, row.revision)?;
        row.revision = next_revision(row.revision)?;
        row.deleted_at = Some(Utc::now());
        row.updated_at = Utc::now();
        state
            .provider_credentials
            .insert(credential_id, row.clone());
        Ok(row.to_record())
    }

    async fn delete_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError> {
        let mut state = self.lock();
        let provider = state
            .providers
            .get(&provider_id)
            .ok_or(StoreError::NotFound)?;
        if provider.organization_id != organization_id {
            return Err(StoreError::Isolation);
        }
        let mut row = state
            .user_provider_credentials
            .values()
            .find(|row| {
                row.user_id == user_id && row.provider_id == provider_id && live(&row.deleted_at)
            })
            .cloned()
            .ok_or(StoreError::NotFound)?;
        check_revision(expected_revision, row.revision)?;
        row.revision = next_revision(row.revision)?;
        row.deleted_at = Some(Utc::now());
        row.updated_at = Utc::now();
        state.user_provider_credentials.insert(row.id, row.clone());
        Ok(row.to_record())
    }

    async fn delete_mcp_credential(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError> {
        let mut state = self.lock();
        state
            .mcp_servers
            .get(&server_id)
            .filter(|row| row.organization_id == organization_id && live(&row.deleted_at))
            .ok_or(StoreError::NotFound)?;
        let mut row = state
            .mcp_credentials
            .get(&credential_id)
            .filter(|row| row.server_id == server_id && live(&row.deleted_at))
            .cloned()
            .ok_or(StoreError::NotFound)?;
        check_revision(expected_revision, row.revision)?;
        row.revision = next_revision(row.revision)?;
        row.deleted_at = Some(Utc::now());
        row.updated_at = Utc::now();
        state.mcp_credentials.insert(credential_id, row.clone());
        Ok(row.to_record())
    }
}
