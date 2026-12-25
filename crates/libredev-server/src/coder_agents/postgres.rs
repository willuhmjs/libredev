//! Postgres implementation of [`CoderAgentStore`].
//!
//! All SQL is runtime SQL with bound parameters. No compile-time query macros
//! or schema-generated artifacts are used.

use async_trait::async_trait;
use chrono::Utc;
use libredev_types::coder_agents::{
    AiProvider, AttachmentUploadReceipt, Chat, ChatAclView, ChatAttachment, ChatEventFrame,
    ChatEventKind, ChatMessage, ChatRun, ChatRunStatus, CreateChat, CreateChatMessage, McpServer,
    OrganizationSkill, SkillPreference, SkillSettings, UpdateChat, UpdateChatMessage,
    UpdateSkillPreference, UpdateSkillSettings, UserAiProviderCredentialSummary, UserSkill,
};
use serde_json::{Value, json};
use sha2::Digest;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::security::{
    McpCredentialInput, OAuthStateWriteResult, SealedAttachment, SealedLease, SealedMcpCredential,
    SealedOAuthState, SealedOAuthToken,
};
#[allow(clippy::wildcard_imports)]
use super::store::*;

/// Postgres-backed store.
#[derive(Clone)]
pub struct SqlCoderAgentStore {
    pool: PgPool,
    keyring: Option<std::sync::Arc<libredev_crypto::envelope::Keyring>>,
}

impl SqlCoderAgentStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            keyring: None,
        }
    }

    /// Construct a store with a shared durable keyring for secure producers.
    #[must_use]
    pub fn new_shared(
        pool: PgPool,
        keyring: Option<std::sync::Arc<libredev_crypto::envelope::Keyring>>,
    ) -> Self {
        Self { pool, keyring }
    }

    /// Construct a store with an owned durable keyring.
    #[must_use]
    pub fn with_keyring(pool: PgPool, keyring: libredev_crypto::envelope::Keyring) -> Self {
        Self::new_shared(pool, Some(std::sync::Arc::new(keyring)))
    }

    fn keyring(&self) -> Result<&std::sync::Arc<libredev_crypto::envelope::Keyring>, StoreError> {
        super::security::require_keyring(&self.keyring)
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    async fn provider_dto(&self, row: &ProviderRow) -> Result<AiProvider, StoreError> {
        let mut dto = row.to_dto();
        dto.credentials = sqlx::query_as::<_, ProviderCredentialRow>(
            "SELECT * FROM ai_provider_credentials \
             WHERE provider_id = $1 AND deleted_at IS NULL ORDER BY created_at",
        )
        .bind(row.id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?
        .iter()
        .map(ProviderCredentialRow::to_summary)
        .collect();
        Ok(dto)
    }
}

impl std::fmt::Debug for SqlCoderAgentStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SqlCoderAgentStore")
    }
}

/// Run a closure in one transaction, committing only on success. The macro is
/// local to this backend; every early error rolls back before returning.
macro_rules! in_tx {
    ($self:ident, $tx:ident, $body:block) => {{
        let mut $tx = $self.pool.begin().await.map_err(StoreError::from)?;
        let result: Result<_, StoreError> = async $body.await;
        match result {
            Ok(value) => {
                $tx.commit().await.map_err(StoreError::from)?;
                Ok(value)
            }
            Err(error) => {
                let _ = $tx.rollback().await;
                Err(error)
            }
        }
    }};
}

async fn lock_chat(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    chat_id: Uuid,
) -> Result<ChatRow, StoreError> {
    sqlx::query_as::<_, ChatRow>(
        "SELECT * FROM coder_chats \
         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(chat_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(StoreError::from)?
    .ok_or(StoreError::NotFound)
}

async fn next_message_number(
    tx: &mut Transaction<'_, Postgres>,
    chat_id: Uuid,
) -> Result<i64, StoreError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(MAX(message_number), 0) + 1 \
         FROM coder_chat_messages WHERE chat_id = $1",
    )
    .bind(chat_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)
}

async fn next_event_number(
    tx: &mut Transaction<'_, Postgres>,
    chat_id: Uuid,
) -> Result<i64, StoreError> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(MAX(event_number), 0) + 1 \
         FROM coder_chat_events WHERE chat_id = $1",
    )
    .bind(chat_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)
}

async fn insert_event_tx(
    tx: &mut Transaction<'_, Postgres>,
    chat_id: Uuid,
    message_id: Option<Uuid>,
    run_id: Option<Uuid>,
    kind: ChatEventKind,
    payload: Value,
) -> Result<EventRow, StoreError> {
    let event_number = next_event_number(tx, chat_id).await?;
    let payload = super::security::sanitize_event_payload(kind, &payload)?;
    let kind = event_kind(kind)?;
    sqlx::query_as::<_, EventRow>(
        "INSERT INTO coder_chat_events \
         (chat_id, event_number, message_id, run_id, kind, payload) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
    )
    .bind(chat_id)
    .bind(event_number)
    .bind(message_id)
    .bind(run_id)
    .bind(kind)
    .bind(payload)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)
}

async fn ensure_org_owner_tx(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    owner_id: Uuid,
) -> Result<(), StoreError> {
    let organization = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM organizations WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(StoreError::from)?
    .ok_or(StoreError::NotFound)?;
    let _ = organization;
    ensure_membership_tx(tx, owner_id, organization_id).await
}

async fn ensure_provider_tx(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    provider_id: Uuid,
) -> Result<ProviderRow, StoreError> {
    sqlx::query_as::<_, ProviderRow>(
        "SELECT * FROM ai_providers \
         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(provider_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(StoreError::from)?
    .ok_or(StoreError::Isolation)
}

async fn ensure_workspace_tx(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    workspace_id: Uuid,
) -> Result<(), StoreError> {
    let workspace = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM workspaces \
         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(StoreError::from)?;
    if workspace.is_some() {
        Ok(())
    } else {
        Err(StoreError::Isolation)
    }
}

async fn ensure_membership_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    organization_id: Uuid,
) -> Result<(), StoreError> {
    let member = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM organization_members \
         WHERE user_id = $1 AND organization_id = $2",
    )
    .bind(user_id)
    .bind(organization_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)?;
    if member == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}

async fn ensure_server_membership_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    server_id: Uuid,
) -> Result<(), StoreError> {
    let organization_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT organization_id FROM mcp_servers WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(server_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(StoreError::from)?
    .ok_or(StoreError::NotFound)?;
    ensure_membership_tx(tx, user_id, organization_id).await
}

async fn ensure_message_references_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    organization_id: Uuid,
    chat_id: Uuid,
    input: &CreateChatMessage,
) -> Result<(), StoreError> {
    if !input.attachment_ids.is_empty() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM coder_attachments \
             WHERE chat_id = $1 AND organization_id = $2 AND deleted_at IS NULL \
               AND id = ANY($3::uuid[])",
        )
        .bind(chat_id)
        .bind(organization_id)
        .bind(&input.attachment_ids)
        .fetch_one(&mut **tx)
        .await
        .map_err(StoreError::from)?;
        if count != len_i64(input.attachment_ids.len()) {
            return Err(StoreError::Isolation);
        }
    }
    if !input.skill_ids.is_empty() {
        let organization_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM organization_skills \
             WHERE organization_id = $1 AND deleted_at IS NULL AND id = ANY($2::uuid[])",
        )
        .bind(organization_id)
        .bind(&input.skill_ids)
        .fetch_one(&mut **tx)
        .await
        .map_err(StoreError::from)?;
        let personal_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM user_skills \
             WHERE user_id = $3 AND deleted_at IS NULL AND id = ANY($2::uuid[])",
        )
        .bind(&input.skill_ids)
        .bind(actor_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(StoreError::from)?;
        if organization_count + personal_count != len_i64(input.skill_ids.len()) {
            return Err(StoreError::Isolation);
        }
    }
    Ok(())
}

async fn ensure_organization_skill_ids_tx(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    skill_ids: &[Uuid],
) -> Result<(), StoreError> {
    if skill_ids.is_empty() {
        return Ok(());
    }
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM organization_skills \
         WHERE organization_id = $1 AND deleted_at IS NULL AND id = ANY($2::uuid[])",
    )
    .bind(organization_id)
    .bind(skill_ids)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)?;
    if count == len_i64(skill_ids.len()) {
        Ok(())
    } else {
        Err(StoreError::Isolation)
    }
}

async fn ensure_preference_skill_ids_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    organization_id: Uuid,
    skill_ids: &[Uuid],
) -> Result<(), StoreError> {
    if skill_ids.is_empty() {
        return Ok(());
    }
    let organization_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM organization_skills \
         WHERE organization_id = $1 AND deleted_at IS NULL AND id = ANY($2::uuid[])",
    )
    .bind(organization_id)
    .bind(skill_ids)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)?;
    let personal_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM user_skills \
         WHERE user_id = $1 AND deleted_at IS NULL AND id = ANY($2::uuid[])",
    )
    .bind(user_id)
    .bind(skill_ids)
    .fetch_one(&mut **tx)
    .await
    .map_err(StoreError::from)?;
    if organization_count + personal_count == len_i64(skill_ids.len()) {
        Ok(())
    } else {
        Err(StoreError::Isolation)
    }
}

#[async_trait]
impl CoderAgentStore for SqlCoderAgentStore {
    async fn create_chat(&self, owner_id: Uuid, input: &CreateChat) -> Result<Chat, StoreError> {
        validate_chat_create(input)?;
        let row = in_tx!(self, tx, {
            ensure_org_owner_tx(&mut tx, input.organization_id, owner_id).await?;
            let provider =
                ensure_provider_tx(&mut tx, input.organization_id, input.provider_id).await?;
            validate_model_selection(provider.enabled, &provider.model_allowlist, &input.model_id)?;
            if let Some(workspace_id) = input.workspace_id {
                ensure_workspace_tx(&mut tx, input.organization_id, workspace_id).await?;
            }
            sqlx::query_as::<_, ChatRow>(
                "INSERT INTO coder_chats \
                 (organization_id, owner_id, workspace_id, title, provider_id, model_id) \
                 VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
            )
            .bind(input.organization_id)
            .bind(owner_id)
            .bind(input.workspace_id)
            .bind(&input.title)
            .bind(input.provider_id)
            .bind(&input.model_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
        Ok(row.to_dto())
    }

    async fn get_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Option<Chat>, StoreError> {
        let row = sqlx::query_as::<_, ChatRow>(
            "SELECT * FROM coder_chats \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(chat_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_dto()))
    }

    async fn list_chats_batch(
        &self,
        organization_id: Uuid,
        workspace_id: Option<Uuid>,
        after: Option<ChatCursor>,
        limit: usize,
    ) -> Result<Vec<Chat>, StoreError> {
        validate_chat_batch_limit(limit)?;
        let rows = match (workspace_id, after) {
            (None, None) => {
                sqlx::query_as::<_, ChatRow>(
                    "SELECT * FROM coder_chats \
                     WHERE organization_id = $1 AND deleted_at IS NULL \
                     ORDER BY created_at, id LIMIT $2",
                )
                .bind(organization_id)
                .bind(len_i64(limit))
                .fetch_all(&self.pool)
                .await
                .map_err(StoreError::from)?
            }
            (None, Some(after)) => {
                sqlx::query_as::<_, ChatRow>(
                    "SELECT * FROM coder_chats \
                     WHERE organization_id = $1 AND deleted_at IS NULL \
                       AND (created_at, id) > ($2::timestamptz, $3::uuid) \
                     ORDER BY created_at, id LIMIT $4",
                )
                .bind(organization_id)
                .bind(after.created_at)
                .bind(after.id)
                .bind(len_i64(limit))
                .fetch_all(&self.pool)
                .await
                .map_err(StoreError::from)?
            }
            (Some(workspace_id), None) => {
                sqlx::query_as::<_, ChatRow>(
                    "SELECT * FROM coder_chats \
                     WHERE organization_id = $1 AND workspace_id = $2 AND deleted_at IS NULL \
                     ORDER BY created_at, id LIMIT $3",
                )
                .bind(organization_id)
                .bind(workspace_id)
                .bind(len_i64(limit))
                .fetch_all(&self.pool)
                .await
                .map_err(StoreError::from)?
            }
            (Some(workspace_id), Some(after)) => {
                sqlx::query_as::<_, ChatRow>(
                    "SELECT * FROM coder_chats \
                     WHERE organization_id = $1 AND workspace_id = $2 AND deleted_at IS NULL \
                       AND (created_at, id) > ($3::timestamptz, $4::uuid) \
                     ORDER BY created_at, id LIMIT $5",
                )
                .bind(organization_id)
                .bind(workspace_id)
                .bind(after.created_at)
                .bind(after.id)
                .bind(len_i64(limit))
                .fetch_all(&self.pool)
                .await
                .map_err(StoreError::from)?
            }
        };
        Ok(rows.iter().map(ChatRow::to_dto).collect())
    }

    async fn get_chat_acl(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Option<ChatAclView>, StoreError> {
        let row = sqlx::query_as::<_, ChatRow>(
            "SELECT * FROM coder_chats \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(chat_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_acl_dto()))
    }

    async fn update_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        patch: &UpdateChat,
    ) -> Result<Chat, StoreError> {
        validate_chat_update(patch)?;
        db_revision(patch.expected_revision)?;
        let row = in_tx!(self, tx, {
            let mut row = lock_chat(&mut tx, organization_id, chat_id).await?;
            check_revision(patch.expected_revision, row.revision)?;
            if patch.provider_id.is_some() || patch.model_id.is_some() {
                let provider_id = patch.provider_id.unwrap_or(row.provider_id);
                let model_id = patch.model_id.as_deref().unwrap_or(&row.model_id);
                let provider = ensure_provider_tx(&mut tx, organization_id, provider_id).await?;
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
            sqlx::query_as::<_, ChatRow>(
                "UPDATE coder_chats SET title = $2, status = $3, provider_id = $4, \
                 model_id = $5, revision = $6, updated_at = $7 \
                 WHERE id = $1 AND organization_id = $8 AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(&row.title)
            .bind(&row.status)
            .bind(row.provider_id)
            .bind(&row.model_id)
            .bind(row.revision)
            .bind(row.updated_at)
            .bind(organization_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
        Ok(row.to_dto())
    }

    async fn delete_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        expected_revision: u64,
    ) -> Result<Chat, StoreError> {
        db_revision(expected_revision)?;
        let row = in_tx!(self, tx, {
            let mut row = lock_chat(&mut tx, organization_id, chat_id).await?;
            check_revision(expected_revision, row.revision)?;
            row.revision = next_revision(row.revision)?;
            row.deleted_at = Some(Utc::now());
            row.updated_at = Utc::now();
            sqlx::query_as::<_, ChatRow>(
                "UPDATE coder_chats SET revision = $2, deleted_at = $3, updated_at = $4 \
                 WHERE id = $1 AND organization_id = $5 AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(row.revision)
            .bind(row.deleted_at)
            .bind(row.updated_at)
            .bind(organization_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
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
        let row = in_tx!(self, tx, {
            let mut row = lock_chat(&mut tx, organization_id, chat_id).await?;
            check_revision(input.expected_revision, row.revision)?;
            let (user_acl, group_acl) = acl_value(&input.acl);
            row.user_acl = user_acl;
            row.group_acl = group_acl;
            row.revision = next_revision(row.revision)?;
            row.updated_at = Utc::now();
            sqlx::query_as::<_, ChatRow>(
                "UPDATE coder_chats SET user_acl = $2, group_acl = $3, revision = $4, \
                 updated_at = $5 WHERE id = $1 AND organization_id = $6 \
                 AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(&row.user_acl)
            .bind(&row.group_acl)
            .bind(row.revision)
            .bind(row.updated_at)
            .bind(organization_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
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
        let (message, event) = in_tx!(self, tx, {
            let _chat = lock_chat(&mut tx, organization_id, chat_id).await?;
            ensure_membership_tx(&mut tx, actor_id, organization_id).await?;
            ensure_message_references_tx(&mut tx, actor_id, organization_id, chat_id, input)
                .await?;
            let message_number = next_message_number(&mut tx, chat_id).await?;
            let message = sqlx::query_as::<_, MessageRow>(
                "INSERT INTO coder_chat_messages \
                 (chat_id, message_number, role, content, attachment_ids, skill_ids) \
                 VALUES ($1, $2, 'user', $3, $4, $5) RETURNING *",
            )
            .bind(chat_id)
            .bind(message_number)
            .bind(&input.content)
            .bind(&input.attachment_ids)
            .bind(&input.skill_ids)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            let event = insert_event_tx(
                &mut tx,
                chat_id,
                Some(message.id),
                None,
                ChatEventKind::Message,
                json!({"message_id": message.id, "message_number": message.message_number}),
            )
            .await?;
            Ok((message, event))
        })?;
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
        let (message, event) = in_tx!(self, tx, {
            let _chat = lock_chat(&mut tx, organization_id, chat_id).await?;
            ensure_membership_tx(&mut tx, actor_id, organization_id).await?;
            let mut message = sqlx::query_as::<_, MessageRow>(
                "SELECT * FROM coder_chat_messages \
                 WHERE id = $1 AND chat_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(message_id)
            .bind(chat_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            if message.role != "user" {
                return Err(StoreError::Conflict(
                    "only user messages can be edited".to_owned(),
                ));
            }
            check_revision(patch.expected_revision, message.revision)?;
            let active = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM coder_chat_runs \
                 WHERE chat_id = $1 AND deleted_at IS NULL \
                   AND status IN ('queued', 'running')",
            )
            .bind(chat_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            if active > 0 {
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
            ensure_message_references_tx(&mut tx, actor_id, organization_id, chat_id, &references)
                .await?;
            message.content = references.content;
            message.attachment_ids = references.attachment_ids;
            message.skill_ids = references.skill_ids;
            message.revision = next_revision(message.revision)?;
            message.updated_at = Utc::now();
            let updated = sqlx::query_as::<_, MessageRow>(
                "UPDATE coder_chat_messages SET content = $2, attachment_ids = $3, \
                 skill_ids = $4, revision = $5, updated_at = $6 \
                 WHERE id = $1 AND chat_id = $7 AND deleted_at IS NULL RETURNING *",
            )
            .bind(message.id)
            .bind(&message.content)
            .bind(&message.attachment_ids)
            .bind(&message.skill_ids)
            .bind(message.revision)
            .bind(message.updated_at)
            .bind(chat_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            let event = insert_event_tx(
                &mut tx,
                chat_id,
                Some(updated.id),
                updated.run_id,
                ChatEventKind::Message,
                json!({"message_id": updated.id, "message_number": updated.message_number,
                       "revision": updated.revision}),
            )
            .await?;
            Ok((updated, event))
        })?;
        Ok((message.to_dto(), event.to_dto()?))
    }

    async fn list_messages(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Vec<ChatMessage>, StoreError> {
        let chat = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM coder_chats \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(chat_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if chat == 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query_as::<_, MessageRow>(
            "SELECT * FROM coder_chat_messages \
             WHERE chat_id = $1 AND deleted_at IS NULL ORDER BY message_number",
        )
        .bind(chat_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?;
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
        let chat = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM coder_chats \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(chat_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if chat == 0 {
            return Err(StoreError::NotFound);
        }
        let rows = if let Some(after) = after {
            sqlx::query_as::<_, MessageRow>(
                "SELECT * FROM coder_chat_messages \
                 WHERE chat_id = $1 AND deleted_at IS NULL AND message_number > $2 \
                 ORDER BY message_number LIMIT $3",
            )
            .bind(chat_id)
            .bind(db_revision(after)?)
            .bind(len_i64(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::from)?
        } else {
            sqlx::query_as::<_, MessageRow>(
                "SELECT * FROM coder_chat_messages \
                 WHERE chat_id = $1 AND deleted_at IS NULL \
                 ORDER BY message_number LIMIT $2",
            )
            .bind(chat_id)
            .bind(len_i64(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::from)?
        };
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
        let (run, event) = in_tx!(self, tx, {
            let _chat = lock_chat(&mut tx, organization_id, chat_id).await?;
            let message = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM coder_chat_messages \
                 WHERE id = $1 AND chat_id = $2 AND deleted_at IS NULL",
            )
            .bind(input.message_id)
            .bind(chat_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            if message == 0 {
                return Err(StoreError::NotFound);
            }
            ensure_provider_tx(&mut tx, organization_id, input.provider_id).await?;
            let active = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM coder_chat_runs \
                 WHERE chat_id = $1 AND deleted_at IS NULL \
                   AND status IN ('queued', 'running')",
            )
            .bind(chat_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            if active > 0 {
                return Err(StoreError::ActiveRun);
            }
            let run = sqlx::query_as::<_, RunRow>(
                "INSERT INTO coder_chat_runs \
                 (id, chat_id, message_id, status, provider_id, model_id, idempotency_key, \
                  attempts, lease_owner, lease_token_ciphertext, lease_key_version, \
                  lease_expires_at, started_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING *",
            )
            .bind(run_id)
            .bind(chat_id)
            .bind(input.message_id)
            .bind(status)
            .bind(input.provider_id)
            .bind(&input.model_id)
            .bind(&input.idempotency_key)
            .bind(input.attempts)
            .bind(&input.lease_owner)
            .bind(&lease_ciphertext)
            .bind(lease_key_version)
            .bind(input.lease_expires_at)
            .bind((status == "running").then(Utc::now))
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            let event = insert_event_tx(
                &mut tx,
                chat_id,
                Some(input.message_id),
                Some(run.id),
                ChatEventKind::Status,
                json!({"run_id": run.id, "status": run.status}),
            )
            .await?;
            Ok((run, event))
        })?;
        Ok((run.to_dto()?, event.to_dto()?))
    }

    async fn get_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<Option<ChatRun>, StoreError> {
        let row = sqlx::query_as::<_, RunRow>(
            "SELECT r.* FROM coder_chat_runs r \
             JOIN coder_chats c ON c.id = r.chat_id \
             WHERE r.id = $1 AND r.chat_id = $2 AND c.organization_id = $3 \
               AND r.deleted_at IS NULL AND c.deleted_at IS NULL",
        )
        .bind(run_id)
        .bind(chat_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_dto()).transpose()?)
    }

    async fn lease_for_runtime(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<Option<SealedLease>, StoreError> {
        let row = sqlx::query_as::<_, RunRow>(
            "SELECT r.* FROM coder_chat_runs r \
             JOIN coder_chats c ON c.id = r.chat_id \
             WHERE r.id = $1 AND r.chat_id = $2 AND c.organization_id = $3 \
               AND r.deleted_at IS NULL AND c.deleted_at IS NULL",
        )
        .bind(run_id)
        .bind(chat_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        row.map(SealedLease::new).transpose()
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
        let row = in_tx!(self, tx, {
            let _chat = lock_chat(&mut tx, organization_id, chat_id).await?;
            let mut row = sqlx::query_as::<_, RunRow>(
                "SELECT * FROM coder_chat_runs \
                 WHERE id = $1 AND chat_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(run_id)
            .bind(chat_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            row.status = status.to_owned();
            row.error_code = error_code;
            row.completed_at = Some(Utc::now());
            row.lease_owner = None;
            row.lease_token_ciphertext = None;
            row.lease_key_version = None;
            row.lease_expires_at = None;
            row.updated_at = Utc::now();
            let updated = sqlx::query_as::<_, RunRow>(
                "UPDATE coder_chat_runs SET status = $2, error_code = $3, \
                 completed_at = $4, lease_owner = NULL, lease_token_ciphertext = NULL, \
                 lease_key_version = NULL, lease_expires_at = NULL, updated_at = $5 \
                 WHERE id = $1 AND chat_id = $6 AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(&row.status)
            .bind(&row.error_code)
            .bind(row.completed_at)
            .bind(row.updated_at)
            .bind(chat_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            insert_event_tx(
                &mut tx,
                chat_id,
                Some(row.message_id),
                Some(row.id),
                ChatEventKind::Status,
                json!({"run_id": row.id, "status": row.status}),
            )
            .await?;
            Ok(updated)
        })?;
        Ok(row.to_dto()?)
    }

    async fn append_event(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewChatEvent,
    ) -> Result<ChatEventFrame, StoreError> {
        let row = in_tx!(self, tx, {
            let _chat = lock_chat(&mut tx, organization_id, chat_id).await?;
            if let Some(message_id) = input.message_id {
                let count = sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM coder_chat_messages \
                     WHERE id = $1 AND chat_id = $2 AND deleted_at IS NULL",
                )
                .bind(message_id)
                .bind(chat_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(StoreError::from)?;
                if count == 0 {
                    return Err(StoreError::NotFound);
                }
            }
            if let Some(run_id) = input.run_id {
                let count = sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM coder_chat_runs \
                     WHERE id = $1 AND chat_id = $2 AND deleted_at IS NULL",
                )
                .bind(run_id)
                .bind(chat_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(StoreError::from)?;
                if count == 0 {
                    return Err(StoreError::NotFound);
                }
            }
            insert_event_tx(
                &mut tx,
                chat_id,
                input.message_id,
                input.run_id,
                input.kind,
                input.payload,
            )
            .await
        })?;
        Ok(row.to_dto()?)
    }

    async fn list_events(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        after: Option<i64>,
    ) -> Result<Vec<ChatEventFrame>, StoreError> {
        let chat = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM coder_chats \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(chat_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if chat == 0 {
            return Ok(Vec::new());
        }
        let rows = if let Some(after) = after {
            sqlx::query_as::<_, EventRow>(
                "SELECT * FROM coder_chat_events \
                 WHERE chat_id = $1 AND deleted_at IS NULL AND event_number > $2 \
                 ORDER BY event_number",
            )
            .bind(chat_id)
            .bind(after)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::from)?
        } else {
            sqlx::query_as::<_, EventRow>(
                "SELECT * FROM coder_chat_events \
                 WHERE chat_id = $1 AND deleted_at IS NULL ORDER BY event_number",
            )
            .bind(chat_id)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::from)?
        };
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
        let (row, duplicate) = in_tx!(self, tx, {
            let _chat = lock_chat(&mut tx, organization_id, chat_id).await?;
            ensure_membership_tx(&mut tx, actor_id, organization_id).await?;
            let existing = sqlx::query_as::<_, AttachmentRow>(
                "SELECT * FROM coder_attachments \
                 WHERE chat_id = $1 AND owner_id = $2 AND sha256 = $3 \
                   AND deleted_at IS NULL LIMIT 1",
            )
            .bind(chat_id)
            .bind(actor_id)
            .bind(&sha256)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            if let Some(row) = existing {
                return Ok((row, true));
            }
            let row = sqlx::query_as::<_, AttachmentRow>(
                "INSERT INTO coder_attachments \
                 (id, chat_id, organization_id, owner_id, filename, media_type, sha256, \
                  size_bytes, ciphertext, key_version) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING *",
            )
            .bind(attachment_id)
            .bind(chat_id)
            .bind(organization_id)
            .bind(actor_id)
            .bind(&input.filename)
            .bind(&input.media_type)
            .bind(&sha256)
            .bind(size_bytes)
            .bind(&ciphertext)
            .bind(key_version)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            Ok((row, false))
        })?;
        Ok(AttachmentUploadReceipt {
            schema_version: 1,
            attachment: row.to_dto(),
            duplicate,
        })
    }

    async fn get_attachment(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<ChatAttachment>, StoreError> {
        let row = sqlx::query_as::<_, AttachmentRow>(
            "SELECT a.* FROM coder_attachments a \
             JOIN coder_chats c ON c.id = a.chat_id \
             WHERE a.id = $1 AND a.chat_id = $2 AND a.organization_id = $3 \
               AND c.organization_id = $3 AND a.deleted_at IS NULL AND c.deleted_at IS NULL",
        )
        .bind(attachment_id)
        .bind(chat_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_dto()))
    }

    async fn attachment_for_runtime(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<SealedAttachment>, StoreError> {
        let row = sqlx::query_as::<_, AttachmentRow>(
            "SELECT a.* FROM coder_attachments a \
             JOIN coder_chats c ON c.id = a.chat_id \
             WHERE a.id = $1 AND a.chat_id = $2 AND a.organization_id = $3 \
               AND c.organization_id = $3 AND a.deleted_at IS NULL AND c.deleted_at IS NULL",
        )
        .bind(attachment_id)
        .bind(chat_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(SealedAttachment::new))
    }

    async fn write_provider(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: ProviderWrite,
    ) -> Result<AiProvider, StoreError> {
        let row = in_tx!(self, tx, {
            match write {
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
                    ensure_org_owner_tx(&mut tx, organization_id, owner_id).await?;
                    sqlx::query_as::<_, ProviderRow>(
                        "INSERT INTO ai_providers \
                         (organization_id, owner_id, name, provider_type, base_url, enabled, \
                          model_allowlist) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *",
                    )
                    .bind(organization_id)
                    .bind(owner_id)
                    .bind(&input.name)
                    .bind(match input.provider_type {
                        libredev_types::coder_agents::AiProviderType::OpenaiCompatible => {
                            "openai_compatible"
                        }
                        libredev_types::coder_agents::AiProviderType::Anthropic => "anthropic",
                        libredev_types::coder_agents::AiProviderType::Unknown => {
                            return Err(StoreError::Invalid("unknown provider type".to_owned()));
                        }
                    })
                    .bind(&input.base_url)
                    .bind(input.enabled)
                    .bind(&input.model_allowlist)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                ProviderWrite::Update { id, patch, acl } => {
                    let mut row = sqlx::query_as::<_, ProviderRow>(
                        "SELECT * FROM ai_providers \
                         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(organization_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(patch.expected_revision, row.revision)?;
                    if let Some(name) = &patch.name {
                        row.name = name.clone();
                    }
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
                    sqlx::query_as::<_, ProviderRow>(
                        "UPDATE ai_providers SET name = $2, base_url = $3, enabled = $4, \
                         model_allowlist = $5, user_acl = $6, group_acl = $7, revision = $8, \
                         updated_at = $9 WHERE id = $1 AND organization_id = $10 \
                         AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(&row.name)
                    .bind(&row.base_url)
                    .bind(row.enabled)
                    .bind(&row.model_allowlist)
                    .bind(&row.user_acl)
                    .bind(&row.group_acl)
                    .bind(row.revision)
                    .bind(row.updated_at)
                    .bind(organization_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                ProviderWrite::Delete {
                    id,
                    expected_revision,
                } => {
                    let mut row = sqlx::query_as::<_, ProviderRow>(
                        "SELECT * FROM ai_providers \
                         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(organization_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(expected_revision, row.revision)?;
                    row.revision = next_revision(row.revision)?;
                    row.deleted_at = Some(Utc::now());
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, ProviderRow>(
                        "UPDATE ai_providers SET revision = $2, deleted_at = $3, updated_at = $4 \
                         WHERE id = $1 AND organization_id = $5 AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(row.revision)
                    .bind(row.deleted_at)
                    .bind(row.updated_at)
                    .bind(organization_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        self.provider_dto(&row).await
    }

    async fn get_provider(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<AiProvider>, StoreError> {
        let row = sqlx::query_as::<_, ProviderRow>(
            "SELECT * FROM ai_providers \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(provider_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if let Some(row) = row {
            self.provider_dto(&row).await.map(Some)
        } else {
            Ok(None)
        }
    }

    async fn list_providers(&self, organization_id: Uuid) -> Result<Vec<AiProvider>, StoreError> {
        let rows = sqlx::query_as::<_, ProviderRow>(
            "SELECT * FROM ai_providers \
             WHERE organization_id = $1 AND deleted_at IS NULL ORDER BY created_at, id",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?;
        let mut providers = Vec::with_capacity(rows.len());
        for row in rows {
            providers.push(self.provider_dto(&row).await?);
        }
        Ok(providers)
    }

    async fn list_providers_batch(
        &self,
        organization_id: Uuid,
        after: Option<ProviderCursor>,
        limit: usize,
    ) -> Result<Vec<AiProvider>, StoreError> {
        validate_provider_batch_limit(limit)?;
        let rows = if let Some(after) = after {
            sqlx::query_as::<_, ProviderRow>(
                "SELECT * FROM ai_providers \
                 WHERE organization_id = $1 AND deleted_at IS NULL \
                   AND (created_at, id) > ($2::timestamptz, $3::uuid) \
                 ORDER BY created_at, id LIMIT $4",
            )
            .bind(organization_id)
            .bind(after.created_at)
            .bind(after.id)
            .bind(len_i64(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::from)?
        } else {
            sqlx::query_as::<_, ProviderRow>(
                "SELECT * FROM ai_providers \
                 WHERE organization_id = $1 AND deleted_at IS NULL \
                 ORDER BY created_at, id LIMIT $2",
            )
            .bind(organization_id)
            .bind(len_i64(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::from)?
        };
        let mut providers = Vec::with_capacity(rows.len());
        for row in rows {
            providers.push(self.provider_dto(&row).await?);
        }
        Ok(providers)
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
        let row = in_tx!(self, tx, {
            let _provider = sqlx::query_as::<_, ProviderRow>(
                "SELECT * FROM ai_providers \
                 WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(provider_id)
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            match credential_id {
                None => {
                    if expected_revision != 0 {
                        return Err(StoreError::Invalid(
                            "new credentials must use expected_revision zero".to_owned(),
                        ));
                    }
                    let row_id = input.row_id.unwrap_or_else(Uuid::now_v7);
                    sqlx::query_as::<_, ProviderCredentialRow>(
                        "INSERT INTO ai_provider_credentials \
                         (id, provider_id, kind, label, ciphertext, key_version) \
                         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
                    )
                    .bind(row_id)
                    .bind(provider_id)
                    .bind(&input.kind)
                    .bind(&input.label)
                    .bind(&input.ciphertext)
                    .bind(input.key_version)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                Some(id) => {
                    if input.row_id.is_some_and(|row_id| row_id != id) {
                        return Err(StoreError::Invalid(
                            "encrypted credential row ID does not match rotation target".to_owned(),
                        ));
                    }
                    let mut row = sqlx::query_as::<_, ProviderCredentialRow>(
                        "SELECT * FROM ai_provider_credentials \
                         WHERE id = $1 AND provider_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(provider_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(expected_revision, row.revision)?;
                    row.kind = input.kind;
                    row.label = input.label;
                    row.ciphertext = input.ciphertext;
                    row.key_version = input.key_version;
                    row.revision = next_revision(row.revision)?;
                    row.rotated_at = Some(Utc::now());
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, ProviderCredentialRow>(
                        "UPDATE ai_provider_credentials SET kind = $2, label = $3, \
                         ciphertext = $4, key_version = $5, revision = $6, rotated_at = $7, \
                         updated_at = $8 WHERE id = $1 AND provider_id = $9 \
                         AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(&row.kind)
                    .bind(&row.label)
                    .bind(&row.ciphertext)
                    .bind(row.key_version)
                    .bind(row.revision)
                    .bind(row.rotated_at)
                    .bind(row.updated_at)
                    .bind(provider_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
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
        let row = in_tx!(self, tx, {
            let _provider = sqlx::query_as::<_, ProviderRow>(
                "SELECT * FROM ai_providers \
                 WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(provider_id)
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            ensure_membership_tx(&mut tx, user_id, organization_id).await?;
            let existing = sqlx::query_as::<_, UserProviderCredentialRow>(
                "SELECT * FROM user_ai_provider_credentials \
                 WHERE user_id = $1 AND provider_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(user_id)
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            match existing {
                None => {
                    if expected_revision != 0 {
                        return Err(StoreError::RevisionConflict {
                            expected: expected_revision,
                            actual: 0,
                        });
                    }
                    let row_id = input.row_id.unwrap_or_else(Uuid::now_v7);
                    sqlx::query_as::<_, UserProviderCredentialRow>(
                        "INSERT INTO user_ai_provider_credentials \
                         (id, user_id, provider_id, kind, label, ciphertext, key_version) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *",
                    )
                    .bind(row_id)
                    .bind(user_id)
                    .bind(provider_id)
                    .bind(&input.kind)
                    .bind(&input.label)
                    .bind(&input.ciphertext)
                    .bind(input.key_version)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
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
                    sqlx::query_as::<_, UserProviderCredentialRow>(
                        "UPDATE user_ai_provider_credentials SET kind = $3, label = $4, \
                         ciphertext = $5, key_version = $6, revision = $7, rotated_at = $8, \
                         updated_at = $9 WHERE user_id = $1 AND provider_id = $2 \
                         AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(user_id)
                    .bind(provider_id)
                    .bind(&row.kind)
                    .bind(&row.label)
                    .bind(&row.ciphertext)
                    .bind(row.key_version)
                    .bind(row.revision)
                    .bind(row.rotated_at)
                    .bind(row.updated_at)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_record())
    }

    async fn list_user_provider_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<UserAiProviderCredentialSummary>, StoreError> {
        let rows = sqlx::query_as::<_, UserProviderCredentialRow>(
            "SELECT u.* FROM user_ai_provider_credentials u \
             JOIN ai_providers p ON p.id = u.provider_id AND p.deleted_at IS NULL \
             WHERE u.user_id = $1 AND u.deleted_at IS NULL ORDER BY u.created_at, u.id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::from)?;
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
        let row = sqlx::query_as::<_, UserProviderCredentialRow>(
            "SELECT u.* FROM user_ai_provider_credentials u \
             JOIN ai_providers p ON p.id = u.provider_id \
             WHERE u.user_id = $1 AND u.provider_id = $2 \
               AND p.organization_id = $3 AND u.deleted_at IS NULL",
        )
        .bind(user_id)
        .bind(provider_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_record()))
    }

    async fn is_organization_member(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<bool, StoreError> {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM organization_members \
             WHERE user_id = $1 AND organization_id = $2)",
        )
        .bind(user_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::from)
    }

    async fn provider_credential_for_runtime(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SealedCredential>, StoreError> {
        let row = sqlx::query_as::<_, ProviderCredentialRow>(
            "SELECT c.* FROM ai_provider_credentials c \
             JOIN ai_providers p ON p.id = c.provider_id \
             WHERE c.provider_id = $2 AND p.organization_id = $1 \
               AND c.deleted_at IS NULL AND p.deleted_at IS NULL \
             ORDER BY c.created_at, c.id LIMIT 1",
        )
        .bind(organization_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(ProviderCredentialRow::into_sealed))
    }

    async fn user_provider_credential_for_runtime(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SealedCredential>, StoreError> {
        let row = sqlx::query_as::<_, UserProviderCredentialRow>(
            "SELECT u.* FROM user_ai_provider_credentials u \
             JOIN ai_providers p ON p.id = u.provider_id \
             WHERE u.user_id = $1 AND u.provider_id = $3 \
               AND p.organization_id = $2 AND u.deleted_at IS NULL AND p.deleted_at IS NULL",
        )
        .bind(user_id)
        .bind(organization_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(UserProviderCredentialRow::into_sealed))
    }

    async fn write_mcp_server(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: McpServerWrite,
    ) -> Result<McpServer, StoreError> {
        let row = in_tx!(self, tx, {
            match write {
                McpServerWrite::Create(input) => {
                    if input.organization_id != organization_id {
                        return Err(StoreError::Isolation);
                    }
                    ensure_org_owner_tx(&mut tx, organization_id, owner_id).await?;
                    if input.transport != libredev_types::coder_agents::McpTransport::StreamableHttp
                    {
                        return Err(StoreError::Invalid("unsupported MCP transport".to_owned()));
                    }
                    if input.timeout_ms.is_some_and(|timeout| timeout <= 0) {
                        return Err(StoreError::Invalid(
                            "timeout_ms must be positive".to_owned(),
                        ));
                    }
                    sqlx::query_as::<_, McpServerRow>(
                        "INSERT INTO mcp_servers \
                         (organization_id, owner_id, name, url, transport, enabled, timeout_ms) \
                         VALUES ($1, $2, $3, $4, 'streamable_http', $5, $6) RETURNING *",
                    )
                    .bind(organization_id)
                    .bind(owner_id)
                    .bind(&input.name)
                    .bind(&input.url)
                    .bind(input.enabled)
                    .bind(input.timeout_ms.unwrap_or(30_000))
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                McpServerWrite::Update { id, patch, acl } => {
                    let mut row = sqlx::query_as::<_, McpServerRow>(
                        "SELECT * FROM mcp_servers \
                         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(organization_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(patch.expected_revision, row.revision)?;
                    if let Some(name) = &patch.name {
                        row.name = name.clone();
                    }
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
                    sqlx::query_as::<_, McpServerRow>(
                        "UPDATE mcp_servers SET name = $2, url = $3, enabled = $4, \
                         timeout_ms = $5, user_acl = $6, group_acl = $7, revision = $8, \
                         updated_at = $9 WHERE id = $1 AND organization_id = $10 \
                         AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(&row.name)
                    .bind(&row.url)
                    .bind(row.enabled)
                    .bind(row.timeout_ms)
                    .bind(&row.user_acl)
                    .bind(&row.group_acl)
                    .bind(row.revision)
                    .bind(row.updated_at)
                    .bind(organization_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                McpServerWrite::Delete {
                    id,
                    expected_revision,
                } => {
                    let mut row = sqlx::query_as::<_, McpServerRow>(
                        "SELECT * FROM mcp_servers \
                         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(organization_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(expected_revision, row.revision)?;
                    row.revision = next_revision(row.revision)?;
                    row.deleted_at = Some(Utc::now());
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, McpServerRow>(
                        "UPDATE mcp_servers SET revision = $2, deleted_at = $3, updated_at = $4 \
                         WHERE id = $1 AND organization_id = $5 AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(row.revision)
                    .bind(row.deleted_at)
                    .bind(row.updated_at)
                    .bind(organization_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_dto())
    }

    async fn get_mcp_server(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<McpServer>, StoreError> {
        let row = sqlx::query_as::<_, McpServerRow>(
            "SELECT * FROM mcp_servers \
             WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL",
        )
        .bind(server_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_dto()))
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
        let row = in_tx!(self, tx, {
            let _server = sqlx::query_as::<_, McpServerRow>(
                "SELECT * FROM mcp_servers \
                 WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(server_id)
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            match credential_id {
                None => {
                    if expected_revision != 0 {
                        return Err(StoreError::Invalid(
                            "new credentials must use expected_revision zero".to_owned(),
                        ));
                    }
                    sqlx::query_as::<_, McpCredentialRow>(
                        "INSERT INTO mcp_credentials \
                         (id, server_id, kind, label, ciphertext, key_version) \
                         VALUES ($1, $2, 'static_headers', $3, $4, $5) RETURNING *",
                    )
                    .bind(row_id)
                    .bind(server_id)
                    .bind(&input.label)
                    .bind(&ciphertext)
                    .bind(key_version)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                Some(id) => {
                    let mut row = sqlx::query_as::<_, McpCredentialRow>(
                        "SELECT * FROM mcp_credentials \
                         WHERE id = $1 AND server_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(server_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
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
                    sqlx::query_as::<_, McpCredentialRow>(
                        "UPDATE mcp_credentials SET label = $2, ciphertext = $3, \
                         key_version = $4, revision = $5, rotated_at = $6, updated_at = $7 \
                         WHERE id = $1 AND server_id = $8 AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(&row.label)
                    .bind(&row.ciphertext)
                    .bind(row.key_version)
                    .bind(row.revision)
                    .bind(row.rotated_at)
                    .bind(row.updated_at)
                    .bind(server_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_record())
    }

    async fn mcp_credential_for_runtime(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
    ) -> Result<Option<SealedMcpCredential>, StoreError> {
        let row = sqlx::query_as::<_, McpCredentialRow>(
            "SELECT c.* FROM mcp_credentials c \
             JOIN mcp_servers s ON s.id = c.server_id \
             WHERE c.id = $1 AND c.server_id = $2 AND s.organization_id = $3 \
               AND c.deleted_at IS NULL AND s.deleted_at IS NULL",
        )
        .bind(credential_id)
        .bind(server_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(SealedMcpCredential::new))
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
        let row = in_tx!(self, tx, {
            ensure_server_membership_tx(&mut tx, input.user_id, input.server_id).await?;
            sqlx::query_as::<_, OAuthStateRow>(
                "INSERT INTO mcp_oauth_states \
                 (id, user_id, server_id, state_hash, pkce_verifier_ciphertext, \
                  pkce_key_version, redirect_uri, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *",
            )
            .bind(row_id)
            .bind(input.user_id)
            .bind(input.server_id)
            .bind(&state_hash)
            .bind(&pkce_ciphertext)
            .bind(pkce_key_version)
            .bind(&input.redirect_uri)
            .bind(input.expires_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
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
        let row = in_tx!(self, tx, {
            ensure_server_membership_tx(&mut tx, user_id, server_id).await?;
            let mut row = sqlx::query_as::<_, OAuthStateRow>(
                "SELECT * FROM mcp_oauth_states \
                 WHERE user_id = $1 AND server_id = $2 AND state_hash = $3 \
                   AND deleted_at IS NULL AND consumed_at IS NULL AND expires_at > now() \
                   FOR UPDATE",
            )
            .bind(user_id)
            .bind(server_id)
            .bind(&state_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            let Some(mut row) = row.take() else {
                return Ok(None);
            };
            row.consumed_at = Some(Utc::now());
            row.updated_at = Utc::now();
            sqlx::query_as::<_, OAuthStateRow>(
                "UPDATE mcp_oauth_states SET consumed_at = $4, updated_at = $5 \
                 WHERE id = $1 AND user_id = $2 AND server_id = $3 \
                   AND consumed_at IS NULL AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(user_id)
            .bind(server_id)
            .bind(row.consumed_at)
            .bind(row.updated_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
            .map(Some)
        })?;
        Ok(row.map(|row| row.to_record()))
    }

    async fn oauth_state_for_runtime(
        &self,
        user_id: Uuid,
        server_id: Uuid,
        raw_state: &str,
    ) -> Result<Option<SealedOAuthState>, StoreError> {
        let state_hash = super::security::hash_state(raw_state)?;
        let row = sqlx::query_as::<_, OAuthStateRow>(
            "SELECT s.* FROM mcp_oauth_states s \
             JOIN mcp_servers m ON m.id = s.server_id \
             WHERE s.user_id = $1 AND s.server_id = $2 AND s.state_hash = $3 \
               AND s.deleted_at IS NULL AND s.consumed_at IS NULL AND s.expires_at > now() \
               AND m.deleted_at IS NULL",
        )
        .bind(user_id)
        .bind(server_id)
        .bind(&state_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if row.is_some() {
            let member = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(\
                 SELECT 1 FROM organization_members om \
                 JOIN mcp_servers ms ON ms.organization_id = om.organization_id \
                 WHERE om.user_id = $1 AND ms.id = $2)",
            )
            .bind(user_id)
            .bind(server_id)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::from)?;
            if !member {
                return Err(StoreError::NotFound);
            }
        }
        Ok(row.map(SealedOAuthState::new))
    }

    async fn put_oauth_token(&self, input: NewOAuthToken) -> Result<OAuthTokenRecord, StoreError> {
        super::security::validate_secret(input.access_token.as_str())?;
        if let Some(refresh) = input.refresh_token.as_ref() {
            super::security::validate_secret(refresh.as_str())?;
        }
        let keyring = self.keyring()?;
        let row = in_tx!(self, tx, {
            ensure_server_membership_tx(&mut tx, input.user_id, input.server_id).await?;
            let existing = sqlx::query_as::<_, OAuthTokenRow>(
                "SELECT * FROM mcp_oauth_tokens \
                 WHERE user_id = $1 AND server_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(input.user_id)
            .bind(input.server_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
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
            if let Some(mut row) = existing {
                row.access_token_ciphertext = access_ciphertext;
                row.access_key_version = access_key_version;
                row.refresh_token_ciphertext = refresh_ciphertext;
                row.refresh_key_version = refresh_key_version;
                row.expires_at = input.expires_at;
                row.updated_at = Utc::now();
                sqlx::query_as::<_, OAuthTokenRow>(
                    "UPDATE mcp_oauth_tokens SET access_token_ciphertext = $3, \
                     access_key_version = $4, refresh_token_ciphertext = $5, \
                     refresh_key_version = $6, expires_at = $7, updated_at = $8 \
                     WHERE user_id = $1 AND server_id = $2 AND deleted_at IS NULL RETURNING *",
                )
                .bind(input.user_id)
                .bind(input.server_id)
                .bind(&row.access_token_ciphertext)
                .bind(row.access_key_version)
                .bind(&row.refresh_token_ciphertext)
                .bind(row.refresh_key_version)
                .bind(row.expires_at)
                .bind(row.updated_at)
                .fetch_one(&mut *tx)
                .await
                .map_err(StoreError::from)
            } else {
                sqlx::query_as::<_, OAuthTokenRow>(
                    "INSERT INTO mcp_oauth_tokens \
                     (id, user_id, server_id, access_token_ciphertext, access_key_version, \
                      refresh_token_ciphertext, refresh_key_version, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING *",
                )
                .bind(row_id)
                .bind(input.user_id)
                .bind(input.server_id)
                .bind(&access_ciphertext)
                .bind(access_key_version)
                .bind(&refresh_ciphertext)
                .bind(refresh_key_version)
                .bind(input.expires_at)
                .fetch_one(&mut *tx)
                .await
                .map_err(StoreError::from)
            }
        })?;
        Ok(row.to_record())
    }

    async fn get_oauth_token(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<OAuthTokenRecord>, StoreError> {
        let row = sqlx::query_as::<_, OAuthTokenRow>(
            "SELECT * FROM mcp_oauth_tokens \
             WHERE user_id = $1 AND server_id = $2 AND deleted_at IS NULL",
        )
        .bind(user_id)
        .bind(server_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        Ok(row.map(|row| row.to_record()))
    }

    async fn oauth_token_for_runtime(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<SealedOAuthToken>, StoreError> {
        let row = sqlx::query_as::<_, OAuthTokenRow>(
            "SELECT * FROM mcp_oauth_tokens \
             WHERE user_id = $1 AND server_id = $2 AND deleted_at IS NULL",
        )
        .bind(user_id)
        .bind(server_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::from)?;
        if row.is_some() {
            let member = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(\
                 SELECT 1 FROM organization_members om \
                 JOIN mcp_servers ms ON ms.organization_id = om.organization_id \
                 WHERE om.user_id = $1 AND ms.id = $2)",
            )
            .bind(user_id)
            .bind(server_id)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::from)?;
            if !member {
                return Err(StoreError::NotFound);
            }
        }
        Ok(row.map(SealedOAuthToken::new))
    }

    async fn delete_oauth_token(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<OAuthTokenRecord>, StoreError> {
        let row = in_tx!(self, tx, {
            let mut row = sqlx::query_as::<_, OAuthTokenRow>(
                "SELECT * FROM mcp_oauth_tokens \
                 WHERE user_id = $1 AND server_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(user_id)
            .bind(server_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            let Some(mut row) = row.take() else {
                return Ok(None);
            };
            row.deleted_at = Some(Utc::now());
            row.updated_at = Utc::now();
            sqlx::query_as::<_, OAuthTokenRow>(
                "UPDATE mcp_oauth_tokens SET deleted_at = $3, updated_at = $4 \
                 WHERE user_id = $1 AND server_id = $2 AND deleted_at IS NULL RETURNING *",
            )
            .bind(user_id)
            .bind(server_id)
            .bind(row.deleted_at)
            .bind(row.updated_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
            .map(Some)
        })?;
        Ok(row.map(|row| row.to_record()))
    }

    async fn write_user_skill(
        &self,
        user_id: Uuid,
        write: UserSkillWrite,
    ) -> Result<UserSkill, StoreError> {
        let row = in_tx!(self, tx, {
            match write {
                UserSkillWrite::Create(input) => {
                    validate_skill_text(&input.name, &input.description, &input.content)?;
                    sqlx::query_as::<_, UserSkillRow>(
                        "INSERT INTO user_skills (user_id, name, description, content) \
                         VALUES ($1, $2, $3, $4) RETURNING *",
                    )
                    .bind(user_id)
                    .bind(&input.name)
                    .bind(&input.description)
                    .bind(&input.content)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                UserSkillWrite::Update { id, patch } => {
                    let mut row = sqlx::query_as::<_, UserSkillRow>(
                        "SELECT * FROM user_skills \
                         WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(user_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(patch.expected_revision, row.revision)?;
                    if let Some(name) = &patch.name {
                        row.name = name.clone();
                    }
                    if let Some(description) = &patch.description {
                        row.description = description.clone();
                    }
                    if let Some(content) = &patch.content {
                        row.content = content.clone();
                    }
                    validate_skill_text(&row.name, &row.description, &row.content)?;
                    row.revision = next_revision(row.revision)?;
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, UserSkillRow>(
                        "UPDATE user_skills SET name = $2, description = $3, content = $4, \
                         revision = $5, updated_at = $6 WHERE id = $1 AND user_id = $7 \
                         AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(&row.name)
                    .bind(&row.description)
                    .bind(&row.content)
                    .bind(row.revision)
                    .bind(row.updated_at)
                    .bind(user_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                UserSkillWrite::Delete {
                    id,
                    expected_revision,
                } => {
                    let mut row = sqlx::query_as::<_, UserSkillRow>(
                        "SELECT * FROM user_skills \
                         WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(user_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(expected_revision, row.revision)?;
                    row.revision = next_revision(row.revision)?;
                    row.deleted_at = Some(Utc::now());
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, UserSkillRow>(
                        "UPDATE user_skills SET revision = $2, deleted_at = $3, updated_at = $4 \
                         WHERE id = $1 AND user_id = $5 AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(row.revision)
                    .bind(row.deleted_at)
                    .bind(row.updated_at)
                    .bind(user_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_dto())
    }

    async fn write_organization_skill(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: OrganizationSkillWrite,
    ) -> Result<OrganizationSkill, StoreError> {
        let row = in_tx!(self, tx, {
            match write {
                OrganizationSkillWrite::Create(input) => {
                    if input.organization_id != organization_id {
                        return Err(StoreError::Isolation);
                    }
                    ensure_org_owner_tx(&mut tx, organization_id, owner_id).await?;
                    validate_skill_text(&input.name, &input.description, &input.content)?;
                    sqlx::query_as::<_, OrganizationSkillRow>(
                        "INSERT INTO organization_skills \
                         (organization_id, owner_id, name, description, content) \
                         VALUES ($1, $2, $3, $4, $5) RETURNING *",
                    )
                    .bind(organization_id)
                    .bind(owner_id)
                    .bind(&input.name)
                    .bind(&input.description)
                    .bind(&input.content)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                OrganizationSkillWrite::Update { id, patch, acl } => {
                    let mut row = sqlx::query_as::<_, OrganizationSkillRow>(
                        "SELECT * FROM organization_skills \
                         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(organization_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(patch.expected_revision, row.revision)?;
                    if let Some(name) = &patch.name {
                        row.name = name.clone();
                    }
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
                    sqlx::query_as::<_, OrganizationSkillRow>(
                        "UPDATE organization_skills SET name = $2, description = $3, content = $4, \
                         user_acl = $5, group_acl = $6, revision = $7, updated_at = $8 \
                         WHERE id = $1 AND organization_id = $9 AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(&row.name)
                    .bind(&row.description)
                    .bind(&row.content)
                    .bind(&row.user_acl)
                    .bind(&row.group_acl)
                    .bind(row.revision)
                    .bind(row.updated_at)
                    .bind(organization_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                OrganizationSkillWrite::Delete {
                    id,
                    expected_revision,
                } => {
                    let mut row = sqlx::query_as::<_, OrganizationSkillRow>(
                        "SELECT * FROM organization_skills \
                         WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
                    )
                    .bind(id)
                    .bind(organization_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::from)?
                    .ok_or(StoreError::NotFound)?;
                    check_revision(expected_revision, row.revision)?;
                    row.revision = next_revision(row.revision)?;
                    row.deleted_at = Some(Utc::now());
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, OrganizationSkillRow>(
                        "UPDATE organization_skills SET revision = $2, deleted_at = $3, \
                         updated_at = $4 WHERE id = $1 AND organization_id = $5 \
                         AND deleted_at IS NULL RETURNING *",
                    )
                    .bind(row.id)
                    .bind(row.revision)
                    .bind(row.deleted_at)
                    .bind(row.updated_at)
                    .bind(organization_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_dto())
    }

    async fn upsert_skill_settings(
        &self,
        organization_id: Uuid,
        input: &UpdateSkillSettings,
    ) -> Result<SkillSettings, StoreError> {
        validate_instructions(&input.default_instructions)?;
        let row = in_tx!(self, tx, {
            let organization = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM organizations WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            let _ = organization;
            ensure_organization_skill_ids_tx(&mut tx, organization_id, &input.enabled_skill_ids)
                .await?;
            let existing = sqlx::query_as::<_, SkillSettingsRow>(
                "SELECT * FROM organization_skill_settings \
                 WHERE organization_id = $1 FOR UPDATE",
            )
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            match existing {
                Some(mut row) if row.deleted_at.is_none() => {
                    check_revision(input.expected_revision, row.revision)?;
                    row.enabled_skill_ids = input.enabled_skill_ids.clone();
                    row.default_instructions = input.default_instructions.clone();
                    row.revision = next_revision(row.revision)?;
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, SkillSettingsRow>(
                        "UPDATE organization_skill_settings SET enabled_skill_ids = $2, \
                         default_instructions = $3, revision = $4, updated_at = $5 \
                         WHERE organization_id = $1 RETURNING *",
                    )
                    .bind(organization_id)
                    .bind(&row.enabled_skill_ids)
                    .bind(&row.default_instructions)
                    .bind(row.revision)
                    .bind(row.updated_at)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                _ => {
                    if input.expected_revision != 0 {
                        return Err(StoreError::RevisionConflict {
                            expected: input.expected_revision,
                            actual: 0,
                        });
                    }
                    sqlx::query_as::<_, SkillSettingsRow>(
                        "INSERT INTO organization_skill_settings \
                         (organization_id, enabled_skill_ids, default_instructions) \
                         VALUES ($1, $2, $3) \
                         ON CONFLICT (organization_id) DO UPDATE SET \
                           enabled_skill_ids = EXCLUDED.enabled_skill_ids, \
                           default_instructions = EXCLUDED.default_instructions, \
                           revision = 1, updated_at = now(), deleted_at = NULL \
                         RETURNING *",
                    )
                    .bind(organization_id)
                    .bind(&input.enabled_skill_ids)
                    .bind(&input.default_instructions)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_dto())
    }

    async fn upsert_user_skill_preference(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        input: &UpdateSkillPreference,
    ) -> Result<SkillPreference, StoreError> {
        validate_instructions(&input.instructions)?;
        let row = in_tx!(self, tx, {
            let _organization = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM organizations WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            ensure_membership_tx(&mut tx, user_id, organization_id).await?;
            ensure_preference_skill_ids_tx(
                &mut tx,
                user_id,
                organization_id,
                &input.enabled_skill_ids,
            )
            .await?;
            let existing = sqlx::query_as::<_, SkillPreferenceRow>(
                "SELECT * FROM user_skill_preferences \
                 WHERE user_id = $1 AND organization_id = $2 FOR UPDATE",
            )
            .bind(user_id)
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?;
            match existing {
                Some(mut row) if row.deleted_at.is_none() => {
                    check_revision(input.expected_revision, row.revision)?;
                    row.enabled_skill_ids = input.enabled_skill_ids.clone();
                    row.instructions = input.instructions.clone();
                    row.revision = next_revision(row.revision)?;
                    row.updated_at = Utc::now();
                    sqlx::query_as::<_, SkillPreferenceRow>(
                        "UPDATE user_skill_preferences SET enabled_skill_ids = $3, \
                         instructions = $4, revision = $5, updated_at = $6 \
                         WHERE user_id = $1 AND organization_id = $2 RETURNING *",
                    )
                    .bind(user_id)
                    .bind(organization_id)
                    .bind(&row.enabled_skill_ids)
                    .bind(&row.instructions)
                    .bind(row.revision)
                    .bind(row.updated_at)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
                _ => {
                    if input.expected_revision != 0 {
                        return Err(StoreError::RevisionConflict {
                            expected: input.expected_revision,
                            actual: 0,
                        });
                    }
                    sqlx::query_as::<_, SkillPreferenceRow>(
                        "INSERT INTO user_skill_preferences \
                         (user_id, organization_id, enabled_skill_ids, instructions) \
                         VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (user_id, organization_id) DO UPDATE SET \
                           enabled_skill_ids = EXCLUDED.enabled_skill_ids, \
                           instructions = EXCLUDED.instructions, revision = 1, \
                           updated_at = now(), deleted_at = NULL RETURNING *",
                    )
                    .bind(user_id)
                    .bind(organization_id)
                    .bind(&input.enabled_skill_ids)
                    .bind(&input.instructions)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(StoreError::from)
                }
            }
        })?;
        Ok(row.to_dto())
    }

    async fn delete_provider_credential(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError> {
        let row = in_tx!(self, tx, {
            let _provider = sqlx::query_as::<_, ProviderRow>(
                "SELECT * FROM ai_providers \
                 WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(provider_id)
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            let mut row = sqlx::query_as::<_, ProviderCredentialRow>(
                "SELECT * FROM ai_provider_credentials \
                 WHERE id = $1 AND provider_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(credential_id)
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            check_revision(expected_revision, row.revision)?;
            row.revision = next_revision(row.revision)?;
            row.deleted_at = Some(Utc::now());
            row.updated_at = Utc::now();
            sqlx::query_as::<_, ProviderCredentialRow>(
                "UPDATE ai_provider_credentials SET deleted_at = $2, revision = $3, \
                 updated_at = $4 WHERE id = $1 AND provider_id = $5 \
                 AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(row.deleted_at)
            .bind(row.revision)
            .bind(row.updated_at)
            .bind(provider_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
        Ok(row.to_record())
    }

    async fn delete_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError> {
        let row = in_tx!(self, tx, {
            let provider_organization = sqlx::query_scalar::<_, Uuid>(
                "SELECT organization_id FROM ai_providers WHERE id = $1",
            )
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            if provider_organization != organization_id {
                return Err(StoreError::Isolation);
            }
            let mut row = sqlx::query_as::<_, UserProviderCredentialRow>(
                "SELECT * FROM user_ai_provider_credentials \
                 WHERE user_id = $1 AND provider_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(user_id)
            .bind(provider_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            check_revision(expected_revision, row.revision)?;
            row.revision = next_revision(row.revision)?;
            row.deleted_at = Some(Utc::now());
            row.updated_at = Utc::now();
            sqlx::query_as::<_, UserProviderCredentialRow>(
                "UPDATE user_ai_provider_credentials SET deleted_at = $3, revision = $4, \
                 updated_at = $5 WHERE user_id = $1 AND provider_id = $2 \
                 AND deleted_at IS NULL RETURNING *",
            )
            .bind(user_id)
            .bind(provider_id)
            .bind(row.deleted_at)
            .bind(row.revision)
            .bind(row.updated_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
        Ok(row.to_record())
    }

    async fn delete_mcp_credential(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError> {
        let row = in_tx!(self, tx, {
            let _server = sqlx::query_as::<_, McpServerRow>(
                "SELECT * FROM mcp_servers \
                 WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(server_id)
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            let mut row = sqlx::query_as::<_, McpCredentialRow>(
                "SELECT * FROM mcp_credentials \
                 WHERE id = $1 AND server_id = $2 AND deleted_at IS NULL FOR UPDATE",
            )
            .bind(credential_id)
            .bind(server_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::from)?
            .ok_or(StoreError::NotFound)?;
            check_revision(expected_revision, row.revision)?;
            row.revision = next_revision(row.revision)?;
            row.deleted_at = Some(Utc::now());
            row.updated_at = Utc::now();
            sqlx::query_as::<_, McpCredentialRow>(
                "UPDATE mcp_credentials SET deleted_at = $2, revision = $3, updated_at = $4 \
                 WHERE id = $1 AND server_id = $5 AND deleted_at IS NULL RETURNING *",
            )
            .bind(row.id)
            .bind(row.deleted_at)
            .bind(row.revision)
            .bind(row.updated_at)
            .bind(server_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::from)
        })?;
        Ok(row.to_record())
    }
}
