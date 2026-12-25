//! Storage contract and shared row projections for the coder-agents vertical.
//!
//! The row types in this module mirror the forward schema. They are crate
//! private: handlers receive the explicit DTOs from `libredev-types`, while
//! credential and OAuth rows never expose their ciphertext through a store
//! result.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use libredev_types::coder_agents::{
    AclGrant, AclMutation, AclMutationGrant, AclView, AiProvider, AiProviderCredentialSummary,
    AiProviderModel, AttachmentUploadReceipt, Chat, ChatAclMutation, ChatAclView, ChatAttachment,
    ChatEventFrame,
    ChatEventKind, ChatMessage, ChatRun, ChatRunStatus, CreateAiProvider, CreateChat,
    CreateChatMessage, CreateMcpServer, CreateOrganizationSkill, CreateUserSkill, McpServer,
    OrganizationSkill, SkillPreference, SkillSettings, UpdateAiProvider, UpdateChat,
    UpdateChatMessage, UpdateMcpServer, UpdateOrganizationSkill, UpdateSkillPreference,
    UpdateSkillSettings, UpdateUserSkill, UserAiProviderCredentialSummary, UserSkill,
    WriteOnlySecret,
};

use super::security::{
    McpCredentialInput, OAuthStateWriteResult, SealedAttachment, SealedLease, SealedMcpCredential,
    SealedOAuthState, SealedOAuthToken, sanitize_event_payload, validate_error_code,
    validate_lease_owner,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use uuid::Uuid;

use crate::authorization::model::Action;

pub(crate) const MAX_CHAT_TITLE_CHARS: usize = 256;
pub(crate) const MAX_CHAT_MODEL_CHARS: usize = 256;
pub(crate) const MAX_CHAT_MESSAGE_BYTES: usize = 64 * 1024;
pub(crate) const MAX_CHAT_MESSAGE_REFERENCES: usize = 64;
pub(crate) const MAX_CHAT_ACL_GRANTS_PER_KIND: usize = 128;
pub(crate) const MAX_CHAT_STORE_BATCH_SIZE: usize = 256;

/// Storage failures shared by Postgres and the in-memory test backend.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    #[error("coder-agents resource not found")]
    NotFound,
    #[error("revision conflict: expected {expected}, found {actual}")]
    RevisionConflict { expected: u64, actual: u64 },
    #[error("coder-agents organization isolation violation")]
    Isolation,
    #[error("an active run already exists for this chat")]
    ActiveRun,
    #[error("coder-agents conflict: {0}")]
    Conflict(String),
    #[error("coder-agents invalid input: {0}")]
    Invalid(String),
    #[error("coder-agents store failure: {0}")]
    Internal(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        if let sqlx::Error::Database(database) = &error
            && database.code().as_deref() == Some("23505")
        {
            if database.constraint() == Some("coder_chat_runs_one_active") {
                return Self::ActiveRun;
            }
            return Self::Conflict("resource already exists".to_owned());
        }
        Self::Internal(error.to_string())
    }
}

/// Encrypted credential material accepted by a store write. There is no
/// plaintext field and no ciphertext in the returned [`CredentialRecord`].
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedCredential {
    /// Row UUID used for envelope AAD. `None` preserves the legacy store
    /// caller behavior of allocating an ID during insertion; the encrypted
    /// broker always supplies it before the write.
    pub row_id: Option<Uuid>,
    pub kind: String,
    pub label: String,
    pub ciphertext: Vec<u8>,
    pub key_version: i32,
}

impl std::fmt::Debug for EncryptedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EncryptedCredential")
            .field("row_id", &self.row_id)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("ciphertext", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Metadata-only credential projection shared by provider, personal-provider,
/// and MCP credential tables. Provider credentials use `provider_id`, personal
/// keys use `user_id` plus `provider_id`, and MCP credentials use `server_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    pub id: Uuid,
    pub provider_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub server_id: Option<Uuid>,
    pub kind: String,
    pub label: String,
    pub revision: i64,
    pub key_version: i32,
    pub configured: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub rotated_at: Option<DateTime<Utc>>,
}

/// Internal, broker-only sealed row. The ciphertext is deliberately private:
/// HTTP and metadata projections never expose it, and its Debug output is
/// redacted. The credential broker is the only consumer allowed to open it.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedCredential {
    pub(crate) id: Uuid,
    pub(crate) record: CredentialRecord,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) key_version: i32,
}

impl SealedCredential {
    /// Metadata for audit and rotation decisions. No secret material is
    /// included in this projection.
    #[must_use]
    pub const fn record(&self) -> &CredentialRecord {
        &self.record
    }
}

impl std::fmt::Debug for SealedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedCredential")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("ciphertext", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Plaintext attachment producer input. The store computes the plaintext
/// SHA-256 and encrypts the content before persistence; callers never supply
/// ciphertext or a digest.
#[derive(Clone, PartialEq, Eq)]
pub struct NewAttachment {
    pub filename: String,
    pub media_type: String,
    pub content: super::security::WriteOnlyBytes,
}

impl std::fmt::Debug for NewAttachment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewAttachment")
            .field("filename", &self.filename)
            .field("media_type", &self.media_type)
            .field("content", &"<redacted>")
            .finish()
    }
}

/// Run-creation input. The store generates and encrypts the lease token; no
/// caller-supplied lease ciphertext or key version is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewChatRun {
    pub message_id: Uuid,
    pub idempotency_key: String,
    pub provider_id: Uuid,
    pub model_id: String,
    pub status: ChatRunStatus,
    pub attempts: i32,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<DateTime<Utc>>,
}

/// Internal normalized event input.
#[derive(Debug, Clone, PartialEq)]
pub struct NewChatEvent {
    pub message_id: Option<Uuid>,
    pub run_id: Option<Uuid>,
    pub kind: ChatEventKind,
    pub payload: Value,
}

/// OAuth begin input. The store generates a high-entropy state and PKCE
/// verifier, hashes the state with SHA-256, and encrypts the verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOAuthState {
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub redirect_uri: String,
    pub expires_at: DateTime<Utc>,
}

/// Metadata-only OAuth state projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStateRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub state_hash: String,
    pub redirect_uri: String,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Plaintext OAuth token producer input. The store encrypts access and refresh
/// values with dedicated purposes and returns metadata only.
#[derive(Clone, PartialEq, Eq)]
pub struct NewOAuthToken {
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub access_token: WriteOnlySecret,
    pub refresh_token: Option<WriteOnlySecret>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for NewOAuthToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewOAuthToken")
            .field("user_id", &self.user_id)
            .field("server_id", &self.server_id)
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Metadata-only OAuth token projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthTokenRecord {
    pub id: Uuid,
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Keyset position in the chat list's stable `(created_at, id)` order.
///
/// HTTP cursors additionally authenticate the organization and optional
/// workspace filter. The store accepts only the decoded position, so deleting
/// the row at an issued cursor does not invalidate subsequent traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatCursor {
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
}

impl From<&Chat> for ChatCursor {
    fn from(chat: &Chat) -> Self {
        Self {
            created_at: chat.created_at,
            id: chat.id,
        }
    }
}

/// Keyset position in the provider list's stable `(created_at, id)` order.
///
/// The route authenticates and encodes this value as an opaque cursor. Stores
/// accept the decoded position so a cursor remains usable even when its row
/// was soft-deleted after the preceding page was returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderCursor {
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
}

impl From<&AiProvider> for ProviderCursor {
    fn from(provider: &AiProvider) -> Self {
        Self {
            created_at: provider.created_at,
            id: provider.id,
        }
    }
}

/// Provider create/update/delete command. Update and delete carry the
/// organization in the method argument; `acl` is applied in the same
/// revision-checked transaction as the metadata patch.
#[derive(Debug, Clone)]
pub enum ProviderWrite {
    Create(CreateAiProvider),
    Update {
        id: Uuid,
        patch: UpdateAiProvider,
        acl: Option<AclMutation>,
    },
    Delete {
        id: Uuid,
        expected_revision: u64,
    },
}

/// MCP server create/update/delete command, including optional ACL replacement.
#[derive(Debug, Clone)]
pub enum McpServerWrite {
    Create(CreateMcpServer),
    Update {
        id: Uuid,
        patch: UpdateMcpServer,
        acl: Option<AclMutation>,
    },
    Delete {
        id: Uuid,
        expected_revision: u64,
    },
}

/// Personal skill create/update/delete command.
#[derive(Debug, Clone)]
pub enum UserSkillWrite {
    Create(CreateUserSkill),
    Update { id: Uuid, patch: UpdateUserSkill },
    Delete { id: Uuid, expected_revision: u64 },
}

/// Organization skill create/update/delete command, including optional ACL
/// replacement in the same revision-checked transaction.
#[derive(Debug, Clone)]
pub enum OrganizationSkillWrite {
    Create(CreateOrganizationSkill),
    Update {
        id: Uuid,
        patch: UpdateOrganizationSkill,
        acl: Option<AclMutation>,
    },
    Delete {
        id: Uuid,
        expected_revision: u64,
    },
}

/// Persistence port for the durable coder-agents schema.
///
/// Every write opens a transaction. Message/run creation also appends its
/// normalized event in that transaction, and event allocation locks the parent
/// chat row. Credential and skill/settings writes use revision checks. No
/// method returns plaintext credentials, ciphertext credentials, OAuth tokens,
/// or PKCE verifiers to a handler.
#[async_trait]
pub trait CoderAgentStore: Send + Sync {
    async fn create_chat(&self, owner_id: Uuid, input: &CreateChat) -> Result<Chat, StoreError>;
    async fn get_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Option<Chat>, StoreError>;
    /// Read one bounded candidate batch in `(created_at, id)` order. The HTTP
    /// layer applies chat and linked-workspace RBAC while scanning these
    /// batches, so denied rows never consume response page slots.
    async fn list_chats_batch(
        &self,
        organization_id: Uuid,
        workspace_id: Option<Uuid>,
        after: Option<ChatCursor>,
        limit: usize,
    ) -> Result<Vec<Chat>, StoreError>;
    async fn get_chat_acl(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Option<ChatAclView>, StoreError>;
    async fn update_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        patch: &UpdateChat,
    ) -> Result<Chat, StoreError>;
    async fn delete_chat(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        expected_revision: u64,
    ) -> Result<Chat, StoreError>;
    async fn set_chat_acl(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: &libredev_types::coder_agents::ChatAclMutation,
    ) -> Result<ChatAclView, StoreError>;

    /// Create a message and its normalized message event atomically.
    async fn create_message(
        &self,
        actor_id: Uuid,
        organization_id: Uuid,
        chat_id: Uuid,
        input: &CreateChatMessage,
    ) -> Result<(ChatMessage, ChatEventFrame), StoreError>;
    /// Revision-checked message edit and normalized replay event, committed
    /// atomically with the message row update.
    async fn update_message(
        &self,
        actor_id: Uuid,
        organization_id: Uuid,
        chat_id: Uuid,
        message_id: Uuid,
        patch: &UpdateChatMessage,
    ) -> Result<(ChatMessage, ChatEventFrame), StoreError>;
    async fn list_messages(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
    ) -> Result<Vec<ChatMessage>, StoreError>;
    /// Read one bounded message batch in ascending per-chat message-number
    /// order. Unlike the legacy whole-history port, missing parents are an
    /// error and callers must supply a strict `1..=256` limit.
    async fn list_messages_batch(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, StoreError>;

    /// Create a run and its normalized status event atomically.
    async fn create_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewChatRun,
    ) -> Result<(ChatRun, ChatEventFrame), StoreError>;
    async fn get_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<Option<ChatRun>, StoreError>;
    /// Broker-only sealed lease read for worker fencing.
    async fn lease_for_runtime(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<Option<SealedLease>, StoreError>;
    async fn finish_run(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
        status: ChatRunStatus,
        error_code: Option<String>,
    ) -> Result<ChatRun, StoreError>;

    /// Allocate the next event number while holding the chat row lock.
    async fn append_event(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewChatEvent,
    ) -> Result<ChatEventFrame, StoreError>;
    async fn list_events(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        after: Option<i64>,
    ) -> Result<Vec<ChatEventFrame>, StoreError>;

    async fn create_attachment(
        &self,
        actor_id: Uuid,
        organization_id: Uuid,
        chat_id: Uuid,
        input: NewAttachment,
    ) -> Result<AttachmentUploadReceipt, StoreError>;
    async fn get_attachment(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<ChatAttachment>, StoreError>;
    /// Broker-only sealed attachment read. The sealed type redacts ciphertext;
    /// only [`super::security::CoderAgentSecurityBroker`] may open it.
    async fn attachment_for_runtime(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<Option<SealedAttachment>, StoreError>;

    async fn write_provider(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: ProviderWrite,
    ) -> Result<AiProvider, StoreError>;
    /// List live providers in exactly one explicit organization.
    async fn list_providers(&self, organization_id: Uuid) -> Result<Vec<AiProvider>, StoreError>;
    /// Read one bounded candidate batch in `(created_at, id)` order. The HTTP
    /// layer applies RBAC while scanning these batches, so denied rows never
    /// consume response page slots or determine `next_cursor`.
    async fn list_providers_batch(
        &self,
        organization_id: Uuid,
        after: Option<ProviderCursor>,
        limit: usize,
    ) -> Result<Vec<AiProvider>, StoreError>;
    async fn get_provider(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<AiProvider>, StoreError>;
    /// `credential_id = None` creates with `expected_revision = 0`; `Some(id)`
    /// rotates a live credential and requires its current revision.
    async fn put_provider_credential(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Option<Uuid>,
        expected_revision: u64,
        input: EncryptedCredential,
    ) -> Result<CredentialRecord, StoreError>;
    async fn delete_provider_credential(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError>;
    /// Personal keys use the same revision protocol: zero creates, and the
    /// current row revision rotates the unique live `(user_id, provider_id)`.
    async fn put_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        expected_revision: u64,
        input: EncryptedCredential,
    ) -> Result<CredentialRecord, StoreError>;
    /// Personal-key revocation remains available after membership loss; the
    /// provider organization predicate still prevents cross-tenant deletion.
    async fn delete_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError>;
    /// Self-service metadata is always scoped by the authenticated user.
    async fn list_user_provider_credentials(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<UserAiProviderCredentialSummary>, StoreError>;
    /// Load the current personal-key revision. The provider may be soft
    /// deleted so revocation remains possible after membership/provider loss.
    async fn get_user_provider_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<CredentialRecord>, StoreError>;
    /// Whether the user currently belongs to the organization. Runtime
    /// credential resolution uses this to prevent former members from
    /// decrypting organization or personal keys.
    async fn is_organization_member(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<bool, StoreError>;
    /// Broker-only sealed reads. The personal query is keyed by exactly one
    /// user; there is intentionally no "any personal key" fallback.
    async fn provider_credential_for_runtime(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SealedCredential>, StoreError>;
    async fn user_provider_credential_for_runtime(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SealedCredential>, StoreError>;

    async fn write_mcp_server(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: McpServerWrite,
    ) -> Result<McpServer, StoreError>;
    async fn get_mcp_server(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<McpServer>, StoreError>;
    async fn put_mcp_credential(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Option<Uuid>,
        expected_revision: u64,
        input: McpCredentialInput,
    ) -> Result<CredentialRecord, StoreError>;
    async fn delete_mcp_credential(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
        expected_revision: u64,
    ) -> Result<CredentialRecord, StoreError>;
    /// Broker-only sealed MCP credential read.
    async fn mcp_credential_for_runtime(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
    ) -> Result<Option<SealedMcpCredential>, StoreError>;
    async fn put_oauth_state(
        &self,
        input: NewOAuthState,
    ) -> Result<OAuthStateWriteResult, StoreError>;
    /// Consume by the raw producer state; SHA-256 is computed at the store
    /// boundary and an arbitrary caller-supplied hash is not accepted.
    async fn consume_oauth_state(
        &self,
        user_id: Uuid,
        server_id: Uuid,
        raw_state: &str,
    ) -> Result<Option<OAuthStateRecord>, StoreError>;
    /// Broker-only sealed PKCE read keyed by the raw producer state.
    async fn oauth_state_for_runtime(
        &self,
        user_id: Uuid,
        server_id: Uuid,
        raw_state: &str,
    ) -> Result<Option<SealedOAuthState>, StoreError>;
    async fn put_oauth_token(&self, input: NewOAuthToken) -> Result<OAuthTokenRecord, StoreError>;
    /// Broker-only sealed access/refresh token read.
    async fn oauth_token_for_runtime(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<SealedOAuthToken>, StoreError>;
    async fn get_oauth_token(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<OAuthTokenRecord>, StoreError>;
    async fn delete_oauth_token(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<Option<OAuthTokenRecord>, StoreError>;

    async fn write_user_skill(
        &self,
        user_id: Uuid,
        write: UserSkillWrite,
    ) -> Result<UserSkill, StoreError>;
    async fn write_organization_skill(
        &self,
        organization_id: Uuid,
        owner_id: Uuid,
        write: OrganizationSkillWrite,
    ) -> Result<OrganizationSkill, StoreError>;
    /// Settings upsert uses zero for initial creation and the current revision
    /// for subsequent replacement.
    async fn upsert_skill_settings(
        &self,
        organization_id: Uuid,
        input: &UpdateSkillSettings,
    ) -> Result<SkillSettings, StoreError>;
    /// Preference upsert also verifies current organization membership.
    async fn upsert_user_skill_preference(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        input: &UpdateSkillPreference,
    ) -> Result<SkillPreference, StoreError>;
}

// ---------------------------------------------------------------------------
// Internal rows shared by the Postgres and in-memory implementations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ChatRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub workspace_id: Option<Uuid>,
    pub title: String,
    pub provider_id: Uuid,
    pub model_id: String,
    pub status: String,
    pub revision: i64,
    pub user_acl: Value,
    pub group_acl: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct MessageRow {
    pub id: Uuid,
    pub chat_id: Uuid,
    pub message_number: i64,
    pub role: String,
    pub content: String,
    pub attachment_ids: Vec<Uuid>,
    pub skill_ids: Vec<Uuid>,
    pub run_id: Option<Uuid>,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct RunRow {
    pub id: Uuid,
    pub chat_id: Uuid,
    pub message_id: Uuid,
    pub status: String,
    pub provider_id: Uuid,
    pub model_id: String,
    pub idempotency_key: String,
    pub attempts: i32,
    pub lease_owner: Option<String>,
    pub lease_token_ciphertext: Option<Vec<u8>>,
    pub lease_key_version: Option<i32>,
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub error_code: Option<String>,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct EventRow {
    pub id: Uuid,
    pub chat_id: Uuid,
    pub event_number: i64,
    #[allow(dead_code)] // retained for replay queries and row-level authorization
    pub message_id: Option<Uuid>,
    #[allow(dead_code)] // retained for replay queries and row-level authorization
    pub run_id: Option<Uuid>,
    pub kind: String,
    pub payload: Value,
    #[allow(dead_code)] // append-only timestamp retained for replay ordering
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct AttachmentRow {
    pub id: Uuid,
    pub chat_id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub filename: String,
    pub media_type: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub ciphertext: Vec<u8>,
    #[allow(dead_code)] // key version is required by the encrypted-envelope broker
    pub key_version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ProviderRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub provider_type: String,
    pub base_url: String,
    pub enabled: bool,
    pub model_allowlist: Vec<String>,
    pub revision: i64,
    pub user_acl: Value,
    pub group_acl: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct ProviderCredentialRow {
    pub id: Uuid,
    pub provider_id: Uuid,
    pub kind: String,
    pub label: String,
    pub ciphertext: Vec<u8>,
    pub key_version: i32,
    pub revision: i64,
    pub rotated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct UserProviderCredentialRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub provider_id: Uuid,
    pub kind: String,
    pub label: String,
    pub ciphertext: Vec<u8>,
    pub key_version: i32,
    pub revision: i64,
    pub rotated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct McpServerRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub url: String,
    pub transport: String,
    pub enabled: bool,
    pub timeout_ms: i64,
    pub revision: i64,
    pub user_acl: Value,
    pub group_acl: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct McpCredentialRow {
    pub id: Uuid,
    pub server_id: Uuid,
    pub kind: String,
    pub label: String,
    pub ciphertext: Vec<u8>,
    pub key_version: i32,
    pub revision: i64,
    pub rotated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct OAuthStateRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub state_hash: String,
    #[allow(dead_code)] // encrypted verifier is retained for the later OAuth broker
    pub pkce_verifier_ciphertext: Vec<u8>,
    #[allow(dead_code)] // mirrored key version for envelope validation
    pub pkce_key_version: i32,
    pub redirect_uri: String,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Clone, sqlx::FromRow)]
pub(crate) struct OAuthTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub access_token_ciphertext: Vec<u8>,
    pub access_key_version: i32,
    pub refresh_token_ciphertext: Option<Vec<u8>>,
    pub refresh_key_version: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct UserSkillRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub description: String,
    pub content: String,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct OrganizationSkillRow {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub description: String,
    pub content: String,
    pub revision: i64,
    pub user_acl: Value,
    pub group_acl: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct SkillSettingsRow {
    pub organization_id: Uuid,
    pub enabled_skill_ids: Vec<Uuid>,
    pub default_instructions: String,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct SkillPreferenceRow {
    pub user_id: Uuid,
    pub organization_id: Uuid,
    pub enabled_skill_ids: Vec<Uuid>,
    pub instructions: String,
    pub revision: i64,
    #[allow(dead_code)] // singleton preference timestamps are retained in the row
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// Shared projections and ACL conversion
// ---------------------------------------------------------------------------

pub(crate) fn next_revision(current: i64) -> Result<i64, StoreError> {
    current
        .checked_add(1)
        .ok_or_else(|| StoreError::Internal("revision overflow".to_owned()))
}

pub(crate) fn check_revision(expected: u64, actual: i64) -> Result<(), StoreError> {
    let actual = wire_revision(actual);
    if expected == actual {
        Ok(())
    } else {
        Err(StoreError::RevisionConflict { expected, actual })
    }
}

pub(crate) fn validate_skill_text(
    name: &str,
    description: &str,
    content: &str,
) -> Result<(), StoreError> {
    if name.is_empty() || name.chars().count() > 128 {
        return Err(StoreError::Invalid(
            "skill name must contain 1..=128 characters".to_owned(),
        ));
    }
    if description.chars().count() > 2048 || content.chars().count() > 65_536 {
        return Err(StoreError::Invalid(
            "skill text exceeds the durable bounds".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_instructions(instructions: &str) -> Result<(), StoreError> {
    if instructions.chars().count() > 65_536 {
        Err(StoreError::Invalid(
            "instructions exceed the durable bound".to_owned(),
        ))
    } else {
        Ok(())
    }
}

/// Validate the complete provider configuration at the persistence boundary.
/// In particular, never persist a URL containing userinfo, a query, a fragment,
/// or a plain-HTTP/private-address target: there is no private-network opt-in
/// field in the v1 provider DTO, so the safe default is HTTPS public targets.
pub(crate) fn validate_provider_config(
    name: &str,
    provider_type: libredev_types::coder_agents::AiProviderType,
    base_url: &str,
    model_allowlist: &[String],
) -> Result<(), StoreError> {
    use libredev_types::coder_agents::AiProviderType;

    if name.is_empty()
        || name.chars().count() > 128
        || name.chars().any(char::is_control)
        || name.trim().is_empty()
    {
        return Err(StoreError::Invalid(
            "provider name must contain 1..=128 non-control characters".to_owned(),
        ));
    }
    if provider_type == AiProviderType::Unknown {
        return Err(StoreError::Invalid(
            "unsupported AI provider adapter".to_owned(),
        ));
    }
    validate_provider_base_url(base_url)?;
    if model_allowlist.len() > 128 {
        return Err(StoreError::Invalid(
            "provider model allowlist exceeds 128 entries".to_owned(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for model in model_allowlist {
        if model.is_empty()
            || model.chars().count() > 256
            || model
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            || !seen.insert(model)
        {
            return Err(StoreError::Invalid(
                "provider model names must be unique, bounded, and free of whitespace or controls"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

fn unsafe_ipv4(address: std::net::Ipv4Addr) -> bool {
    address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_documentation()
}

fn validate_provider_base_url(base_url: &str) -> Result<(), StoreError> {
    if base_url.is_empty() || base_url.len() > 2048 || base_url.chars().any(char::is_control) {
        return Err(StoreError::Invalid(
            "provider base URL is empty, too long, or contains controls".to_owned(),
        ));
    }
    let parsed = url::Url::parse(base_url)
        .map_err(|_| StoreError::Invalid("provider base URL is malformed".to_owned()))?;
    let unsafe_target = parsed.scheme() != "https"
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some();
    if unsafe_target {
        return Err(StoreError::Invalid(
            "provider base URL must be HTTPS without userinfo, query, or fragment".to_owned(),
        ));
    }
    match parsed.host() {
        Some(url::Host::Ipv4(address)) => {
            if unsafe_ipv4(address) {
                return Err(StoreError::Invalid(
                    "provider base URL uses a non-public IP address".to_owned(),
                ));
            }
        }
        Some(url::Host::Ipv6(address)) => {
            if address.is_loopback()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_unspecified()
                || address.is_multicast()
                || address.to_ipv4().is_some_and(unsafe_ipv4)
            {
                return Err(StoreError::Invalid(
                    "provider base URL uses a non-public IP address".to_owned(),
                ));
            }
        }
        Some(url::Host::Domain(domain)) => {
            let domain = domain.to_ascii_lowercase().trim_end_matches('.').to_owned();
            if domain == "localhost"
                || domain.ends_with(".localhost")
                || domain == "metadata.google.internal"
            {
                return Err(StoreError::Invalid(
                    "provider base URL uses a local or metadata hostname".to_owned(),
                ));
            }
        }
        None => {
            return Err(StoreError::Invalid(
                "provider base URL has no host".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_provider_credential_metadata(
    kind: &str,
    label: &str,
) -> Result<(), StoreError> {
    if kind != "api_key" {
        return Err(StoreError::Invalid(
            "AI-provider credentials must use api_key".to_owned(),
        ));
    }
    if label.is_empty() || label.chars().count() > 128 || label.chars().any(char::is_control) {
        return Err(StoreError::Invalid(
            "credential label must contain 1..=128 non-control characters".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn wire_revision(value: i64) -> u64 {
    // The schema CHECK makes negative values impossible. Keep a defensive
    // zero for a corrupted row rather than wrapping it into a huge revision.
    u64::try_from(value).unwrap_or(0)
}

pub(crate) fn len_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(crate) fn validate_provider_batch_limit(limit: usize) -> Result<(), StoreError> {
    // The route uses batches of 100. Keep the storage port bounded for other
    // callers too rather than allowing an accidental unbounded list query.
    if limit == 0 || limit > 256 {
        return Err(StoreError::Invalid(
            "provider batch limit must be between 1 and 256".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn db_revision(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Invalid("revision exceeds the storage range".to_owned()))
}

fn validate_schema_version(version: u32) -> Result<(), StoreError> {
    if version == libredev_types::coder_agents::CODER_AGENTS_SCHEMA_VERSION {
        Ok(())
    } else {
        Err(StoreError::Invalid(
            "unsupported coder-agents schema version".to_owned(),
        ))
    }
}

pub(crate) fn validate_chat_title(title: &str) -> Result<(), StoreError> {
    if title.trim().is_empty()
        || title.chars().count() > MAX_CHAT_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(StoreError::Invalid(
            "chat title must contain 1..=256 non-control characters".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_chat_model_id(model_id: &str) -> Result<(), StoreError> {
    if model_id.is_empty()
        || model_id.chars().count() > MAX_CHAT_MODEL_CHARS
        || model_id
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err(StoreError::Invalid(
            "chat model_id must contain 1..=256 non-whitespace characters".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_model_selection(
    enabled: bool,
    model_allowlist: &[String],
    model_id: &str,
) -> Result<(), StoreError> {
    validate_chat_model_id(model_id)?;
    if !enabled
        || (!model_allowlist.is_empty() && !model_allowlist.iter().any(|model| model == model_id))
    {
        return Err(StoreError::Invalid(
            "chat model must use an enabled provider and an allowed model".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_chat_create(input: &CreateChat) -> Result<(), StoreError> {
    validate_schema_version(input.schema_version)?;
    if input.organization_id == Uuid::nil()
        || input.provider_id == Uuid::nil()
        || input.workspace_id == Some(Uuid::nil())
    {
        return Err(StoreError::Invalid(
            "chat organization, provider, and workspace IDs must be non-nil UUIDs".to_owned(),
        ));
    }
    validate_chat_title(&input.title)?;
    validate_chat_model_id(&input.model_id)
}

pub(crate) fn validate_chat_update(patch: &UpdateChat) -> Result<(), StoreError> {
    validate_schema_version(patch.schema_version)?;
    if patch.provider_id == Some(Uuid::nil()) {
        return Err(StoreError::Invalid(
            "chat provider_id must be a non-nil UUID".to_owned(),
        ));
    }
    if let Some(title) = &patch.title {
        validate_chat_title(title)?;
    }
    if let Some(model_id) = &patch.model_id {
        validate_chat_model_id(model_id)?;
    }
    if patch.status == Some(libredev_types::coder_agents::ChatStatus::Unknown) {
        return Err(StoreError::Invalid("unknown chat status".to_owned()));
    }
    Ok(())
}

pub(crate) fn validate_message_content(content: &str) -> Result<(), StoreError> {
    if content.trim().is_empty()
        || content.len() > MAX_CHAT_MESSAGE_BYTES
        || content.chars().any(|character| {
            character.is_control() && !matches!(character, '\n' | '\r' | '\t')
        })
    {
        return Err(StoreError::Invalid(
            "message content must be non-empty UTF-8 text of at most 65536 bytes".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_message_references(
    attachment_ids: &[Uuid],
    skill_ids: &[Uuid],
) -> Result<(), StoreError> {
    for ids in [attachment_ids, skill_ids] {
        if ids.len() > MAX_CHAT_MESSAGE_REFERENCES
            || ids.contains(&Uuid::nil())
            || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
        {
            return Err(StoreError::Invalid(
                "message references must be unique non-nil UUIDs, at most 64 per kind".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_chat_message_create(
    input: &CreateChatMessage,
) -> Result<(), StoreError> {
    validate_schema_version(input.schema_version)?;
    validate_message_content(&input.content)?;
    validate_message_references(&input.attachment_ids, &input.skill_ids)
}

pub(crate) fn validate_chat_message_update(
    patch: &UpdateChatMessage,
) -> Result<(), StoreError> {
    validate_schema_version(patch.schema_version)?;
    if let Some(content) = &patch.content {
        validate_message_content(content)?;
    }
    match (&patch.attachment_ids, &patch.skill_ids) {
        (Some(attachments), Some(skills)) => validate_message_references(attachments, skills)?,
        (Some(attachments), None) => validate_message_references(attachments, &[])?,
        (None, Some(skills)) => validate_message_references(&[], skills)?,
        (None, None) => {}
    }
    Ok(())
}

pub(crate) fn validate_chat_acl(input: &ChatAclMutation) -> Result<(), StoreError> {
    validate_schema_version(input.schema_version)?;
    fn grants(items: &[AclMutationGrant]) -> Result<(), StoreError> {
        if items.len() > MAX_CHAT_ACL_GRANTS_PER_KIND {
            return Err(StoreError::Invalid(
                "chat ACL exceeds 128 grants per principal kind".to_owned(),
            ));
        }
        let mut principals = std::collections::BTreeSet::new();
        for grant in items {
            if grant.principal_id == Uuid::nil() || !principals.insert(grant.principal_id) {
                return Err(StoreError::Invalid(
                    "chat ACL principals must be unique non-nil UUIDs".to_owned(),
                ));
            }
            if grant.actions.is_empty() {
                return Err(StoreError::Invalid(
                    "chat ACL grants require at least one action".to_owned(),
                ));
            }
            let mut actions = std::collections::BTreeSet::new();
            for raw in &grant.actions {
                let action = raw
                    .parse::<Action>()
                    .map_err(|_| StoreError::Invalid("unknown chat ACL action".to_owned()))?;
                if !super::rbac::CHAT_SHARE_ACTIONS.contains(&action)
                    || !actions.insert(action.as_str())
                {
                    return Err(StoreError::Invalid(
                        "chat ACL actions must be unique and grantable".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
    grants(&input.acl.user_grants)?;
    grants(&input.acl.group_grants)
}

pub(crate) fn validate_chat_batch_limit(limit: usize) -> Result<(), StoreError> {
    if limit == 0 || limit > MAX_CHAT_STORE_BATCH_SIZE {
        return Err(StoreError::Invalid(
            "chat store batch limit must be between 1 and 256".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn wire_enum<T: DeserializeOwned>(raw: &str) -> T {
    serde_json::from_value(Value::String(raw.to_owned()))
        .unwrap_or_else(|_| serde_json::from_str("\"unknown\"").expect("unknown decodes"))
}

pub(crate) fn run_status(
    status: ChatRunStatus,
    creating: bool,
) -> Result<&'static str, StoreError> {
    let value = match status {
        ChatRunStatus::Queued if creating => "queued",
        ChatRunStatus::Running if creating => "running",
        ChatRunStatus::Succeeded if !creating => "succeeded",
        ChatRunStatus::Failed if !creating => "failed",
        ChatRunStatus::Canceled if !creating => "canceled",
        _ => {
            return Err(StoreError::Invalid(
                "run status is not valid for this transition".to_owned(),
            ));
        }
    };
    Ok(value)
}

pub(crate) fn event_kind(kind: ChatEventKind) -> Result<&'static str, StoreError> {
    match kind {
        ChatEventKind::Message => Ok("message"),
        ChatEventKind::Delta => Ok("delta"),
        ChatEventKind::ToolCall => Ok("tool_call"),
        ChatEventKind::ToolResult => Ok("tool_result"),
        ChatEventKind::Status => Ok("status"),
        ChatEventKind::Error => Ok("error"),
        ChatEventKind::Done => Ok("done"),
        ChatEventKind::Unknown => Err(StoreError::Invalid(
            "unknown event kinds cannot be persisted".to_owned(),
        )),
    }
}

pub(crate) fn acl_value(mutation: &AclMutation) -> (Value, Value) {
    fn grants(items: &[AclMutationGrant]) -> Value {
        let mut object = serde_json::Map::new();
        for grant in items {
            object.insert(
                grant.principal_id.to_string(),
                Value::Array(grant.actions.iter().cloned().map(Value::String).collect()),
            );
        }
        Value::Object(object)
    }
    (
        grants(&mutation.user_grants),
        grants(&mutation.group_grants),
    )
}

pub(crate) fn acl_view(user_acl: &Value, group_acl: &Value) -> AclView {
    fn grants(value: &Value) -> Vec<AclGrant> {
        value
            .as_object()
            .into_iter()
            .flat_map(|object| object.iter())
            .filter_map(|(principal, actions)| {
                Some(AclGrant {
                    principal_id: Uuid::parse_str(principal).ok()?,
                    actions: actions
                        .as_array()?
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                })
            })
            .collect()
    }
    AclView {
        user_grants: grants(user_acl),
        group_grants: grants(group_acl),
    }
}

impl ChatRow {
    pub(crate) fn to_dto(&self) -> Chat {
        Chat {
            schema_version: 1,
            id: self.id,
            organization_id: self.organization_id,
            owner_id: self.owner_id,
            workspace_id: self.workspace_id,
            title: self.title.clone(),
            status: wire_enum(&self.status),
            provider_id: self.provider_id,
            model_id: self.model_id.clone(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    pub(crate) fn to_acl_dto(&self) -> ChatAclView {
        ChatAclView {
            schema_version: 1,
            chat_id: self.id,
            acl: acl_view(&self.user_acl, &self.group_acl),
            revision: wire_revision(self.revision),
            updated_at: self.updated_at,
        }
    }
}

impl MessageRow {
    pub(crate) fn to_dto(&self) -> ChatMessage {
        ChatMessage {
            schema_version: 1,
            id: self.id,
            chat_id: self.chat_id,
            message_number: self.message_number.cast_unsigned(),
            role: wire_enum(&self.role),
            content: self.content.clone(),
            attachment_ids: self.attachment_ids.clone(),
            skill_ids: self.skill_ids.clone(),
            run_id: self.run_id,
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl RunRow {
    pub(crate) fn to_dto(&self) -> Result<ChatRun, StoreError> {
        validate_lease_owner(self.lease_owner.as_deref())?;
        if let Some(code) = self.error_code.as_deref() {
            validate_error_code(code)?;
        }
        Ok(ChatRun {
            schema_version: 1,
            id: self.id,
            chat_id: self.chat_id,
            message_id: self.message_id,
            status: wire_enum(&self.status),
            provider_id: self.provider_id,
            model_id: self.model_id.clone(),
            attempts: self.attempts.cast_unsigned(),
            lease_owner: self.lease_owner.clone(),
            lease_expires_at: self.lease_expires_at,
            error_code: self.error_code.clone(),
            created_at: self.created_at,
            started_at: self.started_at,
            completed_at: self.completed_at,
            updated_at: self.updated_at,
        })
    }
}

impl EventRow {
    pub(crate) fn to_dto(&self) -> Result<ChatEventFrame, StoreError> {
        let kind: ChatEventKind = wire_enum(&self.kind);
        let data = sanitize_event_payload(kind, &self.payload)?;
        Ok(ChatEventFrame {
            schema_version: 1,
            id: self.event_number.cast_unsigned(),
            event: kind,
            data,
        })
    }
}

impl AttachmentRow {
    pub(crate) fn to_dto(&self) -> ChatAttachment {
        ChatAttachment {
            schema_version: 1,
            id: self.id,
            chat_id: self.chat_id,
            organization_id: self.organization_id,
            owner_id: self.owner_id,
            filename: self.filename.clone(),
            media_type: self.media_type.clone(),
            sha256: self.sha256.clone(),
            size_bytes: self.size_bytes.cast_unsigned(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl ProviderRow {
    pub(crate) fn to_dto(&self) -> AiProvider {
        AiProvider {
            schema_version: 1,
            id: self.id,
            organization_id: self.organization_id,
            owner_id: self.owner_id,
            name: self.name.clone(),
            provider_type: wire_enum(&self.provider_type),
            base_url: self.base_url.clone(),
            enabled: self.enabled,
            model_allowlist: self.model_allowlist.clone(),
            models: self
                .model_allowlist
                .iter()
                .map(|model| AiProviderModel {
                    schema_version: 1,
                    id: model.clone(),
                    provider_id: self.id,
                    name: model.clone(),
                    display_name: model.clone(),
                    description: None,
                    enabled: self.enabled,
                })
                .collect(),
            credentials: Vec::new(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl McpServerRow {
    pub(crate) fn to_dto(&self) -> McpServer {
        McpServer {
            schema_version: 1,
            id: self.id,
            organization_id: self.organization_id,
            owner_id: self.owner_id,
            name: self.name.clone(),
            url: self.url.clone(),
            transport: wire_enum(&self.transport),
            enabled: self.enabled,
            timeout_ms: self.timeout_ms,
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl UserSkillRow {
    pub(crate) fn to_dto(&self) -> UserSkill {
        UserSkill {
            schema_version: 1,
            id: self.id,
            user_id: self.user_id,
            name: self.name.clone(),
            description: self.description.clone(),
            content: self.content.clone(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl OrganizationSkillRow {
    pub(crate) fn to_dto(&self) -> OrganizationSkill {
        OrganizationSkill {
            schema_version: 1,
            id: self.id,
            organization_id: self.organization_id,
            owner_id: self.owner_id,
            name: self.name.clone(),
            description: self.description.clone(),
            content: self.content.clone(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl SkillSettingsRow {
    pub(crate) fn to_dto(&self) -> SkillSettings {
        SkillSettings {
            schema_version: 1,
            organization_id: self.organization_id,
            enabled_skill_ids: self.enabled_skill_ids.clone(),
            default_instructions: self.default_instructions.clone(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl SkillPreferenceRow {
    pub(crate) fn to_dto(&self) -> SkillPreference {
        SkillPreference {
            schema_version: 1,
            user_id: self.user_id,
            organization_id: self.organization_id,
            enabled_skill_ids: self.enabled_skill_ids.clone(),
            instructions: self.instructions.clone(),
            revision: wire_revision(self.revision),
            updated_at: self.updated_at,
        }
    }
}

impl ProviderCredentialRow {
    pub(crate) fn into_sealed(self) -> SealedCredential {
        let record = self.to_record();
        SealedCredential {
            id: self.id,
            record,
            ciphertext: self.ciphertext,
            key_version: self.key_version,
        }
    }

    pub(crate) fn to_record(&self) -> CredentialRecord {
        CredentialRecord {
            id: self.id,
            provider_id: Some(self.provider_id),
            user_id: None,
            server_id: None,
            kind: self.kind.clone(),
            label: self.label.clone(),
            revision: self.revision,
            key_version: self.key_version,
            configured: self.deleted_at.is_none(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }
}

impl ProviderCredentialRow {
    pub(crate) fn to_summary(&self) -> AiProviderCredentialSummary {
        AiProviderCredentialSummary {
            schema_version: 1,
            id: self.id,
            provider_id: self.provider_id,
            kind: wire_enum(&self.kind),
            label: self.label.clone(),
            configured: self.deleted_at.is_none(),
            key_version: self.key_version.cast_unsigned(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }
}

impl UserProviderCredentialRow {
    pub(crate) fn into_sealed(self) -> SealedCredential {
        let record = self.to_record();
        SealedCredential {
            id: self.id,
            record,
            ciphertext: self.ciphertext,
            key_version: self.key_version,
        }
    }

    pub(crate) fn to_summary(&self) -> UserAiProviderCredentialSummary {
        UserAiProviderCredentialSummary {
            schema_version: 1,
            id: self.id,
            user_id: self.user_id,
            provider_id: self.provider_id,
            kind: wire_enum(&self.kind),
            label: self.label.clone(),
            configured: self.deleted_at.is_none(),
            key_version: self.key_version.cast_unsigned(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }

    pub(crate) fn to_record(&self) -> CredentialRecord {
        CredentialRecord {
            id: self.id,
            provider_id: Some(self.provider_id),
            user_id: Some(self.user_id),
            server_id: None,
            kind: self.kind.clone(),
            label: self.label.clone(),
            revision: self.revision,
            key_version: self.key_version,
            configured: self.deleted_at.is_none(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }
}

impl McpCredentialRow {
    pub(crate) fn to_record(&self) -> CredentialRecord {
        CredentialRecord {
            id: self.id,
            provider_id: None,
            user_id: None,
            server_id: Some(self.server_id),
            kind: self.kind.clone(),
            label: self.label.clone(),
            revision: self.revision,
            key_version: self.key_version,
            configured: self.deleted_at.is_none(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }
}

impl CredentialRecord {
    pub(crate) fn provider_summary(&self) -> AiProviderCredentialSummary {
        AiProviderCredentialSummary {
            schema_version: 1,
            id: self.id,
            provider_id: self.provider_id.unwrap_or_else(Uuid::nil),
            kind: wire_enum(&self.kind),
            label: self.label.clone(),
            configured: self.configured,
            key_version: self.key_version.cast_unsigned(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }

    pub(crate) fn user_summary(&self) -> UserAiProviderCredentialSummary {
        UserAiProviderCredentialSummary {
            schema_version: 1,
            id: self.id,
            user_id: self.user_id.unwrap_or_else(Uuid::nil),
            provider_id: self.provider_id.unwrap_or_else(Uuid::nil),
            kind: wire_enum(&self.kind),
            label: self.label.clone(),
            configured: self.configured,
            key_version: self.key_version.cast_unsigned(),
            revision: wire_revision(self.revision),
            created_at: self.created_at,
            updated_at: self.updated_at,
            rotated_at: self.rotated_at,
        }
    }
}

impl OAuthStateRow {
    pub(crate) fn to_record(&self) -> OAuthStateRecord {
        OAuthStateRecord {
            id: self.id,
            user_id: self.user_id,
            server_id: self.server_id,
            state_hash: self.state_hash.clone(),
            redirect_uri: self.redirect_uri.clone(),
            expires_at: self.expires_at,
            consumed_at: self.consumed_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl OAuthTokenRow {
    pub(crate) fn to_record(&self) -> OAuthTokenRecord {
        OAuthTokenRecord {
            id: self.id,
            user_id: self.user_id,
            server_id: self.server_id,
            expires_at: self.expires_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}
