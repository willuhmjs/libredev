//! Versioned, schema-only DTOs for the coder-agents vertical.
//!
//! [`CODER_AGENTS_ROUTE_NAMESPACE`] is documentation for the future vertical
//! namespace. This module deliberately mounts no routes and contains no
//! stores, clients, probes, or network behavior.
//!
//! IDs use UUIDv7 lowercase hyphenated strings, timestamps use RFC 3339 UTC,
//! and durations use signed integer milliseconds with an `_ms` suffix. Request
//! bodies reject unknown fields. Response bodies are explicit public
//! projections; optional response fields default when decoding older payloads
//! and are emitted as explicit nulls when absent.

use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// The only schema version currently accepted by this vertical's DTOs.
pub const CODER_AGENTS_SCHEMA_VERSION: u32 = 1;

/// Documentation-only route namespace. No route is mounted by this module.
pub const CODER_AGENTS_ROUTE_NAMESPACE: &str = "/api/v1/coder-agents/v1";

// Serde's `serialize_with` callback borrows the field value.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn serialize_schema_version_v1<S>(version: &u32, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if *version == CODER_AGENTS_SCHEMA_VERSION {
        serializer.serialize_u32(CODER_AGENTS_SCHEMA_VERSION)
    } else {
        Err(serde::ser::Error::custom(
            "coder-agents schema_version must be 1",
        ))
    }
}

fn deserialize_schema_version_v1<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let version = u32::deserialize(deserializer)?;
    if version == CODER_AGENTS_SCHEMA_VERSION {
        Ok(version)
    } else {
        Err(serde::de::Error::custom(
            "unsupported coder-agents schema_version; expected 1",
        ))
    }
}

/// Cursor-paginated response envelope for every vertical collection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "utoipa", schema(as = CoderAgentPage<T>))]
pub struct CoderAgentPage<T> {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T> Default for CoderAgentPage<T> {
    fn default() -> Self {
        Self {
            schema_version: CODER_AGENTS_SCHEMA_VERSION,
            items: Vec::new(),
            next_cursor: None,
        }
    }
}

wire_enum! {
    /// Provider adapter identifier. Unsupported future values decode as unknown.
    AiProviderType { OpenaiCompatible, Anthropic }
}

wire_enum! {
    /// Public chat lifecycle state.
    ChatStatus { Active, Archived }
}

wire_enum! {
    /// Normalized chat message role.
    ChatMessageRole { User, Assistant, System, Tool }
}

wire_enum! {
    /// Durable run state. Lease tokens are never represented by this enum or DTO.
    ChatRunStatus { Queued, Running, Succeeded, Failed, Canceled }
}

wire_enum! {
    /// Stable normalized event kind used by JSON, SSE, and WebSocket envelopes.
    ChatEventKind { Message, Delta, ToolCall, ToolResult, Status, Error, Done }
}

wire_enum! {
    /// Outbound MCP transport. Version 1 supports only Streamable HTTP.
    McpTransport { StreamableHttp }
}

wire_enum! {
    /// Credential metadata kind; plaintext is confined to write-only DTOs.
    CredentialKind { ApiKey, StaticHeaders }
}

wire_enum! {
    /// Normalized JSON or text tool result representation.
    McpToolResultKind { Json, Text }
}

wire_enum! {
    /// User-bound outbound OAuth connection state; tokens are never exposed.
    McpOAuthConnectionStatus { NotConnected, Connected, Expired }
}

/// One user or group principal and its open action strings.
///
/// Action vocabulary and resource constants belong to the later RBAC slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AclGrant {
    pub principal_id: uuid::Uuid,
    #[serde(default)]
    pub actions: Vec<String>,
}

/// Nested ACL response projection. The enclosing resource DTO carries the
/// schema version and optimistic revision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AclView {
    #[serde(default)]
    pub user_grants: Vec<AclGrant>,
    #[serde(default)]
    pub group_grants: Vec<AclGrant>,
}

/// One inbound ACL principal. Unknown fields are rejected rather than ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AclMutationGrant {
    pub principal_id: uuid::Uuid,
    #[serde(default)]
    pub actions: Vec<String>,
}

/// Nested inbound ACL replacement. The enclosing mutation carries the expected
/// revision and schema version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AclMutation {
    #[serde(default)]
    pub user_grants: Vec<AclMutationGrant>,
    #[serde(default)]
    pub group_grants: Vec<AclMutationGrant>,
}

/// Public provider model catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AiProviderModel {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: String,
    pub provider_id: uuid::Uuid,
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub enabled: bool,
}

/// Opaque organization credential metadata. No secret or ciphertext is present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AiProviderCredentialSummary {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub kind: CredentialKind,
    pub label: String,
    pub configured: bool,
    pub key_version: u32,
    #[serde(default)]
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub rotated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Opaque self-service personal provider key metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserAiProviderCredentialSummary {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    pub provider_id: uuid::Uuid,
    pub kind: CredentialKind,
    pub label: String,
    pub configured: bool,
    pub key_version: u32,
    #[serde(default)]
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub rotated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Explicit public organization provider projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AiProvider {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub owner_id: uuid::Uuid,
    pub name: String,
    pub provider_type: AiProviderType,
    pub base_url: String,
    pub enabled: bool,
    #[serde(default)]
    pub model_allowlist: Vec<String>,
    #[serde(default)]
    pub models: Vec<AiProviderModel>,
    #[serde(default)]
    pub credentials: Vec<AiProviderCredentialSummary>,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Organization provider creation body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateAiProvider {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub provider_type: AiProviderType,
    pub base_url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub model_allowlist: Vec<String>,
}

fn default_true() -> bool {
    true
}

/// Revision-checked provider update body. Provider type and ownership are immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateAiProvider {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_allowlist: Option<Vec<String>>,
}

/// Zeroizing, write-only UTF-8 credential value.
///
/// The bytes are zeroed on drop. There is intentionally no useful serde
/// serialization implementation: serializing this value always returns an
/// error, so a credential cannot accidentally be put back on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct WriteOnlySecret(Vec<u8>);

impl WriteOnlySecret {
    /// Wrap a UTF-8 secret for runtime use. Callers must not log the result.
    #[must_use]
    pub fn from_string(value: String) -> Self {
        Self(value.into_bytes())
    }

    /// Borrow the secret for the runtime credential broker only.
    ///
    /// # Panics
    ///
    /// Panics only if the private invariant that all inputs are UTF-8 is
    /// violated; deserialization and constructors both enforce that invariant.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("write-only secrets are UTF-8")
    }
}

impl From<String> for WriteOnlySecret {
    fn from(value: String) -> Self {
        Self::from_string(value)
    }
}

impl Drop for WriteOnlySecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for WriteOnlySecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WriteOnlySecret(<redacted>)")
    }
}

impl fmt::Display for WriteOnlySecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for WriteOnlySecret {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::from_string)
    }
}

/// Write-only MCP header map. Header names are metadata; every value is secret.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct WriteOnlyHeaderMap(BTreeMap<String, WriteOnlySecret>);

impl WriteOnlyHeaderMap {
    /// Convert owned header strings into zeroizing secret values.
    #[must_use]
    pub fn from_headers(headers: BTreeMap<String, String>) -> Self {
        Self(
            headers
                .into_iter()
                .map(|(name, value)| (name, WriteOnlySecret::from_string(value)))
                .collect(),
        )
    }

    /// Borrow the header map for the runtime credential broker only.
    #[must_use]
    pub fn headers(&self) -> &BTreeMap<String, WriteOnlySecret> {
        &self.0
    }
}

impl fmt::Debug for WriteOnlyHeaderMap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WriteOnlyHeaderMap")
            .field("headers", &self.0)
            .finish()
    }
}

impl fmt::Display for WriteOnlyHeaderMap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

macro_rules! impl_write_only_serialize {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl serde::Serialize for $ty {
                fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
                where
                    S: serde::Serializer,
                {
                    Err(serde::ser::Error::custom(concat!(
                        "write-only ",
                        stringify!($ty),
                        " cannot be serialized"
                    )))
                }
            }
        )+
    };
}

impl_write_only_serialize!(WriteOnlySecret, WriteOnlyHeaderMap);

/// Write-only provider credential body. It never serializes back to JSON.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CredentialWrite {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub kind: CredentialKind,
    pub label: String,
    /// Zero for initial creation; the current credential revision for rotation.
    #[serde(default)]
    pub expected_revision: u64,
    #[cfg_attr(feature = "utoipa", schema(value_type = String, write_only))]
    pub secret: WriteOnlySecret,
}

impl fmt::Debug for CredentialWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialWrite")
            .field("schema_version", &self.schema_version)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("expected_revision", &self.expected_revision)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for CredentialWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialWrite { secret: <redacted> }")
    }
}

impl_write_only_serialize!(CredentialWrite);

/// Write-only outbound MCP static-header credential body.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpCredentialWrite {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub kind: CredentialKind,
    pub label: String,
    #[cfg_attr(feature = "utoipa", schema(value_type = BTreeMap<String, String>, write_only))]
    pub headers: WriteOnlyHeaderMap,
}

impl fmt::Debug for McpCredentialWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpCredentialWrite")
            .field("schema_version", &self.schema_version)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("headers", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for McpCredentialWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("McpCredentialWrite { headers: <redacted> }")
    }
}

impl_write_only_serialize!(McpCredentialWrite);

/// Explicit public chat projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Chat {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub owner_id: uuid::Uuid,
    #[serde(default)]
    pub workspace_id: Option<uuid::Uuid>,
    pub title: String,
    pub status: ChatStatus,
    pub provider_id: uuid::Uuid,
    pub model_id: String,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Chat creation body. Organization and owner are authoritative server facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateChat {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub organization_id: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<uuid::Uuid>,
    pub title: String,
    pub provider_id: uuid::Uuid,
    pub model_id: String,
}

/// Revision-checked chat update body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateChat {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ChatStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
}

/// Public chat message projection. Attachment and skill references are IDs only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChatMessage {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub chat_id: uuid::Uuid,
    pub message_number: u64,
    pub role: ChatMessageRole,
    pub content: String,
    #[serde(default)]
    pub attachment_ids: Vec<uuid::Uuid>,
    #[serde(default)]
    pub skill_ids: Vec<uuid::Uuid>,
    #[serde(default)]
    pub run_id: Option<uuid::Uuid>,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// User message creation body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateChatMessage {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub content: String,
    #[serde(default)]
    pub attachment_ids: Vec<uuid::Uuid>,
    #[serde(default)]
    pub skill_ids: Vec<uuid::Uuid>,
}

/// Revision-checked optimistic message edit body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateChatMessage {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_ids: Option<Vec<uuid::Uuid>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_ids: Option<Vec<uuid::Uuid>>,
}

/// Public durable run projection. Lease tokens and upstream secrets are excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChatRun {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub chat_id: uuid::Uuid,
    pub message_id: uuid::Uuid,
    pub status: ChatRunStatus,
    pub provider_id: uuid::Uuid,
    pub model_id: String,
    pub attempts: u32,
    #[serde(default)]
    pub lease_owner: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub error_code: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub completed_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Versioned normalized stream envelope. `data` must be a sanitized public
/// payload, never a raw upstream body or credential-bearing header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChatEventFrame {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: u64,
    pub event: ChatEventKind,
    pub data: serde_json::Value,
}

/// Chat ACL response envelope with its own optimistic revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChatAclView {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub chat_id: uuid::Uuid,
    pub acl: AclView,
    pub revision: u64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Revision-checked chat ACL replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChatAclMutation {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    pub acl: AclMutation,
}

/// Metadata-only attachment projection; no bytes or ciphertext are included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChatAttachment {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub chat_id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub owner_id: uuid::Uuid,
    pub filename: String,
    pub media_type: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Upload result metadata. Raw download bytes are intentionally not a JSON DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AttachmentUploadReceipt {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub attachment: ChatAttachment,
    pub duplicate: bool,
}

/// Explicit public outbound MCP server projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpServer {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub owner_id: uuid::Uuid,
    pub name: String,
    pub url: String,
    pub transport: McpTransport,
    pub enabled: bool,
    pub timeout_ms: i64,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Outbound MCP server creation body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateMcpServer {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub url: String,
    pub transport: McpTransport,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<i64>,
}

/// Revision-checked MCP server update body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateMcpServer {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<i64>,
}

/// Public tool catalog entry. Input schema is normalized metadata only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpTool {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub server_id: uuid::Uuid,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub input_schema: serde_json::Value,
    pub allowlisted: bool,
}

/// Allowlisted tool invocation body. No credentials or raw upstream body fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpToolCallRequest {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub tool_name: String,
    pub arguments: serde_json::Value,
}

/// Normalized, size-capped tool result. `content` is JSON or a text JSON string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpToolCallResult {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub server_id: uuid::Uuid,
    pub tool_name: String,
    pub kind: McpToolResultKind,
    pub content: serde_json::Value,
    pub truncated: bool,
    #[serde(default)]
    pub error_code: Option<String>,
}

/// Opaque MCP credential metadata; headers, values, tokens, and ciphertext excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpCredentialSummary {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub server_id: uuid::Uuid,
    pub kind: CredentialKind,
    pub label: String,
    pub configured: bool,
    pub key_version: u32,
    #[serde(default)]
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub rotated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// User-bound OAuth status only; access and refresh tokens are never fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpOAuthStatus {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub server_id: uuid::Uuid,
    pub status: McpOAuthConnectionStatus,
    pub connected: bool,
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Outbound MCP server ACL response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpServerAclView {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub server_id: uuid::Uuid,
    pub acl: AclView,
    pub revision: u64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Revision-checked outbound MCP server ACL replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct McpServerAclMutation {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    pub acl: AclMutation,
}

/// Personal instruction skill projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserSkill {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    pub name: String,
    pub description: String,
    pub content: String,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Organization instruction skill projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationSkill {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    pub owner_id: uuid::Uuid,
    pub name: String,
    pub description: String,
    pub content: String,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Personal skill creation body; content is bounded instruction text, not code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateUserSkill {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub content: String,
}

/// Revision-checked personal skill update body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateUserSkill {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Organization skill creation body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateOrganizationSkill {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub organization_id: uuid::Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub content: String,
}

/// Revision-checked organization skill update body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateOrganizationSkill {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Organization skill defaults with optimistic concurrency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SkillSettings {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub organization_id: uuid::Uuid,
    #[serde(default)]
    pub enabled_skill_ids: Vec<uuid::Uuid>,
    pub default_instructions: String,
    pub revision: u64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Full organization skill-settings replacement with expected revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateSkillSettings {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default)]
    pub enabled_skill_ids: Vec<uuid::Uuid>,
    pub default_instructions: String,
}

/// Per-user, per-organization skill preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SkillPreference {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub user_id: uuid::Uuid,
    pub organization_id: uuid::Uuid,
    #[serde(default)]
    pub enabled_skill_ids: Vec<uuid::Uuid>,
    pub instructions: String,
    pub revision: u64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Full per-user skill-preference replacement with expected revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateSkillPreference {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    #[serde(default)]
    pub enabled_skill_ids: Vec<uuid::Uuid>,
    pub instructions: String,
}

/// Organization skill ACL response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationSkillAclView {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub skill_name: String,
    pub acl: AclView,
    pub revision: u64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Revision-checked organization skill ACL replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OrganizationSkillAclMutation {
    #[serde(
        serialize_with = "serialize_schema_version_v1",
        deserialize_with = "deserialize_schema_version_v1"
    )]
    pub schema_version: u32,
    pub expected_revision: u64,
    pub acl: AclMutation,
}
