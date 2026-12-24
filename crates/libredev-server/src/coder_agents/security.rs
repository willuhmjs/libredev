//! Verified producers and broker-only opening for coder-agents secrets.
//!
//! Stores seal new lease, attachment, MCP, PKCE, and OAuth material with the
//! deployment keyring. Public projections contain metadata only. This module
//! is the sole runtime opening boundary; it never falls back to plaintext or
//! caller-supplied ciphertext.

use std::{collections::BTreeMap, fmt, sync::Arc};

use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use libredev_types::coder_agents::{
    ChatAttachment, ChatEventKind, ChatRun, ChatRunStatus, WriteOnlySecret,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::store::{
    AttachmentRow, CoderAgentStore, CredentialRecord, McpCredentialRow, OAuthStateRecord,
    OAuthStateRow, OAuthTokenRecord, OAuthTokenRow, RunRow, StoreError,
};

pub const VERSION_PREFIX_LEN: usize = 4;
pub const OPAQUE_TOKEN_BYTES: usize = 32;
pub const OPAQUE_TOKEN_HEX_LEN: usize = 64;
pub const MAX_SECRET_BYTES: usize = 16 * 1024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Zeroizing arbitrary-byte content for attachment producers.
#[derive(Clone, PartialEq, Eq)]
pub struct WriteOnlyBytes(Vec<u8>);

impl WriteOnlyBytes {
    #[must_use]
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Broker-only byte access. Public projections never call this method.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for WriteOnlyBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::from_bytes(value)
    }
}

impl Drop for WriteOnlyBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl std::fmt::Debug for WriteOnlyBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WriteOnlyBytes(<redacted>)")
    }
}

impl std::fmt::Display for WriteOnlyBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

/// Plaintext MCP static-header producer input. The store encrypts it before
/// persistence and returns only credential metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct McpCredentialInput {
    pub label: String,
    pub headers: WriteOnlySecret,
}

impl std::fmt::Debug for McpCredentialInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpCredentialInput")
            .field("label", &self.label)
            .field("headers", &"<redacted>")
            .finish()
    }
}

/// Producer result for OAuth begin. `state` is write-only and redacted; the
/// metadata record is safe for ordinary projections.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthStateWriteResult {
    pub record: OAuthStateRecord,
    pub state: WriteOnlySecret,
}

impl std::fmt::Debug for OAuthStateWriteResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuthStateWriteResult")
            .field("record", &self.record)
            .field("state", &"<redacted>")
            .finish()
    }
}

/// Broker-only sealed lease row. Ciphertext is private and redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedLease {
    pub(crate) id: Uuid,
    pub(crate) record: ChatRun,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) key_version: i32,
}

impl SealedLease {
    pub(crate) fn new(row: RunRow) -> Result<Self, StoreError> {
        let record = row.to_dto()?;
        Ok(Self {
            id: row.id,
            record,
            ciphertext: row.lease_token_ciphertext.unwrap_or_default(),
            key_version: row.lease_key_version.unwrap_or(0),
        })
    }

    #[must_use]
    pub const fn record(&self) -> &ChatRun {
        &self.record
    }
}

impl std::fmt::Debug for SealedLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedLease")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("ciphertext", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Broker-only sealed attachment row.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedAttachment {
    pub(crate) id: Uuid,
    pub(crate) record: ChatAttachment,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) key_version: i32,
}

impl SealedAttachment {
    pub(crate) fn new(row: AttachmentRow) -> Self {
        let record = row.to_dto();
        Self {
            id: row.id,
            record,
            ciphertext: row.ciphertext,
            key_version: row.key_version,
        }
    }

    #[must_use]
    pub const fn record(&self) -> &ChatAttachment {
        &self.record
    }
}

impl std::fmt::Debug for SealedAttachment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedAttachment")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("ciphertext", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Broker-only sealed MCP credential row.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedMcpCredential {
    pub(crate) id: Uuid,
    pub(crate) record: CredentialRecord,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) key_version: i32,
}

impl SealedMcpCredential {
    pub(crate) fn new(row: McpCredentialRow) -> Self {
        let record = row.to_record();
        Self {
            id: row.id,
            record,
            ciphertext: row.ciphertext,
            key_version: row.key_version,
        }
    }

    #[must_use]
    pub const fn record(&self) -> &CredentialRecord {
        &self.record
    }
}

impl std::fmt::Debug for SealedMcpCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedMcpCredential")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("ciphertext", &"<redacted>")
            .field("key_version", &self.key_version)
            .finish()
    }
}

/// Broker-only sealed OAuth state/PKCE row.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedOAuthState {
    pub(crate) id: Uuid,
    pub(crate) record: OAuthStateRecord,
    pub(crate) pkce_ciphertext: Vec<u8>,
    pub(crate) pkce_key_version: i32,
}

impl SealedOAuthState {
    pub(crate) fn new(row: OAuthStateRow) -> Self {
        let record = row.to_record();
        Self {
            id: row.id,
            record,
            pkce_ciphertext: row.pkce_verifier_ciphertext,
            pkce_key_version: row.pkce_key_version,
        }
    }

    #[must_use]
    pub const fn record(&self) -> &OAuthStateRecord {
        &self.record
    }
}

impl std::fmt::Debug for SealedOAuthState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedOAuthState")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("pkce_ciphertext", &"<redacted>")
            .field("pkce_key_version", &self.pkce_key_version)
            .finish()
    }
}

/// Broker-only sealed OAuth access/refresh token row.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedOAuthToken {
    pub(crate) id: Uuid,
    pub(crate) record: OAuthTokenRecord,
    pub(crate) access_ciphertext: Vec<u8>,
    pub(crate) access_key_version: i32,
    pub(crate) refresh_ciphertext: Option<Vec<u8>>,
    pub(crate) refresh_key_version: Option<i32>,
}

impl SealedOAuthToken {
    pub(crate) fn new(row: OAuthTokenRow) -> Self {
        let record = row.to_record();
        Self {
            id: row.id,
            record,
            access_ciphertext: row.access_token_ciphertext,
            access_key_version: row.access_key_version,
            refresh_ciphertext: row.refresh_token_ciphertext,
            refresh_key_version: row.refresh_key_version,
        }
    }

    #[must_use]
    pub const fn record(&self) -> &OAuthTokenRecord {
        &self.record
    }
}

impl std::fmt::Debug for SealedOAuthToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedOAuthToken")
            .field("id", &self.id)
            .field("record", &self.record)
            .field("access_ciphertext", &"<redacted>")
            .field("access_key_version", &self.access_key_version)
            .field("refresh_ciphertext", &"<redacted>")
            .field("refresh_key_version", &self.refresh_key_version)
            .finish()
    }
}

/// Decrypted OAuth tokens confined to the runtime broker.
pub struct RuntimeOAuthTokens {
    pub access_token: WriteOnlySecret,
    pub refresh_token: Option<WriteOnlySecret>,
}

impl std::fmt::Debug for RuntimeOAuthTokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeOAuthTokens")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

pub(crate) fn require_keyring(keyring: &Option<Arc<Keyring>>) -> Result<&Arc<Keyring>, StoreError> {
    keyring
        .as_ref()
        .ok_or_else(|| StoreError::Internal("durable keyring required".to_owned()))
}

/// Seal with a version prefix and row/purpose/version-bound HKDF-AES-GCM AAD.
pub(crate) fn seal(
    keyring: &Arc<Keyring>,
    table: &str,
    row_id: Uuid,
    purpose: Purpose,
    plaintext: &[u8],
) -> Result<(i32, Vec<u8>), StoreError> {
    let row_id_text = row_id.to_string();
    let envelope = keyring
        .encrypt(Context::new(table, &row_id_text, purpose), plaintext)
        .map_err(|_| StoreError::Internal("secret encryption failed".to_owned()))?;
    let (key_version, ciphertext) = envelope.into_parts();
    let column_version = i32::try_from(key_version)
        .map_err(|_| StoreError::Internal("key version overflow".to_owned()))?;
    let mut stored = Vec::with_capacity(VERSION_PREFIX_LEN + ciphertext.len());
    stored.extend_from_slice(&key_version.to_be_bytes());
    stored.extend_from_slice(&ciphertext);
    Ok((column_version, stored))
}

/// Open a sealed value and authenticate table, row, purpose, prefix, mirror,
/// and keyring AAD. Errors never include ciphertext or plaintext.
pub(crate) fn open_sealed(
    keyring: &Arc<Keyring>,
    table: &str,
    row_id: Uuid,
    purpose: Purpose,
    ciphertext: &[u8],
    mirror_version: i32,
) -> Result<Vec<u8>, StoreError> {
    if mirror_version <= 0
        || ciphertext.len() < VERSION_PREFIX_LEN + libredev_crypto::envelope::MIN_CIPHERTEXT_LEN
    {
        return Err(StoreError::Invalid("invalid sealed value".to_owned()));
    }
    let prefix_version = u32::from_be_bytes(
        ciphertext[..VERSION_PREFIX_LEN]
            .try_into()
            .map_err(|_| StoreError::Invalid("invalid sealed value".to_owned()))?,
    );
    if prefix_version != mirror_version.cast_unsigned() {
        return Err(StoreError::Invalid(
            "sealed key-version mirror mismatch".to_owned(),
        ));
    }
    let envelope = Envelope::from_parts(prefix_version, ciphertext[VERSION_PREFIX_LEN..].to_vec())
        .map_err(|_| StoreError::Invalid("invalid sealed value".to_owned()))?;
    let row_id_text = row_id.to_string();
    keyring
        .decrypt(&envelope, Context::new(table, &row_id_text, purpose))
        .map_err(|_| StoreError::Internal("sealed value authentication failed".to_owned()))
}

pub(crate) fn random_token() -> Result<WriteOnlySecret, StoreError> {
    let bytes = libredev_crypto::rng::random::<OPAQUE_TOKEN_BYTES>()
        .map_err(|_| StoreError::Internal("operating system entropy unavailable".to_owned()))?;
    Ok(WriteOnlySecret::from_string(hex::encode(bytes)))
}

pub(crate) fn validate_opaque_token(value: &str) -> Result<(), StoreError> {
    if value.len() != OPAQUE_TOKEN_HEX_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(StoreError::Invalid(
            "expected a 64-character lowercase hexadecimal opaque token".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn hash_state(raw_state: &str) -> Result<String, StoreError> {
    validate_opaque_token(raw_state)?;
    Ok(hex::encode(Sha256::digest(raw_state.as_bytes())))
}

pub(crate) fn validate_secret(value: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > MAX_SECRET_BYTES || value.as_bytes().contains(&0) {
        return Err(StoreError::Invalid("invalid secret value".to_owned()));
    }
    Ok(())
}

pub(crate) fn normalize_mcp_headers(value: &str) -> Result<String, StoreError> {
    validate_secret(value)?;
    let headers: BTreeMap<String, String> = serde_json::from_str(value)
        .map_err(|_| StoreError::Invalid("MCP headers are not a string map".to_owned()))?;
    if headers.keys().any(|name| {
        name.is_empty()
            || name.len() > 256
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return Err(StoreError::Invalid("invalid MCP header name".to_owned()));
    }
    serde_json::to_string(&headers)
        .map_err(|_| StoreError::Invalid("MCP headers cannot be normalized".to_owned()))
}

pub(crate) fn validate_lease_owner(owner: Option<&str>) -> Result<(), StoreError> {
    let Some(owner) = owner else {
        return Ok(());
    };
    let suffix = owner
        .strip_prefix("worker_")
        .ok_or_else(|| StoreError::Invalid("invalid lease owner format".to_owned()))?;
    let id = Uuid::parse_str(suffix)
        .map_err(|_| StoreError::Invalid("invalid lease owner format".to_owned()))?;
    if id.get_version_num() != 7 || id.to_string() != suffix {
        return Err(StoreError::Invalid(
            "lease owner must be worker_<UUIDv7>".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_error_code(code: &str) -> Result<(), StoreError> {
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        || !code.bytes().any(|byte| byte.is_ascii_alphabetic())
    {
        return Err(StoreError::Invalid(
            "invalid sanitized error code".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_redirect_uri(uri: &str) -> Result<(), StoreError> {
    if uri.is_empty() || uri.chars().any(char::is_control) {
        return Err(StoreError::Invalid("invalid redirect URI".to_owned()));
    }
    let parsed =
        url::Url::parse(uri).map_err(|_| StoreError::Invalid("invalid redirect URI".to_owned()))?;
    if parsed.username().len() > 0 || parsed.password().is_some() {
        return Err(StoreError::Invalid(
            "redirect URI must not contain userinfo".to_owned(),
        ));
    }
    Ok(())
}

fn secret_from_bytes(bytes: Vec<u8>) -> Result<WriteOnlySecret, StoreError> {
    match String::from_utf8(bytes) {
        Ok(value) => Ok(WriteOnlySecret::from_string(value)),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.fill(0);
            Err(StoreError::Internal(
                "decrypted secret is not UTF-8".to_owned(),
            ))
        }
    }
}

fn json_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))
}

fn require_object<'a>(value: &'a Value) -> Result<&'a Map<String, Value>, StoreError> {
    value
        .as_object()
        .ok_or_else(|| StoreError::Invalid("event payload must be an object".to_owned()))
}

fn require_keys(object: &Map<String, Value>, allowed: &[&str]) -> Result<(), StoreError> {
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(StoreError::Invalid(
            "event payload contains an unsupported field".to_owned(),
        ));
    }
    Ok(())
}

fn required_uuid(object: &Map<String, Value>, field: &str) -> Result<Uuid, StoreError> {
    let raw = object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| StoreError::Invalid("event payload UUID is missing".to_owned()))?;
    let id = Uuid::parse_str(raw)
        .map_err(|_| StoreError::Invalid("event payload UUID is invalid".to_owned()))?;
    if id.get_version_num() != 7 {
        return Err(StoreError::Invalid(
            "event payload UUID must be UUIDv7".to_owned(),
        ));
    }
    Ok(id)
}

fn required_positive(object: &Map<String, Value>, field: &str) -> Result<i64, StoreError> {
    let value = object
        .get(field)
        .and_then(json_i64)
        .filter(|number| *number > 0)
        .ok_or_else(|| StoreError::Invalid("event payload number is invalid".to_owned()))?;
    Ok(value)
}

fn optional_positive(object: &Map<String, Value>, field: &str) -> Result<Option<i64>, StoreError> {
    object
        .get(field)
        .map(|value| {
            json_i64(value)
                .filter(|number| *number > 0)
                .ok_or_else(|| StoreError::Invalid("event payload number is invalid".to_owned()))
        })
        .transpose()
}

fn sanitize_text(value: &str) -> Result<String, StoreError> {
    if value.chars().count() > 65_536 {
        return Err(StoreError::Invalid(
            "event text exceeds the bound".to_owned(),
        ));
    }
    Ok(value
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\r' | '\t'))
        .collect())
}

fn validate_json_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() || key.len() > 256 || key.chars().any(char::is_control) {
        return Err(StoreError::Invalid("invalid event JSON key".to_owned()));
    }
    let lower = key.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "api_key",
        "access_key",
        "access_key_secret",
        "secret_key",
        "secret",
        "password",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "headers",
        "header",
        "ciphertext",
        "pkce",
        "pkce_verifier",
        "lease_token",
        "state",
        "state_hash",
        "raw",
        "upstream",
        "request_body",
        "response_body",
        "body",
        "credential",
    ];
    if FORBIDDEN.contains(&lower.as_str())
        || lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_ciphertext")
        || lower.starts_with("raw_")
        || lower.starts_with("upstream_")
        || lower.contains("password")
        || lower.contains("authorization")
        || lower.contains("pkce")
    {
        return Err(StoreError::Invalid(
            "event payload contains a credential-bearing field".to_owned(),
        ));
    }
    Ok(())
}

fn sanitize_json(value: &Value) -> Result<Value, StoreError> {
    match value {
        Value::Object(object) => {
            let mut sanitized = Map::new();
            for (key, value) in object {
                validate_json_key(key)?;
                sanitized.insert(key.clone(), sanitize_json(value)?);
            }
            Ok(Value::Object(sanitized))
        }
        Value::Array(values) => values
            .iter()
            .map(sanitize_json)
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::String(value) => Ok(Value::String(sanitize_text(value)?)),
        Value::Number(_) | Value::Bool(_) | Value::Null => Ok(value.clone()),
    }
}

/// Validate and canonicalize a normalized event payload. Unknown fields,
/// credential-bearing keys, raw upstream bodies, and malformed shapes fail
/// closed. Text control characters are removed rather than projected raw.
pub(crate) fn sanitize_event_payload(
    kind: ChatEventKind,
    payload: &Value,
) -> Result<Value, StoreError> {
    if serde_json::to_vec(payload)
        .map_err(|_| StoreError::Invalid("event payload is not serializable".to_owned()))?
        .len()
        > MAX_EVENT_PAYLOAD_BYTES
    {
        return Err(StoreError::Invalid(
            "event payload exceeds the bound".to_owned(),
        ));
    }
    let object = require_object(payload)?;
    match kind {
        ChatEventKind::Message => {
            require_keys(object, &["message_id", "message_number", "revision"])?;
            let message_id = required_uuid(object, "message_id")?;
            let message_number = required_positive(object, "message_number")?;
            let revision = optional_positive(object, "revision")?;
            let mut output = json!({"message_id": message_id, "message_number": message_number});
            if let Some(revision) = revision {
                output["revision"] = json!(revision);
            }
            Ok(output)
        }
        ChatEventKind::Status => {
            require_keys(object, &["run_id", "status", "error_code"])?;
            let run_id = required_uuid(object, "run_id")?;
            let status: ChatRunStatus = serde_json::from_value(
                object
                    .get("status")
                    .cloned()
                    .ok_or_else(|| StoreError::Invalid("run status is missing".to_owned()))?,
            )
            .map_err(|_| StoreError::Invalid("run status is invalid".to_owned()))?;
            if status == ChatRunStatus::Unknown {
                return Err(StoreError::Invalid("run status is unknown".to_owned()));
            }
            let mut output = json!({"run_id": run_id, "status": status});
            if let Some(code) = object.get("error_code") {
                let code = code
                    .as_str()
                    .ok_or_else(|| StoreError::Invalid("error code is invalid".to_owned()))?;
                validate_error_code(code)?;
                output["error_code"] = json!(code);
            }
            Ok(output)
        }
        ChatEventKind::Delta => {
            require_keys(object, &["text"])?;
            let text = object
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| StoreError::Invalid("delta text is missing".to_owned()))?;
            Ok(json!({"text": sanitize_text(text)?}))
        }
        ChatEventKind::ToolCall => {
            require_keys(object, &["tool_name", "arguments"])?;
            let tool_name = object
                .get("tool_name")
                .and_then(Value::as_str)
                .ok_or_else(|| StoreError::Invalid("tool name is missing".to_owned()))?;
            if tool_name.is_empty()
                || tool_name.len() > 256
                || tool_name.chars().any(char::is_control)
            {
                return Err(StoreError::Invalid("tool name is invalid".to_owned()));
            }
            let arguments = object
                .get("arguments")
                .ok_or_else(|| StoreError::Invalid("tool arguments are missing".to_owned()))?;
            if !arguments.is_object() {
                return Err(StoreError::Invalid(
                    "tool arguments must be an object".to_owned(),
                ));
            }
            Ok(json!({"tool_name": tool_name, "arguments": sanitize_json(arguments)?}))
        }
        ChatEventKind::ToolResult => {
            require_keys(object, &["kind", "content", "truncated"])?;
            let result_kind = object
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| StoreError::Invalid("tool result kind is missing".to_owned()))?;
            let truncated = object
                .get("truncated")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    StoreError::Invalid("tool result truncation is invalid".to_owned())
                })?;
            let content = object
                .get("content")
                .ok_or_else(|| StoreError::Invalid("tool result content is missing".to_owned()))?;
            let content = match result_kind {
                "json" => sanitize_json(content)?,
                "text" => {
                    Value::String(sanitize_text(content.as_str().ok_or_else(|| {
                        StoreError::Invalid("tool text is invalid".to_owned())
                    })?)?)
                }
                _ => {
                    return Err(StoreError::Invalid(
                        "tool result kind is invalid".to_owned(),
                    ));
                }
            };
            Ok(json!({"kind": result_kind, "content": content, "truncated": truncated}))
        }
        ChatEventKind::Error => {
            require_keys(object, &["code", "retry_after_ms"])?;
            let code = object
                .get("code")
                .and_then(Value::as_str)
                .ok_or_else(|| StoreError::Invalid("error code is missing".to_owned()))?;
            validate_error_code(code)?;
            let mut output = json!({"code": code});
            if let Some(delay) = object.get("retry_after_ms") {
                let delay = json_i64(delay)
                    .filter(|delay| *delay >= 0)
                    .ok_or_else(|| StoreError::Invalid("retry delay is invalid".to_owned()))?;
                output["retry_after_ms"] = json!(delay);
            }
            Ok(output)
        }
        ChatEventKind::Done => {
            if object.is_empty() {
                Ok(json!({}))
            } else {
                Err(StoreError::Invalid(
                    "done event payload must be empty".to_owned(),
                ))
            }
        }
        ChatEventKind::Unknown => Err(StoreError::Invalid(
            "unknown event kind cannot be persisted".to_owned(),
        )),
    }
}

/// Broker-only decryption boundary for lease, attachment, MCP, PKCE, and OAuth
/// values. Metadata methods on the store never open these values.
#[derive(Clone)]
pub struct CoderAgentSecurityBroker {
    store: Arc<dyn CoderAgentStore>,
    keyring: Option<Arc<Keyring>>,
}

impl std::fmt::Debug for CoderAgentSecurityBroker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CoderAgentSecurityBroker")
            .field("keyring", &self.keyring)
            .finish_non_exhaustive()
    }
}

impl CoderAgentSecurityBroker {
    #[must_use]
    pub fn new_shared(store: Arc<dyn CoderAgentStore>, keyring: Option<Arc<Keyring>>) -> Self {
        Self { store, keyring }
    }

    #[must_use]
    pub fn with_keyring(store: Arc<dyn CoderAgentStore>, keyring: Keyring) -> Self {
        Self::new_shared(store, Some(Arc::new(keyring)))
    }

    fn keyring(&self) -> Result<&Arc<Keyring>, StoreError> {
        require_keyring(&self.keyring)
    }

    pub async fn open_lease(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        run_id: Uuid,
    ) -> Result<WriteOnlySecret, StoreError> {
        let sealed = self
            .store
            .lease_for_runtime(organization_id, chat_id, run_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let plaintext = open_sealed(
            self.keyring()?,
            "coder_chat_runs",
            sealed.id,
            Purpose::CoderAgentLeaseToken,
            &sealed.ciphertext,
            sealed.key_version,
        )?;
        let value = secret_from_bytes(plaintext)?;
        validate_opaque_token(value.as_str())?;
        Ok(value)
    }

    pub async fn open_attachment(
        &self,
        organization_id: Uuid,
        chat_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<WriteOnlyBytes, StoreError> {
        let sealed = self
            .store
            .attachment_for_runtime(organization_id, chat_id, attachment_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let plaintext = open_sealed(
            self.keyring()?,
            "coder_attachments",
            sealed.id,
            Purpose::CoderAgentAttachment,
            &sealed.ciphertext,
            sealed.key_version,
        )?;
        let digest = hex::encode(Sha256::digest(&plaintext));
        let size = i64::try_from(plaintext.len())
            .map_err(|_| StoreError::Invalid("attachment is too large".to_owned()))?;
        if digest != sealed.record.sha256 || size != sealed.record.size_bytes.cast_signed() {
            let mut plaintext = plaintext;
            plaintext.fill(0);
            return Err(StoreError::Invalid(
                "attachment plaintext does not match its metadata".to_owned(),
            ));
        }
        Ok(WriteOnlyBytes::from_bytes(plaintext))
    }

    pub async fn open_mcp_credential(
        &self,
        organization_id: Uuid,
        server_id: Uuid,
        credential_id: Uuid,
    ) -> Result<WriteOnlySecret, StoreError> {
        let sealed = self
            .store
            .mcp_credential_for_runtime(organization_id, server_id, credential_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let plaintext = open_sealed(
            self.keyring()?,
            "mcp_credentials",
            sealed.id,
            Purpose::CoderAgentMcpCredential,
            &sealed.ciphertext,
            sealed.key_version,
        )?;
        let value = secret_from_bytes(plaintext)?;
        validate_secret(value.as_str())?;
        let headers: BTreeMap<String, String> = serde_json::from_str(value.as_str())
            .map_err(|_| StoreError::Invalid("MCP headers are not a string map".to_owned()))?;
        if headers.keys().any(|name| {
            name.is_empty()
                || name.len() > 256
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }) {
            return Err(StoreError::Invalid("invalid MCP header name".to_owned()));
        }
        Ok(value)
    }

    pub async fn open_pkce(
        &self,
        user_id: Uuid,
        server_id: Uuid,
        raw_state: &str,
    ) -> Result<WriteOnlySecret, StoreError> {
        let sealed = self
            .store
            .oauth_state_for_runtime(user_id, server_id, raw_state)
            .await?
            .ok_or(StoreError::NotFound)?;
        let plaintext = open_sealed(
            self.keyring()?,
            "mcp_oauth_states",
            sealed.id,
            Purpose::CoderAgentPkceVerifier,
            &sealed.pkce_ciphertext,
            sealed.pkce_key_version,
        )?;
        let value = secret_from_bytes(plaintext)?;
        validate_opaque_token(value.as_str())?;
        Ok(value)
    }

    pub async fn open_oauth_tokens(
        &self,
        user_id: Uuid,
        server_id: Uuid,
    ) -> Result<RuntimeOAuthTokens, StoreError> {
        let sealed = self
            .store
            .oauth_token_for_runtime(user_id, server_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let access = open_sealed(
            self.keyring()?,
            "mcp_oauth_tokens",
            sealed.id,
            Purpose::CoderAgentOAuthAccessToken,
            &sealed.access_ciphertext,
            sealed.access_key_version,
        )?;
        let access_token = secret_from_bytes(access)?;
        validate_secret(access_token.as_str())?;
        let refresh_token = match (sealed.refresh_ciphertext, sealed.refresh_key_version) {
            (Some(ciphertext), Some(version)) => {
                let plaintext = open_sealed(
                    self.keyring()?,
                    "mcp_oauth_tokens",
                    sealed.id,
                    Purpose::CoderAgentOAuthRefreshToken,
                    &ciphertext,
                    version,
                )?;
                let value = secret_from_bytes(plaintext)?;
                validate_secret(value.as_str())?;
                Some(value)
            }
            (None, None) => None,
            _ => {
                return Err(StoreError::Invalid(
                    "refresh token ciphertext/key-version pair mismatch".to_owned(),
                ));
            }
        };
        Ok(RuntimeOAuthTokens {
            access_token,
            refresh_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_values_reject_tampering_wrong_keys_versions_and_contexts() {
        let keyring = Arc::new(Keyring::new(1, [7; 32]));
        let row_id = Uuid::now_v7();
        let (version, ciphertext) = seal(
            &keyring,
            "coder_chat_runs",
            row_id,
            Purpose::CoderAgentLeaseToken,
            b"lease-canary",
        )
        .expect("seal");
        assert_eq!(
            open_sealed(
                &keyring,
                "coder_chat_runs",
                row_id,
                Purpose::CoderAgentLeaseToken,
                &ciphertext,
                version,
            )
            .expect("open"),
            b"lease-canary"
        );

        let wrong_key = Arc::new(Keyring::new(1, [8; 32]));
        assert!(
            open_sealed(
                &wrong_key,
                "coder_chat_runs",
                row_id,
                Purpose::CoderAgentLeaseToken,
                &ciphertext,
                version,
            )
            .is_err()
        );
        assert!(
            open_sealed(
                &keyring,
                "coder_chat_runs",
                row_id,
                Purpose::CoderAgentLeaseToken,
                &ciphertext,
                version + 1,
            )
            .is_err()
        );
        assert!(
            open_sealed(
                &keyring,
                "coder_chat_runs",
                Uuid::now_v7(),
                Purpose::CoderAgentLeaseToken,
                &ciphertext,
                version,
            )
            .is_err()
        );
        assert!(
            open_sealed(
                &keyring,
                "another_table",
                row_id,
                Purpose::CoderAgentLeaseToken,
                &ciphertext,
                version,
            )
            .is_err()
        );
        assert!(
            open_sealed(
                &keyring,
                "coder_chat_runs",
                row_id,
                Purpose::CoderAgentAttachment,
                &ciphertext,
                version,
            )
            .is_err()
        );

        let mut tampered = ciphertext.clone();
        tampered[VERSION_PREFIX_LEN + 1] ^= 1;
        assert!(
            open_sealed(
                &keyring,
                "coder_chat_runs",
                row_id,
                Purpose::CoderAgentLeaseToken,
                &tampered,
                version,
            )
            .is_err()
        );
    }

    #[test]
    fn event_payloads_are_canonicalized_and_secret_bearing_shapes_are_rejected() {
        let delta =
            sanitize_event_payload(ChatEventKind::Delta, &json!({"text": "hello\u{0}world"}))
                .expect("sanitize delta");
        assert_eq!(delta, json!({"text": "helloworld"}));
        assert!(
            sanitize_event_payload(ChatEventKind::Delta, &json!({"api_key": "canary"})).is_err()
        );
        assert!(
            sanitize_event_payload(ChatEventKind::Delta, &json!({"text": "ok", "raw": "body"}))
                .is_err()
        );
        assert!(sanitize_event_payload(ChatEventKind::Done, &json!({"unexpected": true})).is_err());

        let run_id = Uuid::now_v7();
        let status = sanitize_event_payload(
            ChatEventKind::Status,
            &json!({"run_id": run_id, "status": "succeeded"}),
        )
        .expect("status");
        assert_eq!(status["run_id"], json!(run_id));
        assert!(
            sanitize_event_payload(
                ChatEventKind::Status,
                &json!({"run_id": run_id, "status": "succeeded", "error_code": "not a code"}),
            )
            .is_err()
        );
        assert!(
            sanitize_event_payload(
                ChatEventKind::ToolCall,
                &json!({"tool_name": "lookup", "arguments": {"refresh_token": "canary"}}),
            )
            .is_err()
        );
    }
}
