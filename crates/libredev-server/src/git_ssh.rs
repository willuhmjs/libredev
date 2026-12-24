//! Per-user Git SSH keys.
//!
//! A user owns one Ed25519 keypair in `ssh_keys`. The public half is safe for
//! owner/RBAC read routes; the private half is sealed with the deployment
//! envelope keyring before it reaches SQL. The text envelope is
//! `ldv1.<key-version>.<base64(ciphertext)>`, so the existing table needs no
//! schema change. Associated data binds the table, stable user UUID, purpose,
//! and key version. Agent delivery is the only plaintext private-key read and
//! authenticates the agent token before joining the complete workspace chain.

use std::fmt;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use sqlx::{PgConnection, PgPool, Row as _};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    audit::{AuditAction, AuditEvent, AuditResource, AuditResourceType},
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource, resources},
    secrets::SecretText,
};

const TABLE_NAME: &str = "ssh_keys";
const ENVELOPE_PREFIX: &str = "ldv1.";
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
const KEY_TYPE: &[u8] = b"ssh-ed25519";
const PRIVATE_KEY_HEADER: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
const PRIVATE_KEY_FOOTER: &str = "-----END OPENSSH PRIVATE KEY-----\n";

/// Errors never contain plaintext private keys or ciphertext bodies.
#[derive(Debug, Error)]
pub enum GitSshError {
    #[error("operating system entropy is unavailable")]
    Entropy(#[from] getrandom::Error),
    #[error("Git SSH key envelope operation failed: {0}")]
    Crypto(String),
    #[error("Git SSH key storage failed: {0}")]
    Database(#[from] sqlx::Error),
    #[error("stored Git SSH key is malformed or does not match its public key")]
    InvalidStoredKey,
    #[error("Git SSH key format is invalid")]
    InvalidFormat,
    #[error("Git SSH key not found")]
    NotFound,
}

impl From<GitSshError> for ApiError {
    fn from(error: GitSshError) -> Self {
        if matches!(error, GitSshError::NotFound) {
            return ApiError::from(
                libredev_common::Error::not_found()
                    .with_detail("This user does not have a Git SSH key yet."),
            );
        }
        tracing::warn!(%error, "Git SSH key operation failed");
        ApiError::from(
            libredev_common::Error::internal("The Git SSH key request could not be completed.")
                .with_detail(error.to_string()),
        )
    }
}

/// Public key metadata. This type deliberately has no private-key field.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct GitSshKey {
    pub user_id: Uuid,
    pub public_key: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A newly generated pair. Debug output never exposes the private PEM.
pub struct GeneratedKeyPair {
    pub private_key: SecretText,
    pub public_key: String,
}

impl fmt::Debug for GeneratedKeyPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeneratedKeyPair")
            .field("public_key", &self.public_key)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

/// Agent-only response. Its serializer is the sole intentional plaintext
/// private-key exit in this module; Debug remains redacted.
pub struct AgentGitSshKey {
    pub public_key: String,
    pub private_key: SecretText,
}

impl fmt::Debug for AgentGitSshKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentGitSshKey")
            .field("public_key", &self.public_key)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

impl Serialize for AgentGitSshKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("AgentGitSshKey", 2)?;
        state.serialize_field("public_key", &self.public_key)?;
        state.serialize_field("private_key", self.private_key.expose())?;
        state.end()
    }
}

struct StoredKey {
    user_id: Uuid,
    private_key: String,
    public_key: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl fmt::Debug for StoredKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredKey")
            .field("user_id", &self.user_id)
            .field("private_key", &"[redacted]")
            .field("public_key", &self.public_key)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Mount the owner/RBAC public-key routes relative to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/users/{user}/gitsshkey",
        get(get_public_key_handler).put(regenerate_key_handler),
    )
}

fn pool(state: &AppState) -> ApiResult<&PgPool> {
    state.db.as_ref().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "The Git SSH key API requires a database connection.",
        ))
    })
}

fn keyring(state: &AppState) -> ApiResult<std::sync::Arc<Keyring>> {
    state
        .secrets
        .as_ref()
        .map(|secrets| secrets.keyring())
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::unavailable(
                "The deployment envelope keyring is not configured; Git SSH keys are unavailable.",
            ))
        })
}

/// Create a key inside the caller's user-creation transaction. The `ON
/// CONFLICT DO NOTHING` write makes a replayed creation hook non-destructive.
///
/// This inherent `AppState` method keeps path-included user test harnesses
/// source-compatible without exposing the key module's internals to them.
#[doc(hidden)]
impl AppState {
    pub async fn ensure_git_ssh_key_for_new_user(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
    ) -> ApiResult<()> {
        let keyring = keyring(self)?;
        ensure_key_tx(conn, &keyring, user_id)
            .await
            .map_err(ApiError::from)
    }

    /// Ensure a key for an already-created user (the bootstrap HTTP path).
    /// Pool-less development assemblies have no `ssh_keys` table and skip the
    /// durable write; durable assemblies must have the envelope keyring.
    #[doc(hidden)]
    pub async fn ensure_git_ssh_key(&self, user_id: Uuid) -> ApiResult<()> {
        if self.db.is_none() || self.secrets.is_none() {
            return Ok(());
        }
        let db = pool(self)?;
        let keyring = keyring(self)?;
        let mut tx = db.begin().await.map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not start Git SSH key creation.")
                    .with_detail(error.to_string()),
            )
        })?;
        ensure_key_tx(&mut tx, &keyring, user_id)
            .await
            .map_err(ApiError::from)?;
        tx.commit().await.map_err(|error| {
            ApiError::from(
                libredev_common::Error::internal("Could not commit Git SSH key creation.")
                    .with_detail(error.to_string()),
            )
        })
    }
}

/// Insert a key only when the user does not already have one.
#[doc(hidden)]
pub async fn ensure_key_tx(
    conn: &mut PgConnection,
    keyring: &Keyring,
    user_id: Uuid,
) -> Result<(), GitSshError> {
    let present =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM ssh_keys WHERE user_id = $1)")
            .bind(user_id)
            .fetch_one(&mut *conn)
            .await?;
    if present {
        return Ok(());
    }
    let pair = generate()?;
    let sealed = seal_private(keyring, user_id, &pair.private_key)?;
    sqlx::query(
        "INSERT INTO ssh_keys (user_id, private_key, public_key, created_at, updated_at) \
         VALUES ($1, $2, $3, now(), now()) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(sealed)
    .bind(&pair.public_key)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn get_public_key_handler(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
) -> ApiResult<Json<GitSshKey>> {
    // Self-addressed requests evaluate the narrow personal verb through
    // the engine (the resolve-layer self-service floor carries ordinary
    // members) behind the `read_personal` credential gate; foreign targets
    // keep the generic `read` gate plus the ordinary-verb user RBAC. Either
    // way empty-scope credentials fail closed and sessions (which carry
    // `libredev:all`) are unaffected.
    let db = pool(&state)?;
    let target = resolve_user(db, &raw, auth.user.id).await?;
    require_public_read_scope(&auth, target == auth.user.id)?;
    authorize_public(&authz, &auth, target, Action::ReadPersonal, Action::Read)?;
    let key = public_key(db, target).await?;
    Ok(Json(key))
}

async fn regenerate_key_handler(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(raw): Path<String>,
    parts: Parts,
) -> ApiResult<Json<GitSshKey>> {
    // Personal-data write gate (see `get_public_key_handler` for the
    // self/foreign split): full sessions pass, personal-write PATs carry
    // `update_personal`, and empty/read-only credentials fail closed before
    // any key material is touched.
    let db = pool(&state)?;
    let target = resolve_user(db, &raw, auth.user.id).await?;
    require_public_write_scope(&auth, target == auth.user.id)?;
    authorize_public(
        &authz,
        &auth,
        target,
        Action::UpdatePersonal,
        Action::Update,
    )?;
    let keyring = keyring(&state)?;
    let mut tx = db.begin().await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not start Git SSH key regeneration.")
                .with_detail(error.to_string()),
        )
    })?;
    let key = regenerate_tx(&mut tx, &keyring, target).await?;
    // Audit only the mutation and its owner. Neither plaintext nor ciphertext
    // key material is put in the event or its diff.
    let event = AuditEvent::from_auth(
        &parts,
        &auth,
        AuditAction::Write,
        AuditResource::new(AuditResourceType::GitSshKey, target.to_string())
            .with_target(target.to_string()),
    )
    .with_additional(serde_json::json!({ "user_id": target, "regenerated": true }));
    crate::users::record_audit_tx(&state.audit, &mut tx, &event).await?;
    tx.commit().await.map_err(|error| {
        ApiError::from(
            libredev_common::Error::internal("Could not commit Git SSH key regeneration.")
                .with_detail(error.to_string()),
        )
    })?;
    Ok(Json(key))
}

/// Credential gate for the public-key read surface: self-addressed reads
/// require the narrow `read_personal` literal, foreign reads keep the
/// generic `read` gate that predates the personal switch-over.
fn require_public_read_scope(auth: &AuthContext, self_target: bool) -> ApiResult<()> {
    if self_target {
        auth.require_scope("read_personal")
    } else {
        auth.require_scope("read")
    }
}

/// Credential gate for the keypair-mutating surface: self-addressed writes
/// require `update_personal`, foreign writes keep the generic `update` gate.
fn require_public_write_scope(auth: &AuthContext, self_target: bool) -> ApiResult<()> {
    if self_target {
        auth.require_scope("update_personal")
    } else {
        auth.require_scope("update")
    }
}

/// RBAC for the public-key surface. Self-addressed requests evaluate the
/// personal verb (`Action::ReadPersonal`/`Action::UpdatePersonal`) against
/// the user resource with the actor attached as owner — the resolve-layer
/// [`crate::authorization::resolve::personal_self_service_floor`] carries
/// ordinary members on their own row, and the engine still intersects the
/// verdict with the credential's token scope. Foreign targets keep the
/// ordinary-verb user-row RBAC unchanged. The credential-scope gate is
/// applied by the handlers before this runs.
fn authorize_public(
    authz: &Authorizer,
    auth: &AuthContext,
    target: Uuid,
    self_action: Action,
    foreign_action: Action,
) -> ApiResult<()> {
    let resource = Resource::new(resources::USER).with_id(target);
    if target == auth.user.id {
        return authz.require(self_action, &resource.with_owner(auth.user.id).in_any_org());
    }
    authz.require(foreign_action, &resource.in_any_org())
}

async fn resolve_user(db: &PgPool, raw: &str, authenticated: Uuid) -> ApiResult<Uuid> {
    if raw == "me" {
        return Ok(authenticated);
    }
    if let Ok(id) = raw.parse::<Uuid>() {
        let found = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(|error| ApiError::from(GitSshError::Database(error)))?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
        return Ok(found);
    }
    let found = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL",
    )
    .bind(raw)
    .fetch_optional(db)
    .await
    .map_err(|error| ApiError::from(GitSshError::Database(error)))?
    .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    Ok(found)
}

async fn public_key(db: &PgPool, user_id: Uuid) -> Result<GitSshKey, GitSshError> {
    sqlx::query_as::<_, GitSshKey>(
        "SELECT user_id, public_key, created_at, updated_at FROM ssh_keys WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or(GitSshError::NotFound)
}

async fn regenerate_tx(
    conn: &mut PgConnection,
    keyring: &Keyring,
    user_id: Uuid,
) -> Result<GitSshKey, GitSshError> {
    let pair = generate()?;
    let sealed = seal_private(keyring, user_id, &pair.private_key)?;
    sqlx::query_as::<_, GitSshKey>(
        "INSERT INTO ssh_keys (user_id, private_key, public_key, created_at, updated_at) \
         VALUES ($1, $2, $3, now(), now()) \
         ON CONFLICT (user_id) DO UPDATE SET \
             private_key = EXCLUDED.private_key, \
             public_key = EXCLUDED.public_key, \
             updated_at = now() \
         RETURNING user_id, public_key, created_at, updated_at",
    )
    .bind(user_id)
    .bind(sealed)
    .bind(&pair.public_key)
    .fetch_one(&mut *conn)
    .await
    .map_err(Into::into)
}

/// Agent-authenticated `GET /agent/gitsshkey`. The SQL join is intentionally
/// repeated here rather than trusting a caller-supplied user/workspace id.
pub(crate) async fn agent_key_handler(
    State(state): State<AppState>,
    agent: crate::agents::AuthenticatedAgent,
) -> ApiResult<Response> {
    let db = pool(&state)?;
    let keyring = keyring(&state)?;
    let context = &agent.context;
    let stored =
        agent_stored_key(db, context.agent_id, context.workspace_id, context.owner_id).await?;
    let private_key = open_private(&keyring, stored.user_id, &stored.private_key)?;
    validate_pair(&private_key, &stored.public_key)?;
    let key = AgentGitSshKey {
        public_key: stored.public_key,
        private_key,
    };
    // Private key material must not be cached by a browser, proxy, or agent
    // HTTP client, including when a request is replayed.
    Ok((
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(key),
    )
        .into_response())
}

async fn agent_stored_key(
    db: &PgPool,
    agent_id: Uuid,
    workspace_id: Uuid,
    owner_id: Uuid,
) -> Result<StoredKey, GitSshError> {
    let row = sqlx::query(
        "SELECT k.user_id, k.private_key, k.public_key, k.created_at, k.updated_at \
         FROM ssh_keys k \
         JOIN workspaces w ON w.id = $2 AND w.owner_id = k.user_id AND w.deleted_at IS NULL \
         JOIN workspace_agents a ON a.id = $3 AND a.deleted_at IS NULL \
         JOIN workspace_resources r ON r.id = a.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id AND wb.workspace_id = w.id \
         WHERE k.user_id = $1",
    )
    .bind(owner_id)
    .bind(workspace_id)
    .bind(agent_id)
    .fetch_optional(db)
    .await?
    .ok_or(GitSshError::NotFound)?;
    Ok(StoredKey {
        user_id: row.try_get("user_id")?,
        private_key: row.try_get("private_key")?,
        public_key: row.try_get("public_key")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn seal_private(
    keyring: &Keyring,
    user_id: Uuid,
    private_key: &SecretText,
) -> Result<String, GitSshError> {
    let row = user_id.to_string();
    let envelope = keyring
        .encrypt(
            Context::new(TABLE_NAME, &row, Purpose::GitSshPrivateKey),
            private_key.expose().as_bytes(),
        )
        .map_err(|error| GitSshError::Crypto(error.to_string()))?;
    let (version, ciphertext) = envelope.into_parts();
    Ok(format!(
        "{ENVELOPE_PREFIX}{version}.{}",
        STANDARD.encode(ciphertext)
    ))
}

fn open_private(keyring: &Keyring, user_id: Uuid, stored: &str) -> Result<SecretText, GitSshError> {
    let rest = stored
        .strip_prefix(ENVELOPE_PREFIX)
        .ok_or(GitSshError::InvalidStoredKey)?;
    let (version, body) = rest.split_once('.').ok_or(GitSshError::InvalidStoredKey)?;
    let version = version
        .parse::<u32>()
        .map_err(|_| GitSshError::InvalidStoredKey)?;
    let ciphertext = STANDARD
        .decode(body)
        .map_err(|_| GitSshError::InvalidStoredKey)?;
    let envelope = Envelope::from_parts(version, ciphertext)
        .map_err(|error| GitSshError::Crypto(error.to_string()))?;
    let row = user_id.to_string();
    let plaintext = keyring
        .decrypt(
            &envelope,
            Context::new(TABLE_NAME, &row, Purpose::GitSshPrivateKey),
        )
        .map_err(|error| GitSshError::Crypto(error.to_string()))?;
    let plaintext = String::from_utf8(plaintext).map_err(|_| GitSshError::InvalidStoredKey)?;
    Ok(SecretText::new(plaintext))
}

/// Generate an unencrypted OpenSSH Ed25519 private key and its authorized-key
/// public half. The private PEM is encrypted by the storage layer, never by
/// the OpenSSH format itself. The seed and check bytes come from the OS CSPRNG
/// on every call (spec 18 item 1).
pub fn generate() -> Result<GeneratedKeyPair, GitSshError> {
    let mut seed = [0_u8; 32];
    let mut check = [0_u8; 4];
    getrandom::fill(&mut seed)?;
    getrandom::fill(&mut check)?;
    let check = u32::from_be_bytes(check);
    render_keypair(seed, check)
}

/// Pure OpenSSH wire-format rendering of a keypair from caller-provided key
/// bytes; it draws no entropy itself. `generate()` feeds it `getrandom`
/// material; the in-file test fixtures pass fixed parts to pin the format.
fn render_keypair(seed: [u8; 32], check: u32) -> Result<GeneratedKeyPair, GitSshError> {
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let public_blob = public_blob(&public)?;
    let mut private64 = Vec::with_capacity(64);
    private64.extend_from_slice(&seed);
    private64.extend_from_slice(&public);

    let mut private_section = Vec::new();
    private_section.extend_from_slice(&check.to_be_bytes());
    private_section.extend_from_slice(&check.to_be_bytes());
    put_string(&mut private_section, KEY_TYPE)?;
    put_string(&mut private_section, &public)?;
    put_string(&mut private_section, &private64)?;
    put_string(&mut private_section, b"")?;
    let padding = (8 - (private_section.len() % 8)) % 8;
    for index in 0..padding {
        private_section.push(u8::try_from(index + 1).map_err(|_| GitSshError::InvalidFormat)?);
    }

    let mut message = Vec::new();
    message.extend_from_slice(OPENSSH_MAGIC);
    put_string(&mut message, b"none")?;
    put_string(&mut message, b"none")?;
    put_string(&mut message, b"")?;
    message.extend_from_slice(&1_u32.to_be_bytes());
    put_string(&mut message, &public_blob)?;
    put_string(&mut message, &private_section)?;

    let public_key = format!("ssh-ed25519 {}\n", STANDARD.encode(&public_blob));
    let private_key = SecretText::new(encode_pem(&message)?);
    Ok(GeneratedKeyPair {
        private_key,
        public_key,
    })
}

fn public_blob(public: &[u8; 32]) -> Result<Vec<u8>, GitSshError> {
    let mut blob = Vec::new();
    put_string(&mut blob, KEY_TYPE)?;
    put_string(&mut blob, public)?;
    Ok(blob)
}

fn put_string(output: &mut Vec<u8>, value: &[u8]) -> Result<(), GitSshError> {
    let len = u32::try_from(value.len()).map_err(|_| GitSshError::InvalidFormat)?;
    output.extend_from_slice(&len.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn encode_pem(message: &[u8]) -> Result<String, GitSshError> {
    let encoded = STANDARD.encode(message);
    let mut pem = String::from(PRIVATE_KEY_HEADER);
    for chunk in encoded.as_bytes().chunks(70) {
        let line = std::str::from_utf8(chunk).map_err(|_| GitSshError::InvalidFormat)?;
        pem.push_str(line);
        pem.push('\n');
    }
    pem.push_str(PRIVATE_KEY_FOOTER);
    Ok(pem)
}

fn decode_pem(pem: &str) -> Result<Vec<u8>, GitSshError> {
    let body = pem
        .strip_prefix(PRIVATE_KEY_HEADER)
        .and_then(|rest| rest.strip_suffix(PRIVATE_KEY_FOOTER))
        .ok_or(GitSshError::InvalidStoredKey)?;
    let encoded: String = body
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    STANDARD
        .decode(encoded)
        .map_err(|_| GitSshError::InvalidStoredKey)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], GitSshError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(GitSshError::InvalidStoredKey)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(GitSshError::InvalidStoredKey)?;
        self.position = end;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, GitSshError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| GitSshError::InvalidStoredKey)?,
        ))
    }

    fn string(&mut self) -> Result<&'a [u8], GitSshError> {
        let len = usize::try_from(self.u32()?).map_err(|_| GitSshError::InvalidStoredKey)?;
        self.take(len)
    }

    fn finish(self) -> Result<(), GitSshError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(GitSshError::InvalidStoredKey)
        }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }
}

fn parse_public_blob(blob: &[u8]) -> Result<[u8; 32], GitSshError> {
    let mut cursor = Cursor::new(blob);
    if cursor.string()? != KEY_TYPE {
        return Err(GitSshError::InvalidStoredKey);
    }
    let public: [u8; 32] = cursor
        .string()?
        .try_into()
        .map_err(|_| GitSshError::InvalidStoredKey)?;
    cursor.finish()?;
    Ok(public)
}

fn decode_authorized_public(public_key: &str) -> Result<[u8; 32], GitSshError> {
    let mut fields = public_key.split_whitespace();
    let key_type = fields.next().ok_or(GitSshError::InvalidStoredKey)?;
    let encoded = fields.next().ok_or(GitSshError::InvalidStoredKey)?;
    if key_type != "ssh-ed25519" || fields.next().is_some() {
        return Err(GitSshError::InvalidStoredKey);
    }
    let blob = STANDARD
        .decode(encoded)
        .map_err(|_| GitSshError::InvalidStoredKey)?;
    parse_public_blob(&blob)
}

/// Extract and cryptographically verify the public half embedded in an
/// OpenSSH private key. This also detects a public-key column swapped without
/// re-encrypting the private half.
fn parse_private_public(private_key: &str) -> Result<[u8; 32], GitSshError> {
    let message = decode_pem(private_key)?;
    let mut outer = Cursor::new(&message);
    if outer.take(OPENSSH_MAGIC.len())? != OPENSSH_MAGIC {
        return Err(GitSshError::InvalidStoredKey);
    }
    if outer.string()? != b"none" || outer.string()? != b"none" || !outer.string()?.is_empty() {
        return Err(GitSshError::InvalidStoredKey);
    }
    if outer.u32()? != 1 {
        return Err(GitSshError::InvalidStoredKey);
    }
    let outer_public = parse_public_blob(outer.string()?)?;
    let private_section = outer.string()?;
    outer.finish()?;

    let mut inner = Cursor::new(private_section);
    let check1 = inner.u32()?;
    let check2 = inner.u32()?;
    if check1 != check2 || inner.string()? != KEY_TYPE {
        return Err(GitSshError::InvalidStoredKey);
    }
    let embedded_public: [u8; 32] = inner
        .string()?
        .try_into()
        .map_err(|_| GitSshError::InvalidStoredKey)?;
    let private64 = inner.string()?;
    if private64.len() != 64 || embedded_public != outer_public {
        return Err(GitSshError::InvalidStoredKey);
    }
    let (seed, private_public) = private64.split_at(32);
    if private_public != embedded_public {
        return Err(GitSshError::InvalidStoredKey);
    }
    let _comment = inner.string()?;
    let padding = inner.remaining();
    let padding_len = padding.len();
    if private_section.len() % 8 != 0
        || padding
            .iter()
            .enumerate()
            .any(|(index, byte)| *byte != u8::try_from(index + 1).unwrap_or(u8::MAX))
    {
        return Err(GitSshError::InvalidStoredKey);
    }
    inner.take(padding_len)?;
    inner.finish()?;
    let seed: [u8; 32] = seed.try_into().map_err(|_| GitSshError::InvalidStoredKey)?;
    let derived = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if derived != embedded_public {
        return Err(GitSshError::InvalidStoredKey);
    }
    Ok(embedded_public)
}

fn validate_pair(private_key: &SecretText, public_key: &str) -> Result<(), GitSshError> {
    let private_public = parse_private_public(private_key.expose())?;
    let authorized_public = decode_authorized_public(public_key)?;
    if private_public == authorized_public {
        Ok(())
    } else {
        Err(GitSshError::InvalidStoredKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libredev_crypto::envelope::Keyring;

    const USER: Uuid = Uuid::from_u128(0x0123456789abcdef0123456789abcdef);
    const OTHER_USER: Uuid = Uuid::from_u128(0xfedcba9876543210fedcba9876543210);

    fn ring(version: u32, root: u8) -> Keyring {
        Keyring::new(version, [root; 32])
    }

    #[test]
    fn ed25519_openssh_format_round_trips_and_matches_public_key() {
        let pair = render_keypair([7_u8; 32], 0x01020304).expect("generate");
        assert!(pair.public_key.starts_with("ssh-ed25519 "));
        assert!(pair.public_key.ends_with('\n'));
        assert!(pair.private_key.expose().starts_with(PRIVATE_KEY_HEADER));
        assert!(pair.private_key.expose().ends_with(PRIVATE_KEY_FOOTER));
        validate_pair(&pair.private_key, &pair.public_key).expect("matching pair");

        let message = decode_pem(pair.private_key.expose()).expect("PEM");
        assert!(message.starts_with(OPENSSH_MAGIC));
        let public = decode_authorized_public(&pair.public_key).expect("authorized key");
        assert_eq!(
            parse_private_public(pair.private_key.expose()).expect("private"),
            public
        );
    }

    #[test]
    fn encryption_is_user_bound_and_purpose_bound() {
        let keyring = ring(1, 0x11);
        let pair = render_keypair([9_u8; 32], 42).expect("generate");
        let sealed = seal_private(&keyring, USER, &pair.private_key).expect("seal");
        assert!(sealed.starts_with("ldv1.1."));
        let opened = open_private(&keyring, USER, &sealed).expect("open");
        assert_eq!(opened.expose(), pair.private_key.expose());
        assert!(open_private(&keyring, OTHER_USER, &sealed).is_err());

        let row = USER.to_string();
        let rest = sealed.strip_prefix(ENVELOPE_PREFIX).expect("prefix");
        let (version, body) = rest.split_once('.').expect("version");
        let envelope = Envelope::from_parts(
            version.parse().expect("version"),
            STANDARD.decode(body).expect("ciphertext"),
        )
        .expect("envelope");
        assert!(
            keyring
                .decrypt(
                    &envelope,
                    Context::new(TABLE_NAME, &row, Purpose::VaultSecret),
                )
                .is_err()
        );
    }

    #[test]
    fn keyring_rotation_reads_old_and_writes_new_version() {
        let mut rotated = ring(2, 0x22);
        rotated.add_key(1, [0x11; 32]).expect("retain old key");
        let pair = render_keypair([3_u8; 32], 7).expect("generate");
        let old = seal_private(&ring(1, 0x11), USER, &pair.private_key).expect("old seal");
        assert_eq!(
            open_private(&rotated, USER, &old)
                .expect("old open")
                .expose(),
            pair.private_key.expose()
        );
        let new = seal_private(&rotated, USER, &pair.private_key).expect("new seal");
        assert!(new.starts_with("ldv1.2."));
        assert!(open_private(&ring(1, 0x11), USER, &new).is_err());
        assert_eq!(
            open_private(&rotated, USER, &new)
                .expect("new open")
                .expose(),
            pair.private_key.expose()
        );
    }

    #[test]
    fn private_material_is_redacted_from_debug_and_public_dto() {
        let pair = render_keypair([4_u8; 32], 11).expect("generate");
        let rendered = format!("{pair:?}");
        assert!(!rendered.contains(pair.private_key.expose()));
        assert!(!rendered.contains("BEGIN OPENSSH"));
        let key = GitSshKey {
            user_id: USER,
            public_key: pair.public_key.clone(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let json = serde_json::to_value(key).expect("public JSON");
        assert!(json.get("private_key").is_none());
        assert!(!json.to_string().contains("OPENSSH PRIVATE KEY"));
        let agent = AgentGitSshKey {
            public_key: pair.public_key,
            private_key: pair.private_key,
        };
        assert!(!format!("{agent:?}").contains("BEGIN OPENSSH"));
    }

    #[test]
    fn mismatched_public_half_is_rejected() {
        let first = render_keypair([5_u8; 32], 1).expect("first");
        let second = render_keypair([6_u8; 32], 2).expect("second");
        assert!(validate_pair(&first.private_key, &second.public_key).is_err());
    }
}
