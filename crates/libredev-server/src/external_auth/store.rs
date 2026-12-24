//! Encrypted persistence for external OAuth links and single-use state.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use libredev_types::ExternalAuthRequirement;

use crate::secrets::SecretText;

use super::ExternalAuthError;

pub(crate) const ACCESS_CONTEXT: &str = "external_auth_links_access";
const REFRESH_CONTEXT: &str = "external_auth_links_refresh";
const STATE_CONTEXT: &str = "external_auth_oauth_states";

#[derive(Clone)]
pub(crate) struct Ciphertext {
    pub(crate) key_version: i32,
    pub(crate) bytes: Vec<u8>,
}

impl std::fmt::Debug for Ciphertext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Ciphertext")
            .field("key_version", &self.key_version)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// Plaintext token material accepted only by the trusted store write path.
#[derive(Clone)]
pub(crate) struct NewOAuthTokens {
    pub(crate) user_id: Uuid,
    pub(crate) provider_id: String,
    pub(crate) access_token: SecretText,
    pub(crate) refresh_token: Option<SecretText>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
    pub(crate) provider_username: String,
}

impl std::fmt::Debug for NewOAuthTokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewOAuthTokens")
            .field("user_id", &self.user_id)
            .field("provider_id", &self.provider_id)
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("provider_username", &self.provider_username)
            .finish()
    }
}

#[derive(Clone)]
pub(crate) struct StoredLink {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) provider_id: String,
    access: Ciphertext,
    refresh: Option<Ciphertext>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
    pub(crate) provider_username: String,
    pub(crate) refresh_failure: String,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) updated_at: DateTime<Utc>,
    keyring: Arc<Keyring>,
}

impl std::fmt::Debug for StoredLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredLink")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("provider_id", &self.provider_id)
            .field("access", &self.access)
            .field("refresh", &self.refresh)
            .field("expires_at", &self.expires_at)
            .field("provider_username", &self.provider_username)
            .finish_non_exhaustive()
    }
}

impl StoredLink {
    pub(crate) fn open_access(&self) -> Result<SecretText, ExternalAuthError> {
        open_text(&self.keyring, ACCESS_CONTEXT, self.id, &self.access)
    }

    pub(crate) fn open_refresh(&self) -> Result<Option<SecretText>, ExternalAuthError> {
        self.refresh
            .as_ref()
            .map(|cipher| open_text(&self.keyring, REFRESH_CONTEXT, self.id, cipher))
            .transpose()
    }

    pub(crate) const fn has_refresh_token(&self) -> bool {
        self.refresh.is_some()
    }
}

#[derive(Clone)]
pub(crate) struct NewOAuthState {
    pub(crate) user_id: Uuid,
    pub(crate) provider_id: String,
    pub(crate) state_hash: Vec<u8>,
    pub(crate) verifier: Option<SecretText>,
    pub(crate) redirect_path: String,
    pub(crate) expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub(crate) struct StoredState {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) provider_id: String,
    verifier: Option<Ciphertext>,
    pub(crate) redirect_path: String,
    keyring: Arc<Keyring>,
}

impl std::fmt::Debug for StoredState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredState")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("provider_id", &self.provider_id)
            .field("verifier", &self.verifier)
            .field("redirect_path", &self.redirect_path)
            .finish()
    }
}

impl StoredState {
    pub(crate) fn open_verifier(&self) -> Result<Option<SecretText>, ExternalAuthError> {
        self.verifier
            .as_ref()
            .map(|cipher| open_text(&self.keyring, STATE_CONTEXT, self.id, cipher))
            .transpose()
    }
}

#[async_trait]
pub(crate) trait ExternalAuthStore: Send + Sync {
    async fn save_link(&self, tokens: NewOAuthTokens) -> Result<StoredLink, ExternalAuthError>;
    async fn link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredLink>, ExternalAuthError>;
    async fn list_links(&self, user_id: Uuid) -> Result<Vec<StoredLink>, ExternalAuthError>;
    async fn delete_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredLink>, ExternalAuthError>;

    async fn create_state(&self, state: NewOAuthState) -> Result<StoredState, ExternalAuthError>;
    async fn consume_state(
        &self,
        state_hash: &[u8],
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredState>, ExternalAuthError>;

    async fn acquire_refresh_lease(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
        ttl: Duration,
    ) -> Result<Option<StoredLink>, ExternalAuthError>;
    async fn update_refreshed_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
        tokens: NewOAuthTokens,
    ) -> Result<bool, ExternalAuthError>;
    async fn clear_refresh(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
    ) -> Result<bool, ExternalAuthError>;
    async fn release_refresh_lease(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
    ) -> Result<(), ExternalAuthError>;

    async fn requirements(
        &self,
        version_id: Uuid,
    ) -> Result<Vec<ExternalAuthRequirement>, ExternalAuthError>;
}

fn seal(
    keyring: &Keyring,
    context: &'static str,
    row_id: Uuid,
    plaintext: &SecretText,
) -> Result<Ciphertext, ExternalAuthError> {
    let row = row_id.to_string();
    let envelope = keyring.encrypt(
        Context::new(context, &row, Purpose::OauthToken),
        plaintext.expose().as_bytes(),
    )?;
    let (version, bytes) = envelope.into_parts();
    Ok(Ciphertext {
        key_version: i32::try_from(version).map_err(|_| ExternalAuthError::Internal)?,
        bytes,
    })
}

pub(crate) fn open_text(
    keyring: &Keyring,
    context: &'static str,
    row_id: Uuid,
    cipher: &Ciphertext,
) -> Result<SecretText, ExternalAuthError> {
    let version = u32::try_from(cipher.key_version).map_err(|_| ExternalAuthError::Internal)?;
    let envelope = Envelope::from_parts(version, cipher.bytes.clone())?;
    let row = row_id.to_string();
    let plaintext = keyring.decrypt(&envelope, Context::new(context, &row, Purpose::OauthToken))?;
    String::from_utf8(plaintext)
        .map(SecretText::new)
        .map_err(|_| ExternalAuthError::Internal)
}

/// PostgreSQL store. Every value read is scoped by both user and provider.
pub struct PgExternalAuthStore {
    pool: PgPool,
    keyring: Arc<Keyring>,
}

impl PgExternalAuthStore {
    #[must_use]
    pub fn new(pool: PgPool, keyring: Arc<Keyring>) -> Self {
        Self { pool, keyring }
    }

    fn map_link(&self, row: &sqlx::postgres::PgRow) -> Result<StoredLink, ExternalAuthError> {
        let refresh_version: Option<i32> = row.try_get("refresh_key_version")?;
        let refresh_bytes: Option<Vec<u8>> = row.try_get("oauth_refresh_token")?;
        Ok(StoredLink {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            provider_id: row.try_get("provider_id")?,
            access: Ciphertext {
                key_version: row.try_get("access_key_version")?,
                bytes: row.try_get("oauth_access_token")?,
            },
            refresh: match (refresh_bytes, refresh_version) {
                (Some(bytes), Some(key_version)) => Some(Ciphertext { key_version, bytes }),
                _ => None,
            },
            expires_at: row.try_get("expires_at")?,
            provider_username: row.try_get("provider_username")?,
            refresh_failure: row.try_get("refresh_failure")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            keyring: Arc::clone(&self.keyring),
        })
    }

    fn map_state(&self, row: &sqlx::postgres::PgRow) -> Result<StoredState, ExternalAuthError> {
        let verifier_version: Option<i32> = row.try_get("pkce_key_version")?;
        let verifier_bytes: Option<Vec<u8>> = row.try_get("pkce_verifier")?;
        Ok(StoredState {
            id: row.try_get("id")?,
            user_id: row.try_get("user_id")?,
            provider_id: row.try_get("provider_id")?,
            verifier: match (verifier_bytes, verifier_version) {
                (Some(bytes), Some(key_version)) => Some(Ciphertext { key_version, bytes }),
                _ => None,
            },
            redirect_path: row.try_get("redirect_path")?,
            keyring: Arc::clone(&self.keyring),
        })
    }

    async fn write_link(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tokens: &NewOAuthTokens,
        lease_id: Option<Uuid>,
        clear_refresh: bool,
    ) -> Result<bool, ExternalAuthError> {
        // Serialize the read/encrypt/upsert sequence per user+provider. This
        // keeps the row UUID used in AAD stable even on concurrent callbacks.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))")
            .bind(tokens.user_id.to_string())
            .bind(&tokens.provider_id)
            .execute(&mut **tx)
            .await?;
        let existing = sqlx::query(
            "SELECT id FROM external_auth_links WHERE user_id = $1 AND provider_id = $2 FOR UPDATE",
        )
        .bind(tokens.user_id)
        .bind(&tokens.provider_id)
        .fetch_optional(&mut **tx)
        .await?;
        let row_id = existing.map_or_else(Uuid::now_v7, |row| row.get("id"));
        let access = seal(&self.keyring, ACCESS_CONTEXT, row_id, &tokens.access_token)?;
        let refresh = if clear_refresh {
            None
        } else {
            tokens
                .refresh_token
                .as_ref()
                .map(|token| seal(&self.keyring, REFRESH_CONTEXT, row_id, token))
                .transpose()?
        };
        let result = sqlx::query(
            "INSERT INTO external_auth_links (
                 id, user_id, provider_id, oauth_access_token, access_key_version,
                 oauth_refresh_token, refresh_key_version, expires_at, provider_username,
                 refresh_lease_id, refresh_lease_expires_at, refresh_failure, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, NULL, '', now())
             ON CONFLICT (user_id, provider_id) DO UPDATE SET
                 oauth_access_token = EXCLUDED.oauth_access_token,
                 access_key_version = EXCLUDED.access_key_version,
                 oauth_refresh_token = EXCLUDED.oauth_refresh_token,
                 refresh_key_version = EXCLUDED.refresh_key_version,
                 expires_at = EXCLUDED.expires_at,
                 provider_username = CASE WHEN EXCLUDED.provider_username = ''
                     THEN external_auth_links.provider_username ELSE EXCLUDED.provider_username END,
                 refresh_lease_id = NULL,
                 refresh_lease_expires_at = NULL,
                 refresh_failure = '', updated_at = now()",
        )
        .bind(row_id)
        .bind(tokens.user_id)
        .bind(&tokens.provider_id)
        .bind(&access.bytes)
        .bind(access.key_version)
        .bind(refresh.as_ref().map(|value| &value.bytes))
        .bind(refresh.as_ref().map(|value| value.key_version))
        .bind(tokens.expires_at)
        .bind(&tokens.provider_username)
        .execute(&mut **tx)
        .await?;
        let _ = lease_id;
        Ok(result.rows_affected() == 1)
    }
}

const LINK_COLUMNS: &str = "id, user_id, provider_id, oauth_access_token, access_key_version, \
    oauth_refresh_token, refresh_key_version, expires_at, provider_username, refresh_failure, \
    created_at, updated_at";
const STATE_COLUMNS: &str =
    "id, user_id, provider_id, pkce_verifier, pkce_key_version, redirect_path";

// Every dynamic statement below interpolates only the fixed column constants
// above, never request data. AssertSqlSafe makes that audit explicit to SQLx.
macro_rules! dynamic_query {
    ($($arg:tt)*) => {
        sqlx::query(sqlx::AssertSqlSafe(format!($($arg)*)))
    };
}

#[async_trait]
impl ExternalAuthStore for PgExternalAuthStore {
    async fn save_link(&self, tokens: NewOAuthTokens) -> Result<StoredLink, ExternalAuthError> {
        let mut tx = self.pool.begin().await?;
        self.write_link(&mut tx, &tokens, None, false).await?;
        let row = dynamic_query!(
            "SELECT {LINK_COLUMNS} FROM external_auth_links WHERE user_id = $1 AND provider_id = $2"
        )
        .bind(tokens.user_id)
        .bind(&tokens.provider_id)
        .fetch_one(&mut *tx)
        .await?;
        let link = self.map_link(&row)?;
        tx.commit().await?;
        Ok(link)
    }

    async fn link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredLink>, ExternalAuthError> {
        let row = dynamic_query!(
            "SELECT {LINK_COLUMNS} FROM external_auth_links WHERE user_id = $1 AND provider_id = $2"
        )
        .bind(user_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(|row| self.map_link(row)).transpose()
    }

    async fn list_links(&self, user_id: Uuid) -> Result<Vec<StoredLink>, ExternalAuthError> {
        let rows = dynamic_query!(
            "SELECT {LINK_COLUMNS} FROM external_auth_links WHERE user_id = $1 ORDER BY created_at, provider_id"
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|row| self.map_link(row)).collect()
    }

    async fn delete_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredLink>, ExternalAuthError> {
        let row = dynamic_query!(
            "DELETE FROM external_auth_links WHERE user_id = $1 AND provider_id = $2 RETURNING {LINK_COLUMNS}"
        )
        .bind(user_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(|row| self.map_link(row)).transpose()
    }

    async fn create_state(&self, state: NewOAuthState) -> Result<StoredState, ExternalAuthError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM external_auth_oauth_states WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        let row_id = Uuid::now_v7();
        let verifier = state
            .verifier
            .as_ref()
            .map(|verifier| seal(&self.keyring, STATE_CONTEXT, row_id, verifier))
            .transpose()?;
        sqlx::query(
            "INSERT INTO external_auth_oauth_states (
                 id, user_id, provider_id, state_hash, pkce_verifier, pkce_key_version,
                 redirect_path, expires_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(row_id)
        .bind(state.user_id)
        .bind(&state.provider_id)
        .bind(&state.state_hash)
        .bind(verifier.as_ref().map(|value| &value.bytes))
        .bind(verifier.as_ref().map(|value| value.key_version))
        .bind(&state.redirect_path)
        .bind(state.expires_at)
        .execute(&mut *tx)
        .await?;
        let row =
            dynamic_query!("SELECT {STATE_COLUMNS} FROM external_auth_oauth_states WHERE id = $1")
                .bind(row_id)
                .fetch_one(&mut *tx)
                .await?;
        let stored = self.map_state(&row)?;
        tx.commit().await?;
        Ok(stored)
    }

    async fn consume_state(
        &self,
        state_hash: &[u8],
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredState>, ExternalAuthError> {
        let row = dynamic_query!(
            "UPDATE external_auth_oauth_states SET consumed_at = now()
             WHERE state_hash = $1 AND user_id = $2 AND provider_id = $3
               AND consumed_at IS NULL AND expires_at > now()
             RETURNING {STATE_COLUMNS}"
        )
        .bind(state_hash)
        .bind(user_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(|row| self.map_state(row)).transpose()
    }

    async fn acquire_refresh_lease(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
        ttl: Duration,
    ) -> Result<Option<StoredLink>, ExternalAuthError> {
        let row = dynamic_query!(
            "UPDATE external_auth_links
             SET refresh_lease_id = $3,
                 refresh_lease_expires_at = now() + ($4 * interval '1 second'), updated_at = now()
             WHERE user_id = $1 AND provider_id = $2
               AND (refresh_lease_expires_at IS NULL OR refresh_lease_expires_at <= now())
             RETURNING {LINK_COLUMNS}"
        )
        .bind(user_id)
        .bind(provider_id)
        .bind(lease_id)
        .bind(ttl.num_seconds())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(|row| self.map_link(row)).transpose()
    }

    async fn update_refreshed_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
        tokens: NewOAuthTokens,
    ) -> Result<bool, ExternalAuthError> {
        let owned = sqlx::query(
            "SELECT 1 FROM external_auth_links
             WHERE user_id = $1 AND provider_id = $2 AND refresh_lease_id = $3",
        )
        .bind(user_id)
        .bind(provider_id)
        .bind(lease_id)
        .fetch_optional(&self.pool)
        .await?;
        if owned.is_none() {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await?;
        let written = self
            .write_link(&mut tx, &tokens, Some(lease_id), false)
            .await?;
        tx.commit().await?;
        Ok(written)
    }

    async fn clear_refresh(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
    ) -> Result<bool, ExternalAuthError> {
        let result = sqlx::query(
            "UPDATE external_auth_links SET oauth_refresh_token = NULL, refresh_key_version = NULL,
                 refresh_failure = 'Refresh failed; reconnect the provider.', refresh_lease_id = NULL,
                 refresh_lease_expires_at = NULL, updated_at = now()
             WHERE user_id = $1 AND provider_id = $2 AND refresh_lease_id = $3",
        )
        .bind(user_id)
        .bind(provider_id)
        .bind(lease_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn release_refresh_lease(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
    ) -> Result<(), ExternalAuthError> {
        sqlx::query(
            "UPDATE external_auth_links SET refresh_lease_id = NULL, refresh_lease_expires_at = NULL
             WHERE user_id = $1 AND provider_id = $2 AND refresh_lease_id = $3",
        )
        .bind(user_id)
        .bind(provider_id)
        .bind(lease_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn requirements(
        &self,
        version_id: Uuid,
    ) -> Result<Vec<ExternalAuthRequirement>, ExternalAuthError> {
        let value: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT external_auth_providers FROM template_versions WHERE id = $1",
        )
        .bind(version_id)
        .fetch_optional(&self.pool)
        .await?;
        match value {
            None => Err(ExternalAuthError::NotFound),
            Some(value) => serde_json::from_value(value).map_err(|_| ExternalAuthError::Internal),
        }
    }
}

/// In-memory store with the same encryption and ownership behavior for focused
/// service/handler tests that do not require PostgreSQL.
pub struct InMemoryExternalAuthStore {
    keyring: Arc<Keyring>,
    inner: Mutex<InMemoryInner>,
}

#[derive(Default)]
struct InMemoryInner {
    links: HashMap<(Uuid, String), StoredLink>,
    states: HashMap<Vec<u8>, (StoredState, DateTime<Utc>, Option<DateTime<Utc>>)>,
    leases: HashMap<(Uuid, String), (Uuid, DateTime<Utc>)>,
    requirements: HashMap<Uuid, Vec<ExternalAuthRequirement>>,
}

impl InMemoryExternalAuthStore {
    #[must_use]
    pub fn new(keyring: Arc<Keyring>) -> Self {
        Self {
            keyring,
            inner: Mutex::new(InMemoryInner::default()),
        }
    }

    pub fn seed_requirements(&self, version_id: Uuid, requirements: Vec<ExternalAuthRequirement>) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .requirements
            .insert(version_id, requirements);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InMemoryInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn make_link(
        &self,
        tokens: &NewOAuthTokens,
        row_id: Uuid,
    ) -> Result<StoredLink, ExternalAuthError> {
        let now = Utc::now();
        Ok(StoredLink {
            id: row_id,
            user_id: tokens.user_id,
            provider_id: tokens.provider_id.clone(),
            access: seal(&self.keyring, ACCESS_CONTEXT, row_id, &tokens.access_token)?,
            refresh: tokens
                .refresh_token
                .as_ref()
                .map(|token| seal(&self.keyring, REFRESH_CONTEXT, row_id, token))
                .transpose()?,
            expires_at: tokens.expires_at,
            provider_username: tokens.provider_username.clone(),
            refresh_failure: String::new(),
            created_at: now,
            updated_at: now,
            keyring: Arc::clone(&self.keyring),
        })
    }
}

#[async_trait]
impl ExternalAuthStore for InMemoryExternalAuthStore {
    async fn save_link(&self, tokens: NewOAuthTokens) -> Result<StoredLink, ExternalAuthError> {
        let mut inner = self.lock();
        let key = (tokens.user_id, tokens.provider_id.clone());
        let row_id = inner
            .links
            .get(&key)
            .map_or_else(Uuid::now_v7, |link| link.id);
        let created_at = inner
            .links
            .get(&key)
            .map_or_else(Utc::now, |link| link.created_at);
        let mut link = self.make_link(&tokens, row_id)?;
        link.created_at = created_at;
        inner.links.insert(key, link.clone());
        Ok(link)
    }

    async fn link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredLink>, ExternalAuthError> {
        Ok(self
            .lock()
            .links
            .get(&(user_id, provider_id.to_owned()))
            .cloned())
    }

    async fn list_links(&self, user_id: Uuid) -> Result<Vec<StoredLink>, ExternalAuthError> {
        let mut links: Vec<_> = self
            .lock()
            .links
            .values()
            .filter(|link| link.user_id == user_id)
            .cloned()
            .collect();
        links.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.provider_id.cmp(&right.provider_id))
        });
        Ok(links)
    }

    async fn delete_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredLink>, ExternalAuthError> {
        Ok(self.lock().links.remove(&(user_id, provider_id.to_owned())))
    }

    async fn create_state(&self, state: NewOAuthState) -> Result<StoredState, ExternalAuthError> {
        let mut inner = self.lock();
        inner
            .states
            .retain(|_, (_, expiry, consumed)| *expiry > Utc::now() || consumed.is_some());
        let row_id = Uuid::now_v7();
        let stored = StoredState {
            id: row_id,
            user_id: state.user_id,
            provider_id: state.provider_id.clone(),
            verifier: state
                .verifier
                .as_ref()
                .map(|verifier| seal(&self.keyring, STATE_CONTEXT, row_id, verifier))
                .transpose()?,
            redirect_path: state.redirect_path.clone(),
            keyring: Arc::clone(&self.keyring),
        };
        inner
            .states
            .insert(state.state_hash, (stored.clone(), state.expires_at, None));
        Ok(stored)
    }

    async fn consume_state(
        &self,
        state_hash: &[u8],
        user_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<StoredState>, ExternalAuthError> {
        let mut inner = self.lock();
        let Some((state, expiry, consumed)) = inner.states.get_mut(state_hash) else {
            return Ok(None);
        };
        if *expiry <= Utc::now()
            || consumed.is_some()
            || state.user_id != user_id
            || state.provider_id != provider_id
        {
            return Ok(None);
        }
        *consumed = Some(Utc::now());
        Ok(Some(state.clone()))
    }

    async fn acquire_refresh_lease(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
        ttl: Duration,
    ) -> Result<Option<StoredLink>, ExternalAuthError> {
        let mut inner = self.lock();
        let key = (user_id, provider_id.to_owned());
        if inner
            .leases
            .get(&key)
            .is_some_and(|(_, expiry)| *expiry > Utc::now())
        {
            return Ok(None);
        }
        if !inner.links.contains_key(&key) {
            return Ok(None);
        }
        inner.leases.insert(key, (lease_id, Utc::now() + ttl));
        inner
            .links
            .get(&(user_id, provider_id.to_owned()))
            .cloned()
            .map_or(Ok(None), |link| Ok(Some(link)))
    }

    async fn update_refreshed_link(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
        tokens: NewOAuthTokens,
    ) -> Result<bool, ExternalAuthError> {
        let mut inner = self.lock();
        let key = (user_id, provider_id.to_owned());
        if inner.leases.get(&key).map(|lease| lease.0) != Some(lease_id) {
            return Ok(false);
        }
        let row_id = inner
            .links
            .get(&key)
            .map_or_else(Uuid::now_v7, |link| link.id);
        let created_at = inner
            .links
            .get(&key)
            .map_or_else(Utc::now, |link| link.created_at);
        let mut link = self.make_link(&tokens, row_id)?;
        link.created_at = created_at;
        inner.links.insert(key.clone(), link);
        inner.leases.remove(&key);
        Ok(true)
    }

    async fn clear_refresh(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
    ) -> Result<bool, ExternalAuthError> {
        let mut inner = self.lock();
        let key = (user_id, provider_id.to_owned());
        if inner.leases.get(&key).map(|lease| lease.0) != Some(lease_id) {
            return Ok(false);
        }
        if let Some(link) = inner.links.get_mut(&key) {
            link.refresh = None;
            link.refresh_failure = "Refresh failed; reconnect the provider.".to_owned();
            link.updated_at = Utc::now();
        }
        inner.leases.remove(&key);
        Ok(true)
    }

    async fn release_refresh_lease(
        &self,
        user_id: Uuid,
        provider_id: &str,
        lease_id: Uuid,
    ) -> Result<(), ExternalAuthError> {
        let mut inner = self.lock();
        let key = (user_id, provider_id.to_owned());
        if inner.leases.get(&key).map(|lease| lease.0) == Some(lease_id) {
            inner.leases.remove(&key);
        }
        Ok(())
    }

    async fn requirements(
        &self,
        version_id: Uuid,
    ) -> Result<Vec<ExternalAuthRequirement>, ExternalAuthError> {
        self.lock()
            .requirements
            .get(&version_id)
            .cloned()
            .ok_or(ExternalAuthError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(user: Uuid, marker: &str) -> NewOAuthTokens {
        NewOAuthTokens {
            user_id: user,
            provider_id: "github".to_owned(),
            access_token: SecretText::new(format!("access-{marker}")),
            refresh_token: Some(SecretText::new(format!("refresh-{marker}"))),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            provider_username: "octocat".to_owned(),
        }
    }

    #[tokio::test]
    async fn encryption_roundtrip_is_user_scoped_and_redacted() {
        let store = InMemoryExternalAuthStore::new(Arc::new(Keyring::new(7, [9; 32])));
        let alice = Uuid::now_v7();
        let bob = Uuid::now_v7();
        let saved = store
            .save_link(tokens(alice, "alice-marker"))
            .await
            .expect("save");
        store
            .save_link(tokens(bob, "bob-marker"))
            .await
            .expect("save bob");

        assert_eq!(
            saved.open_access().expect("decrypt").expose(),
            "access-alice-marker"
        );
        assert_eq!(
            saved
                .open_refresh()
                .expect("decrypt refresh")
                .expect("refresh")
                .expose(),
            "refresh-alice-marker"
        );
        assert!(store.link(bob, "github").await.expect("bob link").is_some());
        assert!(
            store
                .link(alice, "gitlab")
                .await
                .expect("other provider")
                .is_none()
        );
        let debug = format!("{saved:?}");
        assert!(
            !debug.contains("alice-marker"),
            "Debug leaked plaintext: {debug}"
        );
        let raw = format!("{:?}", saved.access.bytes);
        assert!(!raw.contains("alice-marker"));
    }

    #[tokio::test]
    async fn state_is_single_use_and_bound_to_user_and_provider() {
        let store = InMemoryExternalAuthStore::new(Arc::new(Keyring::new(7, [9; 32])));
        let alice = Uuid::now_v7();
        let bob = Uuid::now_v7();
        let state = NewOAuthState {
            user_id: alice,
            provider_id: "github".to_owned(),
            state_hash: vec![7; 32],
            verifier: Some(SecretText::new("verifier-marker")),
            redirect_path: "/return".to_owned(),
            expires_at: Utc::now() + Duration::minutes(10),
        };
        store.create_state(state).await.expect("state");
        assert!(
            store
                .consume_state(&[7; 32], bob, "github")
                .await
                .expect("wrong user")
                .is_none()
        );
        assert!(
            store
                .consume_state(&[7; 32], alice, "gitlab")
                .await
                .expect("wrong provider")
                .is_none()
        );
        let consumed = store
            .consume_state(&[7; 32], alice, "github")
            .await
            .expect("consume")
            .expect("valid state");
        assert_eq!(
            consumed
                .open_verifier()
                .expect("decrypt")
                .expect("verifier")
                .expose(),
            "verifier-marker"
        );
        assert!(
            store
                .consume_state(&[7; 32], alice, "github")
                .await
                .expect("replay")
                .is_none()
        );
        assert!(!format!("{consumed:?}").contains("verifier-marker"));
    }
}
