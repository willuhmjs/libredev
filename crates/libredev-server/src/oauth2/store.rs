//! sqlx persistence for the `OAuth2` provider (spec 10).
//!
//! Owns the oauth2 tables (0004 shape plus the additive 0009 columns)
//! and the `api_keys` rows that back issued access tokens. Every secret
//! (client secret, authorization code, access secret, refresh secret) is
//! stored only as the spec 35 section 3.1 seq-prefixed HMAC
//! (`authn::TokenHasher`); the wire format for every presented secret is
//! `<lookup-prefix>_<secret43>` and rows resolve by prefix, then verify
//! the hash. Code exchange and refresh rotation run consume-plus-issue in
//! ONE transaction, with every binding check (client, redirect, PKCE,
//! lifecycle) running before the guarded consume: a rejected redemption
//! never burns the credential, and a storage failure mid-issuance rolls
//! the whole exchange back. All SQL is complete literals.

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::Row;
use sqlx::postgres::{PgPool, PgRow};
use std::collections::HashSet;
use uuid::Uuid;

use crate::authn::tokens::TokenHasher;

/// One `oauth2_clients` row (0004 columns plus the 0009 additions).
#[derive(Debug, Clone)]
pub struct OAuth2Client {
    pub id: Uuid,
    /// Public identifier presented to integrators (`client_<12>`).
    pub client_id: String,
    pub organization_id: Uuid,
    pub name: String,
    pub icon: String,
    /// `confidential` or `public`; public clients have no secret and
    /// must use PKCE.
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    /// Empty means the client may request any scope the subject grants.
    pub scopes: Vec<String>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// True when an unexpired secret row exists; the secret itself is
    /// only ever returned from create.
    pub has_secret: bool,
}

/// Validity computed only after the parent-row and credential-rotation locks
/// have both been acquired. The same instants are written to the authoritative
/// `api_keys` access row and its OAuth grant mirror, then checked again before
/// commit and before any plaintext response is constructed.
#[derive(Debug, Clone, Copy)]
pub struct IssuedValidity {
    pub access_expires_at: DateTime<Utc>,
    pub refresh_expires_at: Option<DateTime<Utc>>,
}

impl IssuedValidity {
    /// Expiry is exclusive: a credential whose expiry equals the check instant
    /// is already dead and must never be returned as a successful issuance.
    pub(crate) fn is_fresh_at(&self, now: DateTime<Utc>) -> bool {
        self.access_expires_at > now
            && !self
                .refresh_expires_at
                .is_some_and(|expires_at| expires_at <= now)
    }
}

/// Outcome of one atomic code exchange. Plaintext remains exclusively in the
/// service's attempt-local mint and is never part of a store error or outcome.
pub struct ExchangeOutcome {
    pub scopes: Vec<String>,
    pub validity: IssuedValidity,
}

/// Outcome of one atomic refresh rotation: the identity and scopes of the
/// consumed grant, so the successor issuance can inherit them.
pub struct RotationOutcome {
    pub user_id: Uuid,
    pub scopes: Vec<String>,
    pub validity: IssuedValidity,
}

/// One application a subject has authorized, aggregated across the
/// subject's live grant rows. This is the projection the per-user
/// authorized-applications surfaces (API + UI) render; one row per client,
/// never one row per token.
#[derive(Debug, Clone)]
pub struct GrantView {
    pub client_pk: Uuid,
    /// Public identifier presented to integrators (`client_<12>`); the
    /// value the revocation routes take as `client_id`.
    pub client_id: String,
    pub organization_id: Uuid,
    pub name: String,
    pub icon: String,
    pub client_type: String,
    /// Union of the scopes carried by the subject's live grants.
    pub scopes: Vec<String>,
    /// When the subject first approved this application (oldest live grant).
    pub granted_at: DateTime<Utc>,
    /// Latest `api_keys.last_used_at` across the backing credentials.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Latest access-token expiry across the live grants.
    pub access_expires_at: DateTime<Utc>,
    /// Latest refresh expiry across the live grants (NULL when none carries
    /// a refresh token).
    pub refresh_expires_at: Option<DateTime<Utc>>,
    /// Live grant rows backing this application.
    pub active_grants: i64,
    /// Outstanding (unused, unexpired) authorization codes for this
    /// subject/application pair; per-app revocation consumes them.
    pub pending_codes: i64,
}

/// What one revocation removed: live grant rows and consumed authorization
/// codes. The backing `api_keys` rows are revoked with the grant rows in the
/// same transaction, so they never need a separate count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevokedSummary {
    pub grants: u64,
    pub codes: u64,
}

/// One row of a client's secret inventory (metadata only — the display
/// form, never a hash or a usable secret).
#[derive(Debug, Clone)]
pub struct ClientSecretRow {
    pub id: Uuid,
    pub display_secret: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Everything the atomic code exchange needs: the presented credential
/// plus the pre-minted successor material (see
/// [`ProviderStore::exchange_code`]). The service mints the successor
/// tokens BEFORE the transaction so any failure rolls the whole exchange
/// back and the code stays redeemable.
pub struct CodeExchangeParams<'a> {
    pub code: &'a str,
    /// Authenticated caller's client primary key (binding check).
    pub client_pk: Uuid,
    /// Public id naming the backing `api_keys` row.
    pub client_public_id: &'a str,
    /// `redirect_uri` presented by the exchange (binding check).
    pub redirect_uri: Option<&'a str>,
    pub code_verifier: Option<&'a str>,
    pub api_key_id: &'a str,
    pub access_token: &'a str,
    /// Lifetime, not an absolute expiry: the store applies it after all
    /// parent-row and rotation-lock waits.
    pub access_secs: i64,
    pub family_id: Uuid,
    /// Present only when the client is registered for the
    /// `refresh_token` grant; `None` issues an access-only pair.
    pub refresh_token: Option<&'a str>,
    /// Refresh lifetime applied to the same post-lock issuance instant as the
    /// access token. No pre-lock absolute expiry crosses the store boundary.
    pub refresh_ttl: Option<TimeDelta>,
    /// Row id of the `oauth2_client_secrets` credential that
    /// authenticated this exchange (`None` for public clients). Grant
    /// rows stamped with a secret id are revoked together with that
    /// credential; grants from the client's other credentials survive.
    pub app_secret_id: Option<Uuid>,
}

/// Everything the atomic refresh rotation needs: the presented refresh
/// token plus the pre-minted successor material (see
/// [`ProviderStore::rotate_refresh`]).
pub struct RefreshRotationParams<'a> {
    pub refresh_token: &'a str,
    /// Authenticated caller's client primary key (binding check, runs
    /// before consumption).
    pub client_pk: Uuid,
    /// Public id naming the backing `api_keys` row.
    pub client_public_id: &'a str,
    pub api_key_id: &'a str,
    pub access_token: &'a str,
    /// Lifetime, not an absolute expiry: the store applies it after all
    /// parent-row and rotation-lock waits.
    pub access_secs: i64,
    /// The rotated successor refresh token. The refresh FLOW already
    /// requires `refresh_token` registration at the service, so this is
    /// normally `Some`; `None` only keeps pre-0009 grants without refresh
    /// material rotating as access-only successors.
    pub successor_refresh_token: Option<&'a str>,
    /// Refresh lifetime applied after the rotation-lock wait, never an
    /// absolute timestamp constructed by the service before that wait.
    pub refresh_ttl: Option<TimeDelta>,
    /// Row id of the `oauth2_client_secrets` credential that
    /// authenticated this rotation (`None` for public clients). Grant
    /// rows stamped with a secret id are revoked together with that
    /// credential.
    pub app_secret_id: Option<Uuid>,
}

fn rotation_protocol_error(error: crate::authn::store::StoreError) -> StoreError {
    StoreError::Database(sqlx::Error::Protocol(error.to_string()))
}

/// PostgreSQL's `now()` is pinned to transaction start and therefore includes
/// neither parent-row nor advisory-lock waits. `clock_timestamp()` is the
/// actual post-wait instant required for credential validity.
async fn database_now(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<DateTime<Utc>, StoreError> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?)
}

/// Join the rotation protocol in parent/credential-row -> rotation order and
/// validate EVERY precomputed successor digest independently. The common
/// initialization wrapper intentionally preserves the legacy uninitialized
/// store policy; once any token_hash lifecycle row exists, both artifact types
/// must name the durable signing sequence. No write or plaintext return is
/// allowed after a stale result.
async fn prepare_successor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    hashed_at: &[u8],
    refresh_hash: Option<&[u8]>,
    access_secs: i64,
    refresh_ttl: Option<TimeDelta>,
) -> Result<IssuedValidity, StoreError> {
    crate::authn::rotation::lock_credential_writer(&mut **tx)
        .await
        .map_err(rotation_protocol_error)?;
    if !crate::authn::rotation::api_token_hash_is_signing(&mut **tx, hashed_at)
        .await
        .map_err(rotation_protocol_error)?
    {
        return Err(StoreError::StaleAccessSequence);
    }
    if let Some(refresh_hash) = refresh_hash
        && !crate::authn::rotation::api_token_hash_is_signing(&mut **tx, refresh_hash)
            .await
            .map_err(rotation_protocol_error)?
    {
        return Err(StoreError::StaleRefreshSequence);
    }

    // Both validity windows start only after every protocol lock wait. The
    // caller rechecks these absolute instants after the final writes too.
    let issued_at = database_now(tx).await?;
    let access_expires_at = issued_at
        .checked_add_signed(TimeDelta::seconds(access_secs))
        .ok_or(StoreError::SuccessorExpired)?;
    let refresh_expires_at = refresh_ttl
        .map(|ttl| {
            issued_at
                .checked_add_signed(ttl)
                .ok_or(StoreError::SuccessorExpired)
        })
        .transpose()?;
    let validity = IssuedValidity {
        access_expires_at,
        refresh_expires_at,
    };
    if !validity.is_fresh_at(issued_at) {
        return Err(StoreError::SuccessorExpired);
    }
    Ok(validity)
}

/// Recheck against the database clock after the last insert and before commit.
/// This closes the remaining write-wait window instead of assuming the first
/// post-lock timestamp is still fresh at commit.
async fn ensure_successor_fresh(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    validity: &IssuedValidity,
) -> Result<(), StoreError> {
    if validity.is_fresh_at(database_now(tx).await?) {
        Ok(())
    } else {
        Err(StoreError::SuccessorExpired)
    }
}

/// Inserts the `api_keys` row backing one issued access token (kind
/// `oauth_app`, the auth surface of truth). The caller must already hold the
/// rotation lock and have validated both successor digests through
/// [`prepare_successor`]. `api_key_id` is the minted token's id segment (the
/// same value spec 35 `PgAuthStore` resolves `ldv_at_<id>_<secret>` against).
async fn insert_access_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    api_key_id: &str,
    user_id: Uuid,
    hashed_at: &[u8],
    client_public_id: &str,
    scopes: &[String],
    access_expires_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, name, scopes,
                 expires_at, auth_method, absolute_expires_at)
         VALUES ($1, 'oauth_app', $2, $3, $4, $5, $6, 'token', $6)",
    )
    .bind(api_key_id)
    .bind(user_id)
    .bind(hashed_at)
    .bind(client_public_id)
    .bind(scopes)
    .bind(access_expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Client (or its org scope) not found; callers answer a uniform
    /// `invalid_client` / 404 so existence never leaks.
    #[error("client not found")]
    ClientNotFound,
    /// Confidential client with no usable secret row.
    #[error("client has no active secret")]
    NoClientSecret,
    #[error("client secret verification failed")]
    InvalidSecret,
    #[error("authorization code invalid or expired")]
    InvalidCode,
    #[error("refresh token invalid or expired")]
    InvalidRefresh,
    /// The precomputed access successor no longer names the durable signing
    /// sequence. The transaction is rolled back; only a fresh bounded attempt
    /// may mint replacement material.
    #[error("successor access-token digest is stale")]
    StaleAccessSequence,
    /// Independent refresh-artifact failure; a current access digest never
    /// masks a stale refresh digest (or vice versa).
    #[error("successor refresh-token digest is stale")]
    StaleRefreshSequence,
    /// The post-lock validity window reached exact expiry before commit (or
    /// before the service constructed its plaintext response).
    #[error("successor credential expired before issuance completed")]
    SuccessorExpired,
    /// A rotated refresh token was re-presented: the family is revoked.
    #[error("refresh token reuse detected")]
    RefreshReuse,
    /// The presented code or token belongs to a different client than the
    /// caller. Detected BEFORE consumption, so a mismatched redemption
    /// never burns the credential.
    #[error("token belongs to another client")]
    GrantClientMismatch,
    /// The exchange carried a `redirect_uri` that differs from the one the
    /// code was issued with. Detected BEFORE consumption.
    #[error("redirect_uri does not match the authorization request")]
    RedirectMismatch,
    /// The code was issued with PKCE but the exchange carried no verifier.
    /// Detected BEFORE consumption.
    #[error("code_verifier is required")]
    PkceRequired,
    /// PKCE S256 verification failed. Detected BEFORE consumption.
    #[error("PKCE verification failed")]
    PkceFailed,
    /// The exchange carried a verifier for a code issued without PKCE.
    /// Detected BEFORE consumption.
    #[error("the code was issued without PKCE")]
    PkceNotRequested,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<StoreError> for crate::ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::ClientNotFound => {
                crate::ApiError::from(libredev_common::Error::not_found())
            }
            StoreError::Database(source) => crate::ApiError::from(
                libredev_common::Error::internal("OAuth2 provider storage failed.")
                    .with_detail(source.to_string()),
            ),
            other => crate::ApiError::from(libredev_common::Error::validation(other.to_string())),
        }
    }
}

/// Canonical base64url of the 32-byte secrets the token hasher accepts:
/// every wire secret segment is exactly this long.
const WIRE_SEGMENT_LEN: usize = 43;

/// Splits a wire secret `<prefix>_<segment>` into its lookup prefix and
/// the secret segment. The segment is fixed-length, and the base64url
/// alphabet itself contains `_`, so the separator is located by offset
/// from the end; scanning for the last underscore would cut into
/// segments that happen to contain a `_`.
#[must_use]
pub fn split_wire_secret(token: &str) -> Option<(&[u8], &str)> {
    let bytes = token.as_bytes();
    let sep = bytes.len().checked_sub(WIRE_SEGMENT_LEN + 1)?;
    if sep == 0 || bytes[sep] != b'_' {
        return None;
    }
    Some((&bytes[..sep], &token[sep + 1..]))
}

const CLIENT_SELECT: &str = "SELECT id, client_id, organization_id, name, icon, client_type,
            redirect_uris, grant_types, scopes, created_by, created_at, updated_at
     FROM oauth2_clients";

fn client_from_row(row: &PgRow) -> OAuth2Client {
    OAuth2Client {
        id: row.get("id"),
        client_id: row.get("client_id"),
        organization_id: row.get("organization_id"),
        name: row.get("name"),
        icon: row.get("icon"),
        client_type: row.get("client_type"),
        redirect_uris: row.get("redirect_uris"),
        grant_types: row.get("grant_types"),
        scopes: row.get("scopes"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        has_secret: false,
    }
}

/// Provider scopes travel as one space-separated string in `scope`
/// columns (0004 uses a single `text NOT NULL`) and as `text[]` in the
/// 0009 client grants and `api_keys` columns.
fn split_scopes(scope: &str) -> Vec<String> {
    scope.split_whitespace().map(str::to_owned).collect()
}

fn join_scopes(scopes: &[String]) -> String {
    scopes.join(" ")
}

pub struct ProviderStore {
    db: PgPool,
}

impl ProviderStore {
    #[must_use]
    pub const fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// The deployment pool (used by the provider's subject-authorization
    /// resolver, which shares the platform grant tables).
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.db
    }

    // ------------------------------------------------------------------
    // Client CRUD (organization-scoped, soft-deleted via deleted_at)
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn create_client(
        &self,
        organization_id: Uuid,
        client_id: &str,
        name: &str,
        icon: &str,
        client_type: &str,
        redirect_uris: &[String],
        grant_types: &[String],
        scopes: &[String],
        created_by: Option<Uuid>,
    ) -> Result<OAuth2Client, StoreError> {
        let row = sqlx::query(
            "INSERT INTO oauth2_clients (organization_id, client_id, name, icon, client_type,
                     redirect_uris, grant_types, scopes, created_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id, client_id, organization_id, name, icon, client_type,
                       redirect_uris, grant_types, scopes, created_by, created_at, updated_at",
        )
        .bind(organization_id)
        .bind(client_id)
        .bind(name)
        .bind(icon)
        .bind(client_type)
        .bind(redirect_uris)
        .bind(grant_types)
        .bind(scopes)
        .bind(created_by)
        .fetch_one(&self.db)
        .await?;
        Ok(client_from_row(&row))
    }

    pub async fn client_by_public_id(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<OAuth2Client, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{CLIENT_SELECT} WHERE organization_id = $1 AND client_id = $2 AND deleted_at IS NULL"
        )))
        .bind(organization_id)
        .bind(client_id)
        .fetch_optional(&self.db)
        .await?
        .ok_or(StoreError::ClientNotFound)?;
        Ok(client_from_row(&row))
    }

    pub async fn client_by_public_id_any_org(
        &self,
        client_id: &str,
    ) -> Result<OAuth2Client, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{CLIENT_SELECT} WHERE client_id = $1 AND deleted_at IS NULL"
        )))
        .bind(client_id)
        .fetch_optional(&self.db)
        .await?
        .ok_or(StoreError::ClientNotFound)?;
        Ok(client_from_row(&row))
    }

    pub async fn list_clients(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<OAuth2Client>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{CLIENT_SELECT} WHERE organization_id = $1 AND deleted_at IS NULL ORDER BY created_at"
        )))
        .bind(organization_id)
        .fetch_all(&self.db)
        .await?;
        let ids: Vec<Uuid> = rows.iter().map(|row| row.get("id")).collect();
        let with_secret = self.client_ids_with_secret(&ids).await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let mut client = client_from_row(&row);
                client.has_secret = with_secret.contains(&client.id);
                client
            })
            .collect())
    }

    pub async fn client_ids_with_secret(&self, ids: &[Uuid]) -> Result<HashSet<Uuid>, StoreError> {
        if ids.is_empty() {
            return Ok(HashSet::new());
        }
        let rows = sqlx::query(
            "SELECT DISTINCT client_id FROM oauth2_client_secrets
             WHERE client_id = ANY($1) AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(ids)
        .fetch_all(&self.db)
        .await?;
        Ok(rows.iter().map(|row| row.get("client_id")).collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_client(
        &self,
        organization_id: Uuid,
        client_id: &str,
        name: &str,
        icon: &str,
        redirect_uris: &[String],
        grant_types: &[String],
        scopes: &[String],
    ) -> Result<OAuth2Client, StoreError> {
        let row = sqlx::query(
            "UPDATE oauth2_clients
             SET name = $3, icon = $4, redirect_uris = $5, grant_types = $6, scopes = $7,
                 updated_at = now()
             WHERE organization_id = $1 AND client_id = $2 AND deleted_at IS NULL
             RETURNING id, client_id, organization_id, name, icon, client_type,
                       redirect_uris, grant_types, scopes, created_by, created_at, updated_at",
        )
        .bind(organization_id)
        .bind(client_id)
        .bind(name)
        .bind(icon)
        .bind(redirect_uris)
        .bind(grant_types)
        .bind(scopes)
        .fetch_optional(&self.db)
        .await?
        .ok_or(StoreError::ClientNotFound)?;
        Ok(client_from_row(&row))
    }

    /// Soft-deletes the client and revokes everything it minted: live
    /// grant families (and their api keys), outstanding codes, and all
    /// client secret rows.
    pub async fn delete_client(
        &self,
        organization_id: Uuid,
        client_id: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.db.begin().await?;
        let row = sqlx::query(
            "UPDATE oauth2_clients
             SET deleted_at = now(), updated_at = now()
             WHERE organization_id = $1 AND client_id = $2 AND deleted_at IS NULL
             RETURNING id",
        )
        .bind(organization_id)
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::ClientNotFound)?;
        let client_pk: Uuid = row.get("id");
        let grants = sqlx::query(
            "UPDATE oauth2_tokens
             SET revoked_at = now(), updated_at = now()
             WHERE client_id = $1 AND revoked_at IS NULL
             RETURNING api_key_id",
        )
        .bind(client_pk)
        .fetch_all(&mut *tx)
        .await?;
        let key_ids: Vec<String> = grants
            .into_iter()
            .filter_map(|row| row.get::<Option<String>, _>("api_key_id"))
            .collect();
        if !key_ids.is_empty() {
            sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE token_id = ANY($1)")
                .bind(&key_ids)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("UPDATE oauth2_authorization_codes SET used_at = now() WHERE client_id = $1 AND used_at IS NULL")
            .bind(client_pk)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM oauth2_client_secrets WHERE client_id = $1")
            .bind(client_pk)
            .execute(&mut *tx)
            .await?;
        tx.commit().await.map_err(StoreError::Database)
    }

    // ------------------------------------------------------------------
    // Client secrets (0004 shape, spec 35 3.1 hash)
    // ------------------------------------------------------------------

    /// Adds one hashed secret row to the client's credential inventory.
    /// `secret_prefix` is the lookup segment stored as bytes;
    /// verification is by hash, never prefix.
    ///
    /// Issuance is ADDITIVE: minting a replacement secret never retires
    /// the existing rows, so rotation can hand out the new credential
    /// before the old one is decommissioned (overlap/grace). Each row is
    /// independently revoked via [`Self::delete_client_secret`];
    /// [`Self::delete_client`] removes the whole inventory with the
    /// client. Returns the new row's id.
    pub async fn issue_client_secret(
        &self,
        client_pk: Uuid,
        secret_prefix: &[u8],
        hashed_secret: &[u8],
        display_secret: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<Uuid, StoreError> {
        let row = sqlx::query(
            "INSERT INTO oauth2_client_secrets (client_id, secret_prefix, hashed_secret,
                     display_secret, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(client_pk)
        .bind(secret_prefix)
        .bind(hashed_secret)
        .bind(display_secret)
        .bind(expires_at)
        .fetch_one(&self.db)
        .await?;
        Ok(row.get("id"))
    }

    /// Lists a client's live secret inventory (metadata only — display
    /// form and timestamps, never hashes or usable secrets), newest
    /// first. Expired rows are hidden; only explicit retirement removes
    /// a credential.
    pub async fn list_client_secrets(
        &self,
        client_pk: Uuid,
    ) -> Result<Vec<ClientSecretRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, display_secret, created_at, last_used_at, expires_at
             FROM oauth2_client_secrets
             WHERE client_id = $1 AND (expires_at IS NULL OR expires_at > now())
             ORDER BY created_at DESC",
        )
        .bind(client_pk)
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| ClientSecretRow {
                id: row.get("id"),
                display_secret: row.get("display_secret"),
                created_at: row.get("created_at"),
                last_used_at: row.get("last_used_at"),
                expires_at: row.get("expires_at"),
            })
            .collect())
    }

    /// Retires ONE credential and revokes exactly the live grants issued
    /// through it (rows stamped with its id, plus their backing api keys)
    /// in one transaction. Grants minted under the client's other
    /// credentials — and public-client grants with no credential lineage
    /// — survive. Returns `false` when no live row matches, so callers
    /// answer a uniform 404 without leaking other clients' ids.
    pub async fn delete_client_secret(
        &self,
        client_pk: Uuid,
        secret_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.db.begin().await?;
        let row = sqlx::query(
            "DELETE FROM oauth2_client_secrets WHERE client_id = $1 AND id = $2 RETURNING id",
        )
        .bind(client_pk)
        .bind(secret_id)
        .fetch_optional(&mut *tx)
        .await?;
        if row.is_none() {
            return Ok(false);
        }
        let grants = sqlx::query(
            "UPDATE oauth2_tokens
             SET revoked_at = now(), updated_at = now()
             WHERE app_secret_id = $1 AND revoked_at IS NULL
             RETURNING api_key_id",
        )
        .bind(secret_id)
        .fetch_all(&mut *tx)
        .await?;
        let key_ids: Vec<String> = grants
            .into_iter()
            .filter_map(|row| row.get::<Option<String>, _>("api_key_id"))
            .collect();
        if !key_ids.is_empty() {
            sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE token_id = ANY($1)")
                .bind(&key_ids)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Verifies a client secret against every unexpired credential row,
    /// so all minted secrets of a client authenticate until each is
    /// retired or expires (additive rotation). A match records the
    /// credential's `last_used_at` and returns its row id — the
    /// credential lineage stamped onto the tokens this call lets issue.
    /// Missing/expired inventories and hash mismatches all answer the
    /// same way so client enumeration is impossible from status.
    pub async fn verify_client_secret(
        &self,
        client_pk: Uuid,
        secret: &str,
        hasher: &TokenHasher,
    ) -> Result<Option<Uuid>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, hashed_secret FROM oauth2_client_secrets
             WHERE client_id = $1 AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(client_pk)
        .fetch_all(&self.db)
        .await?;
        if rows.is_empty() {
            return Err(StoreError::NoClientSecret);
        }
        // The wire form is `prefix_segment` and the row stores the hash of
        // the SEGMENT only (`issue_secret`), so verification must strip the
        // prefix before hashing the presented secret.
        let Some((_, segment)) = split_wire_secret(secret) else {
            return Ok(None);
        };
        for row in &rows {
            let digest: Vec<u8> = row.get("hashed_secret");
            if hasher.verify_bytes(segment, &digest) {
                let secret_id: Uuid = row.get("id");
                // Best-effort usage marker: a failed UPDATE must not fail
                // an otherwise-successful authentication.
                let _ = sqlx::query(
                    "UPDATE oauth2_client_secrets SET last_used_at = now() WHERE id = $1",
                )
                .bind(secret_id)
                .execute(&self.db)
                .await;
                return Ok(Some(secret_id));
            }
        }
        Ok(None)
    }

    // ------------------------------------------------------------------
    // Authorization codes (single use via used_at)
    // ------------------------------------------------------------------

    /// Persists an issued code. `code` is the wire value; only its
    /// prefix and the spec 35 hash of the secret segment are stored.
    #[allow(clippy::too_many_arguments)]
    pub async fn store_code(
        &self,
        code: &str,
        client_pk: Uuid,
        user_id: Uuid,
        redirect_uri: &str,
        scopes: &[String],
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
        ttl: TimeDelta,
        hasher: &TokenHasher,
    ) -> Result<(), StoreError> {
        let (prefix, secret) = split_wire_secret(code).ok_or(StoreError::InvalidCode)?;
        let digest = hasher
            .hash_secret_bytes(secret)
            .map_err(|_| StoreError::InvalidCode)?;
        sqlx::query(
            "INSERT INTO oauth2_authorization_codes (secret_prefix, hashed_secret, user_id,
                     client_id, redirect_uri, scope, code_challenge, code_challenge_method,
                     expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + ($9 || ' seconds')::interval)",
        )
        .bind(prefix)
        .bind(&digest)
        .bind(user_id)
        .bind(client_pk)
        .bind(redirect_uri)
        .bind(join_scopes(scopes))
        .bind(code_challenge)
        .bind(code_challenge_method)
        .bind(ttl.num_seconds().to_string())
        .execute(&self.db)
        .await?;
        Ok(())
    }

    /// Redeems a code and issues the successor credentials in ONE
    /// transaction: the row is locked by prefix, the hash verified, the
    /// client/redirect/PKCE bindings checked, and only THEN is `used_at`
    /// set together with the successor `api_keys` + grant inserts. Any
    /// failed check — wrong client, wrong redirect, bad verifier, missing
    /// verifier, or a storage failure inside issuance — rolls the
    /// transaction back and leaves the code live (audit P2: consumption
    /// must never precede binding validation and issuance). Unknown,
    /// consumed, expired, and hash-mismatched codes answer `InvalidCode`;
    /// binding failures answer their specific variant so the service can
    /// pick the RFC code.
    #[allow(clippy::too_many_lines)]
    pub async fn exchange_code(
        &self,
        params: &CodeExchangeParams<'_>,
        hasher: &TokenHasher,
    ) -> Result<ExchangeOutcome, StoreError> {
        let (prefix, secret) = split_wire_secret(params.code).ok_or(StoreError::InvalidCode)?;
        let (at_prefix, at_secret) =
            split_wire_secret(params.access_token).ok_or(StoreError::InvalidCode)?;
        let hashed_at = hasher
            .hash_secret_bytes(at_secret)
            .map_err(|_| StoreError::InvalidCode)?;
        let refresh_pair = match params.refresh_token {
            Some(token) => {
                let (refresh_prefix, refresh_secret) =
                    split_wire_secret(token).ok_or(StoreError::InvalidRefresh)?;
                let digest = hasher
                    .hash_secret_bytes(refresh_secret)
                    .map_err(|_| StoreError::InvalidRefresh)?;
                (Some(refresh_prefix.to_vec()), Some(digest))
            }
            None => (None, None),
        };
        let mut tx = self.db.begin().await?;
        let row = sqlx::query(
            "SELECT id, hashed_secret, user_id, client_id, redirect_uri, scope,
                    code_challenge, code_challenge_method
             FROM oauth2_authorization_codes
             WHERE secret_prefix = $1 AND used_at IS NULL AND expires_at > now()
             FOR UPDATE",
        )
        .bind(prefix)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::InvalidCode);
        };
        let digest: Vec<u8> = row.get("hashed_secret");
        if !hasher.verify_bytes(secret, &digest) {
            return Err(StoreError::InvalidCode);
        }
        let user_id: Uuid = row.get("user_id");
        let scopes = split_scopes(&row.get::<String, _>("scope"));
        let stored_scope: String = row.get("scope");
        // --- binding validation, all before any consumption ---
        if row.get::<Uuid, _>("client_id") != params.client_pk {
            return Err(StoreError::GrantClientMismatch);
        }
        let stored_redirect: Option<String> = row.get("redirect_uri");
        if let Some(stored) = &stored_redirect
            && params.redirect_uri != Some(stored.as_str())
        {
            return Err(StoreError::RedirectMismatch);
        }
        let challenge: Option<String> = row.get("code_challenge");
        if let Some(challenge) = &challenge {
            let verifier = params.code_verifier.ok_or(StoreError::PkceRequired)?;
            if !super::service::verify_pkce_s256(challenge, verifier) {
                return Err(StoreError::PkceFailed);
            }
        } else if params.code_verifier.is_some() {
            return Err(StoreError::PkceNotRequested);
        }
        // --- validation passed: consume + issue atomically ---
        let id: Uuid = row.get("id");
        let consumed = sqlx::query(
            "UPDATE oauth2_authorization_codes SET used_at = now()
             WHERE id = $1 AND used_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if consumed.rows_affected() != 1 {
            // Lost the race for a concurrent redemption of the same row.
            return Err(StoreError::InvalidCode);
        }
        // Consumption remains inside the same transaction as artifact
        // validation. A stale digest or expired validity explicitly rolls it
        // back before the service can start a fresh bounded attempt.
        let validity = match prepare_successor(
            &mut tx,
            &hashed_at,
            refresh_pair.1.as_deref(),
            params.access_secs,
            params.refresh_ttl,
        )
        .await
        {
            Ok(validity) => validity,
            Err(error) => {
                tx.rollback().await?;
                return Err(error);
            }
        };
        insert_access_key(
            &mut tx,
            params.api_key_id,
            user_id,
            &hashed_at,
            params.client_public_id,
            &scopes,
            validity.access_expires_at,
        )
        .await?;
        let (refresh_prefix, refresh_hash) = refresh_pair;
        sqlx::query(
            "INSERT INTO oauth2_tokens (client_id, user_id, api_key_id,
                     secret_prefix, hashed_secret, refresh_prefix, refresh_hash, scope,
                     expires_at, family_id, refresh_expires_at, app_secret_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(params.client_pk)
        .bind(user_id)
        .bind(params.api_key_id)
        .bind(at_prefix)
        .bind(&hashed_at)
        .bind(&refresh_prefix)
        .bind(&refresh_hash)
        .bind(stored_scope)
        .bind(validity.access_expires_at)
        .bind(params.family_id)
        .bind(validity.refresh_expires_at)
        .bind(params.app_secret_id)
        .execute(&mut *tx)
        .await?;
        if let Err(error) = ensure_successor_fresh(&mut tx, &validity).await {
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        Ok(ExchangeOutcome { scopes, validity })
    }

    // ------------------------------------------------------------------
    // Grants: oauth2_tokens rows + backing api_keys rows
    // ------------------------------------------------------------------

    /// Rotates a refresh token and issues its successor credentials in
    /// ONE transaction: lock by (unique) refresh prefix, hash verify,
    /// lifecycle checks (revoked / rotated / expiry), the client binding
    /// check, and only THEN the guarded consume plus the successor
    /// `api_keys` + grant inserts. A rotated row means replay: the
    /// transaction rolls back and the caller must revoke the whole family
    /// (`RefreshReuse`, spec 10 / OAuth 2.0 Security BCP). A client
    /// mismatch rolls back WITHOUT consuming the predecessor, so the
    /// legitimate client can still rotate it.
    #[allow(clippy::too_many_lines)]
    pub async fn rotate_refresh(
        &self,
        params: &RefreshRotationParams<'_>,
        hasher: &TokenHasher,
    ) -> Result<RotationOutcome, StoreError> {
        let (prefix, secret) =
            split_wire_secret(params.refresh_token).ok_or(StoreError::InvalidRefresh)?;
        let (at_prefix, at_secret) =
            split_wire_secret(params.access_token).ok_or(StoreError::InvalidRefresh)?;
        let hashed_at = hasher
            .hash_secret_bytes(at_secret)
            .map_err(|_| StoreError::InvalidRefresh)?;
        let successor_pair = match params.successor_refresh_token {
            Some(token) => {
                let (successor_prefix, successor_secret) =
                    split_wire_secret(token).ok_or(StoreError::InvalidRefresh)?;
                let digest = hasher
                    .hash_secret_bytes(successor_secret)
                    .map_err(|_| StoreError::InvalidRefresh)?;
                (Some(successor_prefix.to_vec()), Some(digest))
            }
            None => (None, None),
        };
        let mut tx = self.db.begin().await?;
        let row = sqlx::query(
            "SELECT client_id, family_id, user_id, scope, refresh_expires_at,
                    refresh_hash, rotated_at, revoked_at, app_secret_id
             FROM oauth2_tokens
             WHERE refresh_prefix = $1
             FOR UPDATE",
        )
        .bind(prefix)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::InvalidRefresh)?;
        let digest: Vec<u8> = row.get("refresh_hash");
        if !hasher.verify_bytes(secret, &digest) {
            return Err(StoreError::InvalidRefresh);
        }
        if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() {
            return Err(StoreError::InvalidRefresh);
        }
        if row.get::<Option<DateTime<Utc>>, _>("rotated_at").is_some() {
            // Replay: roll back untouched (nothing was consumed here) and
            // let the caller revoke the family.
            return Err(StoreError::RefreshReuse);
        }
        if row
            .get::<Option<DateTime<Utc>>, _>("refresh_expires_at")
            .is_some_and(|at| at <= Utc::now())
        {
            return Err(StoreError::InvalidRefresh);
        }
        // --- client binding, BEFORE consumption: a token presented to the
        // wrong client is never burned ---
        if row.get::<Uuid, _>("client_id") != params.client_pk {
            return Err(StoreError::GrantClientMismatch);
        }
        // --- validation passed: consume + issue atomically ---
        let consumed = sqlx::query(
            "UPDATE oauth2_tokens SET rotated_at = now(), updated_at = now()
             WHERE refresh_prefix = $1 AND rotated_at IS NULL AND revoked_at IS NULL",
        )
        .bind(prefix)
        .execute(&mut *tx)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(StoreError::InvalidRefresh);
        }
        let user_id: Uuid = row.get("user_id");
        let scopes = split_scopes(&row.get::<String, _>("scope"));
        let stored_scope: String = row.get("scope");
        // As in code exchange, stale artifacts and expiry explicitly undo the
        // predecessor's guarded consumption before any retry can begin.
        let validity = match prepare_successor(
            &mut tx,
            &hashed_at,
            successor_pair.1.as_deref(),
            params.access_secs,
            params.refresh_ttl,
        )
        .await
        {
            Ok(validity) => validity,
            Err(error) => {
                tx.rollback().await?;
                return Err(error);
            }
        };
        insert_access_key(
            &mut tx,
            params.api_key_id,
            user_id,
            &hashed_at,
            params.client_public_id,
            &scopes,
            validity.access_expires_at,
        )
        .await?;
        // Successors stay in the consumed row's family (pre-0009 rows
        // without one open a fresh family, matching the old posture).
        let family_id: Option<Uuid> = row.get("family_id");
        // Credential lineage: the secret that authenticated this rotation
        // (None for public clients), falling back to the consumed row's
        // lineage so a successor never outruns its predecessor's
        // revocation boundary.
        let inherited_secret_id: Option<Uuid> = row.get("app_secret_id");
        let app_secret_id = params.app_secret_id.or(inherited_secret_id);
        let (successor_prefix, successor_hash) = successor_pair;
        sqlx::query(
            "INSERT INTO oauth2_tokens (client_id, user_id, api_key_id,
                     secret_prefix, hashed_secret, refresh_prefix, refresh_hash, scope,
                     expires_at, family_id, refresh_expires_at, app_secret_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(params.client_pk)
        .bind(user_id)
        .bind(params.api_key_id)
        .bind(at_prefix)
        .bind(&hashed_at)
        .bind(&successor_prefix)
        .bind(&successor_hash)
        .bind(stored_scope)
        .bind(validity.access_expires_at)
        .bind(family_id.unwrap_or_else(Uuid::now_v7))
        .bind(validity.refresh_expires_at)
        .bind(app_secret_id)
        .execute(&mut *tx)
        .await?;
        if let Err(error) = ensure_successor_fresh(&mut tx, &validity).await {
            tx.rollback().await?;
            return Err(error);
        }
        tx.commit().await?;
        Ok(RotationOutcome {
            user_id,
            scopes,
            validity,
        })
    }

    /// Revokes every live grant in a rotation family and revokes the
    /// backing api keys in the same transaction (reuse detection,
    /// spec 10 / OAuth 2.0 Security BCP).
    pub async fn revoke_family(&self, family_id: Uuid) -> Result<(), StoreError> {
        let mut tx = self.db.begin().await?;
        let rows = sqlx::query(
            "UPDATE oauth2_tokens SET revoked_at = now(), updated_at = now()
             WHERE family_id = $1 AND revoked_at IS NULL
             RETURNING api_key_id",
        )
        .bind(family_id)
        .fetch_all(&mut *tx)
        .await?;
        let key_ids: Vec<String> = rows
            .into_iter()
            .filter_map(|row| row.get::<Option<String>, _>("api_key_id"))
            .collect();
        if !key_ids.is_empty() {
            sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE token_id = ANY($1)")
                .bind(&key_ids)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await.map_err(StoreError::Database)
    }

    /// Revokes a grant (family) addressed by its refresh-token prefix.
    pub async fn family_by_refresh_prefix(
        &self,
        prefix: &[u8],
    ) -> Result<Option<Uuid>, StoreError> {
        let row = sqlx::query("SELECT family_id FROM oauth2_tokens WHERE refresh_prefix = $1")
            .bind(prefix)
            .fetch_optional(&self.db)
            .await?;
        Ok(row.and_then(|row| row.get("family_id")))
    }

    /// The client a grant family belongs to (revocation binding).
    pub async fn client_by_grant_family(
        &self,
        family_id: Uuid,
    ) -> Result<Option<Uuid>, StoreError> {
        let row = sqlx::query("SELECT client_id FROM oauth2_tokens WHERE family_id = $1 LIMIT 1")
            .bind(family_id)
            .fetch_optional(&self.db)
            .await?;
        Ok(row.map(|row| row.get("client_id")))
    }

    /// Revokes a grant (family) addressed by its access-token api key id,
    /// as presented on the RFC 7009 endpoint.
    pub async fn family_by_api_key_id(&self, api_key_id: &str) -> Result<Option<Uuid>, StoreError> {
        let row = sqlx::query("SELECT family_id FROM oauth2_tokens WHERE api_key_id = $1")
            .bind(api_key_id)
            .fetch_optional(&self.db)
            .await?;
        Ok(row.and_then(|row| row.get("family_id")))
    }

    /// Spec 10 all-apps user purge: revoke every live grant the subject
    /// obtained through the provider (any application) and consume the
    /// subject's outstanding codes. Grant rows and their backing api keys
    /// go in one transaction. This is the explicit "remove everything"
    /// path; removing one application goes through
    /// [`Self::revoke_user_grants_for_client`] instead.
    pub async fn revoke_user_tokens(&self, user_id: Uuid) -> Result<RevokedSummary, StoreError> {
        let mut tx = self.db.begin().await?;
        let codes = sqlx::query(
            "UPDATE oauth2_authorization_codes SET used_at = now()
             WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let rows = sqlx::query(
            "UPDATE oauth2_tokens SET revoked_at = now(), updated_at = now()
             WHERE user_id = $1 AND revoked_at IS NULL
             RETURNING api_key_id, rotated_at",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;
        // Rotated predecessors are swept with the current rows (the
        // `revoke_family` posture: no stale grant rows survive), but the
        // user-facing count reports live grants, not rotation history.
        let grants = u64::try_from(
            rows.iter()
                .filter(|row| row.get::<Option<DateTime<Utc>>, _>("rotated_at").is_none())
                .count(),
        )
        .unwrap_or(u64::MAX);
        let key_ids: Vec<String> = rows
            .into_iter()
            .filter_map(|row| row.get::<Option<String>, _>("api_key_id"))
            .collect();
        if !key_ids.is_empty() {
            sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE token_id = ANY($1)")
                .bind(&key_ids)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(RevokedSummary { grants, codes })
    }

    /// Per-application revocation for one subject: consume the subject's
    /// outstanding codes for that client, revoke the subject's live grant
    /// rows for that client, and revoke the backing api keys — all in one
    /// transaction. Other applications' grants for the same subject (and
    /// this application's grants for other subjects) are untouched, which
    /// is the whole point of requiring `client_id` on the revocation
    /// surface. Returns what was removed; `grants` counts the revoked
    /// grant rows.
    pub async fn revoke_user_grants_for_client(
        &self,
        user_id: Uuid,
        client_public_id: &str,
    ) -> Result<RevokedSummary, StoreError> {
        let mut tx = self.db.begin().await?;
        let client = sqlx::query(
            "SELECT id FROM oauth2_clients WHERE client_id = $1 AND deleted_at IS NULL",
        )
        .bind(client_public_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::ClientNotFound)?;
        let client_pk: Uuid = client.get("id");
        let codes = sqlx::query(
            "UPDATE oauth2_authorization_codes SET used_at = now()
             WHERE user_id = $1 AND client_id = $2 AND used_at IS NULL",
        )
        .bind(user_id)
        .bind(client_pk)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let rows = sqlx::query(
            "UPDATE oauth2_tokens SET revoked_at = now(), updated_at = now()
             WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL
             RETURNING api_key_id, rotated_at",
        )
        .bind(user_id)
        .bind(client_pk)
        .fetch_all(&mut *tx)
        .await?;
        let grants = u64::try_from(
            rows.iter()
                .filter(|row| row.get::<Option<DateTime<Utc>>, _>("rotated_at").is_none())
                .count(),
        )
        .unwrap_or(u64::MAX);
        let key_ids: Vec<String> = rows
            .into_iter()
            .filter_map(|row| row.get::<Option<String>, _>("api_key_id"))
            .collect();
        if !key_ids.is_empty() {
            sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE token_id = ANY($1)")
                .bind(&key_ids)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(RevokedSummary { grants, codes })
    }

    /// Per-user authorized-application projection: one row per application
    /// the subject holds live grants on, with the union of grant scopes,
    /// the newest lifecycle timestamps, and the count of outstanding codes
    /// per-app revocation would consume. Soft-deleted clients never appear
    /// (deleting a client already revoked everything it minted).
    pub async fn list_grants_for_user(&self, user_id: Uuid) -> Result<Vec<GrantView>, StoreError> {
        let rows = sqlx::query(
            "SELECT c.id AS client_pk, c.client_id, c.organization_id, c.name, c.icon,
                    c.client_type,
                    array_agg(t.scope) AS grant_scopes,
                    min(t.created_at) AS granted_at,
                    max(t.expires_at) AS access_expires_at,
                    max(t.refresh_expires_at) AS refresh_expires_at,
                    count(*) AS active_grants,
                    max(k.last_used_at) AS last_used_at,
                    (SELECT count(*)
                       FROM oauth2_authorization_codes ac
                      WHERE ac.user_id = $1 AND ac.client_id = c.id
                        AND ac.used_at IS NULL AND ac.expires_at > now()) AS pending_codes
             FROM oauth2_tokens t
             JOIN oauth2_clients c ON c.id = t.client_id AND c.deleted_at IS NULL
             LEFT JOIN api_keys k ON k.token_id = t.api_key_id
             WHERE t.user_id = $1 AND t.revoked_at IS NULL AND t.rotated_at IS NULL
             GROUP BY c.id
             ORDER BY lower(c.name), c.client_id",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                // Each grant row stores its space-delimited scope string;
                // the view exposes the deduplicated union across grants.
                let mut scopes: Vec<String> = row
                    .get::<Vec<String>, _>("grant_scopes")
                    .iter()
                    .flat_map(|scope| split_scopes(scope))
                    .collect();
                scopes.sort();
                scopes.dedup();
                GrantView {
                    client_pk: row.get("client_pk"),
                    client_id: row.get("client_id"),
                    organization_id: row.get("organization_id"),
                    name: row.get("name"),
                    icon: row.get("icon"),
                    client_type: row.get("client_type"),
                    scopes,
                    granted_at: row.get("granted_at"),
                    last_used_at: row.get("last_used_at"),
                    access_expires_at: row.get("access_expires_at"),
                    refresh_expires_at: row.get("refresh_expires_at"),
                    active_grants: row.get("active_grants"),
                    pending_codes: row.get("pending_codes"),
                }
            })
            .collect())
    }

    /// Resolves a grants-surface subject (`me`, a user id, or an exact
    /// username) to a live user id. Soft-deleted users are invisible; the
    /// caller answers the uniform 404.
    pub async fn user_id_by_principal(&self, principal: &str) -> Result<Option<Uuid>, StoreError> {
        if let Ok(id) = Uuid::parse_str(principal) {
            let row = sqlx::query("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL")
                .bind(id)
                .fetch_optional(&self.db)
                .await?;
            return Ok(row.map(|row| row.get("id")));
        }
        let row =
            sqlx::query("SELECT id FROM users WHERE username = $1 AND deleted_at IS NULL LIMIT 1")
                .bind(principal)
                .fetch_optional(&self.db)
                .await?;
        Ok(row.map(|row| row.get("id")))
    }

    // ------------------------------------------------------------------
    // Authorization checks (same tables the audit lane reads)
    // ------------------------------------------------------------------

    pub async fn is_organization_member(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT 1 AS ok FROM organization_members
             WHERE user_id = $1 AND organization_id = $2",
        )
        .bind(user_id)
        .bind(organization_id)
        .fetch_optional(&self.db)
        .await?;
        Ok(row.is_some())
    }

    pub async fn is_site_owner(&self, user_id: Uuid) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT 1 AS ok
             FROM role_assignments ra
             JOIN roles r ON r.id = ra.role_id
             WHERE ra.user_id = $1 AND r.name = 'owner'
             LIMIT 1",
        )
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;
        Ok(row.is_some())
    }

    /// The deployment's default organization: the landing organization
    /// for RFC 7591 dynamic registrations (the same organization the
    /// login flows give new subjects). Matches the users-lane lookup.
    pub async fn default_organization_id(&self) -> Result<Option<Uuid>, StoreError> {
        let row =
            sqlx::query("SELECT id FROM organizations WHERE is_default AND deleted_at IS NULL")
                .fetch_optional(&self.db)
                .await?;
        Ok(row.map(|row| row.get("id")))
    }
}

#[cfg(test)]
mod wire_secret_tests {
    use super::split_wire_secret;

    #[test]
    fn splits_at_the_fixed_segment_offset() {
        let code = format!("abcdefghijkl_{}", "A".repeat(43));
        let (prefix, segment) = split_wire_secret(&code).expect("splits");
        assert_eq!(prefix, b"abcdefghijkl");
        assert_eq!(segment, "A".repeat(43));
    }

    #[test]
    fn underscores_inside_the_segment_do_not_move_the_separator() {
        // Base64url's alphabet includes `_`, so a legitimate 32-byte
        // secret can contain underscores. They live INSIDE the final 43
        // characters and never shift the separator.
        let segment = format!("{}_{tail}", "A".repeat(20), tail = "A".repeat(22));
        let wire = format!("lcs_{segment}");
        let (prefix, parsed) = split_wire_secret(&wire).expect("splits");
        assert_eq!(prefix, b"lcs");
        assert_eq!(parsed, segment);
    }

    #[test]
    fn rejects_malformed_wire_shapes() {
        // Too short, no room for the separator, no separator at the
        // offset, and an empty prefix are all unparseable.
        assert!(split_wire_secret("lcs_short").is_none());
        assert!(split_wire_secret(&"A".repeat(43)).is_none());
        assert!(split_wire_secret(&format!("lcs-{}", "A".repeat(43))).is_none());
        assert!(split_wire_secret(&format!("_{}", "A".repeat(43))).is_none());
    }
}

#[cfg(test)]
mod artifact_freshness_tests {
    use std::time::Duration;

    use chrono::{TimeDelta, Utc};
    use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
    use sqlx::PgPool;

    use super::{IssuedValidity, StoreError, prepare_successor};

    async fn migrated_pool(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
        let db = pg.fresh_db(tag).await.expect("fresh database");
        let pool = db.pool().await.expect("pool");
        let migrations = bundled_migrations().expect("migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("apply migrations");
        (db, pool)
    }

    async fn seed_signing_sequence(pool: &PgPool, sequence: u32) {
        sqlx::query(
            "INSERT INTO encryption_keys (feature, sequence, secret, starts_at)
             VALUES ('token_hash', $1, 'c2VjcmV0', now() - interval '1 minute')",
        )
        .bind(i32::try_from(sequence).expect("small test sequence"))
        .execute(pool)
        .await
        .expect("seed durable signing sequence");
    }

    fn digest(sequence: u32) -> Vec<u8> {
        let mut bytes = vec![0x41; 36];
        bytes[..4].copy_from_slice(&sequence.to_be_bytes());
        bytes
    }

    #[tokio::test]
    async fn stale_access_and_refresh_digests_are_validated_independently() {
        let pg = TestPg::start().await.expect("PostgreSQL");
        let (_db, pool) = migrated_pool(&pg, "oauth_digest_independent").await;
        seed_signing_sequence(&pool, 2).await;
        let stale = digest(1);
        let current = digest(2);

        let mut access_stale = pool.begin().await.expect("begin access-stale");
        let error = prepare_successor(
            &mut access_stale,
            &stale,
            Some(&current),
            3_600,
            Some(TimeDelta::hours(1)),
        )
        .await
        .expect_err("stale access must fail even with a current refresh digest");
        assert!(matches!(error, StoreError::StaleAccessSequence));
        access_stale.rollback().await.expect("rollback access-stale");

        let mut refresh_stale = pool.begin().await.expect("begin refresh-stale");
        let error = prepare_successor(
            &mut refresh_stale,
            &current,
            Some(&stale),
            3_600,
            Some(TimeDelta::hours(1)),
        )
        .await
        .expect_err("stale refresh must fail even with a current access digest");
        assert!(matches!(error, StoreError::StaleRefreshSequence));
        refresh_stale.rollback().await.expect("rollback refresh-stale");

        let mut current_pair = pool.begin().await.expect("begin current pair");
        prepare_successor(
            &mut current_pair,
            &current,
            Some(&current),
            3_600,
            Some(TimeDelta::hours(1)),
        )
        .await
        .expect("two current digests remain valid");
        current_pair.rollback().await.expect("rollback current pair");
    }

    #[test]
    fn exact_expiry_is_not_fresh_for_either_artifact() {
        let now = Utc::now();
        let later = now + TimeDelta::hours(1);
        let access_exact = IssuedValidity {
            access_expires_at: now,
            refresh_expires_at: Some(later),
        };
        let refresh_exact = IssuedValidity {
            access_expires_at: later,
            refresh_expires_at: Some(now),
        };
        let fresh = IssuedValidity {
            access_expires_at: later,
            refresh_expires_at: Some(later),
        };
        assert!(!access_exact.is_fresh_at(now));
        assert!(!refresh_exact.is_fresh_at(now));
        assert!(fresh.is_fresh_at(now));
    }

    #[tokio::test]
    async fn lock_wait_longer_than_ttl_uses_the_post_wait_clock() {
        let pg = TestPg::start().await.expect("PostgreSQL");
        let (_db, pool) = migrated_pool(&pg, "oauth_lock_wait_ttl").await;
        seed_signing_sequence(&pool, 1).await;

        let mut holder = pool.begin().await.expect("begin lock holder");
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtext('lock token-hash-keyring-rotate')::bigint)",
        )
        .execute(&mut *holder)
        .await
        .expect("hold rotation lock");
        let mut waiting = pool.begin().await.expect("begin waiting writer");
        let pending = tokio::spawn(async move {
            let access = digest(1);
            let refresh = digest(1);
            let result = prepare_successor(
                &mut waiting,
                &access,
                Some(&refresh),
                1,
                Some(TimeDelta::milliseconds(1_100)),
            )
            .await;
            (waiting, result)
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let waiting_count = sqlx::query_scalar::<_, i64>(
                "SELECT count(*)::bigint FROM pg_stat_activity
                 WHERE datname = current_database() AND pid <> pg_backend_pid()
                   AND wait_event_type = 'Lock' AND query LIKE '%pg_advisory_xact_lock%'",
            )
            .fetch_one(&pool)
            .await
            .expect("read lock wait");
            if waiting_count > 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "writer never waited");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Longer than both requested lifetimes. Pre-lock or transaction-start
        // timestamps would already be dead; post-lock timestamps must not be.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        let released_at = Utc::now();
        holder.commit().await.expect("release rotation lock");
        let (mut waiting, result) = pending.await.expect("join waiting writer");
        let validity = result.expect("fresh post-wait validity");
        assert!(validity.access_expires_at > released_at);
        assert!(
            validity
                .refresh_expires_at
                .is_some_and(|expires_at| expires_at > released_at)
        );
        waiting.rollback().await.expect("rollback waiting writer");
    }
}
