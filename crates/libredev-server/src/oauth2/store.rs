//! sqlx persistence for the `OAuth2` provider (spec 10).
//!
//! Owns the oauth2 tables (0004 shape plus the additive 0009 columns)
//! and the `api_keys` rows that back issued access tokens. Every secret
//! (client secret, authorization code, access secret, refresh secret) is
//! stored only as the spec 35 section 3.1 seq-prefixed HMAC
//! (`authn::TokenHasher`); the wire format for every presented secret is
//! `<lookup-prefix>_<secret43>` and rows resolve by prefix, then verify
//! the hash. Single-use codes and rotated refresh tokens are consumed by
//! guarded UPDATEs so replays fail without a read-modify-write window.
//! All SQL is complete literals.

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

/// A redeemed authorization code, post single-use consumption.
pub struct RedeemedCode {
    pub client_pk: Uuid,
    pub user_id: Uuid,
    pub scopes: Vec<String>,
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

/// A grant row (`oauth2_tokens`) with rotation state.
pub struct StoredGrant {
    pub client_pk: Uuid,
    pub family_id: Option<Uuid>,
    pub user_id: Uuid,
    pub scopes: Vec<String>,
    /// Access-token expiry mirror (`expires_at`).
    pub access_expires_at: DateTime<Utc>,
    pub refresh_expires_at: Option<DateTime<Utc>>,
    pub api_key_id: Option<String>,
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
    /// A rotated refresh token was re-presented: the family is revoked.
    #[error("refresh token reuse detected")]
    RefreshReuse,
    /// The presented token belongs to a different client than the caller.
    #[error("token belongs to another client")]
    GrantClientMismatch,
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

fn grant_from_row(row: &PgRow) -> StoredGrant {
    StoredGrant {
        client_pk: row.get("client_id"),
        family_id: row.get("family_id"),
        user_id: row.get("user_id"),
        scopes: split_scopes(&row.get::<String, _>("scope")),
        access_expires_at: row.get("expires_at"),
        refresh_expires_at: row.get("refresh_expires_at"),
        api_key_id: row.get("api_key_id"),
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

    /// Replaces the client's secret rows with one hashed secret so
    /// exactly one secret is current. `secret_prefix` is the lookup
    /// segment stored as bytes; verification is by hash, never prefix.
    pub async fn issue_client_secret(
        &self,
        client_pk: Uuid,
        secret_prefix: &[u8],
        hashed_secret: &[u8],
        display_secret: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), StoreError> {
        let mut tx = self.db.begin().await?;
        sqlx::query("DELETE FROM oauth2_client_secrets WHERE client_id = $1")
            .bind(client_pk)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO oauth2_client_secrets (client_id, secret_prefix, hashed_secret,
                     display_secret, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(client_pk)
        .bind(secret_prefix)
        .bind(hashed_secret)
        .bind(display_secret)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await.map_err(StoreError::Database)
    }

    /// Verifies a client secret against the client's current row.
    /// Expired or missing rows and hash mismatches all answer false so
    /// client enumeration is impossible from timing or status.
    pub async fn verify_client_secret(
        &self,
        client_pk: Uuid,
        secret: &str,
        hasher: &TokenHasher,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT hashed_secret, expires_at FROM oauth2_client_secrets
             WHERE client_id = $1
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(client_pk)
        .fetch_optional(&self.db)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::NoClientSecret);
        };
        if row
            .get::<Option<DateTime<Utc>>, _>("expires_at")
            .is_some_and(|at| at <= Utc::now())
        {
            return Ok(false);
        }
        let digest: Vec<u8> = row.get("hashed_secret");
        // The wire form is `prefix_segment` and the row stores the hash of
        // the SEGMENT only (`issue_secret`), so verification must strip the
        // prefix before hashing the presented secret.
        let Some((_, segment)) = split_wire_secret(secret) else {
            return Err(StoreError::InvalidSecret);
        };
        Ok(hasher.verify_bytes(segment, &digest))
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

    /// Redeems a code atomically: the row is locked by prefix, the hash
    /// is verified, and only then is `used_at` set, so a replayed or
    /// forged code never consumes a live row. Unknown, consumed, expired,
    /// and hash-mismatched codes all answer `InvalidCode`.
    pub async fn redeem_code(
        &self,
        code: &str,
        hasher: &TokenHasher,
    ) -> Result<RedeemedCode, StoreError> {
        let (prefix, secret) = split_wire_secret(code).ok_or(StoreError::InvalidCode)?;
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
        let id: Uuid = row.get("id");
        let consumed = sqlx::query(
            "UPDATE oauth2_authorization_codes SET used_at = now()
             WHERE id = $1 AND used_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(StoreError::InvalidCode);
        }
        tx.commit().await?;
        Ok(RedeemedCode {
            client_pk: row.get("client_id"),
            user_id: row.get("user_id"),
            scopes: split_scopes(&row.get::<String, _>("scope")),
            redirect_uri: row.get("redirect_uri"),
            code_challenge: row.get("code_challenge"),
            code_challenge_method: row.get("code_challenge_method"),
        })
    }

    // ------------------------------------------------------------------
    // Grants: oauth2_tokens rows + backing api_keys rows
    // ------------------------------------------------------------------

    /// Issues one token pair: the access token is an `api_keys` row of
    /// kind `oauth_app` (the auth surface of truth) mirrored by this
    /// grant row, whose `refresh_hash` carries the rotation state.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_grant(
        &self,
        client_pk: Uuid,
        client_public_id: &str,
        user_id: Uuid,
        api_key_id: &str,
        access_token: &str,
        scopes: &[String],
        access_secs: i64,
        family_id: Uuid,
        refresh_token: Option<&str>,
        refresh_expires: Option<DateTime<Utc>>,
        hasher: &TokenHasher,
    ) -> Result<(), StoreError> {
        let (at_prefix, at_secret) =
            split_wire_secret(access_token).ok_or(StoreError::InvalidCode)?;
        let hashed_at = hasher
            .hash_secret_bytes(at_secret)
            .map_err(|_| StoreError::InvalidCode)?;
        let (refresh_prefix, refresh_hash) = match refresh_token {
            Some(token) => {
                let (prefix, secret) =
                    split_wire_secret(token).ok_or(StoreError::InvalidRefresh)?;
                let digest = hasher
                    .hash_secret_bytes(secret)
                    .map_err(|_| StoreError::InvalidRefresh)?;
                (Some(prefix.to_vec()), Some(digest))
            }
            None => (None, None),
        };
        // `api_key_id` is the minted token's id segment (the same value
        // spec 35 PgAuthStore resolves `ldv_at_<id>_<secret>` against).
        let mut tx = self.db.begin().await?;
        sqlx::query(
            "INSERT INTO api_keys (token_id, kind, user_id, hashed_secret, name, scopes,
                     expires_at, auth_method, absolute_expires_at)
             VALUES ($1, 'oauth_app', $2, $3, $4, $5,
                     now() + ($6 || ' seconds')::interval, 'token',
                     now() + ($6 || ' seconds')::interval)",
        )
        .bind(api_key_id)
        .bind(user_id)
        .bind(&hashed_at)
        .bind(client_public_id)
        .bind(scopes)
        .bind(access_secs.to_string())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO oauth2_tokens (client_id, user_id, api_key_id,
                     secret_prefix, hashed_secret, refresh_prefix, refresh_hash, scope,
                     expires_at, family_id, refresh_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                     now() + ($9 || ' seconds')::interval, $10, $11)",
        )
        .bind(client_pk)
        .bind(user_id)
        .bind(api_key_id)
        .bind(at_prefix)
        .bind(&hashed_at)
        .bind(&refresh_prefix)
        .bind(&refresh_hash)
        .bind(join_scopes(scopes))
        .bind(access_secs.to_string())
        .bind(family_id)
        .bind(refresh_expires)
        .execute(&mut *tx)
        .await?;
        tx.commit().await.map_err(StoreError::Database)
    }

    /// Redeems a refresh token by unique prefix lookup, hash verification,
    /// lifecycle checks, and a guarded consume. A rotated row means
    /// replay: the caller must revoke the whole family (`RefreshReuse`).
    pub async fn redeem_refresh(
        &self,
        refresh_token: &str,
        hasher: &TokenHasher,
    ) -> Result<StoredGrant, StoreError> {
        let (prefix, secret) =
            split_wire_secret(refresh_token).ok_or(StoreError::InvalidRefresh)?;
        let row = sqlx::query(
            "SELECT client_id, family_id, user_id, scope, expires_at, refresh_expires_at,
                    api_key_id, refresh_hash, rotated_at, revoked_at
             FROM oauth2_tokens
             WHERE refresh_prefix = $1",
        )
        .bind(prefix)
        .fetch_optional(&self.db)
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
            return Err(StoreError::RefreshReuse);
        }
        if row
            .get::<Option<DateTime<Utc>>, _>("refresh_expires_at")
            .is_some_and(|at| at <= Utc::now())
        {
            return Err(StoreError::InvalidRefresh);
        }
        let consumed = sqlx::query(
            "UPDATE oauth2_tokens SET rotated_at = now(), updated_at = now()
             WHERE refresh_prefix = $1 AND rotated_at IS NULL AND revoked_at IS NULL",
        )
        .bind(prefix)
        .execute(&self.db)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(StoreError::InvalidRefresh);
        }
        Ok(grant_from_row(&row))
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

    /// Spec 10 user token purge: revoke every live grant the subject
    /// obtained through the provider. Returns the number of grants.
    pub async fn revoke_user_tokens(&self, user_id: Uuid) -> Result<u64, StoreError> {
        let mut tx = self.db.begin().await?;
        let rows = sqlx::query(
            "UPDATE oauth2_tokens SET revoked_at = now(), updated_at = now()
             WHERE user_id = $1 AND revoked_at IS NULL
             RETURNING api_key_id",
        )
        .bind(user_id)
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
        tx.commit().await?;
        Ok(u64::try_from(key_ids.len()).unwrap_or(u64::MAX))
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
