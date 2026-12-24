//! GitHub sign-in identity persistence against the shared
//! `user_identities` table with `method = 'github'` (the 0001 baseline
//! comment explicitly reserves that discriminator).
//!
//! Uniqueness rides the existing partial index
//! `user_identities_external ON (method, issuer, external_id) WHERE
//! external_id <> ''`, so github.com and a GitHub Enterprise host
//! namespace separately (distinct issuers) and never collide with OIDC
//! identities (distinct method). `external_id` is the numeric GitHub user
//! id as text.
//!
//! The `oauth_*` token columns stay empty for these rows on purpose:
//! GitHub's OAuth-app access token is short-lived and this lane has no
//! after-login use for it, so there is nothing to seal at rest. The
//! `claims` jsonb carries a non-sensitive profile snapshot refreshed on
//! every successful login.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Row};
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};
use uuid::Uuid;

use crate::authn::store::{Role, StoreError, StoreHandle, UserRecord};

/// The `method` discriminator this module owns in `user_identities`.
pub const GITHUB_METHOD: &str = "github";

/// Cross-replica first-user claim lock, the same named advisory lock the
/// password bootstrap takes (`authn::pg_store`) so a GitHub first-login
/// and a `/bootstrap` race serialize against each other instead of both
/// minting an owner.
const FIRST_USER_LOCK_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtext('lock first-user-setup')::bigint)";

const SELECT_IDENTITY: &str = "
    SELECT user_id, issuer, external_id, linked_at
      FROM user_identities
     WHERE method = 'github' AND issuer = $1 AND external_id = $2";

const SELECT_IDENTITY_BY_USER: &str = "
    SELECT user_id, issuer, external_id, linked_at
      FROM user_identities
     WHERE method = 'github' AND user_id = $1 AND external_id <> ''
     LIMIT 1";

const INSERT_IDENTITY: &str = "
    INSERT INTO user_identities
        (id, user_id, method, issuer, external_id, claims)
    VALUES ($1, $2, 'github', $3, $4, $5)
    ON CONFLICT (method, issuer, external_id) WHERE external_id <> '' DO NOTHING
    RETURNING id";

const UPDATE_IDENTITY_CLAIMS: &str = "
    UPDATE user_identities
       SET claims = $3, updated_at = now()
     WHERE method = 'github' AND issuer = $1 AND external_id = $2";

/// A bound GitHub identity row.
#[derive(Debug, Clone)]
pub struct GithubIdentityRecord {
    pub user_id: Uuid,
    pub issuer: String,
    pub external_id: String,
    pub linked_at: DateTime<Utc>,
}

/// Outcomes of the atomic "create user and bind identity" step (mirrors
/// the OIDC lane's taxonomy so the handlers read the same way).
#[derive(Debug, thiserror::Error)]
pub enum GithubProvisionError {
    #[error("username is taken")]
    UsernameTaken,
    #[error("email is taken")]
    EmailTaken,
    #[error(transparent)]
    Failed(StoreError),
}

/// Identity and provisioning repository used by the GitHub sign-in flow.
#[async_trait]
#[allow(clippy::missing_errors_doc)] // trait docs below per method
pub trait GithubIdentityStore: Send + Sync {
    /// Find the identity bound to `(github, issuer, external_id)`.
    async fn find_identity(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<GithubIdentityRecord>, StoreError>;

    /// Find the single GitHub identity bound to a user. Other identity
    /// methods remain namespaced and do not impersonate this lookup.
    async fn find_identity_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Option<GithubIdentityRecord>, StoreError>;

    /// Bind a GitHub identity to an existing password user. The implementation
    /// rechecks the expected email and both sides of the identity conflict
    /// under a per-user lock; separate handler lookups are only preflights.
    async fn bind_identity(
        &self,
        user_id: Uuid,
        expected_email: &str,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<(), StoreError>;

    /// Refresh the profile snapshot on every successful login. A missing
    /// row is a silent no-op (callers treat refresh as best-effort).
    async fn refresh_profile(
        &self,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<(), StoreError>;

    /// Create the user and bind the identity as one store operation. The
    /// caller has already enforced signups/first-user policy; the first
    /// user still gets the owner treatment inside the transaction.
    async fn provision_user(
        &self,
        email: &str,
        username: &str,
        role: Role,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<UserRecord, GithubProvisionError>;
}

/// In-memory implementation paired with [`crate::authn::InMemoryAuthStore`]
/// for tests and in-memory deployments (mirrors `InMemoryOidcStore::linked`
/// semantics: provisioning writes through the paired auth store; unique
/// username/email rules are enforced here because the paired auth store
/// cannot be enumerated).
#[derive(Default)]
pub struct InMemoryGithubStore {
    inner: Mutex<MemoryInner>,
    auth: Option<StoreHandle>,
}

#[derive(Default)]
struct MemoryInner {
    identities: HashMap<(String, String), GithubIdentityRecord>,
    by_user: HashMap<Uuid, GithubIdentityRecord>,
    claims: HashMap<(String, String), Value>,
    usernames: HashSet<String>,
    emails: HashSet<String>,
}

impl std::fmt::Debug for InMemoryGithubStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryGithubStore")
    }
}

impl InMemoryGithubStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pair with the deployment's auth store so provisioned users are
    /// resolvable by later logins.
    #[must_use]
    pub fn linked(auth: StoreHandle) -> Self {
        Self {
            inner: Mutex::new(MemoryInner::default()),
            auth: Some(auth),
        }
    }

    /// Record an externally created user so collision rules see it.
    /// Test seam.
    pub fn observe_user(&self, user: &UserRecord) {
        let mut inner = self.inner.lock().expect("github store lock");
        inner.usernames.insert(user.username.to_lowercase());
        if !user.email.is_empty() {
            inner.emails.insert(user.email.to_lowercase());
        }
    }
}

#[async_trait]
impl GithubIdentityStore for InMemoryGithubStore {
    async fn find_identity(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<GithubIdentityRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("github store lock")
            .identities
            .get(&(issuer.to_owned(), external_id.to_owned()))
            .cloned())
    }

    async fn find_identity_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Option<GithubIdentityRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("github store lock")
            .by_user
            .get(&user_id)
            .cloned())
    }

    async fn bind_identity(
        &self,
        user_id: Uuid,
        expected_email: &str,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<(), StoreError> {
        let auth = self.auth.as_ref().ok_or_else(|| {
            StoreError::Internal("linked auth store is required for conversion".to_owned())
        })?;
        let user = auth
            .find_user_by_id(user_id)
            .await?
            .ok_or_else(|| StoreError::Conflict("conversion user no longer exists".to_owned()))?;
        if user.email.trim().to_lowercase() != expected_email.trim().to_lowercase()
            || user.login_type != crate::authn::store::AuthMethod::Password
            || user.hashed_password.is_empty()
            || user.status == crate::authn::store::UserStatus::Suspended
        {
            return Err(StoreError::Conflict(
                "conversion account is no longer eligible".to_owned(),
            ));
        }
        let email_owner = auth
            .find_user_by_email(expected_email)
            .await?
            .ok_or_else(|| {
                StoreError::Conflict("conversion email owner no longer exists".to_owned())
            })?;
        if email_owner.id != user_id {
            return Err(StoreError::Conflict(
                "conversion email belongs to another user".to_owned(),
            ));
        }
        let mut inner = self.inner.lock().expect("github store lock");
        let key = (issuer.to_owned(), external_id.to_owned());
        if inner.identities.contains_key(&key) || inner.by_user.contains_key(&user_id) {
            return Err(StoreError::Conflict(
                "identity or account is already linked".to_owned(),
            ));
        }
        let record = GithubIdentityRecord {
            user_id,
            issuer: issuer.to_owned(),
            external_id: external_id.to_owned(),
            linked_at: Utc::now(),
        };
        inner.identities.insert(key.clone(), record.clone());
        inner.by_user.insert(user_id, record);
        inner.claims.insert(key, claims.clone());
        Ok(())
    }

    async fn refresh_profile(
        &self,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("github store lock");
        let key = (issuer.to_owned(), external_id.to_owned());
        if inner.identities.contains_key(&key) {
            inner.claims.insert(key, claims.clone());
        }
        Ok(())
    }

    async fn provision_user(
        &self,
        email: &str,
        username: &str,
        role: Role,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<UserRecord, GithubProvisionError> {
        {
            let inner = self.inner.lock().expect("github store lock");
            if inner.usernames.contains(&username.to_lowercase()) {
                return Err(GithubProvisionError::UsernameTaken);
            }
            if inner.emails.contains(&email.to_lowercase()) {
                return Err(GithubProvisionError::EmailTaken);
            }
        }
        let user = match &self.auth {
            Some(auth) => auth
                .create_user(email, username, "", role)
                .await
                .map_err(|error| match error {
                    StoreError::Conflict(message) if message.contains("email") => {
                        GithubProvisionError::EmailTaken
                    }
                    other => GithubProvisionError::Failed(other),
                })?,
            None => UserRecord {
                id: Uuid::now_v7(),
                email: email.to_owned(),
                username: username.to_owned(),
                hashed_password: String::new(),
                login_type: crate::authn::store::AuthMethod::Oidc,
                role,
                status: crate::authn::store::UserStatus::Active,
                created_at: Utc::now(),
                hashed_otp: None,
                otp_expires_at: None,
            },
        };
        let mut inner = self.inner.lock().expect("github store lock");
        let record = GithubIdentityRecord {
            user_id: user.id,
            issuer: issuer.to_owned(),
            external_id: external_id.to_owned(),
            linked_at: Utc::now(),
        };
        if inner
            .identities
            .insert((issuer.to_owned(), external_id.to_owned()), record.clone())
            .is_some()
        {
            return Err(GithubProvisionError::Failed(StoreError::Conflict(
                "identity is already linked".to_owned(),
            )));
        }
        inner.by_user.insert(user.id, record);
        inner
            .claims
            .insert((issuer.to_owned(), external_id.to_owned()), claims.clone());
        inner.usernames.insert(user.username.to_lowercase());
        inner.emails.insert(user.email.to_lowercase());
        Ok(user)
    }
}

/// Postgres implementation. No keyring: no token material is written
/// (module docs), so there is nothing to seal.
pub struct PgGithubStore {
    pool: PgPool,
}

impl std::fmt::Debug for PgGithubStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PgGithubStore")
    }
}

impl PgGithubStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl GithubIdentityStore for PgGithubStore {
    async fn find_identity(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<GithubIdentityRecord>, StoreError> {
        let row = sqlx::query_as::<_, (Uuid, String, String, DateTime<Utc>)>(SELECT_IDENTITY)
            .bind(issuer)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(row.map(
            |(user_id, issuer, external_id, linked_at)| GithubIdentityRecord {
                user_id,
                issuer,
                external_id,
                linked_at,
            },
        ))
    }

    async fn find_identity_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Option<GithubIdentityRecord>, StoreError> {
        let row =
            sqlx::query_as::<_, (Uuid, String, String, DateTime<Utc>)>(SELECT_IDENTITY_BY_USER)
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(row.map(
            |(user_id, issuer, external_id, linked_at)| GithubIdentityRecord {
                user_id,
                issuer,
                external_id,
                linked_at,
            },
        ))
    }

    async fn bind_identity(
        &self,
        user_id: Uuid,
        expected_email: &str,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        // Serialize first-time GitHub links for one user across processes.
        // The subject unique index alone cannot stop two different subjects
        // from being linked to the same account concurrently.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("github-conversion:{user_id}"))
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let target = sqlx::query("SELECT id, email, hashed_password, login_type, status::text FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?
            .ok_or_else(|| StoreError::Conflict("conversion user no longer exists".to_owned()))?;
        let target_email: String = target
            .try_get("email")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let password_present: bool = target
            .try_get::<Option<Vec<u8>>, _>("hashed_password")
            .map_err(|error| StoreError::Internal(error.to_string()))?
            .is_some_and(|password| !password.is_empty());
        let login_type: String = target
            .try_get("login_type")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let status: String = target
            .try_get("status")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if !target_email.eq_ignore_ascii_case(expected_email.trim()) {
            return Err(StoreError::Conflict(
                "conversion email changed before binding".to_owned(),
            ));
        }
        if !password_present || login_type != "password" || status == "suspended" {
            return Err(StoreError::Conflict(
                "conversion account is no longer eligible".to_owned(),
            ));
        }
        let email_owner = sqlx::query("SELECT id FROM users WHERE lower(email) = lower($1) AND deleted_at IS NULL AND email <> ''")
            .bind(expected_email.trim())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if let Some(owner) = email_owner
            && owner
                .try_get::<Uuid, _>("id")
                .map_err(|error| StoreError::Internal(error.to_string()))?
                != user_id
        {
            return Err(StoreError::Conflict(
                "conversion email belongs to another user".to_owned(),
            ));
        }
        let existing = sqlx::query(SELECT_IDENTITY_BY_USER)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if existing.is_some() {
            return Err(StoreError::Conflict(
                "account already has a GitHub identity".to_owned(),
            ));
        }
        let inserted = sqlx::query(INSERT_IDENTITY)
            .bind(Uuid::now_v7())
            .bind(user_id)
            .bind(issuer)
            .bind(external_id)
            .bind(claims)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if inserted.is_none() {
            return Err(StoreError::Conflict(
                "identity is already linked".to_owned(),
            ));
        }
        tx.commit()
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))
    }

    async fn refresh_profile(
        &self,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<(), StoreError> {
        sqlx::query(UPDATE_IDENTITY_CLAIMS)
            .bind(issuer)
            .bind(external_id)
            .bind(claims)
            .execute(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(())
    }

    async fn provision_user(
        &self,
        email: &str,
        username: &str,
        role: Role,
        issuer: &str,
        external_id: &str,
        claims: &Value,
    ) -> Result<UserRecord, GithubProvisionError> {
        let mut tx = self.pool.begin().await.map_err(|error| {
            GithubProvisionError::Failed(StoreError::Internal(error.to_string()))
        })?;
        sqlx::query(FIRST_USER_LOCK_SQL)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| {
                GithubProvisionError::Failed(StoreError::Internal(error.to_string()))
            })?;
        let user_count: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM users WHERE deleted_at IS NULL AND NOT is_system",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|error| GithubProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        let role = if user_count == 0 { Role::Owner } else { role };
        // Same identity-only insert shape as the OIDC lane: password-less
        // account, active status, provider-gated login.
        let inserted = sqlx::query(
            "INSERT INTO users (username, email, hashed_password, status)
             VALUES ($1, $2, NULL, 'active')
             ON CONFLICT DO NOTHING
             RETURNING id",
        )
        .bind(username)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| GithubProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        let Some(row) = inserted else {
            let username_hit: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL)",
            )
            .bind(username)
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| GithubProvisionError::Failed(StoreError::Internal(error.to_string())))?;
            return Err(if username_hit {
                GithubProvisionError::UsernameTaken
            } else {
                GithubProvisionError::EmailTaken
            });
        };
        let user_id: Uuid = row.try_get("id").map_err(|error| {
            GithubProvisionError::Failed(StoreError::Internal(error.to_string()))
        })?;
        let identity_id = Uuid::now_v7();
        let inserted_identity = sqlx::query(INSERT_IDENTITY)
            .bind(identity_id)
            .bind(user_id)
            .bind(issuer)
            .bind(external_id)
            .bind(claims)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| {
                GithubProvisionError::Failed(StoreError::Internal(error.to_string()))
            })?;
        if inserted_identity.is_none() {
            return Err(GithubProvisionError::Failed(StoreError::Conflict(
                "identity is already linked".to_owned(),
            )));
        }
        if role == Role::Owner {
            crate::users::bootstrap::seed_first_owner_tx(&mut tx, user_id)
                .await
                .map_err(|error| {
                    GithubProvisionError::Failed(StoreError::Internal(error.to_string()))
                })?;
        }
        tx.commit().await.map_err(|error| {
            GithubProvisionError::Failed(StoreError::Internal(error.to_string()))
        })?;
        if role == Role::Owner {
            crate::authorization::invalidate_role_cache();
        }
        Ok(UserRecord {
            id: user_id,
            email: email.to_owned(),
            username: username.to_owned(),
            hashed_password: String::new(),
            login_type: crate::authn::store::AuthMethod::Oidc,
            role,
            status: crate::authn::store::UserStatus::Active,
            created_at: Utc::now(),
            hashed_otp: None,
            otp_expires_at: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::InMemoryAuthStore;
    use serde_json::json;
    use std::sync::Arc;

    #[tokio::test]
    async fn memory_store_provisions_writes_through_and_dedups() {
        let auth: StoreHandle = Arc::new(InMemoryAuthStore::new());
        let store = InMemoryGithubStore::linked(Arc::clone(&auth));
        let claims = json!({"login": "ada"});
        let user = store
            .provision_user(
                "ada@example.com",
                "ada",
                Role::Member,
                "https://api.github.com",
                "42",
                &claims,
            )
            .await
            .expect("provision");
        // The paired auth store sees the user.
        assert!(
            auth.find_user_by_email("ada@example.com")
                .await
                .unwrap()
                .is_some()
        );
        let identity = store
            .find_identity("https://api.github.com", "42")
            .await
            .unwrap()
            .expect("identity");
        assert_eq!(identity.user_id, user.id);
        // A GHES issuer with the same numeric id is a different identity.
        assert!(
            store
                .find_identity("https://ghe.example.com/api/v3", "42")
                .await
                .unwrap()
                .is_none()
        );
        // Duplicate identity is refused, not silently re-bound.
        let duplicate = store
            .provision_user(
                "other@example.com",
                "other",
                Role::Member,
                "https://api.github.com",
                "42",
                &claims,
            )
            .await;
        assert!(matches!(
            duplicate,
            Err(GithubProvisionError::Failed(StoreError::Conflict(_)))
        ));
        // Username/email collisions surface typed.
        assert!(matches!(
            store
                .provision_user(
                    "zed@example.com",
                    "ADA",
                    Role::Member,
                    "https://api.github.com",
                    "43",
                    &claims,
                )
                .await
                .err(),
            Some(GithubProvisionError::UsernameTaken)
        ));
        assert!(matches!(
            store
                .provision_user(
                    "ADA@example.com",
                    "zed",
                    Role::Member,
                    "https://api.github.com",
                    "44",
                    &claims,
                )
                .await
                .err(),
            Some(GithubProvisionError::EmailTaken)
        ));
        store
            .refresh_profile("https://api.github.com", "42", &json!({"login": "ada2"}))
            .await
            .expect("refresh");
        store
            .refresh_profile("https://api.github.com", "missing", &json!({}))
            .await
            .expect("refresh is a no-op for unknown rows");
    }
}
