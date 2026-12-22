//! Credential records and the in-memory repository used by the server.

use std::{collections::HashMap, fmt, sync::Arc};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use subtle::ConstantTimeEq;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("authn store failure: {0}")]
    Internal(String),
    #[error("authn record already exists: {0}")]
    Conflict(String),
}

impl From<StoreError> for crate::ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict(message) => Self::from(libredev_common::Error::conflict(message)),
            StoreError::Internal(message) => Self::from(
                libredev_common::Error::internal("Authentication store failed.")
                    .with_detail(message),
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Session,
    Pat,
    Provisioner,
    OauthApp,
}

impl TokenKind {
    #[must_use]
    pub const fn token_type(self) -> &'static str {
        match self {
            Self::Session | Self::OauthApp => "at",
            Self::Pat => "pat",
            Self::Provisioner => "pr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Password,
    Oidc,
    Passkey,
    Token,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Amr(pub u8);

impl Amr {
    pub const PWD: Self = Self(1);
    pub const OTP: Self = Self(2);
    pub const WEBAUTHN: Self = Self(4);
    pub const MFA: Self = Self(8);

    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    Active,
    Suspended,
    Dormant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Member,
    Owner,
}

#[derive(Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    pub hashed_password: String,
    pub login_type: AuthMethod,
    pub role: Role,
    pub status: UserStatus,
    pub created_at: DateTime<Utc>,
    pub hashed_otp: Option<String>,
    pub otp_expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone)]
pub struct TokenRecord {
    pub id: String,
    pub user_id: Uuid,
    pub kind: TokenKind,
    pub hashed_secret: String,
    pub scopes: Vec<String>,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub lifetime_secs: i64,
    pub last_used_at: Option<DateTime<Utc>>,
    pub last_used_ip: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub absolute_expires_at: Option<DateTime<Utc>>,
    pub auth_method: AuthMethod,
    pub amr: Amr,
    pub revoked_at: Option<DateTime<Utc>>,
    pub csrf_token: Option<String>,
    pub pending_mfa: bool,
}

#[derive(Clone)]
pub struct NewToken {
    pub user_id: Uuid,
    pub kind: TokenKind,
    pub hashed_secret: String,
    pub scopes: Vec<String>,
    pub name: String,
    pub lifetime_secs: i64,
    pub absolute_lifetime_secs: Option<i64>,
    pub auth_method: AuthMethod,
    pub amr: Amr,
    pub pending_mfa: bool,
    pub csrf_token: Option<String>,
}

fn redacted_option<T>(value: Option<&T>) -> Option<&'static str> {
    value.map(|_| "<redacted>")
}

impl fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRecord")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("username", &self.username)
            .field("hashed_password", &"<redacted>")
            .field("login_type", &self.login_type)
            .field("role", &self.role)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("hashed_otp", &redacted_option(self.hashed_otp.as_ref()))
            .field("otp_expires_at", &self.otp_expires_at)
            .finish()
    }
}

impl fmt::Debug for TokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("hashed_secret", &"<redacted>")
            .field("scopes", &self.scopes)
            .field("name", &self.name)
            .field("created_at", &self.created_at)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("last_used_at", &self.last_used_at)
            .field("last_used_ip", &self.last_used_ip)
            .field("expires_at", &self.expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .field("auth_method", &self.auth_method)
            .field("amr", &self.amr)
            .field("revoked_at", &self.revoked_at)
            .field("csrf_token", &redacted_option(self.csrf_token.as_ref()))
            .field("pending_mfa", &self.pending_mfa)
            .finish()
    }
}

impl fmt::Debug for NewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewToken")
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("hashed_secret", &"<redacted>")
            .field("scopes", &self.scopes)
            .field("name", &self.name)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("absolute_lifetime_secs", &self.absolute_lifetime_secs)
            .field("auth_method", &self.auth_method)
            .field("amr", &self.amr)
            .field("pending_mfa", &self.pending_mfa)
            .field("csrf_token", &redacted_option(self.csrf_token.as_ref()))
            .finish()
    }
}

#[async_trait]
#[allow(clippy::missing_errors_doc)]
pub trait AuthStore: Send + Sync {
    async fn count_users(&self) -> Result<u64, StoreError>;
    async fn create_user(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
        role: Role,
    ) -> Result<UserRecord, StoreError>;
    /// Create the initial owner only if the store is still empty.
    ///
    /// Implementations must perform the emptiness check and insertion as one
    /// atomic operation. Durable stores need a transaction or conditional
    /// insert that remains atomic across processes.
    async fn create_first_owner(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
    ) -> Result<UserRecord, StoreError>;
    async fn find_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError>;
    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError>;
    async fn reactivate_user(&self, user_id: Uuid) -> Result<(), StoreError>;
    async fn set_password(&self, user_id: Uuid, hashed_password: &str) -> Result<(), StoreError>;
    async fn set_one_time_passcode(
        &self,
        user_id: Uuid,
        hashed_otp: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    /// Consume a passcode, replace the password, and revoke sessions as one
    /// store operation. The expected hash binds this operation to the snapshot
    /// verified by the handler, so a concurrent redemption cannot both win.
    ///
    /// Durable stores must override this with a transaction or conditional
    /// update. The compatibility default fails closed rather than pretending
    /// that separate calls are atomic.
    async fn consume_one_time_passcode(
        &self,
        _user_id: Uuid,
        _expected_hashed_otp: &str,
        _hashed_password: &str,
        _now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        Err(StoreError::Internal(
            "atomic one-time passcode redemption is not supported".to_owned(),
        ))
    }
    async fn create_token(&self, id: &str, row: NewToken) -> Result<TokenRecord, StoreError>;
    async fn find_token_by_id(&self, id: &str) -> Result<Option<TokenRecord>, StoreError>;

    /// Downcast support for the durable store's re-hash verification path
    /// (see `middleware::require_session`). Implementors return `self`;
    /// consumers must `downcast_ref` against the concrete store and fall
    /// back to the service hasher when it misses.
    fn as_any(&self) -> &dyn std::any::Any;
    async fn touch_token(
        &self,
        id: &str,
        last_used_at: Option<DateTime<Utc>>,
        last_used_ip: Option<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), StoreError>;
    async fn revoke_token(&self, id: &str) -> Result<(), StoreError>;
    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, StoreError>;
    async fn list_tokens_for_user(&self, user_id: Uuid) -> Result<Vec<TokenRecord>, StoreError>;
}

#[derive(Default)]
pub struct InMemoryAuthStore {
    inner: std::sync::Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    users: HashMap<Uuid, UserRecord>,
    by_email: HashMap<String, Uuid>,
    tokens: HashMap<String, TokenRecord>,
}

fn insert_user(
    inner: &mut Inner,
    email: &str,
    username: &str,
    hashed_password: &str,
    role: Role,
) -> Result<UserRecord, StoreError> {
    let email = email.trim().to_lowercase();
    if inner.by_email.contains_key(&email) {
        return Err(StoreError::Conflict("email already exists".to_owned()));
    }
    let user = UserRecord {
        id: Uuid::now_v7(),
        email: email.clone(),
        username: username.trim().to_owned(),
        hashed_password: hashed_password.to_owned(),
        login_type: AuthMethod::Password,
        role,
        status: UserStatus::Active,
        created_at: Utc::now(),
        hashed_otp: None,
        otp_expires_at: None,
    };
    inner.users.insert(user.id, user.clone());
    inner.by_email.insert(email, user.id);
    Ok(user)
}

impl std::fmt::Debug for InMemoryAuthStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryAuthStore")
    }
}

impl InMemoryAuthStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuthStore for InMemoryAuthStore {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn count_users(&self) -> Result<u64, StoreError> {
        let count = self.inner.lock().expect("store lock").users.len();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    async fn create_user(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
        role: Role,
    ) -> Result<UserRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        insert_user(&mut inner, email, username, hashed_password, role)
    }

    async fn create_first_owner(
        &self,
        email: &str,
        username: &str,
        hashed_password: &str,
    ) -> Result<UserRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if !inner.users.is_empty() {
            return Err(StoreError::Conflict(
                "Initial setup is already complete.".to_owned(),
            ));
        }
        insert_user(&mut inner, email, username, hashed_password, Role::Owner)
    }

    async fn find_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, StoreError> {
        let inner = self.inner.lock().expect("store lock");
        Ok(inner
            .by_email
            .get(&email.trim().to_lowercase())
            .and_then(|id| inner.users.get(id))
            .cloned())
    }

    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<UserRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("store lock")
            .users
            .get(&id)
            .cloned())
    }

    async fn reactivate_user(&self, user_id: Uuid) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        if user.status == UserStatus::Dormant {
            user.status = UserStatus::Active;
        }
        Ok(())
    }

    async fn set_password(&self, user_id: Uuid, hashed_password: &str) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        hashed_password.clone_into(&mut user.hashed_password);
        user.login_type = AuthMethod::Password;
        user.hashed_otp = None;
        user.otp_expires_at = None;
        Ok(())
    }

    async fn set_one_time_passcode(
        &self,
        user_id: Uuid,
        hashed_otp: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        user.hashed_otp = Some(hashed_otp.to_owned());
        user.otp_expires_at = Some(expires_at);
        Ok(())
    }

    async fn consume_one_time_passcode(
        &self,
        user_id: Uuid,
        expected_hashed_otp: &str,
        hashed_password: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let valid = inner.users.get(&user_id).is_some_and(|user| {
            user.otp_expires_at.is_some_and(|expiry| expiry > now)
                && user.hashed_otp.as_deref().is_some_and(|current| {
                    bool::from(current.as_bytes().ct_eq(expected_hashed_otp.as_bytes()))
                })
        });
        if !valid {
            return Ok(false);
        }
        let user = inner
            .users
            .get_mut(&user_id)
            .ok_or_else(|| StoreError::Internal("user not found".to_owned()))?;
        hashed_password.clone_into(&mut user.hashed_password);
        user.login_type = AuthMethod::Password;
        user.hashed_otp = None;
        user.otp_expires_at = None;
        for token in inner.tokens.values_mut() {
            if token.user_id == user_id && token.revoked_at.is_none() {
                token.revoked_at = Some(now);
            }
        }
        Ok(true)
    }

    async fn create_token(&self, id: &str, row: NewToken) -> Result<TokenRecord, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if !inner.users.contains_key(&row.user_id) {
            return Err(StoreError::Internal("user not found".to_owned()));
        }
        if inner.tokens.contains_key(id) {
            return Err(StoreError::Conflict("token id already exists".to_owned()));
        }
        let now = Utc::now();
        let record = TokenRecord {
            id: id.to_owned(),
            user_id: row.user_id,
            kind: row.kind,
            hashed_secret: row.hashed_secret,
            scopes: row.scopes,
            name: row.name,
            created_at: now,
            lifetime_secs: row.lifetime_secs,
            last_used_at: None,
            last_used_ip: None,
            expires_at: now + chrono::Duration::seconds(row.lifetime_secs),
            absolute_expires_at: row
                .absolute_lifetime_secs
                .map(|seconds| now + chrono::Duration::seconds(seconds)),
            auth_method: row.auth_method,
            amr: row.amr,
            revoked_at: None,
            csrf_token: row.csrf_token,
            pending_mfa: row.pending_mfa,
        };
        inner.tokens.insert(record.id.clone(), record.clone());
        Ok(record)
    }

    async fn find_token_by_id(&self, id: &str) -> Result<Option<TokenRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("store lock")
            .tokens
            .get(id)
            .cloned())
    }

    async fn touch_token(
        &self,
        id: &str,
        last_used_at: Option<DateTime<Utc>>,
        last_used_ip: Option<String>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if let Some(row) = inner.tokens.get_mut(id) {
            if let Some(used) = last_used_at {
                row.last_used_at = Some(used);
                row.last_used_ip = last_used_ip;
            }
            if let Some(expires) = expires_at {
                row.expires_at = expires;
            }
        }
        Ok(())
    }

    async fn revoke_token(&self, id: &str) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        if let Some(row) = inner.tokens.get_mut(id) {
            row.revoked_at = Some(Utc::now());
        }
        Ok(())
    }

    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, StoreError> {
        let mut inner = self.inner.lock().expect("store lock");
        let mut count = 0u64;
        for row in inner.tokens.values_mut() {
            if row.user_id == user_id && row.revoked_at.is_none() {
                row.revoked_at = Some(Utc::now());
                count += 1;
            }
        }
        Ok(count)
    }

    async fn list_tokens_for_user(&self, user_id: Uuid) -> Result<Vec<TokenRecord>, StoreError> {
        let mut rows: Vec<TokenRecord> = self
            .inner
            .lock()
            .expect("store lock")
            .tokens
            .values()
            .filter(|row| row.user_id == user_id)
            .cloned()
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));
        Ok(rows)
    }
}

pub type StoreHandle = Arc<dyn AuthStore>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::tokens::mint;

    fn new_token(user_id: Uuid, kind: TokenKind, hashed_secret: String) -> NewToken {
        NewToken {
            user_id,
            kind,
            hashed_secret,
            scopes: vec!["libredev:all".to_owned()],
            name: "test".to_owned(),
            lifetime_secs: 60,
            absolute_lifetime_secs: (kind == TokenKind::Session).then_some(120),
            auth_method: AuthMethod::Password,
            amr: Amr::PWD,
            pending_mfa: false,
            csrf_token: (kind == TokenKind::Session).then(|| "csrf".to_owned()),
        }
    }

    #[tokio::test]
    async fn credential_crud_and_revoke_all() {
        let store = InMemoryAuthStore::new();
        let user = store
            .create_user("ops@example.com", "ops", "x", Role::Owner)
            .await
            .unwrap();
        assert_eq!(user.id.get_version(), Some(uuid::Version::SortRand));
        for kind in [TokenKind::Session, TokenKind::Pat] {
            let (id, secret, _) = mint(kind.token_type()).unwrap();
            store
                .create_token(&id, new_token(user.id, kind, secret))
                .await
                .unwrap();
        }
        assert_eq!(store.list_tokens_for_user(user.id).await.unwrap().len(), 2);
        assert_eq!(store.revoke_all_for_user(user.id).await.unwrap(), 2);
        assert!(
            store
                .list_tokens_for_user(user.id)
                .await
                .unwrap()
                .iter()
                .all(|row| row.revoked_at.is_some())
        );
    }

    #[test]
    fn amr_bits_compose() {
        let amr = Amr::PWD.union(Amr::MFA);
        assert!(amr.contains(Amr::PWD));
        assert!(amr.contains(Amr::MFA));
        assert!(!amr.contains(Amr::WEBAUTHN));
    }
}
