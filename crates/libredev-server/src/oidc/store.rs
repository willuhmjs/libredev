//! OIDC identity persistence against the real `user_identities` table
//! (migration `0001_baseline_core.sql`).
//!
//! The generic credential surface stays on [`crate::authn::store::AuthStore`];
//! this trait covers exactly the operations that trait lacks: lookup by
//! provider subject, atomic "provision user + bind identity", and per-login
//! claim/token refresh. The Postgres implementation writes the columns as
//! defined in 0001:
//!
//! ```text
//! user_identities(id, user_id, method, issuer, external_id,
//!                 oauth_access_token, oauth_refresh_token, oauth_expiry,
//!                 claims, linked_at, created_at, updated_at)
//! CREATE UNIQUE INDEX user_identities_external
//!   ON user_identities (method, issuer, external_id) WHERE external_id <> '';
//! ```
//!
//! Note (spec 10 says "unique on `(issuer, subject)`"): the landed DDL keys
//! uniqueness on `(method, issuer, external_id)` with a partial predicate on
//! non-empty `external_id`. That is a compatible superset for OIDC (`method`
//! is the constant `'oidc'` here); `external_id` is the DDL's name for the
//! OIDC `sub`.
//!
//! Token columns (`oauth_access_token`, `oauth_refresh_token`) are
//! envelope-encrypted at rest per the 0001 column contract (spec 18): the
//! write path seals each non-empty token with the `libredev-crypto` envelope
//! (purpose `oauth_token`, AAD bound to the `user_identities` row UUID via
//! [`crate::secrets::atrest`], the same idiom as the vault and workspace
//! tables) and stores the self-describing `ldv1.<key_version>.<base64>` text
//! encoding. Rows written before that write path stay readable: the read path
//! treats any stored value that does not self-describe as an envelope as
//! legacy plaintext and re-seals it on read (compare-and-set, so a concurrent
//! refresh is never clobbered).

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Row};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

use libredev_crypto::envelope::{FORMAT_VERSION, Keyring, MIN_CIPHERTEXT_LEN, Purpose};

use crate::{
    authn::store::{Role, StoreError, StoreHandle, UserRecord},
    secrets::atrest,
};

/// The `method` discriminator value this module owns in `user_identities`.
pub const OIDC_METHOD: &str = "oidc";

/// Table name bound into the AAD for `user_identities` token rows, mirroring
/// [`crate::secrets::atrest::VAULT_TABLE`] /
/// [`crate::secrets::atrest::WORKSPACE_TABLE`].
pub const IDENTITY_TABLE: &str = "user_identities";

/// Envelope purpose for `IdP` tokens (the crypto crate registers
/// `oauth_token` for exactly this column family).
const OAUTH_TOKEN_PURPOSE: Purpose = Purpose::OauthToken;

/// Wire prefix of the self-describing token encoding, identical to the
/// `ldv1.<key_version>.<base64>` format [`crate::secrets::atrest`] defines
/// for text columns. `user_identities` has no `key_version` mirror column
/// (0013 only extended the two secrets tables), so the blob's own version
/// segment is the single source of truth and no column-agreement check
/// applies here.
const TOKEN_TEXT_PREFIX: &str = "ldv1.";

/// `IdP` token material stored on the identity row. `None` values preserve the
/// previously stored token on refresh.
///
/// The Postgres store seals every non-empty token with the envelope keyring
/// before it reaches SQL and decrypts on read (spec 18 section 4, purpose
/// `oauth_token`); empty strings stay the "unset / keep previous" sentinel
/// and are never encrypted.
#[derive(Debug, Clone, Default)]
pub struct IdpTokens {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expiry: Option<DateTime<Utc>>,
}

/// A bound external identity row.
#[derive(Debug, Clone)]
pub struct IdentityRecord {
    pub user_id: Uuid,
    pub issuer: String,
    pub external_id: String,
    pub linked_at: DateTime<Utc>,
}

/// Outcomes of the atomic "create user and bind identity" step.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    #[error("username is taken")]
    UsernameTaken,
    #[error("email is taken")]
    EmailTaken,
    #[error(transparent)]
    Failed(StoreError),
}

impl From<ProvisionError> for crate::ApiError {
    fn from(error: ProvisionError) -> Self {
        match error {
            ProvisionError::UsernameTaken | ProvisionError::EmailTaken => Self::from(
                libredev_common::Error::conflict("That identity could not be provisioned."),
            ),
            ProvisionError::Failed(error) => Self::from(error),
        }
    }
}

/// Identity and provisioning repository used by the OIDC callback.
#[async_trait]
#[allow(clippy::missing_errors_doc)] // trait docs below per method
pub trait OidcStore: Send + Sync {
    /// Find the identity bound to `(oidc, issuer, external_id)`.
    async fn find_identity(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<IdentityRecord>, StoreError>;

    /// Find the (at most one) OIDC identity bound to a user; used for the
    /// "account already linked to another identity" rule.
    async fn find_identity_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Option<IdentityRecord>, StoreError>;

    /// Stored `IdP` tokens for one identity, decrypted. The Postgres store
    /// opens the envelope columns here and re-seals legacy plaintext rows on
    /// read; a row whose columns are both empty yields all-`None` tokens, an
    /// unknown identity yields `None`. Decryption failure is a hard store
    /// error (fail closed), never a silent empty token.
    async fn identity_tokens(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<IdpTokens>, StoreError>;

    /// Read only the merged claims for the OIDC identity owned by `user_id`.
    /// `None` means no OIDC identity is linked; a linked identity with no
    /// stored claims returns `Some({})`. No token or credential columns are
    /// part of this projection.
    async fn identity_claims_by_user(&self, user_id: Uuid) -> Result<Option<Value>, StoreError>;

    /// Bind a new identity to an existing user (the admin "bind identity to
    /// existing user" action; audited by the caller). Fails with
    /// [`StoreError::Conflict`] when either the identity or the user is
    /// already bound elsewhere.
    async fn bind_identity(
        &self,
        user_id: Uuid,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<(), StoreError>;

    /// Refresh stored tokens and the latest claims on every successful login.
    async fn refresh_identity(
        &self,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<(), StoreError>;

    /// Create the user and bind the identity as one store operation (spec 10:
    /// provisioning runs in one retried transaction). The caller has already
    /// enforced signups/first-user policy.
    #[allow(clippy::too_many_arguments)] // full provisioning input: identity, user, role, org
    async fn provision_user(
        &self,
        email: &str,
        username: &str,
        role: Role,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<UserRecord, ProvisionError>;
}

/// In-memory implementation pairing with [`crate::authn::InMemoryAuthStore`]
/// for tests and in-memory deployments. When constructed with
/// [`InMemoryOidcStore::linked`], provisioning writes through the paired auth
/// store so identity resolution and session issuance see the same users.
/// Username/email uniqueness mirrors (`users_username_active`,
/// `users_email_active`) are enforced here because the paired auth store
/// cannot be enumerated.
#[derive(Default)]
pub struct InMemoryOidcStore {
    inner: Mutex<MemoryInner>,
    auth: Option<StoreHandle>,
}

#[derive(Default)]
struct MemoryInner {
    identities: HashMap<(String, String), IdentityRecord>,
    by_user: HashMap<Uuid, IdentityRecord>,
    tokens: HashMap<(String, String), IdpTokens>,
    claims: HashMap<Uuid, Value>,
    usernames: HashSet<String>,
    emails: HashSet<String>,
    users: HashMap<Uuid, UserRecord>,
}

impl std::fmt::Debug for InMemoryOidcStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("InMemoryOidcStore")
    }
}

impl InMemoryOidcStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pair with the deployment's [`crate::authn::store::AuthStore`] so
    /// provisioned users are visible to `find_user_by_id` and
    /// `find_user_by_email` (write-through on [`OidcStore::provision_user`]).
    #[must_use]
    pub fn linked(auth: StoreHandle) -> Self {
        Self {
            inner: Mutex::new(MemoryInner::default()),
            auth: Some(auth),
        }
    }

    /// Record an externally created user (e.g. via the password bootstrap
    /// path) so username/email collision rules see it. Test seam.
    pub fn observe_user(&self, user: &UserRecord) {
        let mut inner = self.inner.lock().expect("oidc store lock");
        inner.usernames.insert(user.username.to_lowercase());
        if !user.email.is_empty() {
            inner.emails.insert(user.email.to_lowercase());
        }
        inner.users.insert(user.id, user.clone());
    }

    /// Users created through [`OidcStore::provision_user`]. Test seam.
    #[must_use]
    pub fn user_record(&self, user_id: Uuid) -> Option<UserRecord> {
        self.inner
            .lock()
            .expect("oidc store lock")
            .users
            .get(&user_id)
            .cloned()
    }
}

#[async_trait]
impl OidcStore for InMemoryOidcStore {
    async fn find_identity(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<IdentityRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("oidc store lock")
            .identities
            .get(&(issuer.to_owned(), external_id.to_owned()))
            .cloned())
    }

    async fn find_identity_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Option<IdentityRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("oidc store lock")
            .by_user
            .get(&user_id)
            .cloned())
    }

    async fn identity_tokens(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<IdpTokens>, StoreError> {
        let inner = self.inner.lock().expect("oidc store lock");
        let key = (issuer.to_owned(), external_id.to_owned());
        if !inner.identities.contains_key(&key) {
            return Ok(None);
        }
        Ok(Some(inner.tokens.get(&key).cloned().unwrap_or_default()))
    }

    async fn identity_claims_by_user(&self, user_id: Uuid) -> Result<Option<Value>, StoreError> {
        let inner = self.inner.lock().expect("oidc store lock");
        if !inner.by_user.contains_key(&user_id) {
            return Ok(None);
        }
        let claims = inner
            .claims
            .get(&user_id)
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        Ok(Some(if claims.is_null() {
            serde_json::json!({})
        } else {
            claims
        }))
    }

    async fn bind_identity(
        &self,
        user_id: Uuid,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("oidc store lock");
        let key = (issuer.to_owned(), external_id.to_owned());
        if inner.identities.contains_key(&key)
            || inner.identities.values().any(|row| row.user_id == user_id)
            || inner.by_user.contains_key(&user_id)
        {
            return Err(StoreError::Conflict(
                "identity or account is already linked".to_owned(),
            ));
        }
        let record = IdentityRecord {
            user_id,
            issuer: issuer.to_owned(),
            external_id: external_id.to_owned(),
            linked_at: Utc::now(),
        };
        inner.identities.insert(key.clone(), record.clone());
        inner.by_user.insert(user_id, record);
        inner.tokens.insert(key, tokens.clone());
        inner.claims.insert(user_id, claims.clone());
        Ok(())
    }

    async fn refresh_identity(
        &self,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().expect("oidc store lock");
        let key = (issuer.to_owned(), external_id.to_owned());
        let Some(user_id) = inner.identities.get(&key).map(|row| row.user_id) else {
            return Err(StoreError::Internal("identity not found".to_owned()));
        };
        // Same "None keeps the previous token" merge the Postgres store
        // implements with its empty-string CASE sentinels.
        let stored = inner.tokens.entry(key).or_default();
        if tokens.access_token.is_some() {
            stored.access_token.clone_from(&tokens.access_token);
        }
        if tokens.refresh_token.is_some() {
            stored.refresh_token.clone_from(&tokens.refresh_token);
        }
        if tokens.expiry.is_some() {
            stored.expiry = tokens.expiry;
        }
        inner.claims.insert(user_id, claims.clone());
        Ok(())
    }

    async fn provision_user(
        &self,
        email: &str,
        username: &str,
        role: Role,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<UserRecord, ProvisionError> {
        {
            let inner = self.inner.lock().expect("oidc store lock");
            if inner.usernames.contains(&username.to_lowercase()) {
                return Err(ProvisionError::UsernameTaken);
            }
            if inner.emails.contains(&email.to_lowercase()) {
                return Err(ProvisionError::EmailTaken);
            }
        }
        // Write through to the paired auth store when linked so the user is
        // resolvable by id/email for later logins. The auth store hard-codes
        // `login_type=password` on insert (trait limitation, HANDOFF); this
        // store's identity table, not `login_type`, gates OIDC logins.
        let user = match &self.auth {
            Some(auth) => auth
                .create_user(email, username, "", role)
                .await
                .map_err(|error| match error {
                    StoreError::Conflict(message) if message.contains("email") => {
                        ProvisionError::EmailTaken
                    }
                    other => ProvisionError::Failed(other),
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
        let mut inner = self.inner.lock().expect("oidc store lock");
        inner.usernames.insert(user.username.to_lowercase());
        inner.emails.insert(user.email.to_lowercase());
        inner.identities.insert(
            (issuer.to_owned(), external_id.to_owned()),
            IdentityRecord {
                user_id: user.id,
                issuer: issuer.to_owned(),
                external_id: external_id.to_owned(),
                linked_at: user.created_at,
            },
        );
        inner.by_user.insert(
            user.id,
            IdentityRecord {
                user_id: user.id,
                issuer: issuer.to_owned(),
                external_id: external_id.to_owned(),
                linked_at: user.created_at,
            },
        );
        inner.users.insert(user.id, user.clone());
        inner
            .tokens
            .insert((issuer.to_owned(), external_id.to_owned()), tokens.clone());
        inner.claims.insert(user.id, claims.clone());
        Ok(user)
    }
}

/// Postgres implementation writing the real 0001 columns. Provisioning runs
/// on one transaction with a transaction-scoped advisory lock so the
/// first-user-owner check and insert are atomic across processes (spec 10
/// `lockFirstUserSetup` analogue). Token columns go through the envelope
/// keyring ([`PgOidcStore::with_keyring`]): sealed before SQL, opened on
/// read, with a legacy-plaintext fallback for rows written before the write
/// path encrypted.
pub struct PgOidcStore {
    pool: PgPool,
    keyring: Option<Arc<Keyring>>,
    /// Invalid explicit configuration is a fail-closed store error, never a
    /// reason to reinterpret the deployment as ephemeral plaintext mode.
    keyring_error: Option<String>,
}

impl PgOidcStore {
    /// Construct with the deployment envelope keyring. Every non-empty token
    /// is sealed under purpose `oauth_token` with AAD bound to the
    /// `user_identities` row UUID (spec 18 section 4).
    #[must_use]
    pub fn with_keyring(pool: PgPool, keyring: Arc<Keyring>) -> Self {
        Self {
            pool,
            keyring: Some(keyring),
            keyring_error: None,
        }
    }

    /// Construct without a keyring: tokens transport as plaintext passthrough
    /// (the pre-spec-18 behavior). Only reachable when the deployment has no
    /// root key, i.e. the ephemeral development boot where every credential
    /// is already process-scoped; sealed rows written by a keyed process
    /// still refuse to open (fail closed).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        tracing::warn!(
            "oidc token persistence has no envelope keyring; IdP tokens are stored in \
             plaintext until a deployment root key is configured (spec 18)"
        );
        Self {
            pool,
            keyring: None,
            keyring_error: None,
        }
    }

    /// Construct a fail-closed store for invalid explicit key configuration.
    /// This is distinct from [`PgOidcStore::new`]: configuration mistakes must
    /// never turn into plaintext writes or legacy-plaintext reads.
    #[must_use]
    pub(crate) fn invalid(pool: PgPool, error: String) -> Self {
        tracing::error!(%error, "oidc envelope keyring configuration is invalid");
        Self {
            pool,
            keyring: None,
            keyring_error: Some(error),
        }
    }
}

/// Assemble the shared envelope keyring for token columns. Boot passes the
/// resulting same `Arc` through [`crate::secrets::SecretsService`] and this
/// store; state-only fixtures may call this directly. Legacy root-only config
/// remains single-version v1, explicit config retains exactly its listed keys,
/// and rootless ephemeral config returns `Ok(None)`.
///
/// # Errors
///
/// Returns a credential-free assembly error for invalid explicit version sets
/// or an explicit ring without the still-required legacy deployment root.
pub fn envelope_keyring(
    deployment: &libredev_config::Deployment,
) -> Result<Option<Arc<Keyring>>, crate::secrets::EnvelopeKeyringError> {
    crate::secrets::deployment_envelope_keyring(deployment)
}

/// Encode a sealed token for the text columns, matching the
/// `ldv1.<key_version>.<base64>` wire format of
/// [`crate::secrets::atrest::encode_workspace_text`] (kept local because
/// `user_identities` has no 0013 `key_version` mirror column to keep in
/// lockstep).
fn encode_token_text(key_version: u32, ciphertext: &[u8]) -> String {
    format!(
        "{TOKEN_TEXT_PREFIX}{key_version}.{}",
        STANDARD.encode(ciphertext)
    )
}

/// Parse an [`encode_token_text`] value.
fn decode_token_text(text: &str) -> Result<(u32, Vec<u8>), StoreError> {
    let invalid = |reason: &str| StoreError::Internal(format!("stored oidc token: {reason}"));
    let rest = text
        .strip_prefix(TOKEN_TEXT_PREFIX)
        .ok_or_else(|| invalid("unknown encoding"))?;
    let (version, body) = rest
        .split_once('.')
        .ok_or_else(|| invalid("missing key version"))?;
    let key_version = version
        .parse::<u32>()
        .map_err(|_| invalid("invalid key version"))?;
    let ciphertext = STANDARD
        .decode(body)
        .map_err(|_| invalid("ciphertext is invalid base64"))?;
    if ciphertext.len() < MIN_CIPHERTEXT_LEN {
        return Err(invalid("ciphertext is too short"));
    }
    if ciphertext[0] != FORMAT_VERSION {
        return Err(invalid("unsupported envelope format version"));
    }
    Ok((key_version, ciphertext))
}

/// Format-detection rule for the token columns: a stored value is an
/// envelope iff [`decode_token_text`] accepts it (literal `ldv1.` prefix,
/// decimal key version, standard-base64 body of at least
/// [`MIN_CIPHERTEXT_LEN`] bytes whose first byte is the envelope format
/// byte). Anything else, including the empty sentinel, is legacy plaintext
/// or the unset marker.
fn looks_like_envelope(stored: &str) -> bool {
    decode_token_text(stored).is_ok()
}

/// Return the version and ciphertext when `stored` is a valid envelope sealed
/// below `active_version`. Active/newer envelopes, empty sentinels, and legacy
/// plaintext are not background-rewrap candidates. In particular, this does
/// not reclassify malformed `ldv1.` text: the established read path treats
/// anything that is not a valid envelope as legacy plaintext, and the sweep
/// must not rewrite that material behind its back.
pub(crate) fn retired_token_parts(
    stored: &str,
    active_version: u32,
) -> Option<(u32, Vec<u8>)> {
    let (key_version, ciphertext) = decode_token_text(stored).ok()?;
    (key_version < active_version).then_some((key_version, ciphertext))
}

/// Seal token text with the supplied deployment keyring. Keeping this beside
/// the token wire format lets the bounded rewrap sweep reuse the exact OIDC
/// purpose, AAD, and encoding instead of implementing a second crypto format.
pub(crate) fn seal_token_with_keyring(
    keyring: &Keyring,
    row_id: Uuid,
    plaintext: &str,
) -> Result<String, StoreError> {
    let (key_version, ciphertext) = atrest::seal(
        keyring,
        IDENTITY_TABLE,
        row_id,
        OAUTH_TOKEN_PURPOSE,
        plaintext.as_bytes(),
    )
    .map_err(|error| StoreError::Internal(error.to_string()))?;
    Ok(encode_token_text(key_version, &ciphertext))
}

/// Open token ciphertext with the supplied deployment keyring and the exact
/// identity-row AAD. Old key versions remain usable when the caller's keyring
/// retains them; unknown versions and authentication failures stay errors.
pub(crate) fn open_token_with_keyring(
    keyring: &Keyring,
    row_id: Uuid,
    key_version: u32,
    ciphertext: &[u8],
) -> Result<String, StoreError> {
    let plaintext = atrest::open(
        keyring,
        IDENTITY_TABLE,
        row_id,
        OAUTH_TOKEN_PURPOSE,
        key_version,
        ciphertext,
    )
    .map_err(|error| StoreError::Internal(error.to_string()))?;
    String::from_utf8(plaintext)
        .map_err(|_| StoreError::Internal("stored oidc token is not valid UTF-8".to_owned()))
}

/// Advisory-lock namespace for first-user provisioning, mirroring Coder's
/// `lockFirstUserSetup` intent (`pg_advisory_xact_lock` argument).
const FIRST_USER_LOCK_KEY: i64 = 0x6c69_6272_2d66_7500; // "libr-fu\0"

const SELECT_IDENTITY: &str = "
    SELECT user_id, issuer, external_id, linked_at
      FROM user_identities
     WHERE method = 'oidc' AND issuer = $1 AND external_id = $2
       AND external_id <> ''";

const SELECT_IDENTITY_BY_USER: &str = "
    SELECT user_id, issuer, external_id, linked_at
      FROM user_identities
     WHERE method = 'oidc' AND user_id = $1 AND external_id <> ''
     LIMIT 1";

const SELECT_IDENTITY_TOKENS: &str = "
    SELECT id, oauth_access_token, oauth_refresh_token, oauth_expiry
      FROM user_identities
     WHERE method = 'oidc' AND issuer = $1 AND external_id = $2
       AND external_id <> ''
     LIMIT 1";

const SELECT_IDENTITY_CLAIMS_BY_USER: &str = "
    SELECT claims
      FROM user_identities
     WHERE method = 'oidc' AND user_id = $1 AND external_id <> ''
     LIMIT 1";

const SELECT_IDENTITY_ROW_ID: &str = "
    SELECT id
      FROM user_identities
     WHERE method = 'oidc' AND issuer = $1 AND external_id = $2
       AND external_id <> ''
     LIMIT 1";

/// The identity row id is generated in code because the envelope AAD binds
/// it: sealing must happen before the row exists.
const INSERT_IDENTITY: &str = "
    INSERT INTO user_identities
        (id, user_id, method, issuer, external_id,
         oauth_access_token, oauth_refresh_token, oauth_expiry, claims)
    VALUES ($1, $2, 'oidc', $3, $4, $5, $6, $7, $8)
    ON CONFLICT (method, issuer, external_id) WHERE external_id <> '' DO NOTHING
    RETURNING id";

/// Updates address the row by its primary key; the caller resolves
/// `(method, issuer, external_id)` to the id first so the AAD row binding is
/// available for sealing. The empty-string parameters keep the established
/// "unset token preserves the stored token" sentinel.
const UPDATE_IDENTITY: &str = "
    UPDATE user_identities
       SET oauth_access_token = CASE WHEN $2 <> '' THEN $2 ELSE oauth_access_token END,
           oauth_refresh_token = CASE WHEN $3 <> '' THEN $3 ELSE oauth_refresh_token END,
           oauth_expiry = COALESCE($4, oauth_expiry),
           claims = COALESCE($5, claims),
           updated_at = now()
     WHERE id = $1";

#[async_trait]
impl OidcStore for PgOidcStore {
    async fn find_identity(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<IdentityRecord>, StoreError> {
        let row = sqlx::query(SELECT_IDENTITY)
            .bind(issuer)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(row.map(row_to_identity))
    }

    async fn find_identity_by_user(
        &self,
        user_id: Uuid,
    ) -> Result<Option<IdentityRecord>, StoreError> {
        let row = sqlx::query(SELECT_IDENTITY_BY_USER)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(row.map(row_to_identity))
    }

    async fn bind_identity(
        &self,
        user_id: Uuid,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        // Serialize first-time links for one user across processes. The
        // subject unique index alone does not prevent two different subjects
        // from being linked to the same user concurrently.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(user_id.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let existing = sqlx::query(SELECT_IDENTITY_BY_USER)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if existing.is_some() {
            return Err(StoreError::Conflict(
                "account already has a linked identity".to_owned(),
            ));
        }
        let identity_id = Uuid::now_v7();
        let inserted = sqlx::query(INSERT_IDENTITY)
            .bind(identity_id)
            .bind(user_id)
            .bind(issuer)
            .bind(external_id)
            .bind(self.seal_token(identity_id, tokens.access_token.as_deref())?)
            .bind(self.seal_token(identity_id, tokens.refresh_token.as_deref())?)
            .bind(tokens.expiry)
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

    /// Read, decrypt, and upgrade-on-read path for the token columns; see
    /// the trait docs on [`OidcStore::identity_tokens`].
    async fn identity_tokens(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<IdpTokens>, StoreError> {
        let row = sqlx::query(SELECT_IDENTITY_TOKENS)
            .bind(issuer)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let row_id: Uuid = row
            .try_get("id")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let access_stored: String = row
            .try_get("oauth_access_token")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let refresh_stored: String = row
            .try_get("oauth_refresh_token")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let expiry: Option<DateTime<Utc>> = row
            .try_get("oauth_expiry")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let access = self.open_token(row_id, &access_stored)?;
        let refresh = self.open_token(row_id, &refresh_stored)?;
        self.upgrade_legacy_token(row_id, LegacyTokenColumn::Access, &access_stored, &access)
            .await;
        self.upgrade_legacy_token(
            row_id,
            LegacyTokenColumn::Refresh,
            &refresh_stored,
            &refresh,
        )
        .await;
        Ok(Some(IdpTokens {
            access_token: (!access.is_empty()).then_some(access),
            refresh_token: (!refresh.is_empty()).then_some(refresh),
            expiry,
        }))
    }

    async fn identity_claims_by_user(&self, user_id: Uuid) -> Result<Option<Value>, StoreError> {
        let row = sqlx::query(SELECT_IDENTITY_CLAIMS_BY_USER)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let claims: Option<Value> = row
            .try_get("claims")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(Some(
            claims
                .filter(|claims| !claims.is_null())
                .unwrap_or_else(|| serde_json::json!({})),
        ))
    }

    async fn refresh_identity(
        &self,
        issuer: &str,
        external_id: &str,
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<(), StoreError> {
        // The UPDATE seals against the row UUID, so resolve it first. A
        // missing row stays a silent no-op, exactly like the keyed UPDATE
        // before (callers treat refresh as best-effort).
        let Some(row) = sqlx::query(SELECT_IDENTITY_ROW_ID)
            .bind(issuer)
            .bind(external_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|error| StoreError::Internal(error.to_string()))?
        else {
            return Ok(());
        };
        let row_id: Uuid = row
            .try_get("id")
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        sqlx::query(UPDATE_IDENTITY)
            .bind(row_id)
            .bind(self.seal_token(row_id, tokens.access_token.as_deref())?)
            .bind(self.seal_token(row_id, tokens.refresh_token.as_deref())?)
            .bind(tokens.expiry)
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
        tokens: &IdpTokens,
        claims: &Value,
    ) -> Result<UserRecord, ProvisionError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(FIRST_USER_LOCK_KEY)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        let user_count: i64 =
            sqlx::query_scalar("SELECT count(*)::bigint FROM users WHERE deleted_at IS NULL")
                .fetch_one(&mut *tx)
                .await
                .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        let role = if user_count == 0 { Role::Owner } else { role };
        // `users.hashed_password` is NULL for identity-only accounts (0001
        // comment); `users.status` is `user_status` (`active` is the OIDC
        // provisioning state; the dormant default is overridden explicitly).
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
        .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        let Some(row) = inserted else {
            // Ambiguous ON CONFLICT DO NOTHING: distinguish by which key hit.
            let username_hit: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE lower(username) = lower($1) AND deleted_at IS NULL)")
                    .bind(username)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
            return Err(if username_hit {
                ProvisionError::UsernameTaken
            } else {
                ProvisionError::EmailTaken
            });
        };
        let user_id: Uuid = row
            .try_get("id")
            .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        let identity_id = Uuid::now_v7();
        let inserted_identity = sqlx::query(INSERT_IDENTITY)
            .bind(identity_id)
            .bind(user_id)
            .bind(issuer)
            .bind(external_id)
            .bind(
                self.seal_token(identity_id, tokens.access_token.as_deref())
                    .map_err(ProvisionError::Failed)?,
            )
            .bind(
                self.seal_token(identity_id, tokens.refresh_token.as_deref())
                    .map_err(ProvisionError::Failed)?,
            )
            .bind(tokens.expiry)
            .bind(claims)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        if inserted_identity.is_none() {
            return Err(ProvisionError::Failed(StoreError::Conflict(
                "identity is already linked".to_owned(),
            )));
        }
        if role == Role::Owner {
            // OIDC provisioning must have the same RBAC invariants as password
            // bootstrap: default organization, owner role and grant, membership,
            // site assignment, and status trail all commit with the identity.
            crate::users::bootstrap::seed_first_owner_tx(&mut tx, user_id)
                .await
                .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        }
        tx.commit()
            .await
            .map_err(|error| ProvisionError::Failed(StoreError::Internal(error.to_string())))?;
        if role == Role::Owner {
            crate::authorization::invalidate_role_cache();
        }
        // Explicit converter (repo rule): rebuild the record from the row we
        // just wrote rather than trusting implicit deserialization.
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

impl PgOidcStore {
    fn require_valid_keyring(&self) -> Result<(), StoreError> {
        if let Some(error) = &self.keyring_error {
            return Err(StoreError::Internal(format!(
                "oidc envelope keyring configuration is invalid: {error}"
            )));
        }
        Ok(())
    }

    /// Seal one token for storage. The empty string is the column sentinel
    /// for "unset / keep previous" and is stored as-is; only real token
    /// material is encrypted. Without a keyring the value passes through
    /// unchanged ([`PgOidcStore::new`] semantics).
    fn seal_token(&self, row_id: Uuid, token: Option<&str>) -> Result<String, StoreError> {
        self.require_valid_keyring()?;
        let Some(token) = token.filter(|token| !token.is_empty()) else {
            return Ok(String::new());
        };
        let Some(keyring) = &self.keyring else {
            return Ok(token.to_owned());
        };
        seal_token_with_keyring(keyring, row_id, token)
    }

    /// Open one stored token. Envelope-shaped values are authenticated and
    /// decrypted (fail closed on any mismatch); anything else is a legacy
    /// plaintext row and is returned verbatim.
    fn open_token(&self, row_id: Uuid, stored: &str) -> Result<String, StoreError> {
        self.require_valid_keyring()?;
        if stored.is_empty() || !looks_like_envelope(stored) {
            return Ok(stored.to_owned());
        }
        let (key_version, ciphertext) = decode_token_text(stored)?;
        let keyring = self.keyring.as_ref().ok_or_else(|| {
            StoreError::Internal(
                "stored oidc token is envelope-encrypted but this process has no keyring"
                    .to_owned(),
            )
        })?;
        open_token_with_keyring(keyring, row_id, key_version, &ciphertext)
    }

    /// Re-encrypt-on-read upgrade: a legacy plaintext column read with a key
    /// present is re-sealed in place. The UPDATE compares the column against
    /// the exact legacy text just read, so a concurrent refresh that landed
    /// in between is never clobbered by a re-seal of stale material. The
    /// upgrade is best-effort: failures leave the readable legacy row intact
    /// and are only logged.
    async fn upgrade_legacy_token(
        &self,
        row_id: Uuid,
        column: LegacyTokenColumn,
        stored: &str,
        plaintext: &str,
    ) {
        if self.keyring.is_none() || stored.is_empty() || looks_like_envelope(stored) {
            return;
        }
        let sealed = match self.seal_token(row_id, Some(plaintext)) {
            Ok(sealed) => sealed,
            Err(error) => {
                tracing::warn!(%error, column = column.name(), %row_id, "oidc token upgrade seal failed");
                return;
            }
        };
        if let Err(error) = sqlx::query(column.sql())
            .bind(row_id)
            .bind(&sealed)
            .bind(stored)
            .execute(&self.pool)
            .await
        {
            tracing::warn!(%error, column = column.name(), %row_id, "oidc token legacy upgrade write failed");
        }
    }
}

/// OIDC token columns eligible for read-upgrade; whole-statement consts so
/// no column name is ever interpolated into SQL (security grep gate).
#[derive(Clone, Copy)]
enum LegacyTokenColumn {
    Access,
    Refresh,
}

impl LegacyTokenColumn {
    const ACCESS_SQL: &str = "UPDATE user_identities SET oauth_access_token = $2, \
                              updated_at = now() WHERE id = $1 AND oauth_access_token = $3";
    const REFRESH_SQL: &str = "UPDATE user_identities SET oauth_refresh_token = $2, \
                               updated_at = now() WHERE id = $1 AND oauth_refresh_token = $3";

    fn sql(self) -> &'static str {
        match self {
            Self::Access => Self::ACCESS_SQL,
            Self::Refresh => Self::REFRESH_SQL,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Access => "oauth_access_token",
            Self::Refresh => "oauth_refresh_token",
        }
    }
}

fn row_to_identity(row: sqlx::postgres::PgRow) -> IdentityRecord {
    IdentityRecord {
        user_id: row.get("user_id"),
        issuer: row.get("issuer"),
        external_id: row.get("external_id"),
        linked_at: row.get("linked_at"),
    }
}

#[cfg(test)]
mod versioned_keyring_tests {
    use super::*;

    fn rotated_keyring() -> Keyring {
        let mut keyring = Keyring::new(2, [0x22; 32]);
        keyring.add_key(1, [0x11; 32]).expect("retain v1");
        keyring
    }

    #[test]
    fn oidc_seal_open_uses_active_version_and_retains_original_version_aad() {
        let row_id = Uuid::now_v7();
        let legacy = Keyring::new(1, [0x11; 32]);
        let old = seal_token_with_keyring(&legacy, row_id, "old-token").expect("seal v1");
        assert!(old.starts_with("ldv1.1."));

        let rotated = rotated_keyring();
        assert_eq!(
            open_token_with_keyring(
                &rotated,
                row_id,
                1,
                &decode_token_text(&old).expect("old envelope").1,
            )
            .expect("retained v1 open"),
            "old-token"
        );
        assert!(
            open_token_with_keyring(
                &rotated,
                Uuid::now_v7(),
                1,
                &decode_token_text(&old).expect("old envelope").1,
            )
            .is_err(),
            "opening under a different row AAD must fail"
        );

        let new = seal_token_with_keyring(&rotated, row_id, "new-token").expect("seal v2");
        assert!(new.starts_with("ldv1.2."));
        let (version, ciphertext) = decode_token_text(&new).expect("new envelope");
        assert_eq!(version, 2);
        assert_eq!(
            open_token_with_keyring(&rotated, row_id, version, &ciphertext)
                .expect("active v2 open"),
            "new-token"
        );

        let unknown = encode_token_text(99, &ciphertext);
        let (unknown_version, unknown_ciphertext) =
            decode_token_text(&unknown).expect("unknown-version envelope");
        assert!(
            open_token_with_keyring(&rotated, row_id, unknown_version, &unknown_ciphertext)
                .is_err(),
            "unknown versions fail closed rather than trying the active key"
        );
    }

    #[tokio::test]
    async fn ephemeral_no_keyring_passthrough_and_sealed_read_refusal_are_unchanged() {
        tokio::task::yield_now().await;
        let pool = PgPool::connect_lazy("postgres://invalid.invalid/unused")
            .expect("lazy ephemeral test pool");
        let store = PgOidcStore::new(pool);
        let row_id = Uuid::now_v7();
        assert_eq!(
            store
                .seal_token(row_id, Some("ephemeral-plaintext"))
                .expect("ephemeral passthrough"),
            "ephemeral-plaintext"
        );
        assert_eq!(
            store
                .open_token(row_id, "legacy-plaintext")
                .expect("legacy plaintext read"),
            "legacy-plaintext"
        );

        let sealed = seal_token_with_keyring(&rotated_keyring(), row_id, "sealed")
            .expect("sealed fixture");
        assert!(
            store.open_token(row_id, &sealed).is_err(),
            "a keyringless process must not return ciphertext as plaintext"
        );
    }

    #[tokio::test]
    async fn invalid_explicit_ring_fails_closed_instead_of_becoming_ephemeral() {
        tokio::task::yield_now().await;
        let pool = PgPool::connect_lazy("postgres://invalid.invalid/unused")
            .expect("lazy invalid-config test pool");
        let store = PgOidcStore::invalid(pool, "duplicate envelope key version 1".to_owned());
        let row_id = Uuid::now_v7();
        assert!(store.seal_token(row_id, Some("must-not-leak")).is_err());
        assert!(
            store.open_token(row_id, "legacy-plaintext").is_err(),
            "invalid config must not silently enable legacy plaintext reads"
        );
    }
}
