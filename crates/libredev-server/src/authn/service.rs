use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex as AsyncMutex;

use crate::{ApiError, middleware::RateLimiter};

use super::{
    passwords::PasswordHasher,
    store::{
        Amr, AuthMethod, InMemoryAuthStore, NewToken, StoreHandle, TokenKind, TokenRecord,
        UserRecord,
    },
    tokens::{self, TokenHasher},
};

const VERIFIED_TTL: Duration = Duration::from_secs(60);
const VERIFIED_CAPACITY: usize = 128;
pub const OTP_REQUEST_LIMIT_PER_MINUTE: u32 = 5;
pub const OTP_VERIFICATION_LIMIT_PER_MINUTE: u32 = 10;

#[derive(Debug)]
struct CacheEntry {
    token_id: String,
    verified_at: Instant,
}

#[derive(Debug, Default)]
struct VerifiedCache {
    entries: HashMap<String, CacheEntry>,
    lru: VecDeque<String>,
}

impl VerifiedCache {
    fn get(&mut self, key: &str, token_id: &str) -> bool {
        let valid = self.entries.get(key).is_some_and(|entry| {
            entry.token_id == token_id && entry.verified_at.elapsed() <= VERIFIED_TTL
        });
        if valid {
            self.lru.retain(|candidate| candidate != key);
            self.lru.push_back(key.to_owned());
        }
        valid
    }

    fn insert(&mut self, key: String, token_id: String) {
        self.entries.insert(
            key.clone(),
            CacheEntry {
                token_id,
                verified_at: Instant::now(),
            },
        );
        self.lru.retain(|candidate| candidate != &key);
        self.lru.push_back(key);
        while self.entries.len() > VERIFIED_CAPACITY {
            if let Some(oldest) = self.lru.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

pub(crate) struct Inner {
    pub store: StoreHandle,
    pub passwords: PasswordHasher,
    pub tokens: TokenHasher,
    pub session_lifetime_secs: i64,
    pub session_absolute_secs: i64,
    pub oidc_enabled: bool,
    pub initial_setup_password_enabled: bool,
    pub setup_token: Option<libredev_config::SecretString>,
    /// SHA-256 digest of the one-time setup token this process generated on a
    /// tokenless first boot (decision C11). Only the digest is kept; the
    /// plaintext exists once on the stderr print in [`crate::boot`].
    pub generated_setup_token_hash: Option<[u8; 32]>,
    pub token_max_ttl_secs: i64,
    pub login_limiter: RateLimiter,
    pub otp_request_limiter: RateLimiter,
    pub otp_verification_limiter: RateLimiter,
    pub bootstrap_lock: AsyncMutex<()>,
    verified: Mutex<VerifiedCache>,
}

/// Cloneable authentication services shared by all mounted routes.
#[derive(Clone)]
pub struct AuthService {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for AuthService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AuthService")
    }
}

pub struct IssuedSession {
    pub token: String,
    pub csrf_token: Option<String>,
    pub record: TokenRecord,
}

impl std::fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedSession")
            .field("token", &"<redacted>")
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "<redacted>"),
            )
            .field("record", &self.record)
            .finish()
    }
}

impl AuthService {
    #[must_use]
    pub fn from_config(config: &libredev_config::Deployment) -> Self {
        Self::with_store(Arc::new(InMemoryAuthStore::new()), config)
    }

    #[must_use]
    pub fn with_store(store: StoreHandle, config: &libredev_config::Deployment) -> Self {
        Self::with_hashers(
            store,
            config,
            PasswordHasher::new(super::passwords::Argon2Params::default()),
            TokenHasher::new(),
        )
    }

    #[must_use]
    pub fn with_hashers(
        store: StoreHandle,
        config: &libredev_config::Deployment,
        passwords: PasswordHasher,
        tokens: TokenHasher,
    ) -> Self {
        Self::with_generated_setup_token(store, config, passwords, tokens, None)
    }

    /// [`with_hashers`](Self::with_hashers) plus the plaintext one-time setup
    /// token generated on a tokenless first boot (decision C11): the caller
    /// (boot assembly) prints it once to stderr, and only its SHA-256 digest
    /// is retained here for the constant-time bootstrap comparison. A
    /// configured `initial_setup.setup_token` still takes precedence.
    #[must_use]
    pub fn with_generated_setup_token(
        store: StoreHandle,
        config: &libredev_config::Deployment,
        passwords: PasswordHasher,
        tokens: TokenHasher,
        generated_setup_token: Option<&str>,
    ) -> Self {
        let generated_setup_token_hash = generated_setup_token.map(|token| {
            let digest = Sha256::digest(token.as_bytes());
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&digest);
            hash
        });
        Self {
            inner: Arc::new(Inner {
                store,
                passwords,
                tokens,
                session_lifetime_secs: duration_secs(config.session.token_ttl),
                session_absolute_secs: duration_secs(config.session.absolute_ttl),
                oidc_enabled: config.oidc.is_some(),
                initial_setup_password_enabled: config.initial_setup.password_enabled,
                setup_token: config.initial_setup.setup_token.clone(),
                generated_setup_token_hash,
                token_max_ttl_secs: duration_secs(config.token.max_ttl),
                login_limiter: RateLimiter::per_minute(10),
                otp_request_limiter: RateLimiter::per_minute(OTP_REQUEST_LIMIT_PER_MINUTE),
                otp_verification_limiter: RateLimiter::per_minute(
                    OTP_VERIFICATION_LIMIT_PER_MINUTE,
                ),
                bootstrap_lock: AsyncMutex::new(()),
                verified: Mutex::new(VerifiedCache::default()),
            }),
        }
    }

    #[must_use]
    pub fn store(&self) -> &StoreHandle {
        &self.inner.store
    }

    #[must_use]
    pub fn passwords(&self) -> &PasswordHasher {
        &self.inner.passwords
    }

    #[must_use]
    pub fn tokens(&self) -> &TokenHasher {
        &self.inner.tokens
    }

    #[must_use]
    pub fn oidc_enabled(&self) -> bool {
        self.inner.oidc_enabled
    }

    /// # Errors
    ///
    /// Returns a rate-limit error after ten attempts in the current window.
    pub fn check_login(&self, key: &str) -> Result<(), ApiError> {
        self.inner.login_limiter.check(key).map_err(|retry| {
            ApiError::from(libredev_common::Error::rate_limited(
                "Too many login attempts.",
                Some(retry),
            ))
        })
    }

    /// # Errors
    ///
    /// Returns a rate-limit error when the caller exhausts the OTP request budget.
    pub fn check_otp_request(&self, key: &str) -> Result<(), ApiError> {
        self.inner.otp_request_limiter.check(key).map_err(|retry| {
            ApiError::from(libredev_common::Error::rate_limited(
                "Too many one-time passcode requests.",
                Some(retry),
            ))
        })
    }

    /// # Errors
    ///
    /// Returns a rate-limit error when the caller exhausts the OTP verification budget.
    pub fn check_otp_verification(&self, key: &str) -> Result<(), ApiError> {
        self.inner
            .otp_verification_limiter
            .check(key)
            .map_err(|retry| {
                ApiError::from(libredev_common::Error::rate_limited(
                    "Too many one-time passcode attempts.",
                    Some(retry),
                ))
            })
    }

    #[must_use]
    pub(crate) fn token_max_ttl_secs(&self) -> i64 {
        self.inner.token_max_ttl_secs
    }

    /// Decision C11: initial setup always requires the applicable token.
    /// The configured `initial_setup.setup_token` wins when present;
    /// otherwise the process-generated one-time token must match; with
    /// neither, nothing is acceptable (the bare state-gated posture is
    /// gone). Loopback and other transports get no exemption: this gate
    /// never sees the peer address.
    #[must_use]
    pub(crate) fn bootstrap_allowed(&self, presented_token: Option<&str>) -> bool {
        if !self.inner.initial_setup_password_enabled {
            return false;
        }
        let presented = Sha256::digest(presented_token.unwrap_or("").as_bytes());
        if let Some(expected) = &self.inner.setup_token {
            if expected.is_empty() {
                return false;
            }
            return bool::from(Sha256::digest(expected.reveal().as_bytes()).ct_eq(&presented));
        }
        self.inner
            .generated_setup_token_hash
            .is_some_and(|expected| bool::from(expected.as_slice().ct_eq(&presented[..])))
    }

    /// # Errors
    ///
    /// Returns an error when entropy, hashing, or the credential store fails.
    pub async fn issue_session(
        &self,
        user: &UserRecord,
        method: AuthMethod,
        amr: Amr,
        pending_mfa: bool,
    ) -> Result<IssuedSession, ApiError> {
        if user.login_type == AuthMethod::None {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "Service accounts cannot create interactive sessions; use a scoped API token.",
            )));
        }
        let (id, secret, full) = tokens::mint("at").map_err(token_error)?;
        let hashed_secret = self
            .inner
            .tokens
            .hash_secret(&secret)
            .map_err(token_error)?;
        // Pending sessions carry a CSRF proof too: the pending login response
        // sets a readable `libredev_csrf` cookie beside the pending cookie so
        // the double-submit guard (middleware::csrf) covers every unsafe
        // mutation a pending session can make (spec 10 CSRF rules).
        let csrf_token = Some(tokens::random_base64url::<32>().map_err(token_error)?);
        let lifetime = if pending_mfa {
            300
        } else {
            self.inner.session_lifetime_secs
        };
        let absolute = if pending_mfa {
            Some(300)
        } else {
            Some(self.inner.session_absolute_secs)
        };
        let record = self
            .inner
            .store
            .create_token(
                &id,
                NewToken {
                    user_id: user.id,
                    kind: TokenKind::Session,
                    hashed_secret,
                    scopes: vec!["libredev:all".to_owned()],
                    name: "session".to_owned(),
                    lifetime_secs: lifetime,
                    absolute_lifetime_secs: absolute,
                    auth_method: method,
                    amr,
                    pending_mfa,
                    csrf_token: csrf_token.clone(),
                },
            )
            .await?;
        // Account-activity trail (dormancy lane): a successfully issued
        // session is real human activity, so it advances
        // `users.last_seen_at` — the dormancy sweeper's cutoff source —
        // instead of leaving the account looking idle until the first
        // hourly credential touch. A pending-MFA issuance already verified
        // the first factor, so it counts too. A mark failure is a store
        // failure like any other write on this path.
        self.inner.store.mark_user_seen(user.id, Utc::now()).await?;
        Ok(IssuedSession {
            token: full,
            csrf_token,
            record,
        })
    }

    pub(crate) fn cached_verification(&self, raw: &str, token_id: &str) -> bool {
        let key = cache_key(raw);
        self.inner
            .verified
            .lock()
            .expect("verification cache lock")
            .get(&key, token_id)
    }

    pub(crate) fn cache_verification(&self, raw: &str, token_id: String) {
        let key = cache_key(raw);
        self.inner
            .verified
            .lock()
            .expect("verification cache lock")
            .insert(key, token_id);
    }
}

fn cache_key(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn duration_secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

pub(crate) fn token_error(error: tokens::TokenError) -> ApiError {
    ApiError::from(
        libredev_common::Error::internal("Could not issue credential.").with_detail(error),
    )
}
