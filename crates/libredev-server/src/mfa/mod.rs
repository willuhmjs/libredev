//! Passkeys (WebAuthn), TOTP, recovery codes, and the pending-MFA gate.
//!
//! Implements spec 10 section "WebAuthn / passkeys and MFA" plus the
//! account-recovery constraints that touch this surface. The module owns
//! the full surface: `/auth/mfa/{enroll,verify,disable}`,
//! `GET|POST /auth/webauthn/passkeys`, `DELETE /auth/webauthn/passkeys/{id}`,
//! and `POST /auth/passkey/{begin,finish}` (the `authn` 503 stubs these
//! replaced are removed) plus four routes of its own
//! (`/auth/mfa/status`, `/auth/mfa/passkey/{begin,finish}`,
//! `/auth/webauthn/passkeys/finish`).
//!
//! # Design points (spec 10, "WebAuthn / passkeys and MFA")
//!
//! - Registration requires a *fresh* step-up proof: the session's `amr` carries
//!   a `pwd`/`otp`/`webauthn` element (or the account's login type is OIDC) and
//!   the session was created at most [`STEP_UP_WINDOW_SECS`] ago. Otherwise the
//!   route answers `428 Precondition Required` with a step-up challenge body
//!   ([`stepup::step_up_response`]).
//! - Discoverable credentials only, so login needs no username:
//!   `POST /auth/passkey/begin` sends an empty `allowCredentials` assertion with
//!   user verification required; `finish` verifies and signs a `passkey`
//!   `auth_method` session with [`AMR_PASSKEY_UV`].
//! - Passkeys are capped at [`MAX_PASSKEYS_DEFAULT`] per user; each key carries
//!   a required nickname; deletion is self-service (admins may delete others)
//!   and audited.
//! - With a deployment `--require-mfa` factor set, primary auth produces a
//!   pending session (5-minute `__Host-libredev_mfa` cookie, [`PENDING_MFA_TTL_SECS`])
//!   that can only reach `/auth/mfa/*`. TOTP verification (SHA-1, 30 s step,
//!   ±1 window, 15 used-code memory), a passkey assertion, or a single-use
//!   recovery code completes it by rotating to a full session whose `amr`
//!   gained the verifying element.
//! - TOTP enrollment ([`handlers::mfa_enroll`]) returns the `otpauth://` URI and
//!   issues ten argon2id-hashed single-use recovery codes on first confirmation.
//! - `--passkey-only-when-enrolled` refusals for password login live in
//!   [`MfaService::password_login_refusal`]; the login handler hook is a
//!   handoff because this lane may not edit `authn/handlers.rs`.
//!
//! # Crypto parameters (spec 18 section 4)
//!
//! Recovery codes hash through `libredev-crypto`'s password module: argon2id,
//! `m=64MiB, t=3, p=1`, 16-byte salt, 32-byte tag, PHC string. Tests inject
//! [`recovery::RecoveryCodeHasher::test_default`] (cheap parameters) exactly
//! like [`crate::authn::passwords::Argon2Params::test_default`].
//!
//! # HANDOFFS for the wiring commit (this lane adds files only)
//!
//! 1. `Cargo.toml` dependency lines (workspace + `libredev-server`):
//!    `webauthn-rs = { version = "0.6", features = ["conditional-ui",
//!    "danger-allow-state-serialisation"] }` (the latter is what makes the
//!    per-ceremony `PasskeyRegistration`/`DiscoverableAuthentication` state
//!    serde-round-trippable, which the ceremony store relies on) and
//!    `totp-rs = { version = "6", features = ["otpauth", "gen_secret"] }`.
//!    `libredev-crypto` is already a dependency (used by `authn/tokens`), so
//!    the recovery-code hasher needs no new line.
//! 2. `lib.rs`: add `pub mod mfa;`.
//! 3. `router.rs::api_router_with_auth`: `.merge(mfa::mfa_router(mfa_service))`
//!    and delete the eight stub routes from `authn/handlers.rs::auth_router`
//!    in the same commit: axum 0.7 `merge` panics at startup on overlapping
//!    method routes (verified: "Overlapping method route"). The existing 503
//!    assertion in
//!    `authn/handlers.rs::tests::bearer_scope_mismatch_and_deferred_seams_are_enforced`
//!    and the hard-coded `mfa: false` in `methods` must be updated with them).
//!    Construct the service with
//!    `MfaService::new(auth, store, Arc::new(mfa::webauthn::WebauthnRs::new(&settings)?),
//!    settings)`: `boot::build_mfa_store` already selects
//!    [`PgMfaStore`](store::PgMfaStore) over
//!    `user_passkeys`/`user_security`/`user_recovery_codes` (migration 0001
//!    L266-313, 0015 key-version mirror) when a database is configured and
//!    falls back to [`InMemoryMfaStore`] otherwise.
//! 4. Login hooks in `authn/handlers.rs` (and the OIDC handler when it lands):
//!    call `MfaService::password_login_refusal` before minting a password
//!    session, then `MfaService::primary_outcome`; on
//!    [`PrimaryOutcome::Pending`] issue with `issue_session(.., pending_mfa
//!    = true)` and set only the `__Host-libredev_mfa` cookie (never the session
//!    cookie), per the spec-10 cookie matrix. `authn::service` already issues
//!    pending sessions with the 300 s TTL.
//! 5. Step-up middleware hook: token creation, password change, and admin
//!    identity binding call
//!    [`stepup::require_fresh_primary`]/`step_up_response` (the spec-10
//!    "Step-up" rule). `libredev-common` has no 428 error code yet, so the
//!    response is built here; a `Code::PreconditionRequired` belongs in the
//!    envelope taxonomy later.
//! 6. Durable TOTP seeds are envelope-encrypted via [`SecretBox`]: production
//!    boot wires [`EnvelopeSecretBox`] over the deployment keyring (spec 18
//!    section 4), the 0015 migration mirrors the key version beside the seed,
//!    and [`PlaintextBox`] remains the dev/test passthrough. Two FLAGS stay
//!    open: `libredev-crypto` has no `Purpose::TotpSeed` yet (see
//!    [`EnvelopeSecretBox`]), and the trait's row-less `seal`/`open` keep the
//!    envelope AAD from binding the owning user id until `handlers.rs` threads
//!    it through.
//! 7. CLI/config parsing for `--require-mfa={oidc|passkey|totp}` and
//!    `--passkey-only-when-enrolled` into [`MfaSettings`] (`libredev-config`
//!    has no fields for them yet).

pub mod handlers;
pub mod rate;
pub mod recovery;
pub mod stepup;
pub mod store;
pub mod totp;
pub mod webauthn;

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    ApiError,
    authn::{
        AuthService,
        store::{Amr, AuthMethod, StoreError, UserRecord},
    },
    middleware::RateLimiter,
    secrets::atrest,
};

pub use handlers::{MfaActor, PendingMfa, mfa_router};
pub use store::{InMemoryMfaStore, MfaStore, PgMfaStore};
pub use webauthn::WebauthnBackend;

/// Spec 10: passkeys per user are capped ("e.g. 10").
pub const MAX_PASSKEYS_DEFAULT: usize = 10;
/// Spec 10: step-up proofs and OIDC sessions must be at most 10 minutes old.
pub const STEP_UP_WINDOW_SECS: i64 = 600;
/// Spec 10: the pending-MFA session lives 5 minutes.
pub const PENDING_MFA_TTL_SECS: i64 = 300;
/// Spec 10: remember the last 15 accepted TOTP codes per user to stop reuse.
pub const TOTP_USED_CODE_MEMORY: usize = 15;
/// Spec 10: TOTP enrollment issues 10 single-use recovery codes.
pub const RECOVERY_CODE_COUNT: usize = 10;

/// The store's [`Amr`] bitfield (`authn/store.rs`) predates a standalone `uv`
/// bit. WebAuthn assertions in this module always require user verification
/// (`userVerification: required`), so a verified assertion is recorded as
/// `webauthn + mfa`, the strongest pair the bitfield can express. Spec 10's
/// `amr=webauthn+uv` maps here.
///
/// FLAG: a dedicated `Amr::UV` bit would express "verified but not yet a second
/// factor" precisely; add it the next time `authn/store.rs` is touched.
pub const AMR_PASSKEY_UV: Amr = Amr::WEBAUTHN.union(Amr::MFA);

/// Deployment-wide second-factor requirement (`--require-mfa`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequiredFactor {
    /// The identity provider is the second factor; local primaries are refused.
    Oidc,
    /// A discoverable passkey must complete the sign-in.
    Passkey,
    /// A TOTP code (or recovery code) must complete the sign-in.
    Totp,
}

/// Knobs that `libredev-config` does not carry yet (handoff 7). Constructed by
/// the mounting code from CLI flags and the external URL.
#[derive(Debug, Clone)]
pub struct MfaSettings {
    /// WebAuthn relying-party id: the control-plane host (spec 10).
    pub rp_id: String,
    /// WebAuthn relying-party origin, e.g. `https://app.libre.dev`.
    pub rp_origin: String,
    /// Relying-party display name shown by authenticators.
    pub rp_name: String,
    /// `--require-mfa` policy.
    pub require_mfa: Option<RequiredFactor>,
    /// `--passkey-only-when-enrolled`: refuse password login once the user has
    /// a discoverable passkey.
    pub passkey_only_when_enrolled: bool,
    /// Per-user passkey cap.
    pub passkey_cap: usize,
}

impl Default for MfaSettings {
    fn default() -> Self {
        Self {
            rp_id: "localhost".to_owned(),
            rp_origin: "http://localhost:3000".to_owned(),
            rp_name: "libredev".to_owned(),
            require_mfa: None,
            passkey_only_when_enrolled: false,
            passkey_cap: MAX_PASSKEYS_DEFAULT,
        }
    }
}

/// Sealed/encrypted at rest for the TOTP seed (`user_security.totp_secret`).
/// Production wiring uses [`EnvelopeSecretBox`] over the deployment envelope
/// keyring (spec 18 section 4); the DDL column comment requires it. The
/// trait is row-less by construction (the `handlers.rs` call sites seal the
/// freshly generated seed before enrollment and open the stored value after
/// the read), so the durable store persists whatever the box returns and
/// mirrors sealed versions into the 0015 `totp_key_version` column.
#[allow(clippy::missing_errors_doc)] // simple string transforms, documented per impl
pub trait SecretBox: Send + Sync {
    /// Wrap a seed for storage.
    fn seal(&self, plaintext: &str) -> Result<String, String>;
    /// Unwrap a stored seed.
    fn open(&self, stored: &str) -> Result<String, String>;
}

/// Passthrough for development and tests; boot selects it when no database
/// (and therefore no durable surface) exists, or for the warned no-root-key
/// arm of [`crate::boot::build_mfa_store`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PlaintextBox;

impl SecretBox for PlaintextBox {
    fn seal(&self, plaintext: &str) -> Result<String, String> {
        Ok(plaintext.to_owned())
    }

    fn open(&self, stored: &str) -> Result<String, String> {
        Ok(stored.to_owned())
    }
}

/// Wire prefix of a sealed seed: `ldv1.<key_version>.<base64(ciphertext)>`,
/// the self-describing text encoding shared with
/// [`crate::secrets::atrest::encode_workspace_text`] so the store can mirror
/// the version (spec 18 item 12) without decrypting.
pub const SEALED_TEXT_PREFIX: &str = "ldv1.";

/// Table name bound into the envelope AAD for TOTP seeds.
pub const TOTP_SEAL_TABLE: &str = "user_security";

/// FLAG: row-id field of the TOTP-seal AAD. [`SecretBox::seal`]/[`SecretBox::open`]
/// carry no row context (the `handlers.rs` call sites predate per-row
/// sealing), so the AAD binds this fixed feature token instead of the owning
/// user id. Every seed still binds [`TOTP_SEAL_TABLE`], so vault/workspace
/// rows can never cross-decrypt; threading the user id through `handlers.rs`
/// (handoff to the MFA-API lane) upgrades the binding to per-row.
pub const TOTP_SEAL_ROW_ID: &str = "totp_seed";

/// FLAG: `libredev-crypto` registers no dedicated `totp_seed` purpose yet
/// (adding `Purpose::TotpSeed` is a crypto-crate change and would also need
/// a rewrap of rows sealed under the current purpose). `vault_secret` is the
/// generic at-rest secret domain; AAD table/row binding keeps the domains
/// separate regardless.
const TOTP_SEAL_PURPOSE: Purpose = Purpose::VaultSecret;

/// Envelope-keyring [`SecretBox`] (spec 18 section 4, handoff 6): seals TOTP
/// seeds through the same [`Keyring`] and AAD machinery as
/// [`crate::secrets`], so a leaked database stays useless without the root
/// key and the stored `ldv1.<key_version>.<base64>` text lets
/// [`PgMfaStore`](store::PgMfaStore) mirror the key version into the 0015
/// column and fail closed on disagreement.
///
/// Values without the sealed prefix pass through [`Self::open`] unchanged:
/// forward-only migration 0015 keeps pre-sealing plaintext seeds (and the
/// empty not-enrolled marker) readable until the next enrollment re-seals
/// them.
#[derive(Debug)]
pub struct EnvelopeSecretBox {
    keyring: Arc<Keyring>,
}

impl EnvelopeSecretBox {
    /// Wrap the deployment envelope keyring (boot builds it from the root
    /// key exactly like the [`crate::secrets::SecretsService`]).
    #[must_use]
    pub fn new(keyring: Arc<Keyring>) -> Self {
        Self { keyring }
    }

    /// The AAD context every seal/open binds.
    #[must_use]
    pub fn context(&self) -> Context<'static> {
        Context::new(TOTP_SEAL_TABLE, TOTP_SEAL_ROW_ID, TOTP_SEAL_PURPOSE)
    }
}

impl SecretBox for EnvelopeSecretBox {
    fn seal(&self, plaintext: &str) -> Result<String, String> {
        let envelope = self
            .keyring
            .encrypt(self.context(), plaintext.as_bytes())
            .map_err(|error| error.to_string())?;
        let (key_version, ciphertext) = envelope.into_parts();
        Ok(atrest::encode_workspace_text(key_version, &ciphertext))
    }

    fn open(&self, stored: &str) -> Result<String, String> {
        if !stored.starts_with(SEALED_TEXT_PREFIX) {
            // Legacy plaintext seed or the empty not-enrolled marker
            // (0001 default, pre-0015 rows): pass through until re-sealed.
            return Ok(stored.to_owned());
        }
        let (key_version, ciphertext) =
            atrest::decode_workspace_text(stored).map_err(|error| error.to_string())?;
        let envelope =
            Envelope::from_parts(key_version, ciphertext).map_err(|error| error.to_string())?;
        let plaintext = self
            .keyring
            .decrypt(&envelope, self.context())
            .map_err(|error| error.to_string())?;
        String::from_utf8(plaintext).map_err(|error| error.to_string())
    }
}

/// Result of the deployment policy check a primary-auth handler runs after the
/// first factor succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryOutcome {
    /// The session may serve `/api` immediately.
    Complete,
    /// Issue a 5-minute pending session; the client must finish at
    /// `/api/v1/auth/mfa/*`.
    Pending,
}

type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Per-user FIFO of accepted TOTP code digests (spec 10: 15 used-code memory).
#[derive(Debug, Default)]
struct UsedCodeMemory {
    per_user: HashMap<uuid::Uuid, VecDeque<String>>,
}

impl UsedCodeMemory {
    fn seen(&self, user_id: uuid::Uuid, digest: &str) -> bool {
        self.per_user
            .get(&user_id)
            .is_some_and(|codes| codes.iter().any(|code| code == digest))
    }

    fn remember(&mut self, user_id: uuid::Uuid, digest: String, capacity: usize) {
        let codes = self.per_user.entry(user_id).or_default();
        codes.push_front(digest);
        codes.truncate(capacity);
    }
}

#[derive(Clone)]
struct Inner {
    auth: AuthService,
    store: Arc<dyn MfaStore>,
    backend: Arc<dyn WebauthnBackend>,
    secret_box: Arc<dyn SecretBox>,
    ceremonies: webauthn::CeremonyStore,
    settings: MfaSettings,
    recovery: recovery::RecoveryCodeHasher,
    ceremony_limiter: RateLimiter,
    used_codes: Arc<Mutex<UsedCodeMemory>>,
    clock: Clock,
}

/// Cloneable passkey/MFA service shared by the mounted routes.
#[derive(Clone)]
pub struct MfaService {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for MfaService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MfaService")
    }
}

impl MfaService {
    /// Production constructor: fixed argon2id recovery hashing, the
    /// [`PlaintextBox`] seed passthrough until the caller installs the
    /// envelope box via [`Self::with_secret_box`] (boot always does), system
    /// clock.
    #[must_use]
    pub fn new(
        auth: AuthService,
        store: Arc<dyn MfaStore>,
        backend: Arc<dyn WebauthnBackend>,
        settings: MfaSettings,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                auth,
                store,
                backend,
                secret_box: Arc::new(PlaintextBox),
                ceremonies: webauthn::CeremonyStore::default(),
                recovery: recovery::RecoveryCodeHasher::production(),
                // Spec 10 rate limits: passkey begin/finish 10/min per caller.
                ceremony_limiter: RateLimiter::per_minute(10),
                used_codes: Arc::new(Mutex::new(UsedCodeMemory::default())),
                settings,
                clock: Arc::new(Utc::now),
            }),
        }
    }

    /// Override the clock (ceremony TTL and step-up freshness only; the token
    /// store keeps its own timestamps).
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        let inner = Arc::make_mut(&mut self.inner);
        inner.clock = Arc::new(clock);
        self
    }

    /// Override the recovery-code hasher (cheap parameters in tests).
    #[must_use]
    pub fn with_recovery_hasher(mut self, hasher: recovery::RecoveryCodeHasher) -> Self {
        Arc::make_mut(&mut self.inner).recovery = hasher;
        self
    }

    /// Override the at-rest protection for TOTP seeds.
    #[must_use]
    pub fn with_secret_box(mut self, secret_box: Arc<dyn SecretBox>) -> Self {
        Arc::make_mut(&mut self.inner).secret_box = secret_box;
        self
    }

    #[must_use]
    pub fn auth(&self) -> &AuthService {
        &self.inner.auth
    }

    #[must_use]
    pub fn store(&self) -> &Arc<dyn MfaStore> {
        &self.inner.store
    }

    #[must_use]
    pub fn backend(&self) -> &Arc<dyn WebauthnBackend> {
        &self.inner.backend
    }

    #[must_use]
    pub fn secret_box(&self) -> &Arc<dyn SecretBox> {
        &self.inner.secret_box
    }

    #[must_use]
    pub fn ceremonies(&self) -> &webauthn::CeremonyStore {
        &self.inner.ceremonies
    }

    #[must_use]
    pub fn settings(&self) -> &MfaSettings {
        &self.inner.settings
    }

    #[must_use]
    pub fn recovery_hasher(&self) -> &recovery::RecoveryCodeHasher {
        &self.inner.recovery
    }

    /// The module clock. Step-up freshness and ceremony expiry read this; the
    /// HTTP layer passes it to TOTP verification too, so a test clock drives
    /// the whole module.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        (self.inner.clock)()
    }

    /// Rate-limit one WebAuthn/MFA ceremony for `key` (user id when known,
    /// else client IP), mirroring the spec-10 10/min login budget.
    ///
    /// # Errors
    ///
    /// Returns a rate-limit error after ten ceremonies in the current window.
    pub fn check_ceremony(&self, key: &str) -> Result<(), ApiError> {
        self.inner.ceremony_limiter.check(key).map_err(|retry| {
            ApiError::from(libredev_common::Error::rate_limited(
                "Too many authentication ceremonies.",
                Some(retry),
            ))
        })
    }

    /// `--passkey-only-when-enrolled`: once a user holds a discoverable passkey
    /// the password primary is refused with a pointer to passkeys (spec 10,
    /// "passwordless by default once you opt in"). Callers: the password login
    /// and password-change handlers (`authn::handlers::login`).
    ///
    /// # Errors
    ///
    /// `FORBIDDEN` when the gate applies.
    pub async fn password_login_refusal(&self, user: &UserRecord) -> Result<(), ApiError> {
        if !self.inner.settings.passkey_only_when_enrolled {
            return Ok(());
        }
        if self.inner.store.has_discoverable_passkey(user.id).await? {
            return Err(ApiError::from(libredev_common::Error::forbidden(
                "Password sign-in is disabled for this account because a passkey is enrolled. Sign in with a passkey.",
            )));
        }
        Ok(())
    }

    /// Deployment MFA policy for a primary authentication; consulted by
    /// `authn::handlers::login` before minting any session.
    ///
    /// - No policy, or the passkey factor: complete (a discoverable passkey
    ///   with user verification is self-contained MFA per spec 10).
    /// - `--require-mfa=oidc`: non-OIDC primaries are refused outright; the
    ///   identity provider is the required second factor.
    /// - `--require-mfa=totp|passkey`: password/OIDC primaries land in the
    ///   pending gate and must finish at `/auth/mfa/*`.
    ///
    /// # Errors
    ///
    /// `FORBIDDEN` when the factor policy cannot be satisfied by this
    /// principal.
    // Async for uniformity with [`Self::password_login_refusal`], the other
    // login-time policy hook; the authn wiring awaits both.
    #[allow(clippy::unused_async_trait_impl, clippy::unused_async)]
    pub async fn primary_outcome(
        &self,
        _user: &UserRecord,
        method: AuthMethod,
    ) -> Result<PrimaryOutcome, ApiError> {
        if method == AuthMethod::Passkey {
            return Ok(PrimaryOutcome::Complete);
        }
        match self.inner.settings.require_mfa {
            None => Ok(PrimaryOutcome::Complete),
            // Authorize the factor used for this login, not the mutable user
            // profile's login_type. Durable user reconstruction and future
            // account-linking flows must not change the policy decision for an
            // already verified OIDC primary.
            Some(RequiredFactor::Oidc) if method == AuthMethod::Oidc => {
                Ok(PrimaryOutcome::Complete)
            }
            Some(RequiredFactor::Oidc) => Err(ApiError::from(libredev_common::Error::forbidden(
                "This deployment requires signing in through the configured identity provider.",
            ))),
            Some(RequiredFactor::Passkey | RequiredFactor::Totp) => Ok(PrimaryOutcome::Pending),
        }
    }

    /// True when the session already carries a completed second factor
    /// (webauthn assertion or TOTP), used by status views and future gates.
    #[must_use]
    pub const fn second_factor_present(amr: Amr) -> bool {
        amr.contains(Amr::WEBAUTHN) || amr.contains(Amr::OTP)
    }

    /// Record an accepted TOTP code digest and report prior acceptance
    /// atomically enough for one in-process server: returns `true` when the
    /// code was already in the per-user memory (reuse refusal, spec 10).
    ///
    /// # Errors
    ///
    /// Only when the limiter memory cannot grow; never exposes code material.
    pub fn redeem_totp_code(&self, user_id: uuid::Uuid, code: &str) -> Result<bool, StoreError> {
        let digest = code_digest(user_id, code);
        let mut memory = self
            .inner
            .used_codes
            .lock()
            .map_err(|_| StoreError::Internal("used-code memory lock poisoned".to_owned()))?;
        if memory.seen(user_id, &digest) {
            return Ok(true);
        }
        memory.remember(user_id, digest, TOTP_USED_CODE_MEMORY);
        Ok(false)
    }

    /// Drop a user's used-code memory (disable or re-enrollment).
    pub fn forget_used_codes(&self, user_id: uuid::Uuid) {
        if let Ok(mut memory) = self.inner.used_codes.lock() {
            memory.per_user.remove(&user_id);
        }
    }

    /// Complete a pending-MFA session: revoke the pending token and mint a
    /// replacement session whose `amr` gained the verifying element (spec 10
    /// "success upgrades the session's amr"). The durable `AuthStore` has no
    /// in-place `amr` mutation, so the upgrade rides session rotation and the
    /// pending token can never be reused afterwards.
    ///
    /// # Errors
    ///
    /// Propagates store failures from revocation or issuance.
    pub async fn rotate_after_mfa(
        &self,
        pending: &PendingMfa,
        added_amr: Amr,
    ) -> Result<crate::authn::service::IssuedSession, ApiError> {
        self.inner
            .auth
            .store()
            .revoke_token(&pending.token.id)
            .await?;
        let amr = pending.token.amr.union(added_amr);
        self.inner
            .auth
            .issue_session(&pending.user, pending.token.auth_method, amr, false)
            .await
    }

    /// Enforce the passkey cap before starting a registration ceremony.
    ///
    /// # Errors
    ///
    /// `CONFLICT` when the user already holds `settings.passkey_cap` keys.
    pub async fn require_passkey_capacity(&self, user_id: uuid::Uuid) -> Result<(), ApiError> {
        let count = self.inner.store.count_passkeys(user_id).await?;
        if count >= self.inner.settings.passkey_cap.max(1) {
            return Err(ApiError::from(libredev_common::Error::conflict(format!(
                "Passkey limit reached ({} per user).",
                self.inner.settings.passkey_cap.max(1)
            ))));
        }
        Ok(())
    }
}

fn code_digest(user_id: uuid::Uuid, code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(user_id.as_bytes());
    hasher.update(b":");
    hasher.update(code.as_bytes());
    hex::encode(hasher.finalize())
}

/// Step-up freshness window as a chrono duration.
#[must_use]
pub const fn step_up_window() -> ChronoDuration {
    ChronoDuration::seconds(STEP_UP_WINDOW_SECS)
}

#[cfg(test)]
mod tests {
    use libredev_crypto::ring::FIRST_SEQUENCE;

    use super::*;

    fn keyring(seed: u8) -> Arc<Keyring> {
        Arc::new(Keyring::new(FIRST_SEQUENCE, [seed; 32]))
    }

    #[test]
    fn envelope_box_seals_self_describing_and_round_trips() {
        let case = EnvelopeSecretBox::new(keyring(7));
        let sealed = case.seal("JBSWY3DPEHPK3PXP").expect("seal");
        assert!(
            sealed.starts_with(&format!("{SEALED_TEXT_PREFIX}{FIRST_SEQUENCE}.")),
            "the key version must ride the blob for the 0015 mirror"
        );
        assert!(!sealed.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(case.open(&sealed).expect("open"), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn envelope_box_passes_legacy_plaintext_seeds_through() {
        let case = EnvelopeSecretBox::new(keyring(7));
        // Pre-0015 rows hold raw base32 seeds; the empty marker is the 0001
        // not-enrolled default. Both must survive the forward-only migration.
        assert_eq!(
            case.open("JBSWY3DPEHPK3PXP").expect("legacy"),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(case.open("").expect("empty"), "");
    }

    #[test]
    fn envelope_box_fails_closed_for_foreign_keys_and_tampering() {
        let case = EnvelopeSecretBox::new(keyring(7));
        let sealed = case.seal("SECRET").expect("seal");
        assert!(
            EnvelopeSecretBox::new(keyring(8)).open(&sealed).is_err(),
            "a different root key must not open the seal"
        );
        let mut bytes = sealed.into_bytes();
        let last = bytes.last_mut().expect("non-empty");
        *last = if *last == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).expect("utf8 tamper");
        assert!(
            case.open(&tampered).is_err(),
            "tampering fails authentication"
        );
    }
}
