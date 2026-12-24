//! ES256 app tokens with deployment-shared keys and durable single-use
//! sign-in exchanges (spec 09 "App tokens", spec 18 §1.18).
//!
//! Two distinct short-lived claim sets, deliberately kept in separate
//! audiences so a token that crossed contexts fails closed:
//!
//! * **Grant** (`libredev-app-grant`): the reusable cookie the wildcard-domain
//!   proxy accepts. It remains bound to the exact route identity and viewer;
//!   role/share/connect checks run again on every request.
//! * **Sign-in** (`libredev-app-signin`): the one-time handoff token the
//!   dashboard uses to move an authenticated viewer from the API origin to
//!   the app origin. Its `jti` is claimed atomically in the shared replay
//!   ledger before the exchange is accepted.
//!
//! Durable deployments derive purpose-separated app signing keys from the
//! deployment root and a shared `app_keys` epoch. Current and previous epochs
//! are published together during rotation grace. The codec mirrors
//! [`libredev_mesh_proto::dial`] (compact JWS, pinned `ES256`, RFC 7638 `kid`),
//! but app claims and audiences stay independent of dial grants.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose;
use chrono::{DateTime, Duration, Utc};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

/// The only accepted algorithm; verification pins it.
const ALGORITHM: &str = "ES256";

/// Audience of the proxy-facing access grant.
pub const APP_GRANT_AUDIENCE: &str = "libredev-app-grant";

/// Audience of the one-time dashboard-to-app-host sign-in token.
pub const APP_SIGNIN_AUDIENCE: &str = "libredev-app-signin";

/// Default lifetime for both token kinds. Spec 18 §1.18 wants app tokens as
/// short as a dial ticket allows while the grant stays usable for one page
/// load of assets; 60 seconds matches the browser round-trip budget.
pub const APP_TOKEN_TTL: Duration = Duration::seconds(60);

/// Hard ceiling on any minted token's life (spec 18 §4: bearer tokens
/// handed to browsers cap at one hour even when configured longer).
pub const APP_TOKEN_TTL_MAX: Duration = Duration::seconds(3_600);

/// Clock tolerance when comparing `iat`/`exp`, matching the dial codec.
const CLOCK_SKEW_SECONDS: i64 = 60;

fn b64(bytes: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, AppTokenError> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| AppTokenError::Malformed("segments are not base64url"))
}

/// The JWS header; `kid` selects the key from the published JWKS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppJwsHeader {
    pub alg: String,
    #[serde(rename = "typ")]
    pub type_: String,
    pub kid: String,
}

/// The proxy-facing grant claims. `host` is the exact lowercase wildcard
/// host (or host plus canonical path identity) the grant unlocks; a grant
/// for one app route never works on another.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGrantClaims {
    pub iss: String,
    pub aud: String,
    /// The authenticated viewer the grant was minted for.
    pub sub: Uuid,
    /// Exact host the grant unlocks.
    pub host: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

/// The one-time sign-in claims. `request_id` is the id of the host-token
/// request that asked for the handoff; verification requires the same
/// request id and user, and consumes the `jti`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppSigninClaims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    pub request_id: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
}

/// One EC public key in JWKS form (RFC 7518 section 6.2), P-256 only.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppJwk {
    pub kty: String,
    pub crv: String,
    pub kid: String,
    /// base64url P-256 x coordinate, big-endian, 32 bytes.
    pub x: String,
    /// base64url P-256 y coordinate, big-endian, 32 bytes.
    pub y: String,
}

/// The published app-token key set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppJwks {
    pub keys: Vec<AppJwk>,
}

/// RFC 7638 thumbprint over the alphabetically ordered required members.
fn thumbprint(x_b64: &str, y_b64: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#);
    b64(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref())
}

/// Verification and minting failures. `Display` carries the
/// machine-readable reason token, mirroring the dial codec's discipline so
/// logs distinguish causes without leaking token material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppTokenError {
    #[error("malformed app token: {0}")]
    Malformed(&'static str),
    #[error("bad-signature: app token signature does not verify")]
    BadSignature,
    #[error("unknown-key: app token names key {0} which is not published")]
    UnknownKey(String),
    #[error("expired: app token is past its expiry")]
    Expired,
    #[error("not-yet-valid: app token is before its not-before time")]
    NotValidYet,
    #[error("bad-audience: app token audience is not {0}")]
    BadAudience(String),
    #[error("bad-issuer: app token issuer does not match this deployment")]
    BadIssuer,
    #[error("bad-subject: app token is bound to another viewer")]
    BadSubject,
    #[error("bad-host: app token is bound to another host")]
    BadHost,
    #[error("bad-request: app sign-in token does not match this request")]
    BadRequest,
    #[error("replayed: app sign-in token has already been used")]
    Replayed,
    #[error("unavailable: app sign-in replay ledger could not be reached")]
    LedgerUnavailable,
}

/// An ephemeral app-token signing key (generated at first use, never
/// persisted). The public half publishes as [`AppJwk`]s.
pub struct AppTokenSigner {
    pair: EcdsaKeyPair,
    kid: String,
    x_b64: String,
    y_b64: String,
}

impl std::fmt::Debug for AppTokenSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppTokenSigner")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl AppTokenSigner {
    /// Generate a fresh P-256 key from the OS CSPRNG (ring's
    /// `SystemRandom`, the single-entropy discipline of spec 18 §1.3).
    ///
    /// # Panics
    ///
    /// Only if the platform CSPRNG itself fails, which on supported targets
    /// means the process environment is broken beyond recovery.
    #[must_use]
    pub fn generate() -> Self {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("P-256 key generation must not fail on a working CSPRNG");
        Self::from_pkcs8(pkcs8.as_ref()).expect("freshly generated PKCS#8 must parse")
    }

    /// Build a signer from PKCS#8 key material. Derivation uses the same
    /// constructor as OS-generated keys, so deterministic replicas publish
    /// identical JWKs.
    fn from_pkcs8(pkcs8: &[u8]) -> Option<Self> {
        let random = SystemRandom::new();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &random).ok()?;
        // ring hands back the SEC1 uncompressed point: 0x04 || X(32) || Y(32).
        let sec1: Vec<u8> = pair.public_key().as_ref().to_vec();
        let (x, y) = sec1.split_at(33);
        let x_b64 = b64(&x[1..33]);
        let y_b64 = b64(y);
        let kid = thumbprint(&x_b64, &y_b64);
        Some(Self {
            pair,
            kid,
            x_b64,
            y_b64,
        })
    }

    /// The RFC 7638 `kid` this key publishes under.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// A single-key JWKS for publication.
    #[must_use]
    pub fn jwks(&self) -> AppJwks {
        AppJwks {
            keys: vec![AppJwk {
                kty: "EC".to_owned(),
                crv: "P-256".to_owned(),
                kid: self.kid.clone(),
                x: self.x_b64.clone(),
                y: self.y_b64.clone(),
            }],
        }
    }

    /// Sign a proxy-facing grant for `user` on the exact `host`. `ttl` is
    /// clamped to [`APP_TOKEN_TTL_MAX`]: a mint that asks for longer gets
    /// the cap, never a wider window.
    ///
    /// # Errors
    ///
    /// Returns [`AppTokenError::Malformed`] if the claim set cannot be
    /// encoded and [`AppTokenError::BadSignature`] if the platform refuses
    /// to sign.
    pub fn mint_grant(
        &self,
        issuer: &str,
        user: Uuid,
        host: &str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<String, AppTokenError> {
        let header = AppJwsHeader {
            alg: ALGORITHM.to_owned(),
            type_: "JWT".to_owned(),
            kid: self.kid.clone(),
        };
        let iat = now.timestamp();
        let claims = AppGrantClaims {
            iss: issuer.to_owned(),
            aud: APP_GRANT_AUDIENCE.to_owned(),
            sub: user,
            host: host.to_owned(),
            jti: Uuid::new_v4().as_hyphenated().to_string(),
            iat,
            nbf: iat,
            exp: (now + ttl.min(APP_TOKEN_TTL_MAX)).timestamp(),
        };
        self.sign(&header, &claims)
    }

    /// Sign a one-time sign-in handoff for `user` bound to `request_id`.
    ///
    /// # Errors
    ///
    /// As [`AppTokenSigner::mint_grant`].
    pub fn mint_signin(
        &self,
        issuer: &str,
        user: Uuid,
        request_id: &str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<String, AppTokenError> {
        let header = AppJwsHeader {
            alg: ALGORITHM.to_owned(),
            type_: "JWT".to_owned(),
            kid: self.kid.clone(),
        };
        let iat = now.timestamp();
        let claims = AppSigninClaims {
            iss: issuer.to_owned(),
            aud: APP_SIGNIN_AUDIENCE.to_owned(),
            sub: user,
            request_id: request_id.to_owned(),
            jti: Uuid::new_v4().as_hyphenated().to_string(),
            iat,
            nbf: iat,
            exp: (now + ttl.min(APP_TOKEN_TTL_MAX)).timestamp(),
        };
        self.sign(&header, &claims)
    }

    fn sign<H: Serialize, C: Serialize>(
        &self,
        header: &H,
        claims: &C,
    ) -> Result<String, AppTokenError> {
        let header = serde_json::to_vec(header)
            .map_err(|_| AppTokenError::Malformed("header could not be encoded"))?;
        let body = serde_json::to_vec(claims)
            .map_err(|_| AppTokenError::Malformed("claims could not be encoded"))?;
        let signing_input = format!("{}.{}", b64(&header), b64(&body));
        let random = SystemRandom::new();
        let signature = self
            .pair
            .sign(&random, signing_input.as_bytes())
            .map_err(|_| AppTokenError::BadSignature)?;
        Ok(format!("{signing_input}.{}", b64(signature.as_ref())))
    }
}

/// A cloneable, rotatable app-token key ring. Clones share the same lock, so
/// adopting a new epoch updates minting and JWKS publication for every clone
/// in one replica. Independent replicas derive the same ring from the same
/// deployment root and epoch.
#[derive(Clone)]
pub struct AppTokenRing {
    inner: Arc<RwLock<AppTokenRingInner>>,
}

struct AppTokenRingInner {
    epoch: u64,
    current: AppTokenSigner,
    grace: Option<AppTokenSigner>,
}

impl std::fmt::Debug for AppTokenRing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        formatter
            .debug_struct("AppTokenRing")
            .field("epoch", &guard.epoch)
            .field("current_kid", &guard.current.kid)
            .field("grace_kid", &guard.grace.as_ref().map(|key| &key.kid))
            .finish()
    }
}

impl AppTokenRing {
    /// A process-local ring for state-only development harnesses. Durable
    /// boot replaces this with [`AppTokenRing::from_root`].
    #[must_use]
    pub fn generate() -> Self {
        Self::from_parts(1, AppTokenSigner::generate(), None)
    }

    /// Derive a deployment-shared ring for `epoch`, retaining the previous
    /// epoch as grace. Epochs are clamped to the canonical starting point 1.
    #[must_use]
    pub fn from_root(root: &[u8; 32], epoch: u64) -> Self {
        let (epoch, current, grace) = derive_parts(root, epoch);
        Self::from_parts(epoch, current, grace)
    }

    fn from_parts(epoch: u64, current: AppTokenSigner, grace: Option<AppTokenSigner>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(AppTokenRingInner {
                epoch,
                current,
                grace,
            })),
        }
    }

    /// The epoch currently used for minting.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.epoch
    }

    /// The current key id, used by rotation tests and diagnostics.
    #[must_use]
    pub fn current_kid(&self) -> String {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.current.kid.clone()
    }

    /// Publish current and grace keys together. A stale replica therefore
    /// never has to fetch a separate key document to verify old grants.
    #[must_use]
    pub fn jwks(&self) -> AppJwks {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut keys = guard.current.jwks().keys;
        if let Some(grace) = &guard.grace
            && !keys.iter().any(|key| key.kid == grace.kid)
        {
            keys.extend(grace.jwks().keys);
        }
        AppJwks { keys }
    }

    /// Mint a grant with the current key.
    ///
    /// # Errors
    ///
    /// See [`AppTokenSigner::mint_grant`].
    pub fn mint_grant(
        &self,
        issuer: &str,
        user: Uuid,
        host: &str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<String, AppTokenError> {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.current.mint_grant(issuer, user, host, now, ttl)
    }

    /// Mint a sign-in handoff with the current key.
    ///
    /// # Errors
    ///
    /// See [`AppTokenSigner::mint_signin`].
    pub fn mint_signin(
        &self,
        issuer: &str,
        user: Uuid,
        request_id: &str,
        now: DateTime<Utc>,
        ttl: Duration,
    ) -> Result<String, AppTokenError> {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .current
            .mint_signin(issuer, user, request_id, now, ttl)
    }

    /// Adopt a newer epoch. Older epochs are ignored, making delayed
    /// notifications and stale replicas unable to roll key material back.
    /// Returns `false` only for a stale epoch.
    pub fn adopt_root(&self, root: &[u8; 32], epoch: u64) -> bool {
        let (epoch, current, grace) = derive_parts(root, epoch);
        let mut guard = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if epoch < guard.epoch {
            return false;
        }
        if epoch == guard.epoch && guard.current.kid == current.kid {
            return true;
        }
        guard.epoch = epoch;
        guard.current = current;
        guard.grace = grace;
        true
    }
}

/// Domain-separated deterministic seed expansion for app tokens. This is
/// deliberately different from the dial-key and mesh-admission domains.
fn derive_app_seed(root: &[u8; 32], epoch: u64, counter: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"libredev:app-token/v1");
    hasher.update(root);
    hasher.update(epoch.to_le_bytes());
    hasher.update(counter.to_le_bytes());
    hasher.finalize().into()
}

fn derive_signer(root: &[u8; 32], epoch: u64) -> AppTokenSigner {
    use p256::pkcs8::EncodePrivateKey as _;
    for counter in 0..64_u32 {
        let seed = derive_app_seed(root, epoch, counter);
        let Ok(secret) = p256::SecretKey::from_bytes(&seed.into()) else {
            continue;
        };
        let Ok(der) = secret.to_pkcs8_der() else {
            continue;
        };
        if let Some(signer) = AppTokenSigner::from_pkcs8(der.as_bytes()) {
            return signer;
        }
    }
    unreachable!("a 64-fold SHA-256 expansion cannot reject every scalar")
}

fn derive_parts(root: &[u8; 32], epoch: u64) -> (u64, AppTokenSigner, Option<AppTokenSigner>) {
    let epoch = epoch.max(1);
    let current = derive_signer(root, epoch);
    let grace = (epoch > 1).then(|| derive_signer(root, epoch - 1));
    (epoch, current, grace)
}

impl AppJwk {
    /// The SEC1 uncompressed point ring verifies against, shape-checked.
    ///
    /// # Errors
    ///
    /// [`AppTokenError::Malformed`] for a structurally invalid JWK.
    fn to_sec1(&self) -> Result<Vec<u8>, AppTokenError> {
        if self.kty != "EC" || self.crv != "P-256" {
            return Err(AppTokenError::Malformed("only P-256 EC keys are accepted"));
        }
        let x = unb64(&self.x)?;
        let y = unb64(&self.y)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(AppTokenError::Malformed("coordinates must be 32 bytes"));
        }
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        Ok(point)
    }
}

/// Split, pin the header, verify the signature against the published key,
/// and return the raw claims bytes. Every security-relevant claim check
/// runs per token kind in the callers of this function, after this one has
/// established that the bytes are authentic.
fn split_and_verify(token: &str, jwks: &AppJwks) -> Result<Vec<u8>, AppTokenError> {
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() != 3 {
        return Err(AppTokenError::Malformed("expected three segments"));
    }
    let header_bytes = unb64(segments[0])?;
    let header: AppJwsHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AppTokenError::Malformed("header is not valid JSON"))?;
    if header.alg != ALGORITHM {
        return Err(AppTokenError::Malformed("algorithm is not pinned ES256"));
    }
    let jwk = jwks
        .keys
        .iter()
        .find(|key| key.kid == header.kid)
        .ok_or_else(|| AppTokenError::UnknownKey(header.kid.clone()))?;
    let claims_bytes = unb64(segments[1])?;
    let signature = unb64(segments[2])?;
    let point = jwk.to_sec1()?;
    let verification = ring::signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
        .verify(
            format!("{}.{}", segments[0], segments[1]).as_bytes(),
            &signature,
        );
    if verification.is_err() {
        return Err(AppTokenError::BadSignature);
    }
    Ok(claims_bytes)
}

/// Compare a minted route identity with the request's route identity. DNS
/// names are case-insensitive, but path-form segments are not DNS labels:
/// folding their case could move a grant between agent-qualified routes (the
/// database lookup itself folds agent names for compatibility).
fn app_identity_matches(claimed: &str, expected: &str) -> bool {
    match (claimed.split_once("/@"), expected.split_once("/@")) {
        (Some((claimed_host, claimed_path)), Some((expected_host, expected_path))) => {
            claimed_host.eq_ignore_ascii_case(expected_host) && claimed_path == expected_path
        }
        (None, None) => claimed.eq_ignore_ascii_case(expected),
        // A path identity and a wildcard-host identity are different audiences
        // even if a malformed claim happens to differ only by case.
        _ => false,
    }
}

/// Verify a proxy-facing grant against the published key set. Checks run in
/// a fixed order (shape, algorithm, key, signature, audience, issuer,
/// subject, host, expiry) and every rejection names its reason.
///
/// For subdomain identities, `expected_host` is compared case-insensitively
/// against the claim. For path identities, only the DNS host portion folds
/// case: owner/workspace/agent/slug path segments are route identity and must
/// match exactly. `expected_user`, when given, pins the viewer. `issuer`, when
/// given, pins the deployment's canonical access URL.
///
/// # Errors
///
/// See [`AppTokenError`].
pub fn verify_app_grant(
    token: &str,
    jwks: &AppJwks,
    issuer: Option<&str>,
    expected_user: Option<Uuid>,
    expected_host: Option<&str>,
    now: DateTime<Utc>,
) -> Result<AppGrantClaims, AppTokenError> {
    let claims_bytes = split_and_verify(token, jwks)?;
    let audience: AudienceOnly = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppTokenError::Malformed("claims are not valid JSON"))?;
    if audience.aud != APP_GRANT_AUDIENCE {
        return Err(AppTokenError::BadAudience(audience.aud));
    }
    let claims: AppGrantClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppTokenError::Malformed("claims are not valid JSON"))?;
    if let Some(issuer) = issuer
        && claims.iss != issuer
    {
        return Err(AppTokenError::BadIssuer);
    }
    if expected_user.is_some_and(|user| claims.sub != user) {
        return Err(AppTokenError::BadSubject);
    }
    if expected_host.is_some_and(|host| !app_identity_matches(&claims.host, host)) {
        return Err(AppTokenError::BadHost);
    }
    check_window(claims.nbf, claims.exp, now)?;
    Ok(claims)
}

/// Authenticate and validate a sign-in token without consuming its `jti`.
/// The caller must use one of the two consuming verifiers below; this helper
/// exists so signature, audience, identity, and time checks have one implementation.
fn decode_app_signin(
    token: &str,
    jwks: &AppJwks,
    issuer: Option<&str>,
    expected_user: Option<Uuid>,
    expected_request_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<AppSigninClaims, AppTokenError> {
    let claims_bytes = split_and_verify(token, jwks)?;
    let audience: AudienceOnly = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppTokenError::Malformed("claims are not valid JSON"))?;
    if audience.aud != APP_SIGNIN_AUDIENCE {
        return Err(AppTokenError::BadAudience(audience.aud));
    }
    let claims: AppSigninClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| AppTokenError::Malformed("claims are not valid JSON"))?;
    if let Some(issuer) = issuer
        && claims.iss != issuer
    {
        return Err(AppTokenError::BadIssuer);
    }
    if expected_user.is_some_and(|user| claims.sub != user) {
        return Err(AppTokenError::BadSubject);
    }
    if expected_request_id.is_some_and(|id| claims.request_id != id) {
        return Err(AppTokenError::BadRequest);
    }
    if claims.request_id.is_empty() {
        return Err(AppTokenError::Malformed(
            "sign-in carries an empty request id",
        ));
    }
    check_window(claims.nbf, claims.exp, now)?;
    Ok(claims)
}

/// Verify a one-time sign-in token with the local, fail-closed test guard.
/// Production request paths use [`verify_app_signin_shared`] so the durable
/// ledger, rather than this process-local set, is the authority.
///
/// # Errors
///
/// See [`AppTokenError`].
pub fn verify_app_signin(
    token: &str,
    jwks: &AppJwks,
    issuer: Option<&str>,
    expected_user: Option<Uuid>,
    expected_request_id: Option<&str>,
    used: &AppJtiSet,
    now: DateTime<Utc>,
) -> Result<AppSigninClaims, AppTokenError> {
    let claims = decode_app_signin(token, jwks, issuer, expected_user, expected_request_id, now)?;
    if !used.accept(&claims.jti) {
        return Err(AppTokenError::Replayed);
    }
    Ok(claims)
}

/// Verify a sign-in token and atomically claim its `jti` in the shared
/// `app-signin` ledger. Exactly one replica can win the claim; a database
/// failure is fail-closed rather than turning into an unauthenticated accept.
///
/// # Errors
///
/// See [`AppTokenError`]. [`AppTokenError::LedgerUnavailable`] means the
/// replay ledger could not be reached; [`AppTokenError::Replayed`] means another
/// redemption already claimed this token.
pub async fn verify_app_signin_shared(
    token: &str,
    jwks: &AppJwks,
    issuer: Option<&str>,
    expected_user: Option<Uuid>,
    expected_request_id: Option<&str>,
    pool: &sqlx::PgPool,
    now: DateTime<Utc>,
) -> Result<AppSigninClaims, AppTokenError> {
    let claims = decode_app_signin(token, jwks, issuer, expected_user, expected_request_id, now)?;
    // The verifier accepts tokens through exp + its 60-second skew. Keep the
    // ledger row for that entire window so pruning can never create a replay
    // window before the token itself expires.
    let expires_at = claims.exp.saturating_add(CLOCK_SKEW_SECONDS);
    let claimed = crate::ha::replay::claim(
        pool,
        crate::ha::replay::NAMESPACE_APP_SIGNIN,
        &claims.jti,
        Some(claims.sub),
        expires_at,
    )
    .await
    .map_err(|error| {
        tracing::warn!(%error, "app sign-in replay ledger claim failed");
        AppTokenError::LedgerUnavailable
    })?;
    if !claimed {
        return Err(AppTokenError::Replayed);
    }
    Ok(claims)
}

/// Decode hook to check the audience before the typed claim set, so a
/// correctly-signed token of the wrong kind reports `bad-audience` rather
/// than a generic shape error.
#[derive(Deserialize)]
struct AudienceOnly {
    aud: String,
}

fn check_window(nbf: i64, exp: i64, now: DateTime<Utc>) -> Result<(), AppTokenError> {
    if now.timestamp() > exp + CLOCK_SKEW_SECONDS {
        return Err(AppTokenError::Expired);
    }
    if now.timestamp() < nbf - CLOCK_SKEW_SECONDS {
        return Err(AppTokenError::NotValidYet);
    }
    Ok(())
}

/// Single-use guard for sign-in `jti`s used by the pure codec tests. It is
/// bounded and fail-closed at capacity: pressure never clears accepted ids and
/// creates a replay window. Production sign-in exchanges use the durable
/// shared ledger instead of this local set.
#[derive(Debug)]
pub struct AppJtiSet {
    seen: Mutex<HashSet<String>>,
    limit: usize,
}

impl Default for AppJtiSet {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl AppJtiSet {
    /// A fail-closed set holding up to `limit` identifiers.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            limit: limit.max(1),
        }
    }

    /// `true` when `jti` has not been seen (and is now recorded), `false`
    /// when it replays an accepted token or the bounded set is full.
    #[must_use]
    pub fn accept(&self, jti: &str) -> bool {
        let mut guard = match self.seen.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= self.limit {
            return false;
        }
        guard.insert(jti.to_owned())
    }
}

/// Extract the `aud` claim from a token *without* verifying it, for
/// routing a presented token to the right verifier. The audience of an
/// unverified token selects parsing only; every security decision happens
/// inside the verifying functions.
#[must_use]
pub fn parse_audience(token: &str) -> Option<String> {
    let claims = token.split('.').nth(1)?;
    let bytes = general_purpose::URL_SAFE_NO_PAD.decode(claims).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("aud")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}
