//! Ephemeral ES256 app tokens (spec 09 "App tokens", spec 18 §1.18).
//!
//! Two distinct short-lived claim sets, deliberately kept in separate
//! audiences so a token that crossed contexts fails closed:
//!
//! * **Grant** (`libredev-app-grant`): the cookie the wildcard-domain proxy
//!   accepts. Bound to the exact host and the viewer; reusable within its
//!   (short) lifetime because the browser re-sends it with every asset
//!   request.
//! * **Sign-in** (`libredev-app-signin`): the one-time handoff token the
//!   dashboard uses to move an authenticated viewer from the API origin to
//!   the app origin. Single-use: each accepted `jti` is remembered in a
//!   bounded set until its expiry window passes.
//!
//! The signing key is ephemeral per process (generated at first use, never
//! persisted), the same discipline as the terminal dial key
//! ([`crate::terminal_auth`]): a restart rotates the key and verifiers
//! refresh through the published JWKS. The codec mirrors
//! [`libredev_mesh_proto::dial`] exactly (compact JWS, pinned `ES256`,
//! RFC 7638 `kid`), but the claim shapes and audiences are app-specific, so
//! the two codecs stay independent: a dial grant can never be replayed as
//! an app grant even by a component that holds both crates.

use std::collections::HashSet;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose;
use chrono::{DateTime, Duration, Utc};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use serde::{Deserialize, Serialize};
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
/// host the grant unlocks; a grant for one app host never works on another.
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
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("freshly generated PKCS#8 must parse");
        // ring hands back the SEC1 uncompressed point: 0x04 || X(32) || Y(32).
        let sec1: Vec<u8> = pair.public_key().as_ref().to_vec();
        let (x, y) = sec1.split_at(33);
        let x_b64 = b64(&x[1..33]);
        let y_b64 = b64(y);
        let kid = thumbprint(&x_b64, &y_b64);
        Self {
            pair,
            kid,
            x_b64,
            y_b64,
        }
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

/// Verify a proxy-facing grant against the published key set. Checks run in
/// a fixed order (shape, algorithm, key, signature, audience, issuer,
/// subject, host, expiry) and every rejection names its reason.
///
/// `expected_host` is compared case-insensitively against the claim;
/// `expected_user`, when given, pins the viewer. `issuer`, when given,
/// pins the deployment's canonical access URL.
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
    if expected_host.is_some_and(|host| !claims.host.eq_ignore_ascii_case(host)) {
        return Err(AppTokenError::BadHost);
    }
    check_window(claims.nbf, claims.exp, now)?;
    Ok(claims)
}

/// Verify a one-time sign-in token. Unlike the grant (reusable within its
/// life), an accepted sign-in `jti` is recorded in `used` and a second
/// presentation of any token carrying it is refused with
/// [`AppTokenError::Replayed`].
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
    if !used.accept(&claims.jti) {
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

/// Single-use guard for sign-in `jti`s: accepts an id exactly once, bounded
/// so memory cannot grow without limit. Eviction under pressure cannot
/// shorten protection below what the token's own expiry guarantees (same
/// argument as the dial codec's set; multi-responder deployments need a
/// shared set, recorded in HANDOFFS).
#[derive(Debug, Default)]
pub struct AppJtiSet {
    seen: Mutex<HashSet<String>>,
    limit: usize,
}

impl AppJtiSet {
    /// A set holding up to `limit` identifiers before clearing.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            seen: Mutex::new(HashSet::new()),
            limit: limit.max(1),
        }
    }

    /// `true` when `jti` has not been seen (and is now recorded), `false`
    /// when it replays an accepted token.
    #[must_use]
    pub fn accept(&self, jti: &str) -> bool {
        let mut guard = match self.seen.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= self.limit {
            guard.clear();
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
