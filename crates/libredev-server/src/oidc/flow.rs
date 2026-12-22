//! One-shot OIDC browser flow state: state, nonce, PKCE, and the signed
//! `__Host-libredev_oidc_flow` cookie (spec 10 "OIDC RP flow").
//!
//! The whole flow state rides in a single short-lived (10 min) `HttpOnly`
//! cookie whose JSON body is HMAC-SHA256 authenticated, so the callback can
//! re-derive `state`, `nonce`, and the PKCE verifier without any server-side
//! session store. The cookie is cleared on callback success and on every
//! failure path.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use crate::authn::tokens::rand_bytes;

/// Cookie name. `__Host-` prefix pins the cookie to the exact secure origin
/// (no `Domain=`, path `/`, `Secure`), matching the session cookie policy.
pub const FLOW_COOKIE: &str = "__Host-libredev_oidc_flow";

/// Flow lifetime: 10 minutes (spec 10 cookie matrix).
pub const FLOW_TTL_SECS: i64 = 600;

/// Domain-separation message for the flow-cookie MAC key derivation.
const FLOW_KEY_DOMAIN: &[u8] = b"libredev/oidc-flow-cookie/v1";

/// Everything the callback needs to complete one authorization-code flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowState {
    /// CSRF token echoed as the `state` query parameter (base64url, 32 B).
    pub state: String,
    /// OIDC nonce bound into the `id_token` (base64url, 32 B).
    pub nonce: String,
    /// PKCE S256 verifier (base64url, 48 B; challenge is `SHA-256(verifier)`).
    pub verifier: String,
    /// Sanitized post-login redirect path (never a URL).
    pub redirect: String,
    /// Absolute expiry as Unix seconds.
    pub exp: i64,
}

impl FlowState {
    /// Generate a fresh flow state (state, nonce, verifier) with `now + 10 min`
    /// expiry and the given sanitized redirect.
    ///
    /// # Errors
    ///
    /// Returns an error when the operating-system random source fails.
    pub fn new(redirect: &str, now: DateTime<Utc>) -> Result<Self, FlowError> {
        Ok(Self {
            state: random_b64url::<32>()?,
            nonce: random_b64url::<32>()?,
            verifier: random_b64url::<48>()?,
            redirect: sanitize_redirect(redirect),
            exp: (now + chrono::Duration::seconds(FLOW_TTL_SECS)).timestamp(),
        })
    }

    /// Whether the flow state is expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        now.timestamp() >= self.exp
    }

    /// `S256` PKCE challenge for the stored verifier:
    /// `base64url_no_pad(SHA-256(verifier))` (RFC 7636 §4.2).
    #[must_use]
    pub fn pkce_challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()))
    }

    /// Constant-time comparison of the returned `state` query parameter with
    /// the flow cookie's state. Hashing both sides first keeps the comparison
    /// independent of value length.
    #[must_use]
    pub fn state_matches(&self, presented: &str) -> bool {
        let expected = Sha256::digest(self.state.as_bytes());
        let actual = Sha256::digest(presented.as_bytes());
        bool::from(expected.ct_eq(&actual))
    }
}

/// Flow cookie verification failures. All variants are indistinguishable to
/// the caller UX-wise (generic redirect-to-login), distinguished for tests and
/// logs only.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FlowError {
    #[error("entropy source failed: {0}")]
    Entropy(String),
    #[error("flow cookie is malformed")]
    Malformed,
    #[error("flow cookie failed authentication")]
    Tampered,
    #[error("flow cookie is expired")]
    Expired,
}

impl FlowError {
    /// Stable log-safe reason token.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Entropy(_) => "entropy",
            Self::Malformed => "malformed",
            Self::Tampered => "tampered",
            Self::Expired => "expired",
        }
    }
}

/// Derive the flow-cookie MAC key from the deployment's OIDC client secret.
///
/// A dedicated rotated `oidc.flow_cookie_key` config field is a reported
/// follow-up (HANDOFF); until then the key is the HMAC of the client secret
/// under a domain-separation message, so the secret itself is never the
/// direct MAC key. An empty client secret (development deployments) falls back
/// to an ephemeral per-process key, which makes flows survive only until
/// restart.
#[must_use]
pub fn derive_flow_key(client_secret: &[u8]) -> Vec<u8> {
    if client_secret.is_empty() {
        let mut ephemeral = vec![0u8; 32];
        if rand_bytes(&mut ephemeral).is_err() {
            // Without entropy the flow state cannot be generated either; the
            // login route will surface the error. A fixed key here is never
            // used for a successful login.
            ephemeral.resize(32, 0);
        }
        return ephemeral;
    }
    <Hmac<Sha256> as KeyInit>::new_from_slice(client_secret)
        .expect("HMAC accepts any key length")
        .chain_update(FLOW_KEY_DOMAIN)
        .finalize()
        .into_bytes()
        .to_vec()
}

/// Serialize and authenticate flow state into a cookie value:
/// `base64url(json) + "." + base64url(HMAC-SHA256(key, base64url(json)))`.
///
/// # Errors
///
/// Returns [`FlowError::Malformed`] if the state fails to serialize
/// (unreachable for valid states, kept fallible for honesty).
pub fn encode_flow_cookie(key: &[u8], state: &FlowState) -> Result<String, FlowError> {
    let json = serde_json::to_vec(state).map_err(|_| FlowError::Malformed)?;
    let body = URL_SAFE_NO_PAD.encode(json);
    let mac = flow_mac(key, body.as_bytes());
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(mac)))
}

/// Verify a flow cookie value and decode the state.
///
/// # Errors
///
/// Returns [`FlowError::Malformed`] for structural failures,
/// [`FlowError::Tampered`] for a MAC mismatch, and [`FlowError::Expired`] when
/// `now` is at or past `exp`.
pub fn decode_flow_cookie(
    key: &[u8],
    value: &str,
    now: DateTime<Utc>,
) -> Result<FlowState, FlowError> {
    let (body, mac) = value.rsplit_once('.').ok_or(FlowError::Malformed)?;
    // A MAC that cannot even be base64-decoded is not a structural problem
    // with the cookie envelope: no honest encoder produces it, so it is
    // treated as a MAC mismatch.
    let presented = URL_SAFE_NO_PAD
        .decode(mac)
        .map_err(|_| FlowError::Tampered)?;
    let expected = flow_mac(key, body.as_bytes());
    if !bool::from(presented.ct_eq(&expected)) {
        return Err(FlowError::Tampered);
    }
    let json = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| FlowError::Malformed)?;
    let state: FlowState = serde_json::from_slice(&json).map_err(|_| FlowError::Malformed)?;
    if state.state.is_empty() || state.nonce.is_empty() || state.verifier.is_empty() {
        return Err(FlowError::Malformed);
    }
    if state.is_expired_at(now) {
        return Err(FlowError::Expired);
    }
    Ok(state)
}

fn flow_mac(key: &[u8], body: &[u8]) -> Vec<u8> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length")
        .chain_update(body)
        .finalize()
        .into_bytes()
        .to_vec()
}

fn random_b64url<const N: usize>() -> Result<String, FlowError> {
    let mut bytes = [0u8; N];
    rand_bytes(&mut bytes).map_err(|error| FlowError::Entropy(error.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Path-only redirect sanitizer (spec 10: "path-only; host stripped").
/// Anything that is not a simple absolute path collapses to `/`.
#[must_use]
pub fn sanitize_redirect(raw: &str) -> String {
    let candidate = raw.trim();
    let safe = candidate.len() <= 2048
        && candidate.starts_with('/')
        && !candidate.starts_with("//")
        && !candidate.contains('\\')
        && !candidate.contains('\n')
        && !candidate.contains('\r')
        && !candidate.contains("://");
    if safe {
        candidate.to_owned()
    } else {
        "/".to_owned()
    }
}

/// `Set-Cookie` value writing the flow state (mirrors `authn::cookies`
/// attributes: `HttpOnly; Secure; SameSite=Lax; Path=/`).
#[must_use]
pub fn flow_cookie(value: &str) -> String {
    format!(
        "{FLOW_COOKIE}={value}; Path=/; Max-Age={FLOW_TTL_SECS}; Secure; HttpOnly; SameSite=Lax"
    )
}

/// `Set-Cookie` value clearing the flow cookie.
#[must_use]
pub fn clear_flow_cookie() -> String {
    format!("{FLOW_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
}

/// Extract the flow cookie value from a `Cookie` header value list.
#[must_use]
pub fn read_flow_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .find_map(|pair| pair.strip_prefix(&format!("{FLOW_COOKIE}=")))
        .map(str::to_owned)
}
