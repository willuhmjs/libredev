//! One-shot GitHub browser-flow and device-poll state (GitHub RP sign-in).
//!
//! The browser flow rides a single short-lived (10 min) `HttpOnly` cookie
//! whose JSON body is HMAC-SHA256 authenticated, so the callback can
//! re-derive `state`, `nonce`, and the PKCE verifier without any
//! server-side session store — the same sealed-state idiom the OIDC lane
//! uses for its own cookie, with a distinct cookie name and key-derivation
//! domain so the two flows can never cross-authenticate.
//!
//! The device flow is stateless by design (no table, no migration): the
//! begin response carries a sealed state binding the SHA-256 digest of
//! GitHub's `device_code` plus a single-use nonce. A poll must present
//! both the code and its matching seal, and the service burns the nonce
//! when it mints a session, so a captured pair cannot issue a second one.

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use crate::authn::tokens::rand_bytes;

/// Cookie name. `__Host-` pins the cookie to the exact secure origin, and
/// the distinct name keeps the GitHub flow independent of (and
/// unforgable against) the OIDC flow cookie.
pub const GITHUB_FLOW_COOKIE: &str = "__Host-libredev_github_flow";

/// Flow lifetime: 10 minutes, matching the OIDC browser budget.
pub const FLOW_TTL_SECS: i64 = 600;

/// Domain-separation message for the browser-flow cookie MAC key. Kept
/// distinct from the OIDC lane's domain so a key derived from the same
/// client secret still produces unrelated MACs.
const FLOW_KEY_DOMAIN: &[u8] = b"libredev/github-flow-cookie/v1";

/// Domain-separation message for the device-poll seal MAC key.
const DEVICE_KEY_DOMAIN: &[u8] = b"libredev/github-device-state/v1";

/// Everything the callback needs to complete one authorization-code flow
/// against GitHub. `nonce` has no provider-side verifier (GitHub issues no
/// `id_token`): it is the per-flow freshness token bound into the sealed
/// state, recorded on the provisioned identity's claim snapshot for audit
/// provenance, and — on the device path — the single-use token that
/// replays burn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowState {
    /// CSRF token echoed as the `state` query parameter (base64url, 32 B).
    pub state: String,
    /// Per-flow freshness nonce (base64url, 32 B).
    pub nonce: String,
    /// PKCE S256 verifier (base64url, 48 B; challenge is `SHA-256(verifier)`).
    pub verifier: String,
    /// Sanitized post-login redirect path (never a URL).
    pub redirect: String,
    /// Absolute expiry as Unix seconds.
    pub exp: i64,
}

impl FlowState {
    /// Generate a fresh flow state with `now + 10 min` expiry.
    ///
    /// # Errors
    ///
    /// Returns an error when the operating-system random source fails.
    pub fn new(redirect: &str, now: DateTime<Utc>) -> Result<Self, FlowError> {
        Ok(Self {
            state: random_b64url::<32>()?,
            nonce: random_b64url::<32>()?,
            verifier: random_b64url::<48>()?,
            redirect: crate::oidc::flow::sanitize_redirect(redirect),
            exp: (now + chrono::Duration::seconds(FLOW_TTL_SECS)).timestamp(),
        })
    }

    /// Whether the flow state is expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        now.timestamp() >= self.exp
    }

    /// `S256` PKCE challenge for the stored verifier (RFC 7636 §4.2).
    /// GitHub honors `code_challenge`/`code_verifier` on the OAuth app.
    #[must_use]
    pub fn pkce_challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()))
    }

    /// Constant-time comparison of the returned `state` parameter with the
    /// sealed state. Hashing both sides keeps the comparison independent of
    /// value length.
    #[must_use]
    pub fn state_matches(&self, presented: &str) -> bool {
        let expected = Sha256::digest(self.state.as_bytes());
        let actual = Sha256::digest(presented.as_bytes());
        bool::from(expected.ct_eq(&actual))
    }
}

/// Sealed-state verification failures. All variants are indistinguishable
/// to the caller UX-wise (generic authentication failure), distinguished
/// for tests and logs only.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FlowError {
    #[error("entropy source failed: {0}")]
    Entropy(String),
    #[error("sealed state is malformed")]
    Malformed,
    #[error("sealed state failed authentication")]
    Tampered,
    #[error("sealed state is expired")]
    Expired,
    #[error("sealed state is bound to a different device code")]
    DeviceMismatch,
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
            Self::DeviceMismatch => "device_mismatch",
        }
    }
}

/// Derive a purpose MAC key from the deployment's GitHub client secret
/// under the given domain-separation message. An empty secret (broken
/// config that the settings layer already refuses to mount) falls back to
/// an ephemeral per-process key so seals never rest on a predictable key.
#[must_use]
pub fn derive_domain_key(client_secret: &[u8], domain: &[u8]) -> Vec<u8> {
    if client_secret.is_empty() {
        let mut ephemeral = vec![0u8; 32];
        if rand_bytes(&mut ephemeral).is_err() {
            ephemeral.resize(32, 0);
        }
        return ephemeral;
    }
    <Hmac<Sha256> as KeyInit>::new_from_slice(client_secret)
        .expect("HMAC accepts any key length")
        .chain_update(domain)
        .finalize()
        .into_bytes()
        .to_vec()
}

/// Flow-cookie MAC key: the dedicated rotation knob when set, else the
/// client secret under the browser-flow domain.
#[must_use]
pub fn derive_flow_key(client_secret: &[u8], flow_cookie_key: Option<&str>) -> Vec<u8> {
    flow_cookie_key.map_or_else(
        || derive_domain_key(client_secret, FLOW_KEY_DOMAIN),
        |key| derive_domain_key(key.as_bytes(), FLOW_KEY_DOMAIN),
    )
}

/// Device-poll seal MAC key, domain-separated from the browser cookie so
/// the two state kinds can never be replayed into each other's verifier.
#[must_use]
pub fn derive_device_key(client_secret: &[u8], flow_cookie_key: Option<&str>) -> Vec<u8> {
    flow_cookie_key.map_or_else(
        || derive_domain_key(client_secret, DEVICE_KEY_DOMAIN),
        |key| derive_domain_key(key.as_bytes(), DEVICE_KEY_DOMAIN),
    )
}

/// Serialize and authenticate the browser flow state into a cookie value:
/// `base64url(json) + "." + base64url(HMAC-SHA256(key, base64url(json)))`.
///
/// # Errors
///
/// Returns [`FlowError::Malformed`] if the state fails to serialize
/// (unreachable for valid states, kept fallible for honesty).
pub fn encode_flow_cookie(key: &[u8], state: &FlowState) -> Result<String, FlowError> {
    let json = serde_json::to_vec(state).map_err(|_| FlowError::Malformed)?;
    let body = URL_SAFE_NO_PAD.encode(json);
    let mac = state_mac(key, body.as_bytes());
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(mac)))
}

/// Verify a flow cookie value and decode the state.
///
/// # Errors
///
/// [`FlowError::Malformed`] for structural failures, [`FlowError::Tampered`]
/// for a MAC mismatch, [`FlowError::Expired`] at or past `exp`.
pub fn decode_flow_cookie(
    key: &[u8],
    value: &str,
    now: DateTime<Utc>,
) -> Result<FlowState, FlowError> {
    let state: FlowState = unseal(key, value)?;
    if state.state.is_empty() || state.nonce.is_empty() || state.verifier.is_empty() {
        return Err(FlowError::Malformed);
    }
    if state.is_expired_at(now) {
        return Err(FlowError::Expired);
    }
    Ok(state)
}

/// The device-poll seal payload: the SHA-256 digest of GitHub's
/// `device_code` (the polling credential itself never rests in the seal),
/// a single-use nonce, and an absolute expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceState {
    /// `base64url(SHA-256(device_code))`.
    pub digest: String,
    /// Single-use nonce burned when a poll mints a session.
    pub nonce: String,
    /// Absolute expiry as Unix seconds.
    pub exp: i64,
}

/// Seal a fresh device-poll state for one GitHub device code.
///
/// # Errors
///
/// Returns an error when the entropy source or serialization fails.
pub fn seal_device_state(
    key: &[u8],
    device_code: &str,
    ttl_secs: i64,
    now: DateTime<Utc>,
) -> Result<String, FlowError> {
    let state = DeviceState {
        digest: URL_SAFE_NO_PAD.encode(Sha256::digest(device_code.as_bytes())),
        nonce: random_b64url::<32>()?,
        exp: (now + chrono::Duration::seconds(ttl_secs.max(1))).timestamp(),
    };
    seal(key, &state)
}

/// Verify a device-poll seal against the presented device code. The MAC,
/// the expiry, and the digest binding all fail closed; the digest compare
/// is constant-time over the hashed form.
///
/// # Errors
///
/// See [`FlowError`]; [`FlowError::DeviceMismatch`] means the seal is
/// authentic but was minted for a different device code.
pub fn open_device_state(
    key: &[u8],
    sealed: &str,
    device_code: &str,
    now: DateTime<Utc>,
) -> Result<DeviceState, FlowError> {
    let state: DeviceState = unseal(key, sealed)?;
    if now.timestamp() >= state.exp {
        return Err(FlowError::Expired);
    }
    let presented = URL_SAFE_NO_PAD.encode(Sha256::digest(device_code.as_bytes()));
    if !bool::from(state.digest.as_bytes().ct_eq(presented.as_bytes())) {
        return Err(FlowError::DeviceMismatch);
    }
    Ok(state)
}

/// Generic sealed codec (shared by both payload types; the domain key is
/// what keeps the kinds separate).
fn seal<T: Serialize>(key: &[u8], value: &T) -> Result<String, FlowError> {
    let json = serde_json::to_vec(value).map_err(|_| FlowError::Malformed)?;
    let body = URL_SAFE_NO_PAD.encode(json);
    let mac = state_mac(key, body.as_bytes());
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(mac)))
}

fn unseal<T: serde::de::DeserializeOwned>(key: &[u8], value: &str) -> Result<T, FlowError> {
    let (body, mac) = sealed_body(value)?;
    let presented = URL_SAFE_NO_PAD
        .decode(mac)
        .map_err(|_| FlowError::Tampered)?;
    let expected = state_mac(key, body.as_bytes());
    if !bool::from(presented.ct_eq(&expected)) {
        return Err(FlowError::Tampered);
    }
    let json = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| FlowError::Malformed)?;
    serde_json::from_slice(&json).map_err(|_| FlowError::Malformed)
}

fn sealed_body(value: &str) -> Result<(&str, &str), FlowError> {
    value.rsplit_once('.').ok_or(FlowError::Malformed)
}

fn state_mac(key: &[u8], body: &[u8]) -> Vec<u8> {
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

/// `Set-Cookie` value writing the flow state (mirrors `authn::cookies`
/// attributes: `HttpOnly; Secure; SameSite=Lax; Path=/`).
#[must_use]
pub fn flow_cookie(value: &str) -> String {
    format!(
        "{GITHUB_FLOW_COOKIE}={value}; Path=/; Max-Age={FLOW_TTL_SECS}; Secure; HttpOnly; SameSite=Lax"
    )
}

/// `Set-Cookie` value clearing the flow cookie.
#[must_use]
pub fn clear_flow_cookie() -> String {
    format!("{GITHUB_FLOW_COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
}

/// Extract the flow cookie value from a `Cookie` header value list.
#[must_use]
pub fn read_flow_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .find_map(|pair| pair.strip_prefix(&format!("{GITHUB_FLOW_COOKIE}=")))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Vec<u8> {
        derive_domain_key(b"client-secret", FLOW_KEY_DOMAIN)
    }

    #[test]
    fn flow_cookie_round_trips() {
        let state = FlowState::new("/workspaces", Utc::now()).expect("flow state");
        let value = encode_flow_cookie(&key(), &state).expect("encode");
        let decoded = decode_flow_cookie(&key(), &value, Utc::now()).expect("decode");
        assert_eq!(decoded, state);
        assert_eq!(decoded.redirect, "/workspaces");
    }

    #[test]
    fn flow_cookie_detects_tampering_expiry_and_foreign_keys() {
        let state = FlowState::new("/", Utc::now()).expect("flow state");
        let value = encode_flow_cookie(&key(), &state).expect("encode");
        let (_body, mac) = value.rsplit_once('.').expect("mac suffix");
        let forged_body = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "state": state.state, "nonce": state.nonce, "verifier": state.verifier,
                "redirect": "/admin", "exp": state.exp,
            }))
            .expect("json"),
        );
        assert_eq!(
            decode_flow_cookie(&key(), &format!("{forged_body}.{mac}"), Utc::now()),
            Err(FlowError::Tampered)
        );
        assert_eq!(
            decode_flow_cookie(
                &derive_domain_key(b"other-secret", FLOW_KEY_DOMAIN),
                &value,
                Utc::now()
            ),
            Err(FlowError::Tampered)
        );
        assert_eq!(
            decode_flow_cookie(&key(), &value, Utc::now() + chrono::Duration::seconds(600)),
            Err(FlowError::Expired)
        );
    }

    #[test]
    fn flow_and_device_domains_diverge() {
        let flow = derive_flow_key(b"secret", None);
        let device = derive_device_key(b"secret", None);
        assert_ne!(flow, device, "the two state kinds use distinct keys");
        assert_ne!(flow, derive_flow_key(b"other", None));
        assert_ne!(
            derive_flow_key(b"", None),
            derive_flow_key(b"", None),
            "an empty secret uses an ephemeral per-process key"
        );
        assert_eq!(
            derive_flow_key(b"secret", Some("dedicated-key")),
            derive_flow_key(b"other-secret", Some("dedicated-key")),
            "the dedicated flow key wins over the secret"
        );
    }

    #[test]
    fn device_state_binds_the_code_and_expires() {
        let key = derive_device_key(b"secret", None);
        let sealed =
            seal_device_state(&key, "gh-device-code", 900, Utc::now()).expect("seal device");
        let state = open_device_state(&key, &sealed, "gh-device-code", Utc::now()).expect("open");
        assert_eq!(
            state.digest,
            URL_SAFE_NO_PAD.encode(Sha256::digest("gh-device-code"))
        );
        assert_eq!(
            open_device_state(&key, &sealed, "other-device-code", Utc::now()),
            Err(FlowError::DeviceMismatch)
        );
        assert_eq!(
            open_device_state(
                &key,
                &sealed,
                "gh-device-code",
                Utc::now() + chrono::Duration::seconds(900)
            ),
            Err(FlowError::Expired)
        );
        assert_eq!(
            open_device_state(
                &derive_device_key(b"other", None),
                &sealed,
                "gh-device-code",
                Utc::now()
            ),
            Err(FlowError::Tampered)
        );
    }

    #[test]
    fn cross_kind_seals_are_rejected() {
        let secret = b"secret";
        let sealed_flow = encode_flow_cookie(
            &derive_flow_key(secret, None),
            &FlowState::new("/", Utc::now()).expect("flow"),
        )
        .expect("encode");
        assert_eq!(
            open_device_state(
                &derive_flow_key(secret, None),
                &sealed_flow,
                "device",
                Utc::now()
            ),
            Err(FlowError::Malformed),
            "a browser-flow value is not a well-formed device seal"
        );
    }

    #[test]
    fn pkce_challenge_is_s256_of_the_verifier() {
        let state = FlowState::new("/", Utc::now()).expect("flow state");
        assert_eq!(
            state.pkce_challenge(),
            URL_SAFE_NO_PAD.encode(Sha256::digest(state.verifier.as_bytes()))
        );
        assert!(!state.nonce.is_empty() && !state.state.is_empty());
    }
}
