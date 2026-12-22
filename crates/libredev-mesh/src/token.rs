//! Relay-token compact JWS format and offline verification.
//!
//! Tokens use Ed25519 (`EdDSA`) and bind a node UUID to its `WireGuard` public
//! key. Verification requires a configured key id and enforces the claim and
//! time-window contract before returning the authenticated binding.

use std::collections::HashMap;

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};

/// Maximum accepted `exp - iat`, in seconds.
pub const MAX_TTL: i64 = 60;
/// Allowed clock skew at both ends of the token validity window, in seconds.
/// The maximum-age check below still rejects tokens more than [`MAX_TTL`] old.
pub const CLOCK_SKEW: i64 = 60;
pub const ISSUER: &str = "libremesh";
pub const AUDIENCE: &str = "librerelay";

/// Offline verification keys indexed by the JWS `kid` header.
pub type RelayTokenTrust = HashMap<String, VerifyingKey>;

/// Relay-token claims authenticated by the compact JWS signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub wg: String,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
}

#[derive(Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| Error::Token(format!("base64: {e}")))
}

impl RelayTokenClaims {
    /// Decode and validate the bound 32-byte `WireGuard` public key.
    pub fn wg_bytes(&self) -> Result<[u8; 32]> {
        let bytes = unb64(&self.wg)?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Token("wg must decode to 32 bytes".into()))?;
        if b64(&key) != self.wg {
            return Err(Error::Token("wg is not canonical base64url".into()));
        }
        Ok(key)
    }

    /// Mint a compact JWS with the required `EdDSA`, `JWT`, and `kid` headers.
    pub fn encode(&self, signing_key: &SigningKey, kid: &str) -> Result<String> {
        if kid.is_empty() {
            return Err(Error::Token("missing kid".into()));
        }
        self.check_claims()?;
        let header = JwtHeader {
            alg: "EdDSA".into(),
            typ: "JWT".into(),
            kid: kid.into(),
        };
        let header =
            serde_json::to_vec(&header).map_err(|e| Error::Token(format!("header json: {e}")))?;
        let payload =
            serde_json::to_vec(self).map_err(|e| Error::Token(format!("claims json: {e}")))?;
        let input = format!("{}.{}", b64(&header), b64(&payload));
        let signature = signing_key.sign(input.as_bytes());
        Ok(format!("{input}.{}", b64(&signature.to_bytes())))
    }

    /// Verify a compact JWS offline against `trust` at `now_unix`.
    ///
    /// Clock skew is accepted at both ends of the validity window, but a token
    /// more than [`MAX_TTL`] seconds old is always rejected.
    pub fn verify(token: &str, trust: &RelayTokenTrust, now_unix: i64) -> Result<Self> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::Token("malformed jwt".into()));
        };
        if h.is_empty() || p.is_empty() || sig.is_empty() {
            return Err(Error::Token("malformed jwt".into()));
        }

        let header: JwtHeader =
            serde_json::from_slice(&unb64(h)?).map_err(|e| Error::Token(format!("header: {e}")))?;
        if header.alg != "EdDSA" {
            return Err(Error::Token("alg must be EdDSA".into()));
        }
        if header.typ != "JWT" {
            return Err(Error::Token("typ must be JWT".into()));
        }
        if header.kid.is_empty() {
            return Err(Error::Token("missing kid".into()));
        }
        let key = trust
            .get(&header.kid)
            .ok_or_else(|| Error::Token("unknown kid".into()))?;
        let signature = Signature::from_slice(&unb64(sig)?)
            .map_err(|e| Error::Token(format!("signature: {e}")))?;
        let input = format!("{h}.{p}");
        key.verify_strict(input.as_bytes(), &signature)
            .map_err(|_| Error::Token("signature mismatch".into()))?;

        let claims: Self =
            serde_json::from_slice(&unb64(p)?).map_err(|e| Error::Token(format!("claims: {e}")))?;
        claims.check(now_unix)?;
        Ok(claims)
    }

    fn check_claims(&self) -> Result<()> {
        if self.iss != ISSUER {
            return Err(Error::Token(format!("bad iss {}", self.iss)));
        }
        if self.aud != AUDIENCE {
            return Err(Error::Token(format!("bad aud {}", self.aud)));
        }
        Uuid::parse_str(&self.sub).map_err(|_| Error::Token("sub is not a uuid".into()))?;
        self.wg_bytes()?;
        if self.jti.is_empty() {
            return Err(Error::Token("missing jti".into()));
        }
        let ttl = i128::from(self.exp) - i128::from(self.iat);
        if !(1..=i128::from(MAX_TTL)).contains(&ttl) {
            return Err(Error::Token(format!("exp - iat must be in 1..={MAX_TTL}s")));
        }
        Ok(())
    }

    fn check(&self, now_unix: i64) -> Result<()> {
        self.check_claims()?;
        let now = i128::from(now_unix);
        if now < i128::from(self.iat) - i128::from(CLOCK_SKEW) {
            return Err(Error::Token("token not yet valid".into()));
        }
        if now > i128::from(self.iat) + i128::from(MAX_TTL) {
            return Err(Error::Token("token expired: maximum age exceeded".into()));
        }
        if now >= i128::from(self.exp) + i128::from(CLOCK_SKEW) {
            return Err(Error::Token("token expired".into()));
        }
        Ok(())
    }
}
