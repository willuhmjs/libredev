//! Ed25519 resume tokens for coordination streams.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::proto::libredev::mesh::v1 as pb;

pub const RESUME_TTL_SECS: i64 = 24 * 60 * 60;
pub const RESUME_REFRESH_SECS: i64 = RESUME_TTL_SECS / 2;
pub const RESUME_ISSUER: &str = "libremesh";
pub const RESUME_AUDIENCE: &str = "libremesh-coordinate";

pub type ResumeTokenTrust = HashMap<String, VerifyingKey>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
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

fn unb64(value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|e| Error::Resume(format!("base64: {e}")))
}

impl ResumeTokenClaims {
    pub fn encode(&self, signing_key: &SigningKey, kid: &str) -> Result<String> {
        if kid.is_empty() {
            return Err(Error::Resume("missing kid".into()));
        }
        self.check_claims()?;
        let header = JwtHeader {
            alg: "EdDSA".into(),
            typ: "JWT".into(),
            kid: kid.into(),
        };
        let header =
            serde_json::to_vec(&header).map_err(|e| Error::Resume(format!("header json: {e}")))?;
        let payload =
            serde_json::to_vec(self).map_err(|e| Error::Resume(format!("claims json: {e}")))?;
        let input = format!("{}.{}", b64(&header), b64(&payload));
        let signature = signing_key.sign(input.as_bytes());
        Ok(format!("{input}.{}", b64(&signature.to_bytes())))
    }

    pub fn verify(token: &str, trust: &ResumeTokenTrust, now_unix: i64) -> Result<Self> {
        let mut parts = token.split('.');
        let (Some(encoded_header), Some(encoded_payload), Some(encoded_signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::Resume("malformed jwt".into()));
        };
        if encoded_header.is_empty() || encoded_payload.is_empty() || encoded_signature.is_empty() {
            return Err(Error::Resume("malformed jwt".into()));
        }
        let header: JwtHeader = serde_json::from_slice(&unb64(encoded_header)?)
            .map_err(|e| Error::Resume(format!("header: {e}")))?;
        if header.alg != "EdDSA" {
            return Err(Error::Resume("alg must be EdDSA".into()));
        }
        if header.typ != "JWT" {
            return Err(Error::Resume("typ must be JWT".into()));
        }
        if header.kid.is_empty() {
            return Err(Error::Resume("missing kid".into()));
        }
        let key = trust
            .get(&header.kid)
            .ok_or_else(|| Error::Resume("unknown kid".into()))?;
        let signature = Signature::from_slice(&unb64(encoded_signature)?)
            .map_err(|e| Error::Resume(format!("signature: {e}")))?;
        let input = format!("{encoded_header}.{encoded_payload}");
        key.verify_strict(input.as_bytes(), &signature)
            .map_err(|_| Error::Resume("signature mismatch".into()))?;
        let claims: Self = serde_json::from_slice(&unb64(encoded_payload)?)
            .map_err(|e| Error::Resume(format!("claims: {e}")))?;
        claims.check(now_unix)?;
        Ok(claims)
    }

    fn check_claims(&self) -> Result<()> {
        if self.iss != RESUME_ISSUER {
            return Err(Error::Resume(format!("bad iss {}", self.iss)));
        }
        if self.aud != RESUME_AUDIENCE {
            return Err(Error::Resume(format!("bad aud {}", self.aud)));
        }
        Uuid::parse_str(&self.sub).map_err(|_| Error::Resume("sub is not a uuid".into()))?;
        if self.jti.is_empty() {
            return Err(Error::Resume("missing jti".into()));
        }
        let ttl = i128::from(self.exp) - i128::from(self.iat);
        if !(1..=i128::from(RESUME_TTL_SECS)).contains(&ttl) {
            return Err(Error::Resume(format!(
                "exp - iat must be in 1..={RESUME_TTL_SECS}s"
            )));
        }
        Ok(())
    }

    fn check(&self, now_unix: i64) -> Result<()> {
        self.check_claims()?;
        if now_unix < self.iat {
            return Err(Error::Resume("token not yet valid".into()));
        }
        if now_unix >= self.exp {
            return Err(Error::Resume("token expired".into()));
        }
        Ok(())
    }

    pub fn node_id(&self) -> Result<Uuid> {
        Uuid::parse_str(&self.sub).map_err(|_| Error::Resume("sub is not a uuid".into()))
    }

    #[must_use]
    pub fn refresh_at(&self) -> i64 {
        self.iat
            .saturating_add((self.exp.saturating_sub(self.iat)) / 2)
    }

    #[must_use]
    pub fn needs_refresh(&self, now_unix: i64) -> bool {
        now_unix >= self.refresh_at()
    }
}

#[derive(Clone)]
pub struct ResumeTokens {
    inner: Arc<ResumeInner>,
}

struct ResumeInner {
    signing_key: SigningKey,
    kid: String,
    trust: ResumeTokenTrust,
}

impl ResumeTokens {
    #[must_use]
    pub fn new(signing_key: SigningKey, kid: impl Into<String>) -> Self {
        let kid = kid.into();
        let mut trust = ResumeTokenTrust::new();
        trust.insert(kid.clone(), signing_key.verifying_key());
        Self {
            inner: Arc::new(ResumeInner {
                signing_key,
                kid,
                trust,
            }),
        }
    }

    /// Construct a signer with additional verification keys for rotation.
    #[must_use]
    pub fn with_trust(
        signing_key: SigningKey,
        kid: impl Into<String>,
        mut trust: ResumeTokenTrust,
    ) -> Self {
        let kid = kid.into();
        trust.insert(kid.clone(), signing_key.verifying_key());
        Self {
            inner: Arc::new(ResumeInner {
                signing_key,
                kid,
                trust,
            }),
        }
    }

    pub fn generate() -> Result<Self> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| Error::Resume(e.to_string()))?;
        Ok(Self::new(
            SigningKey::from_bytes(&secret),
            format!("resume-{}", Uuid::new_v4()),
        ))
    }

    #[must_use]
    pub fn kid(&self) -> &str {
        &self.inner.kid
    }

    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.signing_key.verifying_key()
    }

    pub fn mint(&self, node_id: Uuid, now_unix: i64) -> Result<pb::ResumeToken> {
        self.mint_with_ttl(node_id, now_unix, RESUME_TTL_SECS)
    }

    pub fn mint_with_ttl(
        &self,
        node_id: Uuid,
        now_unix: i64,
        ttl_secs: i64,
    ) -> Result<pb::ResumeToken> {
        let claims = ResumeTokenClaims {
            iss: RESUME_ISSUER.into(),
            aud: RESUME_AUDIENCE.into(),
            sub: node_id.to_string(),
            iat: now_unix,
            exp: now_unix.saturating_add(ttl_secs),
            jti: Uuid::new_v4().to_string(),
        };
        let token = claims.encode(&self.inner.signing_key, &self.inner.kid)?;
        Ok(token_message(token, &claims, now_unix))
    }

    pub fn verify(&self, token: &str, now_unix: i64) -> Result<ResumeTokenClaims> {
        ResumeTokenClaims::verify(token, &self.inner.trust, now_unix)
    }

    pub fn verify_for(
        &self,
        token: &str,
        node_id: Uuid,
        now_unix: i64,
    ) -> Result<ResumeTokenClaims> {
        let claims = self.verify(token, now_unix)?;
        if claims.node_id()? != node_id {
            return Err(Error::Resume(
                "resume subject does not match node_id".into(),
            ));
        }
        Ok(claims)
    }

    /// Return a refreshed token at half-life, or metadata for the current token before then.
    pub fn refresh(&self, token: &str, node_id: Uuid, now_unix: i64) -> Result<pb::ResumeToken> {
        let claims = self.verify_for(token, node_id, now_unix)?;
        if claims.needs_refresh(now_unix) {
            self.mint(node_id, now_unix)
        } else {
            Ok(token_message(token.to_string(), &claims, now_unix))
        }
    }
}

fn token_message(token: String, claims: &ResumeTokenClaims, now_unix: i64) -> pb::ResumeToken {
    pb::ResumeToken {
        token,
        expires_at: claims.exp,
        refresh_in: claims.refresh_at().saturating_sub(now_unix).max(0),
    }
}
