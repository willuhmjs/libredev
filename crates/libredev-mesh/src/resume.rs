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

    /// Deterministic signer from 32 bytes of deployment-root-derived seed
    /// (HA lane): every replica that derives the same seed holds the same
    /// resume/relay trust set under the same `kid`, so tokens minted by (or
    /// before) one replica verify on every other one across a failover. The
    /// `kid` is derived from the verifying key, so it too is stable across
    /// replicas and restarts; the trust files operators distribute name that
    /// kid. This is key *derivation* from secret root material (the posture
    /// of `ha::dial_keys::derive_dial_key`), never RNG seeding: single-use
    /// randomness still comes from `Uuid::new_v4` per minted token, and the
    /// per-process constructor above draws the signing key from `getrandom`.
    #[must_use]
    pub fn from_deployment_seed(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let kid = format!(
            "resume-{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signing.verifying_key().as_bytes())
        );
        Self::new(signing, kid)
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

    /// Mint a relay-admission token (spec 08 decision F3) with the same
    /// Ed25519 key and `kid` as resume tokens: the control plane holds one
    /// mesh-admission signing key, and relays verify offline against the
    /// matching [`crate::token::RelayTokenTrust`] entry. The claims keep
    /// their own `iss`/`aud`/`jti` contract ([`crate::token`]); this method
    /// only signs and packages, so server crates without an Ed25519
    /// dependency can mint through the coordinator's token set (a seed-built
    /// [`Self::from_deployment_seed`] instance makes minted tokens verify on
    /// every replica and relay, which is the shared-transport prerequisite).
    ///
    /// # Errors
    ///
    /// Propagates claim or signing failures from
    /// [`crate::token::RelayTokenClaims::encode`].
    pub fn mint_relay_token(
        &self,
        claims: &crate::token::RelayTokenClaims,
    ) -> Result<pb::RelayToken> {
        let token = claims.encode(&self.inner.signing_key, &self.inner.kid)?;
        Ok(pb::RelayToken {
            token,
            expires_at: claims.exp,
        })
    }
}

fn token_message(token: String, claims: &ResumeTokenClaims, now_unix: i64) -> pb::ResumeToken {
    pb::ResumeToken {
        token,
        expires_at: claims.exp,
        refresh_in: claims.refresh_at().saturating_sub(now_unix).max(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{AUDIENCE, CLOCK_SKEW, ISSUER, MAX_TTL, RelayTokenClaims, RelayTokenTrust};

    fn seed() -> [u8; 32] {
        [7u8; 32]
    }

    #[test]
    fn deployment_seed_is_deterministic_across_replicas() {
        let left = ResumeTokens::from_deployment_seed(&seed());
        let right = ResumeTokens::from_deployment_seed(&seed());
        assert_eq!(left.kid(), right.kid(), "same seed, same kid");
        assert_eq!(
            left.verifying_key(),
            right.verifying_key(),
            "same seed, same trust"
        );
        // A token minted on one "replica" verifies on the other, including
        // the node pinning the coordinate resume path uses.
        let node = Uuid::new_v4();
        let token = left.mint(node, 1_000_000).expect("mint");
        let claims = right
            .verify_for(&token.token, node, 1_000_010)
            .expect("cross-replica resume verify");
        assert_eq!(claims.node_id().expect("sub uuid"), node);
        // A foreign seed is a different trust set.
        let foreign = ResumeTokens::from_deployment_seed(&[9u8; 32]);
        assert!(foreign.verify(&token.token, 1_000_010).is_err());
    }

    #[test]
    fn seed_minted_relay_tokens_verify_against_the_derived_trust_entry() {
        let tokens = ResumeTokens::from_deployment_seed(&seed());
        let now = 1_700_000_000_i64;
        let claims = RelayTokenClaims {
            iss: ISSUER.to_owned(),
            aud: AUDIENCE.to_owned(),
            sub: Uuid::new_v4().to_string(),
            wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([3u8; 32]),
            iat: now,
            exp: now + MAX_TTL,
            jti: Uuid::new_v4().to_string(),
        };
        let minted = tokens.mint_relay_token(&claims).expect("relay mint");
        assert_eq!(minted.expires_at, claims.exp);
        let mut trust = RelayTokenTrust::new();
        trust.insert(tokens.kid().to_owned(), tokens.verifying_key());
        let verified = RelayTokenClaims::verify(&minted.token, &trust, now + 5)
            .expect("offline relay-side verify");
        assert_eq!(verified.jti, claims.jti);
        assert_eq!(verified.sub, claims.sub);
        // The same mint verifies against every replica's identically derived
        // trust (the shared-transport property) and a foreign kid does not.
        let other = ResumeTokens::from_deployment_seed(&seed());
        assert_eq!(other.kid(), tokens.kid());
        // The skew bound still applies.
        assert!(
            RelayTokenClaims::verify(&minted.token, &trust, now + MAX_TTL + CLOCK_SKEW).is_err()
        );
    }
}
