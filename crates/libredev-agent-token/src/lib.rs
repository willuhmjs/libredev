//! Workspace agent credentials and their peppered storage hashes.
//!
//! Plaintext tokens use the canonical `ldv_ag_<id12>_<secret43>` form. Storage
//! hashes are fixed-width byte strings for `workspace_agents.auth_token_hash`.

use std::{fmt, str::FromStr};

use libredev_crypto::token::{Token, TokenType, hash_secret, verify_secret};

pub use libredev_crypto::token::Error as TokenError;

/// Token type segment for agent tokens.
pub const TOKEN_TYPE: &str = "ag";
/// Full token prefix, including the trailing underscore.
pub const TOKEN_PREFIX: &str = "ldv_ag_";

/// Fixed-width storage hash suitable for a bytea column.
pub type TokenHash = [u8; 32];

/// A plaintext workspace agent token.
pub struct AgentToken(Token);

impl AgentToken {
    /// Mint a fresh agent token using operating-system entropy.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::Random`] if operating-system entropy fails.
    pub fn generate() -> Result<Self, TokenError> {
        Ok(Self(Token::mint(TokenType::Agent)?))
    }

    /// Parse the exact canonical agent-token representation.
    ///
    /// Valid tokens for every other type are rejected along with malformed,
    /// legacy, padded, and noncanonical encodings.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::InvalidFormat`] or [`TokenError::UnknownType`] for
    /// invalid input, including a valid token whose type is not `ag`.
    pub fn parse(raw: &str) -> Result<Self, TokenError> {
        let token = Token::parse(raw)?;
        if token.kind() != TokenType::Agent {
            return Err(TokenError::InvalidFormat);
        }
        Ok(Self(token))
    }

    /// Return the public 12-character lookup ID.
    #[must_use]
    pub fn id(&self) -> &str {
        self.0.id()
    }

    /// Return the explicit canonical plaintext representation.
    #[must_use]
    pub fn as_str(&self) -> String {
        self.0.to_string()
    }

    /// Derive the peppered storage hash using the caller-supplied root key.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::KeyOperation`] if the shared key operation fails.
    pub fn hash(&self, root_key: &[u8; 32]) -> Result<TokenHash, TokenError> {
        hash_secret(root_key, self.0.secret())
    }

    /// Verify a canonical agent token against a stored hash.
    ///
    /// The root key is required for every verification. Comparison of the
    /// fixed-width hashes is constant-time.
    ///
    /// # Errors
    ///
    /// Returns a parse error for a noncanonical or non-agent candidate,
    /// [`TokenError::InvalidHashLength`] unless `stored_hash` is exactly 32
    /// bytes, or [`TokenError::KeyOperation`] if the shared key operation fails.
    pub fn verify(
        root_key: &[u8; 32],
        candidate: &str,
        stored_hash: &[u8],
    ) -> Result<bool, TokenError> {
        let candidate = Self::parse(candidate)?;
        verify_secret(root_key, candidate.0.secret(), stored_hash)
    }
}

impl fmt::Display for AgentToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.as_str())
    }
}

impl fmt::Debug for AgentToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentToken")
            .field("id", &self.id())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl FromStr for AgentToken {
    type Err = TokenError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl PartialEq for AgentToken {
    fn eq(&self, other: &Self) -> bool {
        self.0.validate(&other.0)
    }
}

impl Eq for AgentToken {}

#[cfg(test)]
mod tests {
    use super::{AgentToken, TOKEN_PREFIX, TokenError, TokenHash};

    const ID: &str = "Ab3dEf7hIjK9";
    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const ENCODED: &str = "ldv_ag_Ab3dEf7hIjK9_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const WRONG_SECRET_ENCODED: &str =
        "ldv_ag_Ab3dEf7hIjK9_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh4";
    const EXPECTED_HASH: TokenHash = [
        0x51, 0x2d, 0x35, 0x04, 0x72, 0xbc, 0x4e, 0x84, 0xff, 0x8c, 0xd1, 0xa3, 0x71, 0xa1, 0x53,
        0xc8, 0xfc, 0xf3, 0xdf, 0xb6, 0x6a, 0xf7, 0x71, 0x6d, 0x64, 0xbc, 0x9f, 0x52, 0x9c, 0xaf,
        0xce, 0x7c,
    ];

    fn root_key() -> [u8; 32] {
        core::array::from_fn(|index| u8::try_from(index).expect("small vector index"))
    }

    fn vector_token() -> AgentToken {
        AgentToken::parse(ENCODED).expect("canonical agent token")
    }

    #[test]
    fn canonical_vector_and_minted_form_are_stable() {
        let token = vector_token();
        assert_eq!(token.id(), ID);
        assert_eq!(token.as_str(), ENCODED);
        assert_eq!(token.to_string(), ENCODED);
        assert_eq!(ENCODED.parse::<AgentToken>().expect("parsed token"), token);

        let minted = AgentToken::generate().expect("mint agent token");
        let encoded = minted.as_str();
        let rest = encoded
            .strip_prefix(TOKEN_PREFIX)
            .expect("agent token prefix");
        let (id, secret) = rest.split_once('_').expect("ID and secret fields");
        assert_eq!(encoded.len(), 63);
        assert_eq!(id.len(), 12);
        assert!(id.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        assert_eq!(secret.len(), 43);
        assert!(
            secret
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
        assert_eq!(
            AgentToken::parse(&encoded)
                .expect("parse minted token")
                .as_str(),
            encoded
        );
    }

    #[test]
    fn parser_rejects_legacy_and_noncanonical_forms() {
        let noncanonical_secret = format!("{}9", &SECRET[..42]);
        let cases = [
            "ldv_ag_abcdefghijkl_abcdefghijklmnopqrstuvwxyz012345".to_owned(),
            ENCODED.replacen("ldv_ag_", "ldv_ag", 1),
            format!("{ENCODED}="),
            format!("{}=", &ENCODED[..ENCODED.len() - 1]),
            ENCODED.replacen(SECRET, &noncanonical_secret, 1),
            ENCODED.replacen(SECRET, &format!("+{}", &SECRET[1..]), 1),
            ENCODED.replacen(ID, "Ab3dEf7hIjK", 1),
            ENCODED.replacen(ID, "Ab3dEf7hIjK90", 1),
            ENCODED.replacen(ID, "Ab3dEf7hIj!9", 1),
            ENCODED.replacen(SECRET, &SECRET[..42], 1),
            format!("{ENCODED}9"),
            format!("{ENCODED}\n"),
            format!("{ENCODED}_extra"),
            ENCODED.replacen("ldv_ag_", "ldv_ag_extra_", 1),
        ];

        for candidate in cases {
            assert!(
                AgentToken::parse(&candidate).is_err(),
                "accepted noncanonical token {candidate:?}"
            );
        }
    }

    #[test]
    fn parser_rejects_every_non_agent_type() {
        for token_type in ["at", "pat", "ot", "pr", "dl", "xyz"] {
            let candidate = ENCODED.replacen("ldv_ag_", &format!("ldv_{token_type}_"), 1);
            assert!(
                AgentToken::parse(&candidate).is_err(),
                "accepted token type {token_type}"
            );
        }
    }

    #[test]
    fn storage_hash_matches_independent_vector() {
        let actual = vector_token()
            .hash(&root_key())
            .expect("derive storage hash");

        assert_eq!(actual, EXPECTED_HASH);
    }

    #[test]
    fn verification_uses_the_root_key_and_raw_secret() {
        let root = root_key();
        let stored = vector_token().hash(&root).expect("derive storage hash");
        assert!(AgentToken::verify(&root, ENCODED, &stored).expect("verify canonical token"));

        let mut wrong_root = root;
        wrong_root[0] ^= 1;
        assert!(!AgentToken::verify(&wrong_root, ENCODED, &stored).expect("verify wrong root key"));
        assert!(
            !AgentToken::verify(&root, WRONG_SECRET_ENCODED, &stored).expect("verify wrong secret")
        );
    }

    #[test]
    fn verification_rejects_malformed_stored_hash_lengths() {
        let root = root_key();
        for stored in [&[0_u8; 0][..], &[0_u8; 31][..], &[0_u8; 33][..]] {
            assert!(matches!(
                AgentToken::verify(&root, ENCODED, stored),
                Err(TokenError::InvalidHashLength)
            ));
        }
    }

    #[test]
    fn debug_representation_redacts_secret_material() {
        let token = vector_token();
        let debug = format!("{token:?}");
        let raw_secret = (0_u8..32).collect::<Vec<_>>();

        assert!(!debug.contains(SECRET));
        assert!(!debug.contains(ENCODED));
        assert!(!debug.contains(&format!("{raw_secret:?}")));
        assert!(debug.contains(ID));
        assert!(debug.contains("[REDACTED]"));
    }
}
