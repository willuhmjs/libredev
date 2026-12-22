//! Strict `ldv_` token minting, parsing, validation, and peppered storage hashes.

use std::{fmt, str::FromStr};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::rng;

const ID_LEN: usize = 12;
const SECRET_LEN: usize = 32;
const ENCODED_SECRET_LEN: usize = 43;
const TOKEN_HASH_INFO: &[u8] = b"libre/token-hash/v1";

type HmacSha256 = Hmac<Sha256>;

/// Token failures that do not include credential material.
#[derive(Debug, Error)]
pub enum Error {
    /// Operating-system entropy failed during minting.
    #[error(transparent)]
    Random(#[from] rng::Error),
    /// The token does not exactly match the canonical grammar.
    #[error("invalid token format")]
    InvalidFormat,
    /// The token type is not in the naming registry.
    #[error("unknown token type")]
    UnknownType,
    /// A stored token hash was not 32 bytes.
    #[error("invalid token hash length")]
    InvalidHashLength,
    /// A key derivation or MAC operation failed.
    #[error("token key operation failed")]
    KeyOperation,
}

/// Registered fixed-width token types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenType {
    /// API or interactive session key.
    ApiSession,
    /// Personal access token.
    Personal,
    /// One-time key.
    OneTime,
    /// Workspace agent token.
    Agent,
    /// Provisioner key.
    Provisioner,
    /// Agent or binary download token.
    Download,
}

impl TokenType {
    /// Return the canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiSession => "at",
            Self::Personal => "pat",
            Self::OneTime => "ot",
            Self::Agent => "ag",
            Self::Provisioner => "pr",
            Self::Download => "dl",
        }
    }
}

impl fmt::Display for TokenType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for TokenType {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "at" => Ok(Self::ApiSession),
            "pat" => Ok(Self::Personal),
            "ot" => Ok(Self::OneTime),
            "ag" => Ok(Self::Agent),
            "pr" => Ok(Self::Provisioner),
            "dl" => Ok(Self::Download),
            _ => Err(Error::UnknownType),
        }
    }
}

/// A parsed or newly minted token.
///
/// The debug representation includes only the public type and lookup ID.
pub struct Token {
    kind: TokenType,
    id: String,
    secret: [u8; SECRET_LEN],
}

impl Token {
    /// Mint a token with a 12-character base62 ID and 32 random secret bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] if operating-system entropy fails.
    pub fn mint(kind: TokenType) -> Result<Self, Error> {
        Ok(Self {
            kind,
            id: rng::base62(ID_LEN)?,
            secret: rng::random()?,
        })
    }

    /// Parse the exact `ldv_<type>_<id12>_<secret43>` representation (43 base64url
    /// characters carrying 32 secret bytes).
    ///
    /// Padding, non-canonical base64url, unknown types, invalid base62 IDs,
    /// wrong field lengths, trailing data, and non-ASCII input are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidFormat`] or [`Error::UnknownType`] for invalid input.
    pub fn parse(value: &str) -> Result<Self, Error> {
        if !value.is_ascii() {
            return Err(Error::InvalidFormat);
        }

        let rest = value.strip_prefix("ldv_").ok_or(Error::InvalidFormat)?;
        let (kind, rest) = rest.split_once('_').ok_or(Error::InvalidFormat)?;
        let kind = TokenType::from_str(kind)?;

        if rest.len() != ID_LEN + 1 + ENCODED_SECRET_LEN
            || rest.as_bytes()[ID_LEN] != b'_'
            || !rest.as_bytes()[..ID_LEN]
                .iter()
                .all(u8::is_ascii_alphanumeric)
        {
            return Err(Error::InvalidFormat);
        }

        let id = &rest[..ID_LEN];
        let encoded_secret = &rest[ID_LEN + 1..];
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded_secret)
            .map_err(|_| Error::InvalidFormat)?;
        let secret: [u8; SECRET_LEN] = decoded.try_into().map_err(|_| Error::InvalidFormat)?;

        if URL_SAFE_NO_PAD.encode(secret) != encoded_secret {
            return Err(Error::InvalidFormat);
        }

        Ok(Self {
            kind,
            id: id.to_owned(),
            secret,
        })
    }

    /// Return the token type.
    #[must_use]
    pub const fn kind(&self) -> TokenType {
        self.kind
    }

    /// Return the public 12-character lookup ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Return the raw 32-byte secret for storage-hash derivation.
    #[must_use]
    pub const fn secret(&self) -> &[u8; SECRET_LEN] {
        &self.secret
    }

    /// Validate another token's type, lookup ID, and secret.
    ///
    /// Secret comparison is constant-time. Type and ID are public routing data.
    #[must_use]
    pub fn validate(&self, presented: &Self) -> bool {
        self.kind == presented.kind
            && self.id == presented.id
            && bool::from(self.secret.ct_eq(&presented.secret))
    }

    /// Parse and validate a presented token string.
    ///
    /// # Errors
    ///
    /// Returns a parse error when the presented string is not canonical.
    pub fn validate_str(&self, presented: &str) -> Result<bool, Error> {
        Ok(self.validate(&Self::parse(presented)?))
    }
}

impl fmt::Display for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ldv_{}_{}_{}",
            self.kind,
            self.id,
            URL_SAFE_NO_PAD.encode(self.secret)
        )
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Token")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl FromStr for Token {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// Derive the peppered HMAC-SHA256 storage hash for a raw token secret.
///
/// The storage subkey is `HKDF-SHA256(root_key, "libre/token-hash/v1")`.
///
/// # Errors
///
/// Returns [`Error::KeyOperation`] if key derivation or MAC initialization fails.
pub fn hash_secret(root_key: &[u8; 32], secret: &[u8; SECRET_LEN]) -> Result<[u8; 32], Error> {
    let hkdf = Hkdf::<Sha256>::new(None, root_key);
    let mut storage_key = [0_u8; 32];
    hkdf.expand(TOKEN_HASH_INFO, &mut storage_key)
        .map_err(|_| Error::KeyOperation)?;

    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(&storage_key).map_err(|_| Error::KeyOperation)?;
    mac.update(secret);
    let output = mac.finalize().into_bytes();
    output
        .as_slice()
        .try_into()
        .map_err(|_| Error::KeyOperation)
}

/// Verify a raw token secret against a stored peppered hash.
///
/// # Errors
///
/// Returns [`Error::InvalidHashLength`] for a malformed stored hash, or
/// [`Error::KeyOperation`] if key derivation or MAC initialization fails.
pub fn verify_secret(
    root_key: &[u8; 32],
    secret: &[u8; SECRET_LEN],
    expected: &[u8],
) -> Result<bool, Error> {
    let expected: &[u8; 32] = expected.try_into().map_err(|_| Error::InvalidHashLength)?;
    let actual = hash_secret(root_key, secret)?;
    Ok(bool::from(actual.ct_eq(expected)))
}

#[cfg(test)]
mod tests {
    use super::{Error, Token, TokenType, hash_secret, verify_secret};

    const ID: &str = "Ab3dEf7hIjK9";
    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const ENCODED: &str = "ldv_pat_Ab3dEf7hIjK9_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    fn encoded_with_secret(secret: &str) -> String {
        format!("ldv_pat_{ID}_{secret}")
    }

    #[test]
    fn canonical_vector_roundtrips_exactly() {
        let token = Token::parse(ENCODED).expect("canonical token");

        assert_eq!(token.kind(), TokenType::Personal);
        assert_eq!(token.id(), ID);
        assert_eq!(
            token.secret(),
            &[
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ]
        );
        assert_eq!(token.to_string(), ENCODED);
    }

    #[test]
    fn debug_representation_redacts_the_secret() {
        let token = Token::parse(ENCODED).expect("canonical token");

        assert!(!format!("{token:?}").contains(SECRET));
    }

    #[test]
    fn parser_rejects_every_noncanonical_mutation() {
        let mut cases = vec![
            ENCODED.replacen("ldv_", "ldv", 1),
            ENCODED.replacen("ldv_pat", "ldv_xyz", 1),
            encoded_with_secret(&SECRET[..42]),
            format!("{ENCODED}="),
            format!("{ENCODED}\n"),
            ENCODED.replacen(ID, "Ab3dEf7hIjK", 1),
            ENCODED.replacen(ID, "Ab3dEf7hIjK90", 1),
            ENCODED.replacen(ID, "Ab3dEf7hIj!9", 1),
            encoded_with_secret(&format!("+{}", &SECRET[1..])),
            encoded_with_secret(&format!("{}9", &SECRET[..42])),
        ];
        cases.push(ENCODED.replace("ldv_pat_", "ldv_pat_extra_"));

        for candidate in cases {
            assert!(
                Token::parse(&candidate).is_err(),
                "accepted noncanonical token {candidate:?}"
            );
        }
    }

    #[test]
    fn base64url_underscores_remain_inside_the_secret_field() {
        let encoded = encoded_with_secret("__________________________________________8");
        let token = Token::parse(&encoded).expect("base64url underscores are valid");

        assert_eq!(token.secret(), &[0xff; 32]);
        assert_eq!(token.to_string(), encoded);
    }

    #[test]
    fn validation_rejects_wrong_secret_and_wrong_lookup_id() {
        let expected = Token::parse(ENCODED).expect("canonical token");
        let wrong_secret = encoded_with_secret("__________________________________________8");
        let wrong_id = ENCODED.replacen(ID, "Zb3dEf7hIjK9", 1);

        assert!(
            !expected
                .validate_str(&wrong_secret)
                .expect("canonical token")
        );
        assert!(!expected.validate_str(&wrong_id).expect("canonical token"));
        assert!(expected.validate_str(ENCODED).expect("canonical token"));
    }

    #[test]
    fn minted_tokens_have_the_canonical_shape_and_fresh_secrets() {
        let first = Token::mint(TokenType::ApiSession).expect("mint first token");
        let second = Token::mint(TokenType::ApiSession).expect("mint second token");
        let reparsed = Token::parse(&first.to_string()).expect("parse minted token");

        assert_eq!(first.kind(), TokenType::ApiSession);
        assert_eq!(first.id().len(), 12);
        assert_eq!(first.to_string().len(), 63);
        assert!(first.validate(&reparsed));
        assert_ne!(first.secret(), second.secret());
    }

    #[test]
    fn storage_hash_matches_independent_vector_and_rejects_wrong_secrets() {
        let root = core::array::from_fn(|index| u8::try_from(index).expect("small vector index"));
        let secret =
            core::array::from_fn(|index| u8::try_from(index + 32).expect("small vector index"));
        let expected =
            hex::decode("d9c5abd3f7c93ea40bf2162954f118c1dc39078f33c3564a147baa6812a381e2")
                .expect("valid vector");
        let actual = hash_secret(&root, &secret).expect("derive storage hash");

        assert_eq!(actual.as_slice(), expected);
        assert!(verify_secret(&root, &secret, &expected).expect("verify storage hash"));

        let mut wrong_secret = secret;
        wrong_secret[0] ^= 1;
        assert!(!verify_secret(&root, &wrong_secret, &expected).expect("verify wrong secret"));

        let mut wrong_root = root;
        wrong_root[0] ^= 1;
        assert!(!verify_secret(&wrong_root, &secret, &expected).expect("verify wrong root"));
        assert!(matches!(
            verify_secret(&root, &secret, &[0; 31]),
            Err(Error::InvalidHashLength)
        ));
    }
}
