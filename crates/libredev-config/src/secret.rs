//! Deployment root key type (spec 35 section 2).
//!
//! The root key is 32 random bytes supplied only through `--secret-key-file`
//! or `LIBREDEV_SECRET_KEY` (plus the `_FILE` env form). It is never stored in
//! the database, never rendered into TOML, never printed by `Debug` or
//! `Display` (it has no `Display`), and its bytes are zeroized on drop.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use thiserror::Error;
use zeroize::Zeroizing;

/// Required decoded length of the deployment root key, in bytes.
pub const SECRET_KEY_LEN: usize = 32;

/// Why a value is not a usable root key. Messages report shapes and lengths,
/// never key material.
#[derive(Debug, Error)]
pub enum SecretKeyError {
    /// The text is neither 64 hex digits nor canonical 43-character
    /// base64url.
    #[error("secret key must be 64 hex digits or 43 base64url characters")]
    InvalidShape,
    /// The text decoded, but to the wrong number of bytes.
    #[error("secret key decodes to {got} bytes, expected {SECRET_KEY_LEN}")]
    InvalidLength {
        /// Decoded length actually observed.
        got: usize,
    },
}

/// A 32-byte deployment root key. Zeroizes on drop; redacts itself in `Debug`;
/// deliberately implements no `Display` and no `Serialize`/`Deserialize`.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; SECRET_KEY_LEN]>);

impl SecretKey {
    /// Parse hex (64 digits, either case) or canonical base64url (43
    /// characters, no padding). Surrounding whitespace is trimmed for file
    /// content tolerance.
    ///
    /// # Errors
    ///
    /// Returns [`SecretKeyError`] when the value is not one of the two
    /// encodings at exactly 32 decoded bytes.
    pub fn parse(raw: &str) -> Result<Self, SecretKeyError> {
        let trimmed = raw.trim();
        if trimmed.len() == SECRET_KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded = hex::decode(trimmed).map_err(|_| SecretKeyError::InvalidShape)?;
            return Self::from_vec(decoded);
        }
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed) {
            if URL_SAFE_NO_PAD.encode(&decoded) != trimmed {
                return Err(SecretKeyError::InvalidShape);
            }
            return Self::from_vec(decoded);
        }
        Err(SecretKeyError::InvalidShape)
    }

    fn from_vec(decoded: Vec<u8>) -> Result<Self, SecretKeyError> {
        let fixed: [u8; SECRET_KEY_LEN] = decoded
            .try_into()
            .map_err(|v: Vec<u8>| SecretKeyError::InvalidLength { got: v.len() })?;
        Ok(Self(Zeroizing::new(fixed)))
    }

    /// The raw key bytes for subkey derivation. Call sites must not log,
    /// display, or persist the result.
    #[must_use]
    pub fn reveal(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey(\"***\")")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.0[..] == other.0[..]
    }
}

impl Eq for SecretKey {}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const B64_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[test]
    fn accepts_hex_and_base64url_and_agrees_on_bytes() {
        let hex_key = SecretKey::parse(HEX_KEY).expect("hex");
        let b64_key = SecretKey::parse(B64_KEY).expect("base64url");
        assert_eq!(hex_key, b64_key);
        assert_eq!(
            hex_key.reveal(),
            &core::array::from_fn(|index| u8::try_from(index).expect("32-byte key")),
            "decoded bytes wrong"
        );
        assert!(
            SecretKey::parse(&HEX_KEY.to_uppercase()).is_ok(),
            "uppercase hex must parse"
        );
        assert!(
            SecretKey::parse(&format!("  {B64_KEY}\n")).is_ok(),
            "surrounding whitespace"
        );
    }

    #[test]
    fn rejects_every_other_shape_without_leaking_the_value() {
        for candidate in [
            "",
            "short",
            &HEX_KEY[..62],
            &format!("{HEX_KEY}00"),
            B64_KEY.trim_end_matches('8'),
            &format!("+{}", &B64_KEY[1..]),
            &format!("{B64_KEY}A"),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaA",
        ] {
            let error = SecretKey::parse(candidate).expect_err("must reject");
            assert!(
                !error.to_string().contains(candidate.trim()) || candidate.is_empty(),
                "error text echoed the input for {candidate:?}"
            );
        }
        // 63 base64url characters decode, but to the wrong length.
        let decoded_wrong_len = SecretKey::parse(&"A".repeat(63));
        assert!(matches!(
            decoded_wrong_len,
            Err(SecretKeyError::InvalidLength { .. })
        ));
    }

    #[test]
    fn debug_redacts_and_there_is_no_display() {
        let key = SecretKey::parse(HEX_KEY).expect("key");
        assert_eq!(format!("{key:?}"), "SecretKey(\"***\")");
        for secret in [HEX_KEY, B64_KEY] {
            assert!(!format!("{key:?}").contains(secret));
        }
    }
}
