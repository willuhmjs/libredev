//! Deployment root key type (spec 35 section 2).
//!
//! The root key is 32 random bytes supplied only through `--secret-key-file`
//! or `LIBREDEV_SECRET_KEY` (plus the `_FILE` env form). It is never stored in
//! the database, never rendered into TOML, never printed by `Debug` or
//! `Display` (it has no `Display`), and its bytes are zeroized on drop.

use std::{collections::BTreeSet, fmt};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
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

/// Why an explicit versioned envelope keyring is not usable. Messages name
/// versions and shapes only; key material is never included.
#[derive(Debug, Error)]
pub enum EnvelopeKeyringError {
    /// The JSON did not match the closed active/retained key schema.
    #[error("envelope keyring must be a JSON object with active and retained key entries")]
    InvalidShape,
    /// An explicit JSON ring did not identify its write key.
    #[error("envelope keyring active key is required")]
    MissingActiveKey,
    /// Version zero is not registered, and the secrets mirror columns store
    /// versions as signed 32-bit integers.
    #[error("envelope key version must be in 1..=2147483647 (got {0})")]
    InvalidVersion(u32),
    /// Two entries claimed the same version, including active plus retained.
    #[error("duplicate envelope key version {0}")]
    DuplicateVersion(u32),
    /// One of the entries did not contain a valid 32-byte root key.
    #[error(transparent)]
    InvalidKey(#[from] SecretKeyError),
}

/// One explicitly versioned 32-byte envelope root key. The key zeroizes on
/// drop and redacts itself in `Debug`; the version is safe to display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedSecretKey {
    /// External key-registry version stored beside each envelope.
    pub version: u32,
    /// Root key material. Call sites must not log [`SecretKey::reveal`].
    pub key: SecretKey,
}

impl VersionedSecretKey {
    /// Construct one entry. [`EnvelopeKeyringConfig::validate`] checks the
    /// version and its relationship to the other entries before boot.
    #[must_use]
    pub fn new(version: u32, key: SecretKey) -> Self {
        Self { version, key }
    }
}

/// Explicit active and retained envelope keys for the shared secrets/OIDC
/// keyring. The legacy [`SecretKey`] deployment root remains a separate
/// authentication root; an explicit ring never silently adds it as a retained
/// decryption key.
///
/// The default empty value selects the backward-compatible single-version v1
/// ring derived from the legacy root. A configured value must contain an
/// active key and every retained decryption key explicitly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeKeyringConfig {
    /// Key used to seal every new envelope. Required when this config is used.
    pub active: Option<VersionedSecretKey>,
    /// Additional keys retained for original-version opens and rewrap. A
    /// higher future version may be retained while a lower version stays active
    /// during a prepare-before-activate rollout.
    pub retained: Vec<VersionedSecretKey>,
}

impl EnvelopeKeyringConfig {
    /// Construct an explicit ring. Call [`Self::validate`] or load through the
    /// server config validator before using programmatically built values.
    #[must_use]
    pub fn new(active: VersionedSecretKey, retained: Vec<VersionedSecretKey>) -> Self {
        Self {
            active: Some(active),
            retained,
        }
    }

    /// Whether explicit active/retained configuration was supplied. False
    /// selects the legacy single-root v1 behavior.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.active.is_some() || !self.retained.is_empty()
    }

    /// Validate unique versions in the nonzero range representable by the
    /// existing secrets mirror columns. The empty default is valid and means
    /// "use legacy v1". Numeric ordering is otherwise left to the operator:
    /// the existing rewrap candidate rule remains strictly below-active.
    ///
    /// # Errors
    ///
    /// Returns a credential-free error for a missing active key, an
    /// unrepresentable version, or duplicate versions.
    pub fn validate(&self) -> Result<(), EnvelopeKeyringError> {
        fn validate_version(version: u32) -> Result<(), EnvelopeKeyringError> {
            if version == 0 || i32::try_from(version).is_err() {
                return Err(EnvelopeKeyringError::InvalidVersion(version));
            }
            Ok(())
        }

        if !self.is_configured() {
            return Ok(());
        }
        let Some(active) = &self.active else {
            return Err(EnvelopeKeyringError::MissingActiveKey);
        };
        validate_version(active.version)?;

        let mut versions = BTreeSet::new();
        versions.insert(active.version);
        for retained in &self.retained {
            validate_version(retained.version)?;
            if !versions.insert(retained.version) {
                return Err(EnvelopeKeyringError::DuplicateVersion(retained.version));
            }
        }
        Ok(())
    }

    /// Parse the closed JSON secret shape used by flags and environment:
    /// `{"active":{"version":2,"key":"..."},"retained":[{"version":1,"key":"..."}]}`.
    /// `retained` may be omitted when empty. Unknown fields, missing entries,
    /// and malformed keys are rejected without echoing the input.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeKeyringError`] for malformed JSON, invalid keys, or an
    /// invalid version set.
    pub fn parse(raw: &str) -> Result<Self, EnvelopeKeyringError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireConfig {
            active: Option<WireKey>,
            #[serde(default)]
            retained: Vec<WireKey>,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireKey {
            version: u32,
            key: String,
        }

        fn convert(key: WireKey) -> Result<VersionedSecretKey, EnvelopeKeyringError> {
            Ok(VersionedSecretKey::new(
                key.version,
                SecretKey::parse(&key.key)?,
            ))
        }

        let wire: WireConfig =
            serde_json::from_str(raw).map_err(|_| EnvelopeKeyringError::InvalidShape)?;
        let Some(active) = wire.active else {
            return Err(EnvelopeKeyringError::MissingActiveKey);
        };
        let config = Self {
            active: Some(convert(active)?),
            retained: wire
                .retained
                .into_iter()
                .map(convert)
                .collect::<Result<Vec<_>, _>>()?,
        };
        config.validate()?;
        Ok(config)
    }
}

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
