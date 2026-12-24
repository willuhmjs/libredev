//! Versioned HKDF and AES-256-GCM envelope encryption.

use std::{collections::BTreeMap, fmt};

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload, array::Array},
};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;

use crate::rng;

/// Envelope format version stored in the first ciphertext byte.
pub const FORMAT_VERSION: u8 = 1;
/// Nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Smallest valid envelope, containing an empty plaintext.
pub const MIN_CIPHERTEXT_LEN: usize = 1 + NONCE_LEN + TAG_LEN;
const KEY_LEN: usize = 32;

/// Envelope encryption failures that do not include key or plaintext material.
#[derive(Debug, Error)]
pub enum Error {
    /// Operating-system entropy failed while generating a nonce.
    #[error(transparent)]
    Random(#[from] rng::Error),
    /// The ciphertext is too short to contain a nonce and tag.
    #[error("invalid envelope ciphertext length")]
    InvalidCiphertext,
    /// The envelope format version is not supported.
    #[error("unsupported envelope format version")]
    UnsupportedVersion,
    /// The requested key version is not present in the keyring.
    #[error("unknown envelope key version")]
    UnknownKeyVersion,
    /// A key version was already registered.
    #[error("duplicate envelope key version")]
    DuplicateKeyVersion,
    /// An associated-data field exceeds the wire-format limit.
    #[error("envelope associated-data field is too long")]
    ContextTooLong,
    /// HKDF could not derive the purpose key.
    #[error("envelope key derivation failed")]
    KeyDerivation,
    /// AES-GCM authentication or decryption failed.
    #[error("envelope authentication failed")]
    AuthenticationFailed,
}

/// Registered envelope-encryption purposes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// Vault secret values.
    VaultSecret,
    /// Resolved workspace secret values.
    WorkspaceSecret,
    /// External OAuth tokens.
    OauthToken,
    /// Agent token hash pepper material.
    AgentTokenHashPepper,
    /// Web Push VAPID private key material.
    WebpushVapid,
    /// Per-user Git SSH private key material.
    GitSshPrivateKey,
    /// Organization-scoped AI-provider API key material.
    AiProviderCredential,
    /// Self-service personal AI-provider API key material.
    UserAiProviderCredential,
    /// Coder Agents run lease fencing token.
    CoderAgentLeaseToken,
    /// Coder Agents encrypted chat attachment content.
    CoderAgentAttachment,
    /// Coder Agents outbound MCP static-header credential.
    CoderAgentMcpCredential,
    /// Coder Agents outbound OAuth PKCE verifier.
    CoderAgentPkceVerifier,
    /// Coder Agents outbound OAuth access token.
    CoderAgentOAuthAccessToken,
    /// Coder Agents outbound OAuth refresh token.
    CoderAgentOAuthRefreshToken,
    /// `encryption_keys` keyring rows for the `token_hash` feature (spec 35
    /// section 2.4): the row AAD binds table, `feature/sequence` row id, and
    /// key version, so a wrapped row cannot migrate between sequences.
    TokenHashKey,
}

impl Purpose {
    /// Return the stable purpose string used for HKDF and associated data.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaultSecret => "vault_secret",
            Self::WorkspaceSecret => "workspace_secret",
            Self::OauthToken => "oauth_token",
            Self::AgentTokenHashPepper => "agent_token_hash_pepper",
            Self::WebpushVapid => "webpush_vapid",
            Self::GitSshPrivateKey => "git_ssh_private_key",
            Self::AiProviderCredential => "ai_provider_credential",
            Self::UserAiProviderCredential => "user_ai_provider_credential",
            Self::CoderAgentLeaseToken => "coder_agent_lease_token",
            Self::CoderAgentAttachment => "coder_agent_attachment",
            Self::CoderAgentMcpCredential => "coder_agent_mcp_credential",
            Self::CoderAgentPkceVerifier => "coder_agent_pkce_verifier",
            Self::CoderAgentOAuthAccessToken => "coder_agent_oauth_access_token",
            Self::CoderAgentOAuthRefreshToken => "coder_agent_oauth_refresh_token",
            Self::TokenHashKey => "token_hash_key",
        }
    }
}

/// Row identity authenticated with every envelope operation.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// Database table name.
    pub table_name: &'a str,
    /// Stable row UUID in its canonical string representation.
    pub row_id: &'a str,
    /// Encryption purpose.
    pub purpose: Purpose,
}

impl<'a> Context<'a> {
    /// Construct row-binding associated data context.
    #[must_use]
    pub const fn new(table_name: &'a str, row_id: &'a str, purpose: Purpose) -> Self {
        Self {
            table_name,
            row_id,
            purpose,
        }
    }
}

/// Ciphertext and its external key-registry version.
#[derive(Clone, Debug)]
pub struct Envelope {
    key_version: u32,
    ciphertext: Vec<u8>,
}

impl Envelope {
    /// Reconstruct an envelope from database columns.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCiphertext`] when the value is too short.
    pub fn from_parts(key_version: u32, ciphertext: Vec<u8>) -> Result<Self, Error> {
        if ciphertext.len() < MIN_CIPHERTEXT_LEN {
            return Err(Error::InvalidCiphertext);
        }
        Ok(Self {
            key_version,
            ciphertext,
        })
    }

    /// Return the key-registry version stored beside the ciphertext.
    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }

    /// Return `format || nonce || ciphertext || tag` bytes.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Consume the envelope and return its database columns.
    #[must_use]
    pub fn into_parts(self) -> (u32, Vec<u8>) {
        (self.key_version, self.ciphertext)
    }
}

/// A versioned collection of 32-byte root keys.
///
/// Root keys are never included in the debug representation.
pub struct Keyring {
    active_version: u32,
    keys: BTreeMap<u32, [u8; KEY_LEN]>,
}

impl Keyring {
    /// Create a keyring with one active root key.
    #[must_use]
    pub fn new(active_version: u32, root_key: [u8; KEY_LEN]) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(active_version, root_key);
        Self {
            active_version,
            keys,
        }
    }

    /// Return the version used for new encryptions.
    #[must_use]
    pub const fn active_version(&self) -> u32 {
        self.active_version
    }

    /// Register a root key for decryption and optional future activation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DuplicateKeyVersion`] if the version is already present.
    pub fn add_key(&mut self, version: u32, root_key: [u8; KEY_LEN]) -> Result<(), Error> {
        if self.keys.contains_key(&version) {
            return Err(Error::DuplicateKeyVersion);
        }
        self.keys.insert(version, root_key);
        Ok(())
    }

    /// Select an existing key version for new encryptions.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownKeyVersion`] if the version is not registered.
    pub fn set_active(&mut self, version: u32) -> Result<(), Error> {
        if !self.keys.contains_key(&version) {
            return Err(Error::UnknownKeyVersion);
        }
        self.active_version = version;
        Ok(())
    }

    /// Encrypt and authenticate a plaintext under the active key version.
    ///
    /// # Errors
    ///
    /// Returns an error if nonce generation, key derivation, or encryption fails.
    pub fn encrypt(&self, context: Context<'_>, plaintext: &[u8]) -> Result<Envelope, Error> {
        let nonce = rng::random()?;
        self.encrypt_with_nonce(context, plaintext, nonce)
    }

    /// Decrypt and authenticate an envelope under its recorded key version.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown key or format version, invalid associated
    /// data, malformed ciphertext, or failed AES-GCM authentication.
    pub fn decrypt(&self, envelope: &Envelope, context: Context<'_>) -> Result<Vec<u8>, Error> {
        if envelope.ciphertext.len() < MIN_CIPHERTEXT_LEN {
            return Err(Error::InvalidCiphertext);
        }
        if envelope.ciphertext[0] != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }

        let root_key = self
            .keys
            .get(&envelope.key_version)
            .ok_or(Error::UnknownKeyVersion)?;
        let subkey = derive_purpose_key(root_key, context.purpose)?;
        let aad = associated_data(context, envelope.key_version)?;
        let nonce: [u8; NONCE_LEN] = envelope.ciphertext[1..=NONCE_LEN]
            .try_into()
            .map_err(|_| Error::InvalidCiphertext)?;
        let cipher = Aes256Gcm::new(&Array(subkey));

        cipher
            .decrypt(
                &Array(nonce),
                Payload {
                    msg: &envelope.ciphertext[1 + NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| Error::AuthenticationFailed)
    }

    fn encrypt_with_nonce(
        &self,
        context: Context<'_>,
        plaintext: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Envelope, Error> {
        let root_key = self
            .keys
            .get(&self.active_version)
            .ok_or(Error::UnknownKeyVersion)?;
        let subkey = derive_purpose_key(root_key, context.purpose)?;
        let aad = associated_data(context, self.active_version)?;
        let cipher = Aes256Gcm::new(&Array(subkey));
        let encrypted = cipher
            .encrypt(
                &Array(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::AuthenticationFailed)?;

        let mut ciphertext = Vec::with_capacity(1 + NONCE_LEN + encrypted.len());
        ciphertext.push(FORMAT_VERSION);
        ciphertext.extend_from_slice(&nonce);
        ciphertext.extend_from_slice(&encrypted);
        Ok(Envelope {
            key_version: self.active_version,
            ciphertext,
        })
    }
}

impl fmt::Debug for Keyring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Keyring")
            .field("active_version", &self.active_version)
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

fn derive_purpose_key(root_key: &[u8; KEY_LEN], purpose: Purpose) -> Result<[u8; KEY_LEN], Error> {
    let info = format!("libre/secret/v1:{}", purpose.as_str());
    let hkdf = Hkdf::<Sha256>::new(None, root_key);
    let mut subkey = [0_u8; KEY_LEN];
    hkdf.expand(info.as_bytes(), &mut subkey)
        .map_err(|_| Error::KeyDerivation)?;
    Ok(subkey)
}

fn associated_data(context: Context<'_>, key_version: u32) -> Result<Vec<u8>, Error> {
    let fields = [
        context.table_name.as_bytes(),
        context.row_id.as_bytes(),
        context.purpose.as_str().as_bytes(),
    ];
    let mut aad = Vec::new();
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| Error::ContextTooLong)?;
        aad.extend_from_slice(&len.to_be_bytes());
        aad.extend_from_slice(field);
    }
    aad.extend_from_slice(&key_version.to_be_bytes());
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use super::{Context, Envelope, Error, FORMAT_VERSION, Keyring, MIN_CIPHERTEXT_LEN, Purpose};

    const ROW: &str = "01234567-89ab-cdef-8123-456789abcdef";
    const PLAINTEXT: &[u8] = b"known plaintext";
    const VECTOR: &str =
        "01202122232425262728292a2b8d02d9ec2b4e0304555fc173631c27f7d47c1a56b18391e09ca3f4ed2b72b3";

    fn context() -> Context<'static> {
        Context::new("vault_secrets", ROW, Purpose::VaultSecret)
    }

    fn root_key() -> [u8; 32] {
        core::array::from_fn(|index| u8::try_from(index).expect("small vector index"))
    }

    #[test]
    fn independent_hkdf_aes_gcm_vector_matches_wire_format() {
        let keyring = Keyring::new(7, root_key());
        let nonce =
            core::array::from_fn(|index| u8::try_from(index + 32).expect("small vector index"));
        let envelope = keyring
            .encrypt_with_nonce(context(), PLAINTEXT, nonce)
            .expect("encrypt known vector");
        let expected = hex::decode(VECTOR).expect("valid vector");

        assert_eq!(envelope.key_version(), 7);
        assert_eq!(envelope.ciphertext(), expected);
        assert_eq!(
            keyring
                .decrypt(&envelope, context())
                .expect("decrypt known vector"),
            PLAINTEXT
        );
    }

    #[test]
    fn rotation_preserves_old_decryption_and_uses_the_new_active_version() {
        let mut keyring = Keyring::new(7, root_key());
        let old = keyring.encrypt(context(), b"old").expect("encrypt old key");
        let mut new_root = root_key();
        new_root[0] ^= 0xff;
        keyring.add_key(8, new_root).expect("add rotation key");
        keyring.set_active(8).expect("activate rotation key");
        let new = keyring.encrypt(context(), b"new").expect("encrypt new key");

        assert_eq!(old.key_version(), 7);
        assert_eq!(new.key_version(), 8);
        assert_eq!(
            keyring.decrypt(&old, context()).expect("decrypt old"),
            b"old"
        );
        assert_eq!(
            keyring.decrypt(&new, context()).expect("decrypt new"),
            b"new"
        );
        assert!(matches!(
            keyring.set_active(99),
            Err(Error::UnknownKeyVersion)
        ));
        assert!(matches!(
            keyring.add_key(8, new_root),
            Err(Error::DuplicateKeyVersion)
        ));
    }

    #[test]
    fn tampering_with_ciphertext_or_row_binding_is_rejected() {
        let mut keyring = Keyring::new(7, root_key());
        keyring.add_key(8, [0xaa; 32]).expect("add second key");
        let envelope = keyring
            .encrypt(context(), PLAINTEXT)
            .expect("encrypt plaintext");
        let original = envelope.ciphertext();

        for index in [1, 13, original.len() - 1] {
            let mut mutated = original.to_vec();
            mutated[index] ^= 1;
            let candidate = Envelope::from_parts(7, mutated).expect("valid envelope length");
            assert!(matches!(
                keyring.decrypt(&candidate, context()),
                Err(Error::AuthenticationFailed)
            ));
        }

        let mut wrong_format = original.to_vec();
        wrong_format[0] = FORMAT_VERSION + 1;
        let candidate = Envelope::from_parts(7, wrong_format).expect("valid envelope length");
        assert!(matches!(
            keyring.decrypt(&candidate, context()),
            Err(Error::UnsupportedVersion)
        ));

        let wrong_key = Envelope::from_parts(8, original.to_vec()).expect("valid envelope length");
        assert!(matches!(
            keyring.decrypt(&wrong_key, context()),
            Err(Error::AuthenticationFailed)
        ));
        let unknown_key =
            Envelope::from_parts(99, original.to_vec()).expect("valid envelope length");
        assert!(matches!(
            keyring.decrypt(&unknown_key, context()),
            Err(Error::UnknownKeyVersion)
        ));

        for changed in [
            Context::new("workspace_secrets", ROW, Purpose::VaultSecret),
            Context::new(
                "vault_secrets",
                "11234567-89ab-cdef-8123-456789abcdef",
                Purpose::VaultSecret,
            ),
            Context::new("vault_secrets", ROW, Purpose::WorkspaceSecret),
        ] {
            assert!(matches!(
                keyring.decrypt(&envelope, changed),
                Err(Error::AuthenticationFailed)
            ));
        }

        assert!(matches!(
            Envelope::from_parts(7, vec![0; MIN_CIPHERTEXT_LEN - 1]),
            Err(Error::InvalidCiphertext)
        ));
    }

    #[test]
    fn fresh_nonces_produce_distinct_ciphertexts_for_the_same_plaintext() {
        let keyring = Keyring::new(7, root_key());
        let first = keyring
            .encrypt(context(), PLAINTEXT)
            .expect("first encryption");
        let second = keyring
            .encrypt(context(), PLAINTEXT)
            .expect("second encryption");

        assert_ne!(first.ciphertext(), second.ciphertext());
        assert_eq!(
            keyring.decrypt(&first, context()).expect("first decrypt"),
            PLAINTEXT
        );
        assert_eq!(
            keyring.decrypt(&second, context()).expect("second decrypt"),
            PLAINTEXT
        );
    }
}
