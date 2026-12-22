//! Long-lived mesh identity keys and connection-bound proofs.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::proto::libredev::mesh::v1 as pb;

const KEY_FILE_MAGIC: &[u8; 8] = b"LIBMESH\x01";
const KEY_FILE_LEN: usize = 8 + 16 + 32 + 32;

/// 32-byte X25519 public key, the mesh-wide peer identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    #[must_use]
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "node:pub:{}", self.to_base64())
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

/// The X25519 keypair used by the `WireGuard` data plane.
///
/// This type remains separate from [`Node`] so existing data-plane users can
/// retain their key handling while control-plane users add an identity key.
#[derive(Clone)]
pub struct KeyPair {
    secret: [u8; 32],
    public: PublicKey,
}

impl KeyPair {
    /// Derive the keypair from raw X25519 secret bytes.
    #[must_use]
    pub fn from_secret(secret: [u8; 32]) -> Self {
        let sk = x25519_dalek::StaticSecret::from(secret);
        let pk = x25519_dalek::PublicKey::from(&sk);
        Self {
            secret,
            public: PublicKey(*pk.as_bytes()),
        }
    }

    /// Generate a fresh keypair from OS entropy.
    pub fn generate() -> Result<Self> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| Error::Identity(e.to_string()))?;
        Ok(Self::from_secret(secret))
    }

    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.public
    }

    #[must_use]
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A participant's persisted X25519 node key and Ed25519 identity key.
///
/// The file contains only fixed-width key material and the participant UUID.
/// It is created with mode 0600 on Unix and is never included in `Debug`.
#[derive(Clone)]
pub struct Node {
    id: Uuid,
    key: KeyPair,
    identity_key: SigningKey,
}

/// Explicit name for users that prefer to distinguish identity from wire state.
pub type NodeIdentity = Node;

impl Node {
    /// Generate both long-lived keypairs and a random participant UUID.
    pub fn generate() -> Result<Self> {
        Self::generate_for(Uuid::new_v4())
    }

    /// Generate both keypairs for a server-assigned participant UUID.
    pub fn generate_for(node_id: Uuid) -> Result<Self> {
        let mut node_secret = [0u8; 32];
        let mut identity_secret = [0u8; 32];
        getrandom::fill(&mut node_secret).map_err(|e| Error::Identity(e.to_string()))?;
        getrandom::fill(&mut identity_secret).map_err(|e| Error::Identity(e.to_string()))?;
        Ok(Self::from_secrets_for(
            node_id,
            node_secret,
            identity_secret,
        ))
    }

    #[must_use]
    pub fn from_secrets(node_secret: [u8; 32], identity_secret: [u8; 32]) -> Self {
        Self::from_secrets_for(Uuid::new_v4(), node_secret, identity_secret)
    }

    #[must_use]
    pub fn from_secrets_for(
        node_id: Uuid,
        node_secret: [u8; 32],
        identity_secret: [u8; 32],
    ) -> Self {
        Self {
            id: node_id,
            key: KeyPair::from_secret(node_secret),
            identity_key: SigningKey::from_bytes(&identity_secret),
        }
    }

    #[must_use]
    pub fn node_id(&self) -> Uuid {
        self.id
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        self.key.public()
    }

    #[must_use]
    pub fn node_pub(&self) -> PublicKey {
        self.public_key()
    }

    #[must_use]
    pub fn key_pair(&self) -> KeyPair {
        self.key.clone()
    }

    #[must_use]
    pub fn keypair(&self) -> KeyPair {
        self.key_pair()
    }

    #[must_use]
    pub fn identity_pub(&self) -> [u8; 32] {
        self.identity_key.verifying_key().to_bytes()
    }

    #[must_use]
    pub fn identity_public_key(&self) -> VerifyingKey {
        self.identity_key.verifying_key()
    }

    /// Sign `session_nonce || node_pub` with the Ed25519 identity key.
    #[must_use]
    pub fn node_proof(&self, session_nonce: &[u8]) -> Vec<u8> {
        let mut message = Vec::with_capacity(session_nonce.len() + 32);
        message.extend_from_slice(session_nonce);
        message.extend_from_slice(self.public_key().as_bytes());
        self.identity_key.sign(&message).to_bytes().to_vec()
    }

    #[must_use]
    pub fn sign_proof(&self, session_nonce: &[u8]) -> Vec<u8> {
        self.node_proof(session_nonce)
    }

    /// Verify a connection-bound node proof without accessing private keys.
    pub fn verify_proof(
        identity_pub: &[u8],
        node_pub: &[u8],
        session_nonce: &[u8],
        proof: &[u8],
    ) -> Result<()> {
        let identity: [u8; 32] = identity_pub
            .try_into()
            .map_err(|_| Error::Identity("identity_pub must be 32 bytes".into()))?;
        let node: [u8; 32] = node_pub
            .try_into()
            .map_err(|_| Error::Identity("node_pub must be 32 bytes".into()))?;
        let verifying = VerifyingKey::from_bytes(&identity)
            .map_err(|e| Error::Identity(format!("invalid identity_pub: {e}")))?;
        let signature = Signature::from_slice(proof)
            .map_err(|_| Error::Identity("node_proof must be 64 bytes".into()))?;
        let mut message = Vec::with_capacity(session_nonce.len() + 32);
        message.extend_from_slice(session_nonce);
        message.extend_from_slice(&node);
        verifying
            .verify_strict(&message, &signature)
            .map_err(|_| Error::Identity("node proof mismatch".into()))
    }

    /// Build the first coordination request for this identity.
    #[must_use]
    pub fn hello(
        &self,
        session_nonce: &[u8],
        resume_token: Option<String>,
        last_seq: u64,
        destination: bool,
    ) -> pb::Hello {
        pb::Hello {
            node_id: self.id.to_string(),
            identity_pub: self.identity_pub().to_vec(),
            node_proof: self.node_proof(session_nonce),
            resume_token,
            node_pub: self.public_key().as_bytes().to_vec(),
            session_nonce: session_nonce.to_vec(),
            destination,
            last_seq,
        }
    }

    /// Return the conventional `<state>/mesh/node.key` path.
    #[must_use]
    pub fn key_path(state_dir: impl AsRef<Path>) -> PathBuf {
        state_dir.as_ref().join("mesh").join("node.key")
    }

    /// Load an existing identity or create it with restrictive permissions.
    pub fn load_or_create(state_dir: impl AsRef<Path>) -> Result<Self> {
        let path = Self::key_path(state_dir);
        match Self::load_file(&path) {
            Ok(node) => Ok(node),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                let node = Self::generate()?;
                match node.create_file(&path) {
                    Ok(()) => Ok(node),
                    Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        Self::load_file(&path)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Load an identity from a state directory.
    pub fn load(state_dir: impl AsRef<Path>) -> Result<Self> {
        Self::load_file(Self::key_path(state_dir))
    }

    /// Load an identity from an explicit key file.
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        reject_insecure_permissions(path)?;
        let bytes = std::fs::read(path)?;
        Self::decode_file(&bytes)
    }

    /// Load an identity from an explicit key file, creating it (0600) when
    /// absent. Unlike [`Self::load_or_create`], the caller picks the path.
    pub fn load_or_create_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_or_create_at(path, None)
    }

    /// Load or create an identity at `path`, enforcing that the key file is
    /// bound to `node_id`. A pre-existing file for another participant is an
    /// identity error, never silently replaced: reusing a foreign node key
    /// would break the agent id to mesh node id binding (spec 37).
    pub fn load_or_create_file_bound(path: impl AsRef<Path>, node_id: Uuid) -> Result<Self> {
        Self::load_or_create_at(path, Some(node_id))
    }

    fn load_or_create_at(path: impl AsRef<Path>, node_id: Option<Uuid>) -> Result<Self> {
        let path = path.as_ref();
        match Self::load_file(path) {
            Ok(node) => {
                if let Some(expected) = node_id
                    && node.node_id() != expected
                {
                    return Err(Error::Identity(format!(
                        "mesh key file {} belongs to node {}, not {expected}",
                        path.display(),
                        node.node_id()
                    )));
                }
                Ok(node)
            }
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                let node = match node_id {
                    Some(id) => Self::generate_for(id)?,
                    None => Self::generate()?,
                };
                match node.create_file(path) {
                    Ok(()) => Ok(node),
                    Err(Error::Io(dup)) if dup.kind() == std::io::ErrorKind::AlreadyExists => {
                        Self::load_or_create_at(path, node_id)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Persist this identity under a state directory with mode 0600.
    pub fn save(&self, state_dir: impl AsRef<Path>) -> Result<()> {
        let path = Self::key_path(state_dir);
        if path.try_exists()? {
            reject_insecure_permissions(&path)?;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        file.write_all(&self.encode_file())?;
        file.sync_all()?;
        restrict_permissions(&path)?;
        Ok(())
    }

    fn create_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(&self.encode_file())?;
        file.sync_all()?;
        restrict_permissions(path)?;
        Ok(())
    }

    fn encode_file(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(KEY_FILE_LEN);
        bytes.extend_from_slice(KEY_FILE_MAGIC);
        bytes.extend_from_slice(self.id.as_bytes());
        bytes.extend_from_slice(self.key.secret_bytes());
        bytes.extend_from_slice(&self.identity_key.to_bytes());
        bytes
    }

    fn decode_file(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_FILE_LEN || &bytes[..8] != KEY_FILE_MAGIC {
            return Err(Error::Identity("invalid node.key format".into()));
        }
        let node_id = Uuid::from_bytes(
            bytes[8..24]
                .try_into()
                .map_err(|_| Error::Identity("invalid node UUID".into()))?,
        );
        let node_secret = bytes[24..56]
            .try_into()
            .map_err(|_| Error::Identity("invalid node key".into()))?;
        let identity_secret = bytes[56..88]
            .try_into()
            .map_err(|_| Error::Identity("invalid identity key".into()))?;
        Ok(Self::from_secrets_for(
            node_id,
            node_secret,
            identity_secret,
        ))
    }
}

impl std::fmt::Display for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.public_key().fmt(f)
    }
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("node_id", &self.id)
            .field("public_key", &self.public_key())
            .field("identity_pub", &self.identity_pub())
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn reject_insecure_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o7777;
    if mode != 0o600 {
        return Err(Error::Identity(format!(
            "node.key permissions must be 0600, found {mode:04o}"
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn reject_insecure_permissions(_path: &Path) -> Result<()> {
    Ok(())
}
