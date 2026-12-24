//! Envelope encryption and runtime selection for AI-provider credentials.
//!
//! This module is deliberately not an HTTP service. HTTP handlers accept
//! write-only DTOs and return metadata only; the broker is the sole code that
//! opens a sealed credential, immediately before a future outbound adapter
//! uses it. There is no plaintext store fallback and no keyless encryption
//! mode. A broker constructed without a keyring honestly refuses every write
//! and runtime resolution.

use std::sync::Arc;

use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};
use libredev_types::coder_agents::{CredentialKind, CredentialWrite, WriteOnlySecret};
use uuid::Uuid;

use super::store::{
    CoderAgentStore, CredentialRecord, EncryptedCredential, SealedCredential, StoreError,
    validate_provider_credential_metadata,
};

pub const PROVIDER_CREDENTIAL_TABLE: &str = "ai_provider_credentials";
pub const USER_PROVIDER_CREDENTIAL_TABLE: &str = "user_ai_provider_credentials";
const VERSION_PREFIX_LEN: usize = 4;
const MAX_SECRET_BYTES: usize = 16 * 1024;

/// Where a runtime credential came from. Selection never considers another
/// user's personal row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    Organization,
    Personal,
}

impl CredentialSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Organization => "organization",
            Self::Personal => "personal",
        }
    }
}

/// A decrypted value confined to the runtime broker boundary. The secret is
/// zeroizing and redacted; ciphertext is not present in this type.
pub struct RuntimeCredential {
    pub source: CredentialSource,
    pub record: CredentialRecord,
    pub secret: WriteOnlySecret,
}

impl std::fmt::Debug for RuntimeCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeCredential")
            .field("source", &self.source)
            .field("record", &self.record)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Fixed, non-leaking broker failures. In particular, no cryptographic or
/// database error string is interpolated into an HTTP/audit/log projection.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CredentialBrokerError {
    #[error("AI-provider credentials are unavailable")]
    Unavailable,
    #[error("AI-provider credential not found")]
    NotFound,
    #[error("invalid AI-provider credential input")]
    Invalid,
    #[error("AI-provider credential revision conflict: expected {expected}, found {actual}")]
    RevisionConflict { expected: u64, actual: u64 },
    #[error("AI-provider credential conflict")]
    Conflict,
    #[error("AI-provider credential envelope authentication failed")]
    Crypto,
    #[error("AI-provider credential store is unavailable")]
    StoreUnavailable,
}

fn map_store_error(error: StoreError) -> CredentialBrokerError {
    match error {
        StoreError::NotFound | StoreError::Isolation => CredentialBrokerError::NotFound,
        StoreError::RevisionConflict { expected, actual } => {
            CredentialBrokerError::RevisionConflict { expected, actual }
        }
        StoreError::Invalid(_) => CredentialBrokerError::Invalid,
        StoreError::Conflict(_) => CredentialBrokerError::Conflict,
        StoreError::ActiveRun | StoreError::Internal(_) => CredentialBrokerError::StoreUnavailable,
    }
}

/// Cheap-to-clone credential broker over the vertical store and an optional
/// durable deployment keyring. `None` is an explicit refusal, never a request
/// to generate an ephemeral key or store plaintext.
#[derive(Clone)]
pub struct CredentialBroker {
    store: Arc<dyn CoderAgentStore>,
    keyring: Option<Arc<Keyring>>,
}

impl std::fmt::Debug for CredentialBroker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialBroker")
            .field("keyring", &self.keyring)
            .finish_non_exhaustive()
    }
}

impl CredentialBroker {
    /// Construct a broker. `None` represents ephemeral/no-durable-key mode and
    /// makes every credential operation fail with [`CredentialBrokerError::Unavailable`].
    #[must_use]
    pub fn new(store: Arc<dyn CoderAgentStore>, keyring: Option<Keyring>) -> Self {
        Self {
            store,
            keyring: keyring.map(Arc::new),
        }
    }

    /// Construct a broker over a shared deployment keyring. The caller must
    /// only supply this when a durable deployment root key is configured.
    #[must_use]
    pub fn new_shared(store: Arc<dyn CoderAgentStore>, keyring: Option<Arc<Keyring>>) -> Self {
        Self { store, keyring }
    }

    /// Construct a durable broker from an explicitly supplied deployment root
    /// key. Boot is responsible for refusing to call this without that key.
    #[must_use]
    pub fn from_root_key(store: Arc<dyn CoderAgentStore>, root_key: [u8; 32]) -> Self {
        Self::new(
            store,
            Some(Keyring::new(
                libredev_crypto::ring::FIRST_SEQUENCE,
                root_key,
            )),
        )
    }

    /// Construct a broker over an existing keyring, retaining old versions for
    /// decryption while using its active version for new writes.
    #[must_use]
    pub fn with_keyring(store: Arc<dyn CoderAgentStore>, keyring: Keyring) -> Self {
        Self::new(store, Some(keyring))
    }

    #[must_use]
    pub fn active_key_version(&self) -> Option<u32> {
        self.keyring
            .as_ref()
            .map(|keyring| keyring.active_version())
    }

    fn keyring(&self) -> Result<&Arc<Keyring>, CredentialBrokerError> {
        self.keyring
            .as_ref()
            .ok_or(CredentialBrokerError::Unavailable)
    }

    /// Seal with a four-byte big-endian version prefix followed by the
    /// self-describing HKDF/AES-GCM envelope. The mirror column and prefix are
    /// checked together on open, and the Keyring AAD also binds the version.
    fn seal(
        &self,
        table: &str,
        row_id: Uuid,
        purpose: Purpose,
        plaintext: &[u8],
    ) -> Result<(i32, Vec<u8>), CredentialBrokerError> {
        let keyring = self.keyring()?;
        let row_id_text = row_id.to_string();
        let envelope = keyring
            .encrypt(Context::new(table, &row_id_text, purpose), plaintext)
            .map_err(|_| CredentialBrokerError::Crypto)?;
        let (key_version, ciphertext) = envelope.into_parts();
        let column_version =
            i32::try_from(key_version).map_err(|_| CredentialBrokerError::Crypto)?;
        let mut stored = Vec::with_capacity(VERSION_PREFIX_LEN + ciphertext.len());
        stored.extend_from_slice(&key_version.to_be_bytes());
        stored.extend_from_slice(&ciphertext);
        Ok((column_version, stored))
    }

    /// Open exactly one sealed row. The table, row UUID, purpose, mirror
    /// version, prefix version, and Keyring AAD are all authenticated.
    fn open_sealed(
        &self,
        table: &str,
        purpose: Purpose,
        sealed: &SealedCredential,
    ) -> Result<WriteOnlySecret, CredentialBrokerError> {
        let keyring = self.keyring()?;
        if sealed.id != sealed.record.id || sealed.key_version <= 0 {
            return Err(CredentialBrokerError::Crypto);
        }
        if sealed.ciphertext.len()
            < VERSION_PREFIX_LEN + libredev_crypto::envelope::MIN_CIPHERTEXT_LEN
        {
            return Err(CredentialBrokerError::Crypto);
        }
        let prefix_version = u32::from_be_bytes(
            sealed.ciphertext[..VERSION_PREFIX_LEN]
                .try_into()
                .map_err(|_| CredentialBrokerError::Crypto)?,
        );
        if prefix_version != sealed.key_version.cast_unsigned() {
            return Err(CredentialBrokerError::Crypto);
        }
        let envelope = Envelope::from_parts(
            prefix_version,
            sealed.ciphertext[VERSION_PREFIX_LEN..].to_vec(),
        )
        .map_err(|_| CredentialBrokerError::Crypto)?;
        let row_id = sealed.id.to_string();
        let plaintext = keyring
            .decrypt(&envelope, Context::new(table, &row_id, purpose))
            .map_err(|_| CredentialBrokerError::Crypto)?;
        match String::from_utf8(plaintext) {
            Ok(plaintext) => Ok(WriteOnlySecret::from_string(plaintext)),
            Err(error) => {
                // FromUtf8Error owns the bytes; zeroize them before returning
                // the fixed error instead of accidentally formatting them.
                let mut bytes = error.into_bytes();
                bytes.fill(0);
                Err(CredentialBrokerError::Crypto)
            }
        }
    }

    fn validate_write(input: &CredentialWrite) -> Result<&'static str, CredentialBrokerError> {
        if input.schema_version != 1 || input.kind != CredentialKind::ApiKey {
            return Err(CredentialBrokerError::Invalid);
        }
        validate_provider_credential_metadata("api_key", &input.label)
            .map_err(|_| CredentialBrokerError::Invalid)?;
        let secret = input.secret.as_str().as_bytes();
        if secret.is_empty() || secret.len() > MAX_SECRET_BYTES || secret.contains(&0) {
            return Err(CredentialBrokerError::Invalid);
        }
        Ok("api_key")
    }

    /// Encrypt and create or rotate an organization credential. The row UUID
    /// is supplied before insertion, so its AAD binding is exact.
    pub async fn put_organization_credential(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Option<Uuid>,
        input: CredentialWrite,
    ) -> Result<CredentialRecord, CredentialBrokerError> {
        let kind = Self::validate_write(&input)?;
        let row_id = credential_id.unwrap_or_else(Uuid::now_v7);
        let (key_version, ciphertext) = self.seal(
            PROVIDER_CREDENTIAL_TABLE,
            row_id,
            Purpose::AiProviderCredential,
            input.secret.as_str().as_bytes(),
        )?;
        let encrypted = EncryptedCredential {
            row_id: Some(row_id),
            kind: kind.to_owned(),
            label: input.label,
            ciphertext,
            key_version,
        };
        self.store
            .put_provider_credential(
                organization_id,
                provider_id,
                credential_id,
                input.expected_revision,
                encrypted,
            )
            .await
            .map_err(map_store_error)
    }

    /// Encrypt and create or rotate the authenticated user's personal key.
    /// The user ID is an explicit broker argument supplied only by the route
    /// from `AuthContext`; no user ID is accepted from a path or DTO.
    pub async fn put_personal_credential(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        input: CredentialWrite,
    ) -> Result<CredentialRecord, CredentialBrokerError> {
        // Rotation retains the row UUID, which is part of the envelope AAD.
        // Look up only this user's exact row; never search another user's keys.
        let existing = self
            .store
            .get_user_provider_credential(user_id, organization_id, provider_id)
            .await
            .map_err(map_store_error)?;
        let credential_id = existing.map(|record| record.id);
        self.put_personal_credential_at(user_id, organization_id, provider_id, credential_id, input)
            .await
    }

    /// Personal write with an explicit row ID. `None` creates a fresh row;
    /// `Some(id)` rotates that exact personal row and checks its revision.
    pub async fn put_personal_credential_at(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
        provider_id: Uuid,
        credential_id: Option<Uuid>,
        input: CredentialWrite,
    ) -> Result<CredentialRecord, CredentialBrokerError> {
        let kind = Self::validate_write(&input)?;
        let row_id = credential_id.unwrap_or_else(Uuid::now_v7);
        let (key_version, ciphertext) = self.seal(
            USER_PROVIDER_CREDENTIAL_TABLE,
            row_id,
            Purpose::UserAiProviderCredential,
            input.secret.as_str().as_bytes(),
        )?;
        let encrypted = EncryptedCredential {
            row_id: Some(row_id),
            kind: kind.to_owned(),
            label: input.label,
            ciphertext,
            key_version,
        };
        self.store
            .put_user_provider_credential(
                user_id,
                organization_id,
                provider_id,
                input.expected_revision,
                encrypted,
            )
            .await
            .map_err(map_store_error)
    }

    /// Resolve for one chat owner/calling user. An existing personal row is
    /// authoritative: if it cannot be opened, resolution fails rather than
    /// silently using the organization key. Only when no personal row exists
    /// does selection consider the organization's oldest live credential.
    /// There is no query for, or fallback to, another user's personal key.
    pub async fn resolve_for_user(
        &self,
        organization_id: Uuid,
        provider_id: Uuid,
        user_id: Uuid,
    ) -> Result<RuntimeCredential, CredentialBrokerError> {
        if !self
            .store
            .is_organization_member(user_id, organization_id)
            .await
            .map_err(map_store_error)?
        {
            return Err(CredentialBrokerError::Unavailable);
        }
        let provider = self
            .store
            .get_provider(organization_id, provider_id)
            .await
            .map_err(map_store_error)?
            .ok_or(CredentialBrokerError::NotFound)?;
        if !provider.enabled {
            return Err(CredentialBrokerError::Unavailable);
        }
        if let Some(sealed) = self
            .store
            .user_provider_credential_for_runtime(user_id, organization_id, provider_id)
            .await
            .map_err(map_store_error)?
        {
            let secret = self.open_sealed(
                USER_PROVIDER_CREDENTIAL_TABLE,
                Purpose::UserAiProviderCredential,
                &sealed,
            )?;
            return Ok(RuntimeCredential {
                source: CredentialSource::Personal,
                record: sealed.record,
                secret,
            });
        }
        let sealed = self
            .store
            .provider_credential_for_runtime(organization_id, provider_id)
            .await
            .map_err(map_store_error)?
            .ok_or(CredentialBrokerError::Unavailable)?;
        let secret = self.open_sealed(
            PROVIDER_CREDENTIAL_TABLE,
            Purpose::AiProviderCredential,
            &sealed,
        )?;
        Ok(RuntimeCredential {
            source: CredentialSource::Organization,
            record: sealed.record,
            secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use libredev_crypto::envelope::Keyring;
    use libredev_types::coder_agents::{AiProviderType, CreateAiProvider, CredentialWrite};
    use uuid::Uuid;

    use super::*;
    use crate::coder_agents::{InMemoryCoderAgentStore, ProviderWrite};

    fn store() -> (Arc<InMemoryCoderAgentStore>, Uuid, Uuid, Uuid) {
        let store = Arc::new(InMemoryCoderAgentStore::new());
        let organization = Uuid::now_v7();
        let owner = Uuid::now_v7();
        let other = Uuid::now_v7();
        store.seed_organization(organization);
        store.seed_membership(owner, organization);
        store.seed_membership(other, organization);
        (store, organization, owner, other)
    }

    async fn provider(store: &InMemoryCoderAgentStore, organization: Uuid, owner: Uuid) -> Uuid {
        store
            .write_provider(
                organization,
                owner,
                ProviderWrite::Create(CreateAiProvider {
                    schema_version: 1,
                    organization_id: organization,
                    name: "runtime-provider".to_owned(),
                    provider_type: AiProviderType::OpenaiCompatible,
                    base_url: "https://provider.example.com/v1".to_owned(),
                    enabled: true,
                    model_allowlist: vec!["model-1".to_owned()],
                }),
            )
            .await
            .expect("create provider")
            .id
    }

    fn write(secret: &str, revision: u64) -> CredentialWrite {
        CredentialWrite {
            schema_version: 1,
            kind: CredentialKind::ApiKey,
            label: "primary".to_owned(),
            expected_revision: revision,
            secret: WriteOnlySecret::from_string(secret.to_owned()),
        }
    }

    #[tokio::test]
    async fn personal_then_organization_selection_never_uses_another_user() {
        let (store, organization, owner, other) = store();
        let provider = provider(&store, organization, owner).await;
        let broker = CredentialBroker::from_root_key(store.clone(), [7; 32]);
        let organization_record = broker
            .put_organization_credential(
                organization,
                provider,
                None,
                write("organization-canary", 0),
            )
            .await
            .expect("organization key");
        broker
            .put_personal_credential(other, organization, provider, write("other-canary", 0))
            .await
            .expect("other user key");

        let organization_result = broker
            .resolve_for_user(organization, provider, owner)
            .await
            .expect("organization fallback");
        assert_eq!(organization_result.source, CredentialSource::Organization);
        assert_eq!(organization_result.secret.as_str(), "organization-canary");

        broker
            .put_personal_credential(owner, organization, provider, write("owner-canary", 0))
            .await
            .expect("owner key");
        let personal_result = broker
            .resolve_for_user(organization, provider, owner)
            .await
            .expect("personal key");
        assert_eq!(personal_result.source, CredentialSource::Personal);
        assert_eq!(personal_result.secret.as_str(), "owner-canary");
        assert!(!format!("{personal_result:?}").contains("owner-canary"));
        let non_member = Uuid::now_v7();
        assert_eq!(
            broker
                .resolve_for_user(organization, provider, non_member)
                .await
                .unwrap_err(),
            CredentialBrokerError::Unavailable
        );

        // Revoking the owner's personal key falls back only to the organization
        // row. Once that row is revoked too, the other user's key is never a
        // fallback and resolution is honestly unavailable.
        store
            .delete_user_provider_credential(owner, organization, provider, 1)
            .await
            .expect("revoke owner personal key");
        assert_eq!(
            broker
                .resolve_for_user(organization, provider, owner)
                .await
                .expect("organization after personal revocation")
                .source,
            CredentialSource::Organization
        );
        store
            .delete_provider_credential(
                organization,
                provider,
                organization_record.id,
                organization_record.revision.cast_unsigned(),
            )
            .await
            .expect("revoke organization key");
        assert_eq!(
            broker
                .resolve_for_user(organization, provider, owner)
                .await
                .unwrap_err(),
            CredentialBrokerError::Unavailable
        );
    }

    #[tokio::test]
    async fn wrong_key_version_tampering_and_purpose_are_refused() {
        let (store, organization, owner, _other) = store();
        let provider = provider(&store, organization, owner).await;
        let broker = CredentialBroker::from_root_key(store.clone(), [11; 32]);
        let record = broker
            .put_organization_credential(organization, provider, None, write("canary-secret", 0))
            .await
            .expect("write");
        let sealed = store
            .provider_credential_for_runtime(organization, provider)
            .await
            .expect("store")
            .expect("sealed row");
        assert_eq!(sealed.record.id, record.id);
        assert!(!format!("{sealed:?}").contains("canary-secret"));
        assert!(!format!("{sealed:?}").contains("ciphertext\":"));

        let wrong_key = CredentialBroker::from_root_key(store.clone(), [12; 32]);
        assert_eq!(
            wrong_key
                .resolve_for_user(organization, provider, owner)
                .await
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );
        assert_eq!(
            broker
                .open_sealed(
                    PROVIDER_CREDENTIAL_TABLE,
                    Purpose::UserAiProviderCredential,
                    &sealed,
                )
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );
        assert_eq!(
            broker
                .open_sealed("another_table", Purpose::AiProviderCredential, &sealed)
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );
        let mut wrong_row = sealed.clone();
        wrong_row.id = Uuid::now_v7();
        wrong_row.record.id = wrong_row.id;
        assert_eq!(
            broker
                .open_sealed(
                    PROVIDER_CREDENTIAL_TABLE,
                    Purpose::AiProviderCredential,
                    &wrong_row,
                )
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );

        let mut tampered = sealed.clone();
        tampered.ciphertext[VERSION_PREFIX_LEN + 1] ^= 1;
        assert_eq!(
            broker
                .open_sealed(
                    PROVIDER_CREDENTIAL_TABLE,
                    Purpose::AiProviderCredential,
                    &tampered
                )
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );
        let mut wrong_mirror = sealed.clone();
        wrong_mirror.key_version += 1;
        assert_eq!(
            broker
                .open_sealed(
                    PROVIDER_CREDENTIAL_TABLE,
                    Purpose::AiProviderCredential,
                    &wrong_mirror
                )
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );
    }

    #[tokio::test]
    async fn invalid_personal_key_never_falls_back_to_organization() {
        let (store, organization, owner, _other) = store();
        let provider = provider(&store, organization, owner).await;
        let broker = CredentialBroker::from_root_key(store.clone(), [31; 32]);
        broker
            .put_organization_credential(
                organization,
                provider,
                None,
                write("organization-fallback-must-not-be-used", 0),
            )
            .await
            .expect("organization key");
        let personal = broker
            .put_personal_credential(owner, organization, provider, write("personal-canary", 0))
            .await
            .expect("personal key");
        store
            .put_user_provider_credential(
                owner,
                organization,
                provider,
                1,
                EncryptedCredential {
                    row_id: Some(personal.id),
                    kind: "api_key".to_owned(),
                    label: "primary".to_owned(),
                    ciphertext: vec![1, 2, 3],
                    key_version: 1,
                },
            )
            .await
            .expect("tamper personal row");
        assert_eq!(
            broker
                .resolve_for_user(organization, provider, owner)
                .await
                .unwrap_err(),
            CredentialBrokerError::Crypto
        );
    }

    #[tokio::test]
    async fn key_rotation_retains_old_rows_and_new_writes_use_active_version() {
        let (store, organization, owner, _other) = store();
        let provider = provider(&store, organization, owner).await;
        let old_broker = CredentialBroker::from_root_key(store.clone(), [21; 32]);
        let record = old_broker
            .put_organization_credential(organization, provider, None, write("old-secret", 0))
            .await
            .expect("old write");
        assert_eq!(old_broker.active_key_version(), Some(1));

        let mut rotated_ring = Keyring::new(1, [21; 32]);
        rotated_ring.add_key(2, [22; 32]).expect("add key");
        rotated_ring.set_active(2).expect("activate key");
        let rotated_broker = CredentialBroker::with_keyring(store.clone(), rotated_ring);
        assert_eq!(rotated_broker.active_key_version(), Some(2));
        assert_eq!(
            rotated_broker
                .resolve_for_user(organization, provider, owner)
                .await
                .expect("old row remains readable")
                .secret
                .as_str(),
            "old-secret"
        );
        let rotated = rotated_broker
            .put_organization_credential(
                organization,
                provider,
                Some(record.id),
                write("new-secret", record.revision.cast_unsigned()),
            )
            .await
            .expect("rotate with new active key");
        assert_eq!(rotated.key_version, 2);
        assert_eq!(
            rotated_broker
                .resolve_for_user(organization, provider, owner)
                .await
                .expect("new row")
                .secret
                .as_str(),
            "new-secret"
        );
    }

    #[tokio::test]
    async fn ephemeral_mode_refuses_writes_and_runtime_without_plaintext_fallback() {
        let (store, organization, owner, _other) = store();
        let provider = provider(&store, organization, owner).await;
        let broker = CredentialBroker::new(store.clone(), None);
        assert_eq!(
            broker
                .put_organization_credential(
                    organization,
                    provider,
                    None,
                    write("must-not-persist", 0),
                )
                .await
                .unwrap_err(),
            CredentialBrokerError::Unavailable
        );
        assert_eq!(
            broker
                .resolve_for_user(organization, provider, owner)
                .await
                .unwrap_err(),
            CredentialBrokerError::Unavailable
        );
        assert!(
            store
                .list_providers(organization)
                .await
                .expect("list")
                .len()
                == 1
        );
    }
}
