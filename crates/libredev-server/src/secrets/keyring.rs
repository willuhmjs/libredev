//! Deployment envelope-keyring assembly shared by secrets, OIDC, and rewrap.
//!
//! The legacy deployment root remains the authentication root for the other
//! credential surfaces. With no explicit envelope configuration it also gives
//! the exact pre-rotation single-version v1 ring. An explicit configuration is
//! authoritative: its active key and every retained decryption key are copied
//! into one [`Keyring`], and the legacy root is never silently added.

use std::sync::Arc;

use libredev_config::Deployment;
use libredev_crypto::{
    envelope::{Error as CryptoEnvelopeError, Keyring},
    ring::FIRST_SEQUENCE,
};

/// Credential-free failures while validating or assembling the shared ring.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeKeyringError {
    /// The explicit active/retained version set is invalid.
    #[error(transparent)]
    Config(#[from] libredev_config::EnvelopeKeyringError),
    /// Explicit envelope configuration still needs the legacy deployment root
    /// for the authn/agent and other unchanged credential surfaces.
    #[error(
        "an explicit envelope keyring requires the legacy deployment root key (LIBREDEV_SECRET_KEY); \
         list every required decryption key explicitly in the retained array"
    )]
    RootKeyRequired,
    /// The crypto keyring rejected a version while assembly was in progress.
    #[error(transparent)]
    Crypto(#[from] CryptoEnvelopeError),
}

/// Validate the deployment's envelope configuration without constructing a
/// second ring. Request-path wiring uses this before reusing the boot service's
/// existing `Arc`, so an invalid direct `AppState` fixture cannot bypass the
/// boot validation and fall back to plaintext.
pub(crate) fn validate_deployment_envelope_keyring(
    deployment: &Deployment,
) -> Result<(), EnvelopeKeyringError> {
    deployment.envelope_keyring.validate()?;
    if deployment.envelope_keyring.is_configured() && deployment.secret_key.is_none() {
        return Err(EnvelopeKeyringError::RootKeyRequired);
    }
    Ok(())
}

/// Assemble the one deployment envelope ring used by `SecretsService`, OIDC
/// token writes/reads, and the existing background rewrap worker.
///
/// * Empty explicit config + legacy root: `Keyring::new(1, root)` exactly as
///   before; no v2 key or rotation is invented.
/// * Explicit config: active seals new values and every retained entry is
///   registered for original-version opens. The legacy root is required for
///   the unchanged credential surfaces but is **not** implicitly retained.
/// * No root and no explicit config: `Ok(None)`, preserving the ephemeral
///   no-keyring OIDC/rewrap skip.
///
/// # Errors
///
/// Returns a credential-free error for missing roots, missing/duplicate
/// versions, versions outside the existing storage range, or crypto
/// registration failures. Unknown versions in stored envelopes remain
/// decryption errors.
pub fn deployment_envelope_keyring(
    deployment: &Deployment,
) -> Result<Option<Arc<Keyring>>, EnvelopeKeyringError> {
    validate_deployment_envelope_keyring(deployment)?;
    if deployment.envelope_keyring.is_configured() {
        let active = deployment
            .envelope_keyring
            .active
            .as_ref()
            .expect("validation proved the explicit active key present");
        let mut keyring = Keyring::new(active.version, *active.key.reveal());
        for retained in &deployment.envelope_keyring.retained {
            keyring.add_key(retained.version, *retained.key.reveal())?;
        }
        // Keep activation explicit at the assembly boundary. Validation and
        // Keyring::new already prove this version is registered.
        keyring.set_active(active.version)?;
        return Ok(Some(Arc::new(keyring)));
    }

    Ok(deployment.secret_key.as_ref().map(|root| {
        Arc::new(Keyring::new(FIRST_SEQUENCE, *root.reveal()))
    }))
}

#[cfg(test)]
mod tests {
    use libredev_config::{EnvelopeKeyringConfig, SecretKey, VersionedSecretKey};
    use libredev_crypto::envelope::{Context, Envelope, Error as CryptoError, Purpose};

    use super::*;

    fn key(byte: u8) -> SecretKey {
        SecretKey::parse(&format!("{byte:02x}").repeat(32)).expect("32-byte test key")
    }

    fn versioned(version: u32, byte: u8) -> VersionedSecretKey {
        VersionedSecretKey::new(version, key(byte))
    }

    fn rotated_config() -> EnvelopeKeyringConfig {
        EnvelopeKeyringConfig::new(versioned(2, 0x22), vec![versioned(1, 0x11)])
    }

    fn deployment(ring: EnvelopeKeyringConfig) -> Deployment {
        Deployment {
            secret_key: Some(key(0x11)),
            envelope_keyring: ring,
            ..Deployment::default()
        }
    }

    fn context(row_id: &str) -> Context<'_> {
        Context::new("vault_secrets", row_id, Purpose::VaultSecret)
    }

    #[test]
    fn legacy_root_remains_an_honest_single_version_v1_ring() {
        let deployment = Deployment {
            secret_key: Some(key(0x11)),
            ..Deployment::default()
        };
        assert!(!deployment.envelope_keyring.is_configured());
        let keyring = deployment_envelope_keyring(&deployment)
            .expect("legacy assembly")
            .expect("root supplies a ring");

        assert_eq!(keyring.active_version(), FIRST_SEQUENCE);
        let sealed = keyring
            .encrypt(context("legacy-row"), b"legacy")
            .expect("seal legacy value");
        assert_eq!(sealed.key_version(), 1);
        assert_eq!(
            keyring
                .decrypt(&sealed, context("legacy-row"))
                .expect("open legacy value"),
            b"legacy".to_vec()
        );
        let unknown = Envelope::from_parts(2, sealed.ciphertext().to_vec())
            .expect("well-formed unknown-version envelope");
        assert!(matches!(
            keyring.decrypt(&unknown, context("legacy-row")),
            Err(CryptoError::UnknownKeyVersion)
        ));
    }

    #[test]
    fn active_v2_and_retained_v1_preserve_old_open_aad_and_active_seal() {
        let legacy = deployment(EnvelopeKeyringConfig::default());
        let legacy = deployment_envelope_keyring(&legacy)
            .expect("legacy assembly")
            .expect("legacy ring");
        let old = legacy
            .encrypt(context("row"), b"old-plaintext")
            .expect("seal v1 value");

        let rotated = deployment_envelope_keyring(&deployment(rotated_config()))
            .expect("rotated assembly")
            .expect("rotated ring");
        assert_eq!(rotated.active_version(), 2);
        assert_eq!(
            rotated
                .decrypt(&old, context("row"))
                .expect("retained v1 opens with original AAD"),
            b"old-plaintext".to_vec()
        );
        assert!(
            rotated
                .decrypt(&old, context("different-row"))
                .is_err(),
            "original row AAD remains mandatory"
        );

        let new = rotated
            .encrypt(context("row"), b"new-plaintext")
            .expect("seal with active key");
        assert_eq!(new.key_version(), 2);
        assert_eq!(
            rotated
                .decrypt(&new, context("row"))
                .expect("active v2 opens"),
            b"new-plaintext".to_vec()
        );
        let unknown = Envelope::from_parts(99, new.ciphertext().to_vec())
            .expect("well-formed unknown-version envelope");
        assert!(matches!(
            rotated.decrypt(&unknown, context("row")),
            Err(CryptoError::UnknownKeyVersion)
        ));
    }

    #[test]
    fn higher_retained_version_supports_prepare_then_activate() {
        let prepare = deployment_envelope_keyring(&deployment(EnvelopeKeyringConfig::new(
            versioned(1, 0x11),
            vec![versioned(2, 0x22)],
        )))
        .expect("preparation ring assembly")
        .expect("preparation ring");
        let future = Keyring::new(2, [0x22; 32])
            .encrypt(context("row"), b"future-v2")
            .expect("future v2 fixture");
        assert_eq!(
            prepare
                .decrypt(&future, context("row"))
                .expect("preparation replicas can read future v2"),
            b"future-v2".to_vec()
        );
        let prepared_write = prepare
            .encrypt(context("row"), b"still-v1")
            .expect("preparation writes remain v1");
        assert_eq!(prepared_write.key_version(), 1);

        let active = deployment_envelope_keyring(&deployment(rotated_config()))
            .expect("active ring assembly")
            .expect("active ring");
        assert_eq!(
            active
                .decrypt(&prepared_write, context("row"))
                .expect("active replicas retain prepared v1 writes"),
            b"still-v1".to_vec()
        );
        assert_eq!(
            active
                .decrypt(&future, context("row"))
                .expect("active replicas read future v2"),
            b"future-v2".to_vec()
        );
        assert_eq!(
            active
                .encrypt(context("row"), b"now-v2")
                .expect("activate v2 writes")
                .key_version(),
            2
        );
    }

    #[test]
    fn missing_zero_duplicate_and_unrepresentable_versions_fail_before_assembly() {
        let missing_active = EnvelopeKeyringConfig {
            active: None,
            retained: vec![versioned(1, 0x11)],
        };
        assert!(matches!(
            deployment_envelope_keyring(&deployment(missing_active)),
            Err(EnvelopeKeyringError::Config(
                libredev_config::EnvelopeKeyringError::MissingActiveKey
            ))
        ));

        let zero = EnvelopeKeyringConfig::new(versioned(0, 0x22), Vec::new());
        assert!(matches!(
            deployment_envelope_keyring(&deployment(zero)),
            Err(EnvelopeKeyringError::Config(
                libredev_config::EnvelopeKeyringError::InvalidVersion(0)
            ))
        ));

        let duplicate_active = EnvelopeKeyringConfig::new(
            versioned(2, 0x22),
            vec![versioned(2, 0x22)],
        );
        assert!(matches!(
            deployment_envelope_keyring(&deployment(duplicate_active)),
            Err(EnvelopeKeyringError::Config(
                libredev_config::EnvelopeKeyringError::DuplicateVersion(2)
            ))
        ));

        let duplicate_retained = EnvelopeKeyringConfig::new(
            versioned(3, 0x33),
            vec![versioned(1, 0x11), versioned(1, 0x11)],
        );
        assert!(matches!(
            deployment_envelope_keyring(&deployment(duplicate_retained)),
            Err(EnvelopeKeyringError::Config(
                libredev_config::EnvelopeKeyringError::DuplicateVersion(1)
            ))
        ));

        let unrepresentable = EnvelopeKeyringConfig::new(
            versioned(2_147_483_648, 0x22),
            Vec::new(),
        );
        assert!(matches!(
            deployment_envelope_keyring(&deployment(unrepresentable)),
            Err(EnvelopeKeyringError::Config(
                libredev_config::EnvelopeKeyringError::InvalidVersion(
                    2_147_483_648
                )
            ))
        ));
    }

    #[test]
    fn explicit_ring_requires_root_and_default_ephemeral_has_no_ring() {
        let explicit_without_root = Deployment {
            envelope_keyring: rotated_config(),
            ..Deployment::default()
        };
        assert!(matches!(
            deployment_envelope_keyring(&explicit_without_root),
            Err(EnvelopeKeyringError::RootKeyRequired)
        ));

        let ephemeral = Deployment::default();
        assert!(
            deployment_envelope_keyring(&ephemeral)
                .expect("ephemeral assembly is not an error")
                .is_none(),
            "ephemeral mode must not invent a durable shared ring"
        );
    }
}
