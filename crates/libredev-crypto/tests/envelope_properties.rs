//! Property harness for `libredev_crypto::envelope` (spec 18 §6 item 20,
//! lane GAP-P): the AEAD round-trip over arbitrary plaintexts, contexts, key
//! versions, and root keys, and total rejection of ciphertext bit flips,
//! AAD (row-binding) changes, foreign key versions, and unsupported format
//! versions, generalized from the fixed mutations in the `envelope` unit
//! tests. Pure in-process; the only randomness is the OS nonce.
//!
//! Determinism: case counts are fixed and forking is disabled; a failing
//! seed is persisted to `proptest-regressions/libredev-crypto/
//! envelope_properties.txt` and must be committed for CI replay.

use libredev_crypto::envelope::Keyring;
use libredev_crypto::envelope::{
    Context, Envelope, Error, FORMAT_VERSION, MIN_CIPHERTEXT_LEN, Purpose,
};
use proptest::prelude::*;
use proptest::sample::select;

fn config() -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(128);
    config.fork = false;
    config
}

static PURPOSES: [Purpose; 6] = [
    Purpose::VaultSecret,
    Purpose::WorkspaceSecret,
    Purpose::OauthToken,
    Purpose::AgentTokenHashPepper,
    Purpose::AiProviderCredential,
    Purpose::UserAiProviderCredential,
];

/// (table name, row id, purpose): the full AAD domain the row binding
/// authenticates.
fn contexts() -> impl Strategy<Value = (String, String, Purpose)> {
    (
        r"[a-z][a-z0-9_]{0,23}",
        r"[a-z0-9][a-z0-9-]{0,35}",
        select(&PURPOSES[..]),
    )
}

fn context<'a>(table: &'a str, row: &'a str, purpose: Purpose) -> Context<'a> {
    Context::new(table, row, purpose)
}

proptest! {
    #![proptest_config(config())]

    /// Encryption under any registered purpose, table, row, key version, and
    /// root key decrypts back to the plaintext, carries the active version,
    /// uses the exact wire length, and survives the database column
    /// round-trip through `into_parts`/`from_parts`.
    #[test]
    fn roundtrip_across_plaintexts_contexts_and_versions(
        (table, row, purpose) in contexts(),
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        root_key in any::<[u8; 32]>(),
        version in any::<u32>(),
    ) {
        let keyring = Keyring::new(version, root_key);
        let envelope = keyring
            .encrypt(context(&table, &row, purpose), &plaintext)
            .expect("encrypt");

        assert_eq!(envelope.key_version(), version);
        assert_eq!(envelope.ciphertext()[0], FORMAT_VERSION);
        assert_eq!(envelope.ciphertext().len(), MIN_CIPHERTEXT_LEN + plaintext.len());
        assert_eq!(
            keyring
                .decrypt(&envelope, context(&table, &row, purpose))
                .expect("matching context decrypts"),
            plaintext
        );

        let (stored_version, stored_bytes) = envelope.clone().into_parts();
        assert_eq!(stored_version, version);
        assert_eq!(stored_bytes, envelope.ciphertext());
        let restored = Envelope::from_parts(stored_version, stored_bytes).expect("column round-trip");
        assert_eq!(
            keyring.decrypt(&restored, context(&table, &row, purpose)).expect("restored decrypts"),
            plaintext
        );
    }

    /// Every single-bit change anywhere in the wire bytes is refused: the
    /// leading version byte reports `UnsupportedVersion`, any nonce,
    /// ciphertext, or tag byte change reports `AuthenticationFailed`.
    #[test]
    fn ciphertext_bit_flips_are_rejected(
        (table, row, purpose) in contexts(),
        plaintext in prop::collection::vec(any::<u8>(), 0..64),
        root_key in any::<[u8; 32]>(),
        version in any::<u32>(),
        position in 0..128usize,
        mask in 1_u8..=255,
    ) {
        let keyring = Keyring::new(version, root_key);
        let envelope = keyring
            .encrypt(context(&table, &row, purpose), &plaintext)
            .expect("encrypt");
        let wire = envelope.ciphertext().to_vec();

        let index = position % wire.len();
        let mut mutated = wire.clone();
        mutated[index] ^= mask;
        let candidate = Envelope::from_parts(version, mutated).expect("length preserved");
        let result = keyring.decrypt(&candidate, context(&table, &row, purpose));
        if index == 0 {
            assert!(
                matches!(result, Err(Error::UnsupportedVersion)),
                "version-byte flip accepted"
            );
        } else {
            assert!(
                matches!(result, Err(Error::AuthenticationFailed)),
                "byte flip at {index} accepted"
            );
        }
    }

    /// The row binding is total: decrypting under any context that differs
    /// in table, row id, or purpose fails authentication. This generalizes
    /// the three fixed cross-context mutations in the unit tests to the
    /// whole AAD domain.
    #[test]
    fn any_context_change_is_rejected(
        (table, row, purpose) in contexts(),
        (foreign_table, foreign_row, foreign_purpose) in contexts(),
        plaintext in prop::collection::vec(any::<u8>(), 0..64),
        root_key in any::<[u8; 32]>(),
        version in any::<u32>(),
    ) {
        prop_assume!(table != foreign_table || row != foreign_row || purpose != foreign_purpose);
        let keyring = Keyring::new(version, root_key);
        let envelope = keyring
            .encrypt(context(&table, &row, purpose), &plaintext)
            .expect("encrypt");

        assert!(
            matches!(
                keyring.decrypt(&envelope, context(&foreign_table, &foreign_row, foreign_purpose)),
                Err(Error::AuthenticationFailed)
            ),
            "cross-context decrypt accepted"
        );
    }

    /// Key-version binding: presenting the ciphertext bytes under a second
    /// registered version fails authentication (the version rides the AAD
    /// and selects the subkey), while an unregistered version reports
    /// `UnknownKeyVersion` without touching the cipher.
    #[test]
    fn key_version_cannot_be_swapped(
        (table, row, purpose) in contexts(),
        plaintext in prop::collection::vec(any::<u8>(), 0..64),
        first_key in any::<[u8; 32]>(),
        second_key in any::<[u8; 32]>(),
        version in 0_u32..(u32::MAX - 2),
    ) {
        let mut keyring = Keyring::new(version, first_key);
        let foreign = version + 1;
        let unknown = version + 2;
        keyring.add_key(foreign, second_key).expect("register second key");
        let envelope = keyring
            .encrypt(context(&table, &row, purpose), &plaintext)
            .expect("encrypt");

        let swapped = Envelope::from_parts(foreign, envelope.ciphertext().to_vec()).expect("same bytes");
        assert!(
            matches!(
                keyring.decrypt(&swapped, context(&table, &row, purpose)),
                Err(Error::AuthenticationFailed)
            ),
            "version swap to a registered key accepted"
        );

        let unknown_part = Envelope::from_parts(unknown, envelope.ciphertext().to_vec()).expect("same bytes");
        assert!(
            matches!(
                keyring.decrypt(&unknown_part, context(&table, &row, purpose)),
                Err(Error::UnknownKeyVersion)
            ),
            "unregistered version accepted"
        );
    }

    /// Only [`FORMAT_VERSION`] is understood: any other leading byte on a
    /// structurally long envelope is refused before any key or cipher work.
    #[test]
    fn unsupported_format_versions_are_refused(
        body in prop::collection::vec(any::<u8>(), MIN_CIPHERTEXT_LEN..96),
        leading in any::<u8>(),
        root_key in any::<[u8; 32]>(),
        version in any::<u32>(),
    ) {
        prop_assume!(leading != FORMAT_VERSION);
        let mut wire = body;
        let mut candidate = vec![leading];
        candidate.extend_from_slice(&wire.split_off(1));
        let keyring = Keyring::new(version, root_key);
        let envelope = Envelope::from_parts(version, candidate).expect("length preserved");
        assert!(matches!(
            keyring.decrypt(&envelope, context("vault_secrets", "row", Purpose::VaultSecret)),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// The length gate is exactly `MIN_CIPHERTEXT_LEN`: shorter column values
    /// are refused structurally, longer ones are constructed (and their
    /// `into_parts` round-trip is the identity).
    #[test]
    fn ciphertext_length_gate_is_exact(bytes in prop::collection::vec(any::<u8>(), 0..100), version in any::<u32>()) {
        match Envelope::from_parts(version, bytes.clone()) {
            Ok(envelope) => {
                assert!(bytes.len() >= MIN_CIPHERTEXT_LEN, "short envelope constructed");
                let (stored_version, stored_bytes) = envelope.into_parts();
                assert_eq!(stored_version, version);
                assert_eq!(stored_bytes, bytes);
            }
            Err(error) => {
                assert!(matches!(error, Error::InvalidCiphertext));
                assert!(bytes.len() < MIN_CIPHERTEXT_LEN, "long envelope refused");
            }
        }
    }

    /// Distinct purposes derive distinct subkeys: an envelope sealed under
    /// one purpose never opens under another even with an otherwise
    /// identical context and key (the HKDF info domain separation).
    #[test]
    fn purposes_are_domain_separated(
        (table, row, first) in contexts(),
        second in select(&PURPOSES[..]),
        plaintext in prop::collection::vec(any::<u8>(), 0..64),
        root_key in any::<[u8; 32]>(),
        version in any::<u32>(),
    ) {
        prop_assume!(first != second);
        let keyring = Keyring::new(version, root_key);
        let envelope = keyring
            .encrypt(context(&table, &row, first), &plaintext)
            .expect("encrypt");
        assert!(matches!(
            keyring.decrypt(&envelope, context(&table, &row, second)),
            Err(Error::AuthenticationFailed)
        ));
    }
}
