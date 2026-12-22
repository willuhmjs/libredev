//! Envelope seal/open helpers and the at-rest column encodings.
//!
//! Spec 18 section 4 requires a `key_version` column beside every encrypted
//! blob, mirroring Coder's `*_key_id` registry. Migration 0013 landed those
//! columns (`vault_secrets.key_version`, `workspace_secrets.key_version`);
//! the version also rides inside each stored blob in a lossless,
//! self-describing envelope, and AAD still binds `table_name + row_uuid +
//! purpose + key_version` exactly as the crypto crate specifies. The write
//! path stores the version in both places and the read path demands they
//! agree ([`check_key_version`]), so column-mirror auditability (spec 18
//! item 12) holds and a rewrite of either copy alone fails closed. A leaked
//! DB stays useless without the root key.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use uuid::Uuid;

use libredev_crypto::envelope::{Context, Envelope, Keyring, Purpose};

use super::error::SecretsError;

/// Table name bound into the AAD for vault rows.
pub const VAULT_TABLE: &str = "vault_secrets";
/// Table name bound into the AAD for workspace rows.
pub const WORKSPACE_TABLE: &str = "workspace_secrets";

/// Prefix of the text encoding used by the `workspace_secrets.value` text
/// column: `ldv1.<key_version>.<base64(ciphertext)>`. The encoding stays
/// self-describing after 0013 so every blob remains independently
/// verifiable against its [`check_key_version`] mirror.
const TEXT_PREFIX: &str = "ldv1.";

/// Encrypt `plaintext` bound to one row and return `(key_version, ciphertext)`
/// ready for the at-rest encoders below.
///
/// # Errors
///
/// Returns [`SecretsError::Crypto`] on nonce, derivation, or cipher failure.
/// Envelope errors carry no key or plaintext material.
pub fn seal(
    keyring: &Keyring,
    table: &str,
    row_id: Uuid,
    purpose: Purpose,
    plaintext: &[u8],
) -> Result<(u32, Vec<u8>), SecretsError> {
    let row_id = row_id.to_string();
    let envelope = keyring
        .encrypt(Context::new(table, &row_id, purpose), plaintext)
        .map_err(|source| SecretsError::Crypto(source.to_string()))?;
    Ok(envelope.into_parts())
}

/// Decrypt a stored blob for exactly one row. Reconstructing the AAD from the
/// row being read means ciphertext moved to another row, table, or purpose
/// fails authentication (spec 18 section 4).
///
/// # Errors
///
/// Returns [`SecretsError::Crypto`] for authentication failure, an unknown
/// key version, or a malformed blob.
pub fn open(
    keyring: &Keyring,
    table: &str,
    row_id: Uuid,
    purpose: Purpose,
    key_version: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>, SecretsError> {
    let row_id = row_id.to_string();
    let envelope = Envelope::from_parts(key_version, ciphertext.to_vec())
        .map_err(|source| SecretsError::Crypto(source.to_string()))?;
    keyring
        .decrypt(&envelope, Context::new(table, &row_id, purpose))
        .map_err(|source| SecretsError::Crypto(source.to_string()))
}

/// `vault_secrets.encrypted_value` is `bytea`: store the u32 big-endian key
/// version followed by the envelope ciphertext (format byte, nonce, ct, tag).
#[must_use]
pub fn encode_vault_blob(key_version: u32, ciphertext: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + ciphertext.len());
    blob.extend_from_slice(&key_version.to_be_bytes());
    blob.extend_from_slice(ciphertext);
    blob
}

/// Split an [`encode_vault_blob`] value back into `(key_version, ciphertext)`.
///
/// # Errors
///
/// Returns [`SecretsError::Crypto`] when the blob is shorter than the version
/// prefix plus the minimum envelope.
pub fn decode_vault_blob(blob: &[u8]) -> Result<(u32, Vec<u8>), SecretsError> {
    const MIN: usize = 4 + libredev_crypto::envelope::MIN_CIPHERTEXT_LEN;
    if blob.len() < MIN {
        return Err(SecretsError::Crypto(
            "vault secret blob is too short".to_owned(),
        ));
    }
    let key_version = u32::from_be_bytes(blob[..4].try_into().expect("checked length"));
    Ok((key_version, blob[4..].to_vec()))
}

/// `workspace_secrets.value` is `text` (migration 0004), so the envelope
/// travels as `ldv1.<key_version>.<base64(ciphertext)>`; migration 0013
/// added the normalized `key_version` column the same write path fills.
#[must_use]
pub fn encode_workspace_text(key_version: u32, ciphertext: &[u8]) -> String {
    format!("{TEXT_PREFIX}{key_version}.{}", STANDARD.encode(ciphertext))
}

/// Parse an [`encode_workspace_text`] value.
///
/// # Errors
///
/// Returns [`SecretsError::Crypto`] on a bad prefix, version, or base64 body.
pub fn decode_workspace_text(text: &str) -> Result<(u32, Vec<u8>), SecretsError> {
    let rest = text.strip_prefix(TEXT_PREFIX).ok_or_else(|| {
        SecretsError::Crypto("workspace secret value has an unknown encoding".to_owned())
    })?;
    let (version, body) = rest.split_once('.').ok_or_else(|| {
        SecretsError::Crypto("workspace secret value is missing its key version".to_owned())
    })?;
    let key_version = version
        .parse::<u32>()
        .map_err(|_| SecretsError::Crypto("workspace secret key version is invalid".to_owned()))?;
    let ciphertext = STANDARD.decode(body).map_err(|_| {
        SecretsError::Crypto("workspace secret ciphertext is invalid base64".to_owned())
    })?;
    if ciphertext.len() < libredev_crypto::envelope::MIN_CIPHERTEXT_LEN {
        return Err(SecretsError::Crypto(
            "workspace secret ciphertext is too short".to_owned(),
        ));
    }
    Ok((key_version, ciphertext))
}

/// Encode a row UUID exactly the way [`seal`] and [`open`] bind it.
#[must_use]
pub fn row_id_text(row_id: Uuid) -> String {
    row_id.to_string()
}

/// Convert an envelope key version to the integer stored in the 0013
/// `key_version` mirror columns.
///
/// # Errors
///
/// Returns [`SecretsError::Crypto`] for a version outside `i32` range; the
/// envelope keyring increments versions by one, so reaching the bound means
/// the deployment is misconfigured.
pub fn version_column(key_version: u32) -> Result<i32, SecretsError> {
    i32::try_from(key_version)
        .map_err(|_| SecretsError::Crypto("key version exceeds the storage range".to_owned()))
}

/// Spec 18 item 12 column-mirror check: the `key_version` column written by
/// the store and the version self-described by the stored blob must agree.
/// A disagreement means one copy was rewritten without the other (tamper or
/// a bug); opening such a row fails closed. `0` never matches because the
/// envelope keyring has no version 0, so rows the backfill could not read
/// stay unreadable rather than trusted.
///
/// # Errors
///
/// Returns [`SecretsError::Crypto`] when the mirror and the blob disagree.
pub fn check_key_version(column: i32, blob_version: u32) -> Result<(), SecretsError> {
    if version_column(blob_version)? == column {
        Ok(())
    } else {
        Err(SecretsError::Crypto(
            "stored key version mirror disagrees with the envelope blob".to_owned(),
        ))
    }
}
