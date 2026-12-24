//! AWS EC2 instance-identity document validation.
//!
//! EC2 hands the agent an identity document plus a base64 raw RSA PKCS#1
//! v1.5 (SHA-256) signature — not a PKCS#7 envelope — signed by the region's
//! self-signed `ec2.amazonaws.com` certificate. Validation (mirroring the
//! reference lane, with one deliberate hardening):
//!
//! 1. parse the document and require a non-empty `instanceId`;
//! 2. if the document carries an `expiration`, it must not have passed —
//!    expired documents are rejected so a captured (perfectly signed)
//!    document cannot be replayed indefinitely;
//! 3. the signature must verify under at least one configured identity
//!    certificate.
//!
//! Trust: the reference ships embedded region certificates. This deployment
//! supplies them via `LIBREDEV_AWS_IDENTITY_CA_DIR` (a directory of PEM or
//! DER files); with none configured the exchange refuses with a loud 503
//! rather than trusting anything.

use std::path::Path;
use std::sync::{Arc, OnceLock};

use rsa::pkcs1v15::VerifyingKey;
use rsa::signature::hazmat::PrehashVerifier as _;

use super::IdentityError;
use super::certs::{CertError, IdentityCert};
use super::der::DigestKind;

/// Environment variable naming the directory of trusted AWS instance
/// identity certificates.
pub const AWS_IDENTITY_CA_DIR_ENV: &str = "LIBREDEV_AWS_IDENTITY_CA_DIR";

/// Resolved AWS identity certificates. Implementations must be cheap to
/// call per request (parse once, serve forever).
pub(crate) trait AwsIdentityCertificates: Send + Sync + std::fmt::Debug {
    /// Certificates trusted to sign instance identity documents. An empty
    /// vector means "not configured" and the exchange answers 503.
    ///
    /// # Errors
    ///
    /// Surfaces configuration/IO failures as [`IdentityError::NotConfigured`]
    /// or [`IdentityError::Internal`].
    fn certificates(&self) -> Result<Vec<IdentityCert>, IdentityError>;
}

/// Directory-backed certificate store, parsed once and cached.
#[derive(Debug)]
pub(crate) struct DirectoryAwsCertificates {
    dir: std::path::PathBuf,
    cache: OnceLock<Result<Vec<IdentityCert>, String>>,
}

impl DirectoryAwsCertificates {
    #[must_use]
    pub(crate) fn new(dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            cache: OnceLock::new(),
        }
    }
}

impl AwsIdentityCertificates for DirectoryAwsCertificates {
    fn certificates(&self) -> Result<Vec<IdentityCert>, IdentityError> {
        let cached = self.cache.get_or_init(|| {
            load_directory(&self.dir)
                .map_err(|error| error.to_string())
                .map(|certs| certs.collect::<Vec<_>>())
        });
        match cached {
            Ok(certs) => Ok(certs.clone()),
            Err(message) => Err(IdentityError::NotConfigured(format!(
                "AWS identity certificate store unreadable: {message}"
            ))),
        }
    }
}

fn load_directory(dir: &Path) -> Result<impl Iterator<Item = IdentityCert> + '_, CertError> {
    let entries = std::fs::read_dir(dir).map_err(|error| CertError::Parse(error.to_string()))?;
    let mut certs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| CertError::Parse(error.to_string()))?;
        let path = entry.path();
        let bytes = std::fs::read(&path).map_err(|error| CertError::Parse(error.to_string()))?;
        for cert in IdentityCert::from_pem_bundle(&bytes)? {
            certs.push(cert);
        }
    }
    Ok(certs.into_iter())
}

/// A store with no configured certificates (production default until the
/// deployment supplies the CA directory).
#[derive(Debug)]
pub(crate) struct UnconfiguredAwsCertificates;

impl AwsIdentityCertificates for UnconfiguredAwsCertificates {
    fn certificates(&self) -> Result<Vec<IdentityCert>, IdentityError> {
        Ok(Vec::new())
    }
}

/// In-memory store for tests and boot-time injection.
#[derive(Debug)]
#[allow(dead_code)] // exercised by unit tests; usable for boot-time injection
pub(crate) struct StaticAwsCertificates(pub(crate) Vec<IdentityCert>);

impl AwsIdentityCertificates for StaticAwsCertificates {
    fn certificates(&self) -> Result<Vec<IdentityCert>, IdentityError> {
        Ok(self.0.clone())
    }
}

/// The production default: read [`AWS_IDENTITY_CA_DIR_ENV`], falling back to
/// the unconfigured store (fail closed).
#[must_use]
pub(crate) fn default_aws_certificates() -> Arc<dyn AwsIdentityCertificates> {
    match std::env::var(AWS_IDENTITY_CA_DIR_ENV) {
        Ok(dir) if !dir.is_empty() => Arc::new(DirectoryAwsCertificates::new(dir)),
        _ => Arc::new(UnconfiguredAwsCertificates),
    }
}

/// The fields this lane reads from the identity document JSON.
#[derive(Debug, serde::Deserialize)]
struct IdentityDocument {
    #[serde(rename = "instanceId")]
    instance_id: String,
    #[serde(default, rename = "expiration")]
    expiration: Option<String>,
}

/// Validate a document + base64 signature; returns the instance id.
///
/// `document` is the exact byte-for-byte JSON string the signature was
/// produced over; re-serializing the parsed document and verifying *that*
/// would accept signature-agnostic payload shuffles, so the raw string is
/// hashed.
///
/// # Errors
///
/// Returns [`IdentityError::Invalid`] for malformed or unsigned documents and
/// [`IdentityError::NotConfigured`] when no certificates are configured.
pub(crate) fn validate_identity(
    certificates: &dyn AwsIdentityCertificates,
    document: &str,
    signature_b64: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String, IdentityError> {
    let parsed: IdentityDocument = serde_json::from_str(document)
        .map_err(|_| IdentityError::Invalid("identity document is not valid JSON".into()))?;
    if parsed.instance_id.trim().is_empty() {
        return Err(IdentityError::Invalid(
            "identity document carries no instanceId".into(),
        ));
    }
    if let Some(expiration) = &parsed.expiration {
        let expiry = chrono::DateTime::parse_from_rfc3339(expiration).map_err(|_| {
            IdentityError::Invalid("identity document expiration is not RFC 3339".into())
        })?;
        if expiry <= now {
            return Err(IdentityError::Invalid(
                "identity document has expired".into(),
            ));
        }
    }
    let signature = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        signature_b64.trim(),
    )
    .map_err(|_| IdentityError::Invalid("signature is not valid base64".into()))?;
    let certs = certificates.certificates()?;
    if certs.is_empty() {
        return Err(IdentityError::NotConfigured(
            "no AWS instance identity certificates are configured \
             (set LIBREDEV_AWS_IDENTITY_CA_DIR)"
                .into(),
        ));
    }
    let prehash = DigestKind::Sha256.hash(document.as_bytes());
    let signature = rsa::pkcs1v15::Signature::try_from(signature.as_slice())
        .map_err(|_| IdentityError::Invalid("signature is not a valid RSA signature".into()))?;
    let verified = certs.iter().any(|cert| {
        VerifyingKey::<sha2::Sha256>::new(cert.public_key().clone())
            .verify_prehash(&prehash, &signature)
            .is_ok()
    });
    if verified {
        Ok(parsed.instance_id)
    } else {
        Err(IdentityError::Invalid(
            "signature does not verify under any trusted AWS certificate".into(),
        ))
    }
}
