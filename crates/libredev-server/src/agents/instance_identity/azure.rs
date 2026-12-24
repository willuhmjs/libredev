//! Azure instance-identity (IMDS `identity` endpoint) validation.
//!
//! The payload is a DER PKCS#7 `SignedData` envelope (base64) wrapping the
//! identity JSON, signed by a certificate whose common name must match the
//! documented instance-metadata hostnames. Validation (mirroring the
//! reference lane):
//!
//! 1. parse and verify the envelope under the embedded signer certificate
//!    ([`super::pkcs7`]);
//! 2. gate the signer common name to `^(.*\.)?metadata\.(azure\.(com|us|cn)|microsoftazure\.de)$`;
//! 3. chain the signer to a pinned root (configured roots plus envelope /
//!    configured intermediates), at the verification instant;
//! 4. parse the verified payload and require a non-empty `vmId` — that is
//!    the instance id — plus, as a replay hardening, a payload `exp` that
//!    has not passed when present.
//!
//! Trust roots come from `LIBREDEV_AZURE_IDENTITY_CA_DIR`; with none
//! configured the exchange refuses with 503. (The reference embeds
//! Microsoft's issuing intermediates; supplying them is a deployment data
//! task, tracked in the lane report.)

use std::path::PathBuf;
use std::sync::OnceLock;

use super::IdentityError;
use super::certs::{CertError, IdentityCert, azure_signer_cn_allowed, verify_chain};
use super::pkcs7;

/// Environment variable naming the directory of trusted Azure roots.
pub const AZURE_IDENTITY_CA_DIR_ENV: &str = "LIBREDEV_AZURE_IDENTITY_CA_DIR";

/// Resolved Azure trust material: pinned roots plus extra intermediates that
/// are trusted to appear mid-chain even when the envelope omits them.
pub(crate) trait AzureIdentityCertificates: Send + Sync + std::fmt::Debug {
    fn roots(&self) -> Result<Vec<IdentityCert>, IdentityError>;
    fn intermediates(&self) -> Vec<IdentityCert> {
        Vec::new()
    }
}

#[derive(Debug)]
pub(crate) struct DirectoryAzureCertificates {
    roots_dir: PathBuf,
    intermediates_dir: Option<PathBuf>,
    roots: OnceLock<Result<Vec<IdentityCert>, String>>,
    intermediates: OnceLock<Vec<IdentityCert>>,
}

impl DirectoryAzureCertificates {
    pub(crate) fn new(roots_dir: impl Into<PathBuf>, intermediates_dir: Option<PathBuf>) -> Self {
        Self {
            roots_dir: roots_dir.into(),
            intermediates_dir,
            roots: OnceLock::new(),
            intermediates: OnceLock::new(),
        }
    }
}

impl AzureIdentityCertificates for DirectoryAzureCertificates {
    fn roots(&self) -> Result<Vec<IdentityCert>, IdentityError> {
        let cached = self
            .roots
            .get_or_init(|| load_dir(&self.roots_dir).map_err(|error| error.to_string()));
        cached.clone().map_err(|message| {
            IdentityError::NotConfigured(format!("Azure identity root store unreadable: {message}"))
        })
    }

    fn intermediates(&self) -> Vec<IdentityCert> {
        let Some(dir) = &self.intermediates_dir else {
            return Vec::new();
        };
        self.intermediates
            .get_or_init(|| load_dir(dir).unwrap_or_default())
            .clone()
    }
}

fn load_dir(dir: &PathBuf) -> Result<Vec<IdentityCert>, CertError> {
    let mut certs = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|error| CertError::Parse(error.to_string()))? {
        let entry = entry.map_err(|error| CertError::Parse(error.to_string()))?;
        let bytes =
            std::fs::read(entry.path()).map_err(|error| CertError::Parse(error.to_string()))?;
        certs.extend(IdentityCert::from_pem_bundle(&bytes)?);
    }
    Ok(certs)
}

#[derive(Debug)]
#[allow(dead_code)] // exercised by unit tests; usable for boot-time injection
pub(crate) struct StaticAzureCertificates {
    pub(crate) roots: Vec<IdentityCert>,
    pub(crate) intermediates: Vec<IdentityCert>,
}

/// Fail-closed default when `AZURE_IDENTITY_CA_DIR_ENV` is unset.
#[derive(Debug)]
pub(crate) struct UnconfiguredAzureCertificates;

impl AzureIdentityCertificates for UnconfiguredAzureCertificates {
    fn roots(&self) -> Result<Vec<IdentityCert>, IdentityError> {
        Ok(Vec::new())
    }
}

impl AzureIdentityCertificates for StaticAzureCertificates {
    fn roots(&self) -> Result<Vec<IdentityCert>, IdentityError> {
        Ok(self.roots.clone())
    }

    fn intermediates(&self) -> Vec<IdentityCert> {
        self.intermediates.clone()
    }
}

#[derive(Debug, serde::Deserialize)]
struct AzurePayload {
    #[serde(rename = "vmId")]
    vm_id: String,
    #[serde(default)]
    exp: Option<i64>,
    #[allow(dead_code)]
    #[serde(default)]
    sub: Option<String>,
}

/// Validate a base64 PKCS#7 envelope; returns the VM id.
pub(crate) fn validate_identity(
    certificates: &dyn AzureIdentityCertificates,
    signature_b64: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<String, IdentityError> {
    let envelope = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        signature_b64.trim(),
    )
    .map_err(|_| IdentityError::Invalid("signature is not valid base64".into()))?;
    let parsed = pkcs7::SignedData::parse(&envelope)
        .map_err(|error| IdentityError::Invalid(error.to_string()))?;
    let leaf = parsed
        .signing_certificate()
        .map_err(|error| IdentityError::Invalid(error.to_string()))?;
    if !azure_signer_cn_allowed(leaf.common_name()) {
        return Err(IdentityError::Invalid(
            "signer common name is not an Azure instance-metadata signer".into(),
        ));
    }
    parsed
        .verify_signature_with(&leaf)
        .map_err(|error| IdentityError::Invalid(error.to_string()))?;
    let roots = certificates.roots()?;
    if roots.is_empty() {
        return Err(IdentityError::NotConfigured(
            "no Azure identity root certificates are configured \
             (set LIBREDEV_AZURE_IDENTITY_CA_DIR)"
                .into(),
        ));
    }
    let envelope_certs: Vec<IdentityCert> = parsed
        .certificates
        .iter()
        .filter_map(|der| IdentityCert::from_der(der).ok())
        .collect();
    let intermediates: Vec<IdentityCert> = certificates
        .intermediates()
        .into_iter()
        .chain(envelope_certs)
        .collect();
    verify_chain(&leaf, &intermediates, &roots, now.timestamp())
        .map_err(|error| IdentityError::Invalid(error.to_string()))?;

    let payload: AzurePayload = serde_json::from_slice(parsed.content)
        .map_err(|_| IdentityError::Invalid("identity payload is not valid JSON".into()))?;
    if payload.vm_id.trim().is_empty() {
        return Err(IdentityError::Invalid(
            "identity payload carries no vmId".into(),
        ));
    }
    if let Some(exp) = payload.exp {
        if exp <= now.timestamp() {
            return Err(IdentityError::Invalid(
                "identity payload has expired".into(),
            ));
        }
    }
    Ok(payload.vm_id)
}
