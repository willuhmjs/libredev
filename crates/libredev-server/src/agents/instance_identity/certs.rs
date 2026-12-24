//! X.509 material shared by the AWS and Azure identity verifiers: PEM/DER
//! parsing, RSA public-key extraction, chain validation against pinned
//! roots, and signer common-name gating.
//!
//! Chain validation is deliberately narrow (this is a purpose-built
//! verifier, not a browser stack): a chain is a sequence of certificates
//! where each link's `issuer` DER equals its parent's `subject` DER, each
//! link's signature verifies under the parent's RSA key, every link is
//! time-valid at the verification instant, and every parent asserts
//! `basicConstraints CA:TRUE`. The walk terminates at a self-signed
//! certificate that must byte-match one of the pinned roots. Only
//! RSA-signed links with SHA-2 digests verify; ECDSA chains fail closed
//! with an explicit error rather than silently downgrading.
//!
//! The TBS (to-be-signed) bytes are re-split from the certificate DER with
//! this module's own [`super::der`] reader rather than trusted to the
//! parser's internal field: the signed region is exactly the first
//! `SEQUENCE` inside the certificate `SEQUENCE`.

use std::sync::OnceLock;

use regex::Regex;
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::pkcs1v15::VerifyingKey;
use rsa::signature::hazmat::PrehashVerifier as _;
use x509_parser::prelude::FromDer as _;

use super::der::{DerError, DerReader, DigestKind, oid};

/// `rsaEncryption` (1.2.840.113549.1.1.1) as DER content octets, for
/// SPKI/algorithm comparisons against the parser's raw OID bodies.
fn rsa_encryption_oid() -> &'static [u8] {
    use std::sync::OnceLock;
    static OID: OnceLock<Vec<u8>> = OnceLock::new();
    &OID.get_or_init(|| oid(&[1, 2, 840, 113_549, 1, 1, 1]))[2..]
}

/// Maximum issuer hops between a leaf and a pinned root (root plus one to
/// two issuing authorities is the real-world shape; deeper chains are
/// treated as hostile).
const MAX_CHAIN_DEPTH: usize = 6;

#[derive(Debug)]
pub(crate) enum CertError {
    Parse(String),
    /// The certificate (or an expected key type) is not usable here.
    Unsupported(String),
    Chain(String),
    Der(DerError),
}

impl std::fmt::Display for CertError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(what) => write!(formatter, "invalid certificate: {what}"),
            Self::Unsupported(what) => write!(formatter, "unsupported certificate: {what}"),
            Self::Chain(what) => write!(formatter, "certificate chain invalid: {what}"),
            Self::Der(what) => write!(formatter, "invalid certificate DER: {what}"),
        }
    }
}

impl std::error::Error for CertError {}

impl From<DerError> for CertError {
    fn from(error: DerError) -> Self {
        Self::Der(error)
    }
}

/// A parsed X.509 certificate retaining its DER bytes. The RSA key is
/// extracted eagerly: every use of this lane needs an RSA verifier, so a
/// non-RSA certificate is rejected at load, never mid-verify.
#[derive(Clone)]
pub(crate) struct IdentityCert {
    der: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_der: Vec<u8>,
    serial: Vec<u8>,
    not_before: i64,
    not_after: i64,
    common_name: Option<String>,
    public_key: rsa::PublicKey,
    self_signed: bool,
}

impl std::fmt::Debug for IdentityCert {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityCert")
            .field("subject", &self.common_name)
            .field("serial", &hex_serial(&self.serial))
            .finish_non_exhaustive()
    }
}

fn hex_serial(serial: &[u8]) -> String {
    serial
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

/// Strip DER integer sign/leading zero padding down to a minimal unsigned
/// magnitude so a SignerInfo serial and a certificate serial compare on
/// value, not encoding.
#[must_use]
pub(crate) fn minimal_magnitude(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if *first == 0 && !(rest.len() == 1 && rest[0] & 0x80 != 0) {
            bytes = rest;
        } else {
            break;
        }
    }
    if bytes == [0] { &[] } else { bytes }
}

impl IdentityCert {
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, CertError> {
        let (_rest, cert) = x509_parser::prelude::X509Certificate::from_der(der)
            .map_err(|error| CertError::Parse(error.to_string()))?;
        // Defensive re-split: the signed region must be structurally present
        // even though x509-parser already accepted the outer sequence.
        let _ = first_child_raw(der)?;
        let public_key = rsa_public_key(&cert)?;
        let issuer_der = cert.tbs_certificate.issuer.as_raw().to_vec();
        let subject_der = cert.tbs_certificate.subject.as_raw().to_vec();
        let serial = minimal_magnitude(cert.tbs_certificate.raw_serial()).to_vec();
        let common_name = cert
            .tbs_certificate
            .subject
            .iter_attributes()
            .find(|attribute| {
                attribute.attr_type() == &x509_parser::oid_registry::OID_X509_COMMON_NAME
            })
            .and_then(|attribute| attribute.as_str().ok())
            .map(str::to_owned);
        let self_signed = issuer_der == subject_der;
        Ok(Self {
            der: der.to_vec(),
            issuer_der,
            subject_der,
            serial,
            not_before: cert.tbs_certificate.validity.not_before.timestamp(),
            not_after: cert.tbs_certificate.validity.not_after.timestamp(),
            common_name,
            public_key,
            self_signed,
        })
    }

    /// Load every certificate from a concatenated PEM bundle, or from a
    /// bare DER blob. An empty parse result is a configuration error.
    pub(crate) fn from_pem_bundle(bundle: &[u8]) -> Result<Vec<Self>, CertError> {
        let mut certs = Vec::new();
        let mut saw_pem = false;
        let mut reader = std::io::BufReader::new(bundle);
        while let Some(block) =
            rustls_pemfile::read_one(&mut reader).map_err(|e| CertError::Parse(e.to_string()))?
        {
            if let rustls_pemfile::Item::X509Certificate(der) = block {
                saw_pem = true;
                certs.push(Self::from_der(&der)?);
            }
        }
        if !saw_pem {
            certs.push(Self::from_der(bundle)?);
        }
        if certs.is_empty() {
            return Err(CertError::Parse("bundle contains no certificates".into()));
        }
        Ok(certs)
    }

    #[must_use]
    pub(crate) fn serial(&self) -> &[u8] {
        &self.serial
    }

    #[must_use]
    pub(crate) fn issuer_der(&self) -> &[u8] {
        &self.issuer_der
    }

    #[must_use]
    pub(crate) fn subject_der(&self) -> &[u8] {
        &self.subject_der
    }

    #[must_use]
    pub(crate) fn common_name(&self) -> Option<&str> {
        self.common_name.as_deref()
    }

    #[must_use]
    pub(crate) fn is_self_signed(&self) -> bool {
        self.self_signed
    }

    #[must_use]
    pub(crate) fn public_key(&self) -> &rsa::PublicKey {
        &self.public_key
    }

    /// Verify `message`'s digest under this certificate's RSA key.
    pub(crate) fn verify_sha2(
        &self,
        kind: super::der::DigestKind,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CertError> {
        verify_rsa_sha2(&self.public_key, kind, &kind.hash(message), signature)
    }

    /// Verify that `child` was issued by this certificate at time `now`:
    /// name binding, `CA:TRUE` here, child time validity, and a signature
    /// check of the child's TBS bytes under this key.
    pub(crate) fn issued(&self, child: &Self, now: i64) -> Result<(), CertError> {
        if self.subject_der != child.issuer_der {
            return Err(CertError::Chain(format!(
                "issuer name mismatch for serial {}",
                hex_serial(&child.serial)
            )));
        }
        if !self.is_ca() {
            return Err(CertError::Chain(
                "issuer is not a CA (basicConstraints CA:TRUE missing)".into(),
            ));
        }
        if now < child.not_before || now > child.not_after {
            return Err(CertError::Chain(format!(
                "certificate serial {} is outside its validity window",
                hex_serial(&child.serial)
            )));
        }
        let kind = child.signature_kind()?;
        let tbs = first_child_raw(&child.der)?;
        let signature: Vec<u8> = {
            let (_rest, cert) = x509_parser::prelude::X509Certificate::from_der(&child.der)
                .map_err(|error| CertError::Parse(error.to_string()))?;
            cert.signature_value.data.to_vec()
        };
        self.verify_sha2(kind, tbs, &signature)
    }

    fn is_ca(&self) -> bool {
        let Ok((_rest, cert)) = x509_parser::prelude::X509Certificate::from_der(&self.der) else {
            return false;
        };
        cert.basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|extension| extension.value.ca)
    }

    fn signature_kind(&self) -> Result<DigestKind, CertError> {
        let (_rest, cert) = x509_parser::prelude::X509Certificate::from_der(&self.der)
            .map_err(|error| CertError::Parse(error.to_string()))?;
        let algorithm = cert.signature_algorithm.algorithm.as_bytes();
        // Certificates sign with the `rsassaWithSha2` family
        // (1.2.840.113549.1.1.11/12/13); accept the bare digest OIDs too as
        // a defensive courtesy. Anything else (SHA-1, PSS, ECDSA) fails
        // closed.
        let digest_for = |signature_oid: &[u32], kind: DigestKind| {
            (algorithm == &oid(kind.oid_arcs())[2..] || algorithm == &oid(signature_oid)[2..])
                .then_some(kind)
        };
        digest_for(&[1, 2, 840, 113_549, 1, 1, 11], DigestKind::Sha256)
            .or_else(|| digest_for(&[1, 2, 840, 113_549, 1, 1, 12], DigestKind::Sha384))
            .or_else(|| digest_for(&[1, 2, 840, 113_549, 1, 1, 13], DigestKind::Sha512))
            .ok_or_else(|| {
                CertError::Unsupported(
                    "certificate signature algorithm is not SHA-2 over RSA".into(),
                )
            })
    }
}

/// The raw bytes of the first child TLV inside a certificate `SEQUENCE`:
/// exactly the TBS region covered by the certificate signature.
fn first_child_raw(der: &[u8]) -> Result<&[u8], CertError> {
    let mut outer = DerReader::new(der);
    let content = outer.expect_sequence_content()?;
    let mut inner = DerReader::new(content);
    Ok(inner.read_raw()?)
}

/// Verify an RSASSA-PKCS1-v1_5 signature over a pre-hashed message.
pub(crate) fn verify_rsa_sha2(
    public_key: &rsa::PublicKey,
    kind: super::der::DigestKind,
    prehash: &[u8],
    signature: &[u8],
) -> Result<(), CertError> {
    let signature = rsa::pkcs1v15::Signature::try_from(signature)
        .map_err(|error| CertError::Unsupported(format!("signature encoding: {error}")))?;
    let outcome = match kind {
        super::der::DigestKind::Sha256 => VerifyingKey::<sha2::Sha256>::new(public_key.clone())
            .verify_prehash(prehash, &signature),
        super::der::DigestKind::Sha384 => VerifyingKey::<sha2::Sha384>::new(public_key.clone())
            .verify_prehash(prehash, &signature),
        super::der::DigestKind::Sha512 => VerifyingKey::<sha2::Sha512>::new(public_key.clone())
            .verify_prehash(prehash, &signature),
    };
    outcome.map_err(|_| CertError::Chain("signature does not verify".into()))
}

/// Extract the RSA public key from a parsed certificate.
fn rsa_public_key(
    cert: &x509_parser::prelude::X509Certificate<'_>,
) -> Result<rsa::PublicKey, CertError> {
    let spki = &cert.tbs_certificate.subject_pki;
    if spki.algorithm.oid().as_bytes() != rsa_encryption_oid() {
        return Err(CertError::Unsupported(
            "certificate key algorithm is not rsaEncryption".into(),
        ));
    }
    let bitstring: &[u8] = spki.subject_public_key.data.as_ref();
    rsa::PublicKey::from_pkcs1_der(bitstring)
        .map_err(|error| CertError::Parse(format!("RSA public key: {error}")))
}

/// Validate `leaf` against `pinned_roots`. `intermediates` carries
/// candidate issuers (e.g. certificates embedded in a PKCS#7 envelope or
/// configured at the deployment); the pinned roots themselves are also
/// candidates so a directly-root-signed leaf chains in one hop.
pub(crate) fn verify_chain(
    leaf: &IdentityCert,
    intermediates: &[IdentityCert],
    pinned_roots: &[IdentityCert],
    now: i64,
) -> Result<(), CertError> {
    if now < leaf.not_before || now > leaf.not_after {
        return Err(CertError::Chain(
            "signing certificate is outside its validity window".into(),
        ));
    }
    let mut current = leaf;
    for depth in 0..=MAX_CHAIN_DEPTH {
        if current.is_self_signed() {
            if pinned_roots.iter().any(|root| root.der == current.der) {
                return Ok(());
            }
            return Err(CertError::Chain(format!(
                "self-signed certificate at chain depth {depth} is not a pinned root"
            )));
        }
        let parent = intermediates
            .iter()
            .chain(pinned_roots.iter())
            .find(|candidate| {
                candidate.subject_der == current.issuer_der
                    && candidate.issued(current, now).is_ok()
            })
            .ok_or_else(|| {
                CertError::Chain(format!(
                    "no trusted issuer found for certificate at chain depth {depth}"
                ))
            })?;
        if std::ptr::eq(parent, current) {
            return Err(CertError::Chain(
                "certificate cites itself as issuer".into(),
            ));
        }
        current = parent;
    }
    Err(CertError::Chain("certificate chain too deep".into()))
}

/// Azure instance-identity signer common names:
/// `^(.*\.)?metadata\.(azure\.(com|us|cn)|microsoftazure\.de)$`
/// (the documented per-cloud instance-metadata hostnames).
#[must_use]
pub(crate) fn azure_signer_cn_allowed(common_name: Option<&str>) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let regex = PATTERN.get_or_init(|| {
        Regex::new(r"^(.*\.)?metadata\.(azure\.(com|us|cn)|microsoftazure\.de)$")
            .expect("static regex compiles")
    });
    common_name.is_some_and(|name| regex.is_match(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_magnitude_strips_sign_padding() {
        assert_eq!(minimal_magnitude(&[0x00, 0x01, 0x02]), &[0x01, 0x02]);
        assert_eq!(minimal_magnitude(&[0x00, 0x80]), &[0x00, 0x80]);
        assert_eq!(minimal_magnitude(&[0x00]), &[] as &[u8]);
        assert_eq!(minimal_magnitude(&[0x9A]), &[0x9A]);
    }

    #[test]
    fn azure_common_name_gating() {
        assert!(azure_signer_cn_allowed(Some("metadata.azure.com")));
        assert!(azure_signer_cn_allowed(Some("metadata.azure.us")));
        assert!(azure_signer_cn_allowed(Some("metadata.azure.cn")));
        assert!(azure_signer_cn_allowed(Some("metadata.microsoftazure.de")));
        assert!(azure_signer_cn_allowed(Some("region.metadata.azure.com")));
        assert!(!azure_signer_cn_allowed(Some(
            "metadata.azure.com.evil.test"
        )));
        assert!(!azure_signer_cn_allowed(Some("metadata.evil.com")));
        assert!(!azure_signer_cn_allowed(Some("metadata.azure.evil.com")));
        assert!(!azure_signer_cn_allowed(None));
        assert!(!azure_signer_cn_allowed(Some("metadataazure.com")));
    }
}
