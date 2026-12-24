//! Minimal PKCS#7 `SignedData` parsing and verification for Azure instance
//! identity tokens.
//!
//! Azure IMDS hands out the identity JSON wrapped in a DER PKCS#7 `SignedData`
//! envelope (RFC 2315 §9) signed by a `*.metadata.azure.*` certificate. This
//! is not a general CMS stack: exactly one signer, `data` encapsulated
//! content, RSA PKCS#1 v1.5 signatures over SHA-2 digests, and SHA-2-only
//! digest algorithms. Everything else fails closed.
//!
//! Verification steps, mirroring what the reference (Go) lane proves before
//! trusting the payload:
//!
//! 1. the encapsulated content digest matches the `messageDigest` signed
//!    attribute (when present), so the signer attested this exact payload;
//! 2. the signer-info signature verifies under the signing certificate:
//!    over the DER-reencoded `signedAttrs` `SET` when present (the classic
//!    `[0] IMPLICIT` → `SET` retag), otherwise directly over the content
//!    digest;
//! 3. the signer identifier (issuer + serial) resolves to exactly one
//!    certificate in the envelope; and
//! 4. chain validation to a pinned root happens in the caller
//!    ([`super::certs::verify_chain`]) once the leaf is known.

use super::certs::{CertError, IdentityCert, minimal_magnitude};
use super::der::{DerError, DerReader, DigestKind, TAG_OCTET_STRING, oid};

/// `signedData` (1.2.840.113549.1.7.2).
const OID_SIGNED_DATA: &[u32] = &[1, 2, 840, 113_549, 1, 7, 2];
/// `data` (1.2.840.113549.1.7.1).
const OID_DATA: &[u32] = &[1, 2, 840, 113_549, 1, 7, 1];
/// `messageDigest` (1.2.840.113549.1.9.4).
const OID_MESSAGE_DIGEST: &[u32] = &[1, 2, 840, 113_549, 1, 9, 4];
/// `rsaEncryption` (1.2.840.113549.1.1.1).
const RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113_549, 1, 1, 1];

#[derive(Debug)]
pub(crate) enum Pkcs7Error {
    Der(DerError),
    Malformed(&'static str),
    Signature(String),
    Cert(CertError),
}

impl std::fmt::Display for Pkcs7Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Der(error) => write!(formatter, "invalid PKCS#7 DER: {error}"),
            Self::Malformed(what) => write!(formatter, "invalid PKCS#7 structure: {what}"),
            Self::Signature(what) => write!(formatter, "PKCS#7 signature invalid: {what}"),
            Self::Cert(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for Pkcs7Error {}

impl From<DerError> for Pkcs7Error {
    fn from(error: DerError) -> Self {
        Self::Der(error)
    }
}

impl From<CertError> for Pkcs7Error {
    fn from(error: CertError) -> Self {
        Self::Cert(error)
    }
}

/// A parsed, not-yet-verified `SignedData` envelope.
#[derive(Debug)]
pub(crate) struct SignedData<'a> {
    /// The encapsulated payload bytes (Azure: the identity JSON).
    pub(crate) content: &'a [u8],
    /// Certificates embedded in the envelope, raw DER.
    pub(crate) certificates: Vec<&'a [u8]>,
    signer: SignerInfo<'a>,
}

#[derive(Debug)]
struct SignerInfo<'a> {
    issuer_der: &'a [u8],
    serial: Vec<u8>,
    digest: DigestKind,
    /// Raw bytes of the signed-attributes *content* (inside the
    /// `[0] IMPLICIT` wrapper), when present.
    signed_attrs: Option<&'a [u8]>,
    signature: &'a [u8],
}

impl<'a> SignedData<'a> {
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, Pkcs7Error> {
        let mut outer = DerReader::new(der);
        let content_info = outer.expect_sequence_content()?;
        outer.finish()?;
        let mut info = DerReader::new(content_info);
        let content_type = info.expect_oid()?;
        if content_type != &oid(OID_SIGNED_DATA)[2..] {
            return Err(Pkcs7Error::Malformed("content type is not signedData"));
        }
        let mut sd = info.expect_explicit(0)?;
        info.finish()?;

        let _version = sd.expect_integer()?;
        let _digest_algorithms = sd.expect(0x31 /* SET */)?;
        let encap = sd.expect_sequence_content()?;
        let mut encap_reader = DerReader::new(encap);
        let econtent_type = encap_reader.expect_oid()?;
        if econtent_type != &oid(OID_DATA)[2..] {
            return Err(Pkcs7Error::Malformed(
                "encapsulated content type is not data",
            ));
        }
        let content = if encap_reader.peek_tag() == Some(0xA0) {
            let wrapper = encap_reader.expect(0xA0)?;
            let mut wrapper_reader = DerReader::new(wrapper.value);
            let payload = wrapper_reader.expect_octet_string()?;
            wrapper_reader.finish()?;
            payload
        } else {
            // Detached signature: Azure never uses it, and an empty payload
            // would sail through every downstream JSON parse as a surprise.
            return Err(Pkcs7Error::Malformed("detached content is not accepted"));
        };
        encap_reader.finish()?;

        let mut certificates = Vec::new();
        if sd.peek_tag() == Some(0xA0) {
            let certs = sd.expect(0xA0)?;
            let mut cert_reader = DerReader::new(certs.value);
            while !cert_reader.is_empty() {
                certificates.push(cert_reader.read_raw()?);
            }
        }
        if sd.peek_tag() == Some(0xA1) {
            let _crls = sd.expect(0xA1)?;
        }
        let signer_infos = sd.expect_sequence_content()?;
        let mut signers = DerReader::new(signer_infos);
        let signer_tlv = signers
            .read_tlv()
            .map_err(|_| Pkcs7Error::Malformed("no signers in signerInfos"))?;
        if !signers.is_empty() {
            return Err(Pkcs7Error::Malformed("multiple signers are not accepted"));
        }
        sd.finish()?;

        let mut signer = DerReader::new(signer_tlv.value);
        let _si_version = signer.expect_integer()?;
        let issuer_and_serial = signer.expect_sequence_content()?;
        let mut ids = DerReader::new(issuer_and_serial);
        let issuer_der = ids.read_raw()?;
        let serial = minimal_magnitude(ids.expect_integer()?).to_vec();
        let digest = {
            let alg = signer.expect_sequence_content()?;
            let mut alg = DerReader::new(alg);
            DigestKind::from_oid(alg.expect_oid()?).ok_or(Pkcs7Error::Malformed(
                "signer digest algorithm is not SHA-2",
            ))?
        };
        let signed_attrs = if signer.peek_tag() == Some(0xA0) {
            Some(signer.expect(0xA0)?.value)
        } else {
            None
        };
        // The digest-encryption algorithm must be rsaEncryption: PSS and any
        // other scheme fail closed.
        let digest_encryption = {
            let alg = signer.expect_sequence_content()?;
            let mut alg = DerReader::new(alg);
            alg.expect_oid()?
        };
        if digest_encryption != &oid(RSA_ENCRYPTION)[2..] {
            return Err(Pkcs7Error::Malformed(
                "digest encryption algorithm is not rsaEncryption",
            ));
        }
        let signature = signer.expect_octet_string()?;
        // Unsigned attributes may follow; nothing in this lane consumes them.

        Ok(Self {
            content,
            certificates,
            signer: SignerInfo {
                issuer_der,
                serial,
                digest,
                signed_attrs,
                signature,
            },
        })
    }

    /// Locate the signing certificate: exactly one embedded certificate must
    /// match the signer's issuer+serial, and it must carry an RSA key.
    pub(crate) fn signing_certificate(&self) -> Result<IdentityCert, Pkcs7Error> {
        let mut matches = self
            .certificates
            .iter()
            .map(|der| IdentityCert::from_der(der))
            .filter_map(Result::ok)
            .filter(|cert| {
                cert.issuer_der() == self.signer.issuer_der && cert.serial() == self.signer.serial
            });
        let leaf = matches.next().ok_or(Pkcs7Error::Malformed(
            "signer certificate is not embedded in the envelope",
        ))?;
        if matches.next().is_some() {
            return Err(Pkcs7Error::Malformed(
                "duplicate signer certificates in the envelope",
            ));
        }
        Ok(leaf)
    }

    /// Verify the signer-info signature under `leaf` and check the
    /// `messageDigest` attribute against the encapsulated content.
    pub(crate) fn verify_signature_with(&self, leaf: &IdentityCert) -> Result<(), Pkcs7Error> {
        let signer = &self.signer;
        let to_be_signed = match signer.signed_attrs {
            Some(attrs) => {
                // The digest covers the attributes as a SET OF; the envelope
                // stored them under the [0] IMPLICIT tag, so re-tag 0xA0 →
                // 0x31 with the identical content.
                let mut encoded = Vec::with_capacity(attrs.len() + 8);
                der_write_set_content(&mut encoded, attrs);
                encoded
            }
            None => self.content.to_vec(),
        };
        if let Some(attrs) = signer.signed_attrs {
            let expected = signer.digest.hash(self.content);
            let found = find_message_digest(attrs).ok_or(Pkcs7Error::Malformed(
                "signed attributes carry no messageDigest",
            ))?;
            if found != expected {
                return Err(Pkcs7Error::Signature(
                    "messageDigest does not match the encapsulated content".into(),
                ));
            }
        }
        leaf.verify_sha2(signer.digest, &to_be_signed, signer.signature)
            .map_err(|error| Pkcs7Error::Signature(error.to_string()))
    }
}

/// Append `content` to `out` as a `SET` (0x31) TLV of the given content bytes.
fn der_write_set_content(out: &mut Vec<u8>, content: &[u8]) {
    out.push(0x31);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        out.push(0x80 | (8 - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
    out.extend_from_slice(content);
}

/// Scan a signed-attributes content region for the `messageDigest`
/// attribute's octet payload.
fn find_message_digest(attrs_content: &[u8]) -> Option<&[u8]> {
    let mut reader = DerReader::new(attrs_content);
    while let Ok(attribute) = reader.expect_sequence_content() {
        let mut attr = DerReader::new(attribute);
        let Ok(oid_body) = attr.expect_oid() else {
            continue;
        };
        if oid_body != &oid(OID_MESSAGE_DIGEST)[2..] {
            continue;
        }
        let Ok(values) = attr.expect(0x31) else {
            continue;
        };
        let mut values_reader = DerReader::new(values.value);
        // Attribute values are a SET containing one DER value; the digest is
        // stored directly as an OCTET STRING (or, in the wild, wrapped once
        // more — accept one nesting level before giving up).
        let raw = values_reader.read_tlv().ok()?;
        if raw.tag == TAG_OCTET_STRING {
            return Some(raw.value);
        }
        let mut nested = DerReader::new(raw.value);
        if let Ok(inner) = nested.expect_octet_string() {
            return Some(inner);
        }
    }
    None
}

/// Convenience: parse + locate signer + verify signature, returning the
/// verified payload and the signing leaf (chain validation is the caller's).
#[cfg(test)]
pub(crate) fn verify_envelope(der: &[u8]) -> Result<(Vec<u8>, IdentityCert), Pkcs7Error> {
    let parsed = SignedData::parse(der)?;
    let leaf = parsed.signing_certificate()?;
    parsed.verify_signature_with(&leaf)?;
    Ok((parsed.content.to_vec(), leaf))
}
