//! Unit tests for the instance-identity verifiers, driven by *real*
//! cryptography: the `rsa` crate generates keys and RSA PKCS#1 v1.5
//! signatures over SHA-256, this lane's DER writer assembles X.509
//! certificates and PKCS#7 `SignedData` envelopes, and the verifiers parse
//! them back through the exact code paths production runs. Nothing is
//! mocked at the crypto layer — the only injection points are the trust
//! stores and the JWKS source, which is where the production seams live.

use base64::Engine as _;
use rsa::pkcs1::EncodeRsaPublicKey as _;
use rsa::pkcs1v15::SigningKey as Pkcs1SigningKey;
use rsa::signature::{SignatureEncoding as _, Signer as _};

use super::aws::{self, StaticAwsCertificates};
use super::azure::{self, StaticAzureCertificates};
use super::certs::{CertError, IdentityCert, verify_chain};
use super::der::{
    DigestKind, bit_string, context, integer, null, octet_string, oid, sequence, set, write_tlv,
};
use super::gcp::{self, JwkKey, StaticJwksSource};
use super::pkcs7;
use super::{IdentityError, IdentityReject};

// --------------------------------------------------------------------------
// testkit: RSA keys, hand-built X.509 certificates, PKCS#7 envelopes
// --------------------------------------------------------------------------

/// Test key size. 1024-bit keeps the suite fast under the pure-Rust
/// backend; production AWS region certs are historically 1024-bit too, so
/// this also proves the `rsa` verifier handles the legacy size.
const TEST_BITS: usize = 1024;

/// `rsa` 0.10 accepts any `rand_core::TryCryptoRng`; the workspace
/// `getrandom` build does not expose its `SysRng`, so adapt `fill` here.
#[derive(Default)]
struct SystemRng;

impl rsa::rand_core::TryRng for SystemRng {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst)
    }
}

impl rsa::rand_core::TryCryptoRng for SystemRng {}

fn generate_key() -> rsa::PrivateKey {
    rsa::PrivateKey::new(&mut SystemRng::default(), TEST_BITS).expect("rsa keygen")
}

fn pkcs1_der(public: &rsa::PublicKey) -> Vec<u8> {
    public
        .to_pkcs1_der()
        .expect("pkcs1 encode")
        .as_bytes()
        .to_vec()
}

/// `UTCTime` content octets (`YYMMDDHHMMSSZ`).
fn utctime(when: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    when.format("%y%m%d%H%M%SZ").to_string().into_bytes()
}

fn validity(
    not_before: chrono::DateTime<chrono::Utc>,
    not_after: chrono::DateTime<chrono::Utc>,
) -> Vec<u8> {
    let mut before = Vec::new();
    write_tlv(&mut before, 0x17, &utctime(not_before));
    let mut after = Vec::new();
    write_tlv(&mut after, 0x17, &utctime(not_after));
    sequence(&[&before, &after])
}

/// A single-RDN distinguished name `CN=<cn>`.
fn name_cn(cn: &str) -> Vec<u8> {
    let mut utf8 = Vec::new();
    write_tlv(&mut utf8, 0x0C, cn.as_bytes()); // UTF8String
    sequence(&[&set(&[&sequence(&[&oid(&[2, 5, 4, 3]), &utf8])])])
}

fn sha256_with_rsa() -> Vec<u8> {
    sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 11]), &null()])
}

fn rsa_encryption_spki(pkcs1: &[u8]) -> Vec<u8> {
    sequence(&[
        &sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 1]), &null()]),
        &bit_string(pkcs1),
    ])
}

fn boolean(value: bool) -> Vec<u8> {
    vec![0x01, 0x01, if value { 0xFF } else { 0x00 }]
}

/// `basicConstraints` extension, critical for CAs.
fn basic_constraints(ca: bool) -> Vec<u8> {
    let body = if ca {
        sequence(&[&boolean(true)])
    } else {
        sequence(&[])
    };
    let mut ext: Vec<Vec<u8>> = vec![oid(&[2, 5, 29, 19])];
    if ca {
        ext.push(boolean(true));
    }
    ext.push(octet_string(&body));
    let parts: Vec<&[u8]> = ext.iter().map(Vec::as_slice).collect();
    sequence(&parts)
}

/// A signer identity: RSA private key plus a certificate binding it to a
/// subject name, all DER-encoded by this lane's own writer.
struct TestIdentity {
    key: rsa::PrivateKey,
    cert_der: Vec<u8>,
    pkcs1: Vec<u8>,
    cert: IdentityCert,
}

impl TestIdentity {
    /// Self-signed identity with `CA:FALSE` (the AWS region-cert shape:
    // subject == issuer, no signing authority anywhere).
    fn new(cn: &str) -> Self {
        Self::build(cn, None, day_window(), false)
    }

    /// Self-signed CA (`basicConstraints CA:TRUE`).
    fn ca(cn: &str) -> Self {
        Self::build(cn, None, day_window(), true)
    }

    /// Leaf issued (name- and signature-bound) by `issuer`.
    fn issued(cn: &str, issuer: &TestIdentity) -> Self {
        Self::issued_with_validity(cn, issuer, day_window())
    }

    fn issued_with_validity(
        cn: &str,
        issuer: &TestIdentity,
        validity_window: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
    ) -> Self {
        Self::build(cn, Some(issuer), validity_window, false)
    }

    fn build(
        cn: &str,
        issuer: Option<&TestIdentity>,
        (not_before, not_after): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
        ca: bool,
    ) -> Self {
        let key = generate_key();
        let pkcs1 = pkcs1_der(&key.to_public_key());
        let subject = name_cn(cn);
        let issuer_der = issuer.map_or_else(|| subject.clone(), TestIdentity::cert_der_name);
        let tbs = sequence(&[
            &context(0, &[&integer(&[2])]), // version: v3
            &integer(&[0x40, 0x2a, 0x11, 0x37]),
            &sha256_with_rsa(),
            &issuer_der,
            &validity(not_before, not_after),
            &subject,
            &rsa_encryption_spki(&pkcs1),
            // extensions [3] EXPLICIT Extensions ::= SEQUENCE OF Extension.
            &context(3, &[&sequence(&[&basic_constraints(ca)])]),
        ]);
        // Self-signed identities sign with their own key; issued leaves sign
        // with the issuer's.
        let signing_key: &rsa::PrivateKey = issuer.map_or(&key, |identity| &identity.key);
        let signature = Self::sign_with(signing_key, &tbs);
        let cert_der = sequence(&[&tbs, &sha256_with_rsa(), &bit_string(&signature)]);
        let cert = IdentityCert::from_der(&cert_der).expect("hand-built cert parses");
        Self {
            key,
            cert_der,
            pkcs1,
            cert,
        }
    }

    fn cert_der_name(&self) -> Vec<u8> {
        // Subject name TLV of this certificate (== what children cite as issuer).
        use x509_parser::prelude::{FromDer as _, X509Certificate};
        let (_rest, cert) = X509Certificate::from_der(&self.cert_der).expect("parses");
        cert.tbs_certificate.subject.as_raw().to_vec()
    }

    fn sign_with(key: &rsa::PrivateKey, message: &[u8]) -> Vec<u8> {
        let signer = Pkcs1SigningKey::<sha2::Sha256>::new(key.clone());
        signer.sign(message).to_bytes().to_vec()
    }

    /// PKCS#1 v1.5 signature (SHA-256) with this identity's private key.
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        Self::sign_with(&self.key, message)
    }
}

fn day_window() -> (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) {
    (
        chrono::Utc::now() - chrono::Duration::hours(1),
        chrono::Utc::now() + chrono::Duration::hours(24),
    )
}

fn expired_window() -> (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) {
    (
        chrono::Utc::now() - chrono::Duration::days(4),
        chrono::Utc::now() - chrono::Duration::days(2),
    )
}

// --------------------------------------------------------------------------
// PKCS#7 SignedData assembly (Azure IMDS shape: one signer, signedAttrs
// with content-type + messageDigest).
// --------------------------------------------------------------------------

const OID_CONTENT_TYPE: &[u32] = &[1, 2, 840, 113_549, 1, 9, 3];
const OID_MESSAGE_DIGEST: &[u32] = &[1, 2, 840, 113_549, 1, 9, 4];
const OID_DATA: &[u32] = &[1, 2, 840, 113_549, 1, 7, 1];
const OID_SIGNED_DATA: &[u32] = &[1, 2, 840, 113_549, 1, 7, 2];
const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113_549, 1, 1, 1];

fn algorithm(digest: DigestKind) -> Vec<u8> {
    sequence(&[&oid(digest.oid_arcs()), &null()])
}

fn rsa_encryption_algorithm() -> Vec<u8> {
    sequence(&[&oid(OID_RSA_ENCRYPTION), &null()])
}

/// Signed-attributes content (inside the `[0] IMPLICIT` wrapper):
/// `content-type = data` and `messageDigest = sha2(payload)`.
fn signed_attrs_content(payload: &[u8]) -> Vec<u8> {
    let content_type = sequence(&[&oid(OID_CONTENT_TYPE), &set(&[&oid(OID_DATA)])]);
    let digest = sequence(&[
        &oid(OID_MESSAGE_DIGEST),
        &set(&[&octet_string(&DigestKind::Sha256.hash(payload))]),
    ]);
    [content_type.as_slice(), digest.as_slice()].concat()
}

/// The bytes a SignerInfo signature covers: the signed-attributes content
/// re-encoded as a `SET` (the classic `[0] IMPLICIT` → `SET` retag).
fn signed_attrs_to_be_signed(attrs_content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(attrs_content.len() + 8);
    out.push(0x31);
    write_der_len(&mut out, attrs_content.len());
    out.extend_from_slice(attrs_content);
    out
}

fn write_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
        out.push(0x80 | (8 - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

struct EnvelopeBuilder<'a> {
    payload: &'a [u8],
    signer: &'a TestIdentity,
    signed_attrs: bool,
    wrong_signature: bool,
}

impl<'a> EnvelopeBuilder<'a> {
    fn new(payload: &'a [u8], signer: &'a TestIdentity) -> Self {
        Self {
            payload,
            signer,
            signed_attrs: true,
            wrong_signature: false,
        }
    }

    fn build(self) -> Vec<u8> {
        let attrs = self
            .signed_attrs
            .then(|| signed_attrs_content(self.payload));
        let to_be_signed = match &attrs {
            Some(content) => signed_attrs_to_be_signed(content),
            None => self.payload.to_vec(),
        };
        let mut signature = self.signer.sign(&to_be_signed);
        if self.wrong_signature {
            signature.reverse();
        }
        let signer_info = sequence(&[
            &integer(&[1]),
            &sequence(&[
                self.signer.cert.issuer_der(),
                &integer(self.signer.cert.serial()),
            ]),
            &algorithm(DigestKind::Sha256),
            &match &attrs {
                Some(content) => context(0, &[content]),
                None => Vec::new(),
            },
            &rsa_encryption_algorithm(),
            &octet_string(&signature),
        ]);
        let mut certs_body = Vec::new();
        certs_body.extend_from_slice(&self.signer.cert_der);
        let signed_data = sequence(&[
            &integer(&[1]),
            &set(&[&algorithm(DigestKind::Sha256)]),
            &sequence(&[&oid(OID_DATA), &context(0, &[&octet_string(self.payload)])]),
            &context(0, &[&certs_body]),
            &sequence(&[&signer_info]),
        ]);
        sequence(&[&oid(OID_SIGNED_DATA), &context(0, &[&signed_data])])
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

// --------------------------------------------------------------------------
// der.rs — the writer feeds the reader (real structures end to end)
// --------------------------------------------------------------------------

#[test]
fn der_writer_roundtrips_through_reader() {
    use super::der::DerReader;
    let encoded = sequence(&[&integer(&[0x01]), &bit_string(&[0xAA])]);
    let mut reader = DerReader::new(&encoded);
    let mut inner = reader.expect_sequence().expect("sequence");
    assert_eq!(inner.expect_integer().expect("integer"), &[0x01]);
    assert_eq!(inner.expect_bit_string().expect("bitstring"), &[0xAA]);
    reader.finish().expect("clean");
}

#[test]
fn hand_built_certificate_parses_and_exposes_identity_fields() {
    let root = TestIdentity::ca("Test Root CA");
    assert_eq!(root.cert.common_name(), Some("Test Root CA"));
    assert!(root.cert.is_self_signed());
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    assert!(!leaf.cert.is_self_signed());
    assert_eq!(leaf.cert.issuer_der(), root.cert.subject_der());
}

// --------------------------------------------------------------------------
// certs.rs — chain validation
// --------------------------------------------------------------------------

#[test]
fn chain_verifies_to_pinned_root() {
    let root = TestIdentity::ca("Test Root CA");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    verify_chain(
        &leaf.cert,
        &[],
        std::slice::from_ref(&root.cert),
        now().timestamp(),
    )
    .expect("chain verifies");
}

#[test]
fn chain_to_foreign_root_is_rejected() {
    let root = TestIdentity::ca("Test Root CA");
    let foreign = TestIdentity::ca("Evil Root CA");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let error = verify_chain(
        &leaf.cert,
        &[],
        std::slice::from_ref(&foreign.cert),
        now().timestamp(),
    )
    .expect_err("foreign root must not trust the chain");
    assert!(matches!(error, CertError::Chain(_)), "{error}");
}

#[test]
fn expired_leaf_is_rejected() {
    let root = TestIdentity::ca("Test Root CA");
    let leaf = TestIdentity::issued_with_validity("metadata.azure.com", &root, expired_window());
    let error = verify_chain(
        &leaf.cert,
        &[],
        std::slice::from_ref(&root.cert),
        now().timestamp(),
    )
    .expect_err("expired leaf must be rejected");
    assert!(matches!(error, CertError::Chain(_)), "{error}");
}

#[test]
fn non_ca_issuer_is_rejected() {
    // A self-signed NON-CA whose name matches the leaf's issuer: the chain
    // walk must refuse the link for lack of basicConstraints CA:TRUE. The
    // hand-built self-signed identities are CA:FALSE by construction
    // (`TestIdentity::new`), so anchoring at one exercises the gate.
    let anchor = TestIdentity::new("ec2.amazonaws.com"); // CA:FALSE
    let leaf = TestIdentity::issued("metadata.azure.com", &anchor);
    let error = verify_chain(
        &leaf.cert,
        &[],
        std::slice::from_ref(&anchor.cert),
        now().timestamp(),
    )
    .expect_err("non-CA anchor must be rejected");
    assert!(matches!(error, CertError::Chain(_)), "{error}");
}

// --------------------------------------------------------------------------
// pkcs7.rs — Azure envelope verification
// --------------------------------------------------------------------------

#[test]
fn pkcs7_roundtrip_and_payload_binding() {
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let payload = br#"{"vmId":"vm-42"}"#;
    let der = EnvelopeBuilder::new(payload, &leaf).build();
    let (verified_payload, signer) = pkcs7::verify_envelope(&der).expect("envelope verifies");
    assert_eq!(verified_payload, payload);
    assert_eq!(signer.common_name(), Some("metadata.azure.com"));
}

#[test]
fn pkcs7_tampered_payload_is_rejected() {
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let payload = br#"{"vmId":"vm-42"}"#;
    let mut der = EnvelopeBuilder::new(payload, &leaf).build();
    // Flip a byte inside the encapsulated payload: the messageDigest signed
    // attribute no longer matches it.
    let position = der
        .windows(payload.len())
        .position(|window| window == payload)
        .expect("payload present");
    der[position + payload.len() - 2] ^= 0x01;
    let error = pkcs7::verify_envelope(&der).expect_err("tampered payload must fail");
    assert!(
        format!("{error}").contains("messageDigest"),
        "unexpected error: {error}"
    );
}

#[test]
fn pkcs7_signature_from_other_key_is_rejected() {
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let payload = br#"{"vmId":"vm-42"}"#;
    let der = {
        let mut builder = EnvelopeBuilder::new(payload, &leaf);
        builder.wrong_signature = true;
        builder.build()
    };
    pkcs7::verify_envelope(&der).expect_err("bad signature must fail");
}

// --------------------------------------------------------------------------
// aws.rs — instance identity document validation
// --------------------------------------------------------------------------

fn aws_document(instance_id: &str, expiration: &str) -> String {
    format!(
        r#"{{"instanceId":"{instance_id}","region":"us-east-1","accountId":"123456789012","expiration":"{expiration}"}}"#
    )
}

#[test]
fn aws_valid_document_exchanges_instance_id() {
    let identity = TestIdentity::new("ec2.amazonaws.com");
    let document = aws_document("i-0123456789abcdef0", "2999-01-01T00:00:00Z");
    let signature = b64(&identity.sign(document.as_bytes()));
    let store = StaticAwsCertificates(vec![identity.cert]);
    let instance_id =
        aws::validate_identity(&store, &document, &signature, now()).expect("valid document");
    assert_eq!(instance_id, "i-0123456789abcdef0");
}

#[test]
fn aws_invalid_signature_is_rejected() {
    let signer = TestIdentity::new("ec2.amazonaws.com");
    let imposter = TestIdentity::new("attacker.example");
    let document = aws_document("i-0123456789abcdef0", "2999-01-01T00:00:00Z");
    let signature = b64(&imposter.sign(document.as_bytes()));
    let store = StaticAwsCertificates(vec![signer.cert]);
    let error = aws::validate_identity(&store, &document, &signature, now())
        .expect_err("foreign signature must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[test]
fn aws_tampered_document_is_rejected() {
    // Swap the instance id after signing: the signature covers the exact
    // document bytes, so even a same-length payload edit breaks it.
    let identity = TestIdentity::new("ec2.amazonaws.com");
    let signed = aws_document("i-0123456789abcdef0", "2999-01-01T00:00:00Z");
    let signature = b64(&identity.sign(signed.as_bytes()));
    let tampered = signed.replace("abcdef0", "abcdef1");
    let store = StaticAwsCertificates(vec![identity.cert]);
    let error = aws::validate_identity(&store, &tampered, &signature, now())
        .expect_err("tampered document must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[test]
fn aws_expired_document_is_rejected_as_replay() {
    // A perfectly signed but *expired* document is the replay case: the
    // signature is still valid, only the expiration betrays it.
    let identity = TestIdentity::new("ec2.amazonaws.com");
    let document = aws_document("i-replay", "2000-01-01T00:00:00Z");
    let signature = b64(&identity.sign(document.as_bytes()));
    let store = StaticAwsCertificates(vec![identity.cert]);
    let error =
        aws::validate_identity(&store, &document, &signature, now()).expect_err("must reject");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[test]
fn aws_missing_trust_store_is_not_configured() {
    let identity = TestIdentity::new("ec2.amazonaws.com");
    let document = aws_document("i-0123456789abcdef0", "2999-01-01T00:00:00Z");
    let signature = b64(&identity.sign(document.as_bytes()));
    let error = aws::validate_identity(
        &aws::UnconfiguredAwsCertificates,
        &document,
        &signature,
        now(),
    )
    .expect_err("fail closed without trust material");
    assert!(matches!(error, IdentityError::NotConfigured(_)), "{error}");
}

// --------------------------------------------------------------------------
// azure.rs — full envelope validation through the provider seam
// --------------------------------------------------------------------------

#[test]
fn azure_valid_envelope_exchanges_vm_id() {
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let payload = br#"{"vmId":"vm-abc-123","exp":32503680000}"#;
    let envelope = EnvelopeBuilder::new(payload, &leaf).build();
    let store = StaticAzureCertificates {
        roots: vec![root.cert],
        intermediates: Vec::new(),
    };
    let vm_id = azure::validate_identity(&store, &b64(&envelope), now()).expect("valid envelope");
    assert_eq!(vm_id, "vm-abc-123");
}

#[test]
fn azure_foreign_signer_chain_is_rejected() {
    let trusted = TestIdentity::ca("Trusted Azure Root");
    let attacker = TestIdentity::ca("Attacker Root");
    let attacker_leaf = TestIdentity::issued("metadata.azure.com", &attacker);
    let payload = br#"{"vmId":"vm-stolen"}"#;
    let envelope = EnvelopeBuilder::new(payload, &attacker_leaf).build();
    let store = StaticAzureCertificates {
        roots: vec![trusted.cert],
        intermediates: Vec::new(),
    };
    let error = azure::validate_identity(&store, &b64(&envelope), now())
        .expect_err("chain outside the pinned root must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[test]
fn azure_signer_with_wrong_common_name_is_rejected() {
    // The chain anchors at a *trusted* root, but the leaf CN is not an
    // Azure metadata hostname: the CN gate must reject regardless.
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("evil.example.com", &root);
    let payload = br#"{"vmId":"vm-evil"}"#;
    let envelope = EnvelopeBuilder::new(payload, &leaf).build();
    let store = StaticAzureCertificates {
        roots: vec![root.cert],
        intermediates: Vec::new(),
    };
    let error = azure::validate_identity(&store, &b64(&envelope), now())
        .expect_err("non-metadata CN must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[test]
fn azure_expired_payload_is_rejected_as_replay() {
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let payload = br#"{"vmId":"vm-replay","exp":946684800}"#;
    let envelope = EnvelopeBuilder::new(payload, &leaf).build();
    let store = StaticAzureCertificates {
        roots: vec![root.cert],
        intermediates: Vec::new(),
    };
    let error = azure::validate_identity(&store, &b64(&envelope), now())
        .expect_err("expired payload must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[test]
fn azure_missing_trust_store_is_not_configured() {
    let root = TestIdentity::ca("Test Azure Root");
    let leaf = TestIdentity::issued("metadata.azure.com", &root);
    let payload = br#"{"vmId":"vm-abc"}"#;
    let envelope = EnvelopeBuilder::new(payload, &leaf).build();
    let error = azure::validate_identity(
        &azure::UnconfiguredAzureCertificates,
        &b64(&envelope),
        now(),
    )
    .expect_err("fail closed without trust material");
    assert!(matches!(error, IdentityError::NotConfigured(_)), "{error}");
}

// --------------------------------------------------------------------------
// gcp.rs — signed JWT validation
// --------------------------------------------------------------------------

struct JwtBuilder {
    header: serde_json::Value,
    claims: serde_json::Value,
}

impl JwtBuilder {
    fn sign_with(self, identity: &TestIdentity) -> String {
        let signing_input = format!(
            "{}.{}",
            b64url(serde_json::to_vec(&self.header).expect("header").as_slice()),
            b64url(serde_json::to_vec(&self.claims).expect("claims").as_slice()),
        );
        let signature = b64url(&identity.sign(signing_input.as_bytes()));
        format!("{signing_input}.{signature}")
    }
}

fn google_jwt(instance_id: &str, exp: i64) -> JwtBuilder {
    JwtBuilder {
        header: serde_json::json!({"alg": "RS256", "kid": "test-key-1", "typ": "JWT"}),
        claims: serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "libredev",
            "exp": exp,
            "google": {"compute_engine": {"instance_id": instance_id}},
        }),
    }
}

fn google_store(key: &TestIdentity) -> StaticJwksSource {
    StaticJwksSource(vec![JwkKey::new(
        Some("test-key-1".into()),
        key.pkcs1.clone(),
    )])
}

#[tokio::test]
async fn google_valid_jwt_exchanges_instance_id() {
    let identity = TestIdentity::new("oauth2.googleapis.com");
    let exp = now().timestamp() + 3600;
    let jwt = google_jwt("3782189245123", exp).sign_with(&identity);
    let store = google_store(&identity);
    let instance_id = gcp::validate_identity(&store, "libredev", &jwt, now().timestamp())
        .await
        .expect("valid jwt");
    assert_eq!(instance_id, "3782189245123");
}

#[tokio::test]
async fn google_foreign_key_is_rejected() {
    let signer = TestIdentity::new("attacker.example");
    let trusted = TestIdentity::new("oauth2.googleapis.com");
    let exp = now().timestamp() + 3600;
    let jwt = google_jwt("3782189245123", exp).sign_with(&signer);
    let store = google_store(&trusted);
    let error = gcp::validate_identity(&store, "libredev", &jwt, now().timestamp())
        .await
        .expect_err("foreign signer must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[tokio::test]
async fn google_expired_jwt_is_rejected_as_replay() {
    let identity = TestIdentity::new("oauth2.googleapis.com");
    let jwt = google_jwt("3782189245123", now().timestamp() - 60).sign_with(&identity);
    let store = google_store(&identity);
    let error = gcp::validate_identity(&store, "libredev", &jwt, now().timestamp())
        .await
        .expect_err("expired jwt must fail");
    assert!(matches!(error, IdentityError::Invalid(_)), "{error}");
}

#[tokio::test]
async fn google_wrong_audience_or_issuer_is_rejected() {
    let identity = TestIdentity::new("oauth2.googleapis.com");
    let store = google_store(&identity);
    let exp = now().timestamp() + 3600;

    let mut wrong_aud = google_jwt("3782189245123", exp);
    wrong_aud.claims["aud"] = serde_json::json!("other-app");
    let jwt = wrong_aud.sign_with(&identity);
    assert!(matches!(
        gcp::validate_identity(&store, "libredev", &jwt, now().timestamp())
            .await
            .expect_err("wrong audience must fail"),
        IdentityError::Invalid(_)
    ));

    let mut wrong_iss = google_jwt("3782189245123", exp);
    wrong_iss.claims["iss"] = serde_json::json!("https://evil.example");
    let jwt = wrong_iss.sign_with(&identity);
    assert!(matches!(
        gcp::validate_identity(&store, "libredev", &jwt, now().timestamp())
            .await
            .expect_err("wrong issuer must fail"),
        IdentityError::Invalid(_)
    ));
}

#[tokio::test]
async fn google_alg_confusion_is_rejected() {
    // A well-formed "none" header with an otherwise valid signature is
    // rejected before any key lookup (algorithm confusion).
    let identity = TestIdentity::new("oauth2.googleapis.com");
    let store = google_store(&identity);
    let exp = now().timestamp() + 3600;
    let mut jwt = google_jwt("3782189245123", exp);
    jwt.header["alg"] = serde_json::json!("none");
    let jwt = jwt.sign_with(&identity);
    assert!(matches!(
        gcp::validate_identity(&store, "libredev", &jwt, now().timestamp())
            .await
            .expect_err("alg none must fail"),
        IdentityError::Invalid(_)
    ));
}

#[tokio::test]
async fn google_cross_provider_credentials_are_rejected() {
    // An AWS-style signed document presented to the Google verifier (and a
    // JWT presented to the AWS verifier) must fail: each verifier is its
    // own credential type.
    let identity = TestIdentity::new("ec2.amazonaws.com");
    let store = google_store(&identity);
    let document = aws_document("i-0123456789abcdef0", "2999-01-01T00:00:00Z");
    let aws_shaped = format!("{document}.{}", b64(&identity.sign(document.as_bytes())));
    assert!(matches!(
        gcp::validate_identity(&store, "libredev", &aws_shaped, now().timestamp())
            .await
            .expect_err("aws blob is not a jwt"),
        IdentityError::Invalid(_)
    ));

    // The reverse: a JWT string into the AWS verifier is not valid JSON.
    let exp = now().timestamp() + 3600;
    let jwt = google_jwt("3782189245123", exp).sign_with(&identity);
    let signature = b64(&identity.sign(jwt.as_bytes()));
    let aws_store = StaticAwsCertificates(vec![identity.cert]);
    assert!(matches!(
        aws::validate_identity(&aws_store, &jwt, &signature, now()),
        Err(IdentityError::Invalid(_))
    ));
}

// --------------------------------------------------------------------------
// public seam: error/reject mapping and token redaction
// --------------------------------------------------------------------------

#[test]
fn identity_rejects_surface_by_kind() {
    let error = IdentityError::NotConfigured("missing store".into());
    assert_eq!(
        error.to_reject(),
        IdentityReject::NotConfigured("missing store".into())
    );
    let error = IdentityError::Internal("jwk decode failed".into());
    assert!(matches!(
        error.to_reject(),
        IdentityReject::Invalid(ref message) if message == "jwk decode failed"
    ));
}

#[test]
fn response_debug_never_leaks_the_session_token() {
    let response = super::InstanceIdentityExchangeResponse {
        session_token: "ldv_ag_secret_secret_secret".into(),
    };
    let rendered = format!("{response:?}");
    assert!(
        !rendered.contains("ldv_ag_"),
        "Debug leaked token: {rendered}"
    );
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn request_debug_never_leaks_signed_material() {
    // Request bodies carry the signed proof; Debug must not echo the raw
    // credential shapes either.
    let aws = super::AwsInstanceIdentityToken {
        signature: "c2lnbmF0dXJl".into(),
        document: "{\"instanceId\":\"i-1\"}".into(),
        agent_name: None,
    };
    assert!(!format!("{aws:?}").contains("c2lnbmF0dXJl"));
    let google = super::GoogleInstanceIdentityToken {
        json_web_token: "header.payload.signature".into(),
        agent_name: None,
    };
    assert!(!format!("{google:?}").contains("header.payload.signature"));
}
