//! OIDC PKI/JWT client-assertion authentication (`private_key_jwt`).
//!
//! Identity providers exist that refuse `client_secret` post/basic client
//! authentication and instead require the client to prove possession of an
//! RSA private key whose certificate (or JWK) the provider has enrolled.
//! That is OAuth client authentication with JWT bearer assertions
//! ([RFC 7521](https://datatracker.ietf.org/doc/html/rfc7521) §3,
//! [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)) combined with
//! OpenID Connect Core's `private_key_jwt` token-endpoint auth method:
//! every token request (authorization-code exchange, refresh) carries
//!
//! ```text
//! client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
//! client_assertion=<RS256-signed JWT>
//! ```
//!
//! instead of any shared secret. This module owns the *domain* of that flow:
//! parsing and pairing the operator-supplied PEM RSA private key and PEM
//! client certificate, and minting single-use signed assertions. It is
//! deliberately independent of `openidconnect` types, of
//! `libredev-config`, and of any provider: [`crate::oidc::provider`] supplies
//! the injection seams, and the config-surface lane registers the PEM
//! fields and calls [`resolve_client_credential`] at boot (see
//! `reports/oidc-pki-jwt-client-assertions.md` for the exact handoff).
//!
//! Security rules this module enforces:
//!
//! * `client_secret` and a key/certificate assertion are mutually
//!   exclusive; exactly one client credential must exist
//!   ([`resolve_client_credential`]).
//! * The private key and certificate must pair: their RSA public keys are
//!   compared byte-for-byte over the PKCS#1 encoding ([`ClientAssertionKey::from_pem`]).
//! * Assertions are short-lived (bounded by [`ASSERTION_LIFETIME_MAX_SECS`])
//!   and carry a cryptographically unique `jti` from the OS CSPRNG, so a
//!   captured assertion cannot be replayed within its lifetime.
//! * Key material never appears in errors, `Debug`, or the minted-assertion
//!   type's `Debug`; every error string here is static prose.
//!
//! Behavioral reference (independent implementation, no code shared):
//! Coder's `--oidc-client-key`/`--oidc-client-cert` options and
//! `coderd/oauthpki` signed-assertion token exchange.

use std::{fmt, sync::Arc};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::Utc;
use rsa::{
    PrivateKey,
    pkcs1::{DecodeRsaPrivateKey as _, EncodeRsaPublicKey as _},
    pkcs1v15::SigningKey as Pkcs1SigningKey,
    pkcs8::DecodePrivateKey as _,
    signature::{SignatureEncoding as _, Signer as _},
};
use serde_json::json;
use x509_parser::prelude::{FromDer as _, X509Certificate};

/// `client_assertion_type` parameter value mandated by RFC 7523 §2.2.
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Default assertion validity window, seconds. Short enough that a leaked
/// assertion expires quickly, long enough for one token exchange under
/// normal provider latency plus clock skew.
pub const ASSERTION_LIFETIME_DEFAULT_SECS: i64 = 120;

/// Hard ceiling on the configurable assertion validity window, seconds
/// (RFC 7523 §3: assertions "should not be valid for very long"; provider
/// interop guides call anything past a few minutes a replay risk).
pub const ASSERTION_LIFETIME_MAX_SECS: i64 = 300;

/// JWK thumbprint header variants some providers demand on the assertion
/// (`x5t` is the certificate's SHA-1 digest, `x5t#S256` its SHA-256 digest,
/// RFC 7515 §4.1.7/§4.1.8). Most providers match the signing key through
/// the enrolled JWK `kid`/public key alone and want no thumbprint at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum X5tMode {
    /// Emit no thumbprint header (default; correct for self-registered
    /// JWKs keyed by `kid` or raw modulus).
    #[default]
    None,
    /// Emit `x5t` = base64url(SHA-1(certificate DER)). SHA-1 here is the
    /// certificate-thumbprint idiom RFC 7515 defines, not a signature.
    Sha1,
    /// Emit `x5t#S256` = base64url(SHA-256(certificate DER)).
    Sha256,
}

/// Non-secret knobs for minted assertions, mapped 1:1 from the future
/// `oidc.assertion_*` config fields by the config-surface lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionParams {
    /// Override for the assertion `sub` claim. Defaults to the client id
    /// (OpenID Connect Core `private_key_jwt`); providers federating
    /// several deployments under one certificate sometimes require a
    /// fixed subject instead.
    pub subject: Option<String>,
    /// Optional `kid` header. Only needed when the provider enrolled the
    /// key under a key id and requires assertions to name it.
    pub kid: Option<String>,
    /// Which certificate thumbprint header (if any) the provider demands.
    pub thumbprint: X5tMode,
    /// Assertion validity window, seconds; bounded by
    /// [`ASSERTION_LIFETIME_MAX_SECS`].
    pub lifetime_secs: i64,
}

impl Default for AssertionParams {
    fn default() -> Self {
        Self {
            subject: None,
            kid: None,
            thumbprint: X5tMode::None,
            lifetime_secs: ASSERTION_LIFETIME_DEFAULT_SECS,
        }
    }
}

impl AssertionParams {
    /// Validate the knobs: bounded lifetime, and optional strings that are
    /// present must be non-blank. Fails closed; never echoes values beyond
    /// bounded integers so the error text stays disclosure-free.
    pub fn validate(&self) -> Result<(), PkiError> {
        if self.lifetime_secs <= 0 || self.lifetime_secs > ASSERTION_LIFETIME_MAX_SECS {
            return Err(PkiError::AssertionLifetimeOutOfRange {
                configured: self.lifetime_secs,
                max: ASSERTION_LIFETIME_MAX_SECS,
            });
        }
        for field in [&self.subject, &self.kid] {
            if field
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                return Err(PkiError::InvalidClaims);
            }
        }
        Ok(())
    }

    fn normalized(subject: Option<String>) -> Option<String> {
        subject
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    }
}

/// Every way OIDC PKI client authentication can fail. All payloads are
/// static operator-facing prose — never key material, PEM bytes, base64
/// bodies, or provider-echoed assertion content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PkiError {
    #[error(
        "oidc.client_secret and an OIDC client assertion private key are mutually exclusive; \
         unset oidc.client_secret when oidc.client_key is configured"
    )]
    SecretAndAssertionConflict,
    #[error(
        "OIDC requires either oidc.client_secret or an oidc.client_key PEM RSA private key for \
         token-endpoint client authentication; neither is configured"
    )]
    MissingClientCredential,
    #[error(
        "an OIDC client certificate was configured without the matching oidc.client_key PEM RSA \
         private key; the certificate alone cannot sign client assertions"
    )]
    MissingPrivateKey,
    #[error("oidc.client_key is not a usable PEM-encoded RSA private key: {0}")]
    InvalidPrivateKey(&'static str),
    #[error("oidc.client_cert is not a usable PEM-encoded X.509 certificate: {0}")]
    InvalidCertificate(&'static str),
    #[error(
        "oidc.client_key and oidc.client_cert do not pair: the private key's RSA public key \
         differs from the one bound in the certificate"
    )]
    KeyCertificateMismatch,
    #[error(
        "the configured x5t client-assertion thumbprint requires oidc.client_cert; configure \
         the certificate or unset the thumbprint mode"
    )]
    ThumbprintRequiresCertificate,
    #[error(
        "the OIDC client assertion lifetime must be between 1 and {max} seconds; configured \
         {configured} (a long lifetime turns a captured assertion into a replayable credential)"
    )]
    AssertionLifetimeOutOfRange { configured: i64, max: i64 },
    #[error("OIDC client assertion issuer and audience must be non-empty")]
    InvalidClaims,
    #[error("signing the OIDC client assertion failed")]
    Signing,
    #[error("operating system entropy unavailable while minting a client assertion jti")]
    Entropy,
}

/// One armor-wrapped PEM block: label plus decoded DER.
struct PemBlock {
    label: String,
    der: Vec<u8>,
}

/// Strict PEM armor splitter. Unlike lenient readers, anything that is not
/// blank lines plus well-formed `-----BEGIN <label>-----` …
/// `-----END <label>-----` blocks whose bodies are pure base64 is refused
/// — a truncated, double-wrapped, or text-contaminated file fails here
/// instead of half-parsing. Reasons are static; bodies are never echoed.
fn split_pem_blocks(document: &[u8]) -> Result<Vec<PemBlock>, &'static str> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";

    let text = std::str::from_utf8(document).map_err(|_| "content is not ASCII/UTF-8")?;
    let mut blocks = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let raw_label = line
            .strip_prefix(BEGIN)
            .and_then(|rest| rest.strip_suffix("-----"))
            .ok_or("expected a PEM armor line, found stray text")?;
        let label = raw_label.trim().to_owned();
        if label.is_empty() {
            return Err("PEM armor label is empty");
        }
        let mut body = String::new();
        let mut closed = false;
        for inner in lines.by_ref() {
            let inner = inner.trim();
            if inner.is_empty() {
                continue;
            }
            if let Some(rest) = inner.strip_prefix(END) {
                let closing = rest
                    .strip_suffix("-----")
                    .ok_or("malformed PEM armor end line")?
                    .trim();
                if closing != label {
                    return Err("PEM armor end label does not match the begin label");
                }
                closed = true;
                break;
            }
            if inner.is_empty()
                || !inner
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
            {
                return Err("PEM body contains non-base64 characters");
            }
            body.push_str(inner);
        }
        if !closed {
            return Err("PEM block is missing its armor end line");
        }
        let der = STANDARD
            .decode(body.as_bytes())
            .map_err(|_| "PEM body is not valid base64")?;
        if der.is_empty() {
            return Err("PEM block has an empty body");
        }
        blocks.push(PemBlock { label, der });
    }
    if blocks.is_empty() {
        return Err("document contains no PEM armor block");
    }
    Ok(blocks)
}

/// Parse an operator-supplied client assertion key: exactly one block
/// labeled `PRIVATE KEY` (PKCS#8) or `RSA PRIVATE KEY` (PKCS#1), decoding
/// to an RSA key. EC/DSA payload, encrypted keys, and multi-key documents
/// all refuse honestly.
fn parse_rsa_private_key(document: &[u8]) -> Result<PrivateKey, PkiError> {
    let blocks = split_pem_blocks(document).map_err(PkiError::InvalidPrivateKey)?;
    let block = match blocks.as_slice() {
        [block] => block,
        _ => return Err(PkiError::InvalidPrivateKey("document contains more than one key")),
    };
    match block.label.as_str() {
        "PRIVATE KEY" => PrivateKey::from_pkcs8_der(&block.der)
            .map_err(|_| PkiError::InvalidPrivateKey("payload is not a PKCS#8 RSA private key")),
        "RSA PRIVATE KEY" => PrivateKey::from_pkcs1_der(&block.der)
            .map_err(|_| PkiError::InvalidPrivateKey("payload is not a PKCS#1 RSA private key")),
        "ENCRYPTED PRIVATE KEY" => {
            Err(PkiError::InvalidPrivateKey("encrypted private keys are not supported"))
        }
        "PUBLIC KEY" | "RSA PUBLIC KEY" => {
            Err(PkiError::InvalidPrivateKey("a public key cannot sign assertions"))
        }
        "CERTIFICATE" => {
            Err(PkiError::InvalidPrivateKey("a certificate is not a private key"))
        }
        other if other.contains("CERTIFICATE") => Err(PkiError::InvalidPrivateKey(
            "unexpected certificate block where a private key is required",
        )),
        _ => Err(PkiError::InvalidPrivateKey(
            "unsupported PEM label where an RSA private key is required",
        )),
    }
}

/// A parsed, non-secret view of the client certificate: the exact DER
/// (thumbprints must hash the whole certificate), a log-safe subject +
/// serial summary, and the PKCS#1 RSA public key the certificate binds.
#[derive(Clone)]
pub struct ClientCertificate {
    der: Vec<u8>,
    summary: String,
    rsa_spki_payload: Vec<u8>,
}

impl ClientCertificate {
    /// Parse a PEM document of one or more certificates; the first (leaf)
    /// must be DER-valid, RSA-bound, and fill its armor block exactly.
    /// Additional blocks are accepted as chain material but only the leaf
    /// participates in assertions.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::InvalidCertificate`] for malformed armor,
    /// non-certificate blocks, unparseable DER, trailing bytes inside the
    /// leaf block, or a non-RSA subject public key.
    pub fn from_pem(document: &[u8]) -> Result<Self, PkiError> {
        let blocks = split_pem_blocks(document).map_err(PkiError::InvalidCertificate)?;
        for block in &blocks {
            if block.label != "CERTIFICATE" {
                return Err(PkiError::InvalidCertificate(
                    "document mixes a non-certificate block into the certificate chain",
                ));
            }
        }
        let leaf = &blocks[0];
        let (rest, parsed) =
            X509Certificate::from_der(&leaf.der).map_err(|_| PkiError::InvalidCertificate("leaf certificate is not valid DER"))?;
        if !rest.is_empty() {
            return Err(PkiError::InvalidCertificate(
                "leaf certificate has trailing bytes after the DER value",
            ));
        }
        let spki = &parsed.tbs_certificate.subject_pki;
        let payload = match spki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(_)) => spki.subject_public_key.data,
            _ => {
                return Err(PkiError::InvalidCertificate(
                    "client certificate does not bind an RSA public key",
                ));
            }
        };
        Ok(Self {
            der: leaf.der.clone(),
            summary: format!(
                "subject={} serial={}",
                parsed.subject(),
                parsed.tbs_certificate.serial.to_str_radix(16)
            ),
            rsa_spki_payload: payload.to_vec(),
        })
    }

    /// The exact SHA-256/SHA-1 certificate thumbprint header the provider
    /// expects for `mode`, or `None` when [`X5tMode::None`] is configured.
    #[must_use]
    pub fn x5t_header(&self, mode: X5tMode) -> Option<(&'static str, String)> {
        let (name, algorithm) = match mode {
            X5tMode::None => return None,
            X5tMode::Sha1 => ("x5t", &ring::digest::SHA1_FOR_LEGACY_USE_ONLY),
            X5tMode::Sha256 => ("x5t#S256", &ring::digest::SHA_256),
        };
        Some((
            name,
            URL_SAFE_NO_PAD.encode(ring::digest::digest(algorithm, &self.der).as_ref()),
        ))
    }

    /// Log-safe identification of the certificate (subject + serial);
    /// contains no key material and is safe in audit records.
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

impl fmt::Debug for ClientCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientCertificate")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// A parsed assertion key pair: the RSA private key (never `Debug`-rendered),
/// the optional paired certificate, and the bounded assertion parameters.
/// Share via [`Arc`]; minting takes `&self` and is cheap.
pub struct ClientAssertionKey {
    private_key: PrivateKey,
    certificate: Option<ClientCertificate>,
    subject: Option<String>,
    kid: Option<String>,
    thumbprint: X5tMode,
    lifetime_secs: i64,
}

impl fmt::Debug for ClientAssertionKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientAssertionKey")
            .field("certificate", &self.certificate.as_ref().map(ClientCertificate::summary))
            .field("thumbprint", &self.thumbprint)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ClientAssertionKey {
    /// Parse, pair-validate, and clamp-check the client credential.
    ///
    /// * `key_pem` — exactly one PEM RSA private key (PKCS#8 or PKCS#1).
    /// * `certificate_pem` — optional certificate; when present its bound
    ///   RSA public key must equal the private key's, compared over the
    ///   DER encoding, so a stale pairing can never boot.
    /// * `params.thumbprint != X5tMode::None` without a certificate is a
    ///   configuration error, not a silently-dropped header.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] variants for every malformed, mismatched, or
    /// under-configured combination. Messages are static; no PEM material
    /// is ever echoed.
    pub fn from_pem(
        key_pem: &[u8],
        certificate_pem: Option<&[u8]>,
        params: AssertionParams,
    ) -> Result<Self, PkiError> {
        params.validate()?;
        let private_key = parse_rsa_private_key(key_pem)?;
        let certificate = certificate_pem.map(ClientCertificate::from_pem).transpose()?;
        if let Some(certificate) = &certificate {
            let key_spki = private_key
                .to_public_key()
                .to_pkcs1_der()
                .map_err(|_| PkiError::InvalidPrivateKey("public key re-encoding failed"))?;
            if key_spki.as_bytes() != certificate.rsa_spki_payload.as_slice() {
                return Err(PkiError::KeyCertificateMismatch);
            }
        } else if params.thumbprint != X5tMode::None {
            return Err(PkiError::ThumbprintRequiresCertificate);
        }
        Ok(Self {
            private_key,
            certificate,
            subject: AssertionParams::normalized(params.subject),
            kid: AssertionParams::normalized(params.kid),
            thumbprint: params.thumbprint,
            lifetime_secs: params.lifetime_secs,
        })
    }

    /// The paired certificate, when one was configured.
    #[must_use]
    pub fn certificate(&self) -> Option<&ClientCertificate> {
        self.certificate.as_ref()
    }

    /// The configured thumbprint mode for minted assertion headers.
    #[must_use]
    pub fn thumbprint_mode(&self) -> X5tMode {
        self.thumbprint
    }

    /// Mint one single-use client assertion (RFC 7521 §3 / RFC 7523 §3):
    ///
    /// * `iss` = `issuer` (the client id, OpenID Connect Core) and
    ///   `sub` = configured subject override else `issuer`;
    /// * `aud` = `audience` — the provider's token endpoint URL, which is
    ///   what RFC 7523 §3 requires for token-endpoint assertions;
    /// * `iat`/`exp` bounded to the configured (validated) lifetime;
    /// * `jti` = 128 OS-CSPRNG random bits, hex — cryptographically unique
    ///   so providers can replay-cache assertions across the whole
    ///   validity window;
    /// * `RS256` over `base64url(header).base64url(claims)`, with `kid`
    ///   and/or the configured `x5t` thumbprint header when set.
    ///
    /// # Errors
    ///
    /// [`PkiError::InvalidClaims`] for blank issuer/audience,
    /// [`PkiError::Entropy`] when OS entropy fails (never a deterministic
    /// `jti` fallback), [`PkiError::Signing`] on a crypto-layer refusal.
    pub fn mint(&self, issuer: &str, audience: &str) -> Result<SignedAssertion, PkiError> {
        if issuer.trim().is_empty() || audience.trim().is_empty() {
            return Err(PkiError::InvalidClaims);
        }
        let jti_bytes: [u8; 16] =
            libredev_crypto::rng::random().map_err(|_| PkiError::Entropy)?;
        let issued_at = Utc::now().timestamp();
        let mut header = json!({"alg": "RS256", "typ": "JWT"});
        if let Some(kid) = &self.kid {
            header["kid"] = json!(kid);
        }
        if let Some(certificate) = self.certificate.as_ref()
            && let Some((name, value)) = certificate.x5t_header(self.thumbprint)
        {
            header[name] = json!(value);
        }
        let claims = json!({
            "iss": issuer,
            "sub": self.subject.as_deref().unwrap_or(issuer),
            "aud": audience,
            "iat": issued_at,
            "exp": issued_at + self.lifetime_secs,
            "jti": hex::encode(jti_bytes),
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|_| PkiError::Signing)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).map_err(|_| PkiError::Signing)?),
        );
        let signer = Pkcs1SigningKey::<sha2::Sha256>::new(self.private_key.clone());
        let signature = signer.try_sign(signing_input.as_bytes()).map_err(|_| PkiError::Signing)?;
        Ok(SignedAssertion(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )))
    }
}

/// A freshly minted assertion. Treated as a bearer credential: `Debug` and
/// `Display` are redacted; only [`SignedAssertion::as_str`] (used by the
/// provider seam to place it in the token request body) yields the value,
/// and callers must never log it.
pub struct SignedAssertion(String);

impl SignedAssertion {
    /// The compact JWS to submit as `client_assertion`. The signed JWT
    /// binds only the public key and claims, but it is single-use:
    /// anything that persists it defeats the `jti` replay protection.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SignedAssertion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SignedAssertion(<redacted>)")
    }
}

impl fmt::Display for SignedAssertion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted client assertion>")
    }
}

/// Which client credential the boot sequence resolved.
#[derive(Debug, Clone)]
pub enum ResolvedCredential {
    /// The existing `client_secret` post/basic flow (unchanged).
    ClientSecret,
    /// RFC 7523 `private_key_jwt`: every token request carries a fresh
    /// signed assertion instead of any secret.
    ClientAssertion(Arc<ClientAssertionKey>),
}

/// Single validation entry point the config-surface lane calls once at
/// boot after reading the OIDC section (see the lane report for the exact
/// registration call site). Enforces the mutually exclusive matrix:
///
/// | secret | key  | outcome                                        |
/// |--------|------|------------------------------------------------|
/// | set    | set  | [`PkiError::SecretAndAssertionConflict`]       |
/// | set    | —    | [`ResolvedCredential::ClientSecret`]           |
/// | —      | set  | parsed pair → [`ResolvedCredential::ClientAssertion`] |
/// | —      | —    | [`PkiError::MissingClientCredential`]          |
///
/// A certificate without a key is [`PkiError::MissingPrivateKey`].
///
/// # Errors
///
/// Any [`PkiError`] produced by the matrix above or by
/// [`ClientAssertionKey::from_pem`].
pub fn resolve_client_credential(
    client_secret: &str,
    key_pem: Option<&[u8]>,
    certificate_pem: Option<&[u8]>,
    params: AssertionParams,
) -> Result<ResolvedCredential, PkiError> {
    let has_secret = !client_secret.trim().is_empty();
    match (has_secret, key_pem) {
        (true, Some(_)) => Err(PkiError::SecretAndAssertionConflict),
        (true, None) => Ok(ResolvedCredential::ClientSecret),
        (false, Some(key_pem)) => Ok(ResolvedCredential::ClientAssertion(Arc::new(
            ClientAssertionKey::from_pem(key_pem, certificate_pem, params)?,
        ))),
        (false, None) => {
            if certificate_pem.is_some() {
                return Err(PkiError::MissingPrivateKey);
            }
            Err(PkiError::MissingClientCredential)
        }
    }
}

#[cfg(test)]
mod tests {
    //! Pure-crypto unit tests: real RSA keys (`rsa` keygen over OS
    //! entropy), hand-written X.509 DER bindings, and signature checks
    //! back through the `rsa` verifier. No network, no mocks at the crypto
    //! layer.

    use super::*;

    // -- test identity construction ---------------------------------------

    /// `rsa` 0.10 keys need a `rand_core::TryCryptoRng`; the workspace
    /// getrandom build has no direct impl, so adapt the OS source here.
    #[derive(Default)]
    struct TestRng;

    impl rsa::rand_core::TryRng for TestRng {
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

    impl rsa::rand_core::TryCryptoRng for TestRng {}

    fn test_key() -> PrivateKey {
        // 1024-bit keeps the suite fast; the signing/parse paths are
        // size-independent and production accepts whatever the provider
        // enrolled.
        PrivateKey::new(&mut TestRng::default(), 1024).expect("test rsa keygen")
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

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        write_der_len(&mut out, body.len());
        out.extend_from_slice(body);
        out
    }

    fn sequence(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for part in parts {
            body.extend_from_slice(part);
        }
        tlv(0x30, &body)
    }

    fn integer(bytes: &[u8]) -> Vec<u8> {
        let mut trimmed = bytes;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        let body = if trimmed[0] & 0x80 != 0 {
            [&[0u8], trimmed].concat()
        } else {
            trimmed.to_vec()
        };
        tlv(0x02, &body)
    }

    fn oid(arcs: &[u64]) -> Vec<u8> {
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for arc in &arcs[2..] {
            let mut stack = Vec::new();
            let mut value = *arc;
            loop {
                stack.push((value & 0x7f) as u8);
                value >>= 7;
                if value == 0 {
                    break;
                }
            }
            stack.reverse();
            for (index, byte) in stack.iter().enumerate() {
                let last = index + 1 == stack.len();
                body.push(if last { *byte } else { byte | 0x80 });
            }
        }
        tlv(0x06, &body)
    }

    fn null() -> Vec<u8> {
        vec![0x05, 0x00]
    }

    fn bit_string(payload: &[u8]) -> Vec<u8> {
        tlv(0x03, [&[0u8], payload].concat())
    }

    fn context(tag: u8, body: &[u8]) -> Vec<u8> {
        tlv(0xA0 | tag, body)
    }

    fn name_cn(cn: &str) -> Vec<u8> {
        let utf8 = tlv(0x0C, cn.as_bytes());
        sequence(&[&sequence(&[&oid(&[2, 5, 4, 3]), &utf8])])
    }

    fn sha256_with_rsa() -> Vec<u8> {
        sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 11]), &null()])
    }

    fn spki(pkcs1: &[u8]) -> Vec<u8> {
        sequence(&[
            &sequence(&[&oid(&[1, 2, 840, 113_549, 1, 1, 1]), &null()]),
            &bit_string(pkcs1),
        ])
    }

    fn utctime(when: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
        when.format("%y%m%d%H%M%SZ").to_string().into_bytes()
    }

    fn pem_encode(label: &str, der: &[u8]) -> String {
        let body = STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in body.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn pkcs8_pem(key: &PrivateKey) -> String {
        use rsa::pkcs8::EncodePrivateKey as _;
        pem_encode("PRIVATE KEY", key.to_pkcs8_der().expect("pkcs8 der").as_bytes())
    }

    fn sign_tbs(key: &PrivateKey, tbs: &[u8]) -> Vec<u8> {
        use rsa::signature::{SignatureEncoding as _, Signer as _};
        let signer = Pkcs1SigningKey::<sha2::Sha256>::new(key.clone());
        signer.sign(tbs).to_bytes().to_vec()
    }

    /// Self-signed X.509v3 certificate binding `key`'s RSA public key
    /// (hand-built DER; the production code paths only read it back).
    fn self_signed_cert_der(key: &PrivateKey, cn: &str) -> Vec<u8> {
        use rsa::pkcs1::EncodeRsaPublicKey as _;
        let pkcs1 = key.to_public_key().to_pkcs1_der().expect("pkcs1 der");
        let now = Utc::now();
        let subject = name_cn(cn);
        let tbs = sequence(&[
            &context(0, &[&integer(&[2])]),
            &integer(&[0x4c, 0x90, 0x77]),
            &sha256_with_rsa(),
            &subject,
            &sequence(&[
                &tlv(0x17, &utctime(now - chrono::Duration::hours(1))),
                &tlv(0x17, &utctime(now + chrono::Duration::hours(24))),
            ]),
            &subject,
            &spki(pkcs1.as_bytes()),
        ]);
        let signature = sign_tbs(key, &tbs);
        sequence(&[&tbs, &sha256_with_rsa(), &bit_string(&signature)])
    }

    /// Self-signed cert whose SPKI claims an EC key: pair validation must
    /// refuse it, not mis-compare bytes.
    fn ec_spki_cert_der(key: &PrivateKey) -> Vec<u8> {
        let now = Utc::now();
        let subject = name_cn("ec-spy");
        let bogus_spki = sequence(&[
            &sequence(&[&oid(&[1, 2, 840, 100_45, 2, 1]), &null()]),
            &bit_string(&[0x04, 0x01, 0x02, 0x03]),
        ]);
        let tbs = sequence(&[
            &context(0, &[&integer(&[2])]),
            &integer(&[0x01]),
            &sha256_with_rsa(),
            &subject,
            &sequence(&[
                &tlv(0x17, &utctime(now - chrono::Duration::hours(1))),
                &tlv(0x17, &utctime(now + chrono::Duration::hours(24))),
            ]),
            &subject,
            &bogus_spki,
        ]);
        let signature = sign_tbs(key, &tbs);
        sequence(&[&tbs, &sha256_with_rsa(), &bit_string(&signature)])
    }

    fn key_with_cert(
        key: &PrivateKey,
        thumbprint: X5tMode,
    ) -> (ClientAssertionKey, Vec<u8>) {
        let cert_der = self_signed_cert_der(key, "libredev-client");
        let material = ClientAssertionKey::from_pem(
            pkcs8_pem(key).as_bytes(),
            Some(pem_encode("CERTIFICATE", &cert_der).as_bytes()),
            AssertionParams {
                thumbprint,
                ..Default::default()
            },
        )
        .expect("matched key + certificate");
        (material, cert_der)
    }

    fn split_jwt(jwt: &str) -> (serde_json::Value, serde_json::Value, Vec<u8>) {
        let mut parts = jwt.split('.');
        let header = URL_SAFE_NO_PAD
            .decode(parts.next().expect("header part"))
            .expect("header b64");
        let claims = URL_SAFE_NO_PAD
            .decode(parts.next().expect("claims part"))
            .expect("claims b64");
        let signature = URL_SAFE_NO_PAD
            .decode(parts.next().expect("signature part"))
            .expect("signature b64");
        assert!(parts.next().is_none(), "compact JWS has exactly three parts");
        (
            serde_json::from_slice(&header).expect("header json"),
            serde_json::from_slice(&claims).expect("claims json"),
            signature,
        )
    }

    fn verify_rs256(key: &PrivateKey, signing_input: &str, signature: &[u8]) -> bool {
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::signature::hazmat::PrehashVerifier as _;
        let verifying = VerifyingKey::<sha2::Sha256>::from_public_key(&key.to_public_key());
        let digest = <sha2::Sha256 as sha2::Digest>::digest(signing_input.as_bytes());
        Signature::try_from(signature)
            .and_then(|signature| verifying.verify_prehash(&digest, &signature))
            .is_ok()
    }

    // -- minting -----------------------------------------------------------

    #[test]
    fn mints_rs256_assertion_with_bound_claims_and_unique_jti() {
        let key = test_key();
        let material = ClientAssertionKey::from_pem(
            pkcs8_pem(&key).as_bytes(),
            None,
            AssertionParams::default(),
        )
        .expect("key-only material");
        let assertion = material
            .mint("libredev-client", "https://idp.example/token")
            .expect("mint");
        let (header, claims, signature) = split_jwt(assertion.as_str());
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");
        assert!(header.get("x5t").is_none() && header.get("x5t#S256").is_none());
        assert_eq!(claims["iss"], "libredev-client");
        assert_eq!(claims["sub"], "libredev-client");
        assert_eq!(claims["aud"], "https://idp.example/token");
        let iat = claims["iat"].as_i64().expect("iat");
        let exp = claims["exp"].as_i64().expect("exp");
        assert_eq!(exp - iat, ASSERTION_LIFETIME_DEFAULT_SECS);
        assert!((iat - Utc::now().timestamp()).abs() <= 5);
        let jti = claims["jti"].as_str().expect("jti");
        assert_eq!(jti.len(), 32, "128 random bits as hex");
        assert!(jti.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let signing_input = assertion.as_str().rsplit_once('.').unwrap().0;
        assert!(
            verify_rs256(&key, signing_input, &signature),
            "assertion signature must verify under its own public key"
        );

        let mut jtis = std::collections::HashSet::new();
        for _ in 0..8 {
            let repeat = material
                .mint("libredev-client", "https://idp.example/token")
                .expect("mint");
            let (_, claims, _) = split_jwt(repeat.as_str());
            assert!(
                jtis.insert(claims["jti"].as_str().expect("jti").to_owned()),
                "jti must be cryptographically unique per mint"
            );
        }
    }

    #[test]
    fn subject_override_replaces_the_default_subject_claim() {
        let key = test_key();
        let material = ClientAssertionKey::from_pem(
            pkcs8_pem(&key).as_bytes(),
            None,
            AssertionParams {
                subject: Some("  fixed-subject  ".to_owned()),
                kid: Some("  kid-1  ".to_owned()),
                ..Default::default()
            },
        )
        .expect("override accepted");
        let assertion = material
            .mint("libredev-client", "https://idp.example/token")
            .expect("mint");
        let (header, claims, _) = split_jwt(assertion.as_str());
        assert_eq!(claims["sub"], "fixed-subject");
        assert_eq!(header["kid"], "kid-1", "kid is trimmed too");
    }

    #[test]
    fn x5t_variants_match_the_certificate_thumbprints() {
        let key = test_key();
        for (mode, name, algorithm) in [
            (X5tMode::Sha1, "x5t", &ring::digest::SHA1_FOR_LEGACY_USE_ONLY),
            (X5tMode::Sha256, "x5t#S256", &ring::digest::SHA_256),
        ] {
            let (material, cert_der) = key_with_cert(&key, mode);
            let assertion = material
                .mint("libredev-client", "https://idp.example/token")
                .expect("mint");
            let (header, _, _) = split_jwt(assertion.as_str());
            let expected =
                URL_SAFE_NO_PAD.encode(ring::digest::digest(algorithm, &cert_der).as_ref());
            assert_eq!(header[name], expected, "thumbprint for {mode:?}");
            let other = if name == "x5t" { "x5t#S256" } else { "x5t" };
            assert!(header.get(other).is_none(), "only the configured header appears");
        }
        // Mode None over a paired cert emits no thumbprint header at all.
        let (material, _) = key_with_cert(&key, X5tMode::None);
        let assertion = material
            .mint("libredev-client", "https://idp.example/token")
            .expect("mint");
        let (header, _, _) = split_jwt(assertion.as_str());
        assert!(header.get("x5t").is_none() && header.get("x5t#S256").is_none());
    }

    #[test]
    fn lifetime_is_bounded_and_blank_claims_refuse() {
        let key = test_key();
        let key_pem = pkcs8_pem(&key);
        for bad in [
            0,
            -5,
            ASSERTION_LIFETIME_MAX_SECS + 1,
            ASSERTION_LIFETIME_MAX_SECS * 10,
        ] {
            let error = ClientAssertionKey::from_pem(
                key_pem.as_bytes(),
                None,
                AssertionParams {
                    lifetime_secs: bad,
                    ..Default::default()
                },
            )
            .expect_err("out-of-range lifetime must refuse");
            assert!(
                matches!(error, PkiError::AssertionLifetimeOutOfRange { .. }),
                "{bad}: got {error}"
            );
        }
        let material = ClientAssertionKey::from_pem(
            key_pem.as_bytes(),
            None,
            AssertionParams {
                lifetime_secs: ASSERTION_LIFETIME_MAX_SECS,
                ..Default::default()
            },
        )
        .expect("boundary value accepted");
        assert!(material.mint("  ", "https://idp.example/token").is_err());
        assert!(
            material.mint("libredev-client", "").is_err(),
            "blank audience must refuse"
        );
    }

    // -- parse / pair validation -------------------------------------------

    #[test]
    fn mismatched_key_certificate_pairs_refuse() {
        let key_a = test_key();
        let key_b = test_key();
        let cert_pem = pem_encode("CERTIFICATE", &self_signed_cert_der(&key_a, "client-a"));
        let error = ClientAssertionKey::from_pem(
            pkcs8_pem(&key_b).as_bytes(),
            Some(cert_pem.as_bytes()),
            AssertionParams::default(),
        )
        .expect_err("foreign key + certificate must refuse");
        assert_eq!(error, PkiError::KeyCertificateMismatch);

        // An EC-bound certificate is refused as a non-RSA client cert.
        let ec_cert_pem = pem_encode("CERTIFICATE", &ec_spki_cert_der(&key_a));
        let error = ClientAssertionKey::from_pem(
            pkcs8_pem(&key_a).as_bytes(),
            Some(ec_cert_pem.as_bytes()),
            AssertionParams::default(),
        )
        .expect_err("EC-bound certificate must refuse");
        assert!(
            matches!(error, PkiError::InvalidCertificate(reason) if reason.contains("RSA")),
            "got {error}"
        );
    }

    #[test]
    fn malformed_pem_documents_refuse_honestly() {
        let key = test_key();
        let key_pem = pkcs8_pem(&key);
        let cert_der = self_signed_cert_der(&key, "client");
        let cert_pem = pem_encode("CERTIFICATE", &cert_der);

        // Cross-swapped documents fail with an honest label.
        let error = ClientAssertionKey::from_pem(cert_pem.as_bytes(), None, Default::default())
            .expect_err("certificate is not a key");
        assert!(
            matches!(error, PkiError::InvalidPrivateKey(_)),
            "got {error}"
        );
        assert!(
            matches!(
                ClientCertificate::from_pem(key_pem.as_bytes()),
                Err(PkiError::InvalidCertificate(_))
            ),
            "key document is not a certificate"
        );

        // Garbage, empty, unterminated armor, and non-base64 bodies.
        for case in [
            b"not pem at all".to_vec(),
            b"".to_vec(),
            b"-----BEGIN CERTIFICATE-----\nAAAA\n".to_vec(),
            b"-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n".to_vec(),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n".to_vec(),
        ] {
            assert!(
                split_pem_blocks(&case).is_err(),
                "armor parser must refuse {case:?}"
            );
        }

        // Encrypted keys and multi-key documents refuse with named reasons.
        let encrypted = pem_encode("ENCRYPTED PRIVATE KEY", b"whatever");
        let error =
            ClientAssertionKey::from_pem(encrypted.as_bytes(), None, Default::default())
                .expect_err("encrypted keys must refuse");
        assert!(format!("{error}").contains("encrypted"), "got {error}");
        let doubled = format!("{key_pem}{key_pem}");
        assert!(
            ClientAssertionKey::from_pem(doubled.as_bytes(), None, Default::default()).is_err(),
            "multi-key documents must refuse"
        );

        // Trailing bytes after the leaf DER inside otherwise-valid armor.
        let mut bloated = cert_der.clone();
        bloated.push(0x00);
        let bloated_pem = pem_encode("CERTIFICATE", &bloated);
        assert!(
            matches!(
                ClientCertificate::from_pem(bloated_pem.as_bytes()),
                Err(PkiError::InvalidCertificate(_))
            ),
            "trailing DER bytes must refuse"
        );
    }

    #[test]
    fn thumbprint_mode_requires_a_certificate() {
        let key = test_key();
        let error = ClientAssertionKey::from_pem(
            pkcs8_pem(&key).as_bytes(),
            None,
            AssertionParams {
                thumbprint: X5tMode::Sha256,
                ..Default::default()
            },
        )
        .expect_err("x5t without certificate must refuse");
        assert_eq!(error, PkiError::ThumbprintRequiresCertificate);
    }

    #[test]
    fn credential_resolution_enforces_the_exclusion_matrix() {
        let key = test_key();
        let key_pem = pkcs8_pem(&key).into_bytes();
        let cert_pem = pem_encode("CERTIFICATE", &self_signed_cert_der(&key, "client")).into_bytes();

        // secret only -> existing flow.
        assert!(matches!(
            resolve_client_credential("s3cret", None, None, Default::default()),
            Ok(ResolvedCredential::ClientSecret)
        ));
        // secret + key -> conflict (even with a perfectly good key).
        let conflict =
            resolve_client_credential("s3cret", Some(&key_pem), None, Default::default())
                .expect_err("secret and key must be exclusive");
        assert_eq!(conflict, PkiError::SecretAndAssertionConflict);
        // neither -> honest refusal.
        assert_eq!(
            resolve_client_credential("  ", None, None, Default::default())
                .expect_err("a credential is required"),
            PkiError::MissingClientCredential
        );
        // certificate without key -> honest refusal.
        assert_eq!(
            resolve_client_credential("", None, Some(&cert_pem), Default::default())
                .expect_err("certificate alone cannot sign"),
            PkiError::MissingPrivateKey
        );
        // key (+certificate) only -> assertion credential.
        let resolved = resolve_client_credential(
            "",
            Some(&key_pem),
            Some(&cert_pem),
            AssertionParams {
                thumbprint: X5tMode::Sha1,
                ..Default::default()
            },
        )
        .expect("pki credential");
        let ResolvedCredential::ClientAssertion(material) = resolved else {
            panic!("expected an assertion credential");
        };
        assert!(material.certificate().is_some());
    }

    // -- non-disclosure ------------------------------------------------------

    #[test]
    fn debug_and_errors_never_leak_key_or_assertion_material() {
        let key = test_key();
        let key_pem = pkcs8_pem(&key);
        // A distinctive base64 run from the private document: anything that
        // leaked key material tends to leak this too.
        let body = key_pem
            .lines()
            .find(|line| line.len() > 40 && !line.starts_with("-----"))
            .expect("pkcs8 pem has long body lines");
        let marker = &body[..32];

        let material =
            ClientAssertionKey::from_pem(key_pem.as_bytes(), None, Default::default())
                .expect("key-only material");
        let assertion = material
            .mint("libredev-client", "https://idp.example/token")
            .expect("mint");
        let signature_marker = assertion.as_str().rsplit('.').next().expect("signature");

        let mut rendered = format!("{material:?}");
        rendered.push_str(&format!("{assertion:?}"));
        rendered.push_str(&format!("{assertion}"));
        let mismatch = {
            let other = test_key();
            let cert_pem = pem_encode("CERTIFICATE", &self_signed_cert_der(&other, "other"));
            ClientAssertionKey::from_pem(key_pem.as_bytes(), Some(cert_pem.as_bytes()), Default::default())
                .expect_err("mismatch must refuse")
        };
        rendered.push_str(&mismatch.to_string());
        rendered.push_str(&format!("{mismatch:?}"));
        // A corrupted PEM body containing the marker: the refusal reason is
        // static and must not quote it back.
        let corrupted = format!("-----BEGIN PRIVATE KEY-----\n{marker}\n-----END PRIVATE KEY-----\n");
        let parse_error =
            ClientAssertionKey::from_pem(corrupted.as_bytes(), None, Default::default())
                .expect_err("malformed base64 must refuse");
        rendered.push_str(&parse_error.to_string());

        assert!(
            !rendered.contains(marker),
            "private key material leaked into Debug/errors"
        );
        assert!(
            !rendered.contains(signature_marker),
            "minted assertion leaked into Debug"
        );
        assert!(rendered.contains("redacted"), "redaction markers present");
    }
}
