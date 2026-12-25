//! SMTP client-certificate identity and verified TLS construction.
//!
//! The configuration crate deliberately does not depend on this module. The
//! queued configuration-integration lane can adapt its SMTP settings to
//! [`SmtpClientCertificatePair`] and pass that pair to [`SmtpTlsConfig`] or
//! [`SmtpTlsTransport`]. Until a pair is supplied, the factory retains the
//! original rustls `with_no_client_auth` behavior.
//!
//! Private keys are held in a redacting wrapper and all errors are static
//! messages. In particular, PEM parser and rustls errors are never formatted
//! into an error: those errors can contain input material and are not safe for
//! logs, audit records, or support bundles.

use std::{
    fmt,
    io::BufReader,
    path::{Path, PathBuf},
    sync::Arc,
};

use rustls::{
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName,
        pem::{SectionKind, from_buf},
    },
    sign::CertifiedKey,
};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

/// A safe, non-secret failure while loading SMTP TLS material.
///
/// This enum intentionally contains no parser, rustls, I/O, path, or PEM
/// payload. Callers can log or persist it without disclosing a private key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MtlsError {
    #[error("SMTP client certificate is not configured")]
    MissingCertificate,
    #[error("SMTP client private key is not configured")]
    MissingPrivateKey,
    #[error("SMTP client certificate PEM is invalid or contains no certificates")]
    InvalidCertificate,
    #[error("SMTP client private key PEM is invalid or contains no private key")]
    InvalidPrivateKey,
    #[error("SMTP client certificate and private key do not match")]
    MismatchedPair,
    #[error("SMTP client certificate/private key pair is invalid")]
    InvalidPair,
    #[error("SMTP client certificate file could not be opened")]
    CertificateFileOpen,
    #[error("SMTP client private key file could not be opened")]
    PrivateKeyFileOpen,
    #[error("SMTP native CA bundle is invalid")]
    NativeCaInvalid,
    #[error("SMTP CA bundle could not be opened")]
    CaBundleOpen,
    #[error("SMTP CA bundle is invalid")]
    CaBundleInvalid,
    #[error("SMTP CA bundle contains no certificates")]
    CaBundleEmpty,
    #[error("SMTP has no trusted CA certificates")]
    NoTrustedCertificates,
    #[error("SMTP TLS protocol configuration failed")]
    TlsProtocolConfiguration,
    #[error("SMTP TLS server name is invalid")]
    InvalidServerName,
    #[error("SMTP STARTTLS certificate or hostname verification failed")]
    CertificateVerificationFailed,
}

/// PEM-encoded client certificate chain used for SMTP mutual TLS.
///
/// The first certificate must be the end-entity certificate. The certificate
/// is public material, but its Debug form is bounded and redacted as well so
/// support output does not accidentally dump a large certificate bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpClientCertificate {
    pem: String,
}

impl SmtpClientCertificate {
    /// Wrap a PEM certificate chain without reading or validating it yet.
    #[must_use]
    pub fn new(pem: impl Into<String>) -> Self {
        Self { pem: pem.into() }
    }

    /// Read a PEM certificate chain from a file.
    ///
    /// # Errors
    ///
    /// Returns a static error when the file cannot be read or is not UTF-8
    /// PEM. The path and file contents are not included in the error.
    pub fn from_file(path: &Path) -> Result<Self, MtlsError> {
        let bytes = std::fs::read(path).map_err(|_| MtlsError::CertificateFileOpen)?;
        let pem = String::from_utf8(bytes).map_err(|_| MtlsError::InvalidCertificate)?;
        Ok(Self::new(pem))
    }

    /// Whether this value has no non-whitespace content.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pem.trim().is_empty()
    }

    /// Parse and validate all certificate sections in the chain.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidCertificate`] for malformed PEM, invalid
    /// base64, or a bundle with no certificate sections.
    pub fn parse(&self) -> Result<Vec<CertificateDer<'static>>, MtlsError> {
        parse_certificate_chain(&self.pem)
    }
}

impl fmt::Debug for SmtpClientCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpClientCertificate")
            .field("pem", &"<redacted>")
            .finish()
    }
}

/// PEM-encoded private key for an SMTP client certificate.
///
/// The byte buffer is overwritten on drop. Both Debug and Display are
/// redacted; use the pair parser rather than logging this value or its parsed
/// rustls representation.
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpClientPrivateKey {
    pem: Vec<u8>,
}

impl SmtpClientPrivateKey {
    /// Wrap a PEM private key without reading or validating it yet.
    #[must_use]
    pub fn new(pem: impl Into<String>) -> Self {
        Self {
            pem: pem.into().into_bytes(),
        }
    }

    /// Read a PEM private key from a file.
    ///
    /// # Errors
    ///
    /// Returns a static error when the file cannot be read. The path and key
    /// bytes are not included in the error.
    pub fn from_file(path: &Path) -> Result<Self, MtlsError> {
        let pem = std::fs::read(path).map_err(|_| MtlsError::PrivateKeyFileOpen)?;
        Ok(Self { pem })
    }

    /// Whether this value has no non-whitespace content.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pem.iter().all(|byte| byte.is_ascii_whitespace())
    }

    /// Validate that the value contains exactly one parseable private key.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::InvalidPrivateKey`] for malformed PEM, multiple
    /// private keys, invalid DER, or a bundle with no private-key section.
    pub fn validate(&self) -> Result<(), MtlsError> {
        let private_key = self.parse()?;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .key_provider
            .load_private_key(private_key)
            .map(|_| ())
            .map_err(|_| MtlsError::InvalidPrivateKey)
    }

    fn parse(&self) -> Result<PrivateKeyDer<'static>, MtlsError> {
        let pem = std::str::from_utf8(&self.pem).map_err(|_| MtlsError::InvalidPrivateKey)?;
        parse_private_key(pem)
    }
}

impl Drop for SmtpClientPrivateKey {
    fn drop(&mut self) {
        self.pem.fill(0);
    }
}

impl fmt::Debug for SmtpClientPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SmtpClientPrivateKey(\"***\")")
    }
}

impl fmt::Display for SmtpClientPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("***")
    }
}

/// An optional, paired SMTP client certificate and private key.
///
/// `None` on the TLS factory means no client authentication. A `Some` pair
/// with either half absent is intentionally representable so configuration
/// validation can report the missing half instead of silently disabling mTLS.
#[derive(Clone, Default)]
pub struct SmtpClientCertificatePair {
    certificate: Option<SmtpClientCertificate>,
    private_key: Option<SmtpClientPrivateKey>,
}

impl SmtpClientCertificatePair {
    /// Construct a pair from already-wrapped certificate and key values.
    #[must_use]
    pub fn new(certificate: SmtpClientCertificate, private_key: SmtpClientPrivateKey) -> Self {
        Self {
            certificate: Some(certificate),
            private_key: Some(private_key),
        }
    }

    /// Construct an optional pair from already-wrapped values.
    ///
    /// Two `None` values mean no client identity; one `None` value remains an
    /// incomplete pair for validation.
    #[must_use]
    pub fn from_optional(
        certificate: Option<SmtpClientCertificate>,
        private_key: Option<SmtpClientPrivateKey>,
    ) -> Option<Self> {
        match (certificate, private_key) {
            (None, None) => None,
            (certificate, private_key) => Some(Self {
                certificate,
                private_key,
            }),
        }
    }

    /// Construct a complete pair from PEM values.
    #[must_use]
    pub fn from_pem(
        certificate: impl Into<String>,
        private_key: impl Into<String>,
    ) -> Self {
        Self::new(
            SmtpClientCertificate::new(certificate),
            SmtpClientPrivateKey::new(private_key),
        )
    }

    /// Construct an optional pair from PEM values.
    ///
    /// Two `None` values mean no client identity. One `None` value remains a
    /// present but incomplete pair and is rejected by [`Self::validate`].
    #[must_use]
    pub fn from_optional_pem(
        certificate: Option<String>,
        private_key: Option<String>,
    ) -> Option<Self> {
        Self::from_optional(
            certificate.map(SmtpClientCertificate::new),
            private_key.map(SmtpClientPrivateKey::new),
        )
    }

    /// Read a complete certificate/key pair from two files.
    ///
    /// # Errors
    ///
    /// Returns a static error if either file cannot be read.
    pub fn from_files(
        certificate_file: &Path,
        private_key_file: &Path,
    ) -> Result<Self, MtlsError> {
        Ok(Self {
            certificate: Some(SmtpClientCertificate::from_file(certificate_file)?),
            private_key: Some(SmtpClientPrivateKey::from_file(private_key_file)?),
        })
    }

    /// Adapt optional file settings to an optional pair.
    ///
    /// Two absent paths mean no client identity. If exactly one path is
    /// present, the other half remains absent so validation reports the
    /// incomplete pair. No path or file contents are included in errors.
    ///
    /// # Errors
    ///
    /// Returns a static error if a supplied file cannot be read.
    pub fn from_optional_files(
        certificate_file: Option<&Path>,
        private_key_file: Option<&Path>,
    ) -> Result<Option<Self>, MtlsError> {
        match (certificate_file, private_key_file) {
            (None, None) => Ok(None),
            (Some(certificate), Some(private_key)) => {
                Self::from_files(certificate, private_key).map(Some)
            }
            (certificate, private_key) => Ok(Some(Self {
                certificate: certificate.map(SmtpClientCertificate::from_file).transpose()?,
                private_key: private_key.map(SmtpClientPrivateKey::from_file).transpose()?,
            })),
        }
    }

    /// The certificate half, if configured.
    #[must_use]
    pub fn certificate(&self) -> Option<&SmtpClientCertificate> {
        self.certificate.as_ref()
    }

    /// The redacted private-key half, if configured.
    #[must_use]
    pub fn private_key(&self) -> Option<&SmtpClientPrivateKey> {
        self.private_key.as_ref()
    }

    /// Validate presence, PEM parsing, and certificate/key consistency.
    ///
    /// # Errors
    ///
    /// Returns a static error for a missing half, malformed PEM, an invalid
    /// key, or a certificate/private-key mismatch.
    pub fn validate(&self) -> Result<(), MtlsError> {
        self.parse().map(|_| ())
    }

    /// Parse the pair into owned rustls DER values after validating it.
    ///
    /// The returned value has a redacted Debug implementation and does not
    /// expose its private key through a public accessor.
    ///
    /// # Errors
    ///
    /// Returns a static error for incomplete or invalid material.
    pub fn parse(&self) -> Result<ParsedSmtpClientIdentity, MtlsError> {
        let certificate = self
            .certificate
            .as_ref()
            .filter(|certificate| !certificate.is_empty())
            .ok_or(MtlsError::MissingCertificate)?;
        let private_key = self
            .private_key
            .as_ref()
            .filter(|private_key| !private_key.is_empty())
            .ok_or(MtlsError::MissingPrivateKey)?;
        let certificate_chain = certificate.parse()?;
        let private_key = private_key.parse()?;
        validate_certificate_key_pair(&certificate_chain, &private_key)?;
        Ok(ParsedSmtpClientIdentity {
            certificate_chain,
            private_key,
        })
    }
}

impl fmt::Debug for SmtpClientCertificatePair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpClientCertificatePair")
            .field(
                "certificate",
                &self.certificate.as_ref().map(|certificate| {
                    if certificate.is_empty() {
                        "empty"
                    } else {
                        "present"
                    }
                }),
            )
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "***"),
            )
            .finish()
    }
}

/// Validated rustls client identity. The private key is private to this module.
pub struct ParsedSmtpClientIdentity {
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
}

impl ParsedSmtpClientIdentity {
    /// The validated certificate chain, with the end entity first.
    #[must_use]
    pub fn certificate_chain(&self) -> &[CertificateDer<'static>] {
        &self.certificate_chain
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ) {
        (self.certificate_chain, self.private_key)
    }
}

impl fmt::Debug for ParsedSmtpClientIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParsedSmtpClientIdentity")
            .field("certificate_count", &self.certificate_chain.len())
            .field("private_key", &"***")
            .finish()
    }
}

/// SMTP TLS settings independent of the configuration crate.
///
/// `ca_file` augments (rather than replaces) native roots. `client_identity`
/// is `None` for the existing no-client-auth mode.
#[derive(Clone, Default)]
pub struct SmtpTlsConfig {
    pub ca_file: Option<PathBuf>,
    pub client_identity: Option<SmtpClientCertificatePair>,
}

impl SmtpTlsConfig {
    #[must_use]
    pub fn new(
        ca_file: Option<PathBuf>,
        client_identity: Option<SmtpClientCertificatePair>,
    ) -> Self {
        Self {
            ca_file,
            client_identity,
        }
    }

    /// Build a rustls client configuration with verified server authentication.
    ///
    /// # Errors
    ///
    /// Returns a static error for invalid roots, protocol setup, or identity
    /// material. No underlying secret-bearing error is exposed.
    pub fn client_config(&self) -> Result<rustls::ClientConfig, MtlsError> {
        smtp_tls_config(self.ca_file.as_deref(), self.client_identity.as_ref())
    }

    /// Build a connector suitable for a verified STARTTLS upgrade.
    ///
    /// # Errors
    ///
    /// Returns the same static configuration errors as [`Self::client_config`].
    pub fn connector(&self) -> Result<TlsConnector, MtlsError> {
        self.client_config().map(|config| TlsConnector::from(Arc::new(config)))
    }
}

impl fmt::Debug for SmtpTlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpTlsConfig")
            .field("ca_file", &self.ca_file)
            .field("client_identity", &self.client_identity)
            .finish()
    }
}

/// Build an SMTP rustls client configuration.
///
/// Native roots are loaded first and the optional CA file is added to them.
/// Server certificate and hostname verification remain enabled. A configured
/// pair is installed through rustls's `with_client_auth_cert` API; without a
/// pair this returns the original `with_no_client_auth` configuration.
///
/// # Errors
///
/// Returns a static, redacted error for invalid roots or client material.
pub fn smtp_tls_config(
    ca_file: Option<&Path>,
    client_identity: Option<&SmtpClientCertificatePair>,
) -> Result<rustls::ClientConfig, MtlsError> {
    let roots = load_roots(ca_file)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| MtlsError::TlsProtocolConfiguration)?
        .with_root_certificates(roots);
    match client_identity {
        Some(pair) => {
            let identity = pair.parse()?;
            let (certificate_chain, private_key) = identity.into_parts();
            builder
                .with_client_auth_cert(certificate_chain, private_key)
                .map_err(classify_identity_error)
        }
        None => Ok(builder.with_no_client_auth()),
    }
}

/// A focused verified-TLS seam for the SMTP STARTTLS transport.
///
/// The server name is retained and passed to every rustls handshake. This type
/// does not disable verification or provide a plaintext fallback.
#[derive(Clone)]
pub struct SmtpTlsTransport {
    connector: TlsConnector,
    server_name: ServerName<'static>,
    client_authentication: bool,
}

impl SmtpTlsTransport {
    /// Build a connector and validate the SMTP hostname override.
    ///
    /// # Errors
    ///
    /// Returns a static error for an invalid server name, roots, or identity.
    pub fn new(
        ca_file: Option<&Path>,
        client_identity: Option<&SmtpClientCertificatePair>,
        host: &str,
        tls_server_name: Option<&str>,
    ) -> Result<Self, MtlsError> {
        let server_name = tls_server_name.unwrap_or(host);
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| MtlsError::InvalidServerName)?;
        let connector = TlsConnector::from(Arc::new(smtp_tls_config(
            ca_file,
            client_identity,
        )?));
        Ok(Self {
            connector,
            server_name,
            client_authentication: client_identity.is_some(),
        })
    }

    /// Upgrade a TCP stream, retaining certificate and hostname verification.
    ///
    /// # Errors
    ///
    /// Returns [`MtlsError::CertificateVerificationFailed`] without including
    /// the rustls error or any peer/key material.
    pub async fn connect(
        &self,
        stream: TcpStream,
    ) -> Result<TlsStream<TcpStream>, MtlsError> {
        self.connector
            .connect(self.server_name.clone(), stream)
            .await
            .map_err(|_| MtlsError::CertificateVerificationFailed)
    }
}

impl fmt::Debug for SmtpTlsTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpTlsTransport")
            .field("server_name", &self.server_name)
            .field("client_authentication", &self.client_authentication)
            .finish_non_exhaustive()
    }
}

fn parse_certificate_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>, MtlsError> {
    let sections = pem_sections(pem, MtlsError::InvalidCertificate)?;
    let mut certificate_chain = Vec::new();
    for (kind, der) in sections {
        match kind {
            SectionKind::Certificate => certificate_chain.push(CertificateDer::from(der)),
            SectionKind::PrivateKey | SectionKind::EcPrivateKey | SectionKind::RsaPrivateKey => {
                return Err(MtlsError::InvalidCertificate);
            }
            _ => {}
        }
    }
    if certificate_chain.is_empty() {
        Err(MtlsError::InvalidCertificate)
    } else {
        Ok(certificate_chain)
    }
}

fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, MtlsError> {
    let sections = pem_sections(pem, MtlsError::InvalidPrivateKey)?;
    let mut private_key: Option<PrivateKeyDer<'static>> = None;
    for (kind, der) in sections {
        let candidate = match kind {
            SectionKind::PrivateKey => PrivateKeyDer::Pkcs8(der.into()),
            SectionKind::EcPrivateKey => PrivateKeyDer::Sec1(der.into()),
            SectionKind::RsaPrivateKey => PrivateKeyDer::Pkcs1(der.into()),
            _ => continue,
        };
        if private_key.replace(candidate).is_some() {
            return Err(MtlsError::InvalidPrivateKey);
        }
    }
    private_key.ok_or(MtlsError::InvalidPrivateKey)
}

fn pem_sections(
    pem: &str,
    error: MtlsError,
) -> Result<Vec<(SectionKind, Vec<u8>)>, MtlsError> {
    let mut reader = BufReader::new(pem.as_bytes());
    let mut sections = Vec::new();
    loop {
        match from_buf(&mut reader) {
            Ok(Some(section)) => sections.push(section),
            Ok(None) => return Ok(sections),
            Err(_) => return Err(error),
        }
    }
}

fn validate_certificate_key_pair(
    certificate_chain: &[CertificateDer<'static>],
    private_key: &PrivateKeyDer<'static>,
) -> Result<(), MtlsError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(private_key.clone_key())
        .map_err(|_| MtlsError::InvalidPrivateKey)?;
    let certified_key = CertifiedKey::new(certificate_chain.to_vec(), signing_key);
    certified_key
        .keys_match()
        .map(|_| ())
        .map_err(classify_identity_error)
}

fn classify_identity_error(error: rustls::Error) -> MtlsError {
    match error {
        rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
            MtlsError::MismatchedPair
        }
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
            MtlsError::InvalidCertificate
        }
        _ => MtlsError::InvalidPair,
    }
}

fn load_roots(ca_file: Option<&Path>) -> Result<rustls::RootCertStore, MtlsError> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let mut added = native.certs.len();
    for certificate in native.certs {
        roots
            .add(certificate)
            .map_err(|_| MtlsError::NativeCaInvalid)?;
    }
    if let Some(path) = ca_file {
        let file = std::fs::File::open(path).map_err(|_| MtlsError::CaBundleOpen)?;
        let mut custom = 0_usize;
        for certificate in rustls_pemfile::certs(&mut BufReader::new(file)) {
            let certificate = certificate.map_err(|_| MtlsError::CaBundleInvalid)?;
            roots
                .add(certificate)
                .map_err(|_| MtlsError::CaBundleInvalid)?;
            custom += 1;
        }
        if custom == 0 {
            return Err(MtlsError::CaBundleEmpty);
        }
        added += custom;
    }
    if added == 0 {
        return Err(MtlsError::NoTrustedCertificates);
    }
    Ok(roots)
}

#[cfg(test)]
mod tests;
