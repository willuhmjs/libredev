//! Rustls transport configuration for provisioner daemons.
//!
//! Tonic uses rustls' safe protocol defaults, which prefer TLS 1.3 and retain
//! TLS 1.2 as the minimum. Both client and server require `h2` ALPN negotiation.

use tonic::transport::{
    Certificate, ClientTlsConfig, Endpoint, Error, Identity,
    ServerTlsConfig as TonicServerTlsConfig,
};

/// TLS settings for the daemon's dialing client.
///
/// WebPKI's standard roots are always enabled. A custom CA is additive, and a
/// client identity enables mutual TLS when the server requests it.
#[derive(Clone, Default)]
pub struct DaemonTlsConfig {
    ca_certificate: Option<Certificate>,
    client_identity: Option<Identity>,
}

impl DaemonTlsConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust an additional PEM-encoded CA for server certificate validation.
    #[must_use]
    pub fn with_ca_certificate(mut self, pem: impl AsRef<[u8]>) -> Self {
        self.ca_certificate = Some(Certificate::from_pem(pem));
        self
    }

    /// Present a PEM-encoded client certificate chain and private key.
    #[must_use]
    pub fn with_client_identity(
        mut self,
        certificate_chain: impl AsRef<[u8]>,
        private_key: impl AsRef<[u8]>,
    ) -> Self {
        self.client_identity = Some(Identity::from_pem(certificate_chain, private_key));
        self
    }

    pub(crate) fn apply(&self, endpoint: Endpoint) -> Result<Endpoint, Error> {
        let mut tls = ClientTlsConfig::new().with_webpki_roots();
        if let Some(certificate) = &self.ca_certificate {
            tls = tls.ca_certificate(certificate.clone());
        }
        if let Some(identity) = &self.client_identity {
            tls = tls.identity(identity.clone());
        }
        endpoint.tls_config(tls)
    }
}

impl std::fmt::Debug for DaemonTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonTlsConfig")
            .field("custom_ca", &self.ca_certificate.is_some())
            .field(
                "client_identity",
                &self.client_identity.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// TLS identity and optional client-CA policy for the production server.
#[derive(Clone)]
pub struct ServerTlsConfig {
    identity: Identity,
    client_ca_root: Option<Certificate>,
}

impl ServerTlsConfig {
    /// Create a server configuration from a PEM certificate chain and key.
    #[must_use]
    pub fn new(certificate_chain: impl AsRef<[u8]>, private_key: impl AsRef<[u8]>) -> Self {
        Self {
            identity: Identity::from_pem(certificate_chain, private_key),
            client_ca_root: None,
        }
    }

    /// Require client certificates signed by this PEM-encoded CA.
    #[must_use]
    pub fn with_client_ca_root(mut self, pem: impl AsRef<[u8]>) -> Self {
        self.client_ca_root = Some(Certificate::from_pem(pem));
        self
    }

    pub(crate) fn into_tonic(self) -> TonicServerTlsConfig {
        let mut tls = TonicServerTlsConfig::new().identity(self.identity);
        if let Some(certificate) = self.client_ca_root {
            tls = tls.client_ca_root(certificate);
        }
        tls
    }
}

impl std::fmt::Debug for ServerTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTlsConfig")
            .field("identity", &"[redacted]")
            .field(
                "client_ca_root",
                &self.client_ca_root.as_ref().map(|_| "[present]"),
            )
            .finish()
    }
}
