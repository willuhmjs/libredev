//! Cloud instance-identity exchange (reference: Coder's public agent-auth
//! routes): an agent on a cloud instance that can fetch a *signed* platform
//! identity proves its instance id to the control plane and trades that
//! proof for its agent token — no token in hand yet, which is exactly the
//! bootstrap problem these routes solve.
//!
//! Providers, verifiers, and their trust sources:
//!
//! * [`aws`] — EC2 identity document + raw RSA PKCS#1 v1.5 signature,
//!   verified against deployment-supplied region certificates.
//! * [`azure`] — IMDS PKCS#7 envelope, signer CN gated to the documented
//!   metadata hostnames, chained to pinned roots.
//! * [`gcp`] — GCE signed JWT (`RS256`), verified against Google's published
//!   JWKS with audience pinned to [`gcp::GOOGLE_JWT_AUDIENCE`].
//!
//! The three public verifier traits are the injection seam the route
//! handlers and tests drive; [`RealIdentityVerifiers`] is the production
//! composition. The exchange itself (route handlers) looks the instance id
//! up through `workspace_agent_instances` rows written at projection, binds
//! to the agent's latest build, rotates the agent token, and returns the
//! new plaintext exactly once — only its keyring hash is stored.

mod aws;
mod azure;
mod certs;
mod der;
mod gcp;
mod handlers;
mod pkcs7;

#[cfg(test)]
mod testkit;

use std::sync::Arc;

use async_trait::async_trait;

use azure::AZURE_IDENTITY_CA_DIR_ENV;

use crate::agents::KeyRing;

pub(crate) use handlers::instance_identity_routes;
pub use handlers::{
    AgentIdentityToken, AwsInstanceIdentityToken, AzureInstanceIdentityToken,
    GoogleInstanceIdentityToken, InstanceIdentityExchangeResponse,
};

/// A verifier's refusal, split by the HTTP status the route owes the
/// caller: `Invalid` is a credential problem (401), `NotConfigured` is a
/// deployment problem (503).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityReject {
    /// The presented credential is malformed, expired, or unsigned. The
    /// message is safe to log; the route's response keeps it generic.
    Invalid(String),
    /// The provider's trust material is absent or unreadable on this
    /// deployment.
    NotConfigured(String),
}

/// Internal validator error; `Internal` variants surface as 500s at the
/// route and never as credential rejections.
#[derive(Debug, Clone)]
pub(crate) enum IdentityError {
    Invalid(String),
    NotConfigured(String),
    Internal(String),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => write!(formatter, "invalid identity: {message}"),
            Self::NotConfigured(message) => {
                write!(formatter, "identity trust not configured: {message}")
            }
            Self::Internal(message) => write!(formatter, "identity validation error: {message}"),
        }
    }
}

impl IdentityError {
    fn to_reject(&self) -> IdentityReject {
        match self {
            Self::Invalid(message) => IdentityReject::Invalid(message.clone()),
            Self::NotConfigured(message) => IdentityReject::NotConfigured(message.clone()),
            Self::Internal(message) => IdentityReject::Invalid(message.clone()),
        }
    }
}

/// AWS document verifier seam.
pub trait AwsInstanceIdentityVerifier: Send + Sync + std::fmt::Debug {
    /// Validate `(document, base64 signature)`; returns the instance id.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityReject::Invalid`] for bad credentials and
    /// [`IdentityReject::NotConfigured`] when trust material is missing.
    fn validate(&self, document: &str, signature_b64: &str) -> Result<String, IdentityReject>;
}

/// Azure envelope verifier seam.
pub trait AzureInstanceIdentityVerifier: Send + Sync + std::fmt::Debug {
    /// Validate a base64 PKCS#7 envelope; returns the VM id.
    ///
    /// # Errors
    ///
    /// As [`AzureInstanceIdentityVerifier::validate`] documents; rejections
    /// mirror the AWS trait.
    fn validate(&self, signature_b64: &str) -> Result<String, IdentityReject>;
}

/// Google JWT verifier seam (async: the JWKS source may need a fetch).
#[async_trait]
pub trait GoogleInstanceIdentityVerifier: Send + Sync + std::fmt::Debug {
    /// Validate a compact JWS; returns the instance id.
    ///
    /// # Errors
    ///
    /// As [`AwsInstanceIdentityVerifier::validate`].
    async fn validate(&self, json_web_token: &str) -> Result<String, IdentityReject>;
}

/// Production AWS verifier.
#[derive(Debug)]
pub struct RealAwsVerifier {
    certificates: Arc<dyn aws::AwsIdentityCertificates>,
}

impl AwsInstanceIdentityVerifier for RealAwsVerifier {
    fn validate(&self, document: &str, signature_b64: &str) -> Result<String, IdentityReject> {
        aws::validate_identity(
            self.certificates.as_ref(),
            document,
            signature_b64,
            chrono::Utc::now(),
        )
        .map_err(|error| error.to_reject())
    }
}

/// Production Azure verifier.
#[derive(Debug)]
pub struct RealAzureVerifier {
    certificates: Arc<dyn azure::AzureIdentityCertificates>,
}

impl AzureInstanceIdentityVerifier for RealAzureVerifier {
    fn validate(&self, signature_b64: &str) -> Result<String, IdentityReject> {
        azure::validate_identity(
            self.certificates.as_ref(),
            signature_b64,
            chrono::Utc::now(),
        )
        .map_err(|error| error.to_reject())
    }
}

/// Production Google verifier.
#[derive(Debug)]
pub struct RealGoogleVerifier {
    source: Arc<dyn gcp::JwksSource>,
}

#[async_trait]
impl GoogleInstanceIdentityVerifier for RealGoogleVerifier {
    async fn validate(&self, json_web_token: &str) -> Result<String, IdentityReject> {
        gcp::validate_identity(
            self.source.as_ref(),
            gcp::GOOGLE_JWT_AUDIENCE,
            json_web_token,
            chrono::Utc::now().timestamp(),
        )
        .await
        .map_err(|error| error.to_reject())
    }
}

/// The three provider verifiers a deployment mounts.
#[derive(Debug)]
pub struct IdentityVerifiers {
    pub aws: Arc<dyn AwsInstanceIdentityVerifier>,
    pub azure: Arc<dyn AzureInstanceIdentityVerifier>,
    pub google: Arc<dyn GoogleInstanceIdentityVerifier>,
}

impl IdentityVerifiers {
    /// Assemble from injected verifiers (tests drive this with fakes).
    #[must_use]
    pub fn new(
        aws: Arc<dyn AwsInstanceIdentityVerifier>,
        azure: Arc<dyn AzureInstanceIdentityVerifier>,
        google: Arc<dyn GoogleInstanceIdentityVerifier>,
    ) -> Self {
        Self { aws, azure, google }
    }

    /// Production composition: AWS/Azure read their CA directories from the
    /// environment (fail closed when unset); Google uses the published
    /// JWKS endpoint (overridable via [`GOOGLE_JWKS_URL_ENV`]).
    #[must_use]
    pub fn production() -> Self {
        Self {
            aws: Arc::new(RealAwsVerifier {
                certificates: aws::default_aws_certificates(),
            }),
            azure: Arc::new(RealAzureVerifier {
                certificates: production_azure_certificates(),
            }),
            google: Arc::new(RealGoogleVerifier {
                source: Arc::new(gcp::HttpJwksSource::from_env()),
            }),
        }
    }
}

fn production_azure_certificates() -> Arc<dyn azure::AzureIdentityCertificates> {
    match std::env::var(AZURE_IDENTITY_CA_DIR_ENV) {
        Ok(dir) if !dir.is_empty() => {
            let intermediates = std::env::var("LIBREDEV_AZURE_IDENTITY_INTERMEDIATES_DIR")
                .ok()
                .filter(|value| !value.is_empty());
            Arc::new(azure::DirectoryAzureCertificates::new(
                dir,
                intermediates.map(std::path::PathBuf::from),
            ))
        }
        _ => Arc::new(azure::UnconfiguredAzureCertificates),
    }
}

/// Mounted service of the exchange routes: the token keyring to rotate
/// through, plus the provider verifiers. The dev default keeps the same
/// posture as [`crate::agents::agent_routes_default`]: real verifiers wired
/// to their fail-closed sources.
#[derive(Debug)]
pub struct InstanceIdentityService {
    pub(crate) keyring: Arc<dyn KeyRing>,
    pub(crate) verifiers: Arc<IdentityVerifiers>,
    /// Credential lifetime stamped on the exchanged token
    /// (`agent.token_ttl`, same value the [`AgentService`](super::AgentService)
    /// carries — the nest builds this service from it).
    pub(crate) token_ttl: std::time::Duration,
}

impl InstanceIdentityService {
    /// Production verifiers over the given keyring.
    #[must_use]
    pub fn new(keyring: Arc<dyn KeyRing>) -> Self {
        Self::with_verifiers(keyring, Arc::new(IdentityVerifiers::production()))
    }

    /// Injected verifiers (tests).
    #[must_use]
    pub fn with_verifiers(keyring: Arc<dyn KeyRing>, verifiers: Arc<IdentityVerifiers>) -> Self {
        Self {
            keyring,
            verifiers,
            token_ttl: libredev_config::AgentConfig::default().token_ttl,
        }
    }

    /// Stamp the deployment's `agent.token_ttl` onto exchanged tokens.
    #[must_use]
    pub fn with_token_ttl(mut self, token_ttl: std::time::Duration) -> Self {
        self.token_ttl = token_ttl;
        self
    }
}
