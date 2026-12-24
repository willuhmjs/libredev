//! Cloud instance-identity proof acquisition and anonymous token exchange.
//!
//! The control plane deliberately has no bearer credential at this point. This
//! module therefore uses two independent HTTP clients: one for the platform
//! metadata service and one for the public `/agent/exchange/*` routes. No
//! proof or exchanged token is included in an error message.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use url::Url;

use crate::config::canonical_agent_token;

/// Default EC2 instance metadata address.
pub const AWS_METADATA_BASE: &str = "http://169.254.169.254";
/// Default Azure instance metadata address.
pub const AZURE_METADATA_BASE: &str = "http://169.254.169.254";
/// Default Google Compute Engine metadata address.
pub const GOOGLE_METADATA_BASE: &str = "http://169.254.169.254";

const METADATA_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const METADATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const METADATA_PROOF_TIMEOUT: Duration = Duration::from_secs(5);
const EXCHANGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const AWS_TOKEN_LIMIT: usize = 4 * 1024;
const AWS_DOCUMENT_LIMIT: usize = 64 * 1024;
const AWS_SIGNATURE_LIMIT: usize = 16 * 1024;
const AZURE_DOCUMENT_LIMIT: usize = 1024 * 1024;
const GOOGLE_JWT_LIMIT: usize = 16 * 1024;
const EXCHANGE_RESPONSE_LIMIT: usize = 64 * 1024;

/// A cloud provider supported by the public instance-identity exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstanceIdentityProvider {
    Aws,
    Azure,
    Google,
}

impl InstanceIdentityProvider {
    /// Parse the spelling used by `LIBREDEV_AGENT_AUTH` and Terraform state.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "aws-instance-identity" => Some(Self::Aws),
            "azure-instance-identity" => Some(Self::Azure),
            "google-instance-identity" => Some(Self::Google),
            _ => None,
        }
    }

    /// Canonical wire and environment spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws-instance-identity",
            Self::Azure => "azure-instance-identity",
            Self::Google => "google-instance-identity",
        }
    }

    /// Human-readable name used in diagnostics.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Aws => "AWS",
            Self::Azure => "Azure",
            Self::Google => "Google",
        }
    }

    /// Default metadata origin. All three clouds currently use the same
    /// link-local address, but the paths and required headers differ.
    #[must_use]
    pub const fn metadata_base(self) -> &'static str {
        match self {
            Self::Aws => AWS_METADATA_BASE,
            Self::Azure => AZURE_METADATA_BASE,
            Self::Google => GOOGLE_METADATA_BASE,
        }
    }
}

impl std::fmt::Display for InstanceIdentityProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identity-specific configuration. `metadata_base_url` is primarily useful
/// for a private metadata mirror and deterministic tests; it is restricted to
/// the link-local IMDS address or an IP-literal loopback address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityConfig {
    pub provider: InstanceIdentityProvider,
    /// Optional selector used when several agents share one instance ID.
    pub agent_name: Option<String>,
    /// Google service-account name or email; Google defaults to `default`.
    pub google_service_account: String,
    /// Optional metadata origin override. The production default is the
    /// provider's fixed link-local address.
    pub metadata_base_url: Option<String>,
}

impl IdentityConfig {
    #[must_use]
    pub fn new(provider: InstanceIdentityProvider) -> Self {
        Self {
            provider,
            agent_name: None,
            google_service_account: "default".to_owned(),
            metadata_base_url: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("invalid {provider} instance-identity metadata configuration: {message}")]
    MetadataConfig {
        provider: InstanceIdentityProvider,
        message: String,
    },
    #[error("{provider} instance-identity metadata acquisition failed: {message}")]
    Metadata {
        provider: InstanceIdentityProvider,
        message: String,
    },
    #[error("{provider} instance-identity exchange failed: {message}")]
    Exchange {
        provider: InstanceIdentityProvider,
        message: String,
    },
    #[error("{provider} instance-identity exchange returned a malformed agent credential")]
    InvalidCredential { provider: InstanceIdentityProvider },
}

impl IdentityError {
    fn metadata(provider: InstanceIdentityProvider, message: impl Into<String>) -> Self {
        Self::Metadata {
            provider,
            message: message.into(),
        }
    }

    fn exchange(provider: InstanceIdentityProvider, message: impl Into<String>) -> Self {
        Self::Exchange {
            provider,
            message: message.into(),
        }
    }
}

/// HTTP implementation of proof acquisition followed by the anonymous server
/// exchange. Constructing this value does not construct or authenticate the
/// agent API; callers exchange first and only then build `HttpAgentApi`.
pub struct HttpIdentityExchange {
    config: IdentityConfig,
    metadata_base: String,
    control_base: String,
    metadata: reqwest::Client,
    control: reqwest::Client,
}

impl HttpIdentityExchange {
    /// # Errors
    ///
    /// Returns an error for an unsafe metadata origin or an HTTP client that
    /// cannot be constructed.
    pub fn new(control_url: &str, config: IdentityConfig) -> Result<Self, IdentityError> {
        let metadata_base = config
            .metadata_base_url
            .clone()
            .unwrap_or_else(|| config.provider.metadata_base().to_owned());
        validate_metadata_base(&metadata_base).map_err(|message| {
            IdentityError::MetadataConfig {
                provider: config.provider,
                message,
            }
        })?;
        let metadata = metadata_client().map_err(|error| IdentityError::MetadataConfig {
            provider: config.provider,
            message: error,
        })?;
        let control = reqwest::Client::builder()
            .user_agent(concat!("libredev_agent/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(EXCHANGE_REQUEST_TIMEOUT)
            .timeout(EXCHANGE_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| IdentityError::exchange(config.provider, error.to_string()))?;
        Ok(Self {
            config,
            metadata_base: metadata_base.trim_end_matches('/').to_owned(),
            control_base: control_url.trim_end_matches('/').to_owned(),
            metadata,
            control,
        })
    }

    /// Acquire a fresh proof and exchange it for a canonical agent token.
    ///
    /// The exchange request is intentionally sent without an Authorization
    /// header. A successful exchange rotates the server-side credential, so
    /// callers must persist and adopt the returned token before using it.
    ///
    /// # Errors
    ///
    /// Returns a provider-attributed metadata or exchange error. Proof bytes
    /// and the returned credential are never formatted into the error.
    pub async fn exchange(&self) -> Result<String, IdentityError> {
        let provider = self.config.provider;
        let proof = timeout(METADATA_PROOF_TIMEOUT, self.acquire_proof())
            .await
            .map_err(|_| {
                IdentityError::metadata(
                    provider,
                    format!(
                        "timed out after {} seconds; check IMDS reachability",
                        METADATA_PROOF_TIMEOUT.as_secs()
                    ),
                )
            })??;
        let (path, body) = self.exchange_request(proof);
        let response = self
            .control
            .post(format!("{}{path}", self.control_base))
            .json(&body)
            .send()
            .await
            .map_err(|error| IdentityError::exchange(provider, error.to_string()))?;
        let status = response.status();
        let bytes = read_body_limited(response, EXCHANGE_RESPONSE_LIMIT)
            .await
            .map_err(|error| IdentityError::exchange(provider, error))?;
        if !status.is_success() {
            return Err(IdentityError::exchange(
                provider,
                exchange_error_message(status),
            ));
        }
        let response: ExchangeResponse = serde_json::from_slice(&bytes).map_err(|error| {
            IdentityError::exchange(
                provider,
                format!("control plane returned an invalid exchange response: {error}"),
            )
        })?;
        let token = response.session_token.trim();
        if !canonical_agent_token(token) {
            return Err(IdentityError::InvalidCredential { provider });
        }
        Ok(token.to_owned())
    }

    async fn acquire_proof(&self) -> Result<IdentityProof, IdentityError> {
        match self.config.provider {
            InstanceIdentityProvider::Aws => self.acquire_aws_proof().await,
            InstanceIdentityProvider::Azure => self.acquire_azure_proof().await,
            InstanceIdentityProvider::Google => self.acquire_google_proof().await,
        }
    }

    async fn acquire_aws_proof(&self) -> Result<IdentityProof, IdentityError> {
        let provider = InstanceIdentityProvider::Aws;
        let token_response = self
            .metadata
            .put(format!("{}/latest/api/token", self.metadata_base))
            .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
            .send()
            .await
            .map_err(|error| IdentityError::metadata(provider, error.to_string()))?;
        let token_status = token_response.status();
        let token = read_body_limited(token_response, AWS_TOKEN_LIMIT)
            .await
            .map_err(|error| IdentityError::metadata(provider, error))?;
        if !token_status.is_success() {
            return Err(IdentityError::metadata(
                provider,
                format!("IMDS token endpoint returned HTTP {token_status}"),
            ));
        }
        let token = String::from_utf8(token)
            .map_err(|_| IdentityError::metadata(provider, "IMDS token is not UTF-8"))?;
        let token = token.trim();
        if token.is_empty() {
            return Err(IdentityError::metadata(
                provider,
                "IMDS returned an empty token",
            ));
        }

        let signature = self
            .metadata_get(
                "/latest/dynamic/instance-identity/signature",
                Some(("X-aws-ec2-metadata-token", token)),
                AWS_SIGNATURE_LIMIT,
                false,
            )
            .await?;
        let document = self
            .metadata_get(
                "/latest/dynamic/instance-identity/document",
                Some(("X-aws-ec2-metadata-token", token)),
                AWS_DOCUMENT_LIMIT,
                false,
            )
            .await?;
        let signature = String::from_utf8(signature)
            .map_err(|_| IdentityError::metadata(provider, "IMDS signature is not UTF-8"))?;
        let signature = signature.trim();
        if signature.is_empty() {
            return Err(IdentityError::metadata(
                provider,
                "IMDS returned an empty signature",
            ));
        }
        // Keep the document bytes exactly as served: the signature covers the
        // raw JSON, not a re-serialized representation.
        let document = String::from_utf8(document)
            .map_err(|_| IdentityError::metadata(provider, "IMDS document is not UTF-8"))?;
        if document.trim().is_empty() {
            return Err(IdentityError::metadata(
                provider,
                "IMDS returned an empty document",
            ));
        }
        Ok(IdentityProof::Aws {
            document,
            signature: signature.to_owned(),
        })
    }

    async fn acquire_azure_proof(&self) -> Result<IdentityProof, IdentityError> {
        let provider = InstanceIdentityProvider::Azure;
        let bytes = self
            .metadata_get(
                "/metadata/attested/document?api-version=2020-09-01",
                Some(("Metadata", "true")),
                AZURE_DOCUMENT_LIMIT,
                false,
            )
            .await?;
        let document: AzureMetadataDocument = serde_json::from_slice(&bytes).map_err(|error| {
            IdentityError::metadata(provider, format!("invalid IMDS JSON: {error}"))
        })?;
        let signature = document.signature.trim();
        if signature.is_empty() {
            return Err(IdentityError::metadata(
                provider,
                "IMDS returned an empty signature",
            ));
        }
        // This server's strict exchange shape intentionally accepts only the
        // signature and agent_name. In particular, do not forward IMDS's
        // `encoding` member as an unknown field.
        Ok(IdentityProof::Azure {
            signature: signature.to_owned(),
        })
    }

    async fn acquire_google_proof(&self) -> Result<IdentityProof, IdentityError> {
        let provider = InstanceIdentityProvider::Google;
        let service_account = self.config.google_service_account.trim();
        if service_account.is_empty()
            || service_account
                .bytes()
                .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'?' | b'#'))
        {
            return Err(IdentityError::metadata(
                provider,
                "service account must be a non-empty metadata path segment",
            ));
        }
        let mut url = Url::parse(&format!("{}/", self.metadata_base))
            .map_err(|error| IdentityError::metadata(provider, error.to_string()))?;
        url.path_segments_mut()
            .map_err(|()| IdentityError::metadata(provider, "metadata URL cannot be a base URL"))?
            .pop_if_empty()
            .extend([
                "computeMetadata",
                "v1",
                "instance",
                "service-accounts",
                service_account,
                "identity",
            ]);
        url.query_pairs_mut()
            .append_pair("audience", "libredev")
            .append_pair("format", "full");
        let bytes = self
            .metadata_get_url(
                url,
                Some(("Metadata-Flavor", "Google")),
                GOOGLE_JWT_LIMIT,
                true,
            )
            .await?;
        let jwt = String::from_utf8(bytes)
            .map_err(|_| IdentityError::metadata(provider, "IMDS JWT is not UTF-8"))?;
        let jwt = jwt.trim();
        let segments: Vec<&str> = jwt.split('.').collect();
        if segments.len() != 3 || segments.iter().any(|segment| segment.is_empty()) {
            return Err(IdentityError::metadata(
                provider,
                "IMDS returned a malformed compact JWS",
            ));
        }
        Ok(IdentityProof::Google {
            json_web_token: jwt.to_owned(),
        })
    }

    async fn metadata_get(
        &self,
        path: &str,
        header: Option<(&str, &str)>,
        limit: usize,
        require_google_flavor: bool,
    ) -> Result<Vec<u8>, IdentityError> {
        let url = format!("{}{path}", self.metadata_base);
        self.metadata_get_url(
            Url::parse(&url).map_err(|error| {
                IdentityError::metadata(self.config.provider, error.to_string())
            })?,
            header,
            limit,
            require_google_flavor,
        )
        .await
    }

    async fn metadata_get_url(
        &self,
        url: Url,
        header: Option<(&str, &str)>,
        limit: usize,
        require_google_flavor: bool,
    ) -> Result<Vec<u8>, IdentityError> {
        let provider = self.config.provider;
        let mut request = self.metadata.get(url);
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        let response = request
            .send()
            .await
            .map_err(|error| IdentityError::metadata(provider, error.to_string()))?;
        let status = response.status();
        if require_google_flavor
            && response
                .headers()
                .get("metadata-flavor")
                .and_then(|value| value.to_str().ok())
                != Some("Google")
        {
            return Err(IdentityError::metadata(
                provider,
                "metadata response is missing Metadata-Flavor: Google",
            ));
        }
        let bytes = read_body_limited(response, limit)
            .await
            .map_err(|error| IdentityError::metadata(provider, error))?;
        if !status.is_success() {
            return Err(IdentityError::metadata(
                provider,
                format!("IMDS returned HTTP {status}"),
            ));
        }
        Ok(bytes)
    }

    fn exchange_request(&self, proof: IdentityProof) -> (String, ExchangeRequest) {
        let provider = self.config.provider;
        let agent_name = self
            .config
            .agent_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        let (provider_name, body) = match proof {
            IdentityProof::Aws {
                document,
                signature,
            } => (
                "aws-instance-identity",
                ExchangeRequest::Aws(AwsExchangeRequest {
                    signature,
                    document,
                    agent_name,
                }),
            ),
            IdentityProof::Azure { signature } => (
                "azure-instance-identity",
                ExchangeRequest::Azure(AzureExchangeRequest {
                    signature,
                    agent_name,
                }),
            ),
            IdentityProof::Google { json_web_token } => (
                "google-instance-identity",
                ExchangeRequest::Google(GoogleExchangeRequest {
                    json_web_token,
                    agent_name,
                }),
            ),
        };
        debug_assert_eq!(provider.as_str(), provider_name);
        (format!("/api/v1/agent/exchange/{provider_name}"), body)
    }
}

fn metadata_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(concat!("libredev_agent/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(METADATA_CONNECT_TIMEOUT)
        .timeout(METADATA_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|error| error.to_string())
}

/// Only the actual link-local IMDS address or an IP-literal loopback mirror is
/// permitted. Hostnames, HTTPS, userinfo, query strings, fragments, and
/// redirects are rejected so a metadata override cannot become a general SSRF
/// primitive or silently follow a proof to another origin.
pub(crate) fn validate_metadata_base(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|error| format!("invalid metadata URL: {error}"))?;
    if url.scheme() != "http" {
        return Err("metadata URL must use http".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("metadata URL must not contain userinfo".to_owned());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("metadata URL must not contain a query or fragment".to_owned());
    }
    if !url.path().is_empty() && url.path() != "/" {
        return Err("metadata URL must be an origin without a path".to_owned());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "metadata URL must have an IP-literal host".to_owned())?
        .trim_matches(['[', ']']);
    let address = host
        .parse::<std::net::IpAddr>()
        .map_err(|_| "metadata URL host must be an IP literal".to_owned())?;
    if address
        != "169.254.169.254"
            .parse::<std::net::IpAddr>()
            .expect("literal")
        && !address.is_loopback()
    {
        return Err("metadata URL host must be 169.254.169.254 or loopback".to_owned());
    }
    Ok(())
}

async fn read_body_limited(response: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(format!("response exceeds the {limit}-byte limit"));
    }
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("reading response: {error}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(format!("response exceeds the {limit}-byte limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn exchange_error_message(status: reqwest::StatusCode) -> String {
    match status {
        reqwest::StatusCode::UNAUTHORIZED => {
            "control plane rejected the instance identity proof".to_owned()
        }
        reqwest::StatusCode::NOT_FOUND => {
            "no agent is registered for this instance (or agent_name did not match)".to_owned()
        }
        reqwest::StatusCode::CONFLICT => {
            "multiple agents share this instance; set LIBREDEV_AGENT_NAME".to_owned()
        }
        reqwest::StatusCode::SERVICE_UNAVAILABLE => {
            "instance-identity exchange is not configured or unavailable".to_owned()
        }
        _ => format!("control plane returned HTTP {status}"),
    }
}

#[derive(Debug)]
enum IdentityProof {
    Aws { document: String, signature: String },
    Azure { signature: String },
    Google { json_web_token: String },
}

#[derive(Serialize)]
#[serde(untagged)]
enum ExchangeRequest {
    Aws(AwsExchangeRequest),
    Azure(AzureExchangeRequest),
    Google(GoogleExchangeRequest),
}

#[derive(Serialize)]
struct AwsExchangeRequest {
    signature: String,
    document: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_name: Option<String>,
}

#[derive(Serialize)]
struct AzureExchangeRequest {
    signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_name: Option<String>,
}

#[derive(Serialize)]
struct GoogleExchangeRequest {
    json_web_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AzureMetadataDocument {
    signature: String,
    /// IMDS includes this field; it is deliberately not forwarded to the
    /// libredev exchange route.
    #[allow(dead_code)]
    encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeResponse {
    session_token: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_origins_are_restricted_to_imds_and_loopback() {
        for valid in [
            "http://169.254.169.254",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(validate_metadata_base(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "https://169.254.169.254",
            "http://example.com",
            "http://169.254.169.254/path",
            "http://user@169.254.169.254",
            "http://169.254.169.254/?x=1",
        ] {
            assert!(validate_metadata_base(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn provider_spellings_are_canonical() {
        for raw in [
            "aws-instance-identity",
            "azure-instance-identity",
            "google-instance-identity",
        ] {
            let provider = InstanceIdentityProvider::parse(raw).expect("provider");
            assert_eq!(provider.as_str(), raw);
        }
        assert!(InstanceIdentityProvider::parse("instance-id").is_none());
    }
}
