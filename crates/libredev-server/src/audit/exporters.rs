//! Post-commit audit export to JSON lines and signed HTTP webhooks.

use std::{
    collections::BTreeMap,
    fmt,
    io::Write,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use url::Url;

use super::event::AuditEvent;
use crate::net::ip_allowed;

/// Export failure. Durable audit writes are never rolled back because an
/// exporter failed.
#[derive(Debug, thiserror::Error)]
pub enum AuditExportError {
    #[error("invalid audit webhook URL: {0}")]
    InvalidUrl(String),
    #[error("audit webhook target is not allowed: {0}")]
    SSRF(String),
    #[error("audit webhook signing key must not be empty")]
    EmptySigningKey,
    #[error("audit export serialization failed: {0}")]
    Serialization(String),
    #[error("audit export transport failed: {0}")]
    Transport(String),
    #[error("audit webhook replied with HTTP {0}")]
    HttpStatus(u16),
    #[error("audit export output failed: {0}")]
    Output(String),
    #[error("one or more audit exporters failed: {0}")]
    Fanout(String),
}

/// Post-commit export sink. `export_batch` lets batching implementations keep
/// a batch intact while the single-event method remains convenient for
/// recorders.
#[async_trait]
pub trait Auditor: Send + Sync {
    /// Machine-readable sink name for diagnostics and wiring assertions.
    fn name(&self) -> &'static str {
        "auditor"
    }

    /// Export one committed event.
    ///
    /// # Errors
    ///
    /// Returns a serialization, transport, or remote endpoint failure.
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError>;

    /// Export committed events in order.
    ///
    /// # Errors
    ///
    /// Returns an export failure. Implementations may deliver earlier events
    /// before a later batch fails.
    async fn export_batch(&self, events: &[AuditEvent]) -> Result<(), AuditExportError> {
        for event in events {
            self.export(event).await?;
        }
        Ok(())
    }
}

/// Backwards-compatible name for the export sink trait.
pub use Auditor as AuditExporter;

/// JSON-lines exporter. Standard output is used by default; another output can
/// be supplied for embedding and capture.
#[derive(Clone)]
pub struct StdoutAuditor {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl StdoutAuditor {
    /// Construct an exporter writing to `writer`.
    #[must_use]
    pub fn with_writer<W>(writer: W) -> Self
    where
        W: Write + Send + 'static,
    {
        Self {
            writer: Arc::new(Mutex::new(Box::new(writer))),
        }
    }
}

impl Default for StdoutAuditor {
    fn default() -> Self {
        Self::with_writer(std::io::stdout())
    }
}

impl fmt::Debug for StdoutAuditor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StdoutAuditor")
    }
}

#[async_trait]
impl Auditor for StdoutAuditor {
    fn name(&self) -> &'static str {
        "stdout"
    }
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError> {
        self.export_batch(std::slice::from_ref(event)).await
    }

    async fn export_batch(&self, events: &[AuditEvent]) -> Result<(), AuditExportError> {
        let mut lines = Vec::with_capacity(events.len());
        for event in events {
            let mut line = serde_json::to_vec(event)
                .map_err(|error| AuditExportError::Serialization(error.to_string()))?;
            line.push(b'\n');
            lines.push(line);
        }
        let mut writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for line in lines {
            writer
                .write_all(&line)
                .map_err(|error| AuditExportError::Output(error.to_string()))?;
        }
        writer
            .flush()
            .map_err(|error| AuditExportError::Output(error.to_string()))
    }
}

/// Compatibility alias for the JSON-lines exporter.
pub type StdoutExporter = StdoutAuditor;

/// Fully rendered webhook request passed to a transport.
#[derive(Debug, Clone)]
pub struct WebhookRequest {
    /// Validated destination URL.
    pub url: Url,
    /// Validated and pinned address for this URL's host and port.
    pub connect_addr: SocketAddr,
    /// Exact JSON bytes covered by the signature.
    pub body: Vec<u8>,
    /// HTTP headers, including timestamp and signature.
    pub headers: BTreeMap<String, String>,
}

/// HTTP transport port for webhook delivery.
#[async_trait]
pub trait AuditWebhookTransport: Send + Sync {
    /// POST one rendered request without following redirects.
    ///
    /// # Errors
    ///
    /// Returns a transport-level failure.
    async fn post(&self, request: WebhookRequest) -> Result<u16, AuditExportError>;
}

/// Reqwest transport with redirects disabled and DNS pinned to the address
/// validated by the SSRF guard.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReqwestTransport;

#[async_trait]
impl AuditWebhookTransport for ReqwestTransport {
    async fn post(&self, request: WebhookRequest) -> Result<u16, AuditExportError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        match request.url.host() {
            Some(url::Host::Domain(host)) => {
                builder = builder.resolve(host, request.connect_addr);
            }
            Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {}
            None => {
                return Err(AuditExportError::InvalidUrl("missing host".to_owned()));
            }
        }
        let client = builder
            .build()
            .map_err(|error| AuditExportError::Transport(error.to_string()))?;
        let mut outgoing = client
            .post(request.url)
            .body(request.body)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        for (name, value) in request.headers {
            outgoing = outgoing.header(&name, &value);
        }
        let response = outgoing
            .send()
            .await
            .map_err(|error| AuditExportError::Transport(error.to_string()))?;
        Ok(response.status().as_u16())
    }
}

/// Webhook batching, retry, and network policy.
#[derive(Debug, Clone)]
pub struct WebhookConfig {
    /// Maximum events per HTTP request.
    pub batch_size: usize,
    /// Maximum attempts per batch, including the first request.
    pub max_attempts: u32,
    /// Delay before the first retry; subsequent delays double.
    pub initial_backoff: Duration,
    /// Allow loopback, private, and carrier-grade NAT destinations. Link-local
    /// and metadata addresses remain blocked. HTTP is also allowed only in
    /// this explicit mode.
    pub allow_private_networks: bool,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            batch_size: 100,
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
            allow_private_networks: false,
        }
    }
}

/// Signed, batched, retrying webhook exporter.
#[derive(Clone)]
pub struct WebhookAuditor {
    transport: Arc<dyn AuditWebhookTransport>,
    url: String,
    signing_key: Arc<[u8]>,
    config: WebhookConfig,
}

impl fmt::Debug for WebhookAuditor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebhookAuditor")
            .field("url", &self.url)
            .field("config", &self.config)
            .field("signing_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl WebhookAuditor {
    /// Construct an exporter over a transport.
    #[must_use]
    pub fn new(
        transport: Arc<dyn AuditWebhookTransport>,
        url: impl Into<String>,
        signing_key: impl AsRef<[u8]>,
    ) -> Self {
        Self {
            transport,
            url: url.into(),
            signing_key: Arc::from(signing_key.as_ref()),
            config: WebhookConfig::default(),
        }
    }

    /// Construct an exporter using the reqwest transport.
    #[must_use]
    pub fn from_url(url: impl Into<String>, signing_key: impl AsRef<[u8]>) -> Self {
        Self::new(Arc::new(ReqwestTransport), url, signing_key)
    }

    /// Override batching, retry, and network policy.
    #[must_use]
    pub fn with_config(mut self, config: WebhookConfig) -> Self {
        self.config = config;
        self
    }

    /// Configured destination.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    async fn send_batch(&self, events: &[AuditEvent]) -> Result<(), AuditExportError> {
        if events.is_empty() {
            return Ok(());
        }
        if self.signing_key.is_empty() {
            return Err(AuditExportError::EmptySigningKey);
        }
        let body = serde_json::to_vec(&serde_json::json!({ "events": events }))
            .map_err(|error| AuditExportError::Serialization(error.to_string()))?;
        let (url, connect_addr) =
            resolve_webhook_target(&self.url, self.config.allow_private_networks).await?;
        let max_attempts = self.config.max_attempts.clamp(1, 8);
        let mut last_error = None;
        for attempt in 0..max_attempts {
            let timestamp = Utc::now().timestamp().to_string();
            let signature = sign_body(&self.signing_key, &timestamp, &body)?;
            let headers = BTreeMap::from([
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-libredev-timestamp".to_owned(), timestamp),
                (
                    "x-libredev-signature".to_owned(),
                    format!("sha256={signature}"),
                ),
            ]);
            let request = WebhookRequest {
                url: url.clone(),
                connect_addr,
                body: body.clone(),
                headers,
            };
            match self.transport.post(request).await {
                Ok(status) if (200..300).contains(&status) => return Ok(()),
                Ok(status) if retryable_status(status) => {
                    last_error = Some(AuditExportError::HttpStatus(status));
                }
                Ok(status) => return Err(AuditExportError::HttpStatus(status)),
                Err(error) => last_error = Some(error),
            }
            if attempt + 1 < max_attempts {
                let mut delay = self.config.initial_backoff;
                for _ in 0..attempt {
                    delay = delay.saturating_mul(2);
                }
                tokio::time::sleep(delay).await;
            }
        }
        Err(last_error.unwrap_or_else(|| {
            AuditExportError::Transport("webhook attempt did not run".to_owned())
        }))
    }
}

/// Compatibility alias for the webhook exporter.
pub type WebhookExporter = WebhookAuditor;

#[async_trait]
impl Auditor for WebhookAuditor {
    fn name(&self) -> &'static str {
        "webhook"
    }
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError> {
        self.send_batch(std::slice::from_ref(event)).await
    }

    async fn export_batch(&self, events: &[AuditEvent]) -> Result<(), AuditExportError> {
        let batch_size = self.config.batch_size.clamp(1, 1000);
        for batch in events.chunks(batch_size) {
            self.send_batch(batch).await?;
        }
        Ok(())
    }
}

fn retryable_status(status: u16) -> bool {
    status == 408 || status == 429 || status >= 500
}

/// Sign `timestamp.body` with HMAC-SHA256.
///
/// # Errors
///
/// Returns an error if the HMAC key is rejected.
pub fn sign_body(key: &[u8], timestamp: &str, body: &[u8]) -> Result<String, AuditExportError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|error| AuditExportError::Transport(error.to_string()))?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Clone)]
struct ValidatedTarget {
    url: Url,
    address: SocketAddr,
}

/// Validate a webhook URL, resolve its host, reject non-public addresses by
/// default, and return the URL together with a pinned socket address.
///
/// # Errors
///
/// Returns an error for invalid URLs, disallowed schemes or addresses, DNS
/// failures, and hosts with any disallowed resolved address.
pub async fn resolve_webhook_target(
    raw_url: &str,
    allow_private_networks: bool,
) -> Result<(Url, SocketAddr), AuditExportError> {
    let target = validate_target(raw_url, allow_private_networks).await?;
    Ok((target.url, target.address))
}

async fn validate_target(
    raw_url: &str,
    allow_private_networks: bool,
) -> Result<ValidatedTarget, AuditExportError> {
    let url =
        Url::parse(raw_url).map_err(|error| AuditExportError::InvalidUrl(error.to_string()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuditExportError::InvalidUrl(
            "credentials in the URL are not allowed".to_owned(),
        ));
    }
    if url.host().is_none() {
        return Err(AuditExportError::InvalidUrl("missing host".to_owned()));
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_private_networks => {}
        _ => {
            return Err(AuditExportError::InvalidUrl(
                "only HTTPS is allowed unless private networks are explicitly enabled".to_owned(),
            ));
        }
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| AuditExportError::InvalidUrl("missing destination port".to_owned()))?;
    let addresses = match url.host() {
        Some(url::Host::Ipv4(address)) => vec![SocketAddr::new(address.into(), port)],
        Some(url::Host::Ipv6(address)) => vec![SocketAddr::new(address.into(), port)],
        Some(url::Host::Domain(host)) => tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| AuditExportError::SSRF(format!("DNS resolution failed: {error}")))?
            .collect::<Vec<_>>(),
        None => return Err(AuditExportError::InvalidUrl("missing host".to_owned())),
    };
    if addresses.is_empty() {
        return Err(AuditExportError::SSRF(
            "DNS returned no addresses".to_owned(),
        ));
    }
    if let Some(address) = addresses
        .iter()
        .find(|address| !ip_allowed(address.ip(), allow_private_networks))
    {
        return Err(AuditExportError::SSRF(format!(
            "resolved address {address} is blocked"
        )));
    }
    Ok(ValidatedTarget {
        url,
        address: addresses[0],
    })
}

/// Fan out without short-circuiting so one failed sink cannot suppress the
/// others.
#[derive(Default, Clone)]
pub struct FanoutAuditor {
    exporters: Vec<Arc<dyn Auditor>>,
}

impl FanoutAuditor {
    #[must_use]
    pub fn new(exporters: Vec<Arc<dyn Auditor>>) -> Self {
        Self { exporters }
    }
}

impl fmt::Debug for FanoutAuditor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FanoutAuditor")
            .field("exporters", &self.exporters.len())
            .finish()
    }
}

#[async_trait]
impl Auditor for FanoutAuditor {
    async fn export(&self, event: &AuditEvent) -> Result<(), AuditExportError> {
        self.export_batch(std::slice::from_ref(event)).await
    }

    async fn export_batch(&self, events: &[AuditEvent]) -> Result<(), AuditExportError> {
        let mut failures = Vec::new();
        for exporter in &self.exporters {
            if let Err(error) = exporter.export_batch(events).await {
                failures.push(error.to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(AuditExportError::Fanout(failures.join("; ")))
        }
    }
}

/// Compatibility alias for the fan-out exporter.
pub type FanoutExporter = FanoutAuditor;

#[cfg(test)]
mod tests {
    use super::*;

    async fn assert_ssrf_blocked(url: &str, allow_private_networks: bool) {
        let error = resolve_webhook_target(url, allow_private_networks)
            .await
            .expect_err("blocked webhook target");
        assert!(
            matches!(error, AuditExportError::SSRF(_)),
            "unexpected error for {url}: {error}"
        );
    }

    #[tokio::test]
    async fn ssrf_guard_blocks_non_public_and_metadata_addresses() {
        for url in [
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://[2001:db8::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://169.254.169.254/latest/meta-data",
        ] {
            assert_ssrf_blocked(url, false).await;
        }
        for url in [
            "https://169.254.169.254/latest/meta-data",
            "https://[fe80::1]/hook",
            "https://[2001:db8::1]/hook",
        ] {
            assert_ssrf_blocked(url, true).await;
        }
        assert!(matches!(
            resolve_webhook_target("http://127.0.0.1/hook", false).await,
            Err(AuditExportError::InvalidUrl(_))
        ));

        let (_, address) = resolve_webhook_target("https://[2001:4860:4860::8888]/hook", false)
            .await
            .expect("public IPv6 literal");
        assert_eq!(address.to_string(), "[2001:4860:4860::8888]:443");
    }
}
