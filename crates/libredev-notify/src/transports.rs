//! SMTP and webhook delivery channels.
//!
//! The channels intentionally share the durable delivery gate in
//! [`crate::channel`]. Enqueueing remains available while paused; a paused or
//! opted-out message is deferred/inhibited before any network write.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::pki_types::ServerName;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::{
    Channel, DeliverError, Method,
    channel::ensure_delivery_allowed,
    store::{Delivered, Store},
};

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// SMTP connection settings. Plaintext is used only when `start_tls` is
/// explicitly false. When true, STARTTLS and certificate/hostname verification
/// are mandatory. Passwords are redacted from [`std::fmt::Debug`].
#[derive(Clone)]
pub struct SmtpChannelConfig {
    /// SMTP server hostname.
    pub host: String,
    /// SMTP server port.
    pub port: u16,
    /// Optional AUTH PLAIN username.
    pub username: Option<String>,
    /// Optional AUTH PLAIN password.
    pub password: Option<String>,
    /// Envelope and header sender address.
    pub from: Option<String>,
    /// Require STARTTLS before authentication or message transmission.
    pub start_tls: bool,
    /// Optional TLS hostname override. Defaults to `host`.
    pub tls_server_name: Option<String>,
    /// Optional additional CA bundle for certificate verification.
    pub ca_file: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for SmtpChannelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpChannelConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("from", &self.from)
            .field("start_tls", &self.start_tls)
            .field("tls_server_name", &self.tls_server_name)
            .field("ca_file", &self.ca_file)
            .finish()
    }
}

/// SMTP delivery over TCP, optionally upgraded with verified STARTTLS.
#[derive(Clone)]
pub struct SmtpChannel {
    store: Store,
    config: SmtpChannelConfig,
}

impl SmtpChannel {
    /// Construct a channel from deployment SMTP settings.
    #[must_use]
    pub fn new(store: Store, config: SmtpChannelConfig) -> Self {
        Self { store, config }
    }

    async fn send(&self, message: &Delivered) -> Result<(), DeliverError> {
        let from = self.config.from.as_deref().unwrap_or("");
        if !valid_email(from) {
            return Err(DeliverError::Permanent(
                "SMTP from address is not configured or is invalid".to_owned(),
            ));
        }
        let to = message
            .payload
            .get("user")
            .and_then(|user| user.get("email"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !valid_email(to) {
            return Err(DeliverError::Permanent(
                "notification recipient has no valid email address".to_owned(),
            ));
        }
        if self.config.host.trim().is_empty() || self.config.port == 0 {
            return Err(DeliverError::Permanent(
                "SMTP smarthost is not configured".to_owned(),
            ));
        }

        let stream = TcpStream::connect((self.config.host.as_str(), self.config.port))
            .await
            .map_err(|_| DeliverError::Temporary("SMTP connection failed".to_owned()))?;
        let mut connection = SmtpConnection::new(stream);
        let greeting = connection.read_response().await?;
        SmtpConnection::expect(&greeting, &[220])?;
        let mut ehlo = connection.command("EHLO libredev").await?;
        SmtpConnection::expect(&ehlo, &[250])?;
        if self.config.start_tls {
            if !smtp_extension(&ehlo, "STARTTLS") {
                return Err(DeliverError::Permanent(
                    "SMTP server does not advertise STARTTLS; refusing plaintext fallback"
                        .to_owned(),
                ));
            }
            let response = connection.command("STARTTLS").await?;
            SmtpConnection::expect(&response, &[220])?;
            connection = connection.starttls(&self.config).await?;
            // AUTH and message commands must only be sent after a fresh EHLO
            // over the authenticated TLS channel.
            ehlo = connection.command("EHLO libredev").await?;
            SmtpConnection::expect(&ehlo, &[250])?;
        }

        if let Some(username) = self.config.username.as_deref().filter(|v| !v.is_empty()) {
            if !smtp_extension(&ehlo, "AUTH") {
                return Err(DeliverError::Permanent(
                    "SMTP server does not support authentication".to_owned(),
                ));
            }
            let password = self
                .config
                .password
                .as_deref()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    DeliverError::Permanent(
                        "SMTP authentication password is not configured".to_owned(),
                    )
                })?;
            let token = STANDARD.encode(format!("\0{username}\0{password}"));
            let response = connection.command(&format!("AUTH PLAIN {token}")).await?;
            SmtpConnection::expect(&response, &[235])?;
        }

        let response = connection.command(&format!("MAIL FROM:<{from}>")).await?;
        SmtpConnection::expect(&response, &[250])?;
        let response = connection.command(&format!("RCPT TO:<{to}>")).await?;
        SmtpConnection::expect(&response, &[250, 251])?;
        let response = connection.command("DATA").await?;
        SmtpConnection::expect(&response, &[354])?;
        connection.write_message(message, from, to).await?;
        let response = connection.read_response().await?;
        SmtpConnection::expect(&response, &[250])?;
        // QUIT is best-effort; the message has already been accepted.
        let _ = connection.command("QUIT").await;
        Ok(())
    }
}

#[async_trait]
impl Channel for SmtpChannel {
    fn method(&self) -> Method {
        Method::Smtp
    }

    async fn deliver(&self, message: &Delivered) -> Result<(), DeliverError> {
        ensure_delivery_allowed(&self.store, message).await?;
        tokio::time::timeout(DELIVERY_TIMEOUT, self.send(message))
            .await
            .map_err(|_| DeliverError::Temporary("SMTP delivery timed out".to_owned()))?
    }
}

enum SmtpConnection {
    Plain(BufReader<TcpStream>),
    Tls(BufReader<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl SmtpConnection {
    fn new(stream: TcpStream) -> Self {
        Self::Plain(BufReader::new(stream))
    }

    async fn read_line(&mut self, line: &mut String) -> Result<usize, DeliverError> {
        match self {
            Self::Plain(reader) => reader.read_line(line).await,
            Self::Tls(reader) => reader.read_line(line).await,
        }
        .map_err(|_| DeliverError::Temporary("SMTP response read failed".to_owned()))
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), DeliverError> {
        match self {
            Self::Plain(writer) => writer.get_mut().write_all(bytes).await,
            Self::Tls(writer) => writer.get_mut().write_all(bytes).await,
        }
        .map_err(|_| DeliverError::Temporary("SMTP command write failed".to_owned()))
    }

    async fn flush(&mut self) -> Result<(), DeliverError> {
        match self {
            Self::Plain(writer) => writer.get_mut().flush().await,
            Self::Tls(writer) => writer.get_mut().flush().await,
        }
        .map_err(|_| DeliverError::Temporary("SMTP command flush failed".to_owned()))
    }

    async fn starttls(self, config: &SmtpChannelConfig) -> Result<Self, DeliverError> {
        let Self::Plain(reader) = self else {
            return Err(DeliverError::Permanent(
                "SMTP STARTTLS was requested twice".to_owned(),
            ));
        };
        if !reader.buffer().is_empty() {
            return Err(DeliverError::Permanent(
                "SMTP server sent unexpected data after STARTTLS".to_owned(),
            ));
        }
        let server_name = config.tls_server_name.as_deref().unwrap_or(&config.host);
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| DeliverError::Permanent("SMTP TLS server name is invalid".to_owned()))?;
        let tls_config = smtp_tls_config(config)?;
        let stream = TlsConnector::from(Arc::new(tls_config))
            .connect(server_name, reader.into_inner())
            .await
            .map_err(|_| {
                DeliverError::Temporary(
                    "SMTP STARTTLS certificate or hostname verification failed".to_owned(),
                )
            })?;
        Ok(Self::Tls(BufReader::new(stream)))
    }

    async fn read_response(&mut self) -> Result<String, DeliverError> {
        let mut response = String::new();
        loop {
            let mut line = String::new();
            let read = self.read_line(&mut line).await?;
            if read == 0 {
                return Err(DeliverError::Temporary(
                    "SMTP connection closed unexpectedly".to_owned(),
                ));
            }
            if line.len() > 8192 {
                return Err(DeliverError::Temporary(
                    "SMTP response exceeded the safety limit".to_owned(),
                ));
            }
            response.push_str(&line);
            if line.len() < 4 || line.as_bytes()[3] != b'-' {
                return Ok(response);
            }
        }
    }

    async fn command(&mut self, command: &str) -> Result<String, DeliverError> {
        self.write_all(command.as_bytes()).await?;
        self.write_all(b"\r\n").await?;
        self.flush().await?;
        self.read_response().await
    }

    async fn write_message(
        &mut self,
        message: &Delivered,
        from: &str,
        to: &str,
    ) -> Result<(), DeliverError> {
        let subject = message.title().replace(['\r', '\n'], " ");
        let body = message
            .body()
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .lines()
            .map(|line| {
                if line.starts_with('.') {
                    format!(".{line}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        let wire = format!(
            "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-Id: <{}@libredev>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n{body}\r\n.\r\n",
            message.id
        );
        self.write_all(wire.as_bytes()).await?;
        self.flush().await
    }

    fn expect(response: &str, expected: &[u16]) -> Result<(), DeliverError> {
        let code = response
            .get(..3)
            .and_then(|raw| raw.parse::<u16>().ok())
            .ok_or_else(|| {
                DeliverError::Temporary("SMTP returned a malformed status".to_owned())
            })?;
        if expected.contains(&code) {
            return Ok(());
        }
        if (400..500).contains(&code) {
            Err(DeliverError::Temporary(format!(
                "SMTP server returned retryable status {code}"
            )))
        } else {
            Err(DeliverError::Permanent(format!(
                "SMTP server returned status {code}"
            )))
        }
    }
}

fn smtp_extension(response: &str, extension: &str) -> bool {
    response.lines().any(|line| {
        line.get(4..).is_some_and(|value| {
            value
                .trim_start()
                .to_ascii_uppercase()
                .starts_with(&extension.to_ascii_uppercase())
        })
    })
}

fn smtp_tls_config(config: &SmtpChannelConfig) -> Result<rustls::ClientConfig, DeliverError> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let mut added = native.certs.len();
    for certificate in native.certs {
        roots
            .add(certificate)
            .map_err(|_| DeliverError::Permanent("SMTP native CA bundle is invalid".to_owned()))?;
    }
    if let Some(path) = &config.ca_file {
        let file = std::fs::File::open(path).map_err(|_| {
            DeliverError::Permanent("SMTP CA bundle could not be opened".to_owned())
        })?;
        let mut custom = 0_usize;
        for certificate in rustls_pemfile::certs(&mut std::io::BufReader::new(file)) {
            let certificate = certificate
                .map_err(|_| DeliverError::Permanent("SMTP CA bundle is invalid".to_owned()))?;
            roots
                .add(certificate)
                .map_err(|_| DeliverError::Permanent("SMTP CA bundle is invalid".to_owned()))?;
            custom += 1;
        }
        if custom == 0 {
            return Err(DeliverError::Permanent(
                "SMTP CA bundle contains no certificates".to_owned(),
            ));
        }
        added += custom;
    }
    if added == 0 {
        return Err(DeliverError::Permanent(
            "SMTP has no trusted CA certificates".to_owned(),
        ));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| DeliverError::Permanent("SMTP TLS protocol configuration failed".to_owned()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

fn valid_email(value: &str) -> bool {
    let mut parts = value.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && value.chars().all(|character| {
            !character.is_whitespace()
                && !character.is_control()
                && !matches!(
                    character,
                    '<' | '>' | '(' | ')' | '[' | ']' | '\\' | ',' | ';' | ':' | '"'
                )
        })
}

/// Webhook delivery using Coder's versioned JSON envelope and message-id header.
#[derive(Clone)]
pub struct WebhookChannel {
    store: Store,
    endpoint: Url,
    client: reqwest::Client,
}

impl std::fmt::Debug for WebhookChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Endpoint URLs can contain credentials; never include one in logs.
        f.debug_struct("WebhookChannel")
            .field("endpoint", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl WebhookChannel {
    /// Construct a webhook channel for an HTTP(S) endpoint.
    #[must_use]
    pub fn new(store: Store, endpoint: Url) -> Self {
        Self {
            store,
            endpoint,
            client: reqwest::Client::new(),
        }
    }

    async fn send(&self, message: &Delivered) -> Result<(), DeliverError> {
        let payload = json!({
            "_version": "1.1",
            "msg_id": message.id,
            "payload": message.payload.clone(),
            "title": message.title(),
            "title_markdown": message.title(),
            "body": message.body(),
            "body_markdown": message.body(),
        });
        let response = self
            .client
            .post(self.endpoint.clone())
            .header("Content-Type", "application/json")
            .header("X-Message-Id", message.id.to_string())
            .json(&payload)
            .send()
            .await
            .map_err(|_| DeliverError::Temporary("webhook request failed".to_owned()))?;
        if !response.status().is_success() {
            return Err(DeliverError::Temporary(format!(
                "webhook returned HTTP {}",
                response.status().as_u16()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl Channel for WebhookChannel {
    fn method(&self) -> Method {
        Method::Webhook
    }

    async fn deliver(&self, message: &Delivered) -> Result<(), DeliverError> {
        ensure_delivery_allowed(&self.store, message).await?;
        tokio::time::timeout(DELIVERY_TIMEOUT, self.send(message))
            .await
            .map_err(|_| DeliverError::Temporary("webhook delivery timed out".to_owned()))?
    }
}
