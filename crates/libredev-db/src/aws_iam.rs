//! AWS RDS IAM authentication primitives for PostgreSQL connections.
//!
//! This module deliberately contains no AWS SDK dependency. A deployment
//! supplies an [`RdsTokenSigner`], while the pool-facing side depends only on
//! the independent [`RdsTokenGenerator`] abstraction. The signer is called for
//! every new connection and every reconnect; this module never caches a token
//! for a later connection.
//!
//! RDS tokens are runtime credentials, not connection-string configuration.
//! [`RdsToken`] and [`ConnectionCredentials`] therefore redact their secret in
//! both `Debug` and `Display`. The only way to read a token is the explicitly
//! named [`RdsToken::expose_secret`] method for a connection factory.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Marker used instead of a credential in diagnostic output.
pub const REDACTED: &str = "[redacted]";

/// Default amount of time before expiry at which a token must be refreshed.
pub const DEFAULT_REFRESH_BEFORE: Duration = Duration::from_secs(30);

/// The complete set of PostgreSQL authentication modes supported by the
/// domain workflow.
///
/// `Password` is the default so an unset configuration retains the existing
/// credential-bearing URL behavior. There is intentionally no "try AWS, then
/// fall back to password" mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostgresAuthMode {
    /// Use the password already present in the PostgreSQL connection URL.
    Password,
    /// Use a freshly generated AWS RDS IAM token for each connection.
    AwsIamRds,
}

impl PostgresAuthMode {
    /// Stable configuration and support-bundle representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::AwsIamRds => "awsiamrds",
        }
    }
}

impl Default for PostgresAuthMode {
    fn default() -> Self {
        Self::Password
    }
}

impl fmt::Display for PostgresAuthMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// An invalid authentication-mode string.
///
/// The rejected value is deliberately not included: configuration values can
/// themselves contain credentials, and error output must not copy them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthModeParseError {
    #[error("unsupported PostgreSQL authentication mode; expected `password` or `awsiamrds`")]
    Unsupported,
}

impl FromStr for PostgresAuthMode {
    type Err = AuthModeParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            "awsiamrds" => Ok(Self::AwsIamRds),
            _ => Err(AuthModeParseError::Unsupported),
        }
    }
}

/// Non-secret inputs needed by an RDS token signer.
///
/// The token itself is never part of this request. In particular, the request
/// is not a connection URL and must not be used as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdsTokenRequest {
    pub region: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
}

impl RdsTokenRequest {
    #[must_use]
    pub fn new(
        region: impl Into<String>,
        hostname: impl Into<String>,
        port: u16,
        username: impl Into<String>,
    ) -> Self {
        Self {
            region: region.into(),
            hostname: hostname.into(),
            port,
            username: username.into(),
        }
    }
}

/// A freshly signed RDS token and its expiry.
#[derive(Clone, PartialEq, Eq)]
pub struct RdsToken {
    value: String,
    expires_at: SystemTime,
}

impl RdsToken {
    #[must_use]
    pub fn new(value: impl Into<String>, expires_at: SystemTime) -> Self {
        Self {
            value: value.into(),
            expires_at,
        }
    }

    /// Read the token only at the connection-factory boundary.
    ///
    /// Callers must not put the result in a URL, log, error, debug format, or
    /// support bundle. Formatting this type directly is always redacted.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    #[must_use]
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        self.expires_at <= now
    }

    /// Whether this token must be replaced at `now`, including the refresh
    /// window before its actual expiry.
    #[must_use]
    pub fn needs_refresh_at(&self, now: SystemTime, refresh_before: Duration) -> bool {
        match self.expires_at.checked_sub(refresh_before) {
            Some(refresh_at) => now >= refresh_at,
            // The refresh window starts before the representable epoch. It is
            // safer to refresh than to use a token with no usable window.
            None => true,
        }
    }
}

impl fmt::Debug for RdsToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RdsToken")
            .field("token", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl fmt::Display for RdsToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

/// Secret-safe failures returned by a signer or token generator.
///
/// These variants intentionally carry no error string or token payload. AWS
/// adapter implementations should map provider errors to `SignerFailed` rather
/// than forwarding provider text that could contain credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RdsTokenError {
    #[error("AWS RDS IAM token signer failed; no password fallback is permitted")]
    SignerFailed,
    #[error("AWS RDS IAM token signer returned an empty token")]
    EmptyToken,
    #[error("AWS RDS IAM token is expired or inside its refresh window")]
    NotUsable,
}

/// The boxed future used by the object-safe signer and generator traits.
pub type TokenFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RdsToken, RdsTokenError>> + Send + 'a>>;

/// AWS-facing token signing abstraction.
///
/// Implementations may use an AWS SDK, a local SigV4 signer, or a test double.
/// No AWS type appears in this trait, so `libredev-db` does not need an AWS
/// dependency and tests never contact AWS.
pub trait RdsTokenSigner: Send + Sync + 'static {
    fn sign<'a>(&'a self, request: &'a RdsTokenRequest) -> TokenFuture<'a>;
}

/// Independent pool-facing token-generation abstraction.
///
/// A production adapter can implement this directly, while the blanket
/// implementation below lets any [`RdsTokenSigner`] be used as a generator.
/// The connector stores this trait object rather than an AWS SDK type.
pub trait RdsTokenGenerator: Send + Sync + 'static {
    fn generate<'a>(&'a self, request: &'a RdsTokenRequest) -> TokenFuture<'a>;
}

impl<S> RdsTokenGenerator for S
where
    S: RdsTokenSigner + ?Sized,
{
    fn generate<'a>(&'a self, request: &'a RdsTokenRequest) -> TokenFuture<'a> {
        self.sign(request)
    }
}

/// Adapts an [`RdsTokenSigner`] to the independent generator trait without
/// requiring a second implementation from the signer.
pub struct SignerTokenGenerator<S: ?Sized> {
    signer: Arc<S>,
}

impl<S: ?Sized> SignerTokenGenerator<S> {
    #[must_use]
    pub fn new(signer: Arc<S>) -> Self {
        Self { signer }
    }
}

impl<S> RdsTokenGenerator for SignerTokenGenerator<S>
where
    S: RdsTokenSigner + ?Sized,
{
    fn generate<'a>(&'a self, request: &'a RdsTokenRequest) -> TokenFuture<'a> {
        self.signer.sign(request)
    }
}

/// Credentials supplied to one connection attempt.
#[derive(Clone, PartialEq, Eq)]
pub enum ConnectionCredentials {
    /// Preserve the existing URL/password connector behavior.
    Password,
    /// A token for this specific connection attempt only.
    AwsIamRds(RdsToken),
}

impl ConnectionCredentials {
    #[must_use]
    pub fn aws_iam_token(&self) -> Option<&RdsToken> {
        match self {
            Self::Password => None,
            Self::AwsIamRds(token) => Some(token),
        }
    }
}

impl fmt::Debug for ConnectionCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password => formatter.write_str("Password"),
            Self::AwsIamRds(token) => formatter
                .debug_struct("AwsIamRds")
                .field("token", &REDACTED)
                .field("expires_at", &token.expires_at)
                .finish(),
        }
    }
}

impl fmt::Display for ConnectionCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password => formatter.write_str("password"),
            Self::AwsIamRds(_) => formatter.write_str("awsiamrds"),
        }
    }
}

/// Configuration or signing failure at the credential boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("AWS IAM RDS authentication requires a token request")]
    MissingRequest,
    #[error("AWS IAM RDS authentication requires a token signer; no password fallback is permitted")]
    MissingSigner,
    #[error(transparent)]
    Token(#[from] RdsTokenError),
}

/// Credential-free metadata suitable for a support-bundle projection.
///
/// Runtime tokens and signer/request objects are never included. The CLI
/// support-bundle lane can serialize this small projection without adding a
/// credential field to its output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportBundleMetadata {
    pub authentication_mode: &'static str,
    pub refresh_before_seconds: u64,
}

/// Selects password or AWS IAM credentials for connection attempts.
///
/// There is no token cache in this type. `for_new_connection` and
/// `for_reconnect` both call the generator, and `refresh_if_needed` calls it
/// when the current token enters its refresh window.
#[derive(Clone)]
pub struct CredentialConnector {
    mode: PostgresAuthMode,
    request: Option<RdsTokenRequest>,
    generator: Option<Arc<dyn RdsTokenGenerator>>,
    refresh_before: Duration,
}

impl CredentialConnector {
    /// Password mode with the same defaults as an unset configuration.
    #[must_use]
    pub fn password() -> Self {
        Self {
            mode: PostgresAuthMode::Password,
            request: None,
            generator: None,
            refresh_before: DEFAULT_REFRESH_BEFORE,
        }
    }

    /// Construct an AWS IAM connector from a pluggable signer.
    #[must_use]
    pub fn aws_iam<S>(request: RdsTokenRequest, signer: Arc<S>) -> Self
    where
        S: RdsTokenSigner + ?Sized + 'static,
    {
        let generator: Arc<dyn RdsTokenGenerator> =
            Arc::new(SignerTokenGenerator::new(signer));
        Self {
            mode: PostgresAuthMode::AwsIamRds,
            request: Some(request),
            generator: Some(generator),
            refresh_before: DEFAULT_REFRESH_BEFORE,
        }
    }

    /// Construct an AWS IAM connector from an independent generator.
    #[must_use]
    pub fn aws_iam_with_generator(
        request: RdsTokenRequest,
        generator: Arc<dyn RdsTokenGenerator>,
    ) -> Self {
        Self {
            mode: PostgresAuthMode::AwsIamRds,
            request: Some(request),
            generator: Some(generator),
            refresh_before: DEFAULT_REFRESH_BEFORE,
        }
    }

    /// Build a connector from configuration-boundary parts.
    ///
    /// Password mode ignores any AWS-only parts and returns the ordinary
    /// password connector. AWS mode refuses missing request/signer parts;
    /// it never converts that configuration error into password mode.
    pub fn from_mode(
        mode: PostgresAuthMode,
        request: Option<RdsTokenRequest>,
        generator: Option<Arc<dyn RdsTokenGenerator>>,
    ) -> Result<Self, CredentialError> {
        if mode == PostgresAuthMode::Password {
            return Ok(Self::password());
        }
        let connector = Self {
            mode,
            request,
            generator,
            refresh_before: DEFAULT_REFRESH_BEFORE,
        };
        connector.validate()?;
        Ok(connector)
    }

    /// Validate that the selected mode has all required inputs.
    pub fn validate(&self) -> Result<(), CredentialError> {
        match self.mode {
            PostgresAuthMode::Password => Ok(()),
            PostgresAuthMode::AwsIamRds => {
                if self.request.is_none() {
                    Err(CredentialError::MissingRequest)
                } else if self.generator.is_none() {
                    Err(CredentialError::MissingSigner)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Set how far before expiry a token must be refreshed.
    #[must_use]
    pub fn with_refresh_before(mut self, refresh_before: Duration) -> Self {
        self.refresh_before = refresh_before;
        self
    }

    #[must_use]
    pub const fn mode(&self) -> PostgresAuthMode {
        self.mode
    }

    /// Credentials for a newly opened pooled connection.
    pub async fn for_new_connection(&self) -> Result<ConnectionCredentials, CredentialError> {
        self.for_new_connection_at(SystemTime::now()).await
    }

    /// Deterministic form of [`Self::for_new_connection`] for tests and
    /// connection factories that already have a clock reading.
    pub async fn for_new_connection_at(
        &self,
        now: SystemTime,
    ) -> Result<ConnectionCredentials, CredentialError> {
        self.fresh_credentials_at(now).await
    }

    /// Credentials for a reconnect. This intentionally does not reuse the
    /// token from the preceding connection.
    pub async fn for_reconnect(&self) -> Result<ConnectionCredentials, CredentialError> {
        self.for_reconnect_at(SystemTime::now()).await
    }

    /// Deterministic form of [`Self::for_reconnect`].
    pub async fn for_reconnect_at(
        &self,
        now: SystemTime,
    ) -> Result<ConnectionCredentials, CredentialError> {
        self.fresh_credentials_at(now).await
    }

    /// Refresh a current token only when it enters its refresh window.
    ///
    /// `Ok(None)` means the caller should retain the existing connection. A
    /// refresh never returns password credentials in AWS mode.
    pub async fn refresh_if_needed(
        &self,
        current: &RdsToken,
    ) -> Result<Option<ConnectionCredentials>, CredentialError> {
        self.refresh_if_needed_at(current, SystemTime::now())
            .await
    }

    /// Deterministic form of [`Self::refresh_if_needed`].
    pub async fn refresh_if_needed_at(
        &self,
        current: &RdsToken,
        now: SystemTime,
    ) -> Result<Option<ConnectionCredentials>, CredentialError> {
        if self.mode == PostgresAuthMode::Password {
            return Ok(None);
        }
        self.validate()?;
        if !current.needs_refresh_at(now, self.refresh_before) {
            return Ok(None);
        }
        self.fresh_credentials_at(now).await.map(Some)
    }

    /// Projection containing no request, signer, token, or connection URL.
    #[must_use]
    pub fn support_bundle_metadata(&self) -> SupportBundleMetadata {
        SupportBundleMetadata {
            authentication_mode: self.mode.as_str(),
            refresh_before_seconds: self.refresh_before.as_secs(),
        }
    }

    async fn fresh_credentials_at(
        &self,
        now: SystemTime,
    ) -> Result<ConnectionCredentials, CredentialError> {
        if self.mode == PostgresAuthMode::Password {
            return Ok(ConnectionCredentials::Password);
        }
        self.validate()?;
        let request = self
            .request
            .as_ref()
            .ok_or(CredentialError::MissingRequest)?;
        let generator = self
            .generator
            .as_ref()
            .ok_or(CredentialError::MissingSigner)?;
        let token = generator.generate(request).await?;
        if token.is_empty() {
            return Err(RdsTokenError::EmptyToken.into());
        }
        if token.needs_refresh_at(now, self.refresh_before) {
            return Err(RdsTokenError::NotUsable.into());
        }
        Ok(ConnectionCredentials::AwsIamRds(token))
    }
}

impl Default for CredentialConnector {
    fn default() -> Self {
        Self::password()
    }
}

impl fmt::Debug for CredentialConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialConnector")
            .field("mode", &self.mode)
            .field("refresh_before", &self.refresh_before)
            .finish()
    }
}
