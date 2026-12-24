//! Self-hosted external Git authentication (GitHub, GitLab, Gitea, plus the
//! Bitbucket and Azure DevOps provider-kind adapters and GitHub App
//! installation discovery).
//!
//! This module is deliberately separate from the OIDC login flow. It implements
//! per-user OAuth authorization-code linking, encrypted token persistence,
//! host-checked CLI token release, template requirements, and claim-time
//! provisioner injection. No plaintext access/refresh token is written to the
//! link tables, stored job payloads, logs, or callback URLs.

mod azure;
mod bitbucket;
mod device;
mod handlers;
mod installations;
mod oauth;
mod provider;
mod provisioner;
mod service;
mod store;
mod template;

#[cfg(test)]
mod tests;

pub use handlers::routes;
pub(crate) use handlers::{agent_credential, no_store};
pub use provider::{sanitize_return_path, validate_provider_id};
pub use provisioner::ProviderRequirements;
pub(crate) use provisioner::{
    ProvisionerExternalAuth, required_provider_ids, requirements_for_build,
};
pub use service::ExternalAuthService;
pub use store::{InMemoryExternalAuthStore, PgExternalAuthStore};
pub use template::{merge_requirements, requirements_from_archive};

use axum::http::StatusCode;

/// Errors carry actionable static text only. Upstream response bodies,
/// ciphertext, plaintext tokens, and reqwest error chains are never included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalAuthError {
    Configuration(String),
    Validation(String),
    NotFound,
    Unauthorized(String),
    Conflict(String),
    Unavailable(String),
    Internal,
}

impl std::fmt::Display for ExternalAuthError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Configuration(message)
            | Self::Validation(message)
            | Self::Unauthorized(message)
            | Self::Conflict(message)
            | Self::Unavailable(message) => formatter.write_str(message),
            Self::NotFound => formatter.write_str("External auth provider or link not found."),
            Self::Internal => formatter.write_str("External authentication storage failed."),
        }
    }
}

impl std::error::Error for ExternalAuthError {}

impl From<ExternalAuthError> for crate::ApiError {
    fn from(error: ExternalAuthError) -> Self {
        let common = match error {
            ExternalAuthError::Configuration(_) | ExternalAuthError::Internal => {
                libredev_common::Error::internal("External authentication is unavailable.")
            }
            ExternalAuthError::Validation(message) => libredev_common::Error::validation(message),
            ExternalAuthError::NotFound => libredev_common::Error::not_found(),
            ExternalAuthError::Unauthorized(message) => {
                libredev_common::Error::unauthorized(message)
            }
            ExternalAuthError::Conflict(message) => libredev_common::Error::conflict(message),
            ExternalAuthError::Unavailable(message) => libredev_common::Error::unavailable(message),
        };
        Self::from(common)
    }
}

impl From<sqlx::Error> for ExternalAuthError {
    fn from(_: sqlx::Error) -> Self {
        Self::Internal
    }
}

impl From<libredev_crypto::envelope::Error> for ExternalAuthError {
    fn from(_: libredev_crypto::envelope::Error) -> Self {
        Self::Internal
    }
}

impl ExternalAuthError {
    /// Pinned status mapping for this lane's error variants. Handlers convert
    /// through `From<ExternalAuthError> for ApiError`; this accessor exists so
    /// tests can pin each variant's HTTP status directly.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "status pinning accessor; handlers map via From<…> for ApiError"
        )
    )]
    pub(crate) const fn status(&self) -> StatusCode {
        match self {
            Self::Configuration(_) | Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Validation(_) => StatusCode::BAD_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}
