//! Secrets module errors and their mapping onto the wire error contract.
//!
//! No variant carries secret material: [`SecretsError::Crypto`] holds only
//! the envelope error text, which the crypto crate guarantees is free of key
//! and plaintext content.

use libredev_common::Error as ApiError;

/// Which budget a rejected write exceeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BudgetKind {
    /// The per-owner vault secret count.
    VaultCount,
    /// The per-owner vault stored-byte total, counted after encryption.
    VaultTotalBytes,
    /// The per-owner env-targeted vault stored-byte total, counted after encryption.
    VaultEnvBytes,
    /// The plaintext size of a single value.
    SingleValue,
    /// The env-targeted stored-byte total for one build.
    BuildEnvBytes,
    /// The stored-byte total for one build.
    BuildTotalBytes,
}

impl BudgetKind {
    /// User-facing budget explanation. The numeric limit travels separately
    /// in [`SecretsError::Budget`] so the message stays a plain constant.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::VaultCount => {
                "Secrets limit reached. Each owner can store a limited number of secrets."
            }
            Self::VaultTotalBytes => {
                "Secrets value-bytes limit reached. Stored bytes of your secret values exceed \
                 the per-owner budget (counted after encryption). Reduce the size or number of \
                 your secrets."
            }
            Self::VaultEnvBytes => {
                "Environment-injected secrets bytes limit reached. Stored bytes of env-injected \
                 secret values exceed the per-owner budget (counted after encryption). Reduce the \
                 size or number of env-injected secrets."
            }
            Self::SingleValue => {
                "Secret value too large. Each secret value must stay under the per-value byte \
                 limit."
            }
            Self::BuildEnvBytes => {
                "Environment-injected secrets bytes limit reached. Stored bytes of env-injected \
                 secret values exceed the per-build budget (counted after encryption). If the \
                 deployment permits file path delivery, clear env_name and use file_path instead."
            }
            Self::BuildTotalBytes => {
                "Build secrets bytes limit reached. Stored bytes of this build's secret values \
                 exceed the per-build budget (counted after encryption)."
            }
        }
    }
}

/// Secrets module failures.
#[derive(Debug, thiserror::Error)]
pub enum SecretsError {
    /// Row absent or outside the caller's organizations; renders as the
    /// fixed 404 so existence never leaks across organizations.
    #[error("secret not found")]
    NotFound,
    /// The row exists in the caller's organization but the actor may not
    /// touch it (for example an owner-scope vault secret held by someone else).
    #[error("{0}")]
    Forbidden(String),
    /// The name is already taken inside the uniqueness scope.
    #[error("a secret named {name} already exists")]
    Conflict { name: String },
    /// A write exceeded one of the [`crate::secrets::SecretsBudgets`] limits;
    /// the payload is the exceeded limit in bytes or count.
    #[error("secret budget exceeded")]
    Budget { kind: BudgetKind, limit: i64 },
    /// Caller-supplied field invalid (name charset, missing target, empty
    /// value). The message never echoes secret values.
    #[error("{message}")]
    Invalid {
        field: &'static str,
        message: String,
    },
    /// Envelope seal/open failure. The text comes from `libredev-crypto` and
    /// never contains key or plaintext material.
    #[error("secret encryption failed: {0}")]
    Crypto(String),
    /// Any other storage failure.
    #[error("secret store failure: {0}")]
    Database(String),
}

impl SecretsError {
    pub(crate) fn invalid(field: &'static str, message: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            message: message.into(),
        }
    }

    /// Map onto the spec-17 envelope error. Budget and validation failures
    /// surface as 400 like Coder's user-secrets limits; cross-organization
    /// reads collapse into the fixed 404.
    #[must_use]
    pub fn to_api(self) -> ApiError {
        match self {
            Self::NotFound => ApiError::not_found(),
            Self::Forbidden(message) => ApiError::forbidden(message),
            Self::Conflict { name } => {
                ApiError::conflict(format!("a secret named {name} already exists"))
            }
            Self::Budget { kind, limit } => ApiError::validation(kind.message())
                .with_detail(format!(
                    "limit is {limit} (counted after encryption, if applicable)"
                ))
                .with_validation("value", kind.message()),
            Self::Invalid { field, message } => {
                ApiError::validation(format!("invalid secret: {message}"))
                    .with_validation(field, message)
            }
            Self::Crypto(text) => {
                ApiError::internal("secret could not be processed").with_detail(text)
            }
            Self::Database(text) => ApiError::internal("secret store failure").with_detail(text),
        }
    }
}

impl From<sqlx::Error> for SecretsError {
    fn from(error: sqlx::Error) -> Self {
        if matches!(error, sqlx::Error::RowNotFound) {
            return Self::NotFound;
        }
        if let sqlx::Error::Database(database) = &error {
            if database.code().as_deref() == Some("23505") {
                // Unique violations on these tables are always name conflicts.
                return Self::Conflict {
                    name: String::from("(conflicting name)"),
                };
            }
            return Self::Database(database.to_string());
        }
        Self::Database(error.to_string())
    }
}
