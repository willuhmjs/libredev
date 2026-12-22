//! The cross-crate error type and the stable error-code enum.
//!
//! [`Error`] is the only error surface HTTP handlers return. It renders the
//! spec-17 section 2.1 envelope through [`Error::envelope`]; the server crate
//! turns that into a response (this crate has no web-framework dependency).
//!
//! Because [`Error`] implements [`std::error::Error`] + `Send + Sync +
//! 'static`, binaries can absorb it into `anyhow::Error` with `?` directly.

use std::{error::Error as StdError, fmt};

pub use code::Code;

use crate::envelope::Validation;

/// Stable machine-readable error codes (spec 17 section 2.1).
///
/// Serialized as the `SCREAMING_SNAKE` strings on the wire. Deserializing an
/// unrecognized code yields [`Code::Unknown`] so clients never hard-fail on a
/// code added by a newer server.
pub mod code {
    use serde::{Deserialize, Serialize};

    /// Stable error taxonomy carried in the envelope `code` field.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
    pub enum Code {
        /// Request body or parameters failed validation (HTTP 400).
        ValidationFailed,
        /// Missing, expired, or invalid credentials (HTTP 401).
        Unauthenticated,
        /// Resource missing or hidden from the caller (HTTP 404).
        NotFound,
        /// Explicit permission denial (HTTP 403).
        Forbidden,
        /// Conflict with an existing named resource (HTTP 409).
        Conflict,
        /// The requested ceremony expired and cannot be resumed (HTTP 410).
        Gone,
        /// Request body over the route limit (HTTP 413).
        EntityTooLarge,
        /// Extra proof must be supplied before the action runs (HTTP 428).
        PreconditionRequired,
        /// Quota exhausted (HTTP 429).
        QuotaExceeded,
        /// Too many requests; honor `Retry-After` (HTTP 429).
        RateLimited,
        /// Temporarily unable to serve (HTTP 503).
        Unavailable,
        /// Unexpected server-side failure (HTTP 500).
        Internal,
        /// A code this build does not know; never produced by a server.
        #[serde(other)]
        Unknown,
    }

    impl Code {
        /// The wire string for this code.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::ValidationFailed => "VALIDATION_FAILED",
                Self::Unauthenticated => "UNAUTHENTICATED",
                Self::NotFound => "NOT_FOUND",
                Self::Forbidden => "FORBIDDEN",
                Self::Conflict => "CONFLICT",
                Self::Gone => "GONE",
                Self::QuotaExceeded => "QUOTA_EXCEEDED",
                Self::RateLimited => "RATE_LIMITED",
                Self::EntityTooLarge => "ENTITY_TOO_LARGE",
                Self::PreconditionRequired => "PRECONDITION_REQUIRED",
                Self::Unavailable => "UNAVAILABLE",
                Self::Internal => "INTERNAL",
                Self::Unknown => "UNKNOWN",
            }
        }

        /// The HTTP status this code maps to.
        #[must_use]
        pub const fn status(self) -> u16 {
            match self {
                Self::ValidationFailed => 400,
                Self::Unauthenticated => 401,
                Self::Forbidden => 403,
                Self::NotFound => 404,
                Self::Conflict => 409,
                Self::Gone => 410,
                Self::EntityTooLarge => 413,
                Self::PreconditionRequired => 428,
                Self::QuotaExceeded | Self::RateLimited => 429,
                Self::Unavailable => 503,
                Self::Internal | Self::Unknown => 500,
            }
        }
    }

    impl std::fmt::Display for Code {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.as_str())
        }
    }
}

/// The fixed 404 body message: missing and forbidden read identically so
/// resource existence never leaks (spec 17 section 2.1).
pub const NOT_FOUND_MESSAGE: &str = "Resource not found or you do not have access to this resource";

/// The default request body cap reported in 413 detail (spec 17 section 2.1).
pub const DEFAULT_MAX_BODY_BYTES: u64 = 4 * 1024 * 1024;

/// Cross-crate application error. Handlers return `Result<T, Error>`; the
/// variants carry exactly what the spec-17 envelope needs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Bad input; maps to 400 `VALIDATION_FAILED` with per-field `validations`.
    #[error("{message}")]
    Validation {
        /// User-facing prose.
        message: String,
        /// Optional technical text for `detail`.
        detail: Option<String>,
        /// Per-field failures, keyed by JSON field name.
        validations: Vec<Validation>,
        #[source]
        /// Underlying cause, if any.
        source: Option<Box<dyn StdError + Send + Sync>>,
    },
    /// Missing or hidden resource; always the fixed [`NOT_FOUND_MESSAGE`].
    #[error("{0}")]
    NotFound(&'static str),
    /// Permission denied; maps to 403 `FORBIDDEN`.
    #[error("{message}")]
    Forbidden {
        /// User-facing prose.
        message: String,
    },
    /// Missing or invalid credentials; maps to 401 `UNAUTHENTICATED`.
    #[error("{message}")]
    Unauthorized {
        /// User-facing prose.
        message: String,
    },
    /// Named-resource conflict; maps to 409 `CONFLICT`.
    #[error("{message}")]
    Conflict {
        /// User-facing prose.
        message: String,
        #[source]
        /// Underlying cause, if any.
        source: Option<Box<dyn StdError + Send + Sync>>,
    },
    /// Expired ceremony; maps to 410 `GONE`.
    #[error("{message}")]
    Gone {
        /// User-facing prose.
        message: String,
    },
    /// Quota exhausted; maps to 429 `QUOTA_EXCEEDED`.
    #[error("{message}")]
    QuotaExceeded {
        /// User-facing prose.
        message: String,
    },
    /// Rate limited; maps to 429 `RATE_LIMITED`.
    #[error("{message}")]
    RateLimited {
        /// User-facing prose.
        message: String,
        /// Suggested `Retry-After` delay.
        retry_after: Option<std::time::Duration>,
    },
    /// Extra proof required before the action; maps to 428
    /// `PRECONDITION_REQUIRED`.
    #[error("{message}")]
    PreconditionRequired {
        /// User-facing prose.
        message: String,
    },
    /// Body over the limit; maps to 413 `ENTITY_TOO_LARGE`, limit in detail.
    #[error("Request body too large")]
    EntityTooLarge {
        /// The limit the request exceeded, in bytes.
        limit_bytes: u64,
    },
    /// Temporarily unavailable; maps to 503 `UNAVAILABLE`.
    #[error("{message}")]
    Unavailable {
        /// User-facing prose.
        message: String,
        /// Optional technical text for `detail`.
        detail: Option<String>,
    },
    /// Anything unexpected; maps to 500 `INTERNAL`.
    #[error("{message}")]
    Internal {
        /// User-facing prose.
        message: String,
        /// Technical error text for `detail`; never secrets-bearing.
        detail: Option<String>,
        #[source]
        /// Underlying cause, if any.
        source: Option<Box<dyn StdError + Send + Sync>>,
    },
}

type BoxedSource = Box<dyn StdError + Send + Sync + 'static>;

impl Error {
    /// 400 with user prose and empty per-field list (add via `with_validation`).
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
            detail: None,
            validations: Vec::new(),
            source: None,
        }
    }

    /// Append one per-field failure to a validation error.
    #[must_use]
    pub fn with_validation(mut self, field: impl Into<String>, detail: impl Into<String>) -> Self {
        if let Self::Validation { validations, .. } = &mut self {
            validations.push(Validation {
                field: field.into(),
                detail: detail.into(),
            });
        }
        self
    }

    /// The fixed existence-hiding 404.
    #[must_use]
    pub fn not_found() -> Self {
        Self::NotFound(NOT_FOUND_MESSAGE)
    }

    /// 403 with caller-chosen prose.
    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden {
            message: message.into(),
        }
    }

    /// 401 with caller-chosen prose.
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Unauthorized {
            message: message.into(),
        }
    }

    /// 409 with caller-chosen prose.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
            source: None,
        }
    }

    /// 410 `GONE` for an expired, non-resumable ceremony.
    #[must_use]
    pub fn gone(message: impl Into<String>) -> Self {
        Self::Gone {
            message: message.into(),
        }
    }

    /// 428 `PRECONDITION_REQUIRED` when the session lacks step-up proof.
    #[must_use]
    pub fn precondition_required(message: impl Into<String>) -> Self {
        Self::PreconditionRequired {
            message: message.into(),
        }
    }

    /// 413 reporting `limit_bytes` in `detail`.
    #[must_use]
    pub fn entity_too_large(limit_bytes: u64) -> Self {
        Self::EntityTooLarge { limit_bytes }
    }

    /// 429 `RATE_LIMITED` with an optional retry delay.
    #[must_use]
    pub fn rate_limited(
        message: impl Into<String>,
        retry_after: Option<std::time::Duration>,
    ) -> Self {
        Self::RateLimited {
            message: message.into(),
            retry_after,
        }
    }

    /// 429 `QUOTA_EXCEEDED`.
    #[must_use]
    pub fn quota_exceeded(message: impl Into<String>) -> Self {
        Self::QuotaExceeded {
            message: message.into(),
        }
    }

    /// 503 with user prose; technical text goes through `with_detail`.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
            detail: None,
        }
    }

    /// 500 with user prose only.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
            detail: None,
            source: None,
        }
    }

    /// 500 wrapping a cause: the context becomes `message`, and the cause
    /// chain (joined with `: `) becomes `detail`.
    #[must_use]
    pub fn from_source(context: impl Into<String>, source: BoxedSource) -> Self {
        let detail = source_chain(&*source);
        Self::Internal {
            message: context.into(),
            detail: Some(detail),
            source: Some(source),
        }
    }

    /// Convenience for `Display`-only causes (no `StdError` object at hand).
    #[must_use]
    pub fn internal_detail(message: impl Into<String>, detail: impl fmt::Display) -> Self {
        Self::Internal {
            message: message.into(),
            detail: Some(detail.to_string()),
            source: None,
        }
    }

    /// Attach technical detail text (ignored by variants without one).
    #[must_use]
    pub fn with_detail(mut self, detail: impl fmt::Display) -> Self {
        let text = detail.to_string();
        match &mut self {
            Self::Validation { detail: d, .. }
            | Self::Internal { detail: d, .. }
            | Self::Unavailable { detail: d, .. } => *d = Some(text),
            _ => {}
        }
        self
    }

    /// The stable envelope code.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Validation { .. } => Code::ValidationFailed,
            Self::Unauthorized { .. } => Code::Unauthenticated,
            Self::NotFound(_) => Code::NotFound,
            Self::Forbidden { .. } => Code::Forbidden,
            Self::Conflict { .. } => Code::Conflict,
            Self::Gone { .. } => Code::Gone,
            Self::PreconditionRequired { .. } => Code::PreconditionRequired,
            Self::QuotaExceeded { .. } => Code::QuotaExceeded,
            Self::RateLimited { .. } => Code::RateLimited,
            Self::EntityTooLarge { .. } => Code::EntityTooLarge,
            Self::Unavailable { .. } => Code::Unavailable,
            Self::Internal { .. } => Code::Internal,
        }
    }

    /// The HTTP status implied by [`Error::code`].
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.code().status()
    }

    /// The user-facing `message`.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Validation { message, .. }
            | Self::Forbidden { message }
            | Self::Unauthorized { message }
            | Self::Conflict { message, .. }
            | Self::Gone { message }
            | Self::PreconditionRequired { message }
            | Self::QuotaExceeded { message }
            | Self::RateLimited { message, .. }
            | Self::Unavailable { message, .. }
            | Self::Internal { message, .. } => message,
            Self::NotFound(msg) => msg,
            Self::EntityTooLarge { .. } => "Request body too large",
        }
    }

    /// The technical `detail`, if any. The 404 variant never carries detail so
    /// existence stays hidden.
    #[must_use]
    pub fn detail(&self) -> Option<String> {
        match self {
            Self::Validation { detail, source, .. } | Self::Internal { detail, source, .. } => {
                detail
                    .clone()
                    .or_else(|| source.as_deref().map(source_chain))
            }
            Self::Conflict { source, .. } => source.as_deref().map(source_chain),
            Self::Unavailable { detail, .. } => detail.clone(),
            Self::EntityTooLarge { limit_bytes } => {
                Some(format!("request body limit is {limit_bytes} bytes"))
            }
            Self::NotFound(_)
            | Self::Forbidden { .. }
            | Self::Unauthorized { .. }
            | Self::Gone { .. }
            | Self::PreconditionRequired { .. }
            | Self::QuotaExceeded { .. }
            | Self::RateLimited { .. } => None,
        }
    }

    /// Per-field validation failures (empty unless this is a validation error).
    #[must_use]
    pub fn validations(&self) -> &[Validation] {
        match self {
            Self::Validation { validations, .. } => validations,
            _ => &[],
        }
    }

    /// Suggested retry delay for rate-limit errors.
    #[must_use]
    pub const fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Self::RateLimited { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// Render the spec-17 envelope for this error, stamped with the request id
    /// carried in `X-Libredev-Request-Id`.
    #[must_use]
    pub fn envelope(&self, request_id: impl Into<String>) -> crate::Envelope {
        crate::Envelope::from_error(self, request_id)
    }
}

/// Join an error and its causes with `: `, most recent first.
fn source_chain(source: &(dyn StdError + Send + Sync + 'static)) -> String {
    let mut chain = source.to_string();
    let mut cause = source.source();
    while let Some(c) = cause {
        chain.push_str(": ");
        chain.push_str(&c.to_string());
        cause = c.source();
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_render_stable_strings_and_statuses() {
        let cases = [
            (Code::ValidationFailed, ("VALIDATION_FAILED", 400)),
            (Code::Unauthenticated, ("UNAUTHENTICATED", 401)),
            (Code::Forbidden, ("FORBIDDEN", 403)),
            (Code::NotFound, ("NOT_FOUND", 404)),
            (Code::Conflict, ("CONFLICT", 409)),
            (Code::Gone, ("GONE", 410)),
            (Code::EntityTooLarge, ("ENTITY_TOO_LARGE", 413)),
            (Code::PreconditionRequired, ("PRECONDITION_REQUIRED", 428)),
            (Code::QuotaExceeded, ("QUOTA_EXCEEDED", 429)),
            (Code::RateLimited, ("RATE_LIMITED", 429)),
            (Code::Unavailable, ("UNAVAILABLE", 503)),
            (Code::Internal, ("INTERNAL", 500)),
        ];
        for (code, (text, status)) in cases {
            assert_eq!(code.as_str(), text);
            assert_eq!(code.status(), status);
            let json = serde_json::to_string(&code).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            let back: Code = serde_json::from_str(&json).unwrap();
            assert_eq!(back, code);
        }
        let unknown: Code = serde_json::from_str("\"SOMETHING_NEW\"").unwrap();
        assert_eq!(unknown, Code::Unknown);
    }

    #[test]
    fn constructors_map_to_codes() {
        assert_eq!(Error::validation("bad").code(), Code::ValidationFailed);
        assert_eq!(Error::not_found().code(), Code::NotFound);
        assert_eq!(Error::forbidden("no").code(), Code::Forbidden);
        assert_eq!(Error::unauthorized("nope").code(), Code::Unauthenticated);
        assert_eq!(Error::conflict("dup").code(), Code::Conflict);
        assert_eq!(Error::gone("expired").code(), Code::Gone);
        assert_eq!(
            Error::precondition_required("step up").code(),
            Code::PreconditionRequired
        );
        assert_eq!(Error::internal("boom").code(), Code::Internal);
        assert_eq!(Error::entity_too_large(10).status(), 413);
        assert_eq!(Error::not_found().message(), NOT_FOUND_MESSAGE);
    }

    #[test]
    fn validation_builder_accumulates_fields() {
        let err = Error::validation("Failed to create a workspace.")
            .with_validation("name", "must be lowercase")
            .with_validation("ttl_ms", "must be positive");
        assert_eq!(err.validations().len(), 2);
        assert_eq!(err.validations()[0].field, "name");
    }

    #[test]
    fn from_source_builds_cause_chain_detail() {
        let root = std::io::Error::other("connection refused");
        let mid = std::io::Error::other(format!("dialing db: {root}"));
        let err = Error::from_source("startup failed", Box::new(mid));
        assert_eq!(err.message(), "startup failed");
        assert_eq!(err.detail().unwrap(), "dialing db: connection refused");
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn not_found_hides_detail_and_validations() {
        let err = Error::not_found().with_detail("secret row id 42");
        assert_eq!(err.detail(), None);
        assert!(
            err.validations().is_empty(),
            "404 must carry no validations"
        );
    }

    #[test]
    fn too_large_reports_limit_in_detail() {
        let err = Error::entity_too_large(DEFAULT_MAX_BODY_BYTES);
        assert_eq!(err.detail().unwrap(), "request body limit is 4194304 bytes");
    }
}
