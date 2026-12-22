//! The spec-17 section 2.1 error envelope: the binding wire shape for every
//! libredev 4xx/5xx JSON body.
//!
//! ```json
//! {
//!   "message": "Failed to create a workspace.",
//!   "detail": "database: unique constraint ...",
//!   "code": "CONFLICT",
//!   "request_id": "01J...",
//!   "validations": [{ "field": "name", "detail": "..." }]
//! }
//! ```
//!
//! This crate produces the JSON bytes; the server crate attaches them to a
//! response with the status from [`crate::Error::status`] (no axum dependency
//! here). [`Envelope`]'s [`std::fmt::Display`] renders the compact JSON.

use serde::{Deserialize, Serialize};

use crate::error::{Code, Error};
// (Code is re-exported from the `code` module at the top of error.rs)

/// One per-field validation failure, keyed by JSON field name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validation {
    /// JSON field name of the offending input.
    pub field: String,
    /// What is wrong with it.
    pub detail: String,
}

/// The binding error body. Field order matches the spec example.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Always present; actionable user prose.
    pub message: String,
    /// Optional technical error text; never secrets-bearing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Stable machine-readable code.
    pub code: Code,
    /// Mirrors the `X-Libredev-Request-Id` response header.
    pub request_id: String,
    /// Per-field failures for 400 responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validations: Option<Vec<Validation>>,
}

impl Envelope {
    /// Project an [`Error`] into the envelope for the given request.
    ///
    /// 404s keep only the fixed message (no detail, no validations) so
    /// resource existence never leaks. Free-form text is token-scrubbed:
    /// detail and validation strings can carry driver or user echoes, and
    /// a leaked `ldv_` token must never round-trip through an error body.
    #[must_use]
    pub fn from_error(err: &Error, request_id: impl Into<String>) -> Self {
        let code = err.code();
        let hidden = code == Code::NotFound;
        let validations = if hidden {
            Vec::new()
        } else {
            err.validations()
                .iter()
                .map(|validation| Validation {
                    field: validation.field.clone(),
                    detail: crate::redact::scrub_tokens(&validation.detail),
                })
                .collect()
        };
        Self {
            message: err.message().to_owned(),
            detail: if hidden {
                None
            } else {
                err.detail()
                    .map(|detail| crate::redact::scrub_tokens(&detail))
            },
            code,
            request_id: request_id.into(),
            validations: if validations.is_empty() {
                None
            } else {
                Some(validations)
            },
        }
    }

    /// Compact JSON bytes for the response body.
    #[must_use]
    pub fn to_json_vec(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| FALLBACK.as_bytes().to_vec())
    }

    /// Compact JSON string.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| FALLBACK.to_owned())
    }
}

impl std::fmt::Display for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_json())
    }
}

/// Last-resort body if serialization of the envelope itself ever fails.
const FALLBACK: &str = r#"{"message":"Internal error","code":"INTERNAL","request_id":""}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NOT_FOUND_MESSAGE;

    const RID: &str = "019a5f3e-7d2c-7abc-9def-0123456789ab";

    #[test]
    fn golden_full_validation_error() {
        let err = Error::validation("Failed to create a workspace.")
            .with_validation("name", "must be lowercase")
            .with_detail("database: unique constraint violated");
        let json = err.envelope(RID).to_json();
        assert_eq!(
            json,
            r#"{"message":"Failed to create a workspace.","detail":"database: unique constraint violated","code":"VALIDATION_FAILED","request_id":"019a5f3e-7d2c-7abc-9def-0123456789ab","validations":[{"field":"name","detail":"must be lowercase"}]}"#
        );
    }

    #[test]
    fn golden_minimal_not_found_hides_everything_extra() {
        let err = Error::not_found().with_detail("workspace 42 exists but is hidden");
        let json = err.envelope(RID).to_json();
        assert_eq!(
            json,
            format!(
                r#"{{"message":"{NOT_FOUND_MESSAGE}","code":"NOT_FOUND","request_id":"{RID}"}}"#
            )
        );
    }

    #[test]
    fn golden_internal_with_detail() {
        let err = Error::internal("Something went wrong.").with_detail("connection reset by peer");
        let env = err.envelope(RID);
        assert_eq!(env.code, Code::Internal);
        assert_eq!(
            env.to_json(),
            r#"{"message":"Something went wrong.","detail":"connection reset by peer","code":"INTERNAL","request_id":"019a5f3e-7d2c-7abc-9def-0123456789ab"}"#
        );
    }

    #[test]
    fn round_trips_through_deserialize() {
        let err = Error::conflict("Workspace already exists.").with_detail("dupe");
        let env = err.envelope(RID);
        let back: Envelope = serde_json::from_str(&env.to_json()).unwrap();
        assert_eq!(back, env);
        assert_eq!(env.to_string(), env.to_json());
    }
}
