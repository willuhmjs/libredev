//! RFC 7644 section 3.12 error envelope.
//!
//! Every failure the SCIM surface produces — authentication, validation,
//! filtering, uniqueness, and internal faults — renders as the
//! `urn:ietf:params:scim:api:messages:2.0:Error` document with a string
//! `status` (the spec example spells it that way) and a `scimType` only
//! where section 3.12 defines one. The spec-17 envelope never appears
//! under `/scim`: identity providers only understand SCIM shapes.

use axum::response::{IntoResponse, Response};
use http::header::{CONTENT_TYPE, WWW_AUTHENTICATE};
use serde_json::{Value, json};

use crate::ApiError;

use super::SCIM_CONTENT_TYPE;

/// The core User schema URN.
pub(crate) const SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// One SCIM protocol error.
#[derive(Debug, Clone)]
pub(crate) struct ScimError {
    /// HTTP status to answer with.
    pub(crate) status: u16,
    /// RFC 7644 section 3.12 `scimType` subcode, when the spec defines one.
    scim_type: Option<&'static str>,
    /// Human-readable detail safe to show the identity provider.
    detail: String,
    /// Whether the response should carry `WWW-Authenticate` (401 only).
    challenge: bool,
}

impl ScimError {
    fn new(status: u16, scim_type: Option<&'static str>, detail: impl Into<String>) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
            challenge: false,
        }
    }

    /// 401: the configured header was missing or the shared token did not
    /// match. RFC 7644 defines no `scimType` for authentication failures.
    pub(crate) fn unauthorized() -> Self {
        Self {
            status: 401,
            scim_type: None,
            detail: "invalid authorization".to_owned(),
            challenge: true,
        }
    }

    /// 404 with a call to action: the surface is mounted but no shared
    /// token is configured (mirrors the actionable disabled posture;
    /// an HTML fallback would be useless to an identity provider).
    pub(crate) fn disabled() -> Self {
        Self::new(
            404,
            None,
            "SCIM provisioning is disabled: configure scim.api_key (or \
             LIBREDEV_SCIM_API_KEY) to enable it",
        )
    }

    /// 400 `invalidSyntax`: malformed JSON body, unsupported message
    /// schema, or a filter the grammar rejects.
    pub(crate) fn invalid_syntax(detail: impl Into<String>) -> Self {
        Self::new(400, Some("invalidSyntax"), detail)
    }

    /// 400 `invalidValue`: an attribute is missing, the wrong type, or
    /// otherwise unusable for the operation.
    pub(crate) fn invalid_value(detail: impl Into<String>) -> Self {
        Self::new(400, Some("invalidValue"), detail)
    }

    /// 404: no resource with that id lives in this directory.
    pub(crate) fn resource_not_found(id: &str) -> Self {
        Self::new(
            404,
            None,
            format!("{id:?} does not name a user in this directory"),
        )
    }

    /// 404: no SCIM resource is mounted at this path (typo under `/scim`,
    /// an unsupported resource type, or an unknown schema id).
    pub(crate) fn not_found_path(path: &str) -> Self {
        Self::new(404, None, format!("no SCIM resource is mounted at {path}"))
    }

    /// 409 `uniqueness`: an attribute constraint (username, email, or
    /// externalId) is already taken.
    pub(crate) fn uniqueness(detail: impl Into<String>) -> Self {
        Self::new(409, Some("uniqueness"), detail)
    }

    /// 500: durable-storage or unexpected failure. The detail stays
    /// operator-facing in logs; the response carries the generic message.
    pub(crate) fn internal() -> Self {
        Self::new(500, None, "The request could not be completed.")
    }

    /// The rendered RFC 7644 error document.
    #[must_use]
    pub(crate) fn body(&self) -> Value {
        let mut body = json!({
            "schemas": [SCHEMA_ERROR],
            "detail": self.detail,
            "status": self.status.to_string(),
        });
        if let Some(scim_type) = self.scim_type {
            body["scimType"] = json!(scim_type);
        }
        body
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut builder = Response::builder()
            .status(self.status)
            .header(CONTENT_TYPE, SCIM_CONTENT_TYPE);
        if self.challenge {
            builder = builder.header(WWW_AUTHENTICATE, "Bearer realm=\"scim\"");
        }
        let body = self.body().to_string();
        builder
            .body(axum::body::Body::from(body.clone()))
            .unwrap_or_else(|_| axum::http::Response::new(axum::body::Body::from(body)))
    }
}

/// Map an internal-lane [`ApiError`] (store failures, the pool-less 503,
/// audit failures) onto a SCIM error of the same status. The envelope
/// message stays generic; SQL details are logged, not echoed to the
/// identity provider. 409s keep their lane message and gain the
/// `uniqueness` subcode the SCIM spec prescribes for taken attributes.
impl From<ApiError> for ScimError {
    fn from(error: ApiError) -> Self {
        let status = u16::from(error.status());
        let detail = match status {
            404 => "the requested user does not exist".to_owned(),
            400 | 409 => error.error.message().to_owned(),
            _ => {
                tracing::warn!(
                    status,
                    code = error.code(),
                    detail = %error.error.detail().unwrap_or_default(),
                    message = %error.error.message(),
                    "SCIM request failed"
                );
                "The request could not be completed.".to_owned()
            }
        };
        match status {
            409 => Self::new(409, Some("uniqueness"), detail),
            // Lane validation failures (users::validation) are attribute
            // problems: the SCIM name for those is `invalidValue`.
            400 => Self::new(400, Some("invalidValue"), detail),
            _ => Self::new(status, None, detail),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_document_follows_the_rfc_shape() {
        let error = ScimError::uniqueness("externalId is already in use");
        assert_eq!(error.status, 409);
        let body = error.body();
        assert_eq!(body["schemas"][0], json!(SCHEMA_ERROR));
        assert_eq!(body["detail"], json!("externalId is already in use"));
        // RFC 7644 spells status as a String in the error document.
        assert_eq!(body["status"], json!("409"));
        assert_eq!(body["scimType"], json!("uniqueness"));
    }

    #[test]
    fn authentication_errors_carry_no_scim_type() {
        let body = ScimError::unauthorized().body();
        assert!(body.get("scimType").is_none());
        assert_eq!(body["status"], json!("401"));
    }
}
