//! Wire types for the libredev control-plane API (`/api/v1`).
//!
//! Binding catalog: spec 16 sections 2 and 3. Serialization conventions
//! (spec 16 section 2.1): snake_case JSON, UUIDv7 ids as lowercase hyphenated
//! strings, RFC 3339 UTC timestamps, durations as i64 milliseconds with an
//! `_ms` suffix, enums snake_case with an `unknown` fallback so new server
//! variants never break old SDKs, empty collections as `[]`, and cursor
//! pagination via [`Page`] / [`PageParams`].
//!
//! The `utoipa` feature (on by default) derives `ToSchema` on every type for
//! OpenAPI 3.1 registration; consumers that only need the wire format disable
//! it.

// These wire types document literal wire conventions (snake_case, UUIDv7,
// SCREAMING_SNAKE) that the doc-markdown lint fights; bool-heavy rows mirror
// the wire format verbatim.
#![allow(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    clippy::assert_is_empty
)]

pub mod agents;
pub mod apps;
pub mod audit;
pub mod auth;
pub mod buildinfo;
pub mod builds;
pub mod coder_agents;
pub mod common;
pub mod deployment;
// Dotfiles server-route lane (reports/dotfiles-server-route.md): shared DTOs
// for GET/PUT /users/me/dotfiles, pinned to the completed site client and CLI
// state file; registration only, no re-export churn beyond the wildcard below.
pub mod dotfiles;
pub mod edges;
pub mod external_auth;
pub mod groups;
pub mod health;
pub mod jobs;
pub mod notifications;
pub mod oidc_claims;
pub mod oauth2;
#[cfg(feature = "utoipa")]
pub mod openapi;
pub mod organizations;
pub mod port_shares;
pub mod prebuild_reinit;
pub mod provisioners;
pub mod quotas;
pub mod resources;
pub mod template_extra;
// Template-ACL principal discovery lane (reports/template-acl-principal-discovery.md):
// registration only, no re-export churn — consumers address these through
// the module path, matching the operational-SDK-family style below.
pub mod template_principals;
pub mod templates;
pub mod users;
pub mod vault;
pub mod workspace_operations;

pub use agents::*;
pub use apps::*;
pub use audit::*;
pub use auth::*;
pub use buildinfo::*;
pub use builds::*;
pub use coder_agents::*;
pub use common::*;
pub use deployment::*;
pub use dotfiles::*;
pub use edges::*;
pub use external_auth::*;
pub use groups::*;
pub use health::*;
pub use jobs::*;
pub use notifications::*;
pub use oidc_claims::*;
pub use oauth2::*;
#[cfg(feature = "utoipa")]
pub use openapi::ApiDoc;
pub use organizations::*;
pub use port_shares::*;
pub use provisioners::*;
pub use quotas::*;
pub use resources::*;
pub use template_extra::*;
pub use templates::*;
pub use users::*;
pub use vault::*;
pub use workspace_operations::*;
pub use workspace_proxies::*;
pub use workspaces::*;
pub mod workspace_proxies;
pub mod workspaces;
// Operational SDK families lane (reports/operational-sdk-families-lane.md):
// registration only, no re-export churn — consumers address these through
// their module paths.
pub mod account;
pub mod connectionlog;
pub mod insights;
pub mod sharing_policy;
// Mounted domain SDK modules lane (reports/domain-sdk-modules-account-recovery.md):
// same registration-only style for the apps-management, firewall, web-push,
// and token-key-rotation wire DTOs.
pub mod firewall;
pub mod rotation;
pub mod webpush;
// Runtime profile collection lane (reports/runtime-profile-collection.md):
// registration only, no re-export churn — consumers address these through
// the module path, matching the operational-SDK-family style above. The
// exact OpenAPI schema registration is left to the surface owner.
pub mod profiling;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Browser session cookie name.
pub const SESSION_COOKIE_NAME: &str = "__Host-libredev_session_token";
/// Readable double-submit CSRF cookie name.
pub const CSRF_COOKIE_NAME: &str = "libredev_csrf";
/// Header carrying the readable CSRF cookie value on mutations.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Entity id: server-assigned UUIDv7, lowercase hyphenated string on the
/// wire. Clients never supply ids.
pub type Id = uuid::Uuid;

/// Timestamp alias; renders as an RFC 3339 UTC string (`format: date-time`).
pub type Timestamp = DateTime<Utc>;

/// Per-field validation failure inside [`ApiError::validations`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FieldError {
    pub field: String,
    pub detail: String,
}

/// Stable machine-readable error code (spec 17 section 2.1). Wire values are
/// SCREAMING_SNAKE; `Unknown` keeps old SDKs decoding new server codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ValidationFailed,
    Unauthenticated,
    NotFound,
    Forbidden,
    Conflict,
    QuotaExceeded,
    RateLimited,
    EntityTooLarge,
    Unavailable,
    Internal,
    /// Fallback for codes newer than this client build.
    #[serde(other)]
    Unknown,
}

/// The single API error envelope (spec 17 section 2.1; RFC 9457 `Problem` is
/// rejected by spec 26). Present on every 4xx/5xx; `request_id` mirrors the
/// `X-Libredev-Request-Id` response header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiError {
    /// User-facing actionable sentence; always present.
    pub message: String,
    /// Optional technical detail; never secrets-bearing.
    #[serde(default)]
    pub detail: Option<String>,
    /// Field-level validation failures; empty `[]` when absent.
    #[serde(default)]
    pub validations: Vec<FieldError>,
    pub code: ErrorCode,
    pub request_id: String,
}

impl ApiError {
    /// The fixed 404 body: reads never leak existence.
    pub const NOT_FOUND_MESSAGE: &'static str =
        "Resource not found or you do not have access to this resource";
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{}] (request_id {})",
            self.message,
            self.code_str(),
            self.request_id
        )
    }
}

impl std::error::Error for ApiError {}

impl ErrorCode {
    /// Wire string for this code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::NotFound => "NOT_FOUND",
            Self::Forbidden => "FORBIDDEN",
            Self::Conflict => "CONFLICT",
            Self::QuotaExceeded => "QUOTA_EXCEEDED",
            Self::RateLimited => "RATE_LIMITED",
            Self::EntityTooLarge => "ENTITY_TOO_LARGE",
            Self::Unavailable => "UNAVAILABLE",
            Self::Internal => "INTERNAL",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl ApiError {
    fn code_str(&self) -> &str {
        self.code.as_str()
    }
}

/// Cursor-paginated list response. Empty lists always serialize as
/// `{"items": [], "next_cursor": null}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T> Default for Page<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
        }
    }
}

/// Request-side cursor pagination (query parameters): `limit` defaults to 50,
/// maximum 255; `after` is an opaque cursor from a previous `next_cursor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema, utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct PageParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// Defines a snake_case wire enum with an `#[serde(other)] Unknown` fallback
/// and a `Display` impl that renders the wire value (spec 16 section 4.2).
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $name:ident { $($variant:ident),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant,)+
            /// Fallback for wire values newer than this build; the server
            /// never emits it.
            #[serde(other)]
            Unknown,
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                let wire = match ::serde_json::to_value(self) {
                    Ok(::serde_json::Value::String(s)) => s,
                    _ => String::from("unknown"),
                };
                f.write_str(&wire)
            }
        }
    };
}

pub(crate) use wire_enum;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Color {
        SeafoamGreen,
        #[serde(other)]
        Unknown,
    }

    #[test]
    fn error_envelope_roundtrips_spec17_shape() {
        let body = r#"{"message":"Failed to create a workspace.","detail":"database: unique constraint","validations":[{"field":"name","detail":"already taken"}],"code":"CONFLICT","request_id":"01JABC"}"#;
        let parsed: ApiError = serde_json::from_str(body).expect("parse");
        assert_eq!(parsed.code, ErrorCode::Conflict);
        assert_eq!(parsed.validations.len(), 1);
        assert_eq!(parsed.validations[0].field, "name");
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }

    #[test]
    fn error_envelope_defaults_missing_fields() {
        let parsed: ApiError =
            serde_json::from_str(r#"{"message":"nope","code":"INTERNAL","request_id":"r"}"#)
                .expect("parse");
        assert_eq!(parsed.detail, None);
        assert!(parsed.validations.is_empty());
    }

    #[test]
    fn unknown_error_code_falls_back() {
        let parsed: ApiError =
            serde_json::from_str(r#"{"message":"m","code":"TEAPOT","request_id":"r"}"#)
                .expect("parse");
        assert_eq!(parsed.code, ErrorCode::Unknown);
    }

    #[test]
    fn snake_case_wire_values() {
        assert_eq!(
            serde_json::to_value(Color::SeafoamGreen).expect("v"),
            serde_json::json!("seafoam_green")
        );
        assert_eq!(
            serde_json::to_value(ErrorCode::ValidationFailed).expect("v"),
            serde_json::json!("VALIDATION_FAILED")
        );
        let parsed: Color = serde_json::from_str(r#""chartreuse""#).expect("fallback");
        assert_eq!(parsed, Color::Unknown);
    }

    #[test]
    fn page_serializes_empty_items_as_array() {
        let page = Page::<String> {
            items: Vec::new(),
            next_cursor: None,
        };
        assert_eq!(
            serde_json::to_string(&page).expect("s"),
            r#"{"items":[],"next_cursor":null}"#
        );
    }

    #[test]
    fn id_serializes_lowercase_uuidv7_string() {
        let id = Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("parse");
        assert_eq!(
            serde_json::to_value(id).expect("v"),
            serde_json::json!("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55")
        );
    }
}
