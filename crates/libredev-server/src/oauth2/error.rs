//! RFC 6749 section 5.2 error responses for the `OAuth2` provider surface.
//!
//! Spec 17 section 2.1 is explicit: `OAuth2` endpoints (`/oauth2/*`) emit
//! `{error, error_description}` and nothing else, including 429 answers that
//! use RFC 6749 `temporarily_unavailable` instead of the generic envelope.
//! `invalid_client` carries `WWW-Authenticate: Basic` (RFC 6749 section 5.2,
//! section 3.2.1). Every response on this tree is `Cache-Control: no-store`
//! (spec 10 "Cookie and header matrix"); even success bodies add the header
//! via [`NOSTORE`] so handlers can apply it uniformly.

use std::time::Duration;

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

/// `Cache-Control` value for every provider response (spec 10 `NoStore` tree).
pub const NOSTORE: &str = "no-store";

/// RFC-compliant `OAuth2` error body plus the transport decisions (status,
/// `WWW-Authenticate`, `Retry-After`) that belong with each code.
#[derive(Debug, Clone)]
pub struct OAuth2Error {
    /// RFC 6749 section 5.2 `error` code.
    pub code: &'static str,
    /// Human-readable `error_description`; never carries secrets.
    pub description: Option<String>,
    /// HTTP status for this error class.
    pub status: StatusCode,
    /// `Retry-After` seconds, present on 429 answers (spec 10: we add what
    /// the reference implementation omits).
    pub retry_after: Option<Duration>,
    /// Emit `WWW-Authenticate: Basic realm="OAuth2"` (`invalid_client`).
    pub client_auth_challenge: bool,
}

impl OAuth2Error {
    /// Construct one RFC error with an explicit status.
    #[must_use]
    pub fn new(status: StatusCode, code: &'static str, description: &str) -> Self {
        Self {
            code,
            description: Some(description.to_owned()),
            status,
            retry_after: None,
            client_auth_challenge: false,
        }
    }

    /// RFC 6749 `invalid_request` (400): a parameter is missing, malformed,
    /// or repeated.
    #[must_use]
    pub fn invalid_request(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "invalid_request", "")
        }
    }

    /// RFC 6749 `invalid_client` (401 + Basic challenge): client
    /// authentication failed or the client does not exist. The 401 is not a
    /// session prompt; per RFC 6749 it is the client-credential refusal.
    #[must_use]
    pub fn invalid_client(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            client_auth_challenge: true,
            ..Self::new(StatusCode::UNAUTHORIZED, "invalid_client", "")
        }
    }

    /// RFC 6749 `invalid_grant` (400): the code or refresh token is invalid,
    /// expired, already used, or fails PKCE / redirect binding.
    #[must_use]
    pub fn invalid_grant(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "invalid_grant", "")
        }
    }

    /// RFC 6749 `unauthorized_client` (400): the client is authenticated but
    /// not registered for this grant type.
    #[must_use]
    pub fn unauthorized_client(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "unauthorized_client", "")
        }
    }

    /// RFC 6749 `unsupported_grant_type` (400).
    #[must_use]
    pub fn unsupported_grant_type(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "unsupported_grant_type", "")
        }
    }

    /// RFC 6749 `unsupported_response_type` (400 on this surface; the only
    /// redirect-carried error on the authorize endpoint is `access_denied`,
    /// see the module docs on error routing).
    #[must_use]
    pub fn unsupported_response_type(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "unsupported_response_type", "")
        }
    }

    /// RFC 6749 `invalid_scope` (400).
    #[must_use]
    pub fn invalid_scope(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "invalid_scope", "")
        }
    }

    /// RFC 7591 section 3.2.2 `invalid_redirect_uri` (400): the
    /// registration request omits redirect URIs the grant types require,
    /// or carries a URI the server will not register.
    #[must_use]
    pub fn invalid_redirect_uri(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "invalid_redirect_uri", "")
        }
    }

    /// RFC 7591 section 3.2.2 `invalid_client_metadata` (400): a
    /// requested metadata value (grant type, response type, client name,
    /// token-endpoint auth method) cannot be honored.
    #[must_use]
    pub fn invalid_client_metadata(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::BAD_REQUEST, "invalid_client_metadata", "")
        }
    }

    /// RFC 6749 `access_denied` (403): the resource owner denied consent.
    #[must_use]
    pub fn access_denied(description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..Self::new(StatusCode::FORBIDDEN, "access_denied", "")
        }
    }

    /// RFC 6749 `temporarily_unavailable` (429) for the login-family rate
    /// limiter shared by the token and authorize routes (spec 10).
    #[must_use]
    pub fn temporarily_unavailable(retry_after: Duration) -> Self {
        Self {
            description: Some("Too many requests; retry later.".to_owned()),
            retry_after: Some(retry_after),
            ..Self::new(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable", "")
        }
    }

    /// Body serialization shape: `{error, error_description}` only.
    #[must_use]
    pub fn body(&self) -> Body<'_> {
        Body {
            error: self.code,
            error_description: self.description.as_deref(),
        }
    }
}

impl IntoResponse for OAuth2Error {
    fn into_response(self) -> Response {
        let mut builder = Response::builder()
            .status(self.status)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CACHE_CONTROL, NOSTORE);
        if let Some(retry) = self.retry_after {
            builder = builder.header(
                header::RETRY_AFTER,
                HeaderValue::from(retry.as_secs().max(1)),
            );
        }
        if self.client_auth_challenge {
            builder = builder.header(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"OAuth2\""),
            );
        }
        let bytes = serde_json::to_vec(&self.body())
            .unwrap_or_else(|_| br#"{"error":"server_error"}"#.to_vec());
        builder
            .body(axum::body::Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

/// Wire body of an RFC 6749 error (omits `error_description` when absent).
#[derive(Debug, Serialize)]
pub struct Body<'a> {
    error: &'static str,
    error_description: Option<&'a str>,
}

/// Shared response headers for provider success responses: JSON plus
/// `Cache-Control: no-store`.
#[must_use]
pub fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(NOSTORE));
    headers
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    fn render(error: OAuth2Error) -> axum::response::Response {
        error.into_response()
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    #[tokio::test]
    async fn rfc_bodies_never_use_the_generic_envelope() {
        let response = render(OAuth2Error::invalid_grant("code expired"));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            NOSTORE
        );
        let value = body_json(response).await;
        assert_eq!(value["error"], "invalid_grant");
        assert_eq!(value["error_description"], "code expired");
        assert!(value.get("message").is_none(), "no envelope on /oauth2");
        assert!(value.get("code").is_none(), "no envelope on /oauth2");
    }

    #[tokio::test]
    async fn invalid_client_carries_the_basic_challenge() {
        let response = render(OAuth2Error::invalid_client("unknown client"));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Basic realm=\"OAuth2\""
        );
    }

    #[tokio::test]
    async fn rate_limit_uses_rfc_temporarily_unavailable_with_retry_after() {
        let response = render(OAuth2Error::temporarily_unavailable(Duration::from_secs(
            30,
        )));
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "30");
        let value = body_json(response).await;
        assert_eq!(value["error"], "temporarily_unavailable");
    }
}
