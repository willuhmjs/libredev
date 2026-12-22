//! Request id layer (spec 17 section 2.1).
//!
//! Every response carries `X-Libredev-Request-Id` with a `UUIDv7` string. An
//! inbound header whose value parses as a UUID is reused (so a trusted proxy
//! can correlate); anything else is replaced, matching Coder's `httpmw`
//! behavior. The same id lands in the access-log line and in every error
//! envelope.

use std::str::FromStr;

use axum::{
    extract::{FromRequestParts, Request},
    http::request::Parts,
    middleware::Next,
    response::Response,
};
use libredev_common::{REQUEST_ID_HEADER, RequestId};

use crate::{ApiError, PendingEnvelope};

/// Error-envelope stamping and header echo for one request.
///
/// # Panics
///
/// Panics only if a request id failed to render as a header value, which
/// cannot happen for a UUID string.
pub async fn request_id(mut request: Request, next: Next) -> Response {
    let inbound = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| RequestId::from_str(value).ok());
    let reused = inbound.is_some();
    let id = inbound.clone().unwrap_or_default();
    if reused {
        tracing::debug!(request_id = %id, "reusing inbound request id");
    }
    request.extensions_mut().insert(id.clone());

    let method = request.method().to_owned();
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;

    response.headers_mut().insert(
        axum::http::HeaderName::from_static("x-libredev-request-id"),
        axum::http::HeaderValue::from_str(id.as_str())
            .expect("a uuid string is always a valid header value"),
    );

    // Stamp the request id into any envelope the handler could not fill in
    // (see `ApiError::into_response`).
    if let Some(PendingEnvelope(mut envelope)) =
        response.extensions_mut().remove::<PendingEnvelope>()
    {
        envelope.request_id = id.to_string();
        *response.body_mut() = axum::body::Body::from(envelope.to_json_vec());
    }

    let status = response.status();
    tracing::info!(
        %status,
        request_id = %id,
        %method,
        %path,
        "request completed"
    );
    response
}

/// Extractor for the request's correlation id. Inserted by [`request_id`];
/// the fallback extractor below keeps handlers usable when the middleware is
/// absent (unit tests), minting a fresh id instead of failing.
pub struct RequestIdExt(pub String);

impl<S: Send + Sync> FromRequestParts<S> for RequestIdExt {
    type Rejection = ApiError;

    // `async` is required by the trait signature; nothing to await here.
    #[allow(clippy::unused_async_trait_impl)]
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<RequestId>().map_or_else(
            || RequestId::generate().to_string(),
            |id| id.as_str().to_owned(),
        )))
    }
}
