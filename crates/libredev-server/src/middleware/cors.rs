//! CORS for wildcard app domains (spec 17 section 2.7: default deny).
//!
//! Without a configured `wildcard_domain` the layer is fully closed: no CORS
//! response headers are ever emitted, so browsers block cross-origin calls.
//! With a wildcard domain, origins whose host is the base domain itself or a
//! single `*.{domain}` app label are allowed, with credentials, for the
//! methods and headers the API uses.

use axum::http::{HeaderName, HeaderValue, Method, Uri, header};
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

use crate::AppState;

/// True when `origin`'s host equals `domain` or is one `label.domain` deep.
#[must_use]
pub fn origin_matches(origin: &HeaderValue, domain: &str) -> bool {
    let Some(origin) = origin.to_str().ok() else {
        return false;
    };
    let Ok(uri) = origin.parse::<Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let host = host.to_lowercase();
    let domain = domain.to_lowercase();
    if host == domain {
        return true;
    }
    match host.strip_suffix(&format!(".{domain}")) {
        Some(label) => !label.is_empty() && !label.contains('.'),
        None => false,
    }
}

/// Build the CORS layer from deployment config.
pub fn cors_layer(state: &AppState) -> CorsLayer {
    let Some(domain) = state.config.wildcard_domain.clone() else {
        return CorsLayer::new();
    };
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _parts| {
            origin_matches(origin, &domain)
        }))
        .allow_methods(AllowMethods::list([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ]))
        .allow_headers(AllowHeaders::list([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("x-csrf-token"),
            HeaderName::from_static("libredev-token"),
            HeaderName::from_static("x-libredev-request-id"),
        ]))
        .allow_credentials(true)
        .max_age(std::time::Duration::from_secs(600))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(v: &str) -> HeaderValue {
        HeaderValue::from_str(v).unwrap()
    }

    #[test]
    fn base_domain_and_single_labels_match() {
        assert!(origin_matches(
            &origin("https://apps.example.com"),
            "example.com"
        ));
        assert!(origin_matches(
            &origin("https://example.com"),
            "example.com"
        ));
        assert!(origin_matches(
            &origin("http://localhost:3000"),
            "localhost"
        ));
    }

    #[test]
    fn other_hosts_are_denied() {
        assert!(!origin_matches(&origin("https://evil.com"), "example.com"));
        assert!(!origin_matches(
            &origin("https://evil.example.com.attacker.net"),
            "example.com"
        ));
        // Two labels deep is not a valid app origin.
        assert!(!origin_matches(
            &origin("https://a.b.example.com"),
            "example.com"
        ));
        assert!(!origin_matches(&origin("not a uri"), "example.com"));
    }
}
