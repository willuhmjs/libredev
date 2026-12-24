//! Shared-token header authentication for the SCIM surface.
//!
//! The configured `scim.auth_header` names the credential header. For the
//! default `Authorization` header the `Bearer` scheme is honored
//! case-insensitively (Okta, Entra ID, and OneLogin all send it); any
//! custom header carries the bare token. Comparison is constant-time and
//! the expected token is never logged.

use http::HeaderMap;
use subtle::ConstantTimeEq;

/// Verify the request credential against the configured shared token.
///
/// `configured` is the `[scim]` section; the caller has already established
/// that `api_key` is non-empty (otherwise the whole surface answers the
/// disabled 404).
#[must_use]
pub(crate) fn authorize(configured: &libredev_config::ScimConfig, headers: &HeaderMap) -> bool {
    let Ok(name) = http::HeaderName::from_bytes(configured.auth_header.as_bytes()) else {
        // Config validation rejects malformed names at boot; refusing here
        // keeps the failure closed rather than open.
        return false;
    };
    let Some(raw) = headers.get(name).and_then(|value| value.to_str().ok()) else {
        return false;
    };
    let presented = strip_bearer(configured, raw.trim());
    constant_time_eq(presented.as_bytes(), configured.api_key.reveal().as_bytes())
}

/// Strip the `Bearer ` scheme prefix (case-insensitive) from the default
/// `Authorization` header only: a custom header carries the exact token.
fn strip_bearer<'a>(configured: &libredev_config::ScimConfig, raw: &'a str) -> &'a str {
    if !configured.auth_header.eq_ignore_ascii_case("authorization") {
        return raw;
    }
    let Some(rest) = strip_prefix_ignore_case(raw, "bearer ") else {
        return raw;
    };
    rest.trim_start()
}

fn strip_prefix_ignore_case<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    if haystack.len() < prefix.len() {
        return None;
    }
    let (head, rest) = haystack.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

#[cfg(test)]
mod tests {
    use http::header::HeaderValue;
    use libredev_config::{ScimConfig, SecretString};

    use super::authorize;

    const TOKEN: &str = "s3cret-scim-token";

    fn config(auth_header: &str) -> ScimConfig {
        ScimConfig {
            api_key: SecretString::new(TOKEN),
            auth_header: auth_header.to_owned(),
            ..Default::default()
        }
    }

    fn mk_headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    name.parse().expect("header name"),
                    HeaderValue::from_str(value).expect("header value"),
                )
            })
            .collect()
    }

    #[test]
    fn bearer_authorization_header_authenticates() {
        let headers = mk_headers(&[("authorization", &format!("Bearer {TOKEN}"))]);
        assert!(authorize(&config("Authorization"), &headers));
        // The scheme spelling must not matter (Okta sends `bearer`).
        let headers = mk_headers(&[("authorization", &format!("bearer {TOKEN}"))]);
        assert!(authorize(&config("Authorization"), &headers));
        // The bare token is tolerated too.
        let headers = mk_headers(&[("authorization", TOKEN)]);
        assert!(authorize(&config("Authorization"), &headers));
    }

    #[test]
    fn wrong_or_missing_credentials_are_refused() {
        let headers = mk_headers(&[("authorization", "Bearer nope")]);
        assert!(!authorize(&config("Authorization"), &headers));
        let headers = mk_headers(&[("authorization", "Bearer")]);
        assert!(!authorize(&config("Authorization"), &headers));
        let headers = mk_headers(&[("authorization", &format!("Bearer {TOKEN}x"))]);
        assert!(!authorize(&config("Authorization"), &headers));
        assert!(!authorize(
            &config("Authorization"),
            &http::HeaderMap::new()
        ));
    }

    #[test]
    fn custom_header_carries_the_bare_token_only() {
        let headers = mk_headers(&[("x-scim-token", TOKEN)]);
        assert!(authorize(&config("X-Scim-Token"), &headers));
        // A bearer-prefixed value is a literal mismatch on custom headers.
        let headers = mk_headers(&[("x-scim-token", &format!("Bearer {TOKEN}"))]);
        assert!(!authorize(&config("X-Scim-Token"), &headers));
        // The Authorization header is not consulted for custom configs.
        let headers = mk_headers(&[("authorization", &format!("Bearer {TOKEN}"))]);
        assert!(!authorize(&config("X-Scim-Token"), &headers));
    }
}
