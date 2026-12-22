//! CSRF guard for cookie-authenticated state changes (spec 10 section
//! "CSRF strategy (axum)").
//!
//! The decision matrix is pure and unit-tested here. The guard currently
//! verifies the double-submit pair (`X-CSRF-Token` header equals the
//! `libredev_csrf` cookie, constant time). [`expected_token`] is the single
//! lookup point for a session-backed token.

use axum::{
    extract::Request,
    http::{HeaderName, Method},
    middleware::Next,
    response::Response,
};

use crate::ApiError;

/// Session cookie carrying the `__Host-` prefixed session token (spec 22
/// section 3.8; the prefix attributes are load-bearing).
pub const SESSION_COOKIE: &str = "__Host-libredev_session_token";
/// Unprefixed session cookie / query fallback name (non-`__Host` deploys).
pub const SESSION_COOKIE_LEGACY: &str = "libredev_session_token";
/// Pending-MFA cookie (spec 10 login gate). Presence counts as cookie
/// authentication: a pending session mutates state through the MFA routes,
/// so unsafe requests riding it need the double-submit proof too.
pub const PENDING_MFA_COOKIE: &str = "__Host-libredev_mfa";
/// Readable CSRF cookie set at login.
pub const CSRF_COOKIE: &str = "libredev_csrf";
/// Header repeating the session token to prove same-origin scripting.
pub const TOKEN_ECHO_HEADER: &str = "libredev-token";
/// Header repeating the CSRF cookie value.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Exact public paths exempt from the cookie double-submit check.
pub const CSRF_EXEMPT_PATHS: &[&str] = &[
    "/api/v1/bootstrap",
    "/api/v1/auth/otp/request",
    "/api/v1/auth/otp/change-password",
    "/api/v1/auth/passkey/begin",
    "/api/v1/auth/passkey/finish",
    // The CSP `report-uri` target: `navigator.sendBeacon` posts it without
    // the double-submit header, and reports fire pre-login (spec 18 item 9).
    // Rides the shared per-caller rate budget, so the exemption is bounded.
    crate::middleware::security_headers::CSP_REPORT_PATH,
];

/// Outcome of the CSRF decision matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// No CSRF proof needed (safe method, no cookie auth, or exempt proof).
    Exempt,
    /// `X-CSRF-Token` must match the expected token.
    RequireToken,
    /// `Sec-Fetch-Site: cross-site` on a cookie-auth mutation: hard reject.
    RejectCrossSite,
}

/// Pure decision matrix (spec 10 rules 1-4). `cookie_auth` is the presence
/// of a credential the browser attaches automatically — the full session
/// cookie *or* the pending-MFA cookie; a pending login can still mutate
/// state, so it is not an exempt caller. `bearer` is the presence of an
/// `Authorization: Bearer` credential; `echo_matches_cookie` is the
/// `Libredev-Token` header equaling the session cookie value.
#[must_use]
pub fn decide(
    method: &Method,
    cookie_auth: bool,
    bearer: bool,
    echo_matches_cookie: bool,
    sec_fetch_site: Option<&str>,
) -> Decision {
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if safe || !cookie_auth {
        return Decision::Exempt;
    }
    if bearer || echo_matches_cookie {
        return Decision::Exempt;
    }
    if sec_fetch_site == Some("cross-site") {
        return Decision::RejectCrossSite;
    }
    Decision::RequireToken
}

/// Constant-time byte equality over equal-length inputs.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Expected CSRF token for this request. The current implementation uses the
/// `libredev_csrf` cookie for the double-submit check.
fn expected_token(request: &Request) -> Option<String> {
    cookie_value(request, CSRF_COOKIE)
}

/// Read one cookie's value from the `Cookie` header.
fn cookie_value(request: &Request, name: &str) -> Option<String> {
    request
        .headers()
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| (*v).to_owned())
}

fn header_str(request: &Request, name: HeaderName) -> Option<String> {
    request
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Middleware applying [`decide`] and [`expected_token`].
///
/// # Errors
///
/// [`ApiError`] with `FORBIDDEN` for a cross-site cookie mutation or a
/// missing/mismatched CSRF token when one is required.
pub async fn csrf_guard(request: Request, next: Next) -> Result<Response, ApiError> {
    if CSRF_EXEMPT_PATHS.contains(&request.uri().path()) {
        return Ok(next.run(request).await);
    }
    let session = cookie_value(&request, SESSION_COOKIE);
    let pending = cookie_value(&request, PENDING_MFA_COOKIE);
    let echo = header_str(&request, HeaderName::from_static(TOKEN_ECHO_HEADER));
    let bearer = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("bearer "));
    let sec_fetch_site = request
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let decision = decide(
        request.method(),
        session.is_some() || pending.is_some(),
        bearer,
        echo.as_deref().is_some_and(|e| {
            session
                .as_deref()
                .is_some_and(|s| constant_time_eq(e.as_bytes(), s.as_bytes()))
        }),
        sec_fetch_site.as_deref(),
    );

    match decision {
        Decision::Exempt => Ok(next.run(request).await),
        Decision::RejectCrossSite => Err(ApiError::from(libredev_common::Error::forbidden(
            "Cross-site request blocked.",
        ))),
        Decision::RequireToken => {
            let provided = header_str(&request, HeaderName::from_static(CSRF_HEADER));
            let expected = expected_token(&request);
            let ok = match (&provided, &expected) {
                (Some(p), Some(e)) => constant_time_eq(p.as_bytes(), e.as_bytes()),
                _ => false,
            };
            if ok {
                Ok(next.run(request).await)
            } else {
                Err(ApiError::from(libredev_common::Error::forbidden(
                    "Missing or invalid CSRF token.",
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_methods_and_cookieless_requests_are_exempt() {
        assert_eq!(
            decide(&Method::GET, true, false, false, None),
            Decision::Exempt
        );
        assert_eq!(
            decide(&Method::OPTIONS, true, false, false, Some("cross-site")),
            Decision::Exempt
        );
        assert_eq!(
            decide(&Method::POST, false, false, false, None),
            Decision::Exempt
        );
    }

    #[test]
    fn cross_site_fetch_on_cookie_mutation_is_rejected() {
        assert_eq!(
            decide(&Method::POST, true, false, false, Some("cross-site")),
            Decision::RejectCrossSite
        );
    }

    #[test]
    fn bearer_and_token_echo_are_exempt() {
        assert_eq!(
            decide(&Method::DELETE, true, true, false, Some("cross-site")),
            Decision::Exempt
        );
        assert_eq!(
            decide(&Method::POST, true, false, true, None),
            Decision::Exempt
        );
    }

    #[test]
    fn cookie_only_mutation_requires_the_header() {
        assert_eq!(
            decide(&Method::POST, true, false, false, Some("same-origin")),
            Decision::RequireToken
        );
        assert_eq!(
            decide(&Method::POST, true, false, false, None),
            Decision::RequireToken
        );
    }

    #[test]
    fn pending_mfa_cookie_counts_as_cookie_auth() {
        // The pending-MFA cookie reaches `decide` through the guard's
        // `cookie_auth` flag: an unsafe mutation riding only the pending
        // cookie must carry the double-submit proof, and cross-site
        // pending mutations are refused outright.
        assert_eq!(
            decide(&Method::POST, true, false, false, None),
            Decision::RequireToken
        );
        assert_eq!(
            decide(&Method::POST, true, false, false, Some("cross-site")),
            Decision::RejectCrossSite
        );
        // A bearer proof (or safe method) exempts exactly as with a
        // session cookie.
        assert_eq!(
            decide(&Method::POST, true, true, false, None),
            Decision::Exempt
        );
        assert_eq!(
            decide(&Method::GET, true, false, false, None),
            Decision::Exempt
        );
    }

    #[test]
    fn exemption_paths_are_exact() {
        assert!(CSRF_EXEMPT_PATHS.contains(&"/api/v1/bootstrap"));
        assert!(!CSRF_EXEMPT_PATHS.contains(&"/api/v1/bootstrap/extra"));
        assert!(!CSRF_EXEMPT_PATHS.contains(&"/prefix/api/v1/bootstrap"));
    }

    #[test]
    fn constant_time_eq_matches_on_equal_bytes() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
