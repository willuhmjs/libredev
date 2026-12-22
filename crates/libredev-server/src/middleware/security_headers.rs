//! Fixed security headers on every response (spec 17 section 2.7 CSP row).
//!
//! The CSP is deliberately strict (`script-src 'self'`, no inline or remote
//! scripts): the `SvelteKit` bundle is same-origin, and relaxing the policy is
//! a security review, not a config knob. App-scoped relaxations for proxied
//! workspace apps require a separate route and security review.

use axum::{
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};
use serde_json::Value;

use crate::ApiError;

/// CSP applied to every response. `frame-ancestors 'self'` mirrors the
/// `X-Frame-Options` value; `base-uri`/`form-action` close the classic
/// injection escalations. `report-uri` points at [`CSP_REPORT_PATH`]; the
/// matrix test asserts this directive and the mounted route never drift apart.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
base-uri 'self'; form-action 'self'; frame-ancestors 'self'; frame-src 'none'; \
manifest-src 'self'; worker-src 'self'; report-uri /api/v1/csp-report";

/// The `report-uri` target from [`CSP`]: where browsers POST violation
/// reports. Mounted at this exact path in `router::api_router_with_auth` and
/// listed in the CSRF exempt table via this constant, so the policy, the
/// route, and the exemption are pinned to one spelling.
pub const CSP_REPORT_PATH: &str = "/api/v1/csp-report";

/// Ceiling for one report body. The endpoint is unauthenticated and
/// CSRF-exempt (it is the browser's `report-uri` target), so the lenient
/// parse must never see an unbounded body; real CSP reports are small.
pub const CSP_REPORT_MAX_BYTES: usize = 64 * 1024;

/// Set the fixed header set on `headers`. These values are non-negotiable
/// defaults (spec 17 section 2.7); routes needing different framing rules
/// (workspace app proxying) mount their own relaxed CSP instead.
pub fn apply(headers: &mut HeaderMap) {
    apply_with_csp(headers, HeaderValue::from_static(CSP));
}

/// [`apply`] with an alternative CSP value: the embedded web surface adds
/// the `SvelteKit` bootstrap script's `sha256` hashes to `script-src` (the
/// only sanctioned relaxation; see `embedded::site_assets`).
pub fn apply_with_csp(headers: &mut HeaderMap, csp: HeaderValue) {
    set(headers, header::CONTENT_SECURITY_POLICY, csp);
    set(
        headers,
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    set(
        headers,
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    set(
        headers,
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
}

fn set(headers: &mut HeaderMap, name: HeaderName, value: HeaderValue) {
    headers.insert(name, value);
}

/// Middleware wrapper around [`apply`]. With the embedded web surface
/// mounted, an `Extension<SiteCsp>` (installed by `base_router`) replaces
/// the [`CSP`] value with the same policy extended by the bootstrap script
/// hashes; without it nothing about this header changes.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let csp = request
        .extensions()
        .get::<crate::embedded::SiteCsp>()
        .and_then(|csp| HeaderValue::from_str(&csp.0).ok());
    let mut response = next.run(request).await;
    match csp {
        Some(csp) => apply_with_csp(response.headers_mut(), csp),
        None => apply(response.headers_mut()),
    }
    response
}

/// Header names this module owns; used by tests and docs tooling.
pub const SECURITY_HEADERS: &[&str] = &[
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
];

/// `POST /api/v1/csp-report`: the [`CSP_REPORT_PATH`] handler for spec 18
/// item 9. Unauthenticated (violations fire before login), CSRF-exempt
/// (`navigator.sendBeacon` cannot set the double-submit header), and drawing
/// the shared per-caller rate budget from the chain, so a flood cannot mint a
/// fresh bucket. The body is size-capped at [`CSP_REPORT_MAX_BYTES`] and
/// parsed leniently: an unrecognised report is logged and accepted, never
/// echoed. Every client-controlled string is run through
/// [`libredev_common::redact::scrub_tokens`] before logging because report
/// URIs can reflect session tokens (spec 18 "no token echo").
///
/// # Errors
///
/// [`ApiError`] with `ENTITY_TOO_LARGE` (413) when the body exceeds the cap;
/// rate limiting (429) is answered by the chain before this handler runs.
pub async fn csp_report(request: Request) -> Result<StatusCode, ApiError> {
    let declared_too_large = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > CSP_REPORT_MAX_BYTES);
    if declared_too_large {
        return Err(too_large());
    }
    // Read one byte past the cap: a chunked body with no (or a lying)
    // Content-Length still cannot feed an unbounded buffer into the parse.
    let body = axum::body::to_bytes(request.into_body(), CSP_REPORT_MAX_BYTES + 1)
        .await
        .map_err(|_| too_large())?;
    if body.len() > CSP_REPORT_MAX_BYTES {
        return Err(too_large());
    }
    // Lenient by design: browsers disagree on shapes (the spec wraps the
    // violation under `csp-report`, legacy reports post fields bare,
    // `sendBeacon` may use `text/plain`), and a fire-and-forget observability
    // endpoint gains nothing from teaching callers their report was odd.
    match serde_json::from_slice::<Value>(&body) {
        Ok(value) => log_report(&value, body.len()),
        Err(error) => tracing::warn!(
            bytes = body.len(),
            excerpt = %clip(
                &libredev_common::redact::scrub_tokens(&String::from_utf8_lossy(&body)),
                512
            ),
            %error,
            "csp violation report unparseable"
        ),
    }
    Ok(StatusCode::NO_CONTENT)
}

fn too_large() -> ApiError {
    ApiError::from(libredev_common::Error::entity_too_large(
        CSP_REPORT_MAX_BYTES as u64,
    ))
}

/// Emit one structured debug event per parsed report. Spec-shape reports
/// nest under `csp-report`; bare-field reports are accepted too. Field names
/// are fixed here, never taken from client JSON keys.
fn log_report(value: &Value, bytes: usize) {
    let report = value
        .get("csp-report")
        .filter(|nested| nested.is_object())
        .unwrap_or(value);
    // Scrub then clip every client string: report URIs can reflect session
    // tokens (spec 18 "no token echo") and source samples are unbounded.
    let field = |key: &str| {
        let raw = match report.get(key) {
            Some(Value::String(text)) => text.clone(),
            Some(other) => other.to_string(),
            None => return String::new(),
        };
        clip(&libredev_common::redact::scrub_tokens(&raw), 512)
    };
    tracing::debug!(
        target: "csp_report",
        bytes,
        effective_directive = %field("effective-directive"),
        violated_directive = %field("violated-directive"),
        blocked_url = %field("blocked-url"),
        document_uri = %field("document-uri"),
        referrer = %field("referrer"),
        source_file = %field("source-file"),
        line_number = %field("line-number"),
        status_code = %field("status-code"),
        "csp violation reported"
    );
}

/// First `limit` characters, marked when clipping happened, so oversized
/// client strings (source samples) cannot bloat a log line.
fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let mut clipped: String = text.chars().take(limit).collect();
    clipped.push_str("...[clipped]");
    clipped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_uri_matches_the_report_path_constant() {
        assert!(
            CSP.contains(&format!("report-uri {CSP_REPORT_PATH}")),
            "the emitted policy and the mounted path must never drift"
        );
    }

    #[test]
    fn clipped_excerpts_scrub_tokens() {
        let leaky = format!("https://x/{}", "a".repeat(600));
        assert!(clip(&leaky, 512).ends_with("...[clipped]"));
        // Same pipeline the handler runs: scrub first, then clip.
        let scrubbed =
            libredev_common::redact::scrub_tokens("token ldv_at_0123456789ab_deadbeef tail");
        assert_eq!(clip(&scrubbed, 512), "token ldv_at_[redacted] tail");
    }
}
