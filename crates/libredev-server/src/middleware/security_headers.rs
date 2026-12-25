//! Security headers on every response (spec 17 section 2.7 CSP row).
//!
//! The baseline CSP is deliberately strict (`script-src 'self'`, no inline or
//! remote scripts): the `SvelteKit` bundle is same-origin. A separately
//! validated additive policy may add network origins to the dashboard and
//! embedded surface, but cannot replace baseline directives, inline hashes, or
//! `report-uri`. App-scoped relaxations for proxied workspace apps require a
//! separate route and security review.
//!
//! HSTS is the one conditional member of this module's owned header set. It is
//! projected only after the transport has marked the request as HTTPS; request
//! headers and absolute-form URIs are not transport proof.

use std::time::Duration;

use axum::{
    extract::Request,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};
use serde_json::Value;

use crate::{
    ApiError,
    middleware::csp::{AdditiveCspPolicy, ResponseClass, compose_csp},
};

/// Baseline CSP applied to every dashboard response. `frame-ancestors 'self'`
/// mirrors the `X-Frame-Options` value; `base-uri`/`form-action` close the
/// classic injection escalations. `report-uri` points at [`CSP_REPORT_PATH`];
/// the matrix test asserts this directive and the mounted route never drift
/// apart. Validated additions are composed without changing this baseline.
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

/// Largest `max-age` accepted by the HSTS projection.
///
/// This is a structural bound, not a recommendation: it keeps a hand-built
/// `Duration` from producing an unbounded decimal field while leaving room for
/// the multi-year lifetimes used by HSTS preload deployments.
pub const HSTS_MAX_AGE_CAP_SECS: u64 = u32::MAX as u64;

/// A validated Strict-Transport-Security projection.
///
/// The value is constructed once, at router assembly, so request handling only
/// clones an already validated header value. Options are rendered in a stable
/// order and duplicates are idempotent.
#[derive(Clone, Debug)]
pub struct HstsPolicy {
    value: HeaderValue,
}

/// Why an HSTS configuration cannot be projected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HstsError {
    /// The lifetime is outside the representable `max-age` range.
    #[error(
        "tls.strict_transport_security must be zero or between 1 and {HSTS_MAX_AGE_CAP_SECS} seconds"
    )]
    InvalidLifetime,
    /// An option outside the closed HSTS directive set was supplied.
    #[error("unsupported tls.strict_transport_security_options entry {index}: {option:?}")]
    UnsupportedOption {
        /// Position in the configured option list.
        index: usize,
        /// Offending configured value.
        option: String,
    },
    /// The validated decimal/directive projection could not become a header.
    #[error("strict-transport-security value could not be constructed")]
    InvalidValue,
}

impl HstsPolicy {
    /// Project `tls.strict_transport_security` and its options.
    ///
    /// Zero lifetime returns `Ok(None)` and makes supported options
    /// ineffective; option syntax is still validated before that early return.
    /// Positive sub-second lifetimes round up to one second because HSTS
    /// `max-age` is expressed in whole seconds. Lifetimes above
    /// [`HSTS_MAX_AGE_CAP_SECS`] are rejected rather than silently clamped.
    ///
    /// # Errors
    ///
    /// Returns [`HstsError`] for an out-of-range lifetime, an unsupported
    /// option, or a header value that cannot be represented.
    pub fn new(lifetime: Duration, options: &[String]) -> Result<Option<Self>, HstsError> {
        let mut include_sub_domains = false;
        let mut preload = false;
        for (index, option) in options.iter().enumerate() {
            match option.trim() {
                "includeSubDomains" => include_sub_domains = true,
                "preload" => preload = true,
                _ => {
                    return Err(HstsError::UnsupportedOption {
                        index,
                        option: option.clone(),
                    });
                }
            }
        }

        if lifetime.is_zero() {
            return Ok(None);
        }
        if lifetime > Duration::from_secs(HSTS_MAX_AGE_CAP_SECS) {
            return Err(HstsError::InvalidLifetime);
        }

        let max_age = lifetime.as_secs().max(1);
        let mut projection = format!("max-age={max_age}");
        if include_sub_domains {
            projection.push_str("; includeSubDomains");
        }
        if preload {
            projection.push_str("; preload");
        }
        let value = HeaderValue::from_str(&projection).map_err(|_| HstsError::InvalidValue)?;
        Ok(Some(Self { value }))
    }

    /// Project the HSTS fields from a TLS configuration section.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`HstsPolicy::new`].
    pub fn from_tls_config(config: &libredev_config::TlsConfig) -> Result<Option<Self>, HstsError> {
        Self::new(
            config.strict_transport_security,
            &config.strict_transport_security_options,
        )
    }

    /// The validated header value to emit on an HTTPS response.
    #[must_use]
    pub fn header_value(&self) -> &HeaderValue {
        &self.value
    }
}

/// Server-only marker for a request whose socket completed a TLS handshake.
///
/// The transport inserts this extension after accepting a TLS connection. It
/// is deliberately not inferred from `Forwarded`, `X-Forwarded-Proto`, or a
/// request URI: those are client-controlled and cannot prove transport
/// security. Test middleware may insert it to exercise the HTTPS branch.
#[derive(Clone, Copy, Debug, Default)]
pub struct HttpsRequest;

/// Set the fixed header set on `headers`. These values are non-negotiable
/// defaults (spec 17 section 2.7); routes needing different framing rules
/// (workspace app proxying) mount their own relaxed CSP instead.
pub fn apply(headers: &mut HeaderMap) {
    apply_with_csp(headers, HeaderValue::from_static(CSP));
}

/// [`apply`] with an alternative CSP value. The embedded web surface uses this
/// for its `SvelteKit` bootstrap script's `sha256` hashes; validated additive
/// composition is handled by `request_csp` before this function is called.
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

/// Select the CSP baseline and compose any validated additive policy.
///
/// With no extensions this returns the original static [`CSP`] value. An
/// embedded `SiteCsp` remains the baseline when additions are present, so its
/// inline-script hashes survive composition. If composition fails, the
/// unmodified baseline is used: a bad additive policy must never produce a
/// partially composed or weaker header. Config integration validates the same
/// composition at boot and rejects invalid configuration before serving.
fn request_csp(request: &Request) -> Option<HeaderValue> {
    let site = request.extensions().get::<crate::embedded::SiteCsp>();
    let additions = request.extensions().get::<AdditiveCspPolicy>();
    match (site, additions) {
        (None, None) => Some(HeaderValue::from_static(CSP)),
        (Some(site), None) => HeaderValue::from_str(&site.0).ok(),
        (site, Some(additions)) => {
            let (baseline, response_class) = site.map_or_else(
                || (CSP.to_owned(), ResponseClass::Dashboard),
                |site| (site.0.clone(), ResponseClass::Embed),
            );
            match compose_csp(&baseline, additions, response_class) {
                Ok(composed) => HeaderValue::from_str(&composed).ok(),
                Err(error) => {
                    tracing::error!(
                        %error,
                        "invalid additive CSP composition; using unmodified baseline"
                    );
                    HeaderValue::from_str(&baseline).ok()
                }
            }
        }
    }
}

/// Middleware wrapper around [`apply`]. With the embedded web surface
/// mounted, an `Extension<SiteCsp>` (installed by `base_router`) supplies the
/// baseline extended by the bootstrap script hashes. An optional
/// `Extension<AdditiveCspPolicy>` adds validated origins to either baseline;
/// without either extension nothing about the default header changes.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let csp = request_csp(&request);
    let hsts = request.extensions().get::<HstsPolicy>().cloned();
    let https = request.extensions().get::<HttpsRequest>().is_some();
    let mut response = next.run(request).await;
    match csp {
        Some(csp) => apply_with_csp(response.headers_mut(), csp),
        None => apply(response.headers_mut()),
    }
    // This module owns HSTS as well as the fixed headers. Remove any value
    // supplied by a downstream route, then add only our validated projection
    // when the transport proved HTTPS. Plain HTTP never retains HSTS.
    response
        .headers_mut()
        .remove(header::STRICT_TRANSPORT_SECURITY);
    if https {
        if let Some(policy) = hsts {
            set(
                response.headers_mut(),
                header::STRICT_TRANSPORT_SECURITY,
                policy.header_value().clone(),
            );
        }
    }
    response
}

/// Header names this module owns; used by tests and docs tooling.
///
/// HSTS is conditional: it is present only for a nonzero policy on an HTTPS
/// response, unlike the fixed headers in this inventory.
pub const SECURITY_HEADERS: &[&str] = &[
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "strict-transport-security",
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

    #[test]
    fn hsts_zero_lifetime_makes_supported_options_ineffective() {
        let options = vec!["includeSubDomains".to_owned(), "preload".to_owned()];
        assert!(
            HstsPolicy::new(Duration::ZERO, &options)
                .expect("supported options validate")
                .is_none()
        );
    }

    #[test]
    fn hsts_projection_supports_and_canonicalizes_supported_options() {
        let options = vec![
            "preload".to_owned(),
            "includeSubDomains".to_owned(),
            "preload".to_owned(),
        ];
        let policy = HstsPolicy::new(Duration::from_secs(60), &options)
            .expect("supported options validate")
            .expect("nonzero lifetime projects");
        assert_eq!(
            policy.header_value().to_str().expect("visible header"),
            "max-age=60; includeSubDomains; preload"
        );
    }

    #[test]
    fn hsts_projection_rejects_unsupported_options() {
        let error = HstsPolicy::new(
            Duration::from_secs(60),
            &["includeSubDomains".to_owned(), "max-age=60".to_owned()],
        )
        .expect_err("an option outside the closed set must be rejected");
        assert!(matches!(
            error,
            HstsError::UnsupportedOption { index: 1, .. }
        ));
    }

    #[test]
    fn hsts_projection_bounds_max_age() {
        let at_cap = HstsPolicy::new(Duration::from_secs(HSTS_MAX_AGE_CAP_SECS), &[])
            .expect("the cap is representable")
            .expect("nonzero lifetime projects");
        assert_eq!(
            at_cap.header_value().to_str().expect("visible header"),
            format!("max-age={HSTS_MAX_AGE_CAP_SECS}")
        );
        assert!(matches!(
            HstsPolicy::new(Duration::from_secs(HSTS_MAX_AGE_CAP_SECS + 1), &[]),
            Err(HstsError::InvalidLifetime)
        ));

        // A positive hand-built duration must not collapse to max-age=0.
        let subsecond = HstsPolicy::new(Duration::from_millis(1), &[])
            .expect("positive lifetime validates")
            .expect("positive lifetime projects");
        assert_eq!(
            subsecond.header_value().to_str().expect("visible header"),
            "max-age=1"
        );
    }

    #[tokio::test]
    async fn hsts_covers_static_site_and_coexists_with_fixed_headers() {
        use axum::{Router, body::Body, middleware::from_fn};
        use tower::{ServiceExt, service_fn};
        use tower_http::services::ServeDir;

        let bundle = tempfile::tempdir().expect("tempdir");
        std::fs::write(bundle.path().join("index.html"), "<html>site</html>").expect("index");
        let files = ServeDir::new(bundle.path().to_path_buf());
        let policy = HstsPolicy::new(
            Duration::from_secs(60),
            &["includeSubDomains".to_owned(), "preload".to_owned()],
        )
        .expect("valid policy")
        .expect("nonzero policy");
        let make_site_app = |https: bool| {
            let files = files.clone();
            let site = service_fn(move |request: Request| {
                let files = files.clone();
                async move {
                    match files.oneshot(request).await {
                        Ok(response) => Ok::<_, std::convert::Infallible>(response.map(Body::new)),
                        Err(_) => Ok(axum::http::Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Body::empty())
                            .expect("error response")),
                    }
                }
            });
            let app = Router::new()
                .fallback_service(site)
                .layer(from_fn(security_headers))
                .layer(axum::Extension(policy.clone()));
            if https {
                app.layer(axum::Extension(HttpsRequest))
            } else {
                app
            }
        };
        let request = || {
            Request::builder()
                .uri("/index.html")
                .body(Body::empty())
                .expect("request")
        };

        let https = make_site_app(true)
            .oneshot(request())
            .await
            .expect("HTTPS site response");
        assert_eq!(https.status(), StatusCode::OK);
        assert_eq!(
            https
                .headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .and_then(|value| value.to_str().ok()),
            Some("max-age=60; includeSubDomains; preload")
        );

        let plain = make_site_app(false)
            .oneshot(request())
            .await
            .expect("plain site response");
        assert_eq!(plain.status(), StatusCode::OK);
        assert!(
            !plain
                .headers()
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );

        for response in [&https, &plain] {
            let headers = response.headers();
            assert_eq!(
                headers
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|value| value.to_str().ok()),
                Some(CSP)
            );
            assert_eq!(
                headers
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .and_then(|value| value.to_str().ok()),
                Some("nosniff")
            );
            assert_eq!(
                headers
                    .get(header::X_FRAME_OPTIONS)
                    .and_then(|value| value.to_str().ok()),
                Some("SAMEORIGIN")
            );
            assert_eq!(
                headers
                    .get(header::REFERRER_POLICY)
                    .and_then(|value| value.to_str().ok()),
                Some("strict-origin-when-cross-origin")
            );
        }
    }

    #[tokio::test]
    async fn additive_policy_extension_preserves_default_header_contract() {
        use axum::{Router, body::Body, middleware::from_fn, routing::get};
        use tower::ServiceExt;

        let additions = AdditiveCspPolicy::new(["script-src https://scripts.example.com"])
            .expect("valid additions");
        let make_app = |with_additions: bool| {
            let app = Router::new()
                .route("/", get(|| async { StatusCode::OK }))
                .layer(from_fn(security_headers));
            if with_additions {
                app.layer(axum::Extension(additions.clone()))
            } else {
                app
            }
        };
        let request = || {
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("request")
        };

        let default = make_app(false)
            .oneshot(request())
            .await
            .expect("default response");
        assert_eq!(
            default
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|value| value.to_str().ok()),
            Some(CSP)
        );
        assert_eq!(
            default
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            default
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("SAMEORIGIN")
        );
        assert_eq!(
            default
                .headers()
                .get(header::REFERRER_POLICY)
                .and_then(|value| value.to_str().ok()),
            Some("strict-origin-when-cross-origin")
        );

        let extended = make_app(true)
            .oneshot(request())
            .await
            .expect("extended response");
        let composed = extended
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .expect("composed CSP");
        assert!(composed.contains("script-src 'self' https://scripts.example.com;"));
        assert!(composed.contains("report-uri /api/v1/csp-report"));
    }
}
