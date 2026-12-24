//! Spec 18 section 6 items 7 and 9 against the committed router.
//!
//! Drives `router::base_router` (the exact middleware chain the server
//! serves) through `tower::ServiceExt::oneshot`, plus the pure cookie
//! producers that every `Set-Cookie` in the tree funnels through
//! (`authn::cookies::session_cookie`/`csrf_cookie`, `authn::cookies::mfa_cookie`
//! appended at the MFA-pending paths, and `oidc::flow::flow_cookie`).
//!
//! Cookie-flag matrix per spec 10 / spec 18 item 7: every credential cookie
//! is `Secure` + `SameSite=Lax`; session and pending-MFA cookies are also
//! `HttpOnly`; the CSRF cookie is deliberately JS-readable; `__Host-`
//! prefixed cookies carry no `Domain=`. The double-submit CSRF guard is
//! exercised at the mounted surface for the cookie-only and bearer paths.

use std::time::Duration;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
};
use libredev_server::{
    AppState,
    authn::cookies::{clear_mfa_cookie, mfa_cookie},
    middleware::security_headers::{self, SECURITY_HEADERS},
    oidc::flow::{FLOW_COOKIE, clear_flow_cookie, flow_cookie},
    router::base_router,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const SESSION_COOKIE: &str = "__Host-libredev_session_token";
const CSRF_COOKIE: &str = "libredev_csrf";
// Decision C11: bootstrap requires the applicable token, so the fixture
// configures the one it presents.
const SETUP_TOKEN: &str = "headers-matrix-setup-token";

fn app() -> Router {
    let mut config = libredev_config::Deployment::default();
    config.initial_setup.setup_token = Some(libredev_config::SecretString::new(SETUP_TOKEN));
    base_router(AppState::new(config))
}

fn app_with_hsts(lifetime: Duration, options: &[&str]) -> Router {
    let mut config = libredev_config::Deployment::default();
    config.tls = Some(libredev_config::TlsConfig {
        strict_transport_security: lifetime,
        strict_transport_security_options: options
            .iter()
            .map(|option| (*option).to_owned())
            .collect(),
        ..libredev_config::TlsConfig::default()
    });
    base_router(AppState::new(config))
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, String)],
) -> Response {
    send_with_transport(app, method, uri, body, headers, false).await
}

async fn send_https(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, String)],
) -> Response {
    send_with_transport(app, method, uri, body, headers, true).await
}

async fn send_with_transport(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    headers: &[(&str, String)],
    https: bool,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let mut request = builder
        .body(match body {
            Some(value) => Body::from(value.to_string()),
            None => Body::empty(),
        })
        .expect("request");
    if https {
        // Stand in for the transport's post-handshake extension. This is not
        // a request header and cannot be spoofed through the HTTP surface.
        request
            .extensions_mut()
            .insert(security_headers::HttpsRequest);
    }
    app.clone().oneshot(request).await.expect("response")
}

async fn body_json(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

/// The header set spec 18 item 9 demands on *every* response shape, from the
/// outermost `security_headers` layer of the committed chain.
fn assert_security_headers(response: &Response, context: &str) {
    let headers = response.headers();
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(security_headers::CSP),
        "CSP missing or drifted from the constant on {context}"
    );
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "X-Content-Type-Options on {context}"
    );
    assert_eq!(
        headers
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("SAMEORIGIN"),
        "X-Frame-Options on {context}"
    );
    assert_eq!(
        headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("strict-origin-when-cross-origin"),
        "Referrer-Policy on {context}: a hole (no-referrer-when-downgrade, \
         unsafe-url, or absent) leaks tokens in referrer chains"
    );
    assert!(
        headers
            .get(libredev_common::REQUEST_ID_HEADER)
            .is_some_and(|value| !value.as_bytes().is_empty()),
        "request id header on {context}"
    );
    assert!(
        !headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        "CORS must stay closed by default on {context} (spec 17 section 2.7)"
    );
    for owned in SECURITY_HEADERS {
        // HSTS is conditional on both a nonzero policy and proven HTTPS; the
        // dedicated cases below assert that gate explicitly.
        if *owned == "strict-transport-security" {
            continue;
        }
        assert!(headers.contains_key(*owned), "{owned} missing on {context}");
    }
}

#[tokio::test]
async fn security_headers_cover_every_response_shape() {
    let app = app();
    // API JSON (200), auth error (401), envelope 404, 405 method mismatch,
    // and a 400 from malformed JSON all ride the same layer.
    let ok = send(&app, Method::GET, "/healthz", None, &[]).await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_security_headers(&ok, "/healthz 200");

    let json_ok = send(&app, Method::GET, "/api/v1/buildinfo", None, &[]).await;
    assert_eq!(json_ok.status(), StatusCode::OK);
    assert_security_headers(&json_ok, "/api/v1/buildinfo 200 JSON");

    let unauthorized = send(&app, Method::GET, "/api/v1/health", None, &[]).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    assert_security_headers(&unauthorized, "401 error envelope");

    let missing = send(
        &app,
        Method::GET,
        "/api/v1/definitely-not-a-route",
        None,
        &[],
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_security_headers(&missing, "404 fallback envelope");

    let wrong_method = send(&app, Method::POST, "/api/v1/buildinfo", None, &[]).await;
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_security_headers(&wrong_method, "405 method mismatch");

    let bad_json = send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        None,
        &[("content-type", "application/json".to_owned())],
    )
    .await;
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    assert_security_headers(&bad_json, "400 malformed JSON");
}

#[test]
fn csp_directives_pinned_per_spec_18_item_9() {
    let policy = security_headers::CSP;
    let directives: std::collections::BTreeMap<&str, &str> = policy
        .split(';')
        .map(str::trim)
        .map(|entry| {
            let (name, value) = entry.split_once(' ').unwrap_or((entry, ""));
            (name, value.trim())
        })
        .collect();
    assert_eq!(directives.get("default-src"), Some(&"'self'"));
    assert_eq!(
        directives.get("script-src"),
        Some(&"'self'"),
        "spec 18 item 9: script-src must be exactly 'self'"
    );
    assert_eq!(directives.get("frame-ancestors"), Some(&"'self'"));
    assert_eq!(directives.get("object-src"), Some(&"'none'"));
    assert_eq!(directives.get("base-uri"), Some(&"'self'"));
    assert_eq!(directives.get("form-action"), Some(&"'self'"));
    assert!(
        !policy.contains("unsafe-inline") && !policy.contains("unsafe-eval"),
        "zero unsafe-inline/unsafe-eval anywhere in the CSP"
    );
    assert!(
        !policy.split_whitespace().any(|token| token == "*"),
        "no wildcard sources in the CSP"
    );
    // No app metadata is interpolated: the constant is static, and no route
    // may relax it without a security review (module doc contract).
}

/// Parse the emitted policy into `directive -> value` pairs.
fn csp_directives(policy: &str) -> std::collections::BTreeMap<&str, &str> {
    policy
        .split(';')
        .map(str::trim)
        .map(|entry| {
            let (name, value) = entry.split_once(' ').unwrap_or((entry, ""));
            (name, value.trim())
        })
        .collect()
}

/// POST a raw body to the report path, the way a browser beacon does it:
/// arbitrary content type, no CSRF header.
async fn send_report(app: &Router, uri: &str, content_type: &str, body: &str) -> Response {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body.to_owned()))
        .expect("request");
    app.clone().oneshot(request).await.expect("response")
}

#[tokio::test]
async fn csp_report_uri_points_at_the_mounted_route() {
    // Parity (spec 18 item 9): the directive browsers follow and the router
    // must never drift. Read the path out of the emitted policy itself and
    // probe exactly that path on the committed chain.
    let directives = csp_directives(security_headers::CSP);
    let report_uri = directives
        .get("report-uri")
        .expect("the emitted CSP carries a report-uri directive");
    assert_eq!(*report_uri, security_headers::CSP_REPORT_PATH);
    let app = app();

    // Spec-shape report (wrapped under `csp-report`), with a token-shaped
    // blocked-url: the endpoint must accept it and echo nothing back.
    let report = r#"{"csp-report":{"effective-directive":"script-src",
        "blocked-url":"https://evil.example/ldv_at_0123456789ab_deadbeef.js",
        "document-uri":"https://app.example/dashboard"}}"#;
    let accepted = send_report(&app, report_uri, "application/csp-report", report).await;
    assert_eq!(
        accepted.status(),
        StatusCode::NO_CONTENT,
        "a valid report at the policy's own report-uri must be consumed, not 404ed"
    );
    let echoed = axum::body::to_bytes(accepted.into_body(), 1 << 16)
        .await
        .expect("body");
    assert!(echoed.is_empty(), "report responses carry no echo");

    // Lenient parse: the `sendBeacon` shape (text/plain, unparseable) is
    // logged and accepted rather than rejected (browsers vary).
    let beacon = send_report(&app, report_uri, "text/plain", "not a json report").await;
    assert_eq!(beacon.status(), StatusCode::NO_CONTENT);

    // CSRF exemption proof (spec 18 item 9): a cookie-bearing POST without
    // the double-submit header still reaches the handler. Any non-exempt
    // cookie-auth mutation would answer 403 at the guard here.
    let cookie_only = Request::builder()
        .method(Method::POST)
        .uri(*report_uri)
        .header(header::CONTENT_TYPE, "application/csp-report")
        .header(
            header::COOKIE,
            format!("{SESSION_COOKIE}=ldv_session-that-is-not-real"),
        )
        .body(Body::from(
            r#"{"csp-report":{"effective-directive":"script-src"}}"#,
        ))
        .expect("request");
    let exempted = app.clone().oneshot(cookie_only).await.expect("response");
    assert_eq!(exempted.status(), StatusCode::NO_CONTENT);

    // No-downgrade posture on this row: the beacon endpoint carries the full
    // fixed header set, and HSTS stays TLS-gated (absent) like every other.
    let posture = send_report(&app, report_uri, "application/csp-report", report).await;
    assert_security_headers(&posture, "csp-report 204");
    assert!(
        !posture.headers().contains_key("strict-transport-security"),
        "the report row must not become an HSTS downgrade carve-out"
    );
}

#[tokio::test]
async fn csp_report_bodies_are_size_capped() {
    // The endpoint is unauthenticated and CSRF-exempt, so an unbounded body
    // reaching the parse is the denial-of-service surface spec 18 item 9
    // warns about; the cap must answer with the 413 envelope.
    let app = app();
    let oversized = "a".repeat(security_headers::CSP_REPORT_MAX_BYTES + 16);
    let rejected = send_report(
        &app,
        "/api/v1/csp-report",
        "application/csp-report",
        &oversized,
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        rejected
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok()),
        Some(security_headers::CSP),
        "security headers must cover the 413 as well"
    );
    let body = body_json(rejected).await;
    assert_eq!(body["code"], "ENTITY_TOO_LARGE");
    assert!(
        body.get("request_id").is_some(),
        "413 must carry the request id like every envelope"
    );
}

#[test]
fn redirect_shapes_would_carry_the_same_headers() {
    // The committed `base_router` currently exposes no 3xx route, so the
    // redirect content-type shape is proven at the layer's pure `apply`
    // function (the same call the `security_headers` middleware makes on
    // every response it returns).
    let mut headers = HeaderMap::new();
    headers.insert(
        header::LOCATION,
        header::HeaderValue::from_static("/api/v1/elsewhere"),
    );
    security_headers::apply(&mut headers);
    assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
    assert!(headers.contains_key(header::X_CONTENT_TYPE_OPTIONS));
    assert!(headers.contains_key(header::X_FRAME_OPTIONS));
    assert!(headers.contains_key(header::REFERRER_POLICY));
}

#[tokio::test]
async fn hsts_zero_lifetime_disables_projection_even_with_options() {
    let app = app_with_hsts(Duration::ZERO, &["includeSubDomains", "preload"]);
    let response = send_https(&app, Method::GET, "/healthz", None, &[]).await;
    assert!(
        !response
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY),
        "options must not make HSTS active when lifetime is zero"
    );
    assert_security_headers(&response, "zero-lifetime HTTPS response");
}

#[tokio::test]
async fn hsts_nonzero_lifetime_is_https_only_and_coexists_with_fixed_headers() {
    let app = app_with_hsts(
        Duration::from_secs(31_536_000),
        &["includeSubDomains", "preload"],
    );
    let https = send_https(&app, Method::GET, "/healthz", None, &[]).await;
    assert_eq!(
        https
            .headers()
            .get(header::STRICT_TRANSPORT_SECURITY)
            .and_then(|value| value.to_str().ok()),
        Some("max-age=31536000; includeSubDomains; preload")
    );
    assert_security_headers(&https, "nonzero-lifetime HTTPS response");

    // A client-supplied proto header is not transport proof. The ordinary
    // plain-HTTP request must not acquire HSTS, even with the same policy.
    let plain = send(
        &app,
        Method::GET,
        "/healthz",
        None,
        &[("x-forwarded-proto", "https".to_owned())],
    )
    .await;
    assert!(
        !plain
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY),
        "plain HTTP and spoofed proto headers must not emit HSTS"
    );
    assert_security_headers(&plain, "plain-HTTP response with spoofed proto");
}

#[tokio::test]
async fn invalid_hsts_options_fail_closed_at_router_assembly() {
    let app = app_with_hsts(Duration::from_secs(60), &["max-age=60"]);
    let response = send_https(&app, Method::GET, "/healthz", None, &[]).await;
    assert!(
        !response
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY),
        "an unsupported option must not produce a partial HSTS policy"
    );
    assert_security_headers(&response, "invalid-HSTS HTTPS response");
}

/// Parse one `Set-Cookie` string into `(name/value, attribute set)`.
fn parse_set_cookie(raw: &str) -> (String, Vec<String>) {
    let mut parts = raw.split(';').map(str::trim);
    let pair = parts.next().unwrap_or_default().to_owned();
    let attributes: Vec<String> = parts.map(str::to_owned).collect();
    (pair, attributes)
}

fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect()
}

fn cookie(cookies: &[String], name: &str) -> (String, Vec<String>) {
    let raw = cookies
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} cookie in {cookies:?}"));
    parse_set_cookie(raw)
}

#[tokio::test]
async fn cookie_matrix_at_the_mounted_surface() {
    let app = app();

    // Mint: bootstrap is CSRF-exempt (pre-auth) and returns the credential
    // pair spec 10 defines.
    let response = send(
        &app,
        Method::POST,
        "/api/v1/bootstrap",
        Some(json!({
            "email": "owner@example.com",
            "username": "owner",
            "password": PASSWORD,
            "setup_token": SETUP_TOKEN,
        })),
        &[("content-type", "application/json".to_owned())],
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let cookies = set_cookies(&response);
    let (session_pair, session_attrs) = cookie(&cookies, SESSION_COOKIE);
    let (csrf_pair, csrf_attrs) = cookie(&cookies, CSRF_COOKIE);

    // Session cookie: full hardening matrix, `__Host-` rules included.
    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(
            session_attrs.iter().any(|a| a == attribute),
            "session cookie missing {attribute}: {session_attrs:?}"
        );
    }
    assert!(
        session_attrs
            .iter()
            .find_map(|a| a
                .strip_prefix("Max-Age=")
                .and_then(|v| v.parse::<i64>().ok()))
            .is_some_and(|max_age| max_age > 0),
        "session cookie must carry a positive Max-Age: {session_attrs:?}"
    );
    assert!(
        !session_attrs.iter().any(|a| a.starts_with("Domain=")),
        "__Host- cookies must not set Domain: {session_attrs:?}"
    );
    assert!(session_pair.starts_with("__Host-libredev_session_token=ldv_"));

    // CSRF cookie: readable by scripts on purpose, still Secure + Lax.
    for attribute in ["Path=/", "Secure", "SameSite=Lax"] {
        assert!(
            csrf_attrs.iter().any(|a| a == attribute),
            "csrf cookie missing {attribute}: {csrf_attrs:?}"
        );
    }
    assert!(
        !csrf_attrs.iter().any(|a| a == "HttpOnly"),
        "the double-submit cookie must stay JS-readable"
    );
    assert!(!csrf_attrs.iter().any(|a| a.starts_with("Domain=")));

    // Failure paths mint nothing (no cookie-fixing on bad credentials).
    let denied = send(
        &app,
        Method::POST,
        "/api/v1/auth/session",
        Some(json!({"email": "ghost@example.com", "password": "wrong"})),
        &[("content-type", "application/json".to_owned())],
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(
        set_cookies(&denied).is_empty(),
        "failed login must not mint cookies"
    );

    let session_value = session_pair.split_once('=').expect("pair").1.to_owned();
    let csrf_value = csrf_pair.split_once('=').expect("pair").1.to_owned();
    let cookie_header = format!("{SESSION_COOKIE}={session_value}; {CSRF_COOKIE}={csrf_value}");

    // Cookie-only state change without the CSRF header: rejected at the
    // mounted guard (spec 18 item 7).
    let no_csrf = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        Some(json!({"name": "gate", "lifetime_ms": 600_000, "scopes": []})),
        &[
            ("content-type", "application/json".to_owned()),
            ("cookie", cookie_header.clone()),
        ],
    )
    .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(no_csrf).await["code"], "FORBIDDEN");

    // With the header: accepted.
    let with_csrf = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        Some(json!({"name": "gate", "lifetime_ms": 600_000, "scopes": []})),
        &[
            ("content-type", "application/json".to_owned()),
            ("cookie", cookie_header.clone()),
            ("x-csrf-token", csrf_value.clone()),
        ],
    )
    .await;
    assert_eq!(with_csrf.status(), StatusCode::CREATED);

    // Bearer auth is CSRF-exempt by design (headers cannot ride cross-site).
    let bearer = send(
        &app,
        Method::POST,
        "/api/v1/users/me/tokens",
        Some(json!({"name": "gate2", "lifetime_ms": 600_000, "scopes": []})),
        &[
            ("content-type", "application/json".to_owned()),
            ("authorization", format!("Bearer {session_value}")),
        ],
    )
    .await;
    assert_eq!(bearer.status(), StatusCode::CREATED);

    // Logout clears both cookies with Max-Age=0 while keeping the Secure
    // attributes (a cleared cookie must not downgrade either).
    let logout = send(
        &app,
        Method::DELETE,
        "/api/v1/auth/session",
        None,
        &[
            ("cookie", cookie_header.clone()),
            ("x-csrf-token", csrf_value.clone()),
        ],
    )
    .await;
    assert!(
        logout.status() == StatusCode::NO_CONTENT || logout.status() == StatusCode::OK,
        "logout status {}",
        logout.status()
    );
    let cleared = set_cookies(&logout);
    for name in [SESSION_COOKIE, CSRF_COOKIE] {
        let (_, attrs) = cookie(&cleared, name);
        assert!(
            attrs.iter().any(|a| a == "Max-Age=0"),
            "{name} must be cleared: {attrs:?}"
        );
        assert!(attrs.iter().any(|a| a == "Secure"));
        assert!(attrs.iter().any(|a| a == "SameSite=Lax"));
    }
}

#[test]
fn pending_mfa_and_oidc_flow_cookie_producers_are_locked() {
    // Every minting route appends these exact strings (see module docs).
    let mfa = mfa_cookie("pending-token", 300);
    for attribute in [
        "__Host-libredev_mfa=pending-token",
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=300",
    ] {
        assert!(mfa.contains(attribute), "mfa cookie: {mfa}");
    }
    assert!(!mfa.contains("Domain="));
    assert!(clear_mfa_cookie().contains("Max-Age=0"));
    assert!(clear_mfa_cookie().contains("Secure"));

    let flow = flow_cookie("state-blob");
    assert!(flow.starts_with(&format!("{FLOW_COOKIE}=state-blob")));
    assert!(FLOW_COOKIE.starts_with("__Host-"));
    for attribute in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=600",
    ] {
        assert!(flow.contains(attribute), "flow cookie: {flow}");
    }
    assert!(!flow.contains("Domain="));
    let cleared = clear_flow_cookie();
    assert!(cleared.contains("Max-Age=0") && cleared.contains("Secure"));

    // The pending-MFA cookie is a credential: it must be HttpOnly like the
    // session cookie (unlike the CSRF cookie).
    assert!(mfa.contains("HttpOnly"));
}

#[test]
fn csrf_exempt_table_is_exact_and_anchored() {
    use libredev_server::middleware::csrf::CSRF_EXEMPT_PATHS;

    // Golden: the exemption set is exactly these pre-auth endpoints plus the
    // CSP report target (beacon-posted, no double-submit header possible);
    // adding any path here is a security review (spec 18 item 7).
    let expected: std::collections::BTreeSet<&str> = [
        "/api/v1/bootstrap",
        "/api/v1/auth/otp/request",
        "/api/v1/auth/otp/change-password",
        "/api/v1/auth/passkey/begin",
        "/api/v1/auth/passkey/finish",
        "/api/v1/csp-report",
    ]
    .into_iter()
    .collect();
    let actual: std::collections::BTreeSet<&str> = CSRF_EXEMPT_PATHS.iter().copied().collect();
    assert_eq!(actual, expected, "CSRF exemption table drifted");
    for path in CSRF_EXEMPT_PATHS {
        assert!(path.starts_with("/api/v1/"), "{path} is not rooted");
        assert!(
            !path.chars().any(|c| "*?+^${}()|[\\".contains(c)),
            "exemptions are exact strings; regex-flavoured entries reopen the \
             coder derp/* unanchored-regex bypass class (spec 18 item 7)"
        );
        // Prefix decorations must not exempt anything else: the guard uses
        // exact matching (`CSRF_EXEMPT_PATHS.contains(&uri.path())`), so a
        // longer path never equals an entry.
        assert!(!CSRF_EXEMPT_PATHS.contains(&format!("{path}/suffix").as_str()));
        assert!(!CSRF_EXEMPT_PATHS.contains(&format!("/prefix{path}").as_str()));
    }
}

#[test]
fn cookie_flags_have_no_configuration_downgrade_knob() {
    // Spec 18 item 7: HttpOnly+Secure+SameSite=Lax with no configuration
    // downgrade. The deployment config must not grow such a knob.
    let config_src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/libredev-config/src/lib.rs"),
    )
    .expect("libredev-config source");
    for banned in [
        "same_site",
        "samesite",
        "cookie_secure",
        "insecure_cookie",
        "disable_secure",
        "http_only",
        "httponly",
    ] {
        assert!(
            !config_src.to_ascii_lowercase().contains(banned),
            "libredev-config grew a cookie-policy knob ({banned}): spec 18 \
             item 7 forbids configuration downgrades"
        );
    }
}
