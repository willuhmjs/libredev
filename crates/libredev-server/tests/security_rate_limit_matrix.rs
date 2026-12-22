//! Spec 18 section 6 item 11 rate-limit matrix on the committed router.
//!
//! The global limiter is mounted in `router::base_router` keyed on the
//! resolved client IP and deliberately path-insensitive, so path parameters
//! cannot mint fresh buckets (the `RateLimitPerCaller` property spec 18 asks
//! to copy). These tests pin the 429 contract (status, `Retry-After`,
//! `RATE_LIMITED` envelope) against the real middleware chain, and the
//! zero-limit disable switch (the `--dangerous-disable-rate-limits`
//! analogue).
//!
//! Auth-endpoint-specific throttles are covered on disk and are not
//! duplicated here: the OTP burst limit with `Retry-After` is pinned by
//! `tests/authn_regression.rs::otp_requests_answer_generically_and_throttle_bursts`,
//! and the OIDC 10/min/IP login+callback budget lives in
//! `src/oidc/mod.rs` (mounted only when a provider is configured; the
//! characterization for that mount condition is `security_ssrf.rs`).

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
    response::Response,
};
use libredev_server::{AppState, ServerOptions, router::base_router, shutdown::NoopRegistry};
use serde_json::{Value, json};
use tower::ServiceExt;

fn app_with_limit(limit: u32) -> Router {
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions {
            rate_limit_per_minute: limit,
            ..ServerOptions::default()
        },
        None,
        Arc::new(NoopRegistry),
    );
    base_router(state)
}

async fn get(app: &Router, uri: &str) -> Response {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn envelope(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json envelope")
}

#[tokio::test]
async fn global_limiter_answers_429_with_retry_after_and_envelope() {
    let app = app_with_limit(3);
    for _ in 0..3 {
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    }
    let limited = get(&app, "/healthz").await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after = limited
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let seconds: u64 = retry_after.parse().unwrap_or_else(|error| {
        panic!("Retry-After must be delta-seconds, got {retry_after:?}: {error}")
    });
    assert!(
        (1..=60).contains(&seconds),
        "Retry-After out of window: {seconds}"
    );
    assert_eq!(
        limited
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    let body = envelope(limited).await;
    assert_eq!(body["code"], "RATE_LIMITED");
    assert_eq!(body["message"], "Too many requests.");
    assert!(
        body.get("request_id").is_some(),
        "429 must carry the request id like every envelope"
    );
}

#[tokio::test]
async fn path_parameters_cannot_reset_the_shared_caller_budget() {
    // Spec 18 item 11: one per-caller budget, path-insensitive. Varying the
    // path (the bucket-rotation anti-pattern) must not extend it.
    let app = app_with_limit(6);
    let paths = ["/healthz", "/api/v1/buildinfo", "/api/v1/health"];
    for _ in 0..2 {
        for path in paths {
            let status = get(&app, path).await.status();
            assert_ne!(
                status,
                StatusCode::TOO_MANY_REQUESTS,
                "budget spent early on {path}"
            );
        }
    }
    for path in paths {
        assert_eq!(
            get(&app, path).await.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "path {path} was not covered by the spent shared budget"
        );
    }
}

#[tokio::test]
async fn zero_limit_disables_the_limiter_entirely() {
    let app = app_with_limit(0);
    for _ in 0..50 {
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn unauthenticated_probes_share_the_same_limit_as_the_api() {
    // The limiter sits outside routing, so an anonymous flood of healthz
    // consumes the same budget the attacker would need for /api/v1 guesses.
    let app = app_with_limit(2);
    assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    assert_eq!(
        get(&app, "/api/v1/buildinfo").await.status(),
        StatusCode::OK
    );
    let third = get(&app, "/healthz").await;
    assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = json!({"probe": envelope(third).await});
    assert_eq!(body["probe"]["code"], "RATE_LIMITED");
}

async fn post_csp_report(app: &Router) -> Response {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/csp-report")
        .header(header::CONTENT_TYPE, "application/csp-report")
        .body(Body::from(
            r#"{"csp-report":{"effective-directive":"script-src","blocked-url":"https://evil.example/x.js"}}"#,
        ))
        .expect("request");
    app.clone().oneshot(request).await.expect("response")
}

#[tokio::test]
async fn csp_report_flood_charges_the_shared_caller_budget() {
    // Spec 18 item 9 + item 11: the CSRF-exempt CSP report endpoint gets no
    // dedicated quota. It is charged to the same per-caller budget as every
    // other path, so beaconing the report URI cannot mint a fresh bucket and
    // an anonymous flood still earns the 429 envelope.
    let app = app_with_limit(4);
    for _ in 0..2 {
        assert_eq!(
            post_csp_report(&app).await.status(),
            StatusCode::NO_CONTENT,
            "report budget spent early"
        );
        assert_eq!(get(&app, "/healthz").await.status(), StatusCode::OK);
    }
    let flooded = post_csp_report(&app).await;
    assert_eq!(flooded.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        flooded
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| !value.is_empty()),
        "report 429 must carry Retry-After like every other rejection"
    );
    let body = envelope(flooded).await;
    assert_eq!(body["code"], "RATE_LIMITED");
    // Shared budget, both directions: spending it on the report path drains
    // the probe side, and vice versa.
    assert_eq!(
        get(&app, "/healthz").await.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the report flood did not charge the shared caller budget"
    );
}
