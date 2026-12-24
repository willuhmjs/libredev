//! Spec 17 section 2.7 trusted-proxy matrix (spec 18 section 6 item 10) on
//! the committed router.
//!
//! Drives `router::base_router` through `tower::ServiceExt::oneshot` like
//! `security_headers_matrix.rs`, plus one test-only middleware that attaches
//! `ConnectInfo` the way the serving transport does (a oneshot request
//! carries no socket, so the peer address must be injected to exercise the
//! trusted-CIDR path at all).
//!
//! Observation point: the global rate limiter in the chain keys on the
//! *resolved* client IP (`middleware::rate_limit` reads the `ClientIp`
//! extension that `middleware::real_ip` attaches), so exhausting a tiny
//! per-minute budget and probing candidate keys pins which address the
//! middleware actually resolved. The login-lockout and audit surfaces key on
//! the same extension (`authn::service::AuthService::check_login`,
//! `audit::event`), so they inherit these pins.
//!
//! Semantics pinned here follow the implementation in `real_ip.rs`, not its
//! prose:
//! * Allowlisted forwarding headers are consulted only when the TCP peer is
//!   inside `deployment.trusted_proxies` (empty by default: always the socket
//!   address). An empty header allowlist retains the `Forwarded`, then
//!   `X-Forwarded-For` compatibility order.
//! * `ProxyTrust` walks the chain RIGHT TO LEFT and takes the
//!   first entry that is not itself a trusted proxy (reference parity, chi
//!   `RealIP`); an all-trusted chain resolves to its leftmost entry and
//!   oversized headers (>8 KiB) are ignored (FINDING(REALIP-ALGO) fixed).
//! * A malformed XFF entry is skipped, not fatal: parsing continues with
//!   the remaining entries.
//! * `X-Forwarded-Proto` is never consulted by this middleware (only the
//!   apps egress in `apps::serve` rebuilds it for workloads), so it must not
//!   change resolution.

use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode, header},
    middleware::{Next, from_fn},
    response::Response,
};
use libredev_server::{AppState, ServerOptions, router::base_router, shutdown::NoopRegistry};
use serde_json::Value;
use tower::ServiceExt;

/// Committed router with `trusted_proxies` seeded from CIDR strings and a
/// deliberately tiny global budget (2/min) so key resolution is observable
/// in a handful of requests.
fn app(trusted: &[&str], rate_limit_per_minute: u32) -> Router {
    app_with_headers(trusted, &[], rate_limit_per_minute)
}

/// Committed router with an explicit proxy header allowlist. An empty list
/// exercises the compatibility default through the real configuration path.
fn app_with_headers(
    trusted: &[&str],
    header_names: &[&str],
    rate_limit_per_minute: u32,
) -> Router {
    let mut config = libredev_config::Deployment::default();
    for entry in trusted {
        let network = entry.parse().expect("test CIDR must parse");
        config.trusted_proxies.push(network);
    }
    config.proxy_trusted_headers = header_names
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let state = AppState::with_options(
        config,
        ServerOptions {
            rate_limit_per_minute,
            ..ServerOptions::default()
        },
        None,
        Arc::new(NoopRegistry),
    );
    base_router(state).layer(from_fn(inject_peer))
}

/// Stand-in for what hyper attaches before the router stack: the socket
/// address as `ConnectInfo`. `x-test-peer` is a test-only control; it is not
/// one of the headers `real_ip` consults.
async fn inject_peer(mut request: Request, next: Next) -> Response {
    if let Some(peer) = request
        .headers()
        .get("x-test-peer")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<IpAddr>().ok())
    {
        let socket = std::net::SocketAddr::new(peer, 41_000);
        request.extensions_mut().insert(ConnectInfo(socket));
    }
    next.run(request).await
}

async fn probe(app: &Router, uri: &str, peer: Option<&str>, headers: &[(&str, &str)]) -> Response {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(peer) = peer {
        builder = builder.header("x-test-peer", peer);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(Body::empty()).expect("request");
    app.clone().oneshot(request).await.expect("response")
}

async fn envelope(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json envelope")
}

#[tokio::test]
async fn default_config_ignores_forwarded_headers_even_from_a_loopback_peer() {
    // Default `trusted_proxies` is empty: nothing is trusted, not even
    // loopback (spec 17 section 2.7, "an unprotected deploy always sees the
    // socket address").
    let app = app(&[], 2);
    let spoofed = [
        ("x-forwarded-for", "203.0.113.7"),
        ("x-forwarded-proto", "https"),
    ];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &spoofed)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &spoofed)
            .await
            .status(),
        StatusCode::OK
    );
    // The budget was spent on the socket peer: the same peer with no
    // forwarded headers at all is now rate limited.
    let limited = probe(&app, "/healthz", Some("127.0.0.1"), &[]).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(envelope(limited).await["code"], "RATE_LIMITED");
    // The spoofed address was never keyed: it can still spend a fresh budget
    // through a different (also untrusted) peer.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.2"),
            &[("x-forwarded-for", "203.0.113.7")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    // And the spoofing did not leak into the socket-less 0.0.0.0 bucket.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            None,
            &[("x-forwarded-for", "203.0.113.7")]
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn trusted_peer_xff_resolves_to_the_rightmost_untrusted_entry() {
    let app = app(&["127.0.0.0/8"], 2);
    let chain = [
        ("x-forwarded-for", "203.0.113.7, 198.51.100.9"),
        ("x-forwarded-proto", "https"),
    ];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &chain)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &chain)
            .await
            .status(),
        StatusCode::OK
    );
    let limited = probe(&app, "/healthz", Some("127.0.0.1"), &chain).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        limited.headers().contains_key(header::RETRY_AFTER),
        "429 must carry Retry-After like the global limiter contract"
    );
    // The keyed address is the RIGHTMOST entry (the one our trusted proxy
    // appended): presenting it alone hits the same exhausted bucket.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("x-forwarded-for", "198.51.100.9")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // The socket peer itself was not keyed while XFF was present, and a bare
    // X-Forwarded-Proto does not change resolution: a proto-only request
    // from the trusted peer lands on the fresh 127.0.0.1 bucket.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("x-forwarded-proto", "https")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    // `Forwarded for=` feeds the same resolution path and the same key: the
    // victim exhausted above is still exhausted through the RFC 7239 form,
    // quoted and port-suffixed.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("forwarded", "for=\"198.51.100.9:55555\"")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn malformed_xff_entries_are_skipped_not_fatal() {
    let app = app(&["127.0.0.0/8"], 2);
    let garbage_chain = [("x-forwarded-for", "garbage, 203.0.113.7")];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &garbage_chain)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &garbage_chain)
            .await
            .status(),
        StatusCode::OK
    );
    // The malformed entry is skipped, so the chain resolved to
    // 203.0.113.7: that bucket is the one that ran out, while the peer's
    // own budget stays untouched.
    let limited = probe(&app, "/healthz", Some("127.0.0.1"), &garbage_chain).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(envelope(limited).await["code"], "RATE_LIMITED");
    let peer = probe(&app, "/healthz", Some("127.0.0.1"), &[]).await;
    assert_eq!(peer.status(), StatusCode::OK);
    // (Historical note: the pre-fix parser aborted on the malformed
    // leftmost entry and keyed the socket peer instead.)
    // Presenting the surviving entry alone hits the same exhausted bucket:
    // the skipped malformed entry proves it was never the key.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("x-forwarded-for", "203.0.113.7")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    // An empty leading entry (comma-first) is just another unparseable
    // entry: it is skipped and the remainder resolves on a fresh peer.
    let empty_chain = [("x-forwarded-for", ",198.51.100.7")];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.2"), &empty_chain)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.2"), &empty_chain)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.2"), &empty_chain)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.2"), &[])
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn forwarded_header_takes_precedence_and_obfuscated_values_defer_to_xff() {
    let app = app(&["127.0.0.0/8"], 2);
    let both = [
        ("forwarded", "for=203.0.113.7"),
        ("x-forwarded-for", "198.51.100.9"),
    ];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &both)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &both)
            .await
            .status(),
        StatusCode::OK
    );
    // The Forwarded value won: its address is spent while the XFF address
    // it shadowed is untouched.
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &both)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("x-forwarded-for", "198.51.100.9")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    // A Forwarded header whose only for= is obfuscated (RFC 7239 `_`) has no
    // parseable value, so resolution defers to the XFF chain instead of
    // falling straight back to the peer.
    let obfuscated = [
        ("forwarded", "for=_hidden"),
        ("x-forwarded-for", "192.0.2.5"),
    ];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &obfuscated)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &obfuscated)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("x-forwarded-for", "192.0.2.5")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn oversized_forwarded_values_use_the_socket_peer_bucket() {
    // The resolver retains its 8 KiB per-value bound even when a oneshot
    // request bypasses the serving transport's own header limit.
    let huge = "a".repeat(128 * 1024);
    let app = app(&["127.0.0.0/8"], 2);
    for _ in 0..2 {
        assert_eq!(
            probe(
                &app,
                "/healthz",
                Some("127.0.0.1"),
                &[("x-forwarded-for", huge.as_str())]
            )
            .await
            .status(),
            StatusCode::OK
        );
    }
    // Both oversized values were keyed as 127.0.0.1, not as an address from
    // the payload. A request without the header therefore exhausts that same
    // peer bucket on the next call.
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &[])
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // A different peer has an independent bucket, and a bounded valid chain
    // still resolves normally on that peer.
    let chain = [("x-forwarded-for", "203.0.113.7, 198.51.100.9")];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.2"), &chain)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.2"),
            &[("x-forwarded-for", "198.51.100.9")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn allowlist_supports_single_value_headers_and_ignores_unlisted_chains() {
    let app = app_with_headers(&["127.0.0.0/8"], &["X-Real-IP"], 1);

    // With no allowed header, both standard headers are ignored and the
    // trusted socket peer supplies the bucket.
    let unlisted = [
        ("forwarded", "for=198.51.100.9"),
        ("x-forwarded-for", "192.0.2.9"),
    ];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &unlisted)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &unlisted)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // X-Real-IP is a single-value source and has its own independent bucket.
    let allowed = [("x-real-ip", "203.0.113.7")];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &allowed)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &allowed)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn configured_header_order_and_normalization_drive_the_bucket() {
    let app = app_with_headers(
        &["127.0.0.0/8"],
        &[" X-Forwarded-For ", "FORWARDED"],
        1,
    );
    let both = [
        ("forwarded", "for=198.51.100.9"),
        ("x-forwarded-for", "203.0.113.7"),
    ];
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &both)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(&app, "/healthz", Some("127.0.0.1"), &both)
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // XFF won because it was first in the normalized allowlist. Forwarded's
    // address is still fresh, while the XFF address shares the spent bucket.
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("forwarded", "for=198.51.100.9")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(
            &app,
            "/healthz",
            Some("127.0.0.1"),
            &[("x-forwarded-for", "203.0.113.7")]
        )
        .await
        .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn request_without_connect_info_resolves_to_unspecified_and_shares_its_bucket() {
    // Characterization: with no socket attached (the oneshot shape itself)
    // every request resolves to the 0.0.0.0 default and pools into one
    // limiter key. Production transports always attach `ConnectInfo`
    // (`into_make_service_with_connect_info` at the listener), so this bucket
    // only exists off the serving path; pinned so a future regression that
    // swaps the default for "trust the headers" is caught.
    let app = app(&[], 2);
    assert_eq!(
        probe(
            &app,
            "/healthz",
            None,
            &[("x-forwarded-for", "203.0.113.7")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        probe(
            &app,
            "/healthz",
            None,
            &[("x-forwarded-for", "198.51.100.9")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    let limited = probe(&app, "/healthz", None, &[]).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(envelope(limited).await["code"], "RATE_LIMITED");
}
