//! Real client IP resolution behind trusted proxies (spec 17 section 2.7).
//!
//! Forwarding headers are only consulted when the TCP peer is inside one of
//! `deployment.trusted_proxies` (CIDR list, default empty, so an unprotected
//! deploy always sees the socket address) and the header is in the shared
//! [`ProxyTrust`] allowlist. An empty configured list uses the compatibility
//! order `Forwarded`, then `X-Forwarded-For`. Within a consulted header the
//! chain is walked RIGHT TO LEFT and the first entry that is not itself a
//! trusted proxy is the
//! client: in the append-style topology our proxies use, only the rightmost
//! untrusted hop was written by our own infrastructure, so attacker-chosen
//! entries on the left cannot masquerade (reference parity with the chi
//! `RealIP` middleware). Unparseable entries are skipped, an all-trusted chain
//! resolves to its leftmost entry, and headers over `MAX_FORWARDED_BYTES` are
//! ignored. The resolved address is exposed as the [`ClientIp`] extension and
//! is what rate limiting and audit logs key on.

use std::net::IpAddr;

use super::proxy_trust::ProxyTrust;
pub use super::proxy_trust::{Cidr, parse_trusted_proxies};
use axum::{
    extract::{ConnectInfo, FromRequestParts, Request},
    http::request::Parts,
    middleware::Next,
    response::Response,
};

/// The client address for this request, resolved by [`real_ip`].
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    #[allow(clippy::unused_async_trait_impl)] // Required by the trait; no await points.
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<Self>()
            .copied()
            .unwrap_or(ClientIp(IpAddr::from([0, 0, 0, 0]))))
    }
}

/// Resolve and attach [`ClientIp`]. See the module docs for the trust model.
pub async fn real_ip(mut request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |ConnectInfo(addr)| addr.ip());
    let trust = request
        .extensions()
        .get::<ProxyTrust>()
        .cloned()
        .unwrap_or_else(|| {
            request
                .extensions()
                .get::<TrustedProxies>()
                .map_or_else(ProxyTrust::default, |trusted| {
                    ProxyTrust::compatibility(trusted.0.clone())
                })
        });
    let client = trust.resolve(request.headers(), peer);
    request.extensions_mut().insert(ClientIp(client));
    next.run(request).await
}

/// Legacy CIDR-only extension. New router assembly attaches [`ProxyTrust`]
/// directly; this fallback preserves the compatibility header default for
/// callers that still attach only trusted CIDRs.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(pub Vec<Cidr>);

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{HeaderName, HeaderValue},
        middleware::from_fn,
        routing::get,
    };
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        str::FromStr,
    };
    use tower::ServiceExt;

    fn cidr(entry: &str) -> Cidr {
        Cidr::from_str(entry).unwrap_or_else(|error| panic!("{entry} must parse: {error}"))
    }

    /// Exercise the original CIDR-only API through the shared resolver.
    fn forwarded_client_ip(request: &Request, trusted: &[Cidr]) -> Option<IpAddr> {
        ProxyTrust::compatibility(trusted.to_vec()).forwarded_client_ip(request.headers())
    }

    #[test]
    fn cidr_parses_supported_networks() {
        assert_eq!(
            cidr("10.0.0.0/8"),
            Cidr::V4 {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8
            }
        );
        assert_eq!(
            cidr("192.168.1.1/32"),
            Cidr::V4 {
                addr: Ipv4Addr::new(192, 168, 1, 1),
                prefix: 32
            }
        );
        assert_eq!(
            cidr("0.0.0.0/0"),
            Cidr::V4 {
                addr: Ipv4Addr::UNSPECIFIED,
                prefix: 0
            }
        );
        assert_eq!(
            cidr("2001:db8::/32"),
            Cidr::V6 {
                addr: "2001:db8::".parse::<Ipv6Addr>().expect("v6"),
                prefix: 32
            }
        );
        assert_eq!(
            cidr("::1/128"),
            Cidr::V6 {
                addr: Ipv6Addr::LOCALHOST,
                prefix: 128
            }
        );
    }

    #[test]
    fn cidr_rejects_malformed_entries() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/abc",
            "not-an-ip/8",
            "2001:db8::/129",
            "/8",
        ] {
            assert!(Cidr::from_str(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn parse_trusted_proxies_reports_every_bad_entry_at_once() {
        let good = parse_trusted_proxies(["10.0.0.0/8", "2001:db8::/32"]).expect("valid list");
        assert_eq!(good.len(), 2);
        let errors = parse_trusted_proxies(["10.0.0.0/33", "nope", "0.0.0.0/0"])
            .expect_err("must fail when any entry is bad");
        assert_eq!(
            errors.len(),
            2,
            "one message per bad entry, none per good one"
        );
    }

    #[test]
    fn contains_respects_network_bounds() {
        assert!(cidr("10.0.0.0/8").contains("10.1.2.3".parse().expect("ip")));
        assert!(!cidr("10.0.0.0/8").contains("11.0.0.1".parse().expect("ip")));
        assert!(cidr("10.1.2.3/32").contains("10.1.2.3".parse().expect("ip")));
        assert!(!cidr("10.1.2.3/32").contains("10.1.2.4".parse().expect("ip")));
        assert!(cidr("0.0.0.0/0").contains("203.0.113.7".parse().expect("ip")));
        assert!(cidr("2001:db8::/32").contains("2001:db8:dead::1".parse().expect("ip")));
        assert!(!cidr("2001:db8::/32").contains("2001:db9::1".parse().expect("ip")));
    }

    #[test]
    fn v4_addresses_match_mapped_v6_cidrs() {
        // An IPv4 address is compared against IPv6 CIDRs in IPv4-mapped form.
        assert!(cidr("::ffff:0:0/96").contains("203.0.113.7".parse().expect("ip")));
        // And an IPv4-mapped IPv6 address matches a v4 CIDR.
        assert!(cidr("127.0.0.0/8").contains("::ffff:127.0.0.1".parse().expect("ip")));
        // A pure IPv6 address never matches a v4 CIDR.
        assert!(!cidr("127.0.0.0/8").contains(IpAddr::from(Ipv6Addr::LOCALHOST)));
        assert!(!cidr("2001:db8::/32").contains("203.0.113.7".parse().expect("ip")));
    }

    fn header_value(value: &str) -> HeaderValue {
        HeaderValue::from_str(value).expect("visible header value")
    }

    fn request_with(headers: &[(&str, HeaderValue)]) -> Request {
        let mut request = Request::new(Body::empty());
        *request.uri_mut() = "/probe".parse().expect("uri");
        for (name, value) in headers {
            request.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                value.clone(),
            );
        }
        request
    }

    fn request_with_str(headers: &[(&str, &str)]) -> Request {
        let typed: Vec<(&str, HeaderValue)> = headers
            .iter()
            .map(|(name, value)| (*name, header_value(value)))
            .collect();
        request_with(&typed)
    }

    #[test]
    fn forwarded_header_wins_when_it_carries_a_parseable_for_value() {
        let request = request_with_str(&[
            ("forwarded", "for=203.0.113.7"),
            ("x-forwarded-for", "198.51.100.9"),
        ]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("203.0.113.7".parse().expect("ip"))
        );
    }

    #[test]
    fn forwarded_for_values_accept_quotes_ports_and_brackets() {
        let cases = [
            ("for=198.51.100.9", "198.51.100.9"),
            ("for=198.51.100.9:1234", "198.51.100.9"),
            ("for=\"198.51.100.9:1234\"", "198.51.100.9"),
            ("for=\"[2001:db8::1]:8080\"", "2001:db8::1"),
            ("by=proxy.example;for=198.51.100.9", "198.51.100.9"),
            ("for= 198.51.100.9 ", "198.51.100.9"),
        ];
        for (forwarded, expected) in cases {
            let request = request_with_str(&[("forwarded", forwarded)]);
            assert_eq!(
                forwarded_client_ip(&request, &[]),
                Some(expected.parse::<IpAddr>().expect("expected ip")),
                "Forwarded: {forwarded}"
            );
        }
    }

    #[test]
    fn forwarded_skips_unparseable_for_values_and_falls_back_to_xff() {
        // Obfuscated (`_`-prefixed) and garbage `for=` values do not abort
        // the Forwarded scan; later `for=` values win, and when nothing in
        // Forwarded parses, X-Forwarded-For takes over.
        let request = request_with_str(&[
            ("forwarded", "for=_hidden"),
            ("x-forwarded-for", "198.51.100.9"),
        ]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("198.51.100.9".parse().expect("ip"))
        );

        let request = request_with_str(&[
            ("forwarded", "for=_hidden;proto=https"),
            ("x-forwarded-for", "203.0.113.7"),
        ]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("203.0.113.7".parse().expect("ip"))
        );

        // An element without a `for=` is skipped; a later element's value wins.
        let request =
            request_with_str(&[("forwarded", "by=203.0.113.7;proto=https, for=198.51.100.9")]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("198.51.100.9".parse().expect("ip"))
        );

        // An unbracketed bare IPv6 `for=` reads as ip:port (the trailing "1"
        // parses as a port suffix), so the brackets RFC 7239 mandates are
        // required in practice; without them X-Forwarded-For takes over.
        let request = request_with_str(&[
            ("forwarded", "for=2001:db8::1"),
            ("x-forwarded-for", "198.51.100.9"),
        ]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("198.51.100.9".parse().expect("ip"))
        );
    }

    #[test]
    fn xff_walks_right_to_left_for_the_first_untrusted_hop() {
        // FINDING(REALIP-ALGO) fixed to reference parity (chi `RealIP`): in
        // the append topology only the rightmost untrusted entry was written
        // by our own proxy; everything left of it is attacker-chosen and
        // must never become the resolved identity.
        let edge = vec![cidr("192.0.2.0/24")];
        let request =
            request_with_str(&[("x-forwarded-for", "203.0.113.7, 198.51.100.9, 192.0.2.5")]);
        assert_eq!(
            forwarded_client_ip(&request, &edge),
            Some("198.51.100.9".parse().expect("ip")),
            "the trusted rightmost hop is skipped; the entry left of it is the client"
        );

        // A forged prefix cannot masquerade: with nothing trusted in the
        // chain the RIGHTMOST entry wins, not the planted leftmost.
        let request = request_with_str(&[("x-forwarded-for", "10.0.0.1, 203.0.113.7")]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("203.0.113.7".parse().expect("ip"))
        );

        // An all-trusted chain (every hop is ours) resolves to the leftmost.
        let request = request_with_str(&[("x-forwarded-for", "192.0.2.1, 192.0.2.9")]);
        assert_eq!(
            forwarded_client_ip(&request, &edge),
            Some("192.0.2.1".parse().expect("ip"))
        );

        // Unparseable entries are skipped, not fatal, and surrounding
        // whitespace is tolerated.
        let request = request_with_str(&[("x-forwarded-for", "garbage, 203.0.113.7")]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("203.0.113.7".parse().expect("ip"))
        );
        let request = request_with_str(&[("x-forwarded-for", " 203.0.113.7 , 198.51.100.9")]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some("198.51.100.9".parse().expect("ip"))
        );

        // Unlike Forwarded `for=`, XFF never strips a port suffix.
        let request = request_with_str(&[("x-forwarded-for", "203.0.113.7:80")]);
        assert_eq!(forwarded_client_ip(&request, &[]), None);

        // Oversized headers are amplification payloads, not chains: they
        // read as absent so the middleware falls back to the socket peer.
        let huge = format!("203.0.113.7, {}", "198.51.100.9,".repeat(1200));
        let request = request_with_str(&[("x-forwarded-for", &huge)]);
        assert_eq!(forwarded_client_ip(&request, &[]), None);

        let request = request_with_str(&[("x-forwarded-for", "::1")]);
        assert_eq!(
            forwarded_client_ip(&request, &[]),
            Some(IpAddr::from(Ipv6Addr::LOCALHOST))
        );
    }

    #[test]
    fn unparseable_or_invisible_header_values_yield_none() {
        // Non-visible (non-ASCII) bytes fail `to_str` and are skipped, never
        // partially trusted.
        let request = request_with(&[
            (
                "forwarded",
                HeaderValue::from_bytes(b"for=\xff\xfe").expect("header bytes"),
            ),
            (
                "x-forwarded-for",
                HeaderValue::from_bytes(b"203.0.113.7,\xff").expect("header bytes"),
            ),
        ]);
        assert_eq!(forwarded_client_ip(&request, &[]), None);

        let request = request_with(&[("x-forwarded-for", HeaderValue::from_static(""))]);
        assert_eq!(forwarded_client_ip(&request, &[]), None);

        let request = request_with_str(&[]);
        assert_eq!(forwarded_client_ip(&request, &[]), None);
    }

    #[allow(clippy::unused_async)] // Echo handler: the extraction is the point.
    async fn echo_ip(ClientIp(ip): ClientIp) -> String {
        ip.to_string()
    }

    /// Run `real_ip` through a one-route router with a synthetic
    /// `ConnectInfo` peer and an optional `ProxyTrust` extension, mirroring
    /// how `router::base_router` stacks these layers, and return the resolved
    /// address as the handler saw it.
    async fn resolve(
        request: Request,
        peer: Option<IpAddr>,
        trusted: Option<ProxyTrust>,
    ) -> String {
        let mut app = Router::new()
            .route("/probe", get(echo_ip))
            .layer(from_fn(real_ip));
        if let Some(trusted) = trusted {
            app = app.layer(axum::Extension(trusted));
        }
        app = app.layer(from_fn(
            move |mut request: Request, next: Next| async move {
                if let Some(peer) = peer {
                    request
                        .extensions_mut()
                        .insert(ConnectInfo(SocketAddr::from((peer, 40_000))));
                }
                next.run(request).await
            },
        ));
        let response = app.oneshot(request).await.expect("response");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("body");
        String::from_utf8(bytes.to_vec()).expect("resolved ip")
    }

    #[tokio::test]
    async fn middleware_ignores_forwarded_headers_when_peer_is_untrusted() {
        let trusted = ProxyTrust::compatibility(vec![cidr("10.0.0.0/8")]);
        let request = request_with_str(&[
            ("x-forwarded-for", "203.0.113.7"),
            ("forwarded", "for=198.51.100.9"),
        ]);
        // A loopback peer is not in 10.0.0.0/8: the socket address wins even
        // for loopback-shaped sources, since no loopback CIDR was configured.
        assert_eq!(
            resolve(
                request,
                Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
                Some(trusted)
            )
            .await,
            "127.0.0.1"
        );
    }

    #[tokio::test]
    async fn middleware_resolves_rightmost_untrusted_xff_for_trusted_peer() {
        let trusted = ProxyTrust::compatibility(vec![cidr("127.0.0.0/8")]);
        let request = request_with_str(&[("x-forwarded-for", "203.0.113.7, 198.51.100.9")]);
        assert_eq!(
            resolve(
                request,
                Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
                Some(trusted.clone())
            )
            .await,
            "198.51.100.9"
        );

        // A malformed entry is skipped, not fatal: the rightmost parseable
        // untrusted entry still resolves.
        let request = request_with_str(&[("x-forwarded-for", "garbage, 203.0.113.7")]);
        assert_eq!(
            resolve(
                request,
                Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
                Some(trusted)
            )
            .await,
            "203.0.113.7"
        );
    }

    #[tokio::test]
    async fn middleware_only_consults_the_configured_header_allowlist() {
        let trust = ProxyTrust::new(vec![cidr("127.0.0.0/8")], ["X-Real-IP"]);
        let request = request_with_str(&[
            ("forwarded", "for=198.51.100.9"),
            ("x-forwarded-for", "192.0.2.9"),
            ("x-real-ip", "203.0.113.7"),
        ]);
        assert_eq!(
            resolve(
                request,
                Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
                Some(trust.clone())
            )
            .await,
            "203.0.113.7"
        );

        // The standard headers are present but unlisted, so the socket peer
        // remains the identity instead of falling back to either one.
        let request = request_with_str(&[
            ("forwarded", "for=198.51.100.9"),
            ("x-forwarded-for", "192.0.2.9"),
        ]);
        assert_eq!(
            resolve(
                request,
                Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
                Some(trust)
            )
            .await,
            "127.0.0.1"
        );
    }

    #[tokio::test]
    async fn middleware_defaults_to_unspecified_without_connect_info_or_trust_list() {
        // No `ConnectInfo` (a socket-less oneshot) resolves to 0.0.0.0, and a
        // missing `ProxyTrust` extension means trust-none: forwarded
        // headers are not consulted either way.
        let request = request_with_str(&[("x-forwarded-for", "203.0.113.7")]);
        assert_eq!(resolve(request, None, None).await, "0.0.0.0");

        // With a match-all trust list even the socket-less 0.0.0.0 default is
        // "trusted", so the forwarded header takes over: this pins both the
        // unspecified-peer default and the trusted-then-consult path.
        let request = request_with_str(&[("x-forwarded-for", "203.0.113.7")]);
        let all = ProxyTrust::compatibility(vec![cidr("0.0.0.0/0")]);
        assert_eq!(resolve(request, None, Some(all)).await, "203.0.113.7");
    }

    #[tokio::test]
    async fn client_ip_extractor_defaults_to_unspecified_without_extension() {
        let (mut parts, _body) = axum::http::Request::new(()).into_parts();
        let ClientIp(ip) = ClientIp::from_request_parts(&mut parts, &())
            .await
            .expect("infallible");
        assert_eq!(ip, IpAddr::from([0, 0, 0, 0]));
    }
}
