//! Real client IP resolution behind trusted proxies (spec 17 section 2.7).
//!
//! `Forwarded` and `X-Forwarded-For` are only consulted when the TCP peer is
//! inside one of `deployment.trusted_proxies` (CIDR list, default empty, so
//! an unprotected deploy always sees the socket address). Within a consulted
//! header the chain is walked RIGHT TO LEFT and the first entry that is not
//! itself a trusted proxy is the client: in the append-style topology our
//! proxies use, only the rightmost untrusted hop was written by our own
//! infrastructure, so attacker-chosen entries on the left cannot masquerade
//! (reference parity with the chi `RealIP` middleware). Unparseable entries
//! are skipped, an all-trusted chain resolves to its leftmost entry, and
//! headers over `MAX_FORWARDED_BYTES` are ignored. The resolved address is
//! exposed as the [`ClientIp`] extension and is what rate limiting and
//! audit logs key on.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts, Request},
    http::request::Parts,
    middleware::Next,
    response::Response,
};

/// One trusted CIDR. Kept local to the middleware so the server does not
/// depend on an external `IpNet` type of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    /// IPv4 network with prefix length 0..=32.
    V4 {
        /// Network address.
        addr: Ipv4Addr,
        /// Prefix length in bits.
        prefix: u8,
    },
    /// IPv6 network with prefix length 0..=128.
    V6 {
        /// Network address.
        addr: Ipv6Addr,
        /// Prefix length in bits.
        prefix: u8,
    },
}

impl Cidr {
    /// Whether `ip` falls inside this network. An IPv4 address matched
    /// against an IPv6 CIDR is compared as its IPv4-mapped form.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match self {
            Self::V4 { addr, prefix } => ipv4_of(ip).is_some_and(|v4| {
                masked(v4.octets(), prefix as usize) == masked(addr.octets(), prefix as usize)
            }),
            Self::V6 { addr, prefix } => {
                masked(ipv6_octets(ip), prefix as usize) == masked(addr.octets(), prefix as usize)
            }
        }
    }
}

fn ipv4_of(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn ipv6_octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Zero all bits after `prefix`, clamped to the width of the address.
fn masked<const N: usize>(bytes: [u8; N], prefix: usize) -> [u8; N] {
    let prefix = prefix.min(N * 8);
    let mut out = bytes;
    for (i, byte) in out.iter_mut().enumerate() {
        let bit_start = i * 8;
        if bit_start >= prefix {
            *byte = 0;
        } else if bit_start + 8 > prefix {
            *byte &= !0u8 << (8 - (prefix - bit_start));
        }
    }
    out
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| format!("{s:?} is not a CIDR (expected <addr>/<prefix>)"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("{s:?} has an invalid prefix length"))?;
        match addr.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) if prefix <= 32 => Ok(Self::V4 { addr: v4, prefix }),
            Ok(IpAddr::V6(v6)) if prefix <= 128 => Ok(Self::V6 { addr: v6, prefix }),
            Ok(IpAddr::V4(_)) => Err(format!("{s:?}: prefix {prefix} exceeds 32")),
            Ok(IpAddr::V6(_)) => Err(format!("{s:?}: prefix {prefix} exceeds 128")),
            Err(_) => Err(format!("{addr:?} is not an IP address")),
        }
    }
}

/// Parse a trusted-proxy list, reporting every bad entry at once.
///
/// # Errors
///
/// Returns one message per entry that did not parse as a `CIDR`.
pub fn parse_trusted_proxies<'a, I: IntoIterator<Item = &'a str>>(
    entries: I,
) -> Result<Vec<Cidr>, Vec<String>> {
    let mut cidrs = Vec::new();
    let mut errors = Vec::new();
    for entry in entries {
        match Cidr::from_str(entry) {
            Ok(cidr) => cidrs.push(cidr),
            Err(error) => errors.push(error),
        }
    }
    if errors.is_empty() {
        Ok(cidrs)
    } else {
        Err(errors)
    }
}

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
    let trusted: Vec<Cidr> = request
        .extensions()
        .get::<TrustedProxies>()
        .map_or_else(Vec::new, |tp| tp.0.clone());
    let client = if trusted.iter().any(|c| c.contains(peer)) {
        forwarded_client_ip(&request, &trusted).unwrap_or(peer)
    } else {
        peer
    };
    request.extensions_mut().insert(ClientIp(client));
    next.run(request).await
}

/// Trusted proxy CIDRs attached by the router from deployment config.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(pub Vec<Cidr>);

/// Ceiling on the bytes parsed out of one forwarded header. Legitimate
/// chains are short; an unbounded parse turns the header into an
/// amplification surface. Oversized headers are treated as absent.
const MAX_FORWARDED_BYTES: usize = 8 * 1024;

/// Chain resolution for a trusted peer: the right-to-left first entry that
/// is not itself in `trusted` (see module docs); if every entry is trusted,
/// the leftmost. Unparseable entries are skipped, oversized headers read as
/// absent, and `Forwarded` takes precedence over `X-Forwarded-For`.
/// Also used by the app-proxy guard, which runs outside this middleware and
/// resolves the caller itself from the same trust inputs.
pub(crate) fn forwarded_client_ip(request: &Request, trusted: &[Cidr]) -> Option<IpAddr> {
    if let Some(forwarded) = request
        .headers()
        .get("forwarded")
        .and_then(|v| v.to_str().ok())
        && forwarded.len() <= MAX_FORWARDED_BYTES
    {
        // One optional `for=` per comma-separated element, left to right.
        let chain: Vec<IpAddr> = forwarded
            .split(',')
            .filter_map(|element| {
                element.split(';').find_map(|param| {
                    parse_forwarded_for(param.trim().strip_prefix("for=")?.trim())
                })
            })
            .collect();
        if let Some(ip) = select_untrusted(&chain, trusted) {
            return Some(ip);
        }
    }
    let xff = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())?;
    if xff.len() > MAX_FORWARDED_BYTES {
        return None;
    }
    let chain: Vec<IpAddr> = xff
        .split(',')
        .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
        .collect();
    select_untrusted(&chain, trusted)
}

/// Right-to-left walk: in the append topology the rightmost untrusted entry
/// is the one our own proxy wrote; entries left of it are attacker-chosen.
/// A fully trusted chain (all hops are ours) resolves to its leftmost.
fn select_untrusted(chain: &[IpAddr], trusted: &[Cidr]) -> Option<IpAddr> {
    chain
        .iter()
        .rev()
        .find(|ip| !trusted.iter().any(|cidr| cidr.contains(**ip)))
        .copied()
        .or_else(|| chain.first().copied())
}

/// `Forwarded for=` values may be quoted, port-suffixed (`"ip:port"`,
/// `[v6]:port`), or obfuscated (`_`).
fn parse_forwarded_for(raw: &str) -> Option<IpAddr> {
    let raw = raw.trim_matches('"');
    if raw.starts_with('_') {
        return None;
    }
    let candidate = if let Some(inner) = raw.strip_prefix('[') {
        inner.split(']').next().unwrap_or_default()
    } else if let Some((ip, maybe_port)) = raw.rsplit_once(':')
        && maybe_port.parse::<u16>().is_ok()
    {
        ip
    } else {
        raw
    };
    candidate.parse::<IpAddr>().ok()
}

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
    use std::net::SocketAddr;
    use tower::ServiceExt;

    fn cidr(entry: &str) -> Cidr {
        Cidr::from_str(entry).unwrap_or_else(|error| panic!("{entry} must parse: {error}"))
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
    /// `ConnectInfo` peer and an optional `TrustedProxies` extension,
    /// mirroring how `router::base_router` stacks these layers, and return
    /// the resolved address as the handler saw it.
    async fn resolve(
        request: Request,
        peer: Option<IpAddr>,
        trusted: Option<TrustedProxies>,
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
        let trusted = TrustedProxies(vec![cidr("10.0.0.0/8")]);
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
        let trusted = TrustedProxies(vec![cidr("127.0.0.0/8")]);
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
    async fn middleware_defaults_to_unspecified_without_connect_info_or_trust_list() {
        // No `ConnectInfo` (a socket-less oneshot) resolves to 0.0.0.0, and a
        // missing `TrustedProxies` extension means trust-none: forwarded
        // headers are not consulted either way.
        let request = request_with_str(&[("x-forwarded-for", "203.0.113.7")]);
        assert_eq!(resolve(request, None, None).await, "0.0.0.0");

        // With a match-all trust list even the socket-less 0.0.0.0 default is
        // "trusted", so the forwarded header takes over: this pins both the
        // unspecified-peer default and the trusted-then-consult path.
        let request = request_with_str(&[("x-forwarded-for", "203.0.113.7")]);
        let all = TrustedProxies(vec![cidr("0.0.0.0/0")]);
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
