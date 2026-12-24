//! Shared trusted-proxy policy and forwarding-header resolution.
//!
//! A [`ProxyTrust`] contains both the CIDRs that identify trusted TCP peers
//! and the ordered, normalized header names that may contribute a client IP.
//! The same value is installed by the router for [`super::real_ip`] and built
//! from the deployment configuration by the app-proxy guard, so both rate
//! limit paths make the same decision.
//!
//! An empty configured header list is a compatibility default, not an
//! allow-all: it selects `Forwarded` followed by `X-Forwarded-For`, matching
//! the pre-allowlist behavior. Once a non-empty list is configured, only those
//! headers are consulted, in the configured order. Invalid header names are
//! ignored; if every entry is invalid, no forwarding header is trusted.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use axum::http::{HeaderMap, HeaderName};

/// Ceiling on the bytes parsed out of one forwarding header value.
/// Oversized values are treated as absent.
pub(crate) const MAX_FORWARDED_BYTES: usize = 8 * 1024;

/// One trusted CIDR.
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

/// The complete proxy trust policy for a request.
#[derive(Debug, Clone)]
pub struct ProxyTrust {
    cidrs: Vec<Cidr>,
    headers: Vec<HeaderName>,
}

impl Default for ProxyTrust {
    fn default() -> Self {
        Self::compatibility(Vec::new())
    }
}

impl ProxyTrust {
    /// Build the legacy policy: both standard forwarding headers, with
    /// `Forwarded` taking precedence over `X-Forwarded-For`.
    #[must_use]
    pub fn compatibility(cidrs: Vec<Cidr>) -> Self {
        Self {
            cidrs,
            headers: vec![
                HeaderName::from_static("forwarded"),
                HeaderName::from_static("x-forwarded-for"),
            ],
        }
    }

    /// Build a policy from CIDRs and configured header names.
    ///
    /// Names are trimmed, normalized by [`HeaderName`], and de-duplicated
    /// without changing their first-seen order. An empty input selects the
    /// documented compatibility default; a non-empty input never does.
    #[must_use]
    pub fn new<I, S>(cidrs: Vec<Cidr>, header_names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let configured: Vec<String> = header_names
            .into_iter()
            .map(|name| name.as_ref().to_owned())
            .collect();
        if configured.is_empty() {
            return Self::compatibility(cidrs);
        }

        let mut headers = Vec::new();
        for raw in configured {
            let Ok(name) = HeaderName::from_bytes(raw.trim().as_bytes()) else {
                continue;
            };
            if !headers.contains(&name) {
                headers.push(name);
            }
        }
        Self { cidrs, headers }
    }

    /// Build the request policy from the deployment configuration.
    #[must_use]
    pub fn from_config(config: &libredev_config::Deployment) -> Self {
        let cidrs = config
            .trusted_proxies
            .iter()
            .map(|net| match net.addr() {
                IpAddr::V4(addr) => Cidr::V4 {
                    addr,
                    prefix: net.prefix_len(),
                },
                IpAddr::V6(addr) => Cidr::V6 {
                    addr,
                    prefix: net.prefix_len(),
                },
            })
            .collect();
        Self::new(cidrs, &config.proxy_trusted_headers)
    }

    /// Trusted proxy networks.
    #[must_use]
    pub fn cidrs(&self) -> &[Cidr] {
        &self.cidrs
    }

    /// Ordered, normalized forwarding header names.
    #[must_use]
    pub fn headers(&self) -> &[HeaderName] {
        &self.headers
    }

    /// Whether the direct TCP peer is a trusted proxy.
    #[must_use]
    pub fn is_trusted(&self, peer: IpAddr) -> bool {
        self.cidrs.iter().any(|cidr| cidr.contains(peer))
    }

    /// Resolve the client IP, using forwarding headers only for a trusted
    /// peer and only from this policy's allowlist.
    #[must_use]
    pub fn resolve(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        if !self.is_trusted(peer) {
            return peer;
        }
        self.forwarded_client_ip(headers).unwrap_or(peer)
    }

    /// Resolve from headers without applying the peer gate. The caller must
    /// have checked [`ProxyTrust::is_trusted`] (or use [`ProxyTrust::resolve`]).
    #[must_use]
    pub(crate) fn forwarded_client_ip(&self, headers: &HeaderMap) -> Option<IpAddr> {
        for name in &self.headers {
            for value in headers.get_all(name).iter() {
                let Ok(value) = value.to_str() else {
                    continue;
                };
                if value.len() > MAX_FORWARDED_BYTES {
                    continue;
                }

                let chain = match name.as_str() {
                    "forwarded" => parse_forwarded_chain(value),
                    "x-forwarded-for" => parse_xff_chain(value),
                    // Other allowlisted headers are single-value IP sources
                    // such as X-Real-IP. They do not implicitly opt into the
                    // comma-chain grammar of the two standard headers.
                    _ => value.trim().parse::<IpAddr>().ok().into_iter().collect(),
                };
                if let Some(ip) = select_untrusted(&chain, &self.cidrs) {
                    return Some(ip);
                }
            }
        }
        None
    }
}

/// Parse the optional `for=` parameter from each comma-separated Forwarded
/// element, retaining the existing quote, port, bracket, and obfuscation rules.
fn parse_forwarded_chain(value: &str) -> Vec<IpAddr> {
    value
        .split(',')
        .filter_map(|element| {
            element
                .split(';')
                .find_map(|param| parse_forwarded_for(param.trim().strip_prefix("for=")?.trim()))
        })
        .collect()
}

/// Parse an X-Forwarded-For chain. Unlike Forwarded `for=`, entries are bare
/// IP addresses and port suffixes are not stripped.
fn parse_xff_chain(value: &str) -> Vec<IpAddr> {
    value
        .split(',')
        .filter_map(|entry| entry.trim().parse::<IpAddr>().ok())
        .collect()
}

/// Right-to-left walk: the rightmost untrusted entry is the client. A fully
/// trusted chain resolves to its leftmost entry.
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
    use axum::http::HeaderValue;
    use std::str::FromStr;

    fn cidr(entry: &str) -> Cidr {
        Cidr::from_str(entry).unwrap_or_else(|error| panic!("{entry} must parse: {error}"))
    }

    fn ip(entry: &str) -> IpAddr {
        entry.parse().expect("test IP")
    }

    fn headers(entries: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in entries {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                value.parse().expect("header value"),
            );
        }
        map
    }

    #[test]
    fn header_names_are_normalized_ordered_and_deduplicated() {
        let trust = ProxyTrust::new(
            vec![],
            [" X-Real-IP ", "FORWARDED", "x-real-ip", "not a header"],
        );
        let names: Vec<&str> = trust.headers().iter().map(HeaderName::as_str).collect();
        assert_eq!(names, ["x-real-ip", "forwarded"]);

        let invalid_only = ProxyTrust::new(vec![], ["not a header"]);
        assert!(invalid_only.headers().is_empty());
    }

    #[test]
    fn empty_configuration_selects_the_compatibility_default() {
        let trust = ProxyTrust::new(vec![], Vec::<String>::new());
        let names: Vec<&str> = trust.headers().iter().map(HeaderName::as_str).collect();
        assert_eq!(names, ["forwarded", "x-forwarded-for"]);
    }

    #[test]
    fn only_allowlisted_headers_are_consulted() {
        let trust = ProxyTrust::new(vec![], ["X-Real-IP"]);
        let map = headers(&[
            ("forwarded", "for=198.51.100.9"),
            ("x-forwarded-for", "192.0.2.9"),
            ("x-real-ip", "203.0.113.7"),
        ]);
        assert_eq!(trust.forwarded_client_ip(&map), Some(ip("203.0.113.7")));

        let unlisted_only = headers(&[
            ("forwarded", "for=198.51.100.9"),
            ("x-forwarded-for", "192.0.2.9"),
        ]);
        assert_eq!(trust.forwarded_client_ip(&unlisted_only), None);
    }

    #[test]
    fn configured_order_controls_header_precedence() {
        let trust = ProxyTrust::new(vec![], ["X-Forwarded-For", "Forwarded"]);
        let map = headers(&[
            ("forwarded", "for=198.51.100.9"),
            ("x-forwarded-for", "203.0.113.7"),
        ]);
        assert_eq!(trust.forwarded_client_ip(&map), Some(ip("203.0.113.7")));
    }

    #[test]
    fn single_value_and_standard_chain_headers_are_supported() {
        let single = ProxyTrust::new(vec![], ["X-Real-IP"]);
        assert_eq!(
            single.forwarded_client_ip(&headers(&[("x-real-ip", "203.0.113.7")])),
            Some(ip("203.0.113.7"))
        );
        assert_eq!(
            single.forwarded_client_ip(&headers(&[("x-real-ip", "203.0.113.7, 198.51.100.9")])),
            None
        );

        let chained = ProxyTrust::compatibility(vec![]);
        assert_eq!(
            chained.forwarded_client_ip(&headers(&[(
                "x-forwarded-for",
                "203.0.113.7, 198.51.100.9"
            )])),
            Some(ip("198.51.100.9"))
        );
        assert_eq!(
            chained.forwarded_client_ip(&headers(&[("forwarded", "for=203.0.113.7")])),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn repeated_values_are_considered_in_order() {
        let trust = ProxyTrust::new(vec![], ["X-Real-IP"]);
        let mut map = HeaderMap::new();
        map.append(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("not-an-ip"),
        );
        map.append(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("203.0.113.7"),
        );
        assert_eq!(trust.forwarded_client_ip(&map), Some(ip("203.0.113.7")));
    }

    #[test]
    fn trusted_peers_use_headers_but_untrusted_peers_use_the_socket_address() {
        let trust = ProxyTrust::new(vec![cidr("10.0.0.0/8")], ["X-Real-IP"]);
        let map = headers(&[("x-real-ip", "203.0.113.7")]);
        assert_eq!(trust.resolve(&map, ip("10.1.2.3")), ip("203.0.113.7"));
        assert_eq!(trust.resolve(&map, ip("192.0.2.1")), ip("192.0.2.1"));
    }

    #[test]
    fn chain_selection_walks_right_to_left() {
        let trust = ProxyTrust::new(vec![cidr("192.0.2.0/24")], ["X-Forwarded-For"]);
        let map = headers(&[("x-forwarded-for", "203.0.113.7, 198.51.100.9, 192.0.2.5")]);
        assert_eq!(trust.forwarded_client_ip(&map), Some(ip("198.51.100.9")));

        let all_trusted = headers(&[("x-forwarded-for", "192.0.2.1, 192.0.2.9")]);
        assert_eq!(
            trust.forwarded_client_ip(&all_trusted),
            Some(ip("192.0.2.1"))
        );

        let forwarded = ProxyTrust::new(vec![cidr("192.0.2.0/24")], ["Forwarded"]);
        let forwarded_chain = headers(&[(
            "forwarded",
            "for=203.0.113.7, for=198.51.100.9, for=192.0.2.5",
        )]);
        assert_eq!(
            forwarded.forwarded_client_ip(&forwarded_chain),
            Some(ip("198.51.100.9"))
        );
    }

    #[test]
    fn oversized_values_are_ignored_without_crossing_the_byte_bound() {
        let trust = ProxyTrust::new(vec![], ["X-Real-IP", "X-Forwarded-For"]);
        let oversized = "203.0.113.7".repeat(MAX_FORWARDED_BYTES);
        let map = headers(&[
            ("x-real-ip", &oversized),
            ("x-forwarded-for", "198.51.100.9"),
        ]);
        assert_eq!(trust.forwarded_client_ip(&map), Some(ip("198.51.100.9")));

        let address = "203.0.113.7";
        let at_bound = format!(
            "{address}{}",
            " ".repeat(MAX_FORWARDED_BYTES - address.len())
        );
        let map = headers(&[("x-real-ip", at_bound.as_str())]);
        assert_eq!(trust.forwarded_client_ip(&map), Some(ip("203.0.113.7")));

        let over_bound = format!("{at_bound} ");
        let map = headers(&[("x-real-ip", over_bound.as_str())]);
        assert_eq!(trust.forwarded_client_ip(&map), None);
    }

    #[test]
    fn cidr_matching_retains_ipv4_mapped_ipv6_behavior() {
        assert!(cidr("10.0.0.0/8").contains(ip("10.1.2.3")));
        assert!(!cidr("10.0.0.0/8").contains(ip("11.0.0.1")));
        assert!(cidr("::ffff:0:0/96").contains(ip("203.0.113.7")));
        assert!(cidr("127.0.0.0/8").contains(ip("::ffff:127.0.0.1")));
    }
}
