//! Shared outbound-network policy (spec 18 item 6).
//!
//! The audit export dial and the OIDC provider dials must never be steered
//! at link-local or otherwise dangerous addresses (cloud metadata, loopback
//! when the operator has not opted in). [`ip_allowed`] is the single address
//! policy; [`assert_public_url`] resolves a URL and applies it before any
//! connection is made.
//!
//! A pre-flight check alone is not enough: HTTP clients resolve again when
//! they connect, and a hostile zone can answer safely at check time and
//! rebind to a blocked address at connect time (DNS-rebinding TOCTOU).
//! Dials that must stay checked use [`validated_dial`] to resolve once
//! through the same policy and then pin the HTTP client's DNS override to
//! exactly those validated addresses, so the connect path can never observe
//! a different answer.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use async_trait::async_trait;
use url::Url;

/// Whether `ip` may be dialed. Always-blocked ranges (unspecified, multicast,
/// broadcast, link-local, documentation, and other reserved blocks) fail in
/// both modes; loopback, RFC1918, and equivalent private ranges require
/// `allow_private_networks`.
pub(crate) fn ip_allowed(ip: IpAddr, allow_private_networks: bool) -> bool {
    match ip {
        IpAddr::V4(address) => ipv4_allowed(address, allow_private_networks),
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return ipv4_allowed(mapped, allow_private_networks);
            }
            if address.is_unspecified()
                || address.is_multicast()
                || (address.segments()[0] & 0xffc0) == 0xfe80
                || address.segments()[0] == 0x2001 && address.segments()[1] == 0x0db8
            {
                return false;
            }
            if address.is_loopback() || (address.segments()[0] & 0xfe00) == 0xfc00 {
                return allow_private_networks;
            }
            true
        }
    }
}

fn ipv4_allowed(address: Ipv4Addr, allow_private_networks: bool) -> bool {
    let octets = address.octets();
    if address.is_unspecified()
        || address.is_multicast()
        || address.is_broadcast()
        || octets[0] == 0
        || octets[0] >= 224
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return false;
    }
    let private = address.is_private()
        || address.is_loopback()
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19));
    if private {
        return allow_private_networks;
    }
    true
}

/// Resolve `url`'s host and reject it when any resolved address is blocked.
/// DNS answers are checked in full so a hostile zone cannot mix one public
/// and one blocked address and win on dial order.
///
/// Callers whose HTTP client resolves again at connect time are exposed to
/// DNS rebinding between this check and the dial; use [`validated_dial`] and
/// pin the client to the returned addresses instead.
///
/// # Errors
///
/// Returns a human-readable reason when the host is missing, unresolvable,
/// or resolves to a blocked address.
pub(crate) async fn assert_public_url(
    url: &Url,
    allow_private_networks: bool,
) -> Result<(), String> {
    validated_dial(url, allow_private_networks)
        .await
        .map(|_| ())
}

/// A destination whose addresses have all passed [`ip_allowed`], with the
/// validated set to pin the connection to. Handing [`ValidatedDial`] to the
/// HTTP client (as a DNS override for [`ValidatedDial::host`]) makes the
/// policy check and the dialed address one atomic decision: the connect path
/// reuses the validated addresses and never re-resolves the host.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedDial {
    /// Lower-case host to pin, or `None` when the URL host is an IP literal.
    /// Literal-IP URLs dial the literal directly and never consult DNS, so
    /// they need no override (passthrough is unaffected by pinning).
    host: Option<String>,
    /// The validated addresses; the only ones the connection may use. Ports
    /// mirror the URL so the pin is faithful even in clients that would honor
    /// an override port.
    addresses: Vec<SocketAddr>,
}

impl ValidatedDial {
    /// Host name to install as a DNS override, or `None` for a literal-IP URL.
    pub(crate) fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// The validated addresses to pin the connection to.
    pub(crate) fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
}

/// Resolve `url`'s host once, apply [`ip_allowed`] to the full answer, and
/// return the validated addresses for pinning (see [`ValidatedDial`]). The
/// URL is rejected when any address is blocked, matching
/// [`assert_public_url`]'s error surface.
///
/// # Errors
///
/// Returns a human-readable reason when the host is missing, unresolvable,
/// or resolves to a blocked address.
pub(crate) async fn validated_dial(
    url: &Url,
    allow_private_networks: bool,
) -> Result<ValidatedDial, String> {
    validated_dial_with(url, allow_private_networks, &SystemResolver).await
}

/// DNS seam for [`validated_dial_with`]; production always uses the system
/// resolver, tests script their answers (no network in tests).
#[async_trait]
trait ResolveAddresses: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String>;
}

struct SystemResolver;

#[async_trait]
impl ResolveAddresses for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
        tokio::net::lookup_host((host, port))
            .await
            .map(|sockets| sockets.map(|socket| socket.ip()).collect())
            .map_err(|error| format!("DNS resolution failed for {host}: {error}"))
    }
}

async fn validated_dial_with(
    url: &Url,
    allow_private_networks: bool,
    resolver: &dyn ResolveAddresses,
) -> Result<ValidatedDial, String> {
    let port = url.port_or_known_default().unwrap_or(443);
    match url.host() {
        Some(url::Host::Domain(host)) => {
            // One resolution only: whatever the zone answers later cannot
            // enter the pin because nothing resolves a second time.
            let addresses = resolver.resolve(host, port).await?;
            if addresses.is_empty() {
                return Err(format!("DNS returned no addresses for {url}"));
            }
            reject_blocked(&addresses, allow_private_networks)?;
            Ok(ValidatedDial {
                host: Some(host.to_ascii_lowercase()),
                addresses: addresses
                    .into_iter()
                    .map(|address| SocketAddr::new(address, port))
                    .collect(),
            })
        }
        Some(url::Host::Ipv4(address)) => {
            literal_dial(IpAddr::from(address), port, allow_private_networks)
        }
        Some(url::Host::Ipv6(address)) => {
            literal_dial(IpAddr::from(address), port, allow_private_networks)
        }
        None => Err(format!("{url} has no host")),
    }
}

fn literal_dial(
    address: IpAddr,
    port: u16,
    allow_private_networks: bool,
) -> Result<ValidatedDial, String> {
    reject_blocked(&[address], allow_private_networks)?;
    Ok(ValidatedDial {
        host: None,
        addresses: vec![SocketAddr::new(address, port)],
    })
}

fn reject_blocked(addresses: &[IpAddr], allow_private_networks: bool) -> Result<(), String> {
    if let Some(address) = addresses
        .iter()
        .find(|address| !ip_allowed(**address, allow_private_networks))
    {
        return Err(format!("resolved address {address} is blocked"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use url::Url;

    use super::{ResolveAddresses, assert_public_url, ip_allowed, validated_dial_with};

    fn v4(text: &str) -> IpAddr {
        IpAddr::V4(text.parse::<Ipv4Addr>().expect("ipv4 literal"))
    }

    fn v6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse::<Ipv6Addr>().expect("ipv6 literal"))
    }

    /// Scripted stand-in for DNS: hands back the canned answers in order and
    /// counts lookups, so a test can model a zone that answers safely first
    /// and rebinds to a blocked address on a later query.
    struct ScriptedResolver {
        answers: Mutex<VecDeque<Result<Vec<IpAddr>, String>>>,
        calls: AtomicUsize,
    }

    impl ScriptedResolver {
        fn scripted(answers: Vec<Result<Vec<IpAddr>, String>>) -> Self {
            Self {
                answers: Mutex::new(answers.into()),
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl ResolveAddresses for ScriptedResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<IpAddr>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self.answers.lock().expect("resolver lock").pop_front();
            answer.unwrap_or_else(|| Err("script exhausted".to_owned()))
        }
    }

    #[test]
    fn kill_paths_block_in_both_modes() {
        for ip in [
            v4("0.0.0.0"),
            v4("127.0.0.1"),
            v4("10.0.0.5"),
            v4("169.254.169.254"),
            v4("192.168.1.1"),
            v4("224.0.0.1"),
            v4("255.255.255.255"),
        ] {
            assert!(!ip_allowed(ip, false), "{ip} must block by default");
        }
        for ip in [v4("0.0.0.0"), v4("169.254.169.254"), v4("224.0.0.1")] {
            assert!(!ip_allowed(ip, true), "{ip} must block even opted-in");
        }
    }

    #[test]
    fn private_ranges_need_the_opt_in() {
        for ip in [v4("127.0.0.1"), v4("10.1.2.3"), v4("192.168.0.7")] {
            assert!(ip_allowed(ip, true), "{ip} must pass opted-in");
        }
        assert!(ip_allowed(v4("8.8.8.8"), false));
    }

    #[tokio::test]
    async fn pin_locks_in_the_first_validated_answers() {
        // Safe answers (one v4, one v6) first; the zone "rebinds" to the
        // cloud metadata address on any later query.
        let resolver = ScriptedResolver::scripted(vec![
            Ok(vec![v4("93.184.216.34"), v6("2606:4700:4700::1111")]),
            Ok(vec![v4("169.254.169.254")]),
        ]);
        let url = Url::parse("https://idp.example.com/").expect("url");

        let dial = validated_dial_with(&url, false, &resolver)
            .await
            .expect("safe answer must pass");
        assert_eq!(resolver.calls(), 1, "validation resolves exactly once");
        assert_eq!(dial.host(), Some("idp.example.com"));
        assert_eq!(
            dial.addresses(),
            [
                SocketAddr::from(([93, 184, 216, 34], 443)),
                SocketAddr::new(v6("2606:4700:4700::1111"), 443),
            ]
        );

        // The rebinding answer is refused by a fresh check, while the
        // already-validated dial stays pinned to the safe addresses: a client
        // dialed through it can never reach the rebound blocked address.
        let rebound = validated_dial_with(&url, false, &resolver)
            .await
            .expect_err("rebind to link-local must be refused");
        assert_eq!(rebound, "resolved address 169.254.169.254 is blocked");
        assert_eq!(resolver.calls(), 2);
        assert!(
            dial.addresses()
                .iter()
                .all(|address| ip_allowed(address.ip(), false)),
            "the pin must be unchanged by the later answer"
        );
    }

    #[tokio::test]
    async fn any_blocked_answer_rejects_the_whole_host() {
        let url = Url::parse("https://idp.example.com").expect("url");
        let resolver =
            ScriptedResolver::scripted(vec![Ok(vec![v4("93.184.216.34"), v4("127.0.0.1")])]);
        let error = validated_dial_with(&url, false, &resolver)
            .await
            .expect_err("a mixed answer must reject");
        assert_eq!(error, "resolved address 127.0.0.1 is blocked");

        // The private opt-in never reopens the always-blocked ranges.
        let resolver =
            ScriptedResolver::scripted(vec![Ok(vec![v4("10.0.0.9"), v4("169.254.169.254")])]);
        let error = validated_dial_with(&url, true, &resolver)
            .await
            .expect_err("metadata address must reject even opted-in");
        assert_eq!(error, "resolved address 169.254.169.254 is blocked");
    }

    #[tokio::test]
    async fn literal_ip_hosts_need_no_pin_and_no_dns() {
        let resolver = ScriptedResolver::scripted(vec![]);

        let url = Url::parse("http://93.184.216.34:8080/realms/master").expect("url");
        let dial = validated_dial_with(&url, false, &resolver)
            .await
            .expect("public literal");
        assert_eq!(resolver.calls(), 0, "literals must not touch DNS");
        assert_eq!(dial.host(), None, "a literal needs no override");
        assert_eq!(
            dial.addresses(),
            [SocketAddr::from(([93, 184, 216, 34], 8080))]
        );

        let url = Url::parse("https://[2606:4700:4700::1111]/").expect("url");
        let dial = validated_dial_with(&url, false, &resolver)
            .await
            .expect("public ipv6 literal");
        assert_eq!(resolver.calls(), 0);
        assert_eq!(
            dial.addresses(),
            [SocketAddr::new(v6("2606:4700:4700::1111"), 443)]
        );

        // Policy still applies to literals, with the existing error surface.
        let blocked = Url::parse("http://169.254.169.254/latest/meta-data/").expect("url");
        let error = validated_dial_with(&blocked, true, &resolver)
            .await
            .expect_err("metadata literal must refuse even opted-in");
        assert_eq!(error, "resolved address 169.254.169.254 is blocked");
        assert_eq!(resolver.calls(), 0);
    }

    #[tokio::test]
    async fn pins_follow_the_url_port() {
        let resolver = ScriptedResolver::scripted(vec![Ok(vec![v4("93.184.216.34")])]);
        let url = Url::parse("https://idp.example.com:8443/realm").expect("url");
        let dial = validated_dial_with(&url, false, &resolver)
            .await
            .expect("safe answer must pass");
        assert_eq!(
            dial.addresses(),
            [SocketAddr::from(([93, 184, 216, 34], 8443))]
        );
    }

    #[tokio::test]
    async fn resolution_failures_keep_their_existing_shape() {
        let url = Url::parse("https://idp.example.com/").expect("url");

        let resolver = ScriptedResolver::scripted(vec![Err(
            "DNS resolution failed for idp.example.com: boom".to_owned(),
        )]);
        let error = validated_dial_with(&url, false, &resolver)
            .await
            .expect_err("resolution failure propagates unchanged");
        assert_eq!(error, "DNS resolution failed for idp.example.com: boom");

        let resolver = ScriptedResolver::scripted(vec![Ok(vec![])]);
        let error = validated_dial_with(&url, false, &resolver)
            .await
            .expect_err("empty answer must reject");
        assert_eq!(error, format!("DNS returned no addresses for {url}"));
    }

    #[tokio::test]
    async fn assert_public_url_still_guards_literal_hosts() {
        // Literal hosts exercise the shared policy path without touching DNS.
        let allowed = Url::parse("https://8.8.8.8/").expect("url");
        assert_public_url(&allowed, false)
            .await
            .expect("public literal passes");
        let blocked = Url::parse("https://169.254.169.254/").expect("url");
        let error = assert_public_url(&blocked, true)
            .await
            .expect_err("metadata literal refuses even opted-in");
        assert_eq!(error, "resolved address 169.254.169.254 is blocked");
    }
}
