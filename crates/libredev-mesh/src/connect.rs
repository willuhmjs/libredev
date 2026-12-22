//! Production dial plumbing: a [`StreamConnector`] that reaches a remote
//! mesh node over the network plus the TCP accept side for destinations.
//!
//! Direct path ([`TcpStreamConnector`]): the coordinator's `Node.endpoints`
//! are the mesh TCP dial candidates (`host:port`) advertised by
//! `UpsertSelf`. This needs no elevated privileges and is what a workspace
//! agent binds.
//!
//! Tunnel path ([`WgTunnelConnector`]): when direct endpoints are absent or
//! disallowed, the connector establishes a `WireGuard` session with the
//! destination's node key over an injected [`PeerTransport`] (UDP via
//! [`crate::udp::UdpPeerTransport`], or a relay-routed transport such as the
//! relay crate's `RelayTransport`) and dials the destination's ULA
//! `mesh_addr` on the first advertised port. Reaching the mesh ULA with an
//! OS socket additionally requires the local tunnel to be routed, i.e. a
//! `tun` device (`tun-device` feature plus [`crate::device::real_tun`]);
//! creating one needs `CAP_NET_ADMIN`/root on Linux and admin on macOS, so
//! the connector guarantees the `WireGuard` session and reports a clear
//! error when the final TCP hop cannot be routed.
//!
//! Deliberately out of scope here (documented integrations, not silent
//! omissions): QUIC dialing (no workspace dependency exists) and
//! relay-routed streams end-to-end (the relay control transport lives in
//! `libredev-relay` and its byte-stream service is still unimplemented; the
//! [`PeerFactory`] seam exists precisely so that lane can inject it).

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use tokio::{net::TcpStream, sync::Mutex};
use uuid::Uuid;

use crate::{
    MeshAddr, MeshDevice, PeerTransport,
    dial::{ByteStream, DialError, StreamConnector, StreamListener},
    identity::{KeyPair, PublicKey},
    protocol as pb,
};

/// Default per-candidate TCP budget.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the tunnel path re-kicks the `WireGuard` handshake before
/// giving up on the TCP hop.
const TUNNEL_HANDSHAKE_ATTEMPTS: usize = 3;

/// Strip any `tcp://` scheme and surrounding whitespace.
fn normalize_endpoint(endpoint: &str) -> &str {
    endpoint
        .trim()
        .strip_prefix("tcp://")
        .unwrap_or(endpoint)
        .trim()
}

/// Parse a dialable literal endpoint (`ip:port`, `[ipv6]:port`).
fn parse_endpoint(endpoint: &str) -> Option<SocketAddr> {
    normalize_endpoint(endpoint).parse().ok()
}

/// Resolve advertised endpoints to concrete addresses; literals pass
/// through, hostnames go through the platform resolver.
pub(crate) async fn resolve_endpoints(endpoints: &[String]) -> Vec<SocketAddr> {
    let mut addresses = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        if let Some(address) = parse_endpoint(endpoint) {
            addresses.push(address);
            continue;
        }
        let candidate = normalize_endpoint(endpoint);
        let Some((host, port)) = candidate.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        match tokio::net::lookup_host((host, port)).await {
            Ok(resolved) => addresses.extend(resolved),
            Err(error) => {
                tracing::debug!(endpoint, %error, "mesh endpoint resolution failed");
            }
        }
    }
    addresses
}

/// Direct TCP [`StreamConnector`]: tries each advertised `Node.endpoints`
/// candidate in order under a per-candidate budget.
#[derive(Clone)]
pub struct TcpStreamConnector {
    timeout: Duration,
}

impl TcpStreamConnector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Override the per-candidate TCP budget.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn connect_first(
        &self,
        addresses: &[SocketAddr],
    ) -> Result<(TcpStream, SocketAddr), DialError> {
        let mut last = None;
        for address in addresses {
            match tokio::time::timeout(self.timeout, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => return Ok((stream, *address)),
                Ok(Err(error)) => last = Some((address.to_string(), error.to_string())),
                Err(_) => last = Some((address.to_string(), "connect timed out".to_owned())),
            }
        }
        Err(match last {
            Some((address, reason)) => {
                DialError::unavailable(format!("all mesh endpoints failed: {address}: {reason}"))
            }
            None => DialError::unavailable("node advertises no dialable mesh endpoints"),
        })
    }
}

impl Default for TcpStreamConnector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StreamConnector for TcpStreamConnector {
    async fn connect(&self, destination: Uuid, node: &pb::Node) -> Result<ByteStream, DialError> {
        if !node.allow_direct {
            return Err(DialError::unavailable(format!(
                "node {destination} disallows direct connections"
            )));
        }
        let addresses = resolve_endpoints(&node.endpoints).await;
        let (stream, address) = self.connect_first(&addresses).await?;
        tracing::debug!(%destination, %address, "mesh direct dial established");
        Ok(ByteStream::new(stream))
    }
}

/// TCP accept side of the dial substrate: yields each accepted connection as
/// one [`ByteStream`] for [`crate::dial::DialHost`].
pub struct TcpStreamListener {
    listener: tokio::net::TcpListener,
}

impl TcpStreamListener {
    /// Wrap a bound listener.
    #[must_use]
    pub fn new(listener: tokio::net::TcpListener) -> Self {
        Self { listener }
    }

    /// The bound local address.
    pub fn local_addr(&self) -> Result<SocketAddr, DialError> {
        self.listener
            .local_addr()
            .map_err(|error| DialError::from_io(&error))
    }
}

#[async_trait]
impl StreamListener for TcpStreamListener {
    async fn accept(&self) -> Result<ByteStream, DialError> {
        let (stream, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|error| DialError::from_io(&error))?;
        Ok(ByteStream::new(stream))
    }
}

/// Builds the `WireGuard` data-channel transport for one destination node.
/// Implementations decide the path: [`crate::udp::UdpPeerTransport`] for
/// direct UDP, or a relay-routed transport for peers reachable only via a
/// relay. The factory may inspect `node.endpoints` for hole-punch
/// candidates.
pub type PeerFactory =
    Arc<dyn Fn(&pb::Node) -> Result<Box<dyn PeerTransport>, DialError> + Send + Sync + 'static>;

/// One live tunnel plus the node key it was established against.
struct Tunnel {
    device: Arc<MeshDevice>,
    node_pub: Vec<u8>,
}

/// [`StreamConnector`] with a `WireGuard` fallback behind the direct path.
///
/// Direct: delegates to [`TcpStreamConnector`] when the node still advertises
/// usable endpoints. Tunnel: builds (and pumps) one [`MeshDevice`] per
/// destination keyed on the coordinator-authenticated node key, then dials
/// `mesh_addr` with the port from the first advertised endpoint.
pub struct WgTunnelConnector {
    local_keypair: KeyPair,
    direct: TcpStreamConnector,
    peer_factory: PeerFactory,
    tunnels: Mutex<HashMap<Uuid, Tunnel>>,
}

impl WgTunnelConnector {
    #[must_use]
    pub fn new(local_keypair: KeyPair, peer_factory: PeerFactory) -> Self {
        Self {
            local_keypair,
            direct: TcpStreamConnector::new(),
            peer_factory,
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    /// Override the per-hop TCP budget (direct candidates and tunnel hop).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.direct = self.direct.with_timeout(timeout);
        self
    }

    /// Ensure a running `WireGuard` session exists for `destination`,
    /// returning its device. A rotated node key replaces the cached tunnel.
    pub async fn ensure_tunnel(
        &self,
        destination: Uuid,
        node: &pb::Node,
    ) -> Result<Arc<MeshDevice>, DialError> {
        let peer_key = node_key(node)?;
        let mut tunnels = self.tunnels.lock().await;
        if tunnels
            .get(&destination)
            .is_some_and(|tunnel| tunnel.node_pub != peer_key.as_bytes())
        {
            tunnels.remove(&destination);
        }
        if let Some(tunnel) = tunnels.get(&destination) {
            return Ok(Arc::clone(&tunnel.device));
        }
        let transport = (self.peer_factory)(node)?;
        let device = MeshDevice::new(&self.local_keypair, peer_key, Arc::from(transport));
        let pumped = Arc::clone(&device);
        tokio::spawn(async move {
            if let Err(error) = pumped.pump().await {
                tracing::debug!(%destination, %error, "mesh tunnel pump ended");
            }
        });
        tunnels.insert(
            destination,
            Tunnel {
                device: Arc::clone(&device),
                node_pub: node.node_pub.clone(),
            },
        );
        Ok(device)
    }

    /// Drop any cached tunnel for `destination` (e.g. after a coordinator
    /// `LOST` or a key rotation).
    pub async fn forget(&self, destination: Uuid) {
        self.tunnels.lock().await.remove(&destination);
    }

    /// First advertised port, used for the TCP hop onto the tunnel address.
    fn tunnel_port(node: &pb::Node) -> Result<u16, DialError> {
        for endpoint in &node.endpoints {
            if let Some(address) = parse_endpoint(endpoint) {
                return Ok(address.port());
            }
            if let Some((_, port)) = normalize_endpoint(endpoint).rsplit_once(':')
                && let Ok(port) = port.parse::<u16>()
            {
                return Ok(port);
            }
        }
        Err(DialError::unavailable(
            "node advertises no endpoint carrying a port for the tunnel dial",
        ))
    }
}

#[async_trait]
impl StreamConnector for WgTunnelConnector {
    async fn connect(&self, destination: Uuid, node: &pb::Node) -> Result<ByteStream, DialError> {
        let direct_failure = if node.allow_direct && !node.endpoints.is_empty() {
            match self.direct.connect(destination, node).await {
                Ok(stream) => return Ok(stream),
                Err(error) => error,
            }
        } else {
            DialError::unavailable("no usable direct endpoints")
        };
        let device = self
            .ensure_tunnel(destination, node)
            .await
            .map_err(|error| {
                DialError::unavailable(format!("{direct_failure}; wg tunnel: {error}"))
            })?;
        let address: IpAddr = node
            .mesh_addr
            .parse::<MeshAddr>()
            .map_err(|_| DialError::protocol("node.mesh_addr is not a mesh ULA"))?
            .ipv6()
            .into();
        let port = Self::tunnel_port(node)?;
        let target = SocketAddr::new(address, port);
        let mut last_error = None;
        for _ in 0..TUNNEL_HANDSHAKE_ATTEMPTS {
            // A minimal IPv6 packet encapsulated by the tunnel doubles as
            // the handshake initiation (`boringtun` sends an
            // `initiation` before the packet goes out).
            let kick = ipv6_probe_packet(address);
            if let Err(error) = device.send_ip(&kick).await {
                return Err(DialError::unavailable(format!("wg tunnel send: {error}")));
            }
            match tokio::time::timeout(self.direct.timeout, TcpStream::connect(target)).await {
                Ok(Ok(stream)) => {
                    tracing::debug!(%destination, %target, "mesh tunnel dial established");
                    return Ok(ByteStream::new(stream));
                }
                Ok(Err(error)) => last_error = Some(error.to_string()),
                Err(_) => last_error = Some("connect timed out".to_owned()),
            }
        }
        Err(DialError::unavailable(format!(
            "wg tunnel to {destination} is established but tcp {target} failed: {}; \
             an OS socket reaching the mesh ULA requires a local tun route \
             (feature tun-device plus device::real_tun)",
            last_error.unwrap_or_default()
        )))
    }
}

/// The node's `WireGuard` key: the coordinator-authenticated node key.
fn node_key(node: &pb::Node) -> Result<PublicKey, DialError> {
    let bytes = <[u8; 32]>::try_from(node.node_pub.as_slice())
        .map_err(|_| DialError::protocol("node_pub must be exactly 32 bytes"))?;
    Ok(PublicKey(bytes))
}

/// A 40-byte IPv6 header with no payload destined for `destination`; used
/// only to trigger `WireGuard` handshake activity, never actually routed.
fn ipv6_probe_packet(destination: IpAddr) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60; // version 6, zero traffic class and flow label
    let IpAddr::V6(destination) = destination else {
        return packet;
    };
    packet[22..38].copy_from_slice(&destination.octets());
    packet
}
