//! Direct UDP `PeerTransport` (spec 08): one `WireGuard` packet per datagram.
//!
//! This is the production direct path between two mesh nodes once each side
//! knows the other's observed `host:port`. No framing is applied: a
//! [`boringtun`](boringtun::noise::Tunn) packet already fits a single MTU,
//! matching the relay transport's one-frame-per-packet rule. Binding and
//! connecting a UDP socket needs no elevated privileges; only the `tun`
//! routing above this path does (see [`crate::device::real_tun`]).

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::{Error, Result};
use crate::transport::{PeerTransport, TransportKind};

/// UDP `WireGuard` data-channel transport.
///
/// In peer mode (`peer` set at construction) the socket is `connect`ed, so
/// only datagrams from the expected address are delivered: spoofed packets
/// never reach the tunnel. In listen mode (no peer) the first datagram
/// observed latches the peer, which is what hole punching needs when neither
/// side knows the other's port yet.
///
/// Cloning shares the same socket (the test factory hands a clone to each
/// device without opening a second port).
#[derive(Clone)]
pub struct UdpPeerTransport {
    socket: Arc<tokio::net::UdpSocket>,
}

impl UdpPeerTransport {
    /// Bind `local` and latch the session to `peer` immediately.
    pub async fn dial(local: SocketAddr, peer: SocketAddr) -> Result<Self> {
        let transport = Self::bind(local).await?;
        transport
            .socket
            .connect(peer)
            .await
            .map_err(|error| Error::Transport(format!("udp connect to {peer}: {error}")))?;
        Ok(transport)
    }

    /// Bind `local` without selecting a peer; the first inbound datagram
    /// latches the session.
    pub async fn listen(local: SocketAddr) -> Result<Self> {
        Self::bind(local).await
    }

    async fn bind(local: SocketAddr) -> Result<Self> {
        let socket = tokio::net::UdpSocket::bind(local)
            .await
            .map_err(|error| Error::Transport(format!("udp bind {local}: {error}")))?;
        Ok(Self {
            socket: Arc::new(socket),
        })
    }

    /// Adopt a synchronously bound socket, connecting it to `peer` when
    /// known. Lets synchronous code (such as a
    /// [`crate::connect::PeerFactory`]) construct transports.
    pub fn from_std(socket: std::net::UdpSocket, peer: Option<SocketAddr>) -> Result<Self> {
        socket
            .set_nonblocking(true)
            .map_err(|error| Error::Transport(format!("udp nonblocking: {error}")))?;
        if let Some(peer) = peer {
            socket
                .connect(peer)
                .map_err(|error| Error::Transport(format!("udp connect to {peer}: {error}")))?;
        }
        let socket = tokio::net::UdpSocket::from_std(socket)
            .map_err(|error| Error::Transport(format!("udp adopt: {error}")))?;
        Ok(Self {
            socket: Arc::new(socket),
        })
    }

    /// Synchronously bind a socket at `local` and adopt it, optionally
    /// connected to `peer`.
    pub fn bind_std(local: SocketAddr, peer: Option<SocketAddr>) -> Result<Self> {
        let socket = std::net::UdpSocket::bind(local)
            .map_err(|error| Error::Transport(format!("udp bind {local}: {error}")))?;
        Self::from_std(socket, peer)
    }

    /// The bound local address, needed to advertise a WG endpoint.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Latch an unconnected transport to `peer` (post hole-punch).
    pub async fn set_peer(&self, peer: SocketAddr) -> Result<()> {
        self.socket
            .connect(peer)
            .await
            .map_err(|error| Error::Transport(format!("udp connect to {peer}: {error}")))
    }
}

#[async_trait]
impl PeerTransport for UdpPeerTransport {
    async fn send(&self, frame: &[u8]) -> Result<()> {
        self.socket
            .send(frame)
            .await
            .map_err(|error| Error::Transport(format!("udp send: {error}")))?;
        Ok(())
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        // A `WireGuard` packet never exceeds the tunnel MTU; 2048 leaves
        // generous headroom and bounds a hostile peer's allocation.
        let mut buffer = vec![0u8; 2048];
        let read = self
            .socket
            .recv(&mut buffer)
            .await
            .map_err(|error| Error::Transport(format!("udp recv: {error}")))?;
        buffer.truncate(read);
        Ok(buffer)
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Direct
    }
}
