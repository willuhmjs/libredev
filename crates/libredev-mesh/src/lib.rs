//! Mesh node identity, ULA addressing, coordination, and `WireGuard` transport.
//!
//! Implements spec 08: persisted dual-key identity, the mesh ULA scheme,
//! `libredev.mesh.v1` coordination, resume tokens, LOST versus DISCONNECTED,
//! bounded direct and relay transports, routing, netcheck, relay tokens, and
//! the dial client/server surface for mesh byte streams. Production reach is
//! in [`connect`] (TCP and `WireGuard`-backed dialing, TCP accept side),
//! [`udp`] (direct UDP data channel), and `ws` (coordination WebSocket
//! client and embedded bridge, feature `ws`).

#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]

pub mod connect;
pub mod coordinator;
pub mod device;
pub mod dial;
pub mod error;
pub mod framing;
pub mod identity;
pub mod netcheck;
pub mod resume;
pub mod route;
pub mod store;
pub mod token;
pub mod transport;
pub mod udp;
pub mod ula;
#[cfg(feature = "ws")]
pub mod ws;

/// Generated `libredev.mesh.v1` protocol types.
pub mod protocol {
    pub use libredev_proto::mesh::v1::*;
}

/// Compatibility path matching the protobuf package name.
pub mod proto {
    pub mod libredev {
        pub mod mesh {
            pub mod v1 {
                pub use libredev_proto::mesh::v1::*;
            }
        }
    }
}

pub use connect::{
    DEFAULT_CONNECT_TIMEOUT, PeerFactory, TcpStreamConnector, TcpStreamListener, WgTunnelConnector,
};
pub use coordinator::{ConnectionHandle, ConnectionId, Coordinator};
pub use device::MeshDevice;
pub use dial::{
    AllowAllDials, ByteStream, DEFAULT_DIAL_REQUEST_TIMEOUT, DEFAULT_DIAL_TIMEOUT, DenyAllDials,
    DialAuthorizer, DialError, DialErrorKind, DialGateway, DialHandler, DialHost, DialRejectCode,
    DialRequest, Dialer, InProcessListener, InProcessMesh, IncomingDial, MeshStream,
    AGENT_LOCAL_API_SERVICE, StreamConnector, StreamListener, TERMINAL_SERVICE,
};
pub use error::{Error, Result};
pub use identity::{KeyPair, Node, NodeIdentity, PublicKey};
pub use protocol::Node as ProtocolNode;
pub use protocol::Node as WireNode;
pub use route::{RouteAction, RouteState, RoutingMachine};
pub use store::{InMemoryStore, PeerRecord, PeerStore};
pub use token::{RelayTokenClaims, RelayTokenTrust};
pub use transport::{
    CONTROL_BUFFER_LIMIT, DATA_BUFFER_LIMIT, DuplexEndpoint, PeerTransport, TransportKind,
    duplex_pair,
};
pub use udp::UdpPeerTransport;
pub use ula::{
    MeshAddr, NODE_PREFIX_LEN, ULA_OCTETS, ULA_PREFIX_LEN, ula_from_uuid, ula64_from_uuid,
};
