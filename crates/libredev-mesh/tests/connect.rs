//! Production dial plumbing on loopback: TCP direct dials reaching a
//! `DialHost`, and the `WireGuard` tunnel path paired over UDP. No root and
//! no host `tun` device.

use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use libredev_mesh::coordinator::{AllowAllPolicy, ConnectionHandle, Coordinator, FrameOutcome};
use libredev_mesh::dial::{
    AllowAllDials, DialError, DialErrorKind, DialGateway, DialHandler, DialHost, Dialer,
    IncomingDial, TERMINAL_SERVICE,
};
use libredev_mesh::protocol as pb;
use libredev_mesh::{
    MeshAddr, Node, StreamConnector, TcpStreamConnector, TcpStreamListener, UdpPeerTransport,
    WgTunnelConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(10);

fn request(msg: pb::coord_request::Msg) -> pb::CoordRequest {
    pb::CoordRequest { msg: Some(msg) }
}

async fn recv(handle: &ConnectionHandle) -> pb::CoordResponse {
    tokio::time::timeout(WAIT, handle.recv())
        .await
        .expect("timed out waiting for coordination response")
        .expect("coordination connection")
}

/// Join a fresh mesh node; drain its Init and resume-token frames.
async fn joined(coordinator: &Coordinator, destination: bool) -> (Node, ConnectionHandle) {
    let node = Node::generate().expect("generate identity");
    let handle = coordinator
        .try_connect_for(node.node_id())
        .expect("connect coordinate");
    let outcome = handle
        .hello(&node, None, 0, destination)
        .await
        .expect("hello");
    assert!(matches!(outcome, FrameOutcome::Accepted));
    for _ in 0..2 {
        let _ = recv(&handle).await;
    }
    (node, handle)
}

/// Destination behaviour per spec 08: acknowledge subscribed sources.
fn spawn_ack_agent(handle: ConnectionHandle) {
    tokio::spawn(async move {
        loop {
            let Ok(response) = handle.recv().await else {
                return;
            };
            if let Some(pb::coord_response::Msg::PeerUpdate(update)) = response.msg
                && update.kind == pb::peer_update::Kind::Upsert as i32
                && update.reason == "tunnel"
                && let Ok(source) = Uuid::parse_str(&update.node_id)
            {
                let _ = handle
                    .send_request(&request(pb::coord_request::Msg::ReadyForHandshake(
                        source.as_bytes().to_vec(),
                    )))
                    .await;
            }
        }
    });
}

struct EchoHost;

#[async_trait]
impl DialHandler for EchoHost {
    fn handles(&self, service: &str) -> bool {
        service == TERMINAL_SERVICE
    }

    async fn handle(&self, dial: IncomingDial) -> Result<(), DialError> {
        let IncomingDial { mut stream, .. } = dial;
        let mut buf = [0u8; 64];
        let read = stream
            .read(&mut buf)
            .await
            .map_err(|error| DialError::from_io(&error))?;
        stream
            .write_all(&buf[..read])
            .await
            .map_err(|error| DialError::from_io(&error))?;
        Ok(())
    }
}

fn node_record(node: &Node, endpoints: Vec<String>, allow_direct: bool) -> pb::Node {
    pb::Node {
        node_seq: 0,
        node_pub: node.public_key().as_bytes().to_vec(),
        mesh_addr: String::new(),
        endpoints,
        preferred_relay: 0,
        relay_latency_ms: HashMap::new(),
        allow_direct,
        as_of: None,
    }
}

/// Agent joins as a destination, advertises its TCP mesh listener, and the
/// gateway dials the registered terminal service end to end.
#[tokio::test]
async fn tcp_connector_reaches_dial_host_through_coordinator() {
    let coordinator = Coordinator::with_policy(libredev_mesh::InMemoryStore::new(), AllowAllPolicy);
    let (agent_node, agent_handle) = joined(&coordinator, true).await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    let host = Arc::new(
        DialHost::new(agent_node.node_id(), Arc::new(EchoHost) as Arc<_>)
            .with_authorizer(Arc::new(AllowAllDials)),
    );
    tokio::spawn(DialHost::spawn(
        Arc::clone(&host),
        Arc::new(TcpStreamListener::new(listener)),
    ));

    let outcome = agent_handle
        .send_request(&request(pb::coord_request::Msg::UpsertSelf(node_record(
            &agent_node,
            vec![address.to_string()],
            true,
        ))))
        .await
        .expect("upsert self");
    assert!(matches!(outcome, FrameOutcome::Accepted));
    spawn_ack_agent(agent_handle);

    let (gateway_node, gateway_handle) = joined(&coordinator, false).await;
    let gateway = DialGateway::new(coordinator.clone(), gateway_handle).expect("gateway");
    let gateway_task = gateway.clone();
    tokio::spawn(async move { gateway_task.run().await });
    let dialer = Dialer::new(gateway, Arc::new(TcpStreamConnector::new()))
        .with_timeout(Duration::from_secs(5));
    assert_eq!(dialer.local_node_id(), gateway_node.node_id());

    let mut stream = dialer
        .dial_terminal(agent_node.node_id())
        .await
        .expect("terminal dial succeeds");
    stream
        .write_all(b"mesh-over-tcp")
        .await
        .expect("write request");
    let mut echo = [0u8; 13];
    tokio::time::timeout(WAIT, stream.read(&mut echo))
        .await
        .expect("echo in time")
        .expect("read echo");
    assert_eq!(&echo, b"mesh-over-tcp");
    stream.abort();
}

#[tokio::test]
async fn tcp_connector_is_honest_about_unreachable_peers() {
    let connector = TcpStreamConnector::new().with_timeout(Duration::from_millis(250));
    let node = Node::generate().expect("identity");

    // Dead endpoint: unavailable, with the connect failure recorded.
    let error = connector
        .connect(
            node.node_id(),
            &node_record(&node, vec!["127.0.0.1:1".into()], true),
        )
        .await
        .expect_err("port 1 is not listening");
    assert_eq!(error.kind(), DialErrorKind::Unavailable);

    // Direct disallowed: no attempt at all.
    let error = connector
        .connect(
            node.node_id(),
            &node_record(&node, vec!["127.0.0.1:1".into()], false),
        )
        .await
        .expect_err("disallowed");
    assert_eq!(error.kind(), DialErrorKind::Unavailable);
    assert!(error.to_string().contains("disallows direct"));
}

/// The `WireGuard` fallback completes a real handshake over loopback UDP
/// when an injected peer transport is supplied, proving the boringtun
/// wiring of `WgTunnelConnector` without a tun device.
#[tokio::test]
async fn wg_tunnel_connector_pairs_over_udp_loopback() {
    let node_a = Node::generate().expect("identity a");
    let node_b = Node::generate().expect("identity b");

    // Pre-bind one UDP pair; each side's factory hands out the clone of its
    // own socket connected to the other side's advertised port.
    let socket_a = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a");
    let socket_b = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind b");
    let addr_a = socket_a.local_addr().expect("a address");
    let addr_b = socket_b.local_addr().expect("b address");
    let transport_a = UdpPeerTransport::from_std(socket_a, Some(addr_b)).expect("transport a");
    let transport_b = UdpPeerTransport::from_std(socket_b, Some(addr_a)).expect("transport b");

    let factory_a: libredev_mesh::PeerFactory = Arc::new(move |_node| {
        Ok(Box::new(transport_a.clone()) as Box<dyn libredev_mesh::PeerTransport>)
    });
    let factory_b: libredev_mesh::PeerFactory = Arc::new(move |_node| {
        Ok(Box::new(transport_b.clone()) as Box<dyn libredev_mesh::PeerTransport>)
    });
    let connector_a = WgTunnelConnector::new(node_a.keypair(), factory_a);
    let connector_b = WgTunnelConnector::new(node_b.keypair(), factory_b);

    let record_b = node_record(&node_b, vec![addr_b.to_string()], false);
    let record_a = node_record(&node_a, vec![addr_a.to_string()], false);
    let device_a = connector_a
        .ensure_tunnel(node_b.node_id(), &record_b)
        .await
        .expect("tunnel a");
    let device_b = connector_b
        .ensure_tunnel(node_a.node_id(), &record_a)
        .await
        .expect("tunnel b");

    // A minimal IPv6 probe triggers the handshake; it must arrive decrypted.
    let mut probe = vec![0u8; 40];
    probe[0] = 0x60;
    let ula_b: std::net::Ipv6Addr = MeshAddr::from_uuid(node_b.node_id()).ipv6();
    let ula_a: std::net::Ipv6Addr = MeshAddr::from_uuid(node_a.node_id()).ipv6();
    probe[22..38].copy_from_slice(&ula_b.octets());
    device_a.send_ip(&probe).await.expect("a sends probe");
    let got = tokio::time::timeout(WAIT, device_b.recv_ip())
        .await
        .expect("handshake and probe over udp loopback")
        .expect("b decrypts probe");
    assert_eq!(got, probe, "tunnel must deliver the packet unchanged");

    // The reverse direction completes the session.
    probe[22..38].copy_from_slice(&ula_a.octets());
    device_b.send_ip(&probe).await.expect("b sends probe");
    let got = tokio::time::timeout(WAIT, device_a.recv_ip())
        .await
        .expect("reply path in time")
        .expect("a decrypts probe");
    assert_eq!(got, probe);

    connector_a.forget(node_b.node_id()).await;
}

#[tokio::test]
async fn wg_tunnel_connector_reports_missing_direct_and_dead_tunnel() {
    let node = Node::generate().expect("identity");
    let transport =
        UdpPeerTransport::bind_std("127.0.0.1:0".parse().expect("wildcard"), None).expect("bind");
    let factory: libredev_mesh::PeerFactory = Arc::new(move |_node| {
        Ok(Box::new(transport.clone()) as Box<dyn libredev_mesh::PeerTransport>)
    });
    let connector =
        WgTunnelConnector::new(node.keypair(), factory).with_timeout(Duration::from_millis(150));

    // Destination with no direct endpoints and a ULA nobody routes: the
    // error must name the missing tun route, never claim success.
    let target = Node::generate().expect("target identity");
    let record = pb::Node {
        mesh_addr: MeshAddr::from_uuid(target.node_id()).to_string(),
        ..node_record(&target, vec!["127.0.0.1:45678".into()], false)
    };
    let error = connector
        .connect(target.node_id(), &record)
        .await
        .expect_err("no route to the mesh ULA");
    assert_eq!(error.kind(), DialErrorKind::Unavailable);
    let message = error.to_string();
    assert!(
        message.contains("tun") || message.contains("wg tunnel"),
        "error must explain the tunnel path: {message}"
    );
}
