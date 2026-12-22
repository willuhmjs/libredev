//! Direct UDP `PeerTransport` and `WireGuard`-over-UDP pairing on loopback.
//! Everything here runs without root: connected UDP sockets plus the
//! userspace `boringtun` device, no `tun` interface.

use std::sync::Arc;
use std::time::Duration;

use libredev_mesh::{KeyPair, MeshDevice, PeerTransport, UdpPeerTransport, ula_from_uuid};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(10);

fn keypair(seed: u8) -> KeyPair {
    KeyPair::from_secret([seed; 32])
}

fn icmpv6_echo(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, reply: bool) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&8u16.to_be_bytes());
    pkt.push(58);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.push(if reply { 129 } else { 128 });
    pkt.push(0);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&7u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

async fn bind() -> Arc<UdpPeerTransport> {
    Arc::new(
        UdpPeerTransport::listen("127.0.0.1:0".parse().expect("loopback wildcard"))
            .await
            .expect("bind loopback udp"),
    )
}

#[tokio::test]
async fn udp_round_trip_after_latching_peers() {
    let a = bind().await;
    let b = bind().await;
    let a_addr = a.local_addr().expect("a address");
    let b_addr = b.local_addr().expect("b address");
    a.set_peer(b_addr).await.expect("a latches b");
    b.set_peer(a_addr).await.expect("b latches a");

    b.send(b"wg-packet-one").await.expect("b sends");
    let got = tokio::time::timeout(WAIT, a.recv())
        .await
        .expect("a receives in time")
        .expect("a recv");
    assert_eq!(got, b"wg-packet-one");

    a.send(b"wg-packet-two").await.expect("a sends");
    let got = tokio::time::timeout(WAIT, b.recv())
        .await
        .expect("b receives in time")
        .expect("b recv");
    assert_eq!(got, b"wg-packet-two");
    assert_eq!(a.kind(), libredev_mesh::TransportKind::Direct);
}

#[tokio::test]
async fn wg_pairing_over_udp_loopback() {
    let ka = keypair(0x31);
    let kb = keypair(0x32);
    let id_a = Uuid::new_v4();
    let id_b = Uuid::new_v4();
    let ula_a = ula_from_uuid(id_a);
    let ula_b = ula_from_uuid(id_b);

    let a = bind().await;
    let b = bind().await;
    let a_addr = a.local_addr().expect("a address");
    let b_addr = b.local_addr().expect("b address");
    a.set_peer(b_addr).await.expect("a latches b");
    b.set_peer(a_addr).await.expect("b latches a");

    let a: Arc<dyn PeerTransport> = a;
    let b: Arc<dyn PeerTransport> = b;
    let dev_a = MeshDevice::new(&ka, kb.public(), Arc::clone(&a));
    let dev_b = MeshDevice::new(&kb, ka.public(), Arc::clone(&b));
    tokio::spawn(Arc::clone(&dev_a).pump());
    tokio::spawn(Arc::clone(&dev_b).pump());

    let request = icmpv6_echo(ula_a, ula_b, false);
    dev_a.send_ip(&request).await.expect("a pings");
    let got = tokio::time::timeout(WAIT, dev_b.recv_ip())
        .await
        .expect("handshake and echo over udp")
        .expect("b decrypts request");
    assert_eq!(got, request, "decrypted echo request must match");

    let reply = icmpv6_echo(ula_b, ula_a, true);
    dev_b.send_ip(&reply).await.expect("b replies");
    let got = tokio::time::timeout(WAIT, dev_a.recv_ip())
        .await
        .expect("reply over udp")
        .expect("a decrypts reply");
    assert_eq!(got, reply, "decrypted echo reply must match");
}
