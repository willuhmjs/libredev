//! Two-peer ping e2e over the in-memory duplex transport: a real
//! `boringtun` handshake plus `ICMPv6` echo exchange, no host tun device.

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use libredev_mesh::{KeyPair, MeshDevice, PeerTransport, ula_from_uuid};
use uuid::Uuid;

fn keypair(seed: u8) -> KeyPair {
    KeyPair::from_secret([seed; 32])
}

fn icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr, reply: bool, ident: u16, seq: u16) -> Vec<u8> {
    let payload_len = 8u16;
    let mut pkt = Vec::with_capacity(48);
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(58); // next header: ICMPv6
    pkt.push(64); // hop limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.push(if reply { 129 } else { 128 });
    pkt.push(0);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum left zero
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt
}

#[tokio::test]
async fn two_peer_ping_over_duplex() {
    let ka = keypair(0x11);
    let kb = keypair(0x22);
    let id_a = Uuid::new_v4();
    let id_b = Uuid::new_v4();
    let ula_a = ula_from_uuid(id_a);
    let ula_b = ula_from_uuid(id_b);

    let (a_ep, b_ep) = libredev_mesh::duplex_pair();
    let a: Arc<dyn PeerTransport> = Arc::new(a_ep);
    let b: Arc<dyn PeerTransport> = Arc::new(b_ep);
    let dev_a = MeshDevice::new(&ka, kb.public(), Arc::clone(&a));
    let dev_b = MeshDevice::new(&kb, ka.public(), Arc::clone(&b));
    tokio::spawn(Arc::clone(&dev_a).pump());
    tokio::spawn(Arc::clone(&dev_b).pump());

    let request = icmpv6_echo(ula_a, ula_b, false, 7, 1);
    dev_a.send_ip(&request).await.expect("send request");

    let got = tokio::time::timeout(Duration::from_secs(10), dev_b.recv_ip())
        .await
        .expect("handshake + echo within 10s")
        .expect("decrypt request");
    assert_eq!(got, request, "decrypted echo request must match");

    let reply = icmpv6_echo(ula_b, ula_a, true, 7, 1);
    dev_b.send_ip(&reply).await.expect("send reply");
    let got = tokio::time::timeout(Duration::from_secs(10), dev_a.recv_ip())
        .await
        .expect("echo reply within 10s")
        .expect("decrypt reply");
    assert_eq!(got, reply, "decrypted echo reply must match");
}

#[test]
fn routing_three_rounds_then_relay() {
    use libredev_mesh::{RouteAction, RouteState, RoutingMachine};

    let mut m = RoutingMachine::new();
    assert_eq!(m.round_len().as_secs(), 3);
    assert_eq!(m.advance_round(), RouteAction::ProbeDirect);
    assert_eq!(m.advance_round(), RouteAction::ProbeDirect);
    assert_eq!(m.advance_round(), RouteAction::FallbackToRelay);
    assert_eq!(m.state(), RouteState::Relay);
    assert_eq!(m.advance_round(), RouteAction::ProbeDirect);
    m.on_direct_handshake();
    assert_eq!(m.state(), RouteState::Direct);
    assert_eq!(m.advance_round(), RouteAction::Idle);
}

#[tokio::test]
async fn in_memory_store_change_feed() {
    use libredev_mesh::{InMemoryStore, PeerRecord, PeerStore, TransportKind};
    use std::net::Ipv6Addr;

    let store = InMemoryStore::new();
    let mut rx = store.subscribe();
    let id = Uuid::new_v4();
    let record = PeerRecord {
        node_id: id,
        public_key: keypair(9).public(),
        ula: ula_from_uuid(id),
        endpoints: Vec::new(),
        transport: TransportKind::Direct,
        last_seen_unix: 1,
    };
    store.put(record.clone()).await;
    assert_eq!(store.list().await.len(), 1);
    assert_eq!(store.get(id).await.unwrap().node_id, id);
    rx.recv().await.expect("put change");
    store.remove(id).await;
    rx.recv().await.expect("remove change");
    assert_eq!(store.list().await.len(), 0);
    let _ = Ipv6Addr::LOCALHOST;
}

#[test]
fn ula_derivation_is_stable_and_scoped() {
    use libredev_mesh::{ULA_OCTETS, ula_from_uuid};

    let id = Uuid::parse_str("3f2504e0-4f89-11d3-9a0c-0305e82c3301").expect("uuid");
    let addr = ula_from_uuid(id);
    // C07 /64-per-node: subnet id 0x4224 = XOR fold of the UUID low 64
    // words (9a0c ^ 0305 ^ e82c ^ 3301), interface id = low 64 verbatim.
    assert_eq!(addr.to_string(), "fd6c:6962:7264:4224:9a0c:305:e82c:3301");
    assert_eq!(addr.octets()[..6], ULA_OCTETS);
    assert_eq!(addr.octets()[6..8], [0x42, 0x24]);
    assert!(libredev_mesh::ula::is_mesh_ula(addr));
    assert!(!libredev_mesh::ula::is_mesh_ula(Ipv6Addr::LOCALHOST));
    assert_eq!(addr, ula_from_uuid(id));
    assert_eq!(
        libredev_mesh::ula::low_bits(addr),
        Some(u64::from_be_bytes(
            id.as_bytes()[8..16].try_into().expect("UUID is 16 bytes"),
        ))
    );
    assert!(libredev_mesh::ula::parse_ula(&addr.to_string()).is_ok());
    assert!(libredev_mesh::ula::parse_ula("2001:db8::1").is_err());
}

#[test]
fn mesh_addr_is_deterministic_per_node_id() {
    use libredev_mesh::{MeshAddr, ula64_from_uuid};

    let id = Uuid::parse_str("3f2504e0-4f89-11d3-9a0c-0305e82c3301").expect("uuid");
    assert_eq!(ula_from_uuid(id), ula_from_uuid(id));
    assert_eq!(MeshAddr::from_uuid(id).ipv6(), ula_from_uuid(id));
    assert_eq!(
        libredev_mesh::ula::node_subnet_id(id),
        0x4224,
        "subnet id is a pure function of the node id"
    );
    let base = ula64_from_uuid(id);
    assert_eq!(base.octets()[..8], ula_from_uuid(id).octets()[..8]);
    assert_eq!(&base.octets()[8..], &[0u8; 8]);
    let advertised = MeshAddr::from_uuid(id).to_string();
    assert_eq!(
        libredev_mesh::ula::parse_ula(&advertised).expect("round trip"),
        ula_from_uuid(id)
    );
}

#[test]
fn random_node_ids_get_disjoint_prefixes() {
    use libredev_mesh::ula64_from_uuid;

    // Deterministic xorshift64* stream standing in for random node ids so
    // the assertion is flake-free: all 128 subnet folds were checked
    // pairwise-distinct (see libredev-specs/ula64-collision-analysis.md).
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut prefix_bases = Vec::new();
    for i in 0..128u64 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&i.to_be_bytes());
        bytes[8..].copy_from_slice(&state.to_be_bytes());
        let base = ula64_from_uuid(Uuid::from_bytes(bytes)).octets();
        prefix_bases.push([
            base[0], base[1], base[2], base[3], base[4], base[5], base[6], base[7],
        ]);
    }
    for (index, base) in prefix_bases.iter().enumerate() {
        for other in prefix_bases.iter().skip(index + 1) {
            assert_ne!(base, other, "two node ids must not share a /64");
        }
    }
}

#[test]
fn legacy_zero_subnet_addr_is_recognised() {
    // The pre-C07 wire form for the fixture id: zero subnet bits.
    let id = Uuid::parse_str("3f2504e0-4f89-11d3-9a0c-0305e82c3301").expect("uuid");
    let legacy: Ipv6Addr = "fd6c:6962:7264:0:9a0c:305:e82c:3301".parse().expect("addr");
    let current = ula_from_uuid(id);
    assert!(libredev_mesh::ula::is_legacy_mesh_addr(legacy, id));
    assert!(!libredev_mesh::ula::is_legacy_mesh_addr(current, id));
    // Legacy addresses still sit inside the block (membership unchanged) and
    // still parse as mesh ULA, so old peers keep interoperating while stores
    // rebase them to the current derivation.
    assert!(libredev_mesh::ula::is_mesh_ula(legacy));
    assert_ne!(legacy, current);
    assert!(!libredev_mesh::ula::is_legacy_mesh_addr(
        Ipv6Addr::LOCALHOST,
        id
    ));
}

#[test]
fn peer_record_rebases_legacy_mesh_addr() {
    use libredev_mesh::proto::libredev::mesh::v1 as pb;
    use libredev_mesh::{MeshAddr, PeerRecord};

    let id = Uuid::parse_str("3f2504e0-4f89-11d3-9a0c-0305e82c3301").expect("uuid");
    // Pre-C07 row: re-derived, not honored verbatim.
    let mut node = pb::Node {
        mesh_addr: "fd6c:6962:7264:0:9a0c:305:e82c:3301/128".to_string(),
        ..Default::default()
    };
    assert_eq!(PeerRecord::from_node(id, &node).ula, ula_from_uuid(id));

    // Missing or unparseable: derivation fallback (pre-existing behavior).
    node.mesh_addr = String::new();
    assert_eq!(PeerRecord::from_node(id, &node).ula, ula_from_uuid(id));

    // Current wire form: honored untouched.
    node.mesh_addr = MeshAddr::from_uuid(id).to_string();
    assert_eq!(PeerRecord::from_node(id, &node).ula, ula_from_uuid(id));

    // A non-legacy address inside the block (e.g. another node's) is still
    // taken as given, matching the pre-C07 permissiveness.
    let other = Uuid::parse_str("0f6104e0-4f89-11d3-9a0c-0305e82c3399").expect("uuid");
    node.mesh_addr = ula_from_uuid(other).to_string();
    assert_eq!(PeerRecord::from_node(id, &node).ula, ula_from_uuid(other));
}

#[tokio::test]
async fn transport_close_not_drop_at_limit() {
    use libredev_mesh::{CONTROL_BUFFER_LIMIT, DATA_BUFFER_LIMIT, PeerTransport};

    // Data plane: the 513rd queued frame errors (connection must be
    // closed by the caller) instead of being silently dropped.
    let (a, b) = libredev_mesh::duplex_pair();
    for i in 0..DATA_BUFFER_LIMIT {
        a.send(&[i.to_le_bytes()[0]])
            .await
            .expect("under data limit");
    }
    let overflow = a.send(&[0xFF]).await;
    assert!(overflow.is_err(), "overflow must close, not drop");
    let mut drained = 0;
    while tokio::time::timeout(std::time::Duration::from_millis(50), b.recv())
        .await
        .is_ok()
    {
        drained += 1;
        if drained == DATA_BUFFER_LIMIT {
            break;
        }
    }
    assert_eq!(drained, DATA_BUFFER_LIMIT, "every accepted frame survives");
    assert_eq!(CONTROL_BUFFER_LIMIT, 32);
}

#[test]
fn netcheck_binding_roundtrip() {
    use libredev_mesh::netcheck::{
        MAGIC_COOKIE, STUN_HEADER_LEN, binding_request, parse_binding_response,
    };

    let txid = [7u8; 12];
    let req = binding_request(&txid);
    assert_eq!(&req[4..8], &MAGIC_COOKIE.to_be_bytes());
    assert_eq!(&req[8..20], &txid);

    let mut resp = vec![0u8; STUN_HEADER_LEN + 12];
    resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
    resp[2..4].copy_from_slice(&12u16.to_be_bytes());
    resp[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    resp[8..20].copy_from_slice(&txid);
    resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
    resp[22..24].copy_from_slice(&8u16.to_be_bytes());
    resp[25] = 0x01;
    let mapped_port: u16 =
        0x87e6 ^ u16::try_from(MAGIC_COOKIE >> 16).expect("cookie high bits fit u16");
    resp[26..28].copy_from_slice(&mapped_port.to_be_bytes());
    let xor_ip = [198u8, 51, 100, 7];
    let mut xored = xor_ip;
    for (o, x) in xored.iter_mut().zip(MAGIC_COOKIE.to_be_bytes()) {
        *o ^= x;
    }
    resp[28..32].copy_from_slice(&xored);
    let addr = parse_binding_response(&resp, &txid).expect("parse");
    assert_eq!(addr.ip().to_string(), "198.51.100.7");
    assert_eq!(addr.port(), 34790);
    assert!(parse_binding_response(&resp, &[9u8; 12]).is_err());
}

#[cfg(feature = "tun-device")]
#[tokio::test]
#[ignore = "creates a real tun interface; manual runs only"]
async fn real_tun_device_variant() {
    let id = Uuid::new_v4();
    let cidr = format!("{}/64", ula_from_uuid(id));
    let _dev = libredev_mesh::device::real_tun("utun10", &cidr).expect("tun");
}
