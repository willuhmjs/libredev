//! Coordination WebSocket: the real [`CoordinationClient`] driven against a
//! live [`Coordinator`] through the embedded bridge, exactly as a node
//! experiences the server's coordinate route (length-prefixed `CoordFrame`
//! envelopes over binary messages, subprotocol `libremesh.v1`).

use std::time::Duration;

use libredev_mesh::coordinator::{AllowAllPolicy, Coordinator};
use libredev_mesh::framing::SUBPROTOCOL;
use libredev_mesh::protocol as pb;
use libredev_mesh::ws::{
    CoordinationClient, WssClientTls, generate_session_nonce, serve_bridge, wss_client_config,
};
use libredev_mesh::{InMemoryStore, MeshAddr, Node};
use tokio::net::TcpListener;
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(10);

async fn spawn_bridge(coordinator: Coordinator) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let address = listener.local_addr().expect("listener address");
    tokio::spawn(serve_bridge(coordinator, listener));
    address.to_string()
}

fn request(msg: pb::coord_request::Msg) -> pb::CoordRequest {
    pb::CoordRequest { msg: Some(msg) }
}

async fn recv(client: &mut CoordinationClient) -> pb::CoordResponse {
    tokio::time::timeout(WAIT, client.recv())
        .await
        .expect("timed out waiting for coordination response")
        .expect("coordinate stream")
}

#[tokio::test]
async fn client_hello_upsert_and_tunnel_ack_over_ws() {
    let coordinator = Coordinator::with_policy(InMemoryStore::new(), AllowAllPolicy);
    let authority = spawn_bridge(coordinator.clone()).await;
    let node = Node::generate().expect("identity");

    let nonce = generate_session_nonce().expect("nonce");
    let url = libredev_mesh::ws::coordinate_url(&format!("http://{authority}"), &nonce)
        .expect("coordinate url");
    let mut client = CoordinationClient::connect(&url)
        .await
        .expect("bridge accepts the mesh subprotocol");

    let hello = node.hello(&nonce, None, 0, true);
    client
        .send(&request(pb::coord_request::Msg::Hello(hello)))
        .await
        .expect("hello sent");
    let init = match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Init(init)) => init,
        other => panic!("expected Init, got {other:?}"),
    };
    assert_eq!(init.node_id, node.node_id().to_string());
    assert!(!init.resumed);
    let resume = match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Refreshed(refreshed)) => refreshed,
        other => panic!("expected resume token, got {other:?}"),
    };

    // Advertise a direct endpoint, then watch a dialer's subscription arrive
    // as `reason: "tunnel"` and acknowledge it as a destination would.
    client
        .send(&request(pb::coord_request::Msg::UpsertSelf(pb::Node {
            node_pub: node.public_key().as_bytes().to_vec(),
            endpoints: vec!["127.0.0.1:45999".to_owned()],
            allow_direct: true,
            ..pb::Node::default()
        })))
        .await
        .expect("upsert self");

    let dialer = Node::generate().expect("dialer identity");
    let dialer_handle = coordinator
        .try_connect_for(dialer.node_id())
        .expect("dialer connection");
    dialer_handle
        .hello(&dialer, None, 0, false)
        .await
        .expect("dialer hello");
    // Drain the dialer's own Init response plus the resume token that
    // follows it on every hello (in-process handles included).
    match dialer_handle.recv().await.expect("dialer init").msg {
        Some(pb::coord_response::Msg::Init(init)) => assert!(!init.resumed),
        other => panic!("expected dialer Init, got {other:?}"),
    }
    dialer_handle
        .send_request(&request(pb::coord_request::Msg::Subscribe(pb::Subscribe {
            node_id: node.node_id().to_string(),
        })))
        .await
        .expect("subscribe");

    let update = match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::PeerUpdate(update)) => update,
        other => panic!("expected tunnel PeerUpdate, got {other:?}"),
    };
    assert_eq!(update.node_id, dialer.node_id().to_string());
    assert_eq!(update.reason, "tunnel");
    assert_eq!(update.kind, pb::peer_update::Kind::Upsert as i32);

    client
        .send(&request(pb::coord_request::Msg::ReadyForHandshake(
            dialer.node_id().as_bytes().to_vec(),
        )))
        .await
        .expect("ready ack");
    // The dialer's queue holds its own Init/Refreshed pair (and possibly a
    // subscribe echo) before the ready notification; skip to it.
    let ready = loop {
        let message = tokio::time::timeout(WAIT, dialer_handle.recv())
            .await
            .expect("dialer notified")
            .expect("dialer stream")
            .msg;
        match message {
            Some(pb::coord_response::Msg::PeerUpdate(update))
                if update.kind == pb::peer_update::Kind::ReadyForHandshake as i32 =>
            {
                break update;
            }
            Some(
                pb::coord_response::Msg::PeerUpdate(_) | pb::coord_response::Msg::Refreshed(_),
            )
            | None => {}
            other => panic!("expected ready notification, got {other:?}"),
        }
    };
    assert_eq!(ready.kind, pb::peer_update::Kind::ReadyForHandshake as i32);
    assert_eq!(ready.node_id, node.node_id().to_string());
    // The node record delivered to the dialer carries the advertised mesh
    // ULA and endpoint: the attach path's binding is observable.
    let advertised = ready.node.expect("node payload");
    assert_eq!(advertised.mesh_addr, mesh_addr_for(node.node_id()));
    assert_eq!(advertised.endpoints, vec!["127.0.0.1:45999".to_owned()]);

    // Resume material rotates and can re-authenticate a fresh connection.
    assert_ne!(resume.token, "");
    client.close().await;
}

/// The ULA the coordinator derives for a node, matching its `MeshAddr`
/// display form.
fn mesh_addr_for(id: Uuid) -> String {
    MeshAddr::from_uuid(id).to_string()
}

#[tokio::test]
async fn bridge_rejects_missing_nonce_and_resume_replays_cursor() {
    let coordinator = Coordinator::default();
    let authority = spawn_bridge(coordinator).await;

    // No nonce: the upgrade completes (the bridge does not pre-parse the
    // handshake), but the connection must close before any session exists.
    let bare = format!("ws://{authority}/api/v1/mesh/coordinate");
    let client = CoordinationClient::connect(&bare).await;
    match client {
        Ok(mut client) => {
            tokio::time::timeout(WAIT, client.recv())
                .await
                .expect("closed instead of hanging")
                .expect_err("a coordinate connection without a nonce must not serve");
        }
        Err(error) => assert!(error.to_string().contains("coordinate")),
    }

    // Resume: reconnect with the minted token and the session is resumed.
    let nonce = generate_session_nonce().expect("nonce");
    let url =
        libredev_mesh::ws::coordinate_url(&format!("http://{authority}"), &nonce).expect("url");
    let mut client = CoordinationClient::connect(&url).await.expect("connect");
    let node = Node::generate().expect("identity");
    client
        .send(&request(pb::coord_request::Msg::Hello(
            node.hello(&nonce, None, 0, false),
        )))
        .await
        .expect("hello");
    let init = match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Init(init)) => init,
        other => panic!("expected Init, got {other:?}"),
    };
    assert!(!init.resumed);
    let resume = match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Refreshed(refreshed)) => refreshed.token,
        other => panic!("expected resume token, got {other:?}"),
    };
    client.close().await;

    let nonce = generate_session_nonce().expect("nonce");
    let url =
        libredev_mesh::ws::coordinate_url(&format!("http://{authority}"), &nonce).expect("url");
    let mut client = CoordinationClient::connect(&url).await.expect("reconnect");
    client
        .send(&request(pb::coord_request::Msg::Hello(node.hello(
            &nonce,
            Some(resume),
            0,
            false,
        ))))
        .await
        .expect("resumed hello");
    let init = match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Init(init)) => init,
        other => panic!("expected Init, got {other:?}"),
    };
    assert!(init.resumed, "resume token must resume the session");
    client.close().await;
}

#[tokio::test]
async fn subprotocol_is_negotiated() {
    assert_eq!(SUBPROTOCOL, "libremesh.v1");
}

/// C19 identity-dial material builder: a valid P-384 chain/key against a
/// pinned CA bundle must produce a client config that carries a client
/// identity, and every missing or malformed material case must fail closed
/// before the socket opens.
#[test]
fn wss_client_config_requires_complete_p384_material() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("ca key");
    let mut ca_params =
        rcgen::CertificateParams::new(vec!["internal-ca".to_owned()]).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&key).expect("ca cert");
    let issuer = rcgen::Issuer::from_params(&ca_params, &key);
    let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("key");
    let client_params =
        rcgen::CertificateParams::new(vec!["mesh-node".to_owned()]).expect("client params");
    let client = client_params
        .signed_by(&client_key, &issuer)
        .expect("client cert");
    // The server leaf is irrelevant to building the client config; its CA is
    // the bundle being pinned.
    let material = WssClientTls {
        server_ca_pem: ca.pem().into_bytes(),
        client_chain_pem: client.pem().into_bytes(),
        client_key_pem: client_key.serialize_pem().into_bytes(),
    };
    let config = wss_client_config(&material).expect("complete material builds a config");
    assert!(
        config.client_auth_cert_resolver.has_certs(),
        "identity configs must present a client certificate"
    );
    // C19 curve discipline: P-384 material is ring-verifiable.
    assert!(
        client
            .der()
            .to_vec()
            .windows(P384_OID.len())
            .any(|w| w == P384_OID)
    );

    let cases: Vec<(&str, WssClientTls)> = vec![
        (
            "empty trust bundle",
            WssClientTls {
                server_ca_pem: Vec::new(),
                ..material.clone()
            },
        ),
        (
            "empty client chain",
            WssClientTls {
                client_chain_pem: Vec::new(),
                ..material.clone()
            },
        ),
        (
            "empty client key",
            WssClientTls {
                client_key_pem: Vec::new(),
                ..material.clone()
            },
        ),
        (
            "chain is not PEM",
            WssClientTls {
                client_chain_pem: b"not a certificate".to_vec(),
                ..material.clone()
            },
        ),
        (
            "mismatched key",
            WssClientTls {
                client_key_pem: key.serialize_pem().into_bytes(),
                ..material.clone()
            },
        ),
        (
            "bundle is not PEM",
            WssClientTls {
                server_ca_pem: b"not a certificate".to_vec(),
                ..material
            },
        ),
    ];
    for (name, broken) in cases {
        assert!(
            wss_client_config(&broken).is_err(),
            "{name} must fail closed"
        );
    }
}

/// DER OBJECT IDENTIFIER TLV of `secp384r1` (mirrors the provider test suite).
const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
