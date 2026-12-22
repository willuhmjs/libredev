//! Loopback integration for the assembled edge runtime (specs 08/17/19):
//! the coordination bridge hello/upsert against the shared coordinator with
//! the advertised relay map, relay sessions carried over the real WebSocket
//! listener with counters moving, ops endpoints with honest readiness, and
//! the drain sequence flipping `/readyz` before listeners close.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use libredev_mesh::protocol as pb;
use libredev_mesh::token::{AUDIENCE, ISSUER, MAX_TTL};
use libredev_mesh::{Coordinator, Node, PeerTransport as _};
use libredev_relay::edge::{Edge, EdgeConfig, RelayAdvertise};
use libredev_relay::{Relay, RelayConfig, RelayTransport, TokenClaims, TokenTrust, now_unix};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tower::ServiceExt;
use uuid::Uuid;

const KID: &str = "edge-test-key";
const WAIT: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_millis(100);

async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..400 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition never became true: {what}");
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

fn token(node: Uuid) -> String {
    let now = now_unix();
    TokenClaims {
        iss: ISSUER.into(),
        aud: AUDIENCE.into(),
        sub: node.to_string(),
        // The token contract requires a 32-byte WireGuard key.
        wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        exp: now + MAX_TTL,
        iat: now,
        jti: Uuid::now_v7().to_string(),
    }
    .encode(&signing_key(), KID)
    .expect("mint token")
}

fn relay_with_trust() -> Arc<Relay> {
    let trust = TokenTrust::from([(KID.to_string(), signing_key().verifying_key())]);
    Relay::new(trust, RelayConfig::default())
}

fn edge_config(relay: Arc<Relay>, coordinator: Option<Coordinator>) -> EdgeConfig {
    EdgeConfig {
        relay,
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        ops_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        ops_token: None,
        coordinate_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        coordinator,
        advertise: Some(RelayAdvertise {
            region_id: 7,
            region_name: "edge-test".to_owned(),
            endpoint_host: "relay.edge.test".to_owned(),
            stun_port: 0,
        }),
        stun_listen: None,
        drain_grace: GRACE,
    }
}

async fn get(router: axum::Router, uri: &str) -> (StatusCode, String) {
    let response = router
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("ops router is infallible");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body")
        .to_vec();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn get_with(router: axum::Router, uri: &str, authorization: &str) -> (StatusCode, String) {
    let response = router
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::AUTHORIZATION, authorization)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("ops router is infallible");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body")
        .to_vec();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn request(msg: pb::coord_request::Msg) -> pb::CoordRequest {
    pb::CoordRequest { msg: Some(msg) }
}

async fn recv(client: &mut libredev_mesh::ws::CoordinationClient) -> pb::CoordResponse {
    timeout(WAIT, client.recv())
        .await
        .expect("timed out waiting for coordination response")
        .expect("coordinate stream")
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one full loopback scenario keeps every stage in a single fixture scope
async fn edge_bridge_relay_and_ops_full_loopback_cycle() {
    let coordinator = Coordinator::default();
    let relay = relay_with_trust();
    let runtime = Edge::new(edge_config(Arc::clone(&relay), Some(coordinator.clone())))
        .assemble()
        .await
        .expect("ephemeral assembly");

    let relay_addr = runtime.relay_addr();
    let coordinate_addr = runtime.coordinate_addr().expect("bridge enabled");
    let ops = runtime.ops();
    let coordinate_url = {
        let nonce = libredev_mesh::ws::generate_session_nonce().expect("nonce");
        (
            nonce,
            runtime
                .coordinate_url(&nonce)
                .expect("bridge url for nonce"),
        )
    };
    let gate = ops.clone();
    let serving = runtime.spawn_with_shutdown(async move {
        gate.wait_draining().await;
    });

    // Fresh edge: liveness yes, readiness no (no attached routes, spec 17).
    let (status, _) = get(ops.router(), "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = get(ops.router(), "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("UNAVAILABLE"), "{body}");

    // The bridge on the edge listener serves the real coordination flow.
    let node = Node::generate().expect("identity");
    let mut client = libredev_mesh::ws::CoordinationClient::connect(&coordinate_url.1)
        .await
        .expect("bridge accepts the mesh subprotocol");
    client
        .send(&request(pb::coord_request::Msg::Hello(node.hello(
            &coordinate_url.0,
            None,
            0,
            true,
        ))))
        .await
        .expect("hello");
    match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Init(init)) => {
            assert_eq!(init.node_id, node.node_id().to_string());
            assert!(!init.resumed);
        }
        other => panic!("expected Init, got {other:?}"),
    }
    match recv(&mut client).await.msg {
        Some(pb::coord_response::Msg::Refreshed(refreshed)) => {
            assert_ne!(refreshed.token, "");
        }
        other => panic!("expected resume token, got {other:?}"),
    }
    client
        .send(&request(pb::coord_request::Msg::UpsertSelf(pb::Node {
            node_pub: node.public_key().as_bytes().to_vec(),
            endpoints: vec![coordinate_addr.to_string()],
            allow_direct: true,
            ..pb::Node::default()
        })))
        .await
        .expect("upsert self");
    wait_until("node registered through the edge bridge", || {
        coordinator
            .nodes()
            .iter()
            .any(|n| n.node_pub == node.public_key().as_bytes().as_slice())
    })
    .await;
    // The advertised relay map reached the coordinator the clients join.
    let map = coordinator.relay_map();
    assert_eq!(map.regions.len(), 1);
    assert_eq!(map.regions[0].code, "edge-test");
    assert_eq!(map.regions[0].nodes[0].host, "relay.edge.test");

    // Two agents without direct connectivity carry traffic over the edge's
    // WebSocket relay listener (spec 08 connection sequence).
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let url = format!("ws://{relay_addr}");
    let transport_a = RelayTransport::connect_ws(&url, &token(a), b, WAIT)
        .await
        .expect("agent A attaches over WS");
    let transport_b = RelayTransport::connect_ws(&url, &token(b), a, WAIT)
        .await
        .expect("agent B attaches over WS");
    transport_a.send(b"edge-ping").await.expect("a send");
    let received = timeout(WAIT, transport_b.recv())
        .await
        .expect("b recv")
        .expect("packet");
    assert_eq!(received, b"edge-ping");
    transport_b.send(b"edge-pong").await.expect("b send");
    let echoed = timeout(WAIT, transport_a.recv())
        .await
        .expect("a recv")
        .expect("packet");
    assert_eq!(echoed, b"edge-pong");
    assert_eq!(relay.sessions_active(), 2);
    assert!(relay.metrics().bytes_total() > 0);

    // Ops now tells the honest truth: routes attached, metrics count them.
    let (status, _) = get(ops.router(), "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = get(ops.router(), "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("relay_sessions_active 2"), "{body}");
    assert!(body.contains("relay_ready 1"), "{body}");
    let (status, body) = get(ops.router(), "/api/v1/relay/status").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"sessions_active\":2"), "{body}");

    // Drain (spec 17 §2.6): readiness flips first, then listeners close and
    // the runtime returns.
    ops.begin_drain();
    let (status, body) = get(ops.router(), "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("draining"), "{body}");
    let (status, _) = get(ops.router(), "/healthz").await;
    assert_eq!(status, StatusCode::OK, "liveness never lies");

    timeout(Duration::from_secs(5), serving)
        .await
        .expect("runtime stopped after drain")
        .expect("serve task")
        .expect("edge served cleanly");
    drop(transport_a);
    drop(transport_b);
    drop(client);
    timeout(Duration::from_secs(2), TcpListener::bind(relay_addr))
        .await
        .expect("relay port bind check")
        .expect("relay listener released its port on shutdown");
}

#[tokio::test]
async fn ops_token_gates_metrics_and_public_bind_is_refused() {
    let config = EdgeConfig {
        ops_token: Some("s3cret".to_owned()),
        ..edge_config(relay_with_trust(), None)
    };
    let runtime = Edge::new(config)
        .assemble()
        .await
        .expect("loopback ops with a token");
    let ops = runtime.ops();

    // Liveness and readiness stay open; metrics and status require the token.
    let (status, _) = get(ops.router(), "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = get(ops.router(), "/metrics").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("UNAUTHENTICATED"), "{body}");
    let (status, _) = get_with(ops.router(), "/metrics", "Bearer wrong").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = get_with(ops.router(), "/metrics", "Bearer s3cret").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("# TYPE relay_sessions_active gauge"),
        "{body}"
    );
    let (status, _) = get_with(ops.router(), "/api/v1/relay/status", "Bearer s3cret").await;
    assert_eq!(status, StatusCode::OK);

    // A routable ops bind without a token fails before any socket opens.
    let public = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let without_token = EdgeConfig {
        ops_listen: public,
        ops_token: None,
        ..edge_config(relay_with_trust(), None)
    };
    let Err(error) = Edge::new(without_token).assemble().await else {
        panic!("public ops bind without a token must fail");
    };
    assert!(error.to_string().contains("ops bearer token"), "{error}");

    let with_token = EdgeConfig {
        ops_listen: public,
        ops_token: Some("s3cret".to_owned()),
        ..edge_config(relay_with_trust(), None)
    };
    Edge::new(with_token)
        .assemble()
        .await
        .expect("public ops bind with a token is allowed");
}
