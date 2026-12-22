use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use futures::io::AsyncWriteExt as _;
use futures_util::future::poll_fn;
use libredev_mesh::token::{AUDIENCE, ISSUER, MAX_TTL};
use libredev_mesh::{PeerTransport as _, TransportKind};
use libredev_relay::{
    ErrorCode, Frame, FrameType, NOTE_ROUTE_READY, NOTE_SESSION_CLOSED, Relay, RelayConfig,
    RelayTransport, SERVICE_BYTE_STREAM, SERVICE_FRAMES, ServeConfig, TokenClaims, TokenTrust,
    decode_error, decode_hello_ack, decode_note, decode_recv, encode_hello, encode_nonce,
    encode_send, now_unix, serve_with_shutdown,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tower::ServiceExt;
use uuid::Uuid;

const KID: &str = "relay-test-key";
const WG_A: [u8; 32] = [1; 32];
const WG_B: [u8; 32] = [2; 32];

async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition never became true: {what}");
}

struct TestClient {
    stream: yamux::Stream,
    driver: tokio::task::JoinHandle<()>,
}

impl TestClient {
    async fn raw(relay: &Arc<Relay>, service: u8) -> Self {
        let io = relay.local_endpoint();
        let mut connection =
            yamux::Connection::new(io, yamux::Config::default(), yamux::Mode::Client);
        let mut stream = poll_fn(|cx| connection.poll_new_outbound(cx))
            .await
            .expect("open stream");
        let driver = tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| connection.poll_next_inbound(cx)).await {}
        });
        stream.write_all(&[service]).await.expect("service");
        stream.flush().await.expect("flush service");
        Self { stream, driver }
    }

    async fn connect(relay: &Arc<Relay>, token: &str) -> Self {
        let mut client = Self::raw(relay, SERVICE_FRAMES).await;
        client
            .send(FrameType::Hello, encode_hello(token).unwrap())
            .await;
        let response = client.read().await;
        assert_eq!(response.kind, FrameType::HelloAck);
        decode_hello_ack(&response.payload).expect("valid HELLO_ACK");
        client
    }

    async fn send(&mut self, kind: FrameType, payload: Vec<u8>) {
        let bytes = Frame::new(kind, payload).encode().expect("encode frame");
        self.stream.write_all(&bytes).await.expect("write frame");
        self.stream.flush().await.expect("flush frame");
    }

    async fn read(&mut self) -> Frame {
        tokio::time::timeout(
            Duration::from_secs(2),
            libredev_relay::read_frame(&mut self.stream),
        )
        .await
        .expect("frame timeout")
        .expect("frame io")
        .expect("unexpected EOF")
    }

    async fn read_error(&mut self, kind: FrameType) -> ErrorCode {
        let frame = self.read().await;
        assert_eq!(frame.kind, kind);
        decode_error(&frame.payload).expect("error payload").code
    }

    /// Half-close the control stream (yamux FIN) so the relay sees a clean
    /// EOF and treats it as a graceful detach rather than a dropped stream.
    async fn close_stream(&mut self) {
        let _ = self.stream.close().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    /// Assert nothing arrives on the control stream within `within`.
    async fn expect_quiet(&mut self, within: Duration) {
        match tokio::time::timeout(within, libredev_relay::read_frame(&mut self.stream)).await {
            Err(_elapsed) => {}
            Ok(Ok(Some(frame))) => {
                panic!("unexpected frame {:?} to an unrelated peer", frame.kind);
            }
            Ok(other) => panic!("peer control stream ended unexpectedly: {other:?}"),
        }
    }
}

impl Drop for TestClient {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

fn trust(key: &SigningKey) -> TokenTrust {
    TokenTrust::from([(KID.to_string(), key.verifying_key())])
}

fn token(node: Uuid, wg: [u8; 32], jti: Uuid) -> String {
    token_with_key(node, wg, jti, &signing_key(), KID)
}

fn token_with_key(node: Uuid, wg: [u8; 32], jti: Uuid, key: &SigningKey, kid: &str) -> String {
    let now = now_unix();
    TokenClaims {
        iss: ISSUER.into(),
        aud: AUDIENCE.into(),
        sub: node.to_string(),
        wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wg),
        exp: now + MAX_TTL,
        iat: now,
        jti: jti.to_string(),
    }
    .encode(key, kid)
    .expect("mint token")
}

fn config() -> RelayConfig {
    RelayConfig {
        keepalive_interval: Duration::from_secs(60),
        ..RelayConfig::default()
    }
}

fn test_relay() -> Arc<Relay> {
    test_relay_with_config(config())
}

fn test_relay_with_config(config: RelayConfig) -> Arc<Relay> {
    Relay::new(trust(&signing_key()), config)
}

#[tokio::test]
async fn admission_expiry_and_replay() {
    let relay = test_relay();
    let node = Uuid::now_v7();

    let mut bad = TestClient::raw(&relay, SERVICE_FRAMES).await;
    bad.send(FrameType::Hello, encode_hello("not-a-jwt").unwrap())
        .await;
    assert_eq!(
        bad.read_error(FrameType::HelloErr).await,
        ErrorCode::BadToken
    );

    let valid = token(node, WG_A, Uuid::now_v7());
    let _client = TestClient::connect(&relay, &valid).await;
    let mut repeated = TestClient::raw(&relay, SERVICE_FRAMES).await;
    repeated
        .send(FrameType::Hello, encode_hello(&valid).unwrap())
        .await;
    assert_eq!(
        repeated.read_error(FrameType::HelloErr).await,
        ErrorCode::BadToken
    );

    let now = now_unix();
    let expired = TokenClaims {
        iss: ISSUER.into(),
        aud: AUDIENCE.into(),
        sub: node.to_string(),
        wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(WG_A),
        exp: now - MAX_TTL,
        iat: now - 2 * MAX_TTL,
        jti: Uuid::now_v7().to_string(),
    }
    .encode(&signing_key(), KID)
    .unwrap();
    let mut old = TestClient::raw(&relay, SERVICE_FRAMES).await;
    old.send(FrameType::Hello, encode_hello(&expired).unwrap())
        .await;
    assert_eq!(
        old.read_error(FrameType::HelloErr).await,
        ErrorCode::TokenExpired
    );
}

#[tokio::test]
async fn admission_rejects_wrong_key_and_unknown_kid() {
    let wrong_key = SigningKey::from_bytes(&[42; 32]);
    let relay = Relay::new(trust(&wrong_key), config());
    let mut wrong = TestClient::raw(&relay, SERVICE_FRAMES).await;
    wrong
        .send(
            FrameType::Hello,
            encode_hello(&token(Uuid::now_v7(), WG_A, Uuid::now_v7())).unwrap(),
        )
        .await;
    assert_eq!(
        wrong.read_error(FrameType::HelloErr).await,
        ErrorCode::BadToken
    );

    let relay = test_relay();
    let unknown_token = token_with_key(
        Uuid::now_v7(),
        WG_A,
        Uuid::now_v7(),
        &signing_key(),
        "unknown-key",
    );
    let mut unknown = TestClient::raw(&relay, SERVICE_FRAMES).await;
    unknown
        .send(FrameType::Hello, encode_hello(&unknown_token).unwrap())
        .await;
    assert_eq!(
        unknown.read_error(FrameType::HelloErr).await,
        ErrorCode::BadToken
    );
    assert_eq!(relay.sessions_active(), 0);
}

#[tokio::test]
async fn send_rewrites_source_and_missing_session_is_an_error() {
    let relay = test_relay();
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let mut client_a = TestClient::connect(&relay, &token(a, WG_A, Uuid::now_v7())).await;
    let mut client_b = TestClient::connect(&relay, &token(b, WG_B, Uuid::now_v7())).await;

    client_a
        .send(FrameType::Send, encode_send(b, b"ciphertext"))
        .await;
    let received = client_b.read().await;
    assert_eq!(received.kind, FrameType::Recv);
    assert_eq!(
        decode_recv(&received.payload).unwrap(),
        (a, &b"ciphertext"[..])
    );
    assert_eq!(relay.metrics().bytes_total(), 10);

    client_a
        .send(FrameType::Send, encode_send(Uuid::now_v7(), b"lost"))
        .await;
    assert_eq!(
        client_a.read_error(FrameType::Error).await,
        ErrorCode::NoSession
    );
}

#[tokio::test]
async fn duplicate_node_replaces_old_session() {
    let relay = test_relay();
    let node = Uuid::now_v7();
    let mut old = TestClient::connect(&relay, &token(node, WG_A, Uuid::now_v7())).await;
    let _new = TestClient::connect(&relay, &token(node, WG_B, Uuid::now_v7())).await;
    assert_eq!(old.read_error(FrameType::Error).await, ErrorCode::Replaced);
    assert_eq!(relay.sessions_active(), 1);
}

#[tokio::test]
async fn refresh_requires_the_same_node_and_wg_binding() {
    let relay = test_relay();
    let node = Uuid::now_v7();
    let peer = Uuid::now_v7();
    let mut client = TestClient::connect(&relay, &token(node, WG_A, Uuid::now_v7())).await;
    let mut peer_client = TestClient::connect(&relay, &token(peer, WG_B, Uuid::now_v7())).await;

    client
        .send(
            FrameType::Hello,
            encode_hello(&token(node, WG_A, Uuid::now_v7())).unwrap(),
        )
        .await;
    let refreshed = client.read().await;
    assert_eq!(refreshed.kind, FrameType::HelloAck);

    client
        .send(
            FrameType::Hello,
            encode_hello(&token(node, WG_B, Uuid::now_v7())).unwrap(),
        )
        .await;
    assert_eq!(
        client.read_error(FrameType::Error).await,
        ErrorCode::BadToken
    );

    client
        .send(
            FrameType::Hello,
            encode_hello(&token(Uuid::now_v7(), WG_A, Uuid::now_v7())).unwrap(),
        )
        .await;
    assert_eq!(
        client.read_error(FrameType::Error).await,
        ErrorCode::BadToken
    );
    assert_eq!(relay.sessions_active(), 2);

    client
        .send(FrameType::Send, encode_send(peer, b"still connected"))
        .await;
    let received = peer_client.read().await;
    assert_eq!(received.kind, FrameType::Recv);
    assert_eq!(
        decode_recv(&received.payload).unwrap(),
        (node, &b"still connected"[..])
    );
}

#[tokio::test]
async fn slow_consumer_closes_only_the_blocked_session() {
    let relay = test_relay_with_config(RelayConfig {
        slow_consumer_queue_bytes: 1,
        ..config()
    });
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let mut client_a = TestClient::connect(&relay, &token(a, WG_A, Uuid::now_v7())).await;
    let mut client_b = TestClient::connect(&relay, &token(b, WG_B, Uuid::now_v7())).await;
    client_a
        .send(FrameType::Send, encode_send(b, b"packet"))
        .await;
    assert_eq!(
        client_b.read_error(FrameType::Error).await,
        ErrorCode::SlowConsumer
    );
    assert!(relay.metrics().drop_total("slow_consumer") >= 1);
}

#[tokio::test]
async fn keepalive_expires_after_unanswered_pings() {
    let relay = test_relay_with_config(RelayConfig {
        keepalive_interval: Duration::from_millis(20),
        keepalive_max: 2,
        ..config()
    });
    let node = Uuid::now_v7();
    let mut client = TestClient::connect(&relay, &token(node, WG_A, Uuid::now_v7())).await;
    for expected in 1..=2 {
        let ping = client.read().await;
        assert_eq!(ping.kind, FrameType::Ping);
        assert_eq!(
            libredev_relay::decode_nonce(&ping.payload).unwrap(),
            expected
        );
    }
    let closed = tokio::time::timeout(
        Duration::from_secs(2),
        libredev_relay::read_frame(&mut client.stream),
    )
    .await
    .expect("close timeout");
    match closed {
        Ok(None) | Err(_) => {}
        other => panic!("expected closed control stream, got {other:?}"),
    }
    assert_eq!(relay.sessions_active(), 0);
}

#[tokio::test]
async fn ping_echoes_nonce_and_byte_stream_is_not_implemented() {
    let relay = test_relay();
    let node = Uuid::now_v7();
    let mut client = TestClient::connect(&relay, &token(node, WG_A, Uuid::now_v7())).await;
    client.send(FrameType::Ping, encode_nonce(77)).await;
    let pong = client.read().await;
    assert_eq!(pong.kind, FrameType::Pong);
    assert_eq!(libredev_relay::decode_nonce(&pong.payload).unwrap(), 77);

    let mut bytes = TestClient::raw(&relay, SERVICE_BYTE_STREAM).await;
    assert_eq!(
        bytes.read_error(FrameType::Error).await,
        ErrorCode::NotImplemented
    );
}

#[tokio::test]
async fn embedded_routes_and_health_contract() {
    let relay = test_relay();
    let response = relay
        .clone()
        .ws_router()
        .oneshot(
            Request::builder()
                .uri("/api/v1/relay/latency-check")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = relay
        .health_router()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(&body[..], b"OK");
}

fn free_tcp_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn free_udp_addr() -> std::net::SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap()
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn standalone_serves_http_health_and_optional_stun() {
    let listen = free_tcp_addr();
    let health_listen = free_tcp_addr();
    let stun_listen = free_udp_addr();
    let relay = test_relay();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(serve_with_shutdown(
        relay,
        ServeConfig {
            listen,
            health_listen,
            stun_listen: Some(stun_listen),
        },
        async {
            let _ = shutdown_rx.await;
        },
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(stream) = tokio::net::TcpStream::connect(listen).await {
                drop(stream);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("standalone listener");

    let latency = http_get(listen, "/api/v1/relay/latency-check").await;
    assert!(latency.starts_with(b"HTTP/1.1 204"));
    let health = http_get(health_listen, "/healthz").await;
    assert!(health.starts_with(b"HTTP/1.1 200"));
    assert!(health.ends_with(b"OK"));

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut request = [0u8; 20];
    request[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    request[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    socket.send_to(&request, stun_listen).await.unwrap();
    let mut response = [0u8; 64];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut response))
        .await
        .expect("STUN response timeout")
        .unwrap();
    assert_eq!(&response[0..2], &0x0101u16.to_be_bytes());
    assert!(len > 20);

    shutdown_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("standalone shutdown")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn mesh_transport_contract_carries_packets() {
    let relay = test_relay();
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let transport_a = RelayTransport::connect_local(&relay, &token(a, WG_A, Uuid::now_v7()), b)
        .await
        .unwrap();
    let transport_b = RelayTransport::connect_local(&relay, &token(b, WG_B, Uuid::now_v7()), a)
        .await
        .unwrap();
    assert_eq!(transport_a.kind(), TransportKind::Relay);
    transport_a.send(b"wireguard packet").await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), transport_b.recv())
        .await
        .expect("relay receive timeout")
        .unwrap();
    assert_eq!(received, b"wireguard packet");
}

#[tokio::test]
async fn no_session_keeps_transport_alive_and_ready_after_attach() {
    let relay = test_relay();
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let transport_a = RelayTransport::connect_local(&relay, &token(a, WG_A, Uuid::now_v7()), b)
        .await
        .unwrap();
    // Spec 08: NO_SESSION is a dial-time backoff, not a session fault.
    transport_a.send(b"early").await.unwrap();
    transport_a.send(b"still alive").await.unwrap();
    // Drive the control stream until the client has swallowed both NO_SESSION
    // backoff frames: recv_packet keeps looping after each swallowed error, so
    // the timeout marks "the relay has processed both pre-attach sends" and
    // recorded this sender as a route waiter server-side.
    let preattach = tokio::time::timeout(Duration::from_millis(250), transport_a.recv()).await;
    assert!(
        preattach.is_err(),
        "pre-attach sends yield only swallowed backoff diagnostics"
    );

    let transport_b = RelayTransport::connect_local(&relay, &token(b, WG_B, Uuid::now_v7()), a)
        .await
        .unwrap();
    // The control stream survived the NO_SESSION backoff: post-attach
    // traffic forwards normally.
    transport_a.send(b"late").await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), transport_b.recv())
        .await
        .expect("relay receive timeout")
        .unwrap();
    assert_eq!(received, b"late");

    // Draining the dialer stream again records the NOTE{ROUTE_READY}
    // diagnostic the relay emitted when b attached, then blocks (nothing
    // follows, so the drain times out).
    let drained = tokio::time::timeout(Duration::from_millis(300), transport_a.recv()).await;
    assert!(
        drained.is_err(),
        "only diagnostics expected on the dialer stream"
    );
    assert_eq!(transport_a.last_note_code(), Some(NOTE_ROUTE_READY));
}

#[tokio::test]
async fn readyz_and_status_report_honest_state() {
    let relay = test_relay();
    let health = relay.clone().health_router();

    // Liveness is constant even with zero routes (spec 17 section 2.2).
    let (status, _) = health_get(&health, "/healthz").await;
    assert_eq!(status, StatusCode::OK);

    // Readiness degrades: a relay with no attached routes is never OK.
    let (status, body) = health_get(&health, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "UNAVAILABLE");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|message| message.contains("no attached routes"))
    );

    let (status, status_body) = health_get(&health, "/api/v1/relay/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["state"], "degraded");
    assert_eq!(status_body["ready"], false);
    assert_eq!(status_body["sessions_active"], 0);

    let node = Uuid::now_v7();
    let mut client = TestClient::connect(&relay, &token(node, WG_A, Uuid::now_v7())).await;
    let (status, _) = health_get(&health, "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    let (_, status_body) = health_get(&health, "/api/v1/relay/status").await;
    assert_eq!(status_body["state"], "ok");
    assert_eq!(status_body["ready"], true);
    assert_eq!(status_body["sessions_active"], 1);
    assert_eq!(status_body["connections_active"], 1);

    let (_, metrics) = health_get(&health, "/metrics").await;
    assert!(
        metrics
            .as_str()
            .unwrap_or_default()
            .contains("relay_ready 1")
    );

    client.close_stream().await;
    drop(client);
    wait_until("relay did not degrade again", || {
        relay.sessions_active() == 0
            && relay.metrics().sessions_active() == 0
            && relay.connections_active() == 0
    })
    .await;
    let (status, _) = health_get(&health, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// GET a health-router path and split status from a JSON (or text-fallback)
/// body so the honest-state assertions stay compact.
async fn health_get(health: &axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let response = health
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&body).into_owned())
        })
    };
    (status, json)
}

#[tokio::test]
async fn unauthenticated_peers_receive_no_brokering() {
    let relay = test_relay();
    let victim = Uuid::now_v7();
    let mut target = TestClient::connect(&relay, &token(victim, WG_B, Uuid::now_v7())).await;

    // A SEND before HELLO is rejected before any forwarding path runs, and
    // the unauthenticated stream never registers a session.
    let mut smuggler = TestClient::raw(&relay, SERVICE_FRAMES).await;
    smuggler
        .send(FrameType::Send, encode_send(victim, b"smuggled"))
        .await;
    assert_eq!(
        smuggler.read_error(FrameType::HelloErr).await,
        ErrorCode::BadFrame
    );
    assert_eq!(relay.sessions_active(), 1);
    target.expect_quiet(Duration::from_millis(200)).await;

    // An unknown yamux service id is a protocol error, not a session.
    let mut junk = TestClient::raw(&relay, 0x7f).await;
    assert_eq!(junk.read_error(FrameType::Error).await, ErrorCode::BadFrame);
    assert_eq!(relay.sessions_active(), 1);

    // Nothing was ever brokered: the only authenticated peer saw no traffic.
    assert_eq!(relay.metrics().bytes_total(), 0);
    target.expect_quiet(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn dial_before_destination_attaches_gets_route_ready() {
    let relay = test_relay();
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let mut dialer = TestClient::connect(&relay, &token(a, WG_A, Uuid::now_v7())).await;

    dialer
        .send(FrameType::Send, encode_send(b, b"early-init"))
        .await;
    assert_eq!(
        dialer.read_error(FrameType::Error).await,
        ErrorCode::NoSession
    );

    let mut target = TestClient::connect(&relay, &token(b, WG_B, Uuid::now_v7())).await;
    let note = dialer.read().await;
    assert_eq!(note.kind, FrameType::Note);
    let note = decode_note(&note.payload).expect("valid NOTE payload");
    assert_eq!(note.code, NOTE_ROUTE_READY);
    assert!(note.text.contains(&b.to_string()));

    // Released from backoff, the dial completes on the relay.
    dialer
        .send(FrameType::Send, encode_send(b, b"late-init"))
        .await;
    let received = target.read().await;
    assert_eq!(received.kind, FrameType::Recv);
    assert_eq!(
        decode_recv(&received.payload).unwrap(),
        (a, &b"late-init"[..])
    );
}

#[tokio::test]
async fn graceful_detach_notifies_recent_senders() {
    let relay = test_relay();
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    let mut dialer = TestClient::connect(&relay, &token(a, WG_A, Uuid::now_v7())).await;
    let mut target = TestClient::connect(&relay, &token(b, WG_B, Uuid::now_v7())).await;

    dialer.send(FrameType::Send, encode_send(b, b"data")).await;
    let received = target.read().await;
    assert_eq!(received.kind, FrameType::Recv);

    // Graceful exit: the relay removes the entry and tells the sender.
    target.close_stream().await;
    let note = dialer.read().await;
    assert_eq!(note.kind, FrameType::Note);
    let note = decode_note(&note.payload).expect("valid NOTE payload");
    assert_eq!(note.code, NOTE_SESSION_CLOSED);
    assert!(note.text.contains(&b.to_string()));
    wait_until("departed session not reclaimed", || {
        relay.sessions_active() == 1
    })
    .await;

    // The sender's next attempt gets a fresh NO_SESSION instead of silently
    // forwarding into the dead route.
    dialer.send(FrameType::Send, encode_send(b, b"after")).await;
    assert_eq!(
        dialer.read_error(FrameType::Error).await,
        ErrorCode::NoSession
    );
}

#[tokio::test]
async fn sessions_reclaimed_when_transport_dies() {
    let relay = test_relay();
    for i in 0..5 {
        let node = Uuid::now_v7();
        let client = TestClient::connect(&relay, &token(node, WG_A, Uuid::now_v7())).await;
        assert_eq!(relay.sessions_active(), 1, "iteration {i}");
        assert_eq!(relay.connections_active(), 1, "iteration {i}");
        // Hard teardown: the driver task is aborted and the transport drops,
        // cancelling the connection task mid-poll. The session map and the
        // active-session gauge must still be reclaimed exactly once.
        drop(client);
        wait_until("session, gauge, or connection slot leaked", || {
            relay.sessions_active() == 0
                && relay.metrics().sessions_active() == 0
                && relay.connections_active() == 0
        })
        .await;
    }
    assert!(
        !relay.ready(),
        "relay must report not-ready after every session is reclaimed: map={} gauge={} connections={}",
        relay.sessions_active(),
        relay.metrics().sessions_active(),
        relay.connections_active()
    );
}

#[tokio::test]
async fn server_full_rejects_third_session_beyond_capacity() {
    let relay = test_relay_with_config(RelayConfig {
        max_sessions: 1,
        ..config()
    });
    let _first = TestClient::connect(&relay, &token(Uuid::now_v7(), WG_A, Uuid::now_v7())).await;

    let mut overflow = TestClient::raw(&relay, SERVICE_FRAMES).await;
    overflow
        .send(
            FrameType::Hello,
            encode_hello(&token(Uuid::now_v7(), WG_B, Uuid::now_v7())).unwrap(),
        )
        .await;
    assert_eq!(
        overflow.read_error(FrameType::HelloErr).await,
        ErrorCode::ServerFull
    );
    assert_eq!(relay.sessions_active(), 1);
}
